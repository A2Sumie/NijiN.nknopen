// SPDX-License-Identifier: Apache-2.0
// Clean-room ranked IMX609 High-Page (>0x3fff) & undocumented CMOS register
// probe catalog, NKNJ v1 batch builder, NKNR v1 structured decoder, cold-vs-warm
// / cross-mode drift differ, and live zero-0xF001 ProbeClient runner for
// Nikon Z 8 (v3.12 / EXPEED 7 SC2007 + Sony IMX609).
//
// Zero camera firmware bytes are included. All register roles, safety guards,
// and NKNJ/NKNR packet structures match firmware/nknmod/nknprobe_abi.h.
package z8

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// Ranked IMX609 High-Page & Undocumented CMOS Probe preset names.
const (
	HighPagePresetRO          = "ro-highpage"
	HighPagePresetOBPedestal  = "ob-pedestal"
	HighPagePresetOp09ISO6400 = "op09-iso6400"
	HighPagePresetDRAMDrain   = "dram-drain"
	HighPagePresetHROICrop    = "hroi-crop"
	HighPagePresetModeToggles = "mode-toggles"

	HighPageDefaultTTLVDs uint32 = 8
)

// Deterministic NKNJ JobIDs enabling automatic preset detection from offline NKNRES.BIN.
const (
	HighPageJobIDRO          uint32 = 0x4850524F // "HPRO"
	HighPageJobIDOBPedestal  uint32 = 0x48504F42 // "HPOB"
	HighPageJobIDOp09ISO6400 uint32 = 0x48503039 // "HP09"
	HighPageJobIDDRAMDrain   uint32 = 0x48504452 // "HPDR"
	HighPageJobIDHROICrop    uint32 = 0x48505249 // "HPRI"
	HighPageJobIDModeToggles uint32 = 0x48504D54 // "HPMT"
)

// HighPagePresetInfo describes one ranked IMX609 silicon probe preset.
type HighPagePresetInfo struct {
	Name         string   `json:"name"`
	Rank         int      `json:"rank"`
	JobID        uint32   `json:"job_id"`
	Mutating     bool     `json:"mutating"`
	RiskLevel    string   `json:"risk_level"`
	DefaultTTL   uint32   `json:"default_ttl_vds,omitempty"`
	TargetRegs   []string `json:"target_regs"`
	Summary      string   `json:"summary"`
	ExpectedGain string   `json:"expected_gain"`
}

var highPageCatalog = []HighPagePresetInfo{
	{
		Name:       HighPagePresetRO,
		Rank:       1,
		JobID:      HighPageJobIDRO,
		Mutating:   false,
		RiskLevel:  "RO",
		TargetRegs: []string{"0x4dc8..0x4dc9", "0x6300", "0x69ae..0x69af", "0x6b40", "0x79d2", "0x8b01..0x8dbf", "0x015d/0x0165/0x0741", "0x0a04..0x0a26", "0x010c..0x014e", "0x021e..0x0223", "0x0601..0x061f", "0x184a..0x184b", "0x3e0b..0x3e0c", "0x0c39/0x0314/0x0824/0x0883/0x0db8/0x18a3..0x18a4/0x19b2/0x1e10/0x3e19"},
		Summary:    "100% read-only sweep of high-page (>0x3fff) diag targets, live-drifting PHY/status regs, OB/H-ROI/DRAM/ramp controls, and op09 ISO 6400 trim state",
		ExpectedGain: "Identify live on-die temperature/status/OTP/PHY deskew registers beyond 0x3fff and diff cold-vs-warm or cross-mode state",
	},
	{
		Name:       HighPagePresetOBPedestal,
		Rank:       2,
		JobID:      HighPageJobIDOBPedestal,
		Mutating:   true,
		RiskLevel:  "LOW",
		DefaultTTL: HighPageDefaultTTLVDs,
		TargetRegs: []string{"0x012b..0x012c", "0x014d..0x014e"},
		Summary:    "RW-TTL sweep of OB clamp pedestal targets (128, 512 on 0x012b..0x012c and 512 on 0x014d..0x014e) with CHK_SLVSEC_ERR abort gate",
		ExpectedGain: "Confirm direct digital OB pedestal control for shadow headroom and black-level calibration",
	},
	{
		Name:       HighPagePresetOp09ISO6400,
		Rank:       3,
		JobID:      HighPageJobIDOp09ISO6400,
		Mutating:   true,
		RiskLevel:  "LOW",
		DefaultTTL: HighPageDefaultTTLVDs,
		TargetRegs: []string{"0x184b", "0x3e0b..0x3e0c"},
		Summary:    "VD-synced A/B switch between op09 Band 11..13 (ISO>=6400: 0x184b=0x00, 0x3e0b=0x40, 0x3e0c=0x01) and Band 0..10 (0x184b=0x22, 0x3e0b=0x41, 0x3e0c=0x21)",
		ExpectedGain: "Measure read-noise, dynamic-range, and banding impact of Nikon high-ISO ADC/CDS/clamp trim overrides",
	},
	{
		Name:       HighPagePresetDRAMDrain,
		Rank:       4,
		JobID:      HighPageJobIDDRAMDrain,
		Mutating:   true,
		RiskLevel:  "MED",
		DefaultTTL: HighPageDefaultTTLVDs,
		TargetRegs: []string{"0x061e..0x061f"},
		Summary:    "RW-TTL sweep of stacked DRAM drain pacing (784, 640, 512) with DGO_STATE capture and CHK_SLVSEC_ERR abort gate",
		ExpectedGain: "Test whether stacked-DRAM drain bandwidth can be accelerated for faster burst and readout",
	},
	{
		Name:       HighPagePresetHROICrop,
		Rank:       6,
		JobID:      HighPageJobIDHROICrop,
		Mutating:   true,
		RiskLevel:  "MED",
		DefaultTTL: HighPageDefaultTTLVDs,
		TargetRegs: []string{"0x010c..0x0124"},
		Summary:    "RW-TTL probe of on-sensor H-ROI 3-window crop enable (0x010c=0x07) with DX Slot 8 and narrow Slot 10 window coordinates",
		ExpectedGain: "Characterize custom on-sensor horizontal ROI windowing for high-FPS crop readout",
	},
	{
		Name:       HighPagePresetModeToggles,
		Rank:       7,
		JobID:      HighPageJobIDModeToggles,
		Mutating:   true,
		RiskLevel:  "LOW-MED",
		DefaultTTL: 6,
		TargetRegs: []string{"0x0c39", "0x18a3", "0x3e19", "0x1e10", "0x0314"},
		Summary:    "Single-register VD-synced characterization of vblank sleep (0x0c39), still/video analog toggles (0x18a3, 0x3e19, 0x1e10), and Open Gate flag (0x0314)",
		ExpectedGain: "Characterize per-mode power, noise, vblank standby, and Open Gate sensor register behavior",
	},
}

// HighPagePresetCatalog returns a copy of all curated ranked high-page probe presets.
func HighPagePresetCatalog() []HighPagePresetInfo {
	out := make([]HighPagePresetInfo, len(highPageCatalog))
	copy(out, highPageCatalog)
	return out
}

// LookupHighPagePreset resolves a preset name (case-insensitive) to its catalog entry.
func LookupHighPagePreset(name string) (HighPagePresetInfo, bool) {
	norm := strings.ToLower(strings.TrimSpace(name))
	for _, p := range highPageCatalog {
		if p.Name == norm {
			return p, true
		}
	}
	return HighPagePresetInfo{}, false
}

// LookupHighPagePresetByJobID identifies a preset from its deterministic NKNJ/NKNR job_id.
func LookupHighPagePresetByJobID(jobID uint32) (HighPagePresetInfo, bool) {
	for _, p := range highPageCatalog {
		if p.JobID == jobID {
			return p, true
		}
	}
	return HighPagePresetInfo{}, false
}

// ============================================================================
// Strict Safety & Blacklist Guards (Hard Blacklist + Never-Blind-Sweep)
// ============================================================================

// IsNeverBlindSweepIMX609Reg reports whether reg lies in the RE Task 2
// never-blind-sweep exclusion zones (SLVS-EC PHY/PLL, static analog timing LUT,
// auto-clearing commit strobes, or mid-stream stacked-DRAM bypass flip).
func IsNeverBlindSweepIMX609Reg(reg uint16) (bool, string) {
	switch {
	case reg >= 0x0A00 && reg <= 0x0AFF:
		return true, fmt.Sprintf("0x%04x in SLVS-EC PHY/PLL block [0x0A00..0x0AFF] (never blind-sweep)", reg)
	case reg >= 0x0B40 && reg <= 0x0BAA:
		return true, fmt.Sprintf("0x%04x in static power-on analog timing LUT [0x0B40..0x0BAA] (never blind-sweep)", reg)
	case reg == 0x0200:
		return true, "0x0200 auto-clearing register-group commit strobe op12 (never blind-sweep)"
	case reg == 0x0206:
		return true, "0x0206 auto-clearing register-group commit strobe op13/op29 (never blind-sweep)"
	case reg == 0x060B:
		return true, "0x060b live stacked-DRAM bypass mode (never flip mid-stream; mode change only)"
	}
	return false, ""
}

// ValidateHighPageProbeWrite enforces BOTH the hard IMX609 blacklist
// (0x0000..0x0003, 0x008e, 0x0090..0x0098, etc.) AND the never-blind-sweep
// write guards (0x0a00..0x0aff, 0x0b40..0x0baa, 0x0200, 0x0206, 0x060b).
func ValidateHighPageProbeWrite(reg uint16) error {
	if bad, why := IsDoNotTouchIMX609Reg(reg); bad {
		return fmt.Errorf("refusing hard-blacklisted IMX609 register 0x%04x: %s", reg, why)
	}
	if bad, why := IsNeverBlindSweepIMX609Reg(reg); bad {
		return fmt.Errorf("refusing never-blind-sweep IMX609 register 0x%04x: %s", reg, why)
	}
	return nil
}

// HighPageRegWrite represents one guarded SPI8 write inside a mutating probe trial.
type HighPageRegWrite struct {
	Reg  uint16 `json:"reg"`
	Val  uint8  `json:"val"`
	Mask uint8  `json:"mask,omitempty"`
}

// BuildGuardedHighPageWriteSteps validates every write against both hard-blacklist
// and never-blind-sweep guards and encodes VD-synced TTL-protected NKNJ spi8_write steps.
func BuildGuardedHighPageWriteSteps(writes []HighPageRegWrite, ttlVDs uint32) ([]JobStepSpec, error) {
	if len(writes) == 0 {
		return nil, fmt.Errorf("mutating high-page write list cannot be empty")
	}
	if len(writes) > 16 {
		return nil, fmt.Errorf("mutating high-page trial has %d concurrent writes (exceeds firmware 16-override cap)", len(writes))
	}
	if ttlVDs == 0 || ttlVDs > NKNProbeTApplyMaxTTL {
		return nil, fmt.Errorf("mutating high-page probe requires ttl_vds in 1..%d (got %d)", NKNProbeTApplyMaxTTL, ttlVDs)
	}
	steps := make([]JobStepSpec, 0, len(writes))
	for _, w := range writes {
		if err := ValidateHighPageProbeWrite(w.Reg); err != nil {
			return nil, err
		}
		mask := w.Mask
		if mask == 0 {
			mask = 0xFF
		}
		steps = append(steps, JobStepSpec{
			Op:     "spi8_write",
			VDSync: true,
			A0:     uint64(w.Reg),
			A1:     uint64(w.Val),
			A2:     uint64(mask) | (uint64(ttlVDs) << 8),
			Label:  fmt.Sprintf("wr_0x%04x_0x%02x", w.Reg, w.Val),
		})
	}
	return steps, nil
}

// ValidateHighPageProbeSpec verifies that every spi8_write step in spec passes
// both hard-blacklist and never-blind-sweep guards and carries a valid TTL.
func ValidateHighPageProbeSpec(spec JobSpec) error {
	for i, st := range spec.Steps {
		op, err := ParseJobOp(st.Op)
		if err != nil {
			return fmt.Errorf("step[%d]: %w", i, err)
		}
		if op == JobOpSpi8Write {
			if st.A0 > 0xFFFF {
				return fmt.Errorf("step[%d]: register 0x%x out of 16-bit range", i, st.A0)
			}
			if err := ValidateHighPageProbeWrite(uint16(st.A0)); err != nil {
				return fmt.Errorf("step[%d]: %w", i, err)
			}
			ttl := uint32(st.A2 >> 8)
			if ttl == 0 || ttl > NKNProbeTApplyMaxTTL {
				return fmt.Errorf("step[%d]: spi8_write to 0x%04x requires ttl_vds in 1..%d (got %d)",
					i, uint16(st.A0), NKNProbeTApplyMaxTTL, ttl)
			}
		}
	}
	return nil
}

// ============================================================================
// High-Page & Undocumented Register Metadata Catalog
// ============================================================================

type highPageRegMeta struct {
	Group string
	Name  string
	Desc  string
}

var highPageRegTable = map[uint16]highPageRegMeta{
	// High-page (>0x3fff) targets from Nikon's 688-reg diag table
	0x4DC8: {"highpage", "HP_4DC8_LO", "Nikon 688-reg diag high-page candidate 0x4dc8..0x4dc9 (lo)"},
	0x4DC9: {"highpage", "HP_4DC9_HI", "Nikon 688-reg diag high-page candidate 0x4dc8..0x4dc9 (hi)"},
	0x6300: {"highpage", "HP_6300", "Nikon 688-reg diag high-page candidate 0x6300"},
	0x69AE: {"highpage", "HP_69AE_LO", "Nikon 688-reg diag high-page candidate 0x69ae..0x69af (lo)"},
	0x69AF: {"highpage", "HP_69AF_HI", "Nikon 688-reg diag high-page candidate 0x69ae..0x69af (hi)"},
	0x6B40: {"highpage", "HP_6B40_RO_CAND", "Never written in SZ_Info: prime RO chip-status / on-die temp / OTP candidate"},
	0x79D2: {"highpage", "HP_79D2", "Nikon 688-reg diag high-page candidate 0x79d2"},
	0x8B01: {"highpage", "HP_8B01_LO", "Nikon 688-reg diag high-page candidate 0x8b01..0x8b02 (lo)"},
	0x8B02: {"highpage", "HP_8B02_HI", "Nikon 688-reg diag high-page candidate 0x8b01..0x8b02 (hi)"},
	0x8B0D: {"highpage", "HP_8B0D_LO", "Nikon 688-reg diag high-page candidate 0x8b0d..0x8b0e (lo)"},
	0x8B0E: {"highpage", "HP_8B0E_HI", "Nikon 688-reg diag high-page candidate 0x8b0d..0x8b0e (hi)"},
	0x8B19: {"highpage", "HP_8B19_LO", "Nikon 688-reg diag high-page candidate 0x8b19..0x8b1a (lo)"},
	0x8B1A: {"highpage", "HP_8B1A_HI", "Nikon 688-reg diag high-page candidate 0x8b19..0x8b1a (hi)"},
	0x8DBE: {"highpage", "HP_8DBE_LO", "Nikon 688-reg diag high-page candidate 0x8dbe..0x8dbf (lo)"},
	0x8DBF: {"highpage", "HP_8DBF_HI", "Nikon 688-reg diag high-page candidate 0x8dbe..0x8dbf (hi)"},

	// Live-drifting status regs
	0x015D: {"status", "LIVE_STATUS_015D", "Live-drifting status / Link 0 PHY state (live=4 vs SZ=3)"},
	0x0165: {"status", "LIVE_STATUS_0165", "Live-drifting status / Link 1 PHY state (live=2 vs SZ=3)"},
	0x0741: {"status", "LIVE_STATUS_0741", "Live-drifting RO status register (live=0x21 vs SZ=0)"},

	// OB pedestal & H-ROI crop windows (0x010c..0x014e)
	0x010C: {"hroi", "HROI_EN_MASK", "On-sensor H-ROI 3-window enable mask (0x00=FX off, 0x07=DX/crop on)"},
	0x012B: {"ob", "OB_PEDESTAL_LO", "OB clamp pedestal target[7:0] (252=12b, 1008=14b)"},
	0x012C: {"ob", "OB_PEDESTAL_HI", "OB clamp pedestal target[15:8] (0x00fc=252, 0x03f0=1008)"},
	0x012D: {"ob", "OB_SEC_LO", "Secondary OB pedestal[7:0] (252=binned, 255=full-res)"},
	0x012E: {"ob", "OB_SEC_HI", "Secondary OB pedestal[15:8]"},
	0x014D: {"ob", "OB_CEIL_LO", "Digital black-clamp / secondary OB ceiling[7:0] (1008=dual, 1023=single)"},
	0x014E: {"ob", "OB_CEIL_HI", "Digital black-clamp / secondary OB ceiling[15:8]"},

	// Active-latched vertical window shadows (0x021e..0x0223)
	0x021E: {"shadow", "SHADOW_W0_LO", "RO latched shadow of 0x02d2[7:0]"},
	0x021F: {"shadow", "SHADOW_W0_HI", "RO latched shadow of 0x02d3[15:8]"},
	0x0220: {"shadow", "SHADOW_W1_LO", "RO latched shadow of 0x02d4[7:0]"},
	0x0221: {"shadow", "SHADOW_W1_HI", "RO latched shadow of 0x02d5[15:8]"},
	0x0222: {"shadow", "SHADOW_W2_LO", "RO latched shadow of 0x02d6[7:0]"},
	0x0223: {"shadow", "SHADOW_W2_HI", "RO latched shadow of 0x02d7[15:8]"},

	// Ramp Q0/Q1 & Stacked DRAM controls (0x0601..0x061f)
	0x0601: {"ramp", "RAMP_Q0_LO", "Primary ADC ramp / half-line period Q0[7:0] (HMAX/2)"},
	0x0602: {"ramp", "RAMP_Q0_HI", "Primary ADC ramp / half-line period Q0[15:8]"},
	0x0603: {"ramp", "RAMP_Q1_LO", "Secondary ADC ramp / half-line period Q1[7:0] (HMAX/2)"},
	0x0604: {"ramp", "RAMP_Q1_HI", "Secondary ADC ramp / half-line period Q1[15:8]"},
	0x060B: {"dram", "DRAM_BUF_MODE", "Stacked DRAM buffer mode (0x00=burst, 0x01=dual, 0x11=video bypass)"},
	0x061E: {"dram", "DRAM_DRAIN_LO", "Stacked DRAM drain pacing[7:0] (961=M0, 1576=M1..3, 784=M4, 1=video)"},
	0x061F: {"dram", "DRAM_DRAIN_HI", "Stacked DRAM drain pacing[15:8]"},

	// op09 per-VD ISO 6400 band trim controls
	0x068B: {"op09", "OP09_TRIM_068B", "op09 per-VD ADC/CDS trim control (0x01)"},
	0x1501: {"op09", "OP09_TRIM_1501", "op09 per-VD ADC/CDS trim control (0x01)"},
	0x1581: {"op09", "OP09_TRIM_1581", "op09 per-VD ADC/CDS trim control (0x01)"},
	0x184A: {"op09", "OP09_ISO_184A", "op09 per-VD ISO band trim byte 0 (0x00)"},
	0x184B: {"op09", "OP09_ISO_184B", "op09 per-VD ISO band trim (0x22=Band0..10 <=3200, 0x00=Band11..13 >=6400)"},
	0x19B2: {"op09", "OP09_ISO_19B2", "op09 per-VD ISO band trim companion (0x00)"},
	0x3E0B: {"op09", "OP09_ISO_3E0B", "op09 high-ISO ADC/CDS trim 0 (0x41=Band0..10, 0x40=Band11..13 >=6400)"},
	0x3E0C: {"op09", "OP09_ISO_3E0C", "op09 high-ISO ADC/CDS trim 1 (0x21=Band0..10, 0x01=Band11..13 >=6400)"},
	0x3EC0: {"op09", "OP09_COMMIT_3EC0", "op09 ramp/stream parameter commit (0x01)"},

	// Mode-specific untouched toggles
	0x0C39: {"mode", "VBLANK_SLEEP_0C39", "op41/42 vblank sensor sleep (0x06=sleep enter, 0x00=wake)"},
	0x0314: {"mode", "OG_SLOT_FLAG_0314", "Open Gate Slots 3/4 mode flag (0x01=OG, 0x00=other)"},
	0x0824: {"mode", "BITRATE_DIV_LO", "Bit-rate/divider scaling[7:0] (0x1006 / 0x1809 / 0x3012)"},
	0x0825: {"mode", "BITRATE_DIV_HI", "Bit-rate/divider scaling[15:8]"},
	0x0883: {"mode", "DUAL_CTL_0883_LO", "Dual-Stream-only control[7:0] (0x0130 in M0)"},
	0x0884: {"mode", "DUAL_CTL_0883_HI", "Dual-Stream-only control[15:8]"},
	0x0DB8: {"mode", "DUAL_CTL_0DB8", "Dual-Stream-only control (0x04 in M0)"},
	0x18A3: {"mode", "STILL_VID_18A3", "Still vs video analog toggle 0 (0x0f=still, 0x00=video)"},
	0x18A4: {"mode", "STILL_VID_18A4", "Still vs video analog toggle 1 (0x0f=still, 0x00=video)"},
	0x1E10: {"mode", "MODE_TAIL_1E10", "Still vs video mode tail (0x00=still, 0x20=video)"},
	0x3E19: {"mode", "STILL_VID_3E19", "Still vs video mode toggle (0x00=still, 0x11=video)"},
}

// DescribeHighPageIMX609Reg returns group, symbolic name, and decoded detail for
// high-page and undocumented IMX609 registers, falling back to DescribeIMX609Reg.
func DescribeHighPageIMX609Reg(reg uint16, val uint8) (group, name, detail string) {
	if m, ok := highPageRegTable[reg]; ok {
		return m.Group, m.Name, m.Desc
	}
	switch {
	case reg >= 0x0A04 && reg <= 0x0A26:
		return "phy_deskew", fmt.Sprintf("PHY_DESKEW_%04X", reg), "Live SLVS-EC PHY auto-cal / lane deskew readback"
	case reg >= 0x010D && reg <= 0x0124:
		return "hroi", fmt.Sprintf("HROI_COORD_%04X", reg), "On-sensor H-ROI crop window coordinate byte"
	case reg >= 0x0132 && reg <= 0x013E:
		return "hroi", fmt.Sprintf("HROI_TAIL_%04X", reg), "On-sensor H-ROI crop window tail coordinate byte"
	case reg >= 0x010C && reg <= 0x014E:
		return "ob_roi", fmt.Sprintf("OB_ROI_%04X", reg), "OB / H-ROI control block [0x010c..0x014e]"
	case reg >= 0x0601 && reg <= 0x061F:
		return "dram_ramp", fmt.Sprintf("DRAM_RAMP_%04X", reg), "ADC ramp / stacked DRAM control block [0x0601..0x061f]"
	case reg > 0x3FFF:
		return "highpage", fmt.Sprintf("HP_%04X", reg), "High-page (>0x3fff) IMX609 register"
	}
	n, d := DescribeIMX609Reg(reg, val)
	return "imx609", n, d
}

// ============================================================================
// Structured Report & Diff Types
// ============================================================================

// HighPageRegEntry records one decoded IMX609 register byte from a probe run.
type HighPageRegEntry struct {
	Reg      uint16 `json:"reg"`
	RegHex   string `json:"reg_hex"`
	Group    string `json:"group"`
	Name     string `json:"name"`
	Val      uint8  `json:"val"`
	ValHex   string `json:"val_hex"`
	HighPage bool   `json:"high_page,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// HighPageRegValue summarizes one high-page (>0x3fff) target or 16-bit pair.
type HighPageRegValue struct {
	RegHex      string `json:"reg_hex"`
	Len         int    `json:"len"`
	Name        string `json:"name"`
	BytesHex    string `json:"bytes_hex"`
	ValueLE     uint16 `json:"value_le"`
	PrimeROTemp bool   `json:"prime_ro_candidate,omitempty"`
	Note        string `json:"note,omitempty"`
}

// HighPageOBSummary decodes OB pedestal & black-clamp ceiling registers.
type HighPageOBSummary struct {
	TargetRaw       uint16 `json:"target_raw"`
	TargetScaleHint string `json:"target_scale_hint"`
	SecondaryRaw    uint16 `json:"secondary_raw"`
	CeilingRaw      uint16 `json:"ceiling_raw"`
}

// HighPageHROISummary decodes on-sensor horizontal ROI crop window registers.
type HighPageHROISummary struct {
	EnableMask uint8    `json:"enable_mask"`
	EnableHex  string   `json:"enable_hex"`
	Enabled    bool     `json:"enabled"`
	Coords     []uint16 `json:"coords,omitempty"`
	TailCoords []uint16 `json:"tail_coords,omitempty"`
	TailByte   uint8    `json:"tail_byte,omitempty"`
}

// HighPageDRAMSummary decodes stacked DRAM buffer mode and drain pacing.
type HighPageDRAMSummary struct {
	ModeByte    uint8  `json:"mode_byte"`
	ModeHex     string `json:"mode_hex"`
	ModeDesc    string `json:"mode_desc"`
	DrainPacing uint16 `json:"drain_pacing"`
}

// HighPageRampSummary decodes Q0/Q1 ADC ramp half-line periods.
type HighPageRampSummary struct {
	Q0Period  uint16 `json:"q0_period"`
	Q1Period  uint16 `json:"q1_period"`
	Symmetric bool   `json:"symmetric"`
}

// HighPageOp09Summary decodes Nikon's op09 per-VD high-ISO ADC/CDS trim state.
type HighPageOp09Summary struct {
	Reg184A   uint8  `json:"reg_184a"`
	Reg184B   uint8  `json:"reg_184b"`
	Reg19B2   uint8  `json:"reg_19b2"`
	Reg068B   uint8  `json:"reg_068b"`
	Reg1501   uint8  `json:"reg_1501"`
	Reg1581   uint8  `json:"reg_1581"`
	Reg3E0B   uint8  `json:"reg_3e0b"`
	Reg3E0C   uint8  `json:"reg_3e0c"`
	Reg3EC0   uint8  `json:"reg_3ec0"`
	BandClass string `json:"band_class"`
}

// HighPageShadowSummary decodes active-latched vertical window shadows (0x021e..0x0223).
type HighPageShadowSummary struct {
	Words [3]uint16 `json:"words"`
}

// HighPageModeToggleSummary decodes mode-gated sensor toggles.
type HighPageModeToggleSummary struct {
	VBlankSleep0C39  uint8  `json:"vblank_sleep_0c39"`
	OpenGateFlag0314 uint8  `json:"open_gate_flag_0314"`
	BitrateDiv0824   uint16 `json:"bitrate_div_0824"`
	DualStream0883   uint16 `json:"dual_stream_0883"`
	DualStream0DB8   uint8  `json:"dual_stream_0db8"`
	StillVideo18A3   uint16 `json:"still_video_18a3"`
	ModeTail1E10     uint8  `json:"mode_tail_1e10"`
	StillVideo3E19   uint8  `json:"still_video_3e19"`
}

// HighPageStatusSummary decodes live-drifting status & SLVS-EC PHY deskew bytes.
type HighPageStatusSummary struct {
	Reg015D      uint8   `json:"reg_015d"`
	Reg0165      uint8   `json:"reg_0165"`
	Reg0741      uint8   `json:"reg_0741"`
	PHYDeskewLen int     `json:"phy_deskew_len"`
	PHYDeskewHex string  `json:"phy_deskew_hex,omitempty"`
}

// HighPageSummary holds structured decoded fields across all monitored register groups.
type HighPageSummary struct {
	OBPedestal    *HighPageOBSummary         `json:"ob_pedestal,omitempty"`
	HROI          *HighPageHROISummary       `json:"hroi,omitempty"`
	DRAM          *HighPageDRAMSummary       `json:"dram,omitempty"`
	Ramp          *HighPageRampSummary       `json:"ramp,omitempty"`
	Op09          *HighPageOp09Summary       `json:"op09,omitempty"`
	LatchedShadow *HighPageShadowSummary     `json:"latched_shadow,omitempty"`
	ModeToggles   *HighPageModeToggleSummary `json:"mode_toggles,omitempty"`
	LiveStatus    *HighPageStatusSummary     `json:"live_status,omitempty"`
	HighPageRegs  []HighPageRegValue         `json:"high_page_regs,omitempty"`
}

// HighPageWriteLog records one SPI8 write executed inside a mutating probe trial.
type HighPageWriteLog struct {
	Reg        uint16 `json:"reg"`
	RegHex     string `json:"reg_hex"`
	Name       string `json:"name"`
	TargetVal  uint8  `json:"target_val"`
	TargetHex  string `json:"target_hex"`
	PrevVal    uint8  `json:"prev_val"`
	PrevHex    string `json:"prev_hex"`
	AppliedVal uint8  `json:"applied_val"`
	AppliedHex string `json:"applied_hex"`
	SlotIdx    uint8  `json:"slot_idx"`
	RC         int32  `json:"rc"`
	RCName     string `json:"rc_name"`
}

// HighPageTrialResult holds decoded results for one trial in a mutating preset.
type HighPageTrialResult struct {
	Index        int                `json:"index"`
	Name         string             `json:"name"`
	Writes       []HighPageWriteLog `json:"writes,omitempty"`
	Readback     []HighPageRegEntry `json:"readback,omitempty"`
	DGOState     *DGOStateReport    `json:"dgo_state,omitempty"`
	SLVSECMask   uint32             `json:"slvsec_mask"`
	AbortedOnErr bool               `json:"aborted_on_err,omitempty"`
	Restored     uint32             `json:"restored"`
	Clean        bool               `json:"clean"`
	Error        string             `json:"error,omitempty"`
}

// HighPageRegDiff records one register whose value drifted between two captures.
type HighPageRegDiff struct {
	Reg         uint16 `json:"reg"`
	RegHex      string `json:"reg_hex"`
	Group       string `json:"group"`
	Name        string `json:"name"`
	HighPage    bool   `json:"high_page,omitempty"`
	OldVal      uint8  `json:"old_val"`
	OldHex      string `json:"old_hex"`
	NewVal      uint8  `json:"new_val"`
	NewHex      string `json:"new_hex"`
	Delta       int    `json:"delta"`
	ChangedMask uint8  `json:"changed_mask"`
	ChangedBits string `json:"changed_bits"`
	Detail      string `json:"detail,omitempty"`
}

// HighPageDiffReport summarizes all drifted registers between baseline and current reports.
type HighPageDiffReport struct {
	BaselinePreset   string            `json:"baseline_preset,omitempty"`
	BaselineCaptured string            `json:"baseline_captured_at,omitempty"`
	CurrentPreset    string            `json:"current_preset,omitempty"`
	CurrentCaptured  string            `json:"current_captured_at,omitempty"`
	ComparedCount    int               `json:"compared_count"`
	ChangedCount     int               `json:"changed_count"`
	HighPageChanged  int               `json:"high_page_changed"`
	UnchangedCount   int               `json:"unchanged_count"`
	Changes          []HighPageRegDiff `json:"changes"`
}

// HighPageProbeReport is the complete decoded output of `z8 cmos highpage-probe`.
type HighPageProbeReport struct {
	CapturedAt   string                `json:"captured_at"`
	Source       string                `json:"source,omitempty"`
	Preset       string                `json:"preset"`
	Rank         int                   `json:"rank"`
	Mutating     bool                  `json:"mutating"`
	TTLVDs       uint32                `json:"ttl_vds,omitempty"`
	JobHeader    NKNRHeader            `json:"job_header"`
	CRCValid     bool                  `json:"crc_valid"`
	InitialDGO   *DGOStateReport       `json:"initial_dgo,omitempty"`
	Registers    []HighPageRegEntry    `json:"registers"`
	Summary      *HighPageSummary      `json:"summary,omitempty"`
	Trials       []HighPageTrialResult `json:"trials,omitempty"`
	SLVSECErrors uint32                `json:"slvsec_errors"`
	Restored     uint32                `json:"restored"`
	Diff         *HighPageDiffReport   `json:"diff,omitempty"`
	RawNKNR      []byte                `json:"-"`
}

// ============================================================================
// Internal Plan Builder (shared by NKNJ Encoder and NKNR Decoder)
// ============================================================================

type highPageReadSpan struct {
	stepIdx  uint16
	startReg uint16
	length   uint32
	group    string
	label    string
	baseline bool
}

type highPageTrialPlan struct {
	name           string
	writes         []HighPageRegWrite
	writeStepIdxs  []uint16
	readbackSpans  []highPageReadSpan
	dgoStepIdx     uint16
	chkStepIdx     uint16
	restoreStepIdx uint16
}

type highPagePresetPlan struct {
	info        HighPagePresetInfo
	ttlVDs      uint32
	spec        JobSpec
	initDGOIdx  uint16
	readSpans   []highPageReadSpan
	trials      []highPageTrialPlan
}

type roSpanDef struct {
	start uint16
	len   uint32
	group string
	label string
}

var roHighPageSpans = []roSpanDef{
	// High-page (>0x3fff) targets from Nikon's 688-reg diag table
	{0x4DC8, 2, "highpage", "hp_4dc8_4dc9"},
	{0x6300, 1, "highpage", "hp_6300"},
	{0x69AE, 2, "highpage", "hp_69ae_69af"},
	{0x6B40, 1, "highpage", "hp_6b40_prime_ro"},
	{0x79D2, 1, "highpage", "hp_79d2"},
	{0x8B01, 2, "highpage", "hp_8b01_8b02"},
	{0x8B0D, 2, "highpage", "hp_8b0d_8b0e"},
	{0x8B19, 2, "highpage", "hp_8b19_8b1a"},
	{0x8DBE, 2, "highpage", "hp_8dbe_8dbf"},

	// Live-drifting status & SLVS-EC PHY deskew regs
	{0x015D, 1, "status", "status_015d"},
	{0x0165, 1, "status", "status_0165"},
	{0x0741, 1, "status", "status_0741"},
	{0x0A04, 35, "phy_deskew", "phy_deskew_0a04_0a26"},

	// OB / H-ROI / Latched Shadow / DRAM / Ramp / op09 / Mode controls
	{0x010C, 67, "ob_roi", "ob_hroi_010c_014e"},
	{0x021E, 6, "shadow", "shadow_021e_0223"},
	{0x0601, 31, "dram_ramp", "dram_ramp_0601_061f"},
	{0x068B, 1, "op09", "op09_068b"},
	{0x0C39, 1, "mode", "mode_0c39_vblank_sleep"},
	{0x0314, 1, "mode", "mode_0314_opengate"},
	{0x0824, 2, "mode", "mode_0824_bitrate_div"},
	{0x0883, 2, "mode", "mode_0883_dualstream"},
	{0x0DB8, 1, "mode", "mode_0db8_dualstream"},
	{0x1501, 1, "op09", "op09_1501"},
	{0x1581, 1, "op09", "op09_1581"},
	{0x184A, 2, "op09", "op09_184a_184b"},
	{0x18A3, 2, "mode", "mode_18a3_18a4"},
	{0x19B2, 1, "op09", "op09_19b2"},
	{0x1E10, 1, "mode", "mode_1e10"},
	{0x3E0B, 2, "op09", "op09_3e0b_3e0c"},
	{0x3E19, 1, "mode", "mode_3e19"},
	{0x3EC0, 1, "op09", "op09_3ec0"},
}

func u16LEWrites(startReg uint16, vals ...uint16) []HighPageRegWrite {
	out := make([]HighPageRegWrite, 0, len(vals)*2)
	for i, v := range vals {
		base := startReg + uint16(i*2)
		out = append(out,
			HighPageRegWrite{Reg: base, Val: uint8(v & 0xFF), Mask: 0xFF},
			HighPageRegWrite{Reg: base + 1, Val: uint8((v >> 8) & 0xFF), Mask: 0xFF},
		)
	}
	return out
}

func buildHighPagePresetPlan(preset string, ttlVDs uint32) (*highPagePresetPlan, error) {
	info, ok := LookupHighPagePreset(preset)
	if !ok {
		return nil, fmt.Errorf("unknown high-page probe preset %q (want ro-highpage|ob-pedestal|op09-iso6400|dram-drain|hroi-crop|mode-toggles)", preset)
	}

	effTTL := ttlVDs
	if info.Mutating {
		if effTTL == 0 {
			effTTL = info.DefaultTTL
			if effTTL == 0 {
				effTTL = HighPageDefaultTTLVDs
			}
		}
		if effTTL > NKNProbeTApplyMaxTTL {
			return nil, fmt.Errorf("--ttl-vds %d exceeds firmware hard maximum %d", effTTL, NKNProbeTApplyMaxTTL)
		}
	} else {
		effTTL = 0
	}

	plan := &highPagePresetPlan{
		info:       info,
		ttlVDs:     effTTL,
		initDGOIdx: 1,
		spec: JobSpec{
			JobID:     info.JobID,
			TimeoutMs: 25000,
			Steps: []JobStepSpec{
				{Op: "chk_slvsec_err", Label: "slvsec_baseline"},
				{Op: "dgo_state", ContinueOnFail: true, Label: "initial_dgo_state"},
			},
		},
	}

	addRead := func(start uint16, length uint32, group, label string, baseline bool) highPageReadSpan {
		idx := uint16(len(plan.spec.Steps))
		plan.spec.Steps = append(plan.spec.Steps, JobStepSpec{
			Op:             "spi8_dump",
			ContinueOnFail: true,
			A0:             uint64(start),
			A1:             uint64(length),
			Label:          label,
		})
		sp := highPageReadSpan{
			stepIdx:  idx,
			startReg: start,
			length:   length,
			group:    group,
			label:    label,
			baseline: baseline,
		}
		if baseline {
			plan.readSpans = append(plan.readSpans, sp)
		}
		return sp
	}

	addTrial := func(name string, writes []HighPageRegWrite, readbacks []roSpanDef, trailingWait bool) error {
		wSteps, err := BuildGuardedHighPageWriteSteps(writes, effTTL)
		if err != nil {
			return fmt.Errorf("preset %s trial %q: %w", info.Name, name, err)
		}
		tp := highPageTrialPlan{
			name:          name,
			writes:        append([]HighPageRegWrite(nil), writes...),
			writeStepIdxs: make([]uint16, 0, len(wSteps)),
		}
		for _, ws := range wSteps {
			tp.writeStepIdxs = append(tp.writeStepIdxs, uint16(len(plan.spec.Steps)))
			plan.spec.Steps = append(plan.spec.Steps, ws)
		}
		plan.spec.Steps = append(plan.spec.Steps, JobStepSpec{
			Op:    "wait_vd",
			A0:    2,
			Label: name + "_wait_2vd",
		})
		for _, rb := range readbacks {
			tp.readbackSpans = append(tp.readbackSpans, addRead(rb.start, rb.len, rb.group, name+"_"+rb.label, false))
		}
		tp.dgoStepIdx = uint16(len(plan.spec.Steps))
		plan.spec.Steps = append(plan.spec.Steps, JobStepSpec{
			Op:             "dgo_state",
			ContinueOnFail: true,
			Label:          name + "_dgo_state",
		})
		tp.chkStepIdx = uint16(len(plan.spec.Steps))
		plan.spec.Steps = append(plan.spec.Steps, JobStepSpec{
			Op:         "chk_slvsec_err",
			AbortOnErr: true,
			Label:      name + "_chk_slvsec",
		})
		tp.restoreStepIdx = uint16(len(plan.spec.Steps))
		plan.spec.Steps = append(plan.spec.Steps, JobStepSpec{
			Op:    "spi8_restore",
			A0:    uint64(NKNProbeRestoreAll),
			Label: name + "_restore",
		})
		if trailingWait {
			plan.spec.Steps = append(plan.spec.Steps, JobStepSpec{
				Op:    "wait_vd",
				A0:    1,
				Label: name + "_settle_1vd",
			})
		}
		plan.trials = append(plan.trials, tp)
		return nil
	}

	switch info.Name {
	case HighPagePresetRO:
		plan.spec.TimeoutMs = 15000
		for _, sp := range roHighPageSpans {
			addRead(sp.start, sp.len, sp.group, sp.label, true)
		}
		plan.spec.Steps = append(plan.spec.Steps, JobStepSpec{
			Op:         "chk_slvsec_err",
			AbortOnErr: true,
			Label:      "slvsec_verify",
		})

	case HighPagePresetOBPedestal:
		addRead(0x012B, 4, "ob", "base_ob_012b_012e", true)
		addRead(0x014D, 2, "ob", "base_ob_014d_014e", true)
		if err := addTrial("ob_pedestal_128", u16LEWrites(0x012B, 128), []roSpanDef{{0x012B, 4, "ob", "rb_ob"}}, true); err != nil {
			return nil, err
		}
		if err := addTrial("ob_pedestal_512", u16LEWrites(0x012B, 512), []roSpanDef{{0x012B, 4, "ob", "rb_ob"}}, true); err != nil {
			return nil, err
		}
		if err := addTrial("ob_ceiling_512", u16LEWrites(0x014D, 512), []roSpanDef{{0x014D, 2, "ob", "rb_ceil"}}, false); err != nil {
			return nil, err
		}

	case HighPagePresetOp09ISO6400:
		addRead(0x068B, 1, "op09", "base_068b", true)
		addRead(0x1501, 1, "op09", "base_1501", true)
		addRead(0x1581, 1, "op09", "base_1581", true)
		addRead(0x184A, 2, "op09", "base_184a_184b", true)
		addRead(0x19B2, 1, "op09", "base_19b2", true)
		addRead(0x3E0B, 2, "op09", "base_3e0b_3e0c", true)
		addRead(0x3EC0, 1, "op09", "base_3ec0", true)
		op09RB := []roSpanDef{
			{0x184A, 2, "op09", "rb_184a_184b"},
			{0x3E0B, 2, "op09", "rb_3e0b_3e0c"},
		}
		if err := addTrial("op09_band11_iso6400", []HighPageRegWrite{
			{Reg: 0x184B, Val: 0x00, Mask: 0xFF},
			{Reg: 0x3E0B, Val: 0x40, Mask: 0xFF},
			{Reg: 0x3E0C, Val: 0x01, Mask: 0xFF},
		}, op09RB, true); err != nil {
			return nil, err
		}
		if err := addTrial("op09_band0_low_iso", []HighPageRegWrite{
			{Reg: 0x184B, Val: 0x22, Mask: 0xFF},
			{Reg: 0x3E0B, Val: 0x41, Mask: 0xFF},
			{Reg: 0x3E0C, Val: 0x21, Mask: 0xFF},
		}, op09RB, false); err != nil {
			return nil, err
		}

	case HighPagePresetDRAMDrain:
		addRead(0x060B, 1, "dram", "base_dram_mode_060b", true)
		addRead(0x061E, 2, "dram", "base_dram_drain_061e", true)
		targets := []struct {
			name string
			val  uint16
		}{
			{"drain_784", 784},
			{"drain_640", 640},
			{"drain_512", 512},
		}
		for i, t := range targets {
			if err := addTrial(t.name, u16LEWrites(0x061E, t.val), []roSpanDef{{0x061E, 2, "dram", "rb_drain"}}, i < len(targets)-1); err != nil {
				return nil, err
			}
		}

	case HighPagePresetHROICrop:
		addRead(0x010C, 25, "hroi", "base_hroi_010c_0124", true)
		addRead(0x0132, 13, "hroi", "base_hroi_tail_0132_013e", true)
		// Keep each trial <= 13 concurrent writes (under firmware's 16-override cap).
		slot8Writes := append([]HighPageRegWrite{{Reg: 0x010C, Val: 0x07, Mask: 0xFF}},
			u16LEWrites(0x010D, 96, 756, 4332, 132, 3708, 4368)...)
		slot10Writes := append([]HighPageRegWrite{{Reg: 0x010C, Val: 0x07, Mask: 0xFF}},
			u16LEWrites(0x010D, 96, 1140, 3948, 132, 3324, 4368)...)
		hroiRB := []roSpanDef{{0x010C, 25, "hroi", "rb_hroi"}}
		if err := addTrial("hroi_slot8_dx_5k4", slot8Writes, hroiRB, true); err != nil {
			return nil, err
		}
		if err := addTrial("hroi_slot10_narrow", slot10Writes, hroiRB, false); err != nil {
			return nil, err
		}

	case HighPagePresetModeToggles:
		addRead(0x0C39, 1, "mode", "base_0c39", true)
		addRead(0x18A3, 2, "mode", "base_18a3_18a4", true)
		addRead(0x3E19, 1, "mode", "base_3e19", true)
		addRead(0x1E10, 1, "mode", "base_1e10", true)
		addRead(0x0314, 1, "mode", "base_0314", true)
		toggles := []struct {
			name string
			reg  uint16
			val  uint8
		}{
			{"toggle_0c39_vblank_sleep", 0x0C39, 0x06},
			{"toggle_18a3_video_analog", 0x18A3, 0x00},
			{"toggle_3e19_video_mode", 0x3E19, 0x11},
			{"toggle_1e10_mode_tail", 0x1E10, 0x20},
			{"toggle_0314_opengate_flag", 0x0314, 0x01},
		}
		for i, tg := range toggles {
			if err := addTrial(tg.name, []HighPageRegWrite{{Reg: tg.reg, Val: tg.val, Mask: 0xFF}},
				[]roSpanDef{{tg.reg, 1, "mode", "rb"}}, i < len(toggles)-1); err != nil {
				return nil, err
			}
		}
	}

	if err := ValidateHighPageProbeSpec(plan.spec); err != nil {
		return nil, err
	}
	return plan, nil
}

// BuildHighPageProbeJobSpec constructs a validated NKNJ v1 JobSpec for one of the
// 6 ranked IMX609 high-page/undocumented probe presets.
func BuildHighPageProbeJobSpec(preset string, ttlVDs uint32) (JobSpec, error) {
	plan, err := buildHighPagePresetPlan(preset, ttlVDs)
	if err != nil {
		return JobSpec{}, err
	}
	return plan.spec, nil
}

// ============================================================================
// Structured Summary Decoder, NKNR Result Decoder & Drift Differ
// ============================================================================

func mapU16LE(regs map[uint16]uint8, lo uint16) (uint16, bool) {
	b0, ok0 := regs[lo]
	b1, ok1 := regs[lo+1]
	if !ok0 || !ok1 {
		return 0, false
	}
	return uint16(b0) | (uint16(b1) << 8), true
}

func decodeDRAMModeDesc(v uint8) string {
	switch v {
	case 0x00:
		return "DRAM_BURST (M1..4/M20)"
	case 0x01:
		return "DUAL_STREAM (M0)"
	case 0x11:
		return "DIRECT_STREAM_BYPASS (Video)"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", v)
	}
}

// DecodeHighPageSummary decodes structured OB/H-ROI/DRAM/ramp/op09/high-page fields
// from an address->byte register map.
func DecodeHighPageSummary(regs map[uint16]uint8) *HighPageSummary {
	if len(regs) == 0 {
		return nil
	}
	sum := &HighPageSummary{}

	// 1. OB Pedestal
	obTgt, hasOBTgt := mapU16LE(regs, 0x012B)
	obSec, hasOBSec := mapU16LE(regs, 0x012D)
	obCeil, hasOBCeil := mapU16LE(regs, 0x014D)
	if hasOBTgt || hasOBSec || hasOBCeil {
		hint := "custom"
		switch obTgt {
		case 252:
			hint = "12-bit (252)"
		case 1008:
			hint = "14-bit (1008)"
		}
		sum.OBPedestal = &HighPageOBSummary{
			TargetRaw:       obTgt,
			TargetScaleHint: hint,
			SecondaryRaw:    obSec,
			CeilingRaw:      obCeil,
		}
	}

	// 2. H-ROI Crop Windows
	if en, ok := regs[0x010C]; ok {
		hroi := &HighPageHROISummary{
			EnableMask: en,
			EnableHex:  fmt.Sprintf("0x%02x", en),
			Enabled:    en != 0,
		}
		for addr := uint16(0x010D); addr+1 <= 0x0124; addr += 2 {
			if w, ok := mapU16LE(regs, addr); ok {
				hroi.Coords = append(hroi.Coords, w)
			}
		}
		for addr := uint16(0x0132); addr+1 <= 0x013D; addr += 2 {
			if w, ok := mapU16LE(regs, addr); ok {
				hroi.TailCoords = append(hroi.TailCoords, w)
			}
		}
		if tb, ok := regs[0x013E]; ok {
			hroi.TailByte = tb
		}
		sum.HROI = hroi
	}

	// 3. Stacked DRAM mode & drain pacing
	dramMode, hasDM := regs[0x060B]
	drain, hasDrain := mapU16LE(regs, 0x061E)
	if hasDM || hasDrain {
		sum.DRAM = &HighPageDRAMSummary{
			ModeByte:    dramMode,
			ModeHex:     fmt.Sprintf("0x%02x", dramMode),
			ModeDesc:    decodeDRAMModeDesc(dramMode),
			DrainPacing: drain,
		}
	}

	// 4. Ramp Q0/Q1
	q0, hasQ0 := mapU16LE(regs, 0x0601)
	q1, hasQ1 := mapU16LE(regs, 0x0603)
	if hasQ0 || hasQ1 {
		sum.Ramp = &HighPageRampSummary{
			Q0Period:  q0,
			Q1Period:  q1,
			Symmetric: hasQ0 && hasQ1 && q0 == q1,
		}
	}

	// 5. op09 ISO 6400 band trim state
	_, has184B := regs[0x184B]
	_, has3E0B := regs[0x3E0B]
	_, has3E0C := regs[0x3E0C]
	if has184B || has3E0B || has3E0C {
		r184b := regs[0x184B]
		r3e0b := regs[0x3E0B]
		r3e0c := regs[0x3E0C]
		band := "CUSTOM_OR_MIXED"
		switch {
		case r184b == 0x22 && r3e0b == 0x41 && r3e0c == 0x21:
			band = "BAND_0_10_LOW_ISO"
		case r184b == 0x00 && r3e0b == 0x40 && r3e0c == 0x01:
			band = "BAND_11_13_ISO6400+"
		}
		sum.Op09 = &HighPageOp09Summary{
			Reg184A:   regs[0x184A],
			Reg184B:   r184b,
			Reg19B2:   regs[0x19B2],
			Reg068B:   regs[0x068B],
			Reg1501:   regs[0x1501],
			Reg1581:   regs[0x1581],
			Reg3E0B:   r3e0b,
			Reg3E0C:   r3e0c,
			Reg3EC0:   regs[0x3EC0],
			BandClass: band,
		}
	}

	// 6. Active-latched shadow 0x021e..0x0223
	w0, ok0 := mapU16LE(regs, 0x021E)
	w1, ok1 := mapU16LE(regs, 0x0220)
	w2, ok2 := mapU16LE(regs, 0x0222)
	if ok0 && ok1 && ok2 {
		sum.LatchedShadow = &HighPageShadowSummary{Words: [3]uint16{w0, w1, w2}}
	}

	// 7. Mode toggles
	_, has0C39 := regs[0x0C39]
	_, has0314 := regs[0x0314]
	_, has18A3 := regs[0x18A3]
	_, has1E10 := regs[0x1E10]
	_, has3E19 := regs[0x3E19]
	if has0C39 || has0314 || has18A3 || has1E10 || has3E19 {
		b0824, _ := mapU16LE(regs, 0x0824)
		b0883, _ := mapU16LE(regs, 0x0883)
		b18a3, _ := mapU16LE(regs, 0x18A3)
		sum.ModeToggles = &HighPageModeToggleSummary{
			VBlankSleep0C39:  regs[0x0C39],
			OpenGateFlag0314: regs[0x0314],
			BitrateDiv0824:   b0824,
			DualStream0883:   b0883,
			DualStream0DB8:   regs[0x0DB8],
			StillVideo18A3:   b18a3,
			ModeTail1E10:     regs[0x1E10],
			StillVideo3E19:   regs[0x3E19],
		}
	}

	// 8. Live-drifting status & SLVS-EC PHY deskew
	_, has015D := regs[0x015D]
	_, has0165 := regs[0x0165]
	_, has0741 := regs[0x0741]
	var phyBytes []byte
	for r := uint16(0x0A04); r <= 0x0A26; r++ {
		if v, ok := regs[r]; ok {
			phyBytes = append(phyBytes, v)
		}
	}
	if has015D || has0165 || has0741 || len(phyBytes) > 0 {
		sum.LiveStatus = &HighPageStatusSummary{
			Reg015D:      regs[0x015D],
			Reg0165:      regs[0x0165],
			Reg0741:      regs[0x0741],
			PHYDeskewLen: len(phyBytes),
			PHYDeskewHex: hex.EncodeToString(phyBytes),
		}
	}

	// 9. High-page (>0x3fff) targets
	type hpPair struct {
		start uint16
		ln    int
		name  string
		prime bool
		note  string
	}
	hpTargets := []hpPair{
		{0x4DC8, 2, "HP_4DC8_4DC9", false, "Nikon 688-reg diag high-page pair"},
		{0x6300, 1, "HP_6300", false, "Nikon 688-reg diag high-page byte"},
		{0x69AE, 2, "HP_69AE_69AF", false, "Nikon 688-reg diag high-page pair"},
		{0x6B40, 1, "HP_6B40_RO_CAND", true, "Prime RO chip-status / on-die temp / OTP candidate"},
		{0x79D2, 1, "HP_79D2", false, "Nikon 688-reg diag high-page byte"},
		{0x8B01, 2, "HP_8B01_8B02", false, "Nikon 688-reg diag high-page pair"},
		{0x8B0D, 2, "HP_8B0D_8B0E", false, "Nikon 688-reg diag high-page pair"},
		{0x8B19, 2, "HP_8B19_8B1A", false, "Nikon 688-reg diag high-page pair"},
		{0x8DBE, 2, "HP_8DBE_8DBF", false, "Nikon 688-reg diag high-page pair"},
	}
	for _, t := range hpTargets {
		if t.ln == 1 {
			if v, ok := regs[t.start]; ok {
				sum.HighPageRegs = append(sum.HighPageRegs, HighPageRegValue{
					RegHex:      fmt.Sprintf("0x%04x", t.start),
					Len:         1,
					Name:        t.name,
					BytesHex:    fmt.Sprintf("%02x", v),
					ValueLE:     uint16(v),
					PrimeROTemp: t.prime,
					Note:        t.note,
				})
			}
		} else if w, ok := mapU16LE(regs, t.start); ok {
			b0, b1 := regs[t.start], regs[t.start+1]
			sum.HighPageRegs = append(sum.HighPageRegs, HighPageRegValue{
				RegHex:      fmt.Sprintf("0x%04x..0x%04x", t.start, t.start+1),
				Len:         2,
				Name:        t.name,
				BytesHex:    fmt.Sprintf("%02x%02x", b0, b1),
				ValueLE:     w,
				PrimeROTemp: t.prime,
				Note:        t.note,
			})
		}
	}

	return sum
}

func decodeSpanEntries(sp highPageReadSpan, rawHex string) []HighPageRegEntry {
	raw, err := hex.DecodeString(strings.TrimSpace(rawHex))
	if err != nil || len(raw) == 0 {
		return nil
	}
	out := make([]HighPageRegEntry, 0, len(raw))
	for i, v := range raw {
		r := uint16(uint32(sp.startReg) + uint32(i))
		grp, name, detail := DescribeHighPageIMX609Reg(r, v)
		if sp.group != "" && grp == "imx609" {
			grp = sp.group
		}
		out = append(out, HighPageRegEntry{
			Reg:      r,
			RegHex:   fmt.Sprintf("0x%04x", r),
			Group:    grp,
			Name:     name,
			Val:      v,
			ValHex:   fmt.Sprintf("0x%02x", v),
			HighPage: r > 0x3FFF,
			Detail:   detail,
		})
	}
	return out
}

// DecodeHighPageProbeResult decodes an NKNR JobResultReport for a high-page preset.
// When preset is empty, the preset is auto-detected from res.Header.JobID.
func DecodeHighPageProbeResult(preset string, res *JobResultReport) (*HighPageProbeReport, error) {
	if res == nil {
		return nil, fmt.Errorf("nil NKNR JobResultReport")
	}
	effPreset := strings.TrimSpace(preset)
	if effPreset == "" {
		if info, ok := LookupHighPagePresetByJobID(res.Header.JobID); ok {
			effPreset = info.Name
		} else {
			return nil, fmt.Errorf("cannot auto-detect high-page preset from job_id=0x%08x; pass --preset explicitly", res.Header.JobID)
		}
	}
	plan, err := buildHighPagePresetPlan(effPreset, 0)
	if err != nil {
		return nil, err
	}

	recByStep := make(map[uint16]JobResultRecord, len(res.Records))
	for _, r := range res.Records {
		recByStep[r.StepIdx] = r
	}

	rep := &HighPageProbeReport{
		CapturedAt:   res.CapturedAt,
		Source:       res.Source,
		Preset:       plan.info.Name,
		Rank:         plan.info.Rank,
		Mutating:     plan.info.Mutating,
		JobHeader:    res.Header,
		CRCValid:     res.CRCValid,
		Registers:    []HighPageRegEntry{},
		SLVSECErrors: res.Header.SLVSECMask,
		Restored:     res.Header.Restored,
		RawNKNR:      append([]byte(nil), res.RawBytes...),
	}
	if rep.CapturedAt == "" {
		rep.CapturedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if dgoRec, ok := recByStep[plan.initDGOIdx]; ok && dgoRec.DGOState != nil {
		rep.InitialDGO = dgoRec.DGOState
	}

	// Collect baseline registers across all baseline read spans.
	regMap := make(map[uint16]uint8)
	entryByReg := make(map[uint16]HighPageRegEntry)
	for _, sp := range plan.readSpans {
		rec, ok := recByStep[sp.stepIdx]
		if !ok || rec.RC != NKNPrbOK || rec.RawHex == "" {
			continue
		}
		for _, ent := range decodeSpanEntries(sp, rec.RawHex) {
			regMap[ent.Reg] = ent.Val
			entryByReg[ent.Reg] = ent
		}
	}
	if len(entryByReg) > 0 {
		addrs := make([]uint16, 0, len(entryByReg))
		for r := range entryByReg {
			addrs = append(addrs, r)
		}
		sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
		for _, r := range addrs {
			rep.Registers = append(rep.Registers, entryByReg[r])
		}
		rep.Summary = DecodeHighPageSummary(regMap)
	}

	// Collect per-trial results for mutating presets.
	for i, tp := range plan.trials {
		if len(tp.writeStepIdxs) == 0 {
			continue
		}
		if _, ran := recByStep[tp.writeStepIdxs[0]]; !ran {
			break // job aborted on an earlier trial
		}
		tr := HighPageTrialResult{
			Index: i + 1,
			Name:  tp.name,
			Clean: true,
		}
		for j, wIdx := range tp.writeStepIdxs {
			wSpec := tp.writes[j]
			_, regName, _ := DescribeHighPageIMX609Reg(wSpec.Reg, wSpec.Val)
			wl := HighPageWriteLog{
				Reg:       wSpec.Reg,
				RegHex:    fmt.Sprintf("0x%04x", wSpec.Reg),
				Name:      regName,
				TargetVal: wSpec.Val,
				TargetHex: fmt.Sprintf("0x%02x", wSpec.Val),
			}
			if rec, ok := recByStep[wIdx]; ok {
				wl.RC = rec.RC
				wl.RCName = rec.RCName
				if rec.Spi8Write != nil {
					wl.PrevVal = rec.Spi8Write.PrevVal
					wl.PrevHex = fmt.Sprintf("0x%02x", rec.Spi8Write.PrevVal)
					wl.AppliedVal = rec.Spi8Write.AppliedVal
					wl.AppliedHex = fmt.Sprintf("0x%02x", rec.Spi8Write.AppliedVal)
					wl.SlotIdx = rec.Spi8Write.SlotIdx
				}
				if rec.RC != NKNPrbOK {
					tr.Clean = false
					if tr.Error == "" {
						tr.Error = fmt.Sprintf("spi8_write 0x%04x failed: %s", wSpec.Reg, rec.RCName)
					}
				}
			}
			tr.Writes = append(tr.Writes, wl)
		}
		for _, rb := range tp.readbackSpans {
			if rec, ok := recByStep[rb.stepIdx]; ok && rec.RC == NKNPrbOK && rec.RawHex != "" {
				tr.Readback = append(tr.Readback, decodeSpanEntries(rb, rec.RawHex)...)
			}
		}
		if rec, ok := recByStep[tp.dgoStepIdx]; ok && rec.DGOState != nil {
			tr.DGOState = rec.DGOState
		}
		if rec, ok := recByStep[tp.chkStepIdx]; ok {
			if rec.SLVSEC != nil {
				tr.SLVSECMask = rec.SLVSEC.NewErrMask
				rep.SLVSECErrors |= rec.SLVSEC.NewErrMask
			}
			if rec.RC == NKNPrbErrSLVSEC || tr.SLVSECMask != 0 {
				tr.AbortedOnErr = true
				tr.Clean = false
				if tr.Error == "" {
					tr.Error = fmt.Sprintf("SLVS-EC error mask=0x%08x", tr.SLVSECMask)
				}
			}
		}
		if rec, ok := recByStep[tp.restoreStepIdx]; ok && rec.Uint32Val != nil {
			tr.Restored = *rec.Uint32Val
		}
		rep.Trials = append(rep.Trials, tr)
	}

	return rep, nil
}

// DecodeHighPageProbeBytes decodes a raw offline NKNRES.BIN packet directly.
func DecodeHighPageProbeBytes(preset string, rawNKNR []byte) (*HighPageProbeReport, error) {
	jobRes, err := DecodeJobResult(rawNKNR)
	if err != nil {
		return nil, err
	}
	return DecodeHighPageProbeResult(preset, jobRes)
}

// DiffHighPageReport compares every shared register between baseline and cur,
// highlighting drifted registers (including cold-vs-warm >0x3fff drifts and M0 vs M15 diffs).
func DiffHighPageReport(baseline, cur *HighPageProbeReport) *HighPageDiffReport {
	out := &HighPageDiffReport{
		Changes: []HighPageRegDiff{},
	}
	baseMap := make(map[uint16]HighPageRegEntry)
	curMap := make(map[uint16]HighPageRegEntry)
	if baseline != nil {
		out.BaselinePreset = baseline.Preset
		out.BaselineCaptured = baseline.CapturedAt
		for _, e := range baseline.Registers {
			baseMap[e.Reg] = e
		}
	}
	if cur != nil {
		out.CurrentPreset = cur.Preset
		out.CurrentCaptured = cur.CapturedAt
		for _, e := range cur.Registers {
			curMap[e.Reg] = e
		}
	}

	var common []uint16
	for r := range curMap {
		if _, ok := baseMap[r]; ok {
			common = append(common, r)
		}
	}
	sort.Slice(common, func(i, j int) bool { return common[i] < common[j] })

	for _, r := range common {
		oldE := baseMap[r]
		newE := curMap[r]
		out.ComparedCount++
		if oldE.Val == newE.Val {
			out.UnchangedCount++
			continue
		}
		out.ChangedCount++
		isHP := r > 0x3FFF
		if isHP {
			out.HighPageChanged++
		}
		grp, name, detail := DescribeHighPageIMX609Reg(r, newE.Val)
		if newE.Group != "" {
			grp = newE.Group
		}
		if newE.Name != "" {
			name = newE.Name
		}
		out.Changes = append(out.Changes, HighPageRegDiff{
			Reg:         r,
			RegHex:      fmt.Sprintf("0x%04x", r),
			Group:       grp,
			Name:        name,
			HighPage:    isHP,
			OldVal:      oldE.Val,
			OldHex:      fmt.Sprintf("0x%02x", oldE.Val),
			NewVal:      newE.Val,
			NewHex:      fmt.Sprintf("0x%02x", newE.Val),
			Delta:       int(newE.Val) - int(oldE.Val),
			ChangedMask: oldE.Val ^ newE.Val,
			ChangedBits: FormatChangedBits(oldE.Val, newE.Val),
			Detail:      detail,
		})
	}
	return out
}

// LoadHighPageReportFile loads a previously saved HighPageProbeReport JSON baseline.
func LoadHighPageReportFile(path string) (*HighPageProbeReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read highpage baseline %s: %w", path, err)
	}
	var rep HighPageProbeReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("parse highpage baseline JSON %s: %w", path, err)
	}
	if len(rep.Registers) == 0 {
		return nil, fmt.Errorf("highpage baseline %s contains no register entries", path)
	}
	return &rep, nil
}

// ============================================================================
// Live Zero-0xF001 ProbeClient Runner & Human-Readable Printer
// ============================================================================

// HighPageProbeOptions configures ProbeClient.RunHighPageProbe.
type HighPageProbeOptions struct {
	Preset        string
	TTLVDs        uint32
	AllowMutating bool
	PollInterval  time.Duration
	Baseline      *HighPageProbeReport
	Progress      io.Writer
}

// RunHighPageProbe executes a ranked IMX609 high-page / undocumented register
// probe via the autonomous zero-0xF001 NKNJ batch engine on Core 1.
func (c *ProbeClient) RunHighPageProbe(ctx context.Context, opts HighPageProbeOptions) (*HighPageProbeReport, error) {
	preset := strings.TrimSpace(opts.Preset)
	if preset == "" {
		preset = HighPagePresetRO
	}
	plan, err := buildHighPagePresetPlan(preset, opts.TTLVDs)
	if err != nil {
		return nil, err
	}
	if plan.info.Mutating && !opts.AllowMutating {
		return nil, fmt.Errorf("mutating preset %q requires explicit AllowMutating (--dangerous)", plan.info.Name)
	}

	poll := opts.PollInterval
	if poll <= 0 {
		poll = 200 * time.Millisecond
		if c.DisableInitialWait && c.PollInterval > 0 {
			poll = c.PollInterval
		}
	}
	jobRes, err := c.RunJob(ctx, plan.spec, poll, opts.Progress)
	if err != nil {
		return nil, err
	}
	rep, err := DecodeHighPageProbeResult(plan.info.Name, jobRes)
	if err != nil {
		return nil, err
	}
	rep.TTLVDs = plan.ttlVDs
	if opts.Baseline != nil {
		rep.Diff = DiffHighPageReport(opts.Baseline, rep)
	}
	return rep, nil
}

// PrintHighPageProbeReport renders a concise human-readable report to w.
func PrintHighPageProbeReport(w io.Writer, rep *HighPageProbeReport) {
	if w == nil || rep == nil {
		return
	}
	rwMode := "READ-ONLY"
	if rep.Mutating {
		rwMode = fmt.Sprintf("MUTATING (ttl=%d VDs)", rep.TTLVDs)
	}
	fmt.Fprintf(w, "Nikon Z 8 IMX609 High-Page Probe [Rank %d: %s | %s]\n", rep.Rank, rep.Preset, rwMode)
	fmt.Fprintf(w, "  Job Status : %s (%s) | steps=%d/%d | elapsed=%dms | slvsec_err=0x%08x | restored=%d\n",
		rep.JobHeader.StateName, rep.JobHeader.StatusName, rep.JobHeader.StepsDone, rep.JobHeader.StepCount,
		rep.JobHeader.ElapsedMs, rep.SLVSECErrors, rep.Restored)
	if rep.InitialDGO != nil {
		fmt.Fprintf(w, "  Sensor Ctx : mode=#%d HMAX=%d VMAX=%d | topo=%s | 0x0084=%s\n",
			rep.InitialDGO.CTX.ModeID, rep.InitialDGO.CTX.HMAX, rep.InitialDGO.CTX.VMAX,
			rep.InitialDGO.ReadoutTopology, rep.InitialDGO.Reg0084LiveDesc)
	}
	if s := rep.Summary; s != nil {
		if s.OBPedestal != nil {
			fmt.Fprintf(w, "  OB Pedestal: target=%d (%s) | sec=%d | ceil=%d\n",
				s.OBPedestal.TargetRaw, s.OBPedestal.TargetScaleHint, s.OBPedestal.SecondaryRaw, s.OBPedestal.CeilingRaw)
		}
		if s.HROI != nil {
			fmt.Fprintf(w, "  H-ROI Crop : en=%s (active=%v) | coords=%v\n",
				s.HROI.EnableHex, s.HROI.Enabled, s.HROI.Coords)
		}
		if s.DRAM != nil {
			fmt.Fprintf(w, "  StackedDRAM: mode=%s (%s) | drain_pacing=%d\n",
				s.DRAM.ModeHex, s.DRAM.ModeDesc, s.DRAM.DrainPacing)
		}
		if s.Ramp != nil {
			fmt.Fprintf(w, "  Ramp Q0/Q1 : Q0=%d Q1=%d (symmetric=%v)\n",
				s.Ramp.Q0Period, s.Ramp.Q1Period, s.Ramp.Symmetric)
		}
		if s.Op09 != nil {
			fmt.Fprintf(w, "  op09 ISO   : %s (184b=0x%02x 3e0b=0x%02x 3e0c=0x%02x 068b=0x%02x 1501=0x%02x 1581=0x%02x)\n",
				s.Op09.BandClass, s.Op09.Reg184B, s.Op09.Reg3E0B, s.Op09.Reg3E0C,
				s.Op09.Reg068B, s.Op09.Reg1501, s.Op09.Reg1581)
		}
		if s.LatchedShadow != nil {
			fmt.Fprintf(w, "  RO Shadow  : 0x021e..0x0223 = [%d, %d, %d]\n",
				s.LatchedShadow.Words[0], s.LatchedShadow.Words[1], s.LatchedShadow.Words[2])
		}
		if s.ModeToggles != nil {
			fmt.Fprintf(w, "  ModeToggles: 0c39=0x%02x 0314=0x%02x 0824=0x%04x 0883=0x%04x 0db8=0x%02x 18a3=0x%04x 1e10=0x%02x 3e19=0x%02x\n",
				s.ModeToggles.VBlankSleep0C39, s.ModeToggles.OpenGateFlag0314,
				s.ModeToggles.BitrateDiv0824, s.ModeToggles.DualStream0883,
				s.ModeToggles.DualStream0DB8, s.ModeToggles.StillVideo18A3,
				s.ModeToggles.ModeTail1E10, s.ModeToggles.StillVideo3E19)
		}
		if s.LiveStatus != nil {
			fmt.Fprintf(w, "  LiveStatus : 015d=0x%02x 0165=0x%02x 0741=0x%02x | PHY deskew (%d B)=%s\n",
				s.LiveStatus.Reg015D, s.LiveStatus.Reg0165, s.LiveStatus.Reg0741,
				s.LiveStatus.PHYDeskewLen, s.LiveStatus.PHYDeskewHex)
		}
		if len(s.HighPageRegs) > 0 {
			fmt.Fprintln(w, "  High-Page (>0x3fff) Targets:")
			for _, hp := range s.HighPageRegs {
				star := " "
				if hp.PrimeROTemp {
					star = "*"
				}
				fmt.Fprintf(w, "   %s %-14s %-16s raw=%-4s le=%5d  # %s\n",
					star, hp.RegHex, hp.Name, hp.BytesHex, hp.ValueLE, hp.Note)
			}
		}
	}
	if len(rep.Trials) > 0 {
		fmt.Fprintf(w, "  Mutating Trials (%d):\n", len(rep.Trials))
		for _, tr := range rep.Trials {
			status := "CLEAN"
			if !tr.Clean {
				status = "FAIL"
				if tr.AbortedOnErr {
					status = "ABORT_SLVSEC"
				}
			}
			fmt.Fprintf(w, "    [%d] %-26s %-12s writes=%d slvsec=0x%08x restored=%d",
				tr.Index, tr.Name, status, len(tr.Writes), tr.SLVSECMask, tr.Restored)
			if tr.Error != "" {
				fmt.Fprintf(w, " (%s)", tr.Error)
			}
			fmt.Fprintln(w)
		}
	}
	if d := rep.Diff; d != nil {
		fmt.Fprintf(w, "  Drift Diff : compared=%d changed=%d (high_page=%d) unchanged=%d\n",
			d.ComparedCount, d.ChangedCount, d.HighPageChanged, d.UnchangedCount)
		for _, ch := range d.Changes {
			hpTag := "  "
			if ch.HighPage {
				hpTag = "HP"
			}
			fmt.Fprintf(w, "    [%s] %s %-18s %s -> %s (%+4d) [%s]\n",
				hpTag, ch.RegHex, ch.Name, ch.OldHex, ch.NewHex, ch.Delta, ch.ChangedBits)
		}
	}
}
