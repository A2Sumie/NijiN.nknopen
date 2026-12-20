// SPDX-License-Identifier: Apache-2.0
// Nikon Z8 (v3.12 / EXPEED 7 SC2007 + IMX609AQJ) experimental single-stream
// and volatile SZ_Info DRAM mirror inspection & reversible probe tooling.
//
// Strictly volatile LPDDR4X DRAM only (0xF032/0xF033): ZERO NOR writes and
// NEVER invokes 0xF02C or any SNOR flush subcode. Every SZ_Info offset below
// is verified against Z8 v3.12 (sec2_eg2070_031200.bi) and body calibration
// readbacks; zero camera firmware bytes are included.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// Verified Z8 v3.12 SZ_Info volatile DRAM mirror offsets relative to
// sz_base = *(uint64_t *)0x0a0496f6a0 (total mirror size 0x3CC000 = 3,981,312 B).
const (
	SZInfoMirrorSize uint64 = 0x3CC000

	// Mode 0 SLVS-EC link width & SDES receiver geometry records.
	SZOffSDES0Width      uint32 = 0x000DCA // u16 LE (stock 8448)
	SZOffSDES0Height     uint32 = 0x000DD0 // u16 LE (stock 5520)
	SZOffSDES1Width      uint32 = 0x001DC8 // u16 LE (stock 2880)
	SZOffSDES1Height     uint32 = 0x001DCE // u16 LE (stock 1840)
	SZOffL0LinkWidth     uint32 = 0x004764 // u16 LE (stock 2880, SLVSEC0+0x12C)
	SZOffL1LinkWidth     uint32 = 0x0047A4 // u16 LE (stock 8448, SLVSEC1+0x12C)
	SZOffActiveRectSmall uint32 = 0x0F13E0 // 4x u16 LE (0, 2760, 0, 1840)
	SZOffActiveRectLarge uint32 = 0x0F13E8 // 4x u16 LE (0, 8280, 0, 5520)

	// Gain selection, threshold vector, and ramp/ADC bias companion table.
	SZOffBiasEnableFlag uint32 = 0x0E2DE4 // 2 B
	SZOffGainThresholds uint32 = 0x0E3990 // 14 x u16 LE (28 B)
	SZOffRampADCTable   uint32 = 0x0E3AA0 // 14 x 0x68 B (1,456 B)
	SZRampADCRows       int    = 14
	SZRampADCStride     uint32 = 0x68
	SZOffGainSelector   uint32 = 0x0E4450 // 1 B (1..14)
	SZOffGainCompByte   uint32 = 0x0E4750 // 1 B

	// CMOS SPI burst program tables (fcn.41166dd4).
	SZOffOp0Base    uint32 = 0x0E4810 // Init table (174 bursts, 1,384 B; contains 0x9E5F..0x9E62)
	SZOffOp0Cap     uint32 = 0x000880
	SZOffOp0LenVec  uint32 = 0x0E50C0
	SZOffOp0LenCap  uint32 = 0x000200
	SZOffOp5Base    uint32 = 0x0E5810 // Mode 0 early head (slot 0, 14 bursts, 88 B)
	SZOffOp5Stride  uint32 = 0x0001B0
	SZOffOp6Base    uint32 = 0x0E74C0 // Mode 0 fixed head (slot 0, 14 bursts, 88 B)
	SZOffOp5LenVec  uint32 = 0x0E79D0
	SZOffOp5LenCap  uint32 = 0x000100
	SZOffOp26Base   uint32 = 0x0ED140 // op0x26 slot 0 (90 bursts, 489 B)
	SZOffOp26Stride uint32 = 0x000200
	SZOffOp26LenVec uint32 = 0x0EEF40
	SZOffOp26LenCap uint32 = 0x000100
	SZOffOp27Base   uint32 = 0x0EF040 // op0x27 fixed slot (90 bursts, 489 B)
	SZOffOp27Stride uint32 = 0x000200
	SZOffOp27LenVec uint32 = 0x0EF440
	SZOffOp27LenCap uint32 = 0x000100

	// Verified v3.12 byte offsets inside op0 / op26:slot0 / op27:slot0 SPI streams.
	SZVerifiedOp0Reg9E5F     uint32 = 0x0E4B43 // 0x9E5F..0x9E62 (4 B: 03 39 21 48)
	SZVerifiedOp26Reg015B    uint32 = 0x0ED1A5 // L0 width u16 LE (2880)
	SZVerifiedOp26Reg0163    uint32 = 0x0ED1AE // L1 width u16 LE (8448)
	SZVerifiedOp26Reg0601    uint32 = 0x0ED1D6 // Q0 local timing u16 LE (292)
	SZVerifiedOp26Reg0603    uint32 = 0x0ED1D8 // Q1 local timing u16 LE (823)
	SZVerifiedOp27Reg015B    uint32 = 0x0EF0A5 // L0 width u16 LE (2880)
	SZVerifiedOp27Reg0163    uint32 = 0x0EF0AE // L1 width u16 LE (8448)
	SZVerifiedOp27Reg0601    uint32 = 0x0EF0D6 // Q0 local timing u16 LE (292)
	SZVerifiedOp27Reg0603    uint32 = 0x0EF0D8 // Q1 local timing u16 LE (823)
	StockMode0WidthL0        uint16 = 2880
	StockMode0WidthL1        uint16 = 8448
	StockMode0HeightL0       uint16 = 1840
	StockMode0HeightL1       uint16 = 5520
	StockMode0LocalTimingQ0  uint16 = 292
	StockMode0LocalTimingQ1  uint16 = 823
	CandidateLocalTimingQ1Hi uint16 = 848 // Z8 full-frame mode 0x04 donor value
	CandidateLocalTimingQ1Lo uint16 = 448 // Z8 full-frame mode 0x01 donor value (amplified contrast)
)

// SZInfoRegLoc records the dynamically resolved SZ_Info byte offset and current
// value of one CMOS register inside a stored SPI burst program.
type SZInfoRegLoc struct {
	RegisterHex string `json:"register_hex"`
	SZOffset    uint32 `json:"sz_offset"`
	SZOffsetHex string `json:"sz_offset_hex"`
	WidthBytes  int    `json:"width_bytes"`
	ValueHex    string `json:"value_hex"`
	ValueU16    uint16 `json:"value_u16,omitempty"`
	MatchesV312 bool   `json:"matches_v312_offset"`
}

// SZInfoProgramSummary summarizes one parsed CMOS SPI program table from the
// volatile SZ_Info DRAM mirror.
type SZInfoProgramSummary struct {
	Name       string                  `json:"name"`
	BaseHex    string                  `json:"base_hex"`
	LenVecHex  string                  `json:"len_vec_hex"`
	BurstCount int                     `json:"burst_count"`
	TotalBytes int                     `json:"total_bytes"`
	DecodedOK  bool                    `json:"decoded_ok"`
	Error      string                  `json:"error,omitempty"`
	Registers  map[string]SZInfoRegLoc `json:"registers,omitempty"`
}

// SZInfoRampADCRow summarizes one 0x68-byte row in the SZ_Info+0xE3AA0 ramp/ADC
// companion table.
type SZInfoRampADCRow struct {
	Row        int    `json:"row"`
	OffsetHex  string `json:"offset_hex"`
	Head16Hex  string `json:"head16_hex"`
	CRC32Hex   string `json:"crc32_hex"`
	Active     bool   `json:"active"`
	NonZeroCnt int    `json:"nonzero_bytes"`
}

// SZInfoInspectReport is the read-only volatile SZ_Info DRAM inspection output
// returned by InspectSZInfoMirror (`nknopen z8 dgo-single --inspect`).
type SZInfoInspectReport struct {
	CapturedAt          string               `json:"captured_at"`
	SZInfoPtrVA         string               `json:"sz_info_ptr_va"`
	SZInfoBase          uint64               `json:"sz_info_base"`
	SZInfoBaseHex       string               `json:"sz_info_base_hex"`
	MirrorSizeBytes     uint64               `json:"mirror_size_bytes"`
	SafeWritableDRAM    bool                 `json:"safe_writable_dram"`
	SafetyNote          string               `json:"safety_note"`
	L0LinkWidth         uint16               `json:"l0_link_width_4764"`
	L1LinkWidth         uint16               `json:"l1_link_width_47a4"`
	SDES0Mode0          SDESRect             `json:"sdes0_mode0_dca_dd0"`
	SDES1Mode0          SDESRect             `json:"sdes1_mode0_1dc8_1dce"`
	ActiveRectSmall     SDESRect             `json:"active_rect_small_f13e0"`
	ActiveRectLarge     SDESRect             `json:"active_rect_large_f13e8"`
	BiasEnableHex       string               `json:"bias_enable_e2de4_hex"`
	GainSelector        uint8                `json:"gain_selector_e4450"`
	GainCompByte        uint8                `json:"gain_comp_e4750"`
	GainThresholds14    []uint16             `json:"gain_thresholds_e3990"`
	RampADCTableBaseHex string               `json:"ramp_adc_table_base_hex"`
	RampADCRows         []SZInfoRampADCRow   `json:"ramp_adc_rows_e3aa0"`
	Op0Init             SZInfoProgramSummary `json:"op0_init_e4810"`
	Op5Slot0            SZInfoProgramSummary `json:"op5_slot0_e5810"`
	Op6Slot0            SZInfoProgramSummary `json:"op6_slot0_e74c0"`
	Op26Slot0           SZInfoProgramSummary `json:"op26_slot0_ed140"`
	Op27Slot0           SZInfoProgramSummary `json:"op27_slot0_ef040"`
	Reg9E5FTo9E62Found  bool                 `json:"reg_9e5f_to_9e62_found"`
	Reg9E5FOffsetHex    string               `json:"reg_9e5f_offset_hex,omitempty"`
	Reg9E5FTo9E62Hex    string               `json:"reg_9e5f_to_9e62_hex,omitempty"`
	EqualPortReady      bool                 `json:"equal_port_ready"`
	SingleStreamQReady  bool                 `json:"single_stream_q_ready"`
}

// SZInfoPatchSpec describes one volatile byte-slice patch relative to sz_base.
type SZInfoPatchSpec struct {
	Label    string `json:"label"`
	SZOffset uint32 `json:"sz_offset"`
	Data     []byte `json:"-"`
	DataHex  string `json:"data_hex"`
}

// DGOSingleProbeOptions configures an experimental volatile SZ_Info DRAM probe.
type DGOSingleProbeOptions struct {
	Experimental    bool                // must be true (explicit user opt-in)
	Profile         string              // "equal-port", "single-stream-scan", or "custom"
	Q1Value         uint16              // for single-stream-scan: 0x0603/0x0604 target (default 848; e.g. 448)
	Q0Value         uint16              // optional for single-stream-scan: 0x0601/0x0602 override (0 = leave untouched)
	TxOnly          bool                // for equal-port: patch CMOS op26/op27 0x0163/0x0164 only, keep RX/SDES untouched
	RegPatches      []SZInfoPatchSpec   // optional user-supplied --reg-patch <sz_off>=<hex> patches
	Slot            uint32              // 0xF068 slot (default 3, bitmask 0xE08C)
	Mode            uint32              // 0xF068 mode (0 or 1)
	ChunkSize       uint32              // 0xF069 chunk size (default 262144)
	CaptureSDRAMNEF bool                // also capture full-res NEF via 0x9207+0x941C+0x1009
	SDRAMOpts       SDRAMCaptureOptions // optional SDRAM capture overrides
	SettleDelay     time.Duration       // delay after writing volatile patches before patched capture
	OutDir          string              // output dir for rollback JSON, raw frames, NEFs & summary JSON
	Progress        io.Writer
}

// DGOSingleFrame records one captured half (baseline or patched) of a single-stream probe.
type DGOSingleFrame struct {
	Phase   string              `json:"phase"`
	Raw     *RawPullResult      `json:"raw_buf,omitempty"`
	NEF     *SDRAMCaptureResult `json:"sdram_nef,omitempty"`
	RawFile string              `json:"raw_file,omitempty"`
	NEFFile string              `json:"nef_file,omitempty"`
}

// DGOSingleDelta quantifies pixel statistics changes between baseline and patched captures.
type DGOSingleDelta struct {
	BaselineMean       float64    `json:"baseline_mean_adu"`
	PatchedMean        float64    `json:"patched_mean_adu"`
	MeanDelta          float64    `json:"mean_delta_adu"`
	RawMeanRatio       float64    `json:"raw_mean_ratio,omitempty"`
	BaselineBlackRef   float64    `json:"baseline_black_ref_adu"`
	PatchedBlackRef    float64    `json:"patched_black_ref_adu"`
	BaselineNetMean    float64    `json:"baseline_net_mean_adu"`
	PatchedNetMean     float64    `json:"patched_net_mean_adu"`
	NetSignalRatio     float64    `json:"net_signal_ratio,omitempty"`
	BaselineStdDev     float64    `json:"baseline_stddev_adu"`
	PatchedStdDev      float64    `json:"patched_stddev_adu"`
	StdDevRatio        float64    `json:"stddev_ratio,omitempty"`
	BaselineClipCount  uint64     `json:"baseline_clip_count"`
	PatchedClipCount   uint64     `json:"patched_clip_count"`
	ClippedDelta       int64      `json:"clipped_delta"`
	BaselineClipPct    float64    `json:"baseline_clip_pct"`
	PatchedClipPct     float64    `json:"patched_clip_pct"`
	BayerNetRatio      [4]float64 `json:"bayer_net_ratio,omitempty"`
	Verdict            string     `json:"verdict"`
	Summary            string     `json:"summary"`
}

// DGOSinglePatchRecord documents one applied volatile DRAM patch and its restore state.
type DGOSinglePatchRecord struct {
	Label       string `json:"label"`
	SZOffsetHex string `json:"sz_offset_hex"`
	AddressHex  string `json:"address_hex"`
	OriginalHex string `json:"original_hex"`
	PatchedHex  string `json:"patched_hex"`
	Applied     bool   `json:"applied"`
	RestoredOK  bool   `json:"restored_ok"`
}

// DGOSingleProbeReport is the complete machine-readable output of RunDGOSingleProbe.
type DGOSingleProbeReport struct {
	StartedAt       string                 `json:"started_at"`
	CompletedAt     string                 `json:"completed_at,omitempty"`
	Profile         string                 `json:"profile"`
	VolatileOnly    bool                   `json:"volatile_dram_only"`
	SZInfoBaseHex   string                 `json:"sz_info_base_hex"`
	Slot            uint32                 `json:"slot"`
	Mode            uint32                 `json:"mode"`
	CaptureSDRAMNEF bool                   `json:"capture_sdram_nef"`
	OutDir          string                 `json:"out_dir,omitempty"`
	RollbackFile    string                 `json:"rollback_file,omitempty"`
	SummaryFile     string                 `json:"summary_file,omitempty"`
	PreInspect      *SZInfoInspectReport   `json:"pre_inspect,omitempty"`
	Patches         []DGOSinglePatchRecord `json:"patches"`
	Baseline        *DGOSingleFrame        `json:"baseline,omitempty"`
	Patched         *DGOSingleFrame        `json:"patched,omitempty"`
	Delta           *DGOSingleDelta        `json:"delta,omitempty"`
	RestoredPatches int                    `json:"restored_patches"`
	RestoredOK      bool                   `json:"restored_ok"`
	RestoreError    string                 `json:"restore_error,omitempty"`
	ProbeError      string                 `json:"probe_error,omitempty"`
}

// ValidateSZInfoMirrorBase verifies that szBase = *(u64*)0x0a0496f6a0 points
// inside Z8's mapped writable LPDDR4X aperture and that the entire 0x3CC000-byte
// SZ_Info mirror lies strictly outside all 0x40800918 denylist rules and live
// write redlines.
func ValidateSZInfoMirrorBase(szBase uint64) error {
	if szBase == 0 {
		return fmt.Errorf("SZ_Info DRAM mirror pointer @ 0x%010x is NULL (0x0)", SZInfoPtrVA)
	}
	if szBase%4 != 0 {
		return fmt.Errorf("SZ_Info DRAM mirror pointer 0x%016x is not 4-byte aligned", szBase)
	}
	if !IsLPDDR4XPointer(szBase) {
		return fmt.Errorf("SZ_Info DRAM mirror pointer 0x%016x is outside LPDDR4X [0x0a00000000..0x0a7fffffff]", szBase)
	}
	if err := CheckLiveSafeAccess(szBase, SZInfoMirrorSize, true, false); err != nil {
		return fmt.Errorf("SZ_Info mirror span [0x%010x,+0x%x) failed safety check: %w", szBase, SZInfoMirrorSize, err)
	}
	return nil
}

// ParseRegPatchSpec parses a single `--reg-patch <sz_off>=<hex>` specification
// (e.g. `0xED1D8=5003` or `0x0e4b43=03:39:21:48`).
func ParseRegPatchSpec(spec string) (SZInfoPatchSpec, error) {
	parts := strings.SplitN(strings.TrimSpace(spec), "=", 2)
	if len(parts) != 2 {
		return SZInfoPatchSpec{}, fmt.Errorf("invalid --reg-patch %q (want <sz_off>=<hex>, e.g. 0xED1D8=5003)", spec)
	}
	offStr := strings.TrimSpace(parts[0])
	offStr = strings.TrimPrefix(strings.TrimPrefix(offStr, "0x"), "0X")
	offVal, err := strconv.ParseUint(offStr, 16, 32)
	if err != nil {
		return SZInfoPatchSpec{}, fmt.Errorf("invalid --reg-patch offset %q: %w", parts[0], err)
	}
	hexClean := strings.NewReplacer(" ", "", ":", "", "-", "", "_", "").Replace(strings.TrimSpace(parts[1]))
	if hexClean == "" || len(hexClean)%2 != 0 {
		return SZInfoPatchSpec{}, fmt.Errorf("invalid --reg-patch hex payload %q (must be non-empty even hex digits)", parts[1])
	}
	data, err := hex.DecodeString(hexClean)
	if err != nil {
		return SZInfoPatchSpec{}, fmt.Errorf("invalid --reg-patch hex payload %q: %w", parts[1], err)
	}
	if len(data) == 0 || len(data) > 256 {
		return SZInfoPatchSpec{}, fmt.Errorf("invalid --reg-patch length %dB (must be 1..256B)", len(data))
	}
	if uint64(offVal)+uint64(len(data)) > SZInfoMirrorSize {
		return SZInfoPatchSpec{}, fmt.Errorf("--reg-patch 0x%x+%dB exceeds SZ_Info mirror size 0x%x", offVal, len(data), SZInfoMirrorSize)
	}
	return SZInfoPatchSpec{
		Label:    fmt.Sprintf("custom_0x%06x", offVal),
		SZOffset: uint32(offVal),
		Data:     data,
		DataHex:  hex.EncodeToString(data),
	}, nil
}

// decodeSPIBurstWithOffsets parses a length-delimited Sony SPI burst table
// (`0x81 <reg_hi> <reg_lo> <data...>`) starting at szBaseOff inside SZ_Info
// and returns both register values and exact SZ_Info byte offsets.
func decodeSPIBurstWithOffsets(szBaseOff uint32, blob []byte, lengths []uint16) (vals map[uint16]uint8, offs map[uint16]uint32, totalBytes int, err error) {
	vals = make(map[uint16]uint8)
	offs = make(map[uint16]uint32)
	pos := 0
	for i, ln := range lengths {
		n := int(ln)
		if n < 4 || pos+n > len(blob) {
			return nil, nil, pos, fmt.Errorf("burst %d len=%d exceeds buffer %d at pos=%d", i, n, len(blob), pos)
		}
		fr := blob[pos : pos+n]
		if fr[0] != 0x81 {
			return nil, nil, pos, fmt.Errorf("burst %d @ +0x%x has magic 0x%02x, want 0x81", i, szBaseOff+uint32(pos), fr[0])
		}
		regBase := binary.BigEndian.Uint16(fr[1:3])
		for k := 3; k < n; k++ {
			r := regBase + uint16(k-3)
			vals[r] = fr[k]
			offs[r] = szBaseOff + uint32(pos+k)
		}
		pos += n
	}
	return vals, offs, pos, nil
}

func readSZMirror(sess transport.Session, b *cmds.Builder, szBase uint64, szOff, length uint32) ([]byte, error) {
	if uint64(szOff)+uint64(length) > SZInfoMirrorSize {
		return nil, fmt.Errorf("SZ_Info read 0x%x+%dB out of bounds (max 0x%x)", szOff, length, SZInfoMirrorSize)
	}
	return ReadRAM(sess, b, szBase+uint64(szOff), uint64(length), false)
}

func inspectSPIProgram(sess transport.Session, b *cmds.Builder, szBase uint64, name string, baseOff, capBytes, lenVecOff, lenVecCap uint32, wantRegs []struct {
	reg         uint16
	width       int
	expectedOff uint32
}) (SZInfoProgramSummary, map[uint16]uint32, map[uint16]uint8) {
	sum := SZInfoProgramSummary{
		Name:      name,
		BaseHex:   fmt.Sprintf("0x%06x", baseOff),
		LenVecHex: fmt.Sprintf("0x%06x", lenVecOff),
		Registers: make(map[string]SZInfoRegLoc),
	}
	lenRaw, err := readSZMirror(sess, b, szBase, lenVecOff, lenVecCap)
	if err != nil {
		sum.Error = fmt.Sprintf("read length vector: %v", err)
		return sum, nil, nil
	}
	lens := parseLengthVec(lenRaw)
	if len(lens) == 0 {
		sum.Error = "empty length vector (first u16 == 0)"
		return sum, nil, nil
	}
	total := uint32(0)
	for _, ln := range lens {
		total += uint32(ln)
	}
	if total == 0 || total > capBytes {
		sum.Error = fmt.Sprintf("length sum %dB exceeds program capacity %dB", total, capBytes)
		return sum, nil, nil
	}
	blob, err := readSZMirror(sess, b, szBase, baseOff, total)
	if err != nil {
		sum.Error = fmt.Sprintf("read program blob: %v", err)
		return sum, nil, nil
	}
	vals, offs, used, err := decodeSPIBurstWithOffsets(baseOff, blob, lens)
	if err != nil {
		sum.Error = err.Error()
		return sum, nil, nil
	}
	sum.BurstCount = len(lens)
	sum.TotalBytes = used
	sum.DecodedOK = true

	for _, w := range wantRegs {
		basePos, ok := offs[w.reg]
		if !ok {
			continue
		}
		raw := make([]byte, 0, w.width)
		contiguous := true
		for i := 0; i < w.width; i++ {
			v, vok := vals[w.reg+uint16(i)]
			p, pok := offs[w.reg+uint16(i)]
			if !vok || !pok || p != basePos+uint32(i) {
				contiguous = false
				break
			}
			raw = append(raw, v)
		}
		if !contiguous {
			continue
		}
		loc := SZInfoRegLoc{
			RegisterHex: fmt.Sprintf("0x%04x", w.reg),
			SZOffset:    basePos,
			SZOffsetHex: fmt.Sprintf("0x%06x", basePos),
			WidthBytes:  w.width,
			ValueHex:    hex.EncodeToString(raw),
			MatchesV312: w.expectedOff == 0 || basePos == w.expectedOff,
		}
		if w.width == 2 {
			loc.ValueU16 = binary.LittleEndian.Uint16(raw)
		}
		sum.Registers[loc.RegisterHex] = loc
	}
	return sum, offs, vals
}

// InspectSZInfoMirror reads *(u64*)0x0a0496f6a0, validates it lies safely inside
// writable LPDDR4X outside the 0x40800918 denylist, and decodes all verified
// Mode 0 / single-stream SZ_Info tables strictly read-only via 0xF032.
func InspectSZInfoMirror(sess transport.Session, b *cmds.Builder) (*SZInfoInspectReport, error) {
	ptrRaw, err := ReadRAM(sess, b, SZInfoPtrVA, 8, false)
	if err != nil {
		return nil, fmt.Errorf("read SZ_Info ptr @ 0x%010x: %w", SZInfoPtrVA, err)
	}
	szBase := binary.LittleEndian.Uint64(ptrRaw)
	rep := &SZInfoInspectReport{
		CapturedAt:          time.Now().UTC().Format(time.RFC3339),
		SZInfoPtrVA:         fmt.Sprintf("0x%010x", SZInfoPtrVA),
		SZInfoBase:          szBase,
		SZInfoBaseHex:       fmt.Sprintf("0x%016x", szBase),
		MirrorSizeBytes:     SZInfoMirrorSize,
		RampADCTableBaseHex: fmt.Sprintf("0x%06x", SZOffRampADCTable),
	}
	if err := ValidateSZInfoMirrorBase(szBase); err != nil {
		rep.SafeWritableDRAM = false
		rep.SafetyNote = err.Error()
		return rep, err
	}
	rep.SafeWritableDRAM = true
	rep.SafetyNote = fmt.Sprintf("PASS: [0x%010x..0x%010x] mapped writable LPDDR4X, outside 0x40800918 denylist & live redlines",
		szBase, szBase+SZInfoMirrorSize-1)

	// 1. Mode 0 receiver (SLVSEC & SDES) geometry + active rectangles.
	readU16 := func(off uint32) (uint16, error) {
		raw, err := readSZMirror(sess, b, szBase, off, 2)
		if err != nil {
			return 0, err
		}
		return binary.LittleEndian.Uint16(raw), nil
	}
	if v, err := readU16(SZOffL0LinkWidth); err == nil {
		rep.L0LinkWidth = v
	}
	if v, err := readU16(SZOffL1LinkWidth); err == nil {
		rep.L1LinkWidth = v
	}
	if w, err := readU16(SZOffSDES0Width); err == nil {
		if h, err := readU16(SZOffSDES0Height); err == nil {
			rep.SDES0Mode0 = SDESRect{Width: w, Height: h}
		}
	}
	if w, err := readU16(SZOffSDES1Width); err == nil {
		if h, err := readU16(SZOffSDES1Height); err == nil {
			rep.SDES1Mode0 = SDESRect{Width: w, Height: h}
		}
	}
	if rects, err := readSZMirror(sess, b, szBase, SZOffActiveRectSmall, 16); err == nil {
		rep.ActiveRectSmall = SDESRect{
			X: binary.LittleEndian.Uint16(rects[0:2]), Width: binary.LittleEndian.Uint16(rects[2:4]),
			Y: binary.LittleEndian.Uint16(rects[4:6]), Height: binary.LittleEndian.Uint16(rects[6:8]),
		}
		rep.ActiveRectLarge = SDESRect{
			X: binary.LittleEndian.Uint16(rects[8:10]), Width: binary.LittleEndian.Uint16(rects[10:12]),
			Y: binary.LittleEndian.Uint16(rects[12:14]), Height: binary.LittleEndian.Uint16(rects[14:16]),
		}
	}

	// 2. Bias flag, gain selector, thresholds, and SZ_Info+0xE3AA0 ramp/ADC table (14 x 0x68 B).
	if raw, err := readSZMirror(sess, b, szBase, SZOffBiasEnableFlag, 2); err == nil {
		rep.BiasEnableHex = hex.EncodeToString(raw)
	}
	if raw, err := readSZMirror(sess, b, szBase, SZOffGainSelector, 1); err == nil {
		rep.GainSelector = raw[0]
	}
	if raw, err := readSZMirror(sess, b, szBase, SZOffGainCompByte, 1); err == nil {
		rep.GainCompByte = raw[0]
	}
	if raw, err := readSZMirror(sess, b, szBase, SZOffGainThresholds, 28); err == nil {
		rep.GainThresholds14 = make([]uint16, 14)
		for i := 0; i < 14; i++ {
			rep.GainThresholds14[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		}
	}
	if rampRaw, err := readSZMirror(sess, b, szBase, SZOffRampADCTable, uint32(SZRampADCRows)*SZRampADCStride); err == nil {
		rep.RampADCRows = make([]SZInfoRampADCRow, 0, SZRampADCRows)
		for i := 0; i < SZRampADCRows; i++ {
			rowOff := uint32(i) * SZRampADCStride
			rowData := rampRaw[rowOff : rowOff+SZRampADCStride]
			nz := 0
			for _, bb := range rowData {
				if bb != 0 {
					nz++
				}
			}
			rep.RampADCRows = append(rep.RampADCRows, SZInfoRampADCRow{
				Row:        i,
				OffsetHex:  fmt.Sprintf("0x%06x", SZOffRampADCTable+rowOff),
				Head16Hex:  hex.EncodeToString(rowData[:16]),
				CRC32Hex:   fmt.Sprintf("0x%08x", crc32.ChecksumIEEE(rowData)),
				Active:     rep.GainSelector >= 1 && int(rep.GainSelector)-1 == i,
				NonZeroCnt: nz,
			})
		}
	}

	// 3. SPI burst programs: op0 (0x9E5F..0x9E62), op5/op6 (Mode 0 heads), op26/op27 (0x015B/0x0163 & 0x0601/0x0603).
	op0Wants := []struct {
		reg         uint16
		width       int
		expectedOff uint32
	}{
		{0x9E5F, 4, SZVerifiedOp0Reg9E5F},
	}
	rep.Op0Init, _, _ = inspectSPIProgram(sess, b, szBase, "op0:init", SZOffOp0Base, SZOffOp0Cap, SZOffOp0LenVec, SZOffOp0LenCap, op0Wants)
	if loc, ok := rep.Op0Init.Registers["0x9e5f"]; ok {
		rep.Reg9E5FTo9E62Found = true
		rep.Reg9E5FOffsetHex = loc.SZOffsetHex
		rep.Reg9E5FTo9E62Hex = loc.ValueHex
	}

	op5Wants := []struct {
		reg         uint16
		width       int
		expectedOff uint32
	}{
		{0x0001, 1, 0x0E5813},
		{0x0002, 1, 0x0E5814},
		{0x1E10, 1, 0x0E5867},
	}
	rep.Op5Slot0, _, _ = inspectSPIProgram(sess, b, szBase, "op5:slot0", SZOffOp5Base, SZOffOp5Stride, SZOffOp5LenVec, SZOffOp5LenCap, op5Wants)

	op6Wants := []struct {
		reg         uint16
		width       int
		expectedOff uint32
	}{
		{0x0001, 1, 0x0E74C3},
		{0x0002, 1, 0x0E74C4},
		{0x1E10, 1, 0x0E7517},
	}
	rep.Op6Slot0, _, _ = inspectSPIProgram(sess, b, szBase, "op6:slot0", SZOffOp6Base, SZOffOp5Stride, SZOffOp5LenVec, SZOffOp5LenCap, op6Wants)

	op26Wants := []struct {
		reg         uint16
		width       int
		expectedOff uint32
	}{
		{0x015B, 2, SZVerifiedOp26Reg015B},
		{0x0163, 2, SZVerifiedOp26Reg0163},
		{0x0601, 2, SZVerifiedOp26Reg0601},
		{0x0603, 2, SZVerifiedOp26Reg0603},
		{0x012B, 2, 0x0ED189},
		{0x012D, 2, 0x0ED18B},
		{0x014D, 2, 0x0ED1A0},
	}
	rep.Op26Slot0, _, _ = inspectSPIProgram(sess, b, szBase, "op26:slot0", SZOffOp26Base, SZOffOp26Stride, SZOffOp26LenVec, SZOffOp26LenCap, op26Wants)

	op27Wants := []struct {
		reg         uint16
		width       int
		expectedOff uint32
	}{
		{0x015B, 2, SZVerifiedOp27Reg015B},
		{0x0163, 2, SZVerifiedOp27Reg0163},
		{0x0601, 2, SZVerifiedOp27Reg0601},
		{0x0603, 2, SZVerifiedOp27Reg0603},
		{0x012B, 2, 0x0EF089},
		{0x012D, 2, 0x0EF08B},
		{0x014D, 2, 0x0EF0A0},
	}
	rep.Op27Slot0, _, _ = inspectSPIProgram(sess, b, szBase, "op27:slot0", SZOffOp27Base, SZOffOp27Stride, SZOffOp27LenVec, SZOffOp27LenCap, op27Wants)

	_, has26W := rep.Op26Slot0.Registers["0x0163"]
	_, has27W := rep.Op27Slot0.Registers["0x0163"]
	rep.EqualPortReady = rep.Op26Slot0.DecodedOK && rep.Op27Slot0.DecodedOK && has26W && has27W

	_, has26Q := rep.Op26Slot0.Registers["0x0603"]
	_, has27Q := rep.Op27Slot0.Registers["0x0603"]
	rep.SingleStreamQReady = rep.Op26Slot0.DecodedOK && rep.Op27Slot0.DecodedOK && has26Q && has27Q

	return rep, nil
}

// ComputeDGOSingleDelta computes pixel mean/black/stddev/clip/ratio deltas
// between a baseline capture and a volatile-patched capture.
func ComputeDGOSingleDelta(base, patched *DGOSingleFrame) *DGOSingleDelta {
	d := &DGOSingleDelta{Verdict: "NO_STATS"}
	if base == nil || patched == nil || base.Raw == nil || patched.Raw == nil || base.Raw.Stats == nil || patched.Raw.Stats == nil {
		d.Summary = "pixel statistics unavailable (packed format or incomplete capture)"
		return d
	}
	bs, ps := base.Raw.Stats, patched.Raw.Stats
	d.BaselineMean = bs.Mean
	d.PatchedMean = ps.Mean
	d.MeanDelta = ps.Mean - bs.Mean
	if bs.Mean > 0 {
		d.RawMeanRatio = ps.Mean / bs.Mean
	}
	d.BaselineBlackRef = bs.BlackRefADU
	d.PatchedBlackRef = ps.BlackRefADU
	bNet := bs.Mean - bs.BlackRefADU
	pNet := ps.Mean - bs.BlackRefADU
	d.BaselineNetMean = bNet
	d.PatchedNetMean = pNet
	if bNet > 1.0 {
		d.NetSignalRatio = pNet / bNet
	}
	d.BaselineStdDev = bs.StdDev
	d.PatchedStdDev = ps.StdDev
	if bs.StdDev > 1e-6 {
		d.StdDevRatio = ps.StdDev / bs.StdDev
	}
	d.BaselineClipCount = bs.ClipCount
	d.PatchedClipCount = ps.ClipCount
	d.ClippedDelta = int64(ps.ClipCount) - int64(bs.ClipCount)
	d.BaselineClipPct = bs.ClipPct
	d.PatchedClipPct = ps.ClipPct
	for i := 0; i < 4; i++ {
		cb := bs.BayerMeans[i] - bs.BlackRefADU
		cp := ps.BayerMeans[i] - bs.BlackRefADU
		if cb > 1.0 {
			d.BayerNetRatio[i] = cp / cb
		}
	}

	signalShift := d.NetSignalRatio > 0 && (d.NetSignalRatio < 0.90 || d.NetSignalRatio > 1.10)
	noiseShift := d.StdDevRatio > 0 && (d.StdDevRatio < 0.85 || d.StdDevRatio > 1.15)
	clipShift := d.ClippedDelta != 0
	switch {
	case signalShift:
		d.Verdict = "SIGNAL_SHIFT_DETECTED"
		d.Summary = fmt.Sprintf("net signal ratio %.3fx (mean %.2f -> %.2f, std %.2f -> %.2f, clip %d -> %d)",
			d.NetSignalRatio, d.BaselineMean, d.PatchedMean, d.BaselineStdDev, d.PatchedStdDev, d.BaselineClipCount, d.PatchedClipCount)
	case noiseShift || clipShift:
		d.Verdict = "NOISE_OR_CLIP_SHIFT_DETECTED"
		d.Summary = fmt.Sprintf("net ratio %.3fx stable, stddev %.2f -> %.2f (%.3fx), clip %d -> %d",
			d.NetSignalRatio, d.BaselineStdDev, d.PatchedStdDev, d.StdDevRatio, d.BaselineClipCount, d.PatchedClipCount)
	default:
		d.Verdict = "NO_DELTA_OBSERVED"
		d.Summary = fmt.Sprintf("no material change: mean %.2f -> %.2f (net %.3fx), std %.2f -> %.2f, clip %d -> %d",
			d.BaselineMean, d.PatchedMean, d.NetSignalRatio, d.BaselineStdDev, d.PatchedStdDev, d.BaselineClipCount, d.PatchedClipCount)
	}
	return d
}

func u16LEBytes(v uint16) []byte {
	var out [2]byte
	binary.LittleEndian.PutUint16(out[:], v)
	return out[:]
}

func buildSingleProbePatches(inspect *SZInfoInspectReport, opts DGOSingleProbeOptions) ([]SZInfoPatchSpec, error) {
	var patches []SZInfoPatchSpec
	switch opts.Profile {
	case "equal-port":
		loc26, ok26 := inspect.Op26Slot0.Registers["0x0163"]
		loc27, ok27 := inspect.Op27Slot0.Registers["0x0163"]
		if !inspect.EqualPortReady || !ok26 || !ok27 {
			return nil, fmt.Errorf("equal-port profile unavailable: op26/op27 0x0163/0x0164 not decoded from live SZ_Info mirror")
		}
		w2880 := u16LEBytes(StockMode0WidthL0)
		patches = append(patches,
			SZInfoPatchSpec{Label: "op26_0163_L1_width_2880", SZOffset: loc26.SZOffset, Data: w2880, DataHex: hex.EncodeToString(w2880)},
			SZInfoPatchSpec{Label: "op27_0163_L1_width_2880", SZOffset: loc27.SZOffset, Data: w2880, DataHex: hex.EncodeToString(w2880)},
		)
		if !opts.TxOnly {
			h1840 := u16LEBytes(StockMode0HeightL0)
			patches = append(patches,
				SZInfoPatchSpec{Label: "rx_L1_link_width_2880", SZOffset: SZOffL1LinkWidth, Data: w2880, DataHex: hex.EncodeToString(w2880)},
				SZInfoPatchSpec{Label: "rx_SDES0_width_2880", SZOffset: SZOffSDES0Width, Data: w2880, DataHex: hex.EncodeToString(w2880)},
				SZInfoPatchSpec{Label: "rx_SDES0_height_1840", SZOffset: SZOffSDES0Height, Data: h1840, DataHex: hex.EncodeToString(h1840)},
			)
		}
		patches = append(patches, opts.RegPatches...)

	case "single-stream-scan":
		if len(opts.RegPatches) > 0 && opts.Q1Value == 0 && opts.Q0Value == 0 {
			patches = append(patches, opts.RegPatches...)
		} else {
			if !inspect.SingleStreamQReady {
				return nil, fmt.Errorf("single-stream-scan unavailable: op26/op27 0x0603/0x0604 not decoded from live SZ_Info mirror")
			}
			q1 := opts.Q1Value
			if q1 == 0 && opts.Q0Value == 0 {
				q1 = CandidateLocalTimingQ1Hi // 848 (verified full-frame mode 0x04 donor value)
			}
			if q1 != 0 {
				loc26, ok26 := inspect.Op26Slot0.Registers["0x0603"]
				loc27, ok27 := inspect.Op27Slot0.Registers["0x0603"]
				if !ok26 || !ok27 {
					return nil, fmt.Errorf("op26/op27 0x0603/0x0604 offsets unavailable")
				}
				valBytes := u16LEBytes(q1)
				patches = append(patches,
					SZInfoPatchSpec{Label: fmt.Sprintf("op26_0603_Q1_%d", q1), SZOffset: loc26.SZOffset, Data: valBytes, DataHex: hex.EncodeToString(valBytes)},
					SZInfoPatchSpec{Label: fmt.Sprintf("op27_0603_Q1_%d", q1), SZOffset: loc27.SZOffset, Data: valBytes, DataHex: hex.EncodeToString(valBytes)},
				)
			}
			if opts.Q0Value != 0 {
				loc26, ok26 := inspect.Op26Slot0.Registers["0x0601"]
				loc27, ok27 := inspect.Op27Slot0.Registers["0x0601"]
				if !ok26 || !ok27 {
					return nil, fmt.Errorf("op26/op27 0x0601/0x0602 offsets unavailable")
				}
				valBytes := u16LEBytes(opts.Q0Value)
				patches = append(patches,
					SZInfoPatchSpec{Label: fmt.Sprintf("op26_0601_Q0_%d", opts.Q0Value), SZOffset: loc26.SZOffset, Data: valBytes, DataHex: hex.EncodeToString(valBytes)},
					SZInfoPatchSpec{Label: fmt.Sprintf("op27_0601_Q0_%d", opts.Q0Value), SZOffset: loc27.SZOffset, Data: valBytes, DataHex: hex.EncodeToString(valBytes)},
				)
			}
			patches = append(patches, opts.RegPatches...)
		}

	case "custom":
		if len(opts.RegPatches) == 0 {
			return nil, fmt.Errorf("profile %q requires at least one --reg-patch <sz_off>=<hex>", opts.Profile)
		}
		patches = append(patches, opts.RegPatches...)

	default:
		return nil, fmt.Errorf("invalid --profile %q (want equal-port, single-stream-scan, or custom)", opts.Profile)
	}

	if len(patches) == 0 {
		return nil, fmt.Errorf("resolved patch list is empty")
	}
	// Reject out-of-bounds or overlapping patch spans.
	type span struct {
		start uint64
		end   uint64
		label string
	}
	spans := make([]span, 0, len(patches))
	for i := range patches {
		p := &patches[i]
		if len(p.Data) == 0 || len(p.Data) > 256 {
			return nil, fmt.Errorf("patch %s has invalid length %dB (want 1..256B)", p.Label, len(p.Data))
		}
		if p.DataHex == "" {
			p.DataHex = hex.EncodeToString(p.Data)
		}
		if uint64(p.SZOffset)+uint64(len(p.Data)) > SZInfoMirrorSize {
			return nil, fmt.Errorf("patch %s (0x%x+%dB) exceeds SZ_Info mirror size 0x%x", p.Label, p.SZOffset, len(p.Data), SZInfoMirrorSize)
		}
		spans = append(spans, span{
			start: uint64(p.SZOffset),
			end:   uint64(p.SZOffset) + uint64(len(p.Data)) - 1,
			label: p.Label,
		})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	for i := 1; i < len(spans); i++ {
		if spans[i].start <= spans[i-1].end {
			return nil, fmt.Errorf("overlapping patches %q [0x%x..0x%x] and %q [0x%x..0x%x]",
				spans[i-1].label, spans[i-1].start, spans[i-1].end, spans[i].label, spans[i].start, spans[i].end)
		}
	}
	return patches, nil
}

func saveRollbackUnique(outDir, profile string, rec RollbackRecord) (string, error) {
	ts := time.Now().UTC().Format("20060102T150405Z")
	safeProf := strings.ReplaceAll(profile, string(os.PathSeparator), "_")
	for seq := 0; seq < 100; seq++ {
		name := fmt.Sprintf("dgo_single_rollback_%s_%s.json", safeProf, ts)
		if seq > 0 {
			name = fmt.Sprintf("dgo_single_rollback_%s_%s_%02d.json", safeProf, ts, seq)
		}
		path := filepath.Join(outDir, name)
		err := SaveRollbackNoOverwrite(path, rec)
		if err == nil {
			return path, nil
		}
		if !os.IsExist(err) {
			return "", err
		}
	}
	return "", fmt.Errorf("could not allocate unique rollback file in %s", outDir)
}

// RunDGOSingleProbe runs an experimental, strictly volatile-DRAM SZ_Info probe
// (`equal-port`, `single-stream-scan`, or `custom`):
//  1. Refuses unless opts.Experimental == true.
//  2. Verifies all 6 golden .data anchors and validates sz_base is mapped
//     writable LPDDR4X outside the 0x40800918 denylist.
//  3. Resolves exact target byte offsets from live SZ_Info SPI burst headers.
//  4. Snapshots EVERY target byte via 0xF032 and writes a non-overwriting
//     rollback JSON BEFORE issuing the first 0xF033 write.
//  5. Captures baseline frame via 0xF068/0xF069 (+ optional 0x9207 SDRAM NEF).
//  6. Writes volatile SZ_Info DRAM patches via 0xF033 ONLY (ZERO NOR / 0xF02C).
//  7. Captures patched frame and computes full frame delta JSON.
//  8. Unconditionally restores and readback-verifies every patched byte in defer.
func RunDGOSingleProbe(sess transport.Session, b *cmds.Builder, opts DGOSingleProbeOptions) (report *DGOSingleProbeReport, retErr error) {
	if !opts.Experimental {
		return nil, fmt.Errorf("dgo-single --probe requires explicit Experimental=true (--experimental)")
	}
	slot := opts.Slot
	if slot == 0 {
		slot = DefaultRawPullSlot
	}
	if err := ValidateRawBufSlot(slot); err != nil {
		return nil, err
	}
	if opts.Mode >= 2 {
		return nil, fmt.Errorf("invalid --mode %d (must be 0 or 1)", opts.Mode)
	}
	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = DefaultRawPullChunk
	}
	profile := strings.ToLower(strings.TrimSpace(opts.Profile))
	if profile == "" {
		profile = "single-stream-scan"
	}
	opts.Profile = profile

	if _, err := VerifyAllAnchors(sess, b); err != nil {
		return nil, fmt.Errorf("dgo-single --probe refused (anchor mismatch): %w", err)
	}
	inspect, err := InspectSZInfoMirror(sess, b)
	if err != nil {
		return nil, fmt.Errorf("dgo-single --probe refused (SZ_Info mirror check): %w", err)
	}
	patches, err := buildSingleProbePatches(inspect, opts)
	if err != nil {
		return nil, err
	}
	szBase := inspect.SZInfoBase
	for _, p := range patches {
		if err := CheckLiveSafeAccess(szBase+uint64(p.SZOffset), uint64(len(p.Data)), true, false); err != nil {
			return nil, fmt.Errorf("patch %s @ 0x%010x blocked by safety check: %w", p.Label, szBase+uint64(p.SZOffset), err)
		}
	}

	report = &DGOSingleProbeReport{
		StartedAt:       time.Now().UTC().Format(time.RFC3339),
		Profile:         profile,
		VolatileOnly:    true,
		SZInfoBaseHex:   inspect.SZInfoBaseHex,
		Slot:            slot,
		Mode:            opts.Mode,
		CaptureSDRAMNEF: opts.CaptureSDRAMNEF,
		OutDir:          opts.OutDir,
		PreInspect:      inspect,
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return report, fmt.Errorf("create out-dir %s: %w", opts.OutDir, err)
		}
	}

	// Snapshot every target byte BEFORE any write and save non-overwriting rollback JSON.
	type savedPatch struct {
		spec    SZInfoPatchSpec
		addr    uint64
		orig    []byte
		applied bool
	}
	saved := make([]savedPatch, 0, len(patches))
	rb := RollbackRecord{
		ProbeID:   fmt.Sprintf("dgo-single-%s", profile),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	for _, p := range patches {
		addr := szBase + uint64(p.SZOffset)
		orig, err := ReadRAM(sess, b, addr, uint64(len(p.Data)), false)
		if err != nil {
			return report, fmt.Errorf("pre-snapshot %s @ 0x%010x: %w", p.Label, addr, err)
		}
		saved = append(saved, savedPatch{spec: p, addr: addr, orig: orig})
		report.Patches = append(report.Patches, DGOSinglePatchRecord{
			Label:       p.Label,
			SZOffsetHex: fmt.Sprintf("0x%06x", p.SZOffset),
			AddressHex:  fmt.Sprintf("0x%010x", addr),
			OriginalHex: hex.EncodeToString(orig),
			PatchedHex:  p.DataHex,
		})
		rb.Entries = append(rb.Entries, RollbackEntry{
			Label:       p.Label,
			AddressHex:  fmt.Sprintf("0x%010x", addr),
			OriginalHex: hex.EncodeToString(orig),
			PatchedHex:  p.DataHex,
		})
	}
	if opts.OutDir != "" {
		rbPath, err := saveRollbackUnique(opts.OutDir, profile, rb)
		if err != nil {
			return report, fmt.Errorf("save pre-write rollback record: %w", err)
		}
		report.RollbackFile = rbPath
	}

	logf := func(format string, args ...any) {
		if opts.Progress != nil {
			_, _ = fmt.Fprintf(opts.Progress, format, args...)
		}
	}

	writeSummary := func() {
		if opts.OutDir == "" {
			return
		}
		sumPath := filepath.Join(opts.OutDir, "dgo_single_summary.json")
		if raw, err := json.MarshalIndent(report, "", "  "); err == nil {
			if err := os.WriteFile(sumPath, append(raw, '\n'), 0o644); err == nil {
				report.SummaryFile = sumPath
			}
		}
	}

	capturePhase := func(phase string) (*DGOSingleFrame, error) {
		frame := &DGOSingleFrame{Phase: phase}
		rawRes, err := PullRawBuffer(sess, b, RawPullOptions{
			Slot:      slot,
			Mode:      opts.Mode,
			ChunkSize: chunkSize,
			Progress:  opts.Progress,
		})
		if err != nil {
			return frame, fmt.Errorf("%s 0xF068/0xF069 pull: %w", phase, err)
		}
		frame.Raw = rawRes
		if opts.OutDir != "" && len(rawRes.Data) > 0 {
			fn := filepath.Join(opts.OutDir, fmt.Sprintf("%s_slot%d.raw", phase, slot))
			if err := os.WriteFile(fn, rawRes.Data, 0o644); err != nil {
				return frame, fmt.Errorf("write %s: %w", fn, err)
			}
			rawRes.OutFile = fn
			frame.RawFile = fn
		}
		if opts.CaptureSDRAMNEF {
			sOpts := opts.SDRAMOpts
			if sOpts.Progress == nil {
				sOpts.Progress = opts.Progress
			}
			nefRes, err := CaptureSDRAMNEF(sess, b, sOpts)
			if err != nil {
				return frame, fmt.Errorf("%s SDRAM NEF: %w", phase, err)
			}
			frame.NEF = nefRes
			if opts.OutDir != "" && len(nefRes.Data) > 0 {
				fn := filepath.Join(opts.OutDir, fmt.Sprintf("%s_sdram.nef", phase))
				if err := os.WriteFile(fn, nefRes.Data, 0o644); err != nil {
					return frame, fmt.Errorf("write %s: %w", fn, err)
				}
				nefRes.OutFile = fn
				frame.NEFFile = fn
			}
		}
		return frame, nil
	}

	// Capture unmodified baseline BEFORE writing any volatile DRAM patch.
	logf("[dgo-single] capturing baseline (profile=%s slot=%d)\n", profile, slot)
	baseFrame, err := capturePhase("baseline")
	report.Baseline = baseFrame
	if err != nil {
		report.ProbeError = err.Error()
		report.RestoredOK = true // zero writes have occurred yet
		report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		writeSummary()
		return report, err
	}

	// Register unconditional defer restore BEFORE the very first 0xF033 write.
	defer func() {
		var restoreErrs []string
		restored := 0
		for i := len(saved) - 1; i >= 0; i-- {
			if !saved[i].applied {
				report.Patches[i].RestoredOK = true
				continue
			}
			if err := WriteRAM(sess, b, saved[i].addr, saved[i].orig, false); err != nil {
				restoreErrs = append(restoreErrs, fmt.Sprintf("%s write: %v", saved[i].spec.Label, err))
				continue
			}
			rbBytes, err := ReadRAM(sess, b, saved[i].addr, uint64(len(saved[i].orig)), false)
			if err != nil {
				restoreErrs = append(restoreErrs, fmt.Sprintf("%s readback: %v", saved[i].spec.Label, err))
				continue
			}
			if !bytes.Equal(rbBytes, saved[i].orig) {
				restoreErrs = append(restoreErrs, fmt.Sprintf("%s mismatch: got %x want %x", saved[i].spec.Label, rbBytes, saved[i].orig))
				continue
			}
			report.Patches[i].RestoredOK = true
			restored++
		}
		report.RestoredPatches = restored
		if len(restoreErrs) > 0 {
			report.RestoredOK = false
			report.RestoreError = strings.Join(restoreErrs, "; ")
			if retErr == nil {
				retErr = fmt.Errorf("volatile DRAM restore failed: %s", report.RestoreError)
			} else {
				retErr = fmt.Errorf("%w (AND restore failed: %s)", retErr, report.RestoreError)
			}
		} else {
			report.RestoredOK = true
		}
		report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		writeSummary()
	}()

	// Apply volatile SZ_Info DRAM patches via 0xF033 ONLY (never 0xF02C / SNOR flush).
	for i := range saved {
		p := saved[i].spec
		addr := saved[i].addr
		logf("[dgo-single] volatile patch %s: SZ+0x%06x (0x%010x) %s -> %s\n",
			p.Label, p.SZOffset, addr, hex.EncodeToString(saved[i].orig), p.DataHex)
		// Mark applied BEFORE WriteRAM so even a partial multi-chunk failure is restored in defer.
		saved[i].applied = true
		report.Patches[i].Applied = true
		if err := WriteRAM(sess, b, addr, p.Data, false); err != nil {
			report.ProbeError = fmt.Sprintf("write %s @ 0x%010x: %v", p.Label, addr, err)
			return report, fmt.Errorf("volatile patch %s @ 0x%010x failed: %w", p.Label, addr, err)
		}
		rbBytes, err := ReadRAM(sess, b, addr, uint64(len(p.Data)), false)
		if err != nil || !bytes.Equal(rbBytes, p.Data) {
			report.ProbeError = fmt.Sprintf("readback %s @ 0x%010x mismatch: got %x want %x (err=%v)", p.Label, addr, rbBytes, p.Data, err)
			return report, fmt.Errorf("%s", report.ProbeError)
		}
	}

	if opts.SettleDelay > 0 {
		time.Sleep(opts.SettleDelay)
	}

	logf("[dgo-single] capturing patched frame (profile=%s slot=%d)\n", profile, slot)
	patchedFrame, err := capturePhase("patched")
	report.Patched = patchedFrame
	if err != nil {
		report.ProbeError = err.Error()
		return report, err
	}

	report.Delta = ComputeDGOSingleDelta(report.Baseline, report.Patched)
	return report, nil
}
