// SPDX-License-Identifier: Apache-2.0
// Stage 2 physical DGO discriminator for Nikon Z8 (v3.12 / IMX609AQJ):
// snapshots original CTX/SH/APP_LIVE/APP_SAVED (+ optional 4x uint32 PPC
// pre-gain words), captures paired LCG (0x0084.bit1=0) and isolated HCG
// (0x0084.bit1=1) frames back-to-back, pulls L0 raw Bayer via 0xF068/0xF069
// (plus optional L1 full-res via 0x9207 SDRAM NEF or --l1-slot), computes
// per-frame mean/black/clip summary JSON, and unconditionally restores all
// modified DRAM regions via defer even if any step fails.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// DGOPairOptions configures a Stage 2 paired LCG/HCG physical DGO test.
type DGOPairOptions struct {
	Schedule        string              // "96" (default) or "equiv-frac"
	L0Slot          uint32              // 0xF068 slot for L0 Bayer pull (default 3, bitmask 0xE08C)
	L0Mode          uint32              // 0xF068 mode (0 or 1)
	L1Slot          uint32              // optional 0xF068 slot for L1 pull (0=disabled, e.g. 7 or 14)
	L1Mode          uint32              // 0xF068 mode for L1 pull (0 or 1)
	ChunkSize       uint32              // 0xF069 chunk size (default 262144)
	LockPPCGain     bool                // lock [CTX+0x148..0x154] and [SH+0x148..0x154] to 0x1000
	CaptureSDRAMNEF bool                // also capture L1 full-res NEF via 0x9207+0x941C+0x1009
	SDRAMOpts       SDRAMCaptureOptions // optional overrides for SDRAM capture
	SettleDelay     time.Duration       // delay after arming DRAM schedule before capture
	OutDir          string              // output directory for raw frames, NEFs, rollback & summary JSON
	Progress        io.Writer
}

// DGOPairFrameSummary records one half (LCG or HCG) of a DGO discriminator pair.
type DGOPairFrameSummary struct {
	State          string              `json:"state"`
	PriSv          RationalPair        `json:"pri_sv"`
	PriTv          RationalPair        `json:"pri_tv"`
	SecSv          RationalPair        `json:"sec_sv"`
	SecTv          RationalPair        `json:"sec_tv"`
	Reg0084Staging uint8               `json:"reg_0084_staging"`
	Reg0084Desc    string              `json:"reg_0084_desc"`
	CTXPPC         [4]uint32           `json:"ctx_ppc_q12"`
	SHPPC          [4]uint32           `json:"sh_ppc_q12"`
	L0             *RawPullResult      `json:"l0_raw,omitempty"`
	L1Raw          *RawPullResult      `json:"l1_raw,omitempty"`
	L1NEF          *SDRAMCaptureResult `json:"l1_sdram_nef,omitempty"`
}

// DGOPairComparison summarizes whether L0 jumped ~6.2x independently of L1.
type DGOPairComparison struct {
	L0RawMeanRatio    float64    `json:"l0_raw_mean_ratio,omitempty"`
	L0NetSignalRatio  float64    `json:"l0_net_signal_ratio,omitempty"`
	L0ChannelNetRatio [4]float64 `json:"l0_channel_net_ratio,omitempty"`
	L0BlackRefADU     float64    `json:"l0_black_ref_adu,omitempty"`
	L0JumpedApprox6x  bool       `json:"l0_jumped_approx_6x"`
	L1RawMeanRatio    float64    `json:"l1_raw_mean_ratio,omitempty"`
	L1NetSignalRatio  float64    `json:"l1_net_signal_ratio,omitempty"`
	L1Stable          bool       `json:"l1_stable,omitempty"`
	L1Checked         bool       `json:"l1_checked"`
	Verdict           string     `json:"verdict"`
	Summary           string     `json:"summary"`
}

// DGOPairReport is the complete machine-readable output of RunDGOPair.
type DGOPairReport struct {
	StartedAt       string               `json:"started_at"`
	CompletedAt     string               `json:"completed_at,omitempty"`
	Schedule        string               `json:"schedule"`
	L0Slot          uint32               `json:"l0_slot"`
	L0Mode          uint32               `json:"l0_mode"`
	L1Slot          uint32               `json:"l1_slot,omitempty"`
	LockPPCGain     bool                 `json:"lock_ppc_gain"`
	CaptureSDRAMNEF bool                 `json:"capture_sdram_nef"`
	OutDir          string               `json:"out_dir,omitempty"`
	RollbackFile    string               `json:"rollback_file,omitempty"`
	SummaryFile     string               `json:"summary_file,omitempty"`
	PreStatus       *DGOStatusReport     `json:"pre_status,omitempty"`
	LCG             *DGOPairFrameSummary `json:"lcg,omitempty"`
	HCG             *DGOPairFrameSummary `json:"hcg,omitempty"`
	Comparison      *DGOPairComparison   `json:"comparison,omitempty"`
	RestoredRegions int                  `json:"restored_regions"`
	RestoredOK      bool                 `json:"restored_ok"`
	RestoreError    string               `json:"restore_error,omitempty"`
	CaptureError    string               `json:"capture_error,omitempty"`
}

type dgoSavedRegion struct {
	label string
	addr  uint64
	orig  []byte
}

func buildDGOPatchList(schedule string, secHCG, lockPPC bool) (priSv, priTv, secSv, secTv RationalPair, ops []struct {
	label string
	addr  uint64
	data  []byte
}) {
	priSv, priTv, secSv, secTv = IsolatedDGOScheduleMode(schedule, secHCG)
	priBlock := append(encodePair(priSv), encodePair(priTv)...)
	secBlock := append(encodePair(secSv), encodePair(secTv)...)
	ops = []struct {
		label string
		addr  uint64
		data  []byte
	}{
		{"ctx_pri_sv_tv", SensorCtxVA + 0x10, priBlock},
		{"ctx_sec_sv_tv", SensorCtxVA + 0x28, secBlock},
		{"sh_pri_sv_tv", SensorShadowVA + 0x10, priBlock},
		{"sh_sec_sv_tv", SensorShadowVA + 0x28, secBlock},
		{"app_live_pri_sv_tv", AppLiveVA + AppReqOffset, priBlock},
		{"app_live_sec_sv_tv", AppLiveVA + AppReqOffset + AppReqSecSvOffset, secBlock},
		{"app_saved_pri_sv_tv", AppSavedVA + AppReqOffset, priBlock},
		{"app_saved_sec_sv_tv", AppSavedVA + AppReqOffset + AppReqSecSvOffset, secBlock},
	}
	if lockPPC {
		var ppc [16]byte
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint32(ppc[i*4:(i+1)*4], PPCUnityQ12)
		}
		ops = append(ops,
			struct {
				label string
				addr  uint64
				data  []byte
			}{"ctx_ppc_unity", SensorCtxVA + CtxPPCOffset, ppc[:]},
			struct {
				label string
				addr  uint64
				data  []byte
			}{"sh_ppc_unity", SensorShadowVA + CtxPPCOffset, ppc[:]},
		)
	}
	return priSv, priTv, secSv, secTv, ops
}

// CompareDGOPair computes L0 and optional L1 conversion-gain ratios between an
// LCG (0x0084.bit1=0) and isolated HCG (0x0084.bit1=1) frame pair.
func CompareDGOPair(lcg, hcg *DGOPairFrameSummary) *DGOPairComparison {
	cmp := &DGOPairComparison{Verdict: "NO_STATS"}
	if lcg == nil || hcg == nil || lcg.L0 == nil || hcg.L0 == nil || lcg.L0.Stats == nil || hcg.L0.Stats == nil {
		cmp.Summary = "pixel statistics unavailable (packed format or incomplete pair)"
		return cmp
	}
	ls, hs := lcg.L0.Stats, hcg.L0.Stats
	// Use a consistent black pedestal across both frames (LCG's detected pedestal).
	blackRef := ls.BlackRefADU
	cmp.L0BlackRefADU = blackRef
	if ls.Mean > 0 {
		cmp.L0RawMeanRatio = hs.Mean / ls.Mean
	}
	lNet := ls.Mean - blackRef
	hNet := hs.Mean - blackRef
	if lNet > 1.0 {
		cmp.L0NetSignalRatio = hNet / lNet
	}
	for i := 0; i < 4; i++ {
		cl := ls.BayerMeans[i] - blackRef
		ch := hs.BayerMeans[i] - blackRef
		if cl > 1.0 {
			cmp.L0ChannelNetRatio[i] = ch / cl
		}
	}
	// Nominal IMX609 FDG ratio is ~6.20x (+15.85 dB); accept 4.0x..8.5x window
	// to accommodate minor scene/clipping variance while cleanly separating 1.0x.
	cmp.L0JumpedApprox6x = cmp.L0NetSignalRatio >= 4.0 && cmp.L0NetSignalRatio <= 8.5

	if lcg.L1Raw != nil && hcg.L1Raw != nil && lcg.L1Raw.Stats != nil && hcg.L1Raw.Stats != nil {
		cmp.L1Checked = true
		l1s, h1s := lcg.L1Raw.Stats, hcg.L1Raw.Stats
		if l1s.Mean > 0 {
			cmp.L1RawMeanRatio = h1s.Mean / l1s.Mean
		}
		l1Net := l1s.Mean - l1s.BlackRefADU
		h1Net := h1s.Mean - l1s.BlackRefADU
		if l1Net > 1.0 {
			cmp.L1NetSignalRatio = h1Net / l1Net
			cmp.L1Stable = cmp.L1NetSignalRatio >= 0.85 && cmp.L1NetSignalRatio <= 1.15
		}
	}

	switch {
	case lNet <= 1.0:
		cmp.Verdict = "INSUFFICIENT_SIGNAL"
		cmp.Summary = fmt.Sprintf("L0 LCG net mean %.2f ADU <= 1.0 (scene too dark above OB=%.0f)", lNet, blackRef)
	case cmp.L0JumpedApprox6x && (!cmp.L1Checked || cmp.L1Stable):
		cmp.Verdict = "PASS_ISOLATED_L0_HCG_JUMP"
		if cmp.L1Checked {
			cmp.Summary = fmt.Sprintf("L0 jumped %.2fx (net above OB=%.0f) while L1 stayed %.2fx (stable)",
				cmp.L0NetSignalRatio, blackRef, cmp.L1NetSignalRatio)
		} else {
			cmp.Summary = fmt.Sprintf("L0 jumped %.2fx (net above OB=%.0f, raw mean %.2fx)",
				cmp.L0NetSignalRatio, blackRef, cmp.L0RawMeanRatio)
		}
	case cmp.L0JumpedApprox6x && cmp.L1Checked && !cmp.L1Stable:
		cmp.Verdict = "L0_JUMP_WITH_L1_SHIFT"
		cmp.Summary = fmt.Sprintf("L0 jumped %.2fx but L1 also shifted %.2fx (not isolated)",
			cmp.L0NetSignalRatio, cmp.L1NetSignalRatio)
	default:
		cmp.Verdict = "NO_L0_JUMP_OBSERVED"
		cmp.Summary = fmt.Sprintf("L0 net ratio %.2fx (raw mean %.2fx; expected ~6.2x for HCG)",
			cmp.L0NetSignalRatio, cmp.L0RawMeanRatio)
	}
	return cmp
}

// RunDGOPair executes the Stage 2 physical DGO discriminator safely:
//  1. Verifies all 6 golden .data anchors.
//  2. Snapshots original SH / APP_LIVE / APP_SAVED / CTX (+ PPC if LockPPCGain)
//     and persists a non-overwriting rollback JSON before any DRAM write.
//  3. Arms LCG (0x0084.bit1=0) and pulls L0 (+ optional L1 raw / SDRAM NEF).
//  4. Arms isolated HCG (0x0084.bit1=1) and pulls L0 (+ optional L1 raw / SDRAM NEF).
//  5. Always restores ALL snapshotted DRAM regions in defer (even on capture or
//     write error) and verifies exact readback, then writes dgo_pair_summary.json.
//
// Requires 0xF001 maintenance mode active.
func RunDGOPair(sess transport.Session, b *cmds.Builder, opts DGOPairOptions) (report *DGOPairReport, retErr error) {
	schedule := strings.TrimSpace(opts.Schedule)
	if schedule == "" {
		schedule = "96"
	}
	if schedule != "96" && schedule != "equiv-frac" {
		return nil, fmt.Errorf("invalid DGO schedule %q (want 96 or equiv-frac)", schedule)
	}
	l0Slot := opts.L0Slot
	if l0Slot == 0 {
		l0Slot = DefaultRawPullSlot
	}
	if err := ValidateRawBufSlot(l0Slot); err != nil {
		return nil, fmt.Errorf("L0 slot: %w", err)
	}
	if opts.L0Mode >= 2 {
		return nil, fmt.Errorf("invalid L0 mode %d (must be 0 or 1)", opts.L0Mode)
	}
	if opts.L1Slot != 0 {
		if err := ValidateRawBufSlot(opts.L1Slot); err != nil {
			return nil, fmt.Errorf("L1 slot: %w", err)
		}
		if opts.L1Mode >= 2 {
			return nil, fmt.Errorf("invalid L1 mode %d (must be 0 or 1)", opts.L1Mode)
		}
	}
	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = DefaultRawPullChunk
	}

	if _, err := VerifyAllAnchors(sess, b); err != nil {
		return nil, fmt.Errorf("dgo-pair refused (anchor mismatch): %w", err)
	}

	report = &DGOPairReport{
		StartedAt:       time.Now().UTC().Format(time.RFC3339),
		Schedule:        schedule,
		L0Slot:          l0Slot,
		L0Mode:          opts.L0Mode,
		L1Slot:          opts.L1Slot,
		LockPPCGain:     opts.LockPPCGain,
		CaptureSDRAMNEF: opts.CaptureSDRAMNEF,
		OutDir:          opts.OutDir,
	}

	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return report, fmt.Errorf("create out-dir %s: %w", opts.OutDir, err)
		}
	}

	// Capture read-only pre-flight DGO status (includes SZ_Info DRAM mirror base & PPC words).
	if st, err := ReadDGOStatus(sess, b); err == nil {
		report.PreStatus = st
	}

	// Build LCG and HCG two-writer patch lists (CTX + SH + APP_LIVE + APP_SAVED [+ PPC]).
	lcgPriSv, lcgPriTv, lcgSecSv, lcgSecTv, lcgOps := buildDGOPatchList(schedule, false, opts.LockPPCGain)
	hcgPriSv, hcgPriTv, hcgSecSv, hcgSecTv, hcgOps := buildDGOPatchList(schedule, true, opts.LockPPCGain)

	// Snapshot original bytes of every patched region BEFORE any write.
	saved := make([]dgoSavedRegion, 0, len(lcgOps))
	rb := RollbackRecord{
		ProbeID:   fmt.Sprintf("dgo-pair-%s", schedule),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	for i, op := range lcgOps {
		orig, err := ReadRAM(sess, b, op.addr, uint64(len(op.data)), false)
		if err != nil {
			return report, fmt.Errorf("pre-snapshot %s @ 0x%010x: %w", op.label, op.addr, err)
		}
		saved = append(saved, dgoSavedRegion{label: op.label, addr: op.addr, orig: orig})
		rb.Entries = append(rb.Entries, RollbackEntry{
			Label:       op.label,
			AddressHex:  fmt.Sprintf("0x%010x", op.addr),
			OriginalHex: hex.EncodeToString(orig),
			PatchedHex:  hex.EncodeToString(hcgOps[i].data),
		})
	}

	if opts.OutDir != "" {
		ts := time.Now().UTC().Format("20060102T150405.000000000Z")
		rbPath := filepath.Join(opts.OutDir, fmt.Sprintf("dgo_pair_rollback_%s.json", ts))
		if err := SaveRollbackNoOverwrite(rbPath, rb); err != nil {
			return report, err
		}
		report.RollbackFile = rbPath
	}

	// Defer #1 (runs LAST in LIFO): write dgo_pair_summary.json after restore completes.
	defer func() {
		report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		if retErr != nil && report.CaptureError == "" {
			report.CaptureError = retErr.Error()
		}
		if opts.OutDir != "" {
			sumPath := filepath.Join(opts.OutDir, "dgo_pair_summary.json")
			report.SummaryFile = sumPath
			if raw, merr := json.MarshalIndent(report, "", "  "); merr == nil {
				_ = os.WriteFile(sumPath, append(raw, '\n'), 0o644)
			}
		}
	}()

	// Defer #2 (runs FIRST in LIFO): unconditionally restore all snapshotted DRAM
	// regions even if arming, settling, or frame capture fails mid-way.
	written := false
	defer func() {
		if !written {
			return
		}
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "Restoring %d original DRAM region(s) (CTX/SH/APP_LIVE/APP_SAVED%s)...\n",
				len(saved), map[bool]string{true: "/PPC", false: ""}[opts.LockPPCGain])
		}
		var errs []string
		restored := 0
		for i := len(saved) - 1; i >= 0; i-- {
			r := saved[i]
			if werr := WriteRAM(sess, b, r.addr, r.orig, false); werr != nil {
				errs = append(errs, fmt.Sprintf("%s write: %v", r.label, werr))
				continue
			}
			got, rerr := ReadRAM(sess, b, r.addr, uint64(len(r.orig)), false)
			if rerr != nil || !bytes.Equal(got, r.orig) {
				errs = append(errs, fmt.Sprintf("%s readback mismatch (err=%v)", r.label, rerr))
				continue
			}
			restored++
		}
		report.RestoredRegions = restored
		if len(errs) == 0 {
			report.RestoredOK = true
		} else {
			report.RestoredOK = false
			report.RestoreError = strings.Join(errs, "; ")
			if retErr == nil {
				retErr = fmt.Errorf("dgo-pair restore failed (%s; rollback=%s)", report.RestoreError, report.RollbackFile)
			} else {
				retErr = fmt.Errorf("%w (AND restore errors: %s; rollback=%s)", retErr, report.RestoreError, report.RollbackFile)
			}
		}
	}()

	applyAndCapture := func(
		state string,
		priSv, priTv, secSv, secTv RationalPair,
		ops []struct {
			label string
			addr  uint64
			data  []byte
		},
	) (*DGOPairFrameSummary, error) {
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[%s] Arming %d DRAM regions (schedule=%s lockPPC=%v)...\n",
				strings.ToUpper(state), len(ops), schedule, opts.LockPPCGain)
		}
		written = true
		for _, op := range ops {
			if err := WriteRAM(sess, b, op.addr, op.data, false); err != nil {
				return nil, fmt.Errorf("%s write %s @ 0x%010x: %w", state, op.label, op.addr, err)
			}
			got, err := ReadRAM(sess, b, op.addr, uint64(len(op.data)), false)
			if err != nil || !bytes.Equal(got, op.data) {
				return nil, fmt.Errorf("%s verify %s @ 0x%010x mismatch (err=%v)", state, op.label, op.addr, err)
			}
		}
		if opts.SettleDelay > 0 {
			time.Sleep(opts.SettleDelay)
		}

		frame := &DGOPairFrameSummary{
			State: state,
			PriSv: priSv,
			PriTv: priTv,
			SecSv: secSv,
			SecTv: secTv,
		}
		if r84, err := ReadRAM(sess, b, Reg0084StagingVA, 1, false); err == nil && len(r84) == 1 {
			frame.Reg0084Staging = r84[0]
			frame.Reg0084Desc = DescribeReg0084(r84[0])
		}
		if ppcRaw, err := ReadRAM(sess, b, SensorCtxVA+CtxPPCOffset, 16, false); err == nil && len(ppcRaw) == 16 {
			for i := 0; i < 4; i++ {
				frame.CTXPPC[i] = binary.LittleEndian.Uint32(ppcRaw[i*4 : (i+1)*4])
			}
		}
		if ppcRaw, err := ReadRAM(sess, b, SensorShadowVA+CtxPPCOffset, 16, false); err == nil && len(ppcRaw) == 16 {
			for i := 0; i < 4; i++ {
				frame.SHPPC[i] = binary.LittleEndian.Uint32(ppcRaw[i*4 : (i+1)*4])
			}
		}

		// Pull L0 raw Bayer via 0xF068 + 0xF069.
		l0, err := PullRawBuffer(sess, b, RawPullOptions{
			Slot:      l0Slot,
			Mode:      opts.L0Mode,
			ChunkSize: chunkSize,
			Progress:  opts.Progress,
		})
		if err != nil {
			return frame, fmt.Errorf("%s L0 raw pull (slot=%d): %w", state, l0Slot, err)
		}
		if opts.OutDir != "" {
			l0Path := filepath.Join(opts.OutDir, fmt.Sprintf("%s_l0_slot%d.raw", state, l0Slot))
			if err := os.WriteFile(l0Path, l0.Data, 0o644); err != nil {
				return frame, fmt.Errorf("write %s: %w", l0Path, err)
			}
			l0.OutFile = l0Path
		}
		frame.L0 = l0

		// Optional L1 raw pull via 0xF068 + 0xF069 (e.g. --l1-slot 7).
		if opts.L1Slot != 0 {
			l1, err := PullRawBuffer(sess, b, RawPullOptions{
				Slot:      opts.L1Slot,
				Mode:      opts.L1Mode,
				ChunkSize: chunkSize,
				Progress:  opts.Progress,
			})
			if err != nil {
				return frame, fmt.Errorf("%s L1 raw pull (slot=%d): %w", state, opts.L1Slot, err)
			}
			if opts.OutDir != "" {
				l1Path := filepath.Join(opts.OutDir, fmt.Sprintf("%s_l1_slot%d.raw", state, opts.L1Slot))
				if err := os.WriteFile(l1Path, l1.Data, 0o644); err != nil {
					return frame, fmt.Errorf("write %s: %w", l1Path, err)
				}
				l1.OutFile = l1Path
			}
			frame.L1Raw = l1
		}

		// Optional L1 full-resolution SDRAM NEF capture via 0x9207 + 0x941C + 0x1009.
		if opts.CaptureSDRAMNEF {
			sdOpts := opts.SDRAMOpts
			if sdOpts.Progress == nil {
				sdOpts.Progress = opts.Progress
			}
			nef, err := CaptureSDRAMNEF(sess, b, sdOpts)
			if err != nil {
				return frame, fmt.Errorf("%s L1 SDRAM NEF capture: %w", state, err)
			}
			if opts.OutDir != "" {
				nefPath := filepath.Join(opts.OutDir, fmt.Sprintf("%s_l1.nef", state))
				if err := os.WriteFile(nefPath, nef.Data, 0o644); err != nil {
					return frame, fmt.Errorf("write %s: %w", nefPath, err)
				}
				nef.OutFile = nefPath
			}
			frame.L1NEF = nef
		}

		return frame, nil
	}

	lcgFrame, err := applyAndCapture("lcg", lcgPriSv, lcgPriTv, lcgSecSv, lcgSecTv, lcgOps)
	report.LCG = lcgFrame
	if err != nil {
		report.CaptureError = err.Error()
		return report, err
	}

	hcgFrame, err := applyAndCapture("hcg", hcgPriSv, hcgPriTv, hcgSecSv, hcgSecTv, hcgOps)
	report.HCG = hcgFrame
	if err != nil {
		report.CaptureError = err.Error()
		return report, err
	}

	report.Comparison = CompareDGOPair(lcgFrame, hcgFrame)
	return report, nil
}
