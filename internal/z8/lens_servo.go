// SPDX-License-Identifier: Apache-2.0
// Clean-room host-side Nikon Z 8 (v3.12) AF-Servo Trace Capture, Convergence /
// Hunting / DFT / Sensitivity Analyzer, Volatile DRAM param_main Diff & Guarded
// Lab Override, and Bench Step/Sweep Characterization Suite.
//
// Policy (Gate 6G-3): strictly host-side developer CLI/GUI library — zero
// camera-side NKNMOD.BIN AF servo modifications, zero SNOR/flash writes,
// read-only by default, and explicit opt-in (--i-know-what-im-doing) required
// for any volatile DRAM write or bench motor actuation.
package z8

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// ============================================================================
// 1. Verified param_main (0x340 B) Field Registry, Codec, Diff & Guarded Override
// ============================================================================

// ParamMainFieldSpec describes one verified u16 field or array inside 832 B param_main.
type ParamMainFieldSpec struct {
	Name   string `json:"name"`
	Offset int    `json:"offset"`
	Count  int    `json:"count"`
	MinVal int    `json:"min_val"`
	MaxVal int    `json:"max_val"`
	Units  string `json:"units"`
	Desc   string `json:"description"`
}

// ParamMainFields lists all 19 verified Nikon Z 8 v3.12 AF tracking/servo LUT fields
// (offsets verified against SNOR 0x462F1404 & S4 0x40E17A08/0x40E121A8).
var ParamMainFields = []ParamMainFieldSpec{
	{"g5_holdoff_ms", 0x0026, 7, 50, 5000, "ms", "Movie g5 hold-off window (levels 1..7)"},
	{"monotone_dt_ms", 0x0046, 1, 10, 500, "ms", "OLS monotonicity min dt"},
	{"subj_clamp", 0x005C, 1, 0, 1, "bool", "1=clamp a3=4/5->3 on SubjDet, 0=unclamped"},
	{"mult_row0_q8", 0x0062, 5, 32, 1024, "Q8", "a3 depth-jump mult row 0 (256=1.0x)"},
	{"mult_row1_q8", 0x006C, 5, 32, 1024, "Q8", "a3 depth-jump mult row 1 (256=1.0x)"},
	{"mult_row2_q8", 0x0076, 5, 32, 1024, "Q8", "a3 depth-jump mult row 2 (256=1.0x)"},
	{"mult_row3_q8", 0x0080, 5, 32, 1024, "Q8", "a3 depth-jump mult row 3 (256=1.0x)"},
	{"g5_mult_q8", 0x008A, 7, 32, 1024, "Q8", "Movie g5 depth-jump mult (256=1.0x)"},
	{"bg_floor_um", 0x00A4, 5, 50, 10000, "um", "a3 background jump magnitude (positive u16 -> negated in code)"},
	{"area8_bg_um", 0x00AE, 5, 50, 10000, "um", "area==8 background jump magnitude (positive u16)"},
	{"fg_ceil_um", 0x00B8, 5, 50, 10000, "um", "a3 foreground obstacle ceiling (positive u16)"},
	{"area8_fg_um", 0x00C2, 5, 50, 10000, "um", "area==8 foreground ceiling (positive u16)"},
	{"low_conf_abort", 0x0234, 1, 10, 5000, "frames", "Low-confidence count abort threshold"},
	{"ols_min_ms", 0x0260, 1, 50, 1000, "ms", "OLS active-track minimum history floor"},
	{"ols_win_ms", 0x027E, 4, 50, 1500, "ms", "OLS history window by cadence [<16,16..30,31..60,>60 Hz]"},
	{"lead_gain_q8", 0x02BE, 8, 0, 512, "Q8", "Shutter-lag lead-time extrapolation gains (256=1.0x)"},
	{"r2_thr_q8", 0x02E8, 2, 0, 255, "Q8", "OLS Pearson R^2 gates [vel_min, accel_min] (256=1.0)"},
	{"decel_deadband_q8", 0x02EC, 1, 256, 32768, "Q8_um", "Fine deceleration deadband (3840=15.0 um)"},
	{"jump_floor_um", 0x02F0, 1, 50, 5000, "um", "Sudden-jump minimum floor"},
}

var paramMainByName = func() map[string]ParamMainFieldSpec {
	m := make(map[string]ParamMainFieldSpec, len(ParamMainFields))
	for _, f := range ParamMainFields {
		m[f.Name] = f
	}
	return m
}()

// VerifyParamMainTarget checks that *(u64*)0x0A03751398 points inside volatile DRAM
// [0x0A00000000, 0x0A40000000) and starts with "AF\0\0" (0x00004641) magic.
func VerifyParamMainTarget(be LensMemBackend) (uint64, uint64, error) {
	blkVA, err := readU64(be, VAAFParamBlkPtr)
	if err != nil {
		return 0, 0, err
	}
	pmVA := blkVA + ParamMainOffset
	if err := ValidateDRAMWriteBounds(blkVA, int(ParamMainOffset)+ParamMainSize); err != nil {
		return 0, 0, err
	}
	magic, err := readU32(be, blkVA)
	if err != nil {
		return 0, 0, err
	}
	if magic != AFBlkMagic {
		return 0, 0, fmt.Errorf(
			"%w: tuning block at 0x%010X has magic 0x%08X, expected 0x%08X ('AF\\0\\0')",
			ErrLensSafetyBlock, blkVA, magic, AFBlkMagic,
		)
	}
	return blkVA, pmVA, nil
}

// DecodeParamMainBytes decodes all 19 verified fields from an 832-byte param_main buffer.
func DecodeParamMainBytes(buf []byte) (map[string]any, error) {
	if len(buf) < ParamMainSize {
		return nil, fmt.Errorf("param_main buffer too short: %d < %d", len(buf), ParamMainSize)
	}
	le := binary.LittleEndian
	out := make(map[string]any, len(ParamMainFields))
	for _, f := range ParamMainFields {
		if f.Count == 1 {
			out[f.Name] = int(le.Uint16(buf[f.Offset : f.Offset+2]))
		} else {
			arr := make([]int, f.Count)
			for i := 0; i < f.Count; i++ {
				arr[i] = int(le.Uint16(buf[f.Offset+i*2 : f.Offset+i*2+2]))
			}
			out[f.Name] = arr
		}
	}
	return out, nil
}

// ParamMainFieldDiff records one differing field between live DRAM and SNOR stock defaults.
type ParamMainFieldDiff struct {
	Stock  any    `json:"stock"`
	Live   any    `json:"live"`
	Offset string `json:"offset"`
	Units  string `json:"units"`
}

// ParamMainDiff is the structured output of `nknopen z8 lens servo-read` / read-only `servo-lab`.
type ParamMainDiff struct {
	ParamMainVA      string                        `json:"param_main_va,omitempty"`
	Identical        bool                          `json:"identical"`
	ChangedByteCount int                           `json:"changed_byte_count"`
	ChangedFields    map[string]ParamMainFieldDiff `json:"changed_fields"`
	Live             map[string]any                `json:"live"`
	Stock            map[string]any                `json:"stock"`
}

func paramValuesEqual(a, b any) bool {
	switch av := a.(type) {
	case int:
		bv, ok := b.(int)
		return ok && av == bv
	case []int:
		bv, ok := b.([]int)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if av[i] != bv[i] {
				return false
			}
		}
		return true
	default:
		return fmt.Sprint(a) == fmt.Sprint(b)
	}
}

// DiffParamMain compares live volatile DRAM param_main against SNOR stock bytes.
func DiffParamMain(liveBytes, stockBytes []byte) (*ParamMainDiff, error) {
	liveDec, err := DecodeParamMainBytes(liveBytes)
	if err != nil {
		return nil, err
	}
	stockDec, err := DecodeParamMainBytes(stockBytes)
	if err != nil {
		return nil, err
	}
	changed := make(map[string]ParamMainFieldDiff)
	for _, f := range ParamMainFields {
		if !paramValuesEqual(liveDec[f.Name], stockDec[f.Name]) {
			changed[f.Name] = ParamMainFieldDiff{
				Stock:  stockDec[f.Name],
				Live:   liveDec[f.Name],
				Offset: fmt.Sprintf("+0x%04X", f.Offset),
				Units:  f.Units,
			}
		}
	}
	rawDiff := 0
	for i := 0; i < ParamMainSize; i++ {
		if liveBytes[i] != stockBytes[i] {
			rawDiff++
		}
	}
	return &ParamMainDiff{
		Identical:        rawDiff == 0,
		ChangedByteCount: rawDiff,
		ChangedFields:    changed,
		Live:             liveDec,
		Stock:            stockDec,
	}, nil
}

// ParamLabApplied describes one validated override applied to a param_main copy.
type ParamLabApplied struct {
	Field  string `json:"field"`
	Offset int    `json:"offset"`
	Value  *int   `json:"value,omitempty"`
	Values []int  `json:"values,omitempty"`
}

// ParseLabOverrides parses `field=val`, `field=v0,v1,...`, or `field[idx]=val`
// overrides with strict range & unsigned bounds enforcement.
func ParseLabOverrides(specs []string, baseBytes []byte) ([]byte, []ParamLabApplied, error) {
	if len(baseBytes) < ParamMainSize {
		return nil, nil, fmt.Errorf("base param_main too short (%d < %d)", len(baseBytes), ParamMainSize)
	}
	out := append([]byte(nil), baseBytes[:ParamMainSize]...)
	le := binary.LittleEndian
	applied := make([]ParamLabApplied, 0, len(specs))

	for _, rawSpec := range specs {
		lhs, rhs, ok := strings.Cut(rawSpec, "=")
		if !ok {
			return nil, nil, fmt.Errorf("override must be field=val or field[idx]=val, got %q", rawSpec)
		}
		lhs = strings.TrimSpace(lhs)
		rhs = strings.TrimSpace(rhs)

		fname := lhs
		idxSel := -1
		if br := strings.IndexByte(lhs, '['); br >= 0 && strings.HasSuffix(lhs, "]") {
			fname = strings.TrimSpace(lhs[:br])
			idxStr := strings.TrimSpace(lhs[br+1 : len(lhs)-1])
			iv, err := strconv.ParseInt(idxStr, 0, 32)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid index in %q: %v", rawSpec, err)
			}
			idxSel = int(iv)
		}

		spec, exists := paramMainByName[fname]
		if !exists {
			names := make([]string, 0, len(ParamMainFields))
			for _, f := range ParamMainFields {
				names = append(names, f.Name)
			}
			sort.Strings(names)
			return nil, nil, fmt.Errorf("unknown param_main field %q; valid: %s", fname, strings.Join(names, ", "))
		}

		if idxSel >= 0 {
			if idxSel >= spec.Count {
				return nil, nil, fmt.Errorf("%s[%d] out of range 0..%d", fname, idxSel, spec.Count-1)
			}
			val64, err := strconv.ParseInt(rhs, 0, 32)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid integer for %s[%d]: %q", fname, idxSel, rhs)
			}
			val := int(val64)
			if val < spec.MinVal || val > spec.MaxVal {
				return nil, nil, fmt.Errorf("%s[%d]=%d outside safe bounds [%d, %d] (%s)",
					fname, idxSel, val, spec.MinVal, spec.MaxVal, spec.Units)
			}
			off := spec.Offset + idxSel*2
			le.PutUint16(out[off:off+2], uint16(val))
			vCopy := val
			applied = append(applied, ParamLabApplied{
				Field:  fmt.Sprintf("%s[%d]", fname, idxSel),
				Offset: off,
				Value:  &vCopy,
			})
		} else {
			toks := strings.Split(rhs, ",")
			vals := make([]int, 0, len(toks))
			for _, tok := range toks {
				t := strings.TrimSpace(tok)
				if t == "" {
					continue
				}
				v64, err := strconv.ParseInt(t, 0, 32)
				if err != nil {
					return nil, nil, fmt.Errorf("invalid integer %q for %s", t, fname)
				}
				vals = append(vals, int(v64))
			}
			if len(vals) == 1 && spec.Count > 1 {
				bcast := vals[0]
				vals = make([]int, spec.Count)
				for i := range vals {
					vals[i] = bcast
				}
			}
			if len(vals) != spec.Count {
				return nil, nil, fmt.Errorf("%s expects %d value(s) (or 1 broadcast), got %d", fname, spec.Count, len(vals))
			}
			for i, val := range vals {
				if val < spec.MinVal || val > spec.MaxVal {
					return nil, nil, fmt.Errorf("%s[%d]=%d outside safe bounds [%d, %d] (%s)",
						fname, i, val, spec.MinVal, spec.MaxVal, spec.Units)
				}
				off := spec.Offset + i*2
				le.PutUint16(out[off:off+2], uint16(val))
			}
			applied = append(applied, ParamLabApplied{
				Field:  fname,
				Offset: spec.Offset,
				Values: vals,
			})
		}
	}
	return out, applied, nil
}

// ServoLabBackup matches schema nknopen.z8.servo_lab_backup.v1 from z8_lens_af_devtools.py.
type ServoLabBackup struct {
	Schema      string `json:"schema"`
	SavedAt     string `json:"saved_at"`
	ParamMainVA string `json:"param_main_va"`
	Length      int    `json:"length"`
	DataB64     string `json:"data_b64"`
}

// SaveServoLabBackup writes a mandatory pre-write backup of volatile DRAM param_main.
func SaveServoLabBackup(pmVA uint64, origBytes []byte, backupDir string) (string, error) {
	if strings.TrimSpace(backupDir) == "" {
		backupDir = os.TempDir()
	}
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	fname := fmt.Sprintf("z8_servo_lab_backup_%s_%06d.json", now.Format("20060102_150405"), now.Nanosecond()/1000)
	path := filepath.Join(backupDir, fname)
	doc := ServoLabBackup{
		Schema:      "nknopen.z8.servo_lab_backup.v1",
		SavedAt:     now.Format(time.RFC3339),
		ParamMainVA: fmt.Sprintf("0x%010X", pmVA),
		Length:      len(origBytes),
		DataB64:     base64.StdEncoding.EncodeToString(origBytes),
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// LoadServoLabBackup parses a saved nknopen.z8.servo_lab_backup.v1 JSON file.
func LoadServoLabBackup(path string) (uint64, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, nil, err
	}
	var doc ServoLabBackup
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, nil, err
	}
	data, err := base64.StdEncoding.DecodeString(doc.DataB64)
	if err != nil {
		return 0, nil, err
	}
	if len(data) != ParamMainSize {
		return 0, nil, fmt.Errorf("backup payload length %d != %d", len(data), ParamMainSize)
	}
	va, _ := strconv.ParseUint(doc.ParamMainVA, 0, 64)
	return va, data, nil
}

// ReadStockParamMain reads factory stock param_main from live SNOR (0x462F1404) or optional snorBinPath.
func ReadStockParamMain(be LensMemBackend, snorBinPath string) ([]byte, error) {
	if b := readTry(be, SNORParamMainVA, uint32(ParamMainSize)); b != nil {
		return b, nil
	}
	if strings.TrimSpace(snorBinPath) != "" {
		raw, err := os.ReadFile(snorBinPath)
		if err != nil {
			return nil, err
		}
		off := int(SNORParamMainVA - Z8SegSNORBaseVA)
		if off < 0 || off+ParamMainSize > len(raw) {
			return nil, fmt.Errorf("SNOR file %s too small (%d B)", snorBinPath, len(raw))
		}
		return append([]byte(nil), raw[off:off+ParamMainSize]...), nil
	}
	return nil, fmt.Errorf("%w: cannot read SNOR stock param_main (0x%08X); pass --snor-bin if needed", ErrLensMemAccess, SNORParamMainVA)
}

// FormatParamMainDiff renders a concise human-readable diff of live DRAM vs SNOR stock.
func FormatParamMainDiff(d *ParamMainDiff, showAll bool) string {
	if d == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== servo-read / servo-lab Read-Only Diff (live %s vs SNOR 0x%08X) ===\n", d.ParamMainVA, SNORParamMainVA)
	if d.Identical {
		sb.WriteString("  Status: 100% IDENTICAL to Nikon v3.12 stock defaults.\n")
	} else {
		fmt.Fprintf(&sb, "  Status: MODIFIED (%d differing bytes across %d field(s))\n", d.ChangedByteCount, len(d.ChangedFields))
		keys := make([]string, 0, len(d.ChangedFields))
		for k := range d.ChangedFields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			c := d.ChangedFields[k]
			fmt.Fprintf(&sb, "    %-20s (%s): stock=%v -> live=%v [%s]\n", k, c.Offset, c.Stock, c.Live, c.Units)
		}
	}
	if showAll {
		sb.WriteString("  All 19 verified param_main fields:\n")
		for _, f := range ParamMainFields {
			fmt.Fprintf(&sb, "    %-18s +0x%04X [%4d..%-5d %-5s] live=%v\n",
				f.Name, f.Offset, f.MinVal, f.MaxVal, f.Units, d.Live[f.Name])
		}
	}
	return sb.String()
}

// ============================================================================
// 2. High-Rate Trace Capture & Convergence / Hunting / Sensitivity Analyzer
// ============================================================================

// ServoTraceSample matches one sample row in nknopen.z8.lens_af_trace.v1.
type ServoTraceSample struct {
	TMs             float64  `json:"t_ms"`
	EncPos          int32    `json:"enc_pos"`
	TargetPos       int32    `json:"target_pos"`
	DefocusUM       *float64 `json:"defocus_um"`
	PDAFGrade       uint16   `json:"pdaf_grade"`
	PDAFRawGrade    uint16   `json:"pdaf_raw_grade"`
	WinValid        bool     `json:"win_valid"`
	MotorBusy       bool     `json:"motor_busy"`
	AFState         uint8    `json:"af_state"`
	AFDriveMode     uint8    `json:"af_drive_mode"`
	ActiveCookie    uint8    `json:"active_cookie"`
	HotlineCookie   uint8    `json:"hotline_cookie"`
	HotlineSeq      uint8    `json:"hotline_seq"`
	HotlineAlignErr uint16   `json:"hotline_align_err"`
	LensFSMState    uint32   `json:"lens_fsm_state"`
	IPCLastErr      uint8    `json:"ipc_last_err"`
	SensC           int32    `json:"sens_c"`
	OLSR2           *float64 `json:"ols_r2"`
	ConfPct         *uint8   `json:"conf_pct"`
}

// SampleTraceTick reads the minimal hot-set telemetry for one high-rate trace tick (100% read-only).
func SampleTraceTick(be LensMemBackend, t0 time.Time, sensPtr, olsBlkPtr, confPtr uint64) (ServoTraceSample, error) {
	tMs := round2(float64(time.Since(t0).Nanoseconds()) / 1e6)
	encPos, err := readS32(be, VAHotlinePosCache)
	if err != nil {
		return ServoTraceSample{}, err
	}
	le := binary.LittleEndian
	curDrvRaw, err := be.Read(VAAFCurDrive, 16)
	if err != nil {
		return ServoTraceSample{}, err
	}
	targetPos := int32(le.Uint32(curDrvRaw[4:8]))
	synthRaw, err := be.Read(VAAFSynthRec, 0x14)
	if err != nil {
		return ServoTraceSample{}, err
	}
	afState := synthRaw[0x03]
	driveMode := synthRaw[0x04]

	winValid, _ := readU8(be, VAPDAFWinValid)
	winCol, _ := readS16(be, VAPDAFWinCol)
	winRow, _ := readS16(be, VAPDAFWinRow)
	if winCol < 0 || int(winCol) >= PDAFCols || winRow < 0 || int(winRow) >= PDAFRows {
		winCol = int16(PDAFCols / 2)
		winRow = int16(PDAFRows / 2)
	}
	widx := uint64(int(winRow)*PDAFCols + int(winCol))
	dQ8, _ := readS32(be, VAPDAFDefocus+widx*4)
	pgrade, _ := readU16(be, VAPDAFPackedGrade+widx*2)
	ugrade, _ := readU16(be, VAPDAFRawGrade+widx*2)
	var defocusUM *float64
	if dQ8 != PDAFInvalid {
		v := round2(float64(dQ8) / 256.0)
		defocusUM = &v
	}

	hotRaw, err := be.Read(VAAFHotlineCopy, uint32(HotlinePacketBytes))
	if err != nil {
		return ServoTraceSample{}, err
	}
	hotPkt, err := DecodeHotlinePacket(hotRaw)
	if err != nil {
		return ServoTraceSample{}, err
	}
	hotErr, _ := readU16(be, VAAFHotlineErr)
	fsmState, _ := readU32(be, VALensFSMState)
	activeCookie, _ := readU8(be, VALensActiveCmd+0x18)
	ipcErr, _ := readU8(be, VAIPCLastErr)

	var sensC int32
	if sensPtr != 0 {
		sensC, _ = readS32(be, sensPtr+8)
	}
	var olsR2 *float64
	if olsBlkPtr != 0 {
		if tail := readTry(be, olsBlkPtr+0x19E4, 8); tail != nil {
			r2Raw := int32(le.Uint32(tail[4:8]))
			if r2Raw != PDAFInvalid {
				v := round3(float64(r2Raw) / 256.0)
				olsR2 = &v
			}
		}
	}
	var confPct *uint8
	if confPtr != 0 {
		if cb := readTry(be, confPtr, 1); cb != nil {
			v := cb[0]
			confPct = &v
		}
	}

	return ServoTraceSample{
		TMs:             tMs,
		EncPos:          encPos,
		TargetPos:       targetPos,
		DefocusUM:       defocusUM,
		PDAFGrade:       pgrade,
		PDAFRawGrade:    ugrade,
		WinValid:        winValid != 0,
		MotorBusy:       hotPkt.Hot6Bits.MotorMoving != 0,
		AFState:         afState,
		AFDriveMode:     driveMode,
		ActiveCookie:    activeCookie,
		HotlineCookie:   hotPkt.AcceptedCookie,
		HotlineSeq:      hotPkt.Seq,
		HotlineAlignErr: hotErr,
		LensFSMState:    fsmState,
		IPCLastErr:      ipcErr,
		SensC:           sensC,
		OLSR2:           olsR2,
		ConfPct:         confPct,
	}, nil
}

// ServoStepEvent summarizes one detected target step transition in a trace.
type ServoStepEvent struct {
	TStartMs            float64  `json:"t_start_ms"`
	StartEnc            int      `json:"start_enc"`
	GoalEnc             int      `json:"goal_enc"`
	StepAmp             int      `json:"step_amp"`
	OnsetLagMs          *float64 `json:"onset_lag_ms"`
	RiseTimeMs          *float64 `json:"rise_time_ms"`
	SettleTimeMs        *float64 `json:"settle_time_ms"`
	OvershootSteps      float64  `json:"overshoot_steps"`
	OvershootPct        float64  `json:"overshoot_pct"`
	FinalSteadyErrSteps float64  `json:"final_steady_err_steps"`
}

// ServoHuntingMetrics holds zero-crossing and Hann-windowed DFT limit-cycle metrics.
type ServoHuntingMetrics struct {
	Detected      bool     `json:"detected"`
	FreqHz        *float64 `json:"freq_hz"`
	DFTPeakHz     *float64 `json:"dft_peak_hz"`
	DFTDominance  float64  `json:"dft_dominance"`
	ZeroCrossings int      `json:"zero_crossings"`
	Pk2PkSteps    float64  `json:"pk2pk_steps"`
}

// ServoStictionMetrics holds deadband and reversal turnaround deadtime metrics.
type ServoStictionMetrics struct {
	EmpiricalDeadbandSteps float64   `json:"empirical_deadband_steps"`
	ReversalLagsMs         []float64 `json:"reversal_lags_ms"`
	MaxReversalLagMs       float64   `json:"max_reversal_lag_ms"`
}

// ServoSensitivityCal compares empirical optical um/step against body c-derived 256000/c.
type ServoSensitivityCal struct {
	EmpiricalUMPerStep *float64 `json:"empirical_um_per_step"`
	BodyUMPerStep      *float64 `json:"body_um_per_step"`
	GainRatio          *float64 `json:"gain_ratio"`
	RegressionPairs    int      `json:"regression_pairs"`
}

// ServoIntegrityCounters tallies hotline, FSM, SPI3 IPC, PDAF, and OLS R^2 health.
type ServoIntegrityCounters struct {
	HotlineAlignErrTicks int      `json:"hotline_align_err_ticks"`
	LensFSMDropTicks     int      `json:"lens_fsm_drop_ticks"`
	IPCErrTicks          int      `json:"ipc_err_ticks"`
	PDAFLowOrRejTicks    int      `json:"pdaf_low_or_rej_ticks"`
	OLSR2Min             *float64 `json:"ols_r2_min"`
}

// ServoDiagnosis is one actionable root-cause finding for E->Z adapter firmware.
type ServoDiagnosis struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// ServoTraceAnalysis matches the analysis output of scripts/z8_lens_af_devtools.py.
type ServoTraceAnalysis struct {
	Error                  string                 `json:"error,omitempty"`
	SampleCount            int                    `json:"sample_count"`
	DurationMs             float64                `json:"duration_ms"`
	EffectiveHz            float64                `json:"effective_hz"`
	Steps                  []ServoStepEvent       `json:"steps"`
	PeakOvershootPct       float64                `json:"peak_overshoot_pct"`
	Hunting                ServoHuntingMetrics    `json:"hunting"`
	StictionAndReversal    ServoStictionMetrics   `json:"stiction_and_reversal"`
	SensitivityCalibration ServoSensitivityCal    `json:"sensitivity_calibration"`
	Integrity              ServoIntegrityCounters `json:"integrity"`
	Diagnoses              []ServoDiagnosis       `json:"diagnoses"`
}

// ServoTraceFile matches schema nknopen.z8.lens_af_trace.v1 (interoperable with Python).
type ServoTraceFile struct {
	Schema     string              `json:"schema"`
	CapturedAt string              `json:"captured_at"`
	Analysis   *ServoTraceAnalysis `json:"analysis"`
	Samples    []ServoTraceSample  `json:"samples"`
}

func estimateDominantFreqHz(tMs, x []float64, minHz, maxHz float64) (*float64, float64) {
	n := len(x)
	if n < 8 {
		return nil, 0
	}
	dtS := (tMs[n-1] - tMs[0]) / (1000.0 * float64(n-1))
	if dtS <= 0 {
		return nil, 0
	}
	nyq := 0.5 / dtS
	hiHz := math.Min(maxHz, nyq*0.9)
	if hiHz <= minHz {
		return nil, 0
	}
	var sum float64
	for _, v := range x {
		sum += v
	}
	mean := sum / float64(n)
	var varX float64
	xw := make([]float64, n)
	for i := 0; i < n; i++ {
		xc := x[i] - mean
		varX += xc * xc
		w := 0.5 * (1.0 - math.Cos(2.0*math.Pi*float64(i)/float64(n-1)))
		xw[i] = xc * w
	}
	if varX <= 1e-9 {
		return nil, 0
	}
	const steps = 80
	var bestF float64
	haveBest := false
	bestP := -1.0
	totalP := 0.0
	for k := 0; k <= steps; k++ {
		f := minHz + (hiHz-minHz)*(float64(k)/float64(steps))
		omega := 2.0 * math.Pi * f
		var re, im float64
		for i := 0; i < n; i++ {
			ang := omega * ((tMs[i] - tMs[0]) / 1000.0)
			re += xw[i] * math.Cos(ang)
			im -= xw[i] * math.Sin(ang)
		}
		p := re*re + im*im
		totalP += p
		if p > bestP {
			bestP = p
			bestF = f
			haveBest = true
		}
	}
	dom := 0.0
	if totalP > 0 {
		dom = round2(bestP / (totalP / float64(steps+1)))
	}
	if !haveBest {
		return nil, dom
	}
	bf := round2(bestF)
	return &bf, dom
}

// AnalyzeServoTrace computes step response, limit-cycle hunting, stiction/reversal
// deadtime, empirical um/step calibration, bus integrity, and adapter root-cause diagnoses.
func AnalyzeServoTrace(samples []ServoTraceSample, settleTolSteps, minStepSteps float64) *ServoTraceAnalysis {
	n := len(samples)
	if n < 3 {
		return &ServoTraceAnalysis{
			Error:       "insufficient samples (need >= 3)",
			SampleCount: n,
			Steps:       []ServoStepEvent{},
			Diagnoses:   []ServoDiagnosis{},
		}
	}
	if settleTolSteps <= 0 {
		settleTolSteps = 2.0
	}
	if minStepSteps <= 0 {
		minStepSteps = 10.0
	}

	tMs := make([]float64, n)
	enc := make([]float64, n)
	tgt := make([]float64, n)
	errArr := make([]float64, n)
	for i, s := range samples {
		tMs[i] = s.TMs
		enc[i] = float64(s.EncPos)
		tgt[i] = float64(s.TargetPos)
		errArr[i] = enc[i] - tgt[i]
	}
	durMs := math.Max(0, tMs[n-1]-tMs[0])
	actualHz := 0.0
	if durMs > 0 {
		actualHz = round2(float64(n-1) * 1000.0 / durMs)
	}

	// 1. Step-response segmentation
	var stepStarts []int
	for i := 1; i < n; i++ {
		if math.Abs(tgt[i]-tgt[i-1]) >= minStepSteps {
			stepStarts = append(stepStarts, i)
		}
	}
	stepEvents := make([]ServoStepEvent, 0, len(stepStarts))
	maxOver := 0.0
	for sIdx, i0 := range stepStarts {
		i1 := n
		if sIdx+1 < len(stepStarts) {
			i1 = stepStarts[sIdx+1]
		}
		startEnc := enc[i0-1]
		goalEnc := tgt[i0]
		amp := goalEnc - startEnc
		if math.Abs(amp) < minStepSteps {
			continue
		}
		sgn := 1.0
		if amp < 0 {
			sgn = -1.0
		}
		tStart := tMs[i0]
		var onsetMs, t10Ms, t90Ms *float64
		maxOverSteps := 0.0
		for j := i0; j < i1; j++ {
			prog := sgn * (enc[j] - startEnc)
			if onsetMs == nil && prog >= 1.0 {
				v := round2(tMs[j] - tStart)
				onsetMs = &v
			}
			if t10Ms == nil && prog >= 0.10*math.Abs(amp) {
				v := tMs[j] - tStart
				t10Ms = &v
			}
			if t90Ms == nil && prog >= 0.90*math.Abs(amp) {
				v := tMs[j] - tStart
				t90Ms = &v
			}
			over := sgn * (enc[j] - goalEnc)
			if over > maxOverSteps {
				maxOverSteps = over
			}
		}
		var riseMs *float64
		if t10Ms != nil && t90Ms != nil {
			v := round2(*t90Ms - *t10Ms)
			riseMs = &v
		}
		var settleMs *float64
		for j := i0; j < i1; j++ {
			ok := true
			for k := j; k < i1; k++ {
				if math.Abs(enc[k]-goalEnc) > settleTolSteps {
					ok = false
					break
				}
			}
			if ok {
				v := round2(tMs[j] - tStart)
				settleMs = &v
				break
			}
		}
		overPct := round2((maxOverSteps / math.Abs(amp)) * 100.0)
		if overPct > maxOver {
			maxOver = overPct
		}
		stepEvents = append(stepEvents, ServoStepEvent{
			TStartMs:            round2(tStart),
			StartEnc:            int(math.Round(startEnc)),
			GoalEnc:             int(math.Round(goalEnc)),
			StepAmp:             int(math.Round(amp)),
			OnsetLagMs:          onsetMs,
			RiseTimeMs:          riseMs,
			SettleTimeMs:        settleMs,
			OvershootSteps:      round2(maxOverSteps),
			OvershootPct:        overPct,
			FinalSteadyErrSteps: round2(enc[i1-1] - goalEnc),
		})
	}

	// 2. Limit-cycle hunting detection (zero crossings + Hann-windowed DFT)
	oscStart := 0
	if len(stepStarts) > 0 {
		oscStart = stepStarts[len(stepStarts)-1]
	}
	if len(stepEvents) > 0 && stepEvents[len(stepEvents)-1].RiseTimeMs != nil {
		lastEv := stepEvents[len(stepEvents)-1]
		onset := 0.0
		if lastEv.OnsetLagMs != nil {
			onset = *lastEv.OnsetLagMs
		}
		tAfterRise := lastEv.TStartMs + onset + *lastEv.RiseTimeMs
		for idx := oscStart; idx < n; idx++ {
			if tMs[idx] >= tAfterRise {
				oscStart = idx
				break
			}
		}
	}
	tOsc := tMs[oscStart:]
	eOsc := errArr[oscStart:]
	meanE := 0.0
	minE, maxE := 0.0, 0.0
	if len(eOsc) > 0 {
		minE, maxE = eOsc[0], eOsc[0]
		for _, v := range eOsc {
			meanE += v
			if v < minE {
				minE = v
			}
			if v > maxE {
				maxE = v
			}
		}
		meanE /= float64(len(eOsc))
	}
	oscPk2Pk := round2(maxE - minE)
	zeroCrossings := 0
	prevSign := 0
	for _, v := range eOsc {
		d := v - meanE
		if math.Abs(d) < 0.75 {
			continue
		}
		curSign := 1
		if d < 0 {
			curSign = -1
		}
		if prevSign != 0 && curSign != prevSign {
			zeroCrossings++
		}
		prevSign = curSign
	}
	dftHz, dftDom := estimateDominantFreqHz(tOsc, eOsc, 0.5, 25.0)
	oscDurS := 0.0
	if len(tOsc) >= 2 {
		oscDurS = (tOsc[len(tOsc)-1] - tOsc[0]) / 1000.0
	}
	var zcHz *float64
	if oscDurS > 0.05 && zeroCrossings >= 2 {
		v := round2(float64(zeroCrossings) / (2.0 * oscDurS))
		zcHz = &v
	}
	huntingDetected := zeroCrossings >= 4 && oscPk2Pk >= 4.0
	var huntingFreqHz *float64
	if huntingDetected {
		if dftHz != nil && dftDom >= 2.5 {
			huntingFreqHz = dftHz
		} else {
			huntingFreqHz = zcHz
		}
	}

	// 3. Direction-reversal turnaround deadtime & stiction deadband
	reversalLags := make([]float64, 0)
	maxRevLag := 0.0
	prevCmdDir := 0
	for i := 1; i < n; i++ {
		cmdDelta := tgt[i] - enc[i-1]
		curDir := 0
		if cmdDelta > 2.0 {
			curDir = 1
		} else if cmdDelta < -2.0 {
			curDir = -1
		}
		if prevCmdDir != 0 && curDir != 0 && curDir != prevCmdDir {
			for j := i; j < n; j++ {
				if float64(curDir)*(enc[j]-enc[i-1]) >= 1.0 {
					lag := round2(tMs[j] - tMs[i])
					reversalLags = append(reversalLags, lag)
					if lag > maxRevLag {
						maxRevLag = lag
					}
					break
				}
			}
		}
		if curDir != 0 {
			prevCmdDir = curDir
		}
	}
	empDeadband := round2(math.Abs(errArr[n-1]))
	haveDeadband := false
	for i := 0; i < n; i++ {
		if !samples[i].MotorBusy && (samples[i].AFState == 0 || samples[i].AFState == 1) {
			ae := round2(math.Abs(errArr[i]))
			if !haveDeadband || ae > empDeadband {
				empDeadband = ae
				haveDeadband = true
			}
		}
	}

	// 4. Empirical um/step calibration vs body 256000/c
	var sumXX, sumXY float64
	pairCnt := 0
	for i := 1; i < n; i++ {
		s0, s1 := samples[i-1], samples[i]
		if s0.DefocusUM == nil || s1.DefocusUM == nil {
			continue
		}
		if (s0.PDAFGrade != 0 && s0.PDAFGrade != 4) || (s1.PDAFGrade != 0 && s1.PDAFGrade != 4) {
			continue
		}
		de := float64(s1.EncPos - s0.EncPos)
		dd := *s1.DefocusUM - *s0.DefocusUM
		if math.Abs(de) >= 2.0 && math.Abs(dd) >= 1.0 {
			sumXX += de * de
			sumXY += de * (-dd)
			pairCnt++
		}
	}
	var empUMPerStep *float64
	if pairCnt >= 2 && sumXX > 0 {
		if slope := sumXY / sumXX; slope > 0 {
			v := round4(slope)
			empUMPerStep = &v
		}
	}
	var sensSum float64
	var sensCnt int
	for _, s := range samples {
		if s.SensC > 0 {
			sensSum += float64(s.SensC)
			sensCnt++
		}
	}
	var bodyUMPerStep, gainRatio *float64
	if sensCnt > 0 {
		b := round4(256000.0 / (sensSum / float64(sensCnt)))
		bodyUMPerStep = &b
		if empUMPerStep != nil && b > 0 {
			r := round3(*empUMPerStep / b)
			gainRatio = &r
		}
	}

	// 5. Bus, hotline, PDAF & OLS integrity counters
	hotErrTicks, fsmDropTicks, ipcErrTicks, pdafLowRej := 0, 0, 0, 0
	var r2Min *float64
	for _, s := range samples {
		if s.HotlineAlignErr != 0 {
			hotErrTicks++
		}
		if s.LensFSMState != 0 && s.LensFSMState != 10 {
			fsmDropTicks++
		}
		if s.IPCLastErr != 0 {
			ipcErrTicks++
		}
		if s.PDAFGrade == 10 || s.PDAFGrade == 15 || s.DefocusUM == nil {
			pdafLowRej++
		}
		if s.OLSR2 != nil {
			if r2Min == nil || *s.OLSR2 < *r2Min {
				v := round3(*s.OLSR2)
				r2Min = &v
			}
		}
	}

	// 6. Actionable root-cause diagnosis for E->Z adapter firmware
	diagnoses := make([]ServoDiagnosis, 0)
	if gainRatio != nil && (*gainRatio > 1.25 || *gainRatio < 0.75) {
		kind := "UNDER-SENSITIVE (sluggish creeping)"
		if *gainRatio > 1.25 {
			kind = "OVER-SENSITIVE (overshoot/hunting risk)"
		}
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "SENSITIVITY_GAIN_MISMATCH",
			Severity: "HIGH",
			Detail: fmt.Sprintf(
				"Empirical %.4f um/step vs body c-derived %.4f um/step (ratio %.2fx -> %s); check adapter focus sensitivity / encoder scale.",
				*empUMPerStep, *bodyUMPerStep, *gainRatio, kind,
			),
		})
	}
	if huntingDetected {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "LIMIT_CYCLE_HUNTING",
			Severity: "HIGH",
			Detail: fmt.Sprintf(
				"Sustained oscillation detected: freq=%s Hz, pk2pk=%.1f steps (%d zero-crossings); check hotline cz_disp latency, HOT6 busy-bit lag, or excess step gain.",
				fmtFloatPtr(huntingFreqHz, 2, "-"), oscPk2Pk, zeroCrossings,
			),
		})
	}
	if maxOver >= 15.0 {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "STEP_OVERSHOOT",
			Severity: "MEDIUM",
			Detail:   fmt.Sprintf("Peak step overshoot %.1f%% (>=15%%); check 0x70 B2/0xE4 decel ramp & 0x70 E3/0xE0 stop braking.", maxOver),
		})
	}
	if maxRevLag >= 18.0 {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "REVERSAL_STICTION_LAG",
			Severity: "MEDIUM",
			Detail:   fmt.Sprintf("Direction-reversal turnaround lag reached %.1f ms; check ETZ_STRICT_STOP pre-brake window & gear backlash compensation.", maxRevLag),
		})
	}
	if r2Min != nil && *r2Min < 0.195 {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "OLS_R2_COLLAPSE",
			Severity: "MEDIUM",
			Detail:   fmt.Sprintf("OLS linearity R^2 dropped to %.3f (< 50/256=0.195 velocity gate); AF-C drops out of predictive mode.", *r2Min),
		})
	}
	if hotErrTicks > 0 {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "HOTLINE_ALIGN_FAULT",
			Severity: "HIGH",
			Detail:   fmt.Sprintf("1 kHz SPI1 hotline alignment fault observed on %d/%d ticks (0x0A037E56C0 != 0).", hotErrTicks, n),
		})
	}
	if fsmDropTicks > 0 || ipcErrTicks > 0 {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "SPI3_BUS_OR_FSM_DROP",
			Severity: "HIGH",
			Detail:   fmt.Sprintf("LensService FSM != 10 on %d ticks, IPC err on %d ticks (focus cmds dropped).", fsmDropTicks, ipcErrTicks),
		})
	}
	if float64(pdafLowRej) > float64(n)*0.4 {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "PDAF_GRADE_STARVATION",
			Severity: "MEDIUM",
			Detail:   fmt.Sprintf("PDAF winning cell low-conf/rejected on %d/%d ticks; verify CMD 0x12 exit-pupil/Av metadata.", pdafLowRej, n),
		})
	}
	if len(diagnoses) == 0 {
		diagnoses = append(diagnoses, ServoDiagnosis{
			Code:     "HEALTHY_CONVERGENCE",
			Severity: "INFO",
			Detail:   "Clean convergence: no hunting, overshoot <15%, no bus/hotline faults.",
		})
	}

	return &ServoTraceAnalysis{
		SampleCount:      n,
		DurationMs:       round2(durMs),
		EffectiveHz:      actualHz,
		Steps:            stepEvents,
		PeakOvershootPct: round2(maxOver),
		Hunting: ServoHuntingMetrics{
			Detected:      huntingDetected,
			FreqHz:        huntingFreqHz,
			DFTPeakHz:     dftHz,
			DFTDominance:  dftDom,
			ZeroCrossings: zeroCrossings,
			Pk2PkSteps:    oscPk2Pk,
		},
		StictionAndReversal: ServoStictionMetrics{
			EmpiricalDeadbandSteps: empDeadband,
			ReversalLagsMs:         reversalLags,
			MaxReversalLagMs:       round2(maxRevLag),
		},
		SensitivityCalibration: ServoSensitivityCal{
			EmpiricalUMPerStep: empUMPerStep,
			BodyUMPerStep:      bodyUMPerStep,
			GainRatio:          gainRatio,
			RegressionPairs:    pairCnt,
		},
		Integrity: ServoIntegrityCounters{
			HotlineAlignErrTicks: hotErrTicks,
			LensFSMDropTicks:     fsmDropTicks,
			IPCErrTicks:          ipcErrTicks,
			PDAFLowOrRejTicks:    pdafLowRej,
			OLSR2Min:             r2Min,
		},
		Diagnoses: diagnoses,
	}
}

// FormatTraceAnalysis renders a compact terminal summary of ServoTraceAnalysis.
func FormatTraceAnalysis(rep *ServoTraceAnalysis) string {
	if rep == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== AF Servo Convergence & Hunting Analysis (%d samples, %.2f ms @ %.2f Hz) ===\n",
		rep.SampleCount, rep.DurationMs, rep.EffectiveHz)
	if rep.Error != "" {
		fmt.Fprintf(&sb, "  ERROR: %s\n", rep.Error)
		return sb.String()
	}
	fmt.Fprintf(&sb, "  Steps detected : %d | Peak overshoot: %.2f%%\n", len(rep.Steps), rep.PeakOvershootPct)
	for i, ev := range rep.Steps {
		fmt.Fprintf(&sb, "    step[%d] t=%.2fms %d->%d (%+d) onset=%sms rise=%sms settle=%sms over=%.2f%% err=%+.1f\n",
			i, ev.TStartMs, ev.StartEnc, ev.GoalEnc, ev.StepAmp,
			fmtFloatPtr(ev.OnsetLagMs, 2, "-"), fmtFloatPtr(ev.RiseTimeMs, 2, "-"),
			fmtFloatPtr(ev.SettleTimeMs, 2, "-"), ev.OvershootPct, ev.FinalSteadyErrSteps)
	}
	h := rep.Hunting
	st := rep.StictionAndReversal
	cal := rep.SensitivityCalibration
	ig := rep.Integrity
	fmt.Fprintf(&sb, "  Hunting        : detected=%v freq=%sHz (DFT=%sHz dom=%.2f) pk2pk=%.2f steps zc=%d\n",
		h.Detected, fmtFloatPtr(h.FreqHz, 2, "-"), fmtFloatPtr(h.DFTPeakHz, 2, "-"), h.DFTDominance, h.Pk2PkSteps, h.ZeroCrossings)
	fmt.Fprintf(&sb, "  Stiction/Rev   : deadband=%.2f steps | max_rev_lag=%.2fms (%d reversals)\n",
		st.EmpiricalDeadbandSteps, st.MaxReversalLagMs, len(st.ReversalLagsMs))
	fmt.Fprintf(&sb, "  Calibration    : empirical=%s um/step vs body=%s um/step (gain_ratio=%s, pairs=%d)\n",
		fmtFloatPtr(cal.EmpiricalUMPerStep, 4, "-"), fmtFloatPtr(cal.BodyUMPerStep, 4, "-"),
		fmtFloatPtr(cal.GainRatio, 3, "-"), cal.RegressionPairs)
	fmt.Fprintf(&sb, "  Integrity      : hot_err=%d fsm_drop=%d ipc_err=%d pdaf_low_rej=%d ols_r2_min=%s\n",
		ig.HotlineAlignErrTicks, ig.LensFSMDropTicks, ig.IPCErrTicks, ig.PDAFLowOrRejTicks, fmtFloatPtr(ig.OLSR2Min, 3, "-"))
	sb.WriteString("  Diagnoses      :\n")
	for _, d := range rep.Diagnoses {
		fmt.Fprintf(&sb, "    [%-6s] %s: %s\n", d.Severity, d.Code, d.Detail)
	}
	return sb.String()
}

// ============================================================================
// 3. Developer Bench Focus Motor Stimulus: servo-step & servo-sweep (0x9204)
// ============================================================================

// FocusMotorDriver abstracts stock PTP 0x9204 MfDrive actuation (mockable in tests).
type FocusMotorDriver interface {
	MfDrive(dir, step uint32) error
}

// PTPFocusDriver implements FocusMotorDriver via stock Nikon PTP 0x9204 MfDrive.
type PTPFocusDriver struct {
	Sess transport.Session
	B    *cmds.Builder
}

func (d *PTPFocusDriver) MfDrive(dir, step uint32) error {
	if d == nil || d.Sess == nil {
		return fmt.Errorf("%w: nil PTP session", ErrLensSafetyBlock)
	}
	b := d.B
	if b == nil {
		b = &cmds.Builder{}
	}
	return MfDrive(d.Sess, b, dir, step)
}

// ParseFocusDir parses near|far|1|2 into Nikon 0x9204 dir (1=Inf->Close/near, 2=Close->Inf/far).
func ParseFocusDir(s string) (uint32, string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "near", "close", "inf-to-close":
		return 1, "near(1:Inf->Close)", nil
	case "2", "far", "inf", "infinity", "close-to-inf":
		return 2, "far(2:Close->Inf)", nil
	default:
		return 0, "", fmt.Errorf("invalid focus direction %q (want near|far|1|2)", s)
	}
}

func oppositeFocusDir(dir uint32) uint32 {
	if dir == 1 {
		return 2
	}
	return 1
}

// ServoStepOptions configures RunServoStep.
type ServoStepOptions struct {
	Dir              uint32
	Step             uint32
	MaxStep          uint32        // safety cap (default 2000; hard max 32767)
	SettleDuration   time.Duration // trace capture window after issuing 0x9204
	TraceHz          float64
	DryRun           bool
	IKnowWhatImDoing bool // mandatory opt-in for actual motor actuation
	SleepFn          func(time.Duration)
}

// ServoStepReport summarizes a single bench focus-motor step stimulus & response.
type ServoStepReport struct {
	Schema             string              `json:"schema"`
	CapturedAt         string              `json:"captured_at"`
	DryRun             bool                `json:"dry_run"`
	Dir                uint32              `json:"dir"`
	DirName            string              `json:"dir_name"`
	RequestedStep      uint32              `json:"requested_step"`
	LensFSMState       uint32              `json:"lens_fsm_state"`
	EncBefore          int32               `json:"enc_before"`
	EncAfter           int32               `json:"enc_after"`
	DeltaEncSteps      int32               `json:"delta_enc_steps"`
	DefocusBeforeUM    *float64            `json:"defocus_before_um,omitempty"`
	DefocusAfterUM     *float64            `json:"defocus_after_um,omitempty"`
	EmpiricalUMPerStep *float64            `json:"empirical_um_per_step,omitempty"`
	BodyUMPerStep      *float64            `json:"body_um_per_step,omitempty"`
	GainRatio          *float64            `json:"gain_ratio,omitempty"`
	Samples            []ServoTraceSample  `json:"samples,omitempty"`
	Analysis           *ServoTraceAnalysis `json:"analysis,omitempty"`
}

// RunServoStep executes a guarded single-step 0x9204 MfDrive stimulus (or read-only
// dry-run) and records encoder/PDAF/hotline settling telemetry.
func RunServoStep(be LensMemBackend, drv FocusMotorDriver, opts ServoStepOptions) (*ServoStepReport, error) {
	if opts.Dir != 1 && opts.Dir != 2 {
		return nil, fmt.Errorf("invalid dir %d (want 1=near or 2=far)", opts.Dir)
	}
	maxStep := opts.MaxStep
	if maxStep == 0 {
		maxStep = 2000
	}
	if maxStep > 32767 {
		maxStep = 32767
	}
	if opts.Step == 0 || opts.Step > maxStep {
		return nil, fmt.Errorf("%w: step %d outside allowed bench range 1..%d", ErrLensSafetyBlock, opts.Step, maxStep)
	}
	if !opts.DryRun && !opts.IKnowWhatImDoing {
		return nil, fmt.Errorf(
			"%w: servo-step actuates the lens focus motor (PTP 0x9204); pass --i-know-what-im-doing (or --dry-run for read-only check)",
			ErrLensSafetyBlock,
		)
	}

	fsmState, err := readU32(be, VALensFSMState)
	if err != nil {
		return nil, err
	}
	if !opts.DryRun && fsmState != 10 {
		return nil, fmt.Errorf("%w: LensService FSM state=%d (!=10 ACTIVE); refusing motor step", ErrLensSafetyBlock, fsmState)
	}

	sensPtr, _ := readU64(be, VAAFPtrSensABC)
	olsBlkPtr, _ := readU64(be, VAAFPtrOLSBlk)
	confPtr, _ := readU64(be, VAAFPtrConfPct)

	t0 := time.Now()
	pre, err := SampleTraceTick(be, t0, sensPtr, olsBlkPtr, confPtr)
	if err != nil {
		return nil, err
	}
	dirName := "near(1:Inf->Close)"
	if opts.Dir == 2 {
		dirName = "far(2:Close->Inf)"
	}
	rep := &ServoStepReport{
		Schema:          "nknopen.z8.lens_servo_step.v1",
		CapturedAt:      time.Now().UTC().Format(time.RFC3339),
		DryRun:          opts.DryRun,
		Dir:             opts.Dir,
		DirName:         dirName,
		RequestedStep:   opts.Step,
		LensFSMState:    fsmState,
		EncBefore:       pre.EncPos,
		EncAfter:        pre.EncPos,
		DefocusBeforeUM: pre.DefocusUM,
		DefocusAfterUM:  pre.DefocusUM,
	}
	if pre.SensC > 0 {
		b := round4(256000.0 / float64(pre.SensC))
		rep.BodyUMPerStep = &b
	}
	if opts.DryRun {
		return rep, nil
	}
	if drv == nil {
		return nil, fmt.Errorf("%w: nil FocusMotorDriver", ErrLensSafetyBlock)
	}
	if err := drv.MfDrive(opts.Dir, opts.Step); err != nil {
		return nil, err
	}

	hz := opts.TraceHz
	if hz <= 0 {
		hz = 30.0
	}
	settle := opts.SettleDuration
	if settle <= 0 {
		settle = 300 * time.Millisecond
	}
	sleepFn := opts.SleepFn
	if sleepFn == nil {
		sleepFn = time.Sleep
	}

	period := time.Duration(float64(time.Second) / hz)
	nTicks := int(math.Ceil(float64(settle) / float64(period)))
	if nTicks < 3 {
		nTicks = 3
	}
	samples := make([]ServoTraceSample, 0, nTicks+1)
	samples = append(samples, pre)
	for i := 0; i < nTicks; i++ {
		sleepFn(period)
		tk, terr := SampleTraceTick(be, t0, sensPtr, olsBlkPtr, confPtr)
		if terr != nil {
			return nil, terr
		}
		samples = append(samples, tk)
	}
	last := samples[len(samples)-1]
	rep.EncAfter = last.EncPos
	rep.DeltaEncSteps = last.EncPos - pre.EncPos
	rep.DefocusAfterUM = last.DefocusUM
	rep.Samples = samples
	rep.Analysis = AnalyzeServoTrace(samples, 2.0, 5.0)
	if rep.DeltaEncSteps != 0 && pre.DefocusUM != nil && last.DefocusUM != nil {
		emp := round4(-(*last.DefocusUM - *pre.DefocusUM) / float64(rep.DeltaEncSteps))
		if emp > 0 {
			rep.EmpiricalUMPerStep = &emp
			if rep.BodyUMPerStep != nil && *rep.BodyUMPerStep > 0 {
				gr := round3(emp / *rep.BodyUMPerStep)
				rep.GainRatio = &gr
			}
		}
	}
	return rep, nil
}

// ServoSweepOptions configures RunServoSweep.
type ServoSweepOptions struct {
	Dir              uint32
	StepSize         uint32
	StepsCount       int
	MaxStep          uint32
	Bidirectional    bool
	DwellDuration    time.Duration
	TraceHz          float64
	DryRun           bool
	IKnowWhatImDoing bool
	SleepFn          func(time.Duration)
}

// ServoSweepPoint records one dwell measurement along a bench sweep.
type ServoSweepPoint struct {
	Leg         string   `json:"leg"` // "origin", "forward", "reverse"
	Index       int      `json:"index"`
	Dir         uint32   `json:"dir"`
	StepCmd     uint32   `json:"step_cmd"`
	EncPos      int32    `json:"enc_pos"`
	DeltaEnc    int32    `json:"delta_enc"`
	D117Raw     uint16   `json:"d117_raw"`
	DefocusUM   *float64 `json:"defocus_um,omitempty"`
	PDAFGrade   uint16   `json:"pdaf_grade"`
	MotorBusy   bool     `json:"motor_busy"`
	MonotoneOK  bool     `json:"monotone_ok"`
	TMs         float64  `json:"t_ms"`
}

// ServoSweepReport summarizes a multi-step / bidirectional focus characterization sweep.
type ServoSweepReport struct {
	Schema                  string              `json:"schema"`
	CapturedAt              string              `json:"captured_at"`
	DryRun                  bool                `json:"dry_run"`
	Dir                     uint32              `json:"dir"`
	StepSize                uint32              `json:"step_size"`
	StepsCount              int                 `json:"steps_count"`
	Bidirectional           bool                `json:"bidirectional"`
	OriginEnc               int32               `json:"origin_enc"`
	PeakEnc                 int32               `json:"peak_enc"`
	FinalEnc                int32               `json:"final_enc"`
	ReturnHysteresisSteps   *int32              `json:"return_hysteresis_steps,omitempty"`
	ReturnHysteresisUM      *float64            `json:"return_hysteresis_um,omitempty"`
	StalledSteps            int                 `json:"stalled_steps"`
	NonMonotoneSteps        int                 `json:"non_monotone_steps"`
	Points                  []ServoSweepPoint   `json:"points"`
	Analysis                *ServoTraceAnalysis `json:"analysis,omitempty"`
}

// RunServoSweep runs a guarded multi-step (optionally bidirectional out-and-back)
// focus characterization sweep via stock PTP 0x9204 MfDrive.
func RunServoSweep(be LensMemBackend, drv FocusMotorDriver, opts ServoSweepOptions) (*ServoSweepReport, error) {
	if opts.Dir != 1 && opts.Dir != 2 {
		return nil, fmt.Errorf("invalid dir %d (want 1=near or 2=far)", opts.Dir)
	}
	maxStep := opts.MaxStep
	if maxStep == 0 {
		maxStep = 2000
	}
	if maxStep > 32767 {
		maxStep = 32767
	}
	if opts.StepSize == 0 || opts.StepSize > maxStep {
		return nil, fmt.Errorf("%w: step size %d outside allowed bench range 1..%d", ErrLensSafetyBlock, opts.StepSize, maxStep)
	}
	if opts.StepsCount <= 0 || opts.StepsCount > 50 {
		return nil, fmt.Errorf("%w: steps-count %d outside safe bench range 1..50", ErrLensSafetyBlock, opts.StepsCount)
	}
	if !opts.DryRun && !opts.IKnowWhatImDoing {
		return nil, fmt.Errorf(
			"%w: servo-sweep actuates the lens focus motor (PTP 0x9204); pass --i-know-what-im-doing (or --dry-run for read-only plan)",
			ErrLensSafetyBlock,
		)
	}

	fsmState, err := readU32(be, VALensFSMState)
	if err != nil {
		return nil, err
	}
	if !opts.DryRun && fsmState != 10 {
		return nil, fmt.Errorf("%w: LensService FSM state=%d (!=10 ACTIVE); refusing motor sweep", ErrLensSafetyBlock, fsmState)
	}

	sensPtr, _ := readU64(be, VAAFPtrSensABC)
	olsBlkPtr, _ := readU64(be, VAAFPtrOLSBlk)
	confPtr, _ := readU64(be, VAAFPtrConfPct)
	t0 := time.Now()
	originTk, err := SampleTraceTick(be, t0, sensPtr, olsBlkPtr, confPtr)
	if err != nil {
		return nil, err
	}
	bDyn, _ := readU32(be, VALensDynBank)
	d117Origin, _ := readU16(be, VALensZBuf12Base+uint64(bDyn&1)*LensZBufStride+0x2E)

	rep := &ServoSweepReport{
		Schema:        "nknopen.z8.lens_servo_sweep.v1",
		CapturedAt:    time.Now().UTC().Format(time.RFC3339),
		DryRun:        opts.DryRun,
		Dir:           opts.Dir,
		StepSize:      opts.StepSize,
		StepsCount:    opts.StepsCount,
		Bidirectional: opts.Bidirectional,
		OriginEnc:     originTk.EncPos,
		PeakEnc:       originTk.EncPos,
		FinalEnc:      originTk.EncPos,
		Points: []ServoSweepPoint{{
			Leg:        "origin",
			Index:      0,
			Dir:        0,
			StepCmd:    0,
			EncPos:     originTk.EncPos,
			DeltaEnc:   0,
			D117Raw:    d117Origin,
			DefocusUM:  originTk.DefocusUM,
			PDAFGrade:  originTk.PDAFGrade,
			MotorBusy:  originTk.MotorBusy,
			MonotoneOK: true,
			TMs:        originTk.TMs,
		}},
	}
	if opts.DryRun {
		return rep, nil
	}
	if drv == nil {
		return nil, fmt.Errorf("%w: nil FocusMotorDriver", ErrLensSafetyBlock)
	}

	dwell := opts.DwellDuration
	if dwell <= 0 {
		dwell = 250 * time.Millisecond
	}
	sleepFn := opts.SleepFn
	if sleepFn == nil {
		sleepFn = time.Sleep
	}

	allSamples := []ServoTraceSample{originTk}
	prevEnc := originTk.EncPos
	var fwdSign int32

	runLeg := func(leg string, dir uint32) error {
		for k := 1; k <= opts.StepsCount; k++ {
			if err := drv.MfDrive(dir, opts.StepSize); err != nil {
				return err
			}
			sleepFn(dwell)
			tk, terr := SampleTraceTick(be, t0, sensPtr, olsBlkPtr, confPtr)
			if terr != nil {
				return terr
			}
			allSamples = append(allSamples, tk)
			bd, _ := readU32(be, VALensDynBank)
			d117, _ := readU16(be, VALensZBuf12Base+uint64(bd&1)*LensZBufStride+0x2E)

			delta := tk.EncPos - prevEnc
			monotone := true
			if delta == 0 {
				rep.StalledSteps++
				monotone = false
			} else if leg == "forward" {
				if fwdSign == 0 {
					if delta > 0 {
						fwdSign = 1
					} else {
						fwdSign = -1
					}
				} else if (delta > 0 && fwdSign < 0) || (delta < 0 && fwdSign > 0) {
					monotone = false
					rep.NonMonotoneSteps++
				}
			} else if leg == "reverse" && fwdSign != 0 {
				if (delta > 0 && fwdSign > 0) || (delta < 0 && fwdSign < 0) {
					monotone = false
					rep.NonMonotoneSteps++
				}
			}

			rep.Points = append(rep.Points, ServoSweepPoint{
				Leg:        leg,
				Index:      k,
				Dir:        dir,
				StepCmd:    opts.StepSize,
				EncPos:     tk.EncPos,
				DeltaEnc:   delta,
				D117Raw:    d117,
				DefocusUM:  tk.DefocusUM,
				PDAFGrade:  tk.PDAFGrade,
				MotorBusy:  tk.MotorBusy,
				MonotoneOK: monotone,
				TMs:        tk.TMs,
			})
			prevEnc = tk.EncPos
			if leg == "forward" {
				rep.PeakEnc = tk.EncPos
			}
			rep.FinalEnc = tk.EncPos
		}
		return nil
	}

	if err := runLeg("forward", opts.Dir); err != nil {
		return nil, err
	}
	if opts.Bidirectional {
		if err := runLeg("reverse", oppositeFocusDir(opts.Dir)); err != nil {
			return nil, err
		}
		hyst := rep.FinalEnc - rep.OriginEnc
		rep.ReturnHysteresisSteps = &hyst
		if originTk.SensC > 0 {
			um := round2(math.Abs(float64(hyst)) * (256000.0 / float64(originTk.SensC)))
			rep.ReturnHysteresisUM = &um
		}
	}
	rep.Analysis = AnalyzeServoTrace(allSamples, 2.0, 5.0)
	return rep, nil
}

// ============================================================================
// 4. Synthetic Traces & Offline Self-Test Suite (Parity with z8_lens_af_devtools.py)
// ============================================================================

// MakeSyntheticTraceClean builds a critically damped 9000 -> 9100 step response (1.33 um/step exact).
func MakeSyntheticTraceClean() []ServoTraceSample {
	rows := make([]ServoTraceSample, 60)
	enc := 9000.0
	for i := 0; i < 60; i++ {
		tMs := float64(i) * 10.0
		var tgt int32 = 9000
		if i >= 5 {
			tgt = 9100
			u := float64(i-5) / 10.0
			enc = 9000.0 + 100.0*(1.0-math.Exp(-3.5*u))
		}
		dUM := round2((float64(tgt) - enc) * 1.33)
		var pg uint16 = 0
		if math.Abs(dUM) > 5 {
			pg = 4
		}
		busy := math.Abs(float64(tgt)-enc) > 2.0
		var st uint8 = 0
		if busy {
			st = 5
		}
		r2 := 0.94
		var conf uint8 = 100
		rows[i] = ServoTraceSample{
			TMs:          tMs,
			EncPos:       int32(math.Round(enc)),
			TargetPos:    tgt,
			DefocusUM:    &dUM,
			PDAFGrade:    pg,
			MotorBusy:    busy,
			AFState:      st,
			LensFSMState: 10,
			SensC:        192512,
			OLSR2:        &r2,
			ConfPct:      &conf,
		}
	}
	return rows
}

// MakeSyntheticTraceHunting builds an underdamped 6 Hz limit-cycle trace with ~35% overshoot & 1.60x gain mismatch.
func MakeSyntheticTraceHunting() []ServoTraceSample {
	rows := make([]ServoTraceSample, 120)
	for i := 0; i < 120; i++ {
		tMs := float64(i) * 10.0
		var tgt int32 = 9000
		enc := 9000.0
		if i >= 5 {
			tgt = 9100
			ts := (tMs - 50.0) / 1000.0
			env := 1.0 - math.Exp(-12.0*ts)*math.Cos(2.0*math.Pi*6.0*ts)
			overshootBump := 0.35 * math.Exp(-4.0*ts) * math.Sin(2.0*math.Pi*6.0*ts)
			limitCycle := 8.0 * math.Sin(2.0*math.Pi*6.0*ts)
			enc = 9000.0 + 100.0*env + 100.0*overshootBump + limitCycle
		}
		dUM := round2((float64(tgt) - enc) * 2.13)
		r2 := 0.42
		var conf uint8 = 85
		rows[i] = ServoTraceSample{
			TMs:          tMs,
			EncPos:       int32(math.Round(enc)),
			TargetPos:    tgt,
			DefocusUM:    &dUM,
			PDAFGrade:    4,
			MotorBusy:    true,
			AFState:      5,
			LensFSMState: 10,
			SensC:        192512,
			OLSR2:        &r2,
			ConfPct:      &conf,
		}
	}
	return rows
}

// MakeSyntheticTraceStictionAndBus builds a reversal-lag (30ms) + OLS R^2 collapse + hotline/FSM/IPC/PDAF fault trace.
func MakeSyntheticTraceStictionAndBus() []ServoTraceSample {
	rows := make([]ServoTraceSample, 50)
	var enc int32 = 9000
	for i := 0; i < 50; i++ {
		tMs := float64(i) * 10.0
		var tgt int32
		if i < 10 {
			tgt = 9050
			enc = 9000 + int32(i*6)
			if enc > 9050 {
				enc = 9050
			}
		} else {
			tgt = 9000
			if i >= 13 {
				enc -= 8
				if enc < 9000 {
					enc = 9000
				}
			}
		}
		var dPtr *float64
		var pg uint16 = 4
		if i >= 20 && i < 45 {
			pg = 15
		} else {
			v := round2(float64(tgt-enc) * 1.33)
			dPtr = &v
		}
		var st uint8 = 1
		var conf uint8 = 95
		if i >= 25 && i < 30 {
			st = 7
			conf = 40
		}
		var hotErr uint16
		if i == 15 || i == 16 {
			hotErr = 1
		}
		var fsm uint32 = 10
		var ipcErr uint8
		if i == 22 {
			fsm = 11
			ipcErr = 0x7F
		}
		r2 := 0.85
		if i >= 10 && i < 16 {
			r2 = 0.12
		}
		rows[i] = ServoTraceSample{
			TMs:             tMs,
			EncPos:          enc,
			TargetPos:       tgt,
			DefocusUM:       dPtr,
			PDAFGrade:       pg,
			MotorBusy:       enc != tgt,
			AFState:         st,
			HotlineAlignErr: hotErr,
			LensFSMState:    fsm,
			IPCLastErr:      ipcErr,
			SensC:           192512,
			OLSR2:           &r2,
			ConfPct:         &conf,
		}
	}
	return rows
}

// LensSelfTestCheck records one check result inside RunLensSelfTest.
type LensSelfTestCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// LensSelfTestReport summarizes offline verification of the lens & AF-servo suite.
type LensSelfTestReport struct {
	Schema  string              `json:"schema"`
	DumpDir string              `json:"dump_dir,omitempty"`
	Passed  int                 `json:"passed"`
	Total   int                 `json:"total"`
	OK      bool                `json:"ok"`
	Checks  []LensSelfTestCheck `json:"checks"`
}

// RunLensSelfTest runs offline verification (synthetic traces + PDAF + DRAM
// guardrails always; plus full T1..T7 fulldump ground-truth checks if dumpDir is provided).
func RunLensSelfTest(dumpDir string) (*LensSelfTestReport, error) {
	rep := &LensSelfTestReport{
		Schema:  "nknopen.z8.lens_selftest.v1",
		DumpDir: dumpDir,
	}
	add := func(name string, ok bool, detail string) {
		rep.Total++
		if ok {
			rep.Passed++
		}
		rep.Checks = append(rep.Checks, LensSelfTestCheck{Name: name, Passed: ok, Detail: detail})
	}

	// Always-on synthetic PDAF 4-grade check.
	sDefs := make([]int32, PDAFCells)
	sPG := make([]uint16, PDAFCells)
	sUG := make([]uint16, PDAFCells)
	for i := range sDefs {
		sDefs[i] = PDAFInvalid
		sPG[i] = 15
		sUG[i] = 0xFFFF
	}
	for i := 0; i < 4; i++ {
		sDefs[i] = 0
	}
	sPG[0], sPG[1], sPG[2], sPG[3] = 0, 4, 10, 15
	sUG[0], sUG[1], sUG[2], sUG[3] = 0, 1, 2, 3
	sPD := ParsePDAFGrid(sDefs, sPG, sUG, 0, 0, 0)
	sHM := RenderPDAFASCIIHeatmap(sPD)
	add("SYN_PDAF_4GRADE",
		sPD.Counts.ValidHigh == 1 && sPD.Counts.ValidGood == 1 && sPD.Counts.LowConf == 1 && sPD.Counts.MeasuredRejected == 1 && strings.Contains(sHM, "HGLX"),
		fmt.Sprintf("valid=%d(1H+1G) low=%d rej=%d heatmap_HGLX=%v", sPD.ValidTotal, sPD.Counts.LowConf, sPD.Counts.MeasuredRejected, strings.Contains(sHM, "HGLX")),
	)

	// Always-on Servo Convergence & Hunting Analyzer across all 3 synthetic traces.
	repClean := AnalyzeServoTrace(MakeSyntheticTraceClean(), 2.0, 10.0)
	repHunt := AnalyzeServoTrace(MakeSyntheticTraceHunting(), 2.0, 10.0)
	repBus := AnalyzeServoTrace(MakeSyntheticTraceStictionAndBus(), 2.0, 10.0)
	hasCode := func(ds []ServoDiagnosis, code string) bool {
		for _, d := range ds {
			if d.Code == code {
				return true
			}
		}
		return false
	}
	cleanOK := len(repClean.Steps) == 1 && repClean.PeakOvershootPct < 2.0 && !repClean.Hunting.Detected &&
		repClean.SensitivityCalibration.GainRatio != nil && math.Abs(*repClean.SensitivityCalibration.GainRatio-1.0) < 0.05
	huntOK := repHunt.Hunting.Detected && repHunt.Hunting.FreqHz != nil && *repHunt.Hunting.FreqHz >= 5.0 && *repHunt.Hunting.FreqHz <= 7.0 &&
		repHunt.PeakOvershootPct >= 20.0 && hasCode(repHunt.Diagnoses, "LIMIT_CYCLE_HUNTING") &&
		hasCode(repHunt.Diagnoses, "SENSITIVITY_GAIN_MISMATCH") && hasCode(repHunt.Diagnoses, "STEP_OVERSHOOT")
	busOK := repBus.StictionAndReversal.MaxReversalLagMs >= 25.0 &&
		hasCode(repBus.Diagnoses, "REVERSAL_STICTION_LAG") && hasCode(repBus.Diagnoses, "OLS_R2_COLLAPSE") &&
		hasCode(repBus.Diagnoses, "HOTLINE_ALIGN_FAULT") && hasCode(repBus.Diagnoses, "SPI3_BUS_OR_FSM_DROP") &&
		hasCode(repBus.Diagnoses, "PDAF_GRADE_STARVATION")
	add("SYN_SERVO_ANALYZER",
		cleanOK && huntOK && busOK,
		fmt.Sprintf("clean=%v hunt=%v(freq=%sHz over=%.1f%%) bus=%v(rev=%.1fms)",
			cleanOK, huntOK, fmtFloatPtr(repHunt.Hunting.FreqHz, 2, "-"), repHunt.PeakOvershootPct, busOK, repBus.StictionAndReversal.MaxReversalLagMs),
	)

	// Always-on DRAM write safety rails + negative override rejection.
	snorBlocked := ValidateDRAMWriteBounds(SNORParamMainVA, 2) != nil
	codeBlocked := ValidateDRAMWriteBounds(0x40200000, 4) != nil
	_, _, negErr := ParseLabOverrides([]string{"bg_floor_um[4]=-300"}, make([]byte, ParamMainSize))
	add("SYN_SAFETY_GUARDRAILS",
		snorBlocked && codeBlocked && negErr != nil,
		fmt.Sprintf("snor_blocked=%v code_blocked=%v neg_override_blocked=%v", snorBlocked, codeBlocked, negErr != nil),
	)

	// Optional real fulldump checks T1..T7 when dumpDir is supplied.
	if strings.TrimSpace(dumpDir) != "" {
		be, err := OpenDumpLensBackend(dumpDir, true)
		if err != nil {
			return nil, err
		}
		defer be.Close()

		ad, err := CaptureAdapterDiagnostics(be, true)
		if err != nil {
			return nil, err
		}
		add("DUMP_T1_S4_OPCODES", ad.S4Audit.Matched == ad.S4Audit.Total,
			fmt.Sprintf("%d/%d entry opcodes matched", ad.S4Audit.Matched, ad.S4Audit.Total))
		add("DUMP_T2_WIRE_AND_FSM", ad.WireCheck.Checked && ad.WireCheck.ZB2OK && ad.WireCheck.ZE3OK && ad.WireCheck.FE4OK && ad.WireCheck.FC0OK && ad.WireCheck.FSMMatrixOK,
			ad.WireCheck.Detail)

		snorMagic, _ := readU32(be, SNORBlk25VA)
		snorPM, _ := be.Read(SNORParamMainVA, uint32(ParamMainSize))
		decSNOR, _ := DecodeParamMainBytes(snorPM)
		t3OK := snorMagic == AFBlkMagic && decSNOR["subj_clamp"] == 1
		add("DUMP_T3_SNOR_BLK25", t3OK, fmt.Sprintf("magic=0x%08X subj_clamp=%v bg=%v", snorMagic, decSNOR["subj_clamp"], decSNOR["bg_floor_um"]))

		snap, err := CaptureLensSnapshot(be)
		if err != nil {
			return nil, err
		}
		t4OK := snap.Lens.MountMode == 2 && snap.Lens.MountClass == 1 && snap.Lens.LensFSMState == 10 &&
			snap.Lens.LensName != "" && snap.MotorCmd.LiveEncPos == 9180 && snap.Hotline.SeqContiguous &&
			snap.AFServo.SensABC.CQ8StepsPerMM == 192512 && snap.AFServo.InFocusDeadbandUM == 5.0
		add("DUMP_T4_REAL_SNAPSHOT", t4OK,
			fmt.Sprintf("lens=%q enc=%d sens=%sum/step", snap.Lens.LensName, snap.MotorCmd.LiveEncPos, fmtFloatPtr(snap.AFServo.UMPerStep, 4, "-")))

		t5OK := snap.PDAF.ValidTotal == 172 && snap.PDAF.Counts.ValidHigh == 163 && snap.PDAF.Counts.ValidGood == 9 &&
			snap.PDAF.Counts.MeasuredRejected == 77 && snap.PDAF.WinningCell.Col == 14 && snap.PDAF.WinningCell.Row == 8
		add("DUMP_T5_REAL_PDAF", t5OK,
			fmt.Sprintf("valid=%d(H=%d,G=%d) rej=%d win=(%d,%d)", snap.PDAF.ValidTotal, snap.PDAF.Counts.ValidHigh, snap.PDAF.Counts.ValidGood, snap.PDAF.Counts.MeasuredRejected, snap.PDAF.WinningCell.Col, snap.PDAF.WinningCell.Row))

		opt, err := CaptureOpticalTelemetry(be, true)
		if err != nil {
			return nil, err
		}
		tOptOK := opt.Vignette != nil && opt.Vignette.Version == 3 && opt.LDC != nil && len(opt.LDC.Coeffs) == 54 &&
			opt.LateralCA != nil && opt.LateralCA.Version == 1 && opt.Bayer != nil && opt.Bayer.PriHCG && opt.Bayer.SecHCG
		add("DUMP_T6_OPTICAL_AND_BAYER", tOptOK,
			fmt.Sprintf("vig_v=%d ldc_floats=%d ca_v=%d hcg=%v/%v",
				func() uint8 { if opt.Vignette != nil { return opt.Vignette.Version }; return 0 }(),
				func() int { if opt.LDC != nil { return len(opt.LDC.Coeffs) }; return 0 }(),
				func() uint8 { if opt.LateralCA != nil { return opt.LateralCA.Version }; return 0 }(),
				opt.Bayer != nil && opt.Bayer.PriHCG, opt.Bayer != nil && opt.Bayer.SecHCG))

		// T7 overlay guard & rollback check.
		blkVA, _ := readU64(be, VAAFParamBlkPtr)
		snorBlk25, _ := be.Read(SNORBlk25VA, 0x2D00)
		_ = be.MountOverlay(blkVA, snorBlk25)
		_, vPM, verr := VerifyParamMainTarget(be)
		origPM, _ := be.Read(vPM, uint32(ParamMainSize))
		patched, applied, perr := ParseLabOverrides([]string{"subj_clamp=0", "bg_floor_um[4]=200"}, origPM)
		werr := be.WriteDRAM(vPM, patched)
		afterApply, _ := be.Read(vPM, uint32(ParamMainSize))
		diffA, _ := DiffParamMain(afterApply, snorPM)
		rerr := be.WriteDRAM(vPM, origPM)
		afterRest, _ := be.Read(vPM, uint32(ParamMainSize))
		diffR, _ := DiffParamMain(afterRest, snorPM)
		add("DUMP_T7_LAB_GUARD_ROLLBACK",
			verr == nil && perr == nil && werr == nil && rerr == nil && len(applied) == 2 && len(diffA.ChangedFields) == 2 && diffR.Identical,
			fmt.Sprintf("applied=%d diff_fields=%d restored_identical=%v", len(applied), len(diffA.ChangedFields), diffR.Identical))
	}

	rep.OK = rep.Passed == rep.Total
	return rep, nil
}
