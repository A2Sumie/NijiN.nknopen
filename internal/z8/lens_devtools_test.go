// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

func TestLensOpticalConversionsAndHotlineDecoder(t *testing.T) {
	// Av192ToFNum
	if Av192ToFNum(0) != nil || Av192ToFNum(0x0C00) != nil {
		t.Fatalf("expected nil for out-of-range Av")
	}
	f20 := Av192ToFNum(0x0310)
	if f20 == nil || *f20 != 2.0 {
		t.Fatalf("Av192ToFNum(0x0310) = %v, want 2.0", f20)
	}
	fExact := Av192ToFNumExact(0x0310)
	if fExact == nil || math.Abs(*fExact-2.06) > 0.02 {
		t.Fatalf("Av192ToFNumExact(0x0310) = %v, want ~2.06", fExact)
	}

	// Dist117
	if Dist117ToMM(0xFFFF) != nil || Dist117ToMM(100) != nil {
		t.Fatalf("expected nil for INF/invalid d117")
	}
	if idx := Dist117LUTIndex(0x58A0); idx != 0x58A {
		t.Fatalf("Dist117LUTIndex(0x58A0) = 0x%x, want 0x58a", idx)
	}
	if mm := Dist117ToMM(0x58A0); mm == nil || *mm < 1500 || *mm > 1750 {
		t.Fatalf("Dist117ToMM(0x58A0) = %v, want ~1650mm", mm)
	}

	// Exit pupil diopter
	if ExitPupilDiopterToMM(0) != nil || ExitPupilDiopterToMM(0x7FFF) != nil {
		t.Fatalf("expected nil for invalid exit pupil code")
	}
	po1 := ExitPupilDiopterToMM(199)
	if po1 == nil || math.Abs(*po1-100.50) > 0.01 {
		t.Fatalf("ExitPupilDiopterToMM(199) = %v, want 100.50", po1)
	}

	// DecodeVel16
	if v := DecodeVel16(0, 0); v != 0 {
		t.Fatalf("DecodeVel16(0,0) = %v, want 0", v)
	}
	posV := DecodeVel16(100, 48)
	negV := DecodeVel16(100, 49)
	if posV <= 0 || negV != -posV {
		t.Fatalf("DecodeVel16 sign parity failed: pos=%v neg=%v", posV, negV)
	}

	// Hotline 42-byte packet decode (valid + negative checksum check)
	pkt := make([]byte, HotlinePacketBytes)
	pkt[0] = 0x55
	pkt[1] = 42
	binary.LittleEndian.PutUint32(pkt[2:6], uint32(int32(9180)))
	pkt[6] = (1 << 3) | (1 << 7) // motor_moving=1, b7=1
	pkt[7] = 0x02                // mf_override=2
	pkt[8] = 0x17                // accepted_cookie
	pkt[9] = 0x01
	pkt[10] = 0x03
	oisX := int32(-120)
	oisY := int32(340)
	binary.LittleEndian.PutUint32(pkt[13:17], uint32(oisX))
	binary.LittleEndian.PutUint32(pkt[17:21], uint32(oisY))
	var sum byte
	for i := 0; i < 41; i++ {
		sum += pkt[i]
	}
	pkt[41] = byte(-int(sum))

	hp, err := DecodeHotlinePacket(pkt)
	if err != nil {
		t.Fatalf("DecodeHotlinePacket: %v", err)
	}
	if !hp.HdrOK || !hp.CsumOK || hp.Seq != 42 || hp.EncPos != 9180 ||
		hp.Hot6Bits.MotorMoving != 1 || hp.Hot7Bits.MFOverride != 2 ||
		hp.AcceptedCookie != 0x17 || hp.OISX != -120 || hp.OISY != 340 {
		t.Fatalf("unexpected HotlinePacket decode: %+v", hp)
	}

	// Bad checksum detected
	bad := append([]byte(nil), pkt...)
	bad[41] ^= 0x01
	hpBad, err := DecodeHotlinePacket(bad)
	if err != nil || hpBad.CsumOK {
		t.Fatalf("expected CsumOK=false on tampered checksum: %+v err=%v", hpBad, err)
	}
	if _, err := DecodeHotlinePacket(pkt[:10]); err == nil {
		t.Fatalf("expected error on truncated hotline packet")
	}
}

func TestPDAFGridClassificationAndHeatmap(t *testing.T) {
	defs := make([]int32, PDAFCells)
	pg := make([]uint16, PDAFCells)
	ug := make([]uint16, PDAFCells)
	for i := range defs {
		defs[i] = PDAFInvalid
		pg[i] = 15
		ug[i] = 0xFFFF
	}
	// Populate center valid cells and border rejected cells to trigger border_reject_ratio alert.
	defs[8*PDAFCols+14] = int32(math.Round(37.81 * 256))
	pg[8*PDAFCols+14] = 0
	ug[8*PDAFCols+14] = 0

	defs[8*PDAFCols+15] = int32(math.Round(-20.0 * 256))
	pg[8*PDAFCols+15] = 4
	ug[8*PDAFCols+15] = 1

	defs[8*PDAFCols+16] = int32(150.0 * 256)
	pg[8*PDAFCols+16] = 10
	ug[8*PDAFCols+16] = 2

	// Reject 10 border cells on row 0
	for c := 0; c < 10; c++ {
		pg[c] = 15
		ug[c] = 3
	}

	pd := ParsePDAFGrid(defs, pg, ug, 1, 14, 8)
	if pd.Counts.ValidHigh != 1 || pd.Counts.ValidGood != 1 || pd.Counts.LowConf != 1 || pd.Counts.MeasuredRejected != 10 {
		t.Fatalf("unexpected PDAF counts: %+v", pd.Counts)
	}
	if pd.ValidTotal != 2 || pd.BorderRejectRatio != 1.0 || pd.CenterRejectRatio != 0.0 {
		t.Fatalf("unexpected PDAF ratios: valid=%d border=%.3f center=%.3f", pd.ValidTotal, pd.BorderRejectRatio, pd.CenterRejectRatio)
	}
	if !pd.WinningCell.Valid || pd.WinningCell.DefocusUM == nil || math.Abs(*pd.WinningCell.DefocusUM-37.81) > 0.02 {
		t.Fatalf("unexpected winning cell: %+v", pd.WinningCell)
	}
	hm := RenderPDAFASCIIHeatmap(pd)
	for _, want := range []string{"@", "G", "L", "X"} {
		if !strings.Contains(hm, want) {
			t.Fatalf("heatmap missing marker %q:\n%s", want, hm)
		}
	}
}

func TestAnalyzeServoTraceAllThreeSyntheticScenarios(t *testing.T) {
	hasCode := func(ds []ServoDiagnosis, code string) bool {
		for _, d := range ds {
			if d.Code == code {
				return true
			}
		}
		return false
	}

	// 1. Clean critically damped step
	clean := AnalyzeServoTrace(MakeSyntheticTraceClean(), 2.0, 10.0)
	if len(clean.Steps) != 1 || clean.PeakOvershootPct >= 2.0 || clean.Hunting.Detected {
		t.Fatalf("clean trace mismatch: %+v", clean)
	}
	if clean.SensitivityCalibration.GainRatio == nil || math.Abs(*clean.SensitivityCalibration.GainRatio-1.0) >= 0.05 {
		t.Fatalf("clean gain_ratio mismatch: %+v", clean.SensitivityCalibration)
	}
	if !hasCode(clean.Diagnoses, "HEALTHY_CONVERGENCE") {
		t.Fatalf("expected HEALTHY_CONVERGENCE, got %+v", clean.Diagnoses)
	}

	// 2. Underdamped 6 Hz hunting + overshoot + 1.60x gain mismatch
	hunt := AnalyzeServoTrace(MakeSyntheticTraceHunting(), 2.0, 10.0)
	if !hunt.Hunting.Detected || hunt.Hunting.FreqHz == nil || *hunt.Hunting.FreqHz < 5.0 || *hunt.Hunting.FreqHz > 7.0 {
		t.Fatalf("hunting detection mismatch: %+v", hunt.Hunting)
	}
	if hunt.PeakOvershootPct < 20.0 {
		t.Fatalf("expected peak overshoot >= 20%%, got %.2f%%", hunt.PeakOvershootPct)
	}
	for _, code := range []string{"LIMIT_CYCLE_HUNTING", "SENSITIVITY_GAIN_MISMATCH", "STEP_OVERSHOOT"} {
		if !hasCode(hunt.Diagnoses, code) {
			t.Fatalf("hunt diagnoses missing %s: %+v", code, hunt.Diagnoses)
		}
	}

	// 3. Reversal stiction lag + OLS R^2 collapse + hotline/FSM/IPC/PDAF faults
	bus := AnalyzeServoTrace(MakeSyntheticTraceStictionAndBus(), 2.0, 10.0)
	if bus.StictionAndReversal.MaxReversalLagMs < 25.0 {
		t.Fatalf("expected reversal lag >= 25ms, got %.2f", bus.StictionAndReversal.MaxReversalLagMs)
	}
	for _, code := range []string{"REVERSAL_STICTION_LAG", "OLS_R2_COLLAPSE", "HOTLINE_ALIGN_FAULT", "SPI3_BUS_OR_FSM_DROP", "PDAF_GRADE_STARVATION"} {
		if !hasCode(bus.Diagnoses, code) {
			t.Fatalf("bus diagnoses missing %s: %+v", code, bus.Diagnoses)
		}
	}

	// Formatter smoke check
	if txt := FormatTraceAnalysis(hunt); !strings.Contains(txt, "LIMIT_CYCLE_HUNTING") {
		t.Fatalf("FormatTraceAnalysis missing diagnosis:\n%s", txt)
	}
}

func TestParamMainDecodeDiffOverridesAndSafetyRails(t *testing.T) {
	// Hard DRAM safety rails
	if err := ValidateDRAMWriteBounds(SNORParamMainVA, 4); !errors.Is(err, ErrLensSafetyBlock) {
		t.Fatalf("expected SNOR write blocked, got %v", err)
	}
	if err := ValidateDRAMWriteBounds(Z8SegS4BaseVA, 4); !errors.Is(err, ErrLensSafetyBlock) {
		t.Fatalf("expected S4 code write blocked, got %v", err)
	}
	if err := ValidateDRAMWriteBounds(0x0A159B4CC4, ParamMainSize); err != nil {
		t.Fatalf("expected valid DRAM param_main write permitted: %v", err)
	}

	base := make([]byte, ParamMainSize)
	le := binary.LittleEndian
	le.PutUint16(base[0x005C:0x005E], 1) // subj_clamp=1
	for i, v := range []uint16{2400, 2400, 2400, 600, 300} {
		le.PutUint16(base[0x00A4+i*2:0x00A4+i*2+2], v)
	}
	le.PutUint16(base[0x02E8:0x02EA], 50)
	le.PutUint16(base[0x02EA:0x02EC], 230)

	// Valid overrides: single, indexed, broadcast
	patched, applied, err := ParseLabOverrides([]string{"subj_clamp=0", "bg_floor_um[4]=200", "r2_thr_q8=60,220"}, base)
	if err != nil {
		t.Fatalf("ParseLabOverrides valid: %v", err)
	}
	if len(applied) != 3 {
		t.Fatalf("expected 3 applied overrides, got %d", len(applied))
	}
	diff, err := DiffParamMain(patched, base)
	if err != nil {
		t.Fatalf("DiffParamMain: %v", err)
	}
	if diff.Identical || len(diff.ChangedFields) != 3 {
		t.Fatalf("expected 3 changed fields, got %+v", diff)
	}

	// Negative / out-of-range / unknown overrides rejected
	for _, bad := range []string{
		"bg_floor_um[4]=-300",
		"subj_clamp=2",
		"bg_floor_um[5]=200",
		"nonexistent_field=1",
		"no_equals_sign",
		"r2_thr_q8=10,20,30",
	} {
		if _, _, err := ParseLabOverrides([]string{bad}, base); err == nil {
			t.Fatalf("expected ParseLabOverrides(%q) to fail", bad)
		}
	}

	// Backup round-trip
	tmp := t.TempDir()
	bakPath, err := SaveServoLabBackup(0x0A159B4CC4, base, tmp)
	if err != nil {
		t.Fatalf("SaveServoLabBackup: %v", err)
	}
	gotVA, gotBytes, err := LoadServoLabBackup(bakPath)
	if err != nil || gotVA != 0x0A159B4CC4 || string(gotBytes) != string(base) {
		t.Fatalf("LoadServoLabBackup mismatch: va=0x%X err=%v", gotVA, err)
	}
}

// lensMockPTPSession wraps usbDebugMockSession to support full synthetic lens/optical/AF
// memory reads/writes via native PTP 0x94F0/0x94F1 plus stock PTP 0x9204 MfDrive actuation!
type lensMockPTPSession struct {
	*usbDebugMockSession
	mfDrives   [][2]uint32
	encStepPer int32
	sensUMStep float64
}

func newLensMockPTPSession(t *testing.T) *lensMockPTPSession {
	t.Helper()
	base := newUSBDebugMockSession(true)
	s := &lensMockPTPSession{
		usbDebugMockSession: base,
		encStepPer:          1,
		sensUMStep:          1.33,
	}

	le := binary.LittleEndian
	wU8 := func(va uint64, v uint8) { s.writeMem(va, []byte{v}) }
	wU16 := func(va uint64, v uint16) {
		var b [2]byte
		le.PutUint16(b[:], v)
		s.writeMem(va, b[:])
	}
	wU32 := func(va uint64, v uint32) {
		var b [4]byte
		le.PutUint32(b[:], v)
		s.writeMem(va, b[:])
	}
	wU64 := func(va uint64, v uint64) {
		var b [8]byte
		le.PutUint64(b[:], v)
		s.writeMem(va, b[:])
	}

	// Populate LensService identity & banks (Sony E->Z adapter mock)
	wU32(VALensMountMode, 2)
	wU32(VALensMountClass, 1)
	wU32(VALensMountSub, 0)
	wU32(VALensFSMState, 10)
	wU32(VALensIPCBusy, 0)
	wU32(VALensFaultCode, 0)
	wU32(VALensDynBank, 0)
	wU32(VALensStaBank, 1)
	s.writeMem(VALensMagicIDs, []byte("LENS"))
	wU32(VALensMagicIDs+4, 0x0960)

	zbVA := VALensStaticBase + LensStaticStride
	zb := make([]byte, 0xC0)
	le.PutUint16(zb[0x02:0x04], 0x0960)
	le.PutUint16(zb[0x04:0x06], 0x807B)
	le.PutUint16(zb[0x0A:0x0C], 0x0225)
	zb[0x18] = 0x02 // zoom
	le.PutUint16(zb[0x36:0x38], 50)
	le.PutUint16(zb[0x3A:0x3C], 150)
	le.PutUint16(zb[0x6E:0x70], 0xFE03)
	copy(zb[0x76:0xB6], "FE 50-150mm F2 GM")
	copy(zb[0xB6:0xBB], "SONY")
	s.writeMem(zbVA, zb)

	z12 := make([]byte, 0x40)
	le.PutUint16(z12[0x00:0x02], 0x0310) // open f/2.0
	le.PutUint16(z12[0x04:0x06], 0x0311)
	le.PutUint16(z12[0x0C:0x0E], 135)
	le.PutUint16(z12[0x10:0x12], 135)
	le.PutUint16(z12[0x12:0x14], 199) // PO1=100.50mm
	le.PutUint16(z12[0x1A:0x1C], 293) // PO2=68.26mm
	le.PutUint16(z12[0x2E:0x30], 0x58A0)
	s.writeMem(VALensZBuf12Base, z12)

	z13 := make([]byte, 0xB4)
	le.PutUint16(z13[0x07:0x09], 135)
	le.PutUint32(z13[0x25:0x29], 20000)
	le.PutUint16(z13[0x64:0x66], 0x0819)
	le.PutUint16(z13[0x66:0x68], 0x04F8) // beta=0.0776
	s.writeMem(VALensZBuf13Base, z13)

	s.writeMem(VAAFLensCache, make([]byte, 0x80))
	wU32(VALensFocalCache, 1350)
	wU32(VALensDistMMSvc, 1600)
	wU32(VALensDistMMPkt, 1600)
	wU32(VALensVRMask, 0x8000)

	// Chief-ray pupil ptr & dist LUT row
	pupilVA := uint64(0x0A038FAB98)
	wU64(VAAFPupilPtr, pupilVA)
	wU32(pupilVA+0x0C, 26296)
	wU32(pupilVA+0x10, 26444)
	lutRow := make([]byte, 16)
	le.PutUint32(lutRow[0:4], 1600)
	le.PutUint32(lutRow[4:8], 2000)
	le.PutUint32(lutRow[8:12], 5250)
	le.PutUint32(lutRow[12:16], 5400)
	s.writeMem(VALensDistLUTBase+uint64(0x58A)*16, lutRow)

	// Optical rings: Vignette Q12, CRA, LDC 54-float, Lateral CA Q20
	wU8(VALensQ12Shift, 12)
	wU8(VALensQ20Shift, 20)
	wU8(VALensVigIdx, 1)
	vigSlot := make([]byte, 0x2C+20*4)
	vigSlot[0] = 3
	vigSlot[4] = 0
	vigSlot[5] = 2
	vigSlot[6] = 0xFF
	le.PutUint32(vigSlot[0x2C+15*4:], 3285)
	s.writeMem(VALensVigRing+LensVigStride, vigSlot)

	wU8(VALensCRAIdx, 1)
	wU32(VALensCRARing+LensCRAStride, 1)

	wU8(VALensLDCIdx, 1)
	ldcDataVA := uint64(0x0A045BCBF3)
	ldcDesc := make([]byte, 24)
	le.PutUint64(ldcDesc[0:8], 3)
	le.PutUint64(ldcDesc[8:16], ldcDataVA)
	le.PutUint64(ldcDesc[16:24], uint64(LensLDCFloatCnt*4))
	s.writeMem(VALensLDCRing+LensLDCStride, ldcDesc)
	ldcFloats := make([]byte, LensLDCFloatCnt*4)
	le.PutUint32(ldcFloats[0:4], math.Float32bits(0.994140625))
	s.writeMem(ldcDataVA, ldcFloats)

	wU8(VALensCAIdx, 1)
	caSlot := make([]byte, 0x10+12*4)
	caSlot[0] = 1
	copy(caSlot[4:12], []byte{0, 12, 24, 36, 48, 60, 72, 84})
	le.PutUint32(caSlot[0x10:0x14], 176)
	s.writeMem(VALensCARing+LensCAStride, caSlot)

	// Bayer context
	s.writeMem(VABayerReg0084SPI, []byte{0x00, 0x84, 0x03, 0x81})
	wU32(VABayerSensorCtx+0x10, 192)
	wU32(VABayerSensorCtx+0x14, 1621)
	wU32(VABayerSensorCtx+0x28, 192)
	wU32(VABayerSensorCtx+0x2C, 1907)
	wU32(VABayerSensorCtx+0x13C, 0x05F3)
	wU16(VABayerWBLVQ9, 952)
	wU16(VABayerWBLVQ9+2, 823)
	wU16(VABayerWBLVQ9+12, 5000)

	// Bus, hotline, AF engine & PDAF
	act := make([]byte, 0x30)
	le.PutUint32(act[0x08:0x0C], 0x11)
	act[0x18] = 7
	s.writeMem(VALensActiveCmd, act)
	wU8(VALensNextCookie, 8)
	wU16(VALensQFree, 32)
	s.writeMem(VAIPCTXBuf, make([]byte, 64))
	s.writeMem(VAIPCRXBuf, make([]byte, 64))
	wU8(VAHotlineEnabled, 1)
	wU32(VAHotlineState, 3)

	hotBuf := make([]byte, HotlinePacketBytes*3)
	for i := 0; i < 3; i++ {
		p := hotBuf[i*HotlinePacketBytes : (i+1)*HotlinePacketBytes]
		p[0] = 0x55
		p[1] = byte(10 + i)
		le.PutUint32(p[2:6], uint32(int32(9180)))
		p[8] = 7 // matches active cookie
		var sum byte
		for k := 0; k < 41; k++ {
			sum += p[k]
		}
		p[41] = byte(-int(sum))
	}
	s.writeMem(VAAFHotlineCopy, hotBuf)
	wU32(VAHotlinePosCache, 9180)
	s.writeMem(VAAFLastCmdShadow, make([]byte, 0x94))
	s.writeMem(VAAFCurDrive, make([]byte, 32))
	wU32(VAAFCurDrive+4, 9180)
	s.writeMem(VAAFSynthRec, make([]byte, 0x48))
	s.writeMem(VACDAFStabRing, make([]byte, 12))

	// Sens (a,b,c), OLS, Conf
	sensVA := uint64(0x0A038FAC5C)
	wU64(VAAFPtrSensABC, sensVA)
	wU32(sensVA+8, 192512) // 1.3298 um/step
	lspdVA := uint64(0x0A037D2A00)
	wU64(VAAFPtrLensSpd, lspdVA)
	wU16(lspdVA+2, 0x0200) // fast -> 5um deadband
	olsBlkVA := VAAFOLSRing
	wU64(VAAFPtrOLSBlk, olsBlkVA)
	s.writeMem(olsBlkVA, make([]byte, 5*0x2C))
	olsTail := make([]byte, 0x64)
	le.PutUint32(olsTail[0x19E8-0x1988:], 230) // R2=0.898
	s.writeMem(olsBlkVA+0x1988, olsTail)
	confVA := uint64(0x0A037DD8C8)
	wU64(VAAFPtrConfPct, confVA)
	wU8(confVA, 98)

	// PDAF winning cell at (14,8)
	defs := make([]byte, PDAFCells*4)
	pgs := make([]byte, PDAFCells*2)
	ugs := make([]byte, PDAFCells*2)
	for i := 0; i < PDAFCells; i++ {
		le.PutUint32(defs[i*4:], uint32(PDAFInvalid))
		le.PutUint16(pgs[i*2:], 15)
		le.PutUint16(ugs[i*2:], 0xFFFF)
	}
	widx := 8*PDAFCols + 14
	le.PutUint32(defs[widx*4:], uint32(int32(100*256))) // +100.0 um
	le.PutUint16(pgs[widx*2:], 0)
	le.PutUint16(ugs[widx*2:], 0)
	s.writeMem(VAPDAFDefocus, defs)
	s.writeMem(VAPDAFPackedGrade, pgs)
	s.writeMem(VAPDAFRawGrade, ugs)
	wU8(VAPDAFWinValid, 1)
	wU16(VAPDAFWinCol, 14)
	wU16(VAPDAFWinRow, 8)

	// Volatile DRAM Block 0x25 ("AF\0\0") + SNOR stock copy
	blkVA := uint64(0x0A159B40C0)
	wU64(VAAFParamBlkPtr, blkVA)
	wU32(blkVA, AFBlkMagic)
	stockPM := make([]byte, ParamMainSize)
	le.PutUint16(stockPM[0x005C:0x005E], 1)
	le.PutUint16(stockPM[0x00A4:0x00A6], 2400)
	s.writeMem(blkVA+ParamMainOffset, stockPM)
	s.writeMem(SNORParamMainVA, stockPM)

	return s
}

func (s *lensMockPTPSession) Exec(c cmds.Command) (transport.Result, error) {
	// Intercept stock PTP 0x9204 MfDrive and simulate physical focus encoder & PDAF defocus update!
	if c.Wire.Code == OpMfDrive && len(c.Wire.Params) >= 2 {
		dir := c.Wire.Params[0]
		step := c.Wire.Params[1]
		s.mfDrives = append(s.mfDrives, [2]uint32{dir, step})
		cur := int32(binary.LittleEndian.Uint32(s.readMem(VAHotlinePosCache, 4)))
		delta := int32(step) * s.encStepPer
		if dir == 2 {
			delta = -delta
		}
		next := cur + delta
		var b4 [4]byte
		binary.LittleEndian.PutUint32(b4[:], uint32(next))
		s.writeMem(VAHotlinePosCache, b4[:])
		s.writeMem(VAAFCurDrive+4, b4[:])
		// Update winning PDAF defocus proportionally: d1 = d0 - delta * sensUMStep
		widx := uint64(8*PDAFCols + 14)
		oldDQ8 := int32(binary.LittleEndian.Uint32(s.readMem(VAPDAFDefocus+widx*4, 4)))
		newDQ8 := oldDQ8 - int32(math.Round(float64(delta)*s.sensUMStep*256.0))
		binary.LittleEndian.PutUint32(b4[:], uint32(newDQ8))
		s.writeMem(VAPDAFDefocus+widx*4, b4[:])
		eff, ok := ptp.CheckResponse(OpMfDrive, ptp.RCOK, nil, false)
		return transport.Result{OK: ok, Code: eff}, nil
	}
	return s.usbDebugMockSession.Exec(c)
}

func TestLensSuiteOverMockPTPTransport(t *testing.T) {
	sess := newLensMockPTPSession(t)
	cli := NewProbeClient(sess, &cmds.Builder{})
	roBe := NewProbeLensBackend(cli, false)
	rwBe := NewProbeLensBackend(cli, true)

	// 1. Info, Snapshot, PDAF, Optical (+Bayer), Adapter, MountLog all succeed over native PTP 0x94F0!
	info, err := CaptureLensInfo(roBe)
	if err != nil {
		t.Fatalf("CaptureLensInfo: %v", err)
	}
	if info.Lens.LensName != "FE 50-150mm F2 GM" || info.Lens.Vendor != "SONY" || info.Lens.SubID != "0xFE03" || !info.HotlineOK {
		t.Fatalf("unexpected LensInfo: %+v", info)
	}

	snap, err := CaptureLensSnapshot(roBe)
	if err != nil {
		t.Fatalf("CaptureLensSnapshot: %v", err)
	}
	if snap.PDAF.ValidTotal != 1 || snap.AFServo.SensABC.CQ8StepsPerMM != 192512 || snap.AFServo.InFocusDeadbandUM != 5.0 {
		t.Fatalf("unexpected LensSnapshot: pdaf=%d sens=%d db=%.1f", snap.PDAF.ValidTotal, snap.AFServo.SensABC.CQ8StepsPerMM, snap.AFServo.InFocusDeadbandUM)
	}
	if txt := FormatLensSnapshot(snap, true); !strings.Contains(txt, "FE 50-150mm F2 GM") {
		t.Fatalf("FormatLensSnapshot missing lens name")
	}

	pdafRep, err := CapturePDAFReport(roBe)
	if err != nil || pdafRep.ChiefRayPO1MM == nil || math.Abs(*pdafRep.ChiefRayPO1MM-102.72) > 0.05 {
		t.Fatalf("CapturePDAFReport mismatch: rep=%+v err=%v", pdafRep, err)
	}

	optRep, err := CaptureOpticalTelemetry(roBe, true)
	if err != nil {
		t.Fatalf("CaptureOpticalTelemetry: %v", err)
	}
	if optRep.Vignette == nil || optRep.Vignette.SampleQ12[15] != 3285 ||
		optRep.LDC == nil || len(optRep.LDC.Coeffs) != 54 ||
		optRep.LateralCA == nil || optRep.LateralCA.SampleQ20[0] != 176 ||
		optRep.Bayer == nil || !optRep.Bayer.PriHCG || optRep.Bayer.WBLVCCTK != 5000 {
		t.Fatalf("unexpected OpticalTelemetry: %+v", optRep)
	}

	adRep, err := CaptureAdapterDiagnostics(roBe, false)
	if err != nil || adRep.Verdict != "PASS" || !adRep.CookieEchoMatched {
		t.Fatalf("CaptureAdapterDiagnostics: rep=%+v err=%v", adRep, err)
	}

	mlRep, err := CaptureMountLog(roBe, 32, 32, false)
	if err != nil || mlRep.LensFSMState != 10 {
		t.Fatalf("CaptureMountLog: rep=%+v err=%v", mlRep, err)
	}

	// 2. Read-only ProbeLensBackend refuses volatile DRAM writes!
	_, pmVA, err := VerifyParamMainTarget(roBe)
	if err != nil {
		t.Fatalf("VerifyParamMainTarget: %v", err)
	}
	if err := roBe.WriteDRAM(pmVA, make([]byte, 4)); !errors.Is(err, ErrLensSafetyBlock) {
		t.Fatalf("expected read-only ProbeLensBackend to reject WriteDRAM, got %v", err)
	}

	// 3. Write-enabled ProbeLensBackend mutates volatile DRAM param_main and restores cleanly!
	origPM, err := rwBe.Read(pmVA, uint32(ParamMainSize))
	if err != nil {
		t.Fatal(err)
	}
	patchedPM, _, err := ParseLabOverrides([]string{"subj_clamp=0"}, origPM)
	if err != nil {
		t.Fatal(err)
	}
	if err := rwBe.WriteDRAM(pmVA, patchedPM); err != nil {
		t.Fatalf("rwBe.WriteDRAM apply: %v", err)
	}
	afterApply, _ := rwBe.Read(pmVA, uint32(ParamMainSize))
	d1, _ := DiffParamMain(afterApply, origPM)
	if d1.Identical || d1.ChangedFields["subj_clamp"].Live != 0 {
		t.Fatalf("expected subj_clamp=0 diff, got %+v", d1)
	}
	if err := rwBe.WriteDRAM(pmVA, origPM); err != nil {
		t.Fatalf("rwBe.WriteDRAM restore: %v", err)
	}
	afterRest, _ := rwBe.Read(pmVA, uint32(ParamMainSize))
	d2, _ := DiffParamMain(afterRest, origPM)
	if !d2.Identical {
		t.Fatalf("expected 100%% identical restore, got %+v", d2)
	}

	// 4. ServoStep: refused without --i-know-what-im-doing; dry-run does 0 PTP calls; live executes 0x9204 & measures um/step!
	drv := &PTPFocusDriver{Sess: sess, B: &cmds.Builder{}}
	noSleep := func(time.Duration) {}

	if _, err := RunServoStep(roBe, drv, ServoStepOptions{Dir: 1, Step: 20}); !errors.Is(err, ErrLensSafetyBlock) {
		t.Fatalf("expected RunServoStep refusal without opt-in, got %v", err)
	}
	dryRep, err := RunServoStep(roBe, drv, ServoStepOptions{Dir: 1, Step: 20, DryRun: true})
	if err != nil || !dryRep.DryRun || len(sess.mfDrives) != 0 {
		t.Fatalf("RunServoStep dry-run mismatch: rep=%+v drives=%v err=%v", dryRep, sess.mfDrives, err)
	}
	stepRep, err := RunServoStep(roBe, drv, ServoStepOptions{
		Dir: 1, Step: 25, SettleDuration: 90 * time.Millisecond, TraceHz: 30, IKnowWhatImDoing: true, SleepFn: noSleep,
	})
	if err != nil {
		t.Fatalf("RunServoStep live: %v", err)
	}
	if stepRep.DeltaEncSteps != 25 || stepRep.GainRatio == nil || math.Abs(*stepRep.GainRatio-1.0) > 0.03 {
		t.Fatalf("RunServoStep live calibration mismatch: delta=%d ratio=%v", stepRep.DeltaEncSteps, stepRep.GainRatio)
	}

	// 5. ServoSweep bidirectional: out 3x10 steps and back 3x10 steps -> 0 hysteresis!
	sweepRep, err := RunServoSweep(roBe, drv, ServoSweepOptions{
		Dir: 1, StepSize: 10, StepsCount: 3, Bidirectional: true, DwellDuration: time.Millisecond,
		IKnowWhatImDoing: true, SleepFn: noSleep,
	})
	if err != nil {
		t.Fatalf("RunServoSweep live: %v", err)
	}
	if sweepRep.ReturnHysteresisSteps == nil || *sweepRep.ReturnHysteresisSteps != 0 || sweepRep.StalledSteps != 0 || sweepRep.NonMonotoneSteps != 0 {
		t.Fatalf("RunServoSweep hysteresis/monotonicity mismatch: %+v", sweepRep)
	}
	if len(sweepRep.Points) != 7 { // 1 origin + 3 fwd + 3 rev
		t.Fatalf("expected 7 sweep points, got %d", len(sweepRep.Points))
	}
}

func TestLensSelfTestSyntheticAndRealFulldumpIfPresent(t *testing.T) {
	// Always-on synthetic self-test (no dump dir)
	synRep, err := RunLensSelfTest("")
	if err != nil || !synRep.OK || synRep.Passed != 3 {
		t.Fatalf("RunLensSelfTest(synthetic) failed: rep=%+v err=%v", synRep, err)
	}

	// Real fulldump parity check against z8_fulldump_261214 if present on disk
	dumpDir := filepath.Join("..", "..", "..", "z8_fulldump_261214")
	if st, err := os.Stat(filepath.Join(dumpDir, "RAM.BIN")); err != nil || st.IsDir() {
		t.Skipf("real Z 8 fulldump not present at %s", dumpDir)
	}
	fullRep, err := RunLensSelfTest(dumpDir)
	if err != nil || !fullRep.OK {
		t.Fatalf("RunLensSelfTest(%s) failed: rep=%+v err=%v", dumpDir, fullRep, err)
	}
}
