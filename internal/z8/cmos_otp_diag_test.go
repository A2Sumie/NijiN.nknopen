// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

func buildSyntheticOTPPage(ctrl uint8, b0Offs, b1Offs [9]int32, b0Gains, b1Gains [6]uint16, w98, w9A, w9C uint16) []byte {
	page := make([]byte, IMX609OTPPageBytes)
	page[0] = ctrl
	offsList := [2][9]int32{b0Offs, b1Offs}
	gainsList := [2][6]uint16{b0Gains, b1Gains}
	for blk, base := range imx609OTPBlockBases {
		for i, slot := range imx609OTPActiveOffsetSlots {
			raw := uint32(offsList[blk][i] + IMX609OTPOffsetBias)
			o := base + slot*3
			page[o] = byte(raw & 0xFF)
			page[o+1] = byte((raw >> 8) & 0xFF)
			page[o+2] = byte((raw >> 16) & 0xFF)
		}
		gBase := base + 0x2A
		for gi := 0; gi < 6; gi++ {
			o := gBase + gi*3
			binary.LittleEndian.PutUint16(page[o:o+2], gainsList[blk][gi])
		}
	}
	binary.LittleEndian.PutUint16(page[0x98:0x9A], w98)
	binary.LittleEndian.PutUint16(page[0x9A:0x9C], w9A)
	binary.LittleEndian.PutUint16(page[0x9C:0x9E], w9C)
	return page
}

func TestDecodeCMOSOTPCalibrationMath(t *testing.T) {
	p14 := make([]byte, IMX609OTPPageBytes)
	p14[0] = 0x00

	topB0Off := [9]int32{1000, 1080, 960, 880, 500, 520, 720, 1320, 2100}
	topB1Off := [9]int32{1010, 1180, 1030, 960, 620, 670, 850, 1500, 2020}
	botB0Off := [9]int32{-1000, -920, -1040, -1120, -1500, -1480, -1280, -680, 100}
	botB1Off := [9]int32{-990, -820, -970, -1040, -1380, -1330, -1150, -500, 20}

	topB0Gain := [6]uint16{0x8080, 0x4040, 0x4F20, 0x66D0, 0x80B0, 0x8150}
	topB1Gain := [6]uint16{0x80A0, 0x4040, 0x4F30, 0x66E0, 0x80D0, 0x8170}
	botB0Gain := [6]uint16{0x7E78, 0x3F3C, 0x4DD8, 0x6520, 0x7E98, 0x7F30}
	botB1Gain := [6]uint16{0x7E88, 0x3F3C, 0x4DE8, 0x6538, 0x7EB8, 0x7F48}

	p16 := buildSyntheticOTPPage(0x02, topB0Off, topB1Off, topB0Gain, topB1Gain, 0x407C, 0x7767, 0x7682)
	p96 := buildSyntheticOTPPage(0x02, botB0Off, botB1Off, botB0Gain, botB1Gain, 0x3F86, 0x7767, 0x784C)

	cal, err := DecodeCMOSOTPCalibration(p14, p16, p96, 38.25, true)
	if err != nil {
		t.Fatalf("DecodeCMOSOTPCalibration: %v", err)
	}
	if cal.Schema != CMOSOTPSchemaV1 || cal.TotalBytes != 768 || !cal.TempAvailable || cal.CMOSTempC != 38.25 {
		t.Fatalf("unexpected metadata: %+v", cal)
	}
	if cal.Top1600.Blocks[0].Offsets != topB0Off || cal.Bot9600.Blocks[0].Offsets != botB0Off {
		t.Fatalf("block0 offset decode mismatch: top=%v bot=%v", cal.Top1600.Blocks[0].Offsets, cal.Bot9600.Blocks[0].Offsets)
	}
	if cal.Top1600.Blocks[1].Offsets != topB1Off || cal.Bot9600.Blocks[1].Offsets != botB1Off {
		t.Fatalf("block1 offset decode mismatch")
	}
	if math.Abs(cal.Summary.MeanOffsetSplit-2000.0) > 0.01 {
		t.Fatalf("MeanOffsetSplit = %.2f, want 2000.00", cal.Summary.MeanOffsetSplit)
	}
	if math.Abs(cal.Summary.MeanGainRatio-1.016) > 0.002 {
		t.Fatalf("MeanGainRatio = %.5f, want ~1.016", cal.Summary.MeanGainRatio)
	}
	if math.Abs(cal.Summary.TailTrim98Ratio-1.0151) > 0.001 {
		t.Fatalf("TailTrim98Ratio = %.5f, want ~1.0151", cal.Summary.TailTrim98Ratio)
	}
	var buf bytes.Buffer
	PrintCMOSOTPCalibration(&buf, cal)
	if !strings.Contains(buf.String(), "Mean Gain Ratio") || !strings.Contains(buf.String(), "+2000.0") {
		t.Fatalf("PrintCMOSOTPCalibration output missing expected fields:\n%s", buf.String())
	}
}

func TestCMOSDiagSafetyGatesAndBlacklist(t *testing.T) {
	// Hard-forbidden registers must ALWAYS be rejected.
	for _, badReg := range []uint16{0x0000, 0x0014, 0x0015, 0x0016, 0x0017, 0x0001, 0x0018, 0x0084} {
		if err := CheckCMOSDiagWriteSafe(badReg); err == nil {
			t.Fatalf("CheckCMOSDiagWriteSafe(0x%04x) unexpectedly passed", badReg)
		}
	}
	if err := CheckCMOSDiagWriteSafe(0x1300); err != nil {
		t.Fatalf("0x1300 should be permitted: %v", err)
	}
	if err := CheckCMOSDiagWriteSafe(0x1400); err != nil {
		t.Fatalf("0x1400 should be permitted: %v", err)
	}

	v5 := uint8(0x05)
	v1 := uint8(0x01)
	v8 := uint8(0x08)
	v2 := uint8(0x02)

	// Missing --i-understand must refuse both --calib-reg and --post-adc-gain.
	if err := ValidateCMOSDiagExpertOptions(CMOSDiagExpertOptions{CalibReg: &v5}); err == nil || !strings.Contains(err.Error(), "--i-understand") {
		t.Fatalf("expected --i-understand refusal for --calib-reg, got %v", err)
	}
	if err := ValidateCMOSDiagExpertOptions(CMOSDiagExpertOptions{PostADCGain: &v1}); err == nil || !strings.Contains(err.Error(), "--i-understand") {
		t.Fatalf("expected --i-understand refusal for --post-adc-gain, got %v", err)
	}
	// Range checks even with --i-understand.
	if err := ValidateCMOSDiagExpertOptions(CMOSDiagExpertOptions{CalibReg: &v8, IUnderstand: true}); err == nil {
		t.Fatal("expected range error for --calib-reg 0x08")
	}
	if err := ValidateCMOSDiagExpertOptions(CMOSDiagExpertOptions{PostADCGain: &v2, IUnderstand: true}); err == nil {
		t.Fatal("expected range error for --post-adc-gain 0x02")
	}
	// Restore alone does not require --i-understand.
	if err := ValidateCMOSDiagExpertOptions(CMOSDiagExpertOptions{Restore: true}); err != nil {
		t.Fatalf("Restore-only should pass validation: %v", err)
	}
	// Valid expert options pass.
	if err := ValidateCMOSDiagExpertOptions(CMOSDiagExpertOptions{CalibReg: &v5, PostADCGain: &v1, IUnderstand: true}); err != nil {
		t.Fatalf("valid expert options failed: %v", err)
	}
}

type cmosOTPDiagMockSession struct {
	*item6OTASession
	spiRegs    map[uint16]uint8
	spiOrig    map[uint16]uint8
	writes     []uint16
	restores   []uint32
}

func newCMOSOTPDiagMockSession() *cmosOTPDiagMockSession {
	base := newItem6OTASession()
	base.enabled = true
	s := &cmosOTPDiagMockSession{
		item6OTASession: base,
		spiRegs:         map[uint16]uint8{},
		spiOrig:         map[uint16]uint8{},
	}
	// Populate 0x1400, 0x1600, 0x9600 OTP pages + diagnostic regs.
	topOff := [9]int32{992, 1072, 954, 879, 492, 524, 718, 1327, 2135}
	botOff := [9]int32{-976, -956, -1110, -1159, -1572, -1572, -1413, -877, -115}
	topG := [6]uint16{0x8083, 0x4037, 0x4F1B, 0x66CC, 0x80B3, 0x814C}
	botG := [6]uint16{0x7E77, 0x3F30, 0x4DD5, 0x6521, 0x7E9F, 0x7F25}
	p16 := buildSyntheticOTPPage(0x02, topOff, topOff, topG, topG, 0x407C, 0x7767, 0x7682)
	p96 := buildSyntheticOTPPage(0x02, botOff, botOff, botG, botG, 0x3F86, 0x7767, 0x784C)
	for i := uint16(0); i < 256; i++ {
		s.spiRegs[0x1400+i] = 0
		s.spiRegs[0x1600+i] = p16[i]
		s.spiRegs[0x9600+i] = p96[i]
	}
	s.spiRegs[0x1300] = 0x05
	s.spiRegs[0x1400] = 0x00
	s.spiRegs[0x0166] = 0x41
	s.spiRegs[0x0084] = 0x03
	s.spiRegs[0x0001] = 0x0D
	for k, v := range s.spiRegs {
		s.spiOrig[k] = v
	}

	// Populate CTX (mode=13, HMAX=1344, VMAX=2186 -> ~24.504 fps).
	ctxBuf := make([]byte, Z8SensorCTXReadLen)
	binary.LittleEndian.PutUint32(ctxBuf[0x00:0x04], 13)
	binary.LittleEndian.PutUint16(ctxBuf[0xEA:0xEC], 2186)
	binary.LittleEndian.PutUint16(ctxBuf[0xF6:0xF8], 1344)
	s.writeMem(Z8SensorCTXBaseVA, ctxBuf)

	// Populate TG shadow Ch0/Ch1/Ch3 (HMAX=1344, VMAX=2186).
	tgBuf := make([]byte, Z8TGShadowReadLen)
	for _, off := range []int{0x00, 0x2C, 0x84} {
		binary.LittleEndian.PutUint16(tgBuf[off:off+2], 1343)
		binary.LittleEndian.PutUint32(tgBuf[off+0x14:off+0x18], 2185)
	}
	s.writeMem(Z8TGShadowBaseVA, tgBuf)

	// Populate CMOS temp = 37.50 C (37.5 * 16 = 600).
	thBuf := make([]byte, 0x40)
	binary.LittleEndian.PutUint16(thBuf[0x02:0x04], uint16(int16(600)))
	s.writeMem(Z8ThermalRawBaseVA, thBuf)
	return s
}

func (s *cmosOTPDiagMockSession) handleCMOSCmd(cmdID uint32, a0, a1, a2 uint32) ([]byte, bool) {
	switch cmdID {
	case NKNPrbCmdSpi8DumpRange, NKNPrbCmdSpi8Read:
		pay := make([]byte, a1)
		for i := uint32(0); i < a1; i++ {
			pay[i] = s.spiRegs[uint16(a0+i)]
		}
		return pay, true
	case NKNPrbCmdSpi8Write:
		reg := uint16(a0)
		val := uint8(a1)
		mask := uint8(a2)
		if mask == 0 {
			mask = 0xFF
		}
		prev := s.spiRegs[reg]
		applied := (prev &^ mask) | (val & mask)
		s.spiRegs[reg] = applied
		s.writes = append(s.writes, reg)
		return []byte{prev, applied, 0, 0}, true
	case NKNPrbCmdSpi8Restore:
		s.restores = append(s.restores, a0)
		reg := uint16(a0)
		s.spiRegs[reg] = s.spiOrig[reg]
		pay := make([]byte, 4)
		binary.LittleEndian.PutUint32(pay, 1)
		return pay, true
	}
	return nil, false
}

func (s *cmosOTPDiagMockSession) Exec(c cmds.Command) (transport.Result, error) {
	if c.Wire.Code == NKNPTPOpIn && s.enabled && len(c.Wire.Params) >= 5 && c.Wire.Params[0] == NKNPTPInMboxExec {
		cmdID := c.Wire.Params[1]
		if pay, ok := s.handleCMOSCmd(cmdID, c.Wire.Params[2], c.Wire.Params[3], c.Wire.Params[4]); ok {
			h := s.readMboxHdr()
			h.Cmd = cmdID
			h.ReqSeq++
			h.AckSeq = h.ReqSeq
			h.Status = NKNPrbOK
			h.RespLen = uint32(len(pay))
			s.writeMboxHdr(h)
			out := make([]byte, int(NKNProbeMboxHdrSize)+len(pay))
			copy(out[:NKNProbeMboxHdrSize], EncodeProbeMailboxHeader(h))
			copy(out[NKNProbeMboxHdrSize:], pay)
			params := []uint32{uint32(len(out)), uint32(h.Status), h.RespLen}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: out}, nil
		}
	}
	if c.Wire.Code == NKNPTPOpOut && s.enabled && len(c.Wire.Params) >= 5 && c.Wire.Params[0] == NKNPTPOutMboxExec {
		cmdID := c.Wire.Params[1]
		if pay, ok := s.handleCMOSCmd(cmdID, c.Wire.Params[2], c.Wire.Params[3], c.Wire.Params[4]); ok {
			h := s.readMboxHdr()
			h.Cmd = cmdID
			h.ReqSeq++
			h.AckSeq = h.ReqSeq
			h.Status = NKNPrbOK
			h.RespLen = uint32(len(pay))
			s.writeMboxHdr(h)
			if len(pay) > 0 {
				s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
			}
			params := []uint32{uint32(h.Status), h.RespLen, h.AckSeq}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil
		}
	}
	if c.Wire.Code == NKNPTPOpOut && s.enabled && len(c.Wire.Params) >= 4 && c.Wire.Params[0] == NKNPTPOutWriteMem {
		va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
		res, err := s.item6OTASession.Exec(c)
		if va == NKNProbeMboxVA+MboxOffReqSeq {
			h := s.readMboxHdr()
			if pay, ok := s.handleCMOSCmd(h.Cmd, uint32(h.Arg0), uint32(h.Arg1), uint32(h.Arg2)); ok {
				h.Status = NKNPrbOK
				h.RespLen = uint32(len(pay))
				h.AckSeq = h.ReqSeq
				s.writeMboxHdr(h)
				if len(pay) > 0 {
					s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
				}
			}
		}
		return res, err
	}
	return s.item6OTASession.Exec(c)
}

func TestProbeClientOTPDumpAndDiagEndToEnd(t *testing.T) {
	sess := newCMOSOTPDiagMockSession()
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.DisableInitialWait = true

	// 1. Live OTP dump over zero-0xF001 native PTP.
	cal, err := cli.DumpCMOSOTP()
	if err != nil {
		t.Fatalf("DumpCMOSOTP: %v", err)
	}
	if cal.TotalBytes != 768 || !cal.TempAvailable || cal.CMOSTempC != 37.5 ||
		cal.Summary.TopVsBotDiffBytes == 0 || math.Abs(cal.Summary.MeanGainRatio-1.016) > 0.002 {
		t.Fatalf("DumpCMOSOTP unexpected result: %+v", cal)
	}

	// 2. Read-only live CMOS diag.
	diag, err := cli.ReadCMOSDiag()
	if err != nil {
		t.Fatalf("ReadCMOSDiag: %v", err)
	}
	if diag.Reg1300Calib != 0x05 || diag.Reg1400PostGain != 0x00 || diag.Reg0166SlvsL1 != 0x41 ||
		diag.Reg0084FDGSel != 0x03 || diag.Reg0001ModeID != 0x0D ||
		!diag.CTXValid || diag.CTXModeID != 13 || diag.CTXHMAX != 1344 || diag.CTXVMAX != 2186 ||
		!diag.TGShadowValid || len(diag.TGShadows) != 3 || diag.TGShadows[0].HMAX != 1344 ||
		!diag.TempAvailable || diag.CMOSTempC != 37.5 {
		t.Fatalf("ReadCMOSDiag mismatch: %+v", diag)
	}
	var outBuf bytes.Buffer
	PrintCMOSDiagReport(&outBuf, diag)
	if !strings.Contains(outBuf.String(), "HMAX=1344") || !strings.Contains(outBuf.String(), "37.50 C") {
		t.Fatalf("PrintCMOSDiagReport missing expected fields:\n%s", outBuf.String())
	}

	// 3. Opt-in expert write (0x1300=0x00, 0x1400=0x01) + restore back to stock.
	v0 := uint8(0x00)
	v1 := uint8(0x01)
	acts, err := cli.ApplyCMOSDiagExpert(CMOSDiagExpertOptions{
		CalibReg:    &v0,
		PostADCGain: &v1,
		IUnderstand: true,
		TTLVDs:      60,
	})
	if err != nil || len(acts) != 2 || sess.spiRegs[0x1300] != 0x00 || sess.spiRegs[0x1400] != 0x01 {
		t.Fatalf("ApplyCMOSDiagExpert write failed: acts=%v err=%v regs=(0x%x,0x%x)", acts, err, sess.spiRegs[0x1300], sess.spiRegs[0x1400])
	}
	if _, err := cli.ApplyCMOSDiagExpert(CMOSDiagExpertOptions{Restore: true}); err != nil {
		t.Fatalf("ApplyCMOSDiagExpert restore failed: %v", err)
	}
	if sess.spiRegs[0x1300] != 0x05 || sess.spiRegs[0x1400] != 0x00 {
		t.Fatalf("restore did not revert 0x1300/0x1400: 0x%x / 0x%x", sess.spiRegs[0x1300], sess.spiRegs[0x1400])
	}
	if sess.f001Calls != 0 {
		t.Fatalf("expected 0 0xF001 maint calls, got %d", sess.f001Calls)
	}
}
