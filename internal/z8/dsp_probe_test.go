// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

func s16u(v int16) uint16 { return uint16(v) }

func TestDSPWireEncodeDecode(t *testing.T) {
	inj := DSPInjReq{
		Flags:      NKNDSPInjFLut1Const | NKNDSPInjFM2Ovr | NKNDSPInjFApplyNow,
		TargetMask: NKNDSPTgtBoth,
		TTLMs:      45000,
		Lut1R15:    16384,
		Lut1G15:    20000,
		Lut1B15:    32767,
		M2:         [9]int16{109, 366, 37, -117, -395, 512, 512, -465, -47},
	}
	raw := EncodeDSPInjReq(inj)
	if len(raw) != int(NKNDSPInjReqSize) {
		t.Fatalf("inj req len=%d want %d", len(raw), NKNDSPInjReqSize)
	}
	le := binary.LittleEndian
	if got := le.Uint32(raw[0:4]); got != NKNDSPInjMagic {
		t.Fatalf("magic=0x%08x want 0x%08x", got, NKNDSPInjMagic)
	}
	if got := le.Uint16(raw[0x10:0x12]); got != 16384 {
		t.Fatalf("r15=%d want 16384", got)
	}
	if got := int16(le.Uint16(raw[0x18+3*2 : 0x1A+3*2])); got != -117 {
		t.Fatalf("m2[3]=%d want -117", got)
	}

	// Build a 192 B status blob and verify frozen offsets.
	sb := make([]byte, NKNDSPStatusSize)
	le.PutUint32(sb[0x00:0x04], NKNDSPStatMagic)
	le.PutUint32(sb[0x04:0x08], 1)
	le.PutUint32(sb[0x08:0x0C], 1)
	le.PutUint32(sb[0x14:0x18], 59123)
	le.PutUint64(sb[0x40:0x48], 0x0A15088B00)
	le.PutUint64(sb[0x48:0x50], 0x0A15081B00)
	le.PutUint16(sb[0x68:0x6A], 12345)
	le.PutUint16(sb[0x70:0x72], s16u(-45))
	le.PutUint32(sb[0xA8:0xAC], 0x3F)
	st, err := DecodeDSPStatus(sb)
	if err != nil {
		t.Fatalf("DecodeDSPStatus: %v", err)
	}
	if !st.Armed || st.LVShVA != 0x0A15088B00 || st.StillShVA != 0x0A15081B00 || st.LastM2LV[0] != -45 || st.ShadowSavedMask != 0x3F {
		t.Fatalf("unexpected decoded status: %+v", st)
	}

	// Build a 160 B sample blob and verify M2 12-bit signed unpacking.
	sm := make([]byte, NKNDSPSampleSize)
	le.PutUint32(sm[0x00:0x04], NKNDSPSampMagic)
	le.PutUint32(sm[0x04:0x08], 1)
	le.PutUint32(sm[0x08:0x0C], NKNDSPSampFValidLV|NKNDSPSampFDispActive|NKNDSPSampFM2Valid)
	le.PutUint32(sm[0x40:0x44], 128<<8)
	le.PutUint32(sm[0x44:0x48], 96<<8)
	le.PutUint32(sm[0x48:0x4C], 160<<8)
	le.PutUint32(sm[0x74:0x78], (109&0xFFF)|((366&0xFFF)<<16))
	le.PutUint32(sm[0x78:0x7C], (37&0xFFF)|((uint32(s16u(-117))&0xFFF)<<16))
	le.PutUint32(sm[0x84:0x88], uint32(s16u(-47))&0xFFF)
	samp, err := DecodeDSPSample(sm)
	if err != nil {
		t.Fatalf("DecodeDSPSample: %v", err)
	}
	if !samp.ValidLV || samp.YMean != 128.0 || samp.CbMean != 96.0 || samp.CrMean != 160.0 ||
		samp.MipuM2[0] != 109 || samp.MipuM2[1] != 366 || samp.MipuM2[3] != -117 || samp.MipuM2[8] != -47 {
		t.Fatalf("unexpected decoded sample: %+v", samp)
	}

	// Reg & Blk patch validation.
	rp, err := EncodeDSPRegPatchReq(DSPRegPatchReq{
		Flags:      NKNDSPInjFApplyNow,
		TargetMask: NKNDSPTgtLV,
		Pairs:      []DSPRegPair{{Off: 0x3390, Val: 0x01000100}},
	})
	if err != nil || len(rp) != 24 {
		t.Fatalf("EncodeDSPRegPatchReq failed: len=%d err=%v", len(rp), err)
	}
	if _, err := EncodeDSPRegPatchReq(DSPRegPatchReq{Pairs: []DSPRegPair{{Off: 0x100, Val: 1}}}); err == nil {
		t.Fatalf("expected error on out-of-range reg offset")
	}
	bp, err := EncodeDSPBlkPatchReq(DSPBlkPatchReq{
		Flags:      NKNDSPInjFApplyNow,
		TargetMask: NKNDSPTgtLV,
		Off:        0x3390,
		Data:       make([]byte, 64),
	})
	if err != nil || len(bp) != 80 {
		t.Fatalf("EncodeDSPBlkPatchReq failed: len=%d err=%v", len(bp), err)
	}
}

type mockDSPNativeSess struct {
	scratch []byte
	lastCmd uint32
	lastSub uint32
	lastPay []byte
	reply   []byte
}

func (m *mockDSPNativeSess) Close() error { return nil }
func (m *mockDSPNativeSess) Exec(cmd cmds.Command) (transport.Result, error) {
	le := binary.LittleEndian
	switch cmd.Wire.Code {
	case NKNPTPOpIn:
		sub := cmd.Wire.Params[0]
		switch sub {
		case NKNPTPInInfo:
			info := EncodeNativePTPInfo(NativePTPInfo{
				OvlState: NKNPrbStProbeLoaded | NKNPrbStPTPExtOn,
				MboxVA:   NKNProbeMboxVA,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: info, Params: []uint32{uint32(len(info))}}, nil
		case NKNPTPInMboxExec:
			m.lastCmd = cmd.Wire.Params[1]
			m.lastSub = cmd.Wire.Params[2]
			resp := make([]byte, int(NKNProbeMboxHdrSize)+len(m.reply))
			le.PutUint64(resp[0:8], NKNProbeMboxMagic)
			le.PutUint32(resp[MboxOffRespLen:], uint32(len(m.reply)))
			copy(resp[NKNProbeMboxHdrSize:], m.reply)
			return transport.Result{OK: true, Code: ptp.RCOK, Data: resp, Params: []uint32{uint32(len(resp)), 0, uint32(len(m.reply))}}, nil
		case NKNPTPInReadMboxPayload:
			resp := make([]byte, int(NKNProbeMboxHdrSize)+len(m.reply))
			le.PutUint64(resp[0:8], NKNProbeMboxMagic)
			le.PutUint32(resp[MboxOffRespLen:], uint32(len(m.reply)))
			copy(resp[NKNProbeMboxHdrSize:], m.reply)
			return transport.Result{OK: true, Code: ptp.RCOK, Data: resp, Params: []uint32{uint32(len(resp)), 0, uint32(len(m.reply))}}, nil
		case NKNPTPInReadMem:
			va := uint64(cmd.Wire.Params[1]) | (uint64(cmd.Wire.Params[2]) << 32)
			n := cmd.Wire.Params[3]
			off := int(va - NKNProbeScratchVA)
			chunk := append([]byte(nil), m.scratch[off:off+int(n)]...)
			return transport.Result{OK: true, Code: ptp.RCOK, Data: chunk, Params: []uint32{n}}, nil
		}
	case NKNPTPOpOut:
		if cmd.Wire.Params[0] == NKNPTPOutMboxExec {
			m.lastCmd = cmd.Wire.Params[1]
			m.lastSub = cmd.Wire.Params[2]
			m.lastPay = append([]byte(nil), cmd.Data...)
			return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{0, uint32(len(m.reply)), 1}}, nil
		}
	}
	return transport.Result{OK: false, Code: 0x2005}, nil
}

func TestDSPProbeClientNativeDump(t *testing.T) {
	payload := bytes.Repeat([]byte{0x12, 0x34, 0x56, 0x78}, 256) // 1024 B
	dumpHdr := make([]byte, NKNDSPDumpRespSz)
	le := binary.LittleEndian
	le.PutUint32(dumpHdr[0x00:0x04], NKNDSPDumpMagic)
	le.PutUint32(dumpHdr[0x04:0x08], NKNDSPDumpSelLVSh)
	le.PutUint64(dumpHdr[0x08:0x10], 0x0A15088B00)
	le.PutUint32(dumpHdr[0x10:0x14], uint32(len(payload)))
	le.PutUint32(dumpHdr[0x14:0x18], crc32.ChecksumIEEE(payload))

	ms := &mockDSPNativeSess{scratch: payload, reply: dumpHdr}
	cli := NewProbeClient(ms, &cmds.Builder{})
	resp, got, err := cli.DSPDumpShadow(NKNDSPDumpSelLVSh)
	if err != nil {
		t.Fatalf("DSPDumpShadow: %v", err)
	}
	if ms.lastCmd != NKNPrbCmdDSPProbe || ms.lastSub != NKNDSPOpDumpShadow {
		t.Fatalf("unexpected cmd=%d sub=%d", ms.lastCmd, ms.lastSub)
	}
	if resp.SrcVA != 0x0A15088B00 || !bytes.Equal(got, payload) {
		t.Fatalf("dump payload mismatch")
	}
}
