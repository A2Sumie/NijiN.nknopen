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

func TestCEVAWireEncodeDecode(t *testing.T) {
	le := binary.LittleEndian

	// 1. CEVAStatus (256 B) frozen offsets.
	sb := make([]byte, NKNCEVAStatusSize)
	le.PutUint32(sb[0x00:0x04], NKNCEVAStatMagic)
	le.PutUint32(sb[0x04:0x08], 1)
	le.PutUint32(sb[0x08:0x0C], NKNCEVAHookAll)
	le.PutUint32(sb[0x0C:0x10], 55000)
	le.PutUint32(sb[0x20:0x24], 2)
	le.PutUint32(sb[0x24:0x28], 2)
	le.PutUint32(sb[0x28:0x2C], 2)
	le.PutUint32(sb[0x3C:0x40], 0x3F)
	le.PutUint32(sb[0x6C:0x70], 1)
	le.PutUint32(sb[0x90:0x94], 3)
	le.PutUint32(sb[0xA8:0xAC], 0x0FF)
	le.PutUint32(sb[0xAC:0xB0], 320|(256<<16))
	le.PutUint32(sb[0xC0:0xC4], 1|(4<<16))
	le.PutUint32(sb[0xC4:0xC8], 0x54)
	le.PutUint32(sb[0xD0:0xD4], 1)
	le.PutUint32(sb[0xD4:0xD8], 24722)
	le.PutUint64(sb[0xF0:0xF8], 0x0A10140000)
	le.PutUint64(sb[0xF8:0x100], 0x0A009E40C0)
	st, err := DecodeCEVAStatus(sb)
	if err != nil {
		t.Fatalf("DecodeCEVAStatus: %v", err)
	}
	if st.ArmedMask != NKNCEVAHookAll || st.DSPState[2] != 2 || st.NP2KLoadedMask != 0x3F ||
		st.IPUReady != 1 || st.IPUFifoCnt != 3 || st.IPUDescW != 320 || st.IPUDescH != 256 ||
		st.IPUDescSlot != 1 || st.IPUDescNumDet != 4 || st.TL4Booted != 1 || st.TL4RPCCnt != 24722 ||
		st.IPUDescInPA != 0x0A10140000 || st.IPUDescOutPA != 0x0A009E40C0 {
		t.Fatalf("unexpected decoded CEVAStatus: %+v", st)
	}

	// 2. CEVAExecReq (80 B) encoding & ident PA bus guard.
	reqBytes, err := EncodeCEVAExecReq(CEVAExecReq{
		Target:     NKNCEVAExecTgtBDSP,
		UnitID:     0,
		FuncOrMsg:  0x0C,
		InParamPA:  0x0A10140000,
		OutParamPA: 0x0A10141000,
		InCleanLen: 64,
		OutInvLen:  64,
	})
	if err != nil || len(reqBytes) != int(NKNCEVAExecReqSize) {
		t.Fatalf("EncodeCEVAExecReq: len=%d err=%v", len(reqBytes), err)
	}
	if le.Uint32(reqBytes[0:4]) != NKNCEVAExecReqMagic || le.Uint64(reqBytes[0x20:0x28]) != 0x0A10140000 {
		t.Fatalf("bad encoded CEVAExecReq header")
	}
	if _, err := EncodeCEVAExecReq(CEVAExecReq{Target: NKNCEVAExecTgtBDSP, InParamPA: 0x0E10140000}); err == nil {
		t.Fatalf("expected error on 0x0E WB alias in_param_pa")
	}

	// 3. CEVAExecResp (96 B).
	rb := make([]byte, NKNCEVAExecRespSize)
	le.PutUint32(rb[0x00:0x04], NKNCEVAExecRespMagic)
	le.PutUint32(rb[0x04:0x08], NKNCEVAExecTgtIPU)
	le.PutUint32(rb[0x08:0x0C], 1)
	le.PutUint32(rb[0x10:0x14], 420)
	le.PutUint32(rb[0x20:0x24], 123456)
	le.PutUint64(rb[0x30:0x38], 0x0A10140000)
	rb[0x40] = 0xAA
	er, err := DecodeCEVAExecResp(rb)
	if err != nil {
		t.Fatalf("DecodeCEVAExecResp: %v", err)
	}
	if er.ExecRC != 1 || er.DurUs != 420 || er.AuxCycles[0] != 123456 || er.OutHeadHex[:2] != "aa" {
		t.Fatalf("unexpected decoded CEVAExecResp: %+v", er)
	}

	// 4. CEVARingDump CRC-32 validation + symbolic decoding.
	ringRaw := make([]byte, NKNCEVARingHdrSize+2*NKNCEVARecSize)
	le.PutUint32(ringRaw[0x00:0x04], NKNCEVARingMagic)
	le.PutUint32(ringRaw[0x04:0x08], 1)
	le.PutUint32(ringRaw[0x08:0x0C], 2)
	le.PutUint32(ringRaw[0x10:0x14], 1)
	le.PutUint32(ringRaw[0x14:0x18], 2)
	le.PutUint32(ringRaw[0x18:0x1C], uint32(len(ringRaw)))
	// Rec 0: BDSP_TX DSP#2 NP2K_Infer
	r0 := ringRaw[32 : 32+192]
	le.PutUint32(r0[0:4], 1)
	r0[0x0C] = NKNCEVARecBDSPTx
	r0[0x0D] = 2
	r0[0x0F] = NKNCEVARecFSnapA
	le.PutUint32(r0[0x10:0x14], 0x20)
	// Rec 1: IPU_RX 0x02C6
	r1 := ringRaw[32+192:]
	le.PutUint32(r1[0:4], 2)
	r1[0x0C] = NKNCEVARecIPURx
	r1[0x0D] = 1
	le.PutUint32(r1[0x10:0x14], 0x02C6)
	le.PutUint32(ringRaw[0x1C:0x20], crc32.ChecksumIEEE(ringRaw))

	rd, err := DecodeCEVARingDump(ringRaw)
	if err != nil {
		t.Fatalf("DecodeCEVARingDump: %v", err)
	}
	if len(rd.Records) != 2 || rd.Records[0].Symbol != "CVehicleDetectionApi" || rd.Records[1].Symbol != "PCNNP_1_Dense32x32_FP16" {
		t.Fatalf("unexpected decoded ring records: %+v", rd.Records)
	}
	ringRaw[40] ^= 0xFF
	if _, err := DecodeCEVARingDump(ringRaw); err == nil {
		t.Fatalf("expected CRC error on corrupted CEVR ring")
	}

	// 5. Hook mask & selector parsers.
	if m, err := ParseCEVAHookMask("bdsp,tl4"); err != nil || m != (NKNCEVAHookBDSP|NKNCEVAHookTL4) {
		t.Fatalf("ParseCEVAHookMask failed: m=0x%x err=%v", m, err)
	}
	if sel, err := ParseCEVADumpSel("np2k-m2"); err != nil || sel != NKNCEVADumpNP2KM2 {
		t.Fatalf("ParseCEVADumpSel failed: sel=%d err=%v", sel, err)
	}
}

type mockCEVANativeSess struct {
	fullRegion []byte
	scratch    []byte
	chunksSeen int
}

func (m *mockCEVANativeSess) Close() error { return nil }
func (m *mockCEVANativeSess) Exec(cmd cmds.Command) (transport.Result, error) {
	le := binary.LittleEndian
	if cmd.Wire.Code == NKNPTPOpIn {
		switch cmd.Wire.Params[0] {
		case NKNPTPInInfo:
			info := EncodeNativePTPInfo(NativePTPInfo{
				OvlState: NKNPrbStProbeLoaded | NKNPrbStPTPExtOn,
				MboxVA:   NKNProbeMboxVA,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: info, Params: []uint32{uint32(len(info))}}, nil
		case NKNPTPInMboxExec:
			sub := cmd.Wire.Params[2]
			if cmd.Wire.Params[1] == NKNPrbCmdCEVAProbe && sub == NKNCEVAOpDumpMem {
				sel := cmd.Wire.Params[3]
				off := cmd.Wire.Params[4]
				end := off + NKNCEVADumpChunkMax
				if end > uint32(len(m.fullRegion)) {
					end = uint32(len(m.fullRegion))
				}
				m.scratch = m.fullRegion[off:end]
				m.chunksSeen++
				pay := make([]byte, NKNCEVADumpRespSize)
				le.PutUint32(pay[0x00:0x04], NKNCEVADumpMagic)
				le.PutUint32(pay[0x04:0x08], sel)
				le.PutUint64(pay[0x08:0x10], 0x0A02470000+uint64(off))
				le.PutUint32(pay[0x10:0x14], uint32(len(m.fullRegion)))
				le.PutUint32(pay[0x14:0x18], uint32(len(m.scratch)))
				le.PutUint32(pay[0x18:0x1C], crc32.ChecksumIEEE(m.scratch))
				resp := make([]byte, int(NKNProbeMboxHdrSize)+len(pay))
				le.PutUint64(resp[0:8], NKNProbeMboxMagic)
				le.PutUint32(resp[MboxOffRespLen:], uint32(len(pay)))
				copy(resp[NKNProbeMboxHdrSize:], pay)
				return transport.Result{OK: true, Code: ptp.RCOK, Data: resp, Params: []uint32{uint32(len(resp)), 0, uint32(len(pay))}}, nil
			}
		case NKNPTPInReadMem:
			va := uint64(cmd.Wire.Params[1]) | (uint64(cmd.Wire.Params[2]) << 32)
			n := cmd.Wire.Params[3]
			off := int(va - NKNProbeScratchVA)
			chunk := append([]byte(nil), m.scratch[off:off+int(n)]...)
			return transport.Result{OK: true, Code: ptp.RCOK, Data: chunk, Params: []uint32{n}}, nil
		}
	}
	return transport.Result{OK: false, Code: 0x2005}, nil
}

func TestCEVADumpMemPaged(t *testing.T) {
	// 130 KiB > 2 x 60 KiB chunks to exercise multi-chunk paging + CRC.
	full := make([]byte, 130*1024)
	for i := range full {
		full[i] = byte((i * 73) ^ (i >> 8))
	}
	ms := &mockCEVANativeSess{fullRegion: full}
	cli := NewProbeClient(ms, &cmds.Builder{})
	resp, got, err := cli.CEVADumpMem(NKNCEVADumpNP2KM1, 0, nil)
	if err != nil {
		t.Fatalf("CEVADumpMem paged: %v", err)
	}
	if ms.chunksSeen != 3 || resp.ByteLen != uint32(len(full)) || !bytes.Equal(got, full) {
		t.Fatalf("paged dump mismatch: chunks=%d len=%d want=%d", ms.chunksSeen, len(got), len(full))
	}
}
