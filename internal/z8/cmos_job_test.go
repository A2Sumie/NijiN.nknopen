// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
)

func TestNKNJEncodePresetsSafetyAndNKNRDecode(t *testing.T) {
	// 1. All 4 built-in presets encode cleanly with valid IEEE CRC-32 and zero mutating ops.
	for _, p := range []string{"page0-dgo-audit", "timing-sweep", "full-hw-probe", "ro-highpage"} {
		spec, err := BuildJobPreset(p)
		if err != nil {
			t.Fatalf("BuildJobPreset(%q): %v", p, err)
		}
		if JobSpecHasMutatingOps(spec) {
			t.Fatalf("preset %q must be read-only", p)
		}
		pkt, err := EncodeJobPacket(spec)
		if err != nil {
			t.Fatalf("EncodeJobPacket(%q): %v", p, err)
		}
		le := binary.LittleEndian
		if string(pkt[0:4]) != "NKNJ" || le.Uint32(pkt[0x08:0x0C]) != uint32(len(pkt)) {
			t.Fatalf("preset %q bad NKNJ header", p)
		}
		wantCRC := crc32.ChecksumIEEE(pkt[NKNJHdrSize:])
		if gotCRC := le.Uint32(pkt[0x0C:0x10]); gotCRC != wantCRC {
			t.Fatalf("preset %q CRC mismatch: got 0x%08x want 0x%08x", p, gotCRC, wantCRC)
		}
	}

	// 2. Hard B.3 DO-NOT-TOUCH blacklist enforced before encoding NKNJ!
	if _, err := EncodeJobPacket(JobSpec{
		Steps: []JobStepSpec{{Op: "spi8_write", A0: 0x0000, A1: 0x01, A2: 0xff}},
	}); err == nil {
		t.Fatal("expected DO-NOT-TOUCH 0x0000 in NKNJ to be rejected")
	}

	// 3. Inline TIMING_APPLY_TTL struct automatically placed at 8-byte aligned offset!
	tplySpec := JobSpec{
		JobID:   0x12345678,
		Autorun: true,
		Steps: []JobStepSpec{
			{Op: "wait_vd", A0: 2},
			{
				Op: "timing_apply_ttl",
				TimingApply: &TimingApplyRequest{
					TTLVDs: 8,
					Flags:  NKNPrbFlagTGTrig | NKNPrbFlagAbortOnErr,
					MMIO:   []TimingApplyMMIOReq{{Addr: SC2007TGCh1HMAXAddr, Val: 0x02490249, Mask: 0xFFFFFFFF}},
				},
			},
		},
	}
	pkt, err := EncodeJobPacket(tplySpec)
	if err != nil {
		t.Fatalf("EncodeJobPacket(tply): %v", err)
	}
	le := binary.LittleEndian
	wantOff := uint64(NKNJHdrSize + 2*NKNJStepSize) // 64 + 64 = 128 (8B-aligned!)
	if gotOff := le.Uint64(pkt[NKNJHdrSize+NKNJStepSize+0x08:]); gotOff != wantOff {
		t.Fatalf("timing_apply_ttl inline offset=%d want %d", gotOff, wantOff)
	}
	if string(pkt[wantOff:wantOff+4]) != "TPLY" {
		t.Fatalf("inline payload magic=%q want TPLY", string(pkt[wantOff:wantOff+4]))
	}
	if le.Uint32(pkt[0x18:0x1C])&NKNJFlagAutorun == 0 {
		t.Fatal("expected NKNJ_F_AUTORUN flag set")
	}

	// 4. Decode synthetic NKNR packet containing 8-byte aligned records across mixed opcodes.
	var body []byte
	appendRec := func(idx, op uint16, rc int32, tms uint32, data []byte) {
		var rh [16]byte
		le.PutUint16(rh[0:2], idx)
		le.PutUint16(rh[2:4], op)
		le.PutUint32(rh[4:8], uint32(rc))
		le.PutUint32(rh[8:12], uint32(len(data)))
		le.PutUint32(rh[12:16], tms)
		body = append(body, rh[:]...)
		body = append(body, data...)
		for len(body)%8 != 0 {
			body = append(body, 0)
		}
	}
	appendRec(0, JobOpSpi8Dump, NKNPrbOK, 5, []byte{0x00, 0x3d, 0x01}) // odd 3B -> padded to 8B!
	appendRec(1, JobOpSpi8Write, NKNPrbOK, 12, []byte{0x00, 0x04, 2, 0})
	var slvData [36]byte
	le.PutUint32(slvData[0:4], 0x00000001)
	le.PutUint32(slvData[4:8], 0x00000001)
	appendRec(2, JobOpChkSLVSECErr, NKNPrbErrSLVSEC, 20, slvData[:])
	appendRec(3, JobOpDGOState, NKNPrbOK, 30, EncodeDGOStateReport(&DGOStateReport{
		Reg0084Stage: 0x03, RAMVDCnt: 42, CTX: DGOStreamCtx{ModeID: 0, HMAX: 586, VMAX: 1024},
	}))

	nknr := make([]byte, int(NKNRHdrSize)+len(body))
	copy(nknr[NKNRHdrSize:], body)
	nknrHdr := NKNRHeader{
		TotalLen:   uint32(len(nknr)),
		CRC32:      crc32.ChecksumIEEE(body),
		JobID:      0x42424242,
		State:      NKNRStateFailed,
		Status:     NKNPrbErrSLVSEC,
		StepsDone:  4,
		StepCount:  4,
		FailStep:   2,
		ElapsedMs:  35,
		Restored:   1,
		SLVSECMask: 0x00000001,
	}
	copy(nknr[:NKNRHdrSize], EncodeNKNRHeader(nknrHdr))

	res, err := DecodeJobResult(nknr)
	if err != nil {
		t.Fatalf("DecodeJobResult: %v", err)
	}
	if !res.CRCValid || len(res.Records) != 4 || res.Header.Status != NKNPrbErrSLVSEC ||
		res.Records[0].RawHex != "003d01" || res.Records[1].Spi8Write.AppliedVal != 0x04 ||
		res.Records[2].SLVSEC.NewErrMask != 1 || res.Records[3].DGOState.RAMVDCnt != 42 {
		t.Fatalf("decoded NKNR mismatch: %+v", res)
	}

	var out bytes.Buffer
	PrintJobResult(&out, res)
	if !strings.Contains(out.String(), "ERR_SLVSEC") || !strings.Contains(out.String(), "restored=1") {
		t.Fatalf("PrintJobResult missing expected summary:\n%s", out.String())
	}

	// Corrupt NKNR CRC must be rejected.
	bad := append([]byte(nil), nknr...)
	bad[NKNRHdrSize+16] ^= 0xff
	if _, err := DecodeJobResult(bad); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected NKNR CRC-32 mismatch error, got %v", err)
	}
}

func TestEndToEndAutonomousRunJobAndTimingProbeWithAutoMaint(t *testing.T) {
	ext := newFakeDgoTimingSession()
	// Extend mailbox handler with CMD 18..20 executing NKNJ steps from JOB_IN -> JOB_OUT!
	var statusPolls int
	var jobDone bool
	execJob := func() {
		le := binary.LittleEndian
		inHdr := ext.readMem(NKNProbeJobInVA, NKNJHdrSize)
		totalIn := le.Uint32(inHdr[0x08:0x0C])
		pkt := ext.readMem(NKNProbeJobInVA, totalIn)
		jobID := le.Uint32(pkt[0x10:0x14])
		stepCnt := le.Uint32(pkt[0x14:0x18])

		var body []byte
		appendRec := func(idx, op uint16, rc int32, tms uint32, data []byte) {
			var rh [16]byte
			le.PutUint16(rh[0:2], idx)
			le.PutUint16(rh[2:4], op)
			le.PutUint32(rh[4:8], uint32(rc))
			le.PutUint32(rh[8:12], uint32(len(data)))
			le.PutUint32(rh[12:16], tms)
			body = append(body, rh[:]...)
			body = append(body, data...)
			for len(body)%8 != 0 {
				body = append(body, 0)
			}
		}

		finalState := NKNRStateDone
		finalStatus := NKNPrbOK
		failStep := uint32(0xFFFFFFFF)
		var stepsDone, restored, slvMask uint32
		ext.slvsErrL0 = 0

		for i := uint32(0); i < stepCnt; i++ {
			off := int(NKNJHdrSize) + int(i)*int(NKNJStepSize)
			op := le.Uint16(pkt[off : off+2])
			sf := le.Uint16(pkt[off+2 : off+4])
			a0 := le.Uint64(pkt[off+8 : off+16])
			stepsDone++

			switch op {
			case JobOpChkSLVSECErr:
				var sd [36]byte
				if ext.tgHMAX < ext.errAtHMAXBelow {
					ext.slvsErrL0 |= 1
				}
				le.PutUint32(sd[0:4], ext.slvsErrL0)
				le.PutUint32(sd[4:8], ext.slvsErrL0)
				if ext.slvsErrL0 != 0 && (sf&NKNJStepAbortOnErr) != 0 {
					slvMask = ext.slvsErrL0
					ext.tgHMAX = ext.origTGHMAX
					restored++
					appendRec(uint16(i), op, NKNPrbErrSLVSEC, i*5, sd[:])
					finalState = NKNRStateFailed
					finalStatus = NKNPrbErrSLVSEC
					failStep = i
					goto finish
				}
				appendRec(uint16(i), op, NKNPrbOK, i*5, sd[:])
			case JobOpTimingApplyTTL:
				req, err := DecodeTimingApplyRequest(pkt[a0 : a0+uint64(NKNProbeTApplySize)])
				if err != nil {
					appendRec(uint16(i), op, NKNPrbErrBadArg, i*5, nil)
					continue
				}
				resp := &TimingApplyResponse{TTLVDs: req.TTLVDs}
				for _, m := range req.MMIO {
					if m.Addr == SC2007TGCh1HMAXAddr {
						ext.tgHMAX = (m.Val & 0xffff) + 1
						resp.MMIO = append(resp.MMIO, TimingApplyMMIOResp{Addr: m.Addr, OrigVal: 895, AppliedVal: m.Val})
					}
				}
				appendRec(uint16(i), op, NKNPrbOK, i*5, EncodeTimingApplyResponse(resp))
			case JobOpTimingMeasure:
				lineUs := float64(ext.tgHMAX) * 1e6 / float64(IMX609INCKHz)
				vdUs := uint32(float64(ext.tgVMAX) * lineUs)
				sofUs := uint32(909.0 * lineUs)
				tr := EncodeTimingReport(&TimingReport{
					CntFrqHz: 24_000_000, SamplesCollected: 4, SOFSamples: 4,
					VDPeriodMinUs: vdUs, VDPeriodAvgUs: vdUs, VDPeriodMaxUs: vdUs,
					SOFToEOFMinUs: sofUs, SOFToEOFAvgUs: sofUs, SOFToEOFMaxUs: sofUs,
					CtxMode: 12, CtxHMAX: uint16(ext.tgHMAX), CtxVMAX: uint16(ext.tgVMAX),
					TGRegs:      []CMOSSnapReg{{Addr: SC2007TGCh1HMAXAddr, Val: ((ext.tgHMAX - 1) << 16) | (ext.tgHMAX - 1)}},
					VDPeriodsUs: []uint32{vdUs, vdUs, vdUs, vdUs},
				})
				appendRec(uint16(i), op, NKNPrbOK, i*5, tr)
			case JobOpSpi8Restore:
				ext.tgHMAX = ext.origTGHMAX
				restored++
				var rb [4]byte
				le.PutUint32(rb[:], 1)
				appendRec(uint16(i), op, NKNPrbOK, i*5, rb[:])
			default:
				appendRec(uint16(i), op, NKNPrbOK, i*5, nil)
			}
		}

	finish:
		out := make([]byte, int(NKNRHdrSize)+len(body))
		copy(out[NKNRHdrSize:], body)
		hdr := NKNRHeader{
			TotalLen:   uint32(len(out)),
			CRC32:      crc32.ChecksumIEEE(body),
			JobID:      jobID,
			State:      finalState,
			Status:     finalStatus,
			StepsDone:  stepsDone,
			StepCount:  stepCnt,
			FailStep:   failStep,
			ElapsedMs:  42,
			Restored:   restored,
			SLVSECMask: slvMask,
		}
		copy(out[:NKNRHdrSize], EncodeNKNRHeader(hdr))
		ext.writeMem(NKNProbeJobOutVA, out)
		jobDone = true
	}

	handler := func() {
		h := ext.readMboxHdr()
		switch h.Cmd {
		case NKNPrbCmdJobStart:
			statusPolls = 0
			jobDone = false
			// Mark running initially; complete on 2nd status poll to prove outside-0xF001 polling!
			runHdr := EncodeNKNRHeader(NKNRHeader{TotalLen: NKNRHdrSize, State: NKNRStateRunning})
			ext.writeMem(NKNProbeJobOutVA, runHdr)
			h.Status = NKNPrbOK
			h.RespLen = 0
			h.AckSeq = h.ReqSeq
			ext.writeMboxHdr(h)
		case NKNPrbCmdJobStatus:
			statusPolls++
			if statusPolls >= 2 && !jobDone {
				execJob()
			}
			hdrBytes := ext.readMem(NKNProbeJobOutVA, NKNRHdrSize)
			ext.writeMem(NKNProbeMboxVA+MboxOffPayload, hdrBytes)
			h.Status = NKNPrbOK
			h.RespLen = NKNRHdrSize
			h.AckSeq = h.ReqSeq
			ext.writeMboxHdr(h)
		case NKNPrbCmdJobAbort:
			ext.tgHMAX = ext.origTGHMAX
			abHdr := EncodeNKNRHeader(NKNRHeader{TotalLen: NKNRHdrSize, State: NKNRStateAborted, Status: NKNPrbErrAborted, Restored: 1})
			ext.writeMem(NKNProbeJobOutVA, abHdr)
			ext.writeMem(NKNProbeMboxVA+MboxOffPayload, abHdr)
			h.Status = NKNPrbOK
			h.RespLen = NKNRHdrSize
			h.AckSeq = h.ReqSeq
			ext.writeMboxHdr(h)
		default:
			ext.handleExtendedMailboxCmd()
		}
	}

	sess := newMaintDeadlockSession(ext.fakeProbeSession, handler)
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.SensorPollInterval = time.Millisecond
	cli.DisableInitialWait = true

	rep, err := cli.RunTimingProbeAutonomous(context.Background(), TimingProbeOptions{
		Target:     "xhs",
		DeltasSpec: "-5%,-10%,-20%,-25%",
		TTLVDs:     8,
		Frames:     4,
		AbortOnErr: true,
	})
	if err != nil {
		t.Fatalf("RunTimingProbeAutonomous: %v", err)
	}
	if sess.maintOpen || !rep.AbortedOnError || len(rep.Steps) != 3 ||
		rep.Steps[0].Verdict != "CLEAN_SPEEDUP" || rep.Steps[2].Verdict != "LINK_ERR" || ext.tgHMAX != 896 {
		t.Fatalf("autonomous timing probe mismatch: maintOpen=%v aborted=%v steps=%d tgHMAX=%d",
			sess.maintOpen, rep.AbortedOnError, len(rep.Steps), ext.tgHMAX)
	}
}
