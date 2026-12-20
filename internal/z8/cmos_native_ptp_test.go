// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// nativePTPSession simulates NKNPROBE.BIN's zero-maint 0x94F0/0x94F1 PTP vendor
// extension AND fails immediately if any 0xF001 Maintenance Mode command is sent
// when assertZeroMaint is true!
type nativePTPSession struct {
	*fakeDgoTimingSession
	enabled      bool
	f001Calls    int
	f002Calls    int
	op94F0Calls  int
	op94F1Calls  int
	maintOpen    bool
}

func newNativePTPSession(enabled bool) *nativePTPSession {
	ext := newFakeDgoTimingSession()
	h := ext.readMboxHdr()
	h.OvlActiveID = NKNOvlIDProbe
	h.OvlState = NKNPrbStProbeLoaded | NKNPrbStFaultGuardOn | NKNPrbStSpi8HookOn
	if enabled {
		h.OvlState |= NKNPrbStPTPExtOn
	}
	h.DiagRingVA = NKDLVA
	h.DiagRingSize = NKDLTotalSize
	ext.writeMboxHdr(h)
	return &nativePTPSession{fakeDgoTimingSession: ext, enabled: enabled}
}

func (n *nativePTPSession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case 0x94fd:
		if len(c.Wire.Params) > 0 {
			switch c.Wire.Params[0] {
			case 0xf001:
				n.f001Calls++
				n.maintOpen = true
			case 0xf002:
				n.f002Calls++
				n.maintOpen = false
			}
		}
		return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
	case NKNPTPOpIn:
		n.op94F0Calls++
		if !n.enabled {
			return transport.Result{OK: false, Code: ptp.RCOperationNotSupported, Note: "0x94F0 not installed"}, nil
		}
		sub := c.Wire.Params[0]
		switch sub {
		case NKNPTPInInfo:
			h := n.readMboxHdr()
			data := EncodeNativePTPInfo(NativePTPInfo{
				OvlState: h.OvlState,
				PTPCalls: uint32(n.op94F0Calls + n.op94F1Calls),
				MboxVA:   NKNProbeMboxVA,
				RingVA:   NKNProbeSpi8RingVA,
				NKDLVA:   NKDLVA,
				JobInVA:  NKNProbeJobInVA,
				JobOutVA: NKNProbeJobOutVA,
			})
			// Mimic real transport calling ptp.CheckResponse(0x94F0, 0x2001, [64], false)!
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{uint32(len(data))}, false)
			return transport.Result{OK: ok, Code: eff, Params: []uint32{uint32(len(data))}, Data: data}, nil
		case NKNPTPInReadMem:
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			ln := c.Wire.Params[3]
			data := n.readMem(va, ln)
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{ln}, false)
			return transport.Result{OK: ok, Code: eff, Params: []uint32{ln}, Data: data}, nil
		case NKNPTPInMboxExec:
			h := n.readMboxHdr()
			h.Cmd = c.Wire.Params[1]
			h.Flags = 0
			h.ReqLen = 0
			h.Arg0 = uint64(c.Wire.Params[2])
			h.Arg1 = uint64(c.Wire.Params[3])
			h.Arg2 = uint64(c.Wire.Params[4])
			h.Arg3 = 0
			h.ReqSeq++
			n.writeMboxHdr(h)
			if h.Cmd == NKNPrbCmdJobStatus {
				hdrBytes := n.readMem(NKNProbeJobOutVA, NKNRHdrSize)
				n.writeMem(NKNProbeMboxVA+MboxOffPayload, hdrBytes)
				h.Status = NKNPrbOK
				h.RespLen = NKNRHdrSize
				h.AckSeq = h.ReqSeq
				n.writeMboxHdr(h)
			} else {
				n.handleExtendedMailboxCmd()
			}
			rh := n.readMboxHdr()
			out := make([]byte, int(NKNProbeMboxHdrSize)+int(rh.RespLen))
			copy(out[:NKNProbeMboxHdrSize], EncodeProbeMailboxHeader(rh))
			if rh.RespLen > 0 {
				copy(out[NKNProbeMboxHdrSize:], n.readMem(NKNProbeMboxVA+MboxOffPayload, rh.RespLen))
			}
			params := []uint32{uint32(len(out)), uint32(rh.Status), rh.RespLen}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: out}, nil
		case NKNPTPInReadNKDL:
			data := n.readMem(NKDLVA, NKDLTotalSize)
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{uint32(len(data))}, false)
			return transport.Result{OK: ok, Code: eff, Params: []uint32{uint32(len(data))}, Data: data}, nil
		case NKNPTPInReadJobOut:
			hdrRaw := n.readMem(NKNProbeJobOutVA, NKNRHdrSize)
			tot := binary.LittleEndian.Uint32(hdrRaw[0x08:0x0C])
			data := n.readMem(NKNProbeJobOutVA, tot)
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{tot}, false)
			return transport.Result{OK: ok, Code: eff, Params: []uint32{tot}, Data: data}, nil
		case NKNPTPInReadRing:
			off := c.Wire.Params[1]
			ln := c.Wire.Params[2]
			if ln == 0 {
				ln = NKNProbeSpi8RingBytes
			}
			data := n.readMem(NKNProbeSpi8RingVA+uint64(off), ln)
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{ln}, false)
			return transport.Result{OK: ok, Code: eff, Params: []uint32{ln}, Data: data}, nil
		case NKNPTPInReadMboxPayload:
			rh := n.readMboxHdr()
			out := make([]byte, int(NKNProbeMboxHdrSize)+int(rh.RespLen))
			copy(out[:NKNProbeMboxHdrSize], EncodeProbeMailboxHeader(rh))
			if rh.RespLen > 0 {
				copy(out[NKNProbeMboxHdrSize:], n.readMem(NKNProbeMboxVA+MboxOffPayload, rh.RespLen))
			}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{uint32(len(out))}, false)
			return transport.Result{OK: ok, Code: eff, Params: []uint32{uint32(len(out))}, Data: out}, nil
		}
	case NKNPTPOpOut:
		n.op94F1Calls++
		if !n.enabled {
			return transport.Result{OK: false, Code: ptp.RCOperationNotSupported}, nil
		}
		payload := c.Data
		if len(payload) == 0 {
			payload = c.Wire.Payload
		}
		sub := c.Wire.Params[0]
		switch sub {
		case NKNPTPOutWriteMem:
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			n.writeMem(va, payload)
			if va == NKNProbeMboxVA+MboxOffReqSeq {
				n.handleExtendedMailboxCmd()
			}
			params := []uint32{uint32(len(payload))}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil
		case NKNPTPOutWriteJobIn:
			n.writeMem(NKNProbeJobInVA, payload)
			autoStart := c.Wire.Params[1] != 0
			if autoStart {
				// Produce a valid completed NKNR right in JOB_OUT.
				body := make([]byte, 0)
				nknr := make([]byte, NKNRHdrSize)
				copy(nknr, EncodeNKNRHeader(NKNRHeader{
					TotalLen:  NKNRHdrSize,
					CRC32:     crc32.ChecksumIEEE(body),
					JobID:     binary.LittleEndian.Uint32(payload[0x10:0x14]),
					State:     NKNRStateDone,
					Status:    NKNPrbOK,
					StepsDone: binary.LittleEndian.Uint32(payload[0x14:0x18]),
					StepCount: binary.LittleEndian.Uint32(payload[0x14:0x18]),
					FailStep:  0xFFFFFFFF,
				}))
				n.writeMem(NKNProbeJobOutVA, nknr)
			}
			params := []uint32{uint32(len(payload)), 0, 0}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil
		case NKNPTPOutMboxExec:
			n.writeMem(NKNProbeMboxVA+MboxOffPayload, payload)
			h := n.readMboxHdr()
			h.Cmd = c.Wire.Params[1]
			h.Flags = 0
			h.ReqLen = uint32(len(payload))
			h.Arg0 = uint64(c.Wire.Params[2])
			h.Arg1 = uint64(c.Wire.Params[3])
			h.Arg2 = uint64(c.Wire.Params[4])
			h.Arg3 = 0
			h.ReqSeq++
			n.writeMboxHdr(h)
			n.handleExtendedMailboxCmd()
			rh := n.readMboxHdr()
			params := []uint32{uint32(rh.Status), rh.RespLen, rh.AckSeq}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil
		}
	}
	return n.fakeDgoTimingSession.Exec(c)
}

func TestNativePTPZeroMaintAndSeamlessFallback(t *testing.T) {
	// 1. Verify ptp.IsMemoryFamily excludes 0x94F0/0x94F1 and CheckResponse succeeds with params[0]=64!
	if ptp.IsMemoryFamily(NKNPTPOpIn) || ptp.IsMemoryFamily(NKNPTPOpOut) {
		t.Fatal("0x94F0/0x94F1 must NOT be in Nikon's 0x94fd/fe/ff dual-layer memory family")
	}
	if eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{64, 0}, false); !ok || eff != ptp.RCOK {
		t.Fatalf("CheckResponse(0x94F0, 0x2001, [64]) = (0x%x, %v), want (0x2001, true)", eff, ok)
	}
	if cmds.NeedsMaint(nknPTPInCmd(&cmds.Builder{}, NKNPTPInInfo)) {
		t.Fatal("0x94F0 must NOT require 0xF001 Maintenance Mode")
	}

	// 2. Native PTP active: ALL probe RPCs + NKDL + ring drain + NKNJ job execute with ZERO 0xF001!
	sess := newNativePTPSession(true)
	// Seed valid NKDL image in RAM.
	nkdlImg := make([]byte, NKDLTotalSize)
	copy(nkdlImg[:NKDLHdrSize], EncodeNKDLHeader(NKDLHeader{BootGen: 5, TickKHz: 24000}))
	sess.writeMem(NKDLVA, nkdlImg)
	sess.pushRingRecord(Spi8RingRecord{VDSeq: 9, TSUs: 200, RegAddr: 0x0084, Val: 0x03, Flags: NKNPrbSpi8RecWrite})

	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.SensorPollInterval = time.Millisecond
	cli.DisableInitialWait = true

	st, err := cli.ReadStatus()
	if err != nil || !st.PTPExtActive || !cli.NativePTPActive() {
		t.Fatalf("native ReadStatus failed: err=%v ptpExt=%v active=%v", err, st.PTPExtActive, cli.NativePTPActive())
	}
	if id, err := cli.Spi8Read(0x0016, 2); err != nil || !bytes.Equal(id, []byte{0x06, 0x09}) {
		t.Fatalf("native Spi8Read = (%x, %v)", id, err)
	}
	if _, err := cli.Spi8Write(Spi8WriteOptions{Reg: 0x0084, Val: 0x02, Mask: 0x03, VDSync: true, TTLVDs: 4}); err != nil {
		t.Fatalf("native Spi8Write(VDSync+TTL): %v", err)
	}
	if _, err := cli.ReadDGOState(); err != nil {
		t.Fatalf("native ReadDGOState: %v", err)
	}
	if _, err := cli.MeasureTiming(4, 1000); err != nil {
		t.Fatalf("native MeasureTiming: %v", err)
	}
	if recs, _, _, _, err := cli.DrainSpi8Ring(0); err != nil || len(recs) != 1 {
		t.Fatalf("native DrainSpi8Ring = (len=%d, err=%v)", len(recs), err)
	}
	if dmesg, err := cli.ReadDiagRing(true); err != nil || dmesg.Header.BootGen != 5 || len(dmesg.RawBytes) != int(NKDLTotalSize) {
		t.Fatalf("native ReadDiagRing: err=%v rep=%+v", err, dmesg)
	}
	if err := cli.UploadJobPacket(mustEncodePreset(t, "page0-dgo-audit")); err != nil {
		t.Fatalf("native UploadJobPacket: %v", err)
	}
	spec, _ := BuildJobPreset("page0-dgo-audit")
	jobRep, err := cli.RunJob(context.Background(), spec, time.Millisecond, nil)
	if err != nil || jobRep.Header.State != NKNRStateDone || jobRep.Source != "live_native_ptp" {
		t.Fatalf("native RunJob failed: err=%v rep=%+v", err, jobRep)
	}
	if sess.f001Calls != 0 || sess.f002Calls != 0 || sess.op94F0Calls == 0 || sess.op94F1Calls == 0 {
		t.Fatalf("expected ZERO 0xF001/0xF002 calls under native PTP, got f001=%d f002=%d 94F0=%d 94F1=%d",
			sess.f001Calls, sess.f002Calls, sess.op94F0Calls, sess.op94F1Calls)
	}

	// UnloadProbe MUST fall back to 0xF032/0xF033 and invalidate nativePTP!
	if _, err := cli.UnloadProbe(); err != nil {
		t.Fatalf("UnloadProbe: %v", err)
	}
	if cli.NativePTPActive() || sess.f001Calls == 0 || sess.maintOpen {
		t.Fatalf("expected UnloadProbe to drop nativePTP and use brief F001..F002, got active=%v f001=%d maintOpen=%v",
			cli.NativePTPActive(), sess.f001Calls, sess.maintOpen)
	}

	// 3. Seamless fallback when 0x94F0 returns 0x2005 (not installed)!
	sessOff := newNativePTPSession(false)
	cliOff := NewProbeClientMaint(sessOff, &cmds.Builder{}, true)
	cliOff.PollInterval = time.Millisecond
	cliOff.SensorPollInterval = time.Millisecond
	cliOff.DisableInitialWait = true

	id2, err := cliOff.Spi8Read(0x0016, 2)
	if err != nil || !bytes.Equal(id2, []byte{0x06, 0x09}) {
		t.Fatalf("fallback Spi8Read = (%x, %v)", id2, err)
	}
	if cliOff.NativePTPActive() || sessOff.op94F0Calls != 1 || sessOff.f001Calls == 0 || sessOff.maintOpen {
		t.Fatalf("expected 1 probe of 0x94F0 then clean fallback to F001..F002, got active=%v 94F0=%d f001=%d maintOpen=%v",
			cliOff.NativePTPActive(), sessOff.op94F0Calls, sessOff.f001Calls, sessOff.maintOpen)
	}
}

func mustEncodePreset(t *testing.T, name string) []byte {
	t.Helper()
	spec, err := BuildJobPreset(name)
	if err != nil {
		t.Fatalf("BuildJobPreset(%q): %v", name, err)
	}
	pkt, err := EncodeJobPacket(spec)
	if err != nil {
		t.Fatalf("EncodeJobPacket(%q): %v", name, err)
	}
	return pkt
}
