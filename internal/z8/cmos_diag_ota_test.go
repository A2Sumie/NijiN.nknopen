// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// item6OTASession extends nativePTPSession with Item #6 (0x94F0 0x01 flags/fault,
// 0x07 AUDT, 0x08 HLTH, 0x09 NKCR) and Streaming USB OTA (0x94F1 0x05..0x08).
type item6OTASession struct {
	*nativePTPSession

	auditReport  *PatchAuditReport
	healthReport *HealthReport
	nkcrRaw      []byte

	// Fault injection hooks for NativeMemReadEx / NativeMemWriteEx.
	readFaultAtVA    uint64
	readFaultCopied  uint32
	readFaultESR     uint32
	readFaultFAR     uint64
	lastReadFlags    uint32
	writeFaultAtVA   uint64
	writeFaultDone   uint32
	writeFaultESR    uint32
	writeFaultFAR    uint64
	lastWriteFlags   uint32

	// OTA state machine simulation.
	otaActive        bool
	otaTargetID      uint32
	otaExpectedSize  uint32
	otaExpectedCRC   uint32
	otaSlotChar      uint32
	otaBuf           []byte
	otaWritten       uint32
	otaFailChunkIdx  int // 1-based chunk index to reject (0 = disabled)
	otaChunkCount    int
	otaAbortCalls    int
	otaCommitCalls   int
	otaInfoDelayCnt  int // fail N INFO probes after reload to test retry loop
	otaLastCommitted []byte
}

func newItem6OTASession() *item6OTASession {
	n := newNativePTPSession(true)
	szPtr := uint64(0x0000000a155d78c0)

	// Seed 14 x 0xc0 B SZ_Info timing table at sz_info_ptr + 0xe2ed0.
	szTbl := make([]byte, SZTimingRowCount*int(SZTimingRowStride))
	for row := 0; row < SZTimingRowCount; row++ {
		off := row * int(SZTimingRowStride)
		binary.LittleEndian.PutUint32(szTbl[off:off+4], 0xA0000000|uint32(row))
		binary.LittleEndian.PutUint32(szTbl[off+4:off+8], uint32(586+row*10))
		binary.LittleEndian.PutUint32(szTbl[off+8:off+12], uint32(1024+row*20))
	}
	n.writeMem(szPtr+uint64(SZOffTimingTable), szTbl)

	// Seed NKDL ring with BOOT + CRASH + OTA_RELOAD events.
	var stream []byte
	emitEvt := func(id uint8, dt, a0, a1 uint64) {
		stream = append(stream, id)
		stream = AppendULEB128(stream, dt)
		stream = AppendULEB128(stream, a0)
		stream = AppendULEB128(stream, a1)
	}
	emitEvt(NKDLEvtBoot, 0, 7, 0x11223344)
	emitEvt(NKDLEvtCrash, 50, 0x40991234, 0x96000004)
	emitEvt(NKDLEvtOTAReload, 120, 1, uint64('A'))
	nkdlImg := make([]byte, NKDLTotalSize)
	copy(nkdlImg[:NKDLHdrSize], EncodeNKDLHeader(NKDLHeader{
		BootGen:   7,
		ResumeGen: 2,
		WrOff:     uint32(len(stream)),
		TailOff:   0,
		TailMs:    1000,
		LastMs:    1170,
		EvtTotal:  3,
		TickKHz:   24000,
	}))
	copy(nkdlImg[NKDLHdrSize:], stream)
	n.writeMem(NKDLVA, nkdlImg)

	// Push 2 SPI8 ring records.
	n.pushRingRecord(Spi8RingRecord{VDSeq: 10, TSUs: 500, RegAddr: 0x0084, Val: 0x02, Flags: NKNPrbSpi8RecWrite})
	n.pushRingRecord(Spi8RingRecord{VDSeq: 11, TSUs: 900, RegAddr: 0x0065, Val: 0x10, Flags: NKNPrbSpi8RecWrite})

	s := &item6OTASession{
		nativePTPSession: n,
		auditReport: &PatchAuditReport{
			TotalActive:    3,
			OKCount:        2,
			RevertedCount:  0,
			ClobberedCount: 1,
			FaultCount:     0,
			PTPHookOK:      true,
			Spi8HookOK:     true,
			ExcHookOK:      true,
			PatchFailCount: 0,
			Entries: []PatchAuditEntry{
				{VA: 0x407dea74, ExpectedWord: 0x140c8563, ActualWord: 0x140c8563, Group: 19, Kind: NKNPatchKindText, Status: NKNPatchStOK, OrigWord: 0xd10103ff},
				{VA: 0x40d2702c, ExpectedWord: 0x94000100, ActualWord: 0x94000100, Group: 16, Kind: NKNPatchKindText, Status: NKNPatchStOK, OrigWord: 0xa9bf7bfd},
				{VA: 0x0a0496f000, ExpectedWord: 0x00001000, ActualWord: 0x00001234, Group: 5, Kind: NKNPatchKindData32, Status: NKNPatchStClobbered, OrigWord: 0x00001000},
			},
		},
		healthReport: &HealthReport{
			TSUs:              1234567,
			LoopTicks:         4200,
			ActivePatches:     3,
			PatchFailCount:    0,
			NKDLBootGen:       7,
			NKDLResumeGen:     2,
			NKDLEvtTotal:      3,
			NKCRCrashCount:    1,
			NKCRLastELR:       0x0000000040991234,
			NKCRLastESR:       0x0000000096000004,
			CtxMode:           12,
			CtxHMAX:           896,
			CtxVMAX:           988,
			SZInfoPtr:         szPtr,
			RAMVDCnt:          9001,
			DualStream:        0,
			TGCh1Ctrl:         0x00000001,
			TGCh1HMAX:         0x037f037f,
			TGCh1VMAX:         0x000003db,
			SLVS0Status:       0x00000001,
			SLVS0ErrOr:        0,
			SLVS0Dims:         0x15902100,
			SLVS1Status:       0x00000001,
			SLVS1ErrOr:        0,
			SLVS1Dims:         0x07300b40,
			LvRawSlotMask:     0x0000e08c,
			LvRawTypedLen:     24,
			SROStatus:         0x00000007,
			SROCnt0:           55,
			Disp1ZOrder:       0x00032104,
			GRCH1PalSel:       1,
			GRCH1RegEn:        0x00000206,
			OSDGuardRearms:    4,
			OSDFlags:          0x00000003,
			MFMode:            1,
			MFFocusMode:       0,
			MFMountClass:      3,
			MFFlags:           0x1f,
			MFDefocusQ8Um:     -3200, // -12.5 um
			MFCurPos:          1024,
			MFTargetPos:       1040,
			MFKz:              256,
			StubBuild:         "261213A",
			ModBuild:          "261213A",
			ProbeBuild:        "261213A",
			LensFNom0p1:       500, // 50.0 mm
			LensFEff0p1:       485, // 48.5 mm
			LensMagQ14:        4096, // 0.25x
			ModPayloadSize:    0x20000,
			ModPayloadCRC32:   0x11223344,
			ProbePayloadSize:  0x8000,
			ProbePayloadCRC32: 0x55667788,
			OTAState:          0,
		},
	}

	// Build NKCR ring with 1 valid slot (slot 0) and 1 corrupted CRC slot (slot 2).
	rec0 := CrashRecord{
		SlotIndex:  0,
		Seq:        1,
		Kind:       0,
		CPU:        1,
		StackWords: 32,
		BootGen:    7,
		CNTPCT:     0x0000000012345678,
		MPIDR:      0x0000000080000001,
		ESR:        0x96000004,
		FAR:        0x0000000015099990,
		ELR:        0x0000000040991234,
		SPSR:       0x600003c5,
		SP:         0x0000000a03425000,
		OvlState:   NKNPrbStProbeLoaded | NKNPrbStPTPExtOn,
		FrameVA:    0x0000000a03424ee0,
	}
	rec0.X[0] = 0xdeadbeef00000001
	rec0.X[30] = 0x0000000040991200
	rec0.StackTail[0] = 0x1111222233334444
	rec0.StackTail[31] = 0xaaaabbbbccccdddd

	rec2 := CrashRecord{
		SlotIndex:  2,
		Seq:        2,
		Kind:       3,
		CPU:        0,
		StackWords: 8,
		BootGen:    6,
		CNTPCT:     0x0000000000abcdef,
		MPIDR:      0x0000000080000000,
		ESR:        0x96000044,
		FAR:        0x0000000015000004,
		ELR:        0x0000000040b00100,
		SPSR:       0x600003c5,
		SP:         0x0000000a03424000,
	}
	nkcr := EncodeCrashRing(CrashRingHeader{
		Capacity:   NKCRDefaultCap,
		WrSeq:      2,
		TickKHz:    24000,
		LastELR:    0x0000000040991234,
		LastESR:    0x0000000096000004,
		LastFAR:    0x0000000015099990,
		LastCNTPCT: 0x0000000012345678,
	}, []CrashRecord{rec0, rec2})
	// Corrupt one byte inside slot 2's stack_tail (+0x148) so slot 2 fails CRC check!
	nkcr[int(NKCRHdrSize)+2*int(NKCRRecSize)+0x148] ^= 0x55
	s.nkcrRaw = nkcr

	return s
}

func (s *item6OTASession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case NKNPTPOpIn:
		if !s.enabled {
			return s.nativePTPSession.Exec(c)
		}
		sub := c.Wire.Params[0]
		switch sub {
		case NKNPTPInInfo:
			if s.otaInfoDelayCnt > 0 {
				s.otaInfoDelayCnt--
				s.op94F0Calls++
				return transport.Result{OK: false, Code: ptp.RCOperationNotSupported, Note: "reloading"}, nil
			}
			return s.nativePTPSession.Exec(c)
		case NKNPTPInReadMem:
			s.op94F0Calls++
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			ln := c.Wire.Params[3]
			if len(c.Wire.Params) >= 5 {
				s.lastReadFlags = c.Wire.Params[4]
			}
			// Simulate full buffer return with partial bytes_copied + ESR/FAR on fault!
			if s.readFaultAtVA != 0 && va <= s.readFaultAtVA && s.readFaultAtVA < va+uint64(ln) {
				copied := s.readFaultCopied
				var data []byte
				if copied == 0 {
					data = make([]byte, 4) // matches ovl_ptp.c 4-byte zero pad on 0-copied fault
				} else {
					data = s.readMem(va, ln)
				}
				params := []uint32{copied, s.readFaultESR, uint32(s.readFaultFAR), uint32(s.readFaultFAR >> 32)}
				eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
				return transport.Result{OK: ok, Code: eff, Params: params, Data: data}, nil
			}
			data := s.readMem(va, ln)
			params := []uint32{ln, 0, 0, 0}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: data}, nil
		case NKNPTPInAuditPatches:
			s.op94F0Calls++
			data := EncodePatchAuditReport(s.auditReport)
			params := []uint32{uint32(len(data))}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: data}, nil
		case NKNPTPInHealth:
			s.op94F0Calls++
			data := EncodeHealthReport(s.healthReport)
			params := []uint32{uint32(len(data))}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: data}, nil
		case NKNPTPInReadNKCR:
			s.op94F0Calls++
			off := c.Wire.Params[1]
			ln := c.Wire.Params[2]
			if ln == 0 || int(off+ln) > len(s.nkcrRaw) {
				ln = uint32(len(s.nkcrRaw)) - off
			}
			data := append([]byte(nil), s.nkcrRaw[off:off+ln]...)
			params := []uint32{uint32(len(data))}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: data}, nil
		}

	case NKNPTPOpOut:
		if !s.enabled {
			return s.nativePTPSession.Exec(c)
		}
		payload := c.Data
		if len(payload) == 0 {
			payload = c.Wire.Payload
		}
		sub := c.Wire.Params[0]
		switch sub {
		case NKNPTPOutWriteMem:
			s.op94F1Calls++
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			if len(c.Wire.Params) >= 4 {
				s.lastWriteFlags = c.Wire.Params[3]
			}
			if s.writeFaultAtVA != 0 && va <= s.writeFaultAtVA && s.writeFaultAtVA < va+uint64(len(payload)) {
				if s.writeFaultDone > 0 && int(s.writeFaultDone) <= len(payload) {
					s.writeMem(va, payload[:s.writeFaultDone])
				}
				params := []uint32{s.writeFaultDone, s.writeFaultESR, uint32(s.writeFaultFAR), uint32(s.writeFaultFAR >> 32)}
				eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
				return transport.Result{OK: ok, Code: eff, Params: params}, nil
			}
			s.writeMem(va, payload)
			if va == NKNProbeMboxVA+MboxOffReqSeq {
				s.handleExtendedMailboxCmd()
			}
			params := []uint32{uint32(len(payload)), 0, 0}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil

		case NKNPTPOutOTABegin:
			s.op94F1Calls++
			s.otaActive = true
			s.otaTargetID = c.Wire.Params[1]
			s.otaExpectedSize = c.Wire.Params[2]
			s.otaExpectedCRC = c.Wire.Params[3]
			s.otaSlotChar = c.Wire.Params[4]
			s.otaBuf = make([]byte, s.otaExpectedSize)
			s.otaWritten = 0
			s.otaChunkCount = 0
			params := []uint32{0}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil

		case NKNPTPOutOTAChunk:
			s.op94F1Calls++
			s.otaChunkCount++
			if !s.otaActive {
				return transport.Result{OK: false, Code: ptp.RCGeneralError, Note: "OTA not active"}, nil
			}
			if s.otaFailChunkIdx > 0 && s.otaChunkCount == s.otaFailChunkIdx {
				return transport.Result{OK: false, Code: ptp.RCGeneralError, Note: "simulated chunk I/O failure"}, nil
			}
			off := c.Wire.Params[1]
			if off != s.otaWritten || off+uint32(len(payload)) > s.otaExpectedSize {
				return transport.Result{OK: false, Code: ptp.RCInvalidParameter, Note: "bad chunk offset"}, nil
			}
			copy(s.otaBuf[off:off+uint32(len(payload))], payload)
			s.otaWritten += uint32(len(payload))
			params := []uint32{s.otaWritten}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil

		case NKNPTPOutOTACommit:
			s.op94F1Calls++
			s.otaCommitCalls++
			if !s.otaActive || s.otaWritten != s.otaExpectedSize {
				return transport.Result{OK: false, Code: ptp.RCGeneralError, Note: "incomplete OTA"}, nil
			}
			fileCRC := crc32.ChecksumIEEE(s.otaBuf)
			if fileCRC != s.otaExpectedCRC {
				return transport.Result{OK: false, Code: ptp.RCGeneralError, Note: "file CRC mismatch"}, nil
			}
			info, err := ParseNKNContainer(s.otaBuf, 0, 0)
			if err != nil || !info.Valid {
				return transport.Result{OK: false, Code: ptp.RCGeneralError, Note: "invalid NKNM"}, nil
			}
			reloadMode := c.Wire.Params[1]
			var reloadArmed uint32
			if reloadMode != 0 {
				switch s.otaTargetID {
				case NKNOTATargetMod:
					reloadArmed = 1
					s.healthReport.ModPayloadSize = info.Header.PayloadSize
					s.healthReport.ModPayloadCRC32 = info.ComputedCRC32
					s.otaInfoDelayCnt = 2 // force 2 retries before INFO returns!
				case NKNOTATargetProbe:
					reloadArmed = 1
					s.healthReport.ProbePayloadSize = info.Header.PayloadSize
					s.healthReport.ProbePayloadCRC32 = info.ComputedCRC32
					s.otaInfoDelayCnt = 1
				case NKNOTATargetACM:
					reloadArmed = 0 // on-demand overlay
				}
			}
			s.otaLastCommitted = append([]byte(nil), s.otaBuf...)
			s.otaActive = false
			params := []uint32{info.ComputedCRC32, fileCRC, reloadArmed}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil

		case NKNPTPOutOTAAbort:
			s.op94F1Calls++
			s.otaAbortCalls++
			s.otaActive = false
			s.otaBuf = nil
			s.otaWritten = 0
			params := []uint32{0}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil
		}
	}
	return s.nativePTPSession.Exec(c)
}

func TestNativeMemReadExFullAndPartialFault(t *testing.T) {
	sess := newItem6OTASession()
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)

	// 1. Multi-chunk (> 32 KiB) read succeeds with flags passed and ZERO 0xF001!
	baseVA := uint64(0x0000000e10140000)
	want := make([]byte, 40000)
	for i := range want {
		want[i] = byte((i*7 + 13) & 0xff)
	}
	sess.writeMem(baseVA, want)

	res, err := cli.NativeMemReadEx(baseVA, uint32(len(want)), NKNMemFlagMMIO32)
	if err != nil {
		t.Fatalf("NativeMemReadEx(full): %v", err)
	}
	if res.Faulted || res.BytesCopied != uint32(len(want)) || !bytes.Equal(res.Data, want) {
		t.Fatalf("NativeMemReadEx(full) mismatch: faulted=%v copied=%d len=%d", res.Faulted, res.BytesCopied, len(res.Data))
	}
	if sess.lastReadFlags != NKNMemFlagMMIO32 {
		t.Fatalf("expected p5 flags=0x%x, got 0x%x", NKNMemFlagMMIO32, sess.lastReadFlags)
	}

	// 2. Partial fault: mock sends 256B data phase but params[0]=64 + ESR/FAR -> MUST slice res.Data[:64]!
	faultVA := uint64(0x0000000015080000)
	seed := make([]byte, 256)
	for i := range seed {
		seed[i] = byte(0xA0 + (i & 0x0f))
	}
	sess.writeMem(faultVA, seed)
	sess.readFaultAtVA = faultVA + 64
	sess.readFaultCopied = 64
	sess.readFaultESR = 0x96000004
	sess.readFaultFAR = 0x0000000e15080040

	fRes, err := cli.NativeMemReadEx(faultVA, 256, NKNMemFlagMMIO32)
	if err != nil {
		t.Fatalf("NativeMemReadEx(partial fault) returned unexpected error: %v", err)
	}
	if !fRes.Faulted || fRes.BytesCopied != 64 || len(fRes.Data) != 64 || !bytes.Equal(fRes.Data, seed[:64]) {
		t.Fatalf("partial fault data not sliced to bytes_copied=64: faulted=%v copied=%d len=%d", fRes.Faulted, fRes.BytesCopied, len(fRes.Data))
	}
	if fRes.FaultESR != 0x96000004 || fRes.FaultFAR != 0x0000000e15080040 || fRes.Fault == nil || !strings.Contains(fRes.Fault.Summary, "DataAbort") {
		t.Fatalf("partial fault ESR/FAR decode mismatch: esr=0x%x far=0x%x fault=%+v", fRes.FaultESR, fRes.FaultFAR, fRes.Fault)
	}

	// 2b. Immediate fault at byte 0 (firmware sends 4-byte zero pad + params[0]=0) -> MUST slice to 0 bytes!
	sess.readFaultAtVA = faultVA
	sess.readFaultCopied = 0
	sess.readFaultFAR = faultVA
	zRes, err := cli.NativeMemReadEx(faultVA, 16, NKNMemFlagMMIO32)
	if err != nil || !zRes.Faulted || zRes.BytesCopied != 0 || len(zRes.Data) != 0 || zRes.FaultFAR != faultVA {
		t.Fatalf("0-byte fault decode mismatch: err=%v res=%+v", err, zRes)
	}

	// 3. Unaligned MMIO32 rejected locally; zero 0xF001 across all calls!
	if _, err := cli.NativeMemReadEx(faultVA+1, 16, NKNMemFlagMMIO32); err == nil {
		t.Fatal("expected unaligned MMIO32 read error")
	}
	if sess.f001Calls != 0 || sess.f002Calls != 0 {
		t.Fatalf("expected ZERO 0xF001/0xF002 calls, got f001=%d f002=%d", sess.f001Calls, sess.f002Calls)
	}
}

func TestNativeMemWriteExFullAndFault(t *testing.T) {
	sess := newItem6OTASession()
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)

	// 1. Multi-chunk (> 32 KiB) write with flags succeeds with ZERO 0xF001!
	dstVA := uint64(0x0000000e10140000)
	payload := make([]byte, 40000)
	for i := range payload {
		payload[i] = byte((i*11 + 3) & 0xff)
	}
	flags := NKNMemFlagAllowDRAM | NKNMemFlagDCacheClnInv | NKNMemFlagICacheInv
	wRes, err := cli.NativeMemWriteEx(dstVA, payload, flags)
	if err != nil {
		t.Fatalf("NativeMemWriteEx(full): %v", err)
	}
	if wRes.Faulted || wRes.BytesWritten != uint32(len(payload)) || sess.lastWriteFlags != flags {
		t.Fatalf("NativeMemWriteEx(full) mismatch: %+v lastFlags=0x%x", wRes, sess.lastWriteFlags)
	}
	if got := sess.readMem(dstVA, uint32(len(payload))); !bytes.Equal(got, payload) {
		t.Fatal("written memory bytes mismatch")
	}

	// 2. Write fault decodes ESR/FAR cleanly without returning Go error!
	faultVA := uint64(0x0000000015080000)
	sess.writeFaultAtVA = faultVA + 8
	sess.writeFaultDone = 8
	sess.writeFaultESR = 0x96000044
	sess.writeFaultFAR = 0x0000000015080008

	fwRes, err := cli.NativeMemWriteEx(faultVA, make([]byte, 32), NKNMemFlagAllowMMIOW|NKNMemFlagMMIO32)
	if err != nil {
		t.Fatalf("NativeMemWriteEx(fault) unexpected error: %v", err)
	}
	if !fwRes.Faulted || fwRes.BytesWritten != 8 || fwRes.FaultESR != 0x96000044 || fwRes.FaultFAR != 0x15080008 || fwRes.Fault == nil {
		t.Fatalf("NativeMemWriteEx(fault) mismatch: %+v", fwRes)
	}
	if sess.f001Calls != 0 || sess.f002Calls != 0 {
		t.Fatalf("expected ZERO 0xF001/0xF002 calls, got f001=%d f002=%d", sess.f001Calls, sess.f002Calls)
	}
}

func TestPatchAuditHealthCrashRingAndNKDLExtended(t *testing.T) {
	sess := newItem6OTASession()
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	le := binary.LittleEndian

	// 1. Patch Audit (48 B header + N * 24 B entries)
	rawAudit := EncodePatchAuditReport(sess.auditReport)
	if len(rawAudit) != int(NKNAuditHdrSize)+3*int(NKNAuditEntrySize) {
		t.Fatalf("AUDT size=%d want %d", len(rawAudit), int(NKNAuditHdrSize)+3*int(NKNAuditEntrySize))
	}
	if string(rawAudit[0:4]) != "AUDT" || le.Uint32(rawAudit[0x2C:0x30]) != 3 {
		t.Fatalf("AUDT header mismatch")
	}
	if le.Uint64(rawAudit[48:56]) != 0x407dea74 || rawAudit[48+0x12] != NKNPatchKindText || rawAudit[48+0x13] != NKNPatchStOK {
		t.Fatalf("AUDT entry[0] wire offset mismatch")
	}
	audit, err := cli.AuditPatches()
	if err != nil {
		t.Fatalf("AuditPatches: %v", err)
	}
	if audit.TotalActive != 3 || audit.OKCount != 2 || audit.ClobberedCount != 1 || audit.AllOK ||
		!audit.PTPHookOK || !audit.Spi8HookOK || !audit.ExcHookOK || len(audit.Entries) != 3 ||
		audit.Entries[2].StatusName != "CLOBBERED" || audit.Entries[2].KindName != "data32" {
		t.Fatalf("AuditPatches decode mismatch: %+v", audit)
	}
	var auditBuf bytes.Buffer
	PrintPatchAuditReport(&auditBuf, audit)
	if !strings.Contains(auditBuf.String(), "CLOBBERED") || !strings.Contains(auditBuf.String(), "PROBE_OVL") {
		t.Fatalf("PrintPatchAuditReport unexpected:\n%s", auditBuf.String())
	}

	// Verify synced PatchGroup names 21..24 matching firmware/nknmod/mod_patch.h.
	wantGroups := map[uint16]string{
		21: "BLACK_HOLE",
		22: "ALT_GAIN",
		23: "TIMING",
		24: "HCG_CTRL",
		25: "GRP_25",
	}
	for id, want := range wantGroups {
		if got := PatchGroupName(id); got != want {
			t.Fatalf("PatchGroupName(%d) = %q, want %q", id, got, want)
		}
	}

	// 2. Health (exact 256 B wire offsets)
	rawHealth := EncodeHealthReport(sess.healthReport)
	if len(rawHealth) != int(NKNHealthSize) || string(rawHealth[0:4]) != "HLTH" {
		t.Fatalf("HLTH size/magic mismatch: len=%d magic=%q", len(rawHealth), string(rawHealth[0:4]))
	}
	if le.Uint32(rawHealth[0x0C:0x10]) != 4200 ||
		le.Uint64(rawHealth[0x28:0x30]) != 0x40991234 ||
		le.Uint64(rawHealth[0x40:0x48]) != 0x0a155d78c0 ||
		int32(le.Uint32(rawHealth[0xAC:0xB0])) != -3200 ||
		le.Uint32(rawHealth[0xCC:0xD0]) != 0x11223344 ||
		le.Uint32(rawHealth[0xD4:0xD8]) != 0x55667788 {
		t.Fatal("HLTH frozen field offset mismatch")
	}
	hr, err := cli.Health()
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if hr.LoopTicks != 4200 || hr.CtxMode != 12 || hr.CtxHMAX != 896 || hr.CtxVMAX != 988 ||
		hr.MFDefocusUm != -12.5 || hr.LensFNomMm != 50.0 || hr.LensFEffMm != 48.5 || hr.LensMag != 0.25 ||
		hr.ModPayloadCRC32 != 0x11223344 || hr.ProbePayloadCRC32 != 0x55667788 ||
		hr.StubBuild != "261213A" || hr.ModBuild != "261213A" || hr.ProbeBuild != "261213A" {
		t.Fatalf("Health decode mismatch: %+v", hr)
	}
	var healthBuf bytes.Buffer
	PrintHealthReport(&healthBuf, hr)
	if !strings.Contains(healthBuf.String(), "0x11223344") || !strings.Contains(healthBuf.String(), "-12.5um") ||
		!strings.Contains(healthBuf.String(), "stub=261213A mod=261213A probe=261213A") {
		t.Fatalf("PrintHealthReport unexpected:\n%s", healthBuf.String())
	}

	// 3. Crash Ring NKCR (8256 B: exact nknprobe_abi.h offsets + valid slot 0 + corrupted CRC slot 2)
	if len(sess.nkcrRaw) != int(NKCRTotalSize) {
		t.Fatalf("NKCR raw size=%d want %d", len(sess.nkcrRaw), NKCRTotalSize)
	}
	if string(sess.nkcrRaw[0:4]) != "NKCR" || string(sess.nkcrRaw[NKCRHdrSize:NKCRHdrSize+4]) != "NCRC" ||
		le.Uint64(sess.nkcrRaw[NKCRHdrSize+0x050:NKCRHdrSize+0x058]) != 0xdeadbeef00000001 ||
		le.Uint64(sess.nkcrRaw[NKCRHdrSize+0x148:NKCRHdrSize+0x150]) != 0x1111222233334444 {
		t.Fatal("NKCR header/record wire offsets mismatch nknprobe_abi.h")
	}
	cr, err := cli.ReadCrashRing()
	if err != nil {
		t.Fatalf("ReadCrashRing: %v", err)
	}
	if cr.Header.TotalCrashes != 2 || cr.Header.WrSeq != 2 || cr.Header.TickKHz != 24000 ||
		cr.ValidCount != 1 || cr.CorruptCount != 1 || len(cr.Records) != 2 {
		t.Fatalf("ReadCrashRing counts mismatch: %+v", cr)
	}
	if !cr.Records[0].CRCValid || cr.Records[0].Corrupt || cr.Records[0].ELR != 0x40991234 ||
		cr.Records[0].KindName != "EL1_SYNC" || cr.Records[0].FrameVA != 0x0a03424ee0 ||
		cr.Records[0].X[0] != 0xdeadbeef00000001 || cr.Records[0].StackTail[31] != 0xaaaabbbbccccdddd {
		t.Fatalf("valid NKCR slot 0 mismatch: %+v", cr.Records[0])
	}
	if cr.Records[1].CRCValid || !cr.Records[1].Corrupt || cr.Records[1].SlotIndex != 2 || cr.Records[1].KindName != "EL1_SERROR" {
		t.Fatalf("corrupted NKCR slot 2 should have CRCValid=false: %+v", cr.Records[1])
	}
	var crBuf bytes.Buffer
	PrintCrashRingReport(&crBuf, cr)
	if !strings.Contains(crBuf.String(), "CRC_OK") || !strings.Contains(crBuf.String(), "CRC_CORRUPT") {
		t.Fatalf("PrintCrashRingReport unexpected:\n%s", crBuf.String())
	}

	// 4. NKDL 0x13 CRASH and 0x14 OTA_RELOAD event decode!
	dmesg, err := cli.ReadDiagRing(true)
	if err != nil {
		t.Fatalf("ReadDiagRing: %v", err)
	}
	if len(dmesg.Events) != 3 ||
		dmesg.Events[1].Name != "CRASH" || !strings.Contains(dmesg.Events[1].Detail, "0x40991234") ||
		dmesg.Events[2].Name != "OTA_RELOAD" || !strings.Contains(dmesg.Events[2].Detail, "PROBE") {
		t.Fatalf("NKDL 0x13/0x14 decode mismatch: %+v", dmesg.Events)
	}

	if sess.f001Calls != 0 || sess.f002Calls != 0 {
		t.Fatalf("expected ZERO 0xF001/0xF002 calls, got f001=%d f002=%d", sess.f001Calls, sess.f002Calls)
	}
}

func TestNKNJNewOpcodes17To20AndSPI8Blacklist0090To0098(t *testing.T) {
	// 1. Verify 0x0090..0x0098 are ALL blacklisted!
	for reg := uint16(0x0090); reg <= 0x0098; reg++ {
		if !IsSPI8Blacklisted(reg) {
			t.Fatalf("expected reg 0x%04x to be blacklisted", reg)
		}
		if bad, _ := IsDoNotTouchIMX609Reg(reg); !bad {
			t.Fatalf("expected IsDoNotTouchIMX609Reg(0x%04x) == true", reg)
		}
		if _, err := EncodeJobPacket(JobSpec{
			Steps: []JobStepSpec{{Op: "spi8_write", A0: uint64(reg), A1: 0x01, A2: 0xff}},
		}); err == nil {
			t.Fatalf("expected NKNJ spi8_write to blacklisted 0x%04x to be rejected", reg)
		}
	}

	// 2. Verify NKNJ opcodes 17..20 encode & NKNR decode cleanly.
	if NKNJOpMemRead != 17 || NKNJOpMemWrite != 18 || NKNJOpAuditPatches != 19 || NKNJOpHealth != 20 {
		t.Fatalf("NKNJ op constants mismatch: %d %d %d %d", NKNJOpMemRead, NKNJOpMemWrite, NKNJOpAuditPatches, NKNJOpHealth)
	}
	spec := JobSpec{
		JobID: 0x17181920,
		Steps: []JobStepSpec{
			{Op: "mem_read", A0: 0x0e0fff0000, A1: 16},
			{Op: "mem_write", A0: 0x0e10140000, A1: 4, A2: uint64(NKNMemFlagAllowDRAM)},
			{Op: "audit_patches"},
			{Op: "health"},
		},
	}
	if !JobSpecHasMutatingOps(spec) {
		t.Fatal("expected mem_write step to mark JobSpec as mutating")
	}
	pkt, err := EncodeJobPacket(spec)
	if err != nil {
		t.Fatalf("EncodeJobPacket(ops 17..20): %v", err)
	}
	le := binary.LittleEndian
	for i, wantOp := range []uint16{17, 18, 19, 20} {
		gotOp := le.Uint16(pkt[int(NKNJHdrSize)+i*int(NKNJStepSize):])
		if gotOp != wantOp {
			t.Fatalf("step[%d] op=%d want %d", i, gotOp, wantOp)
		}
	}

	// Build synthetic NKNR containing AUDIT_PATCHES and HEALTH records.
	var body []byte
	appendRec := func(idx, op uint16, rc int32, data []byte) {
		var rh [16]byte
		le.PutUint16(rh[0:2], idx)
		le.PutUint16(rh[2:4], op)
		le.PutUint32(rh[4:8], uint32(rc))
		le.PutUint32(rh[8:12], uint32(len(data)))
		body = append(body, rh[:]...)
		body = append(body, data...)
		for len(body)%8 != 0 {
			body = append(body, 0)
		}
	}
	appendRec(0, NKNJOpMemRead, NKNPrbOK, []byte{0xde, 0xad, 0xbe, 0xef})
	appendRec(1, NKNJOpMemWrite, NKNPrbOK, []byte{0x04, 0x00, 0x00, 0x00})
	appendRec(2, NKNJOpAuditPatches, NKNPrbOK, EncodePatchAuditReport(&PatchAuditReport{
		TotalActive: 2, OKCount: 2, PTPHookOK: true, Spi8HookOK: true, ExcHookOK: true,
	}))
	appendRec(3, NKNJOpHealth, NKNPrbOK, EncodeHealthReport(&HealthReport{
		LoopTicks: 999, ActivePatches: 2, CtxMode: 12, CtxHMAX: 896, CtxVMAX: 988,
	}))

	nknr := make([]byte, int(NKNRHdrSize)+len(body))
	copy(nknr[NKNRHdrSize:], body)
	copy(nknr[:NKNRHdrSize], EncodeNKNRHeader(NKNRHeader{
		TotalLen:  uint32(len(nknr)),
		CRC32:     crc32.ChecksumIEEE(body),
		JobID:     0x17181920,
		State:     NKNRStateDone,
		Status:    NKNPrbOK,
		StepsDone: 4,
		StepCount: 4,
		FailStep:  0xFFFFFFFF,
	}))
	rep, err := DecodeJobResult(nknr)
	if err != nil {
		t.Fatalf("DecodeJobResult(ops 17..20): %v", err)
	}
	if len(rep.Records) != 4 || rep.Records[0].RawHex != "deadbeef" ||
		rep.Records[1].Uint32Val == nil || *rep.Records[1].Uint32Val != 4 ||
		rep.Records[2].PatchAudit == nil || !rep.Records[2].PatchAudit.AllOK ||
		rep.Records[3].Health == nil || rep.Records[3].Health.LoopTicks != 999 {
		t.Fatalf("NKNR decode for ops 17..20 mismatch: %+v", rep.Records)
	}
}

func TestDiagBundleZeroF001CreatesAllFiles(t *testing.T) {
	sess := newItem6OTASession()
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.SensorPollInterval = time.Millisecond
	cli.DisableInitialWait = true

	outDir := filepath.Join(t.TempDir(), "bundle")
	sum, err := cli.DiagBundle(outDir, DiagBundleOpts{
		IncludeSpi8Page0: true,
		IncludeSZTiming:  true,
		TimingFrames:     4,
	})
	if err != nil {
		t.Fatalf("DiagBundle: %v", err)
	}
	if !sum.ZeroF001 || len(sum.SectionErrors) != 0 || sum.Spi8RingCount != 2 {
		t.Fatalf("DiagBundle summary mismatch: %+v", sum)
	}
	if sess.f001Calls != 0 || sess.f002Calls != 0 {
		t.Fatalf("DiagBundle MUST execute with ZERO 0xF001/0xF002 calls, got f001=%d f002=%d", sess.f001Calls, sess.f002Calls)
	}

	wantFiles := []string{
		"manifest.json",
		"SUMMARY.txt",
		"health.json",
		"patch_audit.json",
		"crash_ring.json",
		"nkcr_raw.bin",
		"nkdl_decoded.json",
		"nkdl_raw.bin",
		"dgo_state.json",
		"timing_measure.json",
		"spi8_ring.json",
		"spi8_page0.json",
		"sz_timing_rows.json",
	}
	for _, fn := range wantFiles {
		st, serr := os.Stat(filepath.Join(outDir, fn))
		if serr != nil || st.Size() == 0 {
			t.Fatalf("expected non-empty bundle file %s: err=%v size=%v", fn, serr, st)
		}
	}

	// Verify exact sizes of raw binary rings and decoded sz_timing_rows.json!
	if raw, _ := os.ReadFile(filepath.Join(outDir, "nkcr_raw.bin")); len(raw) != int(NKCRTotalSize) {
		t.Fatalf("nkcr_raw.bin len=%d want %d", len(raw), NKCRTotalSize)
	}
	if raw, _ := os.ReadFile(filepath.Join(outDir, "nkdl_raw.bin")); len(raw) != int(NKDLTotalSize) {
		t.Fatalf("nkdl_raw.bin len=%d want %d", len(raw), NKDLTotalSize)
	}
	szRaw, err := os.ReadFile(filepath.Join(outDir, "sz_timing_rows.json"))
	if err != nil {
		t.Fatalf("read sz_timing_rows.json: %v", err)
	}
	var szDump SZTimingRowsDump
	if err := json.Unmarshal(szRaw, &szDump); err != nil {
		t.Fatalf("parse sz_timing_rows.json: %v", err)
	}
	if len(szDump.Rows) != SZTimingRowCount || szDump.BytesCopied != uint32(SZTimingRowCount)*SZTimingRowStride ||
		szDump.Faulted || szDump.Rows[0].Words[0] != 0xA0000000 || szDump.Rows[13].Words[0] != 0xA000000D {
		t.Fatalf("sz_timing_rows.json content mismatch: %+v", szDump)
	}

	sumTxt, _ := os.ReadFile(filepath.Join(outDir, "SUMMARY.txt"))
	if !strings.Contains(string(sumTxt), "Zero 0xF001 : true") || !strings.Contains(string(sumTxt), "HLTH v1") {
		t.Fatalf("SUMMARY.txt missing expected sections:\n%s", string(sumTxt))
	}
}

func TestPushNKNModuleValidationHappyPathReloadAndAbort(t *testing.T) {
	dir := t.TempDir()

	// Build valid 40 KiB Cave #2 NKNMOD.BIN (forces 2 chunks at 32 KiB!), legacy Cave #1 NKNMOD.BIN, 4 KiB NKNPROBE.BIN, 2 KiB NKNACM.BIN.
	modPayload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 10240) // 40 KiB
	modBin, err := BuildNKNContainerWithTag(modPayload, NKNModLoadVA, NKNModMaxPayload, 0, 0, "z8 build 261213A")
	if err != nil {
		t.Fatalf("BuildNKNContainerWithTag: %v", err)
	}
	modPath := filepath.Join(dir, "NKNMOD.BIN")
	if err := os.WriteFile(modPath, modBin, 0o644); err != nil {
		t.Fatalf("write NKNMOD.BIN: %v", err)
	}
	legacyModBin, err := BuildNKNContainerWithTag(modPayload[:4096], NKNModLegacyLoadVA, 0x60000, 0, 0, "z8 build 261213A")
	if err != nil {
		t.Fatalf("BuildNKNContainerWithTag(legacy): %v", err)
	}
	legacyModPath := filepath.Join(dir, "NKNMOD_CAVE1.BIN")
	_ = os.WriteFile(legacyModPath, legacyModBin, 0o644)

	probePayload := bytes.Repeat([]byte{0xC0, 0x03, 0x5F, 0xD6}, 1024) // 4 KiB
	probeBin, err := BuildNKNContainer(probePayload, NKNProbeLoadVA, NKNProbeMaxSize, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNContainer(probe): %v", err)
	}
	probePath := filepath.Join(dir, "NKNPROBE.BIN")
	_ = os.WriteFile(probePath, probeBin, 0o644)

	acmPayload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 512) // 2 KiB
	acmBin, err := BuildNKNContainer(acmPayload, NKNAcmLoadVA, NKNAcmMaxSize, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNContainer(acm): %v", err)
	}
	acmPath := filepath.Join(dir, "NKNACM.BIN")
	_ = os.WriteFile(acmPath, acmBin, 0o644)

	// 1. Corrupt container MUST be rejected locally BEFORE touching USB (0 PTP calls)!
	badBin := append([]byte(nil), modBin...)
	badBin[NKNModHeaderSize+12] ^= 0xFF
	badPath := filepath.Join(dir, "CORRUPT.BIN")
	_ = os.WriteFile(badPath, badBin, 0o644)

	// Legacy Cave #1 @ 0x40990000 allows at most 384 KiB (0x60000) before diag page @ 0x409F0000.
	oversizePayload := make([]byte, 0x60000+4)
	oversizeBin, err := BuildNKNContainer(oversizePayload, NKNModLegacyLoadVA, uint32(len(oversizePayload)), 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNContainer(oversize): %v", err)
	}
	oversizePath := filepath.Join(dir, "OVERSIZE.BIN")
	_ = os.WriteFile(oversizePath, oversizeBin, 0o644)

	sess := newItem6OTASession()
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)

	if _, err := cli.PushNKNModule(badPath, OTAPushOpts{ReloadWait: time.Millisecond}); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected CRC-32 rejection before USB, got %v", err)
	}
	if _, err := cli.PushNKNModule(oversizePath, OTAPushOpts{ReloadWait: time.Millisecond}); err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("expected cave window rejection before USB, got %v", err)
	}
	if _, err := cli.PushNKNModule(modPath, OTAPushOpts{Slot: "Z", ReloadWait: time.Millisecond}); err == nil {
		t.Fatal("expected invalid --slot Z rejection before USB")
	}
	if sess.op94F0Calls != 0 || sess.op94F1Calls != 0 || sess.f001Calls != 0 {
		t.Fatalf("local OTA validation must NOT touch USB, got 94F0=%d 94F1=%d f001=%d",
			sess.op94F0Calls, sess.op94F1Calls, sess.f001Calls)
	}

	// 2. Happy path NKNMOD.BIN (40 KiB -> 2 chunks @ 32 KiB) + --slot A + --reload verification!
	resMod, err := cli.PushNKNModule(modPath, OTAPushOpts{
		Slot:       "A",
		Reload:     true,
		ReloadWait: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("PushNKNModule(NKNMOD.BIN): %v", err)
	}
	wantModCRC := crc32.ChecksumIEEE(modPayload)
	if resMod.TargetID != NKNOTATargetMod || resMod.TargetName != NKNModFileName ||
		resMod.BuildTag != "z8 build 261213A" ||
		resMod.ChunksSent != 2 || !resMod.ReloadArmed || !resMod.ReloadVerified ||
		resMod.CommitPayloadCRC32 != wantModCRC || resMod.PostHealth == nil ||
		resMod.PostHealth.ModPayloadCRC32 != wantModCRC || !bytes.Equal(sess.otaLastCommitted, modBin) {
		t.Fatalf("PushNKNModule(NKNMOD) mismatch: %+v", resMod)
	}
	// Legacy Cave #1 (0x40990000) NKNMOD.BIN also accepted cleanly by dual-cave OTA!
	resLeg, err := cli.PushNKNModule(legacyModPath, OTAPushOpts{Slot: "A", ReloadWait: time.Millisecond})
	if err != nil || resLeg.TargetID != NKNOTATargetMod {
		t.Fatalf("PushNKNModule(legacy Cave #1 NKNMOD) failed: err=%v res=%+v", err, resLeg)
	}

	// 3. Happy path NKNPROBE.BIN + --reload verification!
	resProbe, err := cli.PushNKNModule(probePath, OTAPushOpts{
		Slot:       "B",
		Reload:     true,
		ReloadWait: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("PushNKNModule(NKNPROBE.BIN): %v", err)
	}
	wantProbeCRC := crc32.ChecksumIEEE(probePayload)
	if resProbe.TargetID != NKNOTATargetProbe || !resProbe.ReloadVerified ||
		resProbe.PostHealth.ProbePayloadCRC32 != wantProbeCRC || sess.otaSlotChar != uint32('B') {
		t.Fatalf("PushNKNModule(NKNPROBE) mismatch: %+v", resProbe)
	}

	// 4. Happy path NKNACM.BIN (target_id=3)
	resACM, err := cli.PushNKNModule(acmPath, OTAPushOpts{Reload: true, ReloadWait: time.Millisecond})
	if err != nil || resACM.TargetID != NKNOTATargetACM || !resACM.ReloadVerified {
		t.Fatalf("PushNKNModule(NKNACM) mismatch: err=%v res=%+v", err, resACM)
	}

	// 5. Mid-chunk failure MUST send OTA_ABORT cleanly!
	sess.otaFailChunkIdx = 2
	abortsBefore := sess.otaAbortCalls
	resFail, err := cli.PushNKNModule(modPath, OTAPushOpts{ReloadWait: time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "OTA_ABORT") {
		t.Fatalf("expected mid-chunk OTA failure with OTA_ABORT, got err=%v", err)
	}
	if resFail == nil || !resFail.Aborted || sess.otaAbortCalls != abortsBefore+1 || sess.otaActive {
		t.Fatalf("expected clean OTA_ABORT cleanup: res=%+v aborts=%d active=%v", resFail, sess.otaAbortCalls, sess.otaActive)
	}

	if sess.f001Calls != 0 || sess.f002Calls != 0 {
		t.Fatalf("OTA push MUST execute with ZERO 0xF001/0xF002 calls, got f001=%d f002=%d", sess.f001Calls, sess.f002Calls)
	}
}
