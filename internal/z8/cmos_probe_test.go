// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// TestProbeMailboxEncodeDecodeAndABIOffsets verifies exact binary offsets and
// round-trip serialization against firmware/nknmod/nknprobe_abi.h.
func TestProbeMailboxEncodeDecodeAndABIOffsets(t *testing.T) {
	if NKNProbeMboxSize != 4096 || NKNProbeMboxHdrSize != 256 || NKNProbePayloadMax != 3840 {
		t.Fatalf("unexpected mailbox sizes: total=%d hdr=%d payload=%d", NKNProbeMboxSize, NKNProbeMboxHdrSize, NKNProbePayloadMax)
	}
	if MboxOffReqSeq != 0x10 || MboxOffAckSeq != 0x14 || MboxOffCmd != 0x18 || MboxOffFlags != 0x1C ||
		MboxOffStatus != 0x20 || MboxOffReqLen != 0x24 || MboxOffRespLen != 0x28 || MboxOffOvlState != 0x2C ||
		MboxOffArg0 != 0x30 || MboxOffFaultESR != 0x50 || MboxOffFaultFAR != 0x58 || MboxOffFaultELR != 0x60 ||
		MboxOffRingVA != 0x70 || MboxOffRingHead != 0x7C || MboxOffVDSeq != 0x88 || MboxOffActiveOverrides != 0x8C ||
		MboxOffOvlLoadVA != 0xA0 || MboxOffAuxBufVA != 0xC0 || MboxOffPayload != 0x100 {
		t.Fatal("mailbox ABI offset constant mismatch against nknprobe_abi.h")
	}

	orig := &ProbeMailbox{
		Header: ProbeMailboxHeader{
			Magic:            NKNProbeMboxMagic,
			ABIVersion:       NKNProbeABIVersion,
			MboxSize:         NKNProbeMboxSize,
			ReqSeq:           42,
			AckSeq:           42,
			Cmd:              NKNPrbCmdSnapshotCMOS,
			Flags:            NKNPrbFlagVDSync,
			Status:           NKNPrbErrFault,
			ReqLen:           16,
			RespLen:          4,
			OvlState:         NKNPrbStProbeLoaded | NKNPrbStFaultGuardOn | NKNPrbStSpi8HookOn,
			Arg0:             0x15080000,
			Arg1:             0x1000,
			Arg2:             4,
			Arg3:             7,
			FaultESR:         0x96000004,
			FaultFAR:         0x1508dead,
			FaultELR:         0x40b00420,
			FaultCount:       3,
			LastLoadErr:      5,
			RingVA:           NKNProbeSpi8RingVA,
			RingCap:          NKNProbeSpi8RingCap,
			RingHead:         4099,
			RingTail:         4090,
			RingDropped:      2,
			VDSeq:            1234,
			ActiveOverrides:  2,
			Spi8SniffTotal:   9876,
			Spi8InjectTotal:  12,
			Spi8RestoreTotal: 10,
			OvlActiveID:      NKNOvlIDProbe,
			OvlLoadVA:        NKNProbeLoadVA,
			OvlPayloadSize:   12344,
			OvlCRC32:         0xdeadbeef,
			FWHeartbeat:      777,
			ACMRXBytes:       128,
			ACMTXBytes:       512,
			ACMCmdCount:      9,
			AuxBufVA:         NKNProbeScratchVA,
			AuxBufSize:       NKNProbeScratchSize,
		},
		Payload: []byte("PONG"),
	}

	raw := EncodeProbeMailbox(orig)
	if len(raw) != int(NKNProbeMboxSize) {
		t.Fatalf("encoded mailbox len=%d want %d", len(raw), NKNProbeMboxSize)
	}
	// Spot-check raw wire offsets directly.
	le := binary.LittleEndian
	if string(raw[0:8]) != "NKNPRB01" {
		t.Fatalf("magic bytes = %q, want NKNPRB01", string(raw[0:8]))
	}
	if got := le.Uint32(raw[0x10:0x14]); got != 42 {
		t.Fatalf("raw[0x10] req_seq=%d want 42", got)
	}
	if got := int32(le.Uint32(raw[0x20:0x24])); got != NKNPrbErrFault {
		t.Fatalf("raw[0x20] status=%d want %d", got, NKNPrbErrFault)
	}
	if got := le.Uint64(raw[0x50:0x58]); got != 0x96000004 {
		t.Fatalf("raw[0x50] fault_esr=0x%x", got)
	}
	if got := le.Uint64(raw[0x70:0x78]); got != NKNProbeSpi8RingVA {
		t.Fatalf("raw[0x70] ring_va=0x%x", got)
	}
	if got := le.Uint32(raw[0x88:0x8C]); got != 1234 {
		t.Fatalf("raw[0x88] vd_seq=%d", got)
	}
	if got := string(raw[0x100:0x104]); got != "PONG" {
		t.Fatalf("raw[0x100] payload=%q want PONG", got)
	}

	dec, err := DecodeProbeMailbox(raw)
	if err != nil {
		t.Fatalf("DecodeProbeMailbox failed: %v", err)
	}
	if dec.Header != orig.Header || !bytes.Equal(dec.Payload, orig.Payload) {
		t.Fatalf("round-trip mismatch:\ngot =%+v (%q)\nwant=%+v (%q)", dec.Header, dec.Payload, orig.Header, orig.Payload)
	}

	// Verify 16-byte SPI8 ring record encode/decode + IMX609 register decoder.
	recIn := Spi8RingRecord{
		VDSeq:   55,
		TSUs:    1234567,
		RegAddr: 0x0084,
		Val:     0x02,
		Flags:   NKNPrbSpi8RecWrite | NKNPrbSpi8RecInjected | NKNPrbSpi8RecVDStart,
		Extra:   (0x00 << 16) | 4,
	}
	recBytes := EncodeSpi8RingRecord(recIn)
	if len(recBytes) != 16 {
		t.Fatalf("encoded spi8 rec len=%d want 16", len(recBytes))
	}
	recOut, err := DecodeSpi8RingRecord(recBytes)
	if err != nil {
		t.Fatalf("DecodeSpi8RingRecord: %v", err)
	}
	if recOut.VDSeq != 55 || recOut.RegAddr != 0x0084 || recOut.RegName != "DGO_CTRL" ||
		!strings.Contains(recOut.RegDetail, "Sec=HCG") || recOut.FlagStr != "WR|INJ|VD" || recOut.FrameLen != 4 {
		t.Fatalf("unexpected decoded SPI8 rec: %+v", recOut)
	}
}

// fakeProbeSession simulates Z 8 PTP 0xF032/0xF033, NKNMOD diag (0x0e0fff0000),
// NKNPRB01 mailbox (0x0e10120000), SPI8 ring (0x0e10130000), plus 0xF068/0xF069
// and 0x9207/0x941C/0x1009 captures for end-to-end host probe tests.
type fakeProbeSession struct {
	*mockZ8Camera
	spi8Regs      map[uint16]uint8
	spi8Orig      map[uint16]uint8
	mmioRegs      map[uint64]uint32
	faultMMIO     map[uint64]uint32 // addr -> ESR_EL1
	cmdHistory    []uint32
	restoreCalls  []uint32
	writeOrder    []uint64
	lastSeq       uint32
	onBeforeExec  func(cmd uint32)
}

func newFakeProbeSession() *fakeProbeSession {
	f := &fakeProbeSession{
		mockZ8Camera: newMockZ8Camera(),
		spi8Regs: map[uint16]uint8{
			0x0016: 0x06,
			0x0017: 0x09,
			0x001e: 0x01,
			0x004d: 0x02,
			0x004e: 0x80,
			0x006c: 0x10,
			0x0084: 0x00,
			0x00e2: 0x00,
		},
		spi8Orig: map[uint16]uint8{},
		mmioRegs: map[uint64]uint32{
			0x0e700808: 0x00000004,
			0x0e70080c: 0x00000020,
			0x1508010c: 0x12345678,
			0x15080110: 0x00000001,
		},
		faultMMIO: map[uint64]uint32{
			0x15080114: 0x96000004, // unmapped/clock-gated Data Abort
			0x1508dead: 0x96000004,
			0x15080008: 0x96000004,
		},
	}

	// Seed valid NKNMOD v1 diag at 0x0e_0fff_0000.
	diag := make([]byte, NKNModDiagSize)
	binary.LittleEndian.PutUint32(diag[0x00:0x04], NKNModDiagMagic)
	binary.LittleEndian.PutUint32(diag[0x04:0x08], 1)
	binary.LittleEndian.PutUint32(diag[0x08:0x0c], 9) // NKNMOD_ST_MOD_OK
	binary.LittleEndian.PutUint32(diag[0x1c:0x20], 'A')
	binary.LittleEndian.PutUint32(diag[0x3c:0x40], NKNModSampleMagic)
	binary.LittleEndian.PutUint32(diag[0x40:0x44], 1)
	binary.LittleEndian.PutUint32(diag[0x4c:0x50], NKNModReadyToken)
	binary.LittleEndian.PutUint32(diag[0x74:0x78], 42)
	f.writeMem(NKNModDiagVA, diag)

	// Seed initialized NKNPRB01 mailbox at 0x0e_1012_0000.
	hdr := ProbeMailboxHeader{
		Magic:       NKNProbeMboxMagic,
		ABIVersion:  NKNProbeABIVersion,
		MboxSize:    NKNProbeMboxSize,
		RingVA:      NKNProbeSpi8RingVA,
		RingCap:     NKNProbeSpi8RingCap,
		AuxBufVA:    NKNProbeScratchVA,
		AuxBufSize:  NKNProbeScratchSize,
		FWHeartbeat: 10,
	}
	f.writeMem(NKNProbeMboxVA, EncodeProbeMailbox(&ProbeMailbox{Header: hdr}))

	// Default Bayer frame generator whose signal scales with Reg 0x0084 bit1.
	f.makeSlotFrame = func(slot, mode uint32, _ *mockZ8Camera) (RawBufHeader, []byte) {
		val := uint16(1200)
		if f.spi8Regs[0x0084]&0x02 != 0 {
			val = 2200
		}
		px := makeUniformBayerU16(16, 8, [4]uint16{val, val + 10, val + 20, val + 30})
		return RawBufHeader{
			Format:     4,
			Pitch:      32,
			Width:      16,
			Height:     8,
			HeaderLen:  24,
			PayloadLen: uint32(len(px)),
		}, px
	}
	return f
}

func (f *fakeProbeSession) readMboxHdr() ProbeMailboxHeader {
	hdr, _ := DecodeProbeMailboxHeader(f.readMem(NKNProbeMboxVA, NKNProbeMboxHdrSize))
	return hdr
}

func (f *fakeProbeSession) writeMboxHdr(h ProbeMailboxHeader) {
	f.writeMem(NKNProbeMboxVA, EncodeProbeMailboxHeader(h))
}

func (f *fakeProbeSession) pushRingRecord(r Spi8RingRecord) {
	h := f.readMboxHdr()
	slot := h.RingHead % h.RingCap
	f.writeMem(h.RingVA+uint64(slot)*uint64(NKNProbeSpi8RecSize), EncodeSpi8RingRecord(r))
	h.RingHead++
	h.Spi8SniffTotal++
	f.writeMboxHdr(h)
}

func (f *fakeProbeSession) handleMailboxCmd() {
	h := f.readMboxHdr()
	if h.ReqSeq == h.AckSeq {
		return
	}
	f.cmdHistory = append(f.cmdHistory, h.Cmd)
	if f.onBeforeExec != nil {
		f.onBeforeExec(h.Cmd)
	}
	h.FWHeartbeat++
	h.Status = NKNPrbOK
	h.RespLen = 0

	switch h.Cmd {
	case NKNPrbCmdPing:
		f.writeMem(NKNProbeMboxVA+MboxOffPayload, []byte("PONG"))
		h.RespLen = 4
	case NKNPrbCmdLoadProbe:
		h.OvlActiveID = NKNOvlIDProbe
		h.OvlLoadVA = NKNProbeLoadVA
		h.OvlPayloadSize = 8192
		h.OvlCRC32 = 0x12345678
		h.OvlState = NKNPrbStProbeLoaded | NKNPrbStFaultGuardOn | NKNPrbStSpi8HookOn
	case NKNPrbCmdUnloadProbe:
		h.OvlActiveID = NKNOvlIDNone
		h.OvlLoadVA = 0
		h.OvlPayloadSize = 0
		h.OvlCRC32 = 0
		h.OvlState = 0
		h.ActiveOverrides = 0
	case NKNPrbCmdSpi8SniffCtl:
		switch uint32(h.Arg0) {
		case NKNPrbSniffStop:
			h.OvlState &^= NKNPrbStSpi8SniffOn
		case NKNPrbSniffStart:
			h.OvlState |= NKNPrbStSpi8SniffOn
		case NKNPrbSniffReset:
			h.RingHead = 0
			h.RingTail = 0
			h.RingDropped = 0
		case NKNPrbSniffStartReset:
			h.OvlState |= NKNPrbStSpi8SniffOn
			h.RingHead = 0
			h.RingTail = 0
			h.RingDropped = 0
		}
	case NKNPrbCmdSpi8Read:
		reg := uint16(h.Arg0)
		cnt := uint32(h.Arg1)
		out := make([]byte, cnt)
		for i := uint32(0); i < cnt; i++ {
			out[i] = f.spi8Regs[uint16(uint32(reg)+i)]
		}
		f.writeMem(NKNProbeMboxVA+MboxOffPayload, out)
		h.RespLen = cnt
	case NKNPrbCmdSpi8Write:
		reg := uint16(h.Arg0)
		val := uint8(h.Arg1)
		mask := uint8(h.Arg2)
		if mask == 0 {
			mask = 0xff
		}
		prev := f.spi8Regs[reg]
		if _, exists := f.spi8Orig[reg]; !exists {
			f.spi8Orig[reg] = prev
		}
		applied := (prev & ^mask) | (val & mask)
		f.spi8Regs[reg] = applied
		h.ActiveOverrides = uint32(len(f.spi8Orig))
		h.Spi8InjectTotal++
		h.VDSeq++
		f.writeMem(NKNProbeMboxVA+MboxOffPayload, []byte{prev, applied, 0, uint8(h.Flags)})
		h.RespLen = 4
	case NKNPrbCmdSpi8Restore:
		target := uint32(h.Arg0)
		f.restoreCalls = append(f.restoreCalls, target)
		var restored uint32
		if target == 0xffffffff {
			for r, orig := range f.spi8Orig {
				f.spi8Regs[r] = orig
				restored++
			}
			f.spi8Orig = map[uint16]uint8{}
		} else if orig, ok := f.spi8Orig[uint16(target)]; ok {
			f.spi8Regs[uint16(target)] = orig
			delete(f.spi8Orig, uint16(target))
			restored = 1
		}
		h.ActiveOverrides = uint32(len(f.spi8Orig))
		h.Spi8RestoreTotal += restored
		var rb [4]byte
		binary.LittleEndian.PutUint32(rb[:], restored)
		f.writeMem(NKNProbeMboxVA+MboxOffPayload, rb[:])
		h.RespLen = 4
	case NKNPrbCmdMMIORead32:
		addr := h.Arg0
		cnt := uint32(h.Arg1)
		step := uint32(h.Arg2)
		if step == 0 {
			step = 4
		}
		buf := make([]byte, 0, cnt*4)
		faulted := false
		for i := uint32(0); i < cnt; i++ {
			cur := addr + uint64(i)*uint64(step)
			if esr, bad := f.faultMMIO[cur]; bad {
				h.Status = NKNPrbErrFault
				h.FaultESR = uint64(esr)
				h.FaultFAR = cur
				h.FaultELR = NKNProbeLoadVA + 0x200
				h.FaultCount++
				faulted = true
				break
			}
			var w [4]byte
			binary.LittleEndian.PutUint32(w[:], f.mmioRegs[cur])
			buf = append(buf, w[:]...)
		}
		if !faulted {
			f.writeMem(NKNProbeMboxVA+MboxOffPayload, buf)
			h.RespLen = uint32(len(buf))
		}
	case NKNPrbCmdMMIOWrite32:
		addr := h.Arg0
		if esr, bad := f.faultMMIO[addr]; bad {
			h.Status = NKNPrbErrFault
			h.FaultESR = uint64(esr)
			h.FaultFAR = addr
			h.FaultELR = NKNProbeLoadVA + 0x240
			h.FaultCount++
		} else {
			old := f.mmioRegs[addr]
			val := uint32(h.Arg1)
			mask := uint32(h.Arg2)
			if mask == 0 {
				f.mmioRegs[addr] = val
			} else {
				f.mmioRegs[addr] = (old & ^mask) | (val & mask)
			}
			var ob [4]byte
			binary.LittleEndian.PutUint32(ob[:], old)
			f.writeMem(NKNProbeMboxVA+MboxOffPayload, ob[:])
			h.RespLen = 4
		}
	case NKNPrbCmdMMIOScan:
		start := h.Arg0
		byteLen := h.Arg1
		step := h.Arg2
		if step == 0 {
			step = 4
		}
		words := byteLen / step
		buf := make([]byte, words*8)
		for i := uint64(0); i < words; i++ {
			cur := start + i*step
			if esr, bad := f.faultMMIO[cur]; bad {
				binary.LittleEndian.PutUint32(buf[i*8:i*8+4], 0)
				binary.LittleEndian.PutUint32(buf[i*8+4:i*8+8], esr)
				h.FaultCount++
			} else {
				binary.LittleEndian.PutUint32(buf[i*8:i*8+4], f.mmioRegs[cur])
				binary.LittleEndian.PutUint32(buf[i*8+4:i*8+8], 0)
			}
		}
		f.writeMem(NKNProbeMboxVA+MboxOffPayload, buf)
		h.RespLen = uint32(len(buf))
	case NKNPrbCmdSnapshotCMOS:
		snap := make([]byte, NKNProbeSnapSize)
		le := binary.LittleEndian
		le.PutUint32(snap[0x000:0x004], NKNProbeSnapMagic)
		le.PutUint32(snap[0x004:0x008], NKNProbeSnapVersion)
		le.PutUint32(snap[0x008:0x00C], h.VDSeq)
		le.PutUint32(snap[0x00C:0x010], 999000)
		le.PutUint32(snap[0x010:0x014], uint32(f.spi8Regs[0x0084]))
		le.PutUint32(snap[0x014:0x018], 20000000)
		le.PutUint64(snap[0x018:0x020], 0x0a05123400)
		le.PutUint32(snap[0x020:0x024], h.ActiveOverrides)
		le.PutUint32(snap[0x024:0x028], h.Spi8SniffTotal)
		le.PutUint32(snap[0x028:0x02C], h.RingHead)
		le.PutUint32(snap[0x02C:0x030], h.RingDropped)
		le.PutUint32(snap[0x030:0x034], 2)
		copy(snap[0x038:0x038+SensorCtxSize], f.readMem(SensorCtxVA, uint32(SensorCtxSize)))
		copy(snap[0x1E0:0x1E0+SensorCtxSize], f.readMem(SensorShadowVA, uint32(SensorCtxSize)))
		// Reg 0: valid SPI8 ctrl; Reg 1: trapped fault
		le.PutUint64(snap[0x388:0x390], 0x0e70080c)
		le.PutUint32(snap[0x390:0x394], 0x00000020)
		le.PutUint32(snap[0x394:0x398], 0)
		le.PutUint64(snap[0x398:0x3A0], 0x15080114)
		le.PutUint32(snap[0x3A0:0x3A4], 0)
		le.PutUint32(snap[0x3A4:0x3A8], 0x96000004)
		f.writeMem(NKNProbeMboxVA+MboxOffPayload, snap)
		h.RespLen = NKNProbeSnapSize
	case NKNPrbCmdEnterACM:
		h.OvlActiveID = NKNOvlIDAcm
		h.OvlLoadVA = NKNAcmLoadVA
		h.OvlPayloadSize = 10240
		h.OvlCRC32 = 0xabcdef01
		h.OvlState = NKNPrbStAcmLoaded | NKNPrbStFaultGuardOn
	case NKNPrbCmdExitACM:
		h.OvlState |= NKNPrbStAcmExitReq
	default:
		h.Status = NKNPrbErrUnknown
	}
	h.AckSeq = h.ReqSeq
	f.writeMboxHdr(h)
}

func (f *fakeProbeSession) Exec(c cmds.Command) (transport.Result, error) {
	if c.Wire.Code == 0x94fe && len(c.Wire.Params) >= 3 && c.Wire.Params[0] == 0xf033 {
		va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
		f.writeOrder = append(f.writeOrder, va)
		res, err := f.mockZ8Camera.Exec(c)
		if va == NKNProbeMboxVA+MboxOffReqSeq {
			f.handleMailboxCmd()
		}
		return res, err
	}
	return f.mockZ8Camera.Exec(c)
}

func TestProbeClientLoadStatusSpi8MmioAndSnapshot(t *testing.T) {
	f := newFakeProbeSession()
	b := &cmds.Builder{}
	cli := NewProbeClient(f, b)
	cli.PollInterval = time.Millisecond

	// 1. Ping + LoadProbe + ReadStatus
	pong, err := cli.Ping()
	if err != nil || pong != "PONG" {
		t.Fatalf("Ping() = (%q, %v), want PONG", pong, err)
	}
	if _, err := cli.LoadProbe(); err != nil {
		t.Fatalf("LoadProbe: %v", err)
	}
	st, err := cli.ReadStatus()
	if err != nil {
		t.Fatalf("ReadStatus: %v", err)
	}
	if !st.Diag.Valid || !st.Diag.ModReady || !st.MailboxPresent || !st.ProbeLoaded || !st.FaultGuardActive || !st.Spi8HookActive {
		t.Fatalf("unexpected CMOSStatusReport: %+v", st)
	}

	// Verify req_seq (+0x10) was written AFTER cmd/req_len/args on submission.
	if len(f.writeOrder) == 0 || f.writeOrder[len(f.writeOrder)-1] != NKNProbeMboxVA+MboxOffReqSeq {
		t.Fatalf("expected final write to be req_seq @ 0x%x, got order %v", NKNProbeMboxVA+MboxOffReqSeq, f.writeOrder)
	}

	// 2. Spi8Read (including multi-chunk >256 bytes) + Spi8Write + Spi8Restore
	idBytes, err := cli.Spi8Read(0x0016, 2)
	if err != nil || !bytes.Equal(idBytes, []byte{0x06, 0x09}) {
		t.Fatalf("Spi8Read(0x0016,2) = (%x, %v), want 0609", idBytes, err)
	}
	bigRead, err := cli.Spi8Read(0x0000, 300)
	if err != nil || len(bigRead) != 300 {
		t.Fatalf("Spi8Read(300) = (len=%d, %v), want 300", len(bigRead), err)
	}
	wres, err := cli.Spi8Write(Spi8WriteOptions{Reg: 0x0084, Val: 0x02, Mask: 0x03, VDSync: true, TTLVDs: 5})
	if err != nil || wres.PrevVal != 0x00 || wres.AppliedVal != 0x02 || !wres.VDSync {
		t.Fatalf("Spi8Write = (%+v, %v)", wres, err)
	}
	if f.spi8Regs[0x0084] != 0x02 {
		t.Fatalf("expected spi8Regs[0x0084]=0x02, got 0x%02x", f.spi8Regs[0x0084])
	}
	rcnt, err := cli.Spi8Restore(0x0084)
	if err != nil || rcnt != 1 || f.spi8Regs[0x0084] != 0x00 {
		t.Fatalf("Spi8Restore = (%d, %v) reg=0x%02x", rcnt, err, f.spi8Regs[0x0084])
	}

	// 3. SPI8 ring wraparound drain across 4094 -> 4095 -> 0 -> 1 -> 2
	h := f.readMboxHdr()
	h.RingHead = 4094
	f.writeMboxHdr(h)
	startCur := uint32(4094)
	for i := uint32(0); i < 5; i++ {
		f.pushRingRecord(Spi8RingRecord{
			VDSeq:   100 + i,
			TSUs:    1000 * (i + 1),
			RegAddr: 0x0084,
			Val:     uint8(i),
			Flags:   NKNPrbSpi8RecWrite,
		})
	}
	recs, nextCur, overrun, _, err := cli.DrainSpi8Ring(startCur)
	if err != nil {
		t.Fatalf("DrainSpi8Ring wraparound: %v", err)
	}
	if len(recs) != 5 || nextCur != 4099 || overrun != 0 {
		t.Fatalf("DrainSpi8Ring got len=%d next=%d overrun=%d, want 5/4099/0", len(recs), nextCur, overrun)
	}
	for i, r := range recs {
		if r.Seq != 4094+uint32(i) || r.Val != uint8(i) || r.RegName != "DGO_CTRL" {
			t.Fatalf("wrapped record[%d] mismatch: %+v", i, r)
		}
	}

	// Verify host overrun clamping when head advances > RingCap ahead of cursor.
	h = f.readMboxHdr()
	h.RingHead = 9000
	f.writeMboxHdr(h)
	recs2, next2, overrun2, _, err := cli.DrainSpi8Ring(4094)
	if err != nil {
		t.Fatalf("DrainSpi8Ring overrun: %v", err)
	}
	if len(recs2) != int(NKNProbeSpi8RingCap) || next2 != 9000 || overrun2 != (9000-4094-NKNProbeSpi8RingCap) {
		t.Fatalf("overrun drain mismatch: len=%d next=%d overrun=%d", len(recs2), next2, overrun2)
	}

	// 4. MmioRead32 valid & fault decoding (ESR/FAR) + MmioWrite32 + multi-chunk MmioScan
	mValid, err := cli.MmioRead32(0x1508010c, 2, 4)
	if err != nil || mValid.Faulted || len(mValid.Values) != 2 || mValid.Values[0] != 0x12345678 || mValid.Values[1] != 1 {
		t.Fatalf("MmioRead32 valid = (%+v, %v)", mValid, err)
	}
	mFault, err := cli.MmioRead32(0x1508dead, 1, 4)
	if err != nil || !mFault.Faulted || mFault.Fault == nil || mFault.Fault.ESR != 0x96000004 || mFault.Fault.FAR != 0x1508dead {
		t.Fatalf("MmioRead32 fault = (%+v, %v)", mFault, err)
	}
	oldV, wf, err := cli.MmioWrite32(0x1508010c, 0x00ff0000, 0x00ff0000)
	if err != nil || wf != nil || oldV != 0x12345678 || f.mmioRegs[0x1508010c] != 0x12ff5678 {
		t.Fatalf("MmioWrite32 valid = (old=0x%x wf=%v err=%v cur=0x%x)", oldV, wf, err, f.mmioRegs[0x1508010c])
	}
	if _, wf2, err := cli.MmioWrite32(0x1508dead, 1, 0); err != nil || wf2 == nil || wf2.ESR != 0x96000004 {
		t.Fatalf("MmioWrite32 fault = (wf=%+v err=%v)", wf2, err)
	}
	// Multi-chunk scan: 0x800 bytes = 512 words (> 480 NKNProbeMMIOScanMax -> 2 RPC chunks!)
	scan, err := cli.MmioScan(0x15080000, 0x800, 4, nil)
	if err != nil {
		t.Fatalf("MmioScan failed: %v", err)
	}
	if scan.TotalWords != 512 || scan.FaultWords != 2 || scan.ValidWords != 510 {
		t.Fatalf("MmioScan counts mismatch: total=%d valid=%d fault=%d", scan.TotalWords, scan.ValidWords, scan.FaultWords)
	}

	// 5. SnapshotCMOS (with ring tail) + EnterACM + UnloadProbe
	snap, err := cli.SnapshotCMOS(4)
	if err != nil {
		t.Fatalf("SnapshotCMOS: %v", err)
	}
	if snap.Magic != NKNProbeSnapMagic || snap.Spi8Hz != 20000000 || len(snap.Regs) != 2 ||
		snap.Regs[0].Faulted || !snap.Regs[1].Faulted || snap.Regs[1].ESR != 0x96000004 || len(snap.RingTail) != 4 {
		t.Fatalf("unexpected CMOSSnapshot: %+v", snap)
	}
	if hdr, err := cli.EnterACM(200); err != nil || hdr.OvlActiveID != NKNOvlIDAcm {
		t.Fatalf("EnterACM = (%+v, %v)", hdr, err)
	}
	if hdr, err := cli.UnloadProbe(); err != nil || hdr.OvlActiveID != NKNOvlIDNone {
		t.Fatalf("UnloadProbe = (%+v, %v)", hdr, err)
	}
}

func TestSpi8SweepSuccessAndGuaranteedDeferRestoreOnMidSweepError(t *testing.T) {
	// Subtest A: Happy path with l1-bayer mode + sweep_report.json
	t.Run("l1_bayer_success", func(t *testing.T) {
		f := newFakeProbeSession()
		cli := NewProbeClient(f, &cmds.Builder{})
		cli.PollInterval = time.Millisecond
		outDir := t.TempDir()

		rep, err := cli.RunSpi8Sweep(context.Background(), Spi8SweepOptions{
			Reg:         0x0084,
			Vals:        []uint8{0x00, 0x02},
			Mask:        0xff,
			VDSync:      true,
			SettleDelay: time.Millisecond,
			CaptureMode: "l1-bayer",
			RawSlot:     3,
			OutDir:      outDir,
		})
		if err != nil {
			t.Fatalf("RunSpi8Sweep failed: %v", err)
		}
		if !rep.RestoredOK || rep.RestoredCount != 1 || len(rep.Steps) != 3 {
			t.Fatalf("unexpected sweep report: restored=%v cnt=%d steps=%d", rep.RestoredOK, rep.RestoredCount, len(rep.Steps))
		}
		if f.spi8Regs[0x0084] != 0x00 {
			t.Fatalf("reg 0x0084 not restored: got 0x%02x", f.spi8Regs[0x0084])
		}
		// Step 2 (0x02) must have higher Bayer mean than step 1 (0x00).
		if rep.Steps[2].RawStats == nil || rep.Steps[1].RawStats == nil || rep.Steps[2].RawStats.Mean <= rep.Steps[1].RawStats.Mean {
			t.Fatalf("expected HCG step mean > LCG step mean: step1=%+v step2=%+v", rep.Steps[1].RawStats, rep.Steps[2].RawStats)
		}
		rawRep, err := os.ReadFile(filepath.Join(outDir, "sweep_report.json"))
		if err != nil {
			t.Fatalf("sweep_report.json missing: %v", err)
		}
		var parsed Spi8SweepReport
		if err := json.Unmarshal(rawRep, &parsed); err != nil || !parsed.RestoredOK {
			t.Fatalf("invalid sweep_report.json: err=%v restored=%v", err, parsed.RestoredOK)
		}
	})

	// Subtest B: Mid-sweep capture failure MUST still execute defer spi8-restore!
	t.Run("mid_sweep_error_still_restores", func(t *testing.T) {
		f := newFakeProbeSession()
		f.failF068AtCall = 2 // Baseline succeeds (#1), first injected capture (#2) fails!
		cli := NewProbeClient(f, &cmds.Builder{})
		cli.PollInterval = time.Millisecond
		outDir := t.TempDir()

		rep, err := cli.RunSpi8Sweep(context.Background(), Spi8SweepOptions{
			Reg:         0x0084,
			Vals:        []uint8{0x02, 0x03},
			CaptureMode: "l1-bayer",
			RawSlot:     3,
			OutDir:      outDir,
		})
		if err == nil {
			t.Fatal("expected mid-sweep 0xF068 failure, got nil")
		}
		if rep == nil || !rep.RestoredOK || len(f.restoreCalls) == 0 || f.spi8Regs[0x0084] != 0x00 {
			t.Fatalf("defer spi8-restore failed on error path: rep=%+v restores=%v reg=0x%02x",
				rep, f.restoreCalls, f.spi8Regs[0x0084])
		}
	})

	// Subtest C: SDRAM-NEF mode succeeds cleanly and restores
	t.Run("sdram_nef_success", func(t *testing.T) {
		f := newFakeProbeSession()
		f.sdramEvents = [][]byte{
			encodeEventEx(0xC101, 0x3b000001),
			encodeEventEx(0xC101, 0x3b000002),
		}
		f.sdramObj = append([]byte{'I', 'I', 0x2a, 0x00}, make([]byte, 64)...)
		cli := NewProbeClient(f, &cmds.Builder{})
		cli.PollInterval = time.Millisecond
		outDir := t.TempDir()

		rep, err := cli.RunSpi8Sweep(context.Background(), Spi8SweepOptions{
			Reg:          0x0084,
			Vals:         []uint8{0x02},
			CaptureMode:  "sdram-nef",
			SkipBaseline: false,
			OutDir:       outDir,
		})
		if err != nil {
			t.Fatalf("sdram-nef sweep failed: %v", err)
		}
		if len(rep.Steps) != 2 || rep.Steps[1].NEF == nil || !rep.Steps[1].NEF.ValidTIFFHeader || !rep.RestoredOK {
			t.Fatalf("unexpected sdram-nef sweep report: %+v", rep)
		}
	})
}

// mockACMStream is an in-memory io.ReadWriter simulating NKNACM.BIN's line-oriented CLI.
type mockACMStream struct {
	rxBuf       bytes.Buffer
	txLog       []string
	eofOnExit   bool
	disconnected bool
}

func (m *mockACMStream) Write(p []byte) (int, error) {
	cmd := strings.TrimSpace(string(p))
	m.txLog = append(m.txLog, cmd)
	switch {
	case cmd == "":
		m.rxBuf.WriteString("NKNACM v1 ready\r\nnknacm> ")
	case cmd == "status":
		m.rxBuf.WriteString("status\r\novl=NKNACM fault_guard=1 vd_seq=77\r\nOK\r\nnknacm> ")
	case strings.HasPrefix(cmd, "spi8 r "):
		m.rxBuf.WriteString(cmd + "\r\n0x0084 = 0x02\r\nOK\r\nnknacm> ")
	case cmd == "exit":
		m.rxBuf.WriteString("BYE restoring USB0 MTP/PTP\r\nOK\r\n")
		if m.eofOnExit {
			m.disconnected = true
		}
	default:
		m.rxBuf.WriteString("ERR -1 unknown\r\nnknacm> ")
	}
	return len(p), nil
}

func (m *mockACMStream) Read(p []byte) (int, error) {
	if m.rxBuf.Len() > 0 {
		return m.rxBuf.Read(p)
	}
	if m.disconnected {
		return 0, io.EOF
	}
	return 0, io.EOF
}

func TestAcmClientOneShotExitAndInteractive(t *testing.T) {
	mock := &mockACMStream{eofOnExit: true}
	cli := NewAcmClient(mock, "mock-acm")

	out, err := cli.ExecCommand("status", time.Second)
	if err != nil {
		t.Fatalf("ExecCommand(status) failed: %v", err)
	}
	if !strings.Contains(out, "ovl=NKNACM") || strings.Contains(out, "nknacm>") {
		t.Fatalf("unexpected cleaned status output: %q", out)
	}

	exitOut, err := cli.ExitToPTP()
	if err != nil {
		t.Fatalf("ExitToPTP failed: %v", err)
	}
	if !strings.Contains(exitOut, "BYE restoring USB0 MTP/PTP") {
		t.Fatalf("unexpected exit output: %q", exitOut)
	}

	// Interactive REPL over io.Reader / io.Writer
	mock2 := &mockACMStream{eofOnExit: true}
	cli2 := NewAcmClient(mock2, "mock-repl")
	var outBuf bytes.Buffer
	inBuf := strings.NewReader("status\nspi8 r 0x0084\nexit\n")
	if err := cli2.RunInteractive(inBuf, &outBuf, false); err != nil {
		t.Fatalf("RunInteractive failed: %v", err)
	}
	txt := outBuf.String()
	for _, want := range []string{"ovl=NKNACM", "0x0084 = 0x02", "BYE restoring USB0 MTP/PTP", "USB0 returning to Nikon MTP/PTP"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("interactive transcript missing %q:\n%s", want, txt)
		}
	}
}

func TestStageNKNModStagesCompanionProbeAndAcmOverlays(t *testing.T) {
	srcDir := t.TempDir()
	cardDir := t.TempDir()

	nopPayload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 32)
	modRaw, err := BuildNKNMod(nopPayload, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNMod: %v", err)
	}
	probeRaw, err := BuildNKNContainer(nopPayload, NKNProbeLoadVA, NKNProbeMaxSize, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNContainer(probe): %v", err)
	}
	acmRaw, err := BuildNKNContainer(nopPayload, NKNAcmLoadVA, NKNAcmMaxSize, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNContainer(acm): %v", err)
	}

	modPath := filepath.Join(srcDir, NKNModFileName)
	if err := os.WriteFile(modPath, modRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, NKNProbeFileName), probeRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, NKNAcmFileName), acmRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := StageNKNModToDir(modPath, cardDir)
	if err != nil {
		t.Fatalf("StageNKNModToDir with companions failed: %v", err)
	}
	if len(res.StagedOverlays) != 2 {
		t.Fatalf("expected 2 staged companion overlays, got %d", len(res.StagedOverlays))
	}
	for _, name := range []string{NKNModFileName, NKNProbeFileName, NKNAcmFileName} {
		if _, err := os.Stat(filepath.Join(cardDir, CardParentDir, name)); err != nil {
			t.Fatalf("expected NKNMOD/%s staged on card: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(cardDir, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s clutter at card root", name)
		}
	}

	// Corrupt companion overlay must be rejected before staging.
	corrupt := append([]byte(nil), probeRaw...)
	corrupt[NKNModHeaderSize] ^= 0xff
	if err := os.WriteFile(filepath.Join(srcDir, NKNProbeFileName), corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := StageNKNModToDir(modPath, t.TempDir()); err == nil || !errors.Is(err, err) || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected corrupt companion overlay rejection, got %v", err)
	}
}

// maintDeadlockSession faithfully models Nikon Z 8 real-silicon 0xF001/0xF002
// behavior:
//   - 0xF032, 0xF033, 0xF068, 0xF069 require 0xF001 open (otherwise RC=0xA004).
//   - Sensor mailbox commands stall while 0xF001 stays open and ONLY execute
//     once 0xF002 closes Maintenance Mode (optionally after N release cycles).
//   - Standard PTP SDRAM capture (0x9207) requires 0xF001 closed (else 0xA004).
type maintDeadlockSession struct {
	*fakeProbeSession
	maintOpen           bool
	pendingSensor       bool
	releasesUntilDone   int
	releaseDelayForCmd  map[uint32]int
	execHandler         func()
	onMaintClose        func()
	ops                 []string
	sdramSawMaintOpen   bool
	rawPullSawMaintOpen bool
}

func newMaintDeadlockSession(base *fakeProbeSession, handler func()) *maintDeadlockSession {
	if handler == nil {
		handler = base.handleMailboxCmd
	}
	return &maintDeadlockSession{
		fakeProbeSession:   base,
		releaseDelayForCmd: map[uint32]int{},
		execHandler:        handler,
	}
}

func (m *maintDeadlockSession) Exec(c cmds.Command) (transport.Result, error) {
	failOuter := func(rc uint16, note string) (transport.Result, error) {
		return transport.Result{OK: false, Code: rc, Note: note}, nil
	}
	okNoData := func(r1 uint32) (transport.Result, error) {
		return transport.Result{
			OK:     true,
			Code:   ptp.RCOK,
			Params: []uint32{r1, 0, 0, 0, 0},
		}, nil
	}

	switch c.Wire.Code {
	case 0x94fd:
		if len(c.Wire.Params) > 0 {
			switch c.Wire.Params[0] {
			case 0xf001:
				m.ops = append(m.ops, "F001")
				if m.maintOpen {
					return okNoData(uint32(ptp.RCSessionAlreadyOpen))
				}
				m.maintOpen = true
				return okNoData(uint32(ptp.RCOK))
			case 0xf002:
				m.ops = append(m.ops, "F002")
				if !m.maintOpen {
					return failOuter(ptp.RCNikonInvalidStatus, "0xF002 while closed")
				}
				m.maintOpen = false
				if m.pendingSensor {
					if m.releasesUntilDone > 1 {
						m.releasesUntilDone--
					} else {
						m.pendingSensor = false
						m.releasesUntilDone = 0
						m.ops = append(m.ops, "SENSOR_COMPLETE")
						m.execHandler()
					}
				}
				if m.onMaintClose != nil {
					m.onMaintClose()
				}
				return okNoData(uint32(ptp.RCOK))
			}
		}
	case 0x94ff:
		if !m.maintOpen {
			return failOuter(ptp.RCNikonInvalidStatus, "0x94ff without 0xF001 -> 0xa004")
		}
		sub := c.Wire.Params[0]
		switch sub {
		case 0xf032:
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			switch va {
			case NKNProbeMboxVA:
				m.ops = append(m.ops, "F032:HDR")
			case NKNProbeMboxVA + MboxOffPayload:
				m.ops = append(m.ops, "F032:PAY")
			default:
				m.ops = append(m.ops, "F032:OTHER")
			}
		case 0xf068:
			m.rawPullSawMaintOpen = m.maintOpen
			m.ops = append(m.ops, "F068")
		case 0xf069:
			m.ops = append(m.ops, "F069")
		}
		return m.mockZ8Camera.Exec(c)
	case 0x94fe:
		if !m.maintOpen {
			return failOuter(ptp.RCNikonInvalidStatus, "0x94fe without 0xF001 -> 0xa004")
		}
		if len(c.Wire.Params) >= 3 && c.Wire.Params[0] == 0xf033 {
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			res, err := m.mockZ8Camera.Exec(c)
			if va == NKNProbeMboxVA+MboxOffReqSeq {
				m.ops = append(m.ops, "F033:REQ_SEQ")
				h := m.readMboxHdr()
				if isSensorProbeCmd(h.Cmd) {
					// Real Z 8 silicon: sensor command pauses while 0xF001 is open!
					m.pendingSensor = true
					m.releasesUntilDone = m.releaseDelayForCmd[h.Cmd]
					if m.releasesUntilDone <= 0 {
						m.releasesUntilDone = 1
					}
				} else {
					m.execHandler()
				}
			} else {
				m.ops = append(m.ops, "F033:ARG")
			}
			return res, err
		}
	case 0x9207:
		m.ops = append(m.ops, "9207")
		if m.maintOpen {
			m.sdramSawMaintOpen = true
			return failOuter(ptp.RCNikonInvalidStatus, "0x9207 blocked while 0xF001 open")
		}
		return m.mockZ8Camera.Exec(c)
	}
	return m.mockZ8Camera.Exec(c)
}

func assertF002BeforePoll(t *testing.T, label string, ops []string) {
	t.Helper()
	reqIdx := -1
	for i, op := range ops {
		if op == "F033:REQ_SEQ" {
			reqIdx = i
			break
		}
	}
	if reqIdx < 0 {
		t.Fatalf("%s: missing F033:REQ_SEQ in ops %v", label, ops)
	}
	if reqIdx+1 >= len(ops) || ops[reqIdx+1] != "F002" {
		t.Fatalf("%s: expected immediate F002 right after F033:REQ_SEQ before polling, got ops %v", label, ops)
	}
	// After F002 (and sensor completion), next poll must re-open F001 -> F032:HDR -> ... -> F002.
	sawReopen := false
	sawPollHdr := false
	for _, op := range ops[reqIdx+2:] {
		if op == "F001" {
			sawReopen = true
		}
		if sawReopen && op == "F032:HDR" {
			sawPollHdr = true
		}
	}
	if !sawReopen || !sawPollHdr {
		t.Fatalf("%s: expected F001 -> F032:HDR poll after F002 release, got ops %v", label, ops)
	}
	if ops[len(ops)-1] != "F002" {
		t.Fatalf("%s: expected final op to close F002, got ops %v", label, ops)
	}
}

func TestProbeClientAutoMaintReleasesBeforePollAndDeadlockProof(t *testing.T) {
	// 1. AutoMaint=true cleanly closes 0xF002 before polling Spi8Read -> succeeds!
	t.Run("spi8_read_releases_f002_before_poll", func(t *testing.T) {
		base := newFakeProbeSession()
		sess := newMaintDeadlockSession(base, nil)
		cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
		cli.PollInterval = time.Millisecond
		cli.SensorPollInterval = time.Millisecond
		cli.DisableInitialWait = true

		got, err := cli.Spi8Read(0x0016, 2)
		if err != nil || !bytes.Equal(got, []byte{0x06, 0x09}) {
			t.Fatalf("Spi8Read with AutoMaint=true = (%x, %v), want 0609", got, err)
		}
		if sess.maintOpen {
			t.Fatal("expected maintenance mode closed after Spi8Read")
		}
		assertF002BeforePoll(t, "Spi8Read", sess.ops)
	})

	// 2. Negative regression proof: holding 0xF001 open continuously deadlocks sensor cmds!
	t.Run("held_f001_reproduces_sensor_pause_deadlock", func(t *testing.T) {
		base := newFakeProbeSession()
		sess := newMaintDeadlockSession(base, nil)
		b := &cmds.Builder{}
		err := transport.ExecWithMaint(sess, b, true, func() error {
			cli := NewProbeClient(sess, b) // AutoMaint=false inside held outer ExecWithMaint
			cli.PollInterval = time.Millisecond
			cli.CmdTimeout = 15 * time.Millisecond
			_, rerr := cli.Spi8Read(0x0016, 2)
			return rerr
		})
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("expected held-0xF001 deadlock timeout, got %v", err)
		}
	})

	// 3. Spi8SniffStream sleeps outside 0xF001 and closes 0xF002 cleanly on exit.
	// Push live SPI8 records ONLY when 0xF002 closes while sniffer is active (modeling real Z 8 VD!).
	t.Run("spi8_sniff_sleeps_outside_f001", func(t *testing.T) {
		base := newFakeProbeSession()
		sess := newMaintDeadlockSession(base, nil)
		pushed := 0
		sess.onMaintClose = func() {
			if pushed == 0 && (base.readMboxHdr().OvlState&NKNPrbStSpi8SniffOn) != 0 {
				base.pushRingRecord(Spi8RingRecord{VDSeq: 1, TSUs: 100, RegAddr: 0x0084, Val: 0x03, Flags: NKNPrbSpi8RecWrite})
				pushed++
			}
		}
		cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
		cli.PollInterval = time.Millisecond
		cli.SensorPollInterval = time.Millisecond
		cli.DisableInitialWait = true

		sum, err := cli.Spi8SniffStream(context.Background(), Spi8SniffOptions{
			Duration: 18 * time.Millisecond,
			Interval: 4 * time.Millisecond,
			NoReset:  false,
		}, nil)
		if err != nil {
			t.Fatalf("Spi8SniffStream failed: %v", err)
		}
		if sess.maintOpen {
			t.Fatal("expected maintenance mode closed after Spi8SniffStream")
		}
		if sum.RecordsDrained != 1 || pushed != 1 {
			t.Fatalf("expected 1 drained record (pushed=%d), got %d", pushed, sum.RecordsDrained)
		}
		// Verify multiple F001..F002 drain cycles occurred rather than holding F001 open.
		f002Count := 0
		for _, op := range sess.ops {
			if op == "F002" {
				f002Count++
			}
		}
		if f002Count < 4 {
			t.Fatalf("expected repeated F001..F002 release cycles during sniff, got only %d F002s in %v", f002Count, sess.ops)
		}
	})

	// 4. RunSpi8Sweep keeps settle + SDRAM-NEF (0x9207) outside 0xF001 and wraps l1-bayer (0xF068) briefly.
	t.Run("spi8_sweep_sdram_and_l1_bayer_auto_maint", func(t *testing.T) {
		// 4a. sdram-nef
		base := newFakeProbeSession()
		base.sdramEvents = [][]byte{
			encodeEventEx(0xC101, 0x3b000010),
			encodeEventEx(0xC101, 0x3b000011),
		}
		base.sdramObj = append([]byte{'I', 'I', 0x2a, 0x00}, make([]byte, 32)...)
		sess := newMaintDeadlockSession(base, nil)
		cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
		cli.PollInterval = time.Millisecond
		cli.SensorPollInterval = time.Millisecond
		cli.DisableInitialWait = true

		rep, err := cli.RunSpi8Sweep(context.Background(), Spi8SweepOptions{
			Reg:         0x0084,
			Vals:        []uint8{0x02},
			CaptureMode: "sdram-nef",
			SettleDelay: time.Millisecond,
		})
		if err != nil || !rep.RestoredOK || sess.maintOpen || sess.sdramSawMaintOpen {
			t.Fatalf("sdram-nef sweep AutoMaint mismatch: err=%v restored=%v maintOpen=%v sdramSawMaint=%v",
				err, rep.RestoredOK, sess.maintOpen, sess.sdramSawMaintOpen)
		}

		// 4b. l1-bayer
		base2 := newFakeProbeSession()
		sess2 := newMaintDeadlockSession(base2, nil)
		cli2 := NewProbeClientMaint(sess2, &cmds.Builder{}, true)
		cli2.PollInterval = time.Millisecond
		cli2.SensorPollInterval = time.Millisecond
		cli2.DisableInitialWait = true

		rep2, err := cli2.RunSpi8Sweep(context.Background(), Spi8SweepOptions{
			Reg:         0x0084,
			Vals:        []uint8{0x02},
			CaptureMode: "l1-bayer",
			RawSlot:     3,
			SettleDelay: time.Millisecond,
		})
		if err != nil || !rep2.RestoredOK || sess2.maintOpen || !sess2.rawPullSawMaintOpen {
			t.Fatalf("l1-bayer sweep AutoMaint mismatch: err=%v restored=%v maintOpen=%v rawSawMaint=%v",
				err, rep2.RestoredOK, sess2.maintOpen, sess2.rawPullSawMaintOpen)
		}
	})
}
