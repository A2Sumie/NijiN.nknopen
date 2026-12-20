// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// mockZ8Camera simulates Z8 v3.12 LPDDR4X memory (0xF032/0xF033), 0xF068/0xF069
// RAW buffer streaming, 0xF06B crop ROI, and 0x9207/0x941C/0x1009/0x9431/0x90C3
// SDRAM capture with deterministic failure injection for unit tests.
type mockZ8Camera struct {
	ram map[uint64]byte

	// Active 0xF068/0xF069 buffer state
	rawBuf          []byte
	rawBufActive    bool
	rawPullHistory  []struct{ off, req uint32 }
	rawAcqCount     int
	rawChunkCount   int
	failF068AtCall  int
	failF069AtCall  int
	failF033AtWrite int
	writeCount      int

	// 0xF06B ROI state
	lastROIP2 uint32
	lastROIP3 uint32
	roiResp   []byte
	roiR2     uint32

	// SDRAM capture state (0x9207 + 0x941C + 0x1009 / 0x9431 + 0x90C3)
	sdramBusyCount int
	sdramEvents    [][]byte
	sdramPollIdx   int
	sdramObj       []byte
	sdramDeleted   []uint32
	failGetObjCall int
	getObjCalls    int

	// Recorded state snapshots observed at capture time
	observedPPCAtCapture [][4]uint32
	observedSHAtCapture  []DecodedSensorCtx
	observedAppAtCapture []DecodedAppRecord

	// Optional custom generator for 0xF068 payload based on slot & current RAM
	makeSlotFrame func(slot, mode uint32, cam *mockZ8Camera) (RawBufHeader, []byte)
}

func newMockZ8Camera() *mockZ8Camera {
	m := &mockZ8Camera{
		ram: make(map[uint64]byte),
	}
	// Seed all 6 golden .data anchors so VerifyAllAnchors passes.
	for _, a := range GoldenAnchors {
		raw, _ := hex.DecodeString(a.ExpectedVariantsHex[0])
		m.writeMem(a.VA, raw)
	}
	// Seed realistic volatile SZ_Info DRAM mirror pointer at 0x0a0496f6a0.
	var ptr [8]byte
	binary.LittleEndian.PutUint64(ptr[:], 0x0a05123400)
	m.writeMem(SZInfoPtrVA, ptr[:])

	// Seed TgDebug header tag.
	m.writeMem(TgDebugVA, []byte("TgDebug\x00"))

	// Seed non-unity original PPC pre-gain words in CTX and SH to verify save/lock/restore.
	origCTXPPC := [4]uint32{0x1040, 0x1020, 0x1010, 0x1008}
	origSHPPC := [4]uint32{0x1050, 0x1030, 0x1018, 0x1004}
	for i := 0; i < 4; i++ {
		var w [4]byte
		binary.LittleEndian.PutUint32(w[:], origCTXPPC[i])
		m.writeMem(SensorCtxVA+CtxPPCOffset+uint64(i*4), w[:])
		binary.LittleEndian.PutUint32(w[:], origSHPPC[i])
		m.writeMem(SensorShadowVA+CtxPPCOffset+uint64(i*4), w[:])
	}

	// Seed distinct baseline exposure tuples across CTX, SH, APP_LIVE, APP_SAVED.
	seedTuple := func(va uint64, s1, v1, s2, v2 uint32) {
		var blk [16]byte
		binary.LittleEndian.PutUint32(blk[0:4], s1)
		binary.LittleEndian.PutUint32(blk[4:8], v1)
		binary.LittleEndian.PutUint32(blk[8:12], s2)
		binary.LittleEndian.PutUint32(blk[12:16], v2)
		m.writeMem(va, blk[:])
	}
	seedTuple(SensorCtxVA+0x10, 96, 300, 96, 480)
	seedTuple(SensorCtxVA+0x28, 96, 300, 96, 480)
	seedTuple(SensorShadowVA+0x10, 96, 310, 96, 490)
	seedTuple(SensorShadowVA+0x28, 96, 310, 96, 490)
	seedTuple(AppLiveVA+AppReqOffset, 96, 320, 96, 500)
	seedTuple(AppLiveVA+AppReqOffset+AppReqSecSvOffset, 96, 320, 96, 500)
	seedTuple(AppSavedVA+AppReqOffset, 96, 330, 96, 510)
	seedTuple(AppSavedVA+AppReqOffset+AppReqSecSvOffset, 96, 330, 96, 510)
	return m
}

func (m *mockZ8Camera) writeMem(va uint64, data []byte) {
	for i, bb := range data {
		m.ram[va+uint64(i)] = bb
	}
}

func (m *mockZ8Camera) readMem(va uint64, n uint32) []byte {
	out := make([]byte, n)
	for i := uint32(0); i < n; i++ {
		out[i] = m.ram[va+uint64(i)]
	}
	return out
}

// currentSecHCG derives simulated Reg 0x0084 bit1 from SH & APP_LIVE secondary Sv.
func (m *mockZ8Camera) currentSecHCG() bool {
	shSec := m.readMem(SensorShadowVA+0x28, 8)
	appSec := m.readMem(AppLiveVA+AppReqOffset+AppReqSecSvOffset, 8)
	shScale := binary.LittleEndian.Uint32(shSec[0:4])
	shVal := binary.LittleEndian.Uint32(shSec[4:8])
	appScale := binary.LittleEndian.Uint32(appSec[0:4])
	appVal := binary.LittleEndian.Uint32(appSec[4:8])
	// Both writers must agree (simulates the two-writer capture shadow trap!).
	if shScale != appScale || shVal != appVal {
		return false
	}
	// Schedule "96": (96, 736) => HCG; schedule "equiv-frac": (64, 469) => HCG.
	return (shScale == 96 && shVal == 736) || (shScale == 64 && shVal == 469)
}

func (m *mockZ8Camera) updateSimulatedReg0084() {
	if m.currentSecHCG() {
		m.ram[Reg0084StagingVA] = 0x02
	} else {
		m.ram[Reg0084StagingVA] = 0x00
	}
}

func (m *mockZ8Camera) Close() error { return nil }

func (m *mockZ8Camera) Exec(c cmds.Command) (transport.Result, error) {
	ok94 := func(data []byte, r2 uint32) (transport.Result, error) {
		return transport.Result{
			OK:     true,
			Code:   ptp.RCOK,
			Params: []uint32{uint32(ptp.RCOK), r2, 0, 0, 0},
			Data:   data,
		}, nil
	}
	fail94 := func(r1 uint16) (transport.Result, error) {
		return transport.Result{
			OK:     false,
			Code:   r1,
			Params: []uint32{uint32(r1), 0, 0, 0, 0},
		}, nil
	}

	switch c.Wire.Code {
	case 0x94fd:
		return ok94(nil, 0)
	case 0x94ff:
		sub := c.Wire.Params[0]
		switch sub {
		case 0xf032:
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			ln := c.Wire.Params[3]
			return ok94(m.readMem(va, ln), ln)
		case 0xf068:
			m.rawAcqCount++
			if m.failF068AtCall > 0 && m.rawAcqCount == m.failF068AtCall {
				return fail94(ptp.RCNikonHardwareError)
			}
			slot, mode := c.Wire.Params[1], c.Wire.Params[2]
			if slot >= 16 || ((uint32(1)<<slot)&RawBufValidSlotMask) == 0 || mode >= 2 {
				return fail94(ptp.RCInvalidDevicePropValue)
			}
			// Record live PPC & shadow state at capture time.
			ctxDec := DecodeSensorCtxBytes(SensorCtxVA, m.readMem(SensorCtxVA, uint32(SensorCtxSize)))
			shDec := DecodeSensorCtxBytes(SensorShadowVA, m.readMem(SensorShadowVA, uint32(SensorCtxSize)))
			appDec := DecodeAppRecordBytes(AppLiveVA, m.readMem(AppLiveVA, uint32(AppRecordSize)))
			m.observedPPCAtCapture = append(m.observedPPCAtCapture, ctxDec.PPC)
			m.observedSHAtCapture = append(m.observedSHAtCapture, shDec)
			m.observedAppAtCapture = append(m.observedAppAtCapture, appDec)

			hdr, payload := m.makeSlotFrame(slot, mode, m)
			m.rawBuf = payload
			m.rawBufActive = true
			var hdrBytes [24]byte
			binary.LittleEndian.PutUint32(hdrBytes[0:4], hdr.Format)
			binary.LittleEndian.PutUint32(hdrBytes[4:8], hdr.Pitch)
			binary.LittleEndian.PutUint32(hdrBytes[8:12], hdr.Width)
			binary.LittleEndian.PutUint32(hdrBytes[12:16], hdr.Height)
			binary.LittleEndian.PutUint32(hdrBytes[16:20], hdr.HeaderLen)
			binary.LittleEndian.PutUint32(hdrBytes[20:24], hdr.PayloadLen)
			return ok94(hdrBytes[:], 0)
		case 0xf069:
			m.rawChunkCount++
			if m.failF069AtCall > 0 && m.rawChunkCount == m.failF069AtCall {
				return transport.Result{}, errors.New("simulated USB bulk read timeout")
			}
			if !m.rawBufActive {
				return fail94(ptp.RCNikonInvalidStatus)
			}
			off, req := c.Wire.Params[1], c.Wire.Params[2]
			if req == 0 || off >= uint32(len(m.rawBuf)) {
				return fail94(ptp.RCInvalidDevicePropValue)
			}
			m.rawPullHistory = append(m.rawPullHistory, struct{ off, req uint32 }{off, req})
			end := off + req
			if end > uint32(len(m.rawBuf)) {
				end = uint32(len(m.rawBuf))
			}
			chunk := append([]byte(nil), m.rawBuf[off:end]...)
			if end >= uint32(len(m.rawBuf)) {
				// Auto-release just like Z8 v3.12 0x4080ab4c.
				m.rawBufActive = false
				m.rawBuf = nil
			}
			return ok94(chunk, uint32(len(chunk)))
		case 0xf06b:
			m.lastROIP2 = c.Wire.Params[1]
			m.lastROIP3 = c.Wire.Params[2]
			return ok94(append([]byte(nil), m.roiResp...), m.roiR2)
		}
	case 0x94fe:
		sub := c.Wire.Params[0]
		if sub == 0xf033 {
			m.writeCount++
			if m.failF033AtWrite > 0 && m.writeCount == m.failF033AtWrite {
				return fail94(ptp.RCNikonHardwareError)
			}
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			m.writeMem(va, c.Data)
			m.updateSimulatedReg0084()
			return ok94(nil, uint32(len(c.Data)))
		}
	case 0x9207:
		if m.sdramBusyCount > 0 {
			m.sdramBusyCount--
			return transport.Result{OK: false, Code: ptp.RCDeviceBusy}, nil
		}
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case 0x941c:
		var evData []byte
		if m.sdramPollIdx < len(m.sdramEvents) {
			evData = m.sdramEvents[m.sdramPollIdx]
			m.sdramPollIdx++
		} else {
			evData = make([]byte, 4) // 0 events
		}
		return transport.Result{OK: true, Code: ptp.RCOK, Data: evData}, nil
	case ptp.OCGetObject:
		m.getObjCalls++
		if m.failGetObjCall > 0 && m.getObjCalls == m.failGetObjCall {
			return transport.Result{OK: false, Code: ptp.RCIncompleteTransfer}, nil
		}
		return transport.Result{OK: true, Code: ptp.RCOK, Data: append([]byte(nil), m.sdramObj...)}, nil
	case 0x9431:
		off := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
		req := uint64(c.Wire.Params[3])
		if off >= uint64(len(m.sdramObj)) {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: nil}, nil
		}
		end := off + req
		if end > uint64(len(m.sdramObj)) {
			end = uint64(len(m.sdramObj))
		}
		return transport.Result{OK: true, Code: ptp.RCOK, Data: append([]byte(nil), m.sdramObj[off:end]...)}, nil
	case 0x90c3:
		m.sdramDeleted = append(m.sdramDeleted, c.Wire.Params[0])
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	}
	return transport.Result{OK: false, Code: ptp.RCOperationNotSupported}, nil
}

func makeUniformBayerU16(w, h uint32, chVals [4]uint16) []byte {
	out := make([]byte, w*h*2)
	for y := uint32(0); y < h; y++ {
		for x := uint32(0); x < w; x++ {
			ph := ((y & 1) << 1) | (x & 1)
			off := (y*w + x) * 2
			binary.LittleEndian.PutUint16(out[off:off+2], chVals[ph])
		}
	}
	return out
}

func encodeEventEx(code uint16, params ...uint32) []byte {
	buf := make([]byte, 4+4+4*len(params))
	binary.LittleEndian.PutUint32(buf[0:4], 1)
	binary.LittleEndian.PutUint16(buf[4:6], code)
	binary.LittleEndian.PutUint16(buf[6:8], uint16(len(params)))
	for i, p := range params {
		binary.LittleEndian.PutUint32(buf[8+i*4:12+i*4], p)
	}
	return buf
}

func TestRawBufSlotValidationAndCommandEnvelopes(t *testing.T) {
	valid := map[uint32]bool{2: true, 3: true, 7: true, 13: true, 14: true, 15: true}
	for slot := uint32(0); slot < 20; slot++ {
		err := ValidateRawBufSlot(slot)
		if valid[slot] && err != nil {
			t.Fatalf("slot %d should be valid (mask 0xE08C), got err=%v", slot, err)
		}
		if !valid[slot] && err == nil {
			t.Fatalf("slot %d should be rejected (mask 0xE08C)", slot)
		}
	}

	// Verify WPD DataToRead envelopes carry safe read-size hints (never mistaking mode or ROI dims as byte count).
	b := &cmds.Builder{}
	c68 := rawBufAcquireCmd(b, 3, 1)
	if len(c68.Msg.Calls) == 0 || c68.Msg.Calls[0].Cmd != propkey.CmdDataToRead {
		t.Fatalf("0xF068 must use WPD CmdDataToRead, got %+v", c68.Msg.Calls)
	}
	c6b := rawROICmd(b, 10, 20, 64, 32)
	if len(c6b.Msg.Calls) == 0 || c6b.Msg.Calls[0].Cmd != propkey.CmdDataToRead {
		t.Fatalf("0xF06B must use WPD CmdDataToRead, got %+v", c6b.Msg.Calls)
	}
	for _, p := range c6b.Msg.Calls[1].Props {
		if p.PID == propkey.PIDNumBytesToRead && p.U32 != 0 {
			t.Fatalf("0xF06B WPD NumBytesToRead hint should be 0 (device-discovered), got %d", p.U32)
		}
	}
	c1009 := ptpReadCmd(b, ptp.OCGetObject, 0x3b000001)
	if len(c1009.Msg.Calls) == 0 || c1009.Msg.Calls[0].Cmd != propkey.CmdDataToRead {
		t.Fatalf("0x1009 must use WPD CmdDataToRead, got %+v", c1009.Msg.Calls)
	}
}

func TestPullRawBufferChunkingAndAutoRelease(t *testing.T) {
	cam := newMockZ8Camera()
	// 16x8 16-bit unpacked frame = 256 bytes; pull with 96-byte chunks -> 3 chunks (96, 96, 64).
	wantPixels := makeUniformBayerU16(16, 8, [4]uint16{352, 360, 364, 4095})
	cam.makeSlotFrame = func(slot, mode uint32, _ *mockZ8Camera) (RawBufHeader, []byte) {
		return RawBufHeader{
			Format:     4,
			Pitch:      32,
			Width:      16,
			Height:     8,
			HeaderLen:  24,
			PayloadLen: uint32(len(wantPixels)),
		}, wantPixels
	}

	b := &cmds.Builder{}
	var prog bytes.Buffer
	res, err := PullRawBuffer(cam, b, RawPullOptions{
		Slot:      3,
		Mode:      0,
		ChunkSize: 96,
		Progress:  &prog,
	})
	if err != nil {
		t.Fatalf("PullRawBuffer failed: %v", err)
	}
	if !bytes.Equal(res.Data, wantPixels) {
		t.Fatalf("reassembled payload mismatch: got %dB want %dB", len(res.Data), len(wantPixels))
	}
	if res.Chunks != 3 || len(cam.rawPullHistory) != 3 {
		t.Fatalf("chunks=%d history=%+v, want 3", res.Chunks, cam.rawPullHistory)
	}
	if cam.rawPullHistory[0].off != 0 || cam.rawPullHistory[0].req != 96 ||
		cam.rawPullHistory[1].off != 96 || cam.rawPullHistory[1].req != 96 ||
		cam.rawPullHistory[2].off != 192 || cam.rawPullHistory[2].req != 64 {
		t.Fatalf("unexpected chunk offsets/lens: %+v", cam.rawPullHistory)
	}
	if cam.rawBufActive {
		t.Fatal("expected camera buffer to auto-release after final 0xF069 chunk")
	}
	if res.Stats == nil || res.Stats.BitDepthHint != 12 || res.Stats.BlackRefADU != 252 {
		t.Fatalf("unexpected frame stats: %+v", res.Stats)
	}
	if res.Stats.ClipCount != 32 || math.Abs(res.Stats.ClipPct-25.0) > 1e-6 {
		t.Fatalf("clip stats mismatch: count=%d pct=%.3f want 32 (25%%)", res.Stats.ClipCount, res.Stats.ClipPct)
	}
	if !strings.Contains(prog.String(), "0xF068 acquired slot=3") {
		t.Fatalf("progress output missing header line: %q", prog.String())
	}

	// Verify invalid slot rejected before any PTP call.
	prevCalls := cam.rawAcqCount
	if _, err := PullRawBuffer(cam, b, RawPullOptions{Slot: 1, Mode: 0}); err == nil {
		t.Fatal("expected invalid slot 1 to fail")
	}
	if cam.rawAcqCount != prevCalls {
		t.Fatal("invalid slot must not issue 0xF068 on wire")
	}

	// Verify Slot 2 Format 5 (14-bit packed) pulls cleanly with nil 16-bit stats.
	packed := bytes.Repeat([]byte{0x5A}, 48*4)
	cam.makeSlotFrame = func(slot, mode uint32, _ *mockZ8Camera) (RawBufHeader, []byte) {
		return RawBufHeader{
			Format:     5,
			Pitch:      48,
			Width:      24,
			Height:     4,
			HeaderLen:  24,
			PayloadLen: uint32(len(packed)),
		}, packed
	}
	res2, err := PullRawBuffer(cam, b, RawPullOptions{Slot: 2, Mode: 0, ChunkSize: 64})
	if err != nil || !bytes.Equal(res2.Data, packed) || res2.Stats != nil {
		t.Fatalf("slot 2 packed pull unexpected: res=%+v err=%v", res2, err)
	}
}

func TestPullRawROIAndSpecParsing(t *testing.T) {
	x, y, w, h, err := ParseROISpec("120, 240, 8, 4")
	if err != nil || x != 120 || y != 240 || w != 8 || h != 4 {
		t.Fatalf("ParseROISpec valid failed: (%d,%d,%d,%d) err=%v", x, y, w, h, err)
	}
	for _, bad := range []string{"1,2,3", "1,2,0,4", "65500,0,100,4", "a,b,c,d"} {
		if _, _, _, _, err := ParseROISpec(bad); err == nil {
			t.Fatalf("ParseROISpec(%q) should fail", bad)
		}
	}

	cam := newMockZ8Camera()
	pix := makeUniformBayerU16(8, 4, [4]uint16{1100, 1200, 4200, 5500})
	hdr := make([]byte, 16)
	hdr[0] = 0 // format 0
	hdr[1] = 1 // 1 channel
	cam.roiResp = append(hdr, pix...)
	cam.roiR2 = uint32(len(cam.roiResp))

	b := &cmds.Builder{}
	res, err := PullRawROI(cam, b, x, y, w, h)
	if err != nil {
		t.Fatalf("PullRawROI failed: %v", err)
	}
	wantP2 := (uint32(240) << 16) | 120
	wantP3 := (uint32(4) << 16) | 8
	if cam.lastROIP2 != wantP2 || cam.lastROIP3 != wantP3 {
		t.Fatalf("0xF06B packed params = (0x%08x, 0x%08x), want (0x%08x, 0x%08x)",
			cam.lastROIP2, cam.lastROIP3, wantP2, wantP3)
	}
	if res.Header.HeaderLen != 16 || res.Header.PixelFormat != 0 || res.Header.Channels != 1 || res.Header.PayloadLen != 64 {
		t.Fatalf("unexpected ROI header: %+v", res.Header)
	}
	if !bytes.Equal(res.Pixels, pix) {
		t.Fatal("ROI pixels mismatch")
	}
	if res.Stats == nil || res.Stats.BitDepthHint != 14 || res.Stats.BlackRefADU != 1008 || math.Abs(res.Stats.Mean-3000.0) > 1e-6 {
		t.Fatalf("unexpected ROI stats: %+v", res.Stats)
	}
}

func TestCaptureSDRAMNEFBothGetObjectAndPartial64(t *testing.T) {
	b := &cmds.Builder{}
	fakeNEF := append([]byte{'I', 'I', 0x2a, 0x00}, bytes.Repeat([]byte{0xAB, 0xCD}, 500)...)

	// Path 1: 0x9207 (with one 0x2019 busy retry) -> 0x941C poll (1 unrelated + 1 0xC101) -> 0x1009 GetObject.
	cam := newMockZ8Camera()
	cam.sdramBusyCount = 1
	cam.sdramObj = fakeNEF
	cam.sdramEvents = [][]byte{
		encodeEventEx(0x4006, 0x500f),     // DevicePropChanged (ignore)
		encodeEventEx(0xC101, 0x3b000001), // ObjectAddedInSdram
	}
	res, err := CaptureSDRAMNEF(cam, b, SDRAMCaptureOptions{
		Timeout:      2 * time.Second,
		PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("CaptureSDRAMNEF (0x1009) failed: %v", err)
	}
	if res.ObjectHandle != 0x3b000001 || res.FetchMethod != "0x1009_GetObject" ||
		!res.ValidTIFFHeader || res.FormatHint != "NEF/TIFF" || !bytes.Equal(res.Data, fakeNEF) {
		t.Fatalf("unexpected SDRAM result: %+v", res)
	}

	// Path 2: Chunked 0x9431 GetPartialObject64 + 0x90C3 DeleteImagesInSdram FIFO pop.
	cam2 := newMockZ8Camera()
	cam2.sdramObj = fakeNEF
	cam2.sdramEvents = [][]byte{encodeEventEx(0xC101, 0x3b000002)}
	res2, err := CaptureSDRAMNEF(cam2, b, SDRAMCaptureOptions{
		UsePartial64:     true,
		PartialChunkSize: 300,
		Timeout:          2 * time.Second,
		PollInterval:     time.Millisecond,
	})
	if err != nil {
		t.Fatalf("CaptureSDRAMNEF (0x9431) failed: %v", err)
	}
	if !bytes.Equal(res2.Data, fakeNEF) || res2.FetchMethod != "0x9431_GetPartialObject64" {
		t.Fatalf("0x9431 payload/method mismatch: len=%d method=%s", len(res2.Data), res2.FetchMethod)
	}
	if len(cam2.sdramDeleted) != 1 || cam2.sdramDeleted[0] != 0x3b000002 {
		t.Fatalf("expected 0x90C3(0x3b000002) FIFO pop, got %x", cam2.sdramDeleted)
	}

	// Path 3: Camera emits 0xC108 RecordInterruptedError -> fails fast.
	cam3 := newMockZ8Camera()
	cam3.sdramEvents = [][]byte{encodeEventEx(0xC108, 1)}
	if _, err := CaptureSDRAMNEF(cam3, b, SDRAMCaptureOptions{
		Timeout:      time.Second,
		PollInterval: time.Millisecond,
	}); err == nil || !strings.Contains(err.Error(), "0xC108") {
		t.Fatalf("expected 0xC108 error, got %v", err)
	}
}

func TestReadDGOStatusSZInfoAndPPC(t *testing.T) {
	if err := CheckLiveSafeAccess(SZInfoPtrVA, 8, false, false); err != nil {
		t.Fatalf("SZ_Info pointer VA 0x%010x must pass safety check: %v", SZInfoPtrVA, err)
	}
	cam := newMockZ8Camera()
	b := &cmds.Builder{}

	// Case 1: non-unity PPC triggers 1008 one's-complement bias warning.
	st, err := ReadDGOStatus(cam, b)
	if err != nil {
		t.Fatalf("ReadDGOStatus failed: %v", err)
	}
	if st.SZInfoMirrorBase != 0x0a05123400 || st.SZInfoMirrorBaseHex != "0x0000000a05123400" || !st.SZInfoMirrorMapped {
		t.Fatalf("SZ_Info mirror mismatch: %+v", st)
	}
	if st.CTXPPC != [4]uint32{0x1040, 0x1020, 0x1010, 0x1008} || st.CTXPPCUnityLocked {
		t.Fatalf("CTX PPC mismatch: %+v", st.CTXPPC)
	}
	if !strings.Contains(st.PPCBiasStatus, "NON-UNITY") {
		t.Fatalf("expected non-unity bias warning, got %q", st.PPCBiasStatus)
	}

	// Case 2: unity-locked 0x1000 PPC clears bias warning.
	var unity [16]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(unity[i*4:(i+1)*4], PPCUnityQ12)
	}
	cam.writeMem(SensorCtxVA+CtxPPCOffset, unity[:])
	cam.writeMem(SensorShadowVA+CtxPPCOffset, unity[:])
	st2, err := ReadDGOStatus(cam, b)
	if err != nil {
		t.Fatalf("ReadDGOStatus unity failed: %v", err)
	}
	if !st2.CTXPPCUnityLocked || !st2.SHPPCUnityLocked || !strings.Contains(st2.PPCBiasStatus, "unity-locked") {
		t.Fatalf("expected unity-locked status, got %+v", st2)
	}
}

func TestRunDGOPairEndToEndAndDeferRestore(t *testing.T) {
	for _, sched := range []string{"96", "equiv-frac"} {
		t.Run("schedule_"+sched, func(t *testing.T) {
			cam := newMockZ8Camera()
			// Snapshot original bytes of all 10 patched regions before RunDGOPair.
			type origSlice struct {
				va   uint64
				data []byte
			}
			watched := []uint64{
				SensorCtxVA + 0x10, SensorCtxVA + 0x28, SensorCtxVA + CtxPPCOffset,
				SensorShadowVA + 0x10, SensorShadowVA + 0x28, SensorShadowVA + CtxPPCOffset,
				AppLiveVA + AppReqOffset, AppLiveVA + AppReqOffset + AppReqSecSvOffset,
				AppSavedVA + AppReqOffset, AppSavedVA + AppReqOffset + AppReqSecSvOffset,
			}
			orig := make([]origSlice, len(watched))
			for i, va := range watched {
				orig[i] = origSlice{va: va, data: cam.readMem(va, 16)}
			}

			// Simulate physical IMX609 behavior:
			//   Slot 3 (L0, 12-bit, OB=252): LCG net=+100 (352), HCG net=+620 (872) => 6.20x jump!
			//   Slot 7 (L1, 14-bit, OB=1008): primary LCG stays net=+400 (1408) in BOTH states => 1.00x stable!
			cam.makeSlotFrame = func(slot, mode uint32, c *mockZ8Camera) (RawBufHeader, []byte) {
				if slot == 3 {
					val := uint16(252 + 100)
					if c.currentSecHCG() {
						val = uint16(252 + 620)
					}
					pix := makeUniformBayerU16(16, 8, [4]uint16{val, val, val, val})
					return RawBufHeader{Format: 4, Pitch: 32, Width: 16, Height: 8, HeaderLen: 24, PayloadLen: uint32(len(pix))}, pix
				}
				pix := makeUniformBayerU16(16, 8, [4]uint16{1408, 1408, 1408, 1408})
				return RawBufHeader{Format: 0, Pitch: 32, Width: 16, Height: 8, HeaderLen: 24, PayloadLen: uint32(len(pix))}, pix
			}
			cam.sdramObj = append([]byte{'I', 'I', 0x2a, 0x00}, bytes.Repeat([]byte{0x42}, 128)...)
			cam.sdramEvents = [][]byte{
				encodeEventEx(0xC101, 0x3b000011),
				encodeEventEx(0xC101, 0x3b000012),
			}

			outDir := t.TempDir()
			b := &cmds.Builder{}
			rep, err := RunDGOPair(cam, b, DGOPairOptions{
				Schedule:        sched,
				L0Slot:          3,
				L1Slot:          7,
				ChunkSize:       64,
				LockPPCGain:     true,
				CaptureSDRAMNEF: true,
				SDRAMOpts:       SDRAMCaptureOptions{Timeout: time.Second, PollInterval: time.Millisecond},
				SettleDelay:     0,
				OutDir:          outDir,
			})
			if err != nil {
				t.Fatalf("RunDGOPair(%s) failed: %v", sched, err)
			}
			if !rep.RestoredOK || rep.RestoredRegions != 10 {
				t.Fatalf("expected RestoredOK=true (10 regions), got ok=%v regions=%d err=%q",
					rep.RestoredOK, rep.RestoredRegions, rep.RestoreError)
			}
			if rep.Comparison == nil || rep.Comparison.Verdict != "PASS_ISOLATED_L0_HCG_JUMP" {
				t.Fatalf("unexpected comparison: %+v", rep.Comparison)
			}
			if math.Abs(rep.Comparison.L0NetSignalRatio-6.20) > 0.01 {
				t.Fatalf("L0NetSignalRatio = %.4f, want 6.20", rep.Comparison.L0NetSignalRatio)
			}
			if !rep.Comparison.L1Checked || !rep.Comparison.L1Stable || math.Abs(rep.Comparison.L1NetSignalRatio-1.0) > 0.01 {
				t.Fatalf("L1 stability mismatch: %+v", rep.Comparison)
			}
			// Verify PPC was locked to 0x1000 during every capture!
			for i, ppc := range cam.observedPPCAtCapture {
				if !IsPPCUnity(ppc) {
					t.Fatalf("capture %d saw non-unity PPC %v", i, ppc)
				}
			}
			// Verify BOTH SH and APP_LIVE were updated together (two-writer shadow trap).
			if len(cam.observedSHAtCapture) != 4 || len(cam.observedAppAtCapture) != 4 {
				t.Fatalf("expected 4 captures (LCG L0+L1, HCG L0+L1), got %d", len(cam.observedSHAtCapture))
			}
			if cam.observedSHAtCapture[0].SecSv != cam.observedAppAtCapture[0].SecSv ||
				cam.observedSHAtCapture[2].SecSv != cam.observedAppAtCapture[2].SecSv {
				t.Fatalf("SH and APP_LIVE diverged during capture!")
			}
			// Verify EVERY byte of all 10 regions was restored bit-for-bit!
			for _, o := range orig {
				got := cam.readMem(o.va, 16)
				if !bytes.Equal(got, o.data) {
					t.Fatalf("region 0x%010x NOT restored: got=%x want=%x", o.va, got, o.data)
				}
			}
			// Verify output files & persisted JSON summary!
			for _, fname := range []string{
				"lcg_l0_slot3.raw", "hcg_l0_slot3.raw",
				"lcg_l1_slot7.raw", "hcg_l1_slot7.raw",
				"lcg_l1.nef", "hcg_l1.nef",
				"dgo_pair_summary.json",
			} {
				if _, err := os.Stat(filepath.Join(outDir, fname)); err != nil {
					t.Fatalf("missing output artifact %s: %v", fname, err)
				}
			}
			rawSum, err := os.ReadFile(filepath.Join(outDir, "dgo_pair_summary.json"))
			if err != nil {
				t.Fatalf("read summary JSON: %v", err)
			}
			var decoded DGOPairReport
			if err := json.Unmarshal(rawSum, &decoded); err != nil || !decoded.RestoredOK {
				t.Fatalf("persisted summary JSON invalid or RestoredOK=false: err=%v restored=%v", err, decoded.RestoredOK)
			}
		})
	}
}

func TestRunDGOPairRestoresOnEveryFailureMode(t *testing.T) {
	cases := []struct {
		name      string
		setupFail func(cam *mockZ8Camera)
		wantErr   string
	}{
		{
			name: "fail_on_lcg_f068",
			setupFail: func(cam *mockZ8Camera) {
				cam.failF068AtCall = 1
			},
			wantErr: "lcg L0 raw pull",
		},
		{
			name: "fail_mid_stream_hcg_f069_chunk2",
			setupFail: func(cam *mockZ8Camera) {
				// LCG uses 4 chunks (256B / 64B), HCG fails on chunk 6 (2nd chunk of HCG).
				cam.failF069AtCall = 6
			},
			wantErr: "hcg L0 raw pull",
		},
		{
			name: "fail_on_hcg_sdram_getobject",
			setupFail: func(cam *mockZ8Camera) {
				cam.failGetObjCall = 2
			},
			wantErr: "hcg L1 SDRAM NEF",
		},
		{
			name: "fail_halfway_through_arm_writes",
			setupFail: func(cam *mockZ8Camera) {
				cam.failF033AtWrite = 5
			},
			wantErr: "lcg write",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cam := newMockZ8Camera()
			watched := []uint64{
				SensorCtxVA + 0x10, SensorCtxVA + 0x28, SensorCtxVA + CtxPPCOffset,
				SensorShadowVA + 0x10, SensorShadowVA + 0x28, SensorShadowVA + CtxPPCOffset,
				AppLiveVA + AppReqOffset, AppLiveVA + AppReqOffset + AppReqSecSvOffset,
				AppSavedVA + AppReqOffset, AppSavedVA + AppReqOffset + AppReqSecSvOffset,
			}
			orig := make([][]byte, len(watched))
			for i, va := range watched {
				orig[i] = cam.readMem(va, 16)
			}

			cam.makeSlotFrame = func(slot, mode uint32, c *mockZ8Camera) (RawBufHeader, []byte) {
				pix := makeUniformBayerU16(16, 8, [4]uint16{352, 352, 352, 352})
				return RawBufHeader{Format: 4, Pitch: 32, Width: 16, Height: 8, HeaderLen: 24, PayloadLen: uint32(len(pix))}, pix
			}
			cam.sdramObj = append([]byte{'I', 'I', 0x2a, 0x00}, bytes.Repeat([]byte{0x11}, 64)...)
			cam.sdramEvents = [][]byte{
				encodeEventEx(0xC101, 0x3b000021),
				encodeEventEx(0xC101, 0x3b000022),
			}
			tc.setupFail(cam)

			outDir := t.TempDir()
			b := &cmds.Builder{}
			rep, err := RunDGOPair(cam, b, DGOPairOptions{
				Schedule:        "96",
				L0Slot:          3,
				ChunkSize:       64,
				LockPPCGain:     true,
				CaptureSDRAMNEF: tc.name == "fail_on_hcg_sdram_getobject",
				SDRAMOpts:       SDRAMCaptureOptions{Timeout: time.Second, PollInterval: time.Millisecond},
				SettleDelay:     0,
				OutDir:          outDir,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if rep == nil || !rep.RestoredOK || rep.RestoredRegions != 10 {
				t.Fatalf("defer restore MUST succeed on failure: rep=%+v", rep)
			}
			// Verify EVERY SINGLE byte of all 10 DRAM regions matches pre-test original!
			for i, va := range watched {
				got := cam.readMem(va, 16)
				if !bytes.Equal(got, orig[i]) {
					t.Fatalf("DRAM region 0x%010x leaked after %s failure: got=%x want=%x",
						va, tc.name, got, orig[i])
				}
			}
			// Verify persisted summary JSON records restored_ok=true AND capture_error.
			rawSum, rerr := os.ReadFile(filepath.Join(outDir, "dgo_pair_summary.json"))
			if rerr != nil {
				t.Fatalf("dgo_pair_summary.json missing after failure: %v", rerr)
			}
			var decoded DGOPairReport
			if err := json.Unmarshal(rawSum, &decoded); err != nil || !decoded.RestoredOK || decoded.CaptureError == "" {
				t.Fatalf("summary JSON post-failure mismatch: err=%v restored=%v capErr=%q",
					err, decoded.RestoredOK, decoded.CaptureError)
			}
		})
	}
}

func TestSubcodesF04EFactualCorrection(t *testing.T) {
	var saw4E, saw4F bool
	for _, e := range CatalogSubcodes() {
		switch e.Subcode {
		case 0xF04E:
			saw4E = true
			if !strings.Contains(e.Summary, "CaptureService") || !strings.Contains(e.Summary, "NOT raw 16-bit IMX609 SPI") {
				t.Fatalf("0xF04E summary not corrected: %q", e.Summary)
			}
		case 0xF04F:
			saw4F = true
			if !strings.Contains(e.Summary, "NOT raw 16-bit IMX609 SPI") {
				t.Fatalf("0xF04F summary not corrected: %q", e.Summary)
			}
		}
	}
	if !saw4E || !saw4F {
		t.Fatalf("missing 0xF04E (%v) or 0xF04F (%v) in CatalogSubcodes", saw4E, saw4F)
	}
}
