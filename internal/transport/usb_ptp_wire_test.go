package transport

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

type mockUSBBulkPipe struct {
	maxOut      int
	maxIn       int
	writes      [][]byte
	reads       [][]byte
	readPos     int
	clearStalls int
	resets      int
	closed      bool
	// optional dynamic responder invoked when a complete command+data write finishes
	onWrite func(frame []byte, p *mockUSBBulkPipe)
	onReset func(p *mockUSBBulkPipe)
	readErr error
}

func (m *mockUSBBulkPipe) WriteBulk(data []byte, _ uint32) error {
	cp := append([]byte(nil), data...)
	m.writes = append(m.writes, cp)
	if m.onWrite != nil {
		m.onWrite(cp, m)
	}
	return nil
}

func (m *mockUSBBulkPipe) ReadBulk(buf []byte, _ uint32) (int, error) {
	if m.readPos >= len(m.reads) {
		if m.readErr != nil {
			return 0, m.readErr
		}
		return 0, io.EOF
	}
	pkt := m.reads[m.readPos]
	m.readPos++
	n := copy(buf, pkt)
	return n, nil
}

func (m *mockUSBBulkPipe) MaxPacketOut() int { return m.maxOut }
func (m *mockUSBBulkPipe) MaxPacketIn() int  { return m.maxIn }
func (m *mockUSBBulkPipe) ClearStall() error { m.clearStalls++; return nil }
func (m *mockUSBBulkPipe) ResetDevice() error {
	m.resets++
	if m.onReset != nil {
		m.onReset(m)
	}
	return nil
}
func (m *mockUSBBulkPipe) Close() error { m.closed = true; return nil }

func TestUSBBulkZeroCatalogScanAndMultiPacketRead(t *testing.T) {
	bigPayload := make([]byte, 4096)
	for i := range bigPayload {
		bigPayload[i] = byte(i*17 + 3)
	}

	var seenOpcodes []uint16
	pipe := &mockUSBBulkPipe{
		maxOut: 512,
		maxIn:  512,
		onWrite: func(frame []byte, p *mockUSBBulkPipe) {
			if len(frame) < ptp.HeaderSize {
				return
			}
			c, err := ptp.Decode(frame)
			if err != nil || c.Type != ptp.TypeCommand {
				return
			}
			seenOpcodes = append(seenOpcodes, c.Code)
			switch c.Code {
			case ptp.OCOpenSession:
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			case ptp.OCCloseSession:
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			case 0x94fd:
				if len(c.Params) > 0 && c.Params[0] == 0xf001 {
					p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
				} else {
					p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
				}
			case 0x94ff:
				// Fragment Data-In container across 512B USB bulk packets + leading ZLP.
				dataRaw := ptp.NewData(c.Code, c.TransID, bigPayload).Encode()
				p.reads = append(p.reads, nil) // ZLP noise must be ignored cleanly
				for off := 0; off < len(dataRaw); off += 512 {
					end := off + 512
					if end > len(dataRaw) {
						end = len(dataRaw)
					}
					p.reads = append(p.reads, dataRaw[off:end])
				}
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			}
		},
	}

	sess, err := openUSBBulkSession(pipe, DeviceSummary{Model: "Z 8"}, true)
	if err != nil {
		t.Fatalf("openUSBBulkSession: %v", err)
	}

	b := &cmds.Builder{}
	res, err := ExecCommand(sess, b, b.MemRead(0xf025, 0, uint32(len(bigPayload)), 0), true)
	if err != nil || !res.OK {
		t.Fatalf("MemRead failed: err=%v res=%+v", err, res)
	}
	if !bytes.Equal(res.Data, bigPayload) {
		t.Fatalf("payload mismatch: got %dB", len(res.Data))
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !pipe.closed {
		t.Fatal("pipe not closed")
	}

	// Verify ZERO catalog-scan opcodes (GetStorageIDs 0x1004, GetNumObjects 0x1006,
	// GetObjectHandles 0x1007, GetObjectInfo 0x1008) were emitted.
	for _, op := range seenOpcodes {
		if op == 0x1004 || op == 0x1006 || op == 0x1007 || op == 0x1008 {
			t.Fatalf("forbidden catalog-scan opcode 0x%04x emitted", op)
		}
	}
	wantSeq := []uint16{ptp.OCOpenSession, 0x94fd, 0x94ff, 0x94fd, ptp.OCCloseSession}
	if len(seenOpcodes) != len(wantSeq) {
		t.Fatalf("opcodes=%x want=%x", seenOpcodes, wantSeq)
	}
	for i := range wantSeq {
		if seenOpcodes[i] != wantSeq[i] {
			t.Fatalf("opcode[%d]=0x%04x want=0x%04x", i, seenOpcodes[i], wantSeq[i])
		}
	}
}

func TestUSBBulkDataOutZLPAndDualLayerR1(t *testing.T) {
	// 500B payload + 12B PTP data header = 512B (exact multiple of maxOut=512 -> must send ZLP)
	exactPayload := bytes.Repeat([]byte{0x5a}, 500)
	var gotData []byte
	var zlpCount int

	pipe := &mockUSBBulkPipe{
		maxOut: 512,
		maxIn:  512,
		onWrite: func(frame []byte, p *mockUSBBulkPipe) {
			if len(frame) == 0 {
				zlpCount++
				return
			}
			c, err := ptp.Decode(frame)
			if err != nil {
				return
			}
			switch c.Type {
			case ptp.TypeCommand:
				if c.Code == ptp.OCOpenSession {
					// Already open (0x201e) must succeed and not send CloseSession on Close.
					p.reads = append(p.reads, ptp.NewResponse(ptp.RCSessionAlreadyOpen, c.TransID).Encode())
				} else if c.Code == 0x94fd {
					// Return dual-layer [outer=0x2001, r1=0x201d] failure.
					p.reads = append(p.reads, ptp.NewResponse(ptp.RCOK, c.TransID, uint32(ptp.RCInvalidDevicePropValue), 0, 0, 0, 0).Encode())
				}
			case ptp.TypeData:
				gotData = append([]byte(nil), c.Payload...)
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			}
		},
	}

	sess, err := openUSBBulkSession(pipe, DeviceSummary{}, true)
	if err != nil {
		t.Fatalf("openUSBBulkSession(0x201e): %v", err)
	}
	if sess.openedSession {
		t.Fatal("openedSession should be false when camera answered 0x201e")
	}

	b := &cmds.Builder{}
	res, err := sess.Exec(b.MemWrite(0xf025, 0, 0, exactPayload))
	if err != nil || !res.OK {
		t.Fatalf("MemWrite: err=%v res=%+v", err, res)
	}
	if !bytes.Equal(gotData, exactPayload) {
		t.Fatalf("write payload mismatch: got %dB", len(gotData))
	}
	if zlpCount != 1 {
		t.Fatalf("expected exactly 1 ZLP for 512B Data-Out, got %d", zlpCount)
	}

	// Refused command must never touch the pipe.
	writesBefore := len(pipe.writes)
	refRes, err := sess.Exec(b.SetReferenceBodyFlag(true))
	if err != nil || refRes.OK || len(pipe.writes) != writesBefore {
		t.Fatalf("refused command touched pipe: err=%v res=%+v delta=%d", err, refRes, len(pipe.writes)-writesBefore)
	}

	// Dual-layer r1=0x201d must unwrap to OK=false, Code=0x201d.
	denyRes, err := sess.Exec(b.Z8NvramReset(1))
	if err != nil || denyRes.OK || denyRes.Code != ptp.RCInvalidDevicePropValue {
		t.Fatalf("dual-layer r1 unwrap failed: err=%v res=%+v", err, denyRes)
	}

	// DateTime write (non-multiple of 512 -> no extra ZLP).
	dtRes, err := sess.Exec(b.SetDateTime(time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)))
	if err != nil || !dtRes.OK || zlpCount != 1 {
		t.Fatalf("DateTime failed: err=%v res=%+v zlp=%d", err, dtRes, zlpCount)
	}
	_ = sess.Close()
}

func TestParsePTPDeviceInfo(t *testing.T) {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(100)) // StandardVersion
	_ = binary.Write(&buf, binary.LittleEndian, uint32(6))   // VendorExtID (Microsoft/Nikon)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(100)) // VendorExtVer
	buf.Write(ptp.EncodePTPString("nikon.com: 1.0;"))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // FunctionalMode
	for i := 0; i < 5; i++ {
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0x1001))
	}
	buf.Write(ptp.EncodePTPString("Nikon Corporation"))
	buf.Write(ptp.EncodePTPString("Z 8"))
	buf.Write(ptp.EncodePTPString("V3.12"))
	buf.Write(ptp.EncodePTPString("6000001"))

	sum, ok := parsePTPDeviceInfo(buf.Bytes())
	if !ok {
		t.Fatal("parsePTPDeviceInfo returned false")
	}
	if sum.Manufacturer != "Nikon Corporation" || sum.Model != "Z 8" ||
		sum.FirmwareVersion != "V3.12" || sum.SerialNumber != "6000001" {
		t.Fatalf("unexpected DeviceSummary: %+v", sum)
	}
}

func TestUSBBulkReadDeviceSummaryQueriesBattery0x5001(t *testing.T) {
	var devInfo bytes.Buffer
	_ = binary.Write(&devInfo, binary.LittleEndian, uint16(100))
	_ = binary.Write(&devInfo, binary.LittleEndian, uint32(6))
	_ = binary.Write(&devInfo, binary.LittleEndian, uint16(100))
	devInfo.Write(ptp.EncodePTPString("nikon.com: 1.0;"))
	_ = binary.Write(&devInfo, binary.LittleEndian, uint16(0))
	for i := 0; i < 5; i++ {
		_ = binary.Write(&devInfo, binary.LittleEndian, uint32(0))
	}
	devInfo.Write(ptp.EncodePTPString("Nikon Corporation"))
	devInfo.Write(ptp.EncodePTPString("Z 8"))
	devInfo.Write(ptp.EncodePTPString("V3.12"))
	devInfo.Write(ptp.EncodePTPString("00000000000000000000000002016816"))

	pipe := &mockUSBBulkPipe{
		maxOut: 512,
		maxIn:  512,
		onWrite: func(frame []byte, p *mockUSBBulkPipe) {
			c, err := ptp.Decode(frame)
			if err != nil || c.Type != ptp.TypeCommand {
				return
			}
			switch c.Code {
			case ptp.OCOpenSession, ptp.OCCloseSession:
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			case ptp.OCGetDeviceInfo:
				p.reads = append(p.reads, ptp.NewData(c.Code, c.TransID, devInfo.Bytes()).Encode())
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			case ptp.OCGetDevicePropValue:
				if len(c.Params) == 1 && c.Params[0] == ptp.PropBatteryLevel {
					p.reads = append(p.reads, ptp.NewData(c.Code, c.TransID, []byte{0x50}).Encode())
					p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
				}
			}
		},
	}

	sess, err := openUSBBulkSession(pipe, DeviceSummary{}, true)
	if err != nil {
		t.Fatalf("openUSBBulkSession: %v", err)
	}
	defer sess.Close()

	sum, err := sess.ReadDeviceSummary()
	if err != nil {
		t.Fatalf("ReadDeviceSummary: %v", err)
	}
	if sum.BatteryLevel != 80 {
		t.Fatalf("BatteryLevel = %d, want 80", sum.BatteryLevel)
	}
	if sum.Model != "Z 8" || sum.FirmwareVersion != "V3.12" {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestUSBBulkPreemptRecoveryResetsAndRetriesBusy(t *testing.T) {
	openAttempts := 0
	pipe := &mockUSBBulkPipe{
		maxOut: 512,
		maxIn:  512,
		// Stale bytes from an aborted ptpcamerad card scan; ResetDevice must flush them.
		reads: [][]byte{{0xde, 0xad, 0xbe, 0xef}},
		onReset: func(p *mockUSBBulkPipe) {
			p.reads = nil
			p.readPos = 0
		},
		onWrite: func(frame []byte, p *mockUSBBulkPipe) {
			c, err := ptp.Decode(frame)
			if err != nil || c.Type != ptp.TypeCommand {
				return
			}
			if c.Code == ptp.OCOpenSession {
				openAttempts++
				if openAttempts == 1 {
					p.reads = append(p.reads, ptp.NewResponse(ptp.RCDeviceBusy, c.TransID).Encode())
					return
				}
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			} else if c.Code == ptp.OCCloseSession {
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			}
		},
	}

	sess, err := openUSBBulkSessionWithRecovery(pipe, DeviceSummary{Model: "Z 8"}, true, true)
	if err != nil {
		t.Fatalf("openUSBBulkSessionWithRecovery: %v", err)
	}
	defer sess.Close()
	if pipe.resets != 1 {
		t.Fatalf("resets = %d, want 1", pipe.resets)
	}
	if openAttempts != 2 {
		t.Fatalf("openAttempts = %d, want 2 (busy retry)", openAttempts)
	}
}

func TestUSBBulkIOErrorClearsLeftoverNoBlindStallAndResetsOnClose(t *testing.T) {
	pipe := &mockUSBBulkPipe{
		maxOut: 512,
		maxIn:  512,
		onWrite: func(frame []byte, p *mockUSBBulkPipe) {
			c, err := ptp.Decode(frame)
			if err != nil || c.Type != ptp.TypeCommand {
				return
			}
			if c.Code == ptp.OCOpenSession {
				p.reads = append(p.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
			}
			// For 0x94ff, push no reads so ReadBulk returns io.EOF (non-stall error).
		},
	}

	sess, err := openUSBBulkSession(pipe, DeviceSummary{Model: "Z 8"}, true)
	if err != nil {
		t.Fatalf("openUSBBulkSession: %v", err)
	}
	// Seed leftover bytes and trigger a WriteBulk non-stall I/O error to verify handleIOError purges leftover.
	sess.leftover = []byte{0xde, 0xad, 0xbe, 0xef}

	b := &cmds.Builder{}
	if _, err := sess.Exec(b.MemRead(0xf025, 0, 16, 0)); err == nil {
		t.Fatal("expected I/O error on EOF")
	}
	if len(sess.leftover) != 0 {
		t.Fatalf("leftover not cleared on I/O error: %x", sess.leftover)
	}
	if !sess.broken {
		t.Fatal("session should be marked broken after I/O error")
	}
	if pipe.clearStalls != 0 {
		t.Fatalf("ClearStall called %d times on non-stall error, want 0", pipe.clearStalls)
	}

	// Subsequent Exec must fast-fail without touching the pipe.
	writesBefore := len(pipe.writes)
	if _, err := sess.Exec(b.AreaClose()); err == nil {
		t.Fatal("expected fast-fail on broken session")
	}
	if len(pipe.writes) != writesBefore {
		t.Fatal("broken session wrote to pipe instead of fast-failing")
	}

	// Close must issue ResetDevice (not CloseSession) to recover the camera cleanly.
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if pipe.resets != 1 {
		t.Fatalf("resets = %d, want 1 on broken Close()", pipe.resets)
	}
	if len(pipe.writes) != writesBefore {
		t.Fatal("broken Close() must not send CloseSession over desynced pipe")
	}
}

type mockReadPipeTimeoutErr struct {
	msg string
}

func (e mockReadPipeTimeoutErr) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return "IOKit ReadPipeTO kr=0xe0004051"
}
func (mockReadPipeTimeoutErr) IsPipeTimeout() bool { return true }

func TestUSBBulkOpenSessionReadTimeoutRetriesOnceWithReopen(t *testing.T) {
	for _, errMsg := range []string{
		"IOKit ReadPipeTO kr=0xe0004051",
		"IOKit ReadPipeTO kr=0xe00002ed",
	} {
		var pipes []*mockUSBBulkPipe
		opens := 0

		sess, err := openUSBBulkSessionWithRetry(func() (usbBulkPipe, DeviceSummary, bool, error) {
			opens++
			if opens == 1 {
				p := &mockUSBBulkPipe{
					maxOut:  512,
					maxIn:   512,
					readErr: mockReadPipeTimeoutErr{msg: errMsg},
				}
				pipes = append(pipes, p)
				return p, DeviceSummary{Model: "Z 8"}, true, nil
			}
			p := &mockUSBBulkPipe{
				maxOut: 512,
				maxIn:  512,
				onWrite: func(frame []byte, mp *mockUSBBulkPipe) {
					c, err := ptp.Decode(frame)
					if err != nil || c.Type != ptp.TypeCommand {
						return
					}
					if c.Code == ptp.OCOpenSession || c.Code == ptp.OCCloseSession {
						mp.reads = append(mp.reads, ptp.ResponseOK(c.Code, c.TransID).Encode())
					}
				},
			}
			pipes = append(pipes, p)
			return p, DeviceSummary{Model: "Z 8"}, false, nil
		}, true, time.Millisecond)
		if err != nil {
			t.Fatalf("openUSBBulkSessionWithRetry(%s): %v", errMsg, err)
		}
		_ = sess.Close()
		if opens != 2 {
			t.Fatalf("%s: opens = %d, want 2", errMsg, opens)
		}
		if !pipes[0].closed {
			t.Fatalf("%s: first timed-out pipe was not closed before reopen", errMsg)
		}
	}

	// Non-timeout OpenSession failure must NOT retry.
	nonTimeoutOpens := 0
	if _, err := openUSBBulkSessionWithRetry(func() (usbBulkPipe, DeviceSummary, bool, error) {
		nonTimeoutOpens++
		return &mockUSBBulkPipe{maxOut: 512, maxIn: 512}, DeviceSummary{}, true, nil
	}, true, time.Millisecond); err == nil {
		t.Fatal("expected OpenSession EOF failure")
	}
	if nonTimeoutOpens != 1 {
		t.Fatalf("non-timeout opens = %d, want 1", nonTimeoutOpens)
	}

	// Persistent ReadPipeTO timeout must retry at most once (2 opens total).
	persistentOpens := 0
	var lastPipe *mockUSBBulkPipe
	if _, err := openUSBBulkSessionWithRetry(func() (usbBulkPipe, DeviceSummary, bool, error) {
		persistentOpens++
		lastPipe = &mockUSBBulkPipe{maxOut: 512, maxIn: 512, readErr: mockReadPipeTimeoutErr{}}
		return lastPipe, DeviceSummary{}, true, nil
	}, true, time.Millisecond); err == nil {
		t.Fatal("expected persistent ReadPipeTO failure")
	}
	if persistentOpens != 2 {
		t.Fatalf("persistent timeout opens = %d, want 2", persistentOpens)
	}
	if lastPipe == nil || !lastPipe.closed {
		t.Fatal("final timed-out pipe was not closed")
	}
}
