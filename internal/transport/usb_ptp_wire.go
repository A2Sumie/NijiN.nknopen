// Package transport — pure-Go USB Still-Image Class (PIMA 15740) bulk PTP
// transaction engine used by direct USB transports (such as macOS IOKit).
//
// Unlike OS image-capture daemons (e.g. macOS ptpcamerad / ImageCaptureCore),
// this layer talks directly to Bulk-OUT / Bulk-IN endpoints and never issues
// GetStorageIDs (0x1004), GetObjectHandles (0x1007), or GetObjectInfo (0x1008)
// catalog enumeration requests.
package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

const (
	usbBulkReadBufSize         = 64 * 1024
	usbBulkDefaultTimeout      = 15000 // ms
	usbBulkOpenTimeout         = 5000  // ms
	usbOpenSessionRetryBackoff = 150 * time.Millisecond
)

// usbBulkPipe abstracts raw USB Bulk-OUT / Bulk-IN transfers for a Still-Image
// (class 6 / subclass 1 / protocol 1) interface.
type usbBulkPipe interface {
	WriteBulk(data []byte, timeoutMs uint32) error
	ReadBulk(buf []byte, timeoutMs uint32) (int, error)
	MaxPacketOut() int
	MaxPacketIn() int
	ClearStall() error
	Close() error
}

// usbBulkResetter is an optional capability implemented by USB pipes that can
// issue a USB Still-Image Class Device Reset (0x21/0x66), poll GetDeviceStatus
// (0xA1/0x67), clear pipe stalls, and drain leftover Bulk-IN packets after
// preempting an OS daemon mid-transaction.
type usbBulkResetter interface {
	ResetDevice() error
}

type usbStallError interface {
	IsPipeStall() bool
}

type usbTimeoutError interface {
	IsPipeTimeout() bool
}

func isUSBStallError(err error) bool {
	var se usbStallError
	return errors.As(err, &se) && se.IsPipeStall()
}

// isUSBOpenSessionTimeoutError matches transient macOS IOKit errors during
// OpenSession(1) right after preempting ptpcamerad: ReadPipeTO
// kIOUSBTransactionTimeout (0xe0004051) and kIOReturnNotResponding (0xe00002ed).
func isUSBOpenSessionTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var te usbTimeoutError
	if errors.As(err, &te) && te.IsPipeTimeout() {
		return true
	}
	msg := err.Error()
	return (strings.Contains(msg, "ReadPipeTO") && strings.Contains(msg, "0xe0004051")) ||
		strings.Contains(msg, "0xe00002ed")
}

// usbBulkSession executes raw PTP Command / Data / Response transactions over
// a single persistent USB bulk pipe with zero catalog-scan traffic.
type usbBulkSession struct {
	mu            sync.Mutex
	pipe          usbBulkPipe
	txID          uint32
	openedSession bool
	broken        bool
	closed        bool
	timeoutMs     uint32
	readBuf       []byte
	leftover      []byte
	meta          DeviceSummary
}

func openUSBBulkSession(pipe usbBulkPipe, meta DeviceSummary, autoOpenSession bool) (*usbBulkSession, error) {
	return openUSBBulkSessionWithRecovery(pipe, meta, autoOpenSession, false)
}

// openUSBBulkSessionWithRetry opens a USB bulk PTP session and retries once
// after a short backoff + fresh USB interface open if OpenSession(1) hits a
// transient ReadPipeTO timeout (0xe0004051) due to macOS ptpcamerad contention.
func openUSBBulkSessionWithRetry(
	openPipe func() (usbBulkPipe, DeviceSummary, bool, error),
	autoOpenSession bool,
	backoff time.Duration,
) (*usbBulkSession, error) {
	for attempt := 0; attempt < 2; attempt++ {
		pipe, meta, preempted, err := openPipe()
		if err != nil {
			return nil, err
		}
		sess, err := openUSBBulkSessionWithRecovery(pipe, meta, autoOpenSession, preempted)
		if err == nil {
			return sess, nil
		}
		if attempt == 0 && autoOpenSession && isUSBOpenSessionTimeoutError(err) {
			if backoff > 0 {
				time.Sleep(backoff)
			}
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("usb: OpenSession(1) retry exhausted")
}

func openUSBBulkSessionWithRecovery(pipe usbBulkPipe, meta DeviceSummary, autoOpenSession, preempted bool) (*usbBulkSession, error) {
	s := &usbBulkSession{
		pipe:      pipe,
		timeoutMs: usbBulkDefaultTimeout,
		readBuf:   make([]byte, usbBulkReadBufSize),
		meta:      meta,
	}
	resetPipe := func() {
		s.leftover = nil
		s.broken = false
		if r, ok := pipe.(usbBulkResetter); ok {
			_ = r.ResetDevice()
		} else {
			_ = pipe.ClearStall()
		}
	}
	if preempted {
		resetPipe()
	}
	if autoOpenSession {
		didReset := preempted
		for attempt := 0; attempt < 5; attempt++ {
			openCmd := cmds.Command{
				Name: "open_session",
				Wire: ptp.NewCommand(ptp.OCOpenSession, 1, 1),
			}
			res, err := s.execLocked(openCmd, usbBulkOpenTimeout)
			if err != nil {
				if !didReset {
					didReset = true
					resetPipe()
					continue
				}
				_ = pipe.Close()
				return nil, fmt.Errorf("usb: OpenSession(1) failed: %w", err)
			}
			if res.Code == ptp.RCOK {
				s.openedSession = true
				break
			}
			if res.Code == ptp.RCSessionAlreadyOpen {
				break
			}
			if res.Code == ptp.RCDeviceBusy && attempt < 4 {
				time.Sleep(120 * time.Millisecond)
				continue
			}
			if !didReset {
				didReset = true
				resetPipe()
				continue
			}
			_ = pipe.Close()
			return nil, fmt.Errorf("usb: OpenSession(1) rejected: rc=0x%04x", res.Code)
		}
	}
	return s, nil
}

func (s *usbBulkSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.leftover = nil
	if s.broken {
		// Resync USB Still-Image state & endpoint toggles cleanly so the next
		// session does not inherit a desynced pipe or stale 0x201e state.
		if r, ok := s.pipe.(usbBulkResetter); ok {
			_ = r.ResetDevice()
		}
		s.openedSession = false
		return s.pipe.Close()
	}
	if s.openedSession {
		closeCmd := cmds.Command{
			Name: "close_session",
			Wire: ptp.NewCommand(ptp.OCCloseSession, 0, 1),
		}
		_, _ = s.execLocked(closeCmd, usbBulkOpenTimeout)
		s.openedSession = false
	}
	return s.pipe.Close()
}

func (s *usbBulkSession) ReadDeviceSummary() (DeviceSummary, error) {
	return readPTPDeviceSummary(s, s.meta)
}

func readPTPDeviceSummary(sess Session, meta DeviceSummary) (DeviceSummary, error) {
	sum := meta
	b := &cmds.Builder{}
	res, err := sess.Exec(b.GetDeviceInfo())
	if err != nil || !res.OK || len(res.Data) < 8 {
		return sum, err
	}
	if parsed, ok := parsePTPDeviceInfo(res.Data); ok {
		if parsed.Manufacturer != "" {
			sum.Manufacturer = parsed.Manufacturer
		}
		if parsed.Model != "" {
			sum.Model = parsed.Model
		}
		if parsed.FirmwareVersion != "" {
			sum.FirmwareVersion = parsed.FirmwareVersion
		}
		if parsed.SerialNumber != "" {
			sum.SerialNumber = parsed.SerialNumber
		}
		if sum.FriendlyName == "" {
			sum.FriendlyName = sum.Model
		}
	}
	if bat, ok := queryPTPBatteryLevel(sess); ok {
		sum.BatteryLevel = bat
	}
	return sum, nil
}

func queryPTPBatteryLevel(sess Session) (int, bool) {
	valCmd := cmds.Command{
		Name: "battery_value",
		Wire: ptp.NewCommand(ptp.OCGetDevicePropValue, 0, ptp.PropBatteryLevel),
	}
	if res, err := sess.Exec(valCmd); err == nil && res.OK {
		if pct, ok := parsePTPBatteryValue(res.Data); ok {
			return pct, true
		}
	}
	descCmd := cmds.Command{
		Name: "battery_desc",
		Wire: ptp.NewCommand(ptp.OCGetDevicePropDesc, 0, ptp.PropBatteryLevel),
	}
	if res, err := sess.Exec(descCmd); err == nil && res.OK {
		if pct, ok := parsePTPBatteryDesc(res.Data); ok {
			return pct, true
		}
	}
	return 0, false
}

func parsePTPBatteryValue(data []byte) (int, bool) {
	var v uint32
	switch len(data) {
	case 1:
		v = uint32(data[0])
	case 2:
		v = uint32(binary.LittleEndian.Uint16(data))
	case 4:
		v = binary.LittleEndian.Uint32(data)
	default:
		return 0, false
	}
	if v > 100 {
		v = 100
	}
	return int(v), true
}

// parsePTPBatteryDesc extracts CurrentValue from ISO 15740 DevicePropDesc for 0x5001:
// [PropCode:u16][DataType:u16][GetSet:u8][FactoryDefault:...][CurrentValue:...].
func parsePTPBatteryDesc(data []byte) (int, bool) {
	if len(data) < 7 {
		return 0, false
	}
	dataType := binary.LittleEndian.Uint16(data[2:4])
	switch dataType {
	case 0x0001, 0x0002: // INT8 / UINT8
		return parsePTPBatteryValue(data[6:7])
	case 0x0003, 0x0004: // INT16 / UINT16
		if len(data) < 9 {
			return 0, false
		}
		return parsePTPBatteryValue(data[7:9])
	case 0x0005, 0x0006: // INT32 / UINT32
		if len(data) < 13 {
			return 0, false
		}
		return parsePTPBatteryValue(data[9:13])
	default:
		return 0, false
	}
}

func (s *usbBulkSession) Exec(c cmds.Command) (Result, error) {
	if r, blocked := Refused(c); blocked {
		return r, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		err := fmt.Errorf("usb: session closed")
		return Result{Err: err.Error()}, err
	}
	if s.broken {
		err := fmt.Errorf("usb: session desynced after prior I/O error; close to reset device")
		return Result{Err: err.Error()}, err
	}
	return s.execLocked(c, s.timeoutMs)
}

func (s *usbBulkSession) nextTxID() uint32 {
	s.txID++
	if s.txID == 0 {
		s.txID = 1
	}
	return s.txID
}

func (s *usbBulkSession) writeWithZLP(frame []byte, timeoutMs uint32) error {
	if err := s.pipe.WriteBulk(frame, timeoutMs); err != nil {
		return err
	}
	maxOut := s.pipe.MaxPacketOut()
	if maxOut > 0 && len(frame) > 0 && len(frame)%maxOut == 0 {
		if err := s.pipe.WriteBulk(nil, timeoutMs); err != nil {
			return err
		}
	}
	return nil
}

func (s *usbBulkSession) readBulkChunk(timeoutMs uint32) ([]byte, error) {
	if len(s.leftover) > 0 {
		out := s.leftover
		s.leftover = nil
		return out, nil
	}
	n, err := s.pipe.ReadBulk(s.readBuf, timeoutMs)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	chunk := make([]byte, n)
	copy(chunk, s.readBuf[:n])
	return chunk, nil
}

func (s *usbBulkSession) readContainer(timeoutMs uint32) (ptp.Container, error) {
	var acc []byte
	maxIn := s.pipe.MaxPacketIn()

	// Read at least the 12-byte PTP container header (skipping any standalone ZLP).
	for len(acc) < ptp.HeaderSize {
		chunk, err := s.readBulkChunk(timeoutMs)
		if err != nil {
			return ptp.Container{}, err
		}
		if len(chunk) == 0 {
			continue
		}
		acc = append(acc, chunk...)
	}

	totalLen := binary.LittleEndian.Uint32(acc[0:4])
	if totalLen == 0xFFFFFFFF {
		// Unbounded MTP length sentinel: read until short packet.
		for {
			chunk, err := s.readBulkChunk(timeoutMs)
			if err != nil {
				return ptp.Container{}, err
			}
			if len(chunk) == 0 {
				break
			}
			acc = append(acc, chunk...)
			if maxIn > 0 && len(chunk) < maxIn {
				break
			}
		}
		binary.LittleEndian.PutUint32(acc[0:4], uint32(len(acc)))
		totalLen = uint32(len(acc))
	} else {
		if totalLen < ptp.HeaderSize {
			return ptp.Container{}, fmt.Errorf("usb: invalid PTP container length %d", totalLen)
		}
		need := int(totalLen)
		for len(acc) < need {
			chunk, err := s.readBulkChunk(timeoutMs)
			if err != nil {
				return ptp.Container{}, err
			}
			if len(chunk) == 0 {
				break
			}
			acc = append(acc, chunk...)
		}
		if len(acc) < need {
			return ptp.Container{}, fmt.Errorf("usb: truncated PTP container: got %dB want %dB", len(acc), need)
		}
		if len(acc) > need {
			s.leftover = append([]byte(nil), acc[need:]...)
			acc = acc[:need]
		}
	}

	return ptp.Decode(acc)
}

func (s *usbBulkSession) handleIOError(err error) {
	s.leftover = nil
	s.broken = true
	// Only clear pipe stall when the pipe actually reported a STALL; blindly
	// issuing ClearPipeStallBothEnds on timeout/abort desyncs USB data toggles
	// and poisons subsequent sessions.
	if isUSBStallError(err) {
		_ = s.pipe.ClearStall()
	}
}

func (s *usbBulkSession) execLocked(c cmds.Command, timeoutMs uint32) (Result, error) {
	tid := s.nextTxID()
	wireCmd := ptp.NewCommand(c.Wire.Code, tid, c.Wire.Params...)
	if err := s.writeWithZLP(wireCmd.Encode(), timeoutMs); err != nil {
		s.handleIOError(err)
		err = fmt.Errorf("usb: write command 0x%04x: %w", c.Wire.Code, err)
		return Result{Err: err.Error()}, err
	}

	containers := []ptp.Container{wireCmd}
	payload := outboundData(c)
	if len(payload) > 0 {
		dataCont := ptp.NewData(c.Wire.Code, tid, payload)
		if err := s.writeWithZLP(dataCont.Encode(), timeoutMs); err != nil {
			s.handleIOError(err)
			err = fmt.Errorf("usb: write data 0x%04x (%dB): %w", c.Wire.Code, len(payload), err)
			return Result{Err: err.Error()}, err
		}
		containers = append(containers, dataCont)
	}

	first, err := s.readContainer(timeoutMs)
	if err != nil {
		s.handleIOError(err)
		err = fmt.Errorf("usb: read reply 0x%04x: %w", c.Wire.Code, err)
		return Result{Err: err.Error()}, err
	}

	var inData []byte
	var resp ptp.Container
	switch first.Type {
	case ptp.TypeData:
		inData = first.Payload
		containers = append(containers, first)
		resp, err = s.readContainer(timeoutMs)
		if err != nil {
			s.handleIOError(err)
			err = fmt.Errorf("usb: read response after data 0x%04x: %w", c.Wire.Code, err)
			return Result{Err: err.Error()}, err
		}
		if resp.Type != ptp.TypeResponse {
			s.handleIOError(nil)
			err = fmt.Errorf("usb: expected response container, got type=%d", resp.Type)
			return Result{Err: err.Error()}, err
		}
	case ptp.TypeResponse:
		resp = first
	default:
		s.handleIOError(nil)
		err = fmt.Errorf("usb: unexpected container type=%d code=0x%04x", first.Type, first.Code)
		return Result{Err: err.Error()}, err
	}

	containers = append(containers, resp)
	eff, ok := ptp.CheckResponse(c.Wire.Code, resp.Code, resp.Params, cmds.IsMaintOpen(c))
	outCode := resp.Code
	if !ok {
		outCode = eff
	}
	return Result{
		OK:         ok,
		Code:       outCode,
		Params:     append([]uint32(nil), resp.Params...),
		Data:       inData,
		Containers: containers,
		Note:       "usb",
	}, nil
}

// parsePTPDeviceInfo extracts Manufacturer, Model, DeviceVersion, and
// SerialNumber from a standard ISO 15740 DeviceInfo (0x1001) dataset.
func parsePTPDeviceInfo(data []byte) (DeviceSummary, bool) {
	off := 0
	if len(data) < 8 {
		return DeviceSummary{}, false
	}
	// StandardVersion(u16) + VendorExtensionID(u32) + VendorExtensionVersion(u16)
	off += 8
	readStr := func() (string, bool) {
		if off >= len(data) {
			return "", false
		}
		nChars := int(data[off])
		byteLen := 1 + nChars*2
		if off+byteLen > len(data) {
			return "", false
		}
		s, err := ptp.DecodePTPString(data[off : off+byteLen])
		if err != nil {
			return "", false
		}
		off += byteLen
		return s, true
	}
	skipU16Array := func() bool {
		if off+4 > len(data) {
			return false
		}
		count := int(binary.LittleEndian.Uint32(data[off : off+4]))
		off += 4
		need := count * 2
		if count < 0 || off+need > len(data) {
			return false
		}
		off += need
		return true
	}

	if _, ok := readStr(); !ok { // VendorExtensionDesc
		return DeviceSummary{}, false
	}
	if off+2 > len(data) { // FunctionalMode
		return DeviceSummary{}, false
	}
	off += 2
	for i := 0; i < 5; i++ { // Ops, Events, DeviceProps, CaptureFormats, ImageFormats
		if !skipU16Array() {
			return DeviceSummary{}, false
		}
	}
	mfr, ok1 := readStr()
	model, ok2 := readStr()
	ver, ok3 := readStr()
	sn, ok4 := readStr()
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return DeviceSummary{}, false
	}
	return DeviceSummary{
		Manufacturer:    mfr,
		Model:           model,
		FirmwareVersion: ver,
		SerialNumber:    sn,
		FriendlyName:    model,
	}, true
}
