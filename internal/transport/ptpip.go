// Package transport — ISO 15740 PTP/IP (TCP:15740) cross-platform transport.
//
// Enables zero-driver, zero-daemon Wi-Fi / USB-Ethernet PTP hot-control on macOS,
// Linux, and Windows while preserving all Z8 0xF001/0xF002 maintenance and
// 0x40800918 / MMU fail-safe guardrails.
package transport

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

const (
	DefaultPTPIPAddr = "192.168.1.1:15740"

	ptpipInitCommandReq  uint32 = 1
	ptpipInitCommandAck  uint32 = 2
	ptpipInitEventReq    uint32 = 3
	ptpipInitEventAck    uint32 = 4
	ptpipInitFail        uint32 = 5
	ptpipOperationReq    uint32 = 6
	ptpipOperationResp   uint32 = 7
	ptpipStartDataPacket uint32 = 9
	ptpipDataPacket      uint32 = 10
	ptpipCancelTx        uint32 = 11
	ptpipEndDataPacket   uint32 = 12

	ptpipDataPhaseInOrNone uint32 = 1
	ptpipDataPhaseOut      uint32 = 2
	ptpipMaxDataChunk             = 64 * 1024
)

var defaultHostGUID = [16]byte{
	0x4e, 0x4b, 0x4e, 0x4f, 0x50, 0x45, 0x4e, 0x2d,
	0x5a, 0x38, 0x2d, 0x50, 0x54, 0x50, 0x49, 0x50,
}

// PTPIPTransport speaks ISO 15740 PTP/IP over dual TCP sockets (Command + Event).
type PTPIPTransport struct {
	Addr    string
	Timeout time.Duration
}

// NewPTPIP constructs a PTP/IP transport targeting addr (or NKNOPEN_PTPIP_ADDR / 192.168.1.1:15740).
func NewPTPIP(addr string) *PTPIPTransport {
	if addr == "" {
		addr = os.Getenv("NKNOPEN_PTPIP_ADDR")
	}
	if addr == "" {
		addr = DefaultPTPIPAddr
	}
	return &PTPIPTransport{Addr: addr, Timeout: 6 * time.Second}
}

func (t *PTPIPTransport) Name() string { return "ptpip" }

func (t *PTPIPTransport) targetAddr(id string) string {
	if id != "" {
		return id
	}
	if t.Addr != "" {
		return t.Addr
	}
	return DefaultPTPIPAddr
}

func (t *PTPIPTransport) Enumerate() ([]Device, error) {
	addr := t.targetAddr("")
	return []Device{{ID: addr, Name: "PTP/IP camera endpoint (" + addr + ")"}}, nil
}

func (t *PTPIPTransport) Open(id string) (Session, error) {
	addr := t.targetAddr(id)
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}

	cmdConn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("ptpip: dial command channel %s: %w", addr, err)
	}
	_ = cmdConn.SetDeadline(time.Now().Add(timeout))

	// 1. Send Init_Command_Request (16B GUID + UTF-16LE host name + uint32 proto 0x00010000)
	hostUTF16 := encodeUTF16LEZ("nknopen-mac")
	initPayload := make([]byte, 0, 16+len(hostUTF16)+4)
	initPayload = append(initPayload, defaultHostGUID[:]...)
	initPayload = append(initPayload, hostUTF16...)
	var proto [4]byte
	binary.LittleEndian.PutUint32(proto[:], 0x00010000)
	initPayload = append(initPayload, proto[:]...)

	if err := writePTPIPPacket(cmdConn, ptpipInitCommandReq, initPayload); err != nil {
		_ = cmdConn.Close()
		return nil, fmt.Errorf("ptpip: send Init_Command_Request: %w", err)
	}
	pktType, ackBody, err := readPTPIPPacket(cmdConn)
	if err != nil {
		_ = cmdConn.Close()
		return nil, fmt.Errorf("ptpip: read Init_Command_Ack: %w", err)
	}
	if pktType == ptpipInitFail || pktType != ptpipInitCommandAck || len(ackBody) < 4 {
		_ = cmdConn.Close()
		return nil, fmt.Errorf("ptpip: camera rejected Init_Command_Request (type=%d)", pktType)
	}
	connNum := binary.LittleEndian.Uint32(ackBody[0:4])

	// 2. Open secondary Event TCP channel and bind connNum
	evtConn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		_ = cmdConn.Close()
		return nil, fmt.Errorf("ptpip: dial event channel %s: %w", addr, err)
	}
	_ = evtConn.SetDeadline(time.Now().Add(timeout))
	var evtReq [4]byte
	binary.LittleEndian.PutUint32(evtReq[:], connNum)
	if err := writePTPIPPacket(evtConn, ptpipInitEventReq, evtReq[:]); err != nil {
		_ = evtConn.Close()
		_ = cmdConn.Close()
		return nil, fmt.Errorf("ptpip: send Init_Event_Request: %w", err)
	}
	evtType, _, err := readPTPIPPacket(evtConn)
	if err != nil || evtType != ptpipInitEventAck {
		_ = evtConn.Close()
		_ = cmdConn.Close()
		return nil, fmt.Errorf("ptpip: Init_Event_Ack failed (type=%d err=%v)", evtType, err)
	}
	_ = cmdConn.SetDeadline(time.Time{})
	_ = evtConn.SetDeadline(time.Time{})

	sess := &ptpipSession{
		cmdConn: cmdConn,
		evtConn: evtConn,
		connNum: connNum,
		timeout: timeout,
	}

	// 3. Open PTP Session #1 (0x1002 OpenSession [1]) if not already open.
	openCmd := cmds.Command{
		Name: "OpenSession",
		Wire: ptp.NewCommand(ptp.OCOpenSession, 1, 1),
	}
	res, err := sess.execRaw(openCmd, true)
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("ptpip: OpenSession(1) failed: %w", err)
	}
	if !res.OK && res.Code != ptp.RCSessionAlreadyOpen {
		_ = sess.Close()
		return nil, fmt.Errorf("ptpip: OpenSession(1) rc=0x%04x", res.Code)
	}
	sess.seq = 1
	return sess, nil
}

type ptpipSession struct {
	cmdConn net.Conn
	evtConn net.Conn
	connNum uint32
	timeout time.Duration
	seq     uint32
	closed  bool
}

func (s *ptpipSession) nextTransID(hint uint32) uint32 {
	n := atomic.AddUint32(&s.seq, 1)
	if hint != 0 && hint > n {
		atomic.StoreUint32(&s.seq, hint)
		return hint
	}
	return n
}

func (s *ptpipSession) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	closeCmd := cmds.Command{
		Name: "CloseSession",
		Wire: ptp.NewCommand(ptp.OCCloseSession, s.nextTransID(0)),
	}
	_, _ = s.execRaw(closeCmd, true)
	if s.evtConn != nil {
		_ = s.evtConn.Close()
	}
	if s.cmdConn != nil {
		return s.cmdConn.Close()
	}
	return nil
}

func (s *ptpipSession) Exec(c cmds.Command) (Result, error) {
	if r, blocked := Refused(c); blocked {
		return r, nil
	}
	return s.execRaw(c, false)
}

func (s *ptpipSession) ReadDeviceSummary() (DeviceSummary, error) {
	return readPTPDeviceSummary(s, DeviceSummary{})
}

func (s *ptpipSession) execRaw(c cmds.Command, useWireTID bool) (Result, error) {
	if s.cmdConn == nil {
		return Result{}, fmt.Errorf("ptpip: session is closed")
	}
	_ = s.cmdConn.SetDeadline(time.Now().Add(s.timeout))
	defer func() { _ = s.cmdConn.SetDeadline(time.Time{}) }()

	tid := c.Wire.TransID
	if !useWireTID || tid == 0 {
		tid = s.nextTransID(tid)
	}
	payload := outboundData(c)
	phase := ptpipDataPhaseInOrNone
	if len(payload) > 0 {
		phase = ptpipDataPhaseOut
	}

	// Operation_Request body: uint32 dataPhaseInfo + uint16 opcode + uint32 transID + uint32 params[N]
	reqBody := make([]byte, 10+len(c.Wire.Params)*4)
	binary.LittleEndian.PutUint32(reqBody[0:4], phase)
	binary.LittleEndian.PutUint16(reqBody[4:6], c.Wire.Code)
	binary.LittleEndian.PutUint32(reqBody[6:10], tid)
	for i, p := range c.Wire.Params {
		binary.LittleEndian.PutUint32(reqBody[10+i*4:14+i*4], p)
	}
	if err := writePTPIPPacket(s.cmdConn, ptpipOperationReq, reqBody); err != nil {
		return Result{Err: err.Error()}, err
	}

	res := Result{Containers: []ptp.Container{c.Wire}}

	// Optional Data-Out phase: Start_Data_Packet + Data_Packet chunks + End_Data_Packet
	if len(payload) > 0 {
		var startBody [12]byte
		binary.LittleEndian.PutUint32(startBody[0:4], tid)
		binary.LittleEndian.PutUint64(startBody[4:12], uint64(len(payload)))
		if err := writePTPIPPacket(s.cmdConn, ptpipStartDataPacket, startBody[:]); err != nil {
			return Result{Err: err.Error()}, err
		}
		off := 0
		for off+ptpipMaxDataChunk < len(payload) {
			chunk := make([]byte, 4+ptpipMaxDataChunk)
			binary.LittleEndian.PutUint32(chunk[0:4], tid)
			copy(chunk[4:], payload[off:off+ptpipMaxDataChunk])
			if err := writePTPIPPacket(s.cmdConn, ptpipDataPacket, chunk); err != nil {
				return Result{Err: err.Error()}, err
			}
			off += ptpipMaxDataChunk
		}
		last := make([]byte, 4+(len(payload)-off))
		binary.LittleEndian.PutUint32(last[0:4], tid)
		copy(last[4:], payload[off:])
		if err := writePTPIPPacket(s.cmdConn, ptpipEndDataPacket, last); err != nil {
			return Result{Err: err.Error()}, err
		}
		res.Containers = append(res.Containers, ptp.NewData(c.Wire.Code, tid, payload))
	}

	// Read Data-In packets (if any) until Operation_Response arrives
	var inData []byte
	for {
		pktType, body, err := readPTPIPPacket(s.cmdConn)
		if err != nil {
			res.Err = err.Error()
			return res, err
		}
		switch pktType {
		case ptpipStartDataPacket:
			continue
		case ptpipDataPacket:
			if len(body) >= 4 {
				inData = append(inData, body[4:]...)
			}
		case ptpipEndDataPacket:
			if len(body) >= 4 {
				inData = append(inData, body[4:]...)
			}
		case ptpipCancelTx:
			err := fmt.Errorf("ptpip: transaction 0x%x cancelled by camera", tid)
			res.Err = err.Error()
			return res, err
		case ptpipOperationResp:
			if len(body) < 6 {
				err := fmt.Errorf("ptpip: truncated Operation_Response (%dB)", len(body))
				res.Err = err.Error()
				return res, err
			}
			respCode := binary.LittleEndian.Uint16(body[0:2])
			var rParams []uint32
			for off := 6; off+4 <= len(body); off += 4 {
				rParams = append(rParams, binary.LittleEndian.Uint32(body[off:off+4]))
			}
			if len(inData) > 0 {
				res.Data = inData
				res.Containers = append(res.Containers, ptp.NewData(c.Wire.Code, tid, inData))
			}
			res.Params = rParams
			res.Containers = append(res.Containers, ptp.NewResponse(respCode, tid, rParams...))
			eff, ok := ptp.CheckResponse(c.Wire.Code, respCode, rParams, cmds.IsMaintOpen(c))
			res.OK = ok
			if ok {
				res.Code = respCode
			} else {
				res.Code = eff
			}
			res.Note = "ptpip"
			return res, nil
		default:
			err := fmt.Errorf("ptpip: unexpected packet type %d", pktType)
			res.Err = err.Error()
			return res, err
		}
	}
}

func writePTPIPPacket(w io.Writer, pktType uint32, body []byte) error {
	hdr := make([]byte, 8+len(body))
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(8+len(body)))
	binary.LittleEndian.PutUint32(hdr[4:8], pktType)
	copy(hdr[8:], body)
	_, err := w.Write(hdr)
	return err
}

func readPTPIPPacket(r io.Reader) (uint32, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	totalLen := binary.LittleEndian.Uint32(hdr[0:4])
	pktType := binary.LittleEndian.Uint32(hdr[4:8])
	if totalLen < 8 || totalLen > (64<<20) {
		return 0, nil, fmt.Errorf("ptpip: invalid packet length %d", totalLen)
	}
	body := make([]byte, totalLen-8)
	if len(body) > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
	}
	return pktType, body, nil
}

func encodeUTF16LEZ(s string) []byte {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}
