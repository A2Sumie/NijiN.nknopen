// Package transport abstracts the device link: real WPD/MTP on Windows, plus
// offline transports (null, simulated camera, replay) that make the tool testable
// without hardware.
package transport

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"

	"nknopen/internal/cmds"
	"nknopen/internal/opcode"
	"nknopen/internal/ptp"
)

// Device is one enumerated camera.
type Device struct {
	ID   string
	Name string
}

// DeviceSummary holds object-level WPD "DEVICE" properties (readable without raw MTP).
type DeviceSummary struct {
	Manufacturer    string `json:"manufacturer,omitempty"`
	Model           string `json:"model,omitempty"`
	SerialNumber    string `json:"serialNumber,omitempty"`
	FirmwareVersion string `json:"firmwareVersion,omitempty"`
	FriendlyName    string `json:"friendlyName,omitempty"`
	BatteryLevel    int    `json:"batteryLevel,omitempty"`
}

// DeviceSummaryReader is an optional Session capability for querying WPD "DEVICE" properties.
type DeviceSummaryReader interface {
	ReadDeviceSummary() (DeviceSummary, error)
}

// Result is the outcome of one command.
type Result struct {
	OK         bool
	Code       uint16
	Params     []uint32
	Data       []byte
	Containers []ptp.Container
	Note       string
	Err        string
}

// String renders the result for the log pane.
func (r Result) String() string {
	if r.Err != "" {
		return "FAIL: " + r.Err
	}
	status := "OK"
	if !r.OK {
		status = fmt.Sprintf("RC=0x%04x", r.Code)
	}
	var phex []string
	for _, p := range r.Params {
		phex = append(phex, fmt.Sprintf("0x%x", p))
	}
	return fmt.Sprintf("%s data=%dB params=[%s] %s", status, len(r.Data), strings.Join(phex, " "), r.Note)
}

// Session is an open connection to one device.
type Session interface {
	Exec(cmds.Command) (Result, error)
	Close() error
}

// Refused answers a fail-safe-blocked command locally. Refused commands never
// reach the device: the transport must call this before touching the link.
func Refused(c cmds.Command) (Result, bool) {
	if !c.Refused {
		return Result{}, false
	}
	return Result{OK: false, Code: ptp.RCInvalidParameter, Note: "fail-safe 拦截",
		Err: "拒绝发送: " + c.RefuseReason}, true
}

// ExecWithMaint wraps fn in 0x94fd [0xf001,0,0,0,0] ... 0x94fd [0xf002,0,0,0,0]
// when autoMaint is enabled. If 0xf001 reports r1 == 0x201e (already open in an
// outer scope), ExecWithMaint succeeds idempotently and leaves maintenance mode
// open on return instead of closing the outer scope early.
func ExecWithMaint(sess Session, b *cmds.Builder, autoMaint bool, fn func() error) error {
	if !autoMaint {
		return fn()
	}
	if rs, ok := sess.(*replaySession); ok && !rs.peeksMaintOpen() {
		return fn()
	}
	openRes, err := sess.Exec(b.AreaOpen())
	if err != nil {
		return fmt.Errorf("进入维护使能 (0xf001) 失败: %w", err)
	}
	if !openRes.OK {
		return fmt.Errorf("进入维护使能 (0xf001) 被拒绝: %s", openRes.String())
	}
	alreadyOpen := len(openRes.Params) > 0 && uint16(openRes.Params[0]) == ptp.RCSessionAlreadyOpen
	if !alreadyOpen {
		defer func() {
			_, _ = sess.Exec(b.AreaClose())
		}()
	}
	return fn()
}

// ExecCommand executes a single command, automatically wrapping 0x94xx subcodes
// in 0xf001..0xf002 when autoMaint is true.
func ExecCommand(sess Session, b *cmds.Builder, c cmds.Command, autoMaint bool) (Result, error) {
	if r, blocked := Refused(c); blocked {
		return r, nil
	}
	if !autoMaint || !cmds.NeedsMaint(c) {
		return sess.Exec(c)
	}
	var out Result
	err := ExecWithMaint(sess, b, true, func() error {
		var execErr error
		out, execErr = sess.Exec(c)
		return execErr
	})
	return out, err
}

// Transport enumerates and opens devices.
type Transport interface {
	Name() string
	Enumerate() ([]Device, error)
	Open(id string) (Session, error)
}

// ---------------- null transport ----------------

// NullTransport records commands and answers RC_OK. It exists so the UI and the
// self-test can run with no camera attached.
type NullTransport struct {
	Sent []cmds.Command
}

func (n *NullTransport) Name() string { return "null" }

func (n *NullTransport) Enumerate() ([]Device, error) { return nil, nil }

func (n *NullTransport) Open(string) (Session, error) { return &nullSession{n}, nil }

type nullSession struct{ t *NullTransport }

func (s *nullSession) Exec(c cmds.Command) (Result, error) {
	if r, blocked := Refused(c); blocked {
		return r, nil
	}
	s.t.Sent = append(s.t.Sent, c)
	resp := ptp.ResponseOK(c.Wire.Code, c.Wire.TransID)
	return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
		Containers: []ptp.Container{c.Wire, resp}, Note: "recorded"}, nil
}

func (s *nullSession) Close() error { return nil }

// ---------------- simulated camera (Z8 v3.12 protocol model) ----------------

// SimTransport is a deterministic virtual Z8 camera used by self-tests and CLI/UI
// offline workflows. It enforces Z8 v3.12's 0xF001 maintenance gate (0xA004),
// dual-layer [outer=0x2001, r1=status] responses, 0x94FD/0x94FE/0x94FF direction
// rules, 0xF032/0xF033 64-bit bounded R/W + 5-rule denylist (0x201D), and
// 0x1015/0x1016 DeviceProp reads/writes.
type SimTransport struct {
	Model        string
	Serial       string
	FirmwareVer  string
	Clock        string
	USBSpeed     byte
	EnforceMaint bool
	RID08VA      uint64 // simulated heap address of RID 0x08 (Rule 5 dynamic denylist)
	Memory       map[string][]byte
	AreaBytes    map[uint32][]byte
	AddrPages    map[uint64][]byte // 4 KiB sparse pages for 0xF032/0xF033
	ErrLog       []byte
	ShutterCount uint32
	Commands     []cmds.Command
}

// NewSim builds a simulated Z8 camera with deterministic area and VA contents.
func NewSim() *SimTransport {
	mem := map[string][]byte{}
	for i, name := range []string{"ICU_EEPROM", "ICU_F_ROM1", "ICU_F_ROM2", "ICU_MDT",
		"ICU_RAM", "ICU_ADJUST_INFO", "MPU_EEPROM", "MPU_F_ROM"} {
		buf := make([]byte, 256)
		for j := range buf {
			buf[j] = byte(i*31 + j*7)
		}
		mem[name] = buf
	}
	areas := map[uint32][]byte{
		0xf006: {0x09, 0x19}, // Z8 RID 0x4C [dest=0x09 CN, wireless=0x19] (wire f141)
	}
	for _, id := range []uint32{0xf021, 0xf025, 0xf029, 0xf02d, 0xf03a, 0xf03d, 0xf040, 0xf044} {
		sz := 0x400
		if id == 0xf02d {
			sz = 0x45a
		}
		buf := make([]byte, sz)
		for j := range buf {
			buf[j] = byte((int(id) + j*13 + 5) & 0xff)
		}
		if id == 0xf025 && len(buf) >= 7 {
			copy(buf[:7], "6000001") // Z8 RID 0x3D serial number at Adjust_Info +0x00
		}
		areas[id] = buf
	}
	errLog := make([]byte, 0x3c)
	copy(errLog[:4], []byte{0x01, 0x00, 0x12, 0x34})

	sim := &SimTransport{
		Model:        "Z 8",
		Serial:       "6000001",
		FirmwareVer:  "Ver.3.12",
		Clock:        "20261122T120000",
		USBSpeed:     2, // USB 3.0 SuperSpeed
		EnforceMaint: true,
		RID08VA:      0x0a04800000,
		Memory:       mem,
		AreaBytes:    areas,
		AddrPages:    map[uint64][]byte{},
		ErrLog:       errLog,
		ShutterCount: 42877,
	}
	// Seed deterministic bytes in LPDDR4X (.data @ 0x0a02808000), OCSRAM (@ 0x08200000), and OCROM (@ 0x08000000).
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0xa0 + i)
	}
	sim.writeVA(0x0a02808000, seed)
	sim.writeVA(0x0008200000, []byte("Z8-OCSRAM-SIM"))
	sim.writeVA(0x0008000000, []byte("SC2007-OCROM"))
	return sim
}

func (s *SimTransport) pageOf(pageBase uint64) []byte {
	p, ok := s.AddrPages[pageBase]
	if !ok {
		p = make([]byte, 4096)
		for i := range p {
			p[i] = byte(((pageBase >> 12) + uint64(i*7+3)) & 0xff)
		}
		s.AddrPages[pageBase] = p
	}
	return p
}

func (s *SimTransport) readVA(addr uint64, length uint32) []byte {
	out := make([]byte, length)
	for i := uint32(0); i < length; i++ {
		cur := addr + uint64(i)
		page := s.pageOf(cur & ^uint64(4095))
		out[i] = page[cur&4095]
	}
	return out
}

func (s *SimTransport) writeVA(addr uint64, data []byte) {
	for i, b := range data {
		cur := addr + uint64(i)
		page := s.pageOf(cur & ^uint64(4095))
		page[cur&4095] = b
	}
}

func (s *SimTransport) isDenylisted(addr uint64, length uint32) bool {
	if length == 0 || length > opcode.MaxAddrTransfer {
		return true
	}
	end := addr + uint64(length) - 1
	if end < addr {
		return true
	}
	if opcode.CheckZ8Denylist(addr, length) != nil {
		return true
	}
	// Rule 5: dynamic heap mirror of RID 0x08 (0x45a bytes).
	if s.RID08VA != 0 && addr <= s.RID08VA+0x45a-1 && end >= s.RID08VA {
		return true
	}
	return false
}

func (s *SimTransport) Name() string { return "sim" }

func (s *SimTransport) Enumerate() ([]Device, error) {
	return []Device{{ID: `\\?\usb#vid_04b0&pid_0451#` + s.Serial, Name: "simulated Nikon " + s.Model}}, nil
}

func (s *SimTransport) Open(string) (Session, error) { return &simSession{t: s}, nil }

type simSession struct {
	t         *SimTransport
	maintOpen bool
}

func (s *simSession) Close() error {
	// Z8 clears 0x0a047d9fc8 automatically on session close / USB reset.
	s.maintOpen = false
	return nil
}

func (s *simSession) ReadDeviceSummary() (DeviceSummary, error) {
	return DeviceSummary{
		Manufacturer:    "Nikon Corporation",
		Model:           s.t.Model,
		SerialNumber:    s.t.Serial,
		FirmwareVersion: s.t.FirmwareVer,
		FriendlyName:    s.t.Model,
		BatteryLevel:    100,
	}, nil
}

func outboundData(c cmds.Command) []byte {
	if len(c.Data) > 0 {
		return c.Data
	}
	return c.Wire.Payload
}

func mapWriteToReadArea(writeSub uint32) uint32 {
	if writeSub == 0xf004 {
		return 0xf006
	}
	if a, ok := opcode.AreaBySubcode(writeSub); ok && a.AreaID != 0 {
		return a.AreaID
	}
	return writeSub
}

func (s *simSession) outerFail(c cmds.Command, rc uint16, note string) (Result, error) {
	resp := ptp.NewResponse(rc, c.Wire.TransID)
	return Result{
		OK: false, Code: rc, Containers: []ptp.Container{c.Wire, resp}, Note: note,
	}, nil
}

func (s *simSession) innerFail(c cmds.Command, r1 uint16, note string) (Result, error) {
	params := []uint32{uint32(r1), 0, 0, 0, 0}
	resp := ptp.NewResponse(ptp.RCOK, c.Wire.TransID, params...)
	return Result{
		OK: false, Code: r1, Params: params, Containers: []ptp.Container{c.Wire, resp}, Note: note,
	}, nil
}

func (s *simSession) Exec(c cmds.Command) (Result, error) {
	if r, blocked := Refused(c); blocked {
		return r, nil
	}
	s.t.Commands = append(s.t.Commands, c)
	code := c.Wire.Code
	tid := c.Wire.TransID
	payload := outboundData(c)

	if code == ptp.OCCloseSession {
		s.maintOpen = false
		resp := ptp.ResponseOK(code, tid)
		return Result{OK: true, Code: ptp.RCOK, Containers: []ptp.Container{c.Wire, resp}, Note: "sim session closed (maint cleared)"}, nil
	}

	// Z8 0x94FD / 0x94FE / 0x94FF maintenance family simulation.
	if ptp.IsMemoryFamily(code) {
		if len(c.Wire.Params) != 5 {
			return s.outerFail(c, ptp.RCParameterNotSupported, "sim: 0x94xx requires 5 parameter words")
		}
		p := c.Wire.Params
		sub := p[0]

		switch code {
		case 0x94fd:
			if len(payload) > 0 {
				return s.outerFail(c, ptp.RCOperationNotSupported, "sim: 0x94fd is strictly no-data")
			}
		case 0x94fe:
			if len(payload) == 0 {
				return s.outerFail(c, ptp.RCIncompleteTransfer, "sim: 0x94fe requires Data-Out payload")
			}
		case 0x94ff:
			if len(payload) > 0 {
				return s.outerFail(c, ptp.RCOperationNotSupported, "sim: 0x94ff is Data-In read")
			}
		default:
			return s.outerFail(c, ptp.RCOperationNotSupported, "sim: unsupported 0x94xx opcode")
		}

		// 0xF001: enter maintenance mode.
		if code == 0x94fd && sub == opcode.SubcodeMaintOpen {
			if s.maintOpen {
				params := []uint32{uint32(ptp.RCSessionAlreadyOpen), 0, 0, 0, 0}
				resp := ptp.NewResponse(ptp.RCOK, tid, params...)
				return Result{OK: true, Code: ptp.RCOK, Params: params,
					Containers: []ptp.Container{c.Wire, resp}, Note: "sim maint already open (r1=0x201e)"}, nil
			}
			s.maintOpen = true
			resp := ptp.ResponseOK(code, tid)
			return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
				Containers: []ptp.Container{c.Wire, resp}, Note: "sim maint enabled (0xf001)"}, nil
		}

		// Z8 0x407fe27c gate: all other 181 subcodes require 0xF001 enabled -> outer 0xA004.
		if s.t.EnforceMaint && !s.maintOpen {
			return s.outerFail(c, ptp.RCNikonInvalidStatus, "sim: 0xf001 maintenance not enabled -> 0xa004")
		}

		// 0xF002: exit maintenance mode.
		if code == 0x94fd && sub == opcode.SubcodeMaintClose {
			s.maintOpen = false
			resp := ptp.ResponseOK(code, tid)
			return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
				Containers: []ptp.Container{c.Wire, resp}, Note: "sim maint closed (0xf002)"}, nil
		}

		// 0xF032: bounded 64-bit address read.
		if sub == opcode.SubcodeAddrRead {
			if code != 0x94ff {
				return s.outerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf032 only registered on 0x94ff")
			}
			addr := uint64(p[1]) | (uint64(p[2]) << 32)
			byteLen := p[3]
			if s.t.isDenylisted(addr, byteLen) {
				return s.innerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf032 rejected by 0x40800918 denylist/len -> r1=0x201d")
			}
			data := s.t.readVA(addr, byteLen)
			dCont := ptp.NewData(code, tid, data)
			resp := ptp.ResponseOK(code, tid)
			return Result{OK: true, Code: ptp.RCOK, Params: resp.Params, Data: data,
				Containers: []ptp.Container{c.Wire, dCont, resp},
				Note: fmt.Sprintf("sim 0xf032 read [0x%010x,+0x%x)", addr, byteLen)}, nil
		}

		// 0xF033: bounded 64-bit address write.
		if sub == opcode.SubcodeAddrWrite {
			if code != 0x94fe {
				return s.outerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf033 only registered on 0x94fe")
			}
			addr := uint64(p[1]) | (uint64(p[2]) << 32)
			byteLen := p[3]
			if uint32(len(payload)) != byteLen || s.t.isDenylisted(addr, byteLen) {
				return s.innerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf033 rejected by 0x40800918 denylist/len -> r1=0x201d")
			}
			s.t.writeVA(addr, payload)
			params := []uint32{uint32(ptp.RCOK), byteLen, 0, 0, 0}
			dCont := ptp.NewData(code, tid, payload)
			resp := ptp.NewResponse(ptp.RCOK, tid, params...)
			return Result{OK: true, Code: ptp.RCOK, Params: params,
				Containers: []ptp.Container{c.Wire, dCont, resp},
				Note: fmt.Sprintf("sim 0xf033 wrote %dB @ 0x%010x", byteLen, addr)}, nil
		}

		// Remaining 0x94FD control/flush/clear subcodes.
		if code == 0x94fd {
			if sub == opcode.SubcodeErrLogClear {
				for i := range s.t.ErrLog {
					s.t.ErrLog[i] = 0
				}
			}
			resp := ptp.ResponseOK(code, tid)
			return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
				Containers: []ptp.Container{c.Wire, resp},
				Note: fmt.Sprintf("sim 0x94fd sub=0x%04x ok", sub)}, nil
		}

		// Remaining 0x94FE area writes.
		if code == 0x94fe {
			if sub == 0xf004 {
				// Z8 v3.12 0x407fecfc / 0x407fed60: params=[0xf004, 4, p3(<2), 0, 0],
				// payload=[dest(<0x0b), wireless, 0, 0]. Auto-flushes RID 0x4C and resets RID 0x08 defaults.
				if p[1] != 4 || p[2] >= 2 || len(payload) < 2 || payload[0] > 0x0a || !cmds.ValidZ8WirelessCode(payload[1]) {
					return s.innerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf004 requires p2=4, p3<2, dest<=0x0a, valid wireless")
				}
				cur := s.t.AreaBytes[0xf006]
				if len(cur) < 4 {
					grown := make([]byte, 4)
					copy(grown, cur)
					cur = grown
				}
				cur[0] = payload[0]
				cur[1] = payload[1]
				if len(payload) >= 4 {
					cur[2] = payload[2]
					cur[3] = payload[3]
				}
				s.t.AreaBytes[0xf006] = cur
				// Real 0x40d714f0 resets RID 0x08 mirror to factory defaults (RID 0x08[0x10] = 0).
				if rid08, ok := s.t.AreaBytes[0xf02d]; ok && len(rid08) > 0x10 {
					rid08[0x10] = 0
				}
				dCont := ptp.NewData(code, tid, payload)
				resp := ptp.ResponseOK(code, tid)
				return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
					Containers: []ptp.Container{c.Wire, dCont, resp},
					Note: fmt.Sprintf("sim 0x94fe/0xf004 dest=0x%02x wireless=0x%02x p3=%d", cur[0], cur[1], p[2])}, nil
			}
			if sub == 0xf005 {
				cur := s.t.AreaBytes[0xf006]
				if len(cur) < 4 {
					grown := make([]byte, 4)
					copy(grown, cur)
					cur = grown
				}
				cur[1] = byte(p[1] & 0xff)
				s.t.AreaBytes[0xf006] = cur
				dCont := ptp.NewData(code, tid, payload)
				resp := ptp.ResponseOK(code, tid)
				return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
					Containers: []ptp.Container{c.Wire, dCont, resp},
					Note: fmt.Sprintf("sim 0x94fe/0xf005 wireless=0x%02x", cur[1])}, nil
			}
			if sub == 0xf02a && p[3] != 3 {
				return s.innerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf02a requires flags=3")
			}
			key := mapWriteToReadArea(sub)
			off := int(p[1])
			cur := s.t.AreaBytes[key]
			if off+len(payload) > len(cur) {
				grown := make([]byte, off+len(payload))
				copy(grown, cur)
				cur = grown
			}
			copy(cur[off:], payload)
			s.t.AreaBytes[key] = cur
			if key == 0xf025 && off == 0 && len(payload) >= 7 {
				s.t.Serial = string(payload[:7])
			}
			dCont := ptp.NewData(code, tid, payload)
			resp := ptp.ResponseOK(code, tid)
			return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
				Containers: []ptp.Container{c.Wire, dCont, resp},
				Note: fmt.Sprintf("sim area write 0x%04x %dB", sub, len(payload))}, nil
		}

		// Remaining 0x94FF reads.
		if sub == 0xf029 && p[3] != 3 {
			return s.innerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf029 requires flags=3")
		}
		var out []byte
		switch sub {
		case opcode.SubcodeVersionRead:
			out = make([]byte, 0x80)
			verByRec := map[uint32]string{
				1: s.t.Model, 2: "010100", 3: "010000", 4: "031200",
				5: "030000", 6: "002", 8: "020100", 9: "010100", 12: "031200",
			}
			if v, ok := verByRec[p[1]]; ok {
				copy(out, v)
			} else {
				copy(out, "SIM-VER")
			}
		case opcode.SubcodeErrLogRead:
			n := int(p[2])
			if n <= 0 || n > len(s.t.ErrLog) {
				n = len(s.t.ErrLog)
			}
			out = append([]byte(nil), s.t.ErrLog[:n]...)
		case 0xf046:
			var b4 [4]byte
			binary.LittleEndian.PutUint32(b4[:], s.t.ShutterCount)
			out = b4[:]
		case 0xf04a:
			// Z8 v3.12 fcn.40802820 -> fcn.41017e54 requires p2 == 0x38 (56B: 52B RID 0x4A + 4B RID 0x4B).
			if p[1] != 0x38 {
				return s.innerFail(c, ptp.RCInvalidDevicePropValue, "sim: 0xf04a requires p2=0x38")
			}
			out = make([]byte, 0x38)
		case opcode.SubcodeTempRead:
			out = make([]byte, 40)
			binary.BigEndian.PutUint16(out[0:], 0x2e17) // 46.09 °C
			binary.BigEndian.PutUint16(out[2:], 0x2c31) // 44.19 °C
			binary.BigEndian.PutUint16(out[4:], 0x28b3) // 40.70 °C
			binary.BigEndian.PutUint16(out[10:], 0x2c33)
		default:
			requested := int(p[2])
			if requested == 0 {
				requested = 40
			} else if requested > 0x8000 {
				requested = 0x8000
			}
			off := int(p[1])
			out = make([]byte, requested)
			if backing, ok := s.t.AreaBytes[sub]; ok && off < len(backing) {
				copy(out, backing[off:])
			} else {
				for i := range out {
					out[i] = byte((off + i*13 + 5) & 0xff)
				}
			}
		}
		dCont := ptp.NewData(code, tid, out)
		resp := ptp.ResponseOK(code, tid)
		return Result{OK: true, Code: ptp.RCOK, Params: resp.Params, Data: out,
			Containers: []ptp.Container{c.Wire, dCont, resp},
			Note: fmt.Sprintf("sim 0x94ff sub=0x%04x %dB", sub, len(out))}, nil
	}

	// Standard & non-0x94xx commands.
	switch code {
	case ptp.OCGetDeviceInfo:
		data := []byte(fmt.Sprintf("Model=%s;FW=%s;Serial=%s;Transport=sim", s.t.Model, s.t.FirmwareVer, s.t.Serial))
		resp := ptp.ResponseOK(code, tid)
		return Result{OK: true, Code: ptp.RCOK, Data: data,
			Containers: []ptp.Container{c.Wire, ptp.NewData(code, tid, data), resp}, Note: "sim device info"}, nil
	case ptp.OCGetDevicePropDesc:
		data := []byte{0x01, 0x50, 0x02, 0x00, 0x00, 100, 100, 0x01, 1, 100, 1}
		resp := ptp.ResponseOK(code, tid)
		return Result{OK: true, Code: ptp.RCOK, Data: data,
			Containers: []ptp.Container{c.Wire, ptp.NewData(code, tid, data), resp}, Note: "sim prop desc"}, nil
	case ptp.OCGetDevicePropValue:
		var prop uint32
		if len(c.Wire.Params) > 0 {
			prop = c.Wire.Params[0]
		}
		var data []byte
		switch prop {
		case ptp.PropUSBSpeed:
			data = []byte{s.t.USBSpeed}
		case ptp.PropDateTime:
			data = ptp.EncodePTPString(s.t.Clock)
		case ptp.PropAuthor:
			data = ptp.EncodePTPString("SIM AUTHOR")
		case ptp.PropCopyright:
			data = ptp.EncodePTPString("SIM")
		default:
			data = []byte{1}
		}
		resp := ptp.ResponseOK(code, tid)
		return Result{OK: true, Code: ptp.RCOK, Data: data,
			Containers: []ptp.Container{c.Wire, ptp.NewData(code, tid, data), resp},
			Note: fmt.Sprintf("sim prop 0x%04x (%dB)", prop, len(data))}, nil
	case ptp.OCSetDevicePropValue:
		if len(c.Wire.Params) == 0 {
			return s.outerFail(c, ptp.RCParameterNotSupported, "sim: 0x1016 missing prop code")
		}
		prop := c.Wire.Params[0]
		switch prop {
		case ptp.PropUSBSpeed:
			return s.outerFail(c, ptp.RCAccessDenied, "sim: 0xd10c USBSpeed is read-only")
		case ptp.PropDateTime:
			str, err := ptp.DecodePTPString(payload)
			if err != nil || len(str) < 15 || strings.Contains(str, "\"") || str[8] != 'T' {
				return s.outerFail(c, ptp.RCInvalidDevicePropValue, "sim: invalid 0x5011 PTP DateTime string")
			}
			s.t.Clock = str
		case ptp.PropResetMovieShootMenu, ptp.PropResetShootingMenu,
			ptp.PropResetWhiteBalance, ptp.PropResetCustomSettings, ptp.PropResetMovieWB:
			if len(payload) != 1 || payload[0] != 1 {
				return s.outerFail(c, ptp.RCInvalidDevicePropValue, "sim: d0xx reset expects 1B {0x01}")
			}
		}
		resp := ptp.ResponseOK(code, tid)
		return Result{OK: true, Code: ptp.RCOK,
			Containers: []ptp.Container{c.Wire, ptp.NewData(code, tid, payload), resp},
			Note: fmt.Sprintf("sim set prop 0x%04x", prop)}, nil
	}

	resp := ptp.ResponseOK(code, tid)
	return Result{OK: true, Code: ptp.RCOK, Params: resp.Params,
		Containers: []ptp.Container{c.Wire, resp}, Note: "sim ack"}, nil
}

// ---------------- replay transport ----------------

// ReplayTransport replays a recorded container log (one hex container per
// line). Commands must match exactly; recorded data and response status are
// returned instead of a synthetic success.
type ReplayTransport struct {
	Log []string
	pos int
}

// LoadReplay reads and validates a replay log. Blank lines and lines beginning
// with '#' are ignored; every other line must be one complete PTP container.
func LoadReplay(path string) (*ReplayTransport, error) {
	r := &ReplayTransport{}
	if err := r.Load(path); err != nil {
		return nil, err
	}
	return r, nil
}

// Load replaces the transport's log and rewinds it.
func (r *ReplayTransport) Load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("replay: open log: %w", err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 16<<20)
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := hex.DecodeString(line)
		if err != nil {
			return fmt.Errorf("replay: line %d: invalid hex: %w", lineNo, err)
		}
		if _, err := ptp.Decode(raw); err != nil {
			return fmt.Errorf("replay: line %d: %w", lineNo, err)
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("replay: read log: %w", err)
	}
	if len(lines) == 0 {
		return fmt.Errorf("replay: log has no containers")
	}
	r.Log = lines
	r.pos = 0
	return nil
}

func (r *ReplayTransport) Name() string { return "replay" }

func (r *ReplayTransport) Enumerate() ([]Device, error) {
	return []Device{{ID: "replay0", Name: "replay log (open with a path to load)"}}, nil
}

func (r *ReplayTransport) Open(id string) (Session, error) {
	if id != "" && id != "replay0" {
		if err := r.Load(id); err != nil {
			return nil, err
		}
	}
	return &replaySession{r}, nil
}

type replaySession struct{ t *ReplayTransport }

func (s *replaySession) Close() error { return nil }

func (s *replaySession) peeksMaintOpen() bool {
	c, err := s.container(s.t.pos)
	if err != nil {
		return false
	}
	return c.Type == ptp.TypeCommand && c.Code == 0x94fd && len(c.Params) > 0 && c.Params[0] == opcode.SubcodeMaintOpen
}

func (s *replaySession) container(index int) (ptp.Container, error) {
	if index >= len(s.t.Log) {
		return ptp.Container{}, fmt.Errorf("replay: log ended at container %d", index+1)
	}
	raw, err := hex.DecodeString(s.t.Log[index])
	if err != nil {
		return ptp.Container{}, fmt.Errorf("replay: container %d: %w", index+1, err)
	}
	c, err := ptp.Decode(raw)
	if err != nil {
		return ptp.Container{}, fmt.Errorf("replay: container %d: %w", index+1, err)
	}
	return c, nil
}

func (s *replaySession) Exec(c cmds.Command) (Result, error) {
	if r, blocked := Refused(c); blocked {
		return r, nil
	}
	step := s.t.pos
	recorded, err := s.container(step)
	if err != nil {
		return Result{}, err
	}
	if !bytes.Equal(recorded.Encode(), c.Wire.Encode()) {
		return Result{}, fmt.Errorf("replay: container %d command mismatch: got %s, want %s",
			step+1, c.Wire.Describe(), recorded.Describe())
	}
	res := Result{Containers: []ptp.Container{recorded}}
	next := step + 1
	var phase []byte
	for next < len(s.t.Log) {
		data, err := s.container(next)
		if err != nil {
			return Result{}, err
		}
		if data.Type != ptp.TypeData {
			break
		}
		if data.TransID != c.Wire.TransID || data.Code != c.Wire.Code {
			return Result{}, fmt.Errorf("replay: container %d data does not match command", next+1)
		}
		phase = append(phase, data.Payload...)
		res.Containers = append(res.Containers, data)
		next++
	}
	outbound := outboundData(c)
	if len(outbound) > 0 {
		if !bytes.Equal(phase, outbound) {
			return Result{}, fmt.Errorf("replay: write data mismatch at transaction %d", step+1)
		}
	} else {
		res.Data = phase
	}
	resp, err := s.container(next)
	if err != nil {
		return Result{}, err
	}
	if resp.Type != ptp.TypeResponse || resp.TransID != c.Wire.TransID {
		return Result{}, fmt.Errorf("replay: container %d is not the matching response", next+1)
	}
	res.Containers = append(res.Containers, resp)
	res.Params = append([]uint32(nil), resp.Params...)
	eff, ok := ptp.CheckResponse(c.Wire.Code, resp.Code, resp.Params, cmds.IsMaintOpen(c))
	res.OK = ok
	if ok {
		res.Code = resp.Code
	} else {
		res.Code = eff
	}
	res.Note = fmt.Sprintf("replay step %d", step+1)
	s.t.pos = next + 1
	return res, nil
}

// ---------------- registry ----------------

// Registry lists the transports available in this build.
func Registry() map[string]Transport {
	out := map[string]Transport{
		"null":   &NullTransport{},
		"ptpip":  NewPTPIP(""),
		"sim":    NewSim(),
		"replay": &ReplayTransport{},
	}
	if t := platformTransport(); t != nil {
		out[t.Name()] = t
		if t.Name() != "wpd" {
			out["wpd"] = t
		}
	}
	for name, t := range extraPlatformTransports() {
		out[name] = t
	}
	return out
}

// Names returns the sorted transport names (for the UI).
func Names() []string {
	reg := Registry()
	out := make([]string, 0, len(reg))
	for k := range reg {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
