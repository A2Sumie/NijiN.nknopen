// Package cmds builds device commands from the recorded protocol shapes.
//
// Every command carries three views:
//
//	Ctor  — the recorded constructor call shape (constructor id, opcode, argc,
//	        ECX and stack pushes) exactly as captured in the opcode dataset;
//	Msg   — the WPD MTP extension envelope (property keys + transfer flow);
//	Wire  — the PTP/MTP container used by raw / replay transports.
//
// Feature-level helpers map one-to-one onto the original tool's buttons; the
// confidence grade and evidence anchor travel with the command so the UI can
// show what is proven and what stays parameterised.
package cmds

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"nknopen/internal/opcode"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
)

// CtorCall is the recorded command-constructor call shape.
type CtorCall struct {
	Ctor   string
	Opcode uint16
	Argc   uint32
	Ecx    uint32
	Pushes []uint32
}

// Command is one fully-specified device command.
type Command struct {
	Name   string
	Desc   string
	Danger bool // requires explicit confirmation
	Grade  string
	Anchor string

	// Refused marks a fail-safe block: the command is built for display and
	// logging but must never reach the wire (unknown write domain, invalid input,
	// or an explicitly unimplemented flow).
	Refused      bool
	RefuseReason string

	Ctor CtorCall
	Msg  propkey.Message
	Wire ptp.Container
	Data []byte
}

// Blocked returns the refusal reason of a blocked command ("" when sendable).
func (c Command) Blocked() string {
	if c.Refused {
		return c.RefuseReason
	}
	return ""
}

// IsMaintOpen reports whether c is 0x94fd [0xf001, ...] (enter maintenance mode).
func IsMaintOpen(c Command) bool {
	return c.Wire.Code == 0x94fd && len(c.Wire.Params) > 0 && c.Wire.Params[0] == opcode.SubcodeMaintOpen
}

// IsMaintClose reports whether c is 0x94fd [0xf002, ...] (exit maintenance mode).
func IsMaintClose(c Command) bool {
	return c.Wire.Code == 0x94fd && len(c.Wire.Params) > 0 && c.Wire.Params[0] == opcode.SubcodeMaintClose
}

// NeedsMaint reports whether c belongs to the 0x94xx maintenance family and
// requires 0x94fd [0xf001,0,0,0,0] to be active beforehand (otherwise Z8
// rejects the subcode at 0x407fe27c with 0xa004).
func NeedsMaint(c Command) bool {
	return !c.Refused && ptp.IsMemoryFamily(c.Wire.Code) && !IsMaintOpen(c) && !IsMaintClose(c)
}

// Builder produces commands with monotonically increasing transaction ids.
type Builder struct {
	tid uint32
}

func (b *Builder) next() uint32 { b.tid++; return b.tid }

// Wire builds the PTP container for a command and its optional data phase.
func (b *Builder) wire(code uint16, params []uint32, data []byte) ptp.Container {
	c := ptp.NewCommand(code, b.next(), params...)
	if len(data) > 0 {
		c.Payload = data
	}
	return c
}

// fromCard assembles a command from an opcode card plus recorded call shape.
func (b *Builder) fromCard(name, desc string, code uint16, ecx uint32, pushes []uint32,
	data []byte, danger bool) Command {
	card, _ := opcode.ByCode(code)
	argc := uint32(card.Argc)
	msg := propkey.Message{Opcode: code, Params: pushes}
	switch card.Dir {
	case opcode.DirRead:
		msg = propkey.DataToRead(code, uint64(len(data)), pushes...)
	case opcode.DirWrite:
		msg = propkey.DataToWrite(code, data, pushes...)
	default:
		msg = propkey.NoDataPhase(code, pushes...)
	}
	// PTP container parameters: the container carries the parameter words; the
	// area id travels as ECX in the recorded shape and as the first parameter
	// word on the wire (both are recorded forms, see docs/PROTOCOL.md).
	params := append([]uint32(nil), pushes...)
	if card.Dir == opcode.DirSession {
		params = []uint32{1} // d0xx parameter block = u32 1 (recorded)
	}
	return Command{
		Name: name, Desc: desc, Danger: danger, Grade: card.Grade, Anchor: card.Anchor,
		Ctor: CtorCall{Ctor: card.Ctor, Opcode: code, Argc: argc, Ecx: ecx, Pushes: pushes},
		Msg:  msg,
		Wire: b.wire(code, params, data),
		Data: data,
	}
}

// ---------------- session ----------------

// OpenSession issues the standard PTP OpenSession command.
func (b *Builder) OpenSession(sessionID uint32) Command {
	return Command{
		Name: "open_session", Desc: "打开 PTP 会话", Grade: "A", Anchor: "PTP spec / 0x49e4e0",
		Wire: b.wire(ptp.OCOpenSession, []uint32{sessionID}, nil),
		Msg:  propkey.NoDataPhase(ptp.OCOpenSession, sessionID),
	}
}

// CloseSession issues the standard PTP CloseSession command.
func (b *Builder) CloseSession(sessionID uint32) Command {
	return Command{
		Name: "close_session", Desc: "关闭 PTP 会话", Grade: "A", Anchor: "PTP spec / 0x49e61c",
		Wire: b.wire(ptp.OCCloseSession, []uint32{sessionID}, nil),
		Msg:  propkey.NoDataPhase(ptp.OCCloseSession, sessionID),
	}
}

// GetDeviceInfo issues the standard PTP GetDeviceInfo command.
func (b *Builder) GetDeviceInfo() Command {
	return Command{
		Name: "device_info", Desc: "设备信息（PTP 标准）", Grade: "A", Anchor: "PTP spec",
		Wire: b.wire(ptp.OCGetDeviceInfo, nil, nil),
		Msg:  propkey.DataToRead(ptp.OCGetDeviceInfo, 0),
	}
}

// ---------------- memory areas (0x94xx family) ----------------
//
// Wire parameter block of the 0x94xx family (grade A: real-link capture, 32-byte
// command container = 12-byte header + exactly 5 parameter words):
//
//	[area, addr/记录号, len, flags, 0]
//
// word2 is a linear byte offset for the flat areas and a record selector for
// the record-addressed areas (0xf003 版本记录 / 0xf271 温度记录 / 0xf046 计数);
// word3 is the byte length (len=0 = whole record); word4 is an area-dependent
// mode word (0xf029 uses 3, every other recorded area uses 0).
//
// The earlier 6-word transcription [area, flag, addr, len, 0, 0] was wrong on
// both counts (one word too many, flag/addr swapped). The constructor call
// record at 0x49fa86 pushes one trailing zero that never reaches the container.

// MemRead builds a memory-area read (0x94ff) with the recorded 5-word block.
func (b *Builder) MemRead(areaID, addr, length, flags uint32) Command {
	params := []uint32{areaID, addr, length, flags, 0}
	where := "字节"
	if opcode.RecordArea[areaID] {
		where = "记录"
	}
	c := b.fromCard("mem_read", fmt.Sprintf("读内存区 0x%04x %s 0x%08x 长 0x%x flags=%d",
		areaID, where, addr, length, flags), 0x94ff, 0, params, nil, false)
	c.Msg = propkey.DataToRead(0x94ff, uint64(length), params...)
	return c
}

// MemWrite builds a memory-area write (0x94fe) with its Data-Out phase.
// Note: 0x94fe is the verified Data-Out opcode (Z8 0x02987860, ctor #6 0x47f348);
// 0x94fd is strictly No-Data control/flush. Area 0xf02a (ICU_SZ_INFO) requires flags=3.
func (b *Builder) MemWrite(areaID, addr, flags uint32, data []byte) Command {
	if areaID == 0xf02a && flags == 0 {
		flags = 3
	}
	params := []uint32{areaID, addr, uint32(len(data)), flags, 0}
	c := b.fromCard("mem_write", fmt.Sprintf("写内存区 0x%04x [0x%08x,+0x%x) flags=%d",
		areaID, addr, len(data), flags), 0x94fe, areaID, params, data, true)
	c.Msg = propkey.DataToWrite(0x94fe, data, params...)
	return guardRestrictedMemWrite(areaID, c)
}

// MemAreaCtrl builds the no-data area-control form of 0x94fd: a 5-word block
// [ctrl,0,0,0,0] and no data phase (grade A: real-link capture + Z8 0x02987820).
func (b *Builder) MemAreaCtrl(ctrl uint32) Command {
	return b.MemAreaCtrlParam(ctrl, 0)
}

// MemAreaCtrlParam builds a 0x94fd no-data control/flush command [ctrl, p2, 0, 0, 0].
func (b *Builder) MemAreaCtrlParam(ctrl, p2 uint32) Command {
	params := []uint32{ctrl, p2, 0, 0, 0}
	c := b.fromCard("mem_area_ctrl", fmt.Sprintf("维护控制 0x%x p2=0x%x（0x94fd 无数据相）", ctrl, p2),
		0x94fd, ctrl, params, nil, false)
	c.Msg = propkey.NoDataPhase(0x94fd, params...)
	return guardRestrictedMemCtrl(ctrl, c)
}

// AreaOpen opens the maintenance/readout state (0x94fd [0xf001,0,0,0,0]).
func (b *Builder) AreaOpen() Command {
	c := b.MemAreaCtrl(opcode.SubcodeMaintOpen)
	c.Name = "area_open"
	c.Desc = "开区/进入维护使能态（0x94fd/0xf001）"
	c.Grade = "A"
	c.Anchor = "wire f71/f187/f1615; Z8 0x407fe53c"
	return c
}

// AreaClose closes the maintenance/readout state (0x94fd [0xf002,0,0,0,0]).
func (b *Builder) AreaClose() Command {
	c := b.MemAreaCtrl(opcode.SubcodeMaintClose)
	c.Name = "area_close"
	c.Desc = "关区/退出维护使能态（0x94fd/0xf002）"
	c.Grade = "A"
	c.Anchor = "wire f183/f1611/f3039; Z8 0x407fe734"
	return c
}

// AreaFlush builds the SNOR commit/flush command (0x94fd [flushID, p2, 0, 0, 0]).
func (b *Builder) AreaFlush(flushID, p2 uint32) Command {
	c := b.MemAreaCtrlParam(flushID, p2)
	c.Name = fmt.Sprintf("area_flush.0x%04x", flushID)
	c.Desc = fmt.Sprintf("提交校准区至 SNOR（0x94fd [0x%04x, 0x%x, 0, 0, 0]）", flushID, p2)
	c.Danger = true
	c.Grade = "A"
	c.Anchor = "0x49f076..0x49f226; Z8 0x440ec590"
	return c
}

// MemCommit resolves an area's read or write subcode to its verified 0x94fd SNOR
// flush subcode (replacing the old bogus 0x90c0 InitiateCapture mapping).
func (b *Builder) MemCommit(areaID uint32) Command {
	if flushID, p2, ok := opcode.FlushForArea(areaID); ok {
		c := b.AreaFlush(flushID, p2)
		c.Name = "mem_commit"
		return c
	}
	c := b.MemAreaCtrl(0)
	c.Name = "mem_commit"
	c.Danger = true
	return reject(c, fmt.Sprintf("区 0x%04x 无已闭环的 0x94fd SNOR Flush 子码（旧版 0x90c0 实为拍摄快门，已拦截）", areaID))
}

// MemClear sends a 0x94fd no-data control subcode.
func (b *Builder) MemClear(subcode uint32) Command {
	c := b.MemAreaCtrl(subcode)
	c.Name = "mem_clear"
	c.Desc = fmt.Sprintf("维护无数据清除/控制（0x94fd/0x%04x）", subcode)
	c.Danger = true
	return c
}

// AddrOptions configures optional safety overrides for Z8 0xF032/0xF033 bounded R/W.
type AddrOptions struct {
	AllowMMIO bool // allow aligned accesses to SC2007 MMIO [0x10000000..0x3fffffff]
	Force     bool // bypass client-side mapped-aperture/denylist guard (length 1..0x400 still enforced)
}

// AddrRead builds a Z8 0xF032 bounded 64-bit virtual-address read:
// 0x94ff [0xf032, addr_lo32, addr_hi32, length, 0] -> length bytes Data-In (1..0x400).
func (b *Builder) AddrRead(addr uint64, length uint32) Command {
	return b.AddrReadOpts(addr, length, AddrOptions{})
}

// AddrReadOpts builds a Z8 0xF032 bounded 64-bit read with explicit safety options.
func (b *Builder) AddrReadOpts(addr uint64, length uint32, opts AddrOptions) Command {
	params := []uint32{opcode.SubcodeAddrRead, uint32(addr), uint32(addr >> 32), length, 0}
	c := b.fromCard("addr_read", fmt.Sprintf("读有限地址 0xf032 [0x%010x,+0x%x)", addr, length),
		0x94ff, opcode.SubcodeAddrRead, params, nil, false)
	c.Msg = propkey.DataToRead(0x94ff, uint64(length), params...)
	c.Grade = "A"
	c.Anchor = "Z8 0x40800aa8"
	if err := opcode.ValidateZ8AddrSingle(addr, length, false, opts.AllowMMIO, opts.Force); err != nil {
		return reject(c, err.Error())
	}
	return c
}

// AddrWrite builds a Z8 0xF033 bounded 64-bit virtual-address write:
// 0x94fe [0xf033, addr_lo32, addr_hi32, len(data), 0] + Data-Out (1..0x400).
func (b *Builder) AddrWrite(addr uint64, data []byte) Command {
	return b.AddrWriteOpts(addr, data, AddrOptions{})
}

// AddrWriteOpts builds a Z8 0xF033 bounded 64-bit write with explicit safety options.
func (b *Builder) AddrWriteOpts(addr uint64, data []byte, opts AddrOptions) Command {
	length := uint32(len(data))
	params := []uint32{opcode.SubcodeAddrWrite, uint32(addr), uint32(addr >> 32), length, 0}
	c := b.fromCard("addr_write", fmt.Sprintf("写有限地址 0xf033 [0x%010x,+0x%x)", addr, length),
		0x94fe, opcode.SubcodeAddrWrite, params, data, true)
	c.Msg = propkey.DataToWrite(0x94fe, data, params...)
	c.Grade = "A"
	c.Anchor = "Z8 0x40800b64"
	if err := opcode.ValidateZ8AddrSingle(addr, length, true, opts.AllowMMIO, opts.Force); err != nil {
		return reject(c, err.Error())
	}
	return c
}

// ---------------- data block family (0xfdb2 / 0xfeb2) ----------------

// BlockWrite writes one data block (0xfdb2). The payload of the block family is
// a short-code string in the recorded flows (Gq/Ac/SS/QQ/US/GA); arbitrary
// payloads are supported for the calibration writes.
func (b *Builder) BlockWrite(payload []byte) Command {
	pushes := []uint32{0, uint32(len(payload)), 0, 0, 0, 0}
	c := b.fromCard("block_write", fmt.Sprintf("数据块写 %dB", len(payload)),
		0xfdb2, 0, pushes, payload, true)
	c.Msg = propkey.DataToWrite(0xfdb2, payload, pushes...)
	return c
}

// BlockReadBack is the read-back verification paired with BlockWrite (0xfeb2).
func (b *Builder) BlockReadBack(slot uint32) Command {
	pushes := []uint32{0, 1, 0, 0, 0, 0}
	c := b.fromCard("block_readback", "数据块读回校验", 0xfeb2, slot, pushes, nil, false)
	c.Msg = propkey.DataToRead(0xfeb2, 1, pushes...)
	return c
}

// BlockCodeWrite writes the payload of one recorded block short code.
func (b *Builder) BlockCodeWrite(bc opcode.BlockCode) Command {
	c := b.BlockWrite([]byte(bc.Code))
	c.Name = "block_code." + bc.Code
	c.Desc = "块码载荷 " + bc.Code + "（" + bc.Flow + "）"
	c.Grade = bc.Grade
	c.Anchor = bc.LiteralVA + "/" + bc.WriterVA
	return c
}

// ---------------- modes / reset family (0x1016 d0xx & Z8 0xf031) ----------------

// ModeCommand issues one of the d0xx device-property reset writes via standard
// SetDevicePropValue (0x1016): OperationParams = [propCode], payload = 1B {0x01}.
func (b *Builder) ModeCommand(code uint16, name, desc string) Command {
	card, _ := opcode.ByCode(code)
	payload := []byte{0x01}
	params := []uint32{uint32(code)}
	return Command{
		Name: name, Desc: desc, Danger: true,
		Grade: gradeOr(card.Grade, "A"), Anchor: card.Anchor,
		Ctor: CtorCall{Ctor: "0x480228(0x1016 d0xx)", Opcode: code, Argc: 1, Pushes: params},
		Msg:  propkey.D0xxFlow(code, 1),
		Wire: b.wire(ptp.OCSetDevicePropValue, params, payload),
		Data: payload,
	}
}

// ResetKind issues one of the five "Reset xxx" menu commands (verified callsite
// pairings at 0x481d69..0x481df9). Note: on Z8 v3.12, these legacy d0xx device
// properties return 0x200a and selective NVRAM reset uses Z8NvramReset (0xf031).
func (b *Builder) ResetKind(kind string) Command {
	byKind := map[string]uint16{
		"ShootingMenu":      0xd045,
		"CustomSettings":    0xd20e,
		"WhiteBalance":      0xd15d,
		"MovieShootingMenu": 0xd015,
		"MovieWhiteBalance": 0xd235,
	}
	code, ok := byKind[kind]
	if !ok {
		c := b.ModeCommand(0, "reset."+kind, "复位 "+kind)
		return reject(c, "未知复位项: "+kind)
	}
	return b.ModeCommand(code, "reset."+kind, "复位 "+kind)
}

// Z8NvramReset issues Z8's native 14-bit selective NVRAM reset:
// 0x94fd [0xf031, mask, 0, 0, 0] (verified @ Z8 0x40800880).
func (b *Builder) Z8NvramReset(mask uint32) Command {
	c := b.MemAreaCtrlParam(opcode.SubcodeNvramReset, mask)
	c.Name = "z8_nvram_reset"
	c.Desc = fmt.Sprintf("Z8 NVRAM 掩码复位（0x94fd [0xf031, 0x%04x, 0, 0, 0]）", mask)
	c.Danger = true
	c.Grade = "A"
	c.Anchor = "Z8 0x40800880"
	if mask == 0 || mask > 0x3fff {
		return reject(c, "0xf031 复位掩码必须在 0x0001..0x3fff 之间")
	}
	return c
}

// USBSpeed reads the 1-byte read-only USB speed property (0x1015 [0xd10c]:
// 1=USB 2.0 High-Speed, 2=USB 3.0 SuperSpeed).
func (b *Builder) USBSpeed() Command {
	return b.DevicePropRead(ptp.PropUSBSpeed)
}

// FactoryReset builds an inspectable placeholder and refuses blind single-opcode
// execution (Z8 uses 0x94fd/0xf031 bitmask reset; older bodies use 0x1016/0xd0xx).
func (b *Builder) FactoryReset() Command {
	c := b.Z8NvramReset(0x3fff)
	c.Name = "factory_reset"
	c.Desc = "Factory Reset（整机复位需区分机型掩码，禁止盲发全清）"
	return reject(c, "整机复位未定单一安全掩码：请按机型使用具体 Reset 菜单项或显式指定 0xf031 掩码")
}

// Refurbish builds an inspectable placeholder and refuses execution (0xd10c is
// read-only USBSpeed, not a refurbish opcode; refurbish is a multi-step sequence).
func (b *Builder) Refurbish() Command {
	c := b.MemAreaCtrl(0)
	c.Name = "refurbish"
	c.Desc = "Refurbish 组合流程（旧版伪 0xd10c 命令已拦截）"
	c.Danger = true
	return reject(c, "Refurbish 为多步组合流程（0xd10c 实为只读 USB 速率属性），请分步执行复位与对时")
}

// Reboot builds an inspectable placeholder and refuses execution (Z8 exposes no
// standalone PTP reboot opcode; 0xd10c is read-only USBSpeed).
func (b *Builder) Reboot() Command {
	c := b.MemAreaCtrl(0)
	c.Name = "reboot"
	c.Desc = "重启相机（无独立 PTP 重启 opcode；旧版伪 0xd10c 命令已拦截）"
	c.Danger = true
	return reject(c, "协议无独立 PTP 重启指令（0xd10c 实为只读 USB 速率属性），请手动断电重启机身")
}

// ---------------- identity / session helpers ----------------

const UnsupportedCommandReason = "不支持该命令"

// ReadSerial reads the serial number back (0xfec1).
func (b *Builder) ReadSerial() Command {
	pushes := []uint32{0, 0, 0}
	c := b.fromCard("read_serial", "读序列号", 0xfec1, 0, pushes, nil, false)
	c.Msg = propkey.DataToRead(0xfec1, 7, pushes...)
	return c
}

// ChangeCameraMode enters (mode=1) or leaves (mode=0) host camera-control mode
// via vendor opcode 0x90c2 (no data phase; paired around clock sync at 0x481e2c/0x481e51).
func (b *Builder) ChangeCameraMode(mode uint32) Command {
	params := []uint32{mode}
	return Command{
		Name:   fmt.Sprintf("camera_mode.%d", mode),
		Desc:   fmt.Sprintf("切换主机控制态 0x90c2 (%d)", mode),
		Danger: false, Grade: "A", Anchor: "0x481e2c/0x481e51; Z8 0x02985620",
		Ctor: CtorCall{Ctor: "#1 0x47e870", Opcode: 0x90c2, Argc: 1, Ecx: mode, Pushes: params},
		Msg:  propkey.NoDataPhase(0x90c2, params...),
		Wire: b.wire(0x90c2, params, nil),
	}
}

// SetDateTime sets the camera clock via standard SetDevicePropValue (0x1016) on
// property 0x5011 (DateTime), encoding "YYYYMMDDThhmmss" as a 33-byte UTF-16LE
// PTP String (verified @ 0x0047fd18 + Z8 0x440ce850; no literal quote characters).
func (b *Builder) SetDateTime(t time.Time) Command {
	stamp := t.Format("20060102T150405")
	payload := ptp.EncodePTPString(stamp)
	params := []uint32{ptp.PropDateTime}
	return Command{
		Name:   "set_datetime",
		Desc:   "同步时间 " + stamp + "（0x1016/0x5011 UTF-16LE PTP String）",
		Danger: true, Grade: "A", Anchor: "0x47fd18 / 0x481d0c; Z8 0x440ce850",
		Ctor: CtorCall{Ctor: "0x47fd18(0x1016/0x5011)", Opcode: 0x5011, Argc: 1, Pushes: params},
		Msg:  propkey.DataToWrite(ptp.OCSetDevicePropValue, payload, params...),
		Wire: b.wire(ptp.OCSetDevicePropValue, params, payload),
		Data: payload,
	}
}

// DateTimeSpecial is kept as a compatibility alias for SetDateTime (0x1016/0x5011).
func (b *Builder) DateTimeSpecial(t time.Time) Command {
	c := b.SetDateTime(t)
	c.Name = "datetime_special"
	return c
}

// ---------------- flags (memory-backed) ----------------

// UnknownWriteDomain is the fail-safe refusal reason of semantic writes
// whose backing write domain is not settled by evidence.
const UnknownWriteDomain = "写域未定谳，拒绝发送未知写（NOR program 1→0 + 整扇区擦，不可逆）"

// reject keeps a command inspectable while blocking invalid or unimplemented
// flows before confirmation and before every transport.
func reject(c Command, reason string) Command {
	c.Refused = true
	c.RefuseReason = reason
	return c
}

// refuse blocks a command from the wire while keeping its construction visible.
func refuse(c Command) Command {
	c.Refused = true
	c.RefuseReason = UnknownWriteDomain
	c.Danger = true
	c.Grade = "D（写域未定谳：拒发）"
	return c
}

// RefusedSemanticWrites is the name list of the blocked semantic writes
// (regression-suite anchor).
var RefusedSemanticWrites = []string{
	"reference_body_flag", "shipment.",
}

// ShutterTotal reads the shutter total counter (0x94ff [0xf046,8,4,0,0] -> u32
// LE; grade B binding, real-link f123).
func (b *Builder) ShutterTotal() Command {
	c := b.MemRead(0xf046, 8, 4, 0)
	c.Name = "shutter_total"
	c.Desc = "读快门总数（0xf046@8 u32 LE）"
	c.Grade = "B"
	c.Anchor = "wire f123"
	return c
}

// Temperature reads the temperature record (0x94ff [0xf271,1,0,0,0] -> 40B
// whole record, u16BE/256 °C per entry; grade B binding, real-link f159).
func (b *Builder) Temperature() Command {
	c := b.MemRead(0xf271, 1, 0, 0)
	c.Name = "temperature"
	c.Desc = "读温度记录（0xf271@1，40B，u16BE/256 °C）"
	c.Grade = "B"
	c.Anchor = "wire f159"
	return c
}

// SetReferenceBodyFlag builds the reference-body flag write — and refuses to
// send it: its write domain (0xf094) is just as unsettled (fail-safe).
func (b *Builder) SetReferenceBodyFlag(enabled bool) Command {
	var v byte
	if enabled {
		v = 1
	}
	c := b.MemWrite(0xf094, 0, 0, []byte{v})
	c.Name = "reference_body_flag"
	c.Desc = "参考机身标志（拟发 0x94fe/0xf094）"
	return refuse(c)
}

// ---------------- calibration sets ----------------

// CalibrationArchiveUnavailable explains why the ten/three-file archive
// buttons are fail-safe blocked. The captured area reads do not define a
// complete archive reader/writer, and a one-shot read or concatenated payload
// is not a substitute for that missing flow.
const CalibrationArchiveUnavailable = "校准十/三件套归档读写流程尚未实现，拒绝发送替代形；请使用已闭环内存区读取"

// CalBackupDigital builds the historical placeholder for inspection, but does
// not send it as if it were a complete ten-file backup.
func (b *Builder) CalBackupDigital() Command {
	pushes := []uint32{0}
	c := b.fromCard("cal.backup_digital", "备份数字校准十件套", 0x94ff, 0, pushes, nil, false)
	return reject(c, CalibrationArchiveUnavailable)
}

// CalWriteDigital keeps the proposed payload inspectable but blocks it until
// the real archive restore flow is implemented.
func (b *Builder) CalWriteDigital(files map[string][]byte) Command {
	data := joinFiles(opcode.DigitalCalFiles, files)
	c := b.BlockWrite(data)
	c.Name = "cal.write_digital"
	c.Desc = "写数字校准十件套"
	return reject(c, CalibrationArchiveUnavailable)
}

// CalBackupCamera builds the historical placeholder for inspection only.
func (b *Builder) CalBackupCamera() Command {
	pushes := []uint32{0}
	c := b.fromCard("cal.backup_camera", "备份相机校准三件套", 0x94ff, 0, pushes, nil, false)
	return reject(c, CalibrationArchiveUnavailable)
}

// CalWriteCamera keeps the proposed payload inspectable but blocks it until
// the real archive restore flow is implemented.
func (b *Builder) CalWriteCamera(files map[string][]byte) Command {
	data := joinFiles(opcode.CameraCalFiles, files)
	c := b.BlockWrite(data)
	c.Name = "cal.write_camera"
	c.Desc = "写相机校准三件套（含 F-ROM 校验和重算）"
	return reject(c, CalibrationArchiveUnavailable)
}

func joinFiles(order []string, files map[string][]byte) []byte {
	var out []byte
	for _, n := range order {
		out = append(out, files[n]...)
	}
	return out
}

// ShipmentWrite builds the shipment-data write and refuses to send it while
// its write domains remain unsettled (fail-safe, see UnknownWriteDomain).
func (b *Builder) ShipmentWrite(target string) Command {
	area := map[string]uint32{"mpu_eeprom": 0xf04d, "mpu_from": 0xf04c, "icu": 0xf004}[target]
	c := b.MemWrite(area, 0, 0, []byte(target))
	c.Name = "shipment." + target
	c.Desc = fmt.Sprintf("写 Shipment Data -> %s（拟发 0x94fe/0x%x）", target, area)
	return refuse(c)
}

// KGDWrite applies one of the three "good known data" sets fetched from the
// server side (the fetch itself lives in the cloud package and is off by
// default).
func (b *Builder) KGDWrite(kind string, payload []byte) Command {
	c := b.BlockWrite(payload)
	c.Name = "kgd." + kind
	c.Desc = "写 Known Good " + kind
	c.Danger = true
	return c
}

// ---------------- error log ----------------

// ErrorLog reads the camera error log through the wire-verified path:
// 0x94ff [0xf04c, 0, 0x3c, 0, 0] -> 60B = 5×12B slots (real-link f129). The
// 0xfe3x family previously sent here is a different, unverified flow and is no
// longer used for this button; the family name only selects the decoder.
func (b *Builder) ErrorLog(family string) Command {
	c := b.MemRead(0xf04c, 0, 0x3c, 0)
	c.Name = "errlog." + family
	c.Desc = "读错误日志 " + family + "（0x94ff 0xf04c@0 0x3c = 5×12B 槽）"
	c.Grade = "A(读形)/B(解码族)"
	c.Anchor = "wire f129"
	return c
}

// DecodeShutterTotal decodes the 4-byte little-endian shutter total from 0xf046@8.
func DecodeShutterTotal(data []byte) (uint32, bool) {
	if len(data) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data[:4]), true
}

// DecodeTemperatureRecord decodes non-zero u16BE/256 °C entries from the 40-byte
// 0xf271@1 temperature record.
func DecodeTemperatureRecord(data []byte) []float64 {
	var out []float64
	for i := 0; i+2 <= len(data); i += 2 {
		raw := int16(binary.BigEndian.Uint16(data[i : i+2]))
		if raw != 0 {
			out = append(out, float64(raw)/256.0)
		}
	}
	return out
}

// DecodeVersionRecord extracts the NUL-terminated printable version string at
// the start of a 0x80-byte 0xf003 record.
func DecodeVersionRecord(data []byte) string {
	end := 0
	for end < len(data) && data[end] >= 0x20 && data[end] < 0x7f {
		end++
	}
	return string(data[:end])
}

// ---------------- versions ----------------

// Version reads one firmware version family through the wire-verified record
// path: 0x94ff [0xf003, 记录号, 0x80, 0, 0] -> 128B per record (real-link
// f87–f117). The six recorded families carry their record number (grade A);
// the other families of the UI list have no recorded selector and stay
// parameterised (grade C, record 0).
func (b *Builder) Version(src string) Command {
	rec, ok := opcode.VersionRecords[src]
	grade := "A"
	if !ok {
		rec, grade = 0, "C（记录号未实测，参数化）"
	}
	c := b.MemRead(0xf003, rec, 0x80, 0)
	c.Name = "version." + src
	c.Desc = fmt.Sprintf("读版本 %s（0xf003 记录 0x%x，0x80B）", src, rec)
	c.Grade = grade
	c.Anchor = "wire f87-f117"
	return c
}

// VersionRecord reads one raw version record by number (0xf003 记录号寻址).
func (b *Builder) VersionRecord(rec uint32) Command {
	c := b.MemRead(0xf003, rec, 0x80, 0)
	c.Name = fmt.Sprintf("version_record.0x%x", rec)
	c.Desc = fmt.Sprintf("读 0xf003 版本记录 0x%x（0x80B）", rec)
	c.Grade = "A"
	c.Anchor = "wire f87-f117"
	return c
}

// ---------------- device properties (0x1014 / 0x1015) ----------------

// DevicePropDesc reads a device property descriptor (0x1014). The recorded
// case is the 11-byte BatteryLevel descriptor with its range form.
func (b *Builder) DevicePropDesc(code uint32) Command {
	p, _ := ptp.DevicePropByCode(code)
	name := p.Name
	if name == "" {
		name = fmt.Sprintf("0x%04x", code)
	}
	return Command{
		Name:  "device_prop_desc." + name,
		Desc:  fmt.Sprintf("读属性描述 0x%04x %s", code, name),
		Grade: gradeOr(p.Grade, "C"), Anchor: "wire " + p.Frame,
		Ctor: CtorCall{Ctor: "0x1014 GetDevicePropDesc", Opcode: 0x1014, Argc: 1, Pushes: []uint32{code}},
		Msg:  propkey.DataToRead(0x1014, uint64(p.Size), code),
		Wire: b.wire(0x1014, []uint32{code}, nil),
	}
}

// DevicePropRead reads a device property value (0x1015). Recorded cases:
// 0x501e Author / 0x501f Copyright (PTP strings) and 0xd10c (1-byte readable
// property, the dual-use code of the vendor opcode face).
func (b *Builder) DevicePropRead(code uint32) Command {
	p, _ := ptp.DevicePropByCode(code)
	size := uint64(p.Size)
	if p.Kind == "string" {
		// Captured lengths describe one device, not the current user-editable string.
		// WPD returns the actual byte count when given a larger destination buffer.
		size = 256
	}
	name := p.Name
	if name == "" {
		name = fmt.Sprintf("0x%04x", code)
	}
	return Command{
		Name:  "device_prop." + name,
		Desc:  fmt.Sprintf("读属性值 0x%04x %s（%s）", code, name, p.Note),
		Grade: gradeOr(p.Grade, "C"), Anchor: "wire " + p.Frame,
		Ctor: CtorCall{Ctor: "0x1015 GetDevicePropValue", Opcode: 0x1015, Argc: 1, Pushes: []uint32{code}},
		Msg:  propkey.DataToRead(0x1015, size, code),
		Wire: b.wire(0x1015, []uint32{code}, nil),
	}
}

func gradeOr(grade, fallback string) string {
	if grade == "" {
		return fallback
	}
	return grade
}

// ---------------- adjustments (calibration pages) ----------------

// Adjustment is one calibration-page write (AF shift / shutter timing family).
type Adjustment struct {
	Name  string
	Desc  string
	Grade string
}

// Adjustments lists the calibration-page writes exposed in the UI.
var Adjustments = []Adjustment{
	{Name: "af_shift", Desc: "AF 微调值写入", Grade: "B"},
	{Name: "shutter_speed", Desc: "快门速度标定（%d RAW = %3.2f uSec）", Grade: "B"},
	{Name: "shutter_monitor", Desc: "快门监控速度标定", Grade: "B"},
	{Name: "shutter_value_ab", Desc: "快门印记值 A/B", Grade: "B"},
	{Name: "elec_shutter", Desc: "电子快门速度标定", Grade: "B"},
	{Name: "rear_curtain_half", Desc: "后帘半速标定", Grade: "B"},
	{Name: "elec_shutter_monitor", Desc: "电子快门监控调整", Grade: "B"},
}

// Adjustment writes one adjustment value as a data block.
func (b *Builder) Adjustment(name string, value int32) Command {
	data := []byte{byte(value), byte(value >> 8), byte(value >> 16), byte(value >> 24)}
	c := b.BlockWrite(data)
	c.Name = "adjust." + name
	c.Desc = "标定调节 " + name
	return c
}

// ---------------- raw ----------------

// Raw sends an arbitrary opcode with arbitrary parameters and data. This is
// the raw command console's back end: nothing is hidden behind it, everything
// is parameterised on purpose.
func (b *Builder) Raw(opcodeVal uint16, params []uint32, data []byte) Command {
	card, known := opcode.ByCode(opcodeVal)
	msg := propkey.NoDataPhase(opcodeVal, params...)
	if len(data) > 0 {
		msg = propkey.DataToWrite(opcodeVal, data, params...)
	} else if known && card.Dir == opcode.DirRead {
		msg = propkey.DataToRead(opcodeVal, 0, params...)
	}
	grade := "raw"
	if known {
		grade = card.Grade
	}
	return guardRestrictedRaw(Command{
		Name: fmt.Sprintf("raw.0x%04x", opcodeVal), Desc: "原始命令直发",
		Grade: grade, Danger: true,
		Ctor: CtorCall{Ctor: card.Ctor, Opcode: opcodeVal, Argc: uint32(len(params)), Pushes: params},
		Msg:  msg,
		Wire: b.wire(opcodeVal, params, data),
		Data: data,
	})
}

// Describe renders the command for the probe log.
func (c Command) Describe() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s [%s]%s\n  desc: %s\n  ctor: %s opcode=0x%04x argc=%d ecx=0x%x pushes=%v\n",
		c.Name, c.Grade, map[bool]string{true: "  !!DANGER", false: ""}[c.Danger],
		c.Desc, c.Ctor.Ctor, c.Ctor.Opcode, c.Ctor.Argc, c.Ctor.Ecx, c.Ctor.Pushes)
	for _, call := range c.Msg.Calls {
		fmt.Fprintf(&sb, "  cmd %s\n", call.Cmd)
		for _, p := range call.Props {
			fmt.Fprintf(&sb, "    %s\n", p.Describe())
		}
	}
	sb.WriteString("  wire " + c.Wire.Describe())
	return sb.String()
}
