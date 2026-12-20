// Package ptp implements the PTP/MTP container codec used on the camera link.
//
// Container layout (grade A, round-trip verified against 55 golden vectors):
//
//	u32 length   (total, including the 12-byte header)
//	u16 type     1=Command 2=Data 3=Response 4=Event
//	u16 code     (opcode for Command, response code for Response)
//	u32 trans_id
//	body         (u32 parameter sequence for Command/Response; opaque for Data)
//
// The opcode catalogue itself lives in package opcode; this package only owns
// the wire container.
package ptp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

// Container types.
const (
	TypeCommand  uint16 = 1
	TypeData     uint16 = 2
	TypeResponse uint16 = 3
	TypeEvent    uint16 = 4
)

// HeaderSize is the fixed PTP container header length in bytes.
const HeaderSize = 12

// Standard PTP opcodes (grade A: PTP/IP + MTP public specifications).
const (
	OCGetDeviceInfo      uint16 = 0x1001
	OCOpenSession        uint16 = 0x1002
	OCCloseSession       uint16 = 0x1003
	OCGetStorageIDs      uint16 = 0x1004
	OCGetStorageInfo     uint16 = 0x1005
	OCGetNumObjects      uint16 = 0x1006
	OCGetObjectHandles   uint16 = 0x1007
	OCGetObjectInfo      uint16 = 0x1008
	OCGetObject          uint16 = 0x1009
	OCGetThumb           uint16 = 0x100A
	OCDeleteObject       uint16 = 0x100B
	OCSendObjectInfo     uint16 = 0x100C
	OCSendObject         uint16 = 0x100D
	OCFormatStore        uint16 = 0x100F
	OCResetDevice        uint16 = 0x1010
	OCGetDevicePropDesc  uint16 = 0x1014
	OCGetDevicePropValue uint16 = 0x1015
	OCSetDevicePropValue uint16 = 0x1016
	OCResetDeviceProp    uint16 = 0x1017
	OCTerminateOpenCap   uint16 = 0x1018
	OCMoveObject         uint16 = 0x1019
	OCCopyObject         uint16 = 0x101A
	OCGetPartialObject   uint16 = 0x101B
)

// Response codes (grade A: PTP spec + Nikon vendor response codes verified in Z8 v3.12).
const (
	RCOK                     uint16 = 0x2001
	RCGeneralError           uint16 = 0x2002
	RCSessionNotOpen         uint16 = 0x2003
	RCOperationNotSupported  uint16 = 0x2005
	RCParameterNotSupported  uint16 = 0x2006
	RCInvalidParameter       uint16 = 0x2006 // alias kept for compatibility
	RCIncompleteTransfer     uint16 = 0x2007
	RCDevicePropNotSupported uint16 = 0x200A
	RCAccessDenied           uint16 = 0x200F
	RCDeviceBusy             uint16 = 0x2019
	RCInvalidDevicePropValue uint16 = 0x201D // also Z8 0x94xx invalid subcode/param/denylist
	RCSessionAlreadyOpen     uint16 = 0x201E // also Z8 0xF001 maintenance already open
	RCNikonHardwareError     uint16 = 0xA001
	RCNikonOutOfFocus        uint16 = 0xA002
	RCNikonChangeCameraMode  uint16 = 0xA003
	RCNikonInvalidStatus     uint16 = 0xA004 // Z8 0x94xx when 0xF001 maintenance is not open
)

// Device property codes observed on the link and verified in Z8 v3.12 DeviceProp tables.
const (
	PropBatteryLevel        uint32 = 0x5001 // 11B descriptor: type=u8, factory=100, form=range(1..100,step 1)
	PropDateTime            uint32 = 0x5011 // PTP string "YYYYMMDDThhmmss" (33B via 0x1015/0x1016)
	PropAuthor              uint32 = 0x501e // PTP string (u8 length + UTF-16LE + NUL)
	PropCopyright           uint32 = 0x501f // PTP string (u8 length + UTF-16LE + NUL)
	PropResetMovieShootMenu uint32 = 0xd015 // 1B u8 write=1 reset (legacy Z/DSLR; Z8 uses 0x94fd/0xf031)
	PropResetShootingMenu   uint32 = 0xd045 // 1B u8 write=1 reset (legacy Z/DSLR; Z8 uses 0x94fd/0xf031)
	PropUSBSpeed            uint32 = 0xd10c // 1B u8 read-only USB speed (1=USB2.0 HS, 2=USB3.0 SS; Z8 0x440ce9a0)
	PropLanguageLock        uint32 = 0xd10c // compatibility alias for PropUSBSpeed (wire f177 read 0x01 on USB2 link)
	PropResetWhiteBalance   uint32 = 0xd15d // 1B u8 write=1 reset (legacy Z/DSLR)
	PropResetCustomSettings uint32 = 0xd20e // 1B u8 write=1 reset (legacy Z/DSLR)
	PropResetMovieWB        uint32 = 0xd235 // 1B u8 write=1 reset (legacy Z/DSLR)
)

// DeviceProp is one device property's recorded wire shape.
type DeviceProp struct {
	Code     uint32
	Name     string
	Size     int    // recorded data-phase size in bytes (string: recorded payload size)
	Kind     string // "u8" / "string" / "desc"
	Writable bool
	Note     string
	Frame    string // evidence anchor (transaction frames or firmware table)
	Grade    string
}

// DeviceProps is the device-property table verified against real-link captures
// and Z8 v3.12 firmware descriptors.
var DeviceProps = []DeviceProp{
	{Code: PropBatteryLevel, Name: "BatteryLevel", Size: 11, Kind: "desc", Writable: false,
		Note:  "电池属性描述（type=u8 factory=100 current=100 form=range(1..100,step 1)）",
		Frame: "f65", Grade: "A"},
	{Code: PropDateTime, Name: "DateTime", Size: 33, Kind: "string", Writable: true,
		Note:  "机身时钟串（YYYYMMDDThhmmss，u8 字符数含 NUL + UTF-16LE，经 0x1016 写入）",
		Frame: "0x47fd18 / Z8 0x440ce850", Grade: "A"},
	{Code: PropAuthor, Name: "Author", Size: 19, Kind: "string", Writable: true,
		Note: "Author 串属性（u8 长度 + UTF-16LE + NUL）", Frame: "f165", Grade: "A"},
	{Code: PropCopyright, Name: "Copyright", Size: 7, Kind: "string", Writable: true,
		Note: "Copyright 串属性（u8 长度 + UTF-16LE + NUL）", Frame: "f171", Grade: "A"},
	{Code: PropUSBSpeed, Name: "USBSpeed", Size: 1, Kind: "u8", Writable: false,
		Note:  "只读 USB 连接速率（1=USB 2.0 High-Speed，2=USB 3.0 SuperSpeed；wire f177 在 USB2 链路实测值 1）",
		Frame: "f177 / Z8 0x440ce9a0", Grade: "A"},
	{Code: PropResetMovieShootMenu, Name: "ResetMovieShootingMenu", Size: 1, Kind: "u8", Writable: true,
		Note: "复位视频拍摄菜单（经 0x1016 写 1B=0x01；Z8 改走 0x94fd/0xf031）", Frame: "0x481dd5", Grade: "A"},
	{Code: PropResetShootingMenu, Name: "ResetShootingMenu", Size: 1, Kind: "u8", Writable: true,
		Note: "复位拍摄菜单（经 0x1016 写 1B=0x01；Z8 改走 0x94fd/0xf031）", Frame: "0x481d69", Grade: "A"},
	{Code: PropResetWhiteBalance, Name: "ResetWhiteBalance", Size: 1, Kind: "u8", Writable: true,
		Note: "复位照片白平衡（经 0x1016 写 1B=0x01；Z8 改走 0x94fd/0xf031）", Frame: "0x481db1", Grade: "A"},
	{Code: PropResetCustomSettings, Name: "ResetCustomSettings", Size: 1, Kind: "u8", Writable: true,
		Note: "复位自定义设定（经 0x1016 写 1B=0x01；Z8 改走 0x94fd/0xf031）", Frame: "0x481d8d", Grade: "A"},
	{Code: PropResetMovieWB, Name: "ResetMovieWhiteBalance", Size: 1, Kind: "u8", Writable: true,
		Note: "复位视频白平衡（经 0x1016 写 1B=0x01；Z8 改走 0x94fd/0xf031）", Frame: "0x481df9", Grade: "A"},
}

// DevicePropByCode looks a device property up by its property code.
func DevicePropByCode(code uint32) (DeviceProp, bool) {
	for _, p := range DeviceProps {
		if p.Code == code {
			return p, true
		}
	}
	return DeviceProp{}, false
}

// IsMemoryFamily reports whether an opcode belongs to Nikon's 0x94fd/0x94fe/0x94ff
// dual-layer maintenance/memory family (no-data control 0x94fd / write 0x94fe / read 0x94ff).
// Standard/vendor ops like 0x941C (GetEventEx), 0x9431 (GetPartialObject64), and
// NKNPROBE's zero-maint 0x94F0/0x94F1 extension are NOT in this dual-layer family.
//
// Dual-layer response rule (verified in Z8 v3.12 @ 0x407df0d4):
//   - Pre-dispatch failures (session closed 0x2003, wrong argc 0x2006, unknown
//     subcode 0x201d, maintenance gate closed 0xa004) set the outer ResponseCode.
//   - Subcode handlers return outer ResponseCode == 0x2001 (RCOK) and place the
//     actual subcode status in Params[0] (r1): 0x2001 OK, 0x201e already open,
//     0x201d invalid parameter / address denylist, 0x200f access denied, 0xa001
//     hardware/IPC/SNOR error, 0xa004 invalid substate.
func IsMemoryFamily(code uint16) bool {
	return code == 0x94fd || code == 0x94fe || code == 0x94ff
}

// EffectiveResponseCode resolves the true status code of a response, unwrapping
// the 0x94xx inner status word Params[0] (r1) when outer == RCOK.
func EffectiveResponseCode(reqOpcode, outerCode uint16, respParams []uint32) uint16 {
	if outerCode != RCOK {
		return outerCode
	}
	if IsMemoryFamily(reqOpcode) && len(respParams) > 0 && respParams[0] != 0 {
		return uint16(respParams[0])
	}
	return outerCode
}

// CheckResponse evaluates whether a response succeeded, accounting for the
// 0x94xx dual-layer r1 status word and optional idempotent 0x201e on 0xF001.
func CheckResponse(reqOpcode, outerCode uint16, respParams []uint32, allowAlreadyOpen bool) (uint16, bool) {
	if outerCode == 0 {
		return 0, false
	}
	eff := EffectiveResponseCode(reqOpcode, outerCode, respParams)
	if eff == RCOK || (allowAlreadyOpen && eff == RCSessionAlreadyOpen) {
		return eff, true
	}
	return eff, false
}

// EncodePTPString encodes a Go string into the standard PTP String format:
// 1-byte character count (including trailing UTF-16LE NUL) followed by UTF-16LE
// code units and a trailing 0x0000 terminator. Empty string encodes as single 0x00.
func EncodePTPString(s string) []byte {
	if s == "" {
		return []byte{0}
	}
	units := utf16.Encode([]rune(s))
	if len(units) >= 254 {
		units = units[:254]
	}
	units = append(units, 0)
	out := make([]byte, 1+len(units)*2)
	out[0] = byte(len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[1+i*2:], u)
	}
	return out
}

// DecodePTPString decodes a standard PTP String payload (u8 count + UTF-16LE).
func DecodePTPString(b []byte) (string, error) {
	if len(b) == 0 {
		return "", ErrShortBuffer
	}
	n := int(b[0])
	if n == 0 {
		return "", nil
	}
	if len(b) < 1+n*2 {
		return "", ErrBadLength
	}
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		u := binary.LittleEndian.Uint16(b[1+i*2:])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units)), nil
}

// ResponseOK builds the recorded OK response container for one opcode family
// (grade A: wire record):
//
//	0x94xx memory family -> 32-byte container, 5 parameters [0x2001,0,0,0,0]
//	                        (the response code echoes in parameter 0);
//	standard PTP ops     -> 12-byte bare container, no parameters.
func ResponseOK(code uint16, transID uint32) Container {
	if IsMemoryFamily(code) {
		return NewResponse(RCOK, transID, uint32(RCOK), 0, 0, 0, 0)
	}
	return NewResponse(RCOK, transID)
}

// Errors.
var (
	ErrShortBuffer = errors.New("ptp: buffer shorter than 12-byte header")
	ErrBadLength   = errors.New("ptp: declared length does not match buffer")
)

// Container is one PTP/MTP packet.
type Container struct {
	Type    uint16
	Code    uint16
	TransID uint32
	Params  []uint32 // Command/Response parameter words
	Payload []byte   // Data-phase body
}

// NewCommand builds a Command container carrying the given parameter words.
func NewCommand(code uint16, transID uint32, params ...uint32) Container {
	return Container{Type: TypeCommand, Code: code, TransID: transID, Params: params}
}

// NewData builds a Data container for an in/out data phase.
func NewData(code uint16, transID uint32, payload []byte) Container {
	return Container{Type: TypeData, Code: code, TransID: transID, Payload: payload}
}

// NewResponse builds a Response container.
func NewResponse(code uint16, transID uint32, params ...uint32) Container {
	return Container{Type: TypeResponse, Code: code, TransID: transID, Params: params}
}

// Encode serialises the container to its wire bytes.
func (c Container) Encode() []byte {
	var body []byte
	if c.Type == TypeCommand || c.Type == TypeResponse {
		body = make([]byte, 0, 4*len(c.Params))
		for _, p := range c.Params {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], p)
			body = append(body, b[:]...)
		}
	} else {
		body = c.Payload
	}
	out := make([]byte, HeaderSize+len(body))
	binary.LittleEndian.PutUint32(out[0:], uint32(HeaderSize+len(body)))
	binary.LittleEndian.PutUint16(out[4:], c.Type)
	binary.LittleEndian.PutUint16(out[6:], c.Code)
	binary.LittleEndian.PutUint32(out[8:], c.TransID)
	copy(out[HeaderSize:], body)
	return out
}

// Decode parses one container from buf.
func Decode(buf []byte) (Container, error) {
	if len(buf) < HeaderSize {
		return Container{}, ErrShortBuffer
	}
	length := binary.LittleEndian.Uint32(buf[0:])
	if length < HeaderSize || uint64(length) != uint64(len(buf)) {
		return Container{}, ErrBadLength
	}
	c := Container{
		Type:    binary.LittleEndian.Uint16(buf[4:]),
		Code:    binary.LittleEndian.Uint16(buf[6:]),
		TransID: binary.LittleEndian.Uint32(buf[8:]),
	}
	body := buf[HeaderSize:length]
	if c.Type == TypeCommand || c.Type == TypeResponse {
		if len(body)%4 != 0 {
			return Container{}, ErrBadLength
		}
		n := len(body) / 4
		c.Params = make([]uint32, 0, n)
		for i := 0; i < n; i++ {
			c.Params = append(c.Params, binary.LittleEndian.Uint32(body[i*4:]))
		}
	} else {
		c.Payload = append([]byte(nil), body...)
	}
	return c, nil
}

// Describe renders a human-readable one-liner for logs and the raw console.
func (c Container) Describe() string {
	kind := map[uint16]string{TypeCommand: "Command", TypeData: "Data",
		TypeResponse: "Response", TypeEvent: "Event"}[c.Type]
	if kind == "" {
		kind = fmt.Sprintf("type%d", c.Type)
	}
	params := ""
	for i, p := range c.Params {
		if i > 0 {
			params += " "
		}
		params += fmt.Sprintf("0x%08x", p)
	}
	return fmt.Sprintf("PTP(%s code=0x%04x tid=%d params=[%s] data=%dB)",
		kind, c.Code, c.TransID, params, len(c.Payload))
}
