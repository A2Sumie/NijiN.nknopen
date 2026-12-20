// Package propkey models the camera command envelope: the PROPERTYKEY value
// traffic the original tool emits on the WPD MTP vendor-extension channel.
//
// # Cross-source verdict (new in this implementation)
//
// The reverse-engineering record (SYSTEMATIC_RE §5.4-§5.18) captured 20-byte
// structures = {16B GUID, u32 pid} and a set of pid values it could not name
// ("逐 pid 业务语义未定", §5.8). The captured 16-byte block
//
//	58 50 54 4d 2e 1a 06 41 a3 57 77 1e 08 19 fc 56   ("XPTM" ASCII head)
//
// is byte-identical to the public Microsoft constant
// WPD_CATEGORY_MTP_EXT_VENDOR_OPERATIONS = {4D545058-1A2E-4106-A357-771E0819FC56}
// (SDK header WpdMtpExtensions.h), and the captured pid set maps 1:1 onto that
// header's property IDs:
//
//	0x3e9 1001 WPD_PROPERTY_MTP_EXT_OPERATION_CODE          (the vendor opcode)
//	0x3ea 1002 WPD_PROPERTY_MTP_EXT_OPERATION_PARAMS        (u32 parameter words)
//	0x3ee 1006 WPD_PROPERTY_MTP_EXT_TRANSFER_CONTEXT
//	0x3ef 1007 WPD_PROPERTY_MTP_EXT_TRANSFER_TOTAL_DATA_SIZE
//	0x3f0 1008 WPD_PROPERTY_MTP_EXT_TRANSFER_NUM_BYTES_TO_READ
//	0x3f2 1010 WPD_PROPERTY_MTP_EXT_TRANSFER_NUM_BYTES_TO_WRITE
//	0x3f4 1012 WPD_PROPERTY_MTP_EXT_TRANSFER_DATA
//
// Likewise the recorded "segment type codes" 0x0c..0x11 are exactly the pids of
// the six WPD_COMMAND_MTP_EXT_* commands (12 = without data phase, 13 = data to
// read, 14 = data to write, 15 = read data, 16 = write data, 17 = end transfer).
// The captured three-segment pattern (0x0e / 0x10 / 0x11) is therefore the
// documented "execute-with-write -> write-data -> end-transfer" flow.
//
// Two points stay lower grade and are labelled as such in the tables below:
//   - the second/third 16-byte property sets (9c 2a 42 f0 …, 9a 97 d4 26 …) have
//     no public counterpart in the SDK; they are kept as captured bytes.
//   - the observed vtable slot numbers (0x1c/0x20/0x24/0x28/0x6c/0x74/0x78) do
//     not match the public IPortableDeviceValues method order, so the captured
//     object is a wrapper; slot->method naming stays grade B.
//
// Constants are public SDK interface definitions and recorded capture values,
// never Nikon firmware (see NOTICE.md).
package propkey

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// GUID is a 16-byte property-set identifier in on-image byte order.
type GUID [16]byte

func (g GUID) String() string { return hex.EncodeToString(g[:]) }

// CategoryMTPExt is WPD_CATEGORY_MTP_EXT_VENDOR_OPERATIONS
// {4D545058-1A2E-4106-A357-771E0819FC56} — matches the captured "XPTM" block.
var CategoryMTPExt = GUID{0x58, 0x50, 0x54, 0x4d, 0x2e, 0x1a, 0x06, 0x41,
	0xa3, 0x57, 0x77, 0x1e, 0x08, 0x19, 0xfc, 0x56}

// CategoryCommon is WPD_CATEGORY_COMMON
// {F0422A9C-5DC8-4440-B5BD-5DF28835658A} — byte-identical to the second
// captured 16-byte block (0x4ba0f0). Its two properties are
//
//	1001 WPD_PROPERTY_COMMON_COMMAND_CATEGORY (VT_CLSID)
//	1002 WPD_PROPERTY_COMMON_COMMAND_ID       (VT_UI4)
//
// which is exactly the captured pattern "pid 0x3e9 <- SetGuidValue,
// pid 0x3ea <- SetUnsignedIntegerValue". Every command therefore opens with
// "set category GUID + set command id".
var CategoryCommon = GUID{0x9c, 0x2a, 0x42, 0xf0, 0xc8, 0x5d, 0x40, 0x44,
	0xb5, 0xbd, 0x5d, 0xf2, 0x88, 0x35, 0x65, 0x8a}

// GUIDSetAlt is kept as an alias for the captured name of the common category.
var GUIDSetAlt = CategoryCommon

// CategoryDevice is WPD_DEVICE_PROPERTIES_V1
// {26D4979A-E643-4626-9E2B-736DC0C92FDC} — byte-identical to the third
// captured 16-byte block (4 identical blocks). Its properties include
// pid 2 = WPD_DEVICE_SYNC_PARTNER, 3 = WPD_DEVICE_FIRMWARE_VERSION,
// 4 = WPD_DEVICE_POWER_LEVEL, 5 = WPD_DEVICE_POWER_SOURCE.
var CategoryDevice = GUID{0x9a, 0x97, 0xd4, 0x26, 0x43, 0xe6, 0x26, 0x46,
	0x9e, 0x2b, 0x73, 0x6d, 0xc0, 0xc9, 0x2f, 0xdc}

// GUIDSetThird is kept as an alias for the captured name of the device set.
var GUIDSetThird = CategoryDevice

// NamedGUID addresses a fmtid block whose *content* is not in the evidence.
// It is marshalled as an explicit placeholder so no byte is ever invented.
type NamedGUID struct {
	Name  string
	Slot  string
	Known bool
	Value GUID
}

// Public WPD/COM identities of the remaining captured blocks (cross-source:
// the 16-byte constants at 0x4ba0a0..0x4ba21f are byte-identical to these SDK
// identifiers):
//
//	0x4ba0a0 CLSID_PortableDevice
//	0x4ba0b0 CLSID_PortableDeviceManager
//	0x4ba0c0 CLSID_PortableDeviceValues
//	0x4ba0d0 CLSID_PortableDevicePropVariantCollection
//	0x4ba0e0 CLSID_PortableDeviceKeyCollection
//	0x4ba0f0 WPD_CATEGORY_COMMON
//	0x4ba100 WPD_OBJECT_PROPERTIES_V1     (pid 2 = WPD_OBJECT_ID)
//	0x4ba110..0x4ba140 WPD_DEVICE_PROPERTIES_V1 (4 identical blocks)
//	0x4ba150..0x4ba210 WPD_CATEGORY_MTP_EXT_VENDOR_OPERATIONS (13 identical blocks)
var (
	CLSIDPortableDevice                = GUID{0xc5, 0x21, 0x8a, 0x72, 0x9e, 0x3d, 0xd7, 0x48, 0x98, 0x10, 0x86, 0x48, 0x48, 0xf0, 0xf4, 0x04}
	CLSIDPortableDeviceManager         = GUID{0xec, 0x0c, 0xf1, 0x0a, 0xcd, 0x2e, 0x92, 0x4b, 0x95, 0x81, 0x34, 0xf6, 0xae, 0x06, 0x37, 0xf3}
	CLSIDPortableDeviceValues          = GUID{0x03, 0xd5, 0x15, 0x0c, 0x17, 0xd0, 0xce, 0x47, 0x90, 0x16, 0x7b, 0x3f, 0x97, 0x87, 0x21, 0xcc}
	CLSIDPortableDevicePropVariantColl = GUID{0x2f, 0x9e, 0xa9, 0x08, 0x6d, 0x6d, 0x80, 0x4b, 0xaf, 0x5a, 0xba, 0xf2, 0xbc, 0xbe, 0x4c, 0xb9}
	CLSIDPortableDeviceKeyCollection   = GUID{0x2d, 0x02, 0x2d, 0xde, 0x80, 0x24, 0xbe, 0x43, 0x97, 0xf0, 0xd1, 0xfa, 0x2c, 0xf9, 0x8f, 0x4f}
	CategoryObjectProps                = GUID{0x0d, 0x49, 0x6b, 0xef, 0xd8, 0x5c, 0x7a, 0x43, 0xaf, 0xfc, 0xda, 0x8b, 0x60, 0xee, 0x4a, 0x3c} // WPD_OBJECT_PROPERTIES_V1
	IIDPortableDeviceValues            = GUID{0xf2, 0xf6, 0x48, 0x68, 0x55, 0x31, 0x86, 0x4f, 0xb6, 0xf5, 0x26, 0x3e, 0xee, 0xab, 0x31, 0x43}
)

// Named fmtid blocks. All captured blocks are now identified; the Named form is
// kept so call sites can name the block by its capture slot.
var (
	GUIDDataBlockKey = NamedGUID{Name: "WPD_OBJECT_PROPERTIES_V1", Slot: "0x4ba100 (slot 0x4be640)",
		Known: true, Value: CategoryObjectProps}
	GUIDBufferSeg1 = NamedGUID{Name: "category GUID seg1", Slot: "0x4be6e4", Known: true, Value: CategoryMTPExt}
	GUIDBufferSeg2 = NamedGUID{Name: "category GUID seg2", Slot: "0x4be1e8", Known: true, Value: CategoryMTPExt}
	GUIDBufferSeg3 = NamedGUID{Name: "category GUID seg3", Slot: "0x4be48c", Known: true, Value: CategoryMTPExt}
)

// PIDDataBlock is WPD_OBJECT_ID (pid 2 of WPD_OBJECT_PROPERTIES_V1) — the key
// the data-block assembler writes the opcode under.
const PIDDataBlock uint32 = 2

// Property IDs of WPD_CATEGORY_COMMON (public SDK values; they are the pids of
// the second captured property set).
const (
	PIDCommandCategory uint32 = 1001 // 0x3e9 WPD_PROPERTY_COMMON_COMMAND_CATEGORY [VT_CLSID]
	PIDCommandID       uint32 = 1002 // 0x3ea WPD_PROPERTY_COMMON_COMMAND_ID [VT_UI4]
	PIDCommonHRESULT   uint32 = 1003 // 0x3eb WPD_PROPERTY_COMMON_HRESULT [VT_ERROR]
)

// Property IDs of WPD_CATEGORY_MTP_EXT_VENDOR_OPERATIONS (public SDK values;
// they are the pids seen in the capture).
const (
	PIDOperationCode     uint32 = 1001 // 0x3e9 [VT_UI4]
	PIDOperationParams   uint32 = 1002 // 0x3ea [VT_UNKNOWN collection of VT_UI4]
	PIDResponseCode      uint32 = 1003 // 0x3eb [VT_UI4]
	PIDResponseParams    uint32 = 1004 // 0x3ec [VT_UNKNOWN collection of VT_UI4]
	PIDVendorOpCodes     uint32 = 1005 // 0x3ed
	PIDTransferContext   uint32 = 1006 // 0x3ee [VT_LPWSTR]
	PIDTotalDataSize     uint32 = 1007 // 0x3ef [VT_UI8]
	PIDNumBytesToRead    uint32 = 1008 // 0x3f0 [VT_UI4]
	PIDNumBytesRead      uint32 = 1009 // 0x3f1 [VT_UI4]
	PIDNumBytesToWrite   uint32 = 1010 // 0x3f2 [VT_UI4]
	PIDNumBytesWritten   uint32 = 1011 // 0x3f3 [VT_UI4]
	PIDTransferData      uint32 = 1012 // 0x3f4 [VT_VECTOR|VT_UI1]
	PIDOptimalBufferSize uint32 = 1013 // 0x3f5 [VT_UI4]
)

// CmdKey is the pid of one WPD_COMMAND_MTP_EXT_* command key. The capture calls
// these "segment type codes"; the values line up exactly with the SDK header.
type CmdKey uint32

const (
	CmdGetSupportedOpcodes CmdKey = 11 // 0x0b
	CmdNoDataPhase         CmdKey = 12 // 0x0c  WPD_COMMAND_MTP_EXT_EXECUTE_COMMAND_WITHOUT_DATA_PHASE
	CmdDataToRead          CmdKey = 13 // 0x0d  ..._WITH_DATA_TO_READ
	CmdDataToWrite         CmdKey = 14 // 0x0e  ..._WITH_DATA_TO_WRITE
	CmdReadData            CmdKey = 15 // 0x0f  WPD_COMMAND_MTP_EXT_READ_DATA
	CmdWriteData           CmdKey = 16 // 0x10  WPD_COMMAND_MTP_EXT_WRITE_DATA
	CmdEndTransfer         CmdKey = 17 // 0x11  WPD_COMMAND_MTP_EXT_END_DATA_TRANSFER
	CmdVendorDescription   CmdKey = 18 // 0x12  WPD_COMMAND_MTP_EXT_GET_VENDOR_EXTENSION_DESCRIPTION
)

func (c CmdKey) String() string {
	switch c {
	case CmdGetSupportedOpcodes:
		return "GET_SUPPORTED_VENDOR_OPCODES"
	case CmdNoDataPhase:
		return "EXECUTE_COMMAND_WITHOUT_DATA_PHASE"
	case CmdDataToRead:
		return "EXECUTE_COMMAND_WITH_DATA_TO_READ"
	case CmdDataToWrite:
		return "EXECUTE_COMMAND_WITH_DATA_TO_WRITE"
	case CmdReadData:
		return "READ_DATA"
	case CmdWriteData:
		return "WRITE_DATA"
	case CmdEndTransfer:
		return "END_DATA_TRANSFER"
	case CmdVendorDescription:
		return "GET_VENDOR_EXTENSION_DESCRIPTION"
	default:
		return fmt.Sprintf("CMD_%d", c)
	}
}

// Setter slots observed at the capture sites (vtable offsets of the value
// object at 0x4bfc24). Cross-source: every one of them lines up with the public
// IPortableDeviceValues method table (PortableDeviceTypes.h), so the names
// below are the SDK method names, not guesses:
//
//	0x10 GetAt                 0x14 SetValue
//	0x18 GetValue              0x1c SetStringValue
//	0x20 GetStringValue        0x24 SetUnsignedIntegerValue
//	0x28 GetUnsignedIntegerValue
//	0x6c SetGuidValue          0x74 SetBufferValue
//	0x78 GetBufferValue        0x84 SetIPortableDevicePropVariantCollectionValue
//	0xa8 Clear
//
// The semantic fit is exact: 0x1c/0x20 are used with pid 1006 (TRANSFER_CONTEXT,
// VT_LPWSTR), 0x74/0x78 with pid 1012 (TRANSFER_DATA, VT_VECTOR|VT_UI1), 0x84
// with pid 1002 (OPERATION_PARAMS, an IPortableDevicePropVariantCollection), and
// 0xa8 closes each segment (Clear).
const (
	SlotGetAt           uint32 = 0x10
	SlotSetValue        uint32 = 0x14
	SlotGetValue        uint32 = 0x18
	SlotSetString       uint32 = 0x1c
	SlotGetString       uint32 = 0x20
	SlotSetU32          uint32 = 0x24
	SlotGetU32          uint32 = 0x28
	SlotSetU64          uint32 = 0x34 // SetUnsignedLargeIntegerValue (VT_UI8)
	SlotSetGuid         uint32 = 0x6c
	SlotSetBuffer       uint32 = 0x74
	SlotGetBuffer       uint32 = 0x78
	SlotSetPVCollection uint32 = 0x84
	SlotClear           uint32 = 0xa8
)

// VarTypeMarker is the fixed first u16 of the 16-byte value buffer written
// before every opcode payload (22 write sites, always 0x13).
const VarTypeMarker uint16 = 0x13

// ValueKind identifies the value carried by a property.
type ValueKind uint8

const (
	ValNone ValueKind = iota
	ValU32
	ValU64
	ValStr
	ValBuf
	ValGuid
	ValBuf16
)

// Prop is one property key/value pair.
type Prop struct {
	Set     GUID
	SetTag  string
	PID     uint32
	Slot    uint32 // observed wrapper slot (0 when chosen by the caller)
	Kind    ValueKind
	U32     uint32
	U64     uint64
	Str     string
	Buf     []byte
	GUIDVal NamedGUID
	Buf16   [16]byte
}

// Call is one SendCommand invocation on the MTP extension channel.
type Call struct {
	Cmd   CmdKey
	Props []Prop
}

// Message is the complete envelope of one device command.
type Message struct {
	Opcode uint16
	Params []uint32
	Calls  []Call
}

func op(opcode uint16, params []uint32) Prop {
	buf := make([]byte, 0, 4*len(params))
	var w [4]byte
	for _, p := range params {
		binary.LittleEndian.PutUint32(w[:], p)
		buf = append(buf, w[:]...)
	}
	return Prop{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDOperationParams,
		Slot: SlotSetValue, Kind: ValBuf, Buf: buf}
}

func opcodeProp(code uint16) Prop {
	return Prop{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDOperationCode,
		Slot: SlotSetU32, Kind: ValU32, U32: uint32(code)}
}

// OpcodeBuffer builds the 16-byte value buffer accompanying an opcode payload:
// zero-filled with the leading u16 set to 0x13 (§5.18 / §5.21).
func OpcodeBuffer() [16]byte {
	var b [16]byte
	binary.LittleEndian.PutUint16(b[0:], VarTypeMarker)
	return b
}

// NoDataPhase builds a command with no data phase
// (WPD_COMMAND_MTP_EXT_EXECUTE_COMMAND_WITHOUT_DATA_PHASE — the constructor #1
// shape, value 0x0c recorded at 0x47e8e6).
func NoDataPhase(opcode uint16, params ...uint32) Message {
	return Message{Opcode: opcode, Params: params, Calls: []Call{
		{Cmd: CmdNoDataPhase, Props: []Prop{opcodeProp(opcode), op(opcode, params)}},
	}}
}

// DataToRead builds a read flow: execute-with-read -> read chunks -> end.
// This is the constructor #2/#3/#5 shape (value 0x0d + 0x0f + 0x11).
func DataToRead(opcode uint16, totalSize uint64, params ...uint32) Message {
	ctx := Prop{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDTransferContext,
		Slot: SlotSetString, Kind: ValStr, Str: "<transfer-context>"}
	return Message{Opcode: opcode, Params: params, Calls: []Call{
		{Cmd: CmdDataToRead, Props: []Prop{opcodeProp(opcode), op(opcode, params)}},
		{Cmd: CmdReadData, Props: []Prop{
			ctx,
			{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDNumBytesToRead,
				Slot: SlotSetU32, Kind: ValU32, U32: uint32(totalSize)},
		}},
		{Cmd: CmdEndTransfer, Props: []Prop{ctx}},
	}}
}

// DataToWrite builds a write flow: execute-with-write -> write chunks -> end.
// This is the constructor #6 / d0xx shape (values 0x0e + 0x10 + 0x11).
func DataToWrite(opcode uint16, data []byte, params ...uint32) Message {
	ctx := Prop{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDTransferContext,
		Slot: SlotSetString, Kind: ValStr, Str: "<transfer-context>"}
	return Message{Opcode: opcode, Params: params, Calls: []Call{
		{Cmd: CmdDataToWrite, Props: []Prop{
			opcodeProp(opcode), op(opcode, params),
			{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDTotalDataSize,
				Slot: SlotSetU64, Kind: ValU64, U64: uint64(len(data))},
		}},
		{Cmd: CmdWriteData, Props: []Prop{
			ctx,
			{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDNumBytesToWrite,
				Slot: SlotSetU32, Kind: ValU32, U32: uint32(len(data))},
			{Set: CategoryMTPExt, SetTag: "MTP_EXT", PID: PIDTransferData,
				Slot: SlotSetBuffer, Kind: ValBuf, Buf: append([]byte(nil), data...)},
		}},
		{Cmd: CmdEndTransfer, Props: []Prop{ctx}},
	}}
}

// D0xxFlow builds the WPD MTP write-with-data transfer for a 1-byte device
// property reset (0x00480228): SetDevicePropValue (0x1016) with OperationParams
// = [propCode] and 1-byte payload = [val].
//
// Note: GUIDDataBlockKey (WPD_OBJECT_PROPERTIES_V1 pid 2) in the disassembly of
// 0x0047e798 was a local PROPVARIANT staging key inside a temporary Values
// object to extract VT_UI4 elements into IPortableDevicePropVariantCollection;
// it is never passed in the SendCommand parameter bag.
func D0xxFlow(propCode uint16, val uint8) Message {
	return DataToWrite(0x1016, []byte{val}, uint32(propCode))
}

func u32sToBytes(vals []uint32) []byte {
	out := make([]byte, 0, 4*len(vals))
	var w [4]byte
	for _, v := range vals {
		w[0], w[1], w[2], w[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
		out = append(out, w[:]...)
	}
	return out
}

// Marshal encodes the message to the canonical command-construction byte stream
// used for byte-level regression comparison. Layout (ours, documented):
//
//	"M1" | u16 opcode | u16 ncalls | calls...
//	call = u8 cmdkey | u16 nprops | props...
//	prop = u8 settag | 16B fmtid | u32 pid | u32 slot | u8 kind | value
func (m Message) Marshal() []byte {
	out := []byte{'M', '1'}
	var h [2]byte
	binary.LittleEndian.PutUint16(h[:], m.Opcode)
	out = append(out, h[:]...)
	binary.LittleEndian.PutUint16(h[:], uint16(len(m.Calls)))
	out = append(out, h[:]...)
	var w [4]byte
	for _, c := range m.Calls {
		out = append(out, byte(c.Cmd))
		binary.LittleEndian.PutUint16(h[:], uint16(len(c.Props)))
		out = append(out, h[:]...)
		for _, p := range c.Props {
			out = append(out, []byte(p.SetTag)...)
			out = append(out, 0)
			out = append(out, p.Set[:]...)
			binary.LittleEndian.PutUint32(w[:], p.PID)
			out = append(out, w[:]...)
			binary.LittleEndian.PutUint32(w[:], p.Slot)
			out = append(out, w[:]...)
			out = append(out, byte(p.Kind))
			switch p.Kind {
			case ValU32:
				binary.LittleEndian.PutUint32(w[:], p.U32)
				out = append(out, w[:]...)
			case ValU64:
				var q [8]byte
				binary.LittleEndian.PutUint64(q[:], p.U64)
				out = append(out, q[:]...)
			case ValStr:
				binary.LittleEndian.PutUint16(h[:], uint16(len(p.Str)))
				out = append(out, h[:]...)
				out = append(out, []byte(p.Str)...)
			case ValBuf:
				binary.LittleEndian.PutUint32(w[:], uint32(len(p.Buf)))
				out = append(out, w[:]...)
				out = append(out, p.Buf...)
			case ValGuid:
				if p.GUIDVal.Known {
					out = append(out, 1)
					out = append(out, p.GUIDVal.Value[:]...)
				} else {
					out = append(out, 0)
					out = append(out, make([]byte, 16)...)
				}
			case ValBuf16:
				out = append(out, p.Buf16[:]...)
			}
		}
	}
	return out
}

// Describe renders one property for the probe log.
func (p Prop) Describe() string {
	val := ""
	switch p.Kind {
	case ValU32:
		val = fmt.Sprintf("u32=%d", p.U32)
	case ValU64:
		val = fmt.Sprintf("u64=%d", p.U64)
	case ValStr:
		val = fmt.Sprintf("str=%q", p.Str)
	case ValBuf:
		val = fmt.Sprintf("buf=%dB", len(p.Buf))
	case ValGuid:
		if p.GUIDVal.Known {
			val = "guid=" + p.GUIDVal.Value.String()
		} else {
			val = "guid=<unrecorded:" + p.GUIDVal.Slot + ">"
		}
	}
	return fmt.Sprintf("%s\\%d %s", p.SetTag, p.PID, val)
}
