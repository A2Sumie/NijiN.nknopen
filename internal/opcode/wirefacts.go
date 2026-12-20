// Wire facts recovered from the recorded real-device USB/PTP traffic (z8-ptp
// session reconstruction: 309 transactions, 4 opcodes, zero events, zero error
// responses). This file is the operation-level register: every entry names the
// exact parameter block and data phase that was observed on the wire, with the
// transaction frames as the evidence anchor.
//
// Grades:
//
//	A = reproduced byte-exact from the wire record;
//	B = wire-observed but the semantic binding is inferred;
//	C = parameterised (not observed).
//
// Nothing here is Nikon firmware: these are interface constants and recorded
// parameter shapes (see NOTICE.md).
package opcode

// WireFact is one operation-level fact of the real link.
type WireFact struct {
	Name    string
	Opcode  uint16
	Params  []uint32 // recorded 5-word parameter block (0x94xx family)
	DataLen int      // recorded data-phase length; -1 = no data phase
	Result  string   // recorded meaning
	Frame   string   // evidence anchor (transaction frames)
	Grade   string
}

// WireFacts is the register of wire-verified operation shapes.
var WireFacts = []WireFact{
	{Name: "mem_read", Opcode: 0x94ff,
		Params: []uint32{0, 0, 0, 0, 0}, DataLen: -1,
		Result: "内存区读：5 字参数 [area, addr/记录号, len, flags, 0]；len=0 表示整记录读；" +
			"1 个 Data 容器（12+len）+ 32B 响应",
		Frame: "f75/f81/f159", Grade: "A"},
	{Name: "mem_area_open", Opcode: 0x94fd,
		Params: []uint32{0xf001, 0, 0, 0, 0}, DataLen: -1,
		Result: "开区/进入读出态（无数据相）", Frame: "f71/f187/f1615", Grade: "A"},
	{Name: "mem_area_close", Opcode: 0x94fd,
		Params: []uint32{0xf002, 0, 0, 0, 0}, DataLen: -1,
		Result: "关区/退出读出态（无数据相）", Frame: "f183/f1611/f3039", Grade: "A"},
	{Name: "errlog_read", Opcode: 0x94ff,
		Params: []uint32{0xf04c, 0, 0x3c, 0, 0}, DataLen: 0x3c,
		Result: "错误日志 = 60B = 5×12B 槽（ErrLogDetails.txt Err 01–05）",
		Frame:  "f129", Grade: "A"},
	{Name: "version_record", Opcode: 0x94ff,
		Params: []uint32{0xf003, 0, 0x80, 0, 0}, DataLen: 0x80,
		Result: "版本记录读：0xf003 记录号寻址，每记录 0x80B（记录 4/5/6/8/9/0xc）",
		Frame:  "f87–f117", Grade: "A"},
	{Name: "shutter_total", Opcode: 0x94ff,
		Params: []uint32{0xf046, 8, 4, 0, 0}, DataLen: 4,
		Result: "0xf046@8 = 快门总数 u32 LE（好机样本 42 877）",
		Frame:  "f123", Grade: "B"},
	{Name: "temperature_log", Opcode: 0x94ff,
		Params: []uint32{0xf271, 1, 0, 0, 0}, DataLen: 40,
		Result: "0xf271@1 = 温度记录 40B（len=0 整记录；u16BE/256 °C，样本 46.09/44.19/40.70/0/0/44.20）",
		Frame:  "f159", Grade: "B"},
	{Name: "resp_memory_family", Opcode: 0x94ff,
		Params: []uint32{0x2001, 0, 0, 0, 0}, DataLen: -1,
		Result: "0x94xx 响应 = 32B 5 参数 [0x2001,0,0,0,0]（响应码在参数 0 回显）",
		Frame:  "f74/f92/f200", Grade: "A"},
	{Name: "resp_standard", Opcode: 0x1014,
		Params: nil, DataLen: -1,
		Result: "标准 op（0x1014/0x1015）响应 = 12B 裸 0x2001",
		Frame:  "f70", Grade: "A"},
	{Name: "no_open_session", Opcode: 0,
		Params: nil, DataLen: -1,
		Result: "无 OpenSession/GetDeviceInfo 即可读全区：插机到首令 11.9s 内 PTP 面无流量，" +
			"全程 0 个 OpenSession/CloseSession/GetDeviceInfo、零事件、零错误响应",
		Frame: "f1–f3039", Grade: "A"},
	{Name: "flags_by_area", Opcode: 0x94ff,
		Params: []uint32{0, 0, 0, 3, 0}, DataLen: -1,
		Result: "flags 是区相关模式位：0xf029（SZ 区）全族 word4=3，其余区=0；0xf029 读后需 Flush ~15s",
		Frame:  "f81–f1607", Grade: "A"},
	{Name: "readout_set", Opcode: 0,
		Params: nil, DataLen: -1,
		Result: "读出流程 = 5 区镜像 zip（Adjust/SZ/Model/Process/Maker），两遍重读逐字节相同；" +
			"与十件套/三件套是两个流程（十件套的 F-ROM/MDT/Eeprom/SIS 未被读）",
		Frame: "f187–f3039", Grade: "A"},
	{Name: "mem_write", Opcode: 0x94fe,
		Params: []uint32{0, 0, 0, 0, 0}, DataLen: -1,
		Result: "维护数据下行写：0x94fe [subcode, addr/lo32, len/hi32, flags/len, 0] + Data-Out + 32B 响应",
		Frame:  "0x484093; Z8 0x02987860", Grade: "A"},
	{Name: "addr_read_f032", Opcode: 0x94ff,
		Params: []uint32{0xf032, 0, 0, 0x40, 0}, DataLen: 0x40,
		Result: "Z8 有限 64 位地址读：0x94ff [0xf032, addr_lo32, addr_hi32, byte_len(1..0x400), 0]；受 0x40800918 五条禁访规则门控",
		Frame:  "Z8 0x40800aa8", Grade: "A"},
	{Name: "addr_write_f033", Opcode: 0x94fe,
		Params: []uint32{0xf033, 0, 0, 0x40, 0}, DataLen: 0x40,
		Result: "Z8 有限 64 位地址写：0x94fe [0xf033, addr_lo32, addr_hi32, byte_len(1..0x400), 0] + Data-Out；响应 r2=写入字节数",
		Frame:  "Z8 0x40800b64", Grade: "A"},
	{Name: "maint_gate_a004", Opcode: 0x94ff,
		Params: []uint32{0xf003, 4, 0x80, 0, 0}, DataLen: -1,
		Result: "Z8 维护门控：未发 0x94fd [0xf001,0,0,0,0] 时，其余 181 个 0xf0xx/0xc152 子码一律由 0x407fe27c 拒回 0xa004",
		Frame:  "Z8 0x407fe27c", Grade: "A"},
	{Name: "region_lang_f006", Opcode: 0x94ff,
		Params: []uint32{0xf006, 0, 2, 0, 0}, DataLen: 2,
		Result: "Z8 RID 0x4C 状态字 2B（抓包样本 09 19）",
		Frame:  "f141; Z8 0x407ff15c", Grade: "A"},
}

// WireFactByName looks one registered fact up.
func WireFactByName(name string) (WireFact, bool) {
	for _, f := range WireFacts {
		if f.Name == name {
			return f, true
		}
	}
	return WireFact{}, false
}

// VersionRecords maps a firmware version family to the 0xf003 record number
// (each record is 0x80B; the value strings sit at the record head). The six
// rows are wire-verified (grade A); the remaining families of the UI list have
// no recorded record number and stay parameterised (grade C).
var VersionRecords = map[string]uint32{
	"ICU":        4,
	"MPU":        5,
	"BootLoader": 6,
	"TSP":        8,
	"VR":         9,
	"Linux":      0xc,
}

// VersionRecordNote records the observed value sample per record (grade A).
var VersionRecordNote = map[uint32]string{
	4:   "0311b0 → ICU 3.11",
	5:   "030000 → MPU 3.00",
	6:   "002 → BootLoader 0.02",
	8:   "020100 → TSP 2.01",
	9:   "010100 → VR 1.01",
	0xc: "0311b0 → Linux 3.11",
}

// WireAreaBinding is the closed area-name <-> area-id binding (grade A: dump
// file name + length + content triple match against the readout images).
var WireAreaBinding = map[uint32]string{
	0xf025: "ICU_ADJUST_INFO",
	0xf029: "ICU_SZ_INFO",
	0xf021: "ICU_MODEL_INFO",
	0xf03d: "ICU_PROCESS_INFO",
	0xf02d: "ICU_MAKER_OPTION",
}

// WireAreaSize is the recorded full width of each closed area in bytes.
var WireAreaSize = map[uint32]uint32{
	0xf025: 0x5ed80,  // Adjust_Info.bin 388,480B = 0x5ED80（勘误：0x5EE80=388,736 为错值）
	0xf029: 0x3cc000, // SZ_Info.bin 3,981,312B
	0xf021: 0x13400,  // Model_Information.bin 78,848B
	0xf03d: 0x20000,  // Process_Information.bin 131,072B
	0xf02d: 0x45a,    // Maker_Option.bin 1,114B
}

// WireAreaFlags is the recorded flags word per area (0xf029 uses 3, others 0).
var WireAreaFlags = map[uint32]uint32{
	0xf029: 3,
}

// RecordArea marks the areas whose word2 is a record selector rather than a
// linear byte offset.
var RecordArea = map[uint32]bool{
	0xf003: true, // version records (each 0x80B)
	0xf271: true, // temperature / service records (len=0 -> whole record)
	0xf046: true, // counter record (offset 8 -> u32 shutter total)
}
