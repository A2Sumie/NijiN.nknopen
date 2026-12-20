// Package opcode holds the vendor opcode dataset, the memory-area catalogue and
// the addressing tables of the camera service protocol.
//
// Provenance: every value in this package is transcription of the recorded
// dataset (evidence/wre/OPCODE_DATASET.md §2 and opcode_dataset.json). Grades:
//
//	A  = byte-level reproducible from the captured image / dataset
//	B  = inferred from call chains and shapes
//	VM = the consumer lives in the VM-protected code (parameterised on purpose)
//
// Nothing here is Nikon firmware; these are interface constants and layout
// parameters (see NOTICE.md).
package opcode

// Direction of a command's data phase.
type Direction uint8

const (
	DirRead    Direction = 'R' // uplink: data phase carries data back to the host
	DirWrite   Direction = 'W' // downlink: data phase carries data to the camera
	DirCommand Direction = 'C' // no data phase
	DirSession Direction = 'S' // session / reset family
)

func (d Direction) String() string {
	switch d {
	case DirRead:
		return "R"
	case DirWrite:
		return "W"
	case DirSession:
		return "S"
	default:
		return "C"
	}
}

// Card is one opcode's parameter card (OPCODE_DATASET §2).
type Card struct {
	Code      uint16
	Ctor      string // constructor id (#1..#6, thunkA/thunkB, d0xx, datetime)
	Argc      int    // argument-count family: 5 (memory), 3 (data/SN), 1 (session)
	Shape     string // documented stack/parameter shape
	Dir       Direction
	Target    string // target area family
	Semantics string
	Anchor    string // evidence anchor (VA / document section)
	Grade     string
}

// Dataset is the complete 36-opcode table. Zero gaps by construction: the
// regression suite asserts Dataset covers exactly the recorded opcode set.
var Dataset = []Card{
	{Code: 0x90c0, Ctor: "#1 0x47e870", Argc: 1,
		Shape: "push 0 x5; ecx=0xffffffff/0", Dir: DirCommand, Target: "快门控制",
		Semantics: "厂商触发拍摄 InitiateCapture（无数据相；旧稿误标为写后 Flush）", Anchor: "0x4a63a5/0x4a63e1; Z8 0x029855a0", Grade: "A"},
	{Code: 0x90c2, Ctor: "#1 0x47e870", Argc: 1,
		Shape: "ecx=布尔 0/1, push 0 x5", Dir: DirCommand, Target: "主机控制态",
		Semantics: "切换主机控制态 ChangeCameraMode（0=退出 / 1=进入；时间同步前后成对调用）", Anchor: "0x481e2c/0x481e51; Z8 0x02985620", Grade: "A"},
	{Code: 0x5011, Ctor: "0x47fd18(datetime 专用)", Argc: 0,
		Shape: "经 0x1016 SetDevicePropValue [0x5011] + 33B UTF-16LE", Dir: DirWrite, Target: "日期时间属性",
		Semantics: "标准设备属性 DateTime（经 0x1016 写 PTP UTF-16LE 串 YYYYMMDDThhmmss）", Anchor: "0x481d0c / 0x47fd18; Z8 0x440ce850", Grade: "A"},
	{Code: 0x94fd, Ctor: "#1 0x47e870", Argc: 5,
		Shape: "线上 5 字参数 [subcode, p2, p3, p4, 0]，严格无数据相（CmdNoDataPhase=12）",
		Dir: DirCommand, Target: "维护控制/Flush 族（Z8 共 99 子码）",
		Semantics: "维护无数据控制族（0xf001 进入维护使能 / 0xf002 退出 / 各区 SNOR Flush / 0xf031 NVRAM 复位）",
		Anchor:    "0x483f1e/0x483f39/0x4a46b9/0x4a63c5; wire f71/f183+; Z8 0x02987820", Grade: "A"},
	{Code: 0x94fe, Ctor: "#6 0x47f348", Argc: 5,
		Shape: "线上 5 字参数 [subcode, addr/lo32, len/hi32, flags/len, 0] + Data-Out（CmdDataToWrite=14→16→17）",
		Dir: DirWrite, Target: "维护写族（Z8 共 33 子码，含 0xf033）",
		Semantics: "维护数据下行写族（校准区写 0xf022/0xf02a/0xf03e 等 + 0xf033 有限 64 位地址写）",
		Anchor:    "0x484093 (func 0x48405c); Z8 0x02987860", Grade: "A"},
	{Code: 0x94ff, Ctor: "#2/#3/#4/#5", Argc: 5,
		Shape: "线上 5 字参数 [subcode, addr/记录号/lo32, len/hi32, flags/len, 0] + Data-In（CmdDataToRead=13→15→17）",
		Dir: DirRead, Target: "维护读族（Z8 共 50 子码，含 0xf032）",
		Semantics: "维护数据上行读族（校准区读 + 0xf003 版本 + 0xf04c 错误日志 + 0xf271 温度 + 0xf032 有限 64 位地址读）",
		Anchor:    "0x483f78/0x483fbf/0x484001/0x48404f; wire f75+; Z8 0x029878a0", Grade: "A"},
	{Code: 0xd015, Ctor: "0x480228(d0xx)", Argc: 1,
		Shape: "经 0x1016 [0xd015] + 1B {0x01}", Dir: DirSession, Target: "菜单复位属性",
		Semantics: "复位视频拍摄菜单 MovieShootingMenu（0x1016 SetDevicePropValue；Z8 改走 0x94fd/0xf031）", Anchor: "0x481dd5", Grade: "A"},
	{Code: 0xd045, Ctor: "0x480228(d0xx)", Argc: 1,
		Shape: "经 0x1016 [0xd045] + 1B {0x01}", Dir: DirSession, Target: "菜单复位属性",
		Semantics: "复位拍摄菜单 ShootingMenu（0x1016 SetDevicePropValue；Z8 改走 0x94fd/0xf031）", Anchor: "0x481d69", Grade: "A"},
	{Code: 0xd15d, Ctor: "0x480228(d0xx)", Argc: 1,
		Shape: "经 0x1016 [0xd15d] + 1B {0x01}", Dir: DirSession, Target: "菜单复位属性",
		Semantics: "复位白平衡 WhiteBalance（0x1016 SetDevicePropValue；Z8 改走 0x94fd/0xf031）", Anchor: "0x481db1", Grade: "A"},
	{Code: 0xd20e, Ctor: "0x480228(d0xx)", Argc: 1,
		Shape: "经 0x1016 [0xd20e] + 1B {0x01}", Dir: DirSession, Target: "菜单复位属性",
		Semantics: "复位自定义设定 CustomSettings（0x1016 SetDevicePropValue；Z8 改走 0x94fd/0xf031）", Anchor: "0x481d8d", Grade: "A"},
	{Code: 0xd235, Ctor: "0x480228(d0xx)", Argc: 1,
		Shape: "经 0x1016 [0xd235] + 1B {0x01}", Dir: DirSession, Target: "菜单复位属性",
		Semantics: "复位视频白平衡 MovieWhiteBalance（0x1016 SetDevicePropValue；Z8 改走 0x94fd/0xf031）", Anchor: "0x481df9", Grade: "A"},
	{Code: 0xd10c, Ctor: "0x4806e8(专用)", Argc: 0,
		Shape: "经 0x1015 [0xd10c] -> 1B u8", Dir: DirRead, Target: "只读设备属性",
		Semantics: "只读设备属性 USBSpeed（0x1015 读 1B：1=USB2.0 / 2=USB3.0；wire f177=1，Z8 0x440ce9a0 证实只读）",
		Anchor:    "0x4806e8; wire f177; Z8 0x440ce9a0", Grade: "A"},
	{Code: 0xfc01, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x01 命令面",
		Semantics: "0x01 三模式族 fc 面", Anchor: "0x481b7d", Grade: "B"},
	{Code: 0xfc02, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x02 命令面",
		Semantics: "0x02 三模式族 fc 面", Anchor: "0x481b89", Grade: "B"},
	{Code: 0xfc1d, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x1d 命令面",
		Semantics: "0x1d 三模式族的 fc 面", Anchor: "0x4817cd", Grade: "B"},
	{Code: 0xfc32, Ctor: "0x48149c(thunkB)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x32 命令面",
		Semantics: "0x32 三模式族 fc 面", Anchor: "0x4817e5", Grade: "B"},
	{Code: 0xfc35, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x35 命令面",
		Semantics: "0x35 三模式族 fc 面", Anchor: "0x4817d8", Grade: "B"},
	{Code: 0xfc66, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x66 命令面",
		Semantics: "0x66 三模式族 fc 面", Anchor: "0x481795", Grade: "B"},
	{Code: 0xfc73, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x73 命令面",
		Semantics: "0x73 三模式族 fc 面", Anchor: "0x4817fd", Grade: "B"},
	{Code: 0xfc82, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0x82 命令面",
		Semantics: "0x82 三模式族 fc 面", Anchor: "0x481789", Grade: "B"},
	{Code: 0xfcc1, Ctor: "0x481484(thunkA)", Argc: 3,
		Shape: "push 3 x u32", Dir: DirCommand, Target: "操作 0xc1 命令面",
		Semantics: "0xc1 三模式族 fc 面", Anchor: "0x4817f1", Grade: "B"},
	{Code: 0xfd1d, Ctor: "#6 0x47f348", Argc: 3,
		Shape: "push 0", Dir: DirWrite, Target: "0x1d 写面",
		Semantics: "数据下行", Anchor: "0x481584", Grade: "B"},
	{Code: 0xfd31, Ctor: "#6 0x47f348", Argc: 3,
		Shape: "push 0", Dir: DirWrite, Target: "0x31 写面",
		Semantics: "数据下行", Anchor: "0x4816c4", Grade: "B"},
	{Code: 0xfd35, Ctor: "#6 0x47f348", Argc: 3,
		Shape: "push 0", Dir: DirWrite, Target: "0x35 写面",
		Semantics: "数据下行", Anchor: "0x4815a0", Grade: "B"},
	{Code: 0xfd66, Ctor: "#6 0x47f348", Argc: 3,
		Shape: "push 0", Dir: DirWrite, Target: "0x66 写面",
		Semantics: "数据下行", Anchor: "0x4815f4", Grade: "B"},
	{Code: 0xfd80, Ctor: "#6 0x47f348", Argc: 3,
		Shape: "push 0 x3", Dir: DirWrite, Target: "0x80 写面",
		Semantics: "数据下行", Anchor: "0x481b54", Grade: "B"},
	{Code: 0xfdb2, Ctor: "#6 0x47f348", Argc: 3,
		Shape: "push 0,len,0,0,0,0; ecx=数据块指针", Dir: DirWrite, Target: "写17（校准/EEPROM/F-ROM 数据块）",
		Semantics: "数据块写（KGD/校准写相位）", Anchor: "0x4a5b7b/0x4a5ba9/0x4a5c02", Grade: "A"},
	{Code: 0xfdc1, Ctor: "#6 0x47f348", Argc: 3,
		Shape: "push 0 x3", Dir: DirWrite, Target: "0xc1 写面",
		Semantics: "数据下行", Anchor: "0x48174c", Grade: "B"},
	{Code: 0xfe1d, Ctor: "#2 0x47eb74", Argc: 3,
		Shape: "push 0 x2", Dir: DirRead, Target: "0x1d 读面",
		Semantics: "数据上行", Anchor: "0x48150d", Grade: "B"},
	{Code: 0xfe31, Ctor: "#2/#3", Argc: 3,
		Shape: "push 0 x3 / 0 x2", Dir: DirRead, Target: "0x31 读面",
		Semantics: "数据上行", Anchor: "0x481620/0x481668", Grade: "B"},
	{Code: 0xfe34, Ctor: "#2 0x47eb74", Argc: 3,
		Shape: "push 0 x3", Dir: DirRead, Target: "0x34 读面",
		Semantics: "数据上行", Anchor: "0x481778", Grade: "B"},
	{Code: 0xfe35, Ctor: "#2 0x47eb74", Argc: 3,
		Shape: "push 0 x2", Dir: DirRead, Target: "0x35 读面",
		Semantics: "数据上行", Anchor: "0x48152a", Grade: "B"},
	{Code: 0xfe42, Ctor: "#2 0x47eb74", Argc: 3,
		Shape: "push 0,4,0,0,0,0（含块长 4）", Dir: DirRead, Target: "0x42 读面",
		Semantics: "数据上行（0x49f7a0 域）", Anchor: "0x49f89b", Grade: "B"},
	{Code: 0xfe66, Ctor: "#2 0x47eb74", Argc: 3,
		Shape: "push 0 x3", Dir: DirRead, Target: "0x66 读面",
		Semantics: "数据上行", Anchor: "0x4815cc", Grade: "B"},
	{Code: 0xfeb2, Ctor: "#5/#2", Argc: 3,
		Shape: "push 0,1,0,0,0,0; ecx=读回槽", Dir: DirRead, Target: "读19（回读校验）",
		Semantics: "数据块读回校验（与 0xfdb2 成对）", Anchor: "0x4a5bc8/0x4a5c22", Grade: "A"},
	{Code: 0xfec1, Ctor: "#2/#3", Argc: 3,
		Shape: "push 0 x3", Dir: DirRead, Target: "机身信息读面",
		Semantics: "读序列号", Anchor: "0x4816f0/0x481725", Grade: "B"},
}

// ByCode returns the parameter card for an opcode.
func ByCode(code uint16) (Card, bool) {
	for _, c := range Dataset {
		if c.Code == code {
			return c, true
		}
	}
	return Card{}, false
}

// Callsites returns the recorded constructor call sites for an opcode.
func Callsites(code uint16) []Callsite { return callsitesByOpcode[code] }

// AllCallsites flattens every recorded call site.
func AllCallsites() []Callsite {
	out := make([]Callsite, 0, 64)
	for _, cs := range callsitesByOpcode {
		out = append(out, cs...)
	}
	return out
}

// ---------------- memory areas ----------------

// Area describes one memory-debugger area.
type Area struct {
	Name       string // UI name (FUNCTION_MATRIX §3)
	File       string // dump/restore file name (progress strings, grade A)
	Desc       string
	Writable   bool
	AddrFmt    string // address rendering used in progress lines
	Selector   uint32 // selector -> area_id jump table index (0x48133c); 0 = unknown
	AreaID     uint32 // 0x94ff read subcode carried on the wire; 0 = write-only or parameterised
	WriteID    uint32 // 0x94fe write subcode carried on the wire; 0 = read-only or parameterised
	FlushID    uint32 // 0x94fd SNOR flush subcode; 0 = none / IPC-direct
	FlushParam uint32 // p2 word passed to FlushID (0xf02c uses 0x1f; others 0)
	Size       uint32 // recorded full width in bytes (0 = not recorded)
	Flags      uint32 // recorded flags word p4 (0xf029/0xf02a -> 3)
	Z8RID      string // backing Z8 v3.12 SNOR RID / IPC target
	Grade      string // confidence of the *name <-> addressing* binding
}

// ReadAreas is the 19-area read set (NKN_MINUS_SCF §0, 0x482b10-0x483ec0).
// The five .Z8_AdjData readout areas carry a wire-closed area id / width / flags
// triple (grade A: dump file name + length + content + Z8 v3.12 RID match);
// additional Z8-verified areas carry their exact read/write/flush subcodes.
var ReadAreas = []Area{
	{Name: "ICU_EEPROM", File: "IcuEeprom.bin", Desc: "ICU EEPROM（旧机型区；Z8 已并入 SNOR RID）", Writable: true, AddrFmt: "0x%08x", Grade: "C（area_id 未闭环）"},
	{Name: "ICU_F_ROM1", File: "IcuFrom1.bin", Desc: "ICU F-ROM1（配置区，写后需 Init+Flush）", Writable: true, AddrFmt: "0x%08x", Grade: "C（area_id 未闭环）"},
	{Name: "ICU_F_ROM2", File: "IcuFrom2.bin", Desc: "ICU F-ROM2（含 DPC 坏点图，写后需 Init+Flush）", Writable: true, AddrFmt: "0x%08x", Grade: "C（area_id 未闭环）"},
	{Name: "ICU_MDT", File: "IcuMDT.bin", Desc: "ICU MDT（制造缺陷像素表 9MB）", Writable: true, AddrFmt: "0x%08x",
		AreaID: 0xf073, WriteID: 0xf074, FlushID: 0xf079, Size: 0x900000, Z8RID: "RID 0x54..0x59", Grade: "A（Z8 0x440ec590 闭环）"},
	{Name: "ICU_RAM", File: "", Desc: "ICU RAM（Z8 请用 0xf032/0xf033 64 位有限地址读写）", Writable: false, AddrFmt: "0x%08x",
		Z8RID: "0xf032/0xf033 (64-bit VA)", Grade: "A（Z8 走 0xf032/0xf033）"},
	{Name: "ICU_PROCESS_INFO", File: "Process_Information.bin", Desc: "工序信息（Z8 RID 0x09）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x0a, AreaID: 0xf03d, WriteID: 0xf03e, FlushID: 0xf03f, Size: 0x20000, Z8RID: "RID 0x09", Grade: "A（区名↔area_id↔Z8 RID 闭环）"},
	{Name: "ICU_SZ_INFO", File: "SZ_Info.bin", Desc: "快门/传感器大标定区（flags=3；Flush 0xf02c p2=0x1f）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x0b, AreaID: 0xf029, WriteID: 0xf02a, FlushID: 0xf02c, FlushParam: 0x1f, Size: 0x3cc000, Flags: 3, Z8RID: "RID 0x5B (mux p4=3)", Grade: "A（区名↔area_id↔Z8 RID 闭环）"},
	{Name: "ICU_ADJUST_INFO", File: "Adjust_Info.bin", Desc: "调整信息标定主区（+0x00=RID 0x3D 7 位序列号）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x0c, AreaID: 0xf025, WriteID: 0xf026, FlushID: 0xf028, Size: 0x5ed80, Z8RID: "RID 0x3C (+RID 0x3D SN)", Grade: "A（区名↔area_id↔Z8 RID 闭环）"},
	{Name: "ICU_MODEL_INFO", File: "Model_Information.bin", Desc: "机型标定信息（含 AUDIO/LENS/Z 8）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x0d, AreaID: 0xf021, WriteID: 0xf022, FlushID: 0xf024, Size: 0x13400, Z8RID: "RID 0x12 (0x1fffcB 槽)", Grade: "A（区名↔area_id↔Z8 RID 闭环）"},
	{Name: "ICU_MAKER_OPTION", File: "Maker_Option.bin", Desc: "厂商选项（Z8 RID 0x08，0xf032/0xf033 保护镜像）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x0e, AreaID: 0xf02d, WriteID: 0xf02e, FlushID: 0xf030, Size: 0x45a, Z8RID: "RID 0x08", Grade: "A（区名↔area_id↔Z8 RID 闭环）"},
	{Name: "ICU_SERVICE_DATA", File: "", Desc: "服务数据区（Z8 RID 0x0A 0x20000B）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x0f, AreaID: 0xf03a, WriteID: 0xf03b, FlushID: 0xf03c, Size: 0x20000, Z8RID: "RID 0x0A", Grade: "A（跳表+Z8 0x440ec590 闭环）"},
	{Name: "RTC_RAM", File: "", Desc: "状态镜像区（0xf046@8=快门总数 u32）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x10, AreaID: 0xf046, WriteID: 0xf047, Size: 0x100, Z8RID: "RID 0x3E..0x49 状态镜像", Grade: "A（跳表+Z8 0x440ec590 闭环）"},
	{Name: "RTC_RAM_EXMCU_ID", File: "", Desc: "EX-MCU ID（只写槽 0xf048）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x11, AreaID: 0, WriteID: 0xf048, Z8RID: "0xf048 write-only", Grade: "B+（跳表+Z8 0x440ec590）"},
	{Name: "RTC_RAM_ENGINE_ID", File: "", Desc: "Engine ID（只写槽）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x12, AreaID: 0, WriteID: 0xf049, Z8RID: "write-only", Grade: "B+（跳表+Z8 0x440ec590）"},
	{Name: "RTC_RAM_ENGINE_BACKUP", File: "", Desc: "Engine 备份（只读槽 0xf04a，写直返=0）", Writable: true, AddrFmt: "0x%08x",
		Selector: 0x13, AreaID: 0xf04a, WriteID: 0, Z8RID: "0xf04a read-only", Grade: "B+（跳表+Z8 0x440ec590）"},
	{Name: "MPU_EEPROM", File: "_E2P.bin", Desc: "EX2070 Sub-CPU EEPROM（0x%04x 地址，IPC 转发）", Writable: true, AddrFmt: "0x%04x",
		AreaID: 0xf044, WriteID: 0xf045, Size: 0x1000, Z8RID: "EX2070 EEPROM (IPC)", Grade: "A（Z8 0x407fdc7c 闭环）"},
	{Name: "MPU_F_ROM", File: "_MPU.bin", Desc: "MPU F-ROM", Writable: true, AddrFmt: "0x%08x", Grade: "C（area_id 未闭环）"},
	{Name: "MPU_AF_F_ROM", File: "", Desc: "MPU AF F-ROM", Writable: true, AddrFmt: "0x%08x", Grade: "C（area_id 未闭环）"},
	{Name: "MPU_RAM", File: "", Desc: "EX2070 Sub-CPU RAM（IPC 只读窗 0xf040，0xf041 为写）", Writable: false, AddrFmt: "0x%08x",
		AreaID: 0xf040, WriteID: 0xf041, Z8RID: "EX2070 RAM (IPC)", Grade: "A（Z8 0x407fdc7c 闭环）"},
}

// WriteAreas is the 17-area write set = read set minus ICU_RAM / MPU_RAM.
func WriteAreas() []Area {
	out := make([]Area, 0, 17)
	for _, a := range ReadAreas {
		if a.Writable {
			out = append(out, a)
		}
	}
	return out
}

// AreaByName looks an area up by its UI name.
func AreaByName(name string) (Area, bool) {
	for _, a := range ReadAreas {
		if a.Name == name {
			return a, true
		}
	}
	return Area{}, false
}

// AreaBySubcode looks an area up by either its read (0x94ff) or write (0x94fe) subcode.
func AreaBySubcode(subcode uint32) (Area, bool) {
	if subcode == 0 {
		return Area{}, false
	}
	for _, a := range ReadAreas {
		if a.AreaID == subcode || a.WriteID == subcode {
			return a, true
		}
	}
	return Area{}, false
}

// FlushForArea returns the 0x94fd SNOR flush subcode and p2 parameter for a read/write area.
func FlushForArea(subcode uint32) (flushID, flushParam uint32, ok bool) {
	if subcode == 0xf004 || subcode == 0xf006 {
		return 0xf007, 0, true
	}
	if a, found := AreaBySubcode(subcode); found && a.FlushID != 0 {
		return a.FlushID, a.FlushParam, true
	}
	return 0, 0, false
}

// Area IDs observed on the wire (OPCODE_TABLE §4 + SYSTEMATIC_RE §5.62: 22 ids).
var AreaIDs = map[string]string{
	"0xf001": "0x4a7928", "0xf002": "0x4a796b", "0xf003": "0x4952b6", "0xf004": "0x48147b",
	"0xf024": "0x49f106", "0xf028": "0x481ae2+6", "0xf02c": "0x49f076", "0xf030": "0x49f226",
	"0xf03f": "0x49f196,0x4b704f", "0xf04c": "0x4a42fb", "0xf04d": "0x4a46aa",
	"0xf094": "0x4a63b6,0x4b6fbd", "0xf271": "0x49fa69",
}

// SelectorPair is one entry of the 0x48133c selector -> area_id jump table
// (read side 0x481362 / write side 0x48140c; ecx=0 read / 1 write;
// edx=0x0a..0x15).
//
// Selector == case number (the tool's progress-render jump table 0x481f1e
// slots 0..0x13): 0x0a<->case10 … 0x13<->case19. The old guess table
// ("selector order = ICU area order", selector 0x0a = ICU EEPROM …) is void:
// it mis-assigned all five verified areas. The binding is closed by
// selector->area_id (A) x area_id->content->file (A, wire record) x
// file->case->name (A).
//
// ReadID/WriteID == 0 means that direction returns 0 directly (no area behind
// it); Case == 0 means the row has no progress-render case slot (0x14 empty
// both ways, 0x15 the data-stream pair).
type SelectorPair struct {
	Selector uint32
	ReadID   uint32 // area id used on the read path; 0 = that direction returns 0
	WriteID  uint32 // area id used on the write path; 0 = that direction returns 0
	Case     uint32 // case number of the 0x481f1e jump table (= selector)
	Name     string // area name (A for the five closed areas, B+ otherwise)
	File     string // dump file name ("" when the area has no file)
	Size     uint32 // recorded width in bytes (0 = not recorded)
	Grade    string
	Note     string
}

// SelectorTable is the recovered selector -> area_id double jump table, rows
// 0x0a..0x13 backfilled from the closed binding (grade A for 0x0a..0x0e, B+
// for 0x0f..0x13: no capture content evidence yet, selector=case rule applied).
var SelectorTable = []SelectorPair{
	{Selector: 0x0a, ReadID: 0xf03d, WriteID: 0xf03e, Case: 10,
		Name: "ICU_PROCESS_INFO", File: "Process_Information.bin", Size: 0x20000,
		Grade: "A", Note: "选择子=case 号；读写差 1"},
	{Selector: 0x0b, ReadID: 0xf029, WriteID: 0xf02a, Case: 11,
		Name: "ICU_SZ_INFO", File: "SZ_Info.bin", Size: 0x3cc000,
		Grade: "A", Note: "全族 flags=3；读后 Flush ~15s"},
	{Selector: 0x0c, ReadID: 0xf025, WriteID: 0xf026, Case: 12,
		Name: "ICU_ADJUST_INFO", File: "Adjust_Info.bin", Size: 0x5ed80,
		Grade: "A", Note: "区宽 0x5ED80=388,480（勘误后；块读求和锚定）"},
	{Selector: 0x0d, ReadID: 0xf021, WriteID: 0xf022, Case: 13,
		Name: "ICU_MODEL_INFO", File: "Model_Information.bin", Size: 0x13400,
		Grade: "A", Note: "Model/Maker 读串走 case 13/14，不占 0x11/0x12"},
	{Selector: 0x0e, ReadID: 0xf02d, WriteID: 0xf02e, Case: 14,
		Name: "ICU_MAKER_OPTION", File: "Maker_Option.bin", Size: 0x45a,
		Grade: "A", Note: "选择子=case 号；读写差 1"},
	{Selector: 0x0f, ReadID: 0xf03a, WriteID: 0xf03b, Case: 15,
		Name: "ICU_SERVICE_DATA", File: "",
		Grade: "B+（选择子=case 号推定；无抓包内容佐证）"},
	{Selector: 0x10, ReadID: 0xf046, WriteID: 0xf047, Case: 16,
		Name: "RTC_RAM", File: "",
		Grade: "B+（选择子=case 号推定；读 id 条件项）",
		Note: "读 id 条件：eax==0x447 时 0xf053，否则 0xf046；" +
			"0xf046≠ICU Adjust Info（0xf046@8=快门总数 u32）"},
	{Selector: 0x11, ReadID: 0, WriteID: 0xf048, Case: 17,
		Name: "RTC_RAM_EXMCU_ID", File: "",
		Grade: "B+（选择子=case 号推定）", Note: "读直返=0（只写/只提交）"},
	{Selector: 0x12, ReadID: 0, WriteID: 0xf049, Case: 18,
		Name: "RTC_RAM_ENGINE_ID", File: "",
		Grade: "B+（选择子=case 号推定）", Note: "读直返=0（只写/只提交）"},
	{Selector: 0x13, ReadID: 0xf04a, WriteID: 0, Case: 19,
		Name: "RTC_RAM_ENGINE_BACKUP", File: "",
		Grade: "B+（选择子=case 号推定）", Note: "写直返=0（只读）"},
	{Selector: 0x14, ReadID: 0, WriteID: 0, Case: 0,
		Name: "", File: "", Grade: "A（表本身）", Note: "双向皆直返=0（无区）"},
	{Selector: 0x15, ReadID: 0xf006, WriteID: 0xf004, Case: 0,
		Name: "取数流", File: "", Grade: "A（0x4a4ca8 独用）",
		Note: "读写差 2（表中唯一例外）；无 case 槽"},
}

// Calibration file sets (FUNCTION_MATRIX §4, grade A).
var (
	DigitalCalFiles = []string{"IcuFrom1.bin", "IcuFrom2.bin", "IcuMDT.bin", "IcuEeprom.bin",
		"IcuSIS.bin", "Adjust_Info.bin", "SZ_Info.bin", "Maker_Option.bin",
		"Model_Information.bin", "Process_Information.bin"}
	CameraCalFiles = []string{"CamEeprom.bin", "CamFrom.bin", "CamAfFrom.bin"}
)

// CaseFileBinding maps the progress-render case dispatch (0x481f1e) to calibration files,
// reconciled with SelectorTable (0x0a..0x0e <-> case 10..14).
var CaseFileBinding = map[uint32]string{
	0:  "",
	1:  "IcuFrom1.bin", // case 1 also reused by IcuSIS.bin (documented exception)
	2:  "IcuFrom2.bin",
	3:  "IcuMDT.bin",
	10: "Process_Information.bin",
	11: "SZ_Info.bin",
	12: "Adjust_Info.bin",
	13: "Model_Information.bin",
	14: "Maker_Option.bin",
}

// Connection modes (FUNCTION_MATRIX §1: cbConnectionMode).
var ConnModes = []string{"Safe", "Normal", "Factory", "Service"}

// ResetKinds are the five "Reset xxx" menu commands (FUNCTION_MATRIX §11).
var ResetKinds = []string{"ShootingMenu", "CustomSettings", "WhiteBalance",
	"MovieShootingMenu", "MovieWhiteBalance"}

// VersionSources are the firmware version families (FUNCTION_MATRIX §9). The
// six families with a recorded 0xf003 record number are wire-verified; the
// remaining three stay parameterised (see VersionRecords).
var VersionSources = []string{"ICU", "MPU", "SUB", "BootLoader", "LAN", "WiFi",
	"TSP", "VR", "Linux"}

// ErrorFamilies are the three error-log decoders (FUNCTION_MATRIX §1.1).
var ErrorFamilies = []string{"Accident", "Sequence", "MeteringSensor"}

// BlockCodes are the data-block payload short codes (OPCODE_DATASET §3.2A).
// Payload = the code string itself; the block write/read-back pair is
// 0xfdb2/0xfeb2 (grade A, double source).
type BlockCode struct {
	Code      string
	LiteralVA string
	WriterVA  string
	Flow      string
	Grade     string
}

var BlockCodes = []BlockCode{
	{Code: "Gq", LiteralVA: "0x4a6250", WriterVA: "0x4a6234", Flow: "通用提交/校验和块（提交族 + 校验和步 + KGD 流）", Grade: "A(静态链)"},
	{Code: "Ac", LiteralVA: "0x4a62b0", WriterVA: "0x4a6294", Flow: "校准数据块（读相位）", Grade: "A(静态链)"},
	{Code: "Ac", LiteralVA: "0x4a62d0", WriterVA: "0x4a62b4", Flow: "校准数据块（写相位/btRebootClick 域）", Grade: "A(静态×仿真)"},
	{Code: "SS", LiteralVA: "0x4a62f0", WriterVA: "0x4a62d4", Flow: "0xf001/0xf002 区三连写 1/3", Grade: "A(静态链)"},
	{Code: "US", LiteralVA: "0x4a6330", WriterVA: "0x4a6314", Flow: "0xf001/0xf002 区三连写 2/3", Grade: "A(静态链)"},
	{Code: "QQ", LiteralVA: "0x4a6310", WriterVA: "0x4a62f4", Flow: "0xf001/0xf002 区三连写 3/3", Grade: "A(静态链)"},
	{Code: "GA", LiteralVA: "0x4a63f4", WriterVA: "0x4a6341", Flow: "备用块（干净码无调用者）", Grade: "A(静态链)/流未定"},
	{Code: "QQ", LiteralVA: "0x4b14b8", WriterVA: "0x4b1495", Flow: "btRebootClick 域（0x4a5b5c 块发送变体）", Grade: "A(静态×仿真)"},
}
