// Package opcode — Nikon Z8 v3.12 maintenance lifecycle (0xF001/0xF002) and
// bounded 64-bit address read/write (0xF032/0xF033) protocol rules.
//
// All values here are interface constants, parameter shapes, and virtual-address
// safety bounds verified from protocol analysis; zero firmware bytes are included.
package opcode

import "fmt"

// Z8 0x94xx maintenance subcodes.
const (
	SubcodeMaintOpen       uint32 = 0xf001 // 0x94fd [0xf001,0,0,0,0] -> enables maintenance flag (0x0a047d9fc8 = 1)
	SubcodeMaintClose      uint32 = 0xf002 // 0x94fd [0xf002,0,0,0,0] -> clears maintenance flag (0x0a047d9fc8 = 0)
	SubcodeVersionRead     uint32 = 0xf003 // 0x94ff [0xf003,rec,0x80,0,0] -> 128B version record (1,2,3,4,5,6,8,9,12)
	SubcodeRegionLangWrite uint32 = 0xf004
	SubcodeWirelessWrite   uint32 = 0xf005 // 0x94fe [0xf005,0,1,0,0] -> Z8 1B wireless regulatory flag
	SubcodeRegionLangRead  uint32 = 0xf006 // 0x94ff [0xf006,0,2,0,0] -> Z8 RID 0x4C
	SubcodeRegionLangFlush uint32 = 0xf007 // 0x94fd [0xf007,0,0,0,0] -> flush RID 0x4C to SNOR
	SubcodeWirelessRead    uint32 = 0xf008 // 0x94ff [0xf008,0,1,0,0] -> Z8 1B wireless regulatory flag
	SubcodeNvramReset      uint32 = 0xf031 // 0x94fd [0xf031,mask14b,0,0,0] -> Z8 14-bit NVRAM selective reset
	SubcodeAddrRead        uint32 = 0xf032 // 0x94ff [0xf032,addr_lo32,addr_hi32,byte_len,0] -> 1..0x400B
	SubcodeAddrWrite       uint32 = 0xf033 // 0x94fe [0xf033,addr_lo32,addr_hi32,byte_len,0] -> 1..0x400B
	SubcodeAssertLogClear  uint32 = 0xf04b
	SubcodeErrLogRead      uint32 = 0xf04c // 0x94ff [0xf04c,0,0x3c,0,0] -> read 5x12B service error log (RID 0x4D)
	SubcodeErrLogClear     uint32 = 0xf04d
	SubcodePlaybackCtrl    uint32 = 0xf094 // 0x94fd [0xf094,p2,p3,p4,0] -> playback/service mode switch
	SubcodeTempRead        uint32 = 0xf271 // 0x94ff [0xf271,1,0,0,0] -> 40B temperature log record
)

// Transfer chunk limits.
const (
	MaxAddrTransfer uint32 = 0x400  // 1024B hard per-command limit enforced by Z8 0xf032/0xf033
	MaxAreaChunk    uint32 = 0x8000 // 32 KiB standard block transfer chunk for 0xf021..0xf074 areas
)

// Z8AllVersionRecords lists all nine 0xf003 record selectors implemented in Z8 v3.12 (0x407fdbe8).
// Note: VersionRecords in wirefacts.go keeps the 6 PCAP-captured records anchored to golden.json.
var Z8AllVersionRecords = map[uint32]string{
	1:   "ModelName (Z 8)",
	2:   "SubCPU (EX2070)",
	3:   "MainLoader",
	4:   "ICU / MainFW (031200)",
	5:   "MPU (030000)",
	6:   "BootLoader (002)",
	8:   "TSP TouchPanel (020100)",
	9:   "VR IBIS (010100)",
	0xc: "Linux Core3 (031200)",
}

// Z8AddrRule describes one range rule in Z8 v3.12's 0x40800918 address validator
// for 0xF032 (bounded read) and 0xF033 (bounded write). Overlapping any rule
// causes the camera to reject the transfer cleanly with [outer=0x2001, r1=0x201d].
type Z8AddrRule struct {
	ID      int
	Start   uint64 // inclusive
	End     uint64 // inclusive
	Dynamic bool   // true for heap-allocated RID 0x08 mirror (Rule 5)
	Name    string
	Reason  string
}

// Z8AddrDenylist is the 5-rule denylist enforced by Z8 v3.12 @ 0x40800918.
var Z8AddrDenylist = []Z8AddrRule{
	{
		ID: 1, Start: 0x0a02ab2000, End: 0x0a02ab5000,
		Name:   "Core3_Linux_Trampoline",
		Reason: "Core-3 Linux SMP 启动跳板区（.data 固定保护窗）",
	},
	{
		ID: 2, Start: 0x0a0f800000, End: 0x0a10c2b000,
		Name:   "Stage4_DRAM_Text_Shadow",
		Reason: "SOLID Stage-4 DRAM 可执行代码池（防运行时代码篡改）",
	},
	{
		ID: 3, Start: 0x0040000000, End: 0x0047ffffff,
		Name:   "QSPI_SNOR_XIP_128MB",
		Reason: "128MB QSPI SNOR XIP 全窗口（含 LOADER / SOLID .text/.rodata / NVRAM / 密钥区）",
	},
	{
		ID: 4, Start: 0x0046480000, End: 0x004649ffff,
		Name:   "SNOR_Security_Key_Sector",
		Reason: "128KB SNOR 安全与密钥扇区（Rule 3 子集双重锁死）",
	},
	{
		ID: 5, Start: 0, End: 0, Dynamic: true,
		Name:   "RID08_Model_Option_Mirror",
		Reason: "RID 0x08 (Maker_Option / Model_Info, 0x45aB) 动态堆镜像",
	},
}

// Z8MemoryRegion describes a mapped virtual address window in Z8 v3.12's EL1 MMU table.
// Note: Z8's 0x40800918 validator does NOT consult MMU page tables; accessing an
// unmapped hole or writing read-only OCROM triggers an unhandled EL1 Data Abort.
type Z8MemoryRegion struct {
	Name     string
	Start    uint64 // inclusive
	End      uint64 // inclusive
	Writable bool
	IsMMIO   bool
	Note     string
}

// Z8MappedRegions lists the physical/virtual apertures mapped in Z8 v3.12 EL1.
var Z8MappedRegions = []Z8MemoryRegion{
	{
		Name: "OCROM", Start: 0x0008000000, End: 0x000800ffff,
		Writable: false, IsMMIO: false,
		Note: "SC2007 片上 Boot ROM (64KB, 只读；0xf033 写入或越界读会触发异常)",
	},
	{
		Name: "OCSRAM", Start: 0x0008200000, End: 0x000821ffff,
		Writable: true, IsMMIO: false,
		Note: "SC2007 片上 SRAM (128KB, 可读写)",
	},
	{
		Name: "SC2007_MMIO", Start: 0x0010000000, End: 0x003fffffff,
		Writable: true, IsMMIO: true,
		Note: "SC2007 外设/GICv3/PCIe/USB3 MMIO (Device-nGnRnE；需 4B 对齐且避免 5..7B 重叠读)",
	},
	{
		Name: "QSPI_SNOR_XIP", Start: 0x0040000000, End: 0x0047ffffff,
		Writable: false, IsMMIO: false,
		Note: "128MB QSPI SNOR XIP（已被固件 0x40800918 Rule 3 拦截，返回 r1=0x201d）",
	},
	{
		Name: "LPDDR4X", Start: 0x0a00000000, End: 0x0a7fffffff,
		Writable: true, IsMMIO: false,
		Note: "2GB LPDDR4X 主存（SOLID .data/.bss/Heap/IPC/VRAM；扣除 Rule 1/2/5 禁访窗）",
	},
	{
		Name: "LPDDR4X_CACHE_ALIAS", Start: 0x0e0f800000, End: 0x0e101fffff,
		Writable: true, IsMMIO: false,
		Note: "L1[56] Normal WB-RWA RW 别名窗（含 Cave #1 NKNMOD 诊断页 0x0e0fff0000 与 Probe/ACM 邮箱/环形缓冲区 0x0e10100000..0x0e101fffff）",
	},
}

// CheckZ8Denylist returns the first static 0x40800918 rule overlapped by [addr, addr+length-1],
// or nil if none of Rules 1..4 overlap.
func CheckZ8Denylist(addr uint64, length uint32) *Z8AddrRule {
	if length == 0 {
		return nil
	}
	end := addr + uint64(length) - 1
	if end < addr {
		return nil
	}
	for i := range Z8AddrDenylist {
		r := &Z8AddrDenylist[i]
		if r.Dynamic {
			continue
		}
		if addr <= r.End && end >= r.Start {
			return r
		}
	}
	return nil
}

// LookupZ8Region finds the mapped Z8 region fully containing [addr, addr+length-1].
func LookupZ8Region(addr uint64, length uint32) (Z8MemoryRegion, bool) {
	if length == 0 {
		return Z8MemoryRegion{}, false
	}
	end := addr + uint64(length) - 1
	if end < addr {
		return Z8MemoryRegion{}, false
	}
	for _, reg := range Z8MappedRegions {
		if addr >= reg.Start && end <= reg.End {
			return reg, true
		}
	}
	return Z8MemoryRegion{}, false
}

// ValidateZ8AddrSingle checks a single 0xF032/0xF033 packet (1 <= length <= 0x400).
//
// Safety policy:
//   - Length 0, length > 0x400, or 64-bit wrap is always rejected.
//   - Unless force == true, unmapped VA holes and writes to read-only OCROM are
//     blocked client-side so a typo cannot trigger an EL1 Data Abort on the camera.
//   - Device-nGnRnE MMIO [0x10000000..0x3fffffff] requires allowMMIO == true (or force)
//     and 4-byte alignment / safe width (1, 2, or multiple of 4 bytes) to avoid
//     alignment faults and overlapping unaligned memcpy side effects.
//   - Writes overlapping static 0x40800918 denylist rules are also rejected locally
//     unless force == true.
func ValidateZ8AddrSingle(addr uint64, length uint32, write, allowMMIO, force bool) error {
	if length == 0 || length > MaxAddrTransfer {
		return fmt.Errorf("0xf032/0xf033 单包长度必须在 1..0x%x 字节之间（当前 0x%x）", MaxAddrTransfer, length)
	}
	end := addr + uint64(length) - 1
	if end < addr {
		return fmt.Errorf("64 位地址区间溢出: 0x%010x + 0x%x", addr, length)
	}
	if force {
		return nil
	}
	return ValidateZ8AddrSpan(addr, uint64(length), write, allowMMIO)
}

// ValidateZ8AddrSpan checks an arbitrary-size multi-chunk span [addr, addr+totalLen-1]
// against Z8's EL1 mapped apertures, MMIO alignment rules, and write denylist.
func ValidateZ8AddrSpan(addr, totalLen uint64, write, allowMMIO bool) error {
	if totalLen == 0 {
		return fmt.Errorf("读写长度不能为 0")
	}
	end := addr + totalLen - 1
	if end < addr {
		return fmt.Errorf("64 位地址区间溢出: 0x%010x + 0x%x", addr, totalLen)
	}
	reg, ok := LookupZ8Region(addr, 1)
	if !ok || end > reg.End {
		return fmt.Errorf("地址区间 [0x%010x..0x%010x] 超出 Z8 已映射安全窗口（OCROM/OCSRAM/MMIO/LPDDR4X），拒绝发送以防 EL1 Data Abort", addr, end)
	}
	if write {
		if rule := checkSpanDenylist(addr, end); rule != nil {
			return fmt.Errorf("地址区间命中 Z8 0x40800918 禁访规则 #%d (%s: %s) -> 0x201d",
				rule.ID, rule.Name, rule.Reason)
		}
		if !reg.Writable {
			return fmt.Errorf("地址区间位于只读窗口 %s (%s)，禁止 0xf033 写入以防 EL1 Data Abort", reg.Name, reg.Note)
		}
	}
	if reg.IsMMIO {
		if !allowMMIO {
			return fmt.Errorf("地址位于 %s (Device-nGnRnE 外设寄存器区)，需显式开启 --allow-mmio", reg.Name)
		}
		if totalLen != 1 && totalLen != 2 && (addr%4 != 0 || totalLen%4 != 0) {
			return fmt.Errorf("MMIO 窗口要求 1B/2B 或 4B 对齐且长度为 4 的倍数（防 nGnRnE 对齐异常与 5..7B 重叠访问）")
		}
	}
	return nil
}

func checkSpanDenylist(addr, end uint64) *Z8AddrRule {
	for i := range Z8AddrDenylist {
		r := &Z8AddrDenylist[i]
		if r.Dynamic {
			continue
		}
		if addr <= r.End && end >= r.Start {
			return r
		}
	}
	return nil
}
