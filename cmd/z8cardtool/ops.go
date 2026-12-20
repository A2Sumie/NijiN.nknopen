// Package main implements z8-card-tool, a standalone utility for lossless
// MBR <-> GPT conversion and MBR partition 0 bootable flag (0x80 <-> 0x00)
// control on Nikon EXPEED 7 memory cards.
package main

import (
	"fmt"
	"io"
	"strings"

	"nknopen/internal/cardprep"
)

// uiLang selects UI language ("zh" or "en"); override via -ldflags "-X main.uiLang=en".
var uiLang = "zh"

func isEN() bool {
	return strings.EqualFold(uiLang, "en")
}

// DiskOption pairs an enumerated removable disk with its display label.
type DiskOption struct {
	Disk  cardprep.RemovableDisk
	Label string
}

// FormatDiskLabel returns a compact, unambiguous human-readable label for a
// removable/external physical disk.
func FormatDiskLabel(d cardprep.RemovableDisk) string {
	mounts := "未分配盘符"
	if isEN() {
		mounts = "No drive letter"
	}
	if len(d.MountPoints) > 0 {
		mounts = strings.Join(d.MountPoints, " ")
	}
	volLabel := ""
	if len(d.Labels) > 0 && strings.TrimSpace(d.Labels[0]) != "" {
		volLabel = " [" + strings.TrimSpace(d.Labels[0]) + "]"
	}
	bus := d.Bus
	if bus == "" {
		bus = "Removable"
	}
	sizeStr := cardprep.FormatSizeBytes(d.SizeBytes)
	shortDev := strings.TrimPrefix(d.DevicePath, `\\.\`)
	return fmt.Sprintf("%s  |  %s%s  |  %s (%s, %s)", shortDev, mounts, volLabel, d.Name, sizeStr, bus)
}

// InspectSummary holds structured UI display fields and button enablement flags
// derived from a DiskInfo inspection.
type InspectSummary struct {
	Text          string
	CanGPTToMBR   bool
	CanFlagOn     bool
	CanFlagOff    bool
	CanMBRToGPT   bool
	BootFlagState string
}

// BuildInspectSummary formats a DiskInfo snapshot for the GUI status panel and
// computes which actions are valid for the current partition table state.
func BuildInspectSummary(d cardprep.RemovableDisk, info cardprep.DiskInfo) InspectSummary {
	var b strings.Builder
	en := isEN()

	tableStr := string(info.TableType)
	switch info.TableType {
	case cardprep.TableMBR:
		if en {
			tableStr = "Pure MBR"
		} else {
			tableStr = "纯 MBR"
		}
	case cardprep.TableGPT:
		tableStr = "GPT (UEFI)"
	case cardprep.TableHybrid:
		if en {
			tableStr = "Hybrid (MBR + stale GPT)"
		} else {
			tableStr = "混合 Hybrid (MBR + 残留 GPT)"
		}
	case cardprep.TableRaw:
		if en {
			tableStr = "Raw / Unpartitioned"
		} else {
			tableStr = "Raw / 无分区表"
		}
	}

	flagStr := "N/A (当前非 MBR)"
	if en {
		flagStr = "N/A (not MBR)"
	}
	canFlagOn := false
	canFlagOff := false
	if info.TableType == cardprep.TableMBR && !info.MBREntries[0].Empty() {
		f := info.MBREntries[0].BootFlag
		switch f {
		case cardprep.MBRFlagBootable:
			if en {
				flagStr = "0x80 (Active — SAPP boot enabled)"
			} else {
				flagStr = "0x80 (已开启 — 允许 BootFW 启动 SAPP)"
			}
			canFlagOff = true
		case 0x00:
			if en {
				flagStr = "0x00 (Inactive — normal Nikon boot)"
			} else {
				flagStr = "0x00 (已关闭 — 正常进入尼康固件)"
			}
			canFlagOn = true
		default:
			if en {
				flagStr = fmt.Sprintf("0x%02X (non-standard)", f)
			} else {
				flagStr = fmt.Sprintf("0x%02X (非标准值)", f)
			}
			canFlagOn = true
			canFlagOff = true
		}
	}

	canGPTToMBR := false
	if (info.TableType == cardprep.TableGPT || info.TableType == cardprep.TableHybrid) &&
		(info.FSType == cardprep.FSFAT32 || info.FSType == cardprep.FSExFAT) {
		canGPTToMBR = true
	}

	canMBRToGPT, mbrToGPTWhy := info.CanConvertMBRToGPT()

	tailFree := info.TailFreeSectors()
	mounts := "未挂载盘符"
	if en {
		mounts = "Unmounted"
	}
	if len(d.MountPoints) > 0 {
		mounts = strings.Join(d.MountPoints, ", ")
	}

	if en {
		fmt.Fprintf(&b, "Device    : %s   (%s)\r\n", info.Path, mounts)
		fmt.Fprintf(&b, "Capacity  : %s   (%d sectors x %d B)\r\n", cardprep.FormatSizeBytes(info.SizeBytes), info.TotalSectors, info.SectorSize)
		fmt.Fprintf(&b, "Scheme    : %s   |   Filesystem: %s\r\n", tableStr, info.FSType)
		fmt.Fprintf(&b, "0x80 Flag : %s\r\n", flagStr)
		if info.TargetSectors > 0 {
			fmt.Fprintf(&b, "Partition : Start LBA = %d, Sectors = %d, Free Tail = %d sectors\r\n", info.TargetStartLBA, info.TargetSectors, tailFree)
		}
		switch {
		case info.BootFWReady:
			b.WriteString("Status    : [SAPP READY] Insert card, hold ISO+AF-ON+Shutter Full while powering ON. Clear 0x80 or convert back to GPT when done.")
		case info.TableType == cardprep.TableMBR && info.MBREntries[0].BootFlag == 0x00 && (info.FSType == cardprep.FSFAT32 || info.FSType == cardprep.FSExFAT):
			b.WriteString("Status    : [NORMAL BOOT (MBR 0x00)] Ready for everyday shooting / NKNMOD. Click 'Set 0x80' if you need SAPP again.")
		case info.TableType == cardprep.TableGPT && (info.FSType == cardprep.FSFAT32 || info.FSType == cardprep.FSExFAT):
			b.WriteString("Status    : [STOCK GPT] Standard partition table. Click 'GPT -> MBR + Set 0x80' before running SAPP.")
		default:
			if len(info.Issues) > 0 {
				fmt.Fprintf(&b, "Notes     : %s", strings.Join(info.Issues, "; "))
			}
		}
		if info.TableType == cardprep.TableMBR && !canMBRToGPT && mbrToGPTWhy != "" {
			fmt.Fprintf(&b, "\r\nTo GPT    : Unavailable (%s)", mbrToGPTWhy)
		}
	} else {
		fmt.Fprintf(&b, "设备路径 : %s   (%s)\r\n", info.Path, mounts)
		fmt.Fprintf(&b, "容量扇区 : %s   (%d 扇区 × %d B)\r\n", cardprep.FormatSizeBytes(info.SizeBytes), info.TotalSectors, info.SectorSize)
		fmt.Fprintf(&b, "分区表   : %s   |   文件系统 : %s\r\n", tableStr, info.FSType)
		fmt.Fprintf(&b, "0x80标志 : %s\r\n", flagStr)
		if info.TargetSectors > 0 {
			fmt.Fprintf(&b, "主分区   : Start LBA = %d, Sectors = %d, 尾部空闲 = %d 扇区\r\n", info.TargetStartLBA, info.TargetSectors, tailFree)
		}
		switch {
		case info.BootFWReady:
			b.WriteString("当前状态 : [SAPP 引导就绪] 插卡按住 ISO+AF-ON+快门全按 开机可自动备份+打补丁；完成后可关闭 0x80 或转回 GPT。")
		case info.TableType == cardprep.TableMBR && info.MBREntries[0].BootFlag == 0x00 && (info.FSType == cardprep.FSFAT32 || info.FSType == cardprep.FSExFAT):
			b.WriteString("当前状态 : [正常开机模式 (MBR 0x00)] 可直接日常拍摄或加载 NKNMOD；如需再次进 SAPP 可点击“开启 0x80”。")
		case info.TableType == cardprep.TableGPT && (info.FSType == cardprep.FSFAT32 || info.FSType == cardprep.FSExFAT):
			b.WriteString("当前状态 : [原厂 GPT 模式] 日常使用完全兼容；如需执行 SAPP 备份+补丁，请先点“GPT → MBR + 开 0x80”。")
		default:
			if len(info.Issues) > 0 {
				fmt.Fprintf(&b, "提示信息 : %s", strings.Join(info.Issues, "; "))
			}
		}
		if info.TableType == cardprep.TableMBR && !canMBRToGPT && mbrToGPTWhy != "" {
			fmt.Fprintf(&b, "\r\n转 GPT   : 不可无损转回 (%s)", mbrToGPTWhy)
		}
	}

	return InspectSummary{
		Text:          b.String(),
		CanGPTToMBR:   canGPTToMBR,
		CanFlagOn:     canFlagOn,
		CanFlagOff:    canFlagOff,
		CanMBRToGPT:   canMBRToGPT,
		BootFlagState: flagStr,
	}
}

// RunCLI executes optional command-line subcommands for scripting and testing.
func RunCLI(args []string, out io.Writer) int {
	if len(args) == 0 {
		printCLIUsage(out)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printCLIUsage(out)
		return 0
	case "--list", "list":
		disks, err := cardprep.ListRemovableDisks()
		if err != nil {
			fmt.Fprintf(out, "ERROR: list disks: %v\n", err)
			return 1
		}
		if len(disks) == 0 {
			fmt.Fprintln(out, "未检测到可移动储存卡")
			return 0
		}
		for _, d := range disks {
			fmt.Fprintln(out, FormatDiskLabel(d))
		}
		return 0
	case "--inspect", "inspect":
		if len(args) < 2 {
			fmt.Fprintln(out, "ERROR: missing disk path")
			return 2
		}
		info, err := cardprep.Inspect(args[1])
		if err != nil {
			fmt.Fprintf(out, "ERROR: inspect %s: %v\n", args[1], err)
			return 1
		}
		sum := BuildInspectSummary(cardprep.RemovableDisk{DevicePath: args[1]}, info)
		fmt.Fprintln(out, strings.ReplaceAll(sum.Text, "\r\n", "\n"))
		return 0
	case "--to-mbr", "to-mbr":
		if len(args) < 2 {
			fmt.Fprintln(out, "ERROR: missing disk path")
			return 2
		}
		res, err := cardprep.ConvertGPTToMBR(args[1])
		if err != nil {
			fmt.Fprintf(out, "ERROR: to-mbr %s: %v\n", args[1], err)
			return 1
		}
		fmt.Fprintf(out, "OK: GPT -> MBR + 0x80 (FS=%s StartLBA=%d Sectors=%d BootFlag=0x%02X BootFWReady=%v)\n",
			res.FSType, res.StartLBA, res.NumSectors, res.After.MBREntries[0].BootFlag, res.After.BootFWReady)
		return 0
	case "--to-gpt", "to-gpt":
		if len(args) < 2 {
			fmt.Fprintln(out, "ERROR: missing disk path")
			return 2
		}
		res, err := cardprep.ConvertMBRToGPT(args[1])
		if err != nil {
			fmt.Fprintf(out, "ERROR: to-gpt %s: %v\n", args[1], err)
			return 1
		}
		fmt.Fprintf(out, "OK: MBR -> GPT (FS=%s FirstLBA=%d LastLBA=%d PrimaryLBA=%d BackupLBA=%d)\n",
			res.FSType, res.FirstLBA, res.LastLBA, res.PrimaryHeaderLBA, res.BackupHeaderLBA)
		return 0
	case "--flag-on", "flag-on":
		if len(args) < 2 {
			fmt.Fprintln(out, "ERROR: missing disk path")
			return 2
		}
		res, err := cardprep.SetMBRBootFlag(args[1], true)
		if err != nil {
			fmt.Fprintf(out, "ERROR: flag-on %s: %v\n", args[1], err)
			return 1
		}
		fmt.Fprintf(out, "OK: MBR boot flag 0x%02X -> 0x%02X (BootFWReady=%v)\n", res.OldFlag, res.NewFlag, res.After.BootFWReady)
		return 0
	case "--flag-off", "flag-off":
		if len(args) < 2 {
			fmt.Fprintln(out, "ERROR: missing disk path")
			return 2
		}
		res, err := cardprep.SetMBRBootFlag(args[1], false)
		if err != nil {
			fmt.Fprintf(out, "ERROR: flag-off %s: %v\n", args[1], err)
			return 1
		}
		fmt.Fprintf(out, "OK: MBR boot flag 0x%02X -> 0x%02X (BootFWReady=%v)\n", res.OldFlag, res.NewFlag, res.After.BootFWReady)
		return 0
	default:
		fmt.Fprintf(out, "ERROR: unknown command %q\n", args[0])
		printCLIUsage(out)
		return 2
	}
}

func printCLIUsage(out io.Writer) {
	fmt.Fprintln(out, "z8-card-tool — Nikon Z8 储存卡 MBR/GPT 无损互转与 0x80 活动标志工具")
	fmt.Fprintln(out, "  (双击直接启动图形界面，或传入命令行参数):")
	fmt.Fprintln(out, "  --list                 列出可移动储存卡")
	fmt.Fprintln(out, "  --inspect  <disk>      查看分区表、文件系统与 0x80 状态")
	fmt.Fprintln(out, "  --to-mbr   <disk>      无损 GPT -> MBR 并开启 0x80")
	fmt.Fprintln(out, "  --flag-on  <disk>      纯 MBR 开启 0x80 活动标志")
	fmt.Fprintln(out, "  --flag-off <disk>      纯 MBR 关闭 0x80 活动标志")
	fmt.Fprintln(out, "  --to-gpt   <disk>      无损 MBR -> GPT")
}
