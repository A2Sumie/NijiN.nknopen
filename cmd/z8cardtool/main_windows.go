//go:build windows

// Package main implements the native Win32 Unicode GUI for z8-card-tool
// (MBR <-> GPT lossless conversion and MBR partition 0 0x80 active flag toggle).
// Links exclusively against standard Windows system DLLs (zero external deps).
package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"nknopen/internal/cardprep"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")

	procGetModuleHandleW        = kernel32.NewProc("GetModuleHandleW")
	procAttachConsole           = kernel32.NewProc("AttachConsole")
	procInitCommonControlsEx    = comctl32.NewProc("InitCommonControlsEx")
	procRegisterClassExW        = user32.NewProc("RegisterClassExW")
	procCreateWindowExW         = user32.NewProc("CreateWindowExW")
	procDefWindowProcW          = user32.NewProc("DefWindowProcW")
	procDestroyWindow           = user32.NewProc("DestroyWindow")
	procPostQuitMessage         = user32.NewProc("PostQuitMessage")
	procGetMessageW             = user32.NewProc("GetMessageW")
	procTranslateMessage        = user32.NewProc("TranslateMessage")
	procDispatchMessageW        = user32.NewProc("DispatchMessageW")
	procShowWindow              = user32.NewProc("ShowWindow")
	procUpdateWindow            = user32.NewProc("UpdateWindow")
	procSendMessageW            = user32.NewProc("SendMessageW")
	procSetWindowTextW          = user32.NewProc("SetWindowTextW")
	procEnableWindow            = user32.NewProc("EnableWindow")
	procMessageBoxW             = user32.NewProc("MessageBoxW")
	procLoadCursorW             = user32.NewProc("LoadCursorW")
	procGetSystemMetrics        = user32.NewProc("GetSystemMetrics")
	procGetDC                   = user32.NewProc("GetDC")
	procReleaseDC               = user32.NewProc("ReleaseDC")
	procGetDpiForWindow         = user32.NewProc("GetDpiForWindow")
	procSetProcessDpiAwarenessC = user32.NewProc("SetProcessDpiAwarenessContext")
	procAdjustWindowRectEx      = user32.NewProc("AdjustWindowRectEx")
	procCreateFontW             = gdi32.NewProc("CreateFontW")
	procDeleteObject            = gdi32.NewProc("DeleteObject")
	procGetDeviceCaps           = gdi32.NewProc("GetDeviceCaps")
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsMaximizeBox      = 0x00010000
	wsThickFrame       = 0x00040000
	wsVisible          = 0x10000000
	wsChild            = 0x40000000
	wsTabStop          = 0x00010000
	wsVScroll          = 0x00200000
	wsBorder           = 0x00800000
	wsClipChildren     = 0x02000000
	wsExClientEdge     = 0x00000200

	cbsDropDownList = 0x0003
	bsPushButton    = 0x00000000
	bsGroupBox      = 0x00000007
	esMultiLine     = 0x0004
	esReadOnly      = 0x0800
	esAutoVScroll   = 0x0040

	wmDestroy  = 0x0002
	wmSetFont  = 0x0030
	wmCommand  = 0x0111
	wmKeyDown  = 0x0100
	vkF5       = 0x74

	cbAddString    = 0x0143
	cbResetContent = 0x014B
	cbSetCurSel    = 0x014E
	cbGetCurSel    = 0x0147
	cbnSelChange   = 1
	bnClicked      = 0

	emSetSel       = 0x00B1
	emScrollCaret  = 0x00B7
	emReplaceSel   = 0x00C2

	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconWarning     = 0x00000030
	mbIconInformation = 0x00000040
	mbDefButton2      = 0x00000100
	idYes             = 6

	swShowDefault = 10
	colorBtnFace  = 15
	idcArrow      = 32512
	smCxScreen    = 0
	smCyScreen    = 1
	logPixelsY    = 90
	fwNormal      = 400
	fwSemiBold    = 600
	defaultCharSet = 1
	cleartypeQual  = 5

	idComboDisk   = 101
	idBtnRefresh  = 102
	idBtnGPTToMBR = 103
	idBtnFlagOn   = 104
	idBtnFlagOff  = 105
	idBtnMBRToGPT = 106
	idEditStatus  = 107
	idEditLog     = 108
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type point struct {
	x, y int32
}

type rect struct {
	left, top, right, bottom int32
}

type msg struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type initCommonControlsExStruct struct {
	dwSize uint32
	dwICC  uint32
}

type appState struct {
	hwnd        syscall.Handle
	hFontUI     syscall.Handle
	hFontBold   syscall.Handle
	hFontMono   syscall.Handle
	hComboDisk  syscall.Handle
	hBtnRefresh syscall.Handle
	hBtnToMBR   syscall.Handle
	hBtnFlagOn  syscall.Handle
	hBtnFlagOff syscall.Handle
	hBtnToGPT   syscall.Handle
	hEditStatus syscall.Handle
	hEditLog    syscall.Handle

	dpi     int
	disks   []cardprep.RemovableDisk
	logBuf  strings.Builder
	curInfo *cardprep.DiskInfo
}

var gApp appState

func u16p(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func (a *appState) sc(px int) int {
	return (px*a.dpi + 48) / 96
}

func querySystemDPI() int {
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
	if procSetProcessDpiAwarenessC.Find() == nil {
		const dpiAwarePMv2 = ^uintptr(3)
		_, _, _ = procSetProcessDpiAwarenessC.Call(dpiAwarePMv2)
	}
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return 96
	}
	defer procReleaseDC.Call(0, hdc)
	dpi, _, _ := procGetDeviceCaps.Call(hdc, logPixelsY)
	if dpi < 96 {
		return 96
	}
	return int(dpi)
}

func makeFont(face string, pt int, dpi int, weight int) syscall.Handle {
	height := -((pt*dpi + 36) / 72)
	h, _, _ := procCreateFontW.Call(
		uintptr(int32(height)),
		0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		defaultCharSet,
		0, 0,
		cleartypeQual,
		0,
		uintptr(unsafe.Pointer(u16p(face))),
	)
	return syscall.Handle(h)
}

func setCtrlFont(hwnd, hfont syscall.Handle) {
	if hwnd != 0 && hfont != 0 {
		_, _, _ = procSendMessageW.Call(uintptr(hwnd), wmSetFont, uintptr(hfont), 1)
	}
}

func enableCtrl(hwnd syscall.Handle, enabled bool) {
	v := uintptr(0)
	if enabled {
		v = 1
	}
	_, _, _ = procEnableWindow.Call(uintptr(hwnd), v)
}

func setCtrlText(hwnd syscall.Handle, text string) {
	_, _, _ = procSetWindowTextW.Call(uintptr(hwnd), uintptr(unsafe.Pointer(u16p(text))))
}

func (a *appState) appendLog(format string, args ...any) {
	ts := time.Now().Format("15:04:05")
	line := fmt.Sprintf("[%s] %s\r\n", ts, fmt.Sprintf(format, args...))
	a.logBuf.WriteString(line)
	setCtrlText(a.hEditLog, a.logBuf.String())
	const endPos = uintptr(0x00FFFFFF)
	_, _, _ = procSendMessageW.Call(uintptr(a.hEditLog), emSetSel, endPos, endPos)
	_, _, _ = procSendMessageW.Call(uintptr(a.hEditLog), emScrollCaret, 0, 0)
}

func (a *appState) msgBox(title, body string, flags uintptr) int {
	r, _, _ := procMessageBoxW.Call(
		uintptr(a.hwnd),
		uintptr(unsafe.Pointer(u16p(body))),
		uintptr(unsafe.Pointer(u16p(title))),
		flags,
	)
	return int(r)
}

func (a *appState) selectedDisk() (cardprep.RemovableDisk, bool) {
	idx, _, _ := procSendMessageW.Call(uintptr(a.hComboDisk), cbGetCurSel, 0, 0)
	i := int(int32(idx))
	if i < 0 || i >= len(a.disks) {
		return cardprep.RemovableDisk{}, false
	}
	return a.disks[i], true
}

func tr(zh, en string) string {
	if isEN() {
		return en
	}
	return zh
}

func (a *appState) refreshDisks(preserveDev string) {
	_, _, _ = procSendMessageW.Call(uintptr(a.hComboDisk), cbResetContent, 0, 0)
	a.disks = nil
	a.curInfo = nil

	disks, err := cardprep.ListRemovableDisks()
	if err != nil {
		a.appendLog(tr("枚举可移动磁盘失败: %v", "Failed to list removable disks: %v"), err)
		setCtrlText(a.hEditStatus, fmt.Sprintf(tr("枚举磁盘失败: %v\r\n请确认已以管理员身份运行。", "Failed to enumerate disks: %v\r\nPlease run as Administrator."), err))
		a.setActionButtons(false, false, false, false)
		return
	}
	a.disks = disks
	if len(disks) == 0 {
		setCtrlText(a.hEditStatus, tr(
			"未检测到可移动储存卡 / 读卡器。\r\n请插入 CFexpress 或 SD 储存卡后点击“刷新 (F5)”。\r\n（为防误操作，已自动隐藏 Windows 系统盘与内置硬盘。）",
			"No removable memory card / card reader detected.\r\nInsert a CFexpress or SD card and click 'Refresh (F5)'.\r\n(Windows system and internal fixed drives are hidden for safety.)",
		))
		a.setActionButtons(false, false, false, false)
		a.appendLog(tr("未检测到可移动储存卡", "No removable cards found"))
		return
	}

	selIdx := 0
	for i, d := range disks {
		lbl := FormatDiskLabel(d)
		_, _, _ = procSendMessageW.Call(uintptr(a.hComboDisk), cbAddString, 0, uintptr(unsafe.Pointer(u16p(lbl))))
		if preserveDev != "" && strings.EqualFold(d.DevicePath, preserveDev) {
			selIdx = i
		}
	}
	_, _, _ = procSendMessageW.Call(uintptr(a.hComboDisk), cbSetCurSel, uintptr(selIdx), 0)
	a.appendLog(tr("检测到 %d 张可移动储存卡", "Found %d removable disk(s)"), len(disks))
	a.inspectSelected()
}

func (a *appState) setActionButtons(toMBR, flagOn, flagOff, toGPT bool) {
	enableCtrl(a.hBtnToMBR, toMBR)
	enableCtrl(a.hBtnFlagOn, flagOn)
	enableCtrl(a.hBtnFlagOff, flagOff)
	enableCtrl(a.hBtnToGPT, toGPT)
}

func (a *appState) inspectSelected() {
	d, ok := a.selectedDisk()
	if !ok {
		a.curInfo = nil
		a.setActionButtons(false, false, false, false)
		return
	}

	info, err := cardprep.Inspect(d.DevicePath)
	if err != nil {
		a.curInfo = nil
		a.setActionButtons(false, false, false, false)
		hint := ""
		if !cardprep.IsAdminWindows() {
			hint = tr("\r\n提示: 当前未获取管理员权限，请右键“以管理员身份运行”。", "\r\nHint: Not elevated. Right-click and choose 'Run as administrator'.")
		}
		setCtrlText(a.hEditStatus, fmt.Sprintf(tr("读取 %s 失败: %v%s", "Failed to read %s: %v%s"), d.DevicePath, err, hint))
		a.appendLog(tr("检查 %s 失败: %v", "Inspect %s failed: %v"), d.DevicePath, err)
		return
	}
	a.curInfo = &info
	sum := BuildInspectSummary(d, info)
	setCtrlText(a.hEditStatus, sum.Text)
	a.setActionButtons(sum.CanGPTToMBR, sum.CanFlagOn, sum.CanFlagOff, sum.CanMBRToGPT)
	a.appendLog(tr("已体检 %s: %s / %s / Flag=0x%02X / BootFWReady=%v", "Inspected %s: %s / %s / Flag=0x%02X / BootFWReady=%v"),
		d.DevicePath, info.TableType, info.FSType, info.MBREntries[0].BootFlag, info.BootFWReady)
}

func (a *appState) handleAction(actionID int) {
	d, ok := a.selectedDisk()
	if !ok {
		return
	}
	if !cardprep.IsAdminWindows() {
		a.msgBox(
			tr("需要管理员权限", "Administrator Required"),
			tr("修改原始磁盘分区表需要管理员权限。\n请右键本程序选择“以管理员身份运行”。", "Raw partition table writes require Administrator privileges.\nRight-click and choose 'Run as administrator'."),
			mbOK|mbIconWarning,
		)
		return
	}

	var actionTitle, confirmMsg string
	switch actionID {
	case idBtnGPTToMBR:
		actionTitle = tr("确认：GPT → MBR 并开启 0x80", "Confirm: GPT -> MBR + Set 0x80")
		confirmMsg = fmt.Sprintf(
			tr(
				"即将对以下储存卡执行【无损 GPT → MBR + 开启 0x80】：\n\n%s\n\n"+
					"• 仅改写分区表头并清空主/备 GPT 残留扇区，不触碰分区内照片与文件。\n"+
					"• 转换后即可插入相机按住 ISO+AF-ON+快门全按 开机启动 SAPP。\n"+
					"• 请先关闭已打开该盘符的资源管理器窗口。\n\n确认继续？",
				"Losslessly convert the following card from GPT to MBR and set 0x80:\n\n%s\n\n"+
					"- Updates partition table metadata and zeroes primary/backup GPT headers only; partition files are untouched.\n"+
					"- After conversion, insert into Z 8 and hold ISO + AF-ON + Shutter Full while powering ON to launch SAPP.\n"+
					"- Close any Explorer windows browsing this card first.\n\nProceed?",
			),
			FormatDiskLabel(d),
		)
	case idBtnFlagOn:
		actionTitle = tr("确认：开启 MBR 0x80 标志", "Confirm: Set MBR 0x80 Flag")
		confirmMsg = fmt.Sprintf(
			tr(
				"即将把以下储存卡的 MBR 分区 1 活动标志改为 0x80（允许启动 SAPP）：\n\n%s\n\n• 仅修改 LBA 0 的 1 个字节（0x1BE = 0x80），完全不触碰数据区。\n\n确认继续？",
				"Set MBR partition 1 active flag to 0x80 (enable SAPP boot) on:\n\n%s\n\n- Modifies a single byte at LBA 0 (0x1BE = 0x80); data sectors are untouched.\n\nProceed?",
			),
			FormatDiskLabel(d),
		)
	case idBtnFlagOff:
		actionTitle = tr("确认：关闭 MBR 0x80 标志", "Confirm: Clear MBR 0x80 Flag")
		confirmMsg = fmt.Sprintf(
			tr(
				"即将把以下储存卡的 MBR 分区 1 活动标志改为 0x00（恢复正常开机）：\n\n%s\n\n• 仅修改 LBA 0 的 1 个字节（0x1BE = 0x00），保留 MBR 与全部文件。\n\n确认继续？",
				"Clear MBR partition 1 active flag to 0x00 (normal boot) on:\n\n%s\n\n- Modifies a single byte at LBA 0 (0x1BE = 0x00); keeps MBR and all files intact.\n\nProceed?",
			),
			FormatDiskLabel(d),
		)
	case idBtnMBRToGPT:
		actionTitle = tr("确认：MBR → GPT 无损转回", "Confirm: Lossless MBR -> GPT")
		confirmMsg = fmt.Sprintf(
			tr(
				"即将对以下储存卡执行【无损 MBR → GPT】：\n\n%s\n\n"+
					"• 重建标准主/备 UEFI GPT 头与保护性 MBR (0xEE)，不触碰分区内文件。\n"+
					"• 同时清除 0x80 引导标志，恢复原厂兼容分区表。\n"+
					"• 请先关闭已打开该盘符的资源管理器窗口。\n\n确认继续？",
				"Losslessly convert the following card back from MBR to UEFI GPT:\n\n%s\n\n"+
					"- Rebuilds primary/backup GPT headers and protective MBR (0xEE); partition files are untouched.\n"+
					"- Clears the 0x80 boot flag and restores a stock-compatible GPT layout.\n"+
					"- Close any Explorer windows browsing this card first.\n\nProceed?",
			),
			FormatDiskLabel(d),
		)
	default:
		return
	}

	if a.msgBox(actionTitle, confirmMsg, mbYesNo|mbIconWarning|mbDefButton2) != idYes {
		return
	}

	a.setActionButtons(false, false, false, false)
	var err error
	var okMsg string

	switch actionID {
	case idBtnGPTToMBR:
		res, e := cardprep.ConvertGPTToMBR(d.DevicePath)
		err = e
		if err == nil {
			okMsg = fmt.Sprintf(
				tr(
					"无损转换成功！\n\n分区表: 纯 MBR (主/备 GPT 已清零)\n文件系统: %s\nStart LBA: %d, Sectors: %d\n活动标志: 0x%02X (SAPP 引导就绪)",
					"Lossless conversion succeeded!\n\nScheme: Pure MBR (primary/backup GPT zeroed)\nFilesystem: %s\nStart LBA: %d, Sectors: %d\nBoot Flag: 0x%02X (SAPP ready)",
				),
				res.FSType, res.StartLBA, res.NumSectors, res.After.MBREntries[0].BootFlag,
			)
			a.appendLog(tr("成功: GPT -> MBR + 0x80 (%s, Start=%d, Sectors=%d)", "OK: GPT -> MBR + 0x80 (%s, Start=%d, Sectors=%d)"), res.FSType, res.StartLBA, res.NumSectors)
		}
	case idBtnFlagOn:
		res, e := cardprep.SetMBRBootFlag(d.DevicePath, true)
		err = e
		if err == nil {
			okMsg = fmt.Sprintf(tr("已开启 0x80 活动标志！\n\n0x%02X → 0x%02X\nBootFW SAPP 引导状态: 就绪", "Active flag 0x80 enabled!\n\n0x%02X -> 0x%02X\nBootFW SAPP boot: Ready"), res.OldFlag, res.NewFlag)
			a.appendLog(tr("成功: 活动标志 0x%02X -> 0x%02X", "OK: Boot flag 0x%02X -> 0x%02X"), res.OldFlag, res.NewFlag)
		}
	case idBtnFlagOff:
		res, e := cardprep.SetMBRBootFlag(d.DevicePath, false)
		err = e
		if err == nil {
			okMsg = fmt.Sprintf(tr("已关闭 0x80 活动标志！\n\n0x%02X → 0x%02X\n现在插卡可直接正常开机运行原厂固件 / NKNMOD。", "Active flag cleared!\n\n0x%02X -> 0x%02X\nCard is ready for normal Nikon / NKNMOD boot."), res.OldFlag, res.NewFlag)
			a.appendLog(tr("成功: 活动标志 0x%02X -> 0x%02X", "OK: Boot flag 0x%02X -> 0x%02X"), res.OldFlag, res.NewFlag)
		}
	case idBtnMBRToGPT:
		res, e := cardprep.ConvertMBRToGPT(d.DevicePath)
		err = e
		if err == nil {
			okMsg = fmt.Sprintf(
				tr(
					"无损转回 GPT 成功！\n\n文件系统: %s\n主分区范围: LBA %d .. %d\n主/备 GPT 头已校验通过，保护性 MBR (0xEE) 已写入。",
					"Lossless MBR -> GPT succeeded!\n\nFilesystem: %s\nPartition LBA: %d .. %d\nPrimary/backup GPT headers verified; protective MBR (0xEE) written.",
				),
				res.FSType, res.FirstLBA, res.LastLBA,
			)
			a.appendLog(tr("成功: MBR -> GPT (%s, LBA %d..%d)", "OK: MBR -> GPT (%s, LBA %d..%d)"), res.FSType, res.FirstLBA, res.LastLBA)
		}
	}

	if err != nil {
		extra := ""
		if strings.Contains(strings.ToLower(err.Error()), "lock volume") {
			extra = tr(
				"\n\n常见原因：Windows 资源管理器或其它软件正打开着该储存卡。\n请关闭该盘符的所有窗口后再重试。",
				"\n\nLikely cause: Windows Explorer or another app has this drive open.\nClose all windows accessing this card and try again.",
			)
		}
		a.appendLog(tr("操作失败: %v", "Operation failed: %v"), err)
		a.msgBox(tr("操作失败", "Operation Failed"), fmt.Sprintf(tr("未能完成操作：\n\n%v%s", "Failed to complete operation:\n\n%v%s"), err, extra), mbOK|mbIconError)
	} else {
		a.msgBox(tr("操作成功", "Success"), okMsg, mbOK|mbIconInformation)
	}

	// Re-enumerate & re-inspect after kernel refreshes partition properties.
	time.Sleep(250 * time.Millisecond)
	a.refreshDisks(d.DevicePath)
}

func wndProc(hwnd syscall.Handle, umsg uint32, wParam, lParam uintptr) uintptr {
	switch umsg {
	case wmCommand:
		id := int(wParam & 0xFFFF)
		code := int((wParam >> 16) & 0xFFFF)
		switch {
		case id == idComboDisk && code == cbnSelChange:
			gApp.inspectSelected()
		case id == idBtnRefresh && code == bnClicked:
			prev := ""
			if d, ok := gApp.selectedDisk(); ok {
				prev = d.DevicePath
			}
			gApp.refreshDisks(prev)
		case (id == idBtnGPTToMBR || id == idBtnFlagOn || id == idBtnFlagOff || id == idBtnMBRToGPT) && code == bnClicked:
			gApp.handleAction(id)
		}
		return 0
	case wmKeyDown:
		if wParam == vkF5 {
			prev := ""
			if d, ok := gApp.selectedDisk(); ok {
				prev = d.DevicePath
			}
			gApp.refreshDisks(prev)
			return 0
		}
	case wmDestroy:
		if gApp.hFontUI != 0 {
			_, _, _ = procDeleteObject.Call(uintptr(gApp.hFontUI))
		}
		if gApp.hFontBold != 0 {
			_, _, _ = procDeleteObject.Call(uintptr(gApp.hFontBold))
		}
		if gApp.hFontMono != 0 {
			_, _, _ = procDeleteObject.Call(uintptr(gApp.hFontMono))
		}
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(umsg), wParam, lParam)
	return r
}

func createCtrl(exStyle uint32, className, text string, style uint32, x, y, w, h int, parent syscall.Handle, id int, hInst syscall.Handle) syscall.Handle {
	r, _, _ := procCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(u16p(className))),
		uintptr(unsafe.Pointer(u16p(text))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(parent),
		uintptr(id),
		uintptr(hInst),
		0,
	)
	return syscall.Handle(r)
}

func runGUI() int {
	runtime.LockOSThread()

	gApp.dpi = querySystemDPI()
	icc := initCommonControlsExStruct{dwSize: uint32(unsafe.Sizeof(initCommonControlsExStruct{})), dwICC: 0x0000FFFF}
	_, _, _ = procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	hInstRaw, _, _ := procGetModuleHandleW.Call(0)
	hInst := syscall.Handle(hInstRaw)
	hCurRaw, _, _ := procLoadCursorW.Call(0, idcArrow)

	clsName := u16p("Z8CardToolMainWnd")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hCursor:       syscall.Handle(hCurRaw),
		hbrBackground: syscall.Handle(colorBtnFace + 1),
		lpszClassName: clsName,
	}
	if r, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return 1
	}

	winStyle := uint32((wsOverlappedWindow &^ (wsMaximizeBox | wsThickFrame)) | wsClipChildren)
	rc := rect{0, 0, int32(gApp.sc(624)), int32(gApp.sc(488))}
	_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), uintptr(winStyle), 0, 0)
	winW := int(rc.right - rc.left)
	winH := int(rc.bottom - rc.top)
	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int(scrW) - winW) / 2
	posY := (int(scrH) - winH) / 2
	if posX < 0 {
		posX = 40
	}
	if posY < 0 {
		posY = 40
	}

	title := tr("Nikon Z8 储存卡分区工具 — MBR / GPT 无损互转 & 0x80 标志", "NijiN Z8 Card Tool — Lossless MBR / GPT & 0x80 Boot Flag")
	hwnd := createCtrl(0, "Z8CardToolMainWnd", title, winStyle, posX, posY, winW, winH, 0, 0, hInst)
	if hwnd == 0 {
		return 1
	}
	gApp.hwnd = hwnd

	uiFace := tr("Microsoft YaHei UI", "Segoe UI")
	gApp.hFontUI = makeFont(uiFace, 9, gApp.dpi, fwNormal)
	gApp.hFontBold = makeFont(uiFace, 9, gApp.dpi, fwSemiBold)
	gApp.hFontMono = makeFont("Consolas", 9, gApp.dpi, fwNormal)

	pad := gApp.sc(14)
	contentW := gApp.sc(596)

	// Row 1: Disk selector
	lblDisk := createCtrl(0, "STATIC", tr("选择储存卡（仅显示可移动/外置磁盘，已自动屏蔽系统盘）：", "Select Memory Card (removable/external disks only; OS drives hidden):"), wsChild|wsVisible,
		pad, gApp.sc(12), contentW, gApp.sc(20), hwnd, 0, hInst)
	setCtrlFont(lblDisk, gApp.hFontBold)

	btnRefW := gApp.sc(92)
	gApp.hComboDisk = createCtrl(0, "COMBOBOX", "", wsChild|wsVisible|wsTabStop|wsVScroll|cbsDropDownList,
		pad, gApp.sc(36), contentW-btnRefW-gApp.sc(8), gApp.sc(220), hwnd, idComboDisk, hInst)
	setCtrlFont(gApp.hComboDisk, gApp.hFontUI)

	gApp.hBtnRefresh = createCtrl(0, "BUTTON", tr("刷新 (F5)", "Refresh (F5)"), wsChild|wsVisible|wsTabStop|bsPushButton,
		pad+contentW-btnRefW, gApp.sc(35), btnRefW, gApp.sc(26), hwnd, idBtnRefresh, hInst)
	setCtrlFont(gApp.hBtnRefresh, gApp.hFontUI)

	// Row 2: Live inspection box
	grpStatus := createCtrl(0, "BUTTON", tr("当前储存卡体检状态", "Selected Card Status"), wsChild|wsVisible|bsGroupBox,
		pad, gApp.sc(72), contentW, gApp.sc(168), hwnd, 0, hInst)
	setCtrlFont(grpStatus, gApp.hFontBold)

	gApp.hEditStatus = createCtrl(wsExClientEdge, "EDIT", "",
		wsChild|wsVisible|esMultiLine|esReadOnly|wsVScroll,
		pad+gApp.sc(10), gApp.sc(94), contentW-gApp.sc(20), gApp.sc(136), hwnd, idEditStatus, hInst)
	setCtrlFont(gApp.hEditStatus, gApp.hFontUI)

	// Row 3: Action buttons (2 x 2 grid)
	grpAct := createCtrl(0, "BUTTON", tr("无损分区表与 0x80 活动标志操作（均不触碰照片与文件）", "Lossless Partition Table & 0x80 Boot Flag Actions (files untouched)"), wsChild|wsVisible|bsGroupBox,
		pad, gApp.sc(248), contentW, gApp.sc(106), hwnd, 0, hInst)
	setCtrlFont(grpAct, gApp.hFontBold)

	btnW := (contentW - gApp.sc(30)) / 2
	btnH := gApp.sc(34)
	row1Y := gApp.sc(272)
	row2Y := gApp.sc(312)
	col1X := pad + gApp.sc(10)
	col2X := col1X + btnW + gApp.sc(10)

	gApp.hBtnToMBR = createCtrl(0, "BUTTON", tr("1. GPT → MBR 并开启 0x80（启动 SAPP）", "1. GPT -> MBR + Set 0x80 (Enable SAPP)"),
		wsChild|wsVisible|wsTabStop|bsPushButton, col1X, row1Y, btnW, btnH, hwnd, idBtnGPTToMBR, hInst)
	gApp.hBtnFlagOn = createCtrl(0, "BUTTON", tr("2. 开启 0x80（仅 MBR 改标志）", "2. Set 0x80 Flag (MBR Only)"),
		wsChild|wsVisible|wsTabStop|bsPushButton, col2X, row1Y, btnW, btnH, hwnd, idBtnFlagOn, hInst)
	gApp.hBtnFlagOff = createCtrl(0, "BUTTON", tr("3. 关闭 0x80（恢复正常开机）", "3. Clear 0x80 Flag (Normal Boot)"),
		wsChild|wsVisible|wsTabStop|bsPushButton, col1X, row2Y, btnW, btnH, hwnd, idBtnFlagOff, hInst)
	gApp.hBtnToGPT = createCtrl(0, "BUTTON", tr("4. MBR → GPT（无损转回原厂）", "4. MBR -> GPT (Restore Stock GPT)"),
		wsChild|wsVisible|wsTabStop|bsPushButton, col2X, row2Y, btnW, btnH, hwnd, idBtnMBRToGPT, hInst)

	setCtrlFont(gApp.hBtnToMBR, gApp.hFontBold)
	setCtrlFont(gApp.hBtnFlagOn, gApp.hFontUI)
	setCtrlFont(gApp.hBtnFlagOff, gApp.hFontUI)
	setCtrlFont(gApp.hBtnToGPT, gApp.hFontBold)

	// Row 4: Operation log
	lblLog := createCtrl(0, "STATIC", tr("操作日志：", "Operation Log:"), wsChild|wsVisible,
		pad, gApp.sc(362), contentW, gApp.sc(18), hwnd, 0, hInst)
	setCtrlFont(lblLog, gApp.hFontBold)

	gApp.hEditLog = createCtrl(wsExClientEdge, "EDIT", "",
		wsChild|wsVisible|esMultiLine|esReadOnly|esAutoVScroll|wsVScroll,
		pad, gApp.sc(382), contentW, gApp.sc(92), hwnd, idEditLog, hInst)
	setCtrlFont(gApp.hEditLog, gApp.hFontMono)

	_, _, _ = procShowWindow.Call(uintptr(hwnd), swShowDefault)
	_, _, _ = procUpdateWindow.Call(uintptr(hwnd))

	if cardprep.IsAdminWindows() {
		gApp.appendLog(tr("已获取管理员权限，仅允许操作可移动储存卡", "Running as Administrator (removable cards only)"))
	} else {
		gApp.appendLog(tr("警告: 未检测到管理员权限，写入操作将被拒绝", "Warning: not running as Administrator; write actions will fail"))
	}
	gApp.refreshDisks("")

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return int(m.wParam)
}

func main() {
	if len(os.Args) > 1 {
		const attachParentProcess = ^uintptr(0)
		_, _, _ = procAttachConsole.Call(attachParentProcess)
		os.Exit(RunCLI(os.Args[1:], os.Stdout))
	}
	os.Exit(runGUI())
}
