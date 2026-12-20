// Package ui is the console front end: a menu-driven interface plus the
// command log.
package ui

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cloud"
	"nknopen/internal/cmds"
	"nknopen/internal/etext"
	"nknopen/internal/i18n"
	"nknopen/internal/opcode"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// UI holds the console state.
type UI struct {
	a         *app.App
	in        *bufio.Reader
	b         *cmds.Builder
	sess      transport.Session
	maintOpen bool
	devs      []transport.Device
}

// Run starts the interactive loop.
func Run(a *app.App) error {
	// Share App.Input() so ConfirmDangerous and menu prompts never contend on stdin.
	u := &UI{a: a, in: a.Input(), b: &cmds.Builder{}}
	fmt.Println(a.Banner())
	fmt.Println()
	for {
		fmt.Println(i18n.T("tui.menu.title"))
		fmt.Println(i18n.T("tui.menu.connect"))
		fmt.Println(mainMenuSummary())
		fmt.Println(featuresMenuSummary())
		fmt.Println(i18n.T("tui.menu.memory"))
		fmt.Println(i18n.T("tui.menu.adjust"))
		fmt.Println(i18n.T("tui.menu.developer"))
		fmt.Println(i18n.T("tui.menu.cloud") + cloudTag(a))
		fmt.Println(i18n.T("tui.menu.probe"))
		fmt.Println(i18n.T("tui.menu.about"))
		fmt.Println(i18n.T("tui.menu.sapp"))
		fmt.Println(i18n.T("tui.menu.z8"))
		fmt.Println(i18n.Tf("tui.menu.language", i18n.Locale()))
		fmt.Println(i18n.T("tui.menu.exit"))
		switch u.ask(i18n.T("tui.menu.prompt")) {
		case "1":
			u.pageConnect()
		case "2":
			u.pageMain()
		case "3":
			u.pageFeatures()
		case "4":
			u.pageMemory()
		case "5":
			u.pageAdjust()
		case "6":
			u.pageDeveloper()
		case "7":
			u.pageCloud()
		case "8":
			u.pageProbe()
		case "9":
			u.pageAbout()
		case "10":
			u.pageSAPP()
		case "11":
			u.pageZ8Service()
		case "12":
			u.pageLanguage()
		case "0", "q", "quit", "exit":
			u.closeSession()
			return nil
		}
	}
}

func cloudTag(a *app.App) string {
	if a.Cfg.Cloud.Enabled {
		return i18n.T("tui.cloud.tag_on")
	}
	return i18n.T("tui.cloud.tag_off")
}

// ---------------- helpers ----------------

func (u *UI) ask(prompt string) string {
	fmt.Printf("%s> ", prompt)
	line, err := u.in.ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}

func (u *UI) askInt(prompt string, def int) int {
	s := u.ask(fmt.Sprintf("%s [%d]", prompt, def))
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}

func (u *UI) askHex(prompt string, def uint32) uint32 {
	s := u.ask(fmt.Sprintf("%s [0x%x]", prompt, def))
	if s == "" {
		return def
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return def
	}
	return uint32(v)
}

func (u *UI) askHex64(prompt string, def uint64) uint64 {
	s := u.ask(fmt.Sprintf("%s [0x%010x]", prompt, def))
	if s == "" {
		return def
	}
	s = strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(s, "_", ""), "0x"), "0X")
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return def
	}
	return v
}

func (u *UI) say(format string, args ...any) { fmt.Printf(format+"\n", args...) }

func (u *UI) closeSession() {
	if u.sess == nil {
		return
	}
	if u.maintOpen {
		_, _ = u.sess.Exec(u.b.AreaClose())
		u.maintOpen = false
	}
	_ = u.sess.Close()
	u.sess = nil
}

func (u *UI) ensureMaint() bool {
	if u.sess == nil || u.maintOpen {
		return true
	}
	res, err := u.sess.Exec(u.b.AreaOpen())
	if err != nil || !res.OK {
		u.say(i18n.T("tui.common.maint_failed"), err, res)
		return false
	}
	u.maintOpen = true
	u.say("%s", i18n.T("tui.common.maint_open"))
	return true
}

// exec runs one command and prints the result (returning Result for callers).
func (u *UI) exec(c cmds.Command) transport.Result {
	if why := c.Blocked(); why != "" {
		u.say("\n%s", c.Describe())
		u.say("  %s", i18n.Tf("app.blocked", why))
		u.a.Log.Write(c.Name, "blocked: "+why, false)
		return transport.Result{Err: why}
	}
	if c.Danger && !u.a.ConfirmDangerous(c.Desc) {
		u.say("%s", i18n.T("app.cancelled"))
		return transport.Result{Err: "cancelled"}
	}
	u.say("\n%s", c.Describe())
	if u.sess == nil {
		u.say("%s", i18n.T("tui.common.not_connected_dryrun"))
		return transport.Result{}
	}
	if cmds.NeedsMaint(c) && !u.ensureMaint() {
		return transport.Result{Err: "0xf001 failed"}
	}
	res, err := u.sess.Exec(c)
	if err != nil {
		u.say(i18n.T("tui.common.exec_failed"), err)
		u.a.Log.Write(c.Name, err.Error(), false)
		return res
	}
	if cmds.IsMaintOpen(c) && res.OK {
		u.maintOpen = true
	} else if (cmds.IsMaintClose(c) || c.Wire.Code == ptp.OCCloseSession) && res.OK {
		u.maintOpen = false
	}
	u.say("  => %s", res)
	if len(res.Data) > 0 {
		u.say("  data: %s", hexPreview(res.Data))
	}
	u.a.Log.Write(c.Name, res.String(), res.OK)
	return res
}

func hexPreview(b []byte) string {
	if len(b) > 64 {
		return hex.EncodeToString(b[:64]) + fmt.Sprintf("... (%dB)", len(b))
	}
	return hex.EncodeToString(b)
}

func hexDump64(b []byte, base uint64) {
	for i := 0; i < len(b); i += 16 {
		end := i + 16
		if end > len(b) {
			end = len(b)
		}
		fmt.Printf("  %010x  %s\n", base+uint64(i), hex.EncodeToString(b[i:end]))
	}
}

// ---------------- pages ----------------

func (u *UI) pageLanguage() {
	locales := i18n.DescribeLocales()
	u.say(i18n.T("tui.lang.title"), i18n.Locale())
	for i, loc := range locales {
		mark := " "
		if loc.Code == i18n.Locale() {
			mark = "*"
		}
		u.say(" %d)%s %-8s %s (%s) [%s]", i+1, mark, loc.Code, loc.NativeName, loc.Name, loc.Source)
	}
	u.say("%s", i18n.T("tui.common.back"))
	choice := u.ask(i18n.T("tui.lang.prompt"))
	if choice == "" || choice == "0" {
		return
	}
	target := choice
	if idx, err := strconv.Atoi(choice); err == nil && idx >= 1 && idx <= len(locales) {
		target = locales[idx-1].Code
	}
	if err := i18n.SetLocale(target); err != nil {
		u.say(i18n.T("tui.lang.not_found"), target, strings.Join(i18n.AvailableLocales(), ", "))
		return
	}
	u.a.Cfg.Lang = i18n.Locale()
	u.say(i18n.T("tui.lang.switched"), i18n.Locale(), i18n.T("meta.native_name"))
}

func (u *UI) pageConnect() {
	for {
		u.say(i18n.T("tui.connect.title"), u.a.Cfg.Transport, u.maintOpen)
		u.say("%s", i18n.T("tui.connect.list"))
		u.say("%s", i18n.T("tui.connect.open"))
		u.say("%s", i18n.T("tui.connect.close"))
		u.say(i18n.T("tui.connect.switch"), strings.Join(transport.Names(), "/"))
		u.say("%s", i18n.T("tui.connect.session"))
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask(i18n.T("tui.connect.prompt")) {
		case "1":
			t, err := u.a.Transport()
			if err != nil {
				u.say("%v", err)
				continue
			}
			devs, err := t.Enumerate()
			if err != nil {
				u.say(i18n.T("tui.connect.enum_failed"), err)
				continue
			}
			u.devs = devs
			if len(devs) == 0 {
				u.say("%s", i18n.T("tui.connect.no_devices"))
			}
			for i, d := range devs {
				u.say(" %d) %s", i, d.Name)
				u.say("     %s", d.ID)
			}
		case "2":
			u.closeSession()
			t, err := u.a.Transport()
			if err != nil {
				u.say("%v", err)
				continue
			}
			id := ""
			if len(u.devs) > 0 {
				idx := u.askInt(i18n.T("tui.connect.dev_index"), 0)
				if idx >= 0 && idx < len(u.devs) {
					id = u.devs[idx].ID
				}
			}
			if id == "" {
				id = u.ask(i18n.T("tui.connect.dev_id"))
			}
			s, err := t.Open(id)
			if err != nil {
				u.say(i18n.T("tui.connect.open_failed"), err)
				continue
			}
			u.sess = s
			u.maintOpen = false
			u.say("%s", i18n.T("tui.connect.opened"))
		case "3":
			if u.sess != nil {
				u.closeSession()
				u.say("%s", i18n.T("tui.connect.closed"))
			}
		case "4":
			u.a.Cfg.Transport = u.ask(i18n.Tf("tui.connect.transport_prompt", strings.Join(transport.Names(), "/")))
		case "5":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.common.not_connected"))
				continue
			}
			u.exec(u.b.OpenSession(1))
			u.exec(u.b.CloseSession(1))
		case "0", "":
			return
		}
	}
}

func (u *UI) showDeviceInfo() {
	if u.sess != nil {
		if sr, ok := u.sess.(transport.DeviceSummaryReader); ok {
			if sum, err := sr.ReadDeviceSummary(); err == nil {
				u.say("  WPD DEVICE: model=%q fw=%q sn=%q battery=%d%%",
					sum.Model, sum.FirmwareVersion, sum.SerialNumber, sum.BatteryLevel)
			}
		}
	}
	u.exec(u.b.GetDeviceInfo())
	if sh := u.exec(u.b.ShutterTotal()); sh.OK {
		if cnt, ok := cmds.DecodeShutterTotal(sh.Data); ok {
			u.say(i18n.T("tui.info.shutter_total"), cnt)
		}
	}
	if tp := u.exec(u.b.Temperature()); tp.OK {
		u.say(i18n.T("tui.info.temp"), cmds.DecodeTemperatureRecord(tp.Data))
	}
	for _, code := range []uint32{ptp.PropUSBSpeed, ptp.PropDateTime, ptp.PropAuthor, ptp.PropCopyright} {
		res := u.exec(u.b.DevicePropRead(code))
		if res.OK && code == ptp.PropUSBSpeed && len(res.Data) > 0 {
			u.say(i18n.T("tui.info.usb_speed"), res.Data[0])
		} else if res.OK && len(res.Data) > 1 {
			if s, err := ptp.DecodePTPString(res.Data); err == nil {
				u.say(i18n.T("tui.info.string_val"), s)
			}
		}
	}
}

func (u *UI) showVersions() {
	for _, src := range opcode.VersionSources {
		res := u.exec(u.b.Version(src))
		if res.OK {
			u.say("  => %s: %s", src, cmds.DecodeVersionRecord(res.Data))
		}
	}
}

func (u *UI) showErrorLogs() {
	for _, fam := range opcode.ErrorFamilies {
		u.exec(u.b.ErrorLog(fam))
	}
}

func (u *UI) syncDateTime() {
	now := time.Now()
	dtCmd := u.b.SetDateTime(now)
	if !u.a.ConfirmDangerous(dtCmd.Desc) {
		u.say("%s", i18n.T("app.cancelled"))
		return
	}
	u.exec(u.b.ChangeCameraMode(1))
	dtCmd.Danger = false
	u.exec(dtCmd)
	u.exec(u.b.ChangeCameraMode(0))
}

func (u *UI) runResetMenu() {
	for i, k := range opcode.ResetKinds {
		u.say(" %d) %s", i, k)
	}
	idx := u.askInt(i18n.T("tui.menu.prompt"), 0)
	if idx >= 0 && idx < len(opcode.ResetKinds) {
		u.exec(u.b.ResetKind(opcode.ResetKinds[idx]))
	}
}

func (u *UI) runZ8NvramReset() {
	mask := u.askHex(i18n.T("tui.info.z8_mask_prompt"), 0x0001)
	u.exec(u.b.Z8NvramReset(mask))
}

func (u *UI) readTemperature() {
	res := u.exec(u.b.Temperature())
	if res.OK {
		u.say(i18n.T("tui.info.temp"), cmds.DecodeTemperatureRecord(res.Data))
	}
}

func (u *UI) readVersionRecord() {
	rec := u.askHex(i18n.T("tui.info.rec_prompt"), 4)
	res := u.exec(u.b.VersionRecord(rec))
	if res.OK {
		u.say(i18n.T("tui.info.version_str"), cmds.DecodeVersionRecord(res.Data))
	}
}

func (u *UI) readShutterTotal() {
	res := u.exec(u.b.ShutterTotal())
	if res.OK {
		if cnt, ok := cmds.DecodeShutterTotal(res.Data); ok {
			u.say(i18n.T("tui.info.shutter_total"), cnt)
		}
	}
}

func (u *UI) runBlockCodeMenu() {
	for i, bc := range opcode.BlockCodes {
		u.say(" %d) %-4s %s", i, bc.Code, bc.Flow)
	}
	idx := u.askInt(i18n.T("tui.menu.prompt"), 0)
	if idx >= 0 && idx < len(opcode.BlockCodes) {
		u.exec(u.b.BlockCodeWrite(opcode.BlockCodes[idx]))
	}
}

func (u *UI) toggleMaint() {
	if u.maintOpen {
		u.exec(u.b.AreaClose())
	} else {
		u.exec(u.b.AreaOpen())
	}
}

func (u *UI) pageMemory() {
	areas := opcode.ReadAreas
	for {
		u.say(i18n.T("tui.mem.title"), len(areas), len(opcode.WriteAreas()))
		for i, a := range areas {
			mark := "R"
			if a.Writable && a.WriteID != 0 {
				mark = "RW"
			} else if a.WriteID != 0 && a.AreaID == 0 {
				mark = "W"
			}
			u.say(" %2d) %-24s %-3s R=0x%04x W=0x%04x %s", i, a.Name, mark, a.AreaID, a.WriteID, a.Desc)
		}
		u.say("%s", i18n.T("tui.mem.actions"))
		switch u.ask(i18n.T("tui.mem.prompt")) {
		case "0", "":
			return
		case "a":
			idx := u.askInt(i18n.T("tui.mem.area_index"), 7)
			if idx < 0 || idx >= len(areas) || areas[idx].AreaID == 0 {
				u.say("%s", i18n.T("tui.mem.area_read_unclosed"))
				continue
			}
			addr := u.askHex(i18n.T("tui.mem.offset"), 0)
			size := u.askHex(i18n.T("tui.mem.length"), 0x100)
			u.chunkedAreaRead(areas[idx], addr, size, "")
		case "w":
			idx := u.askInt(i18n.T("tui.mem.area_index"), 7)
			if idx < 0 || idx >= len(areas) || !areas[idx].Writable || areas[idx].WriteID == 0 {
				u.say("%s", i18n.T("tui.mem.area_not_writable"))
				continue
			}
			addr := u.askHex(i18n.T("tui.mem.offset"), 0)
			rawHex := strings.ReplaceAll(strings.ReplaceAll(u.ask(i18n.T("tui.mem.hex_data")), " ", ""), "0x", "")
			data, err := hex.DecodeString(rawHex)
			if err != nil || len(data) == 0 {
				u.say(i18n.T("tui.mem.hex_parse_failed"), err)
				continue
			}
			ar := areas[idx]
			if why := u.b.MemWrite(ar.WriteID, addr, ar.Flags, data[:1]).Blocked(); why != "" {
				u.say("%s", i18n.Tf("app.blocked", why))
				continue
			}
			desc := i18n.Tf("cli.mem.area_write_desc", ar.Name, ar.WriteID, addr, len(data), ar.Flags)
			if !u.a.ConfirmDangerous(desc) {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			u.chunkedAreaWrite(ar, addr, data)
		case "r":
			addr := u.askHex64(i18n.T("tui.mem.addr64"), 0x0a02808000)
			size := u.askHex(i18n.T("tui.mem.read_len64"), 0x40)
			u.chunkedAddrRead(addr, uint64(size))
		case "m":
			addr := u.askHex64(i18n.T("tui.mem.addr64"), 0x0a02808000)
			rawHex := strings.ReplaceAll(strings.ReplaceAll(u.ask(i18n.T("tui.mem.write_hex")), " ", ""), "0x", "")
			data, err := hex.DecodeString(rawHex)
			if err != nil || len(data) == 0 {
				u.say(i18n.T("tui.mem.hex_parse_failed"), err)
				continue
			}
			if err := opcode.ValidateZ8AddrSpan(addr, uint64(len(data)), true, false); err != nil {
				u.say("%s", i18n.Tf("app.blocked", err))
				continue
			}
			if !u.a.ConfirmDangerous(i18n.Tf("tui.mem.addr_write_confirm", addr, len(data))) {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			u.chunkedAddrWrite(addr, data)
		case "b":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			outDir := u.ask(i18n.T("tui.mem.backup_dir"))
			if outDir == "" {
				outDir = "./z8_backup"
			}
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				u.say(i18n.T("tui.mem.mkdir_failed"), err)
				continue
			}
			if !u.ensureMaint() {
				continue
			}
			for _, a := range areas {
				if _, closed := opcode.WireAreaBinding[a.AreaID]; !closed || a.File == "" || a.Size == 0 {
					continue
				}
				dst := filepath.Join(outDir, a.File)
				u.say(i18n.T("tui.mem.reading_area"), a.Name, a.AreaID, a.Size, dst)
				u.chunkedAreaRead(a, 0, a.Size, dst)
			}
			u.exec(u.b.AreaClose())
		}
	}
}

func (u *UI) chunkedAreaRead(ar opcode.Area, addr, totalSize uint32, outPath string) {
	if u.sess == nil {
		u.exec(u.b.MemRead(ar.AreaID, addr, totalSize, ar.Flags))
		return
	}
	if !u.ensureMaint() {
		return
	}
	buf := make([]byte, 0, totalSize)
	for off := uint32(0); off < totalSize; {
		chunk := totalSize - off
		if chunk > opcode.MaxAreaChunk {
			chunk = opcode.MaxAreaChunk
		}
		res, err := u.sess.Exec(u.b.MemRead(ar.AreaID, addr+off, chunk, ar.Flags))
		if err != nil || !res.OK {
			u.say(i18n.T("tui.mem.chunk_read_failed"), off, err, res)
			return
		}
		buf = append(buf, res.Data...)
		off += chunk
	}
	u.say(i18n.T("tui.mem.read_done"), ar.Name, len(buf))
	if outPath != "" {
		if err := os.WriteFile(outPath, buf, 0o644); err != nil {
			u.say(i18n.T("tui.mem.save_failed"), err)
			return
		}
		u.say(i18n.T("tui.mem.saved"), outPath, len(buf))
	} else if len(buf) <= 256 {
		hexDump64(buf, uint64(addr))
	} else {
		hexDump64(buf[:256], uint64(addr))
	}
}

func (u *UI) chunkedAreaWrite(ar opcode.Area, addr uint32, data []byte) {
	if u.sess == nil {
		c := u.b.MemWrite(ar.WriteID, addr, ar.Flags, data)
		c.Danger = false
		u.exec(c)
		return
	}
	if !u.ensureMaint() {
		return
	}
	total := uint32(len(data))
	for off := uint32(0); off < total; {
		chunk := total - off
		if chunk > opcode.MaxAreaChunk {
			chunk = opcode.MaxAreaChunk
		}
		res, err := u.sess.Exec(u.b.MemWrite(ar.WriteID, addr+off, ar.Flags, data[off:off+chunk]))
		if err != nil || !res.OK {
			u.say(i18n.T("tui.mem.chunk_write_failed"), off, err, res)
			return
		}
		off += chunk
	}
	if ar.FlushID != 0 {
		fc := u.b.AreaFlush(ar.FlushID, ar.FlushParam)
		fc.Danger = false
		u.exec(fc)
	}
}

func (u *UI) chunkedAddrRead(addr, totalSize uint64) {
	opts := cmds.AddrOptions{}
	if err := opcode.ValidateZ8AddrSpan(addr, totalSize, false, false); err != nil {
		u.say("%s", i18n.Tf("cli.mem.force_warn", addr, addr+totalSize-1, err))
		if !strings.EqualFold(strings.TrimSpace(u.ask(i18n.T("tui.mem.force_prompt"))), "y") {
			u.say("%s", i18n.T("app.cancelled"))
			return
		}
		opts = cmds.AddrOptions{AllowMMIO: true, Force: true}
	}
	if u.sess == nil {
		u.exec(u.b.AddrReadOpts(addr, uint32(minU64(totalSize, uint64(opcode.MaxAddrTransfer))), opts))
		return
	}
	if !u.ensureMaint() {
		return
	}
	buf := make([]byte, 0, totalSize)
	for off := uint64(0); off < totalSize; {
		chunk := uint32(minU64(totalSize-off, uint64(opcode.MaxAddrTransfer)))
		res, err := u.sess.Exec(u.b.AddrReadOpts(addr+off, chunk, opts))
		if err != nil || !res.OK {
			u.say(i18n.T("tui.mem.addr_read_failed"), addr+off, err, res)
			if rule := opcode.CheckZ8Denylist(addr+off, chunk); rule != nil {
				u.say(i18n.T("tui.mem.denylist_hit"), rule.ID, rule.Name, rule.Reason)
			}
			return
		}
		buf = append(buf, res.Data...)
		off += uint64(chunk)
	}
	hexDump64(buf, addr)
}

func (u *UI) chunkedAddrWrite(addr uint64, data []byte) {
	if u.sess == nil {
		c := u.b.AddrWrite(addr, data[:minU64(uint64(len(data)), uint64(opcode.MaxAddrTransfer))])
		c.Danger = false
		u.exec(c)
		return
	}
	if !u.ensureMaint() {
		return
	}
	total := uint64(len(data))
	for off := uint64(0); off < total; {
		chunk := uint32(minU64(total-off, uint64(opcode.MaxAddrTransfer)))
		res, err := u.sess.Exec(u.b.AddrWrite(addr+off, data[off:off+uint64(chunk)]))
		if err != nil || !res.OK {
			u.say(i18n.T("tui.mem.addr_write_failed"), addr+off, err, res)
			return
		}
		off += uint64(chunk)
	}
	u.say(i18n.T("tui.mem.addr_write_done"), len(data), addr)
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func (u *UI) pageAdjust() {
	for {
		u.say("%s", i18n.T("tui.adjust.title"))
		for i, adj := range cmds.Adjustments {
			u.say(" %d) %-22s %-3s %s", i, adj.Name, adj.Grade, adj.Desc)
		}
		u.say("%s", i18n.T("tui.common.back"))
		s := u.ask(i18n.T("tui.adjust.prompt"))
		if s == "0" || s == "" {
			return
		}
		idx, err := strconv.Atoi(s)
		if err != nil || idx < 0 || idx >= len(cmds.Adjustments) {
			continue
		}
		val := u.askInt(i18n.T("tui.adjust.value"), 0)
		u.exec(u.b.Adjustment(cmds.Adjustments[idx].Name, int32(val)))
	}
}

func (u *UI) pageRawConsole() {
	u.say("%s", i18n.T("tui.raw.title"))
	u.say("%s", i18n.T("tui.raw.available"))
	for _, c := range opcode.Dataset {
		u.say("  0x%04x  %-2s argc=%d  %s", c.Code, c.Dir, c.Argc, c.Semantics)
	}
	for {
		s := u.ask(i18n.T("tui.raw.opcode_prompt"))
		if s == "0" || s == "" {
			return
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"), 16, 16)
		if err != nil {
			u.say("%s", i18n.T("tui.raw.parse_failed"))
			continue
		}
		ps := u.ask(i18n.T("tui.raw.params_prompt"))
		var params []uint32
		badParam := false
		for _, p := range strings.Split(ps, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(p, "0x"), "0X"), 16, 32)
			if err != nil {
				u.say(i18n.T("tui.raw.param_failed"), p)
				badParam = true
				break
			}
			params = append(params, uint32(n))
		}
		if badParam {
			continue
		}
		dataHex := u.ask(i18n.T("tui.raw.data_prompt"))
		var data []byte
		if dataHex != "" {
			data, err = hex.DecodeString(strings.ReplaceAll(strings.ReplaceAll(dataHex, " ", ""), "0x", ""))
			if err != nil {
				u.say(i18n.T("tui.raw.data_failed"), err)
				continue
			}
		}
		u.exec(u.b.Raw(uint16(v), params, data))
	}
}

func (u *UI) pageCloud() {
	c := cloud.NewClient(u.a.Cfg.Cloud)
	u.say(i18n.T("tui.cloud.title"), cloudTag(u.a))
	if !u.a.Cfg.Cloud.Enabled {
		u.say("%s", i18n.T("tui.cloud.disabled_1"))
		u.say("%s", i18n.T("tui.cloud.disabled_2"))
		u.say("%s", i18n.T("tui.cloud.disabled_3"))
	}
	u.say("%s", i18n.T("tui.cloud.account"))
	u.say("%s", i18n.T("tui.cloud.server_time"))
	u.say("%s", i18n.T("tui.cloud.kgd"))
	u.say("%s", i18n.T("tui.cloud.firmware"))
	u.say("%s", i18n.T("tui.cloud.telemetry"))
	u.say("%s", i18n.T("tui.cloud.eula"))
	u.say("%s", i18n.T("tui.cloud.toggle"))
	u.say("%s", i18n.T("tui.common.back"))
	switch u.ask(i18n.T("tui.cloud.prompt")) {
	case "1":
		req, err := c.AccountInfo()
		if err != nil {
			u.say("%v", err)
			return
		}
		u.say("%s", req.Quote())
		u.sendCloud(c, req)
	case "2":
		req, err := c.ServerTime()
		if err != nil {
			u.say("%v", err)
			return
		}
		u.say("%s", req.Quote())
		u.sendCloud(c, req)
	case "3":
		for i, k := range cloud.KGDStreams {
			u.say(" %d) %s (%s)", i, k.Desc, k.P0)
		}
		idx := u.askInt(i18n.T("tui.menu.prompt"), 0)
		if idx < 0 || idx >= len(cloud.KGDStreams) {
			return
		}
		req, err := c.KGDRequest(cloud.KGDStreams[idx])
		if err != nil {
			u.say("%v", err)
			return
		}
		u.say("%s", req.Quote())
		u.sendCloud(c, req)
	case "4":
		u.say("%s", i18n.T("tui.cloud.fw_note_1"))
		u.say("%s", i18n.T("tui.cloud.fw_note_2"))
		if !u.a.Cfg.Cloud.Enabled {
			return
		}
		req, err := c.UpdateCheck()
		if err != nil {
			u.say("%v", err)
			return
		}
		u.sendCloud(c, req)
	case "5":
		req, err := c.Telemetry("SIM-CAM", "1.0.0")
		if err != nil {
			u.say("%v", err)
			return
		}
		u.say("%s", req.Quote())
		u.sendCloud(c, req)
	case "6":
		u.say("%s", cloud.EULAText)
		u.say(i18n.T("tui.cloud.eula_state"), u.a.EULA)
		if u.ask(i18n.T("tui.cloud.eula_accept")) == "y" {
			u.a.EULA = cloud.EULAAccept(app.Version)
			u.say("%s", i18n.T("tui.cloud.eula_recorded"))
		}
	case "7":
		u.a.Cfg.Cloud.Enabled = !u.a.Cfg.Cloud.Enabled
		u.say(i18n.T("tui.cloud.toggled"), u.a.Cfg.Cloud.Enabled)
	}
}

func (u *UI) sendCloud(c *cloud.Client, req cloud.Request) {
	if !u.a.Cfg.Cloud.Enabled {
		u.say("%s", i18n.T("tui.cloud.not_sent"))
		return
	}
	if !u.a.ConfirmDangerous(i18n.Tf("tui.cloud.send_confirm", cloud.BaseURL)) {
		return
	}
	resp, err := c.Do(req)
	if err != nil {
		u.say(i18n.T("tui.cloud.req_failed"), err)
		u.a.Log.Write("cloud."+req.Endpoint, err.Error(), false)
		return
	}
	u.say("status=%d payload=%dB records=%d errors=%d vectors=%d blocks=%d",
		resp.Status, len(resp.Payload), len(resp.Records), len(resp.Errors),
		len(resp.Vectors), len(resp.Blocks))
	u.say(i18n.T("tui.cloud.section_verdict"), resp.Sections.Verdict)
	u.a.Log.Write("cloud."+req.Endpoint, resp.Sections.Verdict, true)
}

func (u *UI) pageProbe() {
	for {
		u.say("%s", i18n.T("tui.probe.title"))
		u.say("%s", i18n.T("tui.probe.print_cmds"))
		u.say("%s", i18n.T("tui.probe.opcodes"))
		u.say("%s", i18n.T("tui.probe.etext"))
		u.say("%s", i18n.T("tui.probe.log_path"))
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask(i18n.T("tui.probe.prompt")) {
		case "1":
			u.say("%s", u.b.MemRead(0xf006, 0, 2, 0).Describe())
			u.say("%s", u.b.AddrRead(0x0a02808000, 0x40).Describe())
		case "2":
			for _, c := range opcode.Dataset {
				u.say(" 0x%04x %-12s argc=%d %-2s %-24s %s", c.Code, c.Ctor, c.Argc, c.Dir,
					c.Target, c.Semantics)
			}
		case "3":
			probeEtext()
		case "4":
			u.say(i18n.T("tui.probe.log_is"), u.a.Cfg.LogPath)
		case "0", "":
			return
		}
	}
}

func (u *UI) pageAbout() {
	u.say("\n%s", u.a.Banner())
	u.say("%s", i18n.T("tui.about.license"))
	u.say("%s", i18n.T("tui.about.independent"))
	u.say("%s", i18n.T("tui.about.byof"))
}

// probeEtext shows two encodings of the same body so the envelope's
// randomisation and header fields can be inspected interactively.
func probeEtext() {
	body := []byte("acc_login=probe&acc_password=x&t_sign=424242")
	for i := 0; i < 2; i++ {
		e, err := etext.Encode(body)
		if err != nil {
			fmt.Println("encode failed:", err)
			return
		}
		d, err := etext.DecodeEnvelope(e)
		if err != nil {
			fmt.Println("decode failed:", err)
			return
		}
		fmt.Println(i18n.Tf("tui.probe.etext_sample",
			i+1, d.RawLen, d.PayOff, d.SufLen, d.XORKey, d.Mode, len(d.Cipher)))
	}
	fmt.Println(i18n.T("tui.probe.etext_rule"))
}
