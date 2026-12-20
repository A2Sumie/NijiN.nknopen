// nknopen — open-source camera service tool. Independent project, not
// affiliated with Nikon.
//
// Usage:
//
//	nknopen                    interactive console UI
//	nknopen selftest           run the protocol & SAPP regression suite
//	nknopen probe devices      enumerate WPD/MTP/USB devices
//	nknopen raw ...            raw command console (scriptable)
//	nknopen mem ...            memory & Z8 64-bit bounded address debugger
//	nknopen sapp ...           EXPEED 7 SAPP card prep, firmware verify, NKNS v1 & backup
//	nknopen cloud ...          cloud surface (disabled unless --cloud)
//	nknopen features           list the exposed feature surface
//	nknopen lang [code]        show available locales
//
// See README.md and docs/ for the full picture.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"nknopen/internal/app"
	"nknopen/internal/cloud"
	"nknopen/internal/cmds"
	"nknopen/internal/etext"
	"nknopen/internal/i18n"
	"nknopen/internal/opcode"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
	"nknopen/internal/ui"
	"nknopen/internal/verify"
)

func main() {
	os.Exit(run())
}

// preScanLang inspects argv for --lang / -lang before flag registration so
// --help and usage text render in the requested language immediately.
func preScanLang(argv []string) string {
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			break
		}
		if arg == "--lang" || arg == "-lang" {
			if i+1 < len(argv) {
				return argv[i+1]
			}
		} else if strings.HasPrefix(arg, "--lang=") {
			return strings.TrimPrefix(arg, "--lang=")
		} else if strings.HasPrefix(arg, "-lang=") {
			return strings.TrimPrefix(arg, "-lang=")
		}
	}
	return ""
}

func run() int {
	defaultLang := i18n.InitFromEnv()
	if pre := preScanLang(os.Args[1:]); pre != "" {
		_ = i18n.SetLocale(pre)
	}

	cfg := app.DefaultConfig()
	cfg.Lang = i18n.Locale()

	fs := flag.NewFlagSet("nknopen", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	langFlag := fs.String("lang", defaultLang, i18n.T("cli.flag.lang"))
	cloudOn := fs.Bool("cloud", false, i18n.T("cli.flag.cloud"))
	trans := fs.String("transport", cfg.Transport, i18n.T("cli.flag.transport"))
	ptpipAddr := fs.String("ptpip-addr", "", i18n.T("cli.flag.ptpip_addr"))
	replayLog := fs.String("replay-log", "", i18n.T("cli.flag.replay_log"))
	logPath := fs.String("log", cfg.LogPath, i18n.T("cli.flag.log"))
	yes := fs.Bool("yes", false, i18n.T("cli.flag.yes"))
	noMaint := fs.Bool("no-maint", false, i18n.T("cli.flag.no_maint"))
	fs.Usage = usage
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	if err := i18n.SetLocale(*langFlag); err != nil {
		fmt.Fprintf(os.Stderr, "%v (available: %s)\n", err, strings.Join(i18n.AvailableLocales(), ", "))
		return 2
	}
	cfg.Lang = i18n.Locale()
	cfg.Cloud.Enabled = *cloudOn || cfg.Cloud.Enabled
	cfg.Transport = *trans
	cfg.PTPIPAddr = *ptpipAddr
	cfg.ReplayPath = *replayLog
	cfg.LogPath = *logPath

	args := fs.Args()
	cmd := "ui"
	if len(args) > 0 {
		cmd = args[0]
		args = args[1:]
	}
	a := app.New(cfg)
	if *yes {
		a.ConfirmOverride = true
	}
	autoMaint := !*noMaint

	switch cmd {
	case "ui", "tui":
		if err := ui.Run(a); err != nil {
			fmt.Fprintln(os.Stderr, "ui:", err)
			return 1
		}
		return 0
	case "selftest", "verify":
		report, pass, total := verify.Summary(verify.RunAll())
		fmt.Print(report)
		if pass != total {
			return 1
		}
		return 0
	case "version", "--version", "-V":
		fmt.Println(a.Banner())
		return 0
	case "info":
		fmt.Println(a.Banner())
		fmt.Println(i18n.Tf("cli.info.version", app.Version, a.Cfg.Edition))
		fmt.Println(i18n.Tf("cli.info.opcodes", len(opcode.Dataset)))
		fmt.Println(i18n.Tf("cli.info.areas", len(opcode.ReadAreas), len(opcode.WriteAreas())))
		fmt.Println(i18n.Tf("cli.info.checks", verify.Count()))
		fmt.Println(i18n.Tf("cli.info.cloud", cloudState(a.Cfg.Cloud.Enabled)))
		fmt.Println(i18n.Tf("cli.info.locale", i18n.Locale(), strings.Join(i18n.AvailableLocales(), ", ")))
		return 0
	case "features":
		listFeatures()
		return 0
	case "lang", "locales":
		return cmdLang(args)
	case "probe":
		return cmdProbe(a, args, autoMaint)
	case "raw":
		return cmdRaw(a, args, autoMaint)
	case "mem":
		return cmdMem(a, args, autoMaint)
	case "z8":
		return cmdZ8(a, args, autoMaint)
	case "sapp":
		return cmdSAPP(a, args)
	case "cloud":
		return cmdCloud(a, args)
	case "help", "--help", "-h":
		usage()
		return 0
	default:
		if handled, code := tryDispatchSvc(a, cmd, args, autoMaint); handled {
			return code
		}
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.unknown_cmd", cmd))
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, i18n.T("cli.usage"))
}

func cloudState(on bool) string {
	if on {
		return i18n.T("app.cloud.on")
	}
	return i18n.T("app.cloud.off")
}

func cmdLang(args []string) int {
	if len(args) > 0 {
		if err := i18n.SetLocale(args[0]); err != nil {
			fmt.Fprintf(os.Stderr, "%v (available: %s)\n", err, strings.Join(i18n.AvailableLocales(), ", "))
			return 2
		}
	}
	fmt.Println(i18n.Tf("cli.lang.current", i18n.Locale(), i18n.T("meta.native_name")))
	fmt.Println(i18n.Tf("cli.lang.available", strings.Join(i18n.AvailableLocales(), ", ")))
	for _, info := range i18n.DescribeLocales() {
		fmt.Printf("  %-8s %-20s %-14s [%s]\n", info.Code, info.Name, info.NativeName, info.Source)
	}
	return 0
}

func listFeatures() {
	fmt.Println(i18n.T("cli.features.local_title"))
	for _, k := range []string{
		"cli.features.local_1",
		"cli.features.local_2",
		"cli.features.local_3",
		"cli.features.local_4",
		"cli.features.local_5",
		"cli.features.local_6",
		"cli.features.local_7",
		"cli.features.local_8",
	} {
		fmt.Println("  -", i18n.T(k))
	}
	fmt.Println("\n" + i18n.T("cli.features.dev_title"))
	for _, k := range []string{
		"cli.features.dev_1",
		"cli.features.dev_2",
		"cli.features.dev_3",
	} {
		fmt.Println("  -", i18n.T(k))
	}
	fmt.Println("\n" + i18n.T("cli.features.cloud_title"))
	for _, k := range []string{
		"cli.features.cloud_1",
		"cli.features.cloud_2",
		"cli.features.cloud_3",
		"cli.features.cloud_4",
		"cli.features.cloud_5",
	} {
		fmt.Println("  -", i18n.T(k))
	}
}

func cmdProbe(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, i18n.T("cli.probe.usage"))
		return 2
	}
	switch args[0] {
	case "devices":
		t, err := a.Transport()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		devs, err := t.Enumerate()
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.probe.enum_failed", err))
			return 1
		}
		if len(devs) == 0 {
			fmt.Println(i18n.Tf("cli.probe.no_devices", t.Name()))
			return 0
		}
		for i, d := range devs {
			fmt.Printf("%d) %s\n   %s\n", i, d.Name, d.ID)
		}
		return 0
	case "summary":
		t, err := a.Transport()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		sess, err := t.Open("")
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.probe.open_failed", err))
			return 1
		}
		defer sess.Close()
		if sr, ok := sess.(transport.DeviceSummaryReader); ok {
			if sum, err := sr.ReadDeviceSummary(); err == nil {
				fmt.Printf("WPD DEVICE: model=%q fw=%q sn=%q mfr=%q battery=%d%%\n",
					sum.Model, sum.FirmwareVersion, sum.SerialNumber, sum.Manufacturer, sum.BatteryLevel)
			}
		}
		b := &cmds.Builder{}
		if usbRes, err := sess.Exec(b.USBSpeed()); err == nil && usbRes.OK && len(usbRes.Data) > 0 {
			fmt.Printf("USB Speed (0xd10c): %d (1=USB2.0, 2=USB3.0)\n", usbRes.Data[0])
		}
		err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
			if verRes, err := sess.Exec(b.Version("ICU")); err == nil && verRes.OK {
				fmt.Printf("ICU Version (0xf003#4): %s\n", cmds.DecodeVersionRecord(verRes.Data))
			}
			if shRes, err := sess.Exec(b.ShutterTotal()); err == nil && shRes.OK {
				if cnt, ok := cmds.DecodeShutterTotal(shRes.Data); ok {
					fmt.Printf("Shutter Total (0xf046@8): %d\n", cnt)
				}
			}
			if tpRes, err := sess.Exec(b.Temperature()); err == nil && tpRes.OK {
				fmt.Printf("Temperatures C (0xf271@1): %.2f\n", cmds.DecodeTemperatureRecord(tpRes.Data))
			}
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.probe.maint_failed", err))
			return 1
		}
		return 0
	case "opcodes":
		for _, c := range opcode.Dataset {
			fmt.Printf("0x%04x %-22s argc=%d %-2s %-28s %s\n", c.Code, c.Ctor, c.Argc,
				c.Dir, c.Target, c.Semantics)
			for _, cs := range opcode.Callsites(c.Code) {
				fmt.Printf("        site %s func %s pushes %v\n", cs.Site, cs.Func, cs.Pushes)
			}
		}
		return 0
	case "etext":
		body := []byte("acc_login=probe&acc_password=x&t_sign=424242")
		e, err := etext.Encode(body)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		d, err := etext.DecodeEnvelope(e)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("etext: raw=%dB poff=%d slen=%d k=0x%02x mode=%s ct=%dB\n",
			d.RawLen, d.PayOff, d.SufLen, d.XORKey, d.Mode, len(d.Cipher))
		return 0
	}
	fmt.Fprintln(os.Stderr, i18n.T("cli.probe.unknown"))
	return 2
}

func cmdRaw(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("raw", flag.ContinueOnError)
	opcodeHex := fs.String("opcode", "0x94ff", i18n.T("cli.raw.flag_opcode"))
	paramsHex := fs.String("params", "", i18n.T("cli.raw.flag_params"))
	dataHex := fs.String("data", "", i18n.T("cli.raw.flag_data"))
	if err := fs.Parse(args); err != nil {
		return 2
	}
	v, err := parseUint64(*opcodeHex)
	if err != nil || v > 0xffff {
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.raw.bad_opcode", *opcodeHex))
		return 2
	}
	var params []uint32
	for _, p := range strings.Split(*paramsHex, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := parseUint32HexDefault(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.raw.bad_param", p))
			return 2
		}
		params = append(params, n)
	}
	var data []byte
	if *dataHex != "" {
		data, err = parseHex(*dataHex)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.raw.bad_data", err))
			return 2
		}
	}
	b := &cmds.Builder{}
	c := b.Raw(uint16(v), params, data)
	fmt.Println(c.Describe())
	return dispatch(a, b, c, autoMaint)
}

func cmdMem(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, i18n.T("cli.mem.usage"))
		return 2
	}
	switch args[0] {
	case "areas":
		for i, ar := range opcode.ReadAreas {
			fmt.Printf("%2d) %-22s R=0x%04x W=0x%04x F=0x%04x(p2=0x%x) flags=%d size=0x%x %-22s %s\n",
				i, ar.Name, ar.AreaID, ar.WriteID, ar.FlushID, ar.FlushParam, ar.Flags, ar.Size, ar.Z8RID, ar.Desc)
		}
		return 0
	case "read":
		fs := flag.NewFlagSet("mem-read", flag.ContinueOnError)
		area := fs.String("area", "ICU_ADJUST_INFO", i18n.T("cli.mem.flag_area"))
		addrStr := fs.String("addr", "0x0", i18n.T("cli.mem.flag_addr"))
		sizeStr := fs.String("size", "0x100", i18n.T("cli.mem.flag_size"))
		outFile := fs.String("out", "", i18n.T("cli.mem.flag_out"))
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		ar, ok := opcode.AreaByName(strings.ToUpper(*area))
		if !ok {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.unknown_area", *area))
			return 2
		}
		if ar.AreaID == 0 {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.read_subcode_unclosed", ar.Name))
			return 2
		}
		addr, err := parseUint32(*addrStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.bad_addr", err))
			return 2
		}
		totalSize, err := parseUint32(*sizeStr)
		if err != nil || totalSize == 0 {
			fmt.Fprintln(os.Stderr, i18n.T("cli.mem.bad_size"))
			return 2
		}
		return runChunkedAreaRead(a, ar, addr, totalSize, *outFile, autoMaint)

	case "write":
		fs := flag.NewFlagSet("mem-write", flag.ContinueOnError)
		area := fs.String("area", "ICU_ADJUST_INFO", i18n.T("cli.mem.flag_area"))
		addrStr := fs.String("addr", "0x0", i18n.T("cli.mem.flag_addr"))
		dataHex := fs.String("data-hex", "", i18n.T("cli.mem.flag_data_hex"))
		inFile := fs.String("in", "", i18n.T("cli.mem.flag_in"))
		doFlush := fs.Bool("flush", true, i18n.T("cli.mem.flag_flush"))
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		ar, ok := opcode.AreaByName(strings.ToUpper(*area))
		if !ok {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.unknown_area", *area))
			return 2
		}
		if !ar.Writable || ar.WriteID == 0 {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.not_writable", ar.Name, ar.WriteID))
			return 2
		}
		addr, err := parseUint32(*addrStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.bad_addr", err))
			return 2
		}
		data, err := loadWriteInput(*dataHex, *inFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		return runChunkedAreaWrite(a, ar, addr, data, *doFlush, autoMaint)

	case "addr-read":
		fs := flag.NewFlagSet("mem-addr-read", flag.ContinueOnError)
		addrStr := fs.String("addr", "0x0a02808000", i18n.T("cli.mem.flag_addr64"))
		sizeStr := fs.String("size", "0x40", i18n.T("cli.mem.flag_size64"))
		outFile := fs.String("out", "", i18n.T("cli.mem.flag_out"))
		allowMMIO := fs.Bool("allow-mmio", false, i18n.T("cli.mem.flag_allow_mmio"))
		forceAddr := fs.Bool("force-addr", false, i18n.T("cli.mem.flag_force_addr"))
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		addr, err := parseUint64(*addrStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.bad_addr64", err))
			return 2
		}
		totalSize, err := parseUint64(*sizeStr)
		if err != nil || totalSize == 0 {
			fmt.Fprintln(os.Stderr, i18n.T("cli.mem.bad_size"))
			return 2
		}
		opts := cmds.AddrOptions{AllowMMIO: *allowMMIO, Force: *forceAddr}
		return runChunkedAddrRead(a, addr, totalSize, *outFile, opts, autoMaint)

	case "addr-write":
		fs := flag.NewFlagSet("mem-addr-write", flag.ContinueOnError)
		addrStr := fs.String("addr", "", i18n.T("cli.mem.flag_addr64_req"))
		dataHex := fs.String("data-hex", "", i18n.T("cli.mem.flag_data_hex"))
		inFile := fs.String("in", "", i18n.T("cli.mem.flag_in"))
		allowMMIO := fs.Bool("allow-mmio", false, i18n.T("cli.mem.flag_allow_mmio"))
		forceAddr := fs.Bool("force-addr", false, i18n.T("cli.mem.flag_force_addr"))
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *addrStr == "" {
			fmt.Fprintln(os.Stderr, i18n.T("cli.mem.addr_required"))
			return 2
		}
		addr, err := parseUint64(*addrStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.bad_addr64", err))
			return 2
		}
		data, err := loadWriteInput(*dataHex, *inFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		opts := cmds.AddrOptions{AllowMMIO: *allowMMIO, Force: *forceAddr}
		return runChunkedAddrWrite(a, addr, data, opts, autoMaint)

	case "dump-safe":
		return cmdMemDumpSafe(a, args[1:], autoMaint)

	case "backup-all":
		return cmdMemBackupAll(a, args[1:], autoMaint)
	}
	fmt.Fprintln(os.Stderr, i18n.T("cli.mem.unknown_sub"))
	return 2
}

func runChunkedAreaRead(a *app.App, ar opcode.Area, addr, totalSize uint32, outFile string, autoMaint bool) int {
	t, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	_ = t

	b := &cmds.Builder{}
	collected := make([]byte, 0, totalSize)
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		off := uint32(0)
		for off < totalSize {
			chunk := totalSize - off
			if chunk > opcode.MaxAreaChunk {
				chunk = opcode.MaxAreaChunk
			}
			c := b.MemRead(ar.AreaID, addr+off, chunk, ar.Flags)
			if off == 0 {
				fmt.Println(c.Describe())
			}
			res, err := sess.Exec(c)
			if err != nil {
				return err
			}
			if !res.OK {
				return fmt.Errorf("%s", res.String())
			}
			collected = append(collected, res.Data...)
			off += chunk
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.read_failed", err))
		return 1
	}
	fmt.Printf("=> OK area=%s (0x%04x) addr=0x%08x bytes=%d\n", ar.Name, ar.AreaID, addr, len(collected))
	printHexDump64(collected, uint64(addr), 256)
	if outFile != "" {
		if err := os.WriteFile(outFile, collected, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.write_file_failed", err))
			return 1
		}
		fmt.Println(i18n.Tf("cli.mem.saved_bytes", len(collected), outFile))
	}
	return 0
}

func runChunkedAreaWrite(a *app.App, ar opcode.Area, addr uint32, data []byte, doFlush, autoMaint bool) int {
	b := &cmds.Builder{}
	if len(data) > 0 {
		if why := b.MemWrite(ar.WriteID, addr, ar.Flags, data[:1]).Blocked(); why != "" {
			fmt.Fprintln(os.Stderr, i18n.Tf("app.blocked", why))
			return 1
		}
	}
	desc := i18n.Tf("cli.mem.area_write_desc", ar.Name, ar.WriteID, addr, len(data), ar.Flags)
	if !a.ConfirmDangerous(desc) {
		fmt.Println(i18n.T("app.cancelled"))
		return 1
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		off := uint32(0)
		total := uint32(len(data))
		for off < total {
			chunk := total - off
			if chunk > opcode.MaxAreaChunk {
				chunk = opcode.MaxAreaChunk
			}
			c := b.MemWrite(ar.WriteID, addr+off, ar.Flags, data[off:off+chunk])
			if off == 0 {
				fmt.Println(c.Describe())
			}
			res, err := sess.Exec(c)
			if err != nil {
				return err
			}
			if !res.OK {
				return fmt.Errorf("%s", res.String())
			}
			off += chunk
		}
		if doFlush && ar.FlushID != 0 {
			fc := b.AreaFlush(ar.FlushID, ar.FlushParam)
			fmt.Println(fc.Describe())
			res, err := sess.Exec(fc)
			if err != nil {
				return err
			}
			if !res.OK {
				return fmt.Errorf("%s", i18n.Tf("cli.mem.flush_failed", res.String()))
			}
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.write_failed", err))
		return 1
	}
	fmt.Printf("=> OK wrote %dB to %s (0x%04x)\n", len(data), ar.Name, ar.WriteID)
	return 0
}

func runChunkedAddrRead(a *app.App, addr, totalSize uint64, outFile string, opts cmds.AddrOptions, autoMaint bool) int {
	if err := opcode.ValidateZ8AddrSpan(addr, totalSize, false, opts.AllowMMIO); err != nil {
		if !opts.Force {
			fmt.Fprintln(os.Stderr, i18n.Tf("app.blocked", err))
			fmt.Fprintln(os.Stderr, i18n.T("cli.mem.force_hint"))
			return 1
		}
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.force_warn", addr, addr+totalSize-1, err))
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	collected := make([]byte, 0, totalSize)
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		off := uint64(0)
		for off < totalSize {
			rem := totalSize - off
			chunk := uint32(opcode.MaxAddrTransfer)
			if rem < uint64(chunk) {
				chunk = uint32(rem)
			}
			c := b.AddrReadOpts(addr+off, chunk, opts)
			if why := c.Blocked(); why != "" {
				return fmt.Errorf("%s", i18n.Tf("app.blocked", why))
			}
			if off == 0 {
				fmt.Println(c.Describe())
			}
			res, err := sess.Exec(c)
			if err != nil {
				return err
			}
			if !res.OK {
				if res.Code == ptp.RCInvalidDevicePropValue {
					if rule := opcode.CheckZ8Denylist(addr+off, chunk); rule != nil {
						return fmt.Errorf("%s", i18n.Tf("cli.mem.denylist_hit",
							res.String(), rule.ID, rule.Name, rule.Reason))
					}
				}
				return fmt.Errorf("%s", res.String())
			}
			collected = append(collected, res.Data...)
			off += uint64(chunk)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.addr_read_failed", err))
		return 1
	}
	fmt.Printf("=> OK 0xf032 addr=0x%010x bytes=%d\n", addr, len(collected))
	printHexDump64(collected, addr, 256)
	if outFile != "" {
		if err := os.WriteFile(outFile, collected, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.write_file_failed", err))
			return 1
		}
		fmt.Println(i18n.Tf("cli.mem.saved_bytes", len(collected), outFile))
	}
	return 0
}

func runChunkedAddrWrite(a *app.App, addr uint64, data []byte, opts cmds.AddrOptions, autoMaint bool) int {
	if err := opcode.ValidateZ8AddrSpan(addr, uint64(len(data)), true, opts.AllowMMIO); err != nil {
		if !opts.Force {
			fmt.Fprintln(os.Stderr, i18n.Tf("app.blocked", err))
			fmt.Fprintln(os.Stderr, i18n.T("cli.mem.force_hint"))
			return 1
		}
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.force_warn", addr, addr+uint64(len(data))-1, err))
	}
	desc := i18n.Tf("cli.mem.addr_write_desc", addr, len(data))
	if !a.ConfirmDangerous(desc) {
		fmt.Println(i18n.T("app.cancelled"))
		return 1
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		off := uint64(0)
		total := uint64(len(data))
		for off < total {
			rem := total - off
			chunk := uint32(opcode.MaxAddrTransfer)
			if rem < uint64(chunk) {
				chunk = uint32(rem)
			}
			c := b.AddrWriteOpts(addr+off, data[off:off+uint64(chunk)], opts)
			if why := c.Blocked(); why != "" {
				return fmt.Errorf("%s", i18n.Tf("app.blocked", why))
			}
			if off == 0 {
				fmt.Println(c.Describe())
			}
			res, err := sess.Exec(c)
			if err != nil {
				return err
			}
			if !res.OK {
				return fmt.Errorf("%s", res.String())
			}
			off += uint64(chunk)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.mem.addr_write_failed", err))
		return 1
	}
	fmt.Printf("=> OK 0xf033 wrote %dB @ 0x%010x\n", len(data), addr)
	return 0
}

func cmdCloud(a *app.App, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, i18n.T("cli.cloud.usage"))
		return 2
	}
	c := cloud.NewClient(a.Cfg.Cloud)
	switch args[0] {
	case "status":
		fmt.Println(i18n.Tf("cli.cloud.state_line", cloudState(a.Cfg.Cloud.Enabled)))
		fmt.Println("BASE:", cloud.BaseURL)
		for k, v := range cloud.Endpoints {
			fmt.Printf("  %-12s %s\n", k, v)
		}
		return 0
	case "eula":
		fmt.Println(cloud.EULAText)
		return 0
	case "account", "kgd", "firmware", "telemetry":
		var req cloud.Request
		var err error
		switch args[0] {
		case "account":
			req, err = c.AccountInfo()
		case "kgd":
			kind := "camera_calibrations"
			if len(args) > 1 {
				kind = args[1]
			}
			for _, k := range cloud.KGDStreams {
				if k.Name == kind {
					req, err = c.KGDRequest(k)
				}
			}
			if req.Endpoint == "" {
				fmt.Fprintln(os.Stderr, i18n.Tf("cli.cloud.unknown_kgd", kind))
				return 2
			}
		case "firmware":
			req, err = c.UpdateCheck()
		case "telemetry":
			req, err = c.Telemetry("SIM-CAM", "1.0.0")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(req.Quote())
		resp, err := c.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.Tf("cli.cloud.send_failed", err))
			if err == cloud.ErrDisabled {
				return 3
			}
			return 1
		}
		fmt.Printf("status=%d payload=%dB records=%d\n", resp.Status, len(resp.Payload), len(resp.Records))
		return 0
	}
	fmt.Fprintln(os.Stderr, i18n.T("cli.cloud.unknown_sub"))
	return 2
}

func openSession(a *app.App) (transport.Transport, transport.Session, error) {
	t, err := a.Transport()
	if err != nil {
		return nil, nil, err
	}
	sess, err := t.Open("")
	if err != nil {
		return nil, nil, fmt.Errorf(i18n.T("app.open_device_failed"), err)
	}
	return t, sess, nil
}

func dispatch(a *app.App, b *cmds.Builder, c cmds.Command, autoMaint bool) int {
	if why := c.Blocked(); why != "" {
		fmt.Println(i18n.Tf("app.blocked", why))
		return 1
	}
	if c.Danger && !a.ConfirmDangerous(c.Desc) {
		fmt.Println(i18n.T("app.cancelled"))
		return 1
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	res, err := transport.ExecCommand(sess, b, c, autoMaint)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.Tf("cli.exec_failed", err))
		return 1
	}
	fmt.Println("=>", res)
	if len(res.Data) > 0 {
		printHexDump64(res.Data, 0, 128)
	}
	if !res.OK {
		return 1
	}
	return 0
}

func loadWriteInput(dataHex, inFile string) ([]byte, error) {
	if inFile != "" {
		data, err := os.ReadFile(inFile)
		if err != nil {
			return nil, fmt.Errorf(i18n.T("cli.mem.input_read_failed"), err)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("%s", i18n.T("cli.mem.input_empty"))
		}
		return data, nil
	}
	if dataHex == "" {
		return nil, fmt.Errorf("%s", i18n.T("cli.mem.input_required"))
	}
	data, err := parseHex(dataHex)
	if err != nil {
		return nil, fmt.Errorf(i18n.T("cli.mem.data_hex_failed"), err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%s", i18n.T("cli.mem.write_empty"))
	}
	return data, nil
}

func parseUint64(s string) (uint64, error) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	return strconv.ParseUint(s, 0, 64)
}

func parseUint32(s string) (uint32, error) {
	v, err := parseUint64(s)
	if err != nil || v > uint64(^uint32(0)) {
		return 0, fmt.Errorf("invalid uint32 %q", s)
	}
	return uint32(v), nil
}

// parseUint32HexDefault parses hex tokens (with or without 0x) in --params lists.
func parseUint32HexDefault(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func parseHex(s string) ([]byte, error) {
	s = strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), " ", ""), "0x", "")
	if s == "" {
		return nil, fmt.Errorf("empty hex string")
	}
	if len(s)%2 == 1 {
		return nil, fmt.Errorf("odd-length hex string (%d chars)", len(s))
	}
	return hex.DecodeString(s)
}

func printHexDump64(b []byte, base uint64, maxBytes int) {
	limit := len(b)
	if maxBytes > 0 && limit > maxBytes {
		limit = maxBytes
	}
	for i := 0; i < limit; i += 16 {
		end := i + 16
		if end > limit {
			end = limit
		}
		fmt.Printf("  %010x  %s\n", base+uint64(i), hex.EncodeToString(b[i:end]))
	}
	if len(b) > limit {
		fmt.Printf("  ... (%dB total)\n", len(b))
	}
}
