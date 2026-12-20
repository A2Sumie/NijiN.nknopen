// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI for Nikon Z 8 (v3.12 / EXPEED 7 SC2007 + IMX609) live
// CMOS/MMIO probing (`A:\NKNPROBE.BIN`) and on-demand USB-ACM console
// (`A:\NKNACM.BIN`): `nknopen z8 cmos ...`.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func printZ8CMOSUsage() {
	fmt.Print(`nknopen z8 cmos -- Nikon Z 8 (v3.12) live IMX609 SPI8, fault-guarded MMIO & USB-ACM console

Subcommands:
  z8 cmos status [--json] [--out F]
      Read NKNMOD diag (0x0e_0fff_0000) & NKNPRB01 mailbox (0x0e_1012_0000): overlay state, ABI, SPI8/fault/VD stats
  z8 cmos load-probe [--json]
      Hands-free load A:\NKNPROBE.BIN via PTP 0xF033 mailbox write + ack_seq wait
  z8 cmos unload-probe [--json]
      Cleanly unload NKNPROBE.BIN and roll back all EL1 fault-guard & SPI8 hooks/overrides
  z8 cmos spi8-sniff [--duration 5s] [--interval 100ms] [--out sniff.jsonl] [--raw] [--no-reset]
      Start IMX609 SPI8 ring sniffer, stream live decoded register traffic over USB 3.2 PTP, stop on exit
  z8 cmos spi8-read --reg 0x0084 [--count 1] [--json]
      Direct IMX609 SPI8 register read(s) via NKNPROBE mailbox
  z8 cmos spi8-write --reg 0x0084 --val 0x02 [--mask 0xff] [--vd-sync] [--ttl-vds 0] [--json]
      Immediate or VD-synced IMX609 SPI8 register injection with optional TTL auto-restore [DANGEROUS]
  z8 cmos spi8-restore [--reg all|0x0084] [--json]
      Restore one or all active IMX609 SPI8 overrides to their captured original values
  z8 cmos spi8-sweep --reg 0x0084 --vals 0x00,0x01,0x02,0x03 [--mask 0xff] [--vd-sync] [--ttl-vds 0]
                     [--settle-ms 250] [--capture-mode sdram-nef|l1-bayer|none] [--slot 3]
                     [--skip-baseline] [--out-dir ./cmos_sweep] [--json]
      Automated IMX609 sweep + Bayer/SDRAM-NEF capture + stats + sweep_report.json (defer-restores even on Ctrl-C) [DANGEROUS]
  z8 cmos spi8-dump --start 0x0000 --len 0x200 [--out dump.json] [--diff baseline.json] [--json]
      Dump full IMX609 SPI8 register page(s) via CMD 14 with register decode and optional side-by-side diff
  z8 cmos otp-dump [--out body_otp_cal.json] [--json]
      Read live IMX609 0x14xx/0x16xx/0x96xx (768 B) Top/Bottom OTP ADC linearization table + CMOS temp -> decoded JSON sidecar
  z8 cmos diag [--json] [--calib-reg 0x05] [--post-adc-gain 0x00|0x01] [--ttl-vds 0] [--restore] [--i-understand]
      Read-only IMX609/CTX/TG-shadow/Thermal telemetry (expert 0x1300/0x1400 writes strictly require --i-understand; NEVER touches 0x0000 or 0x0014..0x0017)
  z8 cmos dgo-probe [--out dgo.json] [--json]
      Atomic Primary/Secondary DGO & Dual-Stream vs Single-Stream readout topology probe via CMD 16
  z8 cmos dgo-single-scan [--profile safe|broad|custom] [--regs "0x0084:0x04,0x08,..."] [--vd-sync]
                          [--ttl-vds 6] [--settle-ms 250] [--capture-mode l1-bayer|sdram-nef|none]
                          [--slot 3] [--out-dir ./dgo_single_scan] [--json]
      Automated Single-Stream DGO discovery engine with Base-LCG/HCG baselines & Bayer DGO classifier [DANGEROUS]
  z8 cmos timing-audit [--frames 12] [--timeout-ms 1500] [--out timing.json] [--json]
      Measure live VD/SOF/EOF readout timing & audit idle H/V ticks ("空 ticks") against IMX609 mode budgets
  z8 cmos timing-probe --target hmax|vmax|xhs|xvs --deltas "-2%,-5%,-8%,-12%,-15%" [--ttl-vds 8]
                       [--frames 6] [--capture-mode l1-bayer|none] [--abort-on-err] [--out-dir ./timing_probe] [--json]
      Live readout acceleration sweeper with hard firmware TTL auto-restore & SLVS-EC/frame integrity checks [DANGEROUS]
  z8 cmos mmio-read --addr 0x0e700800 [--count 1] [--step 4] [--json]
      EL1 fault-guarded 32-bit SC2007 MMIO read (reports FAULT ESR/FAR cleanly without crashing camera)
  z8 cmos mmio-write --addr 0x... --val 0x... [--mask 0] [--json]
      EL1 fault-guarded 32-bit SC2007 MMIO write [DANGEROUS]
  z8 cmos mmio-scan --start 0x15080000 --len 0x1000 [--step 4] [--out scan.json] [--json]
      EL1 fault-guarded SC2007 MMIO address range scan (maps valid words vs trapped Data Aborts)
  z8 cmos mem-read --va <hex> --len <n> [--mmio32] [--out <file>] [--json]
      Zero-0xF001 fault-guarded 64-bit VA memory read via 0x94F0(0x01) (returns partial bytes + ESR/FAR on fault)
  z8 cmos mem-write --va <hex> (--hex <hexbytes> | --in <file>) [--allow-dram] [--allow-code] [--allow-mmio] [--dcache] [--icache] [--json]
      Zero-0xF001 fault-guarded 64-bit VA memory write via 0x94F1(0x01) with explicit region/cache flags [DANGEROUS]
  z8 cmos audit [--json]
      Zero-0xF001 live runtime patch integrity audit ("AUDT" v1) & core hook status via 0x94F0(0x07)
  z8 cmos health [--json]
      Zero-0xF001 live system health snapshot ("HLTH" v1: ticks, patches, crashes, sensor/SLVS-EC, OSD, MF, module CRCs) via 0x94F0(0x08)
  z8 cmos crash-log [--file nkcr_raw.bin] [--raw-out nkcr_raw.bin] [--json]
      Zero-0xF001 EL1 crash ring ("NKCR" v1, 8x1024B with IEEE CRC-32 check) via 0x94F0(0x09)
  z8 cmos diag-bundle --out-dir <dir> [--include-spi8-p0] [--include-sz-timing] [--timing-frames 6] [--json]
      One-command 100% zero-0xF001 diagnostic bundle (health, audit, NKCR, NKDL, DGO, timing, SPI8 ring/page0, SZ timing rows)
  z8 cmos snapshot [--out snap.json] [--ring-tail 32] [--json]
      Atomic CMOS snapshot: IMX609 CTX/SH/Reg0084 + fault-guarded TG/MIPI/ISP/SPI8 regs + SPI8 ring tail
  z8 cmos dmesg [--file NKNDIAG.BIN] [--raw-out NKNDIAG.BIN] [--tail N] [--out dmesg.json] [--json]
      Read & decode the persistent 128 KiB compressed NKNMOD diagnostic ring ("NKDL" @ 0x0e_1018_0000)
  z8 cmos cfg [status|inspect|set] [--file NKNMOD.CFG] [--init] [--set key=val ...] [--out PATH] [--json]
      Inspect live NKNC config flags or inspect/create/edit A:\NKNMOD.CFG settings with IEEE CRC-32
  z8 cmos job-run [--spec job.json] [--preset page0-dgo-audit|timing-sweep|full-hw-probe|ro-highpage] [--card-file]
                  [--write-card-job NKNJOB.BIN] [--autorun] [--poll 200ms] [--out res.json] [--raw-out NKNRES.BIN] [--json]
      Upload & execute an autonomous on-camera "NKNJ" v1 batch packet on Core 1 with zero 0xF001 interference
  z8 cmos highpage-probe --preset ro-highpage|ob-pedestal|op09-iso6400|dram-drain|hroi-crop|mode-toggles
                         [--ttl-vds 8] [--dangerous] [--diff baseline.json] [--write-job NKNJOB.BIN]
                         [--file NKNRES.BIN] [--out report.json] [--json]
      Ranked IMX609 high-page (>0x3fff) & undocumented CMOS probe queue (ro-highpage is 100% RO; mutating presets require --dangerous)
  z8 cmos job-status [--json]
      Query live "NKNR" v1 autonomous batch job header/progress
  z8 cmos job-pull [--file NKNRES.BIN] [--out res.json] [--raw-out NKNRES.BIN] [--json]
      Pull and decode the completed "NKNR" v1 batch result packet (or decode offline A:\NKNRES.BIN)
  z8 cmos job-abort [--json]
      Abort a running autonomous batch job and immediately restore all SPI8/MMIO overrides
  z8 cmos acm-enter [--grace-ms 150]
      Load A:\NKNACM.BIN via mailbox and switch USB0 to on-demand CDC-ACM console (VID 0x1209 PID 0x4E4B) [DANGEROUS]
  z8 cmos acm-console [--port auto|/dev/cu.usbmodem*|unix://...] [--baud 115200] [--cmd "..."] [--exit-to-ptp]
      Connect to NKNACM.BIN USB CDC-ACM console (interactive REPL, one-shot --cmd, or --exit-to-ptp)
`)
}

func cmdZ8CMOS(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8CMOSUsage()
		return 0
	}
	switch args[0] {
	case "status":
		return cmdZ8CMOSStatus(a, args[1:], autoMaint)
	case "load-probe":
		return cmdZ8CMOSLoadUnload(a, args[1:], autoMaint, true)
	case "unload-probe":
		return cmdZ8CMOSLoadUnload(a, args[1:], autoMaint, false)
	case "spi8-sniff":
		return cmdZ8CMOSSpi8Sniff(a, args[1:], autoMaint)
	case "spi8-read":
		return cmdZ8CMOSSpi8Read(a, args[1:], autoMaint)
	case "spi8-write":
		return cmdZ8CMOSSpi8Write(a, args[1:], autoMaint)
	case "spi8-restore":
		return cmdZ8CMOSSpi8Restore(a, args[1:], autoMaint)
	case "spi8-sweep":
		return cmdZ8CMOSSpi8Sweep(a, args[1:], autoMaint)
	case "spi8-dump":
		return cmdZ8CMOSSpi8Dump(a, args[1:], autoMaint)
	case "otp-dump":
		return cmdZ8CMOSOTPDump(a, args[1:], autoMaint)
	case "diag":
		return cmdZ8CMOSDiag(a, args[1:], autoMaint)
	case "dgo-probe":
		return cmdZ8CMOSDGOProbe(a, args[1:], autoMaint)
	case "dgo-single-scan":
		return cmdZ8CMOSDGOSingleScan(a, args[1:], autoMaint)
	case "timing-audit":
		return cmdZ8CMOSTimingAudit(a, args[1:], autoMaint)
	case "timing-probe":
		return cmdZ8CMOSTimingProbe(a, args[1:], autoMaint)
	case "mmio-read":
		return cmdZ8CMOSMMIORead(a, args[1:], autoMaint)
	case "mmio-write":
		return cmdZ8CMOSMMIOWrite(a, args[1:], autoMaint)
	case "mmio-scan":
		return cmdZ8CMOSMMIOScan(a, args[1:], autoMaint)
	case "mem-read":
		return cmdZ8CMOSMemRead(a, args[1:], autoMaint)
	case "mem-write":
		return cmdZ8CMOSMemWrite(a, args[1:], autoMaint)
	case "audit":
		return cmdZ8CMOSAudit(a, args[1:], autoMaint)
	case "health":
		return cmdZ8CMOSHealth(a, args[1:], autoMaint)
	case "crash-log":
		return cmdZ8CMOSCrashLog(a, args[1:], autoMaint)
	case "diag-bundle":
		return cmdZ8CMOSDiagBundle(a, args[1:], autoMaint)
	case "snapshot":
		return cmdZ8CMOSSnapshot(a, args[1:], autoMaint)
	case "dmesg":
		return cmdZ8CMOSDmesg(a, args[1:], autoMaint)
	case "cfg":
		return cmdZ8CMOSCfg(a, args[1:], autoMaint)
	case "job-run":
		return cmdZ8CMOSJobRun(a, args[1:], autoMaint)
	case "highpage-probe":
		return cmdZ8CMOSHighPageProbe(a, args[1:], autoMaint)
	case "job-status":
		return cmdZ8CMOSJobStatus(a, args[1:], autoMaint)
	case "job-pull":
		return cmdZ8CMOSJobPull(a, args[1:], autoMaint)
	case "job-abort":
		return cmdZ8CMOSJobAbort(a, args[1:], autoMaint)
	case "acm-enter":
		return cmdZ8CMOSACMEnter(a, args[1:], autoMaint)
	case "acm-console":
		return cmdZ8CMOSACMConsole(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 cmos subcommand %q (run 'nknopen z8 cmos help')\n", args[0])
		return 2
	}
}

func parseUint16Strict(s string) (uint16, error) {
	v, err := parseUint64(s)
	if err != nil || v > 0xffff {
		return 0, fmt.Errorf("invalid 16-bit value %q (must be 0x0000..0xFFFF)", s)
	}
	return uint16(v), nil
}

func parseUint8Strict(s string) (uint8, error) {
	v, err := parseUint64(s)
	if err != nil || v > 0xff {
		return 0, fmt.Errorf("invalid 8-bit value %q (must be 0x00..0xFF)", s)
	}
	return uint8(v), nil
}

func parseByteListCSV(spec string) ([]uint8, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty value list")
	}
	parts := strings.Split(spec, ",")
	out := make([]uint8, 0, len(parts))
	for _, tok := range parts {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		v, err := parseUint8Strict(tok)
		if err != nil {
			return nil, fmt.Errorf("invalid byte %q in list: %w", tok, err)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty value list")
	}
	return out, nil
}

func cmdZ8CMOSStatus(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON status")
	outFile := fs.String("out", "", "optional JSON output file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	st, err := cli.ReadStatus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos status failed: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	if *outFile != "" {
		if err := writeFileMkdir(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
	}
	if *asJSON {
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("Nikon Z 8 CMOS/MMIO Probe Status (%s)\n", st.CapturedAt)
	fmt.Printf("  NKNMOD Diag (0x0e0fff0000) : valid=%v status=%d slot=%q mod_ready=%v ticks=%d exited=%v\n",
		st.Diag.Valid, st.Diag.Status, st.Diag.SlotChar, st.Diag.ModReady, st.Diag.LoopTicks, st.Diag.ModExited)
	fmt.Printf("  Mailbox (0x0e10120000)     : present=%v abi=v%d heartbeat=%d last_load_err=%d\n",
		st.MailboxPresent, st.ABIVersion, st.FWHeartbeat, st.LastLoadErr)
	fmt.Printf("  Overlay State              : active=%s probe_loaded=%v acm_loaded=%v ptp_ext=%v load_va=%s size=%dB crc32=%s\n",
		st.ActiveOverlay, st.ProbeLoaded, st.ACMLoaded, st.PTPExtActive, st.OvlLoadVAHex, st.OvlPayloadSize, st.OvlCRC32Hex)
	fmt.Printf("  EL1 Fault Guard            : active=%v faults_trapped=%d\n",
		st.FaultGuardActive, st.FaultCount)
	fmt.Printf("  IMX609 SPI8                : hook=%v sniff=%v vd_seq=%d overrides=%d sniff_total=%d inject=%d restore=%d\n",
		st.Spi8HookActive, st.Spi8SniffActive, st.VDSeq, st.ActiveOverrides,
		st.Spi8SniffTotal, st.Spi8InjectTotal, st.Spi8RestoreTotal)
	fmt.Printf("  SPI8 Ring (0x0e10130000)   : head=%d tail=%d cap=%d dropped=%d\n",
		st.RingHead, st.RingTail, st.RingCap, st.RingDropped)
	if st.DiagRingSize > 0 || st.NKDLBootGen > 0 || st.Mailbox.CfgFlags != 0 {
		fmt.Printf("  NKDL / Persistent Config   : ring=%s (%d B) boot_gen=%d cfg_loaded=%v auto_probe=%v warm_resumed=%v\n",
			st.DiagRingVAHex, st.DiagRingSize, st.NKDLBootGen, st.CfgLoaded, st.AutoLoadProbe, st.WarmResumed)
	}
	if st.ACMLoaded || st.ACMCmdCount > 0 {
		fmt.Printf("  USB-ACM Console            : usb_up=%v configured=%v rx=%dB tx=%dB cmds=%d\n",
			st.ACMUSBUp, st.ACMConfigured, st.ACMRXBytes, st.ACMTXBytes, st.ACMCmdCount)
	}
	if *outFile != "" {
		fmt.Printf("  Saved JSON                 : %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSLoadUnload(a *app.App, args []string, autoMaint bool, load bool) int {
	name := "z8-cmos-unload-probe"
	if load {
		name = "z8-cmos-load-probe"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON mailbox header")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	var hdr z8.ProbeMailboxHeader
	if load {
		hdr, err = cli.LoadProbe()
	} else {
		hdr, err = cli.UnloadProbe()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s failed: %v\n", name, err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(hdr, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	if load {
		fmt.Printf("=> OK loaded A:\\NKNPROBE.BIN (va=0x%08x size=%dB crc32=0x%08x fault_guard=%v spi8_hook=%v)\n",
			hdr.OvlLoadVA, hdr.OvlPayloadSize, hdr.OvlCRC32,
			hdr.OvlState&z8.NKNPrbStFaultGuardOn != 0, hdr.OvlState&z8.NKNPrbStSpi8HookOn != 0)
	} else {
		fmt.Printf("=> OK unloaded NKNPROBE.BIN (active=%s ovl_state=0x%08x overrides=%d)\n",
			z8.OverlayIDName(hdr.OvlActiveID), hdr.OvlState, hdr.ActiveOverrides)
	}
	return 0
}

func cmdZ8CMOSSpi8Sniff(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-spi8-sniff", flag.ContinueOnError)
	dur := fs.Duration("duration", 5*time.Second, "capture duration (e.g. 5s, 2000ms)")
	interval := fs.Duration("interval", 100*time.Millisecond, "USB ring drain poll interval (slept outside 0xF001)")
	outPath := fs.String("out", "", "optional JSONL output file path")
	rawMode := fs.Bool("raw", false, "print raw compact register lines instead of decoded names")
	noReset := fs.Bool("no-reset", false, "do not reset ring cursor before starting")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dur <= 0 || *interval <= 0 {
		fmt.Fprintln(os.Stderr, "--duration and --interval must be > 0")
		return 2
	}

	var jsonlFile *os.File
	var jsonlWriter *bufio.Writer
	if *outPath != "" {
		if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "mkdir %s failed: %v\n", dir, err)
				return 1
			}
		}
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create %s failed: %v\n", *outPath, err)
			return 1
		}
		jsonlFile = f
		jsonlWriter = bufio.NewWriter(f)
		defer func() {
			_ = jsonlWriter.Flush()
			_ = jsonlFile.Close()
		}()
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	sum, err := cli.Spi8SniffStream(ctx, z8.Spi8SniffOptions{
		Duration: *dur,
		Interval: *interval,
		NoReset:  *noReset,
	}, func(r z8.Spi8RingRecord) {
		if *rawMode {
			fmt.Printf("seq=%06d vd=%05d ts=%10d %s reg=0x%04x val=0x%02x extra=0x%08x\n",
				r.Seq, r.VDSeq, r.TSUs, r.FlagStr, r.RegAddr, r.Val, r.Extra)
		} else {
			extra := ""
			if r.Flags&z8.NKNPrbSpi8RecInjected != 0 {
				extra = fmt.Sprintf(" (orig=0x%02x)", r.OrigVal)
			}
			if r.RegDetail != "" {
				fmt.Printf("[vd=%05d %10dus] %-10s 0x%04x %-14s = 0x%02x%s  # %s\n",
					r.VDSeq, r.TSUs, r.FlagStr, r.RegAddr, r.RegName, r.Val, extra, r.RegDetail)
			} else {
				fmt.Printf("[vd=%05d %10dus] %-10s 0x%04x %-14s = 0x%02x%s\n",
					r.VDSeq, r.TSUs, r.FlagStr, r.RegAddr, r.RegName, r.Val, extra)
			}
		}
		if jsonlWriter != nil {
			if line, merr := json.Marshal(r); merr == nil {
				_, _ = jsonlWriter.Write(line)
				_ = jsonlWriter.WriteByte('\n')
			}
		}
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos spi8-sniff failed: %v\n", err)
		return 1
	}
	fmt.Printf("=> SPI8 Sniff complete: drained=%d host_overruns=%d fw_dropped=%d cursor=%d..%d elapsed=%dms\n",
		sum.RecordsDrained, sum.HostOverruns, sum.FWDropped, sum.StartCursor, sum.EndCursor, sum.ElapsedMs)
	if *outPath != "" {
		fmt.Printf("   JSONL saved: %s\n", *outPath)
	}
	return 0
}

func cmdZ8CMOSSpi8Read(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-spi8-read", flag.ContinueOnError)
	regStr := fs.String("reg", "", "IMX609 16-bit register address (e.g. 0x0084)")
	count := fs.Uint("count", 1, "number of consecutive bytes to read (1..256+)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*regStr) == "" || *count == 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos spi8-read --reg 0x0084 [--count 1] [--json]")
		return 2
	}
	reg, err := parseUint16Strict(*regStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --reg: %v\n", err)
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	data, err := cli.Spi8Read(reg, uint32(*count))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos spi8-read failed: %v\n", err)
		return 1
	}

	type regReadJSON struct {
		Reg    string `json:"reg_hex"`
		Name   string `json:"name"`
		Val    uint8  `json:"val"`
		ValHex string `json:"val_hex"`
		Detail string `json:"detail,omitempty"`
	}
	items := make([]regReadJSON, len(data))
	for i, v := range data {
		rAddr := uint16(uint32(reg) + uint32(i))
		name, detail := z8.DescribeIMX609Reg(rAddr, v)
		items[i] = regReadJSON{
			Reg:    fmt.Sprintf("0x%04x", rAddr),
			Name:   name,
			Val:    v,
			ValHex: fmt.Sprintf("0x%02x", v),
			Detail: detail,
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(items, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	for _, it := range items {
		if it.Detail != "" {
			fmt.Printf("  IMX609 %s %-14s = %s (%3d)  # %s\n", it.Reg, it.Name, it.ValHex, it.Val, it.Detail)
		} else {
			fmt.Printf("  IMX609 %s %-14s = %s (%3d)\n", it.Reg, it.Name, it.ValHex, it.Val)
		}
	}
	return 0
}

func cmdZ8CMOSSpi8Write(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-spi8-write", flag.ContinueOnError)
	regStr := fs.String("reg", "", "IMX609 16-bit register address (e.g. 0x0084)")
	valStr := fs.String("val", "", "byte value to write (e.g. 0x02)")
	maskStr := fs.String("mask", "0xff", "bitmask of bits to modify (0x00..0xff; 0x00 -> 0xff)")
	vdSync := fs.Bool("vd-sync", false, "synchronize injection into Nikon's VD SPI8 batch")
	ttlVDs := fs.Uint("ttl-vds", 0, "auto-restore after N VDs (0 = persist until spi8-restore/unload)")
	noReadOrig := fs.Bool("no-read-orig", false, "skip pre-read of original register value")
	asJSON := fs.Bool("json", false, "output JSON result")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*regStr) == "" || strings.TrimSpace(*valStr) == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos spi8-write --reg 0x0084 --val 0x02 [--mask 0xff] [--vd-sync] [--ttl-vds 0]")
		return 2
	}
	reg, err := parseUint16Strict(*regStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --reg: %v\n", err)
		return 2
	}
	val, err := parseUint8Strict(*valStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --val: %v\n", err)
		return 2
	}
	mask, err := parseUint8Strict(*maskStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --mask: %v\n", err)
		return 2
	}

	regName, _ := z8.DescribeIMX609Reg(reg, val)
	prompt := fmt.Sprintf("Live IMX609 SPI8 write: reg 0x%04x (%s) <= 0x%02x (mask=0x%02x vd_sync=%v ttl_vds=%d)",
		reg, regName, val, mask, *vdSync, *ttlVDs)
	if !a.ConfirmDangerous(prompt) {
		fmt.Println("Cancelled.")
		return 1
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	res, err := cli.Spi8Write(z8.Spi8WriteOptions{
		Reg:        reg,
		Val:        val,
		Mask:       mask,
		VDSync:     *vdSync,
		NoReadOrig: *noReadOrig,
		TTLVDs:     uint32(*ttlVDs),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos spi8-write failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("=> OK SPI8 write %s (%s): prev=%s -> applied=%s slot=%d vd_sync=%v ttl=%d vd_seq=%d\n",
		res.RegHex, res.RegName, res.PrevValHex, res.AppliedHex, res.SlotIdx, res.VDSync, res.TTLVDs, res.VDSeq)
	return 0
}

func cmdZ8CMOSSpi8Restore(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-spi8-restore", flag.ContinueOnError)
	regStr := fs.String("reg", "all", "register address to restore (e.g. 0x0084) or 'all'")
	asJSON := fs.Bool("json", false, "output JSON result")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := uint32(0xffffffff)
	if !strings.EqualFold(strings.TrimSpace(*regStr), "all") && strings.TrimSpace(*regStr) != "" {
		r, err := parseUint16Strict(*regStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --reg: %v\n", err)
			return 2
		}
		target = uint32(r)
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	restored, err := cli.Spi8Restore(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos spi8-restore failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(map[string]any{
			"target":         *regStr,
			"restored_count": restored,
		}, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("=> OK restored %d IMX609 SPI8 override(s) (target=%s)\n", restored, *regStr)
	return 0
}

func cmdZ8CMOSSpi8Sweep(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-spi8-sweep", flag.ContinueOnError)
	regStr := fs.String("reg", "", "IMX609 16-bit register to sweep (e.g. 0x0084)")
	valsStr := fs.String("vals", "", "comma-separated byte values (e.g. 0x00,0x01,0x02,0x03)")
	maskStr := fs.String("mask", "0xff", "bitmask of bits to modify")
	vdSync := fs.Bool("vd-sync", false, "synchronize each injection to VD batch")
	ttlVDs := fs.Uint("ttl-vds", 0, "optional per-step TTL VDs (0 = persist until step overwrite / defer restore)")
	settleMs := fs.Int("settle-ms", 250, "settle wait in ms after each SPI8 write")
	captureMode := fs.String("capture-mode", "sdram-nef", "capture mode: sdram-nef|l1-bayer|none")
	slot := fs.Uint("slot", uint(z8.DefaultRawPullSlot), "for l1-bayer: 0xF068 slot (2|3|7|13|14|15)")
	rawMode := fs.Uint("mode", 0, "for l1-bayer: 0xF068 mode (0 or 1)")
	chunk := fs.Uint("chunk", uint(z8.DefaultRawPullChunk), "for l1-bayer: 0xF069 chunk size")
	partial64 := fs.Bool("partial64", false, "for sdram-nef: pull via chunked 0x9431 + 0x90C3")
	skipBaseline := fs.Bool("skip-baseline", false, "skip unpatched baseline capture step")
	outDir := fs.String("out-dir", "./cmos_sweep", "output directory for captured frames and sweep_report.json")
	asJSON := fs.Bool("json", false, "print sweep_report.json to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if strings.TrimSpace(*regStr) == "" || strings.TrimSpace(*valsStr) == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos spi8-sweep --reg 0x0084 --vals 0x00,0x01,0x02,0x03 [--capture-mode sdram-nef|l1-bayer|none] [--out-dir ./cmos_sweep]")
		return 2
	}
	reg, err := parseUint16Strict(*regStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --reg: %v\n", err)
		return 2
	}
	vals, err := parseByteListCSV(*valsStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --vals: %v\n", err)
		return 2
	}
	mask, err := parseUint8Strict(*maskStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --mask: %v\n", err)
		return 2
	}
	cmode := strings.ToLower(strings.TrimSpace(*captureMode))
	switch cmode {
	case "sdram-nef", "l1-bayer", "none":
	default:
		fmt.Fprintf(os.Stderr, "invalid --capture-mode %q (want sdram-nef|l1-bayer|none)\n", *captureMode)
		return 2
	}
	if cmode == "l1-bayer" {
		if err := z8.ValidateRawBufSlot(uint32(*slot)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if *rawMode >= 2 || *chunk == 0 {
			fmt.Fprintln(os.Stderr, "invalid --mode (0|1) or --chunk (>0)")
			return 2
		}
	}

	regName, _ := z8.DescribeIMX609Reg(reg, 0)
	prompt := fmt.Sprintf("Run live IMX609 SPI8 sweep: reg 0x%04x (%s) across %d value(s) [%s], capture=%s (guaranteed defer spi8-restore)",
		reg, regName, len(vals), *valsStr, cmode)
	if !a.ConfirmDangerous(prompt) {
		fmt.Println("Cancelled.")
		return 1
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	rep, err := cli.RunSpi8Sweep(ctx, z8.Spi8SweepOptions{
		Reg:          reg,
		Vals:         vals,
		Mask:         mask,
		VDSync:       *vdSync,
		TTLVDs:       uint32(*ttlVDs),
		SettleDelay:  time.Duration(*settleMs) * time.Millisecond,
		CaptureMode:  cmode,
		RawSlot:      uint32(*slot),
		RawMode:      uint32(*rawMode),
		ChunkSize:    uint32(*chunk),
		Partial64:    *partial64,
		SkipBaseline: *skipBaseline,
		OutDir:       *outDir,
		Progress:     os.Stdout,
	})
	if *asJSON && rep != nil {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
	} else if rep != nil {
		fmt.Printf("\n=== IMX609 SPI8 Sweep Summary: reg=%s (%s) mode=%s ===\n", rep.RegHex, rep.RegName, rep.CaptureMode)
		for _, s := range rep.Steps {
			detail := "no-capture"
			if s.RawStats != nil {
				detail = fmt.Sprintf("bayer mean=%.2f std=%.2f min=%d max=%d p99=%d clip=%.3f%%",
					s.RawStats.Mean, s.RawStats.StdDev, s.RawStats.Min, s.RawStats.Max, s.RawStats.P99, s.RawStats.ClipPct)
			} else if s.NEF != nil {
				detail = fmt.Sprintf("nef %dB (%s tiff=%v handle=%s)",
					s.NEF.ByteLen, s.NEF.FormatHint, s.NEF.ValidTIFFHeader, s.NEF.ObjectHandleHex)
			} else if s.RawHeader != nil {
				detail = fmt.Sprintf("raw %dx%d fmt=%d (%dB)", s.RawHeader.Width, s.RawHeader.Height, s.RawHeader.Format, s.RawHeader.PayloadLen)
			}
			fmt.Printf("  [%2d] %-10s target=%-4s rb=%-4s | %s (%dms)\n",
				s.Index, s.Label, s.TargetHex, s.ReadbackHx, detail, s.ElapsedMs)
		}
		fmt.Printf("  Restored OK : %v (count=%d)\n", rep.RestoredOK, rep.RestoredCount)
		if rep.ReportFile != "" {
			fmt.Printf("  Report JSON : %s\n", rep.ReportFile)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos spi8-sweep failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8CMOSMMIORead(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-mmio-read", flag.ContinueOnError)
	addrStr := fs.String("addr", "", "SC2007 MMIO address (4B-aligned, e.g. 0x0e700800)")
	count := fs.Uint("count", 1, "number of 32-bit words to read")
	step := fs.Uint("step", 4, "address stride in bytes (default 4)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*addrStr) == "" || *count == 0 || *step == 0 || *step%4 != 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos mmio-read --addr 0x0e700800 [--count 1] [--step 4] [--json]")
		return 2
	}
	addr, err := parseUint64(*addrStr)
	if err != nil || addr%4 != 0 {
		fmt.Fprintf(os.Stderr, "invalid 4B-aligned --addr %q: %v\n", *addrStr, err)
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	res, err := cli.MmioRead32(addr, uint32(*count), uint32(*step))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos mmio-read failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	if res.Faulted && res.Fault != nil {
		fmt.Printf("MMIO 0x%08x: FAULT (ESR=%s, FAR=%s, ELR=%s) [%s]\n",
			addr, res.Fault.ESRHx, res.Fault.FARHex, res.Fault.ELRHex, res.Fault.Summary)
		return 0
	}
	for i, v := range res.Values {
		fmt.Printf("  0x%08x : 0x%08x (%d)\n", addr+uint64(i)*uint64(*step), v, v)
	}
	return 0
}

func cmdZ8CMOSMMIOWrite(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-mmio-write", flag.ContinueOnError)
	addrStr := fs.String("addr", "", "SC2007 MMIO address (4B-aligned)")
	valStr := fs.String("val", "", "32-bit value to write")
	maskStr := fs.String("mask", "0", "optional 32-bit RMW mask (0 = full 32-bit write)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*addrStr) == "" || strings.TrimSpace(*valStr) == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos mmio-write --addr 0x... --val 0x... [--mask 0]")
		return 2
	}
	addr, err := parseUint64(*addrStr)
	if err != nil || addr%4 != 0 {
		fmt.Fprintf(os.Stderr, "invalid 4B-aligned --addr %q: %v\n", *addrStr, err)
		return 2
	}
	val, err := parseUint32(*valStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --val: %v\n", err)
		return 2
	}
	mask, err := parseUint32(*maskStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --mask: %v\n", err)
		return 2
	}

	prompt := fmt.Sprintf("Fault-guarded SC2007 MMIO 32-bit write: [0x%08x] <= 0x%08x (mask=0x%08x)", addr, val, mask)
	if !a.ConfirmDangerous(prompt) {
		fmt.Println("Cancelled.")
		return 1
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	oldVal, fault, err := cli.MmioWrite32(addr, val, mask)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos mmio-write failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(map[string]any{
			"addr_hex":    fmt.Sprintf("0x%08x", addr),
			"val_hex":     fmt.Sprintf("0x%08x", val),
			"mask_hex":    fmt.Sprintf("0x%08x", mask),
			"old_val_hex": fmt.Sprintf("0x%08x", oldVal),
			"faulted":     fault != nil,
			"fault":       fault,
		}, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	if fault != nil {
		fmt.Printf("MMIO write 0x%08x: FAULT (ESR=%s, FAR=%s, ELR=%s) [%s]\n",
			addr, fault.ESRHx, fault.FARHex, fault.ELRHex, fault.Summary)
		return 0
	}
	fmt.Printf("=> OK MMIO write [0x%08x]: old=0x%08x -> new=0x%08x (mask=0x%08x)\n", addr, oldVal, val, mask)
	return 0
}

func cmdZ8CMOSMMIOScan(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-mmio-scan", flag.ContinueOnError)
	startStr := fs.String("start", "", "start MMIO address (4B-aligned, e.g. 0x15080000)")
	lenStr := fs.String("len", "0x1000", "byte length to scan")
	step := fs.Uint("step", 4, "address step in bytes (multiple of 4)")
	outFile := fs.String("out", "", "optional JSON file output")
	asJSON := fs.Bool("json", false, "output full JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*startStr) == "" || *step == 0 || *step%4 != 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos mmio-scan --start 0x15080000 --len 0x1000 [--step 4] [--out scan.json]")
		return 2
	}
	start, err := parseUint64(*startStr)
	if err != nil || start%4 != 0 {
		fmt.Fprintf(os.Stderr, "invalid 4B-aligned --start %q: %v\n", *startStr, err)
		return 2
	}
	byteLen, err := parseUint64(*lenStr)
	if err != nil || byteLen == 0 {
		fmt.Fprintf(os.Stderr, "invalid --len %q: %v\n", *lenStr, err)
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	res, err := cli.MmioScan(start, byteLen, uint32(*step), os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos mmio-scan failed: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	if *outFile != "" {
		if err := writeFileMkdir(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
	}
	if *asJSON {
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("MMIO Scan [0x%08x, +0x%x) step=%d: total=%d valid=%d nonzero=%d faulted=%d\n",
		res.Start, res.ByteLen, res.Step, res.TotalWords, res.ValidWords, res.NonZero, res.FaultWords)
	shown := 0
	for _, e := range res.Entries {
		if e.Faulted {
			if shown < 64 {
				fmt.Printf("  %s : FAULT (ESR=0x%08x %s)\n", e.AddrHex, e.ESR, e.ESRDesc)
				shown++
			}
		} else if e.Val != 0 {
			if shown < 64 {
				fmt.Printf("  %s : %s\n", e.AddrHex, e.ValHex)
				shown++
			}
		}
	}
	if shown >= 64 {
		fmt.Printf("  ... (truncated stdout; use --out scan.json or --json for all %d entries)\n", res.TotalWords)
	}
	if *outFile != "" {
		fmt.Printf("  Saved JSON: %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSSnapshot(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-snapshot", flag.ContinueOnError)
	outFile := fs.String("out", "", "optional JSON output file")
	ringTail := fs.Int("ring-tail", 32, "number of trailing SPI8 ring entries to include (0 to skip)")
	asJSON := fs.Bool("json", false, "output full JSON snapshot to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	snap, err := cli.SnapshotCMOS(*ringTail)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos snapshot failed: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(snap, "", "  ")
	if *outFile != "" {
		if err := writeFileMkdir(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
	}
	if *asJSON {
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("Nikon Z 8 CMOS Snapshot (v%d, vd_seq=%d, ts=%dus)\n", snap.Version, snap.VDSeq, snap.TSUs)
	fmt.Printf("  Reg 0x0084 staging : %s  |  SPI8 Hz=%d  |  SZ_Info=%s\n",
		snap.Reg0084Desc, snap.Spi8Hz, snap.SZInfoPtrHex)
	fmt.Printf("  SPI8 Ring/Ovr      : head=%d dropped=%d sniff_total=%d active_overrides=%d\n",
		snap.RingHead, snap.RingDropped, snap.Spi8SniffTotal, snap.ActiveOverrides)
	fmt.Printf("  CTX (mode=%d)       : PriSv=(%d,%d) PriTv=(%d,%d) SecSv=(%d,%d) SHR=%d/%d SVR=%d/%d\n",
		snap.CTX.ModeID, snap.CTX.PriSv.Scale, snap.CTX.PriSv.Val, snap.CTX.PriTv.Scale, snap.CTX.PriTv.Val,
		snap.CTX.SecSv.Scale, snap.CTX.SecSv.Val, snap.CTX.PriSHR, snap.CTX.SecSHR, snap.CTX.PriSVR, snap.CTX.SecSVR)
	fmt.Printf("  SH  (mode=%d)       : PriSv=(%d,%d) PriTv=(%d,%d) SecSv=(%d,%d) SHR=%d/%d SVR=%d/%d\n",
		snap.SH.ModeID, snap.SH.PriSv.Scale, snap.SH.PriSv.Val, snap.SH.PriTv.Scale, snap.SH.PriTv.Val,
		snap.SH.SecSv.Scale, snap.SH.SecSv.Val, snap.SH.PriSHR, snap.SH.SecSHR, snap.SH.PriSVR, snap.SH.SecSVR)
	fmt.Printf("  SC2007 MMIO Regs (%d):\n", len(snap.Regs))
	for _, r := range snap.Regs {
		if r.Faulted {
			fmt.Printf("    %s : FAULT (ESR=0x%08x %s)\n", r.AddrHex, r.ESR, r.ESRDesc)
		} else {
			fmt.Printf("    %s : %s\n", r.AddrHex, r.ValHex)
		}
	}
	if len(snap.RingTail) > 0 {
		fmt.Printf("  SPI8 Ring Tail (%d):\n", len(snap.RingTail))
		for _, rec := range snap.RingTail {
			fmt.Printf("    [vd=%05d] %-8s %s %-14s = %s\n",
				rec.VDSeq, rec.FlagStr, rec.RegHex, rec.RegName, rec.ValHex)
		}
	}
	if *outFile != "" {
		fmt.Printf("  Saved JSON: %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSACMEnter(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-acm-enter", flag.ContinueOnError)
	graceMs := fs.Uint("grace-ms", 150, "grace delay (ms, 0..2000) before camera disconnects USB0 MTP/PTP to start CDC-ACM")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *graceMs > 2000 {
		fmt.Fprintln(os.Stderr, "--grace-ms must be <= 2000")
		return 2
	}
	prompt := fmt.Sprintf("Load A:\\NKNACM.BIN and temporarily take over Z 8 USB0 as CDC-ACM console (VID 0x1209 PID 0x4E4B; grace=%dms; run 'exit' to return to MTP/PTP)", *graceMs)
	if !a.ConfirmDangerous(prompt) {
		fmt.Println("Cancelled.")
		return 1
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	hdr, err := cli.EnterACM(uint32(*graceMs))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos acm-enter failed: %v\n", err)
		return 1
	}
	fmt.Printf("=> OK A:\\NKNACM.BIN loaded (va=0x%08x size=%dB crc32=0x%08x); USB0 switching to CDC-ACM in %dms.\n",
		hdr.OvlLoadVA, hdr.OvlPayloadSize, hdr.OvlCRC32, *graceMs)
	fmt.Println("   Next: run 'nknopen z8 cmos acm-console' (or 'nknopen z8 cmos acm-console --cmd status').")
	return 0
}

func cmdZ8CMOSACMConsole(args []string) int {
	fs := flag.NewFlagSet("z8-cmos-acm-console", flag.ContinueOnError)
	port := fs.String("port", "auto", "serial port: auto | /dev/cu.usbmodem* | /dev/ttyACM* | COM* | unix://<path> | tcp://<h:p>")
	baud := fs.Uint("baud", uint(z8.DefaultACMBaudRate), "serial baud rate (default 115200)")
	cmdStr := fs.String("cmd", "", "optional non-interactive one-shot command to execute")
	exitToPTP := fs.Bool("exit-to-ptp", false, "send 'exit' to return camera USB0 back to Nikon MTP/PTP")
	timeout := fs.Duration("timeout", z8.DefaultACMReadTimeout, "command read timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baud == 0 || *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "--baud and --timeout must be > 0")
		return 2
	}
	// Allow trailing positional port argument if --port wasn't explicitly set.
	if fs.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos acm-console [--port auto|/dev/cu.usbmodem*] [--baud 115200] [--cmd \"...\"] [--exit-to-ptp]")
		return 2
	}
	if fs.NArg() == 1 && *port == "auto" {
		*port = fs.Arg(0)
	}

	cli, err := z8.OpenACM(*port, uint32(*baud))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos acm-console open failed: %v\n", err)
		return 1
	}
	defer cli.Close()
	cli.ReadTimeout = *timeout

	if strings.TrimSpace(*cmdStr) != "" {
		resp, err := cli.ExecCommand(*cmdStr, *timeout)
		if resp != "" {
			fmt.Println(resp)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "acm command %q failed: %v\n", *cmdStr, err)
			return 1
		}
		if *exitToPTP {
			exitResp, eerr := cli.ExitToPTP()
			if exitResp != "" {
				fmt.Println(exitResp)
			}
			if eerr != nil {
				fmt.Fprintf(os.Stderr, "acm exit failed: %v\n", eerr)
				return 1
			}
			fmt.Println("=> Sent exit to NKNACM; USB0 returning to Nikon MTP/PTP.")
		}
		return 0
	}

	if *exitToPTP {
		exitResp, err := cli.ExitToPTP()
		if exitResp != "" {
			fmt.Println(exitResp)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "acm exit failed: %v\n", err)
			return 1
		}
		fmt.Println("=> Sent exit to NKNACM; USB0 returning to Nikon MTP/PTP.")
		return 0
	}

	if err := cli.RunInteractive(os.Stdin, os.Stdout, false); err != nil {
		fmt.Fprintf(os.Stderr, "acm console error: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8CMOSOTPDump(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-otp-dump", flag.ContinueOnError)
	outFile := fs.String("out", "", "optional JSON calibration sidecar output path")
	asJSON := fs.Bool("json", false, "output decoded OTP calibration JSON to stdout")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"out": true})); err != nil {
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	cal, err := cli.DumpCMOSOTP()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos otp-dump failed: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(cal, "", "  ")
	if strings.TrimSpace(*outFile) != "" {
		if err := writeFileMkdir(*outFile, append(raw, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
	}
	if *asJSON {
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintCMOSOTPCalibration(os.Stdout, cal)
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved JSON sidecar: %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSDiag(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-diag", flag.ContinueOnError)
	calibStr := fs.String("calib-reg", "", "expert: write IMX609 0x1300[2:0] (0x00..0x07, stock 0x05; requires --i-understand)")
	postGainStr := fs.String("post-adc-gain", "", "expert: write IMX609 0x1400[0] (0x00=1.0x stock, 0x01=6.52x; requires --i-understand)")
	ttlVDs := fs.Uint("ttl-vds", 0, "optional VD TTL auto-restore for expert writes (0 = persistent until --restore)")
	doRestore := fs.Bool("restore", false, "restore 0x1300 and 0x1400 SPI8 overrides back to captured stock values")
	iUnderstand := fs.Bool("i-understand", false, "explicit acknowledgement required for expert register writes")
	asJSON := fs.Bool("json", false, "output live CMOS diagnostics as JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"calib-reg": true, "post-adc-gain": true, "ttl-vds": true})); err != nil {
		return 2
	}

	opts := z8.CMOSDiagExpertOptions{
		Restore:     *doRestore,
		IUnderstand: *iUnderstand,
		TTLVDs:      uint32(*ttlVDs),
	}
	if strings.TrimSpace(*calibStr) != "" {
		v, err := parseUint8Strict(*calibStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --calib-reg %q: %v\n", *calibStr, err)
			return 2
		}
		opts.CalibReg = &v
	}
	if strings.TrimSpace(*postGainStr) != "" {
		v, err := parseUint8Strict(*postGainStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --post-adc-gain %q: %v\n", *postGainStr, err)
			return 2
		}
		opts.PostADCGain = &v
	}
	if err := z8.ValidateCMOSDiagExpertOptions(opts); err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos diag refused: %v\n", err)
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	var actions []string
	if opts.Restore || opts.CalibReg != nil || opts.PostADCGain != nil {
		actions, err = cli.ApplyCMOSDiagExpert(opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cmos diag expert op failed: %v\n", err)
			return 1
		}
	}
	rep, err := cli.ReadCMOSDiag()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos diag read failed: %v\n", err)
		return 1
	}
	rep.ExpertActions = actions
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintCMOSDiagReport(os.Stdout, rep)
	return 0
}
