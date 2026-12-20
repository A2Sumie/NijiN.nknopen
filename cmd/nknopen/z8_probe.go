// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommands for Nikon Z 8 (v3.12) EL1 Debug & Forensics
// probe operations via NKNPROBE.BIN native PTP (0x94F0/0x94F1) and mailbox
// commands 25..28 fallback:
//   - nknopen z8 probe ptwalk
//   - nknopen z8 probe vaprobe
//   - nknopen z8 probe read64
//   - nknopen z8 probe dump64
//   - nknopen z8 probe livesnap
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func printZ8ProbeUsage() {
	fmt.Print(`nknopen z8 probe -- Nikon Z 8 (v3.12) EL1 page-table, VA probe, 64-bit read/dump & live context tools

Subcommands:
  z8 probe ptwalk [--json] [--out FILE] [--show-stacks] [--ptp-blocked-only]
      Walk live EL1 TTBR0_EL1 page tables ("NPTW" v1 via 0x94F0 0x0A / CMD 25) and print mapped regions
  z8 probe vaprobe <va> [--len 4096] [--json]
      Translate [va, va+len) via EL1 AT S1E1R (0x94F0 0x0C / CMD 26 fallback): PA, MAIR attr, perms, holes
  z8 probe read64 <va> <len> [--out FILE] [--mmio32] [--dcache] [--skip-unmapped] [--hex]
      Fault-guarded 64-bit VA memory read (0x94F0 0x01 / CMD 26) with optional MMIO32, D-cache clean+inv, and hole-skip
  z8 probe dump64 <va> <len> --fname NAME.BIN [--slot A|B] [--mmio32] [--skip-unmapped] [--wait] [--json]
      Dump arbitrary 64-bit VA range directly to camera card file via 0x94F1 0x09 / CMD 27
  z8 probe livesnap [--out LIVE_CTX.BIN] [--decode] [--json]
      Capture live "NKLC" v1 multi-TLV forensic context snapshot (0x94F0 0x0B / CMD 28)
  z8 probe fulldump [--profile core|bank-a|full] [--dest card|usb|both] [--dir F261214] [--slot A|B] [--out-dir DIR] [--pull-core] [--json]
      Complete non-aliased Z 8 physical RAM+ROM dump (core ~398 MiB, bank-a ~1.12 GiB, full ~4.21 GiB) to \NKNMOD\DUMP\
  z8 probe push [--slot A|B] [--reload] [--json] <NKNPROBE.BIN>
      Validate NKNPROBE.BIN locally and stream over USB PTP OTA into <slot>:\NKNMOD\NKNPROBE.BIN
`)
}

func cmdZ8Probe(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8ProbeUsage()
		return 0
	}
	switch args[0] {
	case "ptwalk":
		return cmdZ8ProbePTWalk(a, args[1:], autoMaint)
	case "vaprobe":
		return cmdZ8ProbeVAProbe(a, args[1:], autoMaint)
	case "read64":
		return cmdZ8ProbeRead64(a, args[1:], autoMaint)
	case "dump64":
		return cmdZ8ProbeDump64(a, args[1:], autoMaint)
	case "livesnap":
		return cmdZ8ProbeLiveSnap(a, args[1:], autoMaint)
	case "fulldump":
		return cmdZ8ProbeFullDump(a, args[1:], autoMaint)
	case "push":
		return cmdZ8ProbePush(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 probe subcommand %q (run 'nknopen z8 probe help')\n", args[0])
		return 2
	}
}

func cmdZ8ProbePTWalk(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-probe-ptwalk", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output structured JSON to stdout")
	outFile := fs.String("out", "", "optional output file (.json -> JSON, .txt -> table, otherwise raw NPTW binary)")
	showStacks := fs.Bool("show-stacks", false, "expand RTOS thread stacks inside 0x0A06C00000..0x0A07000000")
	ptpBlockedOnly := fs.Bool("ptp-blocked-only", false, "show only regions blocked by PTP 0xF032 denylist")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"out": true})); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 probe ptwalk [--json] [--out FILE] [--show-stacks] [--ptp-blocked-only]")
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
	rep, err := cli.PTWalk()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe ptwalk failed: %v\n", err)
		return 1
	}

	opts := z8.PTWalkPrintOpts{
		ShowStacks:     *showStacks,
		PTPBlockedOnly: *ptpBlockedOnly,
	}

	if dst := strings.TrimSpace(*outFile); dst != "" {
		ext := strings.ToLower(filepath.Ext(dst))
		var outBytes []byte
		switch ext {
		case ".json":
			raw, _ := json.MarshalIndent(rep, "", "  ")
			outBytes = append(raw, '\n')
		case ".txt":
			var buf bytes.Buffer
			z8.PrintPTWalk(&buf, rep, opts)
			outBytes = buf.Bytes()
		default:
			outBytes = rep.RawBytes
			if len(outBytes) == 0 {
				outBytes = z8.EncodePTWalk(rep)
			}
		}
		if werr := writeFileMkdir(dst, outBytes); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", dst, werr)
			return 1
		}
	}

	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintPTWalk(os.Stdout, rep, opts)
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved     : %s\n", *outFile)
	}
	return 0
}

func cmdZ8ProbeVAProbe(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-probe-vaprobe", flag.ContinueOnError)
	lenStr := fs.String("len", "4096", "byte length to probe (default 4096)")
	asJSON := fs.Bool("json", false, "output JSON result to stdout")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"len": true})); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 probe vaprobe <va> [--len 4096] [--json]")
		return 2
	}
	va, err := parseUint64(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid <va> %q: %v\n", fs.Arg(0), err)
		return 2
	}
	n64, err := parseUint64(*lenStr)
	if err != nil || n64 == 0 || n64 > 0xFFFFFFFF {
		fmt.Fprintf(os.Stderr, "invalid --len %q (must be 1..0xFFFFFFFF)\n", *lenStr)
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
	rep, err := cli.VAProbe(va, uint32(n64))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe vaprobe failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintVAProbe(os.Stdout, rep)
	return 0
}

func cmdZ8ProbeRead64(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-probe-read64", flag.ContinueOnError)
	outFile := fs.String("out", "", "optional output file path for raw bytes")
	mmio32 := fs.Bool("mmio32", false, "use 32-bit aligned MMIO loads (NKNMEM_F_MMIO32)")
	dcache := fs.Bool("dcache", false, "clean+invalidate D-cache before read (NKNMEM_F_DCACHE_CLNINV)")
	skipUnmapped := fs.Bool("skip-unmapped", false, "skip unmapped pages without aborting (NKNMEM_F_SKIP_UNMAPPED)")
	showHex := fs.Bool("hex", false, "print hex dump to stdout")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"out": true})); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 probe read64 <va> <len> [--out FILE] [--mmio32] [--dcache] [--skip-unmapped] [--hex]")
		return 2
	}
	va, err := parseUint64(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid <va> %q: %v\n", fs.Arg(0), err)
		return 2
	}
	n64, err := parseUint64(fs.Arg(1))
	if err != nil || n64 == 0 || n64 > 0xFFFFFFFF {
		fmt.Fprintf(os.Stderr, "invalid <len> %q (must be 1..0xFFFFFFFF)\n", fs.Arg(1))
		return 2
	}
	var flags uint32
	if *mmio32 {
		flags |= z8.NKNMemFlagMMIO32
		if (va&3) != 0 || (n64&3) != 0 {
			fmt.Fprintln(os.Stderr, "--mmio32 requires 4-byte aligned <va> and <len>")
			return 2
		}
	}
	if *dcache {
		flags |= z8.NKNMemFlagDCacheClnInv
	}
	if *skipUnmapped {
		flags |= z8.NKNMemFlagSkipUnmapped
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	res, err := cli.ProbeRead64(va, uint32(n64), flags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe read64 failed: %v\n", err)
		return 1
	}
	if dst := strings.TrimSpace(*outFile); dst != "" {
		if werr := writeFileMkdir(dst, res.Data); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", dst, werr)
			return 1
		}
	}

	fmt.Printf("Probe Read64 %s: copied=%d/%d B flags=0x%x faulted=%v\n",
		res.VAHex, res.BytesCopied, res.Requested, res.Flags, res.Faulted)
	if res.Faulted && res.Fault != nil {
		fmt.Printf("  FAULT     : ESR=%s (%s) FAR=%s\n", res.Fault.ESRHx, res.Fault.Summary, res.Fault.FARHex)
	}
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved Raw : %s (%d B)\n", *outFile, len(res.Data))
	}
	if len(res.Data) > 0 && (*showHex || strings.TrimSpace(*outFile) == "") {
		if *showHex || len(res.Data) <= 1024 {
			printHexDump(va, res.Data)
		} else {
			printHexDump(va, res.Data[:256])
			fmt.Printf("  ... (%d bytes total; pass --hex or --out <file> for full data)\n", len(res.Data))
		}
	}
	return 0
}

func cmdZ8ProbeDump64(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-probe-dump64", flag.ContinueOnError)
	fname := fs.String("fname", "", "target filename on camera card (required, 1..23 ASCII chars)")
	slot := fs.String("slot", "", "optional card slot: A, B, or empty for auto")
	mmio32 := fs.Bool("mmio32", false, "use 32-bit aligned MMIO loads (NKNMEM_F_MMIO32)")
	skipUnmapped := fs.Bool("skip-unmapped", false, "skip unmapped pages cleanly (NKNMEM_F_SKIP_UNMAPPED)")
	waitDone := fs.Bool("wait", false, "poll until card dump finishes")
	asJSON := fs.Bool("json", false, "output JSON status to stdout")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"fname": true, "slot": true})); err != nil {
		return 2
	}
	if fs.NArg() != 2 || strings.TrimSpace(*fname) == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 probe dump64 <va> <len> --fname NAME.BIN [--slot A|B] [--mmio32] [--skip-unmapped] [--wait] [--json]")
		return 2
	}
	va, err := parseUint64(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid <va> %q: %v\n", fs.Arg(0), err)
		return 2
	}
	n64, err := parseUint64(fs.Arg(1))
	if err != nil || n64 == 0 {
		fmt.Fprintf(os.Stderr, "invalid <len> %q (must be >= 1)\n", fs.Arg(1))
		return 2
	}
	slotChar, _, err := z8.ParseOTASlot(*slot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe dump64: %v\n", err)
		return 2
	}
	var flags uint32
	if *mmio32 {
		flags |= z8.NKNMemFlagMMIO32
		if (va&3) != 0 || (n64&3) != 0 {
			fmt.Fprintln(os.Stderr, "--mmio32 requires 4-byte aligned <va> and <len>")
			return 2
		}
	}
	if *skipUnmapped {
		flags |= z8.NKNMemFlagSkipUnmapped
	}
	req := z8.MemDumpFileReq{
		Flags:    flags,
		SlotChar: slotChar,
		Fname:    strings.TrimSpace(*fname),
	}
	if _, err := z8.EncodeMemDumpReq(req); err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe dump64: %v\n", err)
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
	st, err := cli.MemDumpFile(va, n64, req, *waitDone, 100*time.Millisecond)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe dump64 failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintMemDumpStatus(os.Stdout, st)
	return 0
}

func cmdZ8ProbeLiveSnap(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-probe-livesnap", flag.ContinueOnError)
	outFile := fs.String("out", "", "optional output path for raw LIVE_CTX.BIN (NKLC v1)")
	decode := fs.Bool("decode", false, "print full decoded NKLC report to stdout")
	asJSON := fs.Bool("json", false, "output decoded JSON report to stdout")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"out": true})); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 probe livesnap [--out LIVE_CTX.BIN] [--decode] [--json]")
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
	rep, err := cli.LiveCtxSnap()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe livesnap failed: %v\n", err)
		return 1
	}
	if dst := strings.TrimSpace(*outFile); dst != "" {
		if werr := writeFileMkdir(dst, rep.RawBytes); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", dst, werr)
			return 1
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	if *decode || strings.TrimSpace(*outFile) == "" {
		z8.PrintLiveCtx(os.Stdout, rep, z8.LiveCtxPrintOpts{})
		if strings.TrimSpace(*outFile) != "" {
			fmt.Printf("\nSaved NKLC : %s (%d B, crc32=%s)\n", *outFile, len(rep.RawBytes), rep.Header.CRC32Hex)
		}
		return 0
	}
	fmt.Printf("=> OK Saved LIVE_CTX (NKLC v%d) -> %s (%d B, sections=%d, crc32=%s, alerts=%d)\n",
		rep.Header.Version, *outFile, len(rep.RawBytes), rep.Header.SectionCount, rep.Header.CRC32Hex, len(rep.Alerts))
	return 0
}

func cmdZ8ProbeFullDump(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-probe-fulldump", flag.ContinueOnError)
	profileStr := fs.String("profile", "full", "coverage tier: core (~398 MiB) | bank-a (~1.12 GiB) | full (~4.21 GiB)")
	destStr := fs.String("dest", "card", "destination: card (CFexpress NVMe) | usb (host disk) | both")
	subDir := fs.String("dir", "F261214", "1..8 char card subfolder under X:\\NKNMOD\\DUMP\\")
	slot := fs.String("slot", "", "optional card slot: A, B, or empty for auto")
	outDir := fs.String("out-dir", "", "local directory for manifest.json, ptwalk.json, LIVE_CTX.BIN, and pulled files")
	pullCore := fs.Bool("pull-core", false, "with --dest card, also pull small ROM/metadata files over USB")
	asJSON := fs.Bool("json", false, "output manifest JSON to stdout")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"profile": true, "dest": true, "dir": true, "slot": true, "out-dir": true,
	})); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 probe fulldump [--profile core|bank-a|full] [--dest card|usb|both] [--dir F261214] [--slot A|B] [--out-dir DIR] [--pull-core] [--json]")
		return 2
	}
	profile, err := z8.ParseFullDumpProfile(*profileStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe fulldump: %v\n", err)
		return 2
	}
	slotChar, _, err := z8.ParseOTASlot(*slot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe fulldump: %v\n", err)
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
	var prog *os.File
	if !*asJSON {
		prog = os.Stderr
	}
	manifest, err := z8.RunFullDump(cli, z8.FullDumpOpts{
		Profile:  profile,
		Dest:     *destStr,
		SubDir:   *subDir,
		SlotChar: slotChar,
		OutDir:   strings.TrimSpace(*outDir),
		PullCore: *pullCore,
		Progress: prog,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe fulldump failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(manifest, "", "  ")
		fmt.Println(string(raw))
		if !manifest.Passed {
			return 1
		}
		return 0
	}
	fmt.Printf("=> %s Full Dump (%s, %s): %.2f / %.2f MiB in %.2fs (%.1f MB/s) | crashes %d->%d\n",
		map[bool]string{true: "OK", false: "FAIL"}[manifest.Passed],
		manifest.Profile, manifest.Dest,
		float64(manifest.DoneBytes)/1048576.0, float64(manifest.TotalBytes)/1048576.0,
		float64(manifest.TotalElapsedMs)/1000.0, manifest.AvgMBPerSec,
		manifest.CrashesBefore, manifest.CrashesAfter)
	if manifest.CardDir != "" {
		fmt.Printf("   Card Dir  : %s\n", manifest.CardDir)
	}
	if strings.TrimSpace(*outDir) != "" {
		fmt.Printf("   Local Dir : %s\n", strings.TrimSpace(*outDir))
	}
	if !manifest.Passed {
		return 1
	}
	return 0
}

func cmdZ8ProbePush(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-probe-push", flag.ContinueOnError)
	slot := fs.String("slot", "", "optional card slot target: A, B, or empty for auto")
	_ = fs.Bool("reload", false, "hot-reload NKNPROBE.BIN on-camera after OTA commit")
	_ = fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"slot": true})); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 probe push [--slot A|B] [--reload] [--json] <NKNPROBE.BIN>")
		return 2
	}
	if _, _, err := z8.ParseOTASlot(*slot); err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe push: %v\n", err)
		return 2
	}
	srcPath := fs.Arg(0)
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe push read failed: %v\n", err)
		return 1
	}
	if _, err := z8.VerifyNKNProbe(raw); err != nil {
		fmt.Fprintf(os.Stderr, "z8 probe push refused before USB (not a valid NKNPROBE.BIN): %v\n", err)
		return 1
	}
	// Forward verified probe image through the standard OTA push path (writes <slot>:\NKNMOD\NKNPROBE.BIN).
	return cmdZ8ModPush(a, args, autoMaint)
}
