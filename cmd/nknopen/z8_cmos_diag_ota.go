// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommands for Nikon Z 8 (v3.12) Item #6 zero-0xF001
// diagnostics via NKNPROBE.BIN native PTP (0x94F0/0x94F1):
//   - nknopen z8 cmos mem-read
//   - nknopen z8 cmos mem-write
//   - nknopen z8 cmos audit
//   - nknopen z8 cmos health
//   - nknopen z8 cmos crash-log
//   - nknopen z8 cmos diag-bundle
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func parseHexBytesArg(s string) ([]byte, error) {
	cleaned := strings.TrimSpace(s)
	cleaned = strings.TrimPrefix(cleaned, "0x")
	cleaned = strings.TrimPrefix(cleaned, "0X")
	cleaned = strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "", ":", "", "_", "").Replace(cleaned)
	if cleaned == "" {
		return nil, fmt.Errorf("empty hex payload")
	}
	if len(cleaned)%2 != 0 {
		return nil, fmt.Errorf("odd hex digit count (%d)", len(cleaned))
	}
	return hex.DecodeString(cleaned)
}

func printHexDump(baseVA uint64, data []byte) {
	const lineWidth = 16
	for off := 0; off < len(data); off += lineWidth {
		end := off + lineWidth
		if end > len(data) {
			end = len(data)
		}
		fmt.Printf("  %016x: ", baseVA+uint64(off))
		for i := 0; i < lineWidth; i++ {
			if off+i < end {
				fmt.Printf("%02x ", data[off+i])
			} else {
				fmt.Print("   ")
			}
			if i == 7 {
				fmt.Print(" ")
			}
		}
		fmt.Print(" |")
		for i := off; i < end; i++ {
			b := data[i]
			if b >= 0x20 && b < 0x7f {
				fmt.Printf("%c", b)
			} else {
				fmt.Print(".")
			}
		}
		fmt.Println("|")
	}
}

func cmdZ8CMOSMemRead(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-mem-read", flag.ContinueOnError)
	vaStr := fs.String("va", "", "64-bit virtual address (hex, e.g. 0x0e0fff0000)")
	lenStr := fs.String("len", "", "byte length to read (>= 1)")
	mmio32 := fs.Bool("mmio32", false, "use 32-bit aligned MMIO loads (NKNMemFlagMMIO32)")
	outFile := fs.String("out", "", "optional output file path for raw bytes")
	asJSON := fs.Bool("json", false, "output JSON result to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*vaStr) == "" || strings.TrimSpace(*lenStr) == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos mem-read --va <hex> --len <n> [--mmio32] [--out <file>] [--json]")
		return 2
	}
	va, err := parseUint64(*vaStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --va %q: %v\n", *vaStr, err)
		return 2
	}
	n64, err := parseUint64(*lenStr)
	if err != nil || n64 == 0 || n64 > 0xFFFFFFFF {
		fmt.Fprintf(os.Stderr, "invalid --len %q (must be 1..0xFFFFFFFF)\n", *lenStr)
		return 2
	}
	var flags uint32
	if *mmio32 {
		flags |= z8.NKNMemFlagMMIO32
		if (va&3) != 0 || (n64&3) != 0 {
			fmt.Fprintln(os.Stderr, "--mmio32 requires 4-byte aligned --va and --len")
			return 2
		}
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	res, err := cli.NativeMemReadEx(va, uint32(n64), flags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos mem-read failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outFile) != "" {
		if werr := writeFileMkdir(*outFile, res.Data); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, werr)
			return 1
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("Zero-0xF001 Mem Read %s: copied=%d/%d B flags=0x%x faulted=%v\n",
		res.VAHex, res.BytesCopied, res.Requested, res.Flags, res.Faulted)
	if res.Faulted && res.Fault != nil {
		fmt.Printf("  FAULT : ESR=%s (%s) FAR=%s\n", res.Fault.ESRHx, res.Fault.Summary, res.Fault.FARHex)
	}
	if len(res.Data) > 0 && strings.TrimSpace(*outFile) == "" {
		if len(res.Data) <= 1024 {
			printHexDump(va, res.Data)
		} else {
			printHexDump(va, res.Data[:256])
			fmt.Printf("  ... (%d bytes total; pass --out <file> or --json for full data)\n", len(res.Data))
		}
	}
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved Raw : %s (%d B)\n", *outFile, len(res.Data))
	}
	return 0
}

func cmdZ8CMOSMemWrite(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-mem-write", flag.ContinueOnError)
	vaStr := fs.String("va", "", "64-bit virtual address (hex)")
	hexStr := fs.String("hex", "", "hex bytes to write (mutually exclusive with --in)")
	inFile := fs.String("in", "", "binary input file to write (mutually exclusive with --hex)")
	allowDRAM := fs.Bool("allow-dram", false, "set NKNMemFlagAllowDRAM (1<<3)")
	allowCode := fs.Bool("allow-code", false, "set NKNMemFlagAllowCodeRW (1<<4)")
	allowMMIO := fs.Bool("allow-mmio", false, "set NKNMemFlagAllowMMIOW (1<<5)")
	mmio32 := fs.Bool("mmio32", false, "use 32-bit aligned MMIO stores (NKNMemFlagMMIO32)")
	dcache := fs.Bool("dcache", false, "clean+invalidate D-cache after write (NKNMemFlagDCacheClnInv)")
	icache := fs.Bool("icache", false, "invalidate I-cache after write (NKNMemFlagICacheInv)")
	asJSON := fs.Bool("json", false, "output JSON result to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	hasHex := strings.TrimSpace(*hexStr) != ""
	hasIn := strings.TrimSpace(*inFile) != ""
	if strings.TrimSpace(*vaStr) == "" || hasHex == hasIn {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos mem-write --va <hex> (--hex <hexbytes> | --in <file>) [--allow-dram] [--allow-code] [--allow-mmio] [--dcache] [--icache] [--json]")
		return 2
	}
	va, err := parseUint64(*vaStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --va %q: %v\n", *vaStr, err)
		return 2
	}

	var payload []byte
	if hasHex {
		payload, err = parseHexBytesArg(*hexStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --hex: %v\n", err)
			return 2
		}
	} else {
		payload, err = os.ReadFile(*inFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read --in %s failed: %v\n", *inFile, err)
			return 1
		}
		if len(payload) == 0 {
			fmt.Fprintf(os.Stderr, "--in file %s is empty\n", *inFile)
			return 2
		}
	}

	var flags uint32
	if *mmio32 {
		flags |= z8.NKNMemFlagMMIO32
		if (va&3) != 0 || (len(payload)&3) != 0 {
			fmt.Fprintln(os.Stderr, "--mmio32 requires 4-byte aligned --va and payload length")
			return 2
		}
	}
	if *dcache {
		flags |= z8.NKNMemFlagDCacheClnInv
	}
	if *icache {
		flags |= z8.NKNMemFlagICacheInv
	}
	if *allowDRAM {
		flags |= z8.NKNMemFlagAllowDRAM
	}
	if *allowCode {
		flags |= z8.NKNMemFlagAllowCodeRW
	}
	if *allowMMIO {
		flags |= z8.NKNMemFlagAllowMMIOW
	}

	prompt := fmt.Sprintf("Zero-0xF001 fault-guarded 64-bit VA write: [0x%016x] <= %d B (flags=0x%x)", va, len(payload), flags)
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
	res, err := cli.NativeMemWriteEx(va, payload, flags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos mem-write failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	if res.Faulted && res.Fault != nil {
		fmt.Printf("Zero-0xF001 Mem Write %s: FAULT after %d/%d B (ESR=%s, FAR=%s) [%s]\n",
			res.VAHex, res.BytesWritten, res.Requested, res.Fault.ESRHx, res.Fault.FARHex, res.Fault.Summary)
		return 0
	}
	fmt.Printf("=> OK Zero-0xF001 Mem Write %s: wrote %d/%d B (flags=0x%x)\n",
		res.VAHex, res.BytesWritten, res.Requested, res.Flags)
	return 0
}

func cmdZ8CMOSAudit(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-audit", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON audit report")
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
	rep, err := cli.AuditPatches()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos audit failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintPatchAuditReport(os.Stdout, rep)
	return 0
}

func cmdZ8CMOSHealth(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-health", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON health report")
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
	rep, err := cli.Health()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos health failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintHealthReport(os.Stdout, rep)
	return 0
}

func cmdZ8CMOSCrashLog(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-crash-log", flag.ContinueOnError)
	inFile := fs.String("file", "", "optional offline nkcr_raw.bin file to decode instead of reading from camera")
	rawOut := fs.String("raw-out", "", "optional path to save raw 8256 B NKCR ring binary")
	asJSON := fs.Bool("json", false, "output JSON crash ring report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var rep *z8.CrashRingReport
	var err error
	if strings.TrimSpace(*inFile) != "" {
		raw, rerr := os.ReadFile(*inFile)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "read %s failed: %v\n", *inFile, rerr)
			return 1
		}
		rep, err = z8.DecodeCrashRing(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKCR %s failed: %v\n", *inFile, err)
			return 1
		}
		rep.Source = "file:" + *inFile
	} else {
		_, sess, oerr := openSession(a)
		if oerr != nil {
			fmt.Fprintln(os.Stderr, oerr)
			return 1
		}
		defer sess.Close()

		b := &cmds.Builder{}
		cli := z8.NewProbeClientMaint(sess, b, autoMaint)
		rep, err = cli.ReadCrashRing()
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cmos crash-log failed: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(*rawOut) != "" && len(rep.RawBytes) > 0 {
		if werr := writeFileMkdir(*rawOut, rep.RawBytes); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *rawOut, werr)
			return 1
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintCrashRingReport(os.Stdout, rep)
	if strings.TrimSpace(*rawOut) != "" {
		fmt.Printf("  Saved Raw : %s (%d B)\n", *rawOut, len(rep.RawBytes))
	}
	return 0
}

func cmdZ8CMOSDiagBundle(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-diag-bundle", flag.ContinueOnError)
	outDir := fs.String("out-dir", "", "output directory for diagnostic bundle files")
	includeSpi8P0 := fs.Bool("include-spi8-p0", false, "also dump IMX609 SPI8 page 0 (0x0000..0x00FF) to spi8_page0.json")
	includeSZTiming := fs.Bool("include-sz-timing", false, "also read 14x0xc0B SZ_Info timing rows (sz_info_ptr+0xe2ed0) to sz_timing_rows.json")
	timingFrames := fs.Uint("timing-frames", 6, "VD frames to measure for timing_measure.json (0 to skip, max 32)")
	asJSON := fs.Bool("json", false, "output manifest JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos diag-bundle --out-dir <dir> [--include-spi8-p0] [--include-sz-timing] [--timing-frames 6] [--json]")
		return 2
	}
	if *timingFrames > uint(z8.NKNProbeTimingMaxSamples) {
		fmt.Fprintf(os.Stderr, "invalid --timing-frames %d (max %d)\n", *timingFrames, z8.NKNProbeTimingMaxSamples)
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
	sum, err := cli.DiagBundle(*outDir, z8.DiagBundleOpts{
		IncludeSpi8Page0: *includeSpi8P0,
		IncludeSZTiming:  *includeSZTiming,
		TimingFrames:     uint32(*timingFrames),
		Progress:         prog,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos diag-bundle failed: %v\n", err)
		return 1
	}
	extras := cli.CaptureDiagBundleExtras(*outDir, sum, prog)
	if *asJSON {
		raw, _ := json.MarshalIndent(sum, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("=> OK Zero-0xF001 Diagnostic Bundle saved to %s (%d files, %dms)\n",
		sum.OutDir, len(sum.Files), sum.ElapsedMs)
	if sum.PatchAuditOK != nil {
		fmt.Printf("   Patch Audit : all_ok=%v\n", *sum.PatchAuditOK)
	}
	if sum.CrashCount != nil {
		fmt.Printf("   EL1 Crashes : total=%d\n", *sum.CrashCount)
	}
	if sum.NKDLEvtTotal != nil {
		fmt.Printf("   NKDL Ring   : evt_total=%d\n", *sum.NKDLEvtTotal)
	}
	if extras.PTWalkCaptured {
		fmt.Printf("   PT Walk     : %d region(s) -> %s\n", extras.PTWalkRegions, filepath.Join(sum.OutDir, "pt_walk.json"))
	}
	if extras.LiveCtxCaptured {
		fmt.Printf("   Live Ctx    : %d section(s), %d alert(s) -> %s + %s\n",
			extras.LiveCtxSections, extras.LiveCtxAlerts,
			filepath.Join(sum.OutDir, "live_ctx.bin"), filepath.Join(sum.OutDir, "live_ctx_decoded.txt"))
	}
	fmt.Printf("   SPI8 Ring   : %d record(s)\n", sum.Spi8RingCount)
	fmt.Printf("   Summary     : %s\n", filepath.Join(sum.OutDir, "SUMMARY.txt"))
	fmt.Printf("   Manifest    : %s\n", filepath.Join(sum.OutDir, "manifest.json"))
	if len(sum.SectionErrors) > 0 {
		fmt.Printf("   Warnings    : %d section(s) reported errors (see manifest.json)\n", len(sum.SectionErrors))
	}
	return 0
}
