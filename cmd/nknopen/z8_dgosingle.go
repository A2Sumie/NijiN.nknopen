// SPDX-License-Identifier: Apache-2.0
// CLI entry point for `nknopen z8 dgo-single` — read-only SZ_Info DRAM mirror
// inspection (`--inspect`) and experimental volatile-DRAM-only single-stream /
// equal-port probing (`--probe --experimental`, ZERO NOR writes).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/transport"
	"nknopen/internal/z8"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func cmdZ8DGOSingle(a *app.App, args []string, autoMaint bool) int {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		printZ8DGOSingleUsage()
		return 0
	}
	fs := flag.NewFlagSet("z8-dgo-single", flag.ContinueOnError)
	inspectMode := fs.Bool("inspect", false, "read-only inspection of volatile SZ_Info DRAM mirror tables (zero writes)")
	probeMode := fs.Bool("probe", false, "run experimental volatile SZ_Info DRAM probe (requires --experimental & confirmation; zero NOR writes)")
	experimental := fs.Bool("experimental", false, "explicit opt-in required for --probe volatile DRAM writes")
	profile := fs.String("profile", "single-stream-scan", "probe profile: equal-port | single-stream-scan | custom")
	q1Val := fs.Uint("q1-value", 0, "single-stream-scan: Mode 0 0x0603/0x0604 value (default 848; e.g. 448)")
	q0Val := fs.Uint("q0-value", 0, "single-stream-scan: optional Mode 0 0x0601/0x0602 override (0 = untouched)")
	txOnly := fs.Bool("tx-only", false, "equal-port: patch CMOS op26/op27 0x0163/0x0164 only, keep SLVSEC/SDES RX untouched")
	var regPatchFlags multiStringFlag
	fs.Var(&regPatchFlags, "reg-patch", "repeatable volatile SZ_Info patch <sz_off>=<hex> (e.g. 0xED1D8=5003)")
	slot := fs.Uint("slot", uint(z8.DefaultRawPullSlot), "0xF068 RAW capture slot: 2|3|7|13|14|15 (bitmask 0xE08C)")
	mode := fs.Uint("mode", 0, "0xF068 capture mode (0 or 1)")
	chunk := fs.Uint("chunk", uint(z8.DefaultRawPullChunk), "0xF069 stream chunk size in bytes")
	sdramNEF := fs.Bool("sdram-nef", false, "also capture full-res NEF via 0x9207+0x941C+0x1009 for baseline and patched")
	settleMs := fs.Int("settle-ms", 150, "settle delay in ms after applying volatile DRAM patches")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	outFile := fs.String("out", "", "optional output JSON file path for --inspect")
	outDir := fs.String("out-dir", "./z8_dgo_single", "output directory for --probe rollback JSON, raw frames, and summary JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *inspectMode == *probeMode {
		fmt.Fprintln(os.Stderr, "specify exactly one of --inspect or --probe (run 'nknopen z8 dgo-single help')")
		return 2
	}

	// Mode 1: 100% read-only --inspect
	if *inspectMode {
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		b := &cmds.Builder{}
		var rep *z8.SZInfoInspectReport
		err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
			var ierr error
			rep, ierr = z8.InspectSZInfoMirror(sess, b)
			return ierr
		})
		if err != nil {
			if rep != nil && *jsonOut {
				if raw, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
					fmt.Println(string(raw))
				}
			}
			fmt.Fprintf(os.Stderr, "z8 dgo-single --inspect failed: %v\n", err)
			return 1
		}
		rawJSON, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal JSON: %v\n", err)
			return 1
		}
		if *outFile != "" {
			if dir := filepath.Dir(*outFile); dir != "" && dir != "." {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", dir, err)
					return 1
				}
			}
			if err := os.WriteFile(*outFile, append(rawJSON, '\n'), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write %s: %v\n", *outFile, err)
				return 1
			}
		}
		if *jsonOut {
			fmt.Println(string(rawJSON))
			return 0
		}
		printSZInfoInspectHuman(rep, *outFile)
		return 0
	}

	// Mode 2: --probe (strictly volatile DRAM, requires --experimental & confirmation)
	if !*experimental {
		fmt.Fprintln(os.Stderr, "z8 dgo-single --probe requires --experimental (volatile LPDDR4X DRAM only, zero NOR writes)")
		return 2
	}
	prof := strings.ToLower(strings.TrimSpace(*profile))
	switch prof {
	case "equal-port", "single-stream-scan", "custom":
	default:
		fmt.Fprintf(os.Stderr, "invalid --profile %q (want equal-port|single-stream-scan|custom)\n", *profile)
		return 2
	}
	if err := z8.ValidateRawBufSlot(uint32(*slot)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *mode >= 2 {
		fmt.Fprintf(os.Stderr, "invalid --mode %d (must be 0 or 1)\n", *mode)
		return 2
	}
	if *chunk == 0 {
		fmt.Fprintln(os.Stderr, "invalid --chunk 0 (must be > 0)")
		return 2
	}
	if *q1Val > 0xffff || *q0Val > 0xffff {
		fmt.Fprintln(os.Stderr, "--q1-value and --q0-value must fit in uint16 (0..65535)")
		return 2
	}
	var parsedPatches []z8.SZInfoPatchSpec
	for _, spec := range regPatchFlags {
		p, err := z8.ParseRegPatchSpec(spec)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		parsedPatches = append(parsedPatches, p)
	}
	if prof == "custom" && len(parsedPatches) == 0 {
		fmt.Fprintln(os.Stderr, "--profile custom requires at least one --reg-patch <sz_off>=<hex>")
		return 2
	}

	prompt := fmt.Sprintf("Run EXPERIMENTAL volatile SZ_Info DRAM probe (profile=%s slot=%d sdram-nef=%v custom-patches=%d; ZERO NOR writes, guaranteed defer restore)",
		prof, *slot, *sdramNEF, len(parsedPatches))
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
	var rep *z8.DGOSingleProbeReport
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		var perr error
		rep, perr = z8.RunDGOSingleProbe(sess, b, z8.DGOSingleProbeOptions{
			Experimental:    true,
			Profile:         prof,
			Q1Value:         uint16(*q1Val),
			Q0Value:         uint16(*q0Val),
			TxOnly:          *txOnly,
			RegPatches:      parsedPatches,
			Slot:            uint32(*slot),
			Mode:            uint32(*mode),
			ChunkSize:       uint32(*chunk),
			CaptureSDRAMNEF: *sdramNEF,
			SettleDelay:     time.Duration(*settleMs) * time.Millisecond,
			OutDir:          *outDir,
			Progress:        os.Stdout,
		})
		return perr
	})
	if *jsonOut && rep != nil {
		if raw, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
			fmt.Println(string(raw))
		}
	} else if rep != nil {
		printDGOSingleProbeHuman(rep)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dgo-single --probe failed: %v\n", err)
		return 1
	}
	return 0
}

func printZ8DGOSingleUsage() {
	fmt.Print(`nknopen z8 dgo-single -- Experimental single-stream & volatile SZ_Info DRAM DGO probe (ZERO NOR writes)

Modes (pick exactly one):
  z8 dgo-single --inspect [--json] [--out FILE]
      Read-only: reads sz_base = *(u64*)0x0a0496f6a0, validates writable LPDDR4X outside
      0x40800918 denylist, and decodes verified Mode 0 op5/op6/op26/op27 (0x015B/0x0163,
      0x0601/0x0603), op0 (0x9E5F..0x9E62), SLVSEC/SDES geometry, and SZ_Info+0xE3AA0 ramp table.

  z8 dgo-single --probe --experimental --profile equal-port|single-stream-scan|custom [flags]
      Volatile LPDDR4X DRAM-only probe (NEVER calls 0xF02C / SNOR flush):
        --profile equal-port         Patch Mode 0 0x0163/0x0164 8448->2880 (+ RX unless --tx-only)
        --profile single-stream-scan Patch Mode 0 0x0603/0x0604 (default 848 via --q1-value)
        --profile custom             Apply user-supplied --reg-patch <sz_off>=<hex> list
        --q1-value N                 Target value for 0x0603/0x0604 (default 848; try 448)
        --q0-value N                 Optional target value for 0x0601/0x0602 (0 = untouched)
        --tx-only                    For equal-port, patch CMOS SPI tables only (keep RX untouched)
        --reg-patch SZ_OFF=HEX       Repeatable custom volatile SZ_Info patch (e.g. 0xED1D8=5003)
        --slot 2|3|7|13|14|15        0xF068 RAW capture slot (default 3)
        --mode 0|1                   0xF068 capture mode (default 0)
        --chunk N                    0xF069 stream chunk bytes (default 262144)
        --sdram-nef                  Also capture full-res NEF via 0x9207+0x941C+0x1009
        --settle-ms N                Delay after volatile DRAM patch (default 150)
        --out-dir DIR                Output dir for rollback JSON, raw frames, and summary JSON
        --json                       Print full JSON report
`)
}

func printSZInfoInspectHuman(rep *z8.SZInfoInspectReport, outFile string) {
	fmt.Printf("Z8 Volatile SZ_Info DRAM Mirror Inspection (Read-Only, 0xF032)\n")
	fmt.Printf("  SZ_Info Mirror Base  : %s (from %s, size 0x%x B)\n", rep.SZInfoBaseHex, rep.SZInfoPtrVA, rep.MirrorSizeBytes)
	fmt.Printf("  Safety Validation    : %s\n", rep.SafetyNote)
	fmt.Printf("  Mode 0 Link / SDES   : L0=%d L1=%d | SDES0=%dx%d | SDES1=%dx%d\n",
		rep.L0LinkWidth, rep.L1LinkWidth, rep.SDES0Mode0.Width, rep.SDES0Mode0.Height, rep.SDES1Mode0.Width, rep.SDES1Mode0.Height)
	fmt.Printf("  Active Rectangles    : Small=(%d,%d %dx%d) Large=(%d,%d %dx%d)\n",
		rep.ActiveRectSmall.X, rep.ActiveRectSmall.Y, rep.ActiveRectSmall.Width, rep.ActiveRectSmall.Height,
		rep.ActiveRectLarge.X, rep.ActiveRectLarge.Y, rep.ActiveRectLarge.Width, rep.ActiveRectLarge.Height)
	fmt.Printf("  Gain / Ramp Table    : selector=%d comp=%d bias=%s | 0xE3AA0 rows=%d\n",
		rep.GainSelector, rep.GainCompByte, rep.BiasEnableHex, len(rep.RampADCRows))
	if loc, ok := rep.Op26Slot0.Registers["0x0163"]; ok {
		fmt.Printf("  op26:slot0 0x0163/64 : %d (SZ+%s, v3.12_match=%v)\n", loc.ValueU16, loc.SZOffsetHex, loc.MatchesV312)
	}
	if loc, ok := rep.Op27Slot0.Registers["0x0163"]; ok {
		fmt.Printf("  op27:slot0 0x0163/64 : %d (SZ+%s, v3.12_match=%v)\n", loc.ValueU16, loc.SZOffsetHex, loc.MatchesV312)
	}
	if loc, ok := rep.Op26Slot0.Registers["0x0603"]; ok {
		fmt.Printf("  op26:slot0 0x0603/04 : %d (SZ+%s, v3.12_match=%v)\n", loc.ValueU16, loc.SZOffsetHex, loc.MatchesV312)
	}
	if loc, ok := rep.Op27Slot0.Registers["0x0603"]; ok {
		fmt.Printf("  op27:slot0 0x0603/04 : %d (SZ+%s, v3.12_match=%v)\n", loc.ValueU16, loc.SZOffsetHex, loc.MatchesV312)
	}
	if rep.Reg9E5FTo9E62Found {
		fmt.Printf("  op0 0x9E5F..0x9E62   : %s (SZ+%s)\n", rep.Reg9E5FTo9E62Hex, rep.Reg9E5FOffsetHex)
	} else {
		fmt.Printf("  op0 0x9E5F..0x9E62   : not found (op0 decoded=%v %s)\n", rep.Op0Init.DecodedOK, rep.Op0Init.Error)
	}
	fmt.Printf("  Probe Readiness      : equal-port=%v  single-stream-scan=%v\n", rep.EqualPortReady, rep.SingleStreamQReady)
	if outFile != "" {
		fmt.Printf("  Saved JSON           : %s\n", outFile)
	}
}

func printDGOSingleProbeHuman(rep *z8.DGOSingleProbeReport) {
	fmt.Printf("\n=> Z8 DGO Single-Stream Probe Summary (profile=%s, volatile_only=%v)\n", rep.Profile, rep.VolatileOnly)
	fmt.Printf("   SZ_Info Base : %s  patches=%d  restored=%d (ok=%v)\n",
		rep.SZInfoBaseHex, len(rep.Patches), rep.RestoredPatches, rep.RestoredOK)
	if rep.Delta != nil {
		fmt.Printf("   Delta Verdict: %s — %s\n", rep.Delta.Verdict, rep.Delta.Summary)
	}
	if rep.RollbackFile != "" {
		fmt.Printf("   Rollback JSON: %s\n", rep.RollbackFile)
	}
	if rep.SummaryFile != "" {
		fmt.Printf("   Summary JSON : %s\n", rep.SummaryFile)
	}
	if rep.RestoreError != "" {
		fmt.Printf("   Restore Error: %s\n", rep.RestoreError)
	}
}
