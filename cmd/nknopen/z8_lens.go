// SPDX-License-Identifier: Apache-2.0
// Clean-room host developer CLI for Nikon Z 8 (v3.12) Z-Mount lenses and E->Z
// electronic adapters (`nknopen z8 lens ...`):
//   - Read-only telemetry & diagnostics: info, telemetry (snapshot), watch,
//     pdaf, optical, adapter, mount-log, trace, servo-read, selftest
//   - Guarded developer bench tools (opt-in --i-know-what-im-doing required):
//     servo-lab (volatile DRAM param_main temporary override + /tmp backup +
//     signal/defer auto-restore; NEVER writes SNOR), servo-step, servo-sweep
//
// Policy (Gate 6G-3): strictly host-side developer CLI; zero camera-side
// NKNMOD.BIN AF servo modifications and zero embedded Nikon firmware bytes.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/transport"
	"nknopen/internal/z8"
)

func printZ8LensUsage() {
	fmt.Print(`nknopen z8 lens -- Nikon Z 8 (v3.12) Lens & E->Z Adapter Developer Debug, Optical Telemetry & AF-Servo Suite

Read-Only Telemetry & Diagnostics (100% safe, zero writes; supports live USB or offline --dump-dir):
  z8 lens info [--dump-dir DIR] [--json]
      Compact lens, mount dialect (Class-1 Z/FTZ/E->Z vs Class-3 Native Z), vendor/sub-ID, focal/Av/dist, FSM & VR summary
  z8 lens telemetry [--dump-dir DIR] [--out FILE] [--no-heatmap] [--json]   (alias: snapshot)
      Full LensService + Sub-CPU SPI3 bus + 1 kHz hotline + AF servo/OLS/sensitivity + 29x17 PDAF heatmap + param_main snapshot
  z8 lens watch [--dump-dir DIR] [--interval 250ms] [--count N] [--duration 0s] [--json]
      Continuous live single-session monitor of encoder, target, PDAF winning cell, motor busy, hotline seq/cookie & OLS R^2
  z8 lens pdaf [--dump-dir DIR] [--out FILE] [--no-heatmap] [--json]
      29x17 (493-cell) PDAF triple-map breakdown, border vs center vignetting rejection ratio, chief-ray pupil & ASCII heatmap
  z8 lens optical [--dump-dir DIR] [--bayer] [--out FILE] [--json]
      Focal/breathing (beta Q14, scale S), exit pupils (PO1/PO2/chief-ray), distance LUT & Z-lens EEPROM rings
      (Vignetting Q12, CRA, LDC 54-float, Lateral CA Q20); pass --bayer for IMX609 Dual-Gain HCG / WB / Q14 CCM / NEF state
  z8 lens adapter [--dump-dir DIR] [--check-s4] [--json]
      E->Z adapter bring-up diagnostics: mount dialect, FSM drop check, SPI3 errors, 1 kHz hotline CRC/seq/cookie echo,
      wire/FSM table check, and optional 19-opcode S4.BIN audit
  z8 lens mount-log [--dump-dir DIR] [--tx-bytes 64] [--rx-bytes 64] [--all-categories] [--json]
      Dump Sub-CPU SPI3 TX/RX wire buffers, active slot payload, per-category error ring records & AF 7/100-slot command rings
  z8 lens trace [--dump-dir DIR] [--duration 3.0] [--hz 30] [--out FILE] [--analyze-only FILE]
                [--settle-tol 2.0] [--min-step 10.0] [--json]
      High-rate AF servo trace capture (or offline --analyze-only JSON) + convergence, DFT hunting, stiction & um/step analyzer
  z8 lens servo-read [--dump-dir DIR] [--snor-bin FILE] [--all] [--json]
      Read-only field-by-field diff of live volatile DRAM param_main (Block 0x25 +0xC04) vs SNOR stock defaults (0x462F1404)
  z8 lens selftest [--dump-dir DIR] [--json]
      Offline verification suite (synthetic PDAF/hunting/stiction/safety rails + optional real fulldump T1..T7 checks)

Developer Bench Controls (Gate 6G-3: host dev CLI ONLY; read-only/refused by default; require --i-know-what-im-doing):
  z8 lens servo-lab [--dump-dir DIR] [--snor-bin FILE] [--lab-apply field=val]... [--restore-stock] [--from-backup FILE]
                    [--hold-seconds N] [--backup-dir DIR] [--i-know-what-im-doing] [--json]
      Defaults to read-only diff (same as servo-read). Volatile DRAM writes require --i-know-what-im-doing (or
      --i-am-developing-lens-firmware), NEVER write SNOR/flash, always save a backup JSON, and auto-restore on exit/Ctrl-C
  z8 lens servo-step --dir near|far --step N [--max-step 2000] [--settle-ms 300] [--trace-hz 30] [--out FILE]
                     [--dry-run] [--i-know-what-im-doing] [--json]
      Issue a single stock PTP 0x9204 MfDrive focus step & capture encoder/PDAF settling response + empirical um/step
  z8 lens servo-sweep --dir near|far --step N --steps-count K [--bidirectional] [--max-step 2000] [--dwell-ms 250]
                      [--out FILE] [--dry-run] [--i-know-what-im-doing] [--json]
      Run a multi-step (optionally bidirectional out-and-back) PTP 0x9204 sweep to measure linearity, backlash & um/step
`)
}

func cmdZ8Lens(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8LensUsage()
		return 0
	}
	// Support optional leading --dump-dir DIR before subcommand (matching z8_lens_af_devtools.py UX).
	var globalDumpDir string
	if args[0] == "--dump-dir" && len(args) >= 3 {
		globalDumpDir = args[1]
		args = args[2:]
	} else if strings.HasPrefix(args[0], "--dump-dir=") && len(args) >= 2 {
		globalDumpDir = strings.TrimPrefix(args[0], "--dump-dir=")
		args = args[1:]
	}
	sub := args[0]
	subArgs := args[1:]
	if globalDumpDir != "" {
		subArgs = append([]string{"--dump-dir", globalDumpDir}, subArgs...)
	}

	switch sub {
	case "info":
		return cmdZ8LensInfo(a, subArgs, autoMaint)
	case "telemetry", "snapshot":
		return cmdZ8LensTelemetry(a, subArgs, autoMaint)
	case "watch":
		return cmdZ8LensWatch(a, subArgs, autoMaint)
	case "pdaf":
		return cmdZ8LensPDAF(a, subArgs, autoMaint)
	case "optical":
		return cmdZ8LensOptical(a, subArgs, autoMaint)
	case "adapter":
		return cmdZ8LensAdapter(a, subArgs, autoMaint)
	case "mount-log":
		return cmdZ8LensMountLog(a, subArgs, autoMaint)
	case "trace":
		return cmdZ8LensTrace(a, subArgs, autoMaint)
	case "servo-read":
		return cmdZ8LensServoRead(a, subArgs, autoMaint)
	case "servo-lab":
		return cmdZ8LensServoLab(a, subArgs, autoMaint)
	case "servo-step":
		return cmdZ8LensServoStep(a, subArgs, autoMaint)
	case "servo-sweep":
		return cmdZ8LensServoSweep(a, subArgs, autoMaint)
	case "selftest", "self-test":
		return cmdZ8LensSelfTest(subArgs)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 lens subcommand %q (run 'nknopen z8 lens help')\n", sub)
		return 2
	}
}

func openLensBackend(a *app.App, dumpDir string, autoMaint, allowWrite bool) (z8.LensMemBackend, transport.Session, func(), error) {
	if strings.TrimSpace(dumpDir) != "" {
		be, err := z8.OpenDumpLensBackend(dumpDir, allowWrite)
		if err != nil {
			return nil, nil, nil, err
		}
		return be, nil, func() { _ = be.Close() }, nil
	}
	_, sess, err := openSession(a)
	if err != nil {
		return nil, nil, nil, err
	}
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	be := z8.NewProbeLensBackend(cli, allowWrite)
	return be, sess, func() {
		_ = be.Close()
		_ = sess.Close()
	}, nil
}

func writeJSONPretty(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileMkdir(path, append(raw, '\n'))
}

func cmdZ8LensInfo(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-info", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"dump-dir": true})); err != nil {
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens info failed: %v\n", err)
		return 1
	}
	defer cleanup()
	rep, err := z8.CaptureLensInfo(be)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens info failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Print(z8.FormatLensInfo(rep))
	return 0
}

func cmdZ8LensTelemetry(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-telemetry", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	outPath := fs.String("out", "", "optional path to save full JSON snapshot")
	noHeatmap := fs.Bool("no-heatmap", false, "suppress 29x17 ASCII PDAF heatmap")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"dump-dir": true, "out": true})); err != nil {
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens telemetry failed: %v\n", err)
		return 1
	}
	defer cleanup()
	snap, err := z8.CaptureLensSnapshot(be)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens telemetry failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := writeJSONPretty(*outPath, snap); err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens telemetry write --out failed: %v\n", err)
			return 1
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Print(z8.FormatLensSnapshot(snap, !*noHeatmap))
	if strings.TrimSpace(*outPath) != "" {
		fmt.Printf("\nSaved JSON snapshot -> %s\n", *outPath)
	}
	return 0
}

func cmdZ8LensWatch(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-watch", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	interval := fs.Duration("interval", 250*time.Millisecond, "polling interval (default 250ms)")
	count := fs.Int("count", 0, "optional sample limit (0 = stream until Ctrl-C or --duration)")
	duration := fs.Duration("duration", 0, "optional maximum watch duration (0 = unlimited)")
	asJSON := fs.Bool("json", false, "emit newline-delimited JSON samples (NDJSON)")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"dump-dir": true, "interval": true, "count": true, "duration": true,
	})); err != nil {
		return 2
	}
	if *interval <= 0 {
		fmt.Fprintln(os.Stderr, "--interval must be > 0")
		return 2
	}
	if *count < 0 {
		fmt.Fprintln(os.Stderr, "--count must be >= 0")
		return 2
	}

	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens watch failed: %v\n", err)
		return 1
	}
	defer cleanup()

	var sensPtr, olsBlkPtr, confPtr uint64
	if b, err := be.Read(z8.VAAFPtrSensABC, 8); err == nil && len(b) == 8 {
		sensPtr = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
	}
	if b, err := be.Read(z8.VAAFPtrOLSBlk, 8); err == nil && len(b) == 8 {
		olsBlkPtr = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
	}
	if b, err := be.Read(z8.VAAFPtrConfPct, 8); err == nil && len(b) == 8 {
		confPtr = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	if !*asJSON {
		fmt.Printf("%-9s | %-7s %-7s %-6s | %-9s %-3s | %-4s %-14s %-3s | %-8s | %-5s %-4s\n",
			"t_ms", "enc", "target", "err", "defocus", "grd", "busy", "synth_state", "fsm", "hot(s/c)", "R2", "conf")
	}

	t0 := time.Now()
	enc := json.NewEncoder(os.Stdout)
	ticks := 0
	for {
		tk, terr := z8.SampleTraceTick(be, t0, sensPtr, olsBlkPtr, confPtr)
		if terr != nil {
			fmt.Fprintf(os.Stderr, "z8 lens watch sample failed: %v\n", terr)
			return 1
		}
		if *asJSON {
			_ = enc.Encode(tk)
		} else {
			defS := "      -"
			if tk.DefocusUM != nil {
				defS = fmt.Sprintf("%+7.2f", *tk.DefocusUM)
			}
			r2S := "  -  "
			if tk.OLSR2 != nil {
				r2S = fmt.Sprintf("%5.3f", *tk.OLSR2)
			}
			confS := "  -"
			if tk.ConfPct != nil {
				confS = fmt.Sprintf("%3d%%", *tk.ConfPct)
			}
			busyS := "idle"
			if tk.MotorBusy {
				busyS = "MOVE"
			}
			fmt.Printf("%9.2f | %7d %7d %+6d | %7sum %3d | %-4s %-14s %3d | %3d/%-3d  | %s %s\n",
				tk.TMs, tk.EncPos, tk.TargetPos, tk.EncPos-tk.TargetPos,
				defS, tk.PDAFGrade, busyS, z8.AFSynthStateName(tk.AFState), tk.LensFSMState,
				tk.HotlineSeq, tk.HotlineCookie, r2S, confS)
		}
		ticks++
		if *count > 0 && ticks >= *count {
			return 0
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*interval):
		}
	}
}

func cmdZ8LensPDAF(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-pdaf", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	outPath := fs.String("out", "", "optional path to save PDAF JSON report")
	noHeatmap := fs.Bool("no-heatmap", false, "suppress 29x17 ASCII heatmap")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"dump-dir": true, "out": true})); err != nil {
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens pdaf failed: %v\n", err)
		return 1
	}
	defer cleanup()
	rep, err := z8.CapturePDAFReport(be)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens pdaf failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := writeJSONPretty(*outPath, rep); err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens pdaf write --out failed: %v\n", err)
			return 1
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Print(z8.FormatPDAFReport(rep, !*noHeatmap))
	return 0
}

func cmdZ8LensOptical(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-optical", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	includeBayer := fs.Bool("bayer", false, "also read IMX609 Dual-Gain HCG / WB / per-unit Q14 CCM / NEF context (B01..B12)")
	outPath := fs.String("out", "", "optional path to save optical telemetry JSON")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"dump-dir": true, "out": true})); err != nil {
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens optical failed: %v\n", err)
		return 1
	}
	defer cleanup()
	rep, err := z8.CaptureOpticalTelemetry(be, *includeBayer)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens optical failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := writeJSONPretty(*outPath, rep); err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens optical write --out failed: %v\n", err)
			return 1
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Print(z8.FormatOpticalTelemetry(rep))
	return 0
}

func cmdZ8LensAdapter(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-adapter", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	checkS4 := fs.Bool("check-s4", false, "verify all 19 Stage-4 S4.BIN Lens/AF entry opcodes")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"dump-dir": true})); err != nil {
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens adapter failed: %v\n", err)
		return 1
	}
	defer cleanup()
	rep, err := z8.CaptureAdapterDiagnostics(be, *checkS4)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens adapter failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Print(z8.FormatAdapterDiagnostics(rep))
	return 0
}

func cmdZ8LensMountLog(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-mount-log", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	txBytes := fs.Int("tx-bytes", 64, "Sub-CPU SPI3 TX buffer bytes to read (1..512)")
	rxBytes := fs.Int("rx-bytes", 64, "Sub-CPU SPI3 RX buffer bytes to read (1..512)")
	allCats := fs.Bool("all-categories", false, "include zero-count error ring categories")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"dump-dir": true, "tx-bytes": true, "rx-bytes": true,
	})); err != nil {
		return 2
	}
	if *txBytes <= 0 || *txBytes > 512 || *rxBytes <= 0 || *rxBytes > 512 {
		fmt.Fprintln(os.Stderr, "--tx-bytes and --rx-bytes must be in 1..512")
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens mount-log failed: %v\n", err)
		return 1
	}
	defer cleanup()
	rep, err := z8.CaptureMountLog(be, *txBytes, *rxBytes, *allCats)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens mount-log failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Print(z8.FormatMountLog(rep))
	return 0
}

func cmdZ8LensTrace(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-trace", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	durationSec := fs.Float64("duration", 3.0, "capture duration in seconds (default 3.0)")
	hz := fs.Float64("hz", 30.0, "target polling rate in Hz (default 30.0)")
	outPath := fs.String("out", "", "output JSON trace path (default /tmp/z8_af_trace_<ts>.json)")
	analyzeOnly := fs.String("analyze-only", "", "analyze an existing nknopen.z8.lens_af_trace.v1 JSON file offline")
	settleTol := fs.Float64("settle-tol", 2.0, "settling tolerance in encoder steps (default 2.0)")
	minStep := fs.Float64("min-step", 10.0, "minimum target step amplitude in steps (default 10.0)")
	asJSON := fs.Bool("json", false, "output analysis JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"dump-dir": true, "duration": true, "hz": true, "out": true,
		"analyze-only": true, "settle-tol": true, "min-step": true,
	})); err != nil {
		return 2
	}

	if strings.TrimSpace(*analyzeOnly) != "" {
		raw, err := os.ReadFile(*analyzeOnly)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens trace read --analyze-only failed: %v\n", err)
			return 1
		}
		var samples []z8.ServoTraceSample
		var wrapped z8.ServoTraceFile
		if err := json.Unmarshal(raw, &wrapped); err == nil && len(wrapped.Samples) > 0 {
			samples = wrapped.Samples
		} else if err := json.Unmarshal(raw, &samples); err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens trace parse --analyze-only failed: %v\n", err)
			return 1
		}
		rep := z8.AnalyzeServoTrace(samples, *settleTol, *minStep)
		if *asJSON {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return 0
		}
		fmt.Print(z8.FormatTraceAnalysis(rep))
		return 0
	}

	if *durationSec <= 0 || *hz <= 0 {
		fmt.Fprintln(os.Stderr, "--duration and --hz must be > 0")
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens trace failed: %v\n", err)
		return 1
	}
	defer cleanup()

	var sensPtr, olsBlkPtr, confPtr uint64
	if b, err := be.Read(z8.VAAFPtrSensABC, 8); err == nil && len(b) == 8 {
		sensPtr = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
	}
	if b, err := be.Read(z8.VAAFPtrOLSBlk, 8); err == nil && len(b) == 8 {
		olsBlkPtr = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
	}
	if b, err := be.Read(z8.VAAFPtrConfPct, 8); err == nil && len(b) == 8 {
		confPtr = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
	}

	period := time.Duration(float64(time.Second) / *hz)
	t0 := time.Now()
	endAt := t0.Add(time.Duration(*durationSec * float64(time.Second)))
	nextAt := t0
	var samples []z8.ServoTraceSample
	for !time.Now().After(endAt) {
		tk, terr := z8.SampleTraceTick(be, t0, sensPtr, olsBlkPtr, confPtr)
		if terr != nil {
			fmt.Fprintf(os.Stderr, "z8 lens trace sample failed: %v\n", terr)
			return 1
		}
		samples = append(samples, tk)
		nextAt = nextAt.Add(period)
		if wait := time.Until(nextAt); wait > 0 {
			time.Sleep(wait)
		}
	}

	analysis := z8.AnalyzeServoTrace(samples, *settleTol, *minStep)
	dst := strings.TrimSpace(*outPath)
	if dst == "" {
		dst = filepath.Join(os.TempDir(), fmt.Sprintf("z8_af_trace_%s.json", time.Now().UTC().Format("20060102_150405")))
	}
	traceDoc := z8.ServoTraceFile{
		Schema:     "nknopen.z8.lens_af_trace.v1",
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Analysis:   analysis,
		Samples:    samples,
	}
	if err := writeJSONPretty(dst, traceDoc); err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens trace write failed: %v\n", err)
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(analysis, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	fmt.Print(z8.FormatTraceAnalysis(analysis))
	fmt.Printf("\nSaved raw trace + analysis (%d samples) -> %s\n", len(samples), dst)
	return 0
}

func cmdZ8LensServoRead(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-servo-read", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	snorBin := fs.String("snor-bin", "", "optional local SNORUSR.BIN fallback for stock param_main")
	showAll := fs.Bool("all", false, "print all 19 verified param_main fields in addition to diff")
	asJSON := fs.Bool("json", false, "output JSON diff")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"dump-dir": true, "snor-bin": true})); err != nil {
		return 2
	}
	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-read failed: %v\n", err)
		return 1
	}
	defer cleanup()

	stockBytes, err := z8.ReadStockParamMain(be, *snorBin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-read failed: %v\n", err)
		return 1
	}
	var pmVA uint64
	var liveBytes []byte
	var fallbackNote string
	_, pmVA, err = z8.VerifyParamMainTarget(be)
	if err != nil {
		if strings.TrimSpace(*dumpDir) != "" {
			// Partial offline fulldumps (e.g. without ISPA0.BIN) may lack the live
			// heap page holding param_main; fall back cleanly to SNOR Block 25 stock.
			liveBytes = stockBytes
			fallbackNote = fmt.Sprintf("live DRAM param_main unmapped in dump (%v); displaying SNOR Block 25 stock baseline", err)
		} else {
			fmt.Fprintf(os.Stderr, "z8 lens servo-read failed: %v\n", err)
			return 1
		}
	} else {
		liveBytes, err = be.Read(pmVA, uint32(z8.ParamMainSize))
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens servo-read failed: %v\n", err)
			return 1
		}
	}
	diff, err := z8.DiffParamMain(liveBytes, stockBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-read failed: %v\n", err)
		return 1
	}
	if pmVA != 0 {
		diff.ParamMainVA = fmt.Sprintf("0x%010X", pmVA)
	} else {
		diff.ParamMainVA = fmt.Sprintf("0x%08X (SNOR stock fallback)", z8.SNORParamMainVA)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(diff, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	if fallbackNote != "" {
		fmt.Printf("NOTE: %s\n", fallbackNote)
	}
	fmt.Print(z8.FormatParamMainDiff(diff, *showAll || fallbackNote != ""))
	return 0
}

func cmdZ8LensServoLab(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-servo-lab", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (zero USB)")
	snorBin := fs.String("snor-bin", "", "optional local SNORUSR.BIN fallback for stock param_main")
	var labApply stringListFlag
	fs.Var(&labApply, "lab-apply", "override field=val or field[i]=val (repeatable)")
	restoreStock := fs.Bool("restore-stock", false, "restore volatile DRAM param_main to SNOR stock (or --from-backup)")
	fromBackup := fs.String("from-backup", "", "backup JSON path for --restore-stock")
	backupDir := fs.String("backup-dir", "", "optional directory for pre-write backup JSON (default system temp)")
	holdSec := fs.Float64("hold-seconds", 0.0, "auto-restore after N seconds (0 = wait for Enter/Ctrl-C)")
	devAck := fs.Bool("i-know-what-im-doing", false, "MANDATORY safety acknowledgement for volatile DRAM writes (NEVER writes SNOR)")
	devAckAlias := fs.Bool("i-am-developing-lens-firmware", false, "alias for --i-know-what-im-doing (matches z8_lens_af_devtools.py)")
	showAll := fs.Bool("all", false, "print all 19 verified param_main fields in read-only mode")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"dump-dir": true, "snor-bin": true, "lab-apply": true, "from-backup": true,
		"backup-dir": true, "hold-seconds": true,
	})); err != nil {
		return 2
	}

	mutating := len(labApply) > 0 || *restoreStock
	acked := *devAck || *devAckAlias
	if mutating && !acked {
		fmt.Fprintln(os.Stderr,
			"REFUSED: `z8 lens servo-lab` DRAM writes are strictly developer-only (Gate 6G-3: excluded from NKNMOD user UI).\n"+
				"Pass `--i-know-what-im-doing` (or `--i-am-developing-lens-firmware`) explicitly to apply/restore volatile DRAM param_main.")
		return 2
	}
	if len(labApply) > 0 && *restoreStock {
		fmt.Fprintln(os.Stderr, "--lab-apply and --restore-stock are mutually exclusive")
		return 2
	}

	be, _, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, mutating)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab failed: %v\n", err)
		return 1
	}
	defer cleanup()

	stockBytes, err := z8.ReadStockParamMain(be, *snorBin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab failed: %v\n", err)
		return 1
	}
	_, pmVA, err := z8.VerifyParamMainTarget(be)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab failed: %v\n", err)
		return 1
	}
	liveBytes, err := be.Read(pmVA, uint32(z8.ParamMainSize))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab failed: %v\n", err)
		return 1
	}

	if !mutating {
		diff, err := z8.DiffParamMain(liveBytes, stockBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens servo-lab failed: %v\n", err)
			return 1
		}
		diff.ParamMainVA = fmt.Sprintf("0x%010X", pmVA)
		if *asJSON {
			b, _ := json.MarshalIndent(diff, "", "  ")
			fmt.Println(string(b))
			return 0
		}
		fmt.Print(z8.FormatParamMainDiff(diff, *showAll))
		return 0
	}

	if *restoreStock {
		restoreBytes := stockBytes
		srcDesc := fmt.Sprintf("SNOR stock 0x%08X", z8.SNORParamMainVA)
		if strings.TrimSpace(*fromBackup) != "" {
			_, bData, berr := z8.LoadServoLabBackup(*fromBackup)
			if berr != nil {
				fmt.Fprintf(os.Stderr, "z8 lens servo-lab load backup failed: %v\n", berr)
				return 1
			}
			restoreBytes = bData
			srcDesc = fmt.Sprintf("backup %s", *fromBackup)
		}
		if err := be.WriteDRAM(pmVA, restoreBytes); err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens servo-lab restore write failed: %v\n", err)
			return 1
		}
		rb, err := be.Read(pmVA, uint32(z8.ParamMainSize))
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens servo-lab restore readback failed: %v\n", err)
			return 1
		}
		ok := string(rb) == string(restoreBytes)
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"restored":      ok,
				"param_main_va": fmt.Sprintf("0x%010X", pmVA),
				"source":        srcDesc,
				"bytes":         len(restoreBytes),
			}, "", "  ")
			fmt.Println(string(b))
		} else {
			tag := "OK"
			if !ok {
				tag = "MISMATCH"
			}
			fmt.Printf("=> %s Restored volatile DRAM 0x%010X (%d B) from %s\n", tag, pmVA, len(restoreBytes), srcDesc)
		}
		if !ok {
			return 1
		}
		return 0
	}

	// --lab-apply with mandatory backup + guaranteed defer & SIGINT/SIGTERM auto-restore.
	patchedBytes, applied, err := z8.ParseLabOverrides(labApply, liveBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab invalid override: %v\n", err)
		return 2
	}
	bakPath, err := z8.SaveServoLabBackup(pmVA, liveBytes, *backupDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab backup failed: %v\n", err)
		return 1
	}

	restored := false
	doRestore := func() {
		if restored {
			return
		}
		if rerr := be.WriteDRAM(pmVA, liveBytes); rerr != nil {
			fmt.Fprintf(os.Stderr, "[servo-lab] WARNING: restore failed at 0x%010X: %v (backup: %s)\n", pmVA, rerr, bakPath)
			return
		}
		restored = true
	}
	defer doRestore()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := be.WriteDRAM(pmVA, patchedBytes); err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab write failed: %v\n", err)
		return 1
	}
	rb, err := be.Read(pmVA, uint32(z8.ParamMainSize))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab readback failed: %v\n", err)
		return 1
	}
	diff, err := z8.DiffParamMain(rb, stockBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-lab diff failed: %v\n", err)
		return 1
	}
	changedKeys := make([]string, 0, len(diff.ChangedFields))
	for k := range diff.ChangedFields {
		changedKeys = append(changedKeys, k)
	}
	sort.Strings(changedKeys)

	if !*asJSON {
		fmt.Printf("[servo-lab] Saved pre-write backup -> %s\n", bakPath)
		fmt.Printf("[servo-lab] Applied %d volatile DRAM override(s) at 0x%010X (ZERO SNOR writes):\n", len(applied), pmVA)
		for _, item := range applied {
			fmt.Printf("  - %+v\n", item)
		}
		fmt.Printf("[servo-lab] Active diff vs stock: %v\n", changedKeys)
	}

	if *holdSec > 0 {
		if !*asJSON {
			fmt.Printf("[servo-lab] Holding lab parameters for %.1fs (Ctrl-C restores immediately)...\n", *holdSec)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(*holdSec * float64(time.Second))):
		}
	} else if !*asJSON {
		fmt.Print("[servo-lab] Press Enter or Ctrl-C to auto-restore original DRAM parameters...")
		done := make(chan struct{})
		go func() {
			var buf [1]byte
			_, _ = os.Stdin.Read(buf[:])
			close(done)
		}()
		select {
		case <-ctx.Done():
		case <-done:
		}
	}

	doRestore()
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"param_main_va":  fmt.Sprintf("0x%010X", pmVA),
			"backup_path":    bakPath,
			"applied":        applied,
			"changed_fields": changedKeys,
			"restored":       restored,
		}, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	fmt.Printf("\n[servo-lab] Auto-restored original DRAM param_main at 0x%010X.\n", pmVA)
	return 0
}

func cmdZ8LensServoStep(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-servo-step", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (for --dry-run inspection)")
	dirStr := fs.String("dir", "", "focus direction: near|far|1|2 (required)")
	step := fs.Uint("step", 0, "focus step count (1..--max-step, required)")
	maxStep := fs.Uint("max-step", 2000, "bench step safety cap (1..32767)")
	settleMs := fs.Int("settle-ms", 300, "post-step settling capture window in ms")
	traceHz := fs.Float64("trace-hz", 30.0, "post-step telemetry polling rate in Hz")
	outPath := fs.String("out", "", "optional path to save JSON step report")
	dryRun := fs.Bool("dry-run", false, "read-only pre-flight check without actuating focus motor")
	devAck := fs.Bool("i-know-what-im-doing", false, "MANDATORY safety acknowledgement for live PTP 0x9204 motor actuation")
	devAckAlias := fs.Bool("i-am-developing-lens-firmware", false, "alias for --i-know-what-im-doing")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"dump-dir": true, "dir": true, "step": true, "max-step": true,
		"settle-ms": true, "trace-hz": true, "out": true,
	})); err != nil {
		return 2
	}

	dir, _, err := z8.ParseFocusDir(*dirStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-step: %v\n", err)
		return 2
	}
	if *maxStep == 0 || *maxStep > 32767 || *step == 0 || *step > *maxStep {
		fmt.Fprintf(os.Stderr, "z8 lens servo-step: --step %d must be in 1..%d\n", *step, *maxStep)
		return 2
	}
	acked := *devAck || *devAckAlias
	if !*dryRun && !acked {
		fmt.Fprintln(os.Stderr,
			"REFUSED: `z8 lens servo-step` actuates the lens focus motor via PTP 0x9204 MfDrive.\n"+
				"Pass `--i-know-what-im-doing` (or `--dry-run` for a 100% read-only pre-flight check).")
		return 2
	}
	if !*dryRun && strings.TrimSpace(*dumpDir) != "" {
		fmt.Fprintln(os.Stderr, "z8 lens servo-step: --dump-dir supports --dry-run only (cannot actuate motor offline)")
		return 2
	}

	be, sess, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-step failed: %v\n", err)
		return 1
	}
	defer cleanup()

	var drv z8.FocusMotorDriver
	if sess != nil {
		drv = &z8.PTPFocusDriver{Sess: sess, B: &cmds.Builder{}}
	}
	rep, err := z8.RunServoStep(be, drv, z8.ServoStepOptions{
		Dir:              dir,
		Step:             uint32(*step),
		MaxStep:          uint32(*maxStep),
		SettleDuration:   time.Duration(*settleMs) * time.Millisecond,
		TraceHz:          *traceHz,
		DryRun:           *dryRun,
		IKnowWhatImDoing: acked,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-step failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := writeJSONPretty(*outPath, rep); err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens servo-step write --out failed: %v\n", err)
			return 1
		}
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	mode := "LIVE"
	if rep.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Printf("=== Nikon Z 8 Lens Bench Servo-Step [%s] ===\n", mode)
	fmt.Printf("  Command      : dir=%s step=%d | FSM=%d\n", rep.DirName, rep.RequestedStep, rep.LensFSMState)
	fmt.Printf("  Encoder      : %d -> %d (delta=%+d steps)\n", rep.EncBefore, rep.EncAfter, rep.DeltaEncSteps)
	if rep.EmpiricalUMPerStep != nil || rep.BodyUMPerStep != nil {
		fmt.Printf("  Sensitivity  : empirical=%v um/step vs body=%v um/step (ratio=%v)\n",
			rep.EmpiricalUMPerStep, rep.BodyUMPerStep, rep.GainRatio)
	}
	if rep.Analysis != nil {
		fmt.Print(z8.FormatTraceAnalysis(rep.Analysis))
	}
	return 0
}

func cmdZ8LensServoSweep(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-lens-servo-sweep", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "offline Z 8 v3.12 fulldump directory (for --dry-run inspection)")
	dirStr := fs.String("dir", "", "initial focus direction: near|far|1|2 (required)")
	step := fs.Uint("step", 0, "focus step increment per point (1..--max-step, required)")
	stepsCount := fs.Int("steps-count", 5, "number of increments per leg (1..50)")
	maxStep := fs.Uint("max-step", 2000, "bench step safety cap (1..32767)")
	bidir := fs.Bool("bidirectional", false, "sweep out and back to measure return hysteresis / backlash")
	dwellMs := fs.Int("dwell-ms", 250, "dwell settle duration after each step in ms")
	outPath := fs.String("out", "", "optional path to save JSON sweep report")
	dryRun := fs.Bool("dry-run", false, "read-only pre-flight check without actuating focus motor")
	devAck := fs.Bool("i-know-what-im-doing", false, "MANDATORY safety acknowledgement for live PTP 0x9204 motor actuation")
	devAckAlias := fs.Bool("i-am-developing-lens-firmware", false, "alias for --i-know-what-im-doing")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"dump-dir": true, "dir": true, "step": true, "steps-count": true,
		"max-step": true, "dwell-ms": true, "out": true,
	})); err != nil {
		return 2
	}

	dir, _, err := z8.ParseFocusDir(*dirStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-sweep: %v\n", err)
		return 2
	}
	if *maxStep == 0 || *maxStep > 32767 || *step == 0 || *step > *maxStep {
		fmt.Fprintf(os.Stderr, "z8 lens servo-sweep: --step %d must be in 1..%d\n", *step, *maxStep)
		return 2
	}
	if *stepsCount <= 0 || *stepsCount > 50 {
		fmt.Fprintf(os.Stderr, "z8 lens servo-sweep: --steps-count %d must be in 1..50\n", *stepsCount)
		return 2
	}
	acked := *devAck || *devAckAlias
	if !*dryRun && !acked {
		fmt.Fprintln(os.Stderr,
			"REFUSED: `z8 lens servo-sweep` actuates the lens focus motor via PTP 0x9204 MfDrive.\n"+
				"Pass `--i-know-what-im-doing` (or `--dry-run` for a 100% read-only pre-flight check).")
		return 2
	}
	if !*dryRun && strings.TrimSpace(*dumpDir) != "" {
		fmt.Fprintln(os.Stderr, "z8 lens servo-sweep: --dump-dir supports --dry-run only (cannot actuate motor offline)")
		return 2
	}

	be, sess, cleanup, err := openLensBackend(a, *dumpDir, autoMaint, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-sweep failed: %v\n", err)
		return 1
	}
	defer cleanup()

	var drv z8.FocusMotorDriver
	if sess != nil {
		drv = &z8.PTPFocusDriver{Sess: sess, B: &cmds.Builder{}}
	}
	rep, err := z8.RunServoSweep(be, drv, z8.ServoSweepOptions{
		Dir:              dir,
		StepSize:         uint32(*step),
		StepsCount:       *stepsCount,
		MaxStep:          uint32(*maxStep),
		Bidirectional:    *bidir,
		DwellDuration:    time.Duration(*dwellMs) * time.Millisecond,
		DryRun:           *dryRun,
		IKnowWhatImDoing: acked,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens servo-sweep failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := writeJSONPretty(*outPath, rep); err != nil {
			fmt.Fprintf(os.Stderr, "z8 lens servo-sweep write --out failed: %v\n", err)
			return 1
		}
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	mode := "LIVE"
	if rep.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Printf("=== Nikon Z 8 Lens Bench Servo-Sweep [%s] ===\n", mode)
	fmt.Printf("  Plan         : dir=%d step=%d x %d (bidirectional=%v)\n", rep.Dir, rep.StepSize, rep.StepsCount, rep.Bidirectional)
	fmt.Printf("  Encoder      : origin=%d peak=%d final=%d | stalled=%d non_monotone=%d\n",
		rep.OriginEnc, rep.PeakEnc, rep.FinalEnc, rep.StalledSteps, rep.NonMonotoneSteps)
	if rep.ReturnHysteresisSteps != nil {
		umStr := "-"
		if rep.ReturnHysteresisUM != nil {
			umStr = fmt.Sprintf("%.2f um", *rep.ReturnHysteresisUM)
		}
		fmt.Printf("  Hysteresis   : return_err=%+d steps (%s)\n", *rep.ReturnHysteresisSteps, umStr)
	}
	for _, pt := range rep.Points {
		defS := "-"
		if pt.DefocusUM != nil {
			defS = fmt.Sprintf("%+.2fum", *pt.DefocusUM)
		}
		fmt.Printf("    %-7s #%02d enc=%6d (d=%+5d) d117=0x%04X defocus=%-10s busy=%v mono=%v\n",
			pt.Leg, pt.Index, pt.EncPos, pt.DeltaEnc, pt.D117Raw, defS, pt.MotorBusy, pt.MonotoneOK)
	}
	return 0
}

func cmdZ8LensSelfTest(args []string) int {
	fs := flag.NewFlagSet("z8-lens-selftest", flag.ContinueOnError)
	dumpDir := fs.String("dump-dir", "", "optional Z 8 v3.12 fulldump directory for real-dump T1..T7 parity checks")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"dump-dir": true})); err != nil {
		return 2
	}
	rep, err := z8.RunLensSelfTest(*dumpDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lens selftest failed: %v\n", err)
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("=== nknopen z8 lens selftest (dump=%q) ===\n", rep.DumpDir)
		for _, c := range rep.Checks {
			st := "PASS"
			if !c.Passed {
				st = "FAIL"
			}
			fmt.Printf("  [%s] %s: %s\n", st, c.Name, c.Detail)
		}
		fmt.Printf("=== Self-Test Result: %d/%d PASS ===\n", rep.Passed, rep.Total)
	}
	if !rep.OK {
		return 1
	}
	return 0
}
