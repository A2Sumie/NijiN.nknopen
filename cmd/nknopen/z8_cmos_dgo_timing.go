// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommands for Nikon Z 8 (v3.12 / SC2007 + IMX609) Single-Stream
// DGO discovery and sensor readout timing / idle-tick ("空 ticks") probing:
//   - nknopen z8 cmos spi8-dump
//   - nknopen z8 cmos dgo-probe
//   - nknopen z8 cmos dgo-single-scan
//   - nknopen z8 cmos timing-audit
//   - nknopen z8 cmos timing-probe
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func cmdZ8CMOSSpi8Dump(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-spi8-dump", flag.ContinueOnError)
	startStr := fs.String("start", "0x0000", "IMX609 16-bit start register (e.g. 0x0000)")
	lenStr := fs.String("len", "0x200", "number of consecutive bytes to dump (1..0x10000)")
	outFile := fs.String("out", "", "optional JSON dump output path")
	diffPath := fs.String("diff", "", "optional baseline dump JSON path for side-by-side register diff")
	asJSON := fs.Bool("json", false, "output structured JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	startReg, err := parseUint16Strict(*startStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --start: %v\n", err)
		return 2
	}
	byteLen, err := parseUint64(*lenStr)
	if err != nil || byteLen == 0 || uint64(startReg)+byteLen > 0x10000 {
		fmt.Fprintf(os.Stderr, "invalid --len %q for start 0x%04x (must fit within 0x0000..0xFFFF)\n", *lenStr, startReg)
		return 2
	}

	var baseline *z8.Spi8DumpReport
	if strings.TrimSpace(*diffPath) != "" {
		baseline, err = z8.LoadSpi8DumpFile(*diffPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load --diff baseline failed: %v\n", err)
			return 1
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
	rep, err := cli.Spi8DumpRange(startReg, uint32(byteLen))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos spi8-dump failed: %v\n", err)
		return 1
	}
	if baseline != nil {
		rep.Diff = z8.DiffSpi8Dumps(baseline, rep)
	}

	raw, _ := json.MarshalIndent(rep, "", "  ")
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

	fmt.Printf("IMX609 SPI8 Dump [%s..0x%04x] (%d B, %s)\n",
		rep.StartRegHex, uint32(rep.StartReg)+rep.Length-1, rep.Length, rep.CapturedAt)
	if rep.Diff != nil {
		d := rep.Diff
		fmt.Printf("Side-by-Side Diff vs %s: compared=%d changed=%d unchanged=%d\n",
			*diffPath, d.ComparedCount, d.ChangedCount, d.UnchangedCount)
		if d.ChangedCount == 0 {
			fmt.Println("  (0 register differences)")
		} else {
			fmt.Printf("  %-8s %-14s %-12s %-24s %s\n", "ADDR", "NAME", "OLD -> NEW", "CHANGED BITS", "DETAIL")
			for _, ch := range d.Changes {
				fmt.Printf("  %-8s %-14s %s -> %s  %-24s %s\n",
					ch.RegHex, ch.Name, ch.OldHex, ch.NewHex, ch.ChangedBits, ch.NewDetail)
			}
		}
	} else {
		shown := 0
		for _, e := range rep.Entries {
			_, isKnown := z8.KnownIMX609Regs[e.Reg]
			if !isKnown && e.Val == 0 && len(rep.Entries) > 64 {
				continue
			}
			if shown < 96 {
				if e.Detail != "" {
					fmt.Printf("  %s %-14s = %s (%3d)  # %s\n", e.RegHex, e.Name, e.ValHex, e.Val, e.Detail)
				} else {
					fmt.Printf("  %s %-14s = %s (%3d)\n", e.RegHex, e.Name, e.ValHex, e.Val)
				}
				shown++
			}
		}
		if len(rep.Entries) > shown {
			fmt.Printf("  ... (%d/%d entries shown; use --out dump.json or --json for full page)\n", shown, len(rep.Entries))
		}
	}
	if *outFile != "" {
		fmt.Printf("  Saved JSON : %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSDGOProbe(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-dgo-probe", flag.ContinueOnError)
	outFile := fs.String("out", "", "optional JSON output path")
	asJSON := fs.Bool("json", false, "output structured JSON to stdout")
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
	st, err := cli.ReadDGOState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos dgo-probe failed: %v\n", err)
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

	z8.PrintDGOState(os.Stdout, st)
	if *outFile != "" {
		fmt.Printf("  Saved JSON            : %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSDGOSingleScan(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-dgo-single-scan", flag.ContinueOnError)
	profile := fs.String("profile", "safe", "candidate profile: safe|broad|custom")
	regsSpec := fs.String("regs", "", "custom/extra candidates: \"0x0084:0x04,0x08;0x0085/0x0f:0x01,0x02\"")
	vdSync := fs.Bool("vd-sync", true, "synchronize SPI8 injection to VD batch")
	ttlVDs := fs.Uint("ttl-vds", 6, "firmware TTL auto-restore countdown in VDs (1..60)")
	settleMs := fs.Int("settle-ms", 250, "settle wait in ms after each injection")
	captureMode := fs.String("capture-mode", "l1-bayer", "capture mode: l1-bayer|sdram-nef|none")
	autonomous := fs.Bool("autonomous", false, "run register-only sweep (--capture-mode none) inside one autonomous on-camera NKNJ job")
	slot := fs.Uint("slot", uint(z8.DefaultRawPullSlot), "for l1-bayer: 0xF068 slot (2|3|7|13|14|15)")
	rawMode := fs.Uint("mode", 0, "for l1-bayer: 0xF068 mode (0 or 1)")
	chunk := fs.Uint("chunk", uint(z8.DefaultRawPullChunk), "for l1-bayer: 0xF069 chunk size")
	partial64 := fs.Bool("partial64", false, "for sdram-nef: pull via 0x9431 + 0x90C3")
	outDir := fs.String("out-dir", "./dgo_single_scan", "output directory for frames and dgo_single_report.json")
	asJSON := fs.Bool("json", false, "output full JSON report to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cands, err := z8.ResolveDGOScanCandidates(*profile, *regsSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid dgo-single-scan configuration: %v\n", err)
		return 2
	}
	if *ttlVDs == 0 || *ttlVDs > uint(z8.NKNProbeTApplyMaxTTL) {
		fmt.Fprintf(os.Stderr, "invalid --ttl-vds %d (must be 1..%d)\n", *ttlVDs, z8.NKNProbeTApplyMaxTTL)
		return 2
	}
	if *settleMs < 0 {
		fmt.Fprintln(os.Stderr, "--settle-ms must be >= 0")
		return 2
	}
	cmode := strings.ToLower(strings.TrimSpace(*captureMode))
	switch cmode {
	case "l1-bayer", "sdram-nef", "none":
	default:
		fmt.Fprintf(os.Stderr, "invalid --capture-mode %q (want l1-bayer|sdram-nef|none)\n", *captureMode)
		return 2
	}
	if *autonomous && cmode != "none" {
		fmt.Fprintln(os.Stderr, "--autonomous requires --capture-mode none (register-only fast sweep on Core 1)")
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

	prompt := fmt.Sprintf("Run Automated Single-Stream DGO Scan: profile=%s (%d candidates), capture=%s, vd_sync=%v, ttl=%d VDs (hard DO-NOT-TOUCH blacklist + defer spi8-restore)",
		*profile, len(cands), cmode, *vdSync, *ttlVDs)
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
	scanOpts := z8.DgoSingleScanOptions{
		Profile:     *profile,
		CustomRegs:  *regsSpec,
		VDSync:      *vdSync,
		TTLVDs:      uint32(*ttlVDs),
		SettleDelay: time.Duration(*settleMs) * time.Millisecond,
		CaptureMode: cmode,
		RawSlot:     uint32(*slot),
		RawMode:     uint32(*rawMode),
		ChunkSize:   uint32(*chunk),
		Partial64:   *partial64,
		OutDir:      *outDir,
		Progress:    os.Stdout,
	}
	var rep *z8.DgoSingleScanReport
	if *autonomous {
		rep, err = cli.RunDgoSingleScanAutonomous(ctx, scanOpts)
	} else {
		rep, err = cli.RunDgoSingleScan(ctx, scanOpts)
	}

	if *asJSON && rep != nil {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
	} else if rep != nil {
		fmt.Printf("\n=== Single-Stream DGO Scan Summary (profile=%s, mode=%s, hits=%d/%d) ===\n",
			rep.Profile, rep.CaptureMode, rep.HitCount, len(rep.Steps))
		if rep.BaseLCG != nil && rep.BaseLCG.BayerStats != nil {
			bs := rep.BaseLCG.BayerStats
			fmt.Printf("  Base-LCG (0x0084=0x00) : dark_σ=%.2f p99.9=%d clip=%.3f%% row=%.3fx col=%.3fx\n",
				bs.DarkNoiseSigma, bs.P999, bs.ClipPct, bs.OddEvenRowRatio, bs.OddEvenColRatio)
		}
		if rep.BaseHCG != nil && rep.BaseHCG.BayerStats != nil {
			bs := rep.BaseHCG.BayerStats
			fmt.Printf("  Base-HCG (0x0084=0x01) : dark_σ=%.2f p99.9=%d clip=%.3f%% row=%.3fx col=%.3fx\n",
				bs.DarkNoiseSigma, bs.P999, bs.ClipPct, bs.OddEvenRowRatio, bs.OddEvenColRatio)
		}
		for _, s := range rep.RankedHits {
			regHex, valHex := "-", "-"
			if s.Candidate != nil {
				regHex, valHex = s.Candidate.RegHex, s.Candidate.ValHex
			}
			fmt.Printf("  [%3d] %-19s %s=%s | link_err=+%d | %s\n",
				s.Classification.Score, s.Classification.Verdict, regHex, valHex, s.LinkErrDelta, s.Classification.Reason)
		}
		fmt.Printf("  Restored OK : %v (count=%d)\n", rep.RestoredOK, rep.RestoredCount)
		if rep.ReportFile != "" {
			fmt.Printf("  Report JSON : %s\n", rep.ReportFile)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos dgo-single-scan failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8CMOSTimingAudit(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-timing-audit", flag.ContinueOnError)
	frames := fs.Uint("frames", 12, "number of VD frames to measure (1..32)")
	timeoutMs := fs.Uint("timeout-ms", 1500, "firmware measurement timeout in ms (100..5000)")
	outFile := fs.String("out", "", "optional JSON output path")
	asJSON := fs.Bool("json", false, "output structured JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *frames == 0 || *frames > uint(z8.NKNProbeTimingMaxSamples) {
		fmt.Fprintf(os.Stderr, "invalid --frames %d (must be 1..%d)\n", *frames, z8.NKNProbeTimingMaxSamples)
		return 2
	}
	if *timeoutMs < 100 || *timeoutMs > 5000 {
		fmt.Fprintf(os.Stderr, "invalid --timeout-ms %d (must be 100..5000)\n", *timeoutMs)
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
	rep, err := cli.RunTimingAudit(uint32(*frames), uint32(*timeoutMs))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos timing-audit failed: %v\n", err)
		return 1
	}

	raw, _ := json.MarshalIndent(rep, "", "  ")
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

	z8.PrintTimingAudit(os.Stdout, rep)
	if *outFile != "" {
		fmt.Printf("  Saved JSON            : %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSTimingProbe(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-timing-probe", flag.ContinueOnError)
	target := fs.String("target", "", "timing target register: hmax|vmax|xhs|xvs")
	deltas := fs.String("deltas", "-2%,-5%,-8%,-12%,-15%", "comma-separated relative % or tick deltas")
	ttlVDs := fs.Uint("ttl-vds", uint(z8.NKNProbeTApplyDefaultTTL), "hard firmware TTL auto-restore in VDs (1..60)")
	frames := fs.Uint("frames", 6, "VD frames to measure per step (1..32)")
	timeoutMs := fs.Uint("timeout-ms", 1000, "firmware measure timeout per step in ms (100..5000)")
	captureMode := fs.String("capture-mode", "none", "frame integrity capture: l1-bayer|none")
	autonomous := fs.Bool("autonomous", false, "run timing sweep (--capture-mode none) inside one autonomous on-camera NKNJ job")
	slot := fs.Uint("slot", uint(z8.DefaultRawPullSlot), "for l1-bayer: 0xF068 slot (2|3|7|13|14|15)")
	rawMode := fs.Uint("mode", 0, "for l1-bayer: 0xF068 mode (0 or 1)")
	chunk := fs.Uint("chunk", uint(z8.DefaultRawPullChunk), "for l1-bayer: 0xF069 chunk size")
	abortOnErr := fs.Bool("abort-on-err", true, "immediately restore and stop sweep on first SLVS-EC or frame error")
	outDir := fs.String("out-dir", "./timing_probe", "output directory for frames and timing_probe_report.json")
	asJSON := fs.Bool("json", false, "output full JSON report to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	tgt := strings.ToLower(strings.TrimSpace(*target))
	switch tgt {
	case "hmax", "vmax", "xhs", "xvs":
	default:
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos timing-probe --target hmax|vmax|xhs|xvs --deltas \"-2%,-5%,-8%,-12%,-15%\" [--ttl-vds 8] [--frames 6] [--capture-mode l1-bayer|none] [--abort-on-err]")
		return 2
	}
	parsedDeltas, err := z8.ParseTimingDeltas(*deltas)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --deltas: %v\n", err)
		return 2
	}
	if *ttlVDs == 0 || *ttlVDs > uint(z8.NKNProbeTApplyMaxTTL) {
		fmt.Fprintf(os.Stderr, "invalid --ttl-vds %d (must be 1..%d)\n", *ttlVDs, z8.NKNProbeTApplyMaxTTL)
		return 2
	}
	if *frames == 0 || *frames > uint(z8.NKNProbeTimingMaxSamples) {
		fmt.Fprintf(os.Stderr, "invalid --frames %d (must be 1..%d)\n", *frames, z8.NKNProbeTimingMaxSamples)
		return 2
	}
	if *timeoutMs < 100 || *timeoutMs > 5000 {
		fmt.Fprintf(os.Stderr, "invalid --timeout-ms %d (must be 100..5000)\n", *timeoutMs)
		return 2
	}
	cmode := strings.ToLower(strings.TrimSpace(*captureMode))
	switch cmode {
	case "l1-bayer", "none":
	default:
		fmt.Fprintf(os.Stderr, "invalid --capture-mode %q (want l1-bayer|none)\n", *captureMode)
		return 2
	}
	if *autonomous && cmode != "none" {
		fmt.Fprintln(os.Stderr, "--autonomous requires --capture-mode none")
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

	prompt := fmt.Sprintf("Run live readout timing probe: target=%s across %d step(s) [%s], ttl=%d VDs, capture=%s, abort_on_err=%v (hard firmware TTL + defer restore)",
		tgt, len(parsedDeltas), *deltas, *ttlVDs, cmode, *abortOnErr)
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
	tpOpts := z8.TimingProbeOptions{
		Target:      tgt,
		DeltasSpec:  *deltas,
		TTLVDs:      uint32(*ttlVDs),
		Frames:      uint32(*frames),
		TimeoutMs:   uint32(*timeoutMs),
		CaptureMode: cmode,
		RawSlot:     uint32(*slot),
		RawMode:     uint32(*rawMode),
		ChunkSize:   uint32(*chunk),
		AbortOnErr:  *abortOnErr,
		OutDir:      *outDir,
		Progress:    os.Stdout,
	}
	var rep *z8.TimingProbeReport
	if *autonomous {
		rep, err = cli.RunTimingProbeAutonomous(ctx, tpOpts)
	} else {
		rep, err = cli.RunTimingProbe(ctx, tpOpts)
	}

	if *asJSON && rep != nil {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
	} else if rep != nil {
		fmt.Printf("\n=== Live Readout Timing Probe Summary (target=%s, base=%d, floor=%d) ===\n",
			rep.Target, rep.BaseTicks, rep.SafeFloorTicks)
		for _, s := range rep.Steps {
			rsMs, fps := 0.0, 0.0
			if s.Budget != nil {
				rsMs, fps = s.Budget.ActiveReadoutMs, s.Budget.MeasuredFPS
			}
			fmt.Printf("  [%2d] %-7s %d->%d (clamp=%v) | %-15s | RS=%.3fms (%+.1f%%) FPS=%.2f | link_err=+%d\n",
				s.Index, s.Delta.Raw, s.BaseTicks, s.TargetTicks, s.Clamped,
				s.Verdict, rsMs, s.ReadoutSpeedupPc, fps, s.LinkErrDelta)
		}
		fmt.Printf("  Empirical Fastest Clean : %.3f ms (1/%.0f s, %+.1f%% RS, max %.2f fps; best_step=%d, aborted=%v)\n",
			rep.FastestReadoutMs, rep.FastestReadoutInvS, rep.MaxCleanSpeedupPct, rep.MaxCleanFPS, rep.BestCleanIndex, rep.AbortedOnError)
		fmt.Printf("  Restored OK             : %v (count=%d)\n", rep.RestoredOK, rep.RestoredCount)
		if rep.ReportFile != "" {
			fmt.Printf("  Report JSON             : %s\n", rep.ReportFile)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos timing-probe failed: %v\n", err)
		return 1
	}
	return 0
}
