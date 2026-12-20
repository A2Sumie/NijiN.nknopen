// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommand for Nikon Z 8 (v3.12 / IMX609) ranked High-Page
// (>0x3fff) & undocumented CMOS silicon probe queue (`nknopen z8 cmos highpage-probe`).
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

func printHighPagePresetCatalog() {
	fmt.Println("Nikon Z 8 IMX609 Ranked High-Page & Undocumented CMOS Probe Presets:")
	for _, p := range z8.HighPagePresetCatalog() {
		mut := "READ-ONLY"
		if p.Mutating {
			mut = fmt.Sprintf("MUTATING (requires --dangerous, default ttl=%d VDs)", p.DefaultTTL)
		}
		fmt.Printf("  Rank %d  %-14s [%s | %s]\n", p.Rank, p.Name, p.RiskLevel, mut)
		fmt.Printf("          Regs   : %s\n", strings.Join(p.TargetRegs, ", "))
		fmt.Printf("          Action : %s\n", p.Summary)
	}
}

func cmdZ8CMOSHighPageProbe(a *app.App, args []string, autoMaint bool) int {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Println("usage: nknopen z8 cmos highpage-probe --preset ro-highpage|ob-pedestal|op09-iso6400|dram-drain|hroi-crop|mode-toggles [--ttl-vds 8] [--dangerous] [--diff baseline.json] [--write-job NKNJOB.BIN] [--file NKNRES.BIN] [--out report.json] [--json]")
		printHighPagePresetCatalog()
		return 0
	}

	fs := flag.NewFlagSet("z8-cmos-highpage-probe", flag.ContinueOnError)
	preset := fs.String("preset", "", "probe preset: ro-highpage|ob-pedestal|op09-iso6400|dram-drain|hroi-crop|mode-toggles")
	ttlVDs := fs.Uint("ttl-vds", uint(z8.HighPageDefaultTTLVDs), "mandatory auto-restore TTL in VDs for mutating presets (1..60)")
	dangerous := fs.Bool("dangerous", false, "explicitly authorize mutating RW-TTL SPI8 presets (not required for ro-highpage)")
	diffPath := fs.String("diff", "", "optional baseline report JSON from an earlier highpage-probe --out to highlight drifted regs")
	writeJob := fs.String("write-job", "", "compile preset into an offline CRC-32 sealed NKNJOB.BIN card packet and exit")
	autorun := fs.Bool("autorun", false, "set NKNJ_F_AUTORUN one-shot flag when emitting --write-job NKNJOB.BIN")
	inFile := fs.String("file", "", "decode an offline NKNRES.BIN result packet instead of running live on camera")
	rawOut := fs.String("raw-out", "", "optional raw NKNR binary output file (e.g. NKNRES.BIN)")
	outFile := fs.String("out", "", "optional decoded JSON report output file")
	poll := fs.Duration("poll", 200*time.Millisecond, "JobStatus poll interval outside 0xF001")
	listPresets := fs.Bool("list-presets", false, "print the ranked high-page probe catalog and exit")
	asJSON := fs.Bool("json", false, "output decoded JSON report to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *listPresets {
		if *asJSON {
			raw, _ := json.MarshalIndent(z8.HighPagePresetCatalog(), "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		printHighPagePresetCatalog()
		return 0
	}

	if *poll <= 0 {
		fmt.Fprintln(os.Stderr, "--poll must be > 0")
		return 2
	}
	if *ttlVDs == 0 || *ttlVDs > uint(z8.NKNProbeTApplyMaxTTL) {
		fmt.Fprintf(os.Stderr, "invalid --ttl-vds %d (must be 1..%d)\n", *ttlVDs, z8.NKNProbeTApplyMaxTTL)
		return 2
	}

	hasWriteJob := strings.TrimSpace(*writeJob) != ""
	hasInFile := strings.TrimSpace(*inFile) != ""
	if hasWriteJob && hasInFile {
		fmt.Fprintln(os.Stderr, "specify either --write-job or --file, not both")
		return 2
	}

	presetName := strings.ToLower(strings.TrimSpace(*preset))
	if presetName == "" && !hasInFile {
		presetName = z8.HighPagePresetRO
	}

	var presetInfo z8.HighPagePresetInfo
	if presetName != "" {
		info, ok := z8.LookupHighPagePreset(presetName)
		if !ok {
			fmt.Fprintf(os.Stderr, "unknown --preset %q (want ro-highpage|ob-pedestal|op09-iso6400|dram-drain|hroi-crop|mode-toggles)\n", *preset)
			return 2
		}
		presetInfo = info
	}

	// Load optional baseline JSON before touching transport so bad paths fail fast.
	var baseline *z8.HighPageProbeReport
	if strings.TrimSpace(*diffPath) != "" {
		var berr error
		baseline, berr = z8.LoadHighPageReportFile(*diffPath)
		if berr != nil {
			fmt.Fprintf(os.Stderr, "load --diff baseline failed: %v\n", berr)
			return 1
		}
	}

	// Mode 1: Offline NKNJOB.BIN emission (--write-job).
	if hasWriteJob {
		if presetInfo.Mutating && !*dangerous {
			fmt.Fprintf(os.Stderr, "refusing mutating preset %q without --dangerous (use --preset ro-highpage for 100%% read-only capture)\n", presetInfo.Name)
			return 2
		}
		spec, err := z8.BuildHighPageProbeJobSpec(presetInfo.Name, uint32(*ttlVDs))
		if err != nil {
			fmt.Fprintf(os.Stderr, "build highpage job failed: %v\n", err)
			return 2
		}
		if *autorun {
			spec.Autorun = true
		}
		pkt, err := z8.EncodeJobPacket(spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "encode NKNJ packet failed: %v\n", err)
			return 2
		}
		if err := writeFileMkdir(*writeJob, pkt); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *writeJob, err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(map[string]any{
				"preset":     presetInfo.Name,
				"rank":       presetInfo.Rank,
				"mutating":   presetInfo.Mutating,
				"ttl_vds":    *ttlVDs,
				"autorun":    spec.Autorun,
				"steps":      len(spec.Steps),
				"bytes":      len(pkt),
				"output":     *writeJob,
			}, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		fmt.Printf("=> OK wrote NKNJ v1 highpage-probe packet %s (%d B, preset=%s, steps=%d, mutating=%v, autorun=%v)\n",
			*writeJob, len(pkt), presetInfo.Name, len(spec.Steps), presetInfo.Mutating, spec.Autorun)
		return 0
	}

	var rep *z8.HighPageProbeReport
	var err error

	// Mode 2: Offline NKNRES.BIN decoding (--file).
	if hasInFile {
		raw, rerr := os.ReadFile(*inFile)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "read %s failed: %v\n", *inFile, rerr)
			return 1
		}
		rep, err = z8.DecodeHighPageProbeBytes(presetName, raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKNRES %s failed: %v\n", *inFile, err)
			return 1
		}
		rep.Source = "file:" + *inFile
		if baseline != nil {
			rep.Diff = z8.DiffHighPageReport(baseline, rep)
		}
	} else {
		// Mode 3: Live zero-0xF001 NKNJ autonomous execution on camera.
		if presetInfo.Mutating {
			if !*dangerous {
				fmt.Fprintf(os.Stderr, "refusing mutating preset %q without --dangerous (use --preset ro-highpage for 100%% read-only capture)\n", presetInfo.Name)
				return 2
			}
			prompt := fmt.Sprintf("Execute mutating IMX609 high-page probe %q (Rank %d, ttl=%d VDs, VD-synced + CHK_SLVSEC_ERR auto-abort + restore)",
				presetInfo.Name, presetInfo.Rank, *ttlVDs)
			if !a.ConfirmDangerous(prompt) {
				fmt.Println("Cancelled.")
				return 1
			}
		}

		_, sess, oerr := openSession(a)
		if oerr != nil {
			fmt.Fprintln(os.Stderr, oerr)
			return 1
		}
		defer sess.Close()

		ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stopSig()

		var prog *os.File
		if !*asJSON {
			prog = os.Stderr
		}
		b := &cmds.Builder{}
		cli := z8.NewProbeClientMaint(sess, b, autoMaint)
		rep, err = cli.RunHighPageProbe(ctx, z8.HighPageProbeOptions{
			Preset:        presetInfo.Name,
			TTLVDs:        uint32(*ttlVDs),
			AllowMutating: *dangerous,
			PollInterval:  *poll,
			Baseline:      baseline,
			Progress:      prog,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cmos highpage-probe failed: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(*rawOut) != "" && len(rep.RawNKNR) > 0 {
		if werr := writeFileMkdir(*rawOut, rep.RawNKNR); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *rawOut, werr)
			return 1
		}
	}
	rawJSON, _ := json.MarshalIndent(rep, "", "  ")
	if strings.TrimSpace(*outFile) != "" {
		if werr := writeFileMkdir(*outFile, append(rawJSON, '\n')); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, werr)
			return 1
		}
	}
	if *asJSON {
		fmt.Println(string(rawJSON))
		return 0
	}
	z8.PrintHighPageProbeReport(os.Stdout, rep)
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved JSON     : %s\n", *outFile)
	}
	if strings.TrimSpace(*rawOut) != "" {
		fmt.Printf("  Saved Raw NKNR : %s (%d B)\n", *rawOut, len(rep.RawNKNR))
	}
	return 0
}
