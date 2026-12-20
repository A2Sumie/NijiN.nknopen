// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommands for Nikon Z 8 (v3.12) Autonomous On-Camera Batch
// Task Packets ("NKNJ" v1 -> "NKNR" v1):
//   - nknopen z8 cmos job-run
//   - nknopen z8 cmos job-status
//   - nknopen z8 cmos job-pull
//   - nknopen z8 cmos job-abort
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

func cmdZ8CMOSJobRun(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-job-run", flag.ContinueOnError)
	specPath := fs.String("spec", "", "JSON job specification file")
	preset := fs.String("preset", "", "built-in read-only preset: page0-dgo-audit|timing-sweep|full-hw-probe|ro-highpage")
	cardFile := fs.Bool("card-file", false, "run A:\\NKNJOB.BIN already on card (or write NKNJOB.BIN when combined with --write-card-job)")
	writeCardJob := fs.String("write-card-job", "", "compile spec/preset into an untethered NKNJOB.BIN file on disk/card and exit")
	autorun := fs.Bool("autorun", false, "set NKNJ_F_AUTORUN one-shot flag on compiled NKNJOB.BIN")
	poll := fs.Duration("poll", 200*time.Millisecond, "JobStatus poll interval outside 0xF001")
	outFile := fs.String("out", "", "optional decoded JSON result output file")
	rawOut := fs.String("raw-out", "", "optional raw NKNR binary output file (e.g. NKNRES.BIN)")
	asJSON := fs.Bool("json", false, "output decoded JSON result to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *poll <= 0 {
		fmt.Fprintln(os.Stderr, "--poll must be > 0")
		return 2
	}
	hasSpec := strings.TrimSpace(*specPath) != ""
	hasPreset := strings.TrimSpace(*preset) != ""
	if hasSpec && hasPreset {
		fmt.Fprintln(os.Stderr, "specify either --spec or --preset, not both")
		return 2
	}
	if !hasSpec && !hasPreset && !*cardFile {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos job-run (--spec job.json | --preset page0-dgo-audit|timing-sweep|full-hw-probe|ro-highpage | --card-file) [--out res.json] [--json]")
		return 2
	}

	var spec z8.JobSpec
	var err error
	if hasSpec {
		spec, err = z8.LoadJobSpecFile(*specPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load --spec failed: %v\n", err)
			return 2
		}
	} else if hasPreset {
		spec, err = z8.BuildJobPreset(*preset)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --preset: %v\n", err)
			return 2
		}
	}
	if *autorun {
		spec.Autorun = true
	}

	// Offline card-file generation mode (zero camera needed).
	if strings.TrimSpace(*writeCardJob) != "" {
		if !hasSpec && !hasPreset {
			fmt.Fprintln(os.Stderr, "--write-card-job requires --spec or --preset")
			return 2
		}
		pkt, perr := z8.EncodeJobPacket(spec)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "encode NKNJ packet failed: %v\n", perr)
			return 2
		}
		if werr := writeFileMkdir(*writeCardJob, pkt); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *writeCardJob, werr)
			return 1
		}
		fmt.Printf("=> OK wrote NKNJ v1 card packet %s (%d B, %d step(s), autorun=%v)\n",
			*writeCardJob, len(pkt), len(spec.Steps), spec.Autorun)
		return 0
	}

	// Confirm before running mutating jobs or arbitrary card jobs.
	if *cardFile || z8.JobSpecHasMutatingOps(spec) {
		prompt := fmt.Sprintf("Execute autonomous on-camera NKNJ job (card=%v, steps=%d; firmware enforces B.3 blacklist & mandatory auto-restore)",
			*cardFile, len(spec.Steps))
		if !a.ConfirmDangerous(prompt) {
			fmt.Println("Cancelled.")
			return 1
		}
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
	var rep *z8.JobResultReport
	if *cardFile && !hasSpec && !hasPreset {
		rep, err = cli.RunCardJob(ctx, z8.NKNJDefaultTimeoutMs, *poll, os.Stderr)
	} else {
		rep, err = cli.RunJob(ctx, spec, *poll, os.Stderr)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos job-run failed: %v\n", err)
		return 1
	}

	if strings.TrimSpace(*rawOut) != "" && len(rep.RawBytes) > 0 {
		if werr := writeFileMkdir(*rawOut, rep.RawBytes); werr != nil {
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
	z8.PrintJobResult(os.Stdout, rep)
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved JSON     : %s\n", *outFile)
	}
	if strings.TrimSpace(*rawOut) != "" {
		fmt.Printf("  Saved Raw NKNR : %s (%d B)\n", *rawOut, len(rep.RawBytes))
	}
	return 0
}

func cmdZ8CMOSJobStatus(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-job-status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON NKNR header")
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
	hdr, err := cli.JobStatus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos job-status failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(hdr, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("Nikon Z 8 Autonomous Job Status: job_id=0x%08x state=%s status=%s (%d) steps=%d/%d elapsed=%dms restored=%d slvsec_mask=0x%08x total=%dB\n",
		hdr.JobID, hdr.StateName, hdr.StatusName, hdr.Status, hdr.StepsDone, hdr.StepCount, hdr.ElapsedMs, hdr.Restored, hdr.SLVSECMask, hdr.TotalLen)
	return 0
}

func cmdZ8CMOSJobPull(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-job-pull", flag.ContinueOnError)
	inFile := fs.String("file", "", "decode an offline A:\\NKNRES.BIN file instead of reading from camera")
	outFile := fs.String("out", "", "optional decoded JSON result output path")
	rawOut := fs.String("raw-out", "", "optional raw NKNR binary output path")
	asJSON := fs.Bool("json", false, "output decoded JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var rep *z8.JobResultReport
	var err error
	if strings.TrimSpace(*inFile) != "" {
		raw, rerr := os.ReadFile(*inFile)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "read %s failed: %v\n", *inFile, rerr)
			return 1
		}
		rep, err = z8.DecodeJobResult(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKNR %s failed: %v\n", *inFile, err)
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
		rep, err = cli.PullJobResult()
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cmos job-pull failed: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(*rawOut) != "" && len(rep.RawBytes) > 0 {
		if werr := writeFileMkdir(*rawOut, rep.RawBytes); werr != nil {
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
	z8.PrintJobResult(os.Stdout, rep)
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved JSON     : %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSJobAbort(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-job-abort", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON NKNR header")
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
	hdr, err := cli.JobAbort()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cmos job-abort failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(hdr, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("=> OK job aborted: job_id=0x%08x state=%s status=%s restored=%d\n",
		hdr.JobID, hdr.StateName, hdr.StatusName, hdr.Restored)
	return 0
}
