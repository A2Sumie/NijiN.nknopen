// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI for Nikon Z 8 (v3.12 / SC2007) Target B2 Host-SSD External
// Video Recording over vendor PTP opcode 0x94F2 (NKNPTP_OP_VIDSTREAM):
//   - nknopen z8 usb-rec --out DIR [--mode tee|cardless] [--cardless] [--ring-mb 32|64]
//     [--pull-mb 4..16] [--pipe-ffmpeg CMD | --stdout] [--bitrate-check]
//     [--codec SLUG] [--target-mbps F] [--duration DUR] [--stop-on-close]
//     [--max-files N] [--direct-io] [--sha256] [--keep-awake] [--cool-on-exit] [--json]
//   - nknopen z8 usb-rec status [--json]
//   - nknopen z8 usb-rec bitrate-check [--codec SLUG] [--target-mbps F] [--link-speed auto|10g|5g|hs] [--json]
//   - nknopen z8 usb-rec disarm [--force] [--json]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

// Testability hooks for CLI unit tests (zero impact on production behavior).
var (
	usbRecSignalContext = func() (context.Context, context.CancelFunc) {
		return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	}
	usbRecStdout io.Writer = os.Stdout
)

func printZ8USBRecUsage() {
	fmt.Print(`nknopen z8 usb-rec -- Nikon Z 8 (v3.12) Target B2 Host-SSD External Video Recorder (0x94F2)

Usage:
  z8 usb-rec [record] --out DIR [flags...]
  z8 usb-rec --stdout [--cardless] [flags...]
  z8 usb-rec --pipe-ffmpeg "ffmpeg -f hevc -i pipe:0 -c copy out.mkv" [flags...]
  z8 usb-rec status [--json]
  z8 usb-rec bitrate-check [--codec SLUG] [--target-mbps F] [--link-speed auto|10g|5g|hs] [--json]
  z8 usb-rec disarm [--force] [--json]

Recording Flags:
  --out DIR             Destination directory for .MOV / .MP4 / .NEV + .ZLG / .GCSV sidecars
  --mode tee|cardless   Recording mode: tee (Card + Host SSD, default) or cardless (3 card-less gates)
  --cardless            Shorthand for --mode cardless (zero CFexpress/SD required)
  --ring-mb 32|64       Camera Pool 0x24 Bank-B ring size in MiB (default 64)
  --pull-mb 1..16       Target MiB per 0x94F2 PULL DMA transfer (default 8; 16 for N-RAW 8.3K60)
  --pull-bytes N        Exact byte override per 0x94F2 PULL (1..16777216; overrides --pull-mb)
  --timeout-ms N        Camera PULL idle wait timeout in ms (1..100, default 100)
  --ssd-free-gb N       Free-space GiB reported to Gate 3 STATFS (0 = auto statfs, fallback 1024)
  --pipe-ffmpeg CMD     Pipe raw elementary stream (ELEM_PKT) to an FFmpeg command (alias: --proxy-pipe)
  --stdout              Write raw elementary stream (ELEM_PKT) bytes to stdout (diagnostics go to stderr)
  --pipe-container      Also tee non-sidecar container WRITE_DATA chunks to --pipe-ffmpeg / --stdout
  --direct-io           Hint F_NOCACHE on macOS for sustained NVMe throughput without page-cache stalls
  --sha256              Compute SHA-256 digest of each finalized file on CLOSE
  --duration DUR        Stop cleanly after DUR (0 = run until Ctrl-C / SIGINT or --stop-on-close)
  --stop-on-close       Exit cleanly once recording closes and ring drains idle
  --max-files N         Exit cleanly after N movie files close (0 = unlimited)

Preflight, Thermal & Bitrate Safety Flags:
  --bitrate-check       Verify Z 8 USB link speed (10 Gbps / 5 Gbps / 480 Mbps) vs Z 8 codecs
                        (runs standalone when neither --out nor --stdout/--pipe-ffmpeg is given)
  --codec SLUG          Check a specific Z 8 codec (h265-4k30|h265-4k60|h265-8k30|prores-4k30|
                        prores-4k60|prores-raw-4k60|nraw-4k60|nraw-8k30-norm|nraw-8k30-high|
                        nraw-8k60-norm|nraw-8k60-high)
  --target-mbps F       Check an explicit target bitrate in Mbps against the USB link ceiling
  --link-speed SPEC     Link speed source for bitrate check: auto (live DSTS/0xD10C) | 10g | 5g | hs
  --ignore-bitrate      Warn instead of aborting recording if bitrate check fails
  --max-temp-c F        Thermal ceiling before Shooting-Priority wakeup (default 58.0 C)
  --force-thermal       Bypass thermal ceiling check (unsafe; explicit opt-in only)
  --keep-awake          Opt out of mandatory WithUSBPrioPreserve auto-cool Transfer Priority restore
  --cool-on-exit        Enter cool Transfer Priority on exit even if camera started in Shooting mode
  --json                Output structured JSON summary to stdout (mutually exclusive with --stdout)
`)
}

func cmdZ8USBRec(a *app.App, args []string, _ bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8USBRecUsage()
		return 0
	}
	switch args[0] {
	case "status":
		return cmdZ8USBRecStatus(a, args[1:])
	case "bitrate-check":
		return cmdZ8USBRecBitrateCheck(a, args[1:])
	case "disarm":
		return cmdZ8USBRecDisarm(a, args[1:])
	case "record":
		return cmdZ8USBRecRun(a, args[1:])
	default:
		if strings.HasPrefix(args[0], "-") {
			return cmdZ8USBRecRun(a, args)
		}
		fmt.Fprintf(os.Stderr, "unknown z8 usb-rec subcommand %q (want record|status|bitrate-check|disarm|help)\n", args[0])
		return 2
	}
}

func printUSBRecBitrateHuman(w io.Writer, rep *z8.USBRecBitrateReport) {
	if rep == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 USB Recording Link & Bitrate Check\n")
	fmt.Fprintf(w, "  Link Speed  : %s (source=%s, ceiling=%.0f MB/s, safe_80pct=%.0f MB/s)\n",
		rep.Link.Label, rep.Link.Source, rep.Link.BulkCeilingMBs, rep.Link.SafeBudgetMBs)
	if rep.Link.DSTS != 0 {
		fmt.Fprintf(w, "  DWC3 DSTS   : 0x%08x (CONNECTSPD=%d, PTP 0xD10C=%d)\n",
			rep.Link.DSTS, rep.Link.ConnectSpd, rep.Link.PTPUSBSpeed)
	}
	if rep.Link.Note != "" {
		fmt.Fprintf(w, "  Note        : %s\n", rep.Link.Note)
	}
	fmt.Fprintf(w, "  %-18s %-34s %9s %9s %7s  %s\n", "Codec Slug", "Profile", "MB/s", "Mbps", "Util%", "Verdict")
	for _, v := range rep.Verdicts {
		fmt.Fprintf(w, "  %-18s %-34s %9.1f %9.0f %6.1f%%  %-4s (%s)\n",
			v.Codec.Slug, v.Codec.Name, v.Codec.SustainedMB, v.Codec.Mbps, v.UtilPct, v.Status, v.Note)
	}
	fmt.Fprintf(w, "=> %s\n", rep.Summary)
}

func cmdZ8USBRecStatus(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-usb-rec-status", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewUSBRecClient(sess, b)
	hdr, err := cli.Status()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 usb-rec status failed: %v\n", err)
		return 1
	}
	link, _ := z8.ProbeUSBLinkSpeed(sess, b, "auto")
	out := struct {
		Status z8.USBRecPktHdr      `json:"status"`
		Link   *z8.USBLinkSpeedInfo `json:"link,omitempty"`
	}{
		Status: hdr,
		Link:   link,
	}
	if *jsonOut {
		return writeJSONStdout(out)
	}
	fmt.Printf("Nikon Z 8 0x94F2 USB-Rec Status:\n")
	fmt.Printf("  Flags       : 0x%04x (wrap=%v closing=%v cardless=%v shutdown=%v)\n",
		hdr.Flags, hdr.HasWrap(), hdr.HasClosing(), hdr.HasCardless(), hdr.HasShutdown())
	fmt.Printf("  Ring        : fill=%d / %d B  seq=%d  dropped=%d  active_fd=0x%x\n",
		hdr.RingFillBytes, hdr.RingCapBytes, hdr.BatchStartSeq, hdr.DroppedChunks, hdr.ActiveFD)
	fmt.Printf("  Timestamp   : %d us  hdr_crc32=0x%08x\n", hdr.TimestampUS, hdr.HdrCRC32)
	if link != nil {
		fmt.Printf("  USB Link    : %s (source=%s, ceiling=%.0f MB/s)\n", link.Label, link.Source, link.BulkCeilingMBs)
	}
	return 0
}

func cmdZ8USBRecBitrateCheck(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-usb-rec-bitrate-check", flag.ContinueOnError)
	codecSlug := fs.String("codec", "", "target Z 8 codec slug")
	targetMbps := fs.Float64("target-mbps", 0, "explicit target bitrate in Mbps")
	linkSpeed := fs.String("link-speed", "auto", "link speed: auto|10g|5g|hs")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	return runBitrateCheckOnly(a, *codecSlug, *targetMbps, *linkSpeed, *jsonOut)
}

func runBitrateCheckOnly(a *app.App, codecSlug string, targetMbps float64, linkSpeed string, jsonOut bool) int {
	var link *z8.USBLinkSpeedInfo
	var err error
	if ls := strings.TrimSpace(linkSpeed); ls != "" && !strings.EqualFold(ls, "auto") {
		link, err = z8.ParseUSBLinkSpeedOverride(ls)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	} else {
		_, sess, oerr := openZ8Session(a)
		if oerr != nil {
			fmt.Fprintln(os.Stderr, oerr)
			return 1
		}
		defer sess.Close()
		link, err = z8.ProbeUSBLinkSpeed(sess, &cmds.Builder{}, "auto")
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 usb-rec bitrate-check failed: %v\n", err)
			return 1
		}
	}
	rep, err := z8.EvaluateUSBRecBitrate(link, codecSlug, targetMbps)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 usb-rec bitrate-check: %v\n", err)
		return 2
	}
	if jsonOut {
		if rc := writeJSONStdout(rep); rc != 0 {
			return rc
		}
	} else {
		printUSBRecBitrateHuman(os.Stdout, rep)
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func cmdZ8USBRecDisarm(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-usb-rec-disarm", flag.ContinueOnError)
	force := fs.Bool("force", false, "force abort disarm (P2=1)")
	keepAppMode := fs.Bool("keep-app-mode", false, "do not send 0x9435(0) after disarm")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewUSBRecClient(sess, b)
	hdr, err := cli.Disarm(*force)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 usb-rec disarm failed: %v\n", err)
		return 1
	}
	appModeCleared := false
	if !*keepAppMode {
		appOff := b.Raw(z8.OpChangeAppMode, []uint32{0}, nil)
		appOff.Danger = false
		if cr, cerr := sess.Exec(appOff); cerr == nil && cr.OK {
			appModeCleared = true
		}
	}
	if *jsonOut {
		return writeJSONStdout(struct {
			Disarmed       bool            `json:"disarmed"`
			Force          bool            `json:"force"`
			AppModeCleared bool            `json:"app_mode_cleared"`
			FinalStatus    z8.USBRecPktHdr `json:"final_status"`
		}{
			Disarmed:       true,
			Force:          *force,
			AppModeCleared: appModeCleared,
			FinalStatus:    hdr,
		})
	}
	fmt.Printf("=> OK 0x94F2 DISARM (force=%v, app_mode_cleared=%v, dropped=%d, seq=%d)\n",
		*force, appModeCleared, hdr.DroppedChunks, hdr.BatchStartSeq)
	return 0
}

// splitCommandArgs splits a command string into argv tokens supporting single
// quotes, double quotes, and backslash escapes without invoking a shell.
func splitCommandArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			inToken = true
			escaped = false
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
			inToken = true
			continue
		}
		if inDouble {
			switch ch {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(ch)
			}
			inToken = true
			continue
		}
		switch ch {
		case '\\':
			escaped = true
			inToken = true
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case ' ', '\t', '\n', '\r':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if escaped || inSingle || inDouble {
		return nil, errors.New("unterminated quote or escape in --pipe-ffmpeg command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, errors.New("empty --pipe-ffmpeg command")
	}
	// Convenience: "--pipe-ffmpeg ffmpeg" uses safe null-sink monitor args by default.
	if len(args) == 1 {
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(args[0]), ".exe"))
		if base == "ffmpeg" {
			args = append(args, "-hide_banner", "-loglevel", "warning", "-i", "pipe:0", "-f", "null", "-")
		}
	}
	return args, nil
}

func cmdZ8USBRecRun(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-usb-rec", flag.ContinueOnError)
	outDir := fs.String("out", "", "output directory for .MOV/.MP4/.NEV + .ZLG/.GCSV files")
	modeStr := fs.String("mode", "tee", "recording mode: tee|cardless")
	cardless := fs.Bool("cardless", false, "shorthand for --mode cardless (3 card-less interlocks)")
	ringMB := fs.Uint("ring-mb", uint(z8.USBRecDefaultRingMB), "Pool 0x24 ring size in MiB (32 or 64)")
	pullMB := fs.Uint("pull-mb", 8, "PULL transfer size in MiB (1..16)")
	pullBytesFlag := fs.Uint("pull-bytes", 0, "exact PULL transfer size in bytes (1..16777216; overrides --pull-mb)")
	timeoutMs := fs.Uint("timeout-ms", uint(z8.USBRecDefaultTimeoutMs), "camera PULL idle wait timeout in ms (1..100)")
	ssdFreeGB := fs.Uint("ssd-free-gb", 0, "reported SSD free GiB for Gate 3 STATFS (0 = auto)")
	pipeFFmpeg := fs.String("pipe-ffmpeg", "", "pipe elementary stream (ELEM_PKT) to FFmpeg command")
	proxyPipe := fs.String("proxy-pipe", "", "alias for --pipe-ffmpeg")
	toStdout := fs.Bool("stdout", false, "write raw elementary stream (ELEM_PKT) to stdout")
	pipeContainer := fs.Bool("pipe-container", false, "also tee non-sidecar container WRITE_DATA to --pipe-ffmpeg/--stdout")
	directIO := fs.Bool("direct-io", false, "hint F_NOCACHE on macOS for sustained NVMe writes")
	computeSHA256 := fs.Bool("sha256", false, "compute SHA-256 of each closed file")
	duration := fs.Duration("duration", 0, "stop recording after duration (0 = until SIGINT or --stop-on-close)")
	stopOnClose := fs.Bool("stop-on-close", false, "exit cleanly once recording closes and ring drains")
	maxFiles := fs.Int("max-files", 0, "exit cleanly after N movie files close (0 = unlimited)")

	bitrateCheck := fs.Bool("bitrate-check", false, "check Z 8 USB link speed against codec bitrates")
	codecSlug := fs.String("codec", "", "target Z 8 codec slug for bitrate check")
	targetMbps := fs.Float64("target-mbps", 0, "explicit target bitrate in Mbps for bitrate check")
	linkSpeed := fs.String("link-speed", "auto", "link speed for bitrate check: auto|10g|5g|hs")
	ignoreBitrate := fs.Bool("ignore-bitrate", false, "warn instead of aborting recording if bitrate check fails")

	maxTempC := fs.Float64("max-temp-c", z8.DefaultUSBMaxTempC, "thermal ceiling before Shooting wakeup")
	forceThermal := fs.Bool("force-thermal", false, "bypass thermal ceiling check (unsafe)")
	keepAwake := fs.Bool("keep-awake", false, "opt out of WithUSBPrioPreserve auto-cool restore on exit")
	coolOnExit := fs.Bool("cool-on-exit", false, "enter cool Transfer Priority on exit even if started in Shooting mode")
	jsonOut := fs.Bool("json", false, "output structured JSON summary")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected positional args %v (run 'nknopen z8 usb-rec help')\n", fs.Args())
		return 2
	}

	pipeCmdStr := strings.TrimSpace(*pipeFFmpeg)
	if alt := strings.TrimSpace(*proxyPipe); alt != "" {
		if pipeCmdStr != "" && pipeCmdStr != alt {
			fmt.Fprintln(os.Stderr, "cannot specify both --pipe-ffmpeg and --proxy-pipe with different commands")
			return 2
		}
		pipeCmdStr = alt
	}

	// Standalone --bitrate-check when no recording/streaming sink is specified.
	if *bitrateCheck && strings.TrimSpace(*outDir) == "" && !*toStdout && pipeCmdStr == "" {
		return runBitrateCheckOnly(a, *codecSlug, *targetMbps, *linkSpeed, *jsonOut)
	}

	if *toStdout && *jsonOut {
		fmt.Fprintln(os.Stderr, "cannot combine --stdout with --json (both write to stdout)")
		return 2
	}
	if strings.TrimSpace(*outDir) == "" && !*toStdout && pipeCmdStr == "" {
		fmt.Fprintln(os.Stderr, "z8 usb-rec requires --out <dir>, --stdout, --pipe-ffmpeg <cmd>, or --bitrate-check")
		return 2
	}

	modeExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "mode" {
			modeExplicit = true
		}
	})
	mode, err := z8.ParseUSBRecMode(*modeStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *cardless {
		if modeExplicit && mode == z8.USBRecModeCardTee {
			fmt.Fprintln(os.Stderr, "conflicting flags: --mode tee cannot be combined with --cardless")
			return 2
		}
		mode = z8.USBRecModeCardless
	}
	if *ringMB != uint(z8.USBRecMinRingMB) && *ringMB != uint(z8.USBRecMaxRingMB) {
		fmt.Fprintf(os.Stderr, "invalid --ring-mb %d (want 32 or 64)\n", *ringMB)
		return 2
	}
	var pullBytes uint32
	if *pullBytesFlag > 0 {
		if *pullBytesFlag > uint(z8.USBRecMaxPullBytes) {
			fmt.Fprintf(os.Stderr, "invalid --pull-bytes %d (max %d = 16 MiB)\n", *pullBytesFlag, z8.USBRecMaxPullBytes)
			return 2
		}
		pullBytes = uint32(*pullBytesFlag)
	} else {
		if *pullMB < 1 || *pullMB > 16 {
			fmt.Fprintf(os.Stderr, "invalid --pull-mb %d (want 1..16)\n", *pullMB)
			return 2
		}
		pullBytes = uint32(*pullMB) * 1024 * 1024
	}
	if *timeoutMs < 1 || *timeoutMs > uint(z8.USBRecMaxTimeoutMs) {
		fmt.Fprintf(os.Stderr, "invalid --timeout-ms %d (want 1..%d)\n", *timeoutMs, z8.USBRecMaxTimeoutMs)
		return 2
	}
	if *maxFiles < 0 {
		fmt.Fprintf(os.Stderr, "invalid --max-files %d (must be >= 0)\n", *maxFiles)
		return 2
	}
	if *duration < 0 {
		fmt.Fprintf(os.Stderr, "invalid --duration %s (must be >= 0)\n", *duration)
		return 2
	}
	if *targetMbps < 0 {
		fmt.Fprintf(os.Stderr, "invalid --target-mbps %.2f (must be >= 0)\n", *targetMbps)
		return 2
	}
	if ls := strings.TrimSpace(*linkSpeed); ls != "" && !strings.EqualFold(ls, "auto") {
		if _, lerr := z8.ParseUSBLinkSpeedOverride(ls); lerr != nil {
			fmt.Fprintln(os.Stderr, lerr)
			return 2
		}
	}

	var pipeArgv []string
	if pipeCmdStr != "" {
		pipeArgv, err = splitCommandArgs(pipeCmdStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --pipe-ffmpeg: %v\n", err)
			return 2
		}
	}

	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	// Set up optional elementary stream writer (--stdout and/or --pipe-ffmpeg).
	var elemWriters []io.Writer
	if *toStdout {
		elemWriters = append(elemWriters, usbRecStdout)
	}
	var pipeCmd *exec.Cmd
	var pipeStdin io.WriteCloser
	if len(pipeArgv) > 0 {
		pipeCmd = exec.Command(pipeArgv[0], pipeArgv[1:]...)
		pipeCmd.Stderr = os.Stderr
		pipeCmd.Stdout = os.Stderr
		pipeStdin, err = pipeCmd.StdinPipe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 usb-rec --pipe-ffmpeg stdin pipe failed: %v\n", err)
			return 1
		}
		if err := pipeCmd.Start(); err != nil {
			_ = pipeStdin.Close()
			fmt.Fprintf(os.Stderr, "z8 usb-rec --pipe-ffmpeg start %q failed: %v\n", pipeArgv[0], err)
			return 1
		}
		elemWriters = append(elemWriters, pipeStdin)
	}
	var elemWriter io.Writer
	switch len(elemWriters) {
	case 1:
		elemWriter = elemWriters[0]
	case 2:
		elemWriter = io.MultiWriter(elemWriters...)
	}

	ctx, cancel := usbRecSignalContext()
	defer cancel()

	var progress io.Writer
	if !*jsonOut {
		progress = os.Stderr
	}

	res, runErr := z8.RunUSBRec(ctx, sess, &cmds.Builder{}, z8.USBRecOptions{
		OutDir:            strings.TrimSpace(*outDir),
		Mode:              mode,
		RingMB:            uint32(*ringMB),
		PullBytes:         pullBytes,
		PullTimeoutMs:     uint32(*timeoutMs),
		SSDFreeGB:         uint32(*ssdFreeGB),
		ElemStream:        elemWriter != nil,
		ElemWriter:        elemWriter,
		PipeContainer:     *pipeContainer,
		DirectIO:          *directIO,
		ComputeSHA256:     *computeSHA256,
		Duration:          *duration,
		StopOnClose:       *stopOnClose,
		MaxFiles:          *maxFiles,
		KeepAwake:         *keepAwake,
		ForceCoolOnExit:   *coolOnExit,
		MaxTempC:          *maxTempC,
		ForceThermal:      *forceThermal,
		PrioVerifyTimeout: usbPrioPreserveOpts.VerifyTimeout,
		PrioPollInterval:  usbPrioPreserveOpts.PollInterval,
		BitrateCheck:      *bitrateCheck,
		LinkSpeedOverride: *linkSpeed,
		CodecProfile:      *codecSlug,
		TargetMbps:        *targetMbps,
		IgnoreBitrateErr:  *ignoreBitrate,
		Progress:          progress,
	})

	// Close --pipe-ffmpeg stdin cleanly AFTER RunUSBRec has drained all records,
	// then wait for FFmpeg to finalize its container/sink before returning.
	var pipeWaitErr error
	if pipeStdin != nil {
		_ = pipeStdin.Close()
		pipeWaitErr = pipeCmd.Wait()
	}
	if runErr == nil && pipeWaitErr != nil {
		runErr = fmt.Errorf("--pipe-ffmpeg exited with error: %w", pipeWaitErr)
	}

	if *jsonOut && res != nil {
		_ = writeJSONStdout(res)
	}
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "z8 usb-rec failed: %v\n", runErr)
		return 1
	}
	if !*jsonOut && !*toStdout && res != nil {
		fmt.Fprintf(os.Stderr, "=> OK z8 usb-rec (%s, mode=%s): %.2fs  payload=%d B (%.2f MB/s)  files=%d  elem_pkts=%d (%d B)  flush_acks=%d  dropped=%d  disarmed=%v\n",
			res.StopReason, res.Mode, res.ElapsedSec, res.PayloadBytes, res.ThroughputMBs,
			len(res.Files), res.ElemPackets, res.ElemBytes, res.FlushAcksSent, res.DroppedChunks, res.Disarmed)
		for _, f := range res.Files {
			fmt.Fprintf(os.Stderr, "   file fd=0x%x %s -> %s (%d B, writes=%d, seek_patches=%d, fsync=%v, flush_ack=%v)\n",
				f.FD, f.CameraPath, f.LocalPath, f.FinalSize, f.WriteOps, f.SeekPatches, f.Synced, f.FlushAcked)
		}
	}
	return 0
}
