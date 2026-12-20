// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommands for Nikon Z 8 (v3.12) USB Auto-Debug, Remote
// NKNMOD Control, Card Filesystem Bridge, OSD Screen Grab, and Automated Live
// Regression Runner:
//   - nknopen z8 debug attach
//   - nknopen z8 debug mod get|set|action|snapshot
//   - nknopen z8 debug fs ls|pull|push|rm|mkdir
//   - nknopen z8 debug osd-grab
//   - nknopen z8 debug autotest
package main

import (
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
	"nknopen/internal/transport"
	"nknopen/internal/z8"
)

func printZ8DebugUsage() {
	fmt.Print(`nknopen z8 debug -- Nikon Z 8 (v3.12) USB auto-debug, remote NKNMOD control, card FS bridge, OSD grab & live autotest

Subcommands:
  z8 debug attach [--wait] [--watch] [--interval 500ms] [--sync-ota DIR] [--slot A|B] [--out-dir DIR] [--json]
      Auto-attach over USB (auto-loading NKNPROBE.BIN if needed), optional OTA sync, instant health/audit/crash/NKDL
      telemetry, and live --watch loop with auto-reconnect and automatic LIVE_CTX + NKCR anomaly dumps
  z8 debug mod get [--json]
      Read live 256 B NKNMOD control state, counters, OSD geometry, and active NKNC settings (CMD 29)
  z8 debug mod set <key=val>... [--ephemeral] [--reset-first] [--json]
      Set one or more NKNMOD settings by friendly name/alias or raw index 0..53 (CMD 29 SET_KEY / SET_BATCH)
  z8 debug mod keys [--json]
      List all 54 NKNMOD CMD 29 keys (0..47 NKNC body + 48..53 Wave-3/4 virtual keys) and allowed values
  z8 debug mod action <osd-open|osd-close|osd-toggle|osd-nav|reset-still|reset-sensor|reset-all|dump-log|scan|save-cfg|key> [arg] [--json]
      Execute an on-camera NKNMOD control action (CMD 29 ACTION)
  z8 debug mod snapshot <save|restore> [--json]
      Save or restore the live NKNMOD NKNC configuration snapshot in camera RAM
  z8 debug fs ls <cam-dir> [--json]
      List files and directories on the camera card via NKNPROBE FS bridge (CMD 30)
  z8 debug fs pull <cam-path> <local-path>
      Pull a file from the camera card in 60 KiB CRC-verified chunks (CMD 31)
  z8 debug fs push <local-path> <cam-path>
      Push a local file onto the camera card in 60 KiB chunks via SCRATCH (CMD 32)
  z8 debug fs rm <cam-path>
      Delete a file on the camera card (CMD 33 op=0)
  z8 debug fs mkdir <cam-path>
      Create a directory on the camera card (CMD 33 op=1)
  z8 debug osd-grab --out <shot.png> [--open] [--json]
      Grab live Region 9 NKNMOD OSD framebuffer + ABGR CLUT and save as lossless PNG
  z8 debug autotest [--suite all|smoke|still|video|sensor|<csv>] [--out-dir DIR] [--sync-ota DIR] [--slot A|B]
                    [--pull-media] [--no-capture] [--switch-mode] [--movie-ms 1500] [--json]
      Run automated live regression suites with guaranteed RAM-snapshot restore, patch audit & EL1 crash watch
`)
}

func cmdZ8Debug(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8DebugUsage()
		return 0
	}
	switch args[0] {
	case "attach":
		return cmdZ8DebugAttach(a, args[1:], autoMaint)
	case "mod":
		return cmdZ8DebugMod(a, args[1:], autoMaint)
	case "fs":
		return cmdZ8DebugFS(a, args[1:], autoMaint)
	case "osd-grab":
		return cmdZ8DebugOSDGrab(a, args[1:], autoMaint)
	case "autotest":
		return cmdZ8DebugAutoTest(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 debug subcommand %q (run 'nknopen z8 debug help')\n", args[0])
		return 2
	}
}

func parseSlotByteFlag(slot string) (byte, error) {
	s := strings.ToUpper(strings.TrimSpace(slot))
	switch s {
	case "", "AUTO":
		return 0, nil
	case "A", "A:":
		return 'A', nil
	case "B", "B:":
		return 'B', nil
	default:
		return 0, fmt.Errorf("invalid --slot %q (want A, B, or empty for auto)", slot)
	}
}

func openSessionWait(ctx context.Context, a *app.App, wait bool, interval time.Duration) (transport.Transport, transport.Session, error) {
	for {
		t, sess, err := openSession(a)
		if err == nil {
			return t, sess, nil
		}
		if !wait {
			return nil, nil, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

type debugAttachSnapshot struct {
	AttachedAt  string               `json:"attached_at"`
	NativePTP   bool                 `json:"native_ptp"`
	ProbeLoaded bool                 `json:"probe_loaded"`
	OTAPlan     *z8.OTASyncPlan      `json:"ota_plan,omitempty"`
	Health      *z8.HealthReport     `json:"health,omitempty"`
	Audit       *z8.PatchAuditReport `json:"audit,omitempty"`
	CrashRing   *z8.CrashRingReport  `json:"crash_ring,omitempty"`
	ModState    *z8.ModCtlState      `json:"mod_state,omitempty"`
	NKDL        *z8.NKDLReport       `json:"nkdl,omitempty"`
	Warnings    []string             `json:"warnings,omitempty"`
}

func dumpDebugAnomaly(cli *z8.ProbeClient, outDir, reason string) []string {
	if strings.TrimSpace(outDir) == "" {
		outDir = "./z8_debug_dumps"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil
	}
	ts := time.Now().UTC().Format("20060102_150405")
	var saved []string
	if cr, err := cli.ReadCrashRing(); err == nil && cr != nil && len(cr.RawBytes) > 0 {
		p := filepath.Join(outDir, fmt.Sprintf("NKCR_%s_%s.bin", reason, ts))
		if os.WriteFile(p, cr.RawBytes, 0o644) == nil {
			saved = append(saved, p)
		}
	}
	if lc, err := cli.LiveCtxSnap(); err == nil && lc != nil && len(lc.RawBytes) > 0 {
		p := filepath.Join(outDir, fmt.Sprintf("LIVE_CTX_%s_%s.bin", reason, ts))
		if os.WriteFile(p, lc.RawBytes, 0o644) == nil {
			saved = append(saved, p)
		}
	}
	return saved
}

func cmdZ8DebugAttach(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-debug-attach", flag.ContinueOnError)
	waitUSB := fs.Bool("wait", false, "wait for Z 8 USB camera plug-in instead of failing immediately")
	watch := fs.Bool("watch", false, "stay attached, stream new NKDL events, auto-reconnect, and auto-dump on anomalies")
	interval := fs.Duration("interval", 500*time.Millisecond, "poll / reconnect interval (default 500ms)")
	syncOTA := fs.String("sync-ota", "", "optional dist directory to auto-check & stream outdated NKNPROBE/NKNMOD")
	slotStr := fs.String("slot", "", "optional OTA card slot target: A, B, or empty for auto")
	outDir := fs.String("out-dir", "", "output directory for auto-dumped LIVE_CTX.BIN + NKCR on anomalies")
	asJSON := fs.Bool("json", false, "output structured JSON snapshot (single attach)")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"interval": true, "sync-ota": true, "slot": true, "out-dir": true,
	})); err != nil {
		return 2
	}
	slotByte, err := parseSlotByteFlag(*slotStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 debug attach: %v\n", err)
		return 2
	}
	pollInt := *interval
	if pollInt <= 0 {
		pollInt = 500 * time.Millisecond
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shouldWait := *waitUSB || *watch
	attachOnce := func(doOTA bool) (*debugAttachSnapshot, transport.Session, *z8.ProbeClient, error) {
		if shouldWait && !*asJSON {
			fmt.Fprintln(os.Stderr, "[attach] waiting for Nikon Z 8 USB session...")
		}
		_, sess, oerr := openSessionWait(ctx, a, shouldWait, pollInt)
		if oerr != nil {
			return nil, nil, nil, oerr
		}
		b := &cmds.Builder{}
		cli := z8.NewProbeClientMaint(sess, b, autoMaint)
		snap := &debugAttachSnapshot{
			AttachedAt: time.Now().UTC().Format(time.RFC3339),
		}

		if _, ok := cli.ProbeNativePTP(); ok {
			snap.NativePTP = true
			snap.ProbeLoaded = true
		} else {
			if st, serr := cli.ReadStatus(); serr == nil && st != nil {
				snap.ProbeLoaded = st.ProbeLoaded
				if !st.ProbeLoaded {
					if !*asJSON {
						fmt.Fprintln(os.Stderr, "[attach] NKNPROBE.BIN not loaded; auto-loading via CMD_LOAD_PROBE...")
					}
					if _, lerr := cli.LoadProbe(); lerr != nil {
						snap.Warnings = append(snap.Warnings, fmt.Sprintf("auto-load NKNPROBE failed: %v", lerr))
					} else if _, ok2 := cli.ProbeNativePTP(); ok2 {
						snap.NativePTP = true
						snap.ProbeLoaded = true
					}
				}
			}
		}

		if doOTA && strings.TrimSpace(*syncOTA) != "" {
			plan, perr := z8.CheckOTASync(cli, *syncOTA, slotByte)
			if perr != nil {
				snap.Warnings = append(snap.Warnings, fmt.Sprintf("OTA sync check: %v", perr))
			} else {
				snap.OTAPlan = plan
				if !plan.UpToDate() {
					var prog *os.File
					if !*asJSON {
						prog = os.Stderr
					}
					if aerr := z8.ApplyOTASync(cli, plan, prog); aerr != nil {
						snap.Warnings = append(snap.Warnings, fmt.Sprintf("OTA sync apply: %v", aerr))
					}
				}
			}
		}

		if hr, herr := cli.Health(); herr == nil {
			snap.Health = hr
		} else {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("health: %v", herr))
		}
		if ar, aerr := cli.AuditPatches(); aerr == nil {
			snap.Audit = ar
		} else {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("audit: %v", aerr))
		}
		if cr, cerr := cli.ReadCrashRing(); cerr == nil {
			snap.CrashRing = cr
		} else {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("crash-ring: %v", cerr))
		}
		if ms, merr := cli.ModCtlGetAll(); merr == nil {
			snap.ModState = ms
		} else {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("mod-ctl: %v", merr))
		}
		if dl, derr := cli.ReadDiagRing(false); derr == nil {
			snap.NKDL = dl
		} else {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("nkdl: %v", derr))
		}
		return snap, sess, cli, nil
	}

	snap, sess, cli, err := attachOnce(true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 debug attach failed: %v\n", err)
		return 1
	}

	if *asJSON && !*watch {
		defer sess.Close()
		raw, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(raw))
		return 0
	}

	printAttachSnap := func(s *debugAttachSnapshot) {
		fmt.Printf("=== Nikon Z 8 USB Auto-Debug Attached (%s, native_ptp=%v) ===\n", s.AttachedAt, s.NativePTP)
		if s.Health != nil {
			z8.PrintHealthReport(os.Stdout, s.Health)
		}
		if s.Audit != nil {
			z8.PrintPatchAuditReport(os.Stdout, s.Audit)
		}
		if s.CrashRing != nil {
			z8.PrintCrashRingReport(os.Stdout, s.CrashRing)
		}
		if s.ModState != nil {
			z8.PrintModCtlState(os.Stdout, s.ModState)
		}
		if s.NKDL != nil {
			z8.PrintNKDLReport(os.Stdout, s.NKDL, 16)
		}
		for _, w := range s.Warnings {
			fmt.Fprintf(os.Stderr, "[attach warn] %s\n", w)
		}
	}
	printAttachSnap(snap)

	if !*watch {
		_ = sess.Close()
		return 0
	}

	// Continuous watch loop: incremental NKDL streaming, anomaly auto-dump, and auto-reconnect.
	var lastCrash uint32
	var lastPatchFail uint32
	var lastEvtTotal uint32
	if snap.Health != nil {
		lastCrash = snap.Health.NKCRCrashCount
		lastPatchFail = snap.Health.PatchFailCount
		lastEvtTotal = snap.Health.NKDLEvtTotal
	}
	if snap.NKDL != nil {
		lastEvtTotal = snap.NKDL.Header.EvtTotal
	}
	fmt.Printf("\n[watch] streaming telemetry every %s (Ctrl-C to exit)...\n", pollInt)

	for {
		select {
		case <-ctx.Done():
			_ = sess.Close()
			fmt.Println("\n[watch] stopped.")
			return 0
		case <-time.After(pollInt):
		}

		hr, herr := cli.Health()
		if herr != nil {
			fmt.Fprintf(os.Stderr, "[watch] link lost (%v); reconnecting...\n", herr)
			_ = sess.Close()
			newSnap, newSess, newCli, rerr := attachOnce(false)
			if rerr != nil {
				if ctx.Err() != nil {
					return 0
				}
				continue
			}
			sess = newSess
			cli = newCli
			printAttachSnap(newSnap)
			if newSnap.Health != nil {
				lastCrash = newSnap.Health.NKCRCrashCount
				lastPatchFail = newSnap.Health.PatchFailCount
				lastEvtTotal = newSnap.Health.NKDLEvtTotal
			}
			continue
		}

		if hr.NKCRCrashCount > lastCrash {
			fmt.Fprintf(os.Stderr, "[watch] ALERT: NEW EL1 CRASH (%d -> %d) ELR=%s ESR=%s (%s)\n",
				lastCrash, hr.NKCRCrashCount, hr.NKCRLastELRHex, hr.NKCRLastESRHex, hr.NKCRLastESRDesc)
			files := dumpDebugAnomaly(cli, *outDir, "crash")
			if len(files) > 0 {
				fmt.Fprintf(os.Stderr, "[watch] dumped forensics: %s\n", strings.Join(files, ", "))
			}
			lastCrash = hr.NKCRCrashCount
		}
		if hr.PatchFailCount > lastPatchFail {
			fmt.Fprintf(os.Stderr, "[watch] ALERT: PATCH FAIL COUNT INCREASED (%d -> %d)\n", lastPatchFail, hr.PatchFailCount)
			files := dumpDebugAnomaly(cli, *outDir, "patchfail")
			if len(files) > 0 {
				fmt.Fprintf(os.Stderr, "[watch] dumped forensics: %s\n", strings.Join(files, ", "))
			}
			lastPatchFail = hr.PatchFailCount
		}
		if hr.NKDLEvtTotal != lastEvtTotal {
			if dl, derr := cli.ReadDiagRing(false); derr == nil && dl != nil {
				delta := int(hr.NKDLEvtTotal - lastEvtTotal)
				if delta <= 0 || delta > 32 {
					delta = 8
				}
				evs := dl.Events
				if len(evs) > delta {
					evs = evs[len(evs)-delta:]
				}
				for _, e := range evs {
					fmt.Printf("  [%9.3f] %-14s %s\n", float64(e.TimeMs)/1000.0, e.Name, e.Detail)
				}
			}
			lastEvtTotal = hr.NKDLEvtTotal
		}
	}
}

func cmdZ8DebugMod(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8DebugUsage()
		return 0
	}
	switch args[0] {
	case "get":
		fs := flag.NewFlagSet("z8-debug-mod-get", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON state")
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		st, err := cli.ModCtlGetAll()
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug mod get failed: %v\n", err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		z8.PrintModCtlState(os.Stdout, st)
		return 0

	case "set":
		fs := flag.NewFlagSet("z8-debug-mod-set", flag.ContinueOnError)
		ephemeral := fs.Bool("ephemeral", false, "do not persist changes to NKNMOD.CFG (NKNMCTL_F_EPHEMERAL)")
		resetFirst := fs.Bool("reset-first", false, "reset all NKNMOD features before applying batch (NKNMCTL_F_RESET_FIRST)")
		asJSON := fs.Bool("json", false, "output JSON state")
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug mod set <key=val>... [--ephemeral] [--reset-first] [--json]")
			return 2
		}
		pairs := make([]z8.ModCtlPair, 0, fs.NArg())
		for _, tok := range fs.Args() {
			p, _, err := z8.ParseModCtlKeyVal(tok)
			if err != nil {
				fmt.Fprintf(os.Stderr, "z8 debug mod set: %v\n", err)
				return 2
			}
			pairs = append(pairs, p)
		}
		var flags uint16
		if *ephemeral {
			flags |= z8.NKNMCtlFEphemeral
		}
		if *resetFirst {
			flags |= z8.NKNMCtlFResetFirst
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		var st *z8.ModCtlState
		if len(pairs) == 1 && !*resetFirst {
			st, err = cli.ModCtlSetKey(pairs[0].Key, pairs[0].Val, flags)
		} else {
			st, err = cli.ModCtlSetBatch(pairs, flags)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug mod set failed: %v\n", err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		z8.PrintModCtlState(os.Stdout, st)
		return 0

	case "action":
		fs := flag.NewFlagSet("z8-debug-mod-action", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON state")
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() < 1 || fs.NArg() > 2 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug mod action <osd-open|osd-close|osd-toggle|osd-nav|reset-still|reset-sensor|reset-all|dump-log|scan|save-cfg|key> [arg] [--json]")
			return 2
		}
		actArg := ""
		if fs.NArg() == 2 {
			actArg = fs.Arg(1)
		}
		actID, argVal, err := z8.ParseModCtlAction(fs.Arg(0), actArg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug mod action: %v\n", err)
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		st, err := cli.ModCtlAction(actID, argVal)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug mod action failed: %v\n", err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		z8.PrintModCtlState(os.Stdout, st)
		return 0

	case "snapshot":
		fs := flag.NewFlagSet("z8-debug-mod-snapshot", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON state")
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() != 1 || (fs.Arg(0) != "save" && fs.Arg(0) != "restore") {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug mod snapshot <save|restore> [--json]")
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		var st *z8.ModCtlState
		if fs.Arg(0) == "save" {
			st, err = cli.ModCtlSnapshotSave()
		} else {
			st, err = cli.ModCtlSnapshotRestore()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug mod snapshot %s failed: %v\n", fs.Arg(0), err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		fmt.Printf("=> OK mod snapshot %s (snap_valid=%v ephemeral=%v active_patches=%d)\n",
			fs.Arg(0), st.SnapValid, st.Ephemeral, st.ActivePatches)
		return 0

	case "keys":
		fs := flag.NewFlagSet("z8-debug-mod-keys", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON key table")
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(z8.ModCtlKeyTable, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		fmt.Printf("NKNMOD CMD 29 Key Table (%d keys, 0..%d):\n", len(z8.ModCtlKeyTable), len(z8.ModCtlKeyTable)-1)
		fmt.Printf("  %-4s  %-18s  %s\n", "IDX", "NAME", "DESCRIPTION")
		for _, spec := range z8.ModCtlKeyTable {
			fmt.Printf("  %-4d  %-18s  %s\n", spec.Index, spec.Name, spec.Desc)
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown z8 debug mod subcommand %q (want get|set|keys|action|snapshot)\n", args[0])
		return 2
	}
}

func cmdZ8DebugFS(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8DebugUsage()
		return 0
	}
	switch args[0] {
	case "ls":
		fs := flag.NewFlagSet("z8-debug-fs-ls", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON entry list")
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug fs ls <cam-dir> [--json]")
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		ents, err := cli.FSList(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug fs ls failed: %v\n", err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(ents, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		fmt.Printf("Camera Directory %s (%d entries):\n", fs.Arg(0), len(ents))
		for _, e := range ents {
			kind := "FILE"
			if e.IsDir {
				kind = "DIR "
			}
			fmt.Printf("  %s  %10d  %s\n", kind, e.Size, e.Name)
		}
		return 0

	case "pull":
		fs := flag.NewFlagSet("z8-debug-fs-pull", flag.ContinueOnError)
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug fs pull <cam-path> <local-path>")
			return 2
		}
		camPath, localPath := fs.Arg(0), fs.Arg(1)
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		data, err := cli.FSReadFile(camPath, os.Stderr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug fs pull failed: %v\n", err)
			return 1
		}
		if err := writeFileMkdir(localPath, data); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", localPath, err)
			return 1
		}
		fmt.Printf("=> OK Pulled %s -> %s (%d B, CRC-32 verified per chunk)\n", camPath, localPath, len(data))
		return 0

	case "push":
		fs := flag.NewFlagSet("z8-debug-fs-push", flag.ContinueOnError)
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug fs push <local-path> <cam-path>")
			return 2
		}
		localPath, camPath := fs.Arg(0), fs.Arg(1)
		data, err := os.ReadFile(localPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s failed: %v\n", localPath, err)
			return 1
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		if err := cli.FSWriteFile(camPath, data, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug fs push failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK Pushed %s -> %s (%d B)\n", localPath, camPath, len(data))
		return 0

	case "rm":
		fs := flag.NewFlagSet("z8-debug-fs-rm", flag.ContinueOnError)
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug fs rm <cam-path>")
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		if err := cli.FSDelete(fs.Arg(0)); err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug fs rm failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK Deleted %s\n", fs.Arg(0))
		return 0

	case "mkdir":
		fs := flag.NewFlagSet("z8-debug-fs-mkdir", flag.ContinueOnError)
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug fs mkdir <cam-path>")
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
		if err := cli.FSMkdir(fs.Arg(0)); err != nil {
			fmt.Fprintf(os.Stderr, "z8 debug fs mkdir failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK Created directory %s\n", fs.Arg(0))
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown z8 debug fs subcommand %q (want ls|pull|push|rm|mkdir)\n", args[0])
		return 2
	}
}

func cmdZ8DebugOSDGrab(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-debug-osd-grab", flag.ContinueOnError)
	outPath := fs.String("out", "", "output PNG screenshot path (required)")
	openOSD := fs.Bool("open", false, "open OSD menu first if currently closed")
	asJSON := fs.Bool("json", false, "output JSON metadata")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"out": true})); err != nil {
		return 2
	}
	if strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 debug osd-grab --out <shot.png> [--open] [--json]")
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	pngBytes, st, err := cli.GrabOSDToPNG(*openOSD)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 debug osd-grab failed: %v\n", err)
		return 1
	}
	if err := writeFileMkdir(*outPath, pngBytes); err != nil {
		fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outPath, err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(map[string]any{
			"out_path":  *outPath,
			"png_bytes": len(pngBytes),
			"width":     st.OSDW,
			"height":    st.OSDH,
			"stride":    st.OSDStride,
			"fb_va":     st.OSDFBVAHex,
			"fb_slot":   st.OSDFBSlot,
			"osd_open":  st.OSDOpen,
			"tab":       st.ActiveTab,
			"cursor":    st.Cursor,
		}, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("=> OK Grabbed OSD screenshot (%dx%d, stride=%d, fb=%s) -> %s (%d B PNG)\n",
		st.OSDW, st.OSDH, st.OSDStride, st.OSDFBVAHex, *outPath, len(pngBytes))
	return 0
}

func cmdZ8DebugAutoTest(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-debug-autotest", flag.ContinueOnError)
	suite := fs.String("suite", "all", "suite selector: all|smoke|still|video|sensor|<csv>")
	outDir := fs.String("out-dir", "", "optional directory for autotest_report.json & crash forensics")
	syncOTA := fs.String("sync-ota", "", "optional dist directory to OTA-sync outdated modules before testing")
	slotStr := fs.String("slot", "", "optional OTA slot target: A, B, or empty for auto")
	pullMedia := fs.Bool("pull-media", false, "pull newest captured media via PTP and inspect containers in pure Go")
	noCapture := fs.Bool("no-capture", false, "skip live shutter/movie capture triggers (config+audit+health only)")
	switchMode := fs.Bool("switch-mode", false, "auto-switch Still/Movie mode via 0x90C2(1)+0x945C for video suites")
	movieMs := fs.Int("movie-ms", 1500, "movie recording hold duration in ms for video suites")
	asJSON := fs.Bool("json", false, "output structured JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{
		"suite": true, "out-dir": true, "sync-ota": true, "slot": true, "movie-ms": true,
	})); err != nil {
		return 2
	}
	if _, err := z8.ResolveAutoTestSuites(*suite); err != nil {
		fmt.Fprintf(os.Stderr, "z8 debug autotest: %v\n", err)
		return 2
	}
	slotByte, err := parseSlotByteFlag(*slotStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 debug autotest: %v\n", err)
		return 2
	}
	if *movieMs <= 0 {
		fmt.Fprintln(os.Stderr, "--movie-ms must be > 0")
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
	rep, err := z8.RunAutoTest(sess, b, cli, z8.AutoTestOpts{
		Suite:         *suite,
		OutDir:        *outDir,
		SyncOTADir:    *syncOTA,
		OTASlot:       slotByte,
		PullMedia:     *pullMedia,
		NoCapture:     *noCapture,
		SwitchMode:    *switchMode,
		MovieDuration: time.Duration(*movieMs) * time.Millisecond,
		Progress:      prog,
	})
	if *asJSON && rep != nil {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(raw))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 debug autotest failed: %v\n", err)
		return 1
	}
	if !*asJSON {
		z8.PrintAutoTestReport(os.Stdout, rep)
	}
	if !rep.AllPassed {
		return 1
	}
	return 0
}
