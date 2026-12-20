// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommands for Nikon Z 8 (v3.12) Cool-Idle USB Transfer
// Priority vs. Shooting mode control:
//   - nknopen z8 usb-prio status [--json]
//   - nknopen z8 usb-prio transfer [--hold] [--duration 0s] [--target-temp-c 0] [--interval 5s] [--json]
//   - nknopen z8 usb-prio shooting [--max-temp-c 58.0] [--force-thermal] [--lv-fallback] [--json]
//   - nknopen z8 usb-prio hold-maint [--duration 60s] [--target-temp-c 42.0] [--interval 3s] [--json]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/transport"
	"nknopen/internal/z8"
)

// openZ8Session indirection lets CLI unit tests inject mock PTP transports
// without touching live USB hardware or main.go.
var openZ8Session = openSession

// usbPrioPreserveOpts defaults to stdlib timeouts and stderr reporting so
// --json stdout payloads stay pristine; tests may tighten PollInterval/VerifyTimeout.
var usbPrioPreserveOpts = z8.USBPrioPreserveOptions{
	Progress: os.Stderr,
}

// preserveUSBPrio wraps 0xF001/0xF002 maintenance commands so cameras parked
// in cool Transfer Priority (mode=="transfer") automatically return to cool
// Transfer Priority on exit (unless --keep-awake or --no-auto-maint is set).
func preserveUSBPrio(sess transport.Session, b *cmds.Builder, autoMaint, keepAwake bool) (func() *z8.USBPrioPreserveOutcome, *z8.USBPrioPreserveOutcome) {
	opts := usbPrioPreserveOpts
	opts.KeepAwake = keepAwake || !autoMaint
	return z8.PreserveTransferPriority(sess, b, opts)
}

func printZ8USBPrioUsage() {
	fmt.Print(`nknopen z8 usb-prio -- Nikon Z 8 (v3.12) Cool-Idle USB Transfer-Priority & Thermal Control

Subcommands:
  z8 usb-prio status [--no-maint-fallback] [--json]
      Read current USB mode (transfer|sensor-off|shooting), sys_mode, AppSubState, Host LV, 4-zone temperatures,
      native overheat warning levels, and battery/USB-PD telemetry (zero-0xF001 when NKNPROBE.BIN is loaded)
  z8 usb-prio transfer [--hold] [--duration 0s] [--target-temp-c 0] [--interval 5s] [--timeout 4s] [--json]
      Stop host LiveView (0x9202) and enter Nikon native USB Upload/Transfer Priority (App 0x00200019, sys_mode=1,
      IMX609 + SLVS-EC powered down). Pass --hold to keep a lightweight zero-0xF001 keepalive session open while
      cooling so Nikon's c3 Standby Timer does not suspend SC2007 (0xe00002ed)
  z8 usb-prio shooting [--max-temp-c 58.0] [--force-thermal] [--lv-fallback] [--timeout 4s] [--json]
      Check 4-zone thermal ceiling FIRST (refuses wakeup at >= 58.0 C or native warning >= 1 unless --force-thermal),
      then wake camera back to Shooting/LiveView (sys_mode=2) via pure-PTP 0xF094(1,0)
  z8 usb-prio hold-maint [--duration 60s] [--target-temp-c 42.0] [--interval 3s] [--json]
      Pure stock Nikon PTP cool-idle hold (0xF001 AreaOpen -> IMX609 OFF -> 0xF271 temp poll -> defer 0xF002 close).
      Zero RAM writes; works on completely stock retail Z 8 without NKNMOD/NKNPROBE

Auto-Cool Preservation:
  0xF001/0xF002 diagnostic commands (z8 errlog, assertlog, dump-safe, versions, thermal, battery-history,
  wireless-*, region-*, raw-buf, raw-pull, subbus-read, dgo-status, dgo-probe, card-dump) automatically detect
  Transfer Priority zero-0xF001 via NKNPROBE and restore it on exit; pass --keep-awake to stay in shooting mode.
`)
}

func cmdZ8USBPrio(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8USBPrioUsage()
		return 0
	}
	switch args[0] {
	case "status":
		return cmdZ8USBPrioStatus(a, args[1:], autoMaint)
	case "transfer":
		return cmdZ8USBPrioTransfer(a, args[1:])
	case "shooting":
		return cmdZ8USBPrioShooting(a, args[1:])
	case "hold-maint":
		return cmdZ8USBPrioHoldMaint(a, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 usb-prio subcommand %q (want status|transfer|shooting|hold-maint)\n", args[0])
		return 2
	}
}

func printZ8USBPrioStatusHuman(st *z8.Z8USBPrioStatus) {
	if st == nil {
		return
	}
	fmt.Printf("Nikon Z 8 USB Priority Status (%s)\n", st.CapturedAt)
	fmt.Printf("  Mode / Sensor : mode=%s  sensor_active=%v  host_lv=%d  native_ptp=%v\n",
		st.Mode, st.SensorActive, st.HostLiveView, st.NativePTP)
	if st.NativePTP {
		fmt.Printf("  RTOS State    : sys_mode=%d  app_id=%d  app_sub=%d  app_mode=%d  usb_conn=%v  trig=%d  req=%d  gate=0x%x\n",
			st.SysMode, st.AppID, st.AppSubState, st.AppMode, st.USBConnected, st.UploadTrig, st.UploadReq, st.UploadGate)
	}
	t := st.Thermal
	if t.Valid {
		fmt.Printf("  Thermal (%s): CMOS=%.2f C  Main=%.2f C  CFX=%.2f C  Wifi=%.2f C  Max=%.2f C\n",
			t.Source, t.CMOSC, t.MainC, t.CFXC, t.WifiC, t.MaxC)
		fmt.Printf("  Overheat Warn : body_still=%d  body_vid=%d  cfx_std=%d  cfx_vid=%d  hot_card=%v\n",
			t.BodyStillWarn, t.BodyVideoWarn, t.CFXStdWarn, t.CFXVidWarn, t.HotCardIcon)
	} else {
		fmt.Printf("  Thermal       : unavailable (source=%s)\n", t.Source)
	}
	if t.BatteryValid {
		if t.BatteryMV > 0 {
			fmt.Printf("  Power / Batt  : %d%%  %d mV  pack=%d C  usb_pd=%v (%d mV / %d mA)\n",
				t.BatteryPct, t.BatteryMV, t.BatteryTempC, t.PDActive, t.PDMV, t.PDMA)
		} else {
			fmt.Printf("  Power / Batt  : %d%% (PTP 0x5001)\n", t.BatteryPct)
		}
	}
}

func writeJSONStdout(v any) int {
	enc, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "json marshal failed: %v\n", err)
		return 1
	}
	fmt.Println(string(enc))
	return 0
}

func cmdZ8USBPrioStatus(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-usb-prio-status", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output structured JSON")
	noMaintFallback := fs.Bool("no-maint-fallback", false, "skip 0xF001/0xF271 fallback if NKNPROBE is absent")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	st, err := z8.ReadUSBPrioStatus(sess, &cmds.Builder{}, autoMaint && !*noMaintFallback)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 usb-prio status failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeJSONStdout(st)
	}
	printZ8USBPrioStatusHuman(st)
	return 0
}

func cmdZ8USBPrioTransfer(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-usb-prio-transfer", flag.ContinueOnError)
	hold := fs.Bool("hold", false, "keep session open with lightweight keepalive cooling polls")
	duration := fs.Duration("duration", 0, "optional hold duration (with --hold, 0 = until target-temp or Ctrl-C)")
	targetTemp := fs.Float64("target-temp-c", 0, "optional target max temp in C to stop --hold (0 = disabled)")
	interval := fs.Duration("interval", 5*time.Second, "poll interval during --hold")
	timeout := fs.Duration("timeout", z8.DefaultUSBPrioTimeout, "transition verify timeout")
	jsonOut := fs.Bool("json", false, "output structured JSON")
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
	if *hold || *duration > 0 || *targetTemp > 0 {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		var prog *os.File
		if !*jsonOut {
			prog = os.Stdout
		}
		hRes, err := z8.HoldTransferCool(ctx, sess, b, z8.USBPrioHoldOptions{
			Duration:     *duration,
			TargetTempC:  *targetTemp,
			PollInterval: *interval,
			Progress:     prog,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 usb-prio transfer --hold failed: %v\n", err)
			return 1
		}
		if *jsonOut {
			return writeJSONStdout(hRes)
		}
		fmt.Printf("=> OK cool-idle hold ended (%s): %.1fs  %.2f C -> %.2f C (delta %+.2f C, rate %+.2f C/min)\n",
			hRes.StopReason, hRes.ElapsedSec, hRes.StartMaxC, hRes.EndMaxC, hRes.DeltaC, hRes.CoolingRateCMin)
		return 0
	}

	res, err := z8.SetUSBPrioTransfer(sess, b, z8.USBPrioOptions{
		VerifyTimeout: *timeout,
	})
	if err != nil {
		if *jsonOut && res != nil {
			_ = writeJSONStdout(res)
		}
		fmt.Fprintf(os.Stderr, "z8 usb-prio transfer failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeJSONStdout(res)
	}
	fmt.Printf("=> OK USB Transfer Priority active (%s, already=%v, stopped_host_lv=%v, %d ms)\n",
		res.Method, res.AlreadyInMode, res.StoppedHostLV, res.ElapsedMs)
	printZ8USBPrioStatusHuman(res.After)
	return 0
}

func cmdZ8USBPrioShooting(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-usb-prio-shooting", flag.ContinueOnError)
	maxTemp := fs.Float64("max-temp-c", z8.DefaultUSBMaxTempC, "refuse to wake sensor at or above this C threshold")
	forceThermal := fs.Bool("force-thermal", false, "bypass thermal refusal ceiling (use with caution)")
	lvFallback := fs.Bool("lv-fallback", true, "fall back to 0x9201+0x9202 pulse if 0xF094(1,0) does not wake sys_mode")
	timeout := fs.Duration("timeout", z8.DefaultUSBPrioTimeout, "transition verify timeout")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	res, err := z8.SetUSBPrioShooting(sess, &cmds.Builder{}, z8.USBPrioOptions{
		MaxTempC:              *maxTemp,
		ForceThermal:          *forceThermal,
		AllowLiveViewFallback: *lvFallback,
		VerifyTimeout:         *timeout,
	})
	if err != nil {
		if *jsonOut && res != nil {
			_ = writeJSONStdout(res)
		}
		fmt.Fprintf(os.Stderr, "z8 usb-prio shooting failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeJSONStdout(res)
	}
	fmt.Printf("=> OK USB Shooting mode active (%s, already=%v, %d ms)\n",
		res.Method, res.AlreadyInMode, res.ElapsedMs)
	printZ8USBPrioStatusHuman(res.After)
	return 0
}

func cmdZ8USBPrioHoldMaint(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-usb-prio-hold-maint", flag.ContinueOnError)
	duration := fs.Duration("duration", 60*time.Second, "hold duration (0 = until target-temp or Ctrl-C)")
	targetTemp := fs.Float64("target-temp-c", 42.0, "stop early once max temp <= C (0 = disabled)")
	interval := fs.Duration("interval", 3*time.Second, "0xF271 poll interval")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var prog *os.File
	if !*jsonOut {
		prog = os.Stdout
	}
	res, err := z8.HoldCoolMaint(ctx, sess, &cmds.Builder{}, z8.USBPrioHoldOptions{
		Duration:     *duration,
		TargetTempC:  *targetTemp,
		PollInterval: *interval,
		Progress:     prog,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 usb-prio hold-maint failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeJSONStdout(res)
	}
	fmt.Printf("=> OK pure-PTP 0xF001 cool hold ended (%s): %.1fs  %.2f C -> %.2f C (delta %+.2f C, rate %+.2f C/min)\n",
		res.StopReason, res.ElapsedSec, res.StartMaxC, res.EndMaxC, res.DeltaC, res.CoolingRateCMin)
	return 0
}
