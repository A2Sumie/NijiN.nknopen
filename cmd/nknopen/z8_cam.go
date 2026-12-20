// SPDX-License-Identifier: Apache-2.0
// Live Nikon Z8 (v3.12 / stock retail sec2) USB PTP camera control CLI:
// nknopen z8 cam status|set|shoot|burst|af|liveview
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func printZ8CamUsage() {
	fmt.Print(`nknopen z8 cam -- Live Nikon Z8 (v3.12 retail sec2) USB PTP camera control

Subcommands:
  z8 cam status [--host-mode] [--json] [--out F]
      Read live exposure, WB, metering, drive/burst, quality, AF/area/subject, VR & focus position
  z8 cam set [--host-mode] [--mode M|P|A|S] [--iso N] [--shutter 1/250|0.5|2|bulb|time]
      [--aperture 2.8] [--ev -1.0..+1.0] [--wb auto|sunny|cloudy|shade|fluor|incan|flash|natural|kelvin]
      [--kelvin 2500..10000] [--metering matrix|cw|spot|highlight]
      [--drive S|CL|CH|C15|C30|C60|C120|timer] [--cl-fps N] [--ch-fps N] [--burst-count N]
      [--quality jpeg|raw|raw+jpeg] [--raw-comp lossless|he-star|he]
      [--af-mode af-s|af-c|mf] [--af-area pinpoint|single|dyn-s|dyn-m|dyn-l|wide-s|wide-l|wide-c1|wide-c2|3d|auto]
      [--subject off|auto|people|animal|vehicle|birds|airplanes]
      [--vr off|normal|sport] [--mov-vr off|normal|sport|same] [--mov-evr off|on]
  z8 cam shoot [--media card|sdram] [--af] [--partial64] [--out frame.nef] [--timeout-ms N]
      Single still capture via 0x9207 (auto-pulls SDRAM object via 0x941C+0x1009 when --media sdram)
  z8 cam burst [--drive CL|CH|C15|C30|C60|C120] [--duration-ms 1000] [--count N] [--media card|sdram]
      [--grip] [--out-dir DIR]
      Continuous burst via 0x9207(0x10)+0x920C or MC-N10 virtual grip 0x9455..0x9457 (defer-safe stop/release)
  z8 cam af [--drive] [--cancel] [--mf-near N] [--mf-far N] [--area cx,cy]
      [--track x,y] [--track-stop] [--half-press-ms N]
      AF drive, MF step, AF area, subject tracking, and virtual grip half-press continuous AF-C hold (alias: --s1-ms)
  z8 cam liveview [--start] [--stop] [--frame out.jpg] [--no-auto-start] [--meta-json F]
      LiveView control (0x9201/0x9202) and 0x9428 v2.1 header + AF/Subject boxes + JPEG capture
  z8 cam movie [--duration-ms 3000] [--switch-mode] [--restore-still] [--timeout-ms 10000] [--json]
      Live card movie recording via 0x920A StartMovieRecInCard + defer-guaranteed 0x920B EndMovieRecInCard
  z8 cam media ls [--limit 20] [--json]
  z8 cam media pull --handle <hex> --out <file> [--inspect] [--json]
      On-demand standard PTP card media listing (0x1004/0x1007/0x1008) & object pull (0x1009)
`)
}

func cmdZ8Cam(a *app.App, args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8CamUsage()
		return 0
	}
	switch args[0] {
	case "status":
		return cmdZ8CamStatus(a, args[1:])
	case "set":
		return cmdZ8CamSet(a, args[1:])
	case "shoot":
		return cmdZ8CamShoot(a, args[1:])
	case "burst":
		return cmdZ8CamBurst(a, args[1:])
	case "af":
		return cmdZ8CamAF(a, args[1:])
	case "liveview":
		return cmdZ8CamLiveView(a, args[1:])
	case "movie":
		return cmdZ8CamMovie(a, args[1:])
	case "media":
		return cmdZ8CamMedia(a, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 cam subcommand %q (run 'nknopen z8 cam help')\n", args[0])
		return 2
	}
}

func writeFileMkdir(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

func cmdZ8CamStatus(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-cam-status", flag.ContinueOnError)
	hostMode := fs.Bool("host-mode", false, "enable 0x90C2(1) Host Tether Mode before reading properties")
	asJSON := fs.Bool("json", false, "output full JSON status to stdout")
	outFile := fs.String("out", "", "optional JSON file output")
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
	st, err := z8.ReadCameraStatus(sess, b, *hostMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cam status failed: %v\n", err)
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
	fmt.Printf("Nikon Z8 Live Camera Status (%s)\n", st.CapturedAt)
	fmt.Printf("  Exposure : mode=%s  ISO=%d  shutter=%s  aperture=%s  EV=%s\n",
		st.ExposureMode, st.ISO, st.Shutter, st.Aperture, st.ExpComp)
	fmt.Printf("  Color/AE : WB=%s  metering=%s  quality=%s  raw=%s\n",
		st.WB, st.Metering, st.Compression, st.RawComp)
	fmt.Printf("  Drive    : mode=%s  CL=%dfps  CH=%dfps  burst_count=%d\n",
		st.ReleaseMode, st.CLFps, st.CHFps, st.BurstNumber)
	fmt.Printf("  AF       : mode=%s (select=%s)  area=%s  subject=%s  focus_pos=%d\n",
		st.FocusMode, st.StillAfMode, st.AfArea, st.Subject, st.FocusPosition)
	fmt.Printf("  IBIS/VR  : still=%s  movie=%s  mov_eVR=%s  lens_switch=%s  synchro=%s\n",
		st.StillVR, st.MovVR, st.MovEVR, st.LensVR, st.SynchroVR)
	if len(st.ReadErrors) > 0 {
		fmt.Printf("  Notes    : %d property read(s) unavailable in current mode (use --json for details)\n", len(st.ReadErrors))
	}
	if *outFile != "" {
		fmt.Printf("  Saved    : %s\n", *outFile)
	}
	return 0
}

func cmdZ8CamSet(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-cam-set", flag.ContinueOnError)
	hostMode := fs.Bool("host-mode", false, "enable 0x90C2(1) Host Tether Mode before setting properties")
	modeStr := fs.String("mode", "", "exposure mode: M|P|A|S")
	isoVal := fs.Uint("iso", 0, "ISO sensitivity (32..51200)")
	shutterStr := fs.String("shutter", "", "shutter speed: 1/250, 0.5, 2, bulb, time")
	apertureStr := fs.String("aperture", "", "aperture f-number (e.g. 2.8)")
	evStr := fs.String("ev", "", "exposure compensation EV (-5.0..+5.0)")
	wbStr := fs.String("wb", "", "white balance: auto|sunny|cloudy|shade|fluor|incan|flash|natural|kelvin|preset")
	kelvinVal := fs.Uint("kelvin", 0, "color temperature in K (2500..10000)")
	meterStr := fs.String("metering", "", "metering: matrix|cw|spot|highlight")
	driveStr := fs.String("drive", "", "release mode: S|CL|CH|C15|C30|C60|C120|timer")
	clFps := fs.Uint("cl-fps", 0, "CL burst fps (1,2,3,4,5,6,8,10)")
	chFps := fs.Uint("ch-fps", 0, "CH burst fps (10,12,15,20)")
	burstCount := fs.Uint("burst-count", 0, "0x5018 BurstNumber (1..65535)")
	qualStr := fs.String("quality", "", "compression: jpeg|raw|raw+jpeg")
	rawCompStr := fs.String("raw-comp", "", "RAW compression: lossless|he-star|he")
	afModeStr := fs.String("af-mode", "", "AF mode: af-s|af-c|mf")
	afAreaStr := fs.String("af-area", "", "AF area: pinpoint|single|dyn-s|dyn-m|dyn-l|wide-s|wide-l|wide-c1|wide-c2|3d|auto")
	subjectStr := fs.String("subject", "", "subject detection: off|auto|people|animal|vehicle|birds|airplanes")
	vrStr := fs.String("vr", "", "still IBIS/VR: off|normal|sport")
	movVRStr := fs.String("mov-vr", "", "movie IBIS/VR: off|normal|sport|same")
	movEVRStr := fs.String("mov-evr", "", "movie electronic VR: off|on")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg := z8.CameraSettings{HostMode: *hostMode}
	count := 0

	if *modeStr != "" {
		v, err := z8.ParseExposureMode(*modeStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.ExposureMode = &v
		count++
	}
	if *isoVal > 0 {
		if *isoVal < 32 || *isoVal > 51200 {
			fmt.Fprintf(os.Stderr, "invalid --iso %d (valid Z8 still range 32..51200)\n", *isoVal)
			return 2
		}
		v := uint16(*isoVal)
		cfg.ISO = &v
		count++
	}
	if *shutterStr != "" {
		v, err := z8.ParseShutterSpeed(*shutterStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.Shutter = &v
		count++
	}
	if *apertureStr != "" {
		v, err := z8.ParseAperture(*apertureStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.Aperture = &v
		count++
	}
	if *evStr != "" {
		v, err := z8.ParseExpCompEV(*evStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.ExpComp = &v
		count++
	}
	if *wbStr != "" {
		v, err := z8.ParseWhiteBalance(*wbStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.WB = &v
		count++
	}
	if *kelvinVal > 0 {
		if *kelvinVal < 2500 || *kelvinVal > 10000 {
			fmt.Fprintf(os.Stderr, "invalid --kelvin %d (range 2500..10000)\n", *kelvinVal)
			return 2
		}
		v := uint16(*kelvinVal)
		cfg.Kelvin = &v
		count++
	}
	if *meterStr != "" {
		v, err := z8.ParseMetering(*meterStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.Metering = &v
		count++
	}
	if *driveStr != "" {
		v, err := z8.ParseReleaseMode(*driveStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.ReleaseMode = &v
		count++
	}
	if *clFps > 0 {
		v := uint8(*clFps)
		switch v {
		case 1, 2, 3, 4, 5, 6, 8, 10:
		default:
			fmt.Fprintf(os.Stderr, "invalid --cl-fps %d (want 1,2,3,4,5,6,8,10)\n", *clFps)
			return 2
		}
		cfg.CLFps = &v
		count++
	}
	if *chFps > 0 {
		v := uint8(*chFps)
		switch v {
		case 10, 12, 15, 20:
		default:
			fmt.Fprintf(os.Stderr, "invalid --ch-fps %d (want 10,12,15,20)\n", *chFps)
			return 2
		}
		cfg.CHFps = &v
		count++
	}
	if *burstCount > 0 {
		if *burstCount > 65535 {
			fmt.Fprintf(os.Stderr, "invalid --burst-count %d (range 1..65535)\n", *burstCount)
			return 2
		}
		v := uint16(*burstCount)
		cfg.BurstNumber = &v
		count++
	}
	if *qualStr != "" {
		v, err := z8.ParseCompressionSetting(*qualStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.Compression = &v
		count++
	}
	if *rawCompStr != "" {
		v, err := z8.ParseRawCompression(*rawCompStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.RawComp = &v
		count++
	}
	if *afModeStr != "" {
		v, err := z8.ParseAfModeSelect(*afModeStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.AfMode = &v
		count++
	}
	if *afAreaStr != "" {
		v, err := z8.ParseAfAreaMode(*afAreaStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.AfArea = &v
		count++
	}
	if *subjectStr != "" {
		v, err := z8.ParseSubjectDetection(*subjectStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.Subject = &v
		count++
	}
	if *vrStr != "" {
		v, err := z8.ParseStillVR(*vrStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.StillVR = &v
		count++
	}
	if *movVRStr != "" {
		v, err := z8.ParseMovVR(*movVRStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.MovVR = &v
		count++
	}
	if *movEVRStr != "" {
		v, err := z8.ParseMovElectronicVR(*movEVRStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.MovEVR = &v
		count++
	}

	if count == 0 {
		fmt.Fprintln(os.Stderr, "no settings specified (run 'nknopen z8 cam help')")
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	applied, err := z8.ApplyCameraSettings(sess, b, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cam set failed (%d applied): %v\n", len(applied), err)
		return 1
	}
	for _, s := range applied {
		fmt.Printf("  OK %-12s %s (%s) = %s\n", s.Name, s.CodeHex, s.Opcode, s.Value)
	}
	fmt.Printf("=> Applied %d Z8 camera setting(s)\n", len(applied))
	return 0
}

func cmdZ8CamShoot(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-cam-shoot", flag.ContinueOnError)
	hostMode := fs.Bool("host-mode", false, "enable 0x90C2(1) Host Tether Mode first")
	media := fs.String("media", "card", "capture destination: card|sdram")
	withAF := fs.Bool("af", false, "run AF before shutter (p1=-2); default is immediate no-AF (p1=-1)")
	partial64 := fs.Bool("partial64", false, "with --media sdram, fetch via 0x9431 + 0x90C3 instead of 0x1009")
	outFile := fs.String("out", "", "output file path when --media sdram")
	timeoutMs := fs.Int("timeout-ms", 15000, "SDRAM event wait timeout in ms")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	m := strings.ToLower(strings.TrimSpace(*media))
	if m != "card" && m != "sdram" {
		fmt.Fprintf(os.Stderr, "invalid --media %q (want card|sdram)\n", *media)
		return 2
	}
	if !a.ConfirmDangerous(fmt.Sprintf("Trigger Z8 single capture (media=%s, af=%v)", m, *withAF)) {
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
	if *hostMode {
		if err := z8.SetHostMode(sess, b, true); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam shoot host-mode failed: %v\n", err)
			return 1
		}
	}
	res, err := z8.Shoot(sess, b, z8.ShootOptions{
		Media:   m,
		WithAF:  *withAF,
		OutPath: *outFile,
		SDRAMOpts: z8.SDRAMCaptureOptions{
			UsePartial64: *partial64,
			Timeout:      time.Duration(*timeoutMs) * time.Millisecond,
		},
		Progress: os.Stdout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cam shoot failed: %v\n", err)
		return 1
	}
	if res.SDRAM != nil {
		fmt.Printf("=> OK Z8 SDRAM capture: handle=%s bytes=%d (%.2f MiB) format=%s tiff=%v elapsed=%.1fms\n",
			res.SDRAM.ObjectHandleHex, res.SDRAM.ByteLen, float64(res.SDRAM.ByteLen)/(1024.0*1024.0),
			res.SDRAM.FormatHint, res.SDRAM.ValidTIFFHeader, res.SDRAM.ElapsedMs)
		if res.OutPath != "" {
			fmt.Printf("   saved: %s\n", res.OutPath)
		}
	} else {
		fmt.Printf("=> OK Z8 card capture (af=%v)\n", *withAF)
	}
	return 0
}

func cmdZ8CamBurst(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-cam-burst", flag.ContinueOnError)
	hostMode := fs.Bool("host-mode", false, "enable 0x90C2(1) Host Tether Mode first")
	drive := fs.String("drive", "", "continuous drive mode: CL|CH|C15|C30|C60|C120")
	durationMs := fs.Int("duration-ms", 1000, "burst hold duration in ms (0 with --count N uses 0x5018 count)")
	count := fs.Uint("count", 0, "optional 0x5018 BurstNumber (1..65535)")
	media := fs.String("media", "card", "capture destination: card|sdram")
	useGrip := fs.Bool("grip", false, "use MC-N10 virtual grip 0x9455..0x9457 half-press + shutter release hold instead of 0x9207(0x10)+0x920C")
	outDir := fs.String("out-dir", "./z8_burst", "output directory for drained SDRAM frames when --media sdram")
	drainMs := fs.Int("drain-timeout-ms", 15000, "SDRAM drain timeout in ms")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	m := strings.ToLower(strings.TrimSpace(*media))
	if m != "card" && m != "sdram" {
		fmt.Fprintf(os.Stderr, "invalid --media %q (want card|sdram)\n", *media)
		return 2
	}
	if *drive != "" {
		if _, err := z8.ParseReleaseMode(*drive); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	if *durationMs < 0 {
		fmt.Fprintln(os.Stderr, "--duration-ms must be >= 0")
		return 2
	}
	if *count > 65535 {
		fmt.Fprintln(os.Stderr, "--count must be <= 65535")
		return 2
	}
	if !a.ConfirmDangerous(fmt.Sprintf(
		"Trigger Z8 continuous burst (drive=%q duration=%dms count=%d media=%s grip=%v)",
		*drive, *durationMs, *count, m, *useGrip)) {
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
	if *hostMode {
		if err := z8.SetHostMode(sess, b, true); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam burst host-mode failed: %v\n", err)
			return 1
		}
	}
	res, err := z8.RunBurst(sess, b, z8.BurstOptions{
		DriveMode:    *drive,
		Duration:     time.Duration(*durationMs) * time.Millisecond,
		Count:        uint16(*count),
		Media:        m,
		UseGrip:      *useGrip,
		OutDir:       *outDir,
		DrainTimeout: time.Duration(*drainMs) * time.Millisecond,
		Progress:     os.Stdout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cam burst failed: %v\n", err)
		return 1
	}
	fmt.Printf("=> OK Z8 Burst (%s): drive=%q media=%s duration=%dms stopped=%v sdram_frames=%d\n",
		res.Method, res.DriveMode, res.Media, res.DurationMs, res.StoppedOK, len(res.SDRAMFrames))
	return 0
}

func cmdZ8CamAF(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-cam-af", flag.ContinueOnError)
	hostMode := fs.Bool("host-mode", false, "enable 0x90C2(1) Host Tether Mode first")
	drive := fs.Bool("drive", false, "trigger 0x90C1 AfDrive")
	cancel := fs.Bool("cancel", false, "trigger 0x9206 AfDriveCancel")
	mfNear := fs.Uint("mf-near", 0, "drive MF toward closest focus via 0x9204(dir=1, step=1..32767)")
	mfFar := fs.Uint("mf-far", 0, "drive MF toward infinity via 0x9204(dir=2, step=1..32767)")
	areaStr := fs.String("area", "", "set AF area center via 0x9205(cx,cy) as cx,cy")
	trackStr := fs.String("track", "", "start subject tracking via 0x9424(x,y) as x,y")
	trackStop := fs.Bool("track-stop", false, "stop subject tracking via 0x9425")
	halfPressMs := fs.Int("half-press-ms", 0, "virtual grip half-press (AF-C hold) duration in ms (defer-safe release)")
	s1Ms := fs.Int("s1-ms", 0, "legacy alias for --half-press-ms (virtual grip half-press AF-C hold in ms)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *mfNear > 32767 || *mfFar > 32767 {
		fmt.Fprintln(os.Stderr, "--mf-near / --mf-far step must be 1..32767")
		return 2
	}
	if *halfPressMs < 0 || *s1Ms < 0 {
		fmt.Fprintln(os.Stderr, "--half-press-ms / --s1-ms must be >= 0")
		return 2
	}
	if *halfPressMs > 0 && *s1Ms > 0 && *halfPressMs != *s1Ms {
		fmt.Fprintln(os.Stderr, "--half-press-ms and --s1-ms cannot specify conflicting durations")
		return 2
	}
	holdMs := *halfPressMs
	if holdMs == 0 {
		holdMs = *s1Ms
	}
	var areaX, areaY uint32
	if *areaStr != "" {
		var err error
		areaX, areaY, err = z8.ParseXYPair(*areaStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --area: %v\n", err)
			return 2
		}
	}
	var trackX, trackY uint32
	if *trackStr != "" {
		var err error
		trackX, trackY, err = z8.ParseXYPair(*trackStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --track: %v\n", err)
			return 2
		}
	}

	actions := 0
	if *drive {
		actions++
	}
	if *cancel {
		actions++
	}
	if *mfNear > 0 {
		actions++
	}
	if *mfFar > 0 {
		actions++
	}
	if *areaStr != "" {
		actions++
	}
	if *trackStr != "" {
		actions++
	}
	if *trackStop {
		actions++
	}
	if holdMs > 0 {
		actions++
	}
	if actions == 0 {
		fmt.Fprintln(os.Stderr, "no AF/MF action specified (use --drive|--cancel|--mf-near|--mf-far|--area|--track|--track-stop|--half-press-ms)")
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	if *hostMode {
		if err := z8.SetHostMode(sess, b, true); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af host-mode failed: %v\n", err)
			return 1
		}
	}
	if *areaStr != "" {
		if err := z8.ChangeAfArea(sess, b, areaX, areaY); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK 0x9205 ChangeAfArea(%d, %d)\n", areaX, areaY)
	}
	if *trackStr != "" {
		if err := z8.StartSubjectTracking(sess, b, trackX, trackY); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK 0x9424 StartSubjectTracking(%d, %d)\n", trackX, trackY)
	}
	if *trackStop {
		if err := z8.StopSubjectTracking(sess, b); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af failed: %v\n", err)
			return 1
		}
		fmt.Println("=> OK 0x9425 StopSubjectTracking")
	}
	if *mfNear > 0 {
		if err := z8.MfDrive(sess, b, 1, uint32(*mfNear)); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK 0x9204 MfDrive(near, step=%d)\n", *mfNear)
	}
	if *mfFar > 0 {
		if err := z8.MfDrive(sess, b, 2, uint32(*mfFar)); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK 0x9204 MfDrive(far, step=%d)\n", *mfFar)
	}
	if *drive {
		if err := z8.AfDrive(sess, b); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af failed: %v\n", err)
			return 1
		}
		fmt.Println("=> OK 0x90C1 AfDrive")
	}
	if holdMs > 0 {
		if err := z8.RunVirtualGripHold(sess, b, z8.GripBitS1, time.Duration(holdMs)*time.Millisecond, nil); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af half-press hold failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK virtual grip half-press AF-C hold (%dms) & released\n", holdMs)
	}
	if *cancel {
		if err := z8.AfDriveCancel(sess, b); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam af failed: %v\n", err)
			return 1
		}
		fmt.Println("=> OK 0x9206 AfDriveCancel")
	}
	return 0
}

func cmdZ8CamLiveView(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-cam-liveview", flag.ContinueOnError)
	startLV := fs.Bool("start", false, "start LiveView via 0x9201")
	stopLV := fs.Bool("stop", false, "stop LiveView via 0x9202")
	frameOut := fs.String("frame", "", "grab 0x9428 v2.1 LiveView frame and save JPEG to path")
	noAutoStart := fs.Bool("no-auto-start", false, "with --frame, do not auto-call 0x9201/0x9202")
	settleMs := fs.Int("settle-ms", 250, "settle wait ms after 0x9201 before 0x9428")
	metaJSON := fs.String("meta-json", "", "optional JSON path for decoded 0x9428 1,024B header & AF/Subject boxes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*startLV && !*stopLV && *frameOut == "" {
		fmt.Fprintln(os.Stderr, "specify --start, --stop, or --frame <out.jpg>")
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	b := &cmds.Builder{}

	if *startLV {
		if err := z8.StartLiveView(sess, b); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam liveview failed: %v\n", err)
			return 1
		}
		fmt.Println("=> OK 0x9201 StartLiveView")
	}
	if *frameOut != "" {
		autoStart := !*noAutoStart && !*startLV
		res, err := z8.GrabLiveViewFrame(sess, b, autoStart, time.Duration(*settleMs)*time.Millisecond)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam liveview --frame failed: %v\n", err)
			return 1
		}
		if err := writeFileMkdir(*frameOut, res.JPEG); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *frameOut, err)
			return 1
		}
		res.OutFile = *frameOut
		if *metaJSON != "" {
			raw, _ := json.MarshalIndent(res, "", "  ")
			if err := writeFileMkdir(*metaJSON, append(raw, '\n')); err != nil {
				fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *metaJSON, err)
				return 1
			}
		}
		hdr := res.Header
		rollStr := "n/a"
		if !math.IsNaN(hdr.RollDeg) {
			rollStr = fmt.Sprintf("%.2f deg", hdr.RollDeg)
		}
		fmt.Printf("=> 0x9428 LiveViewEx v%d.%d: hdr=%dB jpg=%dB (%dx%d) disp=%dx%d AF(en=%d drv=%d judge=%d boxes=%d pdaf=%d) thermal=%d roll=%s -> %s\n",
			hdr.MajorVersion, hdr.MinorVersion, hdr.HeaderSize, hdr.JPEGPayloadBytes, hdr.JPEGWidth, hdr.JPEGHeight,
			hdr.WholeDisplayWidth, hdr.WholeDisplayHeight, hdr.AFEnabled, hdr.FocusDriving, hdr.FocusJudgement,
			hdr.BoxCount, hdr.ActivePDAFPoints, hdr.ThermalWarning, rollStr, *frameOut)
	}
	if *stopLV {
		if err := z8.StopLiveView(sess, b); err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam liveview failed: %v\n", err)
			return 1
		}
		fmt.Println("=> OK 0x9202 EndLiveView")
	}
	return 0
}

func cmdZ8CamMovie(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-cam-movie", flag.ContinueOnError)
	durationMs := fs.Int("duration-ms", 3000, "movie recording hold duration in ms")
	switchMode := fs.Bool("switch-mode", false, "call 0x90C2(1) + 0x945C(3) to enter Movie mode before recording")
	restoreStill := fs.Bool("restore-still", false, "with --switch-mode, return to Still mode via 0x945C(0) after recording")
	timeoutMs := fs.Int("timeout-ms", 10000, "timeout waiting for 0xC10D MovieRecordComplete in ms")
	asJSON := fs.Bool("json", false, "output JSON result")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"duration-ms": true, "timeout-ms": true})); err != nil {
		return 2
	}
	if *durationMs <= 0 {
		fmt.Fprintln(os.Stderr, "--duration-ms must be > 0")
		return 2
	}
	if !a.ConfirmDangerous(fmt.Sprintf("Trigger Z 8 card movie recording (duration=%dms, switch_mode=%v)", *durationMs, *switchMode)) {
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
	var prog *os.File
	if !*asJSON {
		prog = os.Stderr
	}
	res, err := z8.RecordMovie(sess, b, z8.MovieRecOpts{
		Duration:        time.Duration(*durationMs) * time.Millisecond,
		SwitchToMovie:   *switchMode,
		RestoreToStill:  *restoreStill,
		CompleteTimeout: time.Duration(*timeoutMs) * time.Millisecond,
		Progress:        prog,
	})
	if *asJSON && res != nil {
		raw, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(raw))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 cam movie failed: %v\n", err)
		return 1
	}
	if !*asJSON {
		fmt.Printf("=> OK Z 8 Movie recorded: duration=%dms elapsed=%dms started_ack=%v stopped=%v completed_0xC10D=%v added=%d\n",
			res.DurationMs, res.ElapsedMs, res.StartedAck, res.StoppedOK, res.CompletedEvent, len(res.AddedHandles))
	}
	return 0
}

func cmdZ8CamMedia(a *app.App, args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Println("usage: nknopen z8 cam media ls [--limit 20] [--json]")
		fmt.Println("       nknopen z8 cam media pull --handle <hex> --out <file> [--inspect] [--json]")
		return 0
	}
	switch args[0] {
	case "ls":
		fs := flag.NewFlagSet("z8-cam-media-ls", flag.ContinueOnError)
		limit := fs.Int("limit", 20, "maximum newest media files to list (0 = all)")
		asJSON := fs.Bool("json", false, "output JSON list")
		if err := fs.Parse(reorderModArgs(args[1:], map[string]bool{"limit": true})); err != nil {
			return 2
		}
		if *limit < 0 {
			fmt.Fprintln(os.Stderr, "--limit must be >= 0")
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		objs, err := z8.ListCardMedia(sess, &cmds.Builder{}, *limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam media ls failed: %v\n", err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(objs, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		fmt.Printf("Nikon Z 8 Card Media (%d object(s)):\n", len(objs))
		for _, o := range objs {
			fmt.Printf("  %s  %-8s  %10d B  %4dx%-4d  %s\n",
				o.HandleHex, o.FormatName, o.Size, o.Width, o.Height, o.Filename)
		}
		return 0

	case "pull":
		fs := flag.NewFlagSet("z8-cam-media-pull", flag.ContinueOnError)
		handleStr := fs.String("handle", "", "PTP object handle in hex (e.g. 0x10000001)")
		outFile := fs.String("out", "", "local output file path")
		inspect := fs.Bool("inspect", false, "inspect pulled container bytes in pure Go")
		asJSON := fs.Bool("json", false, "output JSON summary")
		if err := fs.Parse(reorderModArgs(args[1:], map[string]bool{"handle": true, "out": true})); err != nil {
			return 2
		}
		if strings.TrimSpace(*handleStr) == "" || strings.TrimSpace(*outFile) == "" {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 cam media pull --handle <hex> --out <file> [--inspect] [--json]")
			return 2
		}
		h, err := parseUint32(*handleStr)
		if err != nil || h == 0 {
			fmt.Fprintf(os.Stderr, "invalid --handle %q\n", *handleStr)
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		data, err := z8.PullMediaObject(sess, &cmds.Builder{}, h)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cam media pull failed: %v\n", err)
			return 1
		}
		if err := writeFileMkdir(*outFile, data); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
		var ins *z8.MediaInspection
		if *inspect {
			ins = z8.InspectMediaBytes(*outFile, data)
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(map[string]any{
				"handle":  fmt.Sprintf("0x%08x", h),
				"out":     *outFile,
				"bytes":   len(data),
				"inspect": ins,
			}, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		fmt.Printf("=> OK Pulled object 0x%08x -> %s (%d B)\n", h, *outFile, len(data))
		if ins != nil {
			fmt.Printf("   Inspect: container=%s brand=%s %dx%d rot=%d codecs=%v sdr_heif=%v ricc=%v log3g10=%v\n",
				ins.Container, ins.MajorBrand, ins.VideoWidth, ins.VideoHeight, ins.RotationDeg,
				ins.VideoCodecs, ins.IsSDRHEIF, ins.HasRICC, ins.HasRedLog3G10)
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown z8 cam media subcommand %q (want ls|pull)\n", args[0])
		return 2
	}
}
