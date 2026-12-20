// SPDX-License-Identifier: Apache-2.0
// Z8 v3.12 service mode, guarded accessible-region dump, P0..P5 safety prep,
// DGO live probe, bit-exact DGO synthesis kernel, and discovered PTP commands.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
	"nknopen/internal/z8"
)

func cmdMemDumpSafe(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("mem-dump-safe", flag.ContinueOnError)
	scopeStr := fs.String("scope", "core", "dump scope: areas|core|bss|full-ram")
	outDir := fs.String("out-dir", "./z8_safe_dump", "output directory for dumped regions and dump_manifest.json")
	skipAreas := fs.Bool("skip-areas", false, "skip 0x94ff service/calibration areas")
	skipRAM := fs.Bool("skip-ram", false, "skip 0xf032 mapped ROM/SRAM/DRAM segments")
	maxSeg := fs.String("max-seg-bytes", "0", "optional per-RAM-segment byte cap (0 = full segment)")
	extraRanges := fs.String("extra-range", "", "optional extra 0xF032 VA range(s) as START:LEN[,START:LEN...] (e.g. 0x08000000:0x20000)")
	forceAddr := fs.Bool("force-addr", false, "bypass client-side mapped window bounds on --extra-range (advisory warning; OOB/unmapped reads may return 0x201d or cause camera abort/reboot)")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	scope := z8.DumpScope(strings.ToLower(strings.TrimSpace(*scopeStr)))
	switch scope {
	case z8.DumpScopeAreas, z8.DumpScopeCore, z8.DumpScopeBSS, z8.DumpScopeFullRAM:
	default:
		fmt.Fprintf(os.Stderr, "invalid --scope %q (want areas|core|bss|full-ram)\n", *scopeStr)
		return 2
	}
	maxBytes, err := parseUint64(*maxSeg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --max-seg-bytes: %v\n", err)
		return 2
	}
	var extras []z8.DumpRAMSegment
	if raw := strings.TrimSpace(*extraRanges); raw != "" {
		for idx, tok := range strings.Split(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			parts := strings.SplitN(tok, ":", 2)
			if len(parts) != 2 {
				fmt.Fprintf(os.Stderr, "invalid --extra-range entry %q (want START:LEN)\n", tok)
				return 2
			}
			startVA, err := parseUint64(parts[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "invalid --extra-range start %q: %v\n", parts[0], err)
				return 2
			}
			segLen, err := parseUint64(parts[1])
			if err != nil || segLen == 0 {
				fmt.Fprintf(os.Stderr, "invalid --extra-range length %q (must be > 0)\n", parts[1])
				return 2
			}
			extras = append(extras, z8.DumpRAMSegment{
				Name:      fmt.Sprintf("EXTRA_%d", idx+1),
				FileName:  fmt.Sprintf("mem_extra_%d_0x%010x.bin", idx+1, startVA),
				StartVA:   startVA,
				Length:    segLen,
				AllowSkip: true,
				Note:      fmt.Sprintf("User-requested --extra-range [0x%010x,+0x%x) force=%v", startVA, segLen, *forceAddr),
			})
		}
	}

	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	var manifest *z8.DumpManifest
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		var derr error
		manifest, derr = z8.DumpAccessibleRegions(sess, b, z8.DumpOptions{
			Scope:         scope,
			OutDir:        *outDir,
			SkipAreas:     *skipAreas,
			SkipRAM:       *skipRAM,
			MaxSegLen:     maxBytes,
			ForceAddr:     *forceAddr,
			ExtraSegments: extras,
			Progress:      os.Stdout,
		})
		return derr
	})
	if err != nil {
		if manifest != nil {
			fmt.Printf("\n=> SAFE DUMP INCOMPLETE: scope=%s dumped=%d B (%.2f MiB) blackholes_skipped=%d B errors=%d elapsed=%.1fs\n",
				manifest.Scope, manifest.TotalBytesDumped, float64(manifest.TotalBytesDumped)/(1024.0*1024.0),
				manifest.TotalBlackholeBytes, len(manifest.Errors), manifest.TotalElapsedSec)
			fmt.Printf("   manifest: %s\n", filepath.Join(*outDir, "dump_manifest.json"))
		}
		fmt.Fprintf(os.Stderr, "mem dump-safe failed: %v\n", err)
		return 1
	}
	fmt.Printf("\n=> SAFE DUMP COMPLETE: scope=%s dumped=%d B (%.2f MiB) blackholes_skipped=%d B elapsed=%.1fs\n",
		manifest.Scope, manifest.TotalBytesDumped, float64(manifest.TotalBytesDumped)/(1024.0*1024.0),
		manifest.TotalBlackholeBytes, manifest.TotalElapsedSec)
	fmt.Printf("   manifest: %s\n", filepath.Join(*outDir, "dump_manifest.json"))
	return 0
}

type ptpDeviceSummaryFile struct {
	CapturedAt   string  `json:"captured_at"`
	Transport    string  `json:"transport"`
	Model        string  `json:"model,omitempty"`
	Firmware     string  `json:"firmware,omitempty"`
	Serial       string  `json:"serial,omitempty"`
	Manufacturer string  `json:"manufacturer,omitempty"`
	BatteryPct   int     `json:"battery_pct,omitempty"`
	USBSpeed     int     `json:"usb_speed,omitempty"`
	ICUVersion   string    `json:"icu_version,omitempty"`
	ShutterTotal uint32    `json:"shutter_total,omitempty"`
	TempsC       []float64 `json:"temps_c,omitempty"`
}

// cmdMemBackupAll performs a unified one-click PTP backup (device summary +
// all accessible calibration/RID/EEPROM areas + safe mapped memory segments)
// inside a single PTP session to avoid repeated USB lock contention.
func cmdMemBackupAll(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("mem-backup-all", flag.ContinueOnError)
	scopeStr := fs.String("scope", "full-ram", "memory scope: areas|core|bss|full-ram (default full-ram)")
	outDir := fs.String("out-dir", "./nknopen_ptp_backup", "output directory for calibration + memory backup")
	maxSeg := fs.String("max-seg-bytes", "0", "optional per-RAM-segment byte cap (0 = full segment)")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	scope := z8.DumpScope(strings.ToLower(strings.TrimSpace(*scopeStr)))
	switch scope {
	case z8.DumpScopeAreas, z8.DumpScopeCore, z8.DumpScopeBSS, z8.DumpScopeFullRAM:
	default:
		fmt.Fprintf(os.Stderr, "invalid --scope %q (want areas|core|bss|full-ram)\n", *scopeStr)
		return 2
	}
	maxBytes, err := parseUint64(*maxSeg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --max-seg-bytes: %v\n", err)
		return 2
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "failed to create output directory %s: %v\n", *outDir, err)
		return 1
	}

	t, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()

	fmt.Printf("=> Starting One-Click PTP Full Backup (Calibration + Memory, scope=%s) -> %s\n", scope, *outDir)

	sumRec := ptpDeviceSummaryFile{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Transport:  t.Name(),
	}
	if sr, ok := sess.(transport.DeviceSummaryReader); ok {
		if sum, serr := sr.ReadDeviceSummary(); serr == nil {
			sumRec.Model = sum.Model
			sumRec.Firmware = sum.FirmwareVersion
			sumRec.Serial = sum.SerialNumber
			sumRec.Manufacturer = sum.Manufacturer
			sumRec.BatteryPct = sum.BatteryLevel
			fmt.Printf("[ptp-backup] Device: model=%q fw=%q sn=%q battery=%d%%\n",
				sum.Model, sum.FirmwareVersion, sum.SerialNumber, sum.BatteryLevel)
		}
	}

	if usbRes, uerr := sess.Exec(b.USBSpeed()); uerr == nil && usbRes.OK && len(usbRes.Data) > 0 {
		sumRec.USBSpeed = int(usbRes.Data[0])
	}

	var manifest *z8.DumpManifest
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		if verRes, verr := sess.Exec(b.Version("ICU")); verr == nil && verRes.OK {
			sumRec.ICUVersion = cmds.DecodeVersionRecord(verRes.Data)
		}
		if shRes, serr := sess.Exec(b.ShutterTotal()); serr == nil && shRes.OK {
			if cnt, ok := cmds.DecodeShutterTotal(shRes.Data); ok {
				sumRec.ShutterTotal = cnt
			}
		}
		if tpRes, terr := sess.Exec(b.Temperature()); terr == nil && tpRes.OK {
			sumRec.TempsC = cmds.DecodeTemperatureRecord(tpRes.Data)
		}
		if rawSum, merr := json.MarshalIndent(sumRec, "", "  "); merr == nil {
			_ = os.WriteFile(filepath.Join(*outDir, "device_summary.json"), append(rawSum, '\n'), 0o644)
		}

		var derr error
		manifest, derr = z8.DumpAccessibleRegions(sess, b, z8.DumpOptions{
			Scope:     scope,
			OutDir:    *outDir,
			MaxSegLen: maxBytes,
			Progress:  os.Stdout,
		})
		return derr
	})
	if err != nil {
		if manifest != nil {
			fmt.Printf("\n=> PTP FULL BACKUP INCOMPLETE: scope=%s dumped=%d B (%.2f MiB) blackholes_skipped=%d B errors=%d elapsed=%.1fs\n",
				manifest.Scope, manifest.TotalBytesDumped, float64(manifest.TotalBytesDumped)/(1024.0*1024.0),
				manifest.TotalBlackholeBytes, len(manifest.Errors), manifest.TotalElapsedSec)
			fmt.Printf("   manifest: %s\n", filepath.Join(*outDir, "dump_manifest.json"))
		}
		fmt.Fprintf(os.Stderr, "mem backup-all failed: %v\n", err)
		return 1
	}
	fmt.Printf("\n=> OK PTP FULL BACKUP COMPLETE (Calibration + Memory): scope=%s dumped=%d B (%.2f MiB) blackholes_skipped=%d B elapsed=%.1fs\n",
		manifest.Scope, manifest.TotalBytesDumped, float64(manifest.TotalBytesDumped)/(1024.0*1024.0),
		manifest.TotalBlackholeBytes, manifest.TotalElapsedSec)
	fmt.Printf("   summary : %s\n", filepath.Join(*outDir, "device_summary.json"))
	fmt.Printf("   manifest: %s\n", filepath.Join(*outDir, "dump_manifest.json"))
	return 0
}

func cmdZ8(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8Usage()
		return 0
	}
	switch args[0] {
	case "maint":
		return cmdZ8Maint(a, args[1:])
	case "dump-safe":
		return cmdMemDumpSafe(a, args[1:], autoMaint)
	case "versions":
		return cmdZ8Versions(a, args[1:], autoMaint)
	case "battery-history":
		return cmdZ8BatteryHistory(a, args[1:], autoMaint)
	case "thermal":
		return cmdZ8Thermal(a, args[1:], autoMaint)
	case "wireless-reg":
		return cmdZ8WirelessReg(a, args[1:], autoMaint)
	case "wireless-read":
		return cmdZ8WirelessRead(a, args[1:], autoMaint)
	case "wireless-set":
		return cmdZ8WirelessSet(a, args[1:], autoMaint)
	case "wireless-list":
		return cmdZ8WirelessList()
	case "region-read":
		return cmdZ8RegionRead(a, args[1:], autoMaint)
	case "region-set":
		return cmdZ8RegionSet(a, args[1:], autoMaint)
	case "errlog":
		return cmdZ8ErrLog(a, args[1:], autoMaint)
	case "assertlog":
		return cmdZ8AssertLog(a, args[1:], autoMaint)
	case "playback-mode":
		return cmdZ8PlaybackMode(a, args[1:], autoMaint)
	case "usb-prio":
		return cmdZ8USBPrio(a, args[1:], autoMaint)
	case "usb-rec":
		return cmdZ8USBRec(a, args[1:], autoMaint)
	case "raw-buf":
		return cmdZ8RawBuf(a, args[1:], autoMaint)
	case "raw-pull":
		return cmdZ8RawPull(a, args[1:], autoMaint)
	case "subbus-read":
		return cmdZ8SubBusRead(a, args[1:], autoMaint)
	case "props-ex":
		return cmdZ8PropsEx(a, args[1:])
	case "prop-get":
		return cmdZ8PropGet(a, args[1:])
	case "prop-set":
		return cmdZ8PropSet(a, args[1:])
	case "events":
		return cmdZ8Events(a, args[1:])
	case "host-mode":
		return cmdZ8HostMode(a, args[1:])
	case "cam-mode":
		return cmdZ8CamMode(a, args[1:])
	case "capture":
		return cmdZ8Capture(a, args[1:])
	case "liveview":
		return cmdZ8LiveView(a, args[1:])
	case "af-drive":
		return cmdZ8AfDrive(a, args[1:])
	case "mf-drive":
		return cmdZ8MfDrive(a, args[1:])
	case "grip-s1", "grip-halfpress":
		return cmdZ8GripS1(a, args[1:])
	case "card-dump":
		return cmdZ8CardDump(a, args[1:], autoMaint)
	case "subcodes":
		return cmdZ8Subcodes(args[1:])
	case "p0-p5":
		return cmdZ8P0ToP5(a, args[1:])
	case "rollback":
		return cmdZ8Rollback(a, args[1:], autoMaint)
	case "dgo-probe":
		return cmdZ8DGOProbe(a, args[1:], autoMaint)
	case "dgo-status":
		return cmdZ8DGOStatus(a, args[1:], autoMaint)
	case "dgo-pair":
		return cmdZ8DGOPair(a, args[1:], autoMaint)
	case "dgo-single":
		return cmdZ8DGOSingle(a, args[1:], autoMaint)
	case "dgo-fuse":
		return cmdZ8DGOFuse(args[1:])
	case "dgo-hotrun":
		return cmdZ8DGOHotRun(a, args[1:])
	case "cam":
		return cmdZ8Cam(a, args[1:])
	case "mod":
		return cmdZ8Mod(a, args[1:], autoMaint)
	case "cmos":
		return cmdZ8CMOS(a, args[1:], autoMaint)
	case "probe":
		return cmdZ8Probe(a, args[1:], autoMaint)
	case "dsp":
		return cmdZ8DSP(a, args[1:], autoMaint)
	case "ceva":
		return cmdZ8CEVA(a, args[1:], autoMaint)
	case "diag":
		return cmdZ8Diag(args[1:])
	case "lut":
		return cmdZ8Lut(args[1:])
	case "model":
		return cmdZ8Model(a, args[1:], autoMaint)
	case "af-model":
		return cmdZ8AFModel(a, args[1:], autoMaint)
	case "debug":
		return cmdZ8Debug(a, args[1:], autoMaint)
	case "patch-bin":
		return cmdZ8PatchBin(args[1:])
	case "inspect-bin":
		return cmdZ8InspectBin(args[1:])
	case "lens":
		return cmdZ8Lens(a, args[1:], autoMaint)
	case "bootcfg":
		return runZ8BootCfgCmd(args[1:])
	case "profile":
		return runZ8ProfileCmd(args[1:])
	case "gyro":
		return runZ8GyroCmd(args[1:])
	case "faces":
		return runZ8FacesCmd(args[1:])
	case "card":
		if len(args) < 2 || args[1] == "help" || args[1] == "-h" || args[1] == "--help" {
			printZ8CardStageUsage()
			return 0
		}
		switch args[1] {
		case "stage", "prep":
			return runZ8CardStageCmd(args[2:])
		case "verify":
			return runZ8CardVerifyCmd(args[2:])
		default:
			fmt.Fprintf(os.Stderr, "unknown z8 card subcommand %q (want stage|prep|verify)\n", args[1])
			return 2
		}
	case "card-stage", "card-prep":
		return runZ8CardStageCmd(args[1:])
	case "card-verify":
		return runZ8CardVerifyCmd(args[1:])
	case "ext":
		if len(args) >= 2 && args[1] == "verify" {
			return cmdZ8ExtVerify(args[2:])
		}
		return runZ8ExtCmd(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 subcommand %q (run 'nknopen z8 help')\n", args[0])
		return 2
	}
}

func printZ8Usage() {
	fmt.Print(`nknopen z8 -- Nikon Z8 (v3.12 / EXPEED 7) service, DGO & discovered PTP commands

Service & Memory Safety:
  z8 maint open|close             Enter/exit 0xF001/0xF002 maintenance mode
  z8 dump-safe [--scope areas|core|bss|full-ram] [--out-dir DIR] [--keep-awake]
                                  Guarded accessible-region 0x94FF/0xF032 dump (auto-preserves cool Transfer Priority)
  z8 p0-p5 [--state-dir DIR] [--no-canary]
                                  Run P0..P5 safety prep (gate + Rule1 + 6 anchors + DGO snapshot + 4B NK01 canary)
  z8 rollback <rollback.json>     Verify 6 anchors and restore saved DRAM bytes
  z8 dgo-status [--json] [--out F]
                                  Read-only DGO status: SZ_Info DRAM mirror ptr, PPC [CTX+0x148..0x154], Reg 0x0084 & tuples
  z8 dgo-pair [--schedule 96|equiv-frac] [--slot 3] [--lock-ppc-gain] [--sdram-nef] [--l1-slot N] [--out-dir DIR]
                                  Stage 2 physical DGO discriminator: paired LCG/HCG capture with guaranteed defer-restore
  z8 dgo-single --inspect | --probe --experimental --profile equal-port|single-stream-scan|custom
                                  Inspect volatile SZ_Info DRAM mirror & run reversible single-stream / equal-port probe (zero NOR writes)
  z8 dgo-probe snapshot [--out F] Read-only live DGO DRAM telemetry (CTX/SH/APP/TgDebug/PGC/SLOTS)
  z8 dgo-probe fingerprint [--out F]
                                  Read-only live ICU_SZ_INFO body gain cal + op5/op6/op26 CMOS fingerprint
  z8 dgo-probe models             Print cross-model DGO comparison (S1M2/a7RVI/a7V/a1II/Z8) & probe rules
  z8 dgo-probe arm [--schedule 96|equiv-frac] [--sec-hcg] [--lock-ppc] --state-dir DIR
                                  Reversibly arm isolated secondary-CG schedule (saves RollbackRecord first)
  z8 dgo-probe restore <rb.json>  Restore armed DGO schedule and verify readback
  z8 dgo-probe hotexec-report     Print verified safe hot-execution feasibility matrix
  z8 dgo-fuse self-verify         Run bit-exact 3-mode DGO synthesis kernel + 3:1 lattice verification & benchmark
  z8 dgo-fuse run --hcg F --lcg F --width W --height H [--mode 1|2|3] [--aux12] [--lattice-dy N] --out F
  z8 dgo-fuse write-cal --out F   Generate nominal 140,752B ZDGO calibration blob with IEEE CRC-32
  z8 dgo-fuse inspect-cal <file>  Verify magic, version, CRC-32, and print calibration parameters
  z8 dgo-hotrun [--state-dir DIR] [--liveview] [--no-canary]
                                  End-to-end safe prep + live DGO telemetry + canary + host-side synthesis test

Discovered Z8 v3.12 Service & PTP Commands:
  z8 cam status|set|shoot|burst|af|liveview|movie|media
                                  Full live Z8 camera control (exposure, WB, VR, AF/MF, burst, movie, media, SDRAM & LiveView)
  z8 debug attach|mod|fs|osd-grab|autotest
                                  USB auto-debug, remote NKNMOD control, card FS bridge, OSD PNG grab & live regression runner
  z8 mod inspect|stage|push       Inspect, stage to card, or stream USB OTA push "NKNM" v1 modules (NKNMOD/NKNPROBE/NKNACM)
  z8 patch-bin --in Z_8_0312.bin --stub ml_stub.bin --out Z_8_0313.bin --version 03.13
                                  Offline zero-key Z8 v3.12 official .bin ml_stub patcher, manifest validator, revert, check & diff verifier (z8 patch-bin help)
  z8 inspect-bin --in Z_8_0312.bin [--stub ml_stub.bin] [--manifest ml_stub.txt] [--json]
                                  Deep offline Z8 v3.12 .bin inspector (5-module SHA-256 whitelist, canonical EG, guards, canary & Cave #0)
  z8 lens info|telemetry|watch|pdaf|optical|adapter|mount-log|trace|servo-read|servo-lab|servo-step|servo-sweep|selftest
                                  Complete Z-Mount lens & E->Z adapter developer telemetry, optical/EEPROM rings & guarded AF-servo bench suite (z8 lens help)
  z8 model inspect|pack|push|slots
                                  Inspect/pack/USB-push Z8 v3.12 AF replacement models (.ZMD v1, Z8M1, XM6NeuPro, PCNNP) to \NKNMOD\NKNMDL\ (z8 model help)
  z8 af-model inspect|pack|scan|push|slots
                                  Inspect, pack, scan, and USB-push \NKNMOD\NKNMDL\ AF models (.ZMD v1 + unpacked raw .BIN, Slot-5 locked)
  z8 cmos <subcmd>                Live IMX609 SPI8 sniff/read/write/sweep, fault-guarded MMIO probe & on-demand USB-ACM console (z8 cmos help)
  z8 probe ptwalk|vaprobe|read64|dump64|livesnap|fulldump|push
                                  Live EL1 TTBR0 page-table walk, VA probe, 64-bit read/dump, NKLC snapshot & NKNPROBE OTA push (z8 probe help)
  z8 dsp status|arm|disarm|inj|clear|sample|dump-mipu|patch-regs|patch-blk
                                  EXPEED 7 MIPU/DISP1 interventional DSP probe & zero-noise signal generator (z8 dsp help)
  z8 ceva status|sniff-arm|sniff-disarm|sniff-read|exec|dump|session
                                  EXPEED 7 CEVA-XM6 / NeuPro-S / IPU (PCNNP) / TL4 dynamic probe & sniffer (z8 ceva help)
  z8 diag decode <path>           Offline decoder for DUMPxxxx/ directories, LIVE_CTX.BIN (NKLC), NKNDIAG.BIN (NKDL), NKCR & NPTW
  z8 versions [--keep-awake]      Read all 9 valid 0xF003 firmware version slots (1..6,8,9,12)
  z8 battery-history [--keep-awake]
                                  Read 0xF050/0xF051/0xF052 USB PD & smart battery history
  z8 thermal [--raw] [--keep-awake]
                                  Read 0xF271 4-channel temperature sensors (calibrated C or raw ADC)
  z8 wireless-reg [--keep-awake]  Read 0xF008 wireless regulatory status string ("1.0" if valid)
  z8 wireless-read [--keep-awake] Read 0xF006 wireless regulatory code + decoded 2.4G/5G channels & BW
  z8 wireless-set --code HEX      Losslessly write wireless regulatory code via 0xF005 (keeps user settings)
  z8 wireless-list                List all 47 valid Z8 wireless regulatory codes with 2.4G/5G channels & BW
  z8 region-read [--json] [--keep-awake]
                                  Read 0xF006 RID 0x4C destination region & wireless regulatory code
  z8 region-set --dest JP|CN [--wireless HEX | --match-wireless]
                                  Switch destination strictly between JP (0x00) and CN (0x09) via 0xF004 (resets RID 0x08 user settings)
  z8 errlog [--keep-awake]        Read 0xF04C 60B service error log (5x12B; auto-preserves cool Transfer Priority)
  z8 assertlog [--keep-awake]     Read 0xF04A internal system assert/event log (auto-preserves cool Transfer Priority)
  z8 playback-mode --mode 0|1 [--sub 0|1]   Switch 0xF094 playback/standby service mode
  z8 usb-prio status|transfer|shooting|hold-maint
                                  Cool-idle USB Transfer Priority (App 0x00200019 / IMX609 off) & thermal-gated shooting wakeup
  z8 usb-rec [status|bitrate-check|disarm] --out DIR [--cardless] [--pipe-ffmpeg CMD | --stdout] [--bitrate-check]
                                  Target B2 Host-SSD external video recorder over 0x94F2 (.MOV/.MP4/.NEV moov patch, auto-cool restore)
  z8 raw-buf [--slot N] [--mode 0|1] [--out F]  Read 0xF068 header & optional 0xF069 RAW buffer stream
  z8 raw-pull [--slot 2|3|7|13|14|15] [--mode 0|1] [--chunk N] [--roi x,y,w,h] [--sdram-nef] [--out F] [--meta-json F]
                                  Acquire & pull Bayer RAW (0xF068/0xF069), ROI (0xF06B), or zero-card SDRAM NEF (0x9207)
  z8 subbus-read --target 1|2|4|5|8 --reg HEX --len N  Read 0xF04E subsystem service bus (tgt 4=.bss CaptureService, NOT IMX609 SPI)
  z8 props-ex [--kind props|ops]  Enumerate 32-bit Z8 vendor codes via 0x9439(13|9)
  z8 prop-get --code HEX          Read 16-bit (0x1015) or 32-bit (0x943B) DeviceProp value
  z8 prop-set --code HEX --data HEX   Write 16-bit (0x1016) or 32-bit (0x943C) DeviceProp [DANGEROUS]
  z8 events [--peek] [--clear]    Read 0x941C GetEventEx queue (or clear via 0x9461)
  z8 host-mode 0|1                Enter/exit 0x90C2 Host Tether Mode
  z8 cam-mode 0..7                Switch 0x945C ChangeCameraModeEx (0=Still,3=Movie,etc.; needs host-mode 1)
  z8 capture [--af] [--media card|sdram|prop] [--hold-ms N]  Trigger 0x9207 capture (+0x920C stop)
  z8 liveview start|stop|frame [--out frame.jpg]  Control 0x9201/0x9202 and decode 0x9428 1024B header
  z8 af-drive [--cancel]          Trigger 0x90C1 AfDrive or 0x9206 AfDriveCancel
  z8 mf-drive --dir 1|2 --step N  Drive focus motor via 0x9204 MfDrive (1..32767)
  z8 grip-halfpress [--hold-ms N] [--shutter] [--rec]
                                  MC-N10 virtual grip half-press / shutter release 0x9455..0x9457 (always releases; alias: grip-s1, --s2)
  z8 card-dump elog|rdata         Dump A:\ELOG.BIN (0xC001) or A:\RDATA.BIN (0xC002) to card
  z8 subcodes [--filter STR]      List discovered Z8 v3.12 0x94FD/FE/FF subcodes
  z8 bootcfg inspect|write        Inspect/write NKNBOOT.CFG (SD-first/CF-first boot order)
  z8 profile inspect|set-lang|rename|my-menu|catalog
                                  Inspect/edit NKNC+NKX2 config profiles & My Menu (71-item catalog)
  z8 ext inspect|verify|push <file.nkx>
                                  Inspect, verify, or USB-push NKNEXT v1.0/v1.1 extension (.NKX) into \NKNMOD\NKNEXT\
  z8 gyro inspect|bim2gcsv <file.gcsv|file.bim>
                                  Inspect Gyroflow .gcsv v1.3 / 6-axis .bim burst sidecar or convert .bim -> .gcsv
  z8 faces init|list|inspect|verify|set-priority|rename|toggle|delete
                                  Manage Nikon Z 8 Face Priority Gallery (\NKNMOD\FACE\FACES.DB / "NFDB" v1, 6,464 B)
  z8 card-stage|card-prep --card <dir> [--dist <dir>] [--boot-order sd-first|cfe-first] [--dry-run] [--verify-only] [--json]
                                  Pure-Go unified \NKNMOD\ card staging & CRC-32 verification (keeps card root clean; preserves DCIM/NIKON)
  z8 card-verify [--json] <dir>   Audit an existing Z 8 card tree (auto-detects unified \NKNMOD\ & legacy root layouts)
`)
}

func cmdZ8Maint(a *app.App, args []string) int {
	if len(args) == 0 || (args[0] != "open" && args[0] != "close") {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 maint open|close")
		return 2
	}
	b := &cmds.Builder{}
	var c cmds.Command
	if args[0] == "open" {
		c = b.AreaOpen()
	} else {
		c = b.AreaClose()
	}
	fmt.Println(c.Describe())
	return dispatch(a, b, c, false)
}

func cmdZ8Versions(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-versions", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		for _, slot := range z8.AllVersionSlots {
			res, err := sess.Exec(b.VersionRecord(slot.ID))
			if err != nil {
				return err
			}
			val := "-"
			if res.OK {
				val = cmds.DecodeVersionRecord(res.Data)
			} else {
				val = fmt.Sprintf("[%s]", res.String())
			}
			fmt.Printf("  slot %2d (0x%x) %-14s %-36s : %s\n", slot.ID, slot.ID, slot.Name, slot.Desc, val)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 versions failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8BatteryHistory(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-battery-history", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		for _, item := range []struct {
			sub  uint32
			name string
		}{
			{0xf050, "USB PD Charge History Bank 1"},
			{0xf051, "USB PD Charge History Bank 2"},
			{0xf052, "Smart Battery UTF-16 Record"},
		} {
			res, err := sess.Exec(b.MemRead(item.sub, 0, 0, 0))
			if err != nil {
				return err
			}
			if !z8.DualLayerOK(res) {
				fmt.Printf("0x%04x %-30s: %s\n", item.sub, item.name, res.String())
				continue
			}
			fmt.Printf("0x%04x %-30s: %dB\n", item.sub, item.name, len(res.Data))
			if item.sub == 0xf052 {
				if txt := z8.DecodeUTF16BestEffort(res.Data); txt != "" {
					fmt.Printf("  UTF-16 text: %q\n", txt)
				}
			}
			printHexDump64(res.Data, 0, 128)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 battery-history failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8Thermal(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-thermal", flag.ContinueOnError)
	rawMode := fs.Bool("raw", false, "read raw ADC mode (p2=0) instead of calibrated C (p2=1)")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	mode := uint32(1)
	if *rawMode {
		mode = 0
	}
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		res, err := sess.Exec(b.MemRead(0xf271, mode, 0, 0))
		if err != nil {
			return err
		}
		if !z8.DualLayerOK(res) {
			return fmt.Errorf("%s", res.String())
		}
		if mode == 1 {
			fmt.Printf("0xF271 calibrated (%dB): %.2f C\n", len(res.Data), cmds.DecodeTemperatureRecord(res.Data))
		} else {
			fmt.Printf("0xF271 raw ADC (%dB):\n", len(res.Data))
		}
		printHexDump64(res.Data, 0, 64)
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 thermal failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8WirelessReg(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-wireless-reg", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		res, err := sess.Exec(b.MemRead(0xf008, 0, 1, 0))
		if err != nil {
			return err
		}
		if !z8.DualLayerOK(res) {
			return fmt.Errorf("%s", res.String())
		}
		fmt.Printf("0xF008 Wireless Regulatory Flag (%dB): %s\n", len(res.Data), hex.EncodeToString(res.Data))
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 wireless-reg failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8WirelessList() int {
	fmt.Println("Z8 Wireless Regulatory Codes (RID 0x4C[1] -> LaIfCtrl + cyfmac43455 CLM, 47 valid):")
	for _, p := range cmds.Z8WirelessProfiles {
		fmt.Printf("  0x%02x  %s\n", p.Code, p.Summary())
	}
	return 0
}

func cmdZ8WirelessRead(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-wireless-read", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		r1, err := sess.Exec(b.Z8ReadWirelessCode())
		if err != nil || !z8.DualLayerOK(r1) || len(r1.Data) < 2 {
			return fmt.Errorf("0xf006 failed: %v %s", err, r1.String())
		}
		wire := r1.Data[1]
		profDesc := "invalid"
		if p, ok := cmds.LookupZ8WirelessProfile(wire); ok {
			profDesc = p.Summary()
		}
		fmt.Printf("Wireless Code (0xf006 RID 0x4C[1]): wireless=0x%02x (valid=%v, %s)\n",
			wire, cmds.ValidZ8WirelessCode(wire), profDesc)
		if r8, err := sess.Exec(b.MemRead(0xf008, 0, 1, 0)); err == nil && z8.DualLayerOK(r8) {
			fmt.Printf("0xF008 Status (%dB): %q (%s)\n", len(r8.Data), string(r8.Data), hex.EncodeToString(r8.Data))
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 wireless-read failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8WirelessSet(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-wireless-set", flag.ContinueOnError)
	codeStr := fs.String("code", "", "valid Z8 wireless regulatory code in 0x01..0x35 (e.g. 0x06)")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	v, err := parseUint32(*codeStr)
	if err != nil || v > 0xff || !cmds.ValidZ8WirelessCode(uint8(v)) {
		fmt.Fprintf(os.Stderr, "invalid --code %q (run 'nknopen z8 wireless-list' for valid codes)\n", *codeStr)
		return 2
	}
	wire := uint8(v)
	b := &cmds.Builder{}
	wCmd := b.Z8WriteWirelessOnly(wire)
	if why := wCmd.Blocked(); why != "" {
		fmt.Fprintln(os.Stderr, why)
		return 2
	}
	if !a.ConfirmDangerous(wCmd.Desc) {
		fmt.Println("Cancelled.")
		return 1
	}
	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		res, err := sess.Exec(wCmd)
		if err != nil || !z8.DualLayerOK(res) {
			return fmt.Errorf("0xf005 failed: %v %s", err, res.String())
		}
		rb, err := sess.Exec(b.Z8ReadWirelessCode())
		if err == nil && z8.DualLayerOK(rb) && len(rb.Data) >= 2 {
			profStr := ""
			if p, ok := cmds.LookupZ8WirelessProfile(rb.Data[1]); ok {
				profStr = " " + p.Summary()
			}
			fmt.Printf("=> OK 0xf005 committed & verified: wireless=0x%02x%s (lossless, RID 0x08 untouched)\n", rb.Data[1], profStr)
		} else {
			fmt.Printf("=> OK 0xf005 committed wireless=0x%02x\n", wire)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 wireless-set failed: %v\n", err)
		return 1
	}
	return 0
}

type z8RegionStatusJSON struct {
	DestinationCode  string `json:"destination_code"`
	DestinationShort string `json:"destination_short"`
	DestinationName  string `json:"destination_name"`
	PublicSwitchable bool   `json:"public_switchable"`
	WirelessCode     string `json:"wireless_code"`
	WirelessValid    bool   `json:"wireless_valid"`
	WirelessProfile  string `json:"wireless_profile"`
	RawHex           string `json:"raw_hex"`
}

func cmdZ8RegionRead(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-region-read", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output structured JSON")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		r1, err := sess.Exec(b.Z8ReadRegion())
		if err != nil || !z8.DualLayerOK(r1) || len(r1.Data) < 2 {
			return fmt.Errorf("0xf006 failed: %v %s", err, r1.String())
		}
		dest, wire := r1.Data[0], r1.Data[1]
		destShort := cmds.Z8PublicDestinationShort(dest)
		destName := cmds.Z8PublicDestinationNames[dest]
		if destName == "" {
			destName = fmt.Sprintf("Other (0x%02x)", dest)
		}
		wireValid := cmds.ValidZ8WirelessCode(wire)
		profDesc := "invalid"
		if p, ok := cmds.LookupZ8WirelessProfile(wire); ok {
			profDesc = p.Summary()
		}
		rawHex := hex.EncodeToString(r1.Data[:2])
		if *jsonOut {
			enc, err := json.MarshalIndent(z8RegionStatusJSON{
				DestinationCode:  fmt.Sprintf("0x%02x", dest),
				DestinationShort: destShort,
				DestinationName:  destName,
				PublicSwitchable: cmds.ValidZ8PublicDestination(dest),
				WirelessCode:     fmt.Sprintf("0x%02x", wire),
				WirelessValid:    wireValid,
				WirelessProfile:  profDesc,
				RawHex:           rawHex,
			}, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(enc))
			return nil
		}
		fmt.Printf("Destination Region (0xF006 RID 0x4C[0]): %s (0x%02x, %s)\n", destShort, dest, destName)
		fmt.Printf("Wireless Code      (0xF006 RID 0x4C[1]): 0x%02x (valid=%v, %s)\n", wire, wireValid, profDesc)
		fmt.Printf("Raw RID 0x4C (2B)                      : %s\n", rawHex)
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 region-read failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8RegionSet(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-region-set", flag.ContinueOnError)
	destStr := fs.String("dest", "", "target destination: JP (0x00) or CN (0x09) only")
	wireStr := fs.String("wireless", "", "optional valid Z8 wireless code 0x01..0x35 (default: preserve current from 0xF006)")
	matchWire := fs.Bool("match-wireless", false, "also switch wireless code to destination factory default (JP=0x03, CN=0x19)")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dest, ok := cmds.ParseZ8PublicDestination(*destStr)
	if !ok {
		fmt.Fprintf(os.Stderr, "invalid --dest %q (public build permits strictly JP [0x00] or CN [0x09])\n", *destStr)
		return 2
	}
	hasWire := strings.TrimSpace(*wireStr) != ""
	if hasWire && *matchWire {
		fmt.Fprintln(os.Stderr, "--wireless and --match-wireless are mutually exclusive")
		return 2
	}
	var wireOpt uint8
	wireDesc := "preserve current from 0xF006"
	if hasWire {
		v, err := parseUint32(*wireStr)
		if err != nil || v > 0xff || !cmds.ValidZ8WirelessCode(uint8(v)) {
			fmt.Fprintf(os.Stderr, "invalid --wireless %q (run 'nknopen z8 wireless-list' for valid codes)\n", *wireStr)
			return 2
		}
		wireOpt = uint8(v)
		wireDesc = fmt.Sprintf("0x%02x", wireOpt)
	} else if *matchWire {
		wireOpt, _ = cmds.Z8PublicDestinationDefaultWireless(dest)
		hasWire = true
		wireDesc = fmt.Sprintf("0x%02x (matched default)", wireOpt)
	}
	prompt := fmt.Sprintf("Switch Z8 Destination Region -> %s (0x%02x, %s), wireless=%s via 0x94FE/0xF004 p3=0 (AUTO-FLUSHES SNOR & RESETS RID 0x08 user settings!)",
		cmds.Z8PublicDestinationShort(dest), dest, cmds.Z8PublicDestinationNames[dest], wireDesc)
	if !a.ConfirmDangerous(prompt) {
		fmt.Println("Cancelled.")
		return 1
	}
	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	b := &cmds.Builder{}
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		cur, err := sess.Exec(b.Z8ReadRegion())
		if err != nil || !z8.DualLayerOK(cur) || len(cur.Data) < 2 {
			return fmt.Errorf("failed to read current RID 0x4C via 0xF006: %v %s", err, cur.String())
		}
		curDest, curWire := cur.Data[0], cur.Data[1]
		wire := wireOpt
		if !hasWire {
			wire = curWire
		}
		if !cmds.ValidZ8WirelessCode(wire) {
			return fmt.Errorf("current wireless code 0x%02x is invalid; re-run with --wireless <HEX> or --match-wireless", wire)
		}
		fmt.Printf("Preview: RID 0x4C dest 0x%02x (%s) -> 0x%02x (%s), wireless 0x%02x -> 0x%02x (0xF004 p3=0)\n",
			curDest, cmds.Z8PublicDestinationShort(curDest), dest, cmds.Z8PublicDestinationShort(dest), curWire, wire)
		wCmd := b.Z8WritePublicRegion(dest, wire)
		if why := wCmd.Blocked(); why != "" {
			return fmt.Errorf("blocked: %s", why)
		}
		res, err := sess.Exec(wCmd)
		if err != nil || !z8.DualLayerOK(res) {
			return fmt.Errorf("0xf004 failed: %v %s", err, res.String())
		}
		rb, err := sess.Exec(b.Z8ReadRegion())
		if err == nil && z8.DualLayerOK(rb) && len(rb.Data) >= 2 {
			profStr := ""
			if p, ok := cmds.LookupZ8WirelessProfile(rb.Data[1]); ok {
				profStr = " (" + p.Summary() + ")"
			}
			fmt.Printf("=> OK 0xF004 committed & verified: dest=%s (0x%02x) wireless=0x%02x%s (p3=0, SNOR flushed)\n",
				cmds.Z8PublicDestinationShort(rb.Data[0]), rb.Data[0], rb.Data[1], profStr)
		} else {
			fmt.Printf("=> OK 0xF004 committed: dest=%s (0x%02x) wireless=0x%02x (p3=0)\n",
				cmds.Z8PublicDestinationShort(dest), dest, wire)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 region-set failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8ErrLog(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-errlog", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b := &cmds.Builder{}
	c := b.ErrorLog("Z8")
	if why := c.Blocked(); why != "" {
		fmt.Fprintln(os.Stderr, why)
		return 1
	}
	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	res, err := transport.ExecCommand(sess, b, c, autoMaint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 errlog failed: %v\n", err)
		return 1
	}
	fmt.Println("=>", res)
	if len(res.Data) > 0 {
		printHexDump64(res.Data, 0, 128)
	}
	if !res.OK {
		return 1
	}
	return 0
}

func cmdZ8AssertLog(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-assertlog", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		// Z8 v3.12 0x40802820 -> 0x41017e54 strictly requires p2=0x38 (56B: 52B RID 0x4A + 4B RID 0x4B).
		res, err := sess.Exec(b.MemRead(0xf04a, 0x38, 0, 0))
		if err != nil {
			return err
		}
		if !z8.DualLayerOK(res) {
			r1 := z8.InnerR1(res)
			if res.Code == ptp.RCInvalidDevicePropValue || r1 == uint16(ptp.RCInvalidDevicePropValue) {
				fmt.Println("0xF04A Assert/Event Log (p2=0x38, 56B RID 0x4A+0x4B): unavailable/empty on this camera (r1=0x201D)")
				return nil
			}
			return fmt.Errorf("%s", res.String())
		}
		fmt.Printf("0xF04A Assert/Event Log (%dB, RID 0x4A+0x4B):\n", len(res.Data))
		printHexDump64(res.Data, 0, 256)
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 assertlog failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8PlaybackMode(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-playback-mode", flag.ContinueOnError)
	mode := fs.Uint("mode", 0, "playback mode (0 or 1)")
	sub := fs.Uint("sub", 0, "submode (0 or 1)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *mode > 1 || *sub > 1 {
		fmt.Fprintln(os.Stderr, "mode and sub must be 0 or 1")
		return 2
	}
	b := &cmds.Builder{}
	c := b.Raw(0x94fd, []uint32{0xf094, uint32(*mode), uint32(*sub), 0, 0}, nil)
	c.Danger = false
	c.Desc = fmt.Sprintf("Z8 0xF094 playback/standby mode (%d, %d)", *mode, *sub)
	return dispatch(a, b, c, autoMaint)
}

func cmdZ8RawBuf(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-raw-buf", flag.ContinueOnError)
	slot := fs.Uint("slot", 0, "0xF068 slot selector")
	mode := fs.Uint("mode", 0, "0xF068 mode (0 or 1)")
	outFile := fs.String("out", "", "optional file to stream 0xF069 RAW buffer payload")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		res, err := sess.Exec(b.MemRead(0xf068, uint32(*slot), uint32(*mode), 0))
		if err != nil {
			return err
		}
		if !z8.DualLayerOK(res) {
			return fmt.Errorf("0xf068 rejected: %s (r1=0x%04x)", res.String(), z8.InnerR1(res))
		}
		hdr, err := z8.DecodeRawBufHeader(res.Data)
		if err != nil {
			return err
		}
		fmt.Printf("0xF068 Header: fmt=%d pitch=%d %dx%d hdrLen=%d payloadLen=%d B\n",
			hdr.Format, hdr.Pitch, hdr.Width, hdr.Height, hdr.HeaderLen, hdr.PayloadLen)
		if *outFile != "" && hdr.PayloadLen > 0 {
			f, err := os.Create(*outFile)
			if err != nil {
				return err
			}
			defer f.Close()
			off := uint32(0)
			for off < hdr.PayloadLen {
				chunk := hdr.PayloadLen - off
				if chunk > 0x8000 {
					chunk = 0x8000
				}
				r2, err := sess.Exec(b.MemRead(0xf069, off, chunk, 0))
				if err != nil {
					return err
				}
				if !z8.DualLayerOK(r2) || len(r2.Data) == 0 {
					return fmt.Errorf("0xf069 @ 0x%x failed: %s", off, r2.String())
				}
				if _, err := f.Write(r2.Data); err != nil {
					return err
				}
				off += uint32(len(r2.Data))
			}
			fmt.Printf("=> Saved %dB RAW buffer -> %s\n", off, *outFile)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 raw-buf failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8RawPull(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-raw-pull", flag.ContinueOnError)
	slot := fs.Uint("slot", uint(z8.DefaultRawPullSlot), "0xF068 slot selector: 2|3|7|13|14|15 (bitmask 0xE08C)")
	mode := fs.Uint("mode", 0, "0xF068 mode (0 or 1)")
	chunk := fs.Uint("chunk", uint(z8.DefaultRawPullChunk), "0xF069 bulk stream chunk size in bytes (e.g. 65536 or 262144)")
	roiSpec := fs.String("roi", "", "optional 0xF06B sensor/LV crop ROI as x,y,w,h")
	sdramNEF := fs.Bool("sdram-nef", false, "capture zero-card-wear full 45.7MP NEF to SDRAM via 0x9207+0x941C+0x1009")
	partial64 := fs.Bool("partial64", false, "with --sdram-nef, pull via chunked 0x9431 + 0x90C3 instead of 0x1009")
	withAF := fs.Bool("af", false, "with --sdram-nef, run AF before shutter (p1=-2); default is immediate no-AF (p1=-1)")
	timeoutMs := fs.Int("timeout-ms", 15000, "with --sdram-nef, event wait timeout in ms")
	outFile := fs.String("out", "", "output path for raw Bayer pixels, ROI pixels, or NEF payload")
	metaJSON := fs.String("meta-json", "", "optional output path for JSON descriptor & pixel statistics")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *roiSpec != "" && *sdramNEF {
		fmt.Fprintln(os.Stderr, "--roi and --sdram-nef are mutually exclusive")
		return 2
	}

	writeOutFile := func(path string, data []byte) error {
		if path == "" {
			return nil
		}
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
		return os.WriteFile(path, data, 0o644)
	}
	writeMeta := func(path string, v any) error {
		if path == "" {
			return nil
		}
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return writeOutFile(path, append(raw, '\n'))
	}

	// Mode A: --sdram-nef (zero-card-wear 45.7 MP NEF via 0x9207 + 0x941C + 0x1009/0x9431)
	if *sdramNEF {
		if !a.ConfirmDangerous(fmt.Sprintf("Trigger zero-card-wear Z8 SDRAM capture 0x9207(af=%v, media=SDRAM)", *withAF)) {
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
		res, err := z8.CaptureSDRAMNEF(sess, b, z8.SDRAMCaptureOptions{
			WithAF:       *withAF,
			UsePartial64: *partial64,
			Timeout:      time.Duration(*timeoutMs) * time.Millisecond,
			Progress:     os.Stdout,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 raw-pull --sdram-nef failed: %v\n", err)
			return 1
		}
		if *outFile != "" {
			if err := writeOutFile(*outFile, res.Data); err != nil {
				fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
				return 1
			}
			res.OutFile = *outFile
		}
		if err := writeMeta(*metaJSON, res); err != nil {
			fmt.Fprintf(os.Stderr, "write --meta-json %s failed: %v\n", *metaJSON, err)
			return 1
		}
		fmt.Printf("=> SDRAM Capture OK: handle=%s method=%s bytes=%d (%.2f MiB) format=%s tiff=%v elapsed=%.1fms\n",
			res.ObjectHandleHex, res.FetchMethod, res.ByteLen, float64(res.ByteLen)/(1024.0*1024.0),
			res.FormatHint, res.ValidTIFFHeader, res.ElapsedMs)
		if res.OutFile != "" {
			fmt.Printf("   saved: %s\n", res.OutFile)
		}
		if *metaJSON != "" {
			fmt.Printf("   meta : %s\n", *metaJSON)
		}
		return 0
	}

	// Mode B: --roi x,y,w,h (0xF06B cropped sensor/LV ROI capture)
	if *roiSpec != "" {
		x, y, w, h, err := z8.ParseROISpec(*roiSpec)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		_, sess, err := openZ8Session(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		b := &cmds.Builder{}
		restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
		defer restorePrio()
		var res *z8.RawROIResult
		err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
			var rerr error
			res, rerr = z8.PullRawROI(sess, b, x, y, w, h)
			return rerr
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 raw-pull --roi failed: %v\n", err)
			return 1
		}
		if *outFile != "" {
			if err := writeOutFile(*outFile, res.Pixels); err != nil {
				fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
				return 1
			}
			res.OutFile = *outFile
		}
		if err := writeMeta(*metaJSON, res); err != nil {
			fmt.Fprintf(os.Stderr, "write --meta-json %s failed: %v\n", *metaJSON, err)
			return 1
		}
		fmt.Printf("=> 0xF06B ROI (%d,%d %dx%d): fmt=%d ch=%d hdr=%dB pixels=%dB elapsed=%.1fms\n",
			res.X, res.Y, res.Width, res.Height, res.Header.PixelFormat, res.Header.Channels,
			res.Header.HeaderLen, res.Header.PayloadLen, res.ElapsedMs)
		if res.Stats != nil {
			fmt.Printf("   stats: mean=%.2f net=%.2f (OB=%.0f) min=%d max=%d clip=%d (%.3f%%)\n",
				res.Stats.Mean, res.Stats.MeanNet, res.Stats.BlackRefADU, res.Stats.Min, res.Stats.Max,
				res.Stats.ClipCount, res.Stats.ClipPct)
		}
		if res.OutFile != "" {
			fmt.Printf("   saved: %s\n", res.OutFile)
		}
		if *metaJSON != "" {
			fmt.Printf("   meta : %s\n", *metaJSON)
		}
		return 0
	}

	// Mode C: 0xF068 + 0xF069 full Bayer service RAW buffer pull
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

	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	b := &cmds.Builder{}
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	var res *z8.RawPullResult
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		var perr error
		res, perr = z8.PullRawBuffer(sess, b, z8.RawPullOptions{
			Slot:      uint32(*slot),
			Mode:      uint32(*mode),
			ChunkSize: uint32(*chunk),
			Progress:  os.Stdout,
		})
		return perr
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 raw-pull failed: %v\n", err)
		return 1
	}
	if *outFile != "" {
		if err := writeOutFile(*outFile, res.Data); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
		res.OutFile = *outFile
	}
	if err := writeMeta(*metaJSON, res); err != nil {
		fmt.Fprintf(os.Stderr, "write --meta-json %s failed: %v\n", *metaJSON, err)
		return 1
	}
	fmt.Printf("=> 0xF068/0xF069 RAW Pull OK: slot=%d (%s) fmt=%d %dx%d pitch=%d pulled=%dB chunks=%d elapsed=%.1fms (%.1f MiB/s)\n",
		res.Slot, res.SlotDesc, res.Header.Format, res.Header.Width, res.Header.Height, res.Header.Pitch,
		res.BytesPulled, res.Chunks, res.ElapsedMs, res.ThroughputMB)
	if res.Stats != nil {
		fmt.Printf("   stats (%db): mean=%.2f net=%.2f (OB=%.0f) bayer=[%.1f, %.1f, %.1f, %.1f] min=%d max=%d clip=%d (%.3f%%)\n",
			res.Stats.BitDepthHint, res.Stats.Mean, res.Stats.MeanNet, res.Stats.BlackRefADU,
			res.Stats.BayerMeans[0], res.Stats.BayerMeans[1], res.Stats.BayerMeans[2], res.Stats.BayerMeans[3],
			res.Stats.Min, res.Stats.Max, res.Stats.ClipCount, res.Stats.ClipPct)
	}
	if res.OutFile != "" {
		fmt.Printf("   saved: %s\n", res.OutFile)
	}
	if *metaJSON != "" {
		fmt.Printf("   meta : %s\n", *metaJSON)
	}
	return 0
}

func cmdZ8SubBusRead(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-subbus-read", flag.ContinueOnError)
	target := fs.Uint("target", 1, "subsystem service target (1, 2, 4, 5, 8; note: tgt 4 reads .bss CaptureService fields, NOT raw IMX609 SPI)")
	regStr := fs.String("reg", "0x0", "register/address (hex or dec)")
	length := fs.Uint("len", 4, "byte length")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	reg, err := parseUint32(*regStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --reg: %v\n", err)
		return 2
	}
	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	b := &cmds.Builder{}
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		c := b.MemRead(0xf04e, uint32(*target), reg, uint32(*length))
		res, err := sess.Exec(c)
		if err != nil {
			return err
		}
		if !z8.DualLayerOK(res) {
			return fmt.Errorf("%s (r1=0x%04x)", res.String(), z8.InnerR1(res))
		}
		fmt.Printf("0xF04E target=%d reg=0x%x (%dB):\n", *target, reg, len(res.Data))
		printHexDump64(res.Data, uint64(reg), 256)
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 subbus-read failed: %v\n", err)
		return 1
	}
	return 0
}

func cmdZ8PropsEx(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-props-ex", flag.ContinueOnError)
	kind := fs.String("kind", "props", "props (0x9439 p1=13) or ops (0x9439 p1=9)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p1 := uint32(13)
	if strings.EqualFold(*kind, "ops") {
		p1 = 9
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	b := &cmds.Builder{}
	c := b.Raw(0x9439, []uint32{p1}, nil)
	c.Danger = false
	res, err := sess.Exec(c)
	if err != nil || !res.OK {
		fmt.Fprintf(os.Stderr, "0x9439(%d) failed: %v %s\n", p1, err, res.String())
		return 1
	}
	codes, err := z8.DecodeVendorCodesEx(res.Data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("0x9439(%s, p1=%d): %d codes\n", *kind, p1, len(codes))
	for i, code := range codes {
		if i > 0 && i%8 == 0 {
			fmt.Println()
		}
		fmt.Printf(" 0x%08x", code)
	}
	fmt.Println()
	return 0
}

func cmdZ8PropGet(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-prop-get", flag.ContinueOnError)
	codeStr := fs.String("code", "0x0001d005", "DeviceProp code (16-bit uses 0x1015, 32-bit uses 0x943b)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	code, err := parseUint32(*codeStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --code: %v\n", err)
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	b := &cmds.Builder{}
	op := uint16(0x1015)
	if code > 0xffff {
		op = 0x943b
	}
	c := b.Raw(op, []uint32{code}, nil)
	c.Danger = false
	res, err := sess.Exec(c)
	if err != nil || !res.OK {
		fmt.Fprintf(os.Stderr, "prop-get 0x%08x (op 0x%04x) failed: %v %s\n", code, op, err, res.String())
		return 1
	}
	fmt.Printf("Prop 0x%08x (op 0x%04x) = %s (%dB)", code, op, hex.EncodeToString(res.Data), len(res.Data))
	if (code == 0x0001d005 || code == 0x0001d006) && len(res.Data) >= 1 {
		fmt.Printf(" [%s]", z8.SubjectDetectionName(res.Data[0]))
	}
	fmt.Println()
	return 0
}

func cmdZ8PropSet(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-prop-set", flag.ContinueOnError)
	codeStr := fs.String("code", "", "DeviceProp code")
	dataHex := fs.String("data", "", "hex value payload")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *codeStr == "" || *dataHex == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 prop-set --code 0x0001d005 --data 05")
		return 2
	}
	code, err := parseUint32(*codeStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --code: %v\n", err)
		return 2
	}
	payload, err := parseHex(*dataHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --data: %v\n", err)
		return 2
	}
	op := uint16(0x1016)
	if code > 0xffff {
		op = 0x943c
	}
	b := &cmds.Builder{}
	c := b.Raw(op, []uint32{code}, payload)
	c.Desc = fmt.Sprintf("Set DeviceProp 0x%08x (op 0x%04x, %dB)", code, op, len(payload))
	return dispatch(a, b, c, false)
}

func cmdZ8Events(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-events", flag.ContinueOnError)
	peek := fs.Bool("peek", false, "peek without draining Queue 1 (p1=1)")
	clearQ := fs.Bool("clear", false, "clear Queue 1 via 0x9461")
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
	if *clearQ {
		c := b.Raw(0x9461, nil, nil)
		c.Danger = false
		res, err := sess.Exec(c)
		if err != nil || !res.OK {
			fmt.Fprintf(os.Stderr, "0x9461 ClearEvent failed: %v %s\n", err, res.String())
			return 1
		}
		fmt.Println("=> OK 0x9461 ClearEvent")
		return 0
	}
	p1 := uint32(0)
	if *peek {
		p1 = 1
	}
	c := b.Raw(0x941c, []uint32{p1}, nil)
	c.Danger = false
	res, err := sess.Exec(c)
	if err != nil || !res.OK {
		fmt.Fprintf(os.Stderr, "0x941c GetEventEx failed: %v %s\n", err, res.String())
		return 1
	}
	evs, err := z8.DecodeEventsEx(res.Data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("0x941C GetEventEx(p1=%d): %d event(s)\n", p1, len(evs))
	for i, ev := range evs {
		fmt.Printf("  %2d) 0x%04X %-28s params=%v\n", i, ev.Code, ev.Name, ev.Params)
	}
	return 0
}

func cmdZ8HostMode(a *app.App, args []string) int {
	if len(args) == 0 || (args[0] != "0" && args[0] != "1") {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 host-mode 0|1")
		return 2
	}
	mode := uint32(0)
	if args[0] == "1" {
		mode = 1
	}
	b := &cmds.Builder{}
	return dispatch(a, b, b.ChangeCameraMode(mode), false)
}

func cmdZ8CamMode(a *app.App, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cam-mode <0..7> (0=Still,1=Interval,2=TimeLapse,3=Movie,4..6=AutoCapture,7=CustomWideAF)")
		return 2
	}
	v, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil || v > 7 {
		fmt.Fprintln(os.Stderr, "cam-mode must be 0..7")
		return 2
	}
	b := &cmds.Builder{}
	c := b.Raw(0x945c, []uint32{uint32(v)}, nil)
	c.Danger = false
	c.Desc = fmt.Sprintf("0x945C ChangeCameraModeEx(%d)", v)
	return dispatch(a, b, c, false)
}

func cmdZ8Capture(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-capture", flag.ContinueOnError)
	withAF := fs.Bool("af", false, "perform AF before shutter release (p1=-2); default is immediate no-AF (p1=-1)")
	media := fs.String("media", "card", "destination: card|sdram|prop")
	holdMs := fs.Int("hold-ms", 0, "continuous burst hold duration ms (p1=0x10 -> 0x920C stop)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p2 := uint32(0)
	switch strings.ToLower(*media) {
	case "card":
		p2 = 0
	case "sdram":
		p2 = 1
	case "prop":
		p2 = 2
	default:
		fmt.Fprintln(os.Stderr, "invalid --media (card|sdram|prop)")
		return 2
	}
	p1 := uint32(0xffffffff) // -1 immediate no-AF
	if *holdMs > 0 {
		p1 = 0x10
	} else if *withAF {
		p1 = 0xfffffffe // -2 AF + shutter
	}
	if !a.ConfirmDangerous(fmt.Sprintf("Trigger Z8 shutter 0x9207(p1=0x%x, p2=%d, holdMs=%d)", p1, p2, *holdMs)) {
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
	c := b.Raw(0x9207, []uint32{p1, p2}, nil)
	c.Danger = false
	res, err := sess.Exec(c)
	if err != nil || !res.OK {
		fmt.Fprintf(os.Stderr, "0x9207 capture failed: %v %s\n", err, res.String())
		return 1
	}
	if *holdMs > 0 {
		time.Sleep(time.Duration(*holdMs) * time.Millisecond)
		stop := b.Raw(0x920c, []uint32{0, 0}, nil)
		stop.Danger = false
		sres, serr := sess.Exec(stop)
		if serr != nil || !sres.OK {
			fmt.Fprintf(os.Stderr, "0x920c TerminateCapture failed: %v %s\n", serr, sres.String())
			return 1
		}
		fmt.Printf("=> OK 0x9207 continuous hold (%dms) + 0x920C terminated\n", *holdMs)
		return 0
	}
	fmt.Printf("=> OK 0x9207(0x%x, %d)\n", p1, p2)
	return 0
}

func cmdZ8LiveView(a *app.App, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 liveview start|stop|frame [--out frame.jpg] [--auto-start]")
		return 2
	}
	b := &cmds.Builder{}
	switch args[0] {
	case "start":
		c := b.Raw(0x9201, nil, nil)
		c.Danger = false
		return dispatch(a, b, c, false)
	case "stop":
		c := b.Raw(0x9202, nil, nil)
		c.Danger = false
		return dispatch(a, b, c, false)
	case "frame":
		fs := flag.NewFlagSet("z8-lv-frame", flag.ContinueOnError)
		outJpg := fs.String("out", "", "optional path to save decoded JPEG payload")
		autoStart := fs.Bool("auto-start", true, "start LiveView (0x9201) before grabbing 0x9428 and stop (0x9202) after")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		if *autoStart {
			st := b.Raw(0x9201, nil, nil)
			st.Danger = false
			if r, err := sess.Exec(st); err != nil || !r.OK {
				fmt.Fprintf(os.Stderr, "0x9201 StartLiveView failed: %v %s\n", err, r.String())
				return 1
			}
			defer func() {
				sp := b.Raw(0x9202, nil, nil)
				sp.Danger = false
				_, _ = sess.Exec(sp)
			}()
			time.Sleep(250 * time.Millisecond)
		}
		gf := b.Raw(0x9428, nil, nil)
		gf.Danger = false
		res, err := sess.Exec(gf)
		if err != nil || !res.OK {
			fmt.Fprintf(os.Stderr, "0x9428 GetLiveViewImageEx failed: %v %s\n", err, res.String())
			return 1
		}
		hdr, jpg, err := z8.DecodeLiveViewExHeader(res.Data)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		rollStr := "n/a"
		if !math.IsNaN(hdr.RollDeg) {
			rollStr = fmt.Sprintf("%.2f deg", hdr.RollDeg)
		}
		fmt.Printf("0x9428 LiveViewEx v%d.%d: hdr=%dB jpg=%dB (%dx%d) disp=%dx%d AF(en=%d drv=%d judge=%d boxes=%d pdaf=%d) thermal=%d overlayLE=0x%08x roll=%s\n",
			hdr.MajorVersion, hdr.MinorVersion, hdr.HeaderSize, hdr.JPEGPayloadBytes, hdr.JPEGWidth, hdr.JPEGHeight,
			hdr.WholeDisplayWidth, hdr.WholeDisplayHeight, hdr.AFEnabled, hdr.FocusDriving, hdr.FocusJudgement,
			hdr.BoxCount, hdr.ActivePDAFPoints, hdr.ThermalWarning, hdr.OverlayFlagsLE, rollStr)
		if *outJpg != "" && len(jpg) > 0 {
			if err := os.WriteFile(*outJpg, jpg, 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "save JPEG failed: %v\n", err)
				return 1
			}
			fmt.Printf("=> Saved JPEG (%dB) -> %s\n", len(jpg), *outJpg)
		}
		return 0
	default:
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 liveview start|stop|frame")
		return 2
	}
}

func cmdZ8AfDrive(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-af", flag.ContinueOnError)
	cancel := fs.Bool("cancel", false, "send 0x9206 AfDriveCancel instead of 0x90C1 AfDrive")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b := &cmds.Builder{}
	op := uint16(0x90c1)
	if *cancel {
		op = 0x9206
	}
	c := b.Raw(op, nil, nil)
	c.Danger = false
	return dispatch(a, b, c, false)
}

func cmdZ8MfDrive(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-mf", flag.ContinueOnError)
	dir := fs.Uint("dir", 1, "1=Infinity->Closest, 2=Closest->Infinity")
	step := fs.Uint("step", 10, "step count 1..32767")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if (*dir != 1 && *dir != 2) || *step == 0 || *step > 32767 {
		fmt.Fprintln(os.Stderr, "dir must be 1|2 and step must be 1..32767")
		return 2
	}
	b := &cmds.Builder{}
	c := b.Raw(0x9204, []uint32{uint32(*dir), uint32(*step)}, nil)
	c.Danger = false
	return dispatch(a, b, c, false)
}

func cmdZ8GripS1(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-grip-halfpress", flag.ContinueOnError)
	holdMs := fs.Int("hold-ms", 1000, "shutter half-press hold duration in ms")
	shutter := fs.Bool("shutter", false, "also press full shutter release (bit 1)")
	s2 := fs.Bool("s2", false, "legacy alias for --shutter (full shutter release, bit 1)")
	rec := fs.Bool("rec", false, "also press REC (bit 5)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var mask byte = 0x01
	if *shutter || *s2 {
		mask |= 0x02
	}
	if *rec {
		mask |= 0x20
	}
	if !a.ConfirmDangerous(fmt.Sprintf("MC-N10 Virtual Grip 0x9455..0x9457 (mask=0x%02x, hold=%dms)", mask, *holdMs)) {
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
	// 0x9455 NotifyConnectedAccessoryInfo: [u16 id=1, PTP_STR "MC-N10", u8 batt=100, u8 st=1]
	acc := []byte{0x01, 0x00}
	acc = append(acc, ptp.EncodePTPString("MC-N10")...)
	acc = append(acc, 100, 1)
	for _, c := range []cmds.Command{
		b.Raw(0x9455, nil, acc),
		b.Raw(0x9456, nil, nil),
		b.Raw(0x9457, nil, []byte{mask, 0, 0, 0, 0}),
	} {
		c.Danger = false
		if res, err := sess.Exec(c); err != nil || !res.OK {
			fmt.Fprintf(os.Stderr, "grip step 0x%04x failed: %v %s\n", c.Wire.Code, err, res.String())
			return 1
		}
	}
	if *holdMs > 0 {
		time.Sleep(time.Duration(*holdMs) * time.Millisecond)
	}
	rel := b.Raw(0x9457, nil, []byte{0, 0, 0, 0, 0})
	rel.Danger = false
	_, _ = sess.Exec(rel)
	fmt.Printf("=> OK MC-N10 virtual grip mask=0x%02x held %dms and released\n", mask, *holdMs)
	return 0
}

func cmdZ8CardDump(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-card-dump", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 || (fs.Arg(0) != "elog" && fs.Arg(0) != "rdata") {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 card-dump [--keep-awake] elog|rdata")
		return 2
	}
	sub := uint32(0xc001)
	if fs.Arg(0) == "rdata" {
		sub = 0xc002
	}
	b := &cmds.Builder{}
	c := b.MemAreaCtrl(sub)
	c.Danger = true
	c.Desc = fmt.Sprintf("Dump %s to camera card (0x94fd/0x%04x)", strings.ToUpper(fs.Arg(0)), sub)
	if why := c.Blocked(); why != "" {
		fmt.Fprintln(os.Stderr, why)
		return 1
	}
	if !a.ConfirmDangerous(c.Desc) {
		fmt.Println("Cancelled.")
		return 1
	}
	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	res, err := transport.ExecCommand(sess, b, c, autoMaint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 card-dump failed: %v\n", err)
		return 1
	}
	fmt.Println("=>", res)
	if !res.OK {
		return 1
	}
	return 0
}

func cmdZ8Subcodes(args []string) int {
	fs := flag.NewFlagSet("z8-subcodes", flag.ContinueOnError)
	filter := fs.String("filter", "", "case-insensitive filter substring")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	f := strings.ToLower(strings.TrimSpace(*filter))
	list := z8.CatalogSubcodes()
	n := 0
	for _, e := range list {
		line := fmt.Sprintf("0x%04X  0x%04X  %-12s  %-28s  %s", e.Subcode, e.WireOp, e.Category, e.Params, e.Summary)
		if f != "" && !strings.Contains(strings.ToLower(line), f) {
			continue
		}
		fmt.Println(line)
		n++
	}
	fmt.Printf("(%d entries shown)\n", n)
	return 0
}

func cmdZ8P0ToP5(a *app.App, args []string) int {
	fs := flag.NewFlagSet("z8-p0-p5", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "./z8_safety_state", "directory to store fingerprint & P5 rollback JSON")
	noCanary := fs.Bool("no-canary", false, "run P0..P4 read-only checks only (skip P5 4B NK01 canary)")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*noCanary {
		if !a.ConfirmDangerous("Run Z8 P0..P5 safety prep + reversible 4B 0xF033 canary (NK01 -> 00000000) at inert 0x0a02984664") {
			fmt.Println("Cancelled.")
			return 1
		}
	}
	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	restorePrio, _ := preserveUSBPrio(sess, b, true, *keepAwake)
	defer restorePrio()
	rep, err := z8.RunP0ToP5(sess, b, *stateDir, !*noCanary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "P0..P5 FAILED: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(raw))
	if rep.P5CanaryTested {
		fmt.Printf("\n[P0..P5 PASS] model=%q fw=%q bat=%d%% shutter=%d rule1_deny=%v anchors=6/6 canary=%s->%s rollback=%s\n",
			rep.P1Model, rep.P2ICUVersion, rep.P1BatteryPct, rep.P2ShutterTotal, rep.P3Rule1DenyOK,
			rep.P5CanaryReadHex, rep.P5RestoredHex, rep.P5RollbackFile)
	} else {
		fmt.Printf("\n[P0..P4 PASS] model=%q fw=%q bat=%d%% shutter=%d rule1_deny=%v anchors=6/6 (canary skipped)\n",
			rep.P1Model, rep.P2ICUVersion, rep.P1BatteryPct, rep.P2ShutterTotal, rep.P3Rule1DenyOK)
	}
	return 0
}

func cmdZ8Rollback(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-rollback", flag.ContinueOnError)
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 rollback [--keep-awake] <rollback.json>")
		return 2
	}
	rbFile := fs.Arg(0)
	if !a.ConfirmDangerous("Restore Z8 volatile DRAM bytes from " + rbFile) {
		fmt.Println("Cancelled.")
		return 1
	}
	_, sess, err := openZ8Session(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	b := &cmds.Builder{}
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	var rec *z8.RollbackRecord
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		var rerr error
		rec, rerr = z8.ApplyRollback(sess, b, rbFile)
		return rerr
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "rollback failed: %v\n", err)
		return 1
	}
	fmt.Printf("=> [ROLLBACK PASS] restored %d region(s) for probe %q\n", len(rec.Entries), rec.ProbeID)
	return 0
}

func cmdZ8DGOStatus(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dgo-status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output full JSON report to stdout")
	outFile := fs.String("out", "", "optional JSON file output")
	keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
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
	restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
	defer restorePrio()
	var st *z8.DGOStatusReport
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		var serr error
		st, serr = z8.ReadDGOStatus(sess, b)
		return serr
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dgo-status failed: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	if *outFile != "" {
		if dir := filepath.Dir(*outFile); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o755)
		}
		if err := os.WriteFile(*outFile, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
	}
	if *asJSON {
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("Z8 DGO Live Status (%s)\n", st.CapturedAt)
	fmt.Printf("  SZ_Info DRAM mirror (*%s) : %s (mapped_lpddr4x=%v)\n",
		st.SZInfoPtrVA, st.SZInfoMirrorBaseHex, st.SZInfoMirrorMapped)
	fmt.Printf("  CTX PPC pre-gain [%s] : [0x%04x, 0x%04x, 0x%04x, 0x%04x] (%.4fx, %.4fx, %.4fx, %.4fx) unity=%v\n",
		st.CTXPPCVA, st.CTXPPC[0], st.CTXPPC[1], st.CTXPPC[2], st.CTXPPC[3],
		st.CTXPPCGainX[0], st.CTXPPCGainX[1], st.CTXPPCGainX[2], st.CTXPPCGainX[3], st.CTXPPCUnityLocked)
	fmt.Printf("  SH  PPC pre-gain [%s] : [0x%04x, 0x%04x, 0x%04x, 0x%04x] (%.4fx, %.4fx, %.4fx, %.4fx) unity=%v\n",
		st.SHPPCVA, st.SHPPC[0], st.SHPPC[1], st.SHPPC[2], st.SHPPC[3],
		st.SHPPCGainX[0], st.SHPPCGainX[1], st.SHPPCGainX[2], st.SHPPCGainX[3], st.SHPPCUnityLocked)
	fmt.Printf("  PPC 1008 Bias Status          : %s\n", st.PPCBiasStatus)
	fmt.Printf("  Reg 0x0084 FDG_SEL staging    : %s\n", st.Reg0084Desc)
	fmt.Printf("  CTX (mode=%d phase=%d)         : PriSv=(%d,%d) PriTv=(%d,%d) SecSv=(%d,%d) SecTv=(%d,%d)\n",
		st.CTX.ModeID, st.CTX.Phase,
		st.CTX.PriSv.Scale, st.CTX.PriSv.Val, st.CTX.PriTv.Scale, st.CTX.PriTv.Val,
		st.CTX.SecSv.Scale, st.CTX.SecSv.Val, st.CTX.SecTv.Scale, st.CTX.SecTv.Val)
	fmt.Printf("  SH  (mode=%d phase=%d)         : PriSv=(%d,%d) PriTv=(%d,%d) SecSv=(%d,%d) SecTv=(%d,%d)\n",
		st.SH.ModeID, st.SH.Phase,
		st.SH.PriSv.Scale, st.SH.PriSv.Val, st.SH.PriTv.Scale, st.SH.PriTv.Val,
		st.SH.SecSv.Scale, st.SH.SecSv.Val, st.SH.SecTv.Scale, st.SH.SecTv.Val)
	fmt.Printf("  APP_LIVE                      : PriSv=(%d,%d) SecSv=(%d,%d)\n",
		st.AppLive.PriSv.Scale, st.AppLive.PriSv.Val, st.AppLive.SecSv.Scale, st.AppLive.SecSv.Val)
	fmt.Printf("  APP_SAVED                     : PriSv=(%d,%d) SecSv=(%d,%d)\n",
		st.AppSaved.PriSv.Scale, st.AppSaved.PriSv.Val, st.AppSaved.SecSv.Scale, st.AppSaved.SecSv.Val)
	fmt.Printf("  LvRaw buffer cache            : ptr=%s len=%dB active_slots=%d\n",
		st.LvRawTypedPtr, st.LvRawTypedLen, st.ActiveSlotCount)
	if *outFile != "" {
		fmt.Printf("  saved JSON                    : %s\n", *outFile)
	}
	return 0
}

func cmdZ8DGOPair(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dgo-pair", flag.ContinueOnError)
	schedule := fs.String("schedule", "96", "isolated secondary-CG schedule: 96|equiv-frac")
	slot := fs.Uint("slot", uint(z8.DefaultRawPullSlot), "0xF068 L0 slot selector: 2|3|7|13|14|15 (bitmask 0xE08C)")
	mode := fs.Uint("mode", 0, "0xF068 L0 mode (0 or 1)")
	l1Slot := fs.Uint("l1-slot", 0, "optional 0xF068 L1 full-frame slot (0=off, e.g. 7 or 14)")
	l1Mode := fs.Uint("l1-mode", 0, "0xF068 L1 mode (0 or 1)")
	chunk := fs.Uint("chunk", uint(z8.DefaultRawPullChunk), "0xF069 chunk size in bytes")
	lockPPC := fs.Bool("lock-ppc-gain", true, "lock [CTX+0x148..0x154] and [SH+0x148..0x154] to 0x1000 (1.0x) with save/restore")
	sdramNEF := fs.Bool("sdram-nef", false, "also capture full-res L1 NEF via 0x9207+0x941C+0x1009 (zero card wear)")
	partial64 := fs.Bool("partial64", false, "with --sdram-nef, pull via 0x9431 + 0x90C3 instead of 0x1009")
	settleMs := fs.Int("settle-ms", 150, "settle wait in ms after arming DRAM schedule")
	outDir := fs.String("out-dir", "./z8_dgo_pair", "output directory for raw frames, NEFs, rollback & summary JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	sched := strings.TrimSpace(*schedule)
	if sched != "96" && sched != "equiv-frac" {
		fmt.Fprintf(os.Stderr, "invalid --schedule %q (want 96 or equiv-frac)\n", *schedule)
		return 2
	}
	if err := z8.ValidateRawBufSlot(uint32(*slot)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *mode >= 2 || *l1Mode >= 2 {
		fmt.Fprintln(os.Stderr, "invalid --mode / --l1-mode (must be 0 or 1)")
		return 2
	}
	if *l1Slot != 0 {
		if err := z8.ValidateRawBufSlot(uint32(*l1Slot)); err != nil {
			fmt.Fprintf(os.Stderr, "invalid --l1-slot: %v\n", err)
			return 2
		}
	}
	if *chunk == 0 {
		fmt.Fprintln(os.Stderr, "invalid --chunk 0 (must be > 0)")
		return 2
	}

	if !a.ConfirmDangerous(fmt.Sprintf(
		"Run Z8 Stage 2 DGO LCG/HCG pair (schedule=%s slot=%d lockPPC=%v sdramNEF=%v l1Slot=%d; auto-restores CTX/SH/APP_LIVE/APP_SAVED in defer)",
		sched, *slot, *lockPPC, *sdramNEF, *l1Slot)) {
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
	var rep *z8.DGOPairReport
	err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
		var perr error
		rep, perr = z8.RunDGOPair(sess, b, z8.DGOPairOptions{
			Schedule:        sched,
			L0Slot:          uint32(*slot),
			L0Mode:          uint32(*mode),
			L1Slot:          uint32(*l1Slot),
			L1Mode:          uint32(*l1Mode),
			ChunkSize:       uint32(*chunk),
			LockPPCGain:     *lockPPC,
			CaptureSDRAMNEF: *sdramNEF,
			SDRAMOpts:       z8.SDRAMCaptureOptions{UsePartial64: *partial64},
			SettleDelay:     time.Duration(*settleMs) * time.Millisecond,
			OutDir:          *outDir,
			Progress:        os.Stdout,
		})
		return perr
	})
	if err != nil {
		if rep != nil {
			fmt.Fprintf(os.Stderr, "dgo-pair restore status: restored_ok=%v regions=%d rollback=%s summary=%s\n",
				rep.RestoredOK, rep.RestoredRegions, rep.RollbackFile, rep.SummaryFile)
		}
		fmt.Fprintf(os.Stderr, "z8 dgo-pair failed: %v\n", err)
		return 1
	}

	printHalf := func(label string, f *z8.DGOPairFrameSummary) {
		if f == nil || f.L0 == nil {
			return
		}
		if f.L0.Stats != nil {
			fmt.Printf("  %-3s L0 (slot %d): mean=%.2f net=%.2f (OB=%.0f) min=%d max=%d clip=%d (%.3f%%) reg0084=%s\n",
				label, f.L0.Slot, f.L0.Stats.Mean, f.L0.Stats.MeanNet, f.L0.Stats.BlackRefADU,
				f.L0.Stats.Min, f.L0.Stats.Max, f.L0.Stats.ClipCount, f.L0.Stats.ClipPct, f.Reg0084Desc)
		} else {
			fmt.Printf("  %-3s L0 (slot %d): %dB (%dx%d fmt=%d) reg0084=%s\n",
				label, f.L0.Slot, f.L0.BytesPulled, f.L0.Header.Width, f.L0.Header.Height, f.L0.Header.Format, f.Reg0084Desc)
		}
		if f.L1Raw != nil && f.L1Raw.Stats != nil {
			fmt.Printf("  %-3s L1 (slot %d): mean=%.2f net=%.2f (OB=%.0f) clip=%d (%.3f%%)\n",
				label, f.L1Raw.Slot, f.L1Raw.Stats.Mean, f.L1Raw.Stats.MeanNet, f.L1Raw.Stats.BlackRefADU,
				f.L1Raw.Stats.ClipCount, f.L1Raw.Stats.ClipPct)
		}
		if f.L1NEF != nil {
			fmt.Printf("  %-3s L1 NEF     : %dB (%s tiff=%v) -> %s\n",
				label, f.L1NEF.ByteLen, f.L1NEF.FormatHint, f.L1NEF.ValidTIFFHeader, f.L1NEF.OutFile)
		}
	}
	fmt.Printf("\n=== Stage 2 Physical DGO Pair Result (schedule=%s, lockPPC=%v) ===\n", rep.Schedule, rep.LockPPCGain)
	printHalf("LCG", rep.LCG)
	printHalf("HCG", rep.HCG)
	if rep.Comparison != nil {
		fmt.Printf("  Verdict        : %s -- %s\n", rep.Comparison.Verdict, rep.Comparison.Summary)
	}
	fmt.Printf("  DRAM Restored  : ok=%v (%d regions verified)\n", rep.RestoredOK, rep.RestoredRegions)
	fmt.Printf("  Summary JSON   : %s\n", rep.SummaryFile)
	return 0
}

func cmdZ8DGOProbe(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 dgo-probe status|snapshot|fingerprint|models|arm|restore|hotexec-report")
		return 2
	}
	switch args[0] {
	case "status":
		return cmdZ8DGOStatus(a, args[1:], autoMaint)
	case "models":
		for _, m := range z8.CrossModelDGOMatrix() {
			fmt.Printf("[%s] %s\n  Arch : %s\n  Regs : %s\n  Rule : %s\n\n",
				m.Camera, m.Sensor, m.Architecture, m.KeyRegisters, m.TransferToZ8Rule)
		}
		return 0
	case "hotexec-report":
		for _, p := range z8.HotExecFeasibilityMatrix() {
			status := "NOT LIVE-SAFE"
			if p.LiveSafeNow {
				status = "LIVE-SAFE NOW"
			}
			fmt.Printf("[%s] %s\n  Privilege : %s\n  FlashRisk : %s\n  Summary   : %s\n\n",
				status, p.Plane, p.Privilege, p.FlashRisk, p.Summary)
		}
		return 0
	case "fingerprint":
		fs := flag.NewFlagSet("dgo-fingerprint", flag.ContinueOnError)
		outFile := fs.String("out", "", "optional JSON file output")
		keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		_, sess, err := openZ8Session(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		b := &cmds.Builder{}
		restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
		defer restorePrio()
		var fp *z8.DGOFactoryFingerprint
		err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
			var ferr error
			fp, ferr = z8.CaptureDGOFactoryFingerprint(sess, b)
			return ferr
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "dgo-probe fingerprint failed: %v\n", err)
			return 1
		}
		raw, _ := json.MarshalIndent(fp, "", "  ")
		fmt.Println(string(raw))
		if *outFile != "" {
			if err := os.WriteFile(*outFile, append(raw, '\n'), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
				return 1
			}
		}
		return 0
	case "snapshot":
		fs := flag.NewFlagSet("dgo-snapshot", flag.ContinueOnError)
		outFile := fs.String("out", "", "optional JSON file output")
		keepAwake := fs.Bool("keep-awake", false, "do not auto-restore cool USB Transfer Priority after 0xF001/0xF002")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		_, sess, err := openZ8Session(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()
		b := &cmds.Builder{}
		restorePrio, _ := preserveUSBPrio(sess, b, autoMaint, *keepAwake)
		defer restorePrio()
		var snap *z8.DGOSnapshot
		err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
			var serr error
			snap, serr = z8.CaptureDGOSnapshot(sess, b)
			return serr
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "dgo-probe snapshot failed: %v\n", err)
			return 1
		}
		raw, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(raw))
		if *outFile != "" {
			if err := os.WriteFile(*outFile, append(raw, '\n'), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
				return 1
			}
		}
		return 0
	case "arm":
		fs := flag.NewFlagSet("dgo-arm", flag.ContinueOnError)
		schedule := fs.String("schedule", "96", "schedule: 96 (Sv 96,492/736) or equiv-frac (Sv 192,1407 vs 64,469)")
		secHCG := fs.Bool("sec-hcg", true, "arm secondary HCG (0x02); false arms secondary LCG (0x00)")
		lockPPC := fs.Bool("lock-ppc", true, "lock CTX/SH 4-ch PPC pre-multiplier to 0x1000")
		stateDir := fs.String("state-dir", "./z8_dgo_state", "directory to save non-overwriting rollback JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if !a.ConfirmDangerous(fmt.Sprintf("Arm reversible Z8 DGO isolated secondary-CG schedule=%s (secHCG=%v lockPPC=%v)", *schedule, *secHCG, *lockPPC)) {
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
		var rbPath string
		var rb *z8.RollbackRecord
		err = transport.ExecWithMaint(sess, b, autoMaint, func() error {
			var aerr error
			rbPath, rb, aerr = z8.ArmIsolatedSecondaryCGSchedule(sess, b, *stateDir, *schedule, *secHCG, *lockPPC)
			return aerr
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "dgo-probe arm failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> [DGO ARM PASS] probe=%s schedule=%s regions=%d rollback=%s\n", rb.ProbeID, *schedule, len(rb.Entries), rbPath)
		return 0
	case "restore":
		return cmdZ8Rollback(a, args[1:], autoMaint)
	default:
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 dgo-probe snapshot|fingerprint|models|arm|restore|hotexec-report")
		return 2
	}
}

func cmdZ8DGOFuse(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 dgo-fuse self-verify|run|write-cal|inspect-cal")
		return 2
	}
	switch args[0] {
	case "self-verify":
		fs := flag.NewFlagSet("dgo-self-verify", flag.ContinueOnError)
		width := fs.Uint("width", 2760, "benchmark width (<=8280)")
		height := fs.Uint("height", 1840, "benchmark height (<=5520)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		w, h := uint32(*width), uint32(*height)
		n := int(w) * int(h)
		hcg := make([]uint16, n)
		lcg := make([]uint16, n)
		out := make([]uint16, n)
		for y := uint32(0); y < h; y++ {
			for x := uint32(0); x < w; x++ {
				idx := int(y*w + x)
				hcg[idx] = uint16(994 + ((idx * 37) % 15000))
				lcg[idx] = uint16(1000 + ((idx * 7) % 14000))
			}
		}
		fullCal := z8.DefaultIMX609Cal(z8.DGOModeCompand14B)
		projCal, err := z8.ProjectCal3to1(fullCal, 2, 2, w)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		// Verify fail-closed on bad CRC
		bad := *projCal
		bad.CRC32 ^= 0x80000000
		if rc := z8.DGOFuseFrame(&z8.DGOJob{HCGIn: hcg, LCGIn: lcg, RawOut: out, Cal: &bad, Width: w, Height: h, StridePx: w}); rc != z8.DGOErrBadCRC {
			fmt.Fprintf(os.Stderr, "FAIL: bad CRC returned %d want %d\n", rc, z8.DGOErrBadCRC)
			return 1
		}
		for _, mode := range []uint8{z8.DGOModeCompand14B, z8.DGOModeLinear14B, z8.DGOModeLinear16BDbg} {
			mc := *projCal
			mc.DGOMode = mode
			t0 := time.Now()
			rc := z8.DGOFuseFrame(&z8.DGOJob{HCGIn: hcg, LCGIn: lcg, RawOut: out, Cal: &mc, Width: w, Height: h, StridePx: w})
			dt := time.Since(t0)
			if rc != z8.DGOOK {
				fmt.Fprintf(os.Stderr, "FAIL: mode %d returned %d\n", mode, rc)
				return 1
			}
			minV, maxV := uint16(65535), uint16(0)
			for _, v := range out {
				if v < minV {
					minV = v
				}
				if v > maxV {
					maxV = v
				}
			}
			mpPerSec := (float64(n) / 1e6) / dt.Seconds()
			fmt.Printf("  mode=%d (%dx%d, %.2f MP): OK in %.2f ms (%.1f MP/s) out=[%d..%d] pdaf=(%d,%d) crc=0x%08x\n",
				mode, w, h, float64(n)/1e6, float64(dt.Microseconds())/1000.0, mpPerSec,
				minV, maxV, mc.PDAFRowPeriod, mc.PDAFRowPhase, mc.CRC32)
		}
		fmt.Println("=> [DGO KERNEL SELF-VERIFY PASS] all 3 modes + 3:1 lattice projection + CRC fail-closed OK")
		return 0

	case "write-cal":
		fs := flag.NewFlagSet("dgo-write-cal", flag.ContinueOnError)
		outPath := fs.String("out", "Z8DGO.CAL", "output calibration file (140,752 B)")
		mode := fs.Uint("mode", 1, "DGO mode (1=COMPAND_14B, 2=LINEAR_14B, 3=LINEAR_16B_DBG)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		cal := z8.DefaultIMX609Cal(uint8(*mode))
		raw := cal.PackCal()
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("=> Wrote %dB ZDGO cal (mode=%d crc=0x%08x) -> %s\n", len(raw), cal.DGOMode, cal.CRC32, *outPath)
		return 0

	case "inspect-cal":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 dgo-fuse inspect-cal <Z8DGO.CAL>")
			return 2
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		cal, err := z8.UnpackDGOCal(raw)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		calc := cal.ComputeBodyCRC()
		fmt.Printf("ZDGO Cal: magic=0x%08x ver=%d mode=%d pdaf=(%d,%d) crc=0x%08x (calc=0x%08x ok=%v)\n",
			cal.Magic, cal.Version, cal.DGOMode, cal.PDAFRowPeriod, cal.PDAFRowPhase, cal.CRC32, calc, calc == cal.CRC32)
		fmt.Printf("  OB_HCG_Q4=%v OB_LCG_Q4=%v Gain_Q12=%v Knee=[%d..%d] PDAF_Knee=[%d..%d] NormQ15=%d OBOut=%d\n",
			cal.OBHCGQ4, cal.OBLCGQ4, cal.GainQ12, cal.TLoADU, cal.THiADU, cal.PDAFTLoADU, cal.PDAFTHiADU, cal.NormQ15, cal.OBOutADU)
		if calc != cal.CRC32 {
			return 1
		}
		return 0

	case "run":
		fs := flag.NewFlagSet("dgo-run", flag.ContinueOnError)
		hcgPath := fs.String("hcg", "", "HCG uint16 LE raw plane")
		lcgPath := fs.String("lcg", "", "LCG uint16 LE raw plane")
		calPath := fs.String("cal", "", "optional Z8DGO.CAL (default: nominal IMX609)")
		outPath := fs.String("out", "", "output uint16 LE fused plane")
		width := fs.Uint("width", 0, "image width")
		height := fs.Uint("height", 0, "image height")
		mode := fs.Uint("mode", 1, "1=COMPAND_14B 2=LINEAR_14B 3=LINEAR_16B_DBG")
		aux12 := fs.Bool("aux12", false, "shift 12-bit auxiliary plane << 2 before fusion")
		latDY := fs.Int("lattice-dy", -1, "optional 3:1 Bayer lattice projection dy (0..2)")
		latDX := fs.Int("lattice-dx", 0, "optional 3:1 Bayer lattice projection dx (0..2)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *hcgPath == "" || *lcgPath == "" || *outPath == "" || *width == 0 || *height == 0 {
			fmt.Fprintln(os.Stderr, "required: --hcg --lcg --width --height --out")
			return 2
		}
		readU16 := func(p string) ([]uint16, error) {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			if len(b)%2 != 0 {
				return nil, fmt.Errorf("%s odd byte length %d", p, len(b))
			}
			u := make([]uint16, len(b)/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
			}
			return u, nil
		}
		hcg, err := readU16(*hcgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		lcg, err := readU16(*lcgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if *aux12 {
			lcg = z8.ScaleAux12To14(lcg)
		}
		var cal *z8.DGOCal
		if *calPath != "" {
			raw, err := os.ReadFile(*calPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			cal, err = z8.UnpackDGOCal(raw)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		} else {
			cal = z8.DefaultIMX609Cal(uint8(*mode))
		}
		if *latDY >= 0 {
			cal, err = z8.ProjectCal3to1(cal, *latDY, *latDX, uint32(*width))
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		cal.DGOMode = uint8(*mode)
		out := make([]uint16, int(*width)*int(*height))
		t0 := time.Now()
		rc := z8.DGOFuseFrame(&z8.DGOJob{
			HCGIn: hcg, LCGIn: lcg, RawOut: out, Cal: cal,
			Width: uint32(*width), Height: uint32(*height), StridePx: uint32(*width),
		})
		dt := time.Since(t0)
		if rc != z8.DGOOK {
			fmt.Fprintf(os.Stderr, "DGOFuseFrame failed: rc=%d\n", rc)
			return 1
		}
		outBytes := make([]byte, len(out)*2)
		for i, v := range out {
			binary.LittleEndian.PutUint16(outBytes[i*2:i*2+2], v)
		}
		if err := os.WriteFile(*outPath, outBytes, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("=> Fused %dx%d (mode=%d) in %.2f ms -> %s\n", *width, *height, *mode, float64(dt.Microseconds())/1000.0, *outPath)
		return 0
	default:
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 dgo-fuse self-verify|run|write-cal|inspect-cal")
		return 2
	}
}

func cmdZ8DGOHotRun(a *app.App, args []string) int {
	fs := flag.NewFlagSet("dgo-hotrun", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "./z8_dgo_hotrun", "output directory for prep, telemetry, rollback & kernel report")
	noCanary := fs.Bool("no-canary", false, "skip P5 reversible 4B 0xF033 canary")
	withLV := fs.Bool("liveview", false, "also capture and decode one 0x9428 LiveView frame")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	totalSteps := 4
	if *withLV {
		totalSteps = 5
	}
	step := 1
	fmt.Printf("=== [%d/%d] Safe Hot-Execution Feasibility & Safety Prep ===\n", step, totalSteps)
	for _, p := range z8.HotExecFeasibilityMatrix() {
		if p.LiveSafeNow {
			fmt.Printf("  ACTIVE PLANE: %s (%s)\n", p.Plane, p.FlashRisk)
		}
	}
	if !*noCanary {
		if !a.ConfirmDangerous("Execute Z8 DGO safe hot-run: P0..P5 + reversible 4B canary + live DGO telemetry + host DGO synthesis kernel verification") {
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
	b := &cmds.Builder{}

	step++
	fmt.Printf("=== [%d/%d] Running Live Z8 P0..P5 Safety Prep & DGO DRAM Telemetry ===\n", step, totalSteps)
	rep, err := z8.RunP0ToP5(sess, b, *stateDir, !*noCanary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dgo-hotrun prep failed: %v\n", err)
		return 1
	}
	fmt.Printf("  Model=%q FW=%q Battery=%d%% Shutter=%d Rule1Deny=%v Anchors=6/6 Canary=%v (%s->%s)\n",
		rep.P1Model, rep.P2ICUVersion, rep.P1BatteryPct, rep.P2ShutterTotal,
		rep.P3Rule1DenyOK, rep.P5CanaryTested, rep.P5CanaryReadHex, rep.P5RestoredHex)
	if rep.P4DGOSnapshot != nil {
		s := rep.P4DGOSnapshot
		fmt.Printf("  CTX: mode=%d PriSv=(%d,%d) SecSv=(%d,%d) PPC=0x%x/%x/%x/%x Reg0084=%s FPTR=%s LvSlots=%d\n",
			s.CTX.ModeID, s.CTX.PriSv.Scale, s.CTX.PriSv.Val, s.CTX.SecSv.Scale, s.CTX.SecSv.Val,
			s.CTX.PPC[0], s.CTX.PPC[1], s.CTX.PPC[2], s.CTX.PPC[3],
			s.Reg0084Desc, s.SZInfoPtrHex, s.ActiveSlotCount)
	}

	step++
	fmt.Printf("=== [%d/%d] Capturing Live Z8 ICU_SZ_INFO Gain Calibration & CMOS Readout Fingerprint ===\n", step, totalSteps)
	var fp *z8.DGOFactoryFingerprint
	if ferr := transport.ExecWithMaint(sess, b, true, func() error {
		var e error
		fp, e = z8.CaptureDGOFactoryFingerprint(sess, b)
		return e
	}); ferr != nil {
		fmt.Fprintf(os.Stderr, "  warning: factory fingerprint failed: %v\n", ferr)
	} else {
		fmt.Printf("  Selector=%d ThreshByte=%d (scale192=%d scale96=%d scale64=%d) RepeatOK=%v Slot14Ctrl=%v SDES0=%dx%d SDES1=%dx%d Q0601=%d Q0603=%d\n",
			fp.GainSelector, fp.SelectedThreshold, fp.ThresholdsByScale["scale_192"], fp.ThresholdsByScale["scale_96"], fp.ThresholdsByScale["scale_64"],
			fp.RepeatIdentical, fp.Slot14PositiveCtrl, fp.SDES0Mode0.Width, fp.SDES0Mode0.Height,
			fp.SDES1Mode0.Width, fp.SDES1Mode0.Height, fp.Mode0LocalTimingQ0, fp.Mode0LocalTimingQ1)
		if fpRaw, err := json.MarshalIndent(fp, "", "  "); err == nil {
			_ = os.WriteFile(filepath.Join(*stateDir, "dgo_factory_fingerprint.json"), append(fpRaw, '\n'), 0o644)
		}
	}

	if *withLV {
		step++
		fmt.Printf("=== [%d/%d] Capturing 0x9428 LiveView Telemetry Frame ===\n", step, totalSteps)
		st := b.Raw(0x9201, nil, nil)
		st.Danger = false
		if r, err := sess.Exec(st); err == nil && r.OK {
			time.Sleep(250 * time.Millisecond)
			gf := b.Raw(0x9428, nil, nil)
			gf.Danger = false
			if fr, err := sess.Exec(gf); err == nil && fr.OK {
				if hdr, jpg, err := z8.DecodeLiveViewExHeader(fr.Data); err == nil {
					fmt.Printf("  0x9428 v%d.%d: %dx%d jpg=%dB boxes=%d pdaf=%d thermal=%d\n",
						hdr.MajorVersion, hdr.MinorVersion, hdr.JPEGWidth, hdr.JPEGHeight,
						len(jpg), hdr.BoxCount, hdr.ActivePDAFPoints, hdr.ThermalWarning)
					_ = os.WriteFile(filepath.Join(*stateDir, "liveview_0x9428.jpg"), jpg, 0o644)
				}
			}
			sp := b.Raw(0x9202, nil, nil)
			sp.Danger = false
			_, _ = sess.Exec(sp)
		}
	}

	step++
	fmt.Printf("=== [%d/%d] Executing Host-Side Bit-Exact DGO Synthesis Kernel (3 Modes + 3:1 Lattice) ===\n", step, totalSteps)
	if rc := cmdZ8DGOFuse([]string{"self-verify", "--width", "2760", "--height", "1840"}); rc != 0 {
		return rc
	}
	if raw, err := json.MarshalIndent(rep, "", "  "); err == nil {
		out := filepath.Join(*stateDir, "dgo_hotrun_report.json")
		_ = os.WriteFile(out, append(raw, '\n'), 0o644)
		fmt.Printf("=> Saved full report -> %s\n", out)
	}
	return 0
}

func printZ8ModelUsage() {
	fmt.Print(`nknopen z8 model -- Nikon Z 8 v3.12 AF / Subject-Detection Model (.ZMD v1) tools

Subcommands:
  z8 model slots [--json]
      List all frozen Z 8 v3.12 IPU (Slots 0..8; Slot 5 AE/AWB/ADL HARD-BLOCKED) & NP2K (M0..M2) slots
  z8 model inspect [--json] <file.zmd|file.bin>
      Auto-detect and validate ZMD1 v1 package, community Z8M1 wrapper, raw XM6NeuPro QDATA, or PCNNP v2.1
  z8 model pack [--slot SLOT] [--coproc KIND] [--name NAME] [--tag TAG] [--author AUTHOR]
                [--version VER] [--license LIC] [--no-strict-tensors] [--max-infer-us US]
                [--json] [-o OUT.ZMD] <in.bin|manifest.json> [out.zmd]
      Verify and pack Z8M1, raw XM6NeuPro (QDATA_*.BIN), PCNNP v2.1, or nknopen.zmd.v1 JSON manifest
      into a Z 8 v3.12 "ZMD1" v1 descriptor package (unconditionally refuses Slot 5 / 760)
  z8 model push [--slot A|B] [--json] <file.zmd|file.bin>
      Validate locally (hard-refusing Slot 5) and push over USB FS bridge into <slot>:\NKNMOD\NKNMDL\
`)
}

func cmdZ8Model(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8ModelUsage()
		return 0
	}
	switch args[0] {
	case "slots":
		return cmdZ8ModelSlots(args[1:])
	case "inspect":
		return cmdZ8ModelInspect(args[1:])
	case "pack":
		return cmdZ8ModelPack(args[1:])
	case "push":
		return cmdZ8AFModelPush(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 model subcommand %q (run 'nknopen z8 model help')\n", args[0])
		return 2
	}
}

func cmdZ8ModelSlots(args []string) int {
	fs := flag.NewFlagSet("z8-model-slots", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON slot table")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	slots := z8.ListAFModelSlots()
	if *asJSON {
		out, _ := json.MarshalIndent(slots, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Println("Nikon Z 8 v3.12 Frozen AF / Subject-Detection Model Slot Table (SUBP Norm-NC RW):")
	fmt.Printf("  %-4s %-4s %-6s %-6s %-10s %-12s %-8s %-14s %-12s %s\n",
		"ENG", "SLOT", "ALIAS", "ID", "S4RO VA", "SUBP PA", "CAP", "CMD/STOCK", "POLICY", "ROLE")
	for _, s := range slots {
		sizeCol := fmt.Sprintf("0x%x", s.StockBlobSize)
		if s.Engine == "IPU" {
			sizeCol = fmt.Sprintf("0x%x/0x%x", s.CmdOff, s.StockCmdSize)
		}
		fmt.Printf("  %-4s %-4d %-6s 0x%04x 0x%08x 0x%010x 0x%06x %-14s %-12s %s\n",
			s.Engine, s.Slot, s.Alias, s.RPCOrMsgID, s.S4ROVA, s.SUBPPA, s.MaxSlotCap, sizeCol, s.Policy, s.Name)
	}
	return 0
}

func cmdZ8ModelInspect(args []string) int {
	fs := flag.NewFlagSet("z8-model-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 model inspect [--json] <file.zmd|file.bin>")
		return 2
	}
	path := fs.Arg(0)
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 model inspect failed: %v\n", err)
		return 1
	}
	rep := z8.InspectModelBytes(raw)
	rep.Path = path
	if rep.ZMD != nil {
		rep.ZMD.Path = path
	}
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
	} else {
		st := "VALID"
		if !rep.Valid {
			st = "INVALID"
		}
		fmt.Printf("AF Model [%s] (%s): %s (%d B)\n", st, rep.Format, path, rep.FileSize)
		if rep.ZMD != nil {
			h := rep.ZMD.Header
			fmt.Printf("  Target      : cam=%s fw=%s coproc=%s slot=%s/%d (%s) rpc=%s\n",
				h.TargetCamIDHex, h.TargetFWVerHex, h.CoprocName, rep.ZMD.Engine, h.TargetSlot, rep.ZMD.SlotAlias, h.RPCOrMsgIDHex)
			if rep.ZMD.TargetSUBPPA != 0 {
				fmt.Printf("  SUBP Dest   : %s + 0x%x (payload=%d B / 0x%x, cap=0x%x, work=0x%x)\n",
					rep.ZMD.TargetSUBPPAHex, h.DstSubOffset, h.PayloadSize, h.PayloadSize, h.MaxSlotCap, h.WorkBufReq)
			}
			fmt.Printf("  Metadata    : name=%q tag=%q author=%q ver=%q flags=0x%08x\n",
				h.DisplayName, h.ShortTag, h.Author, h.ModelVer, h.Flags)
			fmt.Printf("  Header CRC  : header=%s computed=%s match=%v\n",
				h.HeaderCRC32Hex, rep.ZMD.ComputedHeaderCRCHex, rep.ZMD.HeaderCRCMatch)
			fmt.Printf("  Payload CRC : header=%s computed=%s match=%v\n",
				h.PayloadCRC32Hex, rep.ZMD.ComputedPayloadCRCHex, rep.ZMD.PayloadCRCMatch)
			fmt.Printf("  Compat Hash : %s  Input=%dx%dx%d(%s) Outputs=%d\n",
				h.CompatHash32Hex, h.InTensor.Width, h.InTensor.Height, h.InTensor.Channels, h.InTensor.DTypeStr, h.NumOutputs)
		} else if rep.Z8M1 != nil {
			z := rep.Z8M1
			fmt.Printf("  Z8M1 Target : id=%d -> IPU Slot %d (0x%04x %s), body_off=0x%x, payload=%d B\n",
				z.TargetID, z.TargetSlot, z.TargetMsgID, z.TargetName, z.BodyOffsetOrFlags, z.PayloadSize)
			fmt.Printf("  Header CRC  : %s  Payload CRC: %s\n", z.HeaderCRC32Hex, z.PayloadCRC32Hex)
		} else if rep.XM6NeuPro != nil {
			n := rep.XM6NeuPro
			fmt.Printf("  XM6NeuPro   : v%d.%d net=%q s1=0x%x s2=0x%x clusters=%d layers=%d unrelocated=%v inferred_slot=M%d\n",
				n.GeneratorMajor, n.GeneratorMinor, n.NetworkName, n.Section1Bytes, n.Section2Bytes,
				len(n.Clusters), n.TotalNeuProLayers, n.AllUnrelocated, n.InferredSlot)
		} else if rep.PCNNP != nil {
			p := rep.PCNNP
			fmt.Printf("  PCNNP       : v%d.%d cmd_off=0x%x cmd_sz=0x%x blob=0x%x ext=0x%x work=0x%x in=%d out=%d\n",
				p.VersionMajor, p.VersionMinor, p.CmdOffset, p.CmdSize, p.BlobSize, p.ExtWeightSize, p.WorkBufSize, len(p.Inputs), len(p.Outputs))
		}
		for _, e := range rep.Errors {
			fmt.Printf("  ERROR       : %s\n", e)
		}
	}
	if !rep.Valid {
		return 1
	}
	return 0
}

func cmdZ8ModelPack(args []string) int {
	fs := flag.NewFlagSet("z8-model-pack", flag.ContinueOnError)
	outPath := fs.String("o", "", "output .ZMD file path")
	outPathLong := fs.String("out", "", "output .ZMD file path (alias for -o)")
	slotTok := fs.String("slot", "", "target Z 8 v3.12 slot (e.g. 744, bird, 700, 740, 750, 754, m1, m2)")
	coproc := fs.String("coproc", "", "coprocessor override (IPU_PCNNP_CMD|IPU_PCNNP_FULL|NP2K_CDNN_FULL)")
	name := fs.String("name", "", "display name (max 27 ASCII chars)")
	tag := fs.String("tag", "", "short OSD tag (max 7 ASCII chars)")
	author := fs.String("author", "", "author / provenance string (max 19 ASCII chars)")
	modelVer := fs.String("version", "", "model version string (max 15 ASCII chars)")
	license := fs.String("license", "", "model license (e.g. CC-BY-NC-SA-4.0)")
	noStrict := fs.Bool("no-strict-tensors", false, "disable strict stock cmd_sz/tensor matching")
	maxInferUs := fs.Uint("max-infer-us", 25000, "smoke inference watchdog budget in microseconds")
	asJSON := fs.Bool("json", false, "output JSON pack report")
	valueFlags := map[string]bool{
		"o": true, "out": true, "slot": true, "coproc": true,
		"name": true, "tag": true, "author": true, "version": true,
		"license": true, "max-infer-us": true,
	}
	if err := fs.Parse(reorderModArgs(args, valueFlags)); err != nil {
		return 2
	}
	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		dest = strings.TrimSpace(*outPathLong)
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 model pack [flags] <in.bin|manifest.json> [-o out.zmd | out.zmd]")
		return 2
	}
	inPath := fs.Arg(0)
	if fs.NArg() == 2 {
		if dest != "" {
			fmt.Fprintln(os.Stderr, "specify output path either with -o/--out or as the second positional argument, not both")
			return 2
		}
		dest = fs.Arg(1)
	}
	if dest == "" {
		fmt.Fprintln(os.Stderr, "output .ZMD path is required (-o <out.zmd> or second positional argument)")
		return 2
	}

	var (
		zmdBytes []byte
		info     *z8.ZMDInfo
		err      error
	)
	if strings.EqualFold(filepath.Ext(inPath), ".json") {
		zmdBytes, info, err = z8.PackZMDFromManifest(inPath)
	} else {
		raw, rerr := os.ReadFile(inPath)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "z8 model pack failed: %v\n", rerr)
			return 1
		}
		opts := z8.ZMDPackOptions{
			SlotToken:      *slotTok,
			CoprocOverride: *coproc,
			DisplayName:    *name,
			ShortTag:       *tag,
			Author:         *author,
			ModelVer:       *modelVer,
			License:        *license,
			MaxInferUs:     uint32(*maxInferUs),
		}
		if *noStrict {
			f := false
			opts.StrictTensors = &f
		}
		zmdBytes, info, err = z8.PackZMD(raw, opts)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 model pack failed: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "z8 model pack mkdir failed: %v\n", err)
		return 1
	}
	tmpPath := dest + ".tmp"
	if err := os.WriteFile(tmpPath, zmdBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "z8 model pack write failed: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		fmt.Fprintf(os.Stderr, "z8 model pack rename failed: %v\n", err)
		return 1
	}
	info.Path = dest
	if *asJSON {
		out, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> OK ZMD1 packed: %s -> %s (%d B, %s Slot %d/%s %s, dst=%s+0x%x, hdr_crc=%s, pay_crc=%s)\n",
		inPath, dest, len(zmdBytes), info.Engine, info.Header.TargetSlot, info.SlotAlias,
		info.Header.CoprocName, info.TargetSUBPPAHex, info.Header.DstSubOffset,
		info.Header.HeaderCRC32Hex, info.Header.PayloadCRC32Hex)
	return 0
}
