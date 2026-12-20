// Package main implements the `nknopen sapp ...` CLI subcommands for EXPEED 7
// card preparation, SAPP/EG/LI firmware validation & packing, NKNS v1 service
// RPC, and full NOR+NAND atomic backup.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cardprep"
	"nknopen/internal/fwunpack"
	"nknopen/internal/i18n"
	"nknopen/internal/sapp"
	"nknopen/internal/sappbundle"
	"nknopen/internal/sappimg"
)

type sappCLIOpts struct {
	port    string
	usbFD   int
	model   string
	cardDir string
	baud    uint
}

func bindSAPPConnFlags(fs *flag.FlagSet, o *sappCLIOpts) {
	fs.StringVar(&o.port, "port", o.port, "SAPP transport: <tty|COM|unix://...|tcp://...|usbfd://FD|sim|sim:MODEL|auto>")
	fs.IntVar(&o.usbFD, "usb-fd", o.usbFD, "Linux/Android Termux unrooted USB Host file descriptor (alias for --port usbfd://<fd>)")
	fs.StringVar(&o.model, "model", o.model, "Target camera model (Z8/Z9/Z6III/Zf/Z5II/Z50II/ZR)")
	fs.StringVar(&o.cardDir, "card-dir", o.cardDir, "Local directory mounted as simulated card root in sim mode")
	fs.UintVar(&o.baud, "baud", o.baud, "Serial baud rate (default 115200)")
}

func (o sappCLIOpts) resolvedPort() string {
	if o.usbFD >= 0 && (o.port == "" || o.port == "auto") {
		return fmt.Sprintf("usbfd://%d", o.usbFD)
	}
	return o.port
}

func (o sappCLIOpts) dial() (*sapp.Client, error) {
	rwc, err := sapp.DialWithOptions(o.resolvedPort(), sapp.DialOptions{
		Model:   o.model,
		CardDir: o.cardDir,
		Baud:    uint32(o.baud),
	})
	if err != nil {
		return nil, err
	}
	return sapp.NewClient(rwc), nil
}

func sappUsage() {
	fmt.Fprint(os.Stderr, `nknopen sapp — EXPEED 7 card prep, SAPP/EG/LI image tools, NKNS v1 service & full backup

Usage:
  nknopen [--yes] sapp [connection options] <subcommand> [args...]

Connection options (accepted before or after subcommand):
  --port <spec>      Serial path | unix://<path> | tcp://<host:port> | usbfd://<fd> | sim | sim:<MODEL> | auto
  --usb-fd <fd>      Android Termux unrooted USB Host (termux-usb -r -e "./nknopen sapp --usb-fd $FD ...")
  --model <name>     Target camera model (Z8/Z9/Z6III/Zf/Z5II/Z50II/ZR)
  --card-dir <dir>   Simulated card root directory in sim mode
  --baud <rate>      Serial baud rate (default 115200)

Local card-prep & firmware image subcommands (no camera required):
  models                                    Show EXPEED 7 models, card slots, entry chords & NOR danger zones
  ports                                     Scan available SAPP USB CDC-ACM / serial ports
  disks                                     List removable storage disks, mount points, sizes & card-prep advice
  card-inspect <disk-or-img>                Inspect 512B sectors / <=2TiB / MBR vs GPT / FAT32/exFAT readiness
  card-mbr <disk-or-img>                    Lossless GPT/Hybrid->MBR conversion & boot-flag repair [DANGEROUS]
  card-format [--label NKNREC] <disk-or-img>
                                            Wipe GPT and format fresh bootable MBR + FAT32 card [DANGEROUS]
  card-stage [--profile cfb|cfb-lo|sd --disc 0x08] <mount> [model|payload.bin]
                                            Stage bundled SAPP for model (default Z8), generic profile, or custom .BIN
  card-verify <mount>                       Audit staged SAPPLED.BIN, NKNREC.TXT/EG_STOCK.BIN, NKNBKP.TXT & NKNMOD.BIN
  gen-custom --profile cfb|cfb-lo|sd --disc 0x08 <out.bin>
                                            Generate read-only SAPPLED.BIN for unknown/future EXPEED 7 CFB or SD body
  extract-sapp <model> <out.bin>            Extract built-in SAPPLED.BIN for model/profile to disk
  card-prep-backup [--with-sapp] [--scope nand|nand-phys|nand-log|nor|all] [--model M|ANY] <mount>
                                            Write NKNBKP.TXT on FAT32/exFAT card for zero-USB automatic backup on boot
  card-prep-offline [--no-sapp] [--fw-key KEY] <mount> <model> <eg-or-nikon-bin>
                                            Validate EG (auto-unpacks Z8/Z9 .bin), stage EG_STOCK.BIN + NKNREC.TXT (+ SAPPLED.BIN)
  card-prep-stub [--no-sapp] [--uninstall] <mount> [ml_stub.bin]
                                            Stage zero-USB 8 KiB surgical Z8 ml_stub install/uninstall (ML_STUB.BIN + NKNREC.TXT)
  card-prep-touch [--model Z8] [--stub ml_stub.bin] [--mod NKNMOD.BIN] [--keep-triggers] <mount>
                                            Prepare card for Z8 Rear-LCD Touch Recovery UI (Backup+Patch / Uninstall / Backup / .BIN / Adv NOR+NAND)
  fw-key-extract --dir <bins_dir> [--out <key.json>]
                                            Recover external XOR key.json locally from official legacy Nikon .bin images
  fw-unpack [--fw-key KEY] [--out-dir DIR] [--grid] <pkg.bin>
                                            Auto-detect & unpack camera .bin (via key.json) or LENSFF/MLZ/NikonF lens .bin (zero-key)
  lens-unpack [--out-dir DIR] [--grid] <lens.bin>
                                            Zero-key decrypt, verify CRC-16, inspect segments & optional 262B grid of LENSFF/MLZ/NikonF
  lens-pack --header <orig.bin|hex32> [--c0 HEX] [--c1 HEX] [--c2 HEX] -o <out.bin> <plain.img>
                                            Encrypt MLZ plaintext & seal LENSFF outer CRC-16-XMODEM (auto-recovers c0/c1/c2 from orig.bin)
  pack <model> <body.bin> <out.bin>         Pack Nikon BootFW SAPP header (auto 4096B align for Z9)
  verify-sapp [model|file.bin]              Verify bundled SAPP for model (default Z8) or custom SAPP file
  verify-eg [--fw-key KEY] <model> <eg-or-nikon-bin>
                                            Verify EG main RTOS image (auto-unpacks legacy Z8/Z9 .bin via external key.json)
  verify-li [--fw-key KEY] <li-or-nikon-bin>
                                            Verify LI Linux NISI volume (auto-unpacks legacy Z8/Z9 .bin via external key.json)

NKNS v1 online service & full backup subcommands (--port sim / serial / unix:// / usbfd://):
  hello                                     Handshake and read model, qual level (sim/qemu/hw) & NOR/NAND geometry
  status                                    Read error status, BootFW CRC32, erase/program counts & media readiness
  nor-hash <off> <len>                      Compute target-side NOR [off, off+len) CRC32 + SHA-256
  nor-pull <off> <len> <out>                Atomically pull NOR range and verify against target NOR_HASH
  flash-eg <eg.bin>                         Pre-validate EG, check BootFW/Tail CRC before/after & flash 0x160000+ [DANGEROUS]
  install-mod-stub <ml_stub.bin>            Surgical 8 KiB Z8 v3.12 Cave #0 install (with 4K canary self-test) [DANGEROUS]
  uninstall-mod-stub                        Surgical 8 KiB Z8 v3.12 restore to 100% stock (with 4K canary self-test) [DANGEROUS]
  nand-info                                 Read EXS_NF / ANAND FTL mount state and NISI magic
  nand-read-logical <lpn> <out>             Read a single logical NAND page (2048B) to file
  nand-pull-phys [--start N --count N] <out>     Atomically pull physical NAND pages (2048B+64B OOB/page)
  nand-pull-logical [--start N --count N] <out>  Atomically pull logical ANAND pages (2048B/page)
  backup [--nor-bytes N --nand-pages N --nand-logical-pages N] <out_dir>
                                            Full atomic backup of NOR + phys/logical NAND + backup_manifest.json
  card-info                                 Read camera card-slot mount state (CFexpress NVMe / SDHCI, FAT32/exFAT)
  card-backup [--scope nand|nand-phys|nand-log|nor|all] [--nor-bytes N] [--nand-pages N]
                                            Instruct camera to write NAND/NOR directly to its inserted card (FAT32/exFAT)
  mem-read <addr> <len>                     4B-aligned memory read (4..1024B) with EL3 fault trap reporting
  mem-write <addr> <val0> [val1 ...]        4B-aligned fault-safe MMIO/RAM write (1..64 words) + readback
  disp-test [status|init|pattern|solid|backlight|present|panel-reinit|off] [args...]
                                            Live Z 8 LCD bring-up, test patterns, backlight duty & HW telemetry
  disp-spi9 [--init] [--delay-ms N] <w9...> Send raw 9-bit SPI9 LCD panel words (0x0xx=cmd, 0x1xx=data)
  disp-i2c <write|read> <addr7> <reg> <v|n> Live SC2007 I2C0 PMIC/bus register write or read (e.g. TPS65132 0x3e)
  card-recover                              Trigger card-root NKNREC.TXT offline recovery [DANGEROUS]
`)
	if extra := sappFullUsage(); extra != "" {
		fmt.Fprint(os.Stderr, extra)
	}
}

func cmdSAPP(a *app.App, args []string) int {
	opts := sappCLIOpts{usbFD: -1, baud: uint(sapp.DefaultBaudRate)}
	topFS := flag.NewFlagSet("sapp", flag.ContinueOnError)
	topFS.SetOutput(os.Stderr)
	bindSAPPConnFlags(topFS, &opts)
	topFS.Usage = sappUsage
	if err := topFS.Parse(args); err != nil {
		return 2
	}
	rest := topFS.Args()
	if len(rest) == 0 {
		sappUsage()
		return 2
	}
	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "help", "-h", "--help":
		sappUsage()
		return 0

	case "models":
		printSAPPModels()
		return 0

	case "ports":
		ports := sapp.DetectSerialPorts()
		if len(ports) == 0 {
			fmt.Println("No USB CDC-ACM serial ports found (enter SAPP mode on camera and retry, or use --port sim / unix://...).")
			return 0
		}
		fmt.Printf("Found %d candidate SAPP serial port(s):\n", len(ports))
		for i, p := range ports {
			fmt.Printf("  %d) %s\n", i, p)
		}
		return 0

	case "disks":
		disks, err := cardprep.ListRemovableDisks()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to enumerate removable disks: %v\n", err)
			return 1
		}
		printRemovableDisks(disks)
		return 0

	case "card-inspect":
		if len(subArgs) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-inspect <disk-or-img>")
			return 2
		}
		info, err := cardprep.Inspect(subArgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Inspect failed: %v\n", err)
			printRawDiskHint(err, "card-inspect")
			return 1
		}
		printDiskInfo(info)
		return 0

	case "card-mbr":
		if len(subArgs) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-mbr <disk-or-img>")
			return 2
		}
		path := subArgs[0]
		before, err := cardprep.Inspect(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Pre-check failed: %v\n", err)
			printRawDiskHint(err, "card-mbr")
			return 1
		}
		printDiskInfo(before)
		desc := fmt.Sprintf("Lossless GPT->MBR conversion and zero primary/backup GPT: %s (FS=%s, StartLBA=%d)", path, before.FSType, before.TargetStartLBA)
		if !a.ConfirmDangerous(desc) {
			fmt.Println(i18n.T("app.cancelled"))
			return 1
		}
		res, err := cardprep.ConvertGPTToMBR(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Conversion failed: %v\n", err)
			printRawDiskHint(err, "card-mbr")
			return 1
		}
		fmt.Printf("=> OK GPT->MBR conversion complete: FS=%s MBRType=0x%02x StartLBA=%d Sectors=%d PrimaryGPTZeroed=%v BackupGPTZeroed=%v BootFWReady=%v\n",
			res.FSType, res.MBRPartType, res.StartLBA, res.NumSectors, res.PrimaryGPTZeroed, res.BackupGPTZeroed, res.After.BootFWReady)
		return 0

	case "card-format":
		fs := flag.NewFlagSet("sapp-card-format", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		label := fs.String("label", cardprep.DefaultVolumeLabel, "FAT32 volume label (default NKNREC, up to 11 ASCII chars)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen [--yes] sapp card-format [--label NKNREC] <disk-or-img>")
			return 2
		}
		path := pos[0]
		before, err := cardprep.Inspect(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Pre-check failed: %v\n", err)
			printRawDiskHint(err, "card-format")
			return 1
		}
		printDiskInfo(before)
		if err := cardprep.ValidateFormatGeometry(before.SizeBytes, before.SectorSize); err != nil {
			fmt.Fprintf(os.Stderr, "Format pre-check failed: %v\n", err)
			return 1
		}
		cleanLabel, _ := cardprep.SanitizeVolumeLabel(*label)
		desc := i18n.Tf("cli.sapp.format_desc", path, cleanLabel)
		if !a.ConfirmDangerous(desc) {
			fmt.Println(i18n.T("app.cancelled"))
			return 1
		}
		res, err := cardprep.FormatMBRFAT32(path, cleanLabel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Format failed: %v\n", err)
			printRawDiskHint(err, "card-format")
			return 1
		}
		fmt.Printf("=> OK MBR+FAT32 format complete: Disk=%s Label=%s Size=%s StartLBA=%d Sectors=%d Cluster=%dB Clusters=%d PrimaryGPTZeroed=%v BackupGPTZeroed=%v BootFWReady=%v\n",
			res.Path, res.Label, cardprep.FormatSizeBytes(res.SizeBytes), res.StartLBA, res.PartSectors,
			int(res.SectorsPerCluster)*res.SectorSize, res.DataClusters, res.PrimaryGPTZeroed, res.BackupGPTZeroed, res.After.BootFWReady)
		return 0

	case "card-stage":
		fs := flag.NewFlagSet("sapp-card-stage", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		customProf := fs.String("profile", "", "Experimental read-only generic profile (cfb|cfb-lo|sd)")
		discStr := fs.String("disc", "0x08", "Custom model discriminator byte (0x00..0xFF, used with --profile)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) < 1 || len(pos) > 2 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp [--model Z8] card-stage [--profile cfb|cfb-lo|sd --disc 0x08] <mount> [model|payload.bin]")
			return 2
		}
		mountRoot := pos[0]
		var payloadData []byte
		var srcDesc, modelName string
		var err error
		if strings.TrimSpace(*customProf) != "" {
			discVal, derr := parseUint32(*discStr)
			if derr != nil || discVal > 0xFF {
				fmt.Fprintf(os.Stderr, "Invalid --disc %q (expected 0x00..0xFF)\n", *discStr)
				return 2
			}
			var hinfo sappimg.HeaderInfo
			payloadData, srcDesc, hinfo, err = sappbundle.BuildCustom(*customProf, uint8(discVal))
			modelName = hinfo.ModelName
		} else {
			spec := opts.model
			if len(pos) == 2 {
				spec = pos[1]
			}
			if strings.TrimSpace(spec) == "" {
				spec = "Z8"
			}
			payloadData, srcDesc, modelName, err = sappbundle.Load(spec)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Stage failed: %v\n", err)
			return 1
		}
		var res cardprep.StageResult
		if modelName == "" && !strings.HasPrefix(srcDesc, "embedded:") && strings.TrimSpace(*customProf) == "" {
			res, err = cardprep.StageBootFile(mountRoot, srcDesc)
		} else {
			res, err = cardprep.StageBootBytes(mountRoot, cardprep.DefaultBootFilename, payloadData)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Stage failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK staged %s (%dB, source=%s)\n", res.DestPath, res.BytesWritten, srcDesc)
		for _, p := range res.Parked {
			fmt.Printf("   parked conflicting boot file: %s -> %s\n", p.From, p.To)
		}
		return 0

	case "gen-custom":
		fs := flag.NewFlagSet("sapp-gen-custom", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		profile := fs.String("profile", "cfb", "Generic read-only profile: cfb (0x840200000), cfb-lo (0x800200000), or sd (0x840200000)")
		discStr := fs.String("disc", "0x08", "Target model discriminator byte (0x00..0xFF)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp gen-custom --profile cfb|cfb-lo|sd --disc 0x08 <out.bin>")
			return 2
		}
		discVal, derr := parseUint32(*discStr)
		if derr != nil || discVal > 0xFF {
			fmt.Fprintf(os.Stderr, "Invalid --disc %q (expected 0x00..0xFF)\n", *discStr)
			return 2
		}
		data, srcDesc, info, err := sappbundle.BuildCustom(*profile, uint8(discVal))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Generate custom SAPP failed: %v\n", err)
			return 1
		}
		if err := os.WriteFile(pos[0], data, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Write failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK generated read-only custom SAPP -> %s (profile=%s disc=0x%02x load=0x%x total=%dB aligned4K=%v source=%s)\n",
			pos[0], strings.ToUpper(*profile), info.ModelDisc, info.LoadAddr, info.TotalSize, info.Aligned4K, srcDesc)
		return 0

	case "card-verify":
		if len(subArgs) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-verify <mount>")
			return 2
		}
		rep, err := cardprep.VerifyCardMount(subArgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Card verify failed: %v\n", err)
			return 1
		}
		fmt.Printf("Card Root:   %s\n", rep.MountRoot)
		if rep.SAPPHeader != nil {
			fmt.Printf("SAPP Boot:   OK (%s | model=%s disc=0x%02x load=0x%x total=%dB aligned4K=%v)\n",
				strings.Join(rep.SAPPFiles, ", "), rep.SAPPHeader.ModelName, rep.SAPPHeader.ModelDisc,
				rep.SAPPHeader.LoadAddr, rep.SAPPHeader.TotalSize, rep.SAPPHeader.Aligned4K)
		} else {
			fmt.Printf("SAPP Boot:   MISSING / INVALID\n")
		}
		if rep.HasOfflineRec {
			st := "INVALID"
			if rep.OfflineRecOK {
				st = "OK"
			}
			fmt.Printf("Offline Rec: %s (%s)\n", st, rep.OfflineRecDesc)
		} else {
			fmt.Printf("Offline Rec: (not staged)\n")
		}
		if rep.HasAutoBackup {
			fmt.Printf("Auto Backup: %s\n", rep.AutoBackupDesc)
		} else {
			fmt.Printf("Auto Backup: (not staged)\n")
		}
		if rep.HasMLStub {
			st := "INVALID"
			if rep.MLStubOK {
				st = "OK"
			}
			fmt.Printf("ML_STUB.BIN: %s (%s)\n", st, rep.MLStubDesc)
		}
		if rep.DumpCount > 0 {
			fmt.Printf("NKNDUMP:     %d backup slot(s) (latest: %s — selectable in Touch UI Advanced Restore)\n",
				rep.DumpCount, rep.LatestDump)
		}
		if rep.TouchUIReady {
			fmt.Printf("Touch UI:    READY (Z8 Rear LCD: Backup+Patch / Uninstall / Backup Only / .BIN Restore / Advanced NOR+NAND)\n")
		}
		if rep.HasNKNMod {
			st := "INVALID"
			if rep.NKNModOK {
				st = "OK"
			}
			fmt.Printf("NKNMOD.BIN:  %s (%s)\n", st, rep.NKNModDesc)
		}
		if rep.HasNKNProbe {
			st := "INVALID"
			if rep.NKNProbeOK {
				st = "OK"
			}
			fmt.Printf("NKNPROBE.BIN:%s (%s)\n", st, rep.NKNProbeDesc)
		}
		if rep.HasNKNAcm {
			st := "INVALID"
			if rep.NKNAcmOK {
				st = "OK"
			}
			fmt.Printf("NKNACM.BIN:  %s (%s)\n", st, rep.NKNAcmDesc)
		}
		if len(rep.OfficialPkgs) > 0 || rep.HasFWKey {
			keyState := "MISSING key.json"
			if rep.HasFWKey {
				keyState = "key=" + rep.FWKeyFile
			}
			pkgList := "(none)"
			if len(rep.OfficialPkgs) > 0 {
				pkgList = strings.Join(rep.OfficialPkgs, ", ")
			}
			fmt.Printf("OfficialPkg: %s (%s)\n", pkgList, keyState)
		}
		if rep.BootChordHint != "" {
			fmt.Printf("Boot Chord:  %s\n", rep.BootChordHint)
		}
		if rep.SAPPValid {
			fmt.Println("Safety:      SAPP cannot read battery level/voltage or charge via USB-C PD (EX2070 parked) — use >=50% battery, never pull battery/card while running.")
			if strings.EqualFold(rep.SAPPModel, "Z8") {
				fmt.Println("             Z8 patch (ml_stub/NKNMOD) is strictly for Z8 v3.12. Cards >3TB cannot boot SAPP; avoid CFe-2230 adapters if BootFW fast-blinks.")
			}
		}
		for _, w := range rep.Warnings {
			fmt.Printf("  WARN:  %s\n", w)
		}
		for _, iss := range rep.Issues {
			fmt.Printf("  ISSUE: %s\n", iss)
		}
		if len(rep.Issues) > 0 {
			return 1
		}
		fmt.Println("=> OK card root verified ready")
		return 0

	case "fw-key-extract":
		fs := flag.NewFlagSet("sapp-fw-key-extract", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fwDir := fs.String("dir", "", "Directory containing official legacy Nikon .bin firmware packages")
		outKey := fs.String("out", "", "Output key.json path (default: user config cache ~/.config/nknopen/key.json)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		if strings.TrimSpace(*fwDir) == "" {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp fw-key-extract --dir <official-bins-dir> [--out <key.json>]")
			return 2
		}
		res, err := fwunpack.ExtractKeyFromDir(*fwDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Key recovery failed: %v\n", err)
			return 1
		}
		dest := strings.TrimSpace(*outKey)
		if dest == "" {
			dest, err = fwunpack.DefaultKeyCachePath()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Cannot resolve default key cache path: %v\n", err)
				return 1
			}
		}
		if err := fwunpack.SaveKeyFile(dest, res.Key, res.Sources, res.GeneratedAt); err != nil {
			fmt.Fprintf(os.Stderr, "Write key.json failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK recovered & validated XOR key tables from %d image(s) (%d modules verified) -> %s\n",
			res.ImageCount, res.ModuleCount, dest)
		return 0

	case "fw-unpack":
		fs := flag.NewFlagSet("sapp-fw-unpack", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fwKey := fs.String("fw-key", "", "Path to external key.json (optional for legacy camera .bin; unused for zero-key LENSFF lens .bin)")
		volatileURL := fs.String("volatile-url", "", "Optional remote volatile key-repo base URL (env: NKNOPEN_VOLATILE_URL)")
		offline := fs.Bool("offline", false, "Disable remote volatile key fetches (env: NKNOPEN_OFFLINE=1)")
		outDir := fs.String("out-dir", "", "Optional directory to extract decrypted files")
		extractGrid := fs.Bool("grid", false, "For MLZ lens images, also strip 262B sparse slot headers into segN_slots.bin")
		reordered := reorderModArgs(subArgs, map[string]bool{"fw-key": true, "volatile-url": true, "out-dir": true})
		if err := fs.Parse(reordered); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp fw-unpack [--fw-key KEY] [--volatile-url URL] [--offline] [--out-dir DIR] [--grid] <pkg.bin>")
			return 2
		}
		raw, err := os.ReadFile(pos[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Read %s failed: %v\n", pos[0], err)
			return 1
		}
		if fwunpack.DetectPackageKind(raw) == fwunpack.KindLensFFPackage {
			return runLensFFUnpack(raw, pos[0], *outDir, *extractGrid)
		}
		pkg, err := fwunpack.UnpackBytesWithOptions(raw, pos[0], *fwKey, fwunpack.VolatileOptions{
			VolatileURL: *volatileURL,
			Offline:     *offline,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Unpack failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK decrypted %s (key=%s, modules=%d, all module + package CRCs verified)\n",
			pos[0], pkg.KeySource, len(pkg.Modules))
		if strings.TrimSpace(*outDir) != "" {
			if err := os.MkdirAll(*outDir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "Create output dir failed: %v\n", err)
				return 1
			}
		}
		for i, m := range pkg.Modules {
			fmt.Printf("  [%d] %-18s off=0x%08x len=%dB (0x%x)\n", i, m.Name, m.Offset, m.Length, m.Length)
			if strings.TrimSpace(*outDir) != "" {
				dst := filepath.Join(*outDir, fmt.Sprintf("sec%d_%s", i, m.Name))
				if err := os.WriteFile(dst, m.Data, 0o644); err != nil {
					fmt.Fprintf(os.Stderr, "Write %s failed: %v\n", dst, err)
					return 1
				}
			}
		}
		return 0

	case "lens-unpack":
		fs := flag.NewFlagSet("sapp-lens-unpack", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		outDir := fs.String("out-dir", "", "Optional directory to write decrypted .img, segments, and optional slot payloads")
		extractGrid := fs.Bool("grid", false, "Strip 262B sparse slot headers into segN_slots.bin")
		reordered := reorderModArgs(subArgs, map[string]bool{"out-dir": true})
		if err := fs.Parse(reordered); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp lens-unpack [--out-dir DIR] [--grid] <lens.bin>")
			return 2
		}
		raw, err := os.ReadFile(pos[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Read %s failed: %v\n", pos[0], err)
			return 1
		}
		return runLensFFUnpack(raw, pos[0], *outDir, *extractGrid)

	case "lens-pack":
		fs := flag.NewFlagSet("sapp-lens-pack", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		headerSpec := fs.String("header", "", "Original LENSFF .bin file (also auto-recovers c0/c1/c2) or 64-char hex 32B header")
		c0Str := fs.String("c0", "", "MLZ polynomial c0 byte (hex/dec; optional when --header is an existing MLZ .bin)")
		c1Str := fs.String("c1", "", "MLZ polynomial c1 byte (hex/dec; optional when --header is an existing MLZ .bin)")
		c2Str := fs.String("c2", "", "MLZ polynomial c2 byte (hex/dec; optional when --header is an existing MLZ .bin)")
		var outPath string
		fs.StringVar(&outPath, "o", "", "Output packed LENSFF .bin path")
		fs.StringVar(&outPath, "out", "", "Output packed LENSFF .bin path (alias for -o)")
		reordered := reorderModArgs(subArgs, map[string]bool{"header": true, "c0": true, "c1": true, "c2": true, "o": true, "out": true})
		if err := fs.Parse(reordered); err != nil {
			return 2
		}
		pos := fs.Args()
		if strings.TrimSpace(*headerSpec) == "" || strings.TrimSpace(outPath) == "" || len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp lens-pack --header <orig.bin|hex32> [--c0 HEX] [--c1 HEX] [--c2 HEX] -o <out.bin> <plain.img>")
			return 2
		}
		hdr32, defC0, defC1, defC2, hasAutoPoly, err := resolveLensPackHeader(*headerSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Resolve --header failed: %v\n", err)
			return 1
		}
		c0, err := resolveLensPolyByte("c0", *c0Str, defC0, hasAutoPoly)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 2
		}
		c1, err := resolveLensPolyByte("c1", *c1Str, defC1, hasAutoPoly)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 2
		}
		c2, err := resolveLensPolyByte("c2", *c2Str, defC2, hasAutoPoly)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 2
		}
		plain, err := os.ReadFile(pos[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Read plaintext %s failed: %v\n", pos[0], err)
			return 1
		}
		packed, crc, err := fwunpack.PackLensFFMLZ(hdr32, plain, c0, c1, c2)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Lens pack failed: %v\n", err)
			return 1
		}
		if dir := filepath.Dir(outPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "Create output dir failed: %v\n", err)
				return 1
			}
		}
		if err := os.WriteFile(outPath, packed, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Write %s failed: %v\n", outPath, err)
			return 1
		}
		fmt.Printf("=> OK packed MLZ LENSFF -> %s (%dB, poly=(0x%02x,0x%02x,0x%02x), outer CRC-16=0x%04x)\n",
			outPath, len(packed), c0, c1, c2, crc)
		return 0

	case "card-prep-backup":
		fs := flag.NewFlagSet("sapp-card-prep-backup", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		scope := fs.String("scope", "ALL", "Backup scope: ALL | NAND | NAND_PHYS | NAND_LOGICAL | NOR (default ALL)")
		model := fs.String("model", opts.model, "Optional model label or ANY (default ANY; never enforced on firmware)")
		norBytesStr := fs.String("nor-bytes", "0", "Optional NOR byte cap (0 = auto-probed full NOR)")
		nandPagesStr := fs.String("nand-pages", "0", "Optional NAND page cap (0 = all detected physical pages)")
		nandCopies := fs.Int("nand-copies", 1, "Physical NAND passes per boot (1..8, default 1)")
		once := fs.Bool("once", false, "Rename NKNBKP.TXT -> NKNBKP.DON after one run (default MULTI=1 keeps trigger intact)")
		autoRename := fs.Bool("auto-rename", false, "Alias for --once: rename NKNBKP.TXT -> NKNBKP.DON after completion")
		withSAPP := fs.Bool("with-sapp", false, "Also stage bundled SAPPLED.BIN for --model (or GENERIC-CFB) if missing")
		if err := fs.Parse(reorderModArgs(subArgs, map[string]bool{
			"scope": true, "model": true, "nor-bytes": true, "nand-pages": true, "nand-copies": true,
		})); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-prep-backup [--with-sapp] [--scope all|nand|nand-phys|nand-log|nor] [--nand-copies N] [--once] [--model M|ANY] <mount>")
			return 2
		}
		norBytes, err1 := parseUint32(*norBytesStr)
		nandPages, err2 := parseUint32(*nandPagesStr)
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "Invalid --nor-bytes or --nand-pages")
			return 2
		}
		if *nandCopies < 1 || *nandCopies > 8 {
			fmt.Fprintln(os.Stderr, "--nand-copies must be in 1..8")
			return 2
		}
		if *withSAPP {
			sappModel := strings.TrimSpace(*model)
			if sappModel == "" || strings.EqualFold(sappModel, "ANY") || strings.EqualFold(sappModel, "AUTO") {
				sappModel = "GENERIC-CFB"
			}
			ensureSAPPStagedIfMissing(pos[0], sappModel)
		}
		res, err := cardprep.StageOfflineBackupTrigger(pos[0], cardprep.BackupTriggerOptions{
			Model:      *model,
			Scope:      *scope,
			NORBytes:   norBytes,
			NANDPages:  nandPages,
			NANDCopies: *nandCopies,
			AutoRename: *once || *autoRename,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Offline backup trigger prep failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK staged %s (MODEL=%s SCOPE=%s NAND_COPIES=%d MULTI=%v AUTO_RENAME=%v)\n",
			res.ManifestPath, res.Model, res.Scope, res.NANDCopies, !res.AutoRename, res.AutoRename)
		return 0

	case "extract-sapp":
		if len(subArgs) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp extract-sapp <model> <out.bin>")
			return 2
		}
		payloadData, srcDesc, _, err := sappbundle.Load("builtin:" + subArgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Extract failed: %v\n", err)
			return 1
		}
		if err := os.WriteFile(subArgs[1], payloadData, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Write failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK extracted %s -> %s (%dB)\n", srcDesc, subArgs[1], len(payloadData))
		return 0

	case "card-prep-offline":
		fs := flag.NewFlagSet("sapp-card-prep-offline", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fwKey := fs.String("fw-key", "", "Optional external key.json for auto-unpacking official Z8/Z9 .bin packages")
		volatileURL := fs.String("volatile-url", "", "Optional remote volatile key-repo base URL (env: NKNOPEN_VOLATILE_URL)")
		offline := fs.Bool("offline", false, "Disable remote volatile key fetches (env: NKNOPEN_OFFLINE=1)")
		noSAPP := fs.Bool("no-sapp", false, "Do not auto-stage SAPPLED.BIN when missing from card root")
		directPkg := fs.Bool("direct-pkg", false, "Stage raw official Nikon .bin + key.json + ACTION=FLASH_PKG for on-camera nknboot unpacking")
		if err := fs.Parse(reorderModArgs(subArgs, map[string]bool{"fw-key": true, "volatile-url": true})); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 3 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-prep-offline [--no-sapp] [--direct-pkg] [--fw-key KEY] [--volatile-url URL] [--offline] <mount> <model> <eg-or-nikon-bin>")
			return 2
		}
		volOpts := fwunpack.VolatileOptions{VolatileURL: *volatileURL, Offline: *offline}
		resolvedEG, err := fwunpack.ResolveModuleFileWithOptions(pos[2], "eg", *fwKey, volOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Offline recovery image load/unpack failed: %v\n", err)
			return 1
		}
		if resolvedEG.Unpacked {
			fmt.Printf("=> Auto-unpacked %s from %s (key=%s)\n", resolvedEG.ModuleName, filepath.Base(pos[2]), resolvedEG.KeySource)
			if resolvedEG.CompanionLI != nil {
				if liInfo, lerr := sappimg.ValidateLI(resolvedEG.CompanionLI.Data); lerr == nil {
					fmt.Printf("   Companion LI verified: %s (magic=%q pages=%d crc16=0x%04x)\n",
						resolvedEG.CompanionLI.Name, liInfo.Magic, liInfo.LogicalPages, liInfo.CRC16)
				}
			}
		}
		if !*noSAPP {
			ensureSAPPStagedIfMissing(pos[0], pos[1])
		}
		if *directPkg && resolvedEG.Unpacked {
			if _, verr := sappimg.ValidateEG(pos[1], resolvedEG.Data); verr != nil {
				fmt.Fprintf(os.Stderr, "Direct package EG validation failed: %v\n", verr)
				return 1
			}
			keyTables, kerr := fwunpack.ResolveKeyWithOptions(*fwKey, pos[2], volOpts)
			if kerr != nil {
				fmt.Fprintf(os.Stderr, "Direct package key load failed: %v\n", kerr)
				return 1
			}
			rawPkg, rerr := os.ReadFile(pos[2])
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "Read package failed: %v\n", rerr)
				return 1
			}
			pkgName := filepath.Base(pos[2])
			if werr := os.WriteFile(filepath.Join(pos[0], pkgName), rawPkg, 0o644); werr != nil {
				fmt.Fprintf(os.Stderr, "Write %s to card failed: %v\n", pkgName, werr)
				return 1
			}
			if serr := fwunpack.SaveKeyFile(filepath.Join(pos[0], "key.json"), keyTables, nil, time.Now().UTC().Format(time.RFC3339)); serr != nil {
				fmt.Fprintf(os.Stderr, "Write key.json to card failed: %v\n", serr)
				return 1
			}
			mSpec, ok := sappimg.ModelByName(pos[1])
			mName := strings.ToUpper(pos[1])
			if ok {
				mName = mSpec.Name
			}
			mf := fmt.Sprintf("NKNREC=1\nMODEL=%s\nACTION=FLASH_PKG\nIMAGE=%s\n", mName, pkgName)
			if werr := os.WriteFile(filepath.Join(pos[0], cardprep.OfflineManifestName), []byte(mf), 0o644); werr != nil {
				fmt.Fprintf(os.Stderr, "Write NKNREC.TXT failed: %v\n", werr)
				return 1
			}
			fmt.Printf("=> OK staged direct official package for on-camera nknboot unpack (Model=%s)\n", mName)
			fmt.Printf("   PACKAGE:  %s (%dB, verified module=%s)\n", filepath.Join(pos[0], pkgName), len(rawPkg), resolvedEG.ModuleName)
			fmt.Printf("   KEY:      %s\n", filepath.Join(pos[0], "key.json"))
			fmt.Printf("   MANIFEST: %s (ACTION=FLASH_PKG)\n", filepath.Join(pos[0], cardprep.OfflineManifestName))
			return 0
		}
		res, err := cardprep.StageOfflineRecoveryBytes(pos[0], pos[1], resolvedEG.Data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Offline recovery card prep failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK offline recovery files staged (Model=%s)\n", res.Model)
		fmt.Printf("   IMAGE:    %s (raw=%dB payload=%dB crc16=%v)\n", res.ImagePath, res.RawSize, res.PayloadSize, res.HasCRC16)
		fmt.Printf("   MANIFEST: %s\n", res.ManifestPath)
		fmt.Printf("   SHA256:   %s\n", res.SHA256Hex)
		return 0

	case "card-prep-stub":
		fs := flag.NewFlagSet("sapp-card-prep-stub", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		noSAPP := fs.Bool("no-sapp", false, "Do not auto-stage SAPPLED.BIN when missing from card root")
		uninstall := fs.Bool("uninstall", false, "Stage ACTION=UNINSTALL_STUB (restore 100% stock) instead of INSTALL_STUB")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if *uninstall {
			if len(pos) != 1 {
				fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-prep-stub --uninstall [--no-sapp] <mount>")
				return 2
			}
			if !*noSAPP {
				ensureSAPPStagedIfMissing(pos[0], "Z8")
			}
			res, err := cardprep.StageOfflineStubUninstall(pos[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "Stage stub uninstall failed: %v\n", err)
				return 1
			}
			fmt.Printf("=> OK staged Z8 8 KiB surgical UNINSTALL_STUB -> %s\n", res.ManifestPath)
			return 0
		}
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-prep-stub [--no-sapp] <mount> <ml_stub.bin>")
			return 2
		}
		stubData, err := os.ReadFile(pos[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Read ml_stub.bin failed: %v\n", err)
			return 1
		}
		if !*noSAPP {
			ensureSAPPStagedIfMissing(pos[0], "Z8")
		}
		res, err := cardprep.StageOfflineStubInstall(pos[0], stubData)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Stage stub install failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK staged Z8 8 KiB surgical INSTALL_STUB (stub=%dB)\n", res.RawSize)
		fmt.Printf("   STUB:     %s\n", res.ImagePath)
		fmt.Printf("   MANIFEST: %s (auto-disarms to NKNREC.DON on completion)\n", res.ManifestPath)
		return 0

	case "card-prep-touch":
		fs := flag.NewFlagSet("sapp-card-prep-touch", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		model := fs.String("model", "Z8", "Target model SAPP payload (default Z8 — Rear-LCD Touch UI)")
		stubPath := fs.String("stub", "", "Optional ml_stub.bin path to stage as ML_STUB.BIN for Touch UI Backup+Patch")
		modPath := fs.String("mod", "", "Optional NKNMOD.BIN path to stage alongside SAPP")
		keepTriggers := fs.Bool("keep-triggers", false, "Keep existing NKNBKP.TXT / NKNREC.TXT instead of parking them for interactive Touch UI")
		if err := fs.Parse(reorderModArgs(subArgs, map[string]bool{"model": true, "stub": true, "mod": true})); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp card-prep-touch [--model Z8] [--stub ml_stub.bin] [--mod NKNMOD.BIN] [--keep-triggers] <mount>")
			return 2
		}
		payloadData, srcDesc, _, err := sappbundle.Load(*model)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Load bundled SAPP (%s) failed: %v\n", *model, err)
			return 1
		}
		var stubData, modData []byte
		if strings.TrimSpace(*stubPath) != "" {
			stubData, err = os.ReadFile(*stubPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Read --stub failed: %v\n", err)
				return 1
			}
		}
		if strings.TrimSpace(*modPath) != "" {
			modData, err = os.ReadFile(*modPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Read --mod failed: %v\n", err)
				return 1
			}
		}
		res, err := cardprep.StageTouchKit(pos[0], cardprep.TouchKitOptions{
			SAPPData:          payloadData,
			StubData:          stubData,
			ModData:           modData,
			ClearAutoTriggers: !*keepTriggers,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Stage Touch UI kit failed: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK staged Rear-LCD Touch Recovery card at %s\n", res.MountRoot)
		fmt.Printf("   SAPP: %s (%dB, source=%s)\n", res.SAPPPath, res.SAPPBytes, srcDesc)
		if res.StubPath != "" {
			fmt.Printf("   STUB: %s (%dB — ready for Touch UI #1 Backup+Patch)\n", res.StubPath, res.StubBytes)
		}
		if res.ModPath != "" {
			fmt.Printf("   MOD:  %s (%dB — verified NKNM v1 + CRC-32)\n", res.ModPath, res.ModBytes)
		}
		for _, p := range res.ParkedBoot {
			fmt.Printf("   parked boot file: %s -> %s\n", p.From, p.To)
		}
		for _, p := range res.ParkedTriggers {
			fmt.Printf("   parked auto-trigger: %s -> %s\n", p.From, p.To)
		}
		fmt.Println("   Touch UI Flows (Z8 Rear LCD, live alongside USB): Backup+Patch | Upgrade/Install ml_stub Only | Uninstall Patch | Backup Only | Firmware .BIN | Advanced Restore (NOR/NAND)")
		fmt.Println("   Safety: Patch-only flows are locked until a valid NOR_FULL.BIN backup exists (or tap the RED No-Backup override bar). Power switch alone does nothing in SAPP — flip switch OFF then tap Exit/Reboot to power off (or tap Exit/Reboot with switch ON to reboot).")
		fmt.Println("   IMPORTANT: SAPP cannot read battery voltage/% or charge via USB-C PD (EX2070 parked) — use >=50% battery and NEVER pull battery/card while running.")
		fmt.Println("   Card Note: MBR + FAT32/exFAT <=2TB (SAPP will NOT boot on >3TB cards; avoid CFe-2230 DIY adapters if BootFW fast-blinks). Patch is Z8 v3.12 ONLY.")
		return 0

	case "pack":
		if len(subArgs) != 3 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp pack <model> <body.bin> <out.bin>")
			return 2
		}
		body, err := os.ReadFile(subArgs[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to read payload: %v\n", err)
			return 1
		}
		packed, err := sappimg.PackSAPP(subArgs[0], body)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Pack failed: %v\n", err)
			return 1
		}
		info, err := sappimg.VerifySAPP(packed)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Self-verify failed: %v\n", err)
			return 1
		}
		if err := os.WriteFile(subArgs[2], packed, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write output: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK packed %s -> %s (model=%s disc=0x%02x load=0x%x total=%dB body=%dB aligned4K=%v)\n",
			subArgs[1], subArgs[2], info.ModelName, info.ModelDisc, info.LoadAddr, info.TotalSize, info.BodySize, info.Aligned4K)
		return 0

	case "verify-sapp":
		if len(subArgs) > 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp [--model Z8] verify-sapp [model|file.bin]")
			return 2
		}
		spec := opts.model
		if len(subArgs) == 1 {
			spec = subArgs[0]
		}
		if strings.TrimSpace(spec) == "" {
			spec = "Z8"
		}
		raw, srcDesc, _, err := sappbundle.Load(spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Read failed: %v\n", err)
			return 1
		}
		info, err := sappimg.VerifySAPPAllowCustom(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK SAPP model=%s disc=0x%02x load=0x%x branch=0x%08x body_off=0x%x total=%dB body=%dB aligned4K=%v source=%s\n",
			info.ModelName, info.ModelDisc, info.LoadAddr, info.BranchInsn, info.BodyOffset, info.TotalSize, info.BodySize, info.Aligned4K, srcDesc)
		return 0

	case "verify-eg":
		fs := flag.NewFlagSet("sapp-verify-eg", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fwKey := fs.String("fw-key", "", "Optional external key.json for auto-unpacking official Z8/Z9 .bin packages")
		volatileURL := fs.String("volatile-url", "", "Optional remote volatile key-repo base URL (env: NKNOPEN_VOLATILE_URL)")
		offline := fs.Bool("offline", false, "Disable remote volatile key fetches (env: NKNOPEN_OFFLINE=1)")
		if err := fs.Parse(reorderModArgs(subArgs, map[string]bool{"fw-key": true, "volatile-url": true})); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp verify-eg [--fw-key KEY] [--volatile-url URL] [--offline] <model> <eg-or-nikon-bin>")
			return 2
		}
		resolvedEG, err := fwunpack.ResolveModuleFileWithOptions(pos[1], "eg", *fwKey, fwunpack.VolatileOptions{
			VolatileURL: *volatileURL,
			Offline:     *offline,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		if resolvedEG.Unpacked {
			fmt.Printf("=> Auto-unpacked %s from %s (key=%s)\n", resolvedEG.ModuleName, filepath.Base(pos[1]), resolvedEG.KeySource)
		}
		info, err := sappimg.ValidateEG(pos[0], resolvedEG.Data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK EG model=%s raw=%dB payload=%dB crc16=%v(0x%04x) first_word=0x%08x\n   raw_sha256=%s\n   payload_sha256=%s\n",
			info.Model, info.RawSize, info.PayloadSize, info.HasCRC16, info.CRC16, info.FirstWord, info.RawSHA256Hex(), info.PayloadSHA256Hex())
		if resolvedEG.CompanionLI != nil {
			if liInfo, lerr := sappimg.ValidateLI(resolvedEG.CompanionLI.Data); lerr == nil {
				fmt.Printf("=> OK Companion LI (%s): magic=%q payload=%dB logical_pages=%d crc16=%v(0x%04x)\n",
					resolvedEG.CompanionLI.Name, liInfo.Magic, liInfo.PayloadSize, liInfo.LogicalPages, liInfo.HasCRC16, liInfo.CRC16)
			}
		}
		return 0

	case "verify-li":
		fs := flag.NewFlagSet("sapp-verify-li", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fwKey := fs.String("fw-key", "", "Optional external key.json for auto-unpacking official Z8/Z9 .bin packages")
		volatileURL := fs.String("volatile-url", "", "Optional remote volatile key-repo base URL (env: NKNOPEN_VOLATILE_URL)")
		offline := fs.Bool("offline", false, "Disable remote volatile key fetches (env: NKNOPEN_OFFLINE=1)")
		if err := fs.Parse(reorderModArgs(subArgs, map[string]bool{"fw-key": true, "volatile-url": true})); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp verify-li [--fw-key KEY] [--volatile-url URL] [--offline] <li-or-nikon-bin>")
			return 2
		}
		resolvedLI, err := fwunpack.ResolveModuleFileWithOptions(pos[0], "li", *fwKey, fwunpack.VolatileOptions{
			VolatileURL: *volatileURL,
			Offline:     *offline,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		if resolvedLI.Unpacked {
			fmt.Printf("=> Auto-unpacked %s from %s (key=%s)\n", resolvedLI.ModuleName, filepath.Base(pos[0]), resolvedLI.KeySource)
		}
		info, err := sappimg.ValidateLI(resolvedLI.Data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		fmt.Printf("=> OK LI magic=%q raw=%dB payload=%dB logical_pages=%d crc16=%v(0x%04x)\n   payload_sha256=%s\n",
			info.Magic, info.RawSize, info.PayloadSize, info.LogicalPages, info.HasCRC16, info.CRC16, info.PayloadSHA256Hex())
		return 0

	case "hello":
		fs := flag.NewFlagSet("sapp-hello", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		h, err := c.Hello()
		if err != nil {
			fmt.Fprintln(os.Stderr, "HELLO failed:", err)
			return 1
		}
		fmt.Printf("Model:      %s (disc=0x%02x)\n", h.ModelName, h.ModelDisc)
		fmt.Printf("QualLevel:  %d (%s)\n", h.QualLevel, h.QualLabel())
		fmt.Printf("BuildTag:   %s\n", h.BuildTag)
		fmt.Printf("Caps:       lo=0x%04x hi=0x%08x\n", h.CapsLo, h.CapsHi)
		fmt.Printf("NOR:        size=0x%x unit=0x%x boot_end=0x%x eg_end=0x%x\n", h.NORSize, h.NORUnit, h.NORBootEnd, h.NOREGEnd)
		fmt.Printf("NAND:       blocks=%d ppb=%d (%d phys pages)\n", h.NANDBlocks, h.NANDPPB, h.NANDBlocks*h.NANDPPB)
		return 0

	case "status":
		fs := flag.NewFlagSet("sapp-status", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		st, err := c.Status()
		if err != nil {
			fmt.Fprintln(os.Stderr, "STATUS failed:", err)
			return 1
		}
		fmt.Printf("LastErr:     %d\nBootCRC32:   0x%08x\nNORErases:   %d\nNORPrograms: %d\nCardReady:   %v\nNANDReady:   %v\n",
			st.LastErr, st.BootCRC32, st.NORErases, st.NORPrograms, st.CardReady, st.NANDReady)
		return 0

	case "nor-hash":
		fs := flag.NewFlagSet("sapp-nor-hash", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp nor-hash <off> <len>")
			return 2
		}
		off, err1 := parseUint32(pos[0])
		length, err2 := parseUint32(pos[1])
		if err1 != nil || err2 != nil || length == 0 {
			fmt.Fprintln(os.Stderr, "Invalid offset or length")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		h, err := c.NorHash(off, length)
		if err != nil {
			fmt.Fprintln(os.Stderr, "NOR_HASH failed:", err)
			return 1
		}
		fmt.Printf("NOR [0x%08x, +0x%x): crc32=0x%08x sha256=%s\n", off, length, h.CRC32, h.SHA256Hex())
		return 0

	case "nor-pull":
		fs := flag.NewFlagSet("sapp-nor-pull", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 3 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp nor-pull <off> <len> <out>")
			return 2
		}
		off, err1 := parseUint32(pos[0])
		length, err2 := parseUint32(pos[1])
		if err1 != nil || err2 != nil || length == 0 {
			fmt.Fprintln(os.Stderr, "Invalid offset or length")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		prog := newByteProgressPrinter("nor")
		h, err := c.NorPull(off, length, pos[2], prog)
		if err != nil {
			fmt.Fprintln(os.Stderr, "NOR_PULL failed:", err)
			return 1
		}
		fmt.Printf("=> OK saved %dB -> %s (verified crc32=0x%08x sha256=%s)\n", length, pos[2], h.CRC32, h.SHA256Hex())
		return 0

	case "flash-eg":
		fs := flag.NewFlagSet("sapp-flash-eg", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		fwKey := fs.String("fw-key", "", "Optional external key.json for auto-unpacking official Z8/Z9 .bin packages")
		volatileURL := fs.String("volatile-url", "", "Optional remote volatile key-repo base URL (env: NKNOPEN_VOLATILE_URL)")
		offline := fs.Bool("offline", false, "Disable remote volatile key fetches (env: NKNOPEN_OFFLINE=1)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp flash-eg [--fw-key KEY] [--volatile-url URL] [--offline] <eg-or-nikon-bin>")
			return 2
		}
		resolvedEG, err := fwunpack.ResolveModuleFileWithOptions(pos[0], "eg", *fwKey, fwunpack.VolatileOptions{
			VolatileURL: *volatileURL,
			Offline:     *offline,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "Failed to read/unpack EG image:", err)
			return 1
		}
		if resolvedEG.Unpacked {
			fmt.Printf("=> Auto-unpacked %s from %s (key=%s)\n", resolvedEG.ModuleName, filepath.Base(pos[0]), resolvedEG.KeySource)
		}
		egData := resolvedEG.Data
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		hello, err := c.Hello()
		if err != nil {
			fmt.Fprintln(os.Stderr, "HELLO failed:", err)
			return 1
		}
		modelName := opts.model
		if modelName == "" {
			modelName = hello.ModelName
		}
		imgInfo, err := sappimg.ValidateEG(modelName, egData)
		if err != nil {
			fmt.Fprintln(os.Stderr, "EG image validation failed (zero writes performed):", err)
			return 1
		}
		desc := fmt.Sprintf("Flash %s EG main firmware (qual=%s, payload=%dB, sha256=%s) to NOR 0x%x+",
			imgInfo.Model, hello.QualLabel(), imgInfo.PayloadSize, imgInfo.PayloadSHA256Hex()[:16], hello.NORBootEnd)
		if !a.ConfirmDangerous(desc) {
			fmt.Println(i18n.T("app.cancelled"))
			return 1
		}
		res, err := c.FlashEG(modelName, egData, func(done, total int) {
			fmt.Printf("\r  flashing EG units: %d/%d", done, total)
		})
		fmt.Println()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Flash EG failed:", err)
			return 1
		}
		fmt.Printf("=> OK flashed %s EG: units=%d bytes=%d boot_crc=0x%08x(unchanged) tail_crc=0x%08x(unchanged)\n",
			res.Model, res.UnitsWritten, res.BytesWritten, res.BootCRCAfter, res.TailCRCAfter)
		return 0

	case "install-mod-stub":
		fs := flag.NewFlagSet("sapp-install-mod-stub", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen [--yes] sapp [--port SPEC] install-mod-stub <ml_stub.bin>")
			return 2
		}
		stubData, err := os.ReadFile(pos[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Read ml_stub.bin failed:", err)
			return 1
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		hello, err := c.Hello()
		if err != nil {
			fmt.Fprintln(os.Stderr, "HELLO failed:", err)
			return 1
		}
		desc := fmt.Sprintf("Surgical 8 KiB Z8 ml_stub install (qual=%s, stub=%dB, canary=0x1C0000 -> Cave0=0x196000 + Hook=0xD6AFB8)",
			hello.QualLabel(), len(stubData))
		if !a.ConfirmDangerous(desc) {
			fmt.Println(i18n.T("app.cancelled"))
			return 1
		}
		res, err := c.InstallModStub(stubData, func(step string) {
			fmt.Println("  " + step)
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "Surgical install-mod-stub failed:", err)
			return 1
		}
		fmt.Printf("=> OK Z8 surgical stub installed: stub=%dB hook=0x%08x->0x%08x subsectors4k=%d canary=%v boot_crc=0x%08x(unchanged) tail_crc=0x%08x(unchanged)\n",
			res.StubBytes, res.HookBefore, res.HookAfter, res.SubsectorsDone, res.CanaryPassed, res.BootCRCAfter, res.TailCRCAfter)
		return 0

	case "uninstall-mod-stub":
		fs := flag.NewFlagSet("sapp-uninstall-mod-stub", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		hello, err := c.Hello()
		if err != nil {
			fmt.Fprintln(os.Stderr, "HELLO failed:", err)
			return 1
		}
		desc := fmt.Sprintf("Surgical 8 KiB Z8 ml_stub UNINSTALL (qual=%s, restore 0xD6AFB8 -> stock & zero 0x196000)",
			hello.QualLabel())
		if !a.ConfirmDangerous(desc) {
			fmt.Println(i18n.T("app.cancelled"))
			return 1
		}
		res, err := c.UninstallModStub(func(step string) {
			fmt.Println("  " + step)
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "Surgical uninstall-mod-stub failed:", err)
			return 1
		}
		fmt.Printf("=> OK Z8 restored 100%% stock: hook=0x%08x->0x%08x subsectors4k=%d canary=%v boot_crc=0x%08x(unchanged) tail_crc=0x%08x(unchanged)\n",
			res.HookBefore, res.HookAfter, res.SubsectorsDone, res.CanaryPassed, res.BootCRCAfter, res.TailCRCAfter)
		return 0

	case "nand-info":
		fs := flag.NewFlagSet("sapp-nand-info", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		ni, err := c.NandInfo()
		if err != nil {
			fmt.Fprintln(os.Stderr, "NAND_INFO failed:", err)
			return 1
		}
		fmt.Printf("Mounted:      %v\nTotalBlocks:  %d\nLogicalPages: %d\nMappedPages:  %d\nSBSeq:        %d\nNISIMagic:    %q\n",
			ni.Mounted, ni.TotalBlocks, ni.LogicalPages, ni.MappedPages, ni.SBSeq, ni.NISIMagic)
		return 0

	case "nand-read-logical":
		fs := flag.NewFlagSet("sapp-nand-read-logical", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp nand-read-logical <lpn> <out>")
			return 2
		}
		lpn, err := parseUint32(pos[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Invalid LPN:", err)
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		page, err := c.NandReadLogical(lpn)
		if err != nil {
			fmt.Fprintln(os.Stderr, "NAND_READ_LOGICAL failed:", err)
			return 1
		}
		if err := os.WriteFile(pos[1], page, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "Save failed:", err)
			return 1
		}
		fmt.Printf("=> OK LPN %d (%dB) -> %s\n", lpn, len(page), pos[1])
		printHexDump64(page, uint64(lpn)*uint64(sappimg.NANDPageSize), 64)
		return 0

	case "nand-pull-phys":
		fs := flag.NewFlagSet("sapp-nand-pull-phys", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		startStr := fs.String("start", "0", "Start physical page number")
		countStr := fs.String("count", "0", "Page count (0 = all physical pages)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp nand-pull-phys [--start N --count N] <out>")
			return 2
		}
		startPage, err1 := parseUint32(*startStr)
		count, err2 := parseUint32(*countStr)
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "Invalid start/count parameter")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		prog := newPageProgressPrinter("nand_phys", uint64(sappimg.NANDPageSize+sappimg.NANDOOBSize))
		res, err := c.NandPullPhys(context.Background(), startPage, count, pos[0], prog)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Physical NAND backup failed:", err)
			return 1
		}
		fmt.Printf("=> OK NAND phys pages=%d bytes=%d -> %s (crc32=0x%08x sha256=%s)\n",
			res.Pages, res.Bytes, res.Path, res.CRC32, res.SHA256Hex())
		return 0

	case "nand-pull-logical":
		fs := flag.NewFlagSet("sapp-nand-pull-logical", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		startStr := fs.String("start", "0", "Start logical page number (LPN)")
		countStr := fs.String("count", "0", "Page count (0 = all logical pages)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp nand-pull-logical [--start N --count N] <out>")
			return 2
		}
		startLPN, err1 := parseUint32(*startStr)
		count, err2 := parseUint32(*countStr)
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "Invalid start/count parameter")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		prog := newPageProgressPrinter("nand_logical", uint64(sappimg.NANDPageSize))
		res, err := c.NandPullLogical(context.Background(), startLPN, count, pos[0], prog)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Logical NAND backup failed:", err)
			return 1
		}
		fmt.Printf("=> OK NAND logical pages=%d bytes=%d -> %s (crc32=0x%08x sha256=%s)\n",
			res.Pages, res.Bytes, res.Path, res.CRC32, res.SHA256Hex())
		return 0

	case "backup":
		fs := flag.NewFlagSet("sapp-backup", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		norBytesStr := fs.String("nor-bytes", "0", "Optional NOR backup bytes (0 = full 128 MiB NOR)")
		nandPagesStr := fs.String("nand-pages", "0", "Optional physical NAND page count (0 = all physical pages)")
		nandLogStr := fs.String("nand-logical-pages", "0", "Optional logical NAND page count (0 = all mapped pages)")
		skipNOR := fs.Bool("skip-nor", false, "Skip NOR backup")
		skipPhys := fs.Bool("skip-nand-phys", false, "Skip physical NAND backup")
		skipLog := fs.Bool("skip-nand-logical", false, "Skip logical NAND backup")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp backup [--nor-bytes N --nand-pages N --nand-logical-pages N] <out_dir>")
			return 2
		}
		norBytes, err1 := parseUint32(*norBytesStr)
		nandPages, err2 := parseUint32(*nandPagesStr)
		nandLogPages, err3 := parseUint32(*nandLogStr)
		if err1 != nil || err2 != nil || err3 != nil {
			fmt.Fprintln(os.Stderr, "Invalid length/page-count parameter")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		fmt.Printf("=> Starting full backup -> %s (probing target, BootFW/Tail CRC, NAND geometry...)\n", pos[0])
		stagePrinters := map[string]func(done, total uint32){
			"nor":          newByteProgressPrinter("nor"),
			"nand_phys":    newPageProgressPrinter("nand_phys", uint64(sappimg.NANDPageSize+sappimg.NANDOOBSize)),
			"nand_logical": newPageProgressPrinter("nand_logical", uint64(sappimg.NANDPageSize)),
		}
		man, err := c.BackupAll(context.Background(), pos[0], sapp.BackupOptions{
			NORBytes:         norBytes,
			NANDPhysPages:    nandPages,
			NANDLogicalPages: nandLogPages,
			SkipNOR:          *skipNOR,
			SkipNANDPhys:     *skipPhys,
			SkipNANDLogical:  *skipLog,
			Progress: func(stage string, done, total uint32) {
				if fn, ok := stagePrinters[stage]; ok {
					fn(done, total)
				}
			},
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "Full backup failed:", err)
			return 1
		}
		fmt.Printf("=> OK full backup complete: model=%s qual=%s dir=%s\n", man.Model, man.QualLabel, pos[0])
		fmt.Printf("   BootFW crc=%s sha256=%s\n", man.BootCRC32, man.BootSHA256)
		fmt.Printf("   Tail   crc=%s  NAND NISI=%q sb_seq=%d\n", man.TailCRC32, man.NANDNISIMagic, man.NANDSBSeq)
		for _, f := range man.Files {
			fmt.Printf("   - %-18s %10dB  crc=%s  sha256=%s\n", f.Name, f.Bytes, f.CRC32, f.SHA256)
		}
		return 0

	case "mem-read":
		fs := flag.NewFlagSet("sapp-mem-read", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp mem-read <addr> <len>")
			return 2
		}
		addr, err1 := parseUint64(pos[0])
		length, err2 := parseUint32(pos[1])
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "Invalid address or length")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		data, err := c.MemRead(addr, length)
		if err != nil {
			var pe *sapp.ProtoError
			if errors.As(err, &pe) && pe.HasFault {
				fmt.Fprintf(os.Stderr, "MEM_READ trapped EL3 fault: ESR=0x%016x FAR=0x%016x ELR=0x%016x (%s)\n",
					pe.ESR, pe.FAR, pe.ELR, pe.Detail)
				return 1
			}
			fmt.Fprintln(os.Stderr, "MEM_READ failed:", err)
			return 1
		}
		fmt.Printf("=> OK MEM_READ 0x%010x (%dB)\n", addr, len(data))
		printHexDump64(data, addr, len(data))
		return 0

	case "mem-write":
		fs := flag.NewFlagSet("sapp-mem-write", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) < 2 || len(pos) > 65 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp mem-write <addr> <val0> [val1 ...]")
			return 2
		}
		addr, err := parseUint64(pos[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "Invalid address:", pos[0])
			return 2
		}
		words := make([]uint32, 0, len(pos)-1)
		for _, tok := range pos[1:] {
			v, perr := parseUint32(tok)
			if perr != nil {
				fmt.Fprintln(os.Stderr, "Invalid 32-bit word:", tok)
				return 2
			}
			words = append(words, v)
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		res, err := c.MemWrite(addr, words)
		if err != nil {
			var pe *sapp.ProtoError
			if errors.As(err, &pe) && pe.HasFault {
				fmt.Fprintf(os.Stderr, "MEM_WRITE trapped EL3 fault: ESR=0x%016x FAR=0x%016x ELR=0x%016x (%s)\n",
					pe.ESR, pe.FAR, pe.ELR, pe.Detail)
				return 1
			}
			fmt.Fprintln(os.Stderr, "MEM_WRITE failed:", err)
			return 1
		}
		fmt.Printf("=> OK MEM_WRITE 0x%010x words=%d last_readback=0x%08x\n",
			addr, res.WordsWritten, res.LastReadback)
		return 0

	case "disp-test":
		fs := flag.NewFlagSet("sapp-disp-test", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		force := fs.Bool("force", false, "Force re-init if already initialized")
		patFlag := fs.String("pattern", "bars", "Pattern for init: bars|red|green|blue|white|black|checker|grad")
		dcs51 := fs.Bool("dcs51", false, "Also send DCS 0x51 brightness word alongside 0xA3 backlight duty")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		cmd := "status"
		if len(pos) > 0 {
			cmd = strings.ToLower(pos[0])
		}
		var action, a0, a1, a2 uint8
		switch cmd {
		case "status":
			action = sapp.DispActionStatus
		case "init", "on":
			action = sapp.DispActionInit
			if *force {
				a0 = 1
			}
			p, perr := parseDispPattern(*patFlag)
			if perr != nil {
				fmt.Fprintln(os.Stderr, perr)
				return 2
			}
			a1 = p
		case "pattern", "pat":
			if len(pos) < 2 {
				fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-test pattern <bars|red|green|blue|white|black|checker|grad|0..7>")
				return 2
			}
			p, perr := parseDispPattern(pos[1])
			if perr != nil {
				fmt.Fprintln(os.Stderr, perr)
				return 2
			}
			action, a0 = sapp.DispActionPattern, p
		case "solid":
			if len(pos) == 2 {
				rgb, perr := parseUint32(pos[1])
				if perr != nil {
					fmt.Fprintln(os.Stderr, "Invalid RGB hex:", pos[1])
					return 2
				}
				action, a0, a1, a2 = sapp.DispActionSolidRGB, uint8((rgb>>16)&0xFF), uint8((rgb>>8)&0xFF), uint8(rgb&0xFF)
			} else if len(pos) == 4 {
				r, e1 := parseUint32(pos[1])
				g, e2 := parseUint32(pos[2])
				b, e3 := parseUint32(pos[3])
				if e1 != nil || e2 != nil || e3 != nil || r > 255 || g > 255 || b > 255 {
					fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-test solid <r> <g> <b>  (or 0xRRGGBB)")
					return 2
				}
				action, a0, a1, a2 = sapp.DispActionSolidRGB, uint8(r), uint8(g), uint8(b)
			} else {
				fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-test solid <0xRRGGBB | r g b>")
				return 2
			}
		case "backlight", "bl":
			if len(pos) < 2 {
				fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-test backlight <0..255|on|off> [--dcs51]")
				return 2
			}
			var duty uint32
			switch strings.ToLower(pos[1]) {
			case "on":
				duty = 0xCC
			case "off":
				duty = 0
			default:
				var perr error
				duty, perr = parseUint32(pos[1])
				if perr != nil || duty > 255 {
					fmt.Fprintln(os.Stderr, "Invalid backlight duty (0..255|on|off):", pos[1])
					return 2
				}
			}
			action, a0 = sapp.DispActionBacklight, uint8(duty)
			if *dcs51 {
				a1 = 1
			}
		case "off", "shutdown":
			action = sapp.DispActionOff
		case "present", "flush":
			action = sapp.DispActionPresent
		case "panel-reinit", "reinit":
			action = sapp.DispActionPanelReinit
		default:
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-test [status|init|pattern|solid|backlight|present|panel-reinit|off]")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		dg, err := c.DispCtrl(action, a0, a1, a2)
		if err != nil {
			fmt.Fprintln(os.Stderr, "DISP_CTRL failed:", err)
			return 1
		}
		printDispDiag(cmd, dg)
		if dg.RC != uint32(sapp.StatusOK) {
			return 1
		}
		return 0

	case "disp-spi9":
		fs := flag.NewFlagSet("sapp-disp-spi9", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		initHW := fs.Bool("init", false, "Initialize SPI9 controller before sending words")
		delayMS := fs.Uint("delay-ms", 0, "Optional delay in ms after sending words (0..500)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) == 0 || len(pos) > 128 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-spi9 [--init] [--delay-ms N] <w9_0> [w9_1 ...]  (0x0xx=cmd, 0x1xx=data)")
			return 2
		}
		words := make([]uint16, 0, len(pos))
		for _, tok := range pos {
			v, perr := parseUint32(tok)
			if perr != nil || v > 0x1FF {
				fmt.Fprintln(os.Stderr, "Invalid 9-bit SPI9 word (0x000..0x1FF):", tok)
				return 2
			}
			words = append(words, uint16(v))
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		res, err := c.DispSPI9Send(words, *initHW, uint16(*delayMS))
		if err != nil {
			fmt.Fprintln(os.Stderr, "DISP_BUS SPI9 failed:", err)
			return 1
		}
		fmt.Printf("=> DISP_SPI9 rc=%s (%d) sent=%d flags=0x%02x\n",
			sapp.StatusCode(res.RC), res.RC, res.Aux0, res.Aux1)
		if res.RC != uint32(sapp.StatusOK) {
			return 1
		}
		return 0

	case "disp-i2c":
		fs := flag.NewFlagSet("sapp-disp-i2c", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		pos := fs.Args()
		if len(pos) < 3 {
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-i2c <write|read> <addr7> <reg> <val|len>")
			return 2
		}
		mode := strings.ToLower(pos[0])
		addr7, e1 := parseUint32(pos[1])
		reg, e2 := parseUint32(pos[2])
		if e1 != nil || e2 != nil || addr7 > 0x7F || reg > 0xFF {
			fmt.Fprintln(os.Stderr, "Invalid addr7 (0..0x7F) or reg (0..0xFF)")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		switch mode {
		case "write", "w":
			if len(pos) != 4 {
				fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-i2c write <addr7> <reg> <val>")
				return 2
			}
			val, e3 := parseUint32(pos[3])
			if e3 != nil || val > 0xFF {
				fmt.Fprintln(os.Stderr, "Invalid byte value:", pos[3])
				return 2
			}
			res, err := c.DispI2C0Write(uint8(addr7), uint8(reg), uint8(val))
			if err != nil {
				fmt.Fprintln(os.Stderr, "DISP_BUS I2C0_WRITE failed:", err)
				return 1
			}
			fmt.Printf("=> DISP_I2C0 WRITE addr=0x%02x reg=0x%02x val=0x%02x rc=%s (%d) isr=0x%04x sr=0x%04x\n",
				addr7, reg, val, sapp.StatusCode(res.RC), res.RC, res.Aux0, res.Aux1)
			if res.RC != uint32(sapp.StatusOK) {
				return 1
			}
			return 0
		case "read", "r":
			length := uint32(1)
			if len(pos) >= 4 {
				var e3 error
				length, e3 = parseUint32(pos[3])
				if e3 != nil || length == 0 || length > 16 {
					fmt.Fprintln(os.Stderr, "Invalid read length (1..16):", pos[3])
					return 2
				}
			}
			res, err := c.DispI2C0Read(uint8(addr7), uint8(reg), uint8(length))
			if err != nil {
				fmt.Fprintln(os.Stderr, "DISP_BUS I2C0_READ failed:", err)
				return 1
			}
			fmt.Printf("=> DISP_I2C0 READ addr=0x%02x reg=0x%02x len=%d rc=%s (%d) isr=0x%04x sr=0x%04x data=%s\n",
				addr7, reg, length, sapp.StatusCode(res.RC), res.RC, res.Aux0, res.Aux1, hex.EncodeToString(res.Data))
			if res.RC != uint32(sapp.StatusOK) {
				return 1
			}
			return 0
		default:
			fmt.Fprintln(os.Stderr, "Usage: nknopen sapp disp-i2c <write|read> <addr7> <reg> <val|len>")
			return 2
		}

	case "card-info":
		fs := flag.NewFlagSet("sapp-card-info", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		ci, err := c.CardInfo()
		if err != nil {
			fmt.Fprintln(os.Stderr, "CARD_INFO failed:", err)
			return 1
		}
		fmt.Printf("Ready:       %v\nFSType:      %s (%d)\nPartLBA:     %d\nPartSectors: %d\n",
			ci.Ready, ci.FSTypeName(), ci.FSType, ci.PartLBA, ci.PartSectors)
		return 0

	case "card-backup":
		fs := flag.NewFlagSet("sapp-card-backup", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		scopeStr := fs.String("scope", "NAND", "Card backup scope: NAND | NAND_PHYS | NAND_LOGICAL | NOR | ALL")
		norBytesStr := fs.String("nor-bytes", "0", "Optional NOR backup bytes (0 = full 128 MiB)")
		nandPagesStr := fs.String("nand-pages", "0", "Optional NAND page cap (0 = full)")
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		normScope, serr := cardprep.NormalizeBackupScope(*scopeStr)
		if serr != nil {
			fmt.Fprintln(os.Stderr, serr)
			return 2
		}
		var scopeMask uint32
		switch normScope {
		case "NAND":
			scopeMask = sapp.CardBackupNANDPhys | sapp.CardBackupNANDLogical
		case "NAND_PHYS":
			scopeMask = sapp.CardBackupNANDPhys
		case "NAND_LOGICAL":
			scopeMask = sapp.CardBackupNANDLogical
		case "NOR":
			scopeMask = sapp.CardBackupNOR
		case "ALL":
			scopeMask = sapp.CardBackupAll
		}
		norBytes, err1 := parseUint32(*norBytesStr)
		nandPages, err2 := parseUint32(*nandPagesStr)
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "Invalid --nor-bytes or --nand-pages")
			return 2
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		res, err := c.CardBackup(scopeMask, norBytes, nandPages)
		if err != nil {
			fmt.Fprintln(os.Stderr, "CARD_BACKUP failed:", err)
			return 1
		}
		if res.Status != uint32(sapp.StatusOK) {
			fmt.Fprintf(os.Stderr, "CARD_BACKUP target error: status=%s (%d) scope_done=0x%x\n",
				sapp.StatusCode(res.Status), res.Status, res.ScopeDone)
			return 1
		}
		fmt.Printf("=> OK camera SD card backup complete (scope=0x%x boot_crc=0x%08x tail_crc=0x%08x)\n",
			res.ScopeDone, res.BootCRC32, res.TailCRC32)
		if res.ScopeDone&sapp.CardBackupNANDPhys != 0 {
			fmt.Printf("   - NAND_PHY.BIN  pages=%d  bytes=%d  crc=0x%08x\n",
				res.NANDPhysPages, uint64(res.NANDPhysPages)*uint64(sappimg.NANDPageSize+sappimg.NANDOOBSize), res.NANDPhysCRC32)
		}
		if res.ScopeDone&sapp.CardBackupNANDLogical != 0 {
			fmt.Printf("   - NAND_LOG.BIN  pages=%d  bytes=%d  crc=0x%08x\n",
				res.NANDLogPages, uint64(res.NANDLogPages)*uint64(sappimg.NANDPageSize), res.NANDLogCRC32)
		}
		if res.ScopeDone&sapp.CardBackupNOR != 0 {
			fmt.Printf("   - NOR_FULL.BIN  bytes=%d  crc=0x%08x\n", res.NORBytes, res.NORCRC32)
		}
		fmt.Println("   - NKNBKP.LOG    written on FAT32 SD card root")
		return 0

	case "card-recover":
		fs := flag.NewFlagSet("sapp-card-recover", flag.ContinueOnError)
		bindSAPPConnFlags(fs, &opts)
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		desc := fmt.Sprintf("Execute card-root NKNREC.TXT offline recovery on target (port=%s)", opts.resolvedPort())
		if !a.ConfirmDangerous(desc) {
			fmt.Println(i18n.T("app.cancelled"))
			return 1
		}
		c, err := opts.dial()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Connect failed:", err)
			return 1
		}
		defer c.Close()
		res, err := c.CardRunRecovery()
		if err != nil {
			fmt.Fprintln(os.Stderr, "CARD_RUN_RECOVERY failed:", err)
			return 1
		}
		fmt.Printf("=> OK offline recovery complete: status=%d units=%d boot_crc=0x%08x->0x%08x sha256=%s\n",
			res.Status, res.UnitsWritten, res.BootCRCBefore, res.BootCRCAfter, hex.EncodeToString(res.EGSHA256[:]))
		return 0

	default:
		if handled, code := tryDispatchSappFull(a, opts, sub, subArgs); handled {
			return code
		}
		fmt.Fprintf(os.Stderr, "Unknown sapp subcommand %q (run `nknopen sapp help`)\n", sub)
		return 2
	}
}

func parseDispPattern(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "bars", "colorbar", "colorbars", "0":
		return 0, nil
	case "red", "r", "1":
		return 1, nil
	case "green", "g", "2":
		return 2, nil
	case "blue", "b", "3":
		return 3, nil
	case "white", "w", "4":
		return 4, nil
	case "black", "k", "5":
		return 5, nil
	case "checker", "grid", "6":
		return 6, nil
	case "grad", "gradient", "7":
		return 7, nil
	default:
		return 0, fmt.Errorf("unknown display pattern %q (expected bars|red|green|blue|white|black|checker|grad|0..7)", s)
	}
}

func printDispDiag(cmd string, dg sapp.DispDiagResult) {
	vposRC := dg.I2C0Diag & 0xFF
	vnegRC := (dg.I2C0Diag >> 8) & 0xFF
	i2cISR := (dg.I2C0Diag >> 16) & 0xFFFF
	fmt.Printf("=> DISP_CTRL(%s) rc=%s (%d) stage=%d/5\n", cmd, sapp.StatusCode(dg.RC), dg.RC, dg.StageReached)
	fmt.Printf("   State:    ready=%v real_hw=%v panel=%v backlight=%v scanout=%v low_dram=%v spi9=%v\n",
		dg.Ready(), dg.RealHW(), dg.PanelActive(), dg.BacklightOn(), dg.ScanoutActive(), dg.UseLowDRAM(), dg.SPI9OK())
	fmt.Printf("   FB/Geom:  %dx%d frames=%d color_phys=0x%010x ddrc_alt=0x%08x fault=%d\n",
		dg.Width, dg.Height, dg.FramesPresented, dg.ColorPhys, dg.DDRCAlt, dg.FaultTrapped)
	fmt.Printf("   HW Regs:  PMU_STAT=0x%08x CH0_CTRL=0x%08x L0_SIZE=0x%08x I2C0(vpos_rc=%d vneg_rc=%d isr=0x%04x)\n",
		dg.PMUPwrStat, dg.DispCh0Ctrl, dg.DispL0Size, vposRC, vnegRC, i2cISR)
}

func printSAPPModels() {
	fmt.Println("EXPEED 7 SAPP Model Geometry & NOR Danger Map (source: docs/SAPP_RECOVERY_SPEC.md):")
	fmt.Printf("%-6s %-4s %-12s %-21s %-8s %-9s %-11s %-11s %s\n",
		"Model", "Disc", "LoadAddr", "CardSlot", "Unit", "BootUnits", "EGUnits", "TailUnits", "EntryChord")
	fmt.Println(strings.Repeat("-", 120))
	for _, m := range sappimg.Models {
		fmt.Printf("%-6s 0x%02x 0x%09x %-21s %3d KiB  %d..%-5d %d..%-7d %d..%-6d %s\n",
			m.Name, m.Disc, m.LoadAddr, m.CardSlot,
			m.NORUnitSize/1024,
			m.BootDangerStart, m.BootDangerEnd,
			m.EGUnitStart, m.EGUnitEnd,
			m.TailDangerStart, m.TailDangerEnd,
			m.EntryChord)
	}
	fmt.Println("\nSafety & Compatibility Notes:")
	fmt.Println("  - BootUnits (0x000000..0x15ffff) and Calibration Tail are HARD-LOCKED in nknboot and must NEVER be erased.")
	fmt.Println("  - SAPP Power/Charging: In chorded SAPP mode, EX2070 is parked — SAPP CANNOT read battery %/voltage or negotiate USB-C PD charging. Use >=50% battery before flashing.")
	fmt.Println("  - Z8 Rear-LCD Touch UI: 1) Backup+Patch (Z8 3.12)  2) Uninstall Patch  3) Backup Only  4) Firmware .BIN Restore  5) Advanced Restore (Select NOR / NAND).")
	fmt.Println("  - Card Limits: Pure MBR + FAT32/exFAT (512B/sec, <=2TB MBR limit; SAPP will NOT boot on >3TB cards; Z9 auto-pads 4096B; avoid CFe-2230 adapters / ExtCapID>0x1E if BootFW fast-blinks).")
}

func printRemovableDisks(disks []cardprep.RemovableDisk) {
	if len(disks) == 0 {
		fmt.Println(i18n.T("cli.sapp.disks_none"))
		return
	}
	fmt.Println(i18n.Tf("cli.sapp.disks_header", len(disks)))
	for i, d := range disks {
		secText := "unknown/sec"
		if d.SectorSize > 0 {
			secText = fmt.Sprintf("%dB/sec", d.SectorSize)
		}
		bus := d.Bus
		if bus == "" {
			bus = "Unknown"
		}
		table := d.TableHint
		if table == "" {
			table = "Unknown"
		}
		block := d.BlockPath
		if block == "" {
			block = d.DevicePath
		}
		mounts := "(none)"
		if len(d.MountPoints) > 0 {
			formatted := make([]string, len(d.MountPoints))
			for j, mp := range d.MountPoints {
				formatted[j] = formatSappFieldValue(mp)
			}
			mounts = strings.Join(formatted, ",")
		}
		labels := "(none)"
		if len(d.Labels) > 0 {
			formatted := make([]string, len(d.Labels))
			for j, lb := range d.Labels {
				formatted[j] = formatSappFieldValue(lb)
			}
			labels = strings.Join(formatted, ",")
		}
		fmt.Printf("  %d) %s  [%s (%dB), %s, %s, %s]  %s\n",
			i, d.DevicePath, cardprep.FormatSizeBytes(d.SizeBytes), d.SizeBytes, secText, bus, table, d.Name)
		fmt.Printf("     block=%s  mounts=%s  labels=%s\n", block, mounts, labels)
		fmt.Printf("     advice: %s\n", d.Advice)
	}
}

func formatSappFieldValue(s string) string {
	if strings.ContainsAny(s, " \t\",") {
		return strconv.Quote(s)
	}
	return s
}

func printDiskInfo(info cardprep.DiskInfo) {
	fmt.Printf("Disk:       %s\n", info.Path)
	fmt.Printf("Size:       %d bytes (%d sectors x %dB)\n", info.SizeBytes, info.TotalSectors, info.SectorSize)
	fmt.Printf("TableType:  %s  (MBRSig=%v PrimaryGPT=%v BackupGPT=%v)\n",
		info.TableType, info.HasMBRSignature, info.HasPrimaryGPT, info.HasBackupGPT)
	e0 := info.MBREntries[0]
	if !e0.Empty() {
		fmt.Printf("MBR[0]:     boot=0x%02x type=0x%02x start=%d sectors=%d\n", e0.BootFlag, e0.PartType, e0.StartLBA, e0.NumSectors)
	}
	fmt.Printf("Filesystem: %s  (TargetLBA=%d Sectors=%d)\n", info.FSType, info.TargetStartLBA, info.TargetSectors)
	fmt.Printf("BootFWReady:%v\n", info.BootFWReady)
	for _, iss := range info.Issues {
		fmt.Printf("  - %s\n", iss)
	}
}

func printRawDiskHint(err error, op string) {
	if err == nil {
		return
	}
	msg := strings.ToLower(err.Error())
	if runtime.GOOS == "darwin" {
		if strings.Contains(msg, "busy") {
			fmt.Fprintln(os.Stderr, i18n.T("cli.sapp.format_macos_hint"))
		} else if strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted") {
			fmt.Fprintf(os.Stderr, "Hint (macOS): raw /dev/rdiskN %s requires root — run with 'sudo' (and run 'diskutil unmountDisk /dev/diskN' first).\n", op)
		}
	}
	if runtime.GOOS == "windows" && strings.Contains(msg, "access is denied") {
		fmt.Fprintf(os.Stderr, "Hint (Windows): raw PhysicalDrive %s requires an Administrator terminal or GUI.\n", op)
	}
}

func newByteProgressPrinter(stage string) func(done, total uint32) {
	var started, last time.Time
	return func(done, total uint32) {
		now := time.Now()
		if started.IsZero() {
			started = now
			last = now
		}
		if done < total && now.Sub(last) < 3*time.Second {
			return
		}
		last = now
		pct := 100.0
		if total > 0 {
			pct = float64(done) * 100.0 / float64(total)
		}
		elapsed := now.Sub(started).Seconds()
		speedStr := ""
		if elapsed >= 0.25 && done > 0 {
			mibPerSec := (float64(done) / (1024.0 * 1024.0)) / elapsed
			if done < total && mibPerSec > 0 {
				etaSec := int((float64(total-done) / (1024.0 * 1024.0)) / mibPerSec)
				speedStr = fmt.Sprintf(", %.2f MiB/s, ETA %ds", mibPerSec, etaSec)
			} else {
				speedStr = fmt.Sprintf(", %.2f MiB/s, %.1fs", mibPerSec, elapsed)
			}
		}
		fmt.Printf("  [%s] %.1f / %.1f MiB (%.1f%%%s)\n",
			stage, float64(done)/(1024.0*1024.0), float64(total)/(1024.0*1024.0), pct, speedStr)
	}
}

func newPageProgressPrinter(stage string, bytesPerPage uint64) func(done, total uint32) {
	var started, last time.Time
	return func(done, total uint32) {
		now := time.Now()
		if started.IsZero() {
			started = now
			last = now
		}
		if done < total && now.Sub(last) < 3*time.Second {
			return
		}
		last = now
		pct := 100.0
		if total > 0 {
			pct = float64(done) * 100.0 / float64(total)
		}
		doneBytes := float64(uint64(done) * bytesPerPage)
		totalBytes := float64(uint64(total) * bytesPerPage)
		elapsed := now.Sub(started).Seconds()
		speedStr := ""
		if elapsed >= 0.25 && done > 0 {
			mibPerSec := (doneBytes / (1024.0 * 1024.0)) / elapsed
			if done < total && mibPerSec > 0 {
				etaSec := int(((totalBytes - doneBytes) / (1024.0 * 1024.0)) / mibPerSec)
				speedStr = fmt.Sprintf(", %.2f MiB/s, ETA %ds", mibPerSec, etaSec)
			} else {
				speedStr = fmt.Sprintf(", %.2f MiB/s, %.1fs", mibPerSec, elapsed)
			}
		}
		fmt.Printf("  [%s] %d / %d pages (%.1f / %.1f MiB, %.1f%%%s)\n",
			stage, done, total, doneBytes/(1024.0*1024.0), totalBytes/(1024.0*1024.0), pct, speedStr)
	}
}

// ensureSAPPStagedIfMissing automatically stages the bundled SAPPLED.BIN for
// model onto mountRoot when no valid matching-model SAPPLED*.BIN is currently
// present, so offline backup/recovery cards never boot-fail or mix models.
func ensureSAPPStagedIfMissing(mountRoot, model string) {
	spec := strings.TrimSpace(model)
	if spec == "" {
		spec = "Z8"
	}
	wantCanon := spec
	if m, ok := sappimg.ModelByName(spec); ok {
		wantCanon = m.Name
	}
	rep, err := cardprep.VerifyCardMount(mountRoot)
	if err == nil && rep.SAPPValid {
		if strings.EqualFold(rep.SAPPModel, wantCanon) || strings.EqualFold(spec, "ANY") {
			return
		}
		fmt.Printf("=> Replacing mismatched SAPPLED.BIN (%s -> %s)\n", rep.SAPPModel, wantCanon)
	}
	payloadData, srcDesc, _, err := sappbundle.Load(spec)
	if err != nil {
		return
	}
	res, err := cardprep.StageBootBytes(mountRoot, cardprep.DefaultBootFilename, payloadData)
	if err != nil {
		return
	}
	fmt.Printf("=> Auto-staged %s (%dB, source=%s)\n", res.DestPath, res.BytesWritten, srcDesc)
}

func runLensFFUnpack(raw []byte, srcPath, outDir string, extractGrid bool) int {
	info, err := fwunpack.UnpackLensFFBytes(raw, srcPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lens unpack failed: %v\n", err)
		return 1
	}
	cipherDetail := string(info.Cipher)
	if info.Cipher == fwunpack.LensCipherMLZPoly {
		cipherDetail = fmt.Sprintf("%s (c0=0x%02x c1=0x%02x c2=0x%02x)", info.Cipher, info.PolyC0, info.PolyC1, info.PolyC2)
	}
	fmt.Printf("=> OK decrypted LENSFF %s (cipher=%s, marker=%q, body=%dB, header_w0=0x%08x, header_w1=0x%08x, outer CRC-16=0x%04x verified)\n",
		srcPath, cipherDetail, info.Marker, len(info.PlainBody), info.HeaderWord0, info.HeaderWord1, info.ComputedCRC16)

	outDir = strings.TrimSpace(outDir)
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "Create output dir failed: %v\n", err)
			return 1
		}
		base := filepath.Base(srcPath)
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		if stem == "" {
			stem = "lens"
		}
		imgPath := filepath.Join(outDir, stem+".img")
		if err := os.WriteFile(imgPath, info.PlainBody, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Write %s failed: %v\n", imgPath, err)
			return 1
		}
		fmt.Printf("  wrote %s (%dB)\n", imgPath, len(info.PlainBody))
	}

	for _, seg := range info.Segments {
		gridSummary := "grid=none"
		if seg.Grid != nil {
			gridSummary = fmt.Sprintf("grid=%d cells (%d non-FF, banks=%v, first=0x%x)",
				seg.Grid.TotalCells, seg.Grid.NonFFCells, seg.Grid.Banks, seg.Grid.FirstCellOffset)
		}
		fmt.Printf("  [seg%d] off=0x%08x len=%dB (0x%x) model=0x%08x ver=0x%08x flags=%02x%02x %s\n",
			seg.Index, seg.Offset, seg.Length, seg.Length, seg.ModelWord, seg.VersionWord,
			seg.SegFlags[0], seg.SegFlags[1], gridSummary)
		if outDir != "" {
			segPath := filepath.Join(outDir, fmt.Sprintf("seg%d.bin", seg.Index))
			if err := os.WriteFile(segPath, seg.Data, 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "Write %s failed: %v\n", segPath, err)
				return 1
			}
			if extractGrid && seg.Grid != nil {
				slotPath := filepath.Join(outDir, fmt.Sprintf("seg%d_slots.bin", seg.Index))
				if err := os.WriteFile(slotPath, seg.Grid.LinearPayload, 0o644); err != nil {
					fmt.Fprintf(os.Stderr, "Write %s failed: %v\n", slotPath, err)
					return 1
				}
				fmt.Printf("         wrote %s (%dB linear slots)\n", slotPath, len(seg.Grid.LinearPayload))
			}
		}
	}
	return 0
}

func resolveLensPackHeader(spec string) (hdr32 []byte, c0, c1, c2 byte, hasPoly bool, err error) {
	s := strings.TrimSpace(spec)
	if st, statErr := os.Stat(s); statErr == nil && !st.IsDir() {
		raw, readErr := os.ReadFile(s)
		if readErr != nil {
			return nil, 0, 0, 0, false, readErr
		}
		if len(raw) < fwunpack.LensFFHeaderSize {
			return nil, 0, 0, 0, false, fmt.Errorf("%s too short (< 32B header)", s)
		}
		hdr := make([]byte, fwunpack.LensFFHeaderSize)
		copy(hdr, raw[:fwunpack.LensFFHeaderSize])
		if fwunpack.IsLensFFPackage(raw) {
			if rc0, rc1, rc2, ok := fwunpack.RecoverMLZPolyParams(raw[fwunpack.LensFFHeaderSize : len(raw)-fwunpack.LensFFCRCLen]); ok {
				return hdr, rc0, rc1, rc2, true, nil
			}
		}
		return hdr, 0, 0, 0, false, nil
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(s, " ", ""), "0x"), "0X")
	b, hexErr := hex.DecodeString(clean)
	if hexErr != nil || len(b) != fwunpack.LensFFHeaderSize {
		return nil, 0, 0, 0, false, fmt.Errorf("--header %q must be an existing LENSFF file or 64 hex chars (32 bytes)", spec)
	}
	return b, 0, 0, 0, false, nil
}

func resolveLensPolyByte(name, raw string, autoVal byte, hasAuto bool) (byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		if hasAuto {
			return autoVal, nil
		}
		return 0, fmt.Errorf("missing --%s (supply explicit --c0/--c1/--c2 or pass an existing MLZ .bin to --header)", name)
	}
	v, err := strconv.ParseUint(s, 0, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid --%s %q: %w", name, raw, err)
	}
	return byte(v), nil
}
