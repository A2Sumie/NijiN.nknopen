// SPDX-License-Identifier: Apache-2.0
// Clean-room Nikon Z8 v3.12 external module ("NKNM" v1 / A:\NKNMOD\NKNMOD.BIN)
// inspection and card staging CLI: nknopen z8 mod inspect|stage|push
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func printZ8ModUsage() {
	fmt.Print(`nknopen z8 mod -- Nikon Z8 v3.12 external module ("NKNM" v1 / NKNMOD.BIN) tools

Subcommands:
  z8 mod inspect [--json] <NKNMOD.BIN>
      Parse and validate "NKNM" v1 64-byte header, load VA (Cave #2 0x412A4000 / Cave #1 0x40990000), build tag, entry offset, and IEEE CRC-32
  z8 mod stage --card <mount_dir> [--json] <NKNMOD.BIN>
      Validate "NKNM" v1 + IEEE CRC-32 and atomically stage into <mount_dir>/NKNMOD/NKNMOD.BIN
      with exact readback verification (auto-boots silently; press DISP+i for menu, hold MENU at power-on for stock)
  z8 mod push [--slot A|B] [--reload] [--json] <NKNMOD.BIN|NKNPROBE.BIN|NKNACM.BIN>
      Validate "NKNM" v1 + IEEE CRC-32 locally, stream over zero-0xF001 USB PTP OTA (0x94F1 0x05..0x08) into \NKNMOD\,
      and optionally hot-reload + verify live module CRC-32 via 0x94F0 INFO + Health
`)
}

func cmdZ8Mod(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8ModUsage()
		return 0
	}
	switch args[0] {
	case "inspect":
		return cmdZ8ModInspect(args[1:])
	case "stage":
		return cmdZ8ModStage(args[1:])
	case "push":
		return cmdZ8ModPush(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 mod subcommand %q (run 'nknopen z8 mod help')\n", args[0])
		return 2
	}
}

// reorderFlagsFirst allows trailing flags after positional args (e.g.
// "z8 mod inspect NKNMOD.BIN --json" as well as "z8 mod inspect --json NKNMOD.BIN").
func reorderModArgs(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func cmdZ8ModInspect(args []string) int {
	fs := flag.NewFlagSet("z8-mod-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 mod inspect [--json] <NKNMOD.BIN>")
		return 2
	}
	path := fs.Arg(0)
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 mod inspect failed: %v\n", err)
		return 1
	}
	info, err := z8.ParseNKNContainer(raw, 0, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 mod inspect failed: %v\n", err)
		return 1
	}
	info.Path = path

	if *asJSON {
		out, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(out))
	} else {
		status := "VALID"
		if !info.Valid {
			status = "INVALID"
		}
		fmt.Printf("NKNM Container [%s]: %s (%d B)\n", status, info.Path, info.FileSize)
		fmt.Printf("  Magic        : 0x%08x (%q)\n", info.Header.Magic, info.Header.MagicASCII)
		fmt.Printf("  Version      : %d\n", info.Header.Version)
		if info.Header.BuildTag != "" {
			fmt.Printf("  Build        : %s\n", info.Header.BuildTag)
		}
		fmt.Printf("  Flags        : 0x%08x\n", info.Header.Flags)
		fmt.Printf("  Load VA      : %s\n", info.Header.LoadVAHex)
		fmt.Printf("  Entry Offset : 0x%x (Entry VA %s)\n", info.Header.EntryOff, info.Header.EntryVAHex)
		maxSz := z8.NKNModMaxForLoadVA(info.Header.LoadVA)
		fmt.Printf("  Payload Size : %d B (0x%x, max 0x%x)\n", info.Header.PayloadSize, info.Header.PayloadSize, maxSz)
		fmt.Printf("  IEEE CRC-32  : header=%s computed=%s match=%v\n",
			info.Header.PayloadCRC32Hex, info.ComputedCRC32Hex, info.CRCMatch)
		if info.TrailingBytes > 0 {
			fmt.Printf("  Trailing     : %d B\n", info.TrailingBytes)
		}
		for _, e := range info.Errors {
			fmt.Printf("  ERROR        : %s\n", e)
		}
	}
	if !info.Valid {
		return 1
	}
	return 0
}

func cmdZ8ModStage(args []string) int {
	fs := flag.NewFlagSet("z8-mod-stage", flag.ContinueOnError)
	cardDir := fs.String("card", "", "mounted CFexpress/SD card root directory")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"card": true})); err != nil {
		return 2
	}
	if strings.TrimSpace(*cardDir) == "" || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 mod stage --card <mount_dir> [--json] <NKNMOD.BIN>")
		return 2
	}
	srcPath := fs.Arg(0)
	res, err := z8.StageNKNModToDir(srcPath, *cardDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 mod stage failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	buildNote := ""
	if res.Info != nil && res.Info.Header.BuildTag != "" {
		buildNote = ", build=" + res.Info.Header.BuildTag
	}
	fmt.Printf("=> Staged %s -> %s (%d B%s, CRC-32 %s, readback_verified=%v)\n",
		res.SourcePath, res.DestPath, res.BytesWritten, buildNote, res.Info.ComputedCRC32Hex, res.ReadbackVerified)
	for _, ovl := range res.StagedOverlays {
		crcStr := ""
		if ovl.Info != nil {
			crcStr = ovl.Info.ComputedCRC32Hex
		}
		fmt.Printf("=> Staged companion overlay %s -> %s (%d B, CRC-32 %s, readback_verified=%v)\n",
			ovl.SourcePath, ovl.DestPath, ovl.BytesWritten, crcStr, ovl.ReadbackVerified)
	}
	fmt.Printf("   Boot note: default auto-boot loads NKNMOD.BIN silently (press DISP+i for OSD); hold MENU at power-on or remove card for 100%% stock.\n")
	return 0
}

func cmdZ8ModPush(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-mod-push", flag.ContinueOnError)
	slot := fs.String("slot", "", "optional card slot target: A, B, or empty for auto")
	reload := fs.Bool("reload", false, "hot-reload target module on-camera and verify live CRC-32 via INFO + Health")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"slot": true})); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 mod push [--slot A|B] [--reload] [--json] <NKNMOD.BIN|NKNPROBE.BIN|NKNACM.BIN>")
		return 2
	}
	if _, _, err := z8.ParseOTASlot(*slot); err != nil {
		fmt.Fprintf(os.Stderr, "z8 mod push: %v\n", err)
		return 2
	}

	srcPath := fs.Arg(0)
	// Local validation BEFORE opening any USB session!
	if _, _, _, _, err := z8.ValidateNKNModuleForOTA(srcPath); err != nil {
		fmt.Fprintf(os.Stderr, "z8 mod push refused before USB: %v\n", err)
		return 1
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
	res, err := cli.PushNKNModule(srcPath, z8.OTAPushOpts{
		Slot:     *slot,
		Reload:   *reload,
		Progress: prog,
	})
	if *asJSON && res != nil {
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 mod push failed: %v\n", err)
		return 1
	}
	if !*asJSON {
		buildNote := ""
		if res.BuildTag != "" {
			buildNote = ", build=" + res.BuildTag
		}
		fmt.Printf("=> OK OTA pushed %s (%s%s, target=%d, slot=%s): %d B in %d chunk(s), payload_crc=%s, file_crc=%s (%dms)\n",
			res.SourcePath, res.TargetName, buildNote, res.TargetID, res.Slot, res.FileSize, res.ChunksSent,
			res.PayloadCRC32Hex, res.FileCRC32Hex, res.ElapsedMs)
		if res.ReloadRequested {
			fmt.Printf("   Hot-reload : armed=%v verified=%v live_mod_crc=%s live_probe_crc=%s\n",
				res.ReloadArmed, res.ReloadVerified, res.LiveModCRC32Hex, res.LiveProbeCRC32Hex)
		}
	}
	return 0
}
