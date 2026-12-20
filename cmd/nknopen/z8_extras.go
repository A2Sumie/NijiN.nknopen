// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Clean-room CLI subcommand handlers for NKNMOD v2 Wave-1..Wave-4 card formats:
//   - runZ8BootCfgCmd: nknopen z8 bootcfg inspect|write
//   - runZ8ProfileCmd: nknopen z8 profile inspect|set-lang|rename|my-menu|catalog
//   - runZ8GyroCmd:    nknopen z8 gyro inspect|bim2gcsv
//   - runZ8ExtCmd:     nknopen z8 ext inspect|verify
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

// Keep Wave-3 dispatch entrypoints referenced so static analyzers emit zero unused warnings.
var (
	_ = runZ8BootCfgCmd
	_ = runZ8ProfileCmd
	_ = runZ8GyroCmd
	_ = runZ8ExtCmd
)

func printZ8BootCfgUsage() {
	fmt.Print(`nknopen z8 bootcfg -- Nikon Z 8 v3.12 NKNBOOT.CFG ("NKNB" 64 B) boot-order tools

Subcommands:
  z8 bootcfg inspect [--json] <NKNBOOT.CFG>
      Validate "NKNB" v1 header, boot order, custom path, and IEEE CRC-32
  z8 bootcfg write --order sd-first|cfe-first|sd-only|cfe-only [--seq N] [--custom-path PATH] --out <NKNBOOT.CFG> [--json]
      Generate an exact 64-byte "NKNB" v1 NKNBOOT.CFG with IEEE CRC-32
`)
}

func runZ8BootCfgCmd(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8BootCfgUsage()
		return 0
	}
	switch args[0] {
	case "inspect":
		return runZ8BootCfgInspect(args[1:])
	case "write":
		return runZ8BootCfgWrite(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 bootcfg subcommand %q (run 'nknopen z8 bootcfg help')\n", args[0])
		return 2
	}
}

func runZ8BootCfgInspect(args []string) int {
	fs := flag.NewFlagSet("z8-bootcfg-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 bootcfg inspect [--json] <NKNBOOT.CFG>")
		return 2
	}
	path := fs.Arg(0)
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 bootcfg inspect failed: %v\n", err)
		return 1
	}
	cfg, err := z8.ParseNKNBootCfg(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 bootcfg inspect invalid: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	z8.FormatNKNBootCfg(os.Stdout, cfg, path)
	return 0
}

func runZ8BootCfgWrite(args []string) int {
	fs := flag.NewFlagSet("z8-bootcfg-write", flag.ContinueOnError)
	orderStr := fs.String("order", "sd-first", "boot order: sd-first|cfe-first|sd-only|cfe-only")
	customPath := fs.String("custom-path", "", "optional NUL-terminated custom path (e.g. B:\\NKNMOD\\DEV.BIN)")
	seq := fs.Uint("seq", 1, "monotonic sequence counter (higher wins across SD/CFexpress)")
	flags := fs.Uint("flags", 0, "reserved flags byte (default 0)")
	outPath := fs.String("out", "", "output NKNBOOT.CFG file path")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"order": true, "custom-path": true, "seq": true, "flags": true, "out": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	if strings.TrimSpace(*outPath) == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 bootcfg write --order sd-first|cfe-first|sd-only|cfe-only [--seq N] [--custom-path PATH] --out <NKNBOOT.CFG> [--json]")
		return 2
	}
	if *flags > 0xFF {
		fmt.Fprintf(os.Stderr, "z8 bootcfg write: --flags %d out of uint8 range\n", *flags)
		return 2
	}
	if uint64(*seq) > 0xFFFFFFFF {
		fmt.Fprintf(os.Stderr, "z8 bootcfg write: --seq %d out of uint32 range\n", *seq)
		return 2
	}
	ord, err := z8.ParseNKNBootOrder(*orderStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 bootcfg write: %v\n", err)
		return 2
	}
	cfg := &z8.NKNBootCfg{
		BootOrder:  ord,
		Flags:      uint8(*flags),
		Seq:        uint32(*seq),
		CustomPath: strings.TrimSpace(*customPath),
	}
	raw, err := z8.EncodeNKNBootCfg(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 bootcfg write: %v\n", err)
		return 2
	}
	if err := writeFileMkdir(*outPath, raw); err != nil {
		fmt.Fprintf(os.Stderr, "z8 bootcfg write failed: %v\n", err)
		return 1
	}
	parsed, err := z8.ParseNKNBootCfg(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 bootcfg self-check failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(parsed, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Wrote %s (%d B, order=%s, seq=%d, crc32=%s)\n",
		*outPath, len(raw), parsed.BootOrderName, parsed.Seq, parsed.CRC32Hex)
	return 0
}

func printZ8ProfileUsage() {
	fmt.Print(`nknopen z8 profile -- Nikon Z 8 v3.12 NKNC + NKX2 config, Quick Profile & My Menu tools

Subcommands:
  z8 profile inspect [--json] <file.cfg>
      Validate NKNC v1 + optional NKX2 TLV trailer (UI language, profile name, My Menu, Focus Shift, External AF, PUS config, hashes, AF models, unknown TLVs)
  z8 profile set-lang --in <in.cfg> [--out <out.cfg>] --lang en|ja|zh [--json]
      Update NKNMOD OSD UI language (NKX2_TAG_UI_LANG) while preserving all v1 settings and unknown TLVs
  z8 profile rename --in <in.cfg> [--out <out.cfg>] --name <label> [--json]
      Set or clear NKX2_TAG_PROFILE_NAME (max 15 printable ASCII chars) while preserving all settings and unknown TLVs
  z8 profile pus show [--json] <file.cfg>
      Display NKX2_TAG_PUS_CFG (0x0017, 12 B Scoped PUS Countermeasure config) or defaults if omitted
  z8 profile pus set --in <in.cfg> [--out <out.cfg>] [--trigger MODE] [--margin MODE] [--surface CLASS]
                     [--dbl-tap-ms 250..600] [--retire-yaw 30..120] [--flags HEX] [--reset] [--json]
      Update or reset NKX2_TAG_PUS_CFG (0x0017); omits TLV cleanly when all fields equal defaults
  z8 profile modules [--in <in.cfg>] [--list] [--disable a,b,...] [--enable a,b,...] [--disable-all] [--enable-all] [--out <out.cfg>] [--json]
      Inspect or edit NKX2_TAG_MOD_MASK (0x001C, 8 B LE bitmask) to disable/enable individual NKNMOD feature modules (no presets; Core DISP+i/System/Disarm always protected)
  z8 profile catalog [--json]
      List all canonical My Menu item IDs, slugs, and Tab:Row coordinates
  z8 profile my-menu list [--json] <file.cfg>
      Show pinned My Menu items, recent MRU items, active tab mode, and default OSD startup tab
  z8 profile my-menu add <file.cfg> <slug|tab:row|0xHHHH>... [--pos N] [--tab my_menu|recent] [--default-tab last_used|my_menu] [--out <dst>] [--json]
      Pin one or more menu items into NKX2_TAG_MY_MENU (up to 20 pins, deduplicated)
  z8 profile my-menu remove <file.cfg> <slug|tab:row|0xHHHH|index>... [--out <dst>] [--json]
      Remove one or more pinned items by slug, tab:row, hex ID, or 0-based pin index
  z8 profile my-menu reorder <file.cfg> <slug1,slug2,...> [--tab my_menu|recent] [--default-tab last_used|my_menu] [--out <dst>] [--json]
      Replace pinned My Menu list with the exact ordered sequence of items
  z8 profile my-menu clear <file.cfg> [--all] [--out <dst>] [--json]
      Clear pinned My Menu items (pass --all to also clear Recent MRU and reset tab/startup flags to defaults)
`)
}

func runZ8ProfileCmd(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8ProfileUsage()
		return 0
	}
	switch args[0] {
	case "inspect":
		return runZ8ProfileInspect(args[1:])
	case "set-lang":
		return runZ8ProfileSetLang(args[1:])
	case "rename":
		return runZ8ProfileRename(args[1:])
	case "pus":
		return runZ8ProfilePUS(args[1:])
	case "modules":
		return runZ8ProfileModules(args[1:])
	case "catalog":
		return runZ8ProfileCatalog(args[1:])
	case "my-menu":
		return runZ8ProfileMyMenu(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 profile subcommand %q (run 'nknopen z8 profile help')\n", args[0])
		return 2
	}
}

func runZ8ProfileInspect(args []string) int {
	fs := flag.NewFlagSet("z8-profile-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile inspect [--json] <file.cfg>")
		return 2
	}
	path := fs.Arg(0)
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile inspect failed: %v\n", err)
		return 1
	}
	f, err := z8.ParseNKNCFile(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile inspect invalid: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(f, "", "  ")
		fmt.Println(string(out))
	} else {
		z8.FormatNKNCFile(os.Stdout, f, path)
	}
	if f.HasNKX2 && !f.NKX2Valid {
		return 1
	}
	return 0
}

func runZ8ProfileSetLang(args []string) int {
	fs := flag.NewFlagSet("z8-profile-set-lang", flag.ContinueOnError)
	inPath := fs.String("in", "", "input NKNC/NKX2 .cfg file path")
	outPath := fs.String("out", "", "output .cfg file path (defaults to --in)")
	langStr := fs.String("lang", "", "NKNMOD OSD UI language: en|ja|zh")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"in": true, "out": true, "lang": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*langStr) == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile set-lang --in <in.cfg> [--out <out.cfg>] --lang en|ja|zh [--json]")
		return 2
	}
	lang, err := z8.ParseNKX2UILang(*langStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile set-lang: %v\n", err)
		return 2
	}
	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		dest = strings.TrimSpace(*inPath)
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile set-lang read failed: %v\n", err)
		return 1
	}
	f, err := z8.ParseNKNCFile(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile set-lang parse failed: %v\n", err)
		return 1
	}
	if f.HasNKX2 && !f.NKX2Valid {
		fmt.Fprintf(os.Stderr, "z8 profile set-lang refused: corrupt NKX2 trailer (%s)\n", f.NKX2Error)
		return 1
	}
	f.Ext.UILang = lang
	f.Ext.UILangName = z8.NKX2UILangName(lang)
	encoded, err := z8.EncodeNKNCFile(f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile set-lang encode failed: %v\n", err)
		return 1
	}
	if err := writeFileMkdir(dest, encoded); err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile set-lang write failed: %v\n", err)
		return 1
	}
	updated, err := z8.ParseNKNCFile(encoded)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile set-lang verify failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(updated, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Updated UI language to %s (%d): %s (%d B)\n",
		updated.Ext.UILangName, updated.Ext.UILang, dest, len(encoded))
	return 0
}

func runZ8ProfileRename(args []string) int {
	fs := flag.NewFlagSet("z8-profile-rename", flag.ContinueOnError)
	inPath := fs.String("in", "", "input NKNC/NKX2 .cfg file path")
	outPath := fs.String("out", "", "output .cfg file path (defaults to --in)")
	name := fs.String("name", "", "profile display name (max 15 printable ASCII chars; empty clears)")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"in": true, "out": true, "name": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	nameSet := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "name" {
			nameSet = true
		}
	})
	if strings.TrimSpace(*inPath) == "" || !nameSet || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile rename --in <in.cfg> [--out <out.cfg>] --name <label> [--json]")
		return 2
	}
	if err := z8.ValidateNKX2ProfileName(*name); err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile rename: %v\n", err)
		return 2
	}
	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		dest = strings.TrimSpace(*inPath)
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile rename read failed: %v\n", err)
		return 1
	}
	f, err := z8.ParseNKNCFile(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile rename parse failed: %v\n", err)
		return 1
	}
	if f.HasNKX2 && !f.NKX2Valid {
		fmt.Fprintf(os.Stderr, "z8 profile rename refused: corrupt NKX2 trailer (%s)\n", f.NKX2Error)
		return 1
	}
	f.Ext.ProfileName = *name
	encoded, err := z8.EncodeNKNCFile(f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile rename encode failed: %v\n", err)
		return 1
	}
	if err := writeFileMkdir(dest, encoded); err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile rename write failed: %v\n", err)
		return 1
	}
	updated, err := z8.ParseNKNCFile(encoded)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 profile rename verify failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(updated, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Updated profile name to %q: %s (%d B)\n", updated.Ext.ProfileName, dest, len(encoded))
	return 0
}

func runZ8ProfilePUS(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8ProfileUsage()
		return 0
	}
	switch args[0] {
	case "show":
		fs := flag.NewFlagSet("z8-profile-pus-show", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON report")
		if err := fs.Parse(reorderModArgs(args[1:], nil)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile pus show [--json] <file.cfg>")
			return 2
		}
		raw, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile pus show read failed: %v\n", err)
			return 1
		}
		f, err := z8.ParseNKNCFile(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile pus show parse failed: %v\n", err)
			return 1
		}
		if f.HasNKX2 && !f.NKX2Valid {
			fmt.Fprintf(os.Stderr, "z8 profile pus show refused: corrupt NKX2 trailer (%s)\n", f.NKX2Error)
			return 1
		}
		pc := f.Ext.PUSCfg
		fromDefault := false
		if pc == nil {
			pc = z8.DefaultNKX2PUSCfg()
			fromDefault = true
		} else {
			pc.RefreshNames()
		}
		if *asJSON {
			out, _ := json.MarshalIndent(map[string]any{
				"file":           fs.Arg(0),
				"tlv_present":    !fromDefault,
				"is_default":     pc.IsDefault(),
				"snapshot_crc32": fmt.Sprintf("0x%08x", f.SnapshotCRC32),
				"pus_cfg":        pc,
			}, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		src := "NKX2 0x0017"
		if fromDefault {
			src = "default (TLV omitted)"
		}
		fmt.Printf("PUS Countermeasure Config (%s, %s):\n", fs.Arg(0), src)
		fmt.Printf("  Trigger Mode  : %s (%d)\n", pc.TriggerModeName, pc.TriggerMode)
		fmt.Printf("  Margin Mode   : %s (%d)\n", pc.MarginModeName, pc.MarginMode)
		fmt.Printf("  Surface Class : %s (%d)\n", pc.SurfaceClassName, pc.SurfaceClass)
		fmt.Printf("  Double-Tap    : %d ms\n", pc.DblTapMs)
		fmt.Printf("  Retire Yaw    : %d deg\n", pc.RetireYawDeg)
		fmt.Printf("  Flags         : %s [%s]\n", pc.FlagsHex, strings.Join(pc.FlagNames, "|"))
		fmt.Printf("  Snapshot CRC  : 0x%08x\n", f.SnapshotCRC32)
		return 0

	case "set":
		fs := flag.NewFlagSet("z8-profile-pus-set", flag.ContinueOnError)
		inPath := fs.String("in", "", "input NKNC/NKX2 .cfg file path")
		outPath := fs.String("out", "", "output .cfg file path (defaults to --in)")
		trigStr := fs.String("trigger", "", "trigger mode: off|dbl_s1|dbl_afon|afon_confirm|ring_push|touch_only|menu_only")
		marginStr := fs.String("margin", "", "margin mode: auto_dof|0.2m|0.5m|1.0m|enc_fine|enc_med|enc_wide")
		surfStr := fs.String("surface", "", "surface class: auto|mesh_fence|dirty_glass|bars_foliage")
		dblTap := fs.Int("dbl-tap-ms", 0, "double-tap window in ms (250..600)")
		retireYaw := fs.Int("retire-yaw", 0, "heading-turn auto-retire threshold in deg (30..120)")
		flagsStr := fs.String("flags", "", "PUS_CFG_F_* bitmask in hex or dec (0x00..0x3F)")
		resetDef := fs.Bool("reset", false, "reset PUS config to factory defaults (omits 0x0017 TLV)")
		asJSON := fs.Bool("json", false, "output JSON report")
		valFlags := map[string]bool{
			"in": true, "out": true, "trigger": true, "margin": true,
			"surface": true, "dbl-tap-ms": true, "retire-yaw": true, "flags": true,
		}
		if err := fs.Parse(reorderModArgs(args[1:], valFlags)); err != nil {
			return 2
		}
		if strings.TrimSpace(*inPath) == "" || fs.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile pus set --in <in.cfg> [--out <out.cfg>] [--trigger MODE] [--margin MODE] [--surface CLASS] [--dbl-tap-ms N] [--retire-yaw N] [--flags HEX] [--reset] [--json]")
			return 2
		}
		setFlags := map[string]bool{}
		fs.Visit(func(fl *flag.Flag) { setFlags[fl.Name] = true })
		if !*resetDef && !setFlags["trigger"] && !setFlags["margin"] && !setFlags["surface"] &&
			!setFlags["dbl-tap-ms"] && !setFlags["retire-yaw"] && !setFlags["flags"] {
			fmt.Fprintln(os.Stderr, "z8 profile pus set: specify at least one setting flag or --reset")
			return 2
		}

		raw, err := os.ReadFile(*inPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile pus set read failed: %v\n", err)
			return 1
		}
		f, err := z8.ParseNKNCFile(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile pus set parse failed: %v\n", err)
			return 1
		}
		if f.HasNKX2 && !f.NKX2Valid {
			fmt.Fprintf(os.Stderr, "z8 profile pus set refused: corrupt NKX2 trailer (%s)\n", f.NKX2Error)
			return 1
		}

		var pc *z8.NKX2PUSCfg
		if *resetDef || f.Ext.PUSCfg == nil {
			pc = z8.DefaultNKX2PUSCfg()
		} else {
			cp := *f.Ext.PUSCfg
			pc = &cp
		}
		if setFlags["trigger"] {
			v, perr := z8.ParsePUSTriggerMode(*trigStr)
			if perr != nil {
				fmt.Fprintf(os.Stderr, "z8 profile pus set: %v\n", perr)
				return 2
			}
			pc.TriggerMode = v
		}
		if setFlags["margin"] {
			v, perr := z8.ParsePUSMarginMode(*marginStr)
			if perr != nil {
				fmt.Fprintf(os.Stderr, "z8 profile pus set: %v\n", perr)
				return 2
			}
			pc.MarginMode = v
		}
		if setFlags["surface"] {
			v, perr := z8.ParsePUSSurfaceClass(*surfStr)
			if perr != nil {
				fmt.Fprintf(os.Stderr, "z8 profile pus set: %v\n", perr)
				return 2
			}
			pc.SurfaceClass = v
		}
		if setFlags["dbl-tap-ms"] {
			if *dblTap < int(z8.NKX2PUSDblTapMinMs) || *dblTap > int(z8.NKX2PUSDblTapMaxMs) {
				fmt.Fprintf(os.Stderr, "z8 profile pus set: --dbl-tap-ms %d out of range (%d..%d)\n",
					*dblTap, z8.NKX2PUSDblTapMinMs, z8.NKX2PUSDblTapMaxMs)
				return 2
			}
			pc.DblTapMs = uint16(*dblTap)
		}
		if setFlags["retire-yaw"] {
			if *retireYaw < int(z8.NKX2PUSRetireYawMin) || *retireYaw > int(z8.NKX2PUSRetireYawMax) {
				fmt.Fprintf(os.Stderr, "z8 profile pus set: --retire-yaw %d out of range (%d..%d)\n",
					*retireYaw, z8.NKX2PUSRetireYawMin, z8.NKX2PUSRetireYawMax)
				return 2
			}
			pc.RetireYawDeg = uint8(*retireYaw)
		}
		if setFlags["flags"] {
			fv, perr := strconv.ParseUint(strings.TrimSpace(*flagsStr), 0, 16)
			if perr != nil || uint16(fv)&^z8.PUSCfgFlagValidMask != 0 {
				fmt.Fprintf(os.Stderr, "z8 profile pus set: invalid --flags %q (want 0x00..0x%02x)\n",
					*flagsStr, z8.PUSCfgFlagValidMask)
				return 2
			}
			pc.Flags = uint16(fv)
		}
		pc.Sanitize()
		if pc.IsDefault() {
			f.Ext.PUSCfg = nil
		} else {
			f.Ext.PUSCfg = pc
		}

		dest := strings.TrimSpace(*outPath)
		if dest == "" {
			dest = strings.TrimSpace(*inPath)
		}
		encoded, err := z8.EncodeNKNCFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile pus set encode failed: %v\n", err)
			return 1
		}
		if err := writeFileMkdir(dest, encoded); err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile pus set write failed: %v\n", err)
			return 1
		}
		updated, err := z8.ParseNKNCFile(encoded)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile pus set verify failed: %v\n", err)
			return 1
		}
		if *asJSON {
			out, _ := json.MarshalIndent(updated, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		fmt.Printf("=> Updated PUS config (%s, %d B, snapshot_crc=0x%08x)\n", dest, len(encoded), updated.SnapshotCRC32)
		z8.FormatNKNCFile(os.Stdout, updated, dest)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown z8 profile pus subcommand %q (want show|set)\n", args[0])
		return 2
	}
}

func runZ8ProfileModules(args []string) int {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		printZ8ProfileUsage()
		return 0
	}
	fs := flag.NewFlagSet("z8-profile-modules", flag.ContinueOnError)
	inPath := fs.String("in", "", "input NKNC/NKX2 .cfg file path (optional when using --list or creating new --out)")
	outPath := fs.String("out", "", "output .cfg file path (defaults to --in when mutating)")
	listOnly := fs.Bool("list", false, "list all 22 granular module bits and their current enable/disable status")
	disableStr := fs.String("disable", "", "comma-separated module slugs/aliases/bits to disable (clears bit to 0)")
	enableStr := fs.String("enable", "", "comma-separated module slugs/aliases/bits to enable (sets bit to 1)")
	disableAll := fs.Bool("disable-all", false, "disable all optional modules (sets mask=0x0; Core DISP+i/System/Disarm stay protected)")
	enableAll := fs.Bool("enable-all", false, "enable all modules (sets mask=0xFFFFFFFFFFFFFFFF and omits 0x001C TLV)")
	asJSON := fs.Bool("json", false, "output structured JSON report")
	valFlags := map[string]bool{"in": true, "out": true, "disable": true, "enable": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	src := strings.TrimSpace(*inPath)
	if src == "" && fs.NArg() == 1 {
		src = fs.Arg(0)
	} else if fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile modules [--in <in.cfg>] [--list] [--disable a,b,...] [--enable a,b,...] [--disable-all] [--enable-all] [--out <out.cfg>] [--json]")
		return 2
	}
	if *disableAll && *enableAll {
		fmt.Fprintln(os.Stderr, "z8 profile modules: --disable-all and --enable-all are mutually exclusive")
		return 2
	}

	mutating := *disableAll || *enableAll || strings.TrimSpace(*disableStr) != "" || strings.TrimSpace(*enableStr) != ""
	if !mutating && !*listOnly && src == "" {
		*listOnly = true
	}

	var f *z8.NKNCV2File
	if src != "" {
		raw, err := os.ReadFile(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile modules read failed: %v\n", err)
			return 1
		}
		var perr error
		f, perr = z8.ParseNKNCFile(raw)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "z8 profile modules parse failed: %v\n", perr)
			return 1
		}
		if f.HasNKX2 && !f.NKX2Valid {
			fmt.Fprintf(os.Stderr, "z8 profile modules refused: corrupt NKX2 trailer (%s)\n", f.NKX2Error)
			return 1
		}
	} else {
		f = z8.NewDefaultNKNCV2File()
	}

	mask := z8.ModMaskDefault
	if f.Ext.ModMask != nil {
		mask = f.Ext.ModMask.Mask
	}

	if mutating {
		if *enableAll {
			mask = z8.ModMaskDefault
		}
		if *disableAll {
			mask = 0
		}
		if strings.TrimSpace(*disableStr) != "" {
			disBits, _, err := z8.ParseModuleMaskTokens([]string{*disableStr})
			if err != nil {
				fmt.Fprintf(os.Stderr, "z8 profile modules --disable: %v\n", err)
				return 2
			}
			mask &^= disBits
		}
		if strings.TrimSpace(*enableStr) != "" {
			enBits, _, err := z8.ParseModuleMaskTokens([]string{*enableStr})
			if err != nil {
				fmt.Fprintf(os.Stderr, "z8 profile modules --enable: %v\n", err)
				return 2
			}
			mask |= enBits
		}

		dest := strings.TrimSpace(*outPath)
		if dest == "" {
			dest = src
		}
		if dest == "" {
			fmt.Fprintln(os.Stderr, "z8 profile modules: specify --in <in.cfg> or --out <out.cfg> when modifying module mask")
			return 2
		}

		if mask == z8.ModMaskDefault {
			f.Ext.ModMask = nil
		} else {
			f.Ext.ModMask = z8.NewNKX2ModMask(mask)
		}
		encoded, err := z8.EncodeNKNCFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile modules encode failed: %v\n", err)
			return 1
		}
		if err := writeFileMkdir(dest, encoded); err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile modules write failed: %v\n", err)
			return 1
		}
		updated, err := z8.ParseNKNCFile(encoded)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile modules verify failed: %v\n", err)
			return 1
		}
		f = updated
		src = dest
		if f.Ext.ModMask != nil {
			mask = f.Ext.ModMask.Mask
		} else {
			mask = z8.ModMaskDefault
		}
	}

	mm := z8.NewNKX2ModMask(mask)
	type modRow struct {
		z8.ModuleMaskEntry
		Enabled bool `json:"enabled"`
	}
	rows := make([]modRow, 0, len(z8.ModuleMaskCatalog))
	for _, e := range z8.ModuleMaskCatalog {
		rows = append(rows, modRow{ModuleMaskEntry: e, Enabled: mm.IsEnabled(e.Bit)})
	}

	if *asJSON {
		out, _ := json.MarshalIndent(map[string]any{
			"file":           src,
			"tag":            fmt.Sprintf("0x%04x", z8.NKX2TagModMask),
			"tlv_present":    f.Ext.ModMask != nil && !f.Ext.ModMask.IsDefault(),
			"snapshot_crc32": fmt.Sprintf("0x%08x", f.SnapshotCRC32),
			"mod_mask":       mm,
			"modules":        rows,
		}, "", "  ")
		fmt.Println(string(out))
		return 0
	}

	label := src
	if label == "" {
		label = "default catalog"
	}
	fmt.Printf("Nikon Z 8 NKNMOD Module Mask (%s, NKX2_TAG_MOD_MASK=0x%04x, mask=%s, enabled=%d/%d, disabled=%d):\n",
		label, z8.NKX2TagModMask, mm.MaskHex, mm.EnabledCount, len(z8.ModuleMaskCatalog), mm.DisabledCount)
	fmt.Printf("  %-3s  %-7s  %-16s  %-9s  %s\n", "BIT", "STATE", "SLUG", "GROUP", "DESCRIPTION")
	for _, r := range rows {
		st := "ON"
		if !r.Enabled {
			st = "OFF"
		}
		fmt.Printf("  %2d   %-7s  %-16s  %-9s  %s\n", r.Bit, st, r.Slug, r.Group, r.Summary)
	}
	fmt.Println("  Core always protected (unmaskable): DISP+i OSD, System tab, Disarm/SafeExit, shutdown rollback, IPU Slot-5 lockout.")
	return 0
}

func runZ8ProfileCatalog(args []string) int {
	fs := flag.NewFlagSet("z8-profile-catalog", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON catalog")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile catalog [--json]")
		return 2
	}
	if *asJSON {
		out, _ := json.MarshalIndent(z8.MyMenuCatalog, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("Nikon Z 8 NKNMOD My Menu Catalog (%d items, NKX2_TAG_MY_MENU=0x%04x):\n", len(z8.MyMenuCatalog), z8.NKX2TagMyMenu)
	fmt.Printf("  %-6s  %-7s  %-26s  %s\n", "ID", "TAB:ROW", "SLUG", "LABEL")
	for _, it := range z8.MyMenuCatalog {
		fmt.Printf("  0x%04x  %d:%-5d  %-26s  %s\n", it.ID, it.Tab, it.Row, it.Slug, it.Label)
	}
	return 0
}

func parseMyMenuTabModeFlag(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "my_menu", "my-menu", "pinned", "pins", "0":
		return z8.MyMenuModePinned, nil
	case "recent", "mru", "1":
		return z8.MyMenuModeRecent, nil
	default:
		return 0, fmt.Errorf("invalid --tab %q (want my_menu|recent)", s)
	}
}

func parseMyMenuDefaultTabFlag(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "last_used", "last-used", "last", "0":
		return z8.MyMenuStartLastUsed, nil
	case "my_menu", "my-menu", "1":
		return z8.MyMenuStartMyMenu, nil
	default:
		return 0, fmt.Errorf("invalid --default-tab %q (want last_used|my_menu)", s)
	}
}

func loadNKNCForMyMenuEdit(path string) (*z8.NKNCV2File, *z8.NKX2MyMenu, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	f, err := z8.ParseNKNCFile(raw)
	if err != nil {
		return nil, nil, err
	}
	if f.HasNKX2 && !f.NKX2Valid {
		return nil, nil, fmt.Errorf("corrupt NKX2 trailer (%s)", f.NKX2Error)
	}
	mm := f.Ext.MyMenu
	if mm == nil {
		mm = &z8.NKX2MyMenu{}
		f.Ext.MyMenu = mm
	}
	return f, mm, nil
}

func saveNKNCMyMenu(f *z8.NKNCV2File, dest string) (*z8.NKNCV2File, int, error) {
	if f.Ext.MyMenu != nil {
		f.Ext.MyMenu.RefreshNames()
		if f.Ext.MyMenu.IsDefault() {
			f.Ext.MyMenu = nil
		}
	}
	encoded, err := z8.EncodeNKNCFile(f)
	if err != nil {
		return nil, 0, err
	}
	if err := writeFileMkdir(dest, encoded); err != nil {
		return nil, 0, err
	}
	updated, err := z8.ParseNKNCFile(encoded)
	if err != nil {
		return nil, 0, err
	}
	return updated, len(encoded), nil
}

func runZ8ProfileMyMenu(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8ProfileUsage()
		return 0
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list":
		fs := flag.NewFlagSet("z8-profile-my-menu-list", flag.ContinueOnError)
		inPath := fs.String("in", "", "input NKNC/NKX2 .cfg file path")
		asJSON := fs.Bool("json", false, "output JSON report")
		if err := fs.Parse(reorderModArgs(rest, map[string]bool{"in": true})); err != nil {
			return 2
		}
		path := strings.TrimSpace(*inPath)
		if path == "" && fs.NArg() == 1 {
			path = fs.Arg(0)
		} else if path != "" && fs.NArg() > 0 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu list [--json] <file.cfg>")
			return 2
		}
		if path == "" {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu list [--json] <file.cfg>")
			return 2
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu list failed: %v\n", err)
			return 1
		}
		f, err := z8.ParseNKNCFile(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu list invalid: %v\n", err)
			return 1
		}
		if f.HasNKX2 && !f.NKX2Valid {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu list: corrupt NKX2 trailer (%s)\n", f.NKX2Error)
			return 1
		}
		mm := f.Ext.MyMenu
		if mm == nil {
			mm = &z8.NKX2MyMenu{}
			mm.RefreshNames()
		}
		if *asJSON {
			out, _ := json.MarshalIndent(mm, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		fmt.Printf("My Menu (%s): tab=%s  default_tab=%s  pins=%d/%d  recent=%d/%d\n",
			path, mm.TabModeName, mm.DefaultOSDTabName, len(mm.Pins), z8.MyMenuMaxPins, len(mm.Recent), z8.MyMenuMaxRecent)
		if len(mm.Pins) == 0 {
			fmt.Println("  Pins   : (none)")
		} else {
			fmt.Println("  Pins   :")
			for i, id := range mm.Pins {
				if e, ok := z8.LookupMyMenuItemByID(id); ok {
					fmt.Printf("    [%2d] 0x%04x  %-26s  (%d:%d %s)\n", i, id, e.Slug, e.Tab, e.Row, e.Label)
				} else {
					fmt.Printf("    [%2d] 0x%04x  (unknown)\n", i, id)
				}
			}
		}
		if len(mm.Recent) > 0 {
			fmt.Printf("  Recent : %s\n", strings.Join(mm.RecentNames, ", "))
		}
		return 0

	case "add":
		fs := flag.NewFlagSet("z8-profile-my-menu-add", flag.ContinueOnError)
		inPath := fs.String("in", "", "input .cfg file path")
		outPath := fs.String("out", "", "output .cfg file path (defaults to input)")
		pos := fs.Int("pos", -1, "0-based insertion index (-1 appends to end)")
		tabStr := fs.String("tab", "", "optional tab mode: my_menu|recent")
		defTabStr := fs.String("default-tab", "", "optional default OSD startup tab: last_used|my_menu")
		asJSON := fs.Bool("json", false, "output JSON report")
		valFlags := map[string]bool{"in": true, "out": true, "pos": true, "tab": true, "default-tab": true}
		if err := fs.Parse(reorderModArgs(rest, valFlags)); err != nil {
			return 2
		}
		src := strings.TrimSpace(*inPath)
		tokens := fs.Args()
		if src == "" {
			if len(tokens) < 2 {
				fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu add <file.cfg> <slug|tab:row|0xHHHH>... [--pos N] [--tab my_menu|recent] [--default-tab last_used|my_menu] [--out <dst>] [--json]")
				return 2
			}
			src = tokens[0]
			tokens = tokens[1:]
		} else if len(tokens) < 1 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu add --in <file.cfg> <slug|tab:row|0xHHHH>... [--pos N] [--out <dst>] [--json]")
			return 2
		}
		dest := strings.TrimSpace(*outPath)
		if dest == "" {
			dest = src
		}
		var addIDs []uint16
		for _, rawTok := range tokens {
			for _, tok := range strings.Split(rawTok, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				id, err := z8.ParseMyMenuItemToken(tok)
				if err != nil {
					fmt.Fprintf(os.Stderr, "z8 profile my-menu add: %v\n", err)
					return 2
				}
				addIDs = append(addIDs, id)
			}
		}
		if len(addIDs) == 0 {
			fmt.Fprintln(os.Stderr, "z8 profile my-menu add: no item tokens specified")
			return 2
		}
		f, mm, err := loadNKNCForMyMenuEdit(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu add failed: %v\n", err)
			return 1
		}
		if strings.TrimSpace(*tabStr) != "" {
			tm, terr := parseMyMenuTabModeFlag(*tabStr)
			if terr != nil {
				fmt.Fprintf(os.Stderr, "z8 profile my-menu add: %v\n", terr)
				return 2
			}
			mm.TabMode = tm
		}
		if strings.TrimSpace(*defTabStr) != "" {
			dt, derr := parseMyMenuDefaultTabFlag(*defTabStr)
			if derr != nil {
				fmt.Fprintf(os.Stderr, "z8 profile my-menu add: %v\n", derr)
				return 2
			}
			mm.DefaultOSDTab = dt
		}
		insertAt := *pos
		for _, id := range addIDs {
			// Remove existing copy if already pinned so --pos can reposition cleanly.
			filtered := mm.Pins[:0]
			for _, cur := range mm.Pins {
				if cur != id {
					filtered = append(filtered, cur)
				}
			}
			mm.Pins = filtered
			if len(mm.Pins) >= z8.MyMenuMaxPins {
				fmt.Fprintf(os.Stderr, "z8 profile my-menu add: My Menu already full (%d/%d pins)\n", len(mm.Pins), z8.MyMenuMaxPins)
				return 1
			}
			if insertAt >= 0 && insertAt < len(mm.Pins) {
				mm.Pins = append(mm.Pins, 0)
				copy(mm.Pins[insertAt+1:], mm.Pins[insertAt:])
				mm.Pins[insertAt] = id
				insertAt++
			} else {
				mm.Pins = append(mm.Pins, id)
			}
		}
		updated, nBytes, err := saveNKNCMyMenu(f, dest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu add save failed: %v\n", err)
			return 1
		}
		if *asJSON {
			out, _ := json.MarshalIndent(updated, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		pins := []string{}
		if updated.Ext.MyMenu != nil {
			pins = updated.Ext.MyMenu.PinNames
		}
		fmt.Printf("=> Updated My Menu (%d pin(s)): %s (%d B) [%s]\n", len(pins), dest, nBytes, strings.Join(pins, ", "))
		return 0

	case "remove":
		fs := flag.NewFlagSet("z8-profile-my-menu-remove", flag.ContinueOnError)
		inPath := fs.String("in", "", "input .cfg file path")
		outPath := fs.String("out", "", "output .cfg file path (defaults to input)")
		asJSON := fs.Bool("json", false, "output JSON report")
		if err := fs.Parse(reorderModArgs(rest, map[string]bool{"in": true, "out": true})); err != nil {
			return 2
		}
		src := strings.TrimSpace(*inPath)
		tokens := fs.Args()
		if src == "" {
			if len(tokens) < 2 {
				fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu remove <file.cfg> <slug|tab:row|0xHHHH|index>... [--out <dst>] [--json]")
				return 2
			}
			src = tokens[0]
			tokens = tokens[1:]
		} else if len(tokens) < 1 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu remove --in <file.cfg> <slug|tab:row|0xHHHH|index>... [--out <dst>] [--json]")
			return 2
		}
		dest := strings.TrimSpace(*outPath)
		if dest == "" {
			dest = src
		}
		f, mm, err := loadNKNCForMyMenuEdit(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu remove failed: %v\n", err)
			return 1
		}
		rmIDs := map[uint16]bool{}
		rmIdxs := map[int]bool{}
		for _, rawTok := range tokens {
			for _, tok := range strings.Split(rawTok, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				if id, perr := z8.ParseMyMenuItemToken(tok); perr == nil {
					rmIDs[id] = true
					continue
				}
				if idx, ierr := strconv.Atoi(tok); ierr == nil && idx >= 0 && idx < len(mm.Pins) {
					rmIdxs[idx] = true
					continue
				}
				fmt.Fprintf(os.Stderr, "z8 profile my-menu remove: unknown item or out-of-range index %q\n", tok)
				return 2
			}
		}
		kept := make([]uint16, 0, len(mm.Pins))
		for i, id := range mm.Pins {
			if rmIdxs[i] || rmIDs[id] {
				continue
			}
			kept = append(kept, id)
		}
		mm.Pins = kept
		updated, nBytes, err := saveNKNCMyMenu(f, dest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu remove save failed: %v\n", err)
			return 1
		}
		if *asJSON {
			out, _ := json.MarshalIndent(updated, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		pins := []string{}
		if updated.Ext.MyMenu != nil {
			pins = updated.Ext.MyMenu.PinNames
		}
		fmt.Printf("=> Updated My Menu (%d pin(s)): %s (%d B)\n", len(pins), dest, nBytes)
		return 0

	case "reorder":
		fs := flag.NewFlagSet("z8-profile-my-menu-reorder", flag.ContinueOnError)
		inPath := fs.String("in", "", "input .cfg file path")
		outPath := fs.String("out", "", "output .cfg file path (defaults to input)")
		tabStr := fs.String("tab", "", "optional tab mode: my_menu|recent")
		defTabStr := fs.String("default-tab", "", "optional default OSD startup tab: last_used|my_menu")
		asJSON := fs.Bool("json", false, "output JSON report")
		valFlags := map[string]bool{"in": true, "out": true, "tab": true, "default-tab": true}
		if err := fs.Parse(reorderModArgs(rest, valFlags)); err != nil {
			return 2
		}
		src := strings.TrimSpace(*inPath)
		tokens := fs.Args()
		if src == "" {
			if len(tokens) < 2 {
				fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu reorder <file.cfg> <slug1,slug2,...> [--out <dst>] [--json]")
				return 2
			}
			src = tokens[0]
			tokens = tokens[1:]
		} else if len(tokens) < 1 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu reorder --in <file.cfg> <slug1,slug2,...> [--out <dst>] [--json]")
			return 2
		}
		dest := strings.TrimSpace(*outPath)
		if dest == "" {
			dest = src
		}
		var ordered []uint16
		seen := map[uint16]bool{}
		for _, rawTok := range tokens {
			for _, tok := range strings.Split(rawTok, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				id, err := z8.ParseMyMenuItemToken(tok)
				if err != nil {
					fmt.Fprintf(os.Stderr, "z8 profile my-menu reorder: %v\n", err)
					return 2
				}
				if seen[id] {
					continue
				}
				seen[id] = true
				ordered = append(ordered, id)
			}
		}
		if len(ordered) > z8.MyMenuMaxPins {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu reorder: %d items exceed max %d pins\n", len(ordered), z8.MyMenuMaxPins)
			return 2
		}
		f, mm, err := loadNKNCForMyMenuEdit(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu reorder failed: %v\n", err)
			return 1
		}
		if strings.TrimSpace(*tabStr) != "" {
			tm, terr := parseMyMenuTabModeFlag(*tabStr)
			if terr != nil {
				fmt.Fprintf(os.Stderr, "z8 profile my-menu reorder: %v\n", terr)
				return 2
			}
			mm.TabMode = tm
		}
		if strings.TrimSpace(*defTabStr) != "" {
			dt, derr := parseMyMenuDefaultTabFlag(*defTabStr)
			if derr != nil {
				fmt.Fprintf(os.Stderr, "z8 profile my-menu reorder: %v\n", derr)
				return 2
			}
			mm.DefaultOSDTab = dt
		}
		mm.Pins = ordered
		updated, nBytes, err := saveNKNCMyMenu(f, dest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu reorder save failed: %v\n", err)
			return 1
		}
		if *asJSON {
			out, _ := json.MarshalIndent(updated, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		pins := []string{}
		if updated.Ext.MyMenu != nil {
			pins = updated.Ext.MyMenu.PinNames
		}
		fmt.Printf("=> Reordered My Menu (%d pin(s)): %s (%d B) [%s]\n", len(pins), dest, nBytes, strings.Join(pins, ", "))
		return 0

	case "clear":
		fs := flag.NewFlagSet("z8-profile-my-menu-clear", flag.ContinueOnError)
		inPath := fs.String("in", "", "input .cfg file path")
		outPath := fs.String("out", "", "output .cfg file path (defaults to input)")
		clearAll := fs.Bool("all", false, "also clear Recent MRU list and reset tab/startup flags to defaults")
		asJSON := fs.Bool("json", false, "output JSON report")
		if err := fs.Parse(reorderModArgs(rest, map[string]bool{"in": true, "out": true})); err != nil {
			return 2
		}
		src := strings.TrimSpace(*inPath)
		if src == "" && fs.NArg() == 1 {
			src = fs.Arg(0)
		} else if src != "" && fs.NArg() > 0 {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu clear <file.cfg> [--all] [--out <dst>] [--json]")
			return 2
		}
		if src == "" {
			fmt.Fprintln(os.Stderr, "usage: nknopen z8 profile my-menu clear <file.cfg> [--all] [--out <dst>] [--json]")
			return 2
		}
		dest := strings.TrimSpace(*outPath)
		if dest == "" {
			dest = src
		}
		f, mm, err := loadNKNCForMyMenuEdit(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu clear failed: %v\n", err)
			return 1
		}
		mm.Pins = nil
		if *clearAll {
			mm.Recent = nil
			mm.TabMode = z8.MyMenuModePinned
			mm.DefaultOSDTab = z8.MyMenuStartLastUsed
		}
		updated, nBytes, err := saveNKNCMyMenu(f, dest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 profile my-menu clear save failed: %v\n", err)
			return 1
		}
		if *asJSON {
			out, _ := json.MarshalIndent(updated, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		fmt.Printf("=> Cleared My Menu (all=%v): %s (%d B)\n", *clearAll, dest, nBytes)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown z8 profile my-menu action %q (want list|add|remove|reorder|clear)\n", sub)
		return 2
	}
}

func printZ8GyroUsage() {
	fmt.Print(`nknopen z8 gyro -- Gyroflow .gcsv v1.3 & 6-axis CBIM v1 .bim burst IMU telemetry tools

Subcommands:
  z8 gyro inspect [--json] <file.gcsv|file.bim>
      Auto-detect and validate 6-axis Gyroflow .gcsv v1.3 or CBIM v1 .bim burst sidecar
      (dual CRC-32, monotonic timestamps, 16 B compact / 24 B full layout, gravity/horizon roll & pitch, frame_readout_time)
  z8 gyro bim2gcsv [--out|-o <out.gcsv>] [--ibis-comp] [--no-ibis-comp] [--align-frame0] [--json] <file.bim>
      Convert a 6-axis CBIM v1 .bim burst sidecar into standard Gyroflow v1.3 .gcsv
      matching firmware mod_gyro_compute_rate() (use -o - to write .gcsv to stdout)
`)
}

func runZ8GyroCmd(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8GyroUsage()
		return 0
	}
	switch args[0] {
	case "inspect":
		return runZ8GyroInspect(args[1:])
	case "bim2gcsv", "export":
		return runZ8GyroBIM2GCSV(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 gyro subcommand %q (run 'nknopen z8 gyro help')\n", args[0])
		return 2
	}
}

func runZ8GyroInspect(args []string) int {
	fs := flag.NewFlagSet("z8-gyro-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 gyro inspect [--json] <file.gcsv|file.bim>")
		return 2
	}
	path := fs.Arg(0)
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 gyro inspect failed: %v\n", err)
		return 1
	}
	if z8.IsCBIM(raw) {
		pkt, perr := z8.ParseCBIM(raw)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "z8 gyro inspect invalid CBIM: %v\n", perr)
			return 1
		}
		sum := z8.SummarizeCBIM(pkt)
		if *asJSON {
			out, _ := json.MarshalIndent(sum, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		z8.FormatCBIMSummary(os.Stdout, sum, path)
		return 0
	}
	sum, err := z8.ValidateGyroflowGCSV(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 gyro inspect invalid: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(sum, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	z8.FormatGCSVSummary(os.Stdout, sum, path)
	return 0
}

func runZ8GyroBIM2GCSV(args []string) int {
	fs := flag.NewFlagSet("z8-gyro-bim2gcsv", flag.ContinueOnError)
	outFlag := fs.String("out", "", "output .gcsv path (defaults to <stem>.gcsv; '-' writes stdout)")
	outShort := fs.String("o", "", "output .gcsv path (alias for --out)")
	ibisComp := fs.Bool("ibis-comp", false, "subtract raw IBIS velocity (requires 24 B HAS_IBIS_RAW .bim)")
	noIBISComp := fs.Bool("no-ibis-comp", false, "force body-raw gyro rate without IBIS subtraction")
	alignFrame0 := fs.Bool("align-frame0", false, "zero GCSV timeline at frame[0].t_start_us instead of first sample")
	asJSON := fs.Bool("json", false, "output JSON conversion report")
	valFlags := map[string]bool{"out": true, "o": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 gyro bim2gcsv [--out|-o <out.gcsv>] [--ibis-comp] [--no-ibis-comp] [--align-frame0] [--json] <file.bim>")
		return 2
	}
	if *ibisComp && *noIBISComp {
		fmt.Fprintln(os.Stderr, "z8 gyro bim2gcsv: cannot pass both --ibis-comp and --no-ibis-comp")
		return 2
	}
	inPath := fs.Arg(0)
	dest := strings.TrimSpace(*outFlag)
	if dest == "" {
		dest = strings.TrimSpace(*outShort)
	}
	if dest == "" {
		ext := filepath.Ext(inPath)
		dest = strings.TrimSuffix(inPath, ext) + ".gcsv"
	}
	raw, err := os.ReadFile(inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 gyro bim2gcsv read failed: %v\n", err)
		return 1
	}
	pkt, err := z8.ParseCBIM(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 gyro bim2gcsv invalid CBIM: %v\n", err)
		return 1
	}
	opts := z8.BIM2GCSVOptions{
		AlignFrame0: *alignFrame0,
	}
	if *ibisComp {
		v := true
		opts.IBISComp = &v
	} else if *noIBISComp {
		v := false
		opts.IBISComp = &v
	}
	var buf bytes.Buffer
	rows, err := z8.ConvertCBIMToGCSV(pkt, opts, &buf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 gyro bim2gcsv failed: %v\n", err)
		return 1
	}
	gcsvSum, err := z8.ValidateGyroflowGCSV(buf.Bytes())
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 gyro bim2gcsv self-check failed: %v\n", err)
		return 1
	}
	if dest == "-" {
		_, _ = os.Stdout.Write(buf.Bytes())
		return 0
	}
	if err := writeFileMkdir(dest, buf.Bytes()); err != nil {
		fmt.Fprintf(os.Stderr, "z8 gyro bim2gcsv write failed: %v\n", err)
		return 1
	}
	if *asJSON {
		rep := struct {
			InputPath   string          `json:"input_path"`
			OutputPath  string          `json:"output_path"`
			RowsWritten int             `json:"rows_written"`
			Bytes       int             `json:"bytes"`
			GCSV        *z8.GCSVSummary `json:"gcsv"`
		}{
			InputPath:   inPath,
			OutputPath:  dest,
			RowsWritten: rows,
			Bytes:       buf.Len(),
			GCSV:        gcsvSum,
		}
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Converted %s -> %s (%d rows, %d B, %.1f Hz, accel=%v)\n",
		inPath, dest, rows, buf.Len(), gcsvSum.SampleRateHz, gcsvSum.HasAccel)
	return 0
}

func printZ8ExtUsage() {
	fmt.Print(`nknopen z8 ext -- Nikon Z 8 v3.12 external extension ("NKNX" v1.0/v1.1 / \NKNMOD\NKNEXT\*.NKX) tools

Subcommands:
  z8 ext inspect [--json] <file.nkx>
      Validate "NKNX" v1 128-byte header, header CRC-32, target cam/FW, load VA, host caps, and payload IEEE CRC-32
  z8 ext verify [--json] <file.nkx>
      Full v1.0/v1.1 ABI verification for CBRS, NPUP, POSE, SCOP, FPRI, SEYE, and CHDR
  z8 ext push [--slot A|B] [--json] <file.nkx>
      Validate .NKX locally and push over USB FS bridge into <slot>:\NKNMOD\NKNEXT\<NAME>.NKX
`)
}

func runZ8ExtCmd(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8ExtUsage()
		return 0
	}
	switch args[0] {
	case "inspect":
		return runZ8ExtInspect(args[1:])
	case "verify":
		return cmdZ8ExtVerify(args[1:])
	case "push":
		return runZ8ExtPush(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 ext subcommand %q (run 'nknopen z8 ext help')\n", args[0])
		return 2
	}
}

func runZ8ExtPush(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ext-push", flag.ContinueOnError)
	slot := fs.String("slot", "B", "target camera card slot: A (CFexpress) or B (SD, default B)")
	asJSON := fs.Bool("json", false, "output JSON push report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"slot": true})); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 ext push [--slot A|B] [--json] <file.nkx>")
		return 2
	}
	slotByte, err := resolveCardPushSlot(*slot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ext push: %v\n", err)
		return 2
	}
	srcPath := fs.Arg(0)
	// Local pre-flight NKNX verification BEFORE touching USB!
	rep, err := z8.VerifyNKNExtFile(srcPath)
	if err != nil || rep == nil || !rep.Valid {
		fmt.Fprintf(os.Stderr, "z8 ext push refused before USB: %v\n", err)
		return 1
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ext push read failed: %v\n", err)
		return 1
	}
	dstName := strings.ToUpper(filepath.Base(srcPath))
	if len(dstName) > z8.NKNExtFilenameMax {
		fmt.Fprintf(os.Stderr, "z8 ext push refused: filename %q exceeds %d-char loader limit\n", dstName, z8.NKNExtFilenameMax)
		return 1
	}
	parentDir := fmt.Sprintf("%c:\\NKNMOD", slotByte)
	extDir := fmt.Sprintf("%c:\\NKNMOD\\NKNEXT", slotByte)
	remotePath := extDir + "\\" + dstName

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	if err := cli.FSMkdir(parentDir); err != nil {
		fmt.Fprintf(os.Stderr, "z8 ext push mkdir %s failed: %v\n", parentDir, err)
		return 1
	}
	if err := cli.FSMkdir(extDir); err != nil {
		fmt.Fprintf(os.Stderr, "z8 ext push mkdir %s failed: %v\n", extDir, err)
		return 1
	}
	var prog *os.File
	if !*asJSON {
		prog = os.Stderr
	}
	if err := cli.FSWriteFile(remotePath, raw, prog); err != nil {
		fmt.Fprintf(os.Stderr, "z8 ext push write %s failed: %v\n", remotePath, err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(map[string]any{
			"ok":          true,
			"source_path": srcPath,
			"remote_path": remotePath,
			"bytes":       len(raw),
			"ext_id":      rep.Info.Header.ExtIDASCII,
			"version":     rep.Info.Header.VersionStr,
			"crc32":       rep.PayloadCRC32Hex,
		}, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> OK Pushed extension %s -> %s (%d B, %s v%s, crc32=%s)\n",
		srcPath, remotePath, len(raw), rep.Info.Header.ExtIDASCII, rep.Info.Header.VersionStr, rep.PayloadCRC32Hex)
	return 0
}

func runZ8ExtInspect(args []string) int {
	fs := flag.NewFlagSet("z8-ext-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 ext inspect [--json] <file.nkx>")
		return 2
	}
	path := fs.Arg(0)
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ext inspect failed: %v\n", err)
		return 1
	}
	info, err := z8.InspectNKNExt(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ext inspect invalid: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	z8.FormatNKNExtInfo(os.Stdout, info, path)
	return 0
}
