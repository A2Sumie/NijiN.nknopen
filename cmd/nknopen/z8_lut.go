// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Clean-room Nikon Z8 v3.12 SC2007 MIPU R2Y Film-LUT (.CUBE -> ZLT1) CLI:
//   nknopen z8 lut convert|inspect|stage
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"nknopen/internal/z8"
)

func printZ8LutUsage() {
	fmt.Print(`nknopen z8 lut -- Nikon Z8 v3.12 SC2007 MIPU R2Y Film-LUT (.CUBE <-> ZLT1) tools

Subcommands:
  z8 lut convert [--name NAME] [--mono] [--json] <in.cube> <out.zlt>
      Fit any standard 3D .cube LUT (9^3..65^3) into Nikon Z8 SC2007 MIPU R2Y
      32-sector CpxsPa..Pf + 3x65 12-bit RamLut3 + 65-pt CpxsYy (1024 B ZLT1)
  z8 lut inspect [--json] <file.zlt>
      Validate ZLT1 header, IEEE CRC-32, 12-bit RamLut3 bounds, and print summary
  z8 lut stage --card <mount_dir> [--slot 1..4] [--name NAME] [--mono] [--json] <in.cube|in.zlt>
      Convert (if .cube) or validate (if .zlt) and atomically stage to <card>/NKNMOD/LUT/USER<slot>.ZLT
`)
}

func cmdZ8Lut(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8LutUsage()
		return 0
	}
	switch args[0] {
	case "convert":
		return cmdZ8LutConvert(args[1:])
	case "inspect":
		return cmdZ8LutInspect(args[1:])
	case "stage":
		return cmdZ8LutStage(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 lut subcommand %q (run 'nknopen z8 lut help')\n", args[0])
		return 2
	}
}

func cmdZ8LutConvert(args []string) int {
	fs := flag.NewFlagSet("z8-lut-convert", flag.ContinueOnError)
	name := fs.String("name", "", "preset display name (max 23 ASCII chars)")
	mono := fs.Bool("mono", false, "force monochrome (zero CpxsPa..Pf chroma)")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"name": true})); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 lut convert [--name NAME] [--mono] [--json] <in.cube> <out.zlt>")
		return 2
	}
	rep, err := z8.ConvertCubeFile(fs.Arg(0), fs.Arg(1), *name, *mono)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lut convert failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> OK ZLT1 converted: %s (%d^3) -> %s (%d B, name=%q, mono=%v, crc=%s, rgb_rmse=%.4f)\n",
		rep.SourcePath, rep.CubeSize, rep.DestPath, rep.BytesWritten, rep.PresetName, rep.Monochrome, rep.PayloadCRC32Hex, rep.InteriorRGBRMSE)
	return 0
}

func cmdZ8LutInspect(args []string) int {
	fs := flag.NewFlagSet("z8-lut-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 lut inspect [--json] <file.zlt>")
		return 2
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lut inspect failed: %v\n", err)
		return 1
	}
	info, err := z8.ParseZLT(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lut inspect failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(out))
	} else {
		st := "VALID"
		if !info.Valid {
			st = "INVALID"
		}
		fmt.Printf("ZLT1 Preset [%s]: %s (%d B)\n", st, fs.Arg(0), len(raw))
		fmt.Printf("  Name       : %q\n", info.Name)
		fmt.Printf("  Version    : %d  Monochrome=%v\n", info.Version, info.Monochrome)
		fmt.Printf("  IEEE CRC32 : header=0x%08x computed=0x%08x match=%v\n", info.PayloadCRC32, info.ComputedCRC32, info.CRCMatch)
		fmt.Printf("  RamLut3 mid: R=%d G=%d B=%d (id=2048)\n", info.Lut3[32], info.Lut3[65+32], info.Lut3[130+32])
		for _, e := range info.Errors {
			fmt.Printf("  ERROR      : %s\n", e)
		}
	}
	if !info.Valid {
		return 1
	}
	return 0
}

func cmdZ8LutStage(args []string) int {
	fs := flag.NewFlagSet("z8-lut-stage", flag.ContinueOnError)
	cardDir := fs.String("card", "", "mounted CFexpress/SD card root directory")
	slot := fs.Int("slot", 1, "card LUT slot 1..4 (writes NKNMOD/LUT/USER<slot>.ZLT)")
	name := fs.String("name", "", "optional preset display name (when converting .cube)")
	mono := fs.Bool("mono", false, "force monochrome when converting .cube")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"card": true, "slot": true, "name": true})); err != nil {
		return 2
	}
	if strings.TrimSpace(*cardDir) == "" || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 lut stage --card <mount_dir> [--slot 1..4] [--name NAME] [--mono] <in.cube|in.zlt>")
		return 2
	}
	rep, err := z8.StageZLTToCard(fs.Arg(0), *cardDir, *slot, *name, *mono)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 lut stage failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Staged LUT slot %d: %s -> %s (%d B, name=%q, mono=%v, crc=%s)\n",
		*slot, rep.SourcePath, rep.DestPath, rep.BytesWritten, rep.PresetName, rep.Monochrome, rep.PayloadCRC32Hex)
	fmt.Printf("   Camera note: in NKNMOD OSD Tab [Color/MF] select Card ZLT #%d and set Picture Control -> Sepia (Effect Level = opacity).\n", *slot)
	return 0
}
