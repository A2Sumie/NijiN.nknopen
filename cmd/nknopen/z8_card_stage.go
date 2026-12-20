// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// Pure-Go host CLI subcommands for Nikon Z 8 v3.12 Wave-4 memory card staging
// and CRC-32 integrity verification (zero Python dependency):
//   - nknopen z8 card-stage|card-prep --card <mount_or_dir> [flags]
//   - nknopen z8 card-verify <mount_or_dir> [--json]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"nknopen/internal/z8"
)

func printZ8CardStageUsage() {
	fmt.Print(`nknopen z8 card-stage (alias: card-prep) -- Pure-Go Nikon Z 8 v3.12 unified \NKNMOD\ card stager & verifier

Usage:
  z8 card stage --card <mount_or_dir> [--dist <dir>] [--boot-order sd-first|cfe-first|sd-only|cfe-only]
                [--boot-seq N] [--boot-custom-path PATH] [--include-stub]
                [--include-faces <FACES.DB>] [--ext-dir DIR] [--log-dir DIR]
                [--lut-dir DIR] [--models-dir DIR] [--no-ext] [--no-presets] [--no-models]
                [--disable a,b,...] [--enable a,b,...] [--disable-all]
                [--dry-run] [--verify-only] [--json]
  z8 card-stage ... / z8 card-prep ... (aliases for z8 card stage)
  z8 card verify [--json] <mount_or_dir>  (alias: z8 card-verify)

What it stages under ONE single parent folder \NKNMOD\ (keeping card root spotless):
  \NKNMOD\        : NKNMOD.BIN (required) + optional NKNPROBE.BIN, NKNACM.BIN, NKNBOOT.CFG, NKNMOD.CFG
  \NKNMOD\NKNEXT\ : Verified *.NKX card extensions (CEVABRST, NPUCSTM, NKNSCOP, POSESKEL, FACEPRIO, SUBJEYE)
  \NKNMOD\LOG\    : Verified *.ZLG cinema video log curves
  \NKNMOD\LUT\    : Verified *.ZLT hardware film LUTs
  \NKNMOD\NKNMDL\ : Verified *.ZMD / *.BIN AF models + Route-1 drop-in subdirs (Slot 5 AE/AWB/ADL unconditionally blocked)
  \NKNMOD\FACE\   : Optional verified FACES.DB gallery
  Card Root       : Only stock DCIM/, NIKON/, NKNMOD/ (plus opt-in ML_STUB.BIN/.TXT if --include-stub)

Safety guarantees:
  - Pre-validates every file in memory before touching the card (zero partial overwrites).
  - Atomic temp-file write + fsync + full readback CRC-32 check on every staged file.
  - Never deletes or modifies DCIM/, NIKON/, or existing user photos/videos (.NEF/.JPG/.MOV).
  - card-verify auto-detects BOTH unified (\NKNMOD\) and legacy card-root layouts.
`)
}

func runZ8CardStageCmd(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8CardStageUsage()
		return 0
	}

	fs := flag.NewFlagSet("z8-card-stage", flag.ContinueOnError)
	cardFlag := fs.String("card", "", "target memory card mount or staging directory")
	destFlag := fs.String("dest", "", "alias for --card")
	distFlag := fs.String("dist", "", "built NKNMOD artifact directory (default: dist/nknmod)")
	distDirFlag := fs.String("dist-dir", "", "alias for --dist")
	bootOrder := fs.String("boot-order", "", "write NKNBOOT.CFG media boot order: sd-first|cfe-first|sd-only|cfe-only")
	bootSeq := fs.Uint("boot-seq", 1, "monotonic NKNBOOT.CFG sequence counter (default: 1)")
	bootCustomPath := fs.String("boot-custom-path", "", "optional NKNBOOT.CFG custom module path (e.g. B:\\NKNMOD\\DEV.BIN)")
	includeStub := fs.Bool("include-stub", false, "also stage verified ML_STUB.BIN + ML_STUB.TXT bootloader files")
	includeExt := fs.Bool("include-ext", true, "stage verified *.NKX extensions into \\NKNMOD\\NKNEXT\\ (default: true)")
	noExt := fs.Bool("no-ext", false, "skip staging \\NKNMOD\\NKNEXT\\*.NKX extensions")
	includePresets := fs.Bool("include-presets", true, "stage verified *.ZLG (\\NKNMOD\\LOG\\) & *.ZLT (\\NKNMOD\\LUT\\) presets (default: true)")
	noPresets := fs.Bool("no-presets", false, "skip staging \\NKNMOD\\LOG\\ and \\NKNMOD\\LUT\\ presets")
	includeModels := fs.Bool("include-models", true, "stage verified \\NKNMOD\\NKNMDL\\*.ZMD/*.BIN models (default: true)")
	noModels := fs.Bool("no-models", false, "skip staging \\NKNMOD\\NKNMDL\\ model binaries")
	includeFaces := fs.String("include-faces", "", "optional FACES.DB file to verify and stage into \\NKNMOD\\FACE\\FACES.DB")
	extDir := fs.String("ext-dir", "", "explicit source directory of *.NKX extension files")
	logDir := fs.String("log-dir", "", "explicit source directory of *.ZLG video log files")
	lutDir := fs.String("lut-dir", "", "explicit source directory of *.ZLT film LUT files")
	modelsDir := fs.String("models-dir", "", "explicit source directory of *.ZMD/*.BIN AF model files and Route-1 drop-in subdirs")
	disableMods := fs.String("disable", "", "comma-separated NKNMOD module slugs to disable via NKX2_TAG_MOD_MASK (0x001C) in NKNMOD.CFG")
	enableMods := fs.String("enable", "", "comma-separated NKNMOD module slugs to re-enable (useful with --disable-all)")
	disableAll := fs.Bool("disable-all", false, "disable all optional NKNMOD modules in NKNMOD.CFG (Core DISP+i/System/Disarm stay protected)")
	dryRun := fs.Bool("dry-run", false, "validate all candidate files and preview staging plan without writing")
	verifyOnly := fs.Bool("verify-only", false, "audit existing staged files on --card via full CRC-32 readback without writing")
	asJSON := fs.Bool("json", false, "output structured JSON report")

	valFlags := map[string]bool{
		"card": true, "dest": true, "dist": true, "dist-dir": true,
		"boot-order": true, "boot-seq": true, "boot-custom-path": true,
		"include-faces": true, "ext-dir": true, "log-dir": true,
		"lut-dir": true, "models-dir": true, "disable": true, "enable": true,
	}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}

	target := strings.TrimSpace(*cardFlag)
	if target == "" {
		target = strings.TrimSpace(*destFlag)
	}
	if target == "" && fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if target != "" && fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 card-stage --card <mount_or_dir> [flags]")
		return 2
	} else if fs.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 card-stage --card <mount_or_dir> [flags]")
		return 2
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "z8 card-stage: --card <mount_or_dir> is required (run 'nknopen z8 card-stage help')")
		return 2
	}

	if *verifyOnly {
		return emitCardStageReport(z8.VerifyCard(target), *asJSON)
	}

	if uint64(*bootSeq) > 0xFFFFFFFF {
		fmt.Fprintf(os.Stderr, "z8 card-stage: --boot-seq %d out of uint32 range\n", *bootSeq)
		return 2
	}

	distPath := strings.TrimSpace(*distFlag)
	if distPath == "" {
		distPath = strings.TrimSpace(*distDirFlag)
	}
	if distPath == "" {
		distPath = filepath.Join("dist", "nknmod")
	}

	var prog io.Writer
	if !*asJSON && !*dryRun {
		prog = os.Stdout
		fmt.Printf("Staging Nikon Z 8 card files from %s -> %s ...\n", distPath, target)
	}

	var disList, enList []string
	if s := strings.TrimSpace(*disableMods); s != "" {
		disList = []string{s}
	}
	if s := strings.TrimSpace(*enableMods); s != "" {
		enList = []string{s}
	}

	rep := z8.StageCard(target, z8.CardStageOptions{
		DistDir:           distPath,
		BootOrder:         strings.TrimSpace(*bootOrder),
		BootSeq:           uint32(*bootSeq),
		BootCustomPath:    strings.TrimSpace(*bootCustomPath),
		IncludeStub:       *includeStub,
		IncludeExt:        *includeExt && !*noExt,
		IncludePresets:    *includePresets && !*noPresets,
		IncludeModels:     *includeModels && !*noModels,
		IncludeFacesPath:  strings.TrimSpace(*includeFaces),
		ExtDir:            strings.TrimSpace(*extDir),
		LogDir:            strings.TrimSpace(*logDir),
		LutDir:            strings.TrimSpace(*lutDir),
		ModelsDir:         strings.TrimSpace(*modelsDir),
		DisableModules:    disList,
		EnableModules:     enList,
		DisableAllModules: *disableAll,
		DryRun:            *dryRun,
		Progress:          prog,
	})
	if prog != nil && rep.OK {
		fmt.Println()
	}
	return emitCardStageReport(rep, *asJSON)
}

func runZ8CardVerifyCmd(args []string) int {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Println("usage: nknopen z8 card-verify [--json] <mount_or_dir>")
		return 0
	}
	fs := flag.NewFlagSet("z8-card-verify", flag.ContinueOnError)
	cardFlag := fs.String("card", "", "memory card mount or staged directory to verify")
	asJSON := fs.Bool("json", false, "output structured JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"card": true})); err != nil {
		return 2
	}
	target := strings.TrimSpace(*cardFlag)
	if target == "" && fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if target != "" && fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 card-verify [--json] <mount_or_dir>")
		return 2
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 card-verify [--json] <mount_or_dir>")
		return 2
	}
	return emitCardStageReport(z8.VerifyCard(target), *asJSON)
}

func emitCardStageReport(rep *z8.CardStageReport, asJSON bool) int {
	if asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
	} else {
		z8.FormatCardStageReport(os.Stdout, rep)
	}
	if !rep.OK {
		return 1
	}
	return 0
}
