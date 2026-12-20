// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Host CLI subcommands for Nikon Z 8 v3.12 AF Models (.ZMD v1 + unpacked raw
// .BIN Formats A/B/C with unconditional Slot-5 lockout) and NKNEXT v1.0/v1.1
// external extension (.NKX) verification:
//   - nknopen z8 af-model inspect|pack|scan|slots
//   - nknopen z8 ext verify <file.nkx>
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func printZ8AFModelUsage() {
	fmt.Print(`nknopen z8 af-model -- Nikon Z 8 v3.12 AF Model (.ZMD v1 & unpacked raw .BIN) tools

Subcommands:
  z8 af-model inspect [--json] <file.zmd|file.bin>
      Auto-classify and validate .ZMD v1, Format A (Z8M1), Format B (XM6NeuPro),
      Format C1 (PCNNP v2.1), or Format C2 (CvAcc cmd stream); hard-refuses Slot 5 (760/0x02F8)
  z8 af-model pack --in <raw.bin|manifest.json> --out <out.zmd> [--slot <id>] [--name <label>]
                   [--tag <tag>] [--coproc <kind>] [--author <author>] [--version <ver>]
                   [--license <lic>] [--no-strict-tensors] [--max-infer-us <us>] [--json]
      Pack verified Z 8 v3.12 .ZMD v1 package with IEEE CRC-32 (hard-refuses Slot 5 / 760)
  z8 af-model scan [--json] <dir>
      Scan a card \NKNMOD\NKNMDL\ (or legacy \NKNMDL\) folder and list every .ZMD + raw .BIN with safety status
  z8 af-model push [--slot A|B] [--json] <file.zmd|file.bin>
      Validate locally (unconditionally refusing Slot 5 / 760) and push over USB FS bridge into <slot>:\NKNMOD\NKNMDL\
  z8 af-model slots [--json]
      List all 12 frozen Z 8 v3.12 IPU (0..8; Slot 5 HARD-BLOCKED) & NP2K (M0..M2) slots
`)
}

func cmdZ8AFModel(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8AFModelUsage()
		return 0
	}
	switch args[0] {
	case "inspect":
		return cmdZ8AFModelInspect(args[1:])
	case "pack":
		return cmdZ8AFModelPack(args[1:])
	case "scan":
		return cmdZ8AFModelScan(args[1:])
	case "push":
		return cmdZ8AFModelPush(a, args[1:], autoMaint)
	case "slots":
		return cmdZ8ModelSlots(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 af-model subcommand %q (run 'nknopen z8 af-model help')\n", args[0])
		return 2
	}
}

func resolveCardPushSlot(slotArg string) (byte, error) {
	s := strings.ToUpper(strings.TrimSpace(slotArg))
	switch s {
	case "", "B", "SD":
		return 'B', nil
	case "A", "CFE", "CF":
		return 'A', nil
	default:
		return 0, fmt.Errorf("invalid --slot %q (want A or B)", slotArg)
	}
}

func cmdZ8AFModelPush(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-model-push", flag.ContinueOnError)
	slot := fs.String("slot", "B", "target camera card slot: A (CFexpress) or B (SD, default B)")
	asJSON := fs.Bool("json", false, "output JSON push report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"slot": true})); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 model push [--slot A|B] [--json] <file.zmd|file.bin>")
		return 2
	}
	slotByte, err := resolveCardPushSlot(*slot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 model push: %v\n", err)
		return 2
	}
	srcPath := fs.Arg(0)
	// Local pre-flight validation + unconditional Slot-5 lockout BEFORE touching USB!
	rep, verr := z8.InspectAFModelFile(srcPath)
	if verr != nil || rep == nil || !rep.Valid || rep.BlockedSlot5 {
		if rep != nil && rep.BlockedSlot5 {
			fmt.Fprintf(os.Stderr, "z8 model push REFUSED (Slot-5 hard lockout): %v\n", verr)
		} else {
			fmt.Fprintf(os.Stderr, "z8 model push refused before USB: %v\n", verr)
		}
		return 1
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 model push read failed: %v\n", err)
		return 1
	}
	dstName := strings.ToUpper(filepath.Base(srcPath))
	if len(dstName) > 15 {
		fmt.Fprintf(os.Stderr, "z8 model push refused: filename %q exceeds 15-char Z 8 scanner limit\n", dstName)
		return 1
	}
	parentDir := fmt.Sprintf("%c:\\NKNMOD", slotByte)
	mdlDir := fmt.Sprintf("%c:\\NKNMOD\\NKNMDL", slotByte)
	remotePath := mdlDir + "\\" + dstName

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()

	b := &cmds.Builder{}
	cli := z8.NewProbeClientMaint(sess, b, autoMaint)
	if err := cli.FSMkdir(parentDir); err != nil {
		fmt.Fprintf(os.Stderr, "z8 model push mkdir %s failed: %v\n", parentDir, err)
		return 1
	}
	if err := cli.FSMkdir(mdlDir); err != nil {
		fmt.Fprintf(os.Stderr, "z8 model push mkdir %s failed: %v\n", mdlDir, err)
		return 1
	}
	var prog *os.File
	if !*asJSON {
		prog = os.Stderr
	}
	if err := cli.FSWriteFile(remotePath, raw, prog); err != nil {
		fmt.Fprintf(os.Stderr, "z8 model push write %s failed: %v\n", remotePath, err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(map[string]any{
			"ok":          true,
			"source_path": srcPath,
			"remote_path": remotePath,
			"bytes":       len(raw),
			"format":      rep.Format,
			"engine":      rep.DetectedEngine,
			"slot_alias":  rep.DetectedSlotAlias,
		}, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> OK Pushed AF model %s -> %s (%d B, %s %s)\n", srcPath, remotePath, len(raw), rep.Format, rep.DetectedSlotAlias)
	return 0
}

func cmdZ8AFModelInspect(args []string) int {
	fs := flag.NewFlagSet("z8-af-model-inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 af-model inspect [--json] <file.zmd|file.bin>")
		return 2
	}
	path := fs.Arg(0)
	rep, err := z8.InspectAFModelFile(path)
	if rep == nil {
		fmt.Fprintf(os.Stderr, "z8 af-model inspect failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
	} else {
		z8.FormatAFModelInspect(os.Stdout, rep)
	}
	if err != nil || !rep.Valid {
		return 1
	}
	return 0
}

func cmdZ8AFModelPack(args []string) int {
	fs := flag.NewFlagSet("z8-af-model-pack", flag.ContinueOnError)
	inPathFlag := fs.String("in", "", "input raw .BIN model (Z8M1/XM6NeuPro/PCNNP/CvAcc) or JSON manifest")
	outPathFlag := fs.String("out", "", "output .ZMD file path")
	outPathShort := fs.String("o", "", "output .ZMD file path (alias for --out)")
	slotTok := fs.String("slot", "", "target Z 8 v3.12 slot (e.g. 744, bird, 700, 740, 750, 754, slot8, m1, m2)")
	coproc := fs.String("coproc", "", "coprocessor override (IPU_PCNNP_CMD|IPU_PCNNP_FULL|NP2K_CDNN_FULL)")
	name := fs.String("name", "", "display name label (max 27 ASCII chars)")
	tag := fs.String("tag", "", "short OSD pill tag (max 7 ASCII chars)")
	author := fs.String("author", "", "author / provenance string (max 19 ASCII chars)")
	modelVer := fs.String("version", "", "model version string (max 15 ASCII chars)")
	license := fs.String("license", "", "model license (e.g. CC-BY-NC-SA-4.0)")
	noStrict := fs.Bool("no-strict-tensors", false, "disable strict stock cmd_sz/tensor matching")
	maxInferUs := fs.Uint("max-infer-us", 25000, "smoke inference watchdog budget in microseconds")
	asJSON := fs.Bool("json", false, "output JSON pack report")
	valueFlags := map[string]bool{
		"in": true, "out": true, "o": true, "slot": true, "coproc": true,
		"name": true, "tag": true, "author": true, "version": true,
		"license": true, "max-infer-us": true,
	}
	if err := fs.Parse(reorderModArgs(args, valueFlags)); err != nil {
		return 2
	}

	inPath := strings.TrimSpace(*inPathFlag)
	dest := strings.TrimSpace(*outPathFlag)
	if dest == "" {
		dest = strings.TrimSpace(*outPathShort)
	}
	pos := fs.Args()
	if inPath == "" && len(pos) >= 1 {
		inPath = pos[0]
		pos = pos[1:]
	}
	if dest == "" && len(pos) >= 1 {
		dest = pos[0]
		pos = pos[1:]
	}
	if inPath == "" || dest == "" || len(pos) > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 af-model pack --in <raw.bin|manifest.json> --out <out.zmd> [--slot <id>] [--name <label>] [flags]")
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
			fmt.Fprintf(os.Stderr, "z8 af-model pack failed: %v\n", rerr)
			return 1
		}
		resolvedSlot := strings.TrimSpace(*slotTok)
		if resolvedSlot == "" && !z8.IsZ8M1(raw) && !z8.IsZMD(raw) {
			// Apply mod_af_model.c filename-hint inference (including hard Slot-5 lockout) when --slot omitted.
			switch {
			case z8.IsXM6NeuPro(raw):
				if s, _, ok := z8.InferNP2KSlotFromFilenameOrSize(filepath.Base(inPath), uint32(len(raw))); ok {
					resolvedSlot = fmt.Sprintf("np2k:%d", s.Slot)
				}
			case z8.IsPCNNPFull(raw):
				s, by, serr := z8.InferIPUSlotFromFilenameOrSize(filepath.Base(inPath), uint32(len(raw)), true)
				if serr != nil {
					fmt.Fprintf(os.Stderr, "z8 af-model pack failed: %v\n", serr)
					return 1
				}
				if by != "none" {
					resolvedSlot = fmt.Sprintf("ipu:%d", s.Slot)
				}
			case z8.IsPCNNPCmd(raw):
				s, by, serr := z8.InferIPUSlotFromFilenameOrSize(filepath.Base(inPath), uint32(len(raw)), false)
				if serr != nil {
					fmt.Fprintf(os.Stderr, "z8 af-model pack failed: %v\n", serr)
					return 1
				}
				if by != "none" {
					resolvedSlot = fmt.Sprintf("ipu:%d", s.Slot)
				}
			}
		}
		opts := z8.ZMDPackOptions{
			SlotToken:      resolvedSlot,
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
		fmt.Fprintf(os.Stderr, "z8 af-model pack failed: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "z8 af-model pack mkdir failed: %v\n", err)
		return 1
	}
	tmpPath := dest + ".tmp"
	if err := os.WriteFile(tmpPath, zmdBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "z8 af-model pack write failed: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		fmt.Fprintf(os.Stderr, "z8 af-model pack rename failed: %v\n", err)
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

func cmdZ8AFModelScan(args []string) int {
	fs := flag.NewFlagSet("z8-af-model-scan", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON scan report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 af-model scan [--json] <dir>")
		return 2
	}
	dir := fs.Arg(0)
	scanRep, err := z8.ScanAFModelDir(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 af-model scan failed: %v\n", err)
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(scanRep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	z8.FormatAFModelScan(os.Stdout, scanRep)
	return 0
}

func printZ8ExtVerifyUsage() {
	fmt.Print(`nknopen z8 ext verify -- Verify Nikon Z 8 v3.12 NKNEXT v1.0/v1.1 (.NKX) extension packages

Usage:
  z8 ext verify [--json] <file.nkx>

Validates 128-byte "NKNX" v1 header, header/payload IEEE CRC-32, target cam/FW,
Cave #1 exec/scratch arena bounds, container flags (0..5), host capability bits
(0..13), and registered Wave-3/4 extensions:
  - CEVABRST.NKX ("CBRS" v1.1.0 8-mode 0x1FE / v2.0.0 10-mode 0x7FE incl. Mode 9 Focus Stack & Mode 10 Optics 1x)
  - NPUCSTM.NKX  ("NPUP" v1.1, Slot-8 sandbox / Slot-5 AE/AWB/ADL lockout)
  - POSESKEL.NKX ("POSE" v1.1, Pose Skeleton AF, Slot-8 / Slot-5 lockout)
  - NKNSCOP.NKX  ("SCOP" v1.2.0, Real-Time Video Scopes, 8 modes 0xFF incl. Full False Color & 14-bit RAW Headroom)
  - FACEPRIO.NKX ("FPRI" v1.1, Face Priority AF, Slot-8 / Slot-5 lockout)
  - SUBJEYE.NKX  ("SEYE" v1.1, Universal Subject Eye AF, Slot-8 / Slot-5 lockout)
  - FULLDET.NKX  ("FLDT" v1.0, Full-Frame Subject Detector, 7 modes 0x7F, Slot-8 / Slot-5 lockout)
`)
}

func cmdZ8ExtVerify(args []string) int {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		printZ8ExtVerifyUsage()
		return 0
	}
	fs := flag.NewFlagSet("z8-ext-verify", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON verification report")
	if err := fs.Parse(reorderModArgs(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 ext verify [--json] <file.nkx>")
		return 2
	}
	path := fs.Arg(0)
	rep, err := z8.VerifyNKNExtFile(path)
	if err != nil {
		if rep != nil {
			if *asJSON {
				out, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Println(string(out))
			} else {
				z8.FormatNKNExtVerifyReport(os.Stdout, rep, path)
			}
		} else {
			fmt.Fprintf(os.Stderr, "z8 ext verify invalid: %v\n", err)
		}
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	z8.FormatNKNExtVerifyReport(os.Stdout, rep, path)
	return 0
}
