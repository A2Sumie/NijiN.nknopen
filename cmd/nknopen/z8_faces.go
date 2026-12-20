// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// Host CLI subcommands for Nikon Z 8 v3.12 Face Priority Gallery (FACES.DB,
// "NFDB" v1, exact 6,464 bytes):
//   - nknopen z8 faces init [--out FACES.DB] [--json]
//   - nknopen z8 faces inspect|list [--json] <FACES.DB>
//   - nknopen z8 faces set-priority <FACES.DB> --slot <0..7> --priority <1..8> [--out <dst>] [--json]
//   - nknopen z8 faces rename <FACES.DB> --slot <0..7> --name <label> [--out <dst>] [--json]
//   - nknopen z8 faces toggle <FACES.DB> --slot <0..7> --enable|--disable [--out <dst>] [--json]
//   - nknopen z8 faces delete <FACES.DB> --slot <0..7> [--out <dst>] [--json]
//   - nknopen z8 faces verify [--json] <FACES.DB>
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"nknopen/internal/z8"
)

func printZ8FacesUsage() {
	fmt.Print(`nknopen z8 faces -- Nikon Z 8 v3.12 Face Priority Gallery (FACES.DB / "NFDB" v1, 6,464 B) tools

Subcommands:
  z8 faces init [--out FACES.DB] [--json]
      Create a valid empty 6,464-byte FACES.DB gallery with sealed dual IEEE CRC-32
  z8 faces list [--json] <FACES.DB>
      Print priority-ordered registered faces (strict ○ enabled / - muted markers)
  z8 faces inspect [--json] <FACES.DB>
      Show header CRCs, camera/FW target, per-slot template L2 norms, and pairwise cosine separation
  z8 faces verify [--json] <FACES.DB>
      Strict magic, 6,464 B size, dual IEEE CRC-32, slot bounds, label, and L2-norm integrity check
  z8 faces set-priority <FACES.DB> --slot <0..7> --priority <1..8> [--out <dst>] [--json]
      Set face priority rank (1 = highest) for an active gallery slot and re-seal dual CRC-32
  z8 faces rename <FACES.DB> --slot <0..7> --name <label> [--out <dst>] [--json]
      Rename an active gallery slot (max 15 UTF-8/ASCII bytes) and re-seal dual CRC-32
  z8 faces toggle <FACES.DB> --slot <0..7> --enable|--disable [--out <dst>] [--json]
      Enable (○) or mute (-) an active gallery slot and re-seal dual CRC-32
  z8 faces delete <FACES.DB> --slot <0..7> [--out <dst>] [--json]
      Zero-wipe a gallery slot (0..7) and re-seal dual CRC-32
`)
}

func runZ8FacesCmd(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8FacesUsage()
		return 0
	}
	switch args[0] {
	case "init":
		return runZ8FacesInit(args[1:])
	case "list":
		return runZ8FacesList(args[1:])
	case "inspect":
		return runZ8FacesInspect(args[1:])
	case "verify":
		return runZ8FacesVerify(args[1:])
	case "set-priority":
		return runZ8FacesSetPriority(args[1:])
	case "rename":
		return runZ8FacesRename(args[1:])
	case "toggle":
		return runZ8FacesToggle(args[1:])
	case "delete":
		return runZ8FacesDelete(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 faces subcommand %q (run 'nknopen z8 faces help')\n", args[0])
		return 2
	}
}

func resolveFacesPath(inFlag string, posArgs []string) (string, bool) {
	p := strings.TrimSpace(inFlag)
	if p == "" && len(posArgs) == 1 {
		return posArgs[0], true
	}
	if p != "" && len(posArgs) == 0 {
		return p, true
	}
	return "", false
}

func runZ8FacesInit(args []string) int {
	fs := flag.NewFlagSet("z8-faces-init", flag.ContinueOnError)
	outFlag := fs.String("out", "", "output FACES.DB path (default: FACES.DB)")
	outShort := fs.String("o", "", "output FACES.DB path (alias for --out)")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"out": true, "o": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	dest := strings.TrimSpace(*outFlag)
	if dest == "" {
		dest = strings.TrimSpace(*outShort)
	}
	if dest == "" && fs.NArg() == 1 {
		dest = fs.Arg(0)
	} else if dest != "" && fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces init [--out FACES.DB] [--json]")
		return 2
	} else if fs.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces init [--out FACES.DB] [--json]")
		return 2
	}
	if dest == "" {
		dest = z8.FaceDBFileName
	}

	db := z8.NewEmptyFaceDB()
	raw, err := z8.WriteFaceDBAtomic(dest, db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces init failed: %v\n", err)
		return 1
	}
	rep := z8.VerifyFaceDB(raw)
	rep.Path = dest
	if !rep.Valid {
		fmt.Fprintf(os.Stderr, "z8 faces init self-verify failed: %s\n", strings.Join(rep.Errors, "; "))
		return 1
	}
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Created empty Face Priority Gallery: %s (%d B, hdr_crc=%s, pay_crc=%s)\n",
		dest, len(raw), rep.ComputedHeaderCRC, rep.ComputedPayloadCRC)
	return 0
}

func runZ8FacesList(args []string) int {
	fs := flag.NewFlagSet("z8-faces-list", flag.ContinueOnError)
	inFlag := fs.String("in", "", "input FACES.DB path")
	asJSON := fs.Bool("json", false, "output JSON list")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"in": true})); err != nil {
		return 2
	}
	path, ok := resolveFacesPath(*inFlag, fs.Args())
	if !ok {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces list [--json] <FACES.DB>")
		return 2
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces list failed: %v\n", err)
		return 1
	}
	db, err := z8.ParseFaceDB(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces list invalid: %v\n", err)
		return 1
	}
	if *asJSON {
		payload := struct {
			File    string          `json:"file"`
			Header  z8.FaceDBHeader `json:"header"`
			Persons []z8.FacePerson `json:"persons"`
		}{
			File:    path,
			Header:  db.Header,
			Persons: db.ActivePersonsSorted(),
		}
		if payload.Persons == nil {
			payload.Persons = []z8.FacePerson{}
		}
		out, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	z8.FormatFaceDBList(os.Stdout, db, path)
	return 0
}

func runZ8FacesInspect(args []string) int {
	fs := flag.NewFlagSet("z8-faces-inspect", flag.ContinueOnError)
	inFlag := fs.String("in", "", "input FACES.DB path")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"in": true})); err != nil {
		return 2
	}
	path, ok := resolveFacesPath(*inFlag, fs.Args())
	if !ok {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces inspect [--json] <FACES.DB>")
		return 2
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces inspect failed: %v\n", err)
		return 1
	}
	rep := z8.VerifyFaceDB(raw)
	rep.Path = path
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
	} else {
		z8.FormatFaceDBVerifyReport(os.Stdout, rep)
	}
	if !rep.Valid {
		return 1
	}
	return 0
}

func runZ8FacesVerify(args []string) int {
	fs := flag.NewFlagSet("z8-faces-verify", flag.ContinueOnError)
	inFlag := fs.String("in", "", "input FACES.DB path")
	asJSON := fs.Bool("json", false, "output JSON verification report")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"in": true})); err != nil {
		return 2
	}
	path, ok := resolveFacesPath(*inFlag, fs.Args())
	if !ok {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces verify [--json] <FACES.DB>")
		return 2
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces verify failed: %v\n", err)
		return 1
	}
	rep := z8.VerifyFaceDB(raw)
	rep.Path = path
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
	} else {
		z8.FormatFaceDBVerifyReport(os.Stdout, rep)
	}
	if !rep.Valid {
		return 1
	}
	return 0
}

func runZ8FacesSetPriority(args []string) int {
	fs := flag.NewFlagSet("z8-faces-set-priority", flag.ContinueOnError)
	inFlag := fs.String("in", "", "input FACES.DB path")
	outFlag := fs.String("out", "", "output FACES.DB path (defaults to input)")
	slot := fs.Int("slot", -1, "gallery slot index (0..7)")
	prio := fs.Int("priority", 0, "priority rank (1..8, 1 = highest)")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"in": true, "out": true, "slot": true, "priority": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	src, ok := resolveFacesPath(*inFlag, fs.Args())
	if !ok || *slot < 0 || *prio <= 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces set-priority <FACES.DB> --slot <0..7> --priority <1..8> [--out <dst>] [--json]")
		return 2
	}
	if *prio > z8.FaceDBMaxPersons {
		fmt.Fprintf(os.Stderr, "z8 faces set-priority: --priority %d out of bounds (want 1..%d)\n", *prio, z8.FaceDBMaxPersons)
		return 2
	}
	dest := strings.TrimSpace(*outFlag)
	if dest == "" {
		dest = src
	}

	raw, err := os.ReadFile(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces set-priority read failed: %v\n", err)
		return 1
	}
	db, err := z8.ParseFaceDB(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces set-priority parse failed: %v\n", err)
		return 1
	}
	if err := db.SetPersonPriority(*slot, uint8(*prio)); err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces set-priority: %v\n", err)
		return 1
	}
	written, err := z8.WriteFaceDBAtomic(dest, db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces set-priority write failed: %v\n", err)
		return 1
	}
	rep := z8.VerifyFaceDB(written)
	rep.Path = dest
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Updated slot %d (%q) priority to #%d: %s (%d B, hdr_crc=%s)\n",
		*slot, db.Persons[*slot].Name, *prio, dest, len(written), rep.ComputedHeaderCRC)
	return 0
}

func runZ8FacesRename(args []string) int {
	fs := flag.NewFlagSet("z8-faces-rename", flag.ContinueOnError)
	inFlag := fs.String("in", "", "input FACES.DB path")
	outFlag := fs.String("out", "", "output FACES.DB path (defaults to input)")
	slot := fs.Int("slot", -1, "gallery slot index (0..7)")
	name := fs.String("name", "", "new face label (max 15 UTF-8/ASCII bytes)")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"in": true, "out": true, "slot": true, "name": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	nameSet := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "name" {
			nameSet = true
		}
	})
	src, ok := resolveFacesPath(*inFlag, fs.Args())
	if !ok || *slot < 0 || !nameSet {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces rename <FACES.DB> --slot <0..7> --name <label> [--out <dst>] [--json]")
		return 2
	}
	dest := strings.TrimSpace(*outFlag)
	if dest == "" {
		dest = src
	}

	raw, err := os.ReadFile(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces rename read failed: %v\n", err)
		return 1
	}
	db, err := z8.ParseFaceDB(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces rename parse failed: %v\n", err)
		return 1
	}
	if err := db.RenamePerson(*slot, *name); err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces rename: %v\n", err)
		return 1
	}
	written, err := z8.WriteFaceDBAtomic(dest, db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces rename write failed: %v\n", err)
		return 1
	}
	rep := z8.VerifyFaceDB(written)
	rep.Path = dest
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Renamed slot %d to %q: %s (%d B, hdr_crc=%s)\n",
		*slot, db.Persons[*slot].Name, dest, len(written), rep.ComputedHeaderCRC)
	return 0
}

func runZ8FacesToggle(args []string) int {
	fs := flag.NewFlagSet("z8-faces-toggle", flag.ContinueOnError)
	inFlag := fs.String("in", "", "input FACES.DB path")
	outFlag := fs.String("out", "", "output FACES.DB path (defaults to input)")
	slot := fs.Int("slot", -1, "gallery slot index (0..7)")
	enable := fs.Bool("enable", false, "enable slot (○ active)")
	disable := fs.Bool("disable", false, "disable slot (- muted)")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"in": true, "out": true, "slot": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	src, ok := resolveFacesPath(*inFlag, fs.Args())
	if !ok || *slot < 0 || (*enable == *disable) {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces toggle <FACES.DB> --slot <0..7> --enable|--disable [--out <dst>] [--json]")
		return 2
	}
	dest := strings.TrimSpace(*outFlag)
	if dest == "" {
		dest = src
	}

	raw, err := os.ReadFile(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces toggle read failed: %v\n", err)
		return 1
	}
	db, err := z8.ParseFaceDB(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces toggle parse failed: %v\n", err)
		return 1
	}
	if err := db.SetPersonEnabled(*slot, *enable); err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces toggle: %v\n", err)
		return 1
	}
	written, err := z8.WriteFaceDBAtomic(dest, db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces toggle write failed: %v\n", err)
		return 1
	}
	rep := z8.VerifyFaceDB(written)
	rep.Path = dest
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	stateWord := "muted (-)"
	if *enable {
		stateWord = "enabled (○)"
	}
	fmt.Printf("=> Updated slot %d (%q) to %s: %s (%d B, hdr_crc=%s)\n",
		*slot, db.Persons[*slot].Name, stateWord, dest, len(written), rep.ComputedHeaderCRC)
	return 0
}

func runZ8FacesDelete(args []string) int {
	fs := flag.NewFlagSet("z8-faces-delete", flag.ContinueOnError)
	inFlag := fs.String("in", "", "input FACES.DB path")
	outFlag := fs.String("out", "", "output FACES.DB path (defaults to input)")
	slot := fs.Int("slot", -1, "gallery slot index (0..7)")
	asJSON := fs.Bool("json", false, "output JSON report")
	valFlags := map[string]bool{"in": true, "out": true, "slot": true}
	if err := fs.Parse(reorderModArgs(args, valFlags)); err != nil {
		return 2
	}
	src, ok := resolveFacesPath(*inFlag, fs.Args())
	if !ok || *slot < 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 faces delete <FACES.DB> --slot <0..7> [--out <dst>] [--json]")
		return 2
	}
	dest := strings.TrimSpace(*outFlag)
	if dest == "" {
		dest = src
	}

	raw, err := os.ReadFile(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces delete read failed: %v\n", err)
		return 1
	}
	db, err := z8.ParseFaceDB(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces delete parse failed: %v\n", err)
		return 1
	}
	if err := db.DeletePerson(*slot); err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces delete: %v\n", err)
		return 1
	}
	written, err := z8.WriteFaceDBAtomic(dest, db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 faces delete write failed: %v\n", err)
		return 1
	}
	rep := z8.VerifyFaceDB(written)
	rep.Path = dest
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Printf("=> Cleared slot %d (active=%d): %s (%d B, hdr_crc=%s)\n",
		*slot, rep.ActiveCount, dest, len(written), rep.ComputedHeaderCRC)
	return 0
}
