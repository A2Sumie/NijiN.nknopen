// SPDX-License-Identifier: Apache-2.0
// Clean-room offline diagnostic decoder CLI for Nikon Z 8 (v3.12):
//   - nknopen z8 diag decode <path> [--json] [--section TAG] [--nkdl-tail N]
//
// Auto-detects DUMPxxxx/ directories (combining LIVE_CTX.BIN + NKNDIAG.BIN +
// NKCR.BIN + NKNMOD.LOG + optional NPTW/NKNMOD.CFG) or standalone NKLC, NKDL,
// NKCR, NPTW, or NKNC files.
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"nknopen/internal/z8"
)

func printZ8DiagUsage() {
	fmt.Print(`nknopen z8 diag -- Nikon Z 8 (v3.12) offline diagnostic bundle & artifact decoder

Subcommands:
  z8 diag decode <path> [--json] [--section TAG] [--nkdl-tail N]
      Auto-detect and decode a DUMPxxxx/ directory (LIVE_CTX.BIN + NKNDIAG.BIN + NKCR.BIN + NKNMOD.LOG)
      or standalone LIVE_CTX.BIN (NKLC), NKNDIAG.BIN (NKDL), NKCR.BIN (NKCR), or NPTW file
`)
}

func cmdZ8Diag(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8DiagUsage()
		return 0
	}
	switch args[0] {
	case "decode":
		return cmdZ8DiagDecode(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 diag subcommand %q (run 'nknopen z8 diag help')\n", args[0])
		return 2
	}
}

type z8DiagDirEntry struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	IsDir bool   `json:"is_dir,omitempty"`
}

type z8DiagDecodeBundle struct {
	Path      string              `json:"path"`
	Kind      string              `json:"kind"`
	LiveCtx   *z8.LiveCtxReport   `json:"live_ctx,omitempty"`
	NKDL      *z8.NKDLReport      `json:"nkdl,omitempty"`
	NKCR      *z8.CrashRingReport `json:"nkcr,omitempty"`
	PTWalk    *z8.PTWalkReport    `json:"pt_walk,omitempty"`
	NKNC      *z8.NKNCConfig      `json:"nknc,omitempty"`
	ModLog    string              `json:"nknmod_log,omitempty"`
	DumpDirs  []string            `json:"dump_dirs,omitempty"`
	OtherBins []z8DiagDirEntry    `json:"other_bins,omitempty"`
	Warnings  []string            `json:"warnings,omitempty"`
}

func findCaseInsensitiveFile(dir string, candidates ...string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, want := range candidates {
		for _, e := range entries {
			if !e.IsDir() && strings.EqualFold(e.Name(), want) {
				return filepath.Join(dir, e.Name())
			}
		}
	}
	return ""
}

func cmdZ8DiagDecode(args []string) int {
	fs := flag.NewFlagSet("z8-diag-decode", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output structured JSON to stdout")
	section := fs.String("section", "", "filter NKLC live context sections by tag name or hex ID (e.g. PPCSLV, 0x000A)")
	nkdlTail := fs.Int("nkdl-tail", 0, "show only the last N NKDL events (0 = all)")
	if err := fs.Parse(reorderModArgs(args, map[string]bool{"section": true, "nkdl-tail": true})); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 diag decode <path> [--json] [--section TAG] [--nkdl-tail N]")
		return 2
	}
	if *nkdlTail < 0 {
		fmt.Fprintln(os.Stderr, "--nkdl-tail must be >= 0")
		return 2
	}

	target := fs.Arg(0)
	st, err := os.Stat(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 diag decode: %v\n", err)
		return 1
	}

	if st.IsDir() {
		return decodeDiagDirectory(target, *asJSON, *section, *nkdlTail)
	}
	return decodeDiagSingleFile(target, *asJSON, *section, *nkdlTail)
}

func decodeDiagSingleFile(path string, asJSON bool, section string, nkdlTail int) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s failed: %v\n", path, err)
		return 1
	}
	if len(raw) < 4 {
		fmt.Fprintf(os.Stderr, "z8 diag decode %s: file too short (%d B)\n", path, len(raw))
		return 1
	}
	magic := binary.LittleEndian.Uint32(raw[0:4])
	switch magic {
	case z8.NKLCMagic:
		rep, err := z8.DecodeLiveCtx(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKLC %s failed: %v\n", path, err)
			return 1
		}
		rep.Source = "file:" + path
		if asJSON {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		z8.PrintLiveCtx(os.Stdout, rep, z8.LiveCtxPrintOpts{
			SectionFilter: section,
			NKDLTail:      nkdlTail,
		})
		return 0

	case z8.NKDLMagic:
		rep, err := z8.DecodeNKDLImage(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKDL %s failed: %v\n", path, err)
			return 1
		}
		rep.Source = "file:" + path
		if asJSON {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		z8.PrintNKDLReport(os.Stdout, rep, nkdlTail)
		return 0

	case z8.NKCRMagic:
		rep, err := z8.DecodeCrashRingCompat(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKCR %s failed: %v\n", path, err)
			return 1
		}
		rep.Source = "file:" + path
		if asJSON {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		z8.PrintCrashRingReport(os.Stdout, rep)
		return 0

	case z8.PTWalkMagic:
		rep, err := z8.DecodePTWalk(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NPTW %s failed: %v\n", path, err)
			return 1
		}
		rep.Source = "file:" + path
		if asJSON {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		z8.PrintPTWalk(os.Stdout, rep, z8.PTWalkPrintOpts{})
		return 0

	case z8.NKNCMagic:
		cfg, err := z8.DecodeNKNC(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKNC %s failed: %v\n", path, err)
			return 1
		}
		if asJSON {
			out, _ := json.MarshalIndent(cfg, "", "  ")
			fmt.Println(string(out))
			return 0
		}
		z8.PrintNKNCConfig(os.Stdout, cfg, path)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "z8 diag decode %s: unrecognized magic 0x%08x (want NKLC, NKDL, NKCR, NPTW, or NKNC)\n",
			path, magic)
		return 1
	}
}

func decodeDiagDirectory(dir string, asJSON bool, section string, nkdlTail int) int {
	bundle := &z8DiagDecodeBundle{
		Path: dir,
		Kind: "directory",
	}
	foundAny := false

	// 1. LIVE_CTX.BIN (NKLC v1)
	if p := findCaseInsensitiveFile(dir, "LIVE_CTX.BIN", "live_ctx.bin"); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("read %s: %v", filepath.Base(p), err))
		} else if rep, derr := z8.DecodeLiveCtx(raw); derr != nil {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("decode %s: %v", filepath.Base(p), derr))
		} else {
			rep.Source = "file:" + p
			bundle.LiveCtx = rep
			foundAny = true
		}
	}

	// 2. NKNDIAG.BIN (NKDL v1)
	if p := findCaseInsensitiveFile(dir, "NKNDIAG.BIN", "nkdl_raw.bin"); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("read %s: %v", filepath.Base(p), err))
		} else if rep, derr := z8.DecodeNKDLImage(raw); derr != nil {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("decode %s: %v", filepath.Base(p), derr))
		} else {
			rep.Source = "file:" + p
			bundle.NKDL = rep
			foundAny = true
		}
	}

	// 3. NKCR.BIN (NKCR v1)
	if p := findCaseInsensitiveFile(dir, "NKCR.BIN", "nkcr_raw.bin"); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("read %s: %v", filepath.Base(p), err))
		} else if rep, derr := z8.DecodeCrashRingCompat(raw); derr != nil {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("decode %s: %v", filepath.Base(p), derr))
		} else {
			rep.Source = "file:" + p
			bundle.NKCR = rep
			foundAny = true
		}
	}

	// 4. Optional standalone NPTW binary
	if p := findCaseInsensitiveFile(dir, "PT_WALK.BIN", "NPTW.BIN", "pt_walk.bin"); p != "" {
		raw, err := os.ReadFile(p)
		if err == nil {
			if rep, derr := z8.DecodePTWalk(raw); derr == nil {
				rep.Source = "file:" + p
				bundle.PTWalk = rep
				foundAny = true
			} else {
				bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("decode %s: %v", filepath.Base(p), derr))
			}
		}
	}

	// 5. NKNMOD.LOG (text diagnostic summary)
	if p := findCaseInsensitiveFile(dir, "NKNMOD.LOG", "nknmod.log"); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("read %s: %v", filepath.Base(p), err))
		} else {
			bundle.ModLog = strings.TrimRight(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			foundAny = true
		}
	}

	// 6. Optional NKNMOD.CFG (NKNC v1)
	if p := findCaseInsensitiveFile(dir, "NKNMOD.CFG", "nknmod.cfg"); p != "" {
		if cfg, cerr := z8.LoadNKNCFile(p); cerr == nil {
			bundle.NKNC = cfg
			foundAny = true
		} else {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("decode %s: %v", filepath.Base(p), cerr))
		}
	}

	// 7. Inventory companion dump directories (DUMPxxxx/) & raw memory dump .BINs
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			name := e.Name()
			upper := strings.ToUpper(name)
			if e.IsDir() && strings.HasPrefix(upper, "DUMP") {
				bundle.DumpDirs = append(bundle.DumpDirs, name)
				continue
			}
			if !e.IsDir() && strings.HasSuffix(upper, ".BIN") &&
				upper != "LIVE_CTX.BIN" && upper != "NKNDIAG.BIN" && upper != "NKDL_RAW.BIN" &&
				upper != "NKCR.BIN" && upper != "NKCR_RAW.BIN" && upper != "PT_WALK.BIN" && upper != "NPTW.BIN" {
				if info, ierr := e.Info(); ierr == nil {
					bundle.OtherBins = append(bundle.OtherBins, z8DiagDirEntry{
						Name:  name,
						Bytes: info.Size(),
					})
				}
			}
		}
		sort.Strings(bundle.DumpDirs)
	}

	if !foundAny && len(bundle.DumpDirs) == 0 && len(bundle.OtherBins) == 0 {
		fmt.Fprintf(os.Stderr, "z8 diag decode %s: no recognized Nikon Z 8 diagnostic artifacts found (LIVE_CTX.BIN, NKNDIAG.BIN, NKCR.BIN, NKNMOD.LOG)\n", dir)
		return 1
	}

	if asJSON {
		out, _ := json.MarshalIndent(bundle, "", "  ")
		fmt.Println(string(out))
		return 0
	}

	fmt.Printf("Nikon Z 8 Diagnostic Directory Decode: %s\n", dir)
	if len(bundle.DumpDirs) > 0 {
		fmt.Printf("  Dump Subdirs : %d (%s)\n", len(bundle.DumpDirs), strings.Join(bundle.DumpDirs, ", "))
	}
	if len(bundle.OtherBins) > 0 {
		parts := make([]string, 0, len(bundle.OtherBins))
		for _, b := range bundle.OtherBins {
			parts = append(parts, fmt.Sprintf("%s (%s)", b.Name, z8.FormatPTSize(uint64(b.Bytes))))
		}
		fmt.Printf("  Region Dumps : %s\n", strings.Join(parts, ", "))
	}
	for _, w := range bundle.Warnings {
		fmt.Printf("  WARNING      : %s\n", w)
	}

	if bundle.LiveCtx != nil {
		fmt.Println()
		z8.PrintLiveCtx(os.Stdout, bundle.LiveCtx, z8.LiveCtxPrintOpts{
			SectionFilter: section,
			NKDLTail:      nkdlTail,
		})
	}
	if bundle.PTWalk != nil {
		fmt.Println()
		z8.PrintPTWalk(os.Stdout, bundle.PTWalk, z8.PTWalkPrintOpts{})
	}
	if bundle.NKCR != nil {
		fmt.Println()
		z8.PrintCrashRingReport(os.Stdout, bundle.NKCR)
	}
	if bundle.NKDL != nil {
		fmt.Println()
		z8.PrintNKDLReport(os.Stdout, bundle.NKDL, nkdlTail)
	}
	if bundle.NKNC != nil {
		fmt.Println()
		z8.PrintNKNCConfig(os.Stdout, bundle.NKNC, filepath.Join(dir, z8.NKNCFile))
	}
	if bundle.ModLog != "" {
		fmt.Println("\n=== NKNMOD.LOG ===")
		fmt.Println(bundle.ModLog)
	}
	return 0
}
