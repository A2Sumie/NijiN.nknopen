// SPDX-License-Identifier: Apache-2.0
// Clean-room CLI subcommands for Nikon Z 8 (v3.12) NKNMOD persistent 128 KiB
// compressed diagnostic ring (`z8 cmos dmesg`) and persistent settings
// (`z8 cmos cfg`).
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

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdZ8CMOSDmesg(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-cmos-dmesg", flag.ContinueOnError)
	inFile := fs.String("file", "", "decode an offline NKNDIAG.BIN dump instead of reading from camera")
	rawOut := fs.String("raw-out", "", "save full 128 KiB raw NKDL ring dump (e.g. NKNDIAG.BIN)")
	outFile := fs.String("out", "", "optional decoded JSON output file")
	tailN := fs.Int("tail", 0, "show only the last N decoded events (0 = all)")
	asJSON := fs.Bool("json", false, "output structured JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tailN < 0 {
		fmt.Fprintln(os.Stderr, "--tail must be >= 0")
		return 2
	}

	var rep *z8.NKDLReport
	var err error
	if strings.TrimSpace(*inFile) != "" {
		raw, rerr := os.ReadFile(*inFile)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "read %s failed: %v\n", *inFile, rerr)
			return 1
		}
		rep, err = z8.DecodeNKDLImage(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode NKDL %s failed: %v\n", *inFile, err)
			return 1
		}
		rep.Source = "file:" + *inFile
	} else {
		_, sess, oerr := openSession(a)
		if oerr != nil {
			fmt.Fprintln(os.Stderr, oerr)
			return 1
		}
		defer sess.Close()

		b := &cmds.Builder{}
		cli := z8.NewProbeClientMaint(sess, b, autoMaint)
		rep, err = cli.ReadDiagRing(strings.TrimSpace(*rawOut) != "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cmos dmesg failed: %v\n", err)
			return 1
		}
	}

	if strings.TrimSpace(*rawOut) != "" && len(rep.RawBytes) > 0 {
		if err := writeFileMkdir(*rawOut, rep.RawBytes); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *rawOut, err)
			return 1
		}
	}
	rawJSON, _ := json.MarshalIndent(rep, "", "  ")
	if strings.TrimSpace(*outFile) != "" {
		if err := writeFileMkdir(*outFile, append(rawJSON, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", *outFile, err)
			return 1
		}
	}
	if *asJSON {
		fmt.Println(string(rawJSON))
		return 0
	}
	z8.PrintNKDLReport(os.Stdout, rep, *tailN)
	if strings.TrimSpace(*rawOut) != "" {
		fmt.Printf("  Saved Raw   : %s (%d B)\n", *rawOut, len(rep.RawBytes))
	}
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved JSON  : %s\n", *outFile)
	}
	return 0
}

func cmdZ8CMOSCfg(a *app.App, args []string, autoMaint bool) int {
	// Accept optional leading verb ("status"|"inspect"|"set") before flags.
	verb := ""
	if len(args) > 0 {
		switch strings.ToLower(args[0]) {
		case "inspect", "set", "status":
			verb = strings.ToLower(args[0])
			args = args[1:]
		}
	}

	fs := flag.NewFlagSet("z8-cmos-cfg", flag.ContinueOnError)
	inFile := fs.String("file", "", "NKNMOD.CFG file path to inspect or modify")
	outFile := fs.String("out", "", "output path for modified/initialized NKNMOD.CFG (defaults to --file)")
	initNew := fs.Bool("init", false, "create a fresh default NKNC v1 config (auto_load_probe=1)")
	var sets stringListFlag
	fs.Var(&sets, "set", "set key=val (repeatable, e.g. --set auto_load_probe=1 --set ettr.fec=-2)")
	asJSON := fs.Bool("json", false, "output structured JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Allow trailing positional file path (e.g. `z8 cmos cfg inspect NKNMOD.CFG`).
	pos := fs.Args()
	if *inFile == "" && len(pos) == 1 {
		*inFile = pos[0]
		pos = nil
	}
	if len(pos) > 0 {
		fmt.Fprintln(os.Stderr, "usage: nknopen z8 cmos cfg [status|inspect|set] [--file NKNMOD.CFG] [--init] [--set key=val ...] [--out PATH] [--json]")
		return 2
	}

	// Live camera status mode when no file / --init / --set is requested.
	if verb == "status" || (*inFile == "" && !*initNew && len(sets) == 0 && strings.TrimSpace(*outFile) == "") {
		_, sess, err := openSession(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer sess.Close()

		b := &cmds.Builder{}
		cli := z8.NewProbeClientMaint(sess, b, autoMaint)
		st, err := cli.ReadStatus()
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cmos cfg status failed: %v\n", err)
			return 1
		}
		if *asJSON {
			raw, _ := json.MarshalIndent(map[string]any{
				"cfg_loaded":      st.CfgLoaded,
				"auto_load_probe": st.AutoLoadProbe,
				"warm_resumed":    st.WarmResumed,
				"cfg_flags":       st.Mailbox.CfgFlags,
				"nkdl_boot_gen":   st.NKDLBootGen,
				"diag_ring_va":    st.DiagRingVAHex,
				"diag_ring_size":  st.DiagRingSize,
			}, "", "  ")
			fmt.Println(string(raw))
			return 0
		}
		fmt.Printf("Nikon Z 8 NKNMOD Live Config Flags\n")
		fmt.Printf("  NKNC Loaded     : %v\n", st.CfgLoaded)
		fmt.Printf("  Auto-Load Probe : %v\n", st.AutoLoadProbe)
		fmt.Printf("  Warm-Resumed    : %v\n", st.WarmResumed)
		fmt.Printf("  NKDL Boot Gen   : %d (ring=%s %d B)\n", st.NKDLBootGen, st.DiagRingVAHex, st.DiagRingSize)
		return 0
	}

	var cfg *z8.NKNCConfig
	var err error
	if *initNew {
		cfg = z8.NewDefaultNKNCConfig()
	} else {
		if strings.TrimSpace(*inFile) == "" {
			fmt.Fprintln(os.Stderr, "z8 cmos cfg requires --file NKNMOD.CFG (or --init)")
			return 2
		}
		cfg, err = z8.LoadNKNCFile(*inFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 cmos cfg load failed: %v\n", err)
			return 1
		}
	}

	for _, kv := range sets {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			fmt.Fprintf(os.Stderr, "invalid --set %q (want key=val)\n", kv)
			return 2
		}
		if err := cfg.SetNKNCKey(parts[0], parts[1]); err != nil {
			fmt.Fprintf(os.Stderr, "invalid --set %q: %v\n", kv, err)
			return 2
		}
	}

	dest := strings.TrimSpace(*outFile)
	if dest == "" && (*initNew || len(sets) > 0) {
		dest = strings.TrimSpace(*inFile)
	}
	if *initNew || len(sets) > 0 || strings.TrimSpace(*outFile) != "" {
		if dest == "" {
			fmt.Fprintln(os.Stderr, "z8 cmos cfg --init/--set requires --out PATH or --file PATH")
			return 2
		}
		if err := writeFileMkdir(dest, z8.EncodeNKNC(cfg.Body)); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", dest, err)
			return 1
		}
	}

	if *asJSON {
		raw, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	src := *inFile
	if dest != "" {
		src = dest
	}
	z8.PrintNKNCConfig(os.Stdout, cfg, src)
	if dest != "" {
		fmt.Printf("  Saved NKNC   : %s (%d B, crc32=%s)\n", dest, int(z8.NKNCHdrSize)+int(cfg.BodyLen), cfg.CRC32Hex)
	}
	return 0
}
