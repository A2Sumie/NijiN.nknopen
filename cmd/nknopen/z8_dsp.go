// SPDX-License-Identifier: Apache-2.0
// CLI subcommands for Nikon Z 8 (v3.12) EXPEED 7 MIPU/DISP1 interventional
// DSP probe (`nknopen z8 dsp ...`) over NKNPROBE.BIN native PTP / mailbox.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func printZ8DSPUsage() {
	fmt.Print(`nknopen z8 dsp -- Nikon Z 8 (v3.12 / EXPEED 7) interventional MIPU/DISP1 DSP probe

Subcommands:
  z8 dsp status [--json]
      Show live MIPU shadow pointers, hook hit counts, active injections & last observed M2
  z8 dsp arm [--ttl-ms 60000] [--json]
      Install reversible MIPU LUT1/M2 hooks (auto-disarms after TTL or shutdown/standby)
  z8 dsp disarm [--json]
      Restore all saved MIPU shadow/MMIO backups and unhook byte-identically
  z8 dsp inj [--rgb R,G,B] [--m2 a,b,c,d,e,f,g,h,i] [--target lv|still|both] [--ttl-ms 60000] [--no-apply-now] [--also-mmio] [--keep-aux] [--json]
      Inject constant 15-bit RGB LUT1 signal (0..32767, works with lens cap ON) and/or 3x3 M2 override
  z8 dsp clear [--json]
      Clear active LUT1/M2/reg/blk injections and restore saved shadow bytes (keeps hooks armed)
  z8 dsp sample [--w 32] [--h 32] [--wait-vds 3] [--dx 0] [--dy 0] [--json]
      Wait optional VDs and sample DISP1 Unit 1 live NV12 center patch (mean/min/max/std, CSC, live M2)
  z8 dsp dump-mipu [--sel lv-sh|still-sh|lv-mmio|still-mmio|disp1|disp-va] [--out FILE] [--json]
      Stage and pull full 28 KiB MIPU shadow, MIPU MMIO, DISP1 MMIO, or DISP View Assist RAM tables
  z8 dsp patch-regs [--set OFF=VAL[,OFF=VAL...]] [--clear] [--target lv|still|both] [--also-mmio] [--json]
      Apply up to 32 reversible 32-bit MIPU shadow (+ optional MMIO) register perturbations
  z8 dsp patch-blk [--off OFF --hex HEX] [--clear] [--target lv|still|both] [--also-mmio] [--json]
      Apply up to 512 B contiguous reversible MIPU table perturbation (e.g. CPXS, Sec32, CpxsYy, Lut3)
  z8 dsp session
      Persistent single-USB-session NDJSON worker (stdin->stdout) for fast sweeps; auto-disarms on exit
`)
}

func cmdZ8DSP(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8DSPUsage()
		return 0
	}
	switch args[0] {
	case "status":
		return cmdZ8DSPStatus(a, args[1:], autoMaint)
	case "arm":
		return cmdZ8DSPArm(a, args[1:], autoMaint)
	case "disarm":
		return cmdZ8DSPDisarm(a, args[1:], autoMaint)
	case "inj":
		return cmdZ8DSPInj(a, args[1:], autoMaint)
	case "clear":
		return cmdZ8DSPClear(a, args[1:], autoMaint)
	case "sample":
		return cmdZ8DSPSample(a, args[1:], autoMaint)
	case "dump-mipu":
		return cmdZ8DSPDumpMipu(a, args[1:], autoMaint)
	case "patch-regs":
		return cmdZ8DSPPatchRegs(a, args[1:], autoMaint)
	case "patch-blk":
		return cmdZ8DSPPatchBlk(a, args[1:], autoMaint)
	case "session":
		return cmdZ8DSPSession(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 dsp subcommand %q (run 'nknopen z8 dsp help')\n", args[0])
		return 2
	}
}

func printDSPStatusOrJSON(st *z8.DSPStatus, asJSON bool) int {
	if asJSON {
		raw, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintDSPStatus(os.Stdout, st)
	return 0
}

func cmdZ8DSPStatus(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	st, err := cli.DSPStatus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp status failed: %v\n", err)
		return 1
	}
	return printDSPStatusOrJSON(st, *asJSON)
}

func cmdZ8DSPArm(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-arm", flag.ContinueOnError)
	ttlMs := fs.Uint("ttl-ms", uint(z8.NKNDSPDefaultTTLMs), "watchdog auto-disarm TTL in ms (max 300000)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	st, err := cli.DSPArm(uint32(*ttlMs))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp arm failed: %v\n", err)
		return 1
	}
	return printDSPStatusOrJSON(st, *asJSON)
}

func cmdZ8DSPDisarm(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-disarm", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	st, err := cli.DSPDisarm()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp disarm failed: %v\n", err)
		return 1
	}
	return printDSPStatusOrJSON(st, *asJSON)
}

func cmdZ8DSPClear(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-clear", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	st, err := cli.DSPClearInj()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp clear failed: %v\n", err)
		return 1
	}
	return printDSPStatusOrJSON(st, *asJSON)
}

func cmdZ8DSPInj(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-inj", flag.ContinueOnError)
	rgbStr := fs.String("rgb", "", "constant 15-bit LUT1 RGB values R,G,B (0..32767)")
	m2Str := fs.String("m2", "", "9 signed 12-bit M2 coefficients comma-separated")
	tgtStr := fs.String("target", "lv", "target MIPU instance: lv|still|both")
	ttlMs := fs.Uint("ttl-ms", uint(z8.NKNDSPDefaultTTLMs), "watchdog TTL ms")
	noApplyNow := fs.Bool("no-apply-now", false, "hook-only mode (do not write shadow DRAM immediately)")
	alsoMMIO := fs.Bool("also-mmio", false, "also mirror scalar M2 writes directly to MIPU MMIO")
	keepAux := fs.Bool("keep-aux", false, "preserve existing reg/blk overrides")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	tgt, err := z8.ParseDSPTarget(*tgtStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	req := z8.DSPInjReq{
		TargetMask: tgt,
		TTLMs:      uint32(*ttlMs),
	}
	if !*noApplyNow {
		req.Flags |= z8.NKNDSPInjFApplyNow
	}
	if *alsoMMIO {
		req.Flags |= z8.NKNDSPInjFAlsoMMIO
	}
	if *keepAux {
		req.Flags |= z8.NKNDSPInjFKeepAux
	}
	if s := strings.TrimSpace(*rgbStr); s != "" {
		parts := strings.Split(s, ",")
		if len(parts) != 3 {
			fmt.Fprintf(os.Stderr, "invalid --rgb %q (want R,G,B)\n", s)
			return 2
		}
		var vals [3]uint16
		for i, p := range parts {
			v, perr := strconv.ParseUint(strings.TrimSpace(p), 0, 16)
			if perr != nil || v > 32767 {
				fmt.Fprintf(os.Stderr, "invalid --rgb component %q (0..32767)\n", p)
				return 2
			}
			vals[i] = uint16(v)
		}
		req.Lut1R15, req.Lut1G15, req.Lut1B15 = vals[0], vals[1], vals[2]
		req.Flags |= z8.NKNDSPInjFLut1Const
	}
	if s := strings.TrimSpace(*m2Str); s != "" {
		parts := strings.Split(s, ",")
		if len(parts) != 9 {
			fmt.Fprintf(os.Stderr, "invalid --m2 %q (want 9 signed ints)\n", s)
			return 2
		}
		for i, p := range parts {
			v, perr := strconv.ParseInt(strings.TrimSpace(p), 0, 16)
			if perr != nil || v < -2048 || v > 2047 {
				fmt.Fprintf(os.Stderr, "invalid --m2[%d] %q (-2048..2047)\n", i, p)
				return 2
			}
			req.M2[i] = int16(v)
		}
		req.Flags |= z8.NKNDSPInjFM2Ovr
	}
	if (req.Flags & (z8.NKNDSPInjFLut1Const | z8.NKNDSPInjFM2Ovr)) == 0 {
		fmt.Fprintln(os.Stderr, "z8 dsp inj requires --rgb and/or --m2")
		return 2
	}

	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	st, err := cli.DSPSetInj(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp inj failed: %v\n", err)
		return 1
	}
	return printDSPStatusOrJSON(st, *asJSON)
}

func cmdZ8DSPSample(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-sample", flag.ContinueOnError)
	pw := fs.Uint("w", 32, "patch width (4..64, even)")
	ph := fs.Uint("h", 32, "patch height (4..64, even)")
	waitVDs := fs.Uint("wait-vds", 3, "wait N live VD frames before sampling (0..16)")
	dx := fs.Int("dx", 0, "horizontal center offset in percent (-40..40)")
	dy := fs.Int("dy", 0, "vertical center offset in percent (-40..40)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	samp, err := cli.DSPSampleLV(uint32(*pw), uint32(*ph), uint32(*waitVDs), int8(*dx), int8(*dy))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp sample failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(samp, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintDSPSample(os.Stdout, samp)
	return 0
}

func cmdZ8DSPDumpMipu(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-dump-mipu", flag.ContinueOnError)
	selStr := fs.String("sel", "lv-sh", "region: lv-sh|still-sh|lv-mmio|still-mmio|disp1|disp-va")
	outFile := fs.String("out", "", "output binary file path")
	asJSON := fs.Bool("json", false, "output JSON metadata")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sel, err := z8.ParseDSPDumpSel(*selStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	resp, data, err := cli.DSPDumpShadow(sel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp dump-mipu failed: %v\n", err)
		return 1
	}
	if dst := strings.TrimSpace(*outFile); dst != "" {
		if werr := writeFileMkdir(dst, data); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", dst, werr)
			return 1
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fmt.Printf("DSP Dump [%s]: src=%s len=%dB crc32=%s faulted=%v vd=%d\n",
		resp.SelName, resp.SrcVAHex, resp.ByteLen, resp.CRC32Hex, resp.Faulted, resp.VDLo)
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved : %s\n", *outFile)
	}
	return 0
}

func cmdZ8DSPPatchRegs(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-patch-regs", flag.ContinueOnError)
	setStr := fs.String("set", "", "comma-separated OFF=VAL pairs (e.g. 0x3390=0x01000100,0x3394=0x01000100)")
	clear := fs.Bool("clear", false, "clear all reg overrides and restore saved originals")
	tgtStr := fs.String("target", "lv", "target MIPU instance: lv|still|both")
	alsoMMIO := fs.Bool("also-mmio", false, "also mirror writes <0x2000 directly to MIPU MMIO")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tgt, err := z8.ParseDSPTarget(*tgtStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	req := z8.DSPRegPatchReq{
		Flags:      z8.NKNDSPInjFApplyNow,
		TargetMask: tgt,
	}
	if *alsoMMIO {
		req.Flags |= z8.NKNDSPInjFAlsoMMIO
	}
	if !*clear {
		s := strings.TrimSpace(*setStr)
		if s == "" {
			fmt.Fprintln(os.Stderr, "z8 dsp patch-regs requires --set OFF=VAL,... or --clear")
			return 2
		}
		for _, tok := range strings.Split(s, ",") {
			kv := strings.SplitN(strings.TrimSpace(tok), "=", 2)
			if len(kv) != 2 {
				fmt.Fprintf(os.Stderr, "invalid --set token %q (want OFF=VAL)\n", tok)
				return 2
			}
			off, oerr := parseUint64(kv[0])
			val, verr := parseUint64(kv[1])
			if oerr != nil || verr != nil || off > 0xFFFF || val > 0xFFFFFFFF {
				fmt.Fprintf(os.Stderr, "invalid OFF=VAL %q\n", tok)
				return 2
			}
			req.Pairs = append(req.Pairs, z8.DSPRegPair{Off: uint32(off), Val: uint32(val)})
		}
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	st, err := cli.DSPPatchRegs(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp patch-regs failed: %v\n", err)
		return 1
	}
	return printDSPStatusOrJSON(st, *asJSON)
}

func cmdZ8DSPPatchBlk(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-patch-blk", flag.ContinueOnError)
	offStr := fs.String("off", "0", "4B-aligned MIPU shadow offset (0x1500..0x6FFC)")
	hexStr := fs.String("hex", "", "hex bytes to write (4..512 B, multiple of 4)")
	clear := fs.Bool("clear", false, "clear block override and restore saved original bytes")
	tgtStr := fs.String("target", "lv", "target MIPU instance: lv|still|both")
	alsoMMIO := fs.Bool("also-mmio", false, "also mirror writes <0x2000 directly to MIPU MMIO")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tgt, err := z8.ParseDSPTarget(*tgtStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	req := z8.DSPBlkPatchReq{
		Flags:      z8.NKNDSPInjFApplyNow,
		TargetMask: tgt,
	}
	if *alsoMMIO {
		req.Flags |= z8.NKNDSPInjFAlsoMMIO
	}
	if !*clear {
		off, oerr := parseUint64(*offStr)
		if oerr != nil || off > 0xFFFF {
			fmt.Fprintf(os.Stderr, "invalid --off %q\n", *offStr)
			return 2
		}
		cleanHex := strings.ReplaceAll(strings.TrimSpace(*hexStr), " ", "")
		raw, herr := hex.DecodeString(cleanHex)
		if herr != nil || len(raw) == 0 {
			fmt.Fprintf(os.Stderr, "invalid --hex: %v\n", herr)
			return 2
		}
		req.Off = uint16(off)
		req.Data = raw
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	st, err := cli.DSPPatchBlk(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 dsp patch-blk failed: %v\n", err)
		return 1
	}
	return printDSPStatusOrJSON(st, *asJSON)
}

type dspSessReq struct {
	Op         string          `json:"op"`
	TTLMs      uint32          `json:"ttl_ms,omitempty"`
	Target     string          `json:"target,omitempty"`
	RGB        []uint16        `json:"rgb,omitempty"`
	M2         []int16         `json:"m2,omitempty"`
	NoApplyNow bool            `json:"no_apply_now,omitempty"`
	AlsoMMIO   bool            `json:"also_mmio,omitempty"`
	KeepAux    bool            `json:"keep_aux,omitempty"`
	W          uint32          `json:"w,omitempty"`
	H          uint32          `json:"h,omitempty"`
	WaitVDs    uint32          `json:"wait_vds,omitempty"`
	DX         int8            `json:"dx,omitempty"`
	DY         int8            `json:"dy,omitempty"`
	Sel        string          `json:"sel,omitempty"`
	Out        string          `json:"out,omitempty"`
	Pairs      []z8.DSPRegPair `json:"pairs,omitempty"`
	Off        uint16          `json:"off,omitempty"`
	Hex        string          `json:"hex,omitempty"`
	Clear      bool            `json:"clear,omitempty"`
}

type dspSessResp struct {
	OK      bool            `json:"ok"`
	Error   string          `json:"error,omitempty"`
	Status  *z8.DSPStatus   `json:"status,omitempty"`
	Sample  *z8.DSPSample   `json:"sample,omitempty"`
	Dump    *z8.DSPDumpResp `json:"dump,omitempty"`
	DataB64 string          `json:"data_b64,omitempty"`
}

func cmdZ8DSPSession(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-dsp-session", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	armedInSess := false
	defer func() {
		if armedInSess {
			_, _ = cli.DSPDisarm()
		}
	}()

	enc := json.NewEncoder(os.Stdout)
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req dspSessReq
		if jerr := json.Unmarshal([]byte(line), &req); jerr != nil {
			_ = enc.Encode(dspSessResp{OK: false, Error: jerr.Error()})
			continue
		}
		var resp dspSessResp
		switch strings.ToLower(strings.TrimSpace(req.Op)) {
		case "quit", "exit":
			if armedInSess {
				_, _ = cli.DSPDisarm()
				armedInSess = false
			}
			_ = enc.Encode(dspSessResp{OK: true})
			return 0
		case "status":
			st, e := cli.DSPStatus()
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.OK = true
			}
		case "arm":
			st, e := cli.DSPArm(req.TTLMs)
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				armedInSess = true
				resp.OK = true
			}
		case "disarm":
			st, e := cli.DSPDisarm()
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				armedInSess = false
				resp.OK = true
			}
		case "clear":
			st, e := cli.DSPClearInj()
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.OK = true
			}
		case "inj", "inj-sample":
			tgt, e := z8.ParseDSPTarget(req.Target)
			if e != nil {
				resp.Error = e.Error()
				break
			}
			ireq := z8.DSPInjReq{TargetMask: tgt, TTLMs: req.TTLMs}
			if !req.NoApplyNow {
				ireq.Flags |= z8.NKNDSPInjFApplyNow
			}
			if req.AlsoMMIO {
				ireq.Flags |= z8.NKNDSPInjFAlsoMMIO
			}
			if req.KeepAux {
				ireq.Flags |= z8.NKNDSPInjFKeepAux
			}
			if len(req.RGB) == 3 {
				ireq.Lut1R15, ireq.Lut1G15, ireq.Lut1B15 = req.RGB[0], req.RGB[1], req.RGB[2]
				ireq.Flags |= z8.NKNDSPInjFLut1Const
			}
			if len(req.M2) == 9 {
				copy(ireq.M2[:], req.M2)
				ireq.Flags |= z8.NKNDSPInjFM2Ovr
			}
			st, e := cli.DSPSetInj(ireq)
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
				break
			}
			armedInSess = true
			if strings.ToLower(req.Op) == "inj-sample" {
				pw, ph, wvd := req.W, req.H, req.WaitVDs
				if pw == 0 {
					pw = 32
				}
				if ph == 0 {
					ph = 32
				}
				if wvd == 0 {
					wvd = 3
				}
				samp, se := cli.DSPSampleLV(pw, ph, wvd, req.DX, req.DY)
				resp.Sample = samp
				if se != nil {
					resp.Error = se.Error()
					break
				}
			}
			resp.OK = true
		case "sample":
			pw, ph := req.W, req.H
			if pw == 0 {
				pw = 32
			}
			if ph == 0 {
				ph = 32
			}
			samp, e := cli.DSPSampleLV(pw, ph, req.WaitVDs, req.DX, req.DY)
			resp.Sample = samp
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.OK = true
			}
		case "dump-mipu":
			sel, e := z8.ParseDSPDumpSel(req.Sel)
			if e != nil {
				resp.Error = e.Error()
				break
			}
			dr, data, e := cli.DSPDumpShadow(sel)
			resp.Dump = dr
			if e != nil {
				resp.Error = e.Error()
				break
			}
			if req.Out != "" {
				if we := writeFileMkdir(req.Out, data); we != nil {
					resp.Error = we.Error()
					break
				}
			} else {
				resp.DataB64 = base64.StdEncoding.EncodeToString(data)
			}
			resp.OK = true
		case "patch-regs":
			tgt, e := z8.ParseDSPTarget(req.Target)
			if e != nil {
				resp.Error = e.Error()
				break
			}
			flags := z8.NKNDSPInjFApplyNow
			if req.AlsoMMIO {
				flags |= z8.NKNDSPInjFAlsoMMIO
			}
			pairs := req.Pairs
			if req.Clear {
				pairs = nil
			}
			st, e := cli.DSPPatchRegs(z8.DSPRegPatchReq{Flags: flags, TargetMask: tgt, Pairs: pairs})
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.OK = true
			}
		case "patch-blk":
			tgt, e := z8.ParseDSPTarget(req.Target)
			if e != nil {
				resp.Error = e.Error()
				break
			}
			flags := z8.NKNDSPInjFApplyNow
			if req.AlsoMMIO {
				flags |= z8.NKNDSPInjFAlsoMMIO
			}
			var data []byte
			if !req.Clear && req.Hex != "" {
				data, e = hex.DecodeString(strings.ReplaceAll(req.Hex, " ", ""))
				if e != nil {
					resp.Error = e.Error()
					break
				}
			}
			st, e := cli.DSPPatchBlk(z8.DSPBlkPatchReq{Flags: flags, TargetMask: tgt, Off: req.Off, Data: data})
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.OK = true
			}
		default:
			resp.Error = fmt.Sprintf("unknown session op %q", req.Op)
		}
		_ = enc.Encode(resp)
	}
	return 0
}
