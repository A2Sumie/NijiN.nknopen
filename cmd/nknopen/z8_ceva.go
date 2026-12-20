// SPDX-License-Identifier: Apache-2.0
// CLI subcommands for Nikon Z 8 (v3.12 / EXPEED 7) 5-coprocessor dynamic probe
// (`nknopen z8 ceva ...`) over NKNPROBE.BIN native PTP / mailbox.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/z8"
)

func printZ8CEVAUsage() {
	fmt.Print(`nknopen z8 ceva -- Nikon Z 8 (v3.12 / EXPEED 7) CEVA-XM6 / NeuPro-S / IPU / TL4 probe

Subcommands:
  z8 ceva status [--json]
      Live snapshot across all 5 coprocessors (DSP#0 XM6_SEN, DSP#1 XM6_CV, DSP#2 NP2K, IPU/PCNNP, TL4)
  z8 ceva sniff-arm [--hooks all|bdsp|ipu|tl4|bdsp,ipu] [--ttl-ms 60000] [--json]
      Install reversible 1-word RPC sniffer hooks (auto-disarms after TTL or shutdown/standby)
  z8 ceva sniff-disarm [--json]
      Drain in-flight calls and roll back all CEVA/IPU/TL4 sniffer hooks byte-identically
  z8 ceva sniff-read [--since 0] [--reset] [--out FILE] [--json]
      Pull CRC-verified CEVR ring trace records with symbolic BDsp/IPU/TL4 names & 64B param snapshots
  z8 ceva exec --target bdsp|tl4|ipu [--unit 0] [--func 0] [--prio 0] [--param-size 0xa8]
               [--timeout-ms 2000] [--skip-check] --in-pa HEX [--out-pa HEX]
               [--in-clean N] [--out-inv N] [--extra-clean-pa HEX --extra-clean-len N]
               [--extra-inv-pa HEX --extra-inv-len N] [--json]
      Invoke BDspService_ExecuteSync, TL4_svc_exec_sync, or IPUS async->sync on ident Bank-A/B buffers
  z8 ceva dump --sel bdsp-cbs|np2k-data|np2k-ftab|kran-time|ipu-state|ipu-out|tl4-state|bus-wins|np2k-m1|np2k-m2|ipu-models
               [--max-bytes 0] [--out FILE] [--json]
      Stage and pull coprocessor control blocks, runtime states, bus tables, or live AI models (auto-paged)
  z8 ceva session
      Persistent single-USB-session NDJSON worker (status/sniff-*/exec/dump/mem-read/mem-write); auto-disarms on exit
`)
}

func cmdZ8CEVA(a *app.App, args []string, autoMaint bool) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8CEVAUsage()
		return 0
	}
	switch args[0] {
	case "status":
		return cmdZ8CEVAStatus(a, args[1:], autoMaint)
	case "sniff-arm":
		return cmdZ8CEVASniffArm(a, args[1:], autoMaint)
	case "sniff-disarm":
		return cmdZ8CEVASniffDisarm(a, args[1:], autoMaint)
	case "sniff-read":
		return cmdZ8CEVASniffRead(a, args[1:], autoMaint)
	case "exec":
		return cmdZ8CEVAExec(a, args[1:], autoMaint)
	case "dump":
		return cmdZ8CEVADump(a, args[1:], autoMaint)
	case "session":
		return cmdZ8CEVASession(a, args[1:], autoMaint)
	default:
		fmt.Fprintf(os.Stderr, "unknown z8 ceva subcommand %q (run 'nknopen z8 ceva help')\n", args[0])
		return 2
	}
}

func printCEVAStatusOrJSON(st *z8.CEVAStatus, asJSON bool) int {
	if asJSON {
		raw, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintCEVAStatus(os.Stdout, st)
	return 0
}

func cmdZ8CEVAStatus(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ceva-status", flag.ContinueOnError)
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
	st, err := cli.CEVAStatus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ceva status failed: %v\n", err)
		return 1
	}
	return printCEVAStatusOrJSON(st, *asJSON)
}

func cmdZ8CEVASniffArm(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ceva-sniff-arm", flag.ContinueOnError)
	hooksStr := fs.String("hooks", "all", "hook mask: all|bdsp|ipu|tl4 (comma-separated)")
	ttlMs := fs.Uint("ttl-ms", uint(z8.NKNCEVADefaultTTLMs), "watchdog auto-disarm TTL ms (max 300000)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	mask, err := z8.ParseCEVAHookMask(*hooksStr)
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
	st, err := cli.CEVASniffArm(mask, uint32(*ttlMs))
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ceva sniff-arm failed: %v\n", err)
		return 1
	}
	return printCEVAStatusOrJSON(st, *asJSON)
}

func cmdZ8CEVASniffDisarm(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ceva-sniff-disarm", flag.ContinueOnError)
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
	st, err := cli.CEVASniffDisarm()
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ceva sniff-disarm failed: %v\n", err)
		return 1
	}
	return printCEVAStatusOrJSON(st, *asJSON)
}

func cmdZ8CEVASniffRead(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ceva-sniff-read", flag.ContinueOnError)
	since := fs.Uint("since", 0, "first sequence number to return (0=oldest)")
	reset := fs.Bool("reset", false, "reset ring head/dropped after reading")
	outFile := fs.String("out", "", "optional file to save raw CEVR binary blob")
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
	dump, raw, err := cli.CEVASniffRead(uint32(*since), *reset)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ceva sniff-read failed: %v\n", err)
		return 1
	}
	if dst := strings.TrimSpace(*outFile); dst != "" {
		if werr := writeFileMkdir(dst, raw); werr != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", dst, werr)
			return 1
		}
	}
	if *asJSON {
		js, _ := json.MarshalIndent(dump, "", "  ")
		fmt.Println(string(js))
		return 0
	}
	z8.PrintCEVARecords(os.Stdout, dump)
	return 0
}

func cmdZ8CEVAExec(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ceva-exec", flag.ContinueOnError)
	tgtStr := fs.String("target", "", "target coprocessor: bdsp|tl4|ipu")
	unitID := fs.Uint("unit", 0, "dsp_id (0..2) / tl4 ch / ipu slot")
	funcStr := fs.String("func", "0", "BDsp func_id / IPU msg_id / TL4 ch (dec or 0xHEX)")
	prio := fs.Uint("prio", 0, "BDsp priority (0 or 1)")
	paramSize := fs.String("param-size", "0", "IPU descriptor size (e.g. 0xa8)")
	timeoutMs := fs.Uint("timeout-ms", 2000, "IPU wait timeout ms (max 5000)")
	skipCheck := fs.Bool("skip-check", false, "IPU: skip model-loaded check")
	inPAStr := fs.String("in-pa", "0", "ident Bank-A/B in_param_pa (hex)")
	outPAStr := fs.String("out-pa", "0", "ident Bank-A/B out_param_pa (hex)")
	inClean := fs.Uint("in-clean", 0, "DC CIVAC bytes before call on in-pa")
	outInv := fs.Uint("out-inv", 0, "DC IVAC bytes after call on out-pa")
	extraCleanPAStr := fs.String("extra-clean-pa", "0", "optional ident PA to clean before call")
	extraCleanLen := fs.Uint("extra-clean-len", 0, "bytes to clean at extra-clean-pa")
	extraInvPAStr := fs.String("extra-inv-pa", "0", "optional ident PA to invalidate after call")
	extraInvLen := fs.Uint("extra-inv-len", 0, "bytes to invalidate at extra-inv-pa")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tgt, err := z8.ParseCEVAExecTarget(*tgtStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fnVal, e1 := parseUint64(*funcStr)
	pszVal, e2 := parseUint64(*paramSize)
	inPA, e3 := parseUint64(*inPAStr)
	outPA, e4 := parseUint64(*outPAStr)
	ecPA, e5 := parseUint64(*extraCleanPAStr)
	eiPA, e6 := parseUint64(*extraInvPAStr)
	for _, e := range []error{e1, e2, e3, e4, e5, e6} {
		if e != nil {
			fmt.Fprintf(os.Stderr, "invalid numeric flag: %v\n", e)
			return 2
		}
	}
	req := z8.CEVAExecReq{
		Target:        tgt,
		UnitID:        uint32(*unitID),
		FuncOrMsg:     uint32(fnVal),
		Prio:          uint32(*prio),
		ParamSize:     uint32(pszVal),
		TimeoutMs:     uint32(*timeoutMs),
		InParamPA:     inPA,
		OutParamPA:    outPA,
		InCleanLen:    uint32(*inClean),
		OutInvLen:     uint32(*outInv),
		ExtraCleanLen: uint32(*extraCleanLen),
		ExtraInvLen:   uint32(*extraInvLen),
		ExtraCleanPA:  ecPA,
		ExtraInvPA:    eiPA,
	}
	if *skipCheck {
		req.Flags |= z8.NKNCEVAExecFSkipCheck
	}
	_, sess, err := openSession(a)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer sess.Close()
	cli := z8.NewProbeClientMaint(sess, &cmds.Builder{}, autoMaint)
	resp, err := cli.CEVAExecSync(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ceva exec failed: %v\n", err)
		return 1
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	z8.PrintCEVAExecResp(os.Stdout, resp)
	return 0
}

func cmdZ8CEVADump(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ceva-dump", flag.ContinueOnError)
	selStr := fs.String("sel", "bdsp-cbs", "region selector (bdsp-cbs|np2k-data|np2k-ftab|kran-time|ipu-state|ipu-out|tl4-state|bus-wins|np2k-m1|np2k-m2|ipu-models)")
	maxBytes := fs.Uint("max-bytes", 0, "optional cap on bytes to dump (0=full)")
	outFile := fs.String("out", "", "output binary file path")
	asJSON := fs.Bool("json", false, "output JSON metadata")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sel, err := z8.ParseCEVADumpSel(*selStr)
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
	var prog *os.File
	if !*asJSON {
		prog = os.Stderr
	}
	resp, data, err := cli.CEVADumpMem(sel, uint32(*maxBytes), prog)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 ceva dump failed: %v\n", err)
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
	fmt.Printf("CEVA Dump [%s]: src=%s len=%d/%dB crc32=%s faulted=%v\n",
		resp.SelName, resp.SrcVAHex, resp.ByteLen, resp.TotalSize, resp.CRC32Hex, resp.Faulted)
	if strings.TrimSpace(*outFile) != "" {
		fmt.Printf("  Saved : %s\n", *outFile)
	}
	return 0
}

type cevaSessReq struct {
	Op       string          `json:"op"`
	Hooks    string          `json:"hooks,omitempty"`
	TTLMs    uint32          `json:"ttl_ms,omitempty"`
	Since    uint32          `json:"since,omitempty"`
	Reset    bool            `json:"reset,omitempty"`
	Sel      string          `json:"sel,omitempty"`
	MaxBytes uint32          `json:"max_bytes,omitempty"`
	Out      string          `json:"out,omitempty"`
	Exec     *z8.CEVAExecReq `json:"exec,omitempty"`
	VA       uint64          `json:"va,omitempty"`
	Len      uint32          `json:"len,omitempty"`
	DataB64  string          `json:"data_b64,omitempty"`
}

type cevaSessResp struct {
	OK      bool             `json:"ok"`
	Error   string           `json:"error,omitempty"`
	Status  *z8.CEVAStatus   `json:"status,omitempty"`
	Ring    *z8.CEVARingDump `json:"ring,omitempty"`
	Exec    *z8.CEVAExecResp `json:"exec,omitempty"`
	Dump    *z8.CEVADumpResp `json:"dump,omitempty"`
	DataB64 string           `json:"data_b64,omitempty"`
}

func cmdZ8CEVASession(a *app.App, args []string, autoMaint bool) int {
	fs := flag.NewFlagSet("z8-ceva-session", flag.ContinueOnError)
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
			_, _ = cli.CEVASniffDisarm()
		}
	}()

	enc := json.NewEncoder(os.Stdout)
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req cevaSessReq
		if jerr := json.Unmarshal([]byte(line), &req); jerr != nil {
			_ = enc.Encode(cevaSessResp{OK: false, Error: jerr.Error()})
			continue
		}
		var resp cevaSessResp
		switch strings.ToLower(strings.TrimSpace(req.Op)) {
		case "quit", "exit":
			if armedInSess {
				_, _ = cli.CEVASniffDisarm()
				armedInSess = false
			}
			_ = enc.Encode(cevaSessResp{OK: true})
			return 0
		case "status":
			st, e := cli.CEVAStatus()
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.OK = true
			}
		case "sniff-arm":
			mask, e := z8.ParseCEVAHookMask(req.Hooks)
			if e != nil {
				resp.Error = e.Error()
				break
			}
			st, e := cli.CEVASniffArm(mask, req.TTLMs)
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				armedInSess = true
				resp.OK = true
			}
		case "sniff-disarm":
			st, e := cli.CEVASniffDisarm()
			resp.Status = st
			if e != nil {
				resp.Error = e.Error()
			} else {
				armedInSess = false
				resp.OK = true
			}
		case "sniff-read":
			rd, raw, e := cli.CEVASniffRead(req.Since, req.Reset)
			resp.Ring = rd
			if e != nil {
				resp.Error = e.Error()
				break
			}
			if req.Out != "" {
				if we := writeFileMkdir(req.Out, raw); we != nil {
					resp.Error = we.Error()
					break
				}
			}
			resp.OK = true
		case "exec":
			if req.Exec == nil {
				resp.Error = "exec op requires 'exec' object"
				break
			}
			er, e := cli.CEVAExecSync(*req.Exec)
			resp.Exec = er
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.OK = true
			}
		case "dump":
			sel, e := z8.ParseCEVADumpSel(req.Sel)
			if e != nil {
				resp.Error = e.Error()
				break
			}
			dr, data, e := cli.CEVADumpMem(sel, req.MaxBytes, nil)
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
		case "mem-read":
			res, e := cli.ProbeRead64(req.VA, req.Len, z8.NKNMemFlagDCacheClnInv)
			if e != nil {
				resp.Error = e.Error()
			} else {
				resp.DataB64 = base64.StdEncoding.EncodeToString(res.Data)
				resp.OK = true
			}
		case "mem-write":
			data, e := base64.StdEncoding.DecodeString(req.DataB64)
			if e != nil {
				resp.Error = e.Error()
				break
			}
			if _, e := cli.NativeMemWriteEx(req.VA, data, z8.NKNMemFlagAllowDRAM|z8.NKNMemFlagDCacheClnInv); e != nil {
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
