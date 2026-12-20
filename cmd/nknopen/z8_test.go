// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/app"
	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
	"nknopen/internal/z8"
)

func TestZ8RawPullAndDGOPairCLIValidation(t *testing.T) {
	a := app.New(app.DefaultConfig())
	a.Cfg.Transport = "sim"
	a.ConfirmOverride = true

	// raw-pull flag validation (fail fast before transport)
	if rc := cmdZ8(a, []string{"raw-pull", "--slot", "1"}, true); rc != 2 {
		t.Fatalf("raw-pull --slot 1 = %d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"raw-pull", "--slot", "3", "--mode", "2"}, true); rc != 2 {
		t.Fatalf("raw-pull --mode 2 = %d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"raw-pull", "--slot", "3", "--chunk", "0"}, true); rc != 2 {
		t.Fatalf("raw-pull --chunk 0 = %d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"raw-pull", "--roi", "0,0,16,16", "--sdram-nef"}, true); rc != 2 {
		t.Fatalf("raw-pull --roi + --sdram-nef = %d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"raw-pull", "--roi", "bad"}, true); rc != 2 {
		t.Fatalf("raw-pull --roi bad = %d, want 2", rc)
	}

	// dgo-pair flag validation (fail fast before transport)
	if rc := cmdZ8(a, []string{"dgo-pair", "--schedule", "invalid"}, true); rc != 2 {
		t.Fatalf("dgo-pair --schedule invalid = %d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"dgo-pair", "--slot", "5"}, true); rc != 2 {
		t.Fatalf("dgo-pair --slot 5 = %d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"dgo-pair", "--l1-slot", "4"}, true); rc != 2 {
		t.Fatalf("dgo-pair --l1-slot 4 = %d, want 2", rc)
	}

	// dgo-status against simulated Z8 camera succeeds end-to-end and writes JSON.
	outJSON := filepath.Join(t.TempDir(), "dgo_status.json")
	if rc := cmdZ8(a, []string{"dgo-status", "--json", "--out", outJSON}, true); rc != 0 {
		t.Fatalf("dgo-status on sim transport = %d, want 0", rc)
	}
	raw, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("dgo-status output missing: %v", err)
	}
	txt := string(raw)
	for _, want := range []string{"sz_info_mirror_base_hex", "ctx_ppc_q12", "ppc_bias_status"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("dgo-status JSON missing %q:\n%s", want, txt)
		}
	}
}

func TestZ8UsageIncludesNewCommandsAndPreservesRedline(t *testing.T) {
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	printZ8Usage()
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ := io.ReadAll(r)
	_ = r.Close()
	usage := string(outBytes)

	for _, want := range []string{"z8 dump-safe", "z8 errlog [--keep-awake]", "z8 assertlog [--keep-awake]", "z8 usb-rec [status|bitrate-check|disarm]", "z8 raw-pull", "z8 dgo-status", "z8 dgo-pair", "z8 dgo-single", "z8 region-read", "z8 region-set --dest JP|CN", "z8 cam status|set|shoot|burst|af|liveview", "z8 mod inspect|stage", "NOT IMX609 SPI"} {
		if !strings.Contains(usage, want) {
			t.Fatalf("z8 usage missing %q", want)
		}
	}
	// Public redline guard: zero leakage of the 4 prohibited features (language mod, serial write, shutter write, log clear).
	low := strings.ToLower(usage)
	for _, banned := range []string{"0xf007", "0xf02e", "0xf047", "0xf049", "0xf04b", "0xf04d", "0xfd80", "0xfdc1", "set-shutter", "clear-errlog", "clear-sysclog", "lang-unlock", "unlock-lang", "set-serial", "write-serial"} {
		if strings.Contains(low, banned) {
			t.Fatalf("z8 usage leaked restricted token %q", banned)
		}
	}
}

func TestZ8CamCLIValidationAndUsage(t *testing.T) {
	a := app.New(app.DefaultConfig())
	a.Cfg.Transport = "sim"
	a.ConfirmOverride = true

	// Validate bad args fail fast with exit code 2 before transport.
	badCmds := [][]string{
		{"cam", "unknown"},
		{"cam", "set"},
		{"cam", "set", "--mode", "X"},
		{"cam", "set", "--iso", "10"},
		{"cam", "set", "--shutter", "bad"},
		{"cam", "set", "--vr", "turbo"},
		{"cam", "set", "--subject", "alien"},
		{"cam", "set", "--cl-fps", "7"},
		{"cam", "set", "--ch-fps", "18"},
		{"cam", "shoot", "--media", "usb"},
		{"cam", "burst", "--drive", "C999"},
		{"cam", "burst", "--media", "disk"},
		{"cam", "af"},
		{"cam", "af", "--mf-near", "40000"},
		{"cam", "af", "--area", "bad"},
		{"cam", "liveview"},
	}
	for _, argv := range badCmds {
		if rc := cmdZ8(a, argv, true); rc != 2 {
			t.Fatalf("cmdZ8(%v) = %d, want 2", argv, rc)
		}
	}

	// Verify z8 cam help prints cleanly and preserves the 5-item public redline.
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc := cmdZ8(a, []string{"cam", "help"}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("z8 cam help rc=%d, want 0", rc)
	}
	help := string(outBytes)
	for _, want := range []string{"z8 cam status", "z8 cam set", "z8 cam shoot", "z8 cam burst", "z8 cam af", "z8 cam liveview"} {
		if !strings.Contains(help, want) {
			t.Fatalf("z8 cam help missing %q", want)
		}
	}
	low := strings.ToLower(help)
	for _, banned := range []string{"0xf007", "0xf02e", "0xf047", "0xf049", "0xf04b", "0xf04d", "0xfd80", "0xfdc1", "set-shutter", "clear-errlog", "clear-sysclog", "lang-unlock", "unlock-lang", "set-serial", "write-serial"} {
		if strings.Contains(low, banned) {
			t.Fatalf("z8 cam help leaked restricted token %q", banned)
		}
	}
}

func TestZ8PublicRegionCLI(t *testing.T) {
	a := app.New(app.DefaultConfig())
	a.Cfg.Transport = "sim"
	a.ConfirmOverride = true

	// Reject non-JP/CN destinations and invalid flag combinations fast (exit 2).
	for _, argv := range [][]string{
		{"region-set"},
		{"region-set", "--dest", "EU"},
		{"region-set", "--dest", "US"},
		{"region-set", "--dest", "KR"},
		{"region-set", "--dest", "0x04"},
		{"region-set", "--dest", "JP", "--wireless", "0x00"},
		{"region-set", "--dest", "JP", "--wireless", "0x03", "--match-wireless"},
	} {
		if rc := cmdZ8(a, argv, true); rc != 2 {
			t.Fatalf("cmdZ8(%v) = %d, want 2", argv, rc)
		}
	}

	// z8 region-read --json on sim transport succeeds and returns valid JSON without language-unlock fields.
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc := cmdZ8(a, []string{"region-read", "--json"}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("z8 region-read --json rc=%d, want 0", rc)
	}
	var st z8RegionStatusJSON
	if err := json.Unmarshal(outBytes, &st); err != nil {
		t.Fatalf("parse region-read JSON: %v\n%s", err, string(outBytes))
	}
	if st.DestinationCode != "0x09" || st.DestinationShort != "CN" || st.WirelessCode != "0x19" || !st.PublicSwitchable {
		t.Fatalf("unexpected initial region status: %+v", st)
	}
	if strings.Contains(strings.ToLower(string(outBytes)), "lang") {
		t.Fatalf("region-read JSON leaked language field: %s", string(outBytes))
	}

	// z8 region-set --dest JP and --dest CN --match-wireless succeed on sim transport.
	if rc := cmdZ8(a, []string{"region-set", "--dest", "JP"}, true); rc != 0 {
		t.Fatalf("z8 region-set --dest JP rc=%d, want 0", rc)
	}
	if rc := cmdZ8(a, []string{"region-set", "--dest", "CN", "--match-wireless"}, true); rc != 0 {
		t.Fatalf("z8 region-set --dest CN --match-wireless rc=%d, want 0", rc)
	}
}

func TestZ8DGOSingleCLIValidation(t *testing.T) {
	a := app.New(app.DefaultConfig())
	a.Cfg.Transport = "sim"
	a.ConfirmOverride = true

	if rc := cmdZ8(a, []string{"dgo-single", "help"}, true); rc != 0 {
		t.Fatalf("dgo-single help rc=%d, want 0", rc)
	}
	for _, argv := range [][]string{
		{"dgo-single"},
		{"dgo-single", "--inspect", "--probe"},
		{"dgo-single", "--probe", "--profile", "equal-port"},                         // missing --experimental
		{"dgo-single", "--probe", "--experimental", "--profile", "bogus"},            // bad profile
		{"dgo-single", "--probe", "--experimental", "--profile", "custom"},           // missing --reg-patch
		{"dgo-single", "--probe", "--experimental", "--profile", "custom", "--reg-patch", "bad"},
		{"dgo-single", "--probe", "--experimental", "--profile", "equal-port", "--slot", "1"},
	} {
		if rc := cmdZ8(a, argv, true); rc != 2 {
			t.Fatalf("cmdZ8(%v) = %d, want 2", argv, rc)
		}
	}
}

func TestZ8ModCLIInspectAndStage(t *testing.T) {
	a := app.New(app.DefaultConfig())
	dir := t.TempDir()
	cardDir := t.TempDir()

	payload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 16)
	good, err := z8.BuildNKNMod(payload, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNMod: %v", err)
	}
	goodPath := filepath.Join(dir, "NKNMOD.BIN")
	if err := os.WriteFile(goodPath, good, 0o644); err != nil {
		t.Fatalf("write good: %v", err)
	}
	bad := append([]byte(nil), good...)
	bad[z8.NKNModHeaderSize] ^= 0xFF
	badPath := filepath.Join(dir, "BAD.BIN")
	if err := os.WriteFile(badPath, bad, 0o644); err != nil {
		t.Fatalf("write bad: %v", err)
	}

	// Valid inspect (trailing --json flag order supported too)
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc := cmdZ8(a, []string{"mod", "inspect", goodPath, "--json"}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("z8 mod inspect valid rc=%d, want 0", rc)
	}
	var info z8.NKNModInfo
	if err := json.Unmarshal(outBytes, &info); err != nil || !info.Valid || !info.CRCMatch {
		t.Fatalf("z8 mod inspect JSON mismatch: err=%v info=%+v", err, info)
	}

	// Corrupt inspect returns exit 1
	if rc := cmdZ8(a, []string{"mod", "inspect", badPath}, true); rc != 1 {
		t.Fatalf("z8 mod inspect corrupt rc=%d, want 1", rc)
	}

	// Valid stage succeeds and writes cardDir/NKNMOD/NKNMOD.BIN (keeping card root clean)
	if rc := cmdZ8(a, []string{"mod", "stage", "--card", cardDir, goodPath}, true); rc != 0 {
		t.Fatalf("z8 mod stage valid rc=%d, want 0", rc)
	}
	if _, err := os.Stat(filepath.Join(cardDir, z8.CardParentDir, z8.NKNModFileName)); err != nil {
		t.Fatalf("staged NKNMOD/NKNMOD.BIN missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cardDir, z8.NKNModFileName)); !os.IsNotExist(err) {
		t.Fatalf("unexpected NKNMOD.BIN clutter at card root")
	}

	// Corrupt stage fails (rc=1) and missing --card returns rc=2
	cleanCard := t.TempDir()
	if rc := cmdZ8(a, []string{"mod", "stage", "--card", cleanCard, badPath}, true); rc != 1 {
		t.Fatalf("z8 mod stage corrupt rc=%d, want 1", rc)
	}
	if rc := cmdZ8(a, []string{"mod", "stage", goodPath}, true); rc != 2 {
		t.Fatalf("z8 mod stage without --card rc=%d, want 2", rc)
	}

	// z8 mod help includes push and preserves redline
	origOut = os.Stdout
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc = cmdZ8(a, []string{"mod", "help"}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ = io.ReadAll(r)
	_ = r.Close()
	if rc != 0 || !strings.Contains(string(outBytes), "z8 mod push") {
		t.Fatalf("z8 mod help missing push: rc=%d out=%s", rc, string(outBytes))
	}

	// z8 mod push validation: missing arg / bad slot -> exit 2; corrupt file rejected before USB -> exit 1
	if rc := cmdZ8(a, []string{"mod", "push"}, true); rc != 2 {
		t.Fatalf("z8 mod push missing arg rc=%d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"mod", "push", "--slot", "C", goodPath}, true); rc != 2 {
		t.Fatalf("z8 mod push bad --slot rc=%d, want 2", rc)
	}
	if rc := cmdZ8(a, []string{"mod", "push", badPath}, true); rc != 1 {
		t.Fatalf("z8 mod push corrupt file rc=%d, want 1", rc)
	}
	// Pre-USB validation for z8 probe push, z8 ext push, z8 model push, and z8 card-prep alias
	if rc := cmdZ8(a, []string{"probe", "push", badPath}, true); rc != 1 {
		t.Fatalf("z8 probe push corrupt file rc=%d, want 1", rc)
	}
	if rc := cmdZ8(a, []string{"ext", "push", badPath}, true); rc != 1 {
		t.Fatalf("z8 ext push invalid file rc=%d, want 1", rc)
	}
	if rc := cmdZ8(a, []string{"model", "push", badPath}, true); rc != 1 {
		t.Fatalf("z8 model push invalid file rc=%d, want 1", rc)
	}
	if rc := cmdZ8(a, []string{"card-prep", "help"}, true); rc != 0 {
		t.Fatalf("z8 card-prep help rc=%d, want 0", rc)
	}
}

func TestZ8CMOSCLIValidationAndRedline(t *testing.T) {
	a := app.New(app.DefaultConfig())
	a.Cfg.Transport = "sim"
	a.ConfirmOverride = true

	// Help prints cleanly and obeys public redline (zero restricted tokens).
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc := cmdZ8(a, []string{"cmos", "help"}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("z8 cmos help rc=%d, want 0", rc)
	}
	help := string(outBytes)
	for _, want := range []string{
		"z8 cmos status", "z8 cmos load-probe", "z8 cmos unload-probe",
		"z8 cmos spi8-sniff", "z8 cmos spi8-read", "z8 cmos spi8-write",
		"z8 cmos spi8-restore", "z8 cmos spi8-sweep", "z8 cmos spi8-dump",
		"z8 cmos dgo-probe", "z8 cmos dgo-single-scan",
		"z8 cmos timing-audit", "z8 cmos timing-probe",
		"z8 cmos mmio-read", "z8 cmos mmio-write", "z8 cmos mmio-scan",
		"z8 cmos mem-read", "z8 cmos mem-write", "z8 cmos audit",
		"z8 cmos health", "z8 cmos crash-log", "z8 cmos diag-bundle",
		"z8 cmos highpage-probe",
		"z8 cmos snapshot", "z8 cmos acm-enter", "z8 cmos acm-console",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("z8 cmos help missing %q", want)
		}
	}
	low := strings.ToLower(help)
	for _, banned := range []string{"0xf007", "0xf02e", "0xf047", "0xf049", "0xf04b", "0xf04d", "0xfd80", "0xfdc1", "set-shutter", "clear-errlog", "clear-sysclog", "lang-unlock", "set-serial"} {
		if strings.Contains(low, banned) {
			t.Fatalf("z8 cmos help leaked restricted token %q", banned)
		}
	}

	// Invalid CLI flags fail fast with exit code 2 before touching transport.
	badCmds := [][]string{
		{"cmos", "unknown"},
		{"cmos", "spi8-sniff", "--duration", "0s"},
		{"cmos", "spi8-read"},
		{"cmos", "spi8-read", "--reg", "0x10000"},
		{"cmos", "spi8-write", "--reg", "0x0084"},
		{"cmos", "spi8-write", "--reg", "0x0084", "--val", "0x1ff"},
		{"cmos", "spi8-restore", "--reg", "0x10000"},
		{"cmos", "spi8-sweep", "--reg", "0x0084"},
		{"cmos", "spi8-sweep", "--reg", "0x0084", "--vals", "0x00", "--capture-mode", "bogus"},
		{"cmos", "spi8-sweep", "--reg", "0x0084", "--vals", "0x00", "--capture-mode", "l1-bayer", "--slot", "1"},
		{"cmos", "mmio-read"},
		{"cmos", "mmio-read", "--addr", "0x15080001"},
		{"cmos", "mmio-write", "--addr", "0x15080000"},
		{"cmos", "mmio-scan"},
		{"cmos", "mmio-scan", "--start", "0x15080000", "--len", "0x100", "--step", "3"},
		{"cmos", "acm-enter", "--grace-ms", "5000"},
		{"cmos", "acm-console", "--baud", "0"},
		{"cmos", "spi8-dump", "--start", "0x10000"},
		{"cmos", "spi8-dump", "--start", "0xff00", "--len", "0x200"},
		{"cmos", "dgo-single-scan", "--profile", "bogus"},
		{"cmos", "dgo-single-scan", "--profile", "custom"},
		{"cmos", "dgo-single-scan", "--profile", "custom", "--regs", "0x0000:0x01"},
		{"cmos", "dgo-single-scan", "--ttl-vds", "61"},
		{"cmos", "dgo-single-scan", "--capture-mode", "bogus"},
		{"cmos", "timing-audit", "--frames", "0"},
		{"cmos", "timing-audit", "--frames", "33"},
		{"cmos", "timing-probe"},
		{"cmos", "timing-probe", "--target", "bogus"},
		{"cmos", "timing-probe", "--target", "xhs", "--deltas", "-95%"},
		{"cmos", "timing-probe", "--target", "xhs", "--ttl-vds", "61"},
		{"cmos", "timing-probe", "--target", "xhs", "--capture-mode", "sdram-nef"},
		{"cmos", "mem-read"},
		{"cmos", "mem-read", "--va", "0x0e0fff0000", "--len", "0"},
		{"cmos", "mem-read", "--va", "0x0e0fff0001", "--len", "4", "--mmio32"},
		{"cmos", "mem-write", "--va", "0x0e10140000"},
		{"cmos", "mem-write", "--va", "0x0e10140000", "--hex", "dead", "--in", "foo.bin"},
		{"cmos", "mem-write", "--va", "0x0e10140000", "--hex", "abc"},
		{"cmos", "diag-bundle"},
		{"cmos", "diag-bundle", "--out-dir", "/tmp/x", "--timing-frames", "33"},
		{"cmos", "highpage-probe", "--preset", "bogus"},
		{"cmos", "highpage-probe", "--preset", "ob-pedestal"},                                  // mutating without --dangerous
		{"cmos", "highpage-probe", "--preset", "dram-drain", "--write-job", "/tmp/x.bin"},     // mutating write-job without --dangerous
		{"cmos", "highpage-probe", "--preset", "ro-highpage", "--ttl-vds", "0"},
		{"cmos", "highpage-probe", "--preset", "ro-highpage", "--ttl-vds", "61"},
		{"cmos", "highpage-probe", "--preset", "ro-highpage", "--poll", "0s"},
		{"cmos", "highpage-probe", "--write-job", "/tmp/a.bin", "--file", "/tmp/b.bin"},
	}
	for _, argv := range badCmds {
		if rc := cmdZ8(a, argv, true); rc != 2 {
			t.Fatalf("cmdZ8(%v) = %d, want 2", argv, rc)
		}
	}

	// Offline crash-log --file decoding works end-to-end via CLI.
	nkcrPath := filepath.Join(t.TempDir(), "nkcr_raw.bin")
	nkcrBytes := z8.EncodeCrashRing(z8.CrashRingHeader{
		Capacity: z8.NKCRDefaultCap, WrSeq: 1, TickKHz: 24000, LastELR: 0x40991000, LastESR: 0x96000004,
	}, []z8.CrashRecord{{
		SlotIndex: 0, Seq: 1, BootGen: 4, CPU: 1, ESR: 0x96000004, ELR: 0x40991000, FAR: 0x15080000,
	}})
	if err := os.WriteFile(nkcrPath, nkcrBytes, 0o644); err != nil {
		t.Fatalf("write nkcr: %v", err)
	}
	origOut = os.Stdout
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc = cmdZ8(a, []string{"cmos", "crash-log", "--file", nkcrPath, "--json"}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ = io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("z8 cmos crash-log --file rc=%d, want 0", rc)
	}
	var cr z8.CrashRingReport
	if err := json.Unmarshal(outBytes, &cr); err != nil || cr.ValidCount != 1 || cr.Records[0].ELR != 0x40991000 {
		t.Fatalf("z8 cmos crash-log JSON mismatch: err=%v cr=%+v", err, cr)
	}

	// highpage-probe help, offline --write-job (RO without --dangerous & mutating with --dangerous), and redline.
	if rc := cmdZ8(a, []string{"cmos", "highpage-probe", "help"}, true); rc != 0 {
		t.Fatalf("z8 cmos highpage-probe help rc=%d, want 0", rc)
	}
	tmpDir := t.TempDir()
	roJobPath := filepath.Join(tmpDir, "NKNJOB_RO.BIN")
	if rc := cmdZ8(a, []string{"cmos", "highpage-probe", "--preset", "ro-highpage", "--write-job", roJobPath}, true); rc != 0 {
		t.Fatalf("highpage-probe ro-highpage --write-job rc=%d, want 0", rc)
	}
	if raw, rerr := os.ReadFile(roJobPath); rerr != nil || len(raw) < int(z8.NKNJHdrSize) || string(raw[:4]) != "NKNJ" {
		t.Fatalf("highpage-probe ro-highpage NKNJOB invalid: err=%v len=%d", rerr, len(raw))
	}
	mutJobPath := filepath.Join(tmpDir, "NKNJOB_OB.BIN")
	if rc := cmdZ8(a, []string{"cmos", "highpage-probe", "--preset", "ob-pedestal", "--ttl-vds", "8", "--dangerous", "--write-job", mutJobPath}, true); rc != 0 {
		t.Fatalf("highpage-probe ob-pedestal --dangerous --write-job rc=%d, want 0", rc)
	}
	if raw, rerr := os.ReadFile(mutJobPath); rerr != nil || len(raw) < int(z8.NKNJHdrSize) || string(raw[:4]) != "NKNJ" {
		t.Fatalf("highpage-probe ob-pedestal NKNJOB invalid: err=%v len=%d", rerr, len(raw))
	}

	// Offline --file NKNRES.BIN + --diff baseline.json + --out report.json + --json end-to-end via CLI!
	buildMinimalRONKNR := func(val6B40 uint8) []byte {
		le := binary.LittleEndian
		var body []byte
		// Step 5 in ro-highpage is 0x6b40 (len 1): step 0=chk_slvsec, 1=dgo_state, 2=0x4dc8(2), 3=0x6300(1), 4=0x69ae(2), 5=0x6b40(1).
		var rh [16]byte
		le.PutUint16(rh[0:2], 5)
		le.PutUint16(rh[2:4], z8.JobOpSpi8Dump)
		le.PutUint32(rh[4:8], 0)
		le.PutUint32(rh[8:12], 1)
		body = append(body, rh[:]...)
		body = append(body, val6B40, 0, 0, 0, 0, 0, 0, 0)
		out := make([]byte, int(z8.NKNRHdrSize)+len(body))
		copy(out[z8.NKNRHdrSize:], body)
		copy(out[:z8.NKNRHdrSize], z8.EncodeNKNRHeader(z8.NKNRHeader{
			TotalLen:  uint32(len(out)),
			CRC32:     crc32.ChecksumIEEE(body),
			JobID:     z8.HighPageJobIDRO,
			State:     z8.NKNRStateDone,
			Status:    z8.NKNPrbOK,
			StepsDone: 6,
			StepCount: 6,
			FailStep:  0xFFFFFFFF,
		}))
		return out
	}
	resCold := filepath.Join(tmpDir, "NKNRES_COLD.BIN")
	resWarm := filepath.Join(tmpDir, "NKNRES_WARM.BIN")
	baseJSON := filepath.Join(tmpDir, "cold.json")
	warmJSON := filepath.Join(tmpDir, "warm.json")
	if err := os.WriteFile(resCold, buildMinimalRONKNR(0x3A), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resWarm, buildMinimalRONKNR(0x44), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := cmdZ8(a, []string{"cmos", "highpage-probe", "--file", resCold, "--out", baseJSON, "--json"}, true); rc != 0 {
		t.Fatalf("highpage-probe --file cold rc=%d, want 0", rc)
	}
	origOut = os.Stdout
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc = cmdZ8(a, []string{"cmos", "highpage-probe", "--file", resWarm, "--diff", baseJSON, "--out", warmJSON, "--json"}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ = io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("highpage-probe --file warm --diff rc=%d, want 0", rc)
	}
	var hpRep z8.HighPageProbeReport
	if err := json.Unmarshal(outBytes, &hpRep); err != nil || hpRep.Preset != z8.HighPagePresetRO ||
		hpRep.Diff == nil || hpRep.Diff.HighPageChanged != 1 || hpRep.Diff.Changes[0].Reg != 0x6B40 || hpRep.Diff.Changes[0].Delta != 10 {
		t.Fatalf("highpage-probe CLI --file --diff JSON mismatch: err=%v rep=%+v", err, hpRep)
	}
}

type mockCLIMaintSession struct {
	nativePTP       bool
	sysMode         uint32
	appSubState     uint32
	usbConnected    uint32
	uploadTrig      uint8
	uploadGate      uint32
	wakeOnF002Close bool
	maintOpen       bool
	failSubcode     uint32

	f001Calls    int
	f002Calls    int
	f033Calls    int
	nknInfoCalls int
	diagCalls    int
}

func newMockCLIMaintSession(nativePTP bool, mode string) *mockCLIMaintSession {
	m := &mockCLIMaintSession{
		nativePTP:       nativePTP,
		sysMode:         z8.Z8SysModeShooting,
		appSubState:     z8.Z8AppSubLiveView,
		usbConnected:    1,
		wakeOnF002Close: true,
	}
	if mode == "transfer" {
		m.sysMode = z8.Z8SysModeCoolIdle
		m.appSubState = z8.Z8AppSubTransfer
	}
	return m
}

func (m *mockCLIMaintSession) Close() error { return nil }

func (m *mockCLIMaintSession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case ptp.OCGetDevicePropValue:
		if len(c.Wire.Params) > 0 && c.Wire.Params[0] == z8.PropLiveViewStatus {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: []byte{0}}, nil
		}
		if len(c.Wire.Params) > 0 && c.Wire.Params[0] == z8.PropBatteryLevel {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: []byte{80}}, nil
		}
		return transport.Result{OK: false, Code: ptp.RCDevicePropNotSupported}, nil
	case 0x94fd:
		if len(c.Wire.Params) > 0 {
			switch c.Wire.Params[0] {
			case 0xf001:
				m.f001Calls++
				m.maintOpen = true
				return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}}, nil
			case 0xf002:
				m.f002Calls++
				m.maintOpen = false
				if m.uploadTrig == 1 && m.uploadGate == 0 && m.usbConnected != 0 {
					m.uploadTrig = 0
					m.sysMode = z8.Z8SysModeCoolIdle
					m.appSubState = z8.Z8AppSubTransfer
				} else if m.wakeOnF002Close {
					m.sysMode = z8.Z8SysModeShooting
					m.appSubState = z8.Z8AppSubLiveView
				}
				return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}}, nil
			}
		}
	case 0x94fe:
		if len(c.Wire.Params) >= 4 && c.Wire.Params[0] == 0xf033 {
			m.f033Calls++
			addr := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			if addr == z8.Z8UploadPrioTrigVA && len(c.Wire.Payload) >= 1 {
				m.uploadTrig = c.Wire.Payload[0]
			}
			return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}}, nil
		}
	case 0x94ff:
		if len(c.Wire.Params) >= 1 {
			sub := c.Wire.Params[0]
			m.diagCalls++
			if !m.maintOpen {
				return transport.Result{OK: false, Code: 0xa004}, nil
			}
			if m.failSubcode != 0 && sub == m.failSubcode {
				return transport.Result{OK: false, Code: ptp.RCGeneralError, Params: []uint32{uint32(ptp.RCGeneralError)}}, nil
			}
			switch sub {
			case 0xf04c:
				return transport.Result{OK: true, Code: ptp.RCOK, Data: make([]byte, 60), Params: []uint32{uint32(ptp.RCOK)}}, nil
			case 0xf04a:
				return transport.Result{OK: true, Code: ptp.RCOK, Data: make([]byte, 56), Params: []uint32{uint32(ptp.RCOK)}}, nil
			case 0xf271:
				buf := make([]byte, 40)
				binary.BigEndian.PutUint16(buf[0:2], uint16(42*256))
				binary.BigEndian.PutUint16(buf[2:4], uint16(40*256))
				return transport.Result{OK: true, Code: ptp.RCOK, Data: buf, Params: []uint32{uint32(ptp.RCOK)}}, nil
			default:
				return transport.Result{OK: true, Code: ptp.RCOK, Data: []byte("03.12.00\x00"), Params: []uint32{uint32(ptp.RCOK)}}, nil
			}
		}
	case z8.NKNPTPOpIn:
		if !m.nativePTP {
			return transport.Result{OK: false, Code: ptp.RCOperationNotSupported}, nil
		}
		switch c.Wire.Params[0] {
		case z8.NKNPTPInInfo:
			m.nknInfoCalls++
			data := z8.EncodeNativePTPInfo(z8.NativePTPInfo{
				OvlState: z8.NKNPrbStProbeLoaded | z8.NKNPrbStPTPExtOn,
				MboxVA:   z8.NKNProbeMboxVA,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: data, Params: []uint32{z8.NKNPTPInfoSize}}, nil
		case z8.NKNPTPInReadMem:
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			ln := c.Wire.Params[3]
			out := make([]byte, ln)
			switch va {
			case z8.Z8SysModeVA:
				binary.LittleEndian.PutUint32(out, m.sysMode)
			case z8.Z8AppIDVA:
				binary.LittleEndian.PutUint32(out[0:4], 1)
				binary.LittleEndian.PutUint32(out[4:8], m.appSubState)
			case z8.Z8UploadPrioTrigVA:
				out[0] = m.uploadTrig
			case z8.Z8UploadPrioGateVA:
				binary.LittleEndian.PutUint32(out, m.uploadGate)
			case z8.Z8USBConnectedVA:
				binary.LittleEndian.PutUint32(out, m.usbConnected)
			}
			return transport.Result{OK: true, Code: ptp.RCOK, Data: out, Params: []uint32{uint32(len(out)), 0, 0, 0}}, nil
		}
	}
	return transport.Result{OK: false, Code: ptp.RCOperationNotSupported}, nil
}

func TestZ8AutoCoolPreserveTransferPriorityCLI(t *testing.T) {
	origOpen := openZ8Session
	origOpts := usbPrioPreserveOpts
	defer func() {
		openZ8Session = origOpen
		usbPrioPreserveOpts = origOpts
	}()
	usbPrioPreserveOpts = z8.USBPrioPreserveOptions{
		VerifyTimeout: time.Second,
		PollInterval:  5 * time.Millisecond,
		Progress:      io.Discard,
	}

	a := app.New(app.DefaultConfig())
	a.ConfirmOverride = true

	var curSess *mockCLIMaintSession
	openZ8Session = func(_ *app.App) (transport.Transport, transport.Session, error) {
		return nil, curSess, nil
	}

	// (a) Started in cool Transfer Priority -> errlog / assertlog / dump-safe / versions / thermal
	//     all auto-restore Transfer Priority on exit (including when errlog/assertlog fails!).
	t.Run("errlog_restores_transfer_on_ok_and_error", func(t *testing.T) {
		curSess = newMockCLIMaintSession(true, "transfer")
		if rc := cmdZ8(a, []string{"errlog"}, true); rc != 0 {
			t.Fatalf("z8 errlog rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeCoolIdle || curSess.appSubState != z8.Z8AppSubTransfer || curSess.f033Calls != 1 {
			t.Fatalf("errlog did not restore transfer: sys=%d sub=%d f033=%d", curSess.sysMode, curSess.appSubState, curSess.f033Calls)
		}

		// Failure path: 0xF04C returns error -> rc=1, yet defer STILL restores transfer!
		curSess.failSubcode = 0xf04c
		if rc := cmdZ8(a, []string{"errlog"}, true); rc != 1 {
			t.Fatalf("z8 errlog on error rc=%d, want 1", rc)
		}
		if curSess.sysMode != z8.Z8SysModeCoolIdle || curSess.appSubState != z8.Z8AppSubTransfer || curSess.f033Calls != 2 {
			t.Fatalf("errlog error path did not restore transfer: sys=%d sub=%d f033=%d", curSess.sysMode, curSess.appSubState, curSess.f033Calls)
		}
	})

	t.Run("assertlog_restores_transfer_on_ok_and_error", func(t *testing.T) {
		curSess = newMockCLIMaintSession(true, "transfer")
		if rc := cmdZ8(a, []string{"assertlog"}, true); rc != 0 {
			t.Fatalf("z8 assertlog rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeCoolIdle || curSess.appSubState != z8.Z8AppSubTransfer || curSess.f033Calls != 1 {
			t.Fatalf("assertlog did not restore transfer: sys=%d sub=%d f033=%d", curSess.sysMode, curSess.appSubState, curSess.f033Calls)
		}

		curSess.failSubcode = 0xf04a
		if rc := cmdZ8(a, []string{"assertlog"}, true); rc != 1 {
			t.Fatalf("z8 assertlog error rc=%d, want 1", rc)
		}
		if curSess.sysMode != z8.Z8SysModeCoolIdle || curSess.appSubState != z8.Z8AppSubTransfer || curSess.f033Calls != 2 {
			t.Fatalf("assertlog error path did not restore transfer: sys=%d sub=%d f033=%d", curSess.sysMode, curSess.appSubState, curSess.f033Calls)
		}
	})

	t.Run("dump_safe_versions_thermal_restore_transfer", func(t *testing.T) {
		curSess = newMockCLIMaintSession(true, "transfer")
		outDir := filepath.Join(t.TempDir(), "safe_dump")
		if rc := cmdZ8(a, []string{"dump-safe", "--scope", "areas", "--skip-ram", "--out-dir", outDir}, true); rc != 0 {
			t.Fatalf("z8 dump-safe rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeCoolIdle || curSess.appSubState != z8.Z8AppSubTransfer || curSess.f033Calls != 1 {
			t.Fatalf("dump-safe did not restore transfer: sys=%d sub=%d f033=%d", curSess.sysMode, curSess.appSubState, curSess.f033Calls)
		}

		if rc := cmdZ8(a, []string{"versions"}, true); rc != 0 {
			t.Fatalf("z8 versions rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeCoolIdle || curSess.f033Calls != 2 {
			t.Fatalf("versions did not restore transfer: sys=%d f033=%d", curSess.sysMode, curSess.f033Calls)
		}

		if rc := cmdZ8(a, []string{"thermal"}, true); rc != 0 {
			t.Fatalf("z8 thermal rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeCoolIdle || curSess.f033Calls != 3 {
			t.Fatalf("thermal did not restore transfer: sys=%d f033=%d", curSess.sysMode, curSess.f033Calls)
		}
	})

	// (b) Started in shooting -> stays in shooting, zero 0xF033 calls.
	t.Run("shooting_stays_shooting", func(t *testing.T) {
		curSess = newMockCLIMaintSession(true, "shooting")
		if rc := cmdZ8(a, []string{"errlog"}, true); rc != 0 {
			t.Fatalf("z8 errlog (shooting) rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeShooting || curSess.f033Calls != 0 || curSess.f001Calls != 1 || curSess.f002Calls != 1 {
			t.Fatalf("shooting camera should not call 0xF033: sys=%d f033=%d f001=%d f002=%d",
				curSess.sysMode, curSess.f033Calls, curSess.f001Calls, curSess.f002Calls)
		}
	})

	// (c) --keep-awake skips both NKNPROBE probe and Transfer Priority restore.
	t.Run("keep_awake_skips_restore", func(t *testing.T) {
		curSess = newMockCLIMaintSession(true, "transfer")
		if rc := cmdZ8(a, []string{"errlog", "--keep-awake"}, true); rc != 0 {
			t.Fatalf("z8 errlog --keep-awake rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeShooting || curSess.f033Calls != 0 || curSess.nknInfoCalls != 0 {
			t.Fatalf("--keep-awake must leave camera awake with zero NKNPROBE/0xF033 calls: sys=%d f033=%d nkn=%d",
				curSess.sysMode, curSess.f033Calls, curSess.nknInfoCalls)
		}

		curSess = newMockCLIMaintSession(true, "transfer")
		outDir := filepath.Join(t.TempDir(), "dump_awake")
		if rc := cmdZ8(a, []string{"dump-safe", "--scope", "areas", "--skip-ram", "--keep-awake", "--out-dir", outDir}, true); rc != 0 {
			t.Fatalf("z8 dump-safe --keep-awake rc=%d, want 0", rc)
		}
		if curSess.sysMode != z8.Z8SysModeShooting || curSess.f033Calls != 0 || curSess.nknInfoCalls != 0 {
			t.Fatalf("dump-safe --keep-awake must skip restore: sys=%d f033=%d nkn=%d",
				curSess.sysMode, curSess.f033Calls, curSess.nknInfoCalls)
		}
	})

	// (d) Stock body without NKNPROBE -> safe no-op, zero extra 0xF001/0xF033 calls.
	t.Run("stock_body_safe_noop", func(t *testing.T) {
		curSess = newMockCLIMaintSession(false, "shooting")
		if rc := cmdZ8(a, []string{"errlog"}, true); rc != 0 {
			t.Fatalf("z8 errlog (stock) rc=%d, want 0", rc)
		}
		if curSess.f001Calls != 1 || curSess.f002Calls != 1 || curSess.f033Calls != 0 {
			t.Fatalf("stock errlog must incur zero extra maint/0xF033 calls: f001=%d f002=%d f033=%d",
				curSess.f001Calls, curSess.f002Calls, curSess.f033Calls)
		}
		if rc := cmdZ8(a, []string{"assertlog"}, true); rc != 0 {
			t.Fatalf("z8 assertlog (stock) rc=%d, want 0", rc)
		}
		if curSess.f001Calls != 2 || curSess.f002Calls != 2 || curSess.f033Calls != 0 {
			t.Fatalf("stock assertlog must incur zero extra maint/0xF033 calls: f001=%d f002=%d f033=%d",
				curSess.f001Calls, curSess.f002Calls, curSess.f033Calls)
		}
	})
}

func TestZ8ProfilePUSCLIRoundTripAndGoldenCRC(t *testing.T) {
	a := app.New(app.DefaultConfig())
	dir := t.TempDir()
	basePath := filepath.Join(dir, "NKNMOD.CFG")
	pusPath := filepath.Join(dir, "PUS.CFG")
	resetPath := filepath.Join(dir, "RESET.CFG")

	// Start with a baseline 64 B NKNC v1 file.
	baseRaw, err := z8.EncodeNKNCFile(&z8.NKNCV2File{})
	if err != nil || len(baseRaw) != z8.NKNCV2BaseSize {
		t.Fatalf("EncodeNKNCFile(base) err=%v len=%d", err, len(baseRaw))
	}
	if err := os.WriteFile(basePath, baseRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Bad flags fail fast with exit 2.
	for _, argv := range [][]string{
		{"profile", "pus", "set", "--in", basePath},
		{"profile", "pus", "set", "--in", basePath, "--trigger", "bogus"},
		{"profile", "pus", "set", "--in", basePath, "--margin", "bogus"},
		{"profile", "pus", "set", "--in", basePath, "--surface", "bogus"},
		{"profile", "pus", "set", "--in", basePath, "--dbl-tap-ms", "100"},
		{"profile", "pus", "set", "--in", basePath, "--retire-yaw", "15"},
		{"profile", "pus", "set", "--in", basePath, "--flags", "0x40"},
	} {
		if rc := cmdZ8(a, argv, true); rc != 2 {
			t.Fatalf("cmdZ8(%v) = %d, want 2", argv, rc)
		}
	}

	// Set non-default PUS preferences -> emits exact 96 B file (64 + 16 + 4 + 12) with tag 0x0017.
	if rc := cmdZ8(a, []string{
		"profile", "pus", "set",
		"--in", basePath, "--out", pusPath,
		"--trigger", "dbl_afon",
		"--margin", "0.5m",
		"--surface", "mesh_fence",
		"--dbl-tap-ms", "350",
		"--retire-yaw", "75",
		"--flags", "0x3f",
	}, true); rc != 0 {
		t.Fatalf("z8 profile pus set rc=%d, want 0", rc)
	}
	pusRaw, err := os.ReadFile(pusPath)
	if err != nil || len(pusRaw) != 96 {
		t.Fatalf("PUS.CFG read err=%v len=%d (want 96)", err, len(pusRaw))
	}

	// z8 profile inspect --json decodes ext.pus_cfg cleanly.
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	rc := cmdZ8(a, []string{"profile", "inspect", "--json", pusPath}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("z8 profile inspect --json rc=%d, want 0", rc)
	}
	var parsed z8.NKNCV2File
	if err := json.Unmarshal(outBytes, &parsed); err != nil || parsed.Ext.PUSCfg == nil ||
		parsed.Ext.PUSCfg.TriggerMode != z8.PUSTrigDblAFON ||
		parsed.Ext.PUSCfg.MarginMode != z8.PUSMargin0p5m ||
		parsed.Ext.PUSCfg.SurfaceClass != z8.PUSSurfMeshFence ||
		parsed.Ext.PUSCfg.DblTapMs != 350 || parsed.Ext.PUSCfg.RetireYawDeg != 75 ||
		parsed.Ext.PUSCfg.Flags != 0x3F {
		t.Fatalf("profile inspect JSON pus_cfg mismatch: err=%v parsed=%+v", err, parsed.Ext.PUSCfg)
	}

	// z8 profile pus show --json reports tlv_present=true.
	origOut = os.Stdout
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	rc = cmdZ8(a, []string{"profile", "pus", "show", "--json", pusPath}, true)
	_ = w.Close()
	os.Stdout = origOut
	outBytes, _ = io.ReadAll(r)
	_ = r.Close()
	if rc != 0 || !strings.Contains(string(outBytes), `"tlv_present": true`) || !strings.Contains(string(outBytes), `"dbl_afon"`) {
		t.Fatalf("z8 profile pus show --json unexpected: rc=%d out=%s", rc, string(outBytes))
	}

	// --reset collapses back to exact 64 B legacy NKNC (TLV omitted).
	if rc := cmdZ8(a, []string{"profile", "pus", "set", "--in", pusPath, "--out", resetPath, "--reset"}, true); rc != 0 {
		t.Fatalf("z8 profile pus set --reset rc=%d, want 0", rc)
	}
	resetRaw, err := os.ReadFile(resetPath)
	if err != nil || !bytes.Equal(resetRaw, baseRaw) {
		t.Fatalf("reset PUS.CFG did not collapse byte-identically to 64 B baseline: err=%v len=%d", err, len(resetRaw))
	}
}

// TestHelperUSBRecPipeSink acts as a portable cross-platform stand-in for ffmpeg
// when invoked by TestZ8USBRecCLIE2EAndSIGINT via --pipe-ffmpeg.
func TestHelperUSBRecPipeSink(t *testing.T) {
	dst := os.Getenv("NKNOPEN_TEST_PIPE_SINK")
	if dst == "" {
		return
	}
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		t.Fatalf("read stdin: %v", err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatalf("write sink: %v", err)
	}
}

type mockCLIUSBRecSession struct {
	maint        *mockCLIMaintSession
	dsts         uint32
	stream       []byte
	pos          int
	armed        bool
	armMode      uint32
	armRingMB    uint32
	appModeCalls []uint32
	disarmCalls  []uint32
	flushAcks    int
	pullCount    int
	stayOpen     bool
	onPull       func(n int)
}

func (m *mockCLIUSBRecSession) Close() error { return nil }

func (m *mockCLIUSBRecSession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case ptp.OCGetDevicePropValue:
		if len(c.Wire.Params) > 0 && c.Wire.Params[0] == ptp.PropUSBSpeed {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: []byte{2}}, nil
		}
		return m.maint.Exec(c)
	case 0x94fd:
		if len(c.Wire.Params) >= 2 && c.Wire.Params[0] == 0xf094 && c.Wire.Params[1] == 1 {
			m.maint.sysMode = z8.Z8SysModeShooting
			m.maint.appSubState = z8.Z8AppSubLiveView
			return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}}, nil
		}
		return m.maint.Exec(c)
	case z8.NKNPTPOpIn:
		if len(c.Wire.Params) >= 4 && c.Wire.Params[0] == z8.NKNPTPInReadMem {
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			if va == z8.Z8DWC3DSTSVA {
				out := make([]byte, 4)
				binary.LittleEndian.PutUint32(out, m.dsts)
				return transport.Result{OK: true, Code: ptp.RCOK, Data: out, Params: []uint32{4, 0, 0, 0}}, nil
			}
		}
		return m.maint.Exec(c)
	case z8.OpChangeAppMode:
		var v uint32
		if len(c.Wire.Params) > 0 {
			v = c.Wire.Params[0]
		}
		m.appModeCalls = append(m.appModeCalls, v)
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case z8.NKNPTPOpVidStream:
		sub := c.Wire.Params[0]
		switch sub {
		case z8.USBRecSubArm:
			m.armed = true
			m.armMode = c.Wire.Params[1]
			m.armRingMB = c.Wire.Params[2]
			var fl uint16
			if m.armMode == z8.USBRecModeCardless {
				fl |= z8.USBRecFlagCardless
			}
			hdr := z8.EncodeUSBRecPktHdr(z8.USBRecPktHdr{
				Flags:         fl,
				RingFillBytes: uint32(len(m.stream) - m.pos),
				RingCapBytes:  m.armRingMB * 1024 * 1024,
				ActiveFD:      0x70000001,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: hdr}, nil
		case z8.USBRecSubPull:
			m.pullCount++
			if m.onPull != nil {
				m.onPull(m.pullCount)
			}
			maxBytes := int(c.Wire.Params[1])
			rem := len(m.stream) - m.pos
			take := rem
			if take > maxBytes {
				take = maxBytes
			}
			start := uint64(m.pos)
			var pay []byte
			if take > 0 {
				pay = m.stream[m.pos : m.pos+take]
				m.pos += take
			}
			var fl uint16
			if m.armMode == z8.USBRecModeCardless {
				fl |= z8.USBRecFlagCardless
			}
			if !m.stayOpen && m.pos >= len(m.stream) {
				fl |= z8.USBRecFlagClosing
			}
			batch := z8.EncodeUSBRecBatch(z8.USBRecPktHdr{
				Flags:         fl,
				BatchStartSeq: start,
				RingFillBytes: uint32(len(m.stream) - m.pos),
				RingCapBytes:  m.armRingMB * 1024 * 1024,
				ActiveFD:      0x70000001,
			}, pay)
			return transport.Result{OK: true, Code: ptp.RCOK, Data: batch}, nil
		case z8.USBRecSubStatus:
			hdr := z8.EncodeUSBRecPktHdr(z8.USBRecPktHdr{
				RingCapBytes: 64 * 1024 * 1024,
				ActiveFD:     0x70000001,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: hdr}, nil
		case z8.USBRecSubFlushAck:
			m.flushAcks++
			return transport.Result{OK: true, Code: ptp.RCOK}, nil
		case z8.USBRecSubDisarm:
			m.disarmCalls = append(m.disarmCalls, c.Wire.Params[1])
			m.armed = false
			hdr := z8.EncodeUSBRecPktHdr(z8.USBRecPktHdr{
				BatchStartSeq: uint64(m.pos),
				RingCapBytes:  m.armRingMB * 1024 * 1024,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: hdr}, nil
		}
	}
	return m.maint.Exec(c)
}

func TestZ8USBRecCLIE2EAndSIGINT(t *testing.T) {
	origOpen := openZ8Session
	origOpts := usbPrioPreserveOpts
	origSig := usbRecSignalContext
	origStdout := usbRecStdout
	defer func() {
		openZ8Session = origOpen
		usbPrioPreserveOpts = origOpts
		usbRecSignalContext = origSig
		usbRecStdout = origStdout
	}()
	usbPrioPreserveOpts = z8.USBPrioPreserveOptions{
		VerifyTimeout: time.Second,
		PollInterval:  5 * time.Millisecond,
		Progress:      io.Discard,
	}

	a := app.New(app.DefaultConfig())
	a.ConfirmOverride = true

	// 1. Flag validation & offline --bitrate-check.
	if rc := cmdZ8(a, []string{"usb-rec", "--stdout", "--json"}, true); rc != 2 {
		t.Fatalf("usb-rec --stdout --json rc=%d want 2", rc)
	}
	if rc := cmdZ8(a, []string{"usb-rec", "--mode", "tee", "--cardless", "--out", t.TempDir()}, true); rc != 2 {
		t.Fatalf("usb-rec --mode tee --cardless rc=%d want 2", rc)
	}
	if rc := cmdZ8(a, []string{"usb-rec", "--ring-mb", "48", "--out", t.TempDir()}, true); rc != 2 {
		t.Fatalf("usb-rec --ring-mb 48 rc=%d want 2", rc)
	}
	if rc := cmdZ8(a, []string{"usb-rec", "--pull-mb", "32", "--out", t.TempDir()}, true); rc != 2 {
		t.Fatalf("usb-rec --pull-mb 32 rc=%d want 2", rc)
	}
	if rc := cmdZ8(a, []string{"usb-rec", "--bitrate-check", "--link-speed", "10g", "--codec", "prores-4k60", "--json"}, true); rc != 0 {
		t.Fatalf("offline bitrate-check 10g prores-4k60 rc=%d want 0", rc)
	}
	if rc := cmdZ8(a, []string{"usb-rec", "bitrate-check", "--link-speed", "5g", "--codec", "nraw-8k60-high"}, true); rc != 1 {
		t.Fatalf("offline bitrate-check 5g nraw-8k60-high rc=%d want 1", rc)
	}

	// Build a realistic seek-patched .mov + elementary stream wire payload.
	wantMOV := []byte("0000ftypqt  0000mdatPATCHED_DATA_PAYLOAD_MOOV_OK")
	initMOV := []byte("0000ftypqt  0000mdatXXXXXXX_DATA_PAYLOAD_MOOV_OK")
	wantElem := []byte{0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xDE, 0xAD, 0xBE, 0xEF}
	var wire bytes.Buffer
	wire.Write(z8.EncodeUSBRecRecord(z8.USBRecRecHdr{RecType: z8.USBRecTypeOpen, FD: 0x70000001}, []byte("A:\\DCIM\\100NCZ_8\\CLIP.MOV")))
	wire.Write(z8.EncodeUSBRecRecord(z8.USBRecRecHdr{RecType: z8.USBRecTypeWriteData, FD: 0x70000001, FileOffset: 0}, initMOV))
	wire.Write(z8.EncodeUSBRecRecord(z8.USBRecRecHdr{RecType: z8.USBRecTypeElemPkt, Flags: z8.USBRecRecFlagKeyframe, FD: 0x70000001}, wantElem))
	wire.Write(z8.EncodeUSBRecRecord(z8.USBRecRecHdr{RecType: z8.USBRecTypeSeekPatch, FD: 0x70000001, FileOffset: 20}, []byte("PATCHED")))
	wire.Write(z8.EncodeUSBRecRecord(z8.USBRecRecHdr{RecType: z8.USBRecTypeClose, FD: 0x70000001, FileOffset: uint64(len(wantMOV))}, nil))

	// 2. E2E CLI test: --cardless + --out + --pipe-ffmpeg + --bitrate-check + --json + auto-cool restore.
	t.Run("e2e_mov_pipe_ffmpeg_json_autocool", func(t *testing.T) {
		outDir := t.TempDir()
		pipeOut := filepath.Join(t.TempDir(), "piped_elem.bin")
		t.Setenv("NKNOPEN_TEST_PIPE_SINK", pipeOut)
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		pipeCmd := `"` + exe + `" -test.run=^TestHelperUSBRecPipeSink$`

		sess := &mockCLIUSBRecSession{
			maint:  newMockCLIMaintSession(true, "transfer"),
			dsts:   0x00822665,
			stream: wire.Bytes(),
		}
		openZ8Session = func(_ *app.App) (transport.Transport, transport.Session, error) {
			return nil, sess, nil
		}

		origOut := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		rc := cmdZ8(a, []string{
			"usb-rec", "--out", outDir, "--cardless", "--ring-mb", "64",
			"--pull-bytes", "512", "--stop-on-close", "--bitrate-check", "--codec", "prores-4k60",
			"--pipe-ffmpeg", pipeCmd, "--json",
		}, true)
		_ = w.Close()
		os.Stdout = origOut
		outBytes, _ := io.ReadAll(r)
		_ = r.Close()
		if rc != 0 {
			t.Fatalf("z8 usb-rec E2E rc=%d want 0; out=%s", rc, string(outBytes))
		}
		var parsed z8.USBRecResult
		if err := json.Unmarshal(outBytes, &parsed); err != nil {
			t.Fatalf("parse json: %v\n%s", err, string(outBytes))
		}
		if !parsed.Disarmed || parsed.Mode != "cardless" || parsed.FlushAcksSent != 1 || parsed.ElemPackets != 1 {
			t.Fatalf("unexpected CLI JSON result: %+v", parsed)
		}
		if gotMOV, err := os.ReadFile(filepath.Join(outDir, "CLIP.MOV")); err != nil || !bytes.Equal(gotMOV, wantMOV) {
			t.Fatalf("CLI seek-patched CLIP.MOV mismatch: err=%v got=%q", err, string(gotMOV))
		}
		if gotPipe, err := os.ReadFile(pipeOut); err != nil || !bytes.Equal(gotPipe, wantElem) {
			t.Fatalf("--pipe-ffmpeg sink mismatch: err=%v got=%x want=%x", err, gotPipe, wantElem)
		}
		if sess.maint.sysMode != z8.Z8SysModeCoolIdle || sess.maint.appSubState != z8.Z8AppSubTransfer {
			t.Fatalf("CLI did not restore cool Transfer Priority: sys=%d sub=%d", sess.maint.sysMode, sess.maint.appSubState)
		}
	})

	// 3. E2E CLI --stdout elementary stream output (zero diagnostic pollution on stdout).
	t.Run("e2e_stdout_elementary_stream", func(t *testing.T) {
		var elemOut bytes.Buffer
		usbRecStdout = &elemOut
		sess := &mockCLIUSBRecSession{
			maint:  newMockCLIMaintSession(true, "shooting"),
			dsts:   0x00822665,
			stream: wire.Bytes(),
		}
		openZ8Session = func(_ *app.App) (transport.Transport, transport.Session, error) {
			return nil, sess, nil
		}
		if rc := cmdZ8(a, []string{"usb-rec", "--stdout", "--stop-on-close", "--pull-bytes", "1024"}, true); rc != 0 {
			t.Fatalf("z8 usb-rec --stdout rc=%d want 0", rc)
		}
		if !bytes.Equal(elemOut.Bytes(), wantElem) {
			t.Fatalf("--stdout elem stream mismatch: got %x want %x", elemOut.Bytes(), wantElem)
		}
	})

	// 4. E2E CLI SIGINT clean disarm + 0x9435(0) + auto-cool restore + status/disarm subcmds.
	t.Run("e2e_sigint_clean_disarm_and_subcmds", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		usbRecSignalContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }

		var partial bytes.Buffer
		partial.Write(z8.EncodeUSBRecRecord(z8.USBRecRecHdr{RecType: z8.USBRecTypeOpen, FD: 0x70000001}, []byte("INT.MOV")))
		partial.Write(z8.EncodeUSBRecRecord(z8.USBRecRecHdr{RecType: z8.USBRecTypeWriteData, FD: 0x70000001, FileOffset: 0}, []byte("PARTIAL_OK")))

		sess := &mockCLIUSBRecSession{
			maint:    newMockCLIMaintSession(true, "transfer"),
			dsts:     0x00822665,
			stream:   partial.Bytes(),
			stayOpen: true,
			onPull: func(n int) {
				if n == 2 {
					cancel()
				}
			},
		}
		openZ8Session = func(_ *app.App) (transport.Transport, transport.Session, error) {
			return nil, sess, nil
		}

		outDir := t.TempDir()
		if rc := cmdZ8(a, []string{"usb-rec", "--out", outDir, "--cardless", "--pull-bytes", "1024"}, true); rc != 0 {
			t.Fatalf("z8 usb-rec SIGINT rc=%d want 0", rc)
		}
		if len(sess.disarmCalls) != 1 || sess.disarmCalls[0] != 0 || len(sess.appModeCalls) != 2 || sess.appModeCalls[1] != 0 {
			t.Fatalf("SIGINT did not cleanly disarm/exit app mode: disarm=%v app=%v", sess.disarmCalls, sess.appModeCalls)
		}
		if sess.maint.sysMode != z8.Z8SysModeCoolIdle || sess.maint.appSubState != z8.Z8AppSubTransfer {
			t.Fatalf("SIGINT did not restore cool Transfer Priority: sys=%d sub=%d", sess.maint.sysMode, sess.maint.appSubState)
		}
		if got, err := os.ReadFile(filepath.Join(outDir, "INT.MOV")); err != nil || string(got) != "PARTIAL_OK" {
			t.Fatalf("SIGINT partial INT.MOV mismatch: err=%v got=%q", err, string(got))
		}

		// status & disarm subcommands.
		if rc := cmdZ8(a, []string{"usb-rec", "status", "--json"}, true); rc != 0 {
			t.Fatalf("z8 usb-rec status rc=%d want 0", rc)
		}
		if rc := cmdZ8(a, []string{"usb-rec", "disarm", "--force", "--json"}, true); rc != 0 {
			t.Fatalf("z8 usb-rec disarm rc=%d want 0", rc)
		}
	})
}

func TestZ8ProfileModulesAndCardStageCLI(t *testing.T) {
	a := app.New(app.DefaultConfig())
	tmp := t.TempDir()

	// 1. z8 profile modules --list --json lists all 22 granular modules.
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	rc := cmdZ8(a, []string{"profile", "modules", "--list", "--json"}, true)
	_ = w.Close()
	os.Stdout = origOut
	listBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if rc != 0 {
		t.Fatalf("z8 profile modules --list --json rc=%d, want 0", rc)
	}
	var listJSON struct {
		Tag     string                `json:"tag"`
		Modules []z8.ModuleMaskEntry  `json:"modules"`
	}
	if err := json.Unmarshal(listBytes, &listJSON); err != nil || listJSON.Tag != "0x001c" || len(listJSON.Modules) != len(z8.ModuleMaskCatalog) {
		t.Fatalf("z8 profile modules --list JSON mismatch: err=%v parsed=%+v", err, listJSON)
	}

	// 2. Round-trip CLI edits: --disable -> --enable -> --enable-all (collapses to 64 B) & --disable-all + --enable.
	cfg1 := filepath.Join(tmp, "NKNMOD1.CFG")
	cfg2 := filepath.Join(tmp, "NKNMOD2.CFG")
	cfg3 := filepath.Join(tmp, "NKNMOD3.CFG")
	cfg4 := filepath.Join(tmp, "NKNMOD4.CFG")
	if rc := cmdZ8(a, []string{"profile", "modules", "--disable", "debug-tools,usb-io", "--out", cfg1, "--json"}, true); rc != 0 {
		t.Fatalf("z8 profile modules --disable rc=%d, want 0", rc)
	}
	raw1, err := os.ReadFile(cfg1)
	if err != nil || len(raw1) != 92 {
		t.Fatalf("cfg1 len=%d err=%v, want 92", len(raw1), err)
	}
	if rc := cmdZ8(a, []string{"profile", "modules", "--in", cfg1, "--enable", "usb-io", "--out", cfg2}, true); rc != 0 {
		t.Fatalf("z8 profile modules --enable rc=%d, want 0", rc)
	}
	raw2, err := os.ReadFile(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := z8.ParseNKNCFile(raw2)
	if err != nil || p2.Ext.ModMask == nil || p2.Ext.ModMask.Mask != (z8.ModMaskDefault&^z8.ModBitDebugTools) {
		t.Fatalf("cfg2 mask mismatch: err=%v mm=%+v", err, p2.Ext.ModMask)
	}
	if rc := cmdZ8(a, []string{"profile", "modules", "--in", cfg2, "--enable-all", "--out", cfg3}, true); rc != 0 {
		t.Fatalf("z8 profile modules --enable-all rc=%d, want 0", rc)
	}
	raw3, err := os.ReadFile(cfg3)
	if err != nil || len(raw3) != z8.NKNCV2BaseSize {
		t.Fatalf("cfg3 enable-all len=%d err=%v, want 64 B legacy", len(raw3), err)
	}
	if rc := cmdZ8(a, []string{"profile", "modules", "--disable-all", "--enable", "ext-ai,film-lut", "--out", cfg4}, true); rc != 0 {
		t.Fatalf("z8 profile modules --disable-all --enable rc=%d, want 0", rc)
	}
	raw4, err := os.ReadFile(cfg4)
	if err != nil {
		t.Fatal(err)
	}
	p4, err := z8.ParseNKNCFile(raw4)
	if err != nil || p4.Ext.ModMask == nil || p4.Ext.ModMask.EnabledCount != 2 {
		t.Fatalf("cfg4 mask mismatch: err=%v mm=%+v", err, p4.Ext.ModMask)
	}
	// Unknown module token must fail fast with exit code 2.
	if rc := cmdZ8(a, []string{"profile", "modules", "--disable", "preset-minimal", "--out", cfg4}, true); rc != 2 {
		t.Fatalf("unknown module token rc=%d, want 2", rc)
	}

	// 3. z8 card stage --disable ... + z8 card verify end-to-end via CLI.
	distDir := filepath.Join(tmp, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nop := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 32)
	modBin, err := z8.BuildNKNContainerWithTag(nop, z8.NKNModLoadVA, z8.NKNModCodeWindowMax, 0, 0, "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "NKNMOD.BIN"), modBin, 0o644); err != nil {
		t.Fatal(err)
	}
	cardDir := filepath.Join(tmp, "card")
	if rc := cmdZ8(a, []string{"card", "stage", "--card", cardDir, "--dist", distDir, "--no-ext", "--no-presets", "--no-models", "--disable", "debug-tools,usb-io", "--json"}, true); rc != 0 {
		t.Fatalf("z8 card stage --disable rc=%d, want 0", rc)
	}
	if rc := cmdZ8(a, []string{"card", "verify", "--card", cardDir, "--json"}, true); rc != 0 {
		t.Fatalf("z8 card verify rc=%d, want 0", rc)
	}
	stagedCfg, err := os.ReadFile(filepath.Join(cardDir, z8.CardParentDir, "NKNMOD.CFG"))
	if err != nil {
		t.Fatal(err)
	}
	decStaged, err := z8.ParseNKNCFile(stagedCfg)
	if err != nil || decStaged.Ext.ModMask == nil || decStaged.Ext.ModMask.DisabledCount != 2 {
		t.Fatalf("staged card NKNMOD.CFG mask mismatch: err=%v mm=%+v", err, decStaged.Ext.ModMask)
	}
}
