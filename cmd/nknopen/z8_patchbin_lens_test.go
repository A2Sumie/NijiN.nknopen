// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nknopen/internal/app"
	"nknopen/internal/z8"
)

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	rc := fn()
	_ = w.Close()
	os.Stdout = orig
	out, _ := io.ReadAll(r)
	_ = r.Close()
	return rc, string(out)
}

func TestZ8PatchBinAndInspectBinCLIValidationAndHelp(t *testing.T) {
	a := app.New(app.DefaultConfig())

	// Help outputs clean & preserve public redline.
	for _, sub := range [][]string{{"patch-bin", "help"}, {"inspect-bin", "help"}} {
		rc, out := captureStdout(t, func() int { return cmdZ8(a, sub, true) })
		if rc != 0 {
			t.Fatalf("cmdZ8(%v) rc=%d want 0", sub, rc)
		}
		if !strings.Contains(out, "--manifest") {
			t.Fatalf("cmdZ8(%v) help missing --manifest:\n%s", sub, out)
		}
		low := strings.ToLower(out)
		for _, banned := range []string{"0xf047", "0xf049", "0xf04b", "0xf04d", "lang-unlock", "set-serial", "set-shutter", "clear-errlog"} {
			if strings.Contains(low, banned) {
				t.Fatalf("cmdZ8(%v) leaked restricted token %q", sub, banned)
			}
		}
	}

	// Fast validation failures (exit 2)
	for _, argv := range [][]string{
		{"patch-bin", "--check", "--revert"},
		{"patch-bin", "--check"},
		{"patch-bin", "--in", "foo.bin"},
		{"patch-bin", "--in", "foo.bin", "--out", "bar.bin"},
		{"inspect-bin", "--in", "a.bin", "b.bin"},
		{"inspect-bin", "--json"},
	} {
		if rc := cmdZ8(a, argv, true); rc != 2 {
			t.Fatalf("cmdZ8(%v) = %d, want 2", argv, rc)
		}
	}

	// Bad manifest fails loudly (exit 1)
	badM := filepath.Join(t.TempDir(), "bad_stub.txt")
	_ = os.WriteFile(badM, []byte("NKNSTUB=1\nMODEL=Z9\n"), 0o644)
	if rc := cmdZ8(a, []string{"patch-bin", "--in", "x.bin", "--manifest", badM, "--out", "y.bin", "--version", "03.13"}, true); rc != 1 {
		t.Fatalf("bad manifest rc=%d, want 1", rc)
	}
}

func TestZ8LensCLIValidationSafetyInterlocksAndOffline(t *testing.T) {
	a := app.New(app.DefaultConfig())
	a.Cfg.Transport = "sim"

	// Help prints all subcommands and obeys public redline.
	rc, help := captureStdout(t, func() int { return cmdZ8(a, []string{"lens", "help"}, true) })
	if rc != 0 {
		t.Fatalf("z8 lens help rc=%d want 0", rc)
	}
	for _, want := range []string{
		"z8 lens info", "z8 lens telemetry", "z8 lens watch", "z8 lens pdaf",
		"z8 lens optical", "z8 lens adapter", "z8 lens mount-log", "z8 lens trace",
		"z8 lens servo-read", "z8 lens servo-lab", "z8 lens servo-step", "z8 lens servo-sweep",
		"z8 lens selftest", "--i-know-what-im-doing",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("z8 lens help missing %q", want)
		}
	}
	low := strings.ToLower(help)
	for _, banned := range []string{"0xf047", "0xf049", "0xf04b", "0xf04d", "lang-unlock", "set-serial", "set-shutter", "clear-errlog"} {
		if strings.Contains(low, banned) {
			t.Fatalf("z8 lens help leaked restricted token %q", banned)
		}
	}

	// Safety interlocks & bad args must fail fast with exit code 2 (zero USB!).
	badCmds := [][]string{
		{"lens", "unknown-sub"},
		{"lens", "watch", "--interval", "0s"},
		{"lens", "mount-log", "--tx-bytes", "999"},
		{"lens", "trace", "--duration", "0"},
		{"lens", "servo-lab", "--lab-apply", "subj_clamp=0"},                                  // missing --i-know-what-im-doing!
		{"lens", "servo-lab", "--restore-stock"},                                              // missing --i-know-what-im-doing!
		{"lens", "servo-lab", "--i-know-what-im-doing", "--lab-apply", "subj_clamp=0", "--restore-stock"},
		{"lens", "servo-step", "--dir", "near", "--step", "50"},                               // missing --i-know-what-im-doing!
		{"lens", "servo-step", "--dir", "bogus", "--step", "50", "--dry-run"},
		{"lens", "servo-step", "--dir", "near", "--step", "5000", "--dry-run"},                // exceeds default --max-step 2000
		{"lens", "servo-sweep", "--dir", "far", "--step", "20", "--steps-count", "3"},         // missing --i-know-what-im-doing!
		{"lens", "servo-sweep", "--dir", "far", "--step", "20", "--steps-count", "99", "--dry-run"},
	}
	for _, argv := range badCmds {
		if rc := cmdZ8(a, argv, true); rc != 2 {
			t.Fatalf("cmdZ8(%v) = %d, want 2", argv, rc)
		}
	}

	// Offline `z8 lens selftest --json` runs with zero USB and passes!
	rc, out := captureStdout(t, func() int { return cmdZ8(a, []string{"lens", "selftest", "--json"}, true) })
	if rc != 0 {
		t.Fatalf("z8 lens selftest --json rc=%d want 0:\n%s", rc, out)
	}
	var st z8.LensSelfTestReport
	if err := json.Unmarshal([]byte(out), &st); err != nil || !st.OK || st.Passed < 3 {
		t.Fatalf("z8 lens selftest JSON mismatch: err=%v rep=%+v", err, st)
	}

	// Offline `z8 lens trace --analyze-only` works end-to-end via CLI!
	tracePath := filepath.Join(t.TempDir(), "hunt_trace.json")
	rawTrace, _ := json.Marshal(z8.ServoTraceFile{
		Schema:  "nknopen.z8.lens_af_trace.v1",
		Samples: z8.MakeSyntheticTraceHunting(),
	})
	_ = os.WriteFile(tracePath, rawTrace, 0o644)
	rc, out = captureStdout(t, func() int {
		return cmdZ8(a, []string{"lens", "trace", "--analyze-only", tracePath, "--json"}, true)
	})
	if rc != 0 {
		t.Fatalf("z8 lens trace --analyze-only rc=%d want 0", rc)
	}
	var an z8.ServoTraceAnalysis
	if err := json.Unmarshal([]byte(out), &an); err != nil || !an.Hunting.Detected {
		t.Fatalf("z8 lens trace --analyze-only JSON mismatch: err=%v an=%+v", err, an)
	}
}
