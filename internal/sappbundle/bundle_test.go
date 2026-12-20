// Package sappbundle tests model-to-payload resolution without requiring
// embedded binary blobs in the source tree.
package sappbundle

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalFileName(t *testing.T) {
	cases := map[string]string{
		"z8":    "nknboot-z8-SAPPLED.BIN",
		"Z9":    "nknboot-z9-SAPPLED.BIN",
		"z6iii": "nknboot-z6iii-SAPPLED.BIN",
		"Zf":    "nknboot-zf-SAPPLED.BIN",
		"Z5II":  "nknboot-z5ii-SAPPLED.BIN",
		"z50ii": "nknboot-z50ii-SAPPLED.BIN",
		"zr":    "nknboot-zr-SAPPLED.BIN",
	}
	for in, want := range cases {
		_, got, ok := CanonicalFileName(in)
		if !ok || got != want {
			t.Fatalf("CanonicalFileName(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}
}

func TestLoadFromEnvDirFallback(t *testing.T) {
	dir := t.TempDir()
	fake := []byte("FAKE_SAPP_PAYLOAD")
	if err := os.WriteFile(filepath.Join(dir, "nknboot-z8-SAPPLED.BIN"), fake, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NKNOPEN_SAPP_DIR", dir)

	data, src, model, err := Load("Z8")
	if err != nil {
		t.Fatalf("Load(Z8): %v", err)
	}
	if model != "Z8" || len(data) == 0 || src == "" {
		t.Fatalf("unexpected Load result: model=%q len=%d src=%q", model, len(data), src)
	}
}

func TestGenericProfilesAndBuildCustom(t *testing.T) {
	cases := map[string]string{
		"generic-cfb":    "nknboot-generic-cfb-SAPPLED.BIN",
		"cfb":            "nknboot-generic-cfb-SAPPLED.BIN",
		"generic-cfb-lo": "nknboot-generic-cfb-lo-SAPPLED.BIN",
		"cfb-lo":         "nknboot-generic-cfb-lo-SAPPLED.BIN",
		"generic-sd":     "nknboot-generic-sd-SAPPLED.BIN",
		"sd":             "nknboot-generic-sd-SAPPLED.BIN",
	}
	for in, want := range cases {
		_, got, ok := CanonicalFileName(in)
		if !ok || got != want {
			t.Fatalf("CanonicalFileName(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}

	dir := t.TempDir()
	// Build a minimal valid 4K-aligned SAPP template matching generic-cfb (disc 0xFE, load 0x840200000).
	tmpl := make([]byte, 0x2000)
	// B +0x1600
	tmpl[0] = 0x80
	tmpl[1] = 0x05
	tmpl[2] = 0x00
	tmpl[3] = 0x14
	// load_addr 0x840200000 at 0x1500
	tmpl[0x1500+2] = 0x20
	tmpl[0x1500+3] = 0x40
	tmpl[0x1500+4] = 0x08
	copy(tmpl[0x1510:0x1514], "SAPP")
	tmpl[0x1524] = 0x04
	tmpl[0x1525] = 0xFE
	if err := os.WriteFile(filepath.Join(dir, "nknboot-generic-cfb-SAPPLED.BIN"), tmpl, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NKNOPEN_SAPP_DIR", dir)

	patched, _, info, err := BuildCustom("cfb", 0x0A)
	if err != nil {
		t.Fatalf("BuildCustom: %v", err)
	}
	if info.ModelDisc != 0x0A || info.LoadAddr != 0x840200000 || patched[0x1525] != 0x0A || len(patched) != len(tmpl) {
		t.Fatalf("unexpected BuildCustom output: info=%+v disc=0x%02x len=%d", info, patched[0x1525], len(patched))
	}
}
