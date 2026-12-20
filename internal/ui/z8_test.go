// SPDX-License-Identifier: Apache-2.0
package ui

import (
	"os"
	"path/filepath"
	"testing"

	"nknopen/internal/z8"
)

func TestLoadStubManifestPairAndAtomicWrite(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "sub", "atomic.bin")
	payload := []byte("NKNOPEN-TUI-TEST")
	if err := writeFileAtomicTUI(out, payload); err != nil {
		t.Fatalf("writeFileAtomicTUI failed: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("atomic readback mismatch: got=%q err=%v", got, err)
	}

	// Verify real dist/nknmod/ml_stub.txt + ml_stub.bin if present from repo root.
	manPath := filepath.Join("..", "..", "dist", "nknmod", "ml_stub.txt")
	if _, err := os.Stat(manPath); err == nil {
		stubBytes, man, err := loadStubManifestPair("", manPath, true)
		if err != nil {
			t.Fatalf("loadStubManifestPair real dist/nknmod failed: %v", err)
		}
		if man == nil || man.Model != "Z8" || len(stubBytes) != man.StubSize {
			t.Fatalf("unexpected real manifest/stub: man=%+v len=%d", man, len(stubBytes))
		}
		if err := z8.ValidateStubManifest(man, stubBytes); err != nil {
			t.Fatalf("ValidateStubManifest failed: %v", err)
		}
	}
}

func TestOpenTUILensBackendGuards(t *testing.T) {
	u := &UI{}
	if _, _, err := u.openTUILensBackend(""); err == nil {
		t.Fatal("expected error when neither live session nor dumpDir is set")
	}
	if _, _, err := u.openTUILensBackend(filepath.Join(t.TempDir(), "nonexistent")); err == nil {
		t.Fatal("expected error for nonexistent dumpDir")
	}
}
