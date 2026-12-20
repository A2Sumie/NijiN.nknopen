//go:build !full

// Package sappbundle verifies that internal-only ZFK assets are strictly
// excluded and disabled in public Apache-2.0 builds.
package sappbundle

import (
	"errors"
	"testing"
)

func TestPublicBuildDisablesInternalZFK(t *testing.T) {
	if HasInternalZFK() {
		t.Fatal("HasInternalZFK() must be false in public builds")
	}
	if HasEmbeddedInternalZFK() {
		t.Fatal("HasEmbeddedInternalZFK() must be false in public builds")
	}
	if got := AvailableInternalZFKModels(); len(got) != 0 {
		t.Fatalf("AvailableInternalZFKModels() = %v, want empty in public builds", got)
	}
	if _, _, _, err := LoadInternalZFK("Z6III"); !errors.Is(err, ErrInternalZFKDisabled) {
		t.Fatalf("LoadInternalZFK(Z6III) err = %v, want ErrInternalZFKDisabled", err)
	}
	if _, err := FindInternalZFKCLI(); !errors.Is(err, ErrInternalZFKDisabled) {
		t.Fatalf("FindInternalZFKCLI() err = %v, want ErrInternalZFKDisabled", err)
	}
	if _, _, _, err := Load("zfk:Z6III"); err == nil {
		t.Fatal("Load(\"zfk:Z6III\") must fail in public builds")
	}
}
