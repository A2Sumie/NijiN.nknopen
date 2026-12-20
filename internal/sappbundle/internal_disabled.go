//go:build !full

// Package sappbundle provides compile-time stubs disabling internal-only
// third-party SAPP payload resolution in public Apache-2.0 builds.
package sappbundle

import "errors"

// ErrInternalZFKDisabled is returned when internal-only ZFK payload helpers
// are invoked in a public build.
var ErrInternalZFKDisabled = errors.New("sappbundle: internal ZFK assets are unavailable in public builds (use -tags full)")

// HasInternalZFK reports whether internal-only ZFK SAPP assets are enabled in this build.
func HasInternalZFK() bool { return false }

// HasEmbeddedInternalZFK reports whether internal-only ZFK payloads are embedded in this binary.
func HasEmbeddedInternalZFK() bool { return false }

// AvailableInternalZFKModels returns nil in public builds.
func AvailableInternalZFKModels() []string { return nil }

// LoadInternalZFK is disabled in public builds.
func LoadInternalZFK(string) ([]byte, string, string, error) {
	return nil, "", "", ErrInternalZFKDisabled
}

// FindInternalZFKCLI is disabled in public builds.
func FindInternalZFKCLI() (string, error) {
	return "", ErrInternalZFKDisabled
}

func tryLoadInternalProfile(string) (bool, []byte, string, string, error) {
	return false, nil, "", "", nil
}
