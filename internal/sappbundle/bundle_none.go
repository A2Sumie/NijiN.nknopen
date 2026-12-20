//go:build !embed_sapp

// Package sappbundle provides build-tag stubs when SAPP payloads are resolved
// from adjacent application bundle resources rather than embedded in the binary.
package sappbundle

// HasEmbedded reports whether SAPPLED.BIN payloads are compiled into this binary.
func HasEmbedded() bool { return false }

func embeddedPayload(string) ([]byte, bool) { return nil, false }
