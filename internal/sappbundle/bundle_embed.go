//go:build embed_sapp

// Package sappbundle embeds the compiled EXPEED 7 SAPPLED.BIN payloads during
// release/local builds (staged temporarily by the build script and cleaned on exit).
package sappbundle

import "embed"

//go:embed payloads/*.BIN
var payloadFS embed.FS

// HasEmbedded reports whether SAPPLED.BIN payloads are compiled into this binary.
func HasEmbedded() bool { return true }

func embeddedPayload(fileName string) ([]byte, bool) {
	b, err := payloadFS.ReadFile("payloads/" + fileName)
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}
