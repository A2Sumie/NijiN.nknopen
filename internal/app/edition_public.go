//go:build !full

package app

// Public build: the shipping edition. The cloud layer is fully implemented and
// switched off by default; the local feature surface is the curated one
// documented in docs/FEATURES.md.
func edition() Edition { return "public" }

// cloudEnabledByDefault reports the shipping default of the cloud switch.
func cloudEnabledByDefault() bool { return false }

// FullCommandSurface reports whether the expanded command surface is active.
func FullCommandSurface() bool { return false }
