//go:build !full

// Package main provides compile-time stubs omitting internal-only SAPP helpers
// from public Apache-2.0 builds.
package main

import "nknopen/internal/app"

func sappFullUsage() string { return "" }

func tryDispatchSappFull(*app.App, sappCLIOpts, string, []string) (bool, int) {
	return false, 0
}
