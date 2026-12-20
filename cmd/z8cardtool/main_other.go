//go:build !windows

// Package main provides the non-Windows CLI entry point for z8-card-tool.
package main

import "os"

func main() {
	os.Exit(RunCLI(os.Args[1:], os.Stdout))
}
