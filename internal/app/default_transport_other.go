//go:build !darwin

package app

func defaultTransport() string { return "wpd" }
