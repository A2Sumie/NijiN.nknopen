//go:build !darwin && !linux && !windows

// Package sapp fallback serial stubs for platforms without native serial ioctl support.
package sapp

import "io"

// OpenSerial returns ErrSerialUnsupported on unsupported operating systems.
func OpenSerial(path string, baud uint32) (io.ReadWriteCloser, error) {
	return nil, ErrSerialUnsupported
}

// DetectSerialPorts returns nil on unsupported operating systems.
func DetectSerialPorts() []string {
	return nil
}
