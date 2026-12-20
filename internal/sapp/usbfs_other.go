//go:build !linux

// Package sapp non-Linux stub for Android/Linux usbfs transport.
package sapp

import "io"

// OpenUSBFS returns ErrUSBFSUnsupported on non-Linux operating systems.
func OpenUSBFS(cfg USBFSConfig) (io.ReadWriteCloser, error) {
	return nil, ErrUSBFSUnsupported
}
