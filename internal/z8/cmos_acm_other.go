//go:build !darwin && !linux && !windows

// SPDX-License-Identifier: Apache-2.0
// Fallback USB CDC-ACM serial stubs for platforms without native serial ioctl support.
package z8

func openACMSerial(path string, baud uint32) (acmPort, error) {
	return nil, ErrACMSerialUnsupported
}

func detectACMSerialPorts() []string {
	return nil
}
