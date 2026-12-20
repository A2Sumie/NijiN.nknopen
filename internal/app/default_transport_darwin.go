//go:build darwin

package app

import "nknopen/internal/transport"

func defaultTransport() string {
	reg := transport.Registry()
	if _, ok := reg["usb"]; ok {
		return "usb"
	}
	return "icusb"
}
