//go:build darwin && !cgo

package transport

func platformTransport() Transport { return &icUSBTransport{} }

func extraPlatformTransports() map[string]Transport { return nil }
