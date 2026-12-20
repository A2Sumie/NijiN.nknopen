//go:build !windows && !darwin

package transport

// platformTransport has no USB OS wrapper outside Windows (WPD) and macOS
// (IOKit USB / ImageCaptureCore); use the cross-platform "ptpip" TCP:15740 transport there.
func platformTransport() Transport { return nil }

func extraPlatformTransports() map[string]Transport { return nil }
