//go:build !windows

// Package cardprep provides cross-platform raw disk read/write handles for
// partition-table operations.
package cardprep

import "os"

type rawDiskHandle struct {
	file *os.File
}

func openRawDiskRW(diskPath string) (*rawDiskHandle, error) {
	f, err := os.OpenFile(diskPath, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &rawDiskHandle{file: f}, nil
}

func (h *rawDiskHandle) SyncAndRefresh() error {
	if h == nil || h.file == nil {
		return nil
	}
	if err := h.file.Sync(); err != nil {
		if fi, sterr := h.file.Stat(); sterr != nil || fi.Mode().IsRegular() {
			return err
		}
	}
	return nil
}

func (h *rawDiskHandle) Close() error {
	if h == nil || h.file == nil {
		return nil
	}
	err := h.file.Close()
	h.file = nil
	return err
}

// IsAdminWindows reports true on non-Windows platforms (no UAC elevation).
func IsAdminWindows() bool {
	return true
}
