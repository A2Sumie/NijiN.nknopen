// SPDX-License-Identifier: Apache-2.0
//go:build darwin

package z8

import (
	"os"
	"syscall"
)

func detectDirFreeGB(dir string) (uint32, bool) {
	if dir == "" {
		return 0, false
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	freeBytes := uint64(st.Bavail) * uint64(st.Bsize)
	gb := freeBytes / (1024 * 1024 * 1024)
	if gb > 0xFFFFFFFF {
		gb = 0xFFFFFFFF
	}
	return uint32(gb), true
}

// enableDirectFileIO hints F_NOCACHE on macOS so multi-hundred-MB/s NVMe video
// writes bypass the unified buffer cache without restricting unaligned moov pwrites.
func enableDirectFileIO(f *os.File) error {
	if f == nil {
		return nil
	}
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), uintptr(syscall.F_NOCACHE), 1)
	if errno != 0 {
		return errno
	}
	return nil
}
