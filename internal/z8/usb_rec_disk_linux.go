// SPDX-License-Identifier: Apache-2.0
//go:build linux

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

// enableDirectFileIO is a safe no-op on Linux because O_DIRECT rejects unaligned
// close-time moov seek-patches; durability is guaranteed via explicit fsync().
func enableDirectFileIO(_ *os.File) error {
	return nil
}
