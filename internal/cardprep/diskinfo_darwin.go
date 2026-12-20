//go:build darwin

// Package cardprep queries logical block size and capacity for macOS raw/block
// disk nodes using DKIOCGETBLOCKSIZE and DKIOCGETBLOCKCOUNT.
package cardprep

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	dkiocGetBlockSize  = 0x40046418 // _IOR('d', 24, uint32)
	dkiocGetBlockCount = 0x40086419 // _IOR('d', 25, uint64)
)

func queryDiskGeometry(f *os.File) (size int64, sectorSize int, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	if fi.Mode().IsRegular() {
		return fi.Size(), RequiredSectorSize, nil
	}
	var blkSize uint32
	var blkCount uint64
	fd := f.Fd()
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, dkiocGetBlockSize, uintptr(unsafe.Pointer(&blkSize))); errno != 0 {
		return 0, 0, errno
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, dkiocGetBlockCount, uintptr(unsafe.Pointer(&blkCount))); errno != 0 {
		return 0, 0, errno
	}
	return int64(blkCount) * int64(blkSize), int(blkSize), nil
}
