//go:build linux

// Package cardprep queries logical sector size and capacity for Linux block
// devices using BLKSSZGET and BLKGETSIZE64.
package cardprep

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	blkSSZGet  = 0x1268     // _IO(0x12, 104)
	blkGetSize = 0x80081272 // _IOR(0x12, 114, uint64)
)

func queryDiskGeometry(f *os.File) (size int64, sectorSize int, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	if fi.Mode().IsRegular() {
		return fi.Size(), RequiredSectorSize, nil
	}
	var secSz int32
	var devSize uint64
	fd := f.Fd()
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, blkSSZGet, uintptr(unsafe.Pointer(&secSz))); errno != 0 {
		return 0, 0, errno
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, blkGetSize, uintptr(unsafe.Pointer(&devSize))); errno != 0 {
		return 0, 0, errno
	}
	return int64(devSize), int(secSz), nil
}
