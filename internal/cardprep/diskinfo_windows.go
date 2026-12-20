//go:build windows

// Package cardprep queries disk sector size and capacity on Windows via
// IOCTL_DISK_GET_DRIVE_GEOMETRY_EX for raw PhysicalDrive handles.
package cardprep

import (
	"encoding/binary"
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32Card            = syscall.NewLazyDLL("kernel32.dll")
	procDeviceIoControlCard = kernel32Card.NewProc("DeviceIoControl")
)

const ioctlDiskGetDriveGeometryEx = 0x000700A0

func queryDiskGeometry(f *os.File) (size int64, sectorSize int, err error) {
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
		return fi.Size(), RequiredSectorSize, nil
	}
	// DISK_GEOMETRY_EX:
	//   0..23: DISK_GEOMETRY (Cylinders i64, MediaType u32, TracksPerCyl u32, SectorsPerTrack u32, BytesPerSector u32 @ +20)
	//  24..31: DiskSize (int64 LE)
	var out [64]byte
	var returned uint32
	r, _, callErr := procDeviceIoControlCard.Call(
		f.Fd(),
		ioctlDiskGetDriveGeometryEx,
		0, 0,
		uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)),
		uintptr(unsafe.Pointer(&returned)),
		0,
	)
	if r == 0 {
		return 0, 0, callErr
	}
	secSz := int(binary.LittleEndian.Uint32(out[20:24]))
	diskSz := int64(binary.LittleEndian.Uint64(out[24:32]))
	return diskSz, secSz, nil
}
