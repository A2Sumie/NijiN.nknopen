//go:build windows

// Package cardprep implements Windows raw PhysicalDrive safety guards,
// volume lock/dismount (FSCTL_LOCK_VOLUME + FSCTL_DISMOUNT_VOLUME), and
// kernel partition-table refresh (IOCTL_DISK_UPDATE_PROPERTIES).
package cardprep

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	fsctlLockVolume           = 0x00090018
	fsctlUnlockVolume         = 0x0009001C
	fsctlDismountVolume       = 0x00090020
	ioctlDiskUpdateProperties = 0x00070140

	winFileFlagWriteThrough = 0x80000000
	tokenQuery              = 0x0008
	tokenElevationClass     = 20
)

var (
	advapi32Card              = syscall.NewLazyDLL("advapi32.dll")
	procGetWindowsDirectoryW  = kernel32Card.NewProc("GetWindowsDirectoryW")
	procFlushFileBuffersCard  = kernel32Card.NewProc("FlushFileBuffers")
	procOpenProcessTokenCard  = advapi32Card.NewProc("OpenProcessToken")
	procGetTokenInfoCard      = advapi32Card.NewProc("GetTokenInformation")
)

// ErrSystemDiskRefused is returned if an operation targets the Windows OS disk.
var ErrSystemDiskRefused = errors.New("cardprep: refused to write to Windows system/boot disk")

type rawDiskHandle struct {
	file         *os.File
	isPhysDrive  bool
	lockedVols   []syscall.Handle
}

// IsAdminWindows reports whether the current Windows process holds an elevated
// administrator token (required for raw \\.\PhysicalDriveN writes).
func IsAdminWindows() bool {
	curProc, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	var token syscall.Handle
	r, _, _ := procOpenProcessTokenCard.Call(
		uintptr(curProc),
		tokenQuery,
		uintptr(unsafe.Pointer(&token)),
	)
	if r == 0 {
		return false
	}
	defer syscall.CloseHandle(token)

	var elevation uint32
	var retLen uint32
	r, _, _ = procGetTokenInfoCard.Call(
		uintptr(token),
		tokenElevationClass,
		uintptr(unsafe.Pointer(&elevation)),
		unsafe.Sizeof(elevation),
		uintptr(unsafe.Pointer(&retLen)),
	)
	return r != 0 && elevation != 0
}

func parsePhysicalDriveNumber(diskPath string) (uint32, bool) {
	up := strings.ToUpper(strings.TrimSpace(diskPath))
	const prefix = `\\.\PHYSICALDRIVE`
	if !strings.HasPrefix(up, prefix) {
		return 0, false
	}
	n, err := strconv.ParseUint(up[len(prefix):], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

func systemPhysicalDriveNumber() (uint32, bool) {
	buf := make([]uint16, 260)
	n, _, _ := procGetWindowsDirectoryW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n < 2 {
		return 0, false
	}
	winDir := syscall.UTF16ToString(buf[:n])
	if len(winDir) < 2 || winDir[1] != ':' {
		return 0, false
	}
	volPath := `\\.\` + winDir[:2]
	diskNum, okNum, _, _, _, _, _ := probeWin32Volume(volPath)
	return diskNum, okNum
}

func findMountedVolumesForDisk(targetDisk uint32) []string {
	buf := make([]uint16, 1024)
	n, _, _ := procGetLogicalDriveStringsW.Call(uintptr(len(buf)-1), uintptr(unsafe.Pointer(&buf[0])))
	if n == 0 {
		return nil
	}
	var vols []string
	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			root := syscall.UTF16ToString(buf[start:i])
			volPath := `\\.\` + strings.TrimSuffix(root, `\`)
			if diskNum, ok := volumePhysicalDriveNumber(volPath); ok && diskNum == targetDisk {
				vols = append(vols, volPath)
			}
		}
		start = i + 1
	}
	return vols
}

func volumePhysicalDriveNumber(volPath string) (uint32, bool) {
	u16, err := syscall.UTF16PtrFromString(volPath)
	if err != nil {
		return 0, false
	}
	h, err := syscall.CreateFile(
		u16,
		0,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return 0, false
	}
	defer syscall.CloseHandle(h)

	var sdn [12]byte
	var ret uint32
	r, _, _ := procDeviceIoControlCard.Call(
		uintptr(h),
		ioctlStorageGetDeviceNumber,
		0, 0,
		uintptr(unsafe.Pointer(&sdn[0])), uintptr(len(sdn)),
		uintptr(unsafe.Pointer(&ret)),
		0,
	)
	if r == 0 || ret < 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(sdn[4:8]), true
}

func lockAndDismountVolume(volPath string) (syscall.Handle, error) {
	u16, err := syscall.UTF16PtrFromString(volPath)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	h, err := syscall.CreateFile(
		u16,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return syscall.InvalidHandle, fmt.Errorf("open volume %s: %w", volPath, err)
	}

	var ret uint32
	var lockErr error
	locked := false
	for attempt := 0; attempt < 6; attempt++ {
		r, _, callErr := procDeviceIoControlCard.Call(
			uintptr(h),
			fsctlLockVolume,
			0, 0, 0, 0,
			uintptr(unsafe.Pointer(&ret)),
			0,
		)
		if r != 0 {
			locked = true
			break
		}
		lockErr = callErr
		time.Sleep(150 * time.Millisecond)
	}
	if !locked {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, fmt.Errorf("lock volume %s (please close Explorer windows or files open on this card): %w", volPath, lockErr)
	}

	r, _, callErr := procDeviceIoControlCard.Call(
		uintptr(h),
		fsctlDismountVolume,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&ret)),
		0,
	)
	if r == 0 {
		_, _, _ = procDeviceIoControlCard.Call(uintptr(h), fsctlUnlockVolume, 0, 0, 0, 0, uintptr(unsafe.Pointer(&ret)), 0)
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, fmt.Errorf("dismount volume %s: %w", volPath, callErr)
	}
	return h, nil
}

func openRawDiskRW(diskPath string) (*rawDiskHandle, error) {
	diskNum, isPhys := parsePhysicalDriveNumber(diskPath)
	if !isPhys {
		f, err := os.OpenFile(diskPath, os.O_RDWR, 0)
		if err != nil {
			return nil, err
		}
		return &rawDiskHandle{file: f}, nil
	}

	if sysNum, ok := systemPhysicalDriveNumber(); ok && diskNum == sysNum {
		return nil, fmt.Errorf("%w (PhysicalDrive%d hosts Windows OS)", ErrSystemDiskRefused, diskNum)
	}

	// Verify this physical drive is actually removable/external (never touch internal fixed disks).
	remDisks, lerr := ListRemovableDisks()
	if lerr == nil {
		allowed := false
		wantPath := strings.ToUpper(strings.TrimSpace(diskPath))
		for _, rd := range remDisks {
			if strings.ToUpper(strings.TrimSpace(rd.DevicePath)) == wantPath {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w (%s is not listed as a removable/external disk)", ErrSystemDiskRefused, diskPath)
		}
	}

	// Lock & dismount all mounted volumes on this physical drive before raw writes.
	volPaths := findMountedVolumesForDisk(diskNum)
	locked := make([]syscall.Handle, 0, len(volPaths))
	unlockAll := func() {
		var ret uint32
		for _, vh := range locked {
			_, _, _ = procDeviceIoControlCard.Call(uintptr(vh), fsctlUnlockVolume, 0, 0, 0, 0, uintptr(unsafe.Pointer(&ret)), 0)
			_ = syscall.CloseHandle(vh)
		}
	}
	for _, vp := range volPaths {
		vh, err := lockAndDismountVolume(vp)
		if err != nil {
			unlockAll()
			return nil, err
		}
		locked = append(locked, vh)
	}

	u16, err := syscall.UTF16PtrFromString(diskPath)
	if err != nil {
		unlockAll()
		return nil, err
	}
	dh, err := syscall.CreateFile(
		u16,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		winFileFlagWriteThrough,
		0,
	)
	if err != nil {
		unlockAll()
		return nil, fmt.Errorf("open raw disk %s (run as Administrator): %w", diskPath, err)
	}

	return &rawDiskHandle{
		file:        os.NewFile(uintptr(dh), diskPath),
		isPhysDrive: true,
		lockedVols:  locked,
	}, nil
}

func (h *rawDiskHandle) SyncAndRefresh() error {
	if h == nil || h.file == nil {
		return nil
	}
	if h.isPhysDrive {
		_, _, _ = procFlushFileBuffersCard.Call(h.file.Fd())
		var ret uint32
		_, _, _ = procDeviceIoControlCard.Call(
			h.file.Fd(),
			ioctlDiskUpdateProperties,
			0, 0, 0, 0,
			uintptr(unsafe.Pointer(&ret)),
			0,
		)
		return nil
	}
	return h.file.Sync()
}

func (h *rawDiskHandle) Close() error {
	if h == nil {
		return nil
	}
	var firstErr error
	if h.file != nil {
		if h.isPhysDrive {
			var ret uint32
			_, _, _ = procFlushFileBuffersCard.Call(h.file.Fd())
			_, _, _ = procDeviceIoControlCard.Call(
				h.file.Fd(),
				ioctlDiskUpdateProperties,
				0, 0, 0, 0,
				uintptr(unsafe.Pointer(&ret)),
				0,
			)
		}
		if err := h.file.Close(); err != nil {
			firstErr = err
		}
		h.file = nil
	}
	var ret uint32
	for _, vh := range h.lockedVols {
		_, _, _ = procDeviceIoControlCard.Call(uintptr(vh), fsctlUnlockVolume, 0, 0, 0, 0, uintptr(unsafe.Pointer(&ret)), 0)
		_ = syscall.CloseHandle(vh)
	}
	h.lockedVols = nil
	return firstErr
}
