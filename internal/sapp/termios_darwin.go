//go:build darwin

// Package sapp macOS termios raw-mode configuration using stdlib syscall,
// supporting arbitrary baud rates via IOSSIOSPEED and asserting DTR/RTS for
// USB CDC-ACM devices.
package sapp

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	darwinIOSSIOSPEED uintptr = 0x80085402 // _IOW('T', 2, speed_t) (uint64 on 64-bit Darwin)
	darwinTIOCMBIS    uintptr = 0x8004746c // _IOW('t', 108, int)
	darwinTIOCFLUSH   uintptr = 0x80047410 // _IOW('t', 16, int)
	darwinTIOCMDTR    uint32  = 0x2
	darwinTIOCMRTS    uint32  = 0x4
)

func darwinStdBaud(baud uint32) (uint64, bool) {
	switch baud {
	case 9600:
		return syscall.B9600, true
	case 19200:
		return syscall.B19200, true
	case 38400:
		return syscall.B38400, true
	case 57600:
		return syscall.B57600, true
	case 115200:
		return syscall.B115200, true
	case 230400:
		return syscall.B230400, true
	default:
		return 0, false
	}
}

func configureRawTermios(fd uintptr, baud uint32) error {
	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGETA, uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	t.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	t.Oflag &^= syscall.OPOST
	t.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	t.Cflag &^= syscall.CSIZE | syscall.PARENB
	t.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD
	stdSpeed, isStd := darwinStdBaud(baud)
	if isStd {
		t.Ispeed = stdSpeed
		t.Ospeed = stdSpeed
	} else {
		t.Ispeed = syscall.B115200
		t.Ospeed = syscall.B115200
	}
	t.Cc[syscall.VMIN] = 1
	t.Cc[syscall.VTIME] = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCSETA, uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	if !isStd {
		speed := uint64(baud)
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, darwinIOSSIOSPEED, uintptr(unsafe.Pointer(&speed))); errno != 0 {
			return fmt.Errorf("IOSSIOSPEED(%d): %w", baud, errno)
		}
	}
	// Assert DTR/RTS so USB CDC-ACM devices enable their TX endpoint immediately,
	// and flush any stale buffered RX/TX bytes from a prior interrupted session.
	modemBits := darwinTIOCMDTR | darwinTIOCMRTS
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, darwinTIOCMBIS, uintptr(unsafe.Pointer(&modemBits)))
	flushSerialInput(fd)
	return nil
}

func flushSerialInput(fd uintptr) {
	flushBoth := int32(3) // FREAD | FWRITE
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, darwinTIOCFLUSH, uintptr(unsafe.Pointer(&flushBoth)))
}

func setFdBit(rfds *syscall.FdSet, fd int) {
	rfds.Bits[fd/32] |= 1 << (uint(fd) % 32)
}

func selectReadable(nfd int, rfds *syscall.FdSet, tv *syscall.Timeval) (int, error) {
	err := syscall.Select(nfd, rfds, nil, nil, tv)
	if err != nil {
		return 0, err
	}
	// On Darwin, syscall.Select returns only error; check if any bit remains set.
	for _, b := range rfds.Bits {
		if b != 0 {
			return 1, nil
		}
	}
	return 0, nil
}
