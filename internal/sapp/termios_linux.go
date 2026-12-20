//go:build linux

// Package sapp Linux/Android termios raw-mode configuration using stdlib syscall.
package sapp

import (
	"fmt"
	"syscall"
	"unsafe"
)

const linuxCBAUDMask uint32 = 0x100f

func linuxBaud(baud uint32) (uint32, error) {
	switch baud {
	case 9600:
		return syscall.B9600, nil
	case 19200:
		return syscall.B19200, nil
	case 38400:
		return syscall.B38400, nil
	case 57600:
		return syscall.B57600, nil
	case 115200:
		return syscall.B115200, nil
	case 230400:
		return syscall.B230400, nil
	case 460800:
		return syscall.B460800, nil
	case 921600:
		return syscall.B921600, nil
	default:
		return 0, fmt.Errorf("unsupported baud rate %d", baud)
	}
}

func configureRawTermios(fd uintptr, baud uint32) error {
	speed, err := linuxBaud(baud)
	if err != nil {
		return err
	}
	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	t.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	t.Oflag &^= syscall.OPOST
	t.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	t.Cflag &^= syscall.CSIZE | syscall.PARENB | linuxCBAUDMask
	t.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD | speed
	t.Ispeed = speed
	t.Ospeed = speed
	t.Cc[syscall.VMIN] = 1
	t.Cc[syscall.VTIME] = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	flushSerialInput(fd)
	return nil
}

func flushSerialInput(fd uintptr) {
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, 0x540B, 2) // TCFLSH, TCIOFLUSH
}

func setFdBit(rfds *syscall.FdSet, fd int) {
	rfds.Bits[fd/64] |= 1 << (uint(fd) % 64)
}

func selectReadable(nfd int, rfds *syscall.FdSet, tv *syscall.Timeval) (int, error) {
	return syscall.Select(nfd, rfds, nil, nil, tv)
}
