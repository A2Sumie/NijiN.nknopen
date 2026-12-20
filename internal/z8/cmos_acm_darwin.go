//go:build darwin

// SPDX-License-Identifier: Apache-2.0
// Pure-Go macOS (Darwin) USB CDC-ACM serial port implementation for Nikon Z 8
// on-demand NKNACM console using stdlib syscall termios/ioctl (zero third-party deps).
package z8

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
	"unsafe"
)

const (
	acmDarwinIOSSIOSPEED uintptr = 0x80085402 // _IOW('T', 2, speed_t)
	acmDarwinTIOCMBIS    uintptr = 0x8004746c // _IOW('t', 108, int)
	acmDarwinTIOCFLUSH   uintptr = 0x80047410 // _IOW('t', 16, int)
	acmDarwinTIOCMDTR    uint32  = 0x2
	acmDarwinTIOCMRTS    uint32  = 0x4
)

type darwinACMSerial struct {
	f       *os.File
	fd      int
	timeout time.Duration
}

func (u *darwinACMSerial) SetReadTimeout(d time.Duration) {
	u.timeout = d
}

func (u *darwinACMSerial) FlushInput() {
	flushBoth := int32(3) // FREAD | FWRITE
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(u.fd), acmDarwinTIOCFLUSH, uintptr(unsafe.Pointer(&flushBoth)))
}

func (u *darwinACMSerial) Read(p []byte) (int, error) {
	if u.timeout > 0 && u.fd >= 0 && u.fd < 1024 {
		if err := darwinWaitReadable(u.fd, u.timeout); err != nil {
			return 0, err
		}
	}
	return u.f.Read(p)
}

func (u *darwinACMSerial) Write(p []byte) (int, error) {
	return u.f.Write(p)
}

func (u *darwinACMSerial) Close() error {
	return u.f.Close()
}

func darwinWaitReadable(fd int, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return ErrACMTimeout
		}
		var rfds syscall.FdSet
		rfds.Bits[fd/32] |= 1 << (uint(fd) % 32)
		tv := syscall.NsecToTimeval(rem.Nanoseconds())
		err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		ready := false
		for _, b := range rfds.Bits {
			if b != 0 {
				ready = true
				break
			}
		}
		if !ready {
			return ErrACMTimeout
		}
		return nil
	}
}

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

func openACMSerial(path string, baud uint32) (acmPort, error) {
	if baud == 0 {
		baud = DefaultACMBaudRate
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("acm: open serial %s: %w", path, err)
	}
	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TIOCGETA, uintptr(unsafe.Pointer(&t))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("acm: TIOCGETA %s: %w", path, errno)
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
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TIOCSETA, uintptr(unsafe.Pointer(&t))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("acm: TIOCSETA %s: %w", path, errno)
	}
	if !isStd {
		speed := uint64(baud)
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), acmDarwinIOSSIOSPEED, uintptr(unsafe.Pointer(&speed))); errno != 0 {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("acm: IOSSIOSPEED(%d) %s: %w", baud, path, errno)
		}
	}
	// Assert DTR/RTS so USB CDC-ACM bulk TX activates immediately.
	modemBits := acmDarwinTIOCMDTR | acmDarwinTIOCMRTS
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), acmDarwinTIOCMBIS, uintptr(unsafe.Pointer(&modemBits)))
	flushBoth := int32(3)
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), acmDarwinTIOCFLUSH, uintptr(unsafe.Pointer(&flushBoth)))

	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("acm: set blocking %s: %w", path, err)
	}
	return &darwinACMSerial{f: os.NewFile(uintptr(fd), path), fd: fd}, nil
}

func detectACMSerialPorts() []string {
	m1, _ := filepath.Glob("/dev/cu.usbmodem*")
	m2, _ := filepath.Glob("/dev/cu.usbserial*")
	sort.Strings(m1)
	sort.Strings(m2)
	seen := make(map[string]bool, len(m1)+len(m2))
	var out []string
	for _, group := range [][]string{m1, m2} {
		for _, p := range group {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}
