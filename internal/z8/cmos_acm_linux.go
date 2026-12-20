//go:build linux

// SPDX-License-Identifier: Apache-2.0
// Pure-Go Linux USB CDC-ACM serial port implementation for Nikon Z 8 on-demand
// NKNACM console using stdlib syscall termios/ioctl (zero third-party deps).
package z8

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const acmLinuxCBAUDMask uint32 = 0x100f

type linuxACMSerial struct {
	f       *os.File
	fd      int
	timeout time.Duration
}

func (u *linuxACMSerial) SetReadTimeout(d time.Duration) {
	u.timeout = d
}

func (u *linuxACMSerial) FlushInput() {
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(u.fd), 0x540B, 2) // TCFLSH, TCIOFLUSH
}

func (u *linuxACMSerial) Read(p []byte) (int, error) {
	if u.timeout > 0 && u.fd >= 0 && u.fd < 1024 {
		if err := linuxWaitReadable(u.fd, u.timeout); err != nil {
			return 0, err
		}
	}
	return u.f.Read(p)
}

func (u *linuxACMSerial) Write(p []byte) (int, error) {
	return u.f.Write(p)
}

func (u *linuxACMSerial) Close() error {
	return u.f.Close()
}

func linuxWaitReadable(fd int, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return ErrACMTimeout
		}
		var rfds syscall.FdSet
		rfds.Bits[fd/64] |= 1 << (uint(fd) % 64)
		tv := syscall.NsecToTimeval(rem.Nanoseconds())
		n, err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			return ErrACMTimeout
		}
		return nil
	}
}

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
		return 0, fmt.Errorf("acm: unsupported baud rate %d", baud)
	}
}

func openACMSerial(path string, baud uint32) (acmPort, error) {
	if baud == 0 {
		baud = DefaultACMBaudRate
	}
	speed, err := linuxBaud(baud)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("acm: open serial %s: %w", path, err)
	}
	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCGETS, uintptr(unsafe.Pointer(&t))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("acm: TCGETS %s: %w", path, errno)
	}
	t.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	t.Oflag &^= syscall.OPOST
	t.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	t.Cflag &^= syscall.CSIZE | syscall.PARENB | acmLinuxCBAUDMask
	t.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD | speed
	t.Ispeed = speed
	t.Ospeed = speed
	t.Cc[syscall.VMIN] = 1
	t.Cc[syscall.VTIME] = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCSETS, uintptr(unsafe.Pointer(&t))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("acm: TCSETS %s: %w", path, errno)
	}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0x540B, 2)
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("acm: set blocking %s: %w", path, err)
	}
	return &linuxACMSerial{f: os.NewFile(uintptr(fd), path), fd: fd}, nil
}

func linuxSysfsMatchVID(devPath string) bool {
	base := filepath.Base(devPath)
	vidPath := filepath.Join("/sys/class/tty", base, "device", "..", "idVendor")
	raw, err := os.ReadFile(vidPath)
	if err != nil {
		return false
	}
	vid := strings.ToLower(strings.TrimSpace(string(raw)))
	return vid == "04b0" || vid == "1209" || vid == "cafe"
}

func detectACMSerialPorts() []string {
	m1, _ := filepath.Glob("/dev/ttyACM*")
	m2, _ := filepath.Glob("/dev/ttyUSB*")
	sort.Strings(m1)
	sort.Strings(m2)
	var preferred, rest []string
	seen := make(map[string]bool, len(m1)+len(m2))
	for _, group := range [][]string{m1, m2} {
		for _, p := range group {
			if seen[p] {
				continue
			}
			seen[p] = true
			if linuxSysfsMatchVID(p) {
				preferred = append(preferred, p)
			} else {
				rest = append(rest, p)
			}
		}
	}
	return append(preferred, rest...)
}
