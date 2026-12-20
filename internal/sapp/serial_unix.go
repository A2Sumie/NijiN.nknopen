//go:build darwin || linux

// Package sapp opens USB CDC-ACM serial ports in raw 8N1 mode on macOS and
// Linux/Android using pure Go standard library syscalls.
package sapp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"
	"time"
)

// ErrSerialTimeout is returned when a serial read exceeds its configured timeout.
var ErrSerialTimeout = errors.New("sapp: serial read timeout")

type unixSerial struct {
	f       *os.File
	fd      int
	timeout time.Duration
}

func (u *unixSerial) SetReadTimeout(d time.Duration) {
	u.timeout = d
}

func (u *unixSerial) FlushInput() {
	flushSerialInput(uintptr(u.fd))
}

func (u *unixSerial) Read(p []byte) (int, error) {
	if u.timeout > 0 && u.fd >= 0 && u.fd < 1024 {
		if err := waitReadable(u.fd, u.timeout); err != nil {
			return 0, err
		}
	}
	return u.f.Read(p)
}

func (u *unixSerial) Write(p []byte) (int, error) {
	return u.f.Write(p)
}

func (u *unixSerial) Close() error {
	return u.f.Close()
}

func waitReadable(fd int, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return ErrSerialTimeout
		}
		var rfds syscall.FdSet
		setFdBit(&rfds, fd)
		tv := syscall.NsecToTimeval(rem.Nanoseconds())
		n, err := selectReadable(fd+1, &rfds, &tv)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			return ErrSerialTimeout
		}
		return nil
	}
}

// OpenSerial opens a Unix TTY device in raw mode at the requested baud rate.
func OpenSerial(path string, baud uint32) (io.ReadWriteCloser, error) {
	if baud == 0 {
		baud = DefaultBaudRate
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("sapp: open serial %s: %w", path, err)
	}
	if err := configureRawTermios(uintptr(fd), baud); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("sapp: configure termios %s: %w", path, err)
	}
	// Clear O_NONBLOCK so normal blocking Read/Write semantics apply cleanly.
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("sapp: set blocking %s: %w", path, err)
	}
	return &unixSerial{f: os.NewFile(uintptr(fd), path), fd: fd}, nil
}

// DetectSerialPorts returns candidate USB CDC-ACM / USB-UART serial device paths.
func DetectSerialPorts() []string {
	var groups [][]string
	if runtime.GOOS == "darwin" {
		m1, _ := filepath.Glob("/dev/cu.usbmodem*")
		m2, _ := filepath.Glob("/dev/cu.usbserial*")
		sort.Strings(m1)
		sort.Strings(m2)
		groups = [][]string{m1, m2}
	} else {
		m1, _ := filepath.Glob("/dev/ttyACM*")
		m2, _ := filepath.Glob("/dev/ttyUSB*")
		sort.Strings(m1)
		sort.Strings(m2)
		groups = [][]string{m1, m2}
	}
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, p := range g {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}
