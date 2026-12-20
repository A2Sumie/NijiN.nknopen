//go:build windows

// Package sapp opens USB CDC-ACM COM ports in raw 8N1 mode on Windows using
// kernel32.dll via Go standard library syscall (zero external dependencies).
package sapp

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32SAPP        = syscall.NewLazyDLL("kernel32.dll")
	procGetCommState    = kernel32SAPP.NewProc("GetCommState")
	procSetCommState    = kernel32SAPP.NewProc("SetCommState")
	procSetCommTimeouts = kernel32SAPP.NewProc("SetCommTimeouts")
	procSetupComm       = kernel32SAPP.NewProc("SetupComm")
	procPurgeComm       = kernel32SAPP.NewProc("PurgeComm")
	procQueryDosDeviceW = kernel32SAPP.NewProc("QueryDosDeviceW")
)

type winSerial struct {
	f *os.File
	h syscall.Handle
}

func (w *winSerial) SetReadTimeout(d time.Duration) {
	var to winCommTimeouts
	if d > 0 {
		ms := uint32(d.Milliseconds())
		if ms == 0 {
			ms = 1
		}
		to = winCommTimeouts{
			ReadIntervalTimeout:         500,
			ReadTotalTimeoutMultiplier:  0,
			ReadTotalTimeoutConstant:    ms,
			WriteTotalTimeoutMultiplier: 0,
			WriteTotalTimeoutConstant:   10000,
		}
	} else {
		// Blocking read for long on-device commands (NOR_VERIFY_BOOT, NOR_CRC32, CARD_BACKUP).
		to = winCommTimeouts{
			ReadIntervalTimeout:         0,
			ReadTotalTimeoutMultiplier:  0,
			ReadTotalTimeoutConstant:    0,
			WriteTotalTimeoutMultiplier: 0,
			WriteTotalTimeoutConstant:   10000,
		}
	}
	_, _, _ = procSetCommTimeouts.Call(uintptr(w.h), uintptr(unsafe.Pointer(&to)))
}

func (w *winSerial) FlushInput() {
	_, _, _ = procPurgeComm.Call(uintptr(w.h), purgeAll)
}

func (w *winSerial) Read(p []byte) (int, error)  { return w.f.Read(p) }
func (w *winSerial) Write(p []byte) (int, error) { return w.f.Write(p) }
func (w *winSerial) Close() error                { return w.f.Close() }

// winDCB matches the Win32 DCB structure (28 bytes).
type winDCB struct {
	DCBlength  uint32
	BaudRate   uint32
	Flags      uint32
	wReserved  uint16
	XonLim     uint16
	XoffLim    uint16
	ByteSize   byte
	Parity     byte
	StopBits   byte
	XonChar    byte
	XoffChar   byte
	ErrorChar  byte
	EofChar    byte
	EvtChar    byte
	wReserved1 uint16
}

// winCommTimeouts matches the Win32 COMMTIMEOUTS structure (20 bytes).
type winCommTimeouts struct {
	ReadIntervalTimeout         uint32
	ReadTotalTimeoutMultiplier  uint32
	ReadTotalTimeoutConstant    uint32
	WriteTotalTimeoutMultiplier uint32
	WriteTotalTimeoutConstant   uint32
}

const (
	dcbFlagBinary    = 1 << 0
	dcbFlagDTRNormal = 1 << 4
	dcbFlagRTSNormal = 1 << 12
	purgeAll         = 0x000F
)

// OpenSerial opens a Windows COM port (normalizing COM10+ to \\.\COM10) in raw 8N1 mode.
func OpenSerial(path string, baud uint32) (io.ReadWriteCloser, error) {
	if baud == 0 {
		baud = DefaultBaudRate
	}
	devPath := path
	if !strings.HasPrefix(devPath, `\\.\`) {
		devPath = `\\.\` + devPath
	}
	u16, err := syscall.UTF16PtrFromString(devPath)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(
		u16,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("sapp: open serial %s: %w", path, err)
	}

	var dcb winDCB
	dcb.DCBlength = uint32(unsafe.Sizeof(dcb))
	if r, _, callErr := procGetCommState.Call(uintptr(h), uintptr(unsafe.Pointer(&dcb))); r == 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("sapp: GetCommState %s: %w", path, callErr)
	}
	dcb.BaudRate = baud
	dcb.Flags = dcbFlagBinary | dcbFlagDTRNormal | dcbFlagRTSNormal
	dcb.ByteSize = 8
	dcb.Parity = 0   // NOPARITY
	dcb.StopBits = 0 // ONESTOPBIT
	if r, _, callErr := procSetCommState.Call(uintptr(h), uintptr(unsafe.Pointer(&dcb))); r == 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("sapp: SetCommState %s: %w", path, callErr)
	}

	_, _, _ = procSetupComm.Call(uintptr(h), 65536, 65536)
	ws := &winSerial{f: os.NewFile(uintptr(h), path), h: h}
	ws.SetReadTimeout(0)
	ws.FlushInput()
	return ws, nil
}

// DetectSerialPorts enumerates active Windows COM* ports via QueryDosDeviceW.
func DetectSerialPorts() []string {
	buf := make([]uint16, 65536)
	r, _, _ := procQueryDosDeviceW.Call(0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r == 0 {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < int(r); i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			name := syscall.UTF16ToString(buf[start:i])
			up := strings.ToUpper(name)
			if strings.HasPrefix(up, "COM") && len(up) > 3 {
				digits := true
				for _, ch := range up[3:] {
					if ch < '0' || ch > '9' {
						digits = false
						break
					}
				}
				if digits {
					out = append(out, name)
				}
			}
		}
		start = i + 1
	}
	sort.Strings(out)
	return out
}
