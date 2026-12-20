//go:build windows

// SPDX-License-Identifier: Apache-2.0
// Pure-Go Windows USB CDC-ACM COM port implementation for Nikon Z 8 on-demand
// NKNACM console via kernel32.dll (zero third-party deps).
package z8

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	acmKernel32         = syscall.NewLazyDLL("kernel32.dll")
	acmGetCommState     = acmKernel32.NewProc("GetCommState")
	acmSetCommState     = acmKernel32.NewProc("SetCommState")
	acmSetCommTimeouts  = acmKernel32.NewProc("SetCommTimeouts")
	acmSetupComm        = acmKernel32.NewProc("SetupComm")
	acmPurgeComm        = acmKernel32.NewProc("PurgeComm")
	acmQueryDosDeviceW  = acmKernel32.NewProc("QueryDosDeviceW")
)

type winACMSerial struct {
	f *os.File
	h syscall.Handle
}

type acmWinDCB struct {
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

type acmWinCommTimeouts struct {
	ReadIntervalTimeout         uint32
	ReadTotalTimeoutMultiplier  uint32
	ReadTotalTimeoutConstant    uint32
	WriteTotalTimeoutMultiplier uint32
	WriteTotalTimeoutConstant   uint32
}

const (
	acmDCBFlagBinary    = 1 << 0
	acmDCBFlagDTRNormal = 1 << 4
	acmDCBFlagRTSNormal = 1 << 12
	acmPurgeAll         = 0x000F
)

func (w *winACMSerial) SetReadTimeout(d time.Duration) {
	var to acmWinCommTimeouts
	if d > 0 {
		ms := uint32(d.Milliseconds())
		if ms == 0 {
			ms = 1
		}
		to = acmWinCommTimeouts{
			ReadIntervalTimeout:         200,
			ReadTotalTimeoutMultiplier:  0,
			ReadTotalTimeoutConstant:    ms,
			WriteTotalTimeoutMultiplier: 0,
			WriteTotalTimeoutConstant:   5000,
		}
	} else {
		to = acmWinCommTimeouts{
			WriteTotalTimeoutConstant: 5000,
		}
	}
	_, _, _ = acmSetCommTimeouts.Call(uintptr(w.h), uintptr(unsafe.Pointer(&to)))
}

func (w *winACMSerial) FlushInput() {
	_, _, _ = acmPurgeComm.Call(uintptr(w.h), acmPurgeAll)
}

func (w *winACMSerial) Read(p []byte) (int, error)  { return w.f.Read(p) }
func (w *winACMSerial) Write(p []byte) (int, error) { return w.f.Write(p) }
func (w *winACMSerial) Close() error                { return w.f.Close() }

func openACMSerial(path string, baud uint32) (acmPort, error) {
	if baud == 0 {
		baud = DefaultACMBaudRate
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
		return nil, fmt.Errorf("acm: open serial %s: %w", path, err)
	}
	var dcb acmWinDCB
	dcb.DCBlength = uint32(unsafe.Sizeof(dcb))
	if r, _, callErr := acmGetCommState.Call(uintptr(h), uintptr(unsafe.Pointer(&dcb))); r == 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("acm: GetCommState %s: %w", path, callErr)
	}
	dcb.BaudRate = baud
	dcb.Flags = acmDCBFlagBinary | acmDCBFlagDTRNormal | acmDCBFlagRTSNormal
	dcb.ByteSize = 8
	dcb.Parity = 0
	dcb.StopBits = 0
	if r, _, callErr := acmSetCommState.Call(uintptr(h), uintptr(unsafe.Pointer(&dcb))); r == 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("acm: SetCommState %s: %w", path, callErr)
	}
	_, _, _ = acmSetupComm.Call(uintptr(h), 65536, 65536)
	ws := &winACMSerial{f: os.NewFile(uintptr(h), path), h: h}
	ws.SetReadTimeout(0)
	ws.FlushInput()
	return ws, nil
}

func detectACMSerialPorts() []string {
	buf := make([]uint16, 65536)
	r, _, _ := acmQueryDosDeviceW.Call(0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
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
