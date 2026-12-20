//go:build linux

// Package sapp implements unrooted Android/Linux USB Host CDC-ACM Bulk
// transport over kernel usbfs (for Termux `termux-usb -r -e ...` via
// `--port usbfd://<fd>`) using pure Go stdlib syscalls with zero CGO.
package sapp

import (
	"encoding/binary"
	"fmt"
	"io"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// Linux generic ioctl encoding (<asm-generic/ioctl.h>).
const (
	linuxIOCWrite uintptr = 1
	linuxIOCRead  uintptr = 2
)

func linuxIOC(dir, typ, nr, size uintptr) uintptr {
	return (dir << 30) | (size << 16) | (typ << 8) | nr
}

// usbdevfsCtrlTransfer matches Linux struct usbdevfs_ctrltransfer.
type usbdevfsCtrlTransfer struct {
	bRequestType uint8
	bRequest     uint8
	wValue       uint16
	wIndex       uint16
	wLength      uint16
	timeout      uint32
	data         unsafe.Pointer
}

// usbdevfsBulkTransfer matches Linux struct usbdevfs_bulktransfer.
type usbdevfsBulkTransfer struct {
	ep      uint32
	length  uint32
	timeout uint32
	data    unsafe.Pointer
}

var (
	ioctlUSBDevFSControl          = linuxIOC(linuxIOCRead|linuxIOCWrite, 'U', 0, unsafe.Sizeof(usbdevfsCtrlTransfer{}))
	ioctlUSBDevFSBulk             = linuxIOC(linuxIOCRead|linuxIOCWrite, 'U', 2, unsafe.Sizeof(usbdevfsBulkTransfer{}))
	ioctlUSBDevFSClaimInterface   = linuxIOC(linuxIOCRead, 'U', 15, unsafe.Sizeof(uint32(0)))
	ioctlUSBDevFSReleaseInterface = linuxIOC(linuxIOCRead, 'U', 16, unsafe.Sizeof(uint32(0)))
)

// USB CDC-ACM PSTN class requests.
const (
	cdcReqTypeClassIfaceOut uint8  = 0x21
	cdcReqSetLineCoding     uint8  = 0x20
	cdcReqSetControlLine    uint8  = 0x22
	cdcControlDTRRTS        uint16 = 0x0003
	usbfsBulkChunkMax              = 16384
	usbfsRxBufSize                 = 4096
)

type usbfsConn struct {
	mu      sync.Mutex
	fd      int
	cfg     USBFSConfig
	claimed []uint32
	rxBuf   []byte
	closed  bool
}

// OpenUSBFS claims the CDC-ACM interface(s) on an already-opened Linux/Android
// usbfs file descriptor, configures 8N1 line coding and DTR/RTS, and returns a
// full-duplex Bulk IN/OUT io.ReadWriteCloser.
func OpenUSBFS(cfg USBFSConfig) (io.ReadWriteCloser, error) {
	if cfg.FD < 0 {
		return nil, fmt.Errorf("%w: fd=%d", ErrBadUSBFSURI, cfg.FD)
	}
	if cfg.Baud == 0 {
		cfg.Baud = DefaultBaudRate
	}
	if cfg.TimeoutMs == 0 {
		cfg.TimeoutMs = DefaultUSBFSTimeoutMs
	}
	if cfg.EPIn == 0 {
		cfg.EPIn = DefaultUSBFSBulkInEP
	}
	if cfg.EPOut == 0 {
		cfg.EPOut = DefaultUSBFSBulkOutEP
	}

	c := &usbfsConn{fd: cfg.FD, cfg: cfg}

	// Best-effort claim on CDC control interface if distinct from data interface.
	if cfg.CtrlIface != cfg.DataIface {
		iface := cfg.CtrlIface
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(cfg.FD), ioctlUSBDevFSClaimInterface, uintptr(unsafe.Pointer(&iface))); errno == 0 {
			c.claimed = append(c.claimed, iface)
		}
	}

	// Claim Bulk data interface (required).
	dataIface := cfg.DataIface
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(cfg.FD), ioctlUSBDevFSClaimInterface, uintptr(unsafe.Pointer(&dataIface))); errno != 0 {
		c.releaseClaimed()
		return nil, fmt.Errorf("sapp: usbfs claim interface %d on fd %d: %w", dataIface, cfg.FD, errno)
	}
	c.claimed = append(c.claimed, dataIface)

	// Configure CDC-ACM line coding (baud, 1 stop bit, no parity, 8 data bits).
	var lineCoding [7]byte
	binary.LittleEndian.PutUint32(lineCoding[0:4], cfg.Baud)
	lineCoding[4] = 0 // 1 stop bit
	lineCoding[5] = 0 // no parity
	lineCoding[6] = 8 // 8 data bits
	ctrl := usbdevfsCtrlTransfer{
		bRequestType: cdcReqTypeClassIfaceOut,
		bRequest:     cdcReqSetLineCoding,
		wValue:       0,
		wIndex:       uint16(cfg.CtrlIface),
		wLength:      uint16(len(lineCoding)),
		timeout:      cfg.TimeoutMs,
		data:         unsafe.Pointer(&lineCoding[0]),
	}
	// Some bare-metal CDC gadgets ignore SET_LINE_CODING; do not abort if STALL/EPIPE.
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(cfg.FD), ioctlUSBDevFSControl, uintptr(unsafe.Pointer(&ctrl)))
	runtime.KeepAlive(&lineCoding)

	// Assert DTR | RTS so CDC-ACM devices begin transmitting.
	dtrCtrl := usbdevfsCtrlTransfer{
		bRequestType: cdcReqTypeClassIfaceOut,
		bRequest:     cdcReqSetControlLine,
		wValue:       cdcControlDTRRTS,
		wIndex:       uint16(cfg.CtrlIface),
		wLength:      0,
		timeout:      cfg.TimeoutMs,
		data:         nil,
	}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(cfg.FD), ioctlUSBDevFSControl, uintptr(unsafe.Pointer(&dtrCtrl)))

	return c, nil
}

func (c *usbfsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.EOF
	}
	if len(c.rxBuf) > 0 {
		n := copy(p, c.rxBuf)
		c.rxBuf = c.rxBuf[n:]
		return n, nil
	}

	reqLen := len(p)
	if reqLen < usbfsRxBufSize {
		reqLen = usbfsRxBufSize
	}
	if reqLen > usbfsBulkChunkMax {
		reqLen = usbfsBulkChunkMax
	}
	tmp := make([]byte, reqLen)
	for {
		xfer := usbdevfsBulkTransfer{
			ep:      uint32(c.cfg.EPIn),
			length:  uint32(len(tmp)),
			timeout: c.cfg.TimeoutMs,
			data:    unsafe.Pointer(&tmp[0]),
		}
		r, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(c.fd), ioctlUSBDevFSBulk, uintptr(unsafe.Pointer(&xfer)))
		runtime.KeepAlive(tmp)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return 0, fmt.Errorf("sapp: usbfs bulk IN (ep 0x%02x): %w", c.cfg.EPIn, errno)
		}
		got := int(r)
		if got == 0 {
			continue // zero-length USB packet; wait for actual payload
		}
		n := copy(p, tmp[:got])
		if got > n {
			c.rxBuf = append(c.rxBuf[:0], tmp[n:got]...)
		}
		return n, nil
	}
}

func (c *usbfsConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for total < len(p) {
		chunk := len(p) - total
		if chunk > usbfsBulkChunkMax {
			chunk = usbfsBulkChunkMax
		}
		slice := p[total : total+chunk]
		for {
			xfer := usbdevfsBulkTransfer{
				ep:      uint32(c.cfg.EPOut),
				length:  uint32(len(slice)),
				timeout: c.cfg.TimeoutMs,
				data:    unsafe.Pointer(&slice[0]),
			}
			r, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(c.fd), ioctlUSBDevFSBulk, uintptr(unsafe.Pointer(&xfer)))
			runtime.KeepAlive(slice)
			if errno == syscall.EINTR {
				continue
			}
			if errno != 0 {
				return total, fmt.Errorf("sapp: usbfs bulk OUT (ep 0x%02x): %w", c.cfg.EPOut, errno)
			}
			if int(r) == 0 {
				return total, io.ErrShortWrite
			}
			total += int(r)
			break
		}
	}
	return total, nil
}

func (c *usbfsConn) releaseClaimed() {
	for i := len(c.claimed) - 1; i >= 0; i-- {
		iface := c.claimed[i]
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(c.fd), ioctlUSBDevFSReleaseInterface, uintptr(unsafe.Pointer(&iface)))
	}
	c.claimed = nil
}

func (c *usbfsConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.releaseClaimed()
	return syscall.Close(c.fd)
}
