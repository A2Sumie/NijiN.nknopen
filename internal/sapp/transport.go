// Package sapp transport helpers: pipe connections, Unix/TCP sockets, serial
// auto-detection, simulator wiring, and Linux/Android usbfd:// URI parsing.
package sapp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Default serial and USB CDC-ACM bulk endpoint defaults.
const (
	DefaultBaudRate        uint32 = 115200
	DefaultUSBFSBulkInEP   uint8  = 0x81
	DefaultUSBFSBulkOutEP  uint8  = 0x02
	DefaultUSBFSCtrlIface  uint32 = 0
	DefaultUSBFSDataIface  uint32 = 1
	DefaultUSBFSTimeoutMs  uint32 = 5000
	DefaultDialTimeout            = 5 * time.Second
)

// Sentinel transport errors.
var (
	ErrNoSerialPort      = errors.New("sapp: no USB CDC-ACM serial port detected")
	ErrSerialUnsupported = errors.New("sapp: serial transport unsupported on this platform")
	ErrUSBFSUnsupported  = errors.New("sapp: usbfd:// transport requires Linux/Android kernel usbfs")
	ErrBadUSBFSURI       = errors.New("sapp: invalid usbfd:// URI")
)

// USBFSConfig holds parsed parameters for an Android/Linux usbfs CDC-ACM transport.
type USBFSConfig struct {
	FD        int
	CtrlIface uint32
	DataIface uint32
	EPIn      uint8
	EPOut     uint8
	Baud      uint32
	TimeoutMs uint32
}

// ParseUSBFSURI parses a "usbfd://<fd>[?in=0x81&out=0x02&ctrl=0&data=1&baud=115200&timeout=5000]"
// transport specifier (used with Android Termux `termux-usb -r -e ...`).
func ParseUSBFSURI(spec string) (USBFSConfig, error) {
	if !strings.HasPrefix(spec, "usbfd://") {
		return USBFSConfig{}, fmt.Errorf("%w: must start with usbfd://", ErrBadUSBFSURI)
	}
	u, err := url.Parse(spec)
	if err != nil {
		return USBFSConfig{}, fmt.Errorf("%w: %v", ErrBadUSBFSURI, err)
	}
	fdStr := u.Host
	if fdStr == "" {
		fdStr = strings.TrimPrefix(u.Path, "/")
	}
	if fdStr == "" {
		return USBFSConfig{}, fmt.Errorf("%w: missing file descriptor number", ErrBadUSBFSURI)
	}
	fd, err := strconv.Atoi(fdStr)
	if err != nil || fd < 0 {
		return USBFSConfig{}, fmt.Errorf("%w: invalid fd %q", ErrBadUSBFSURI, fdStr)
	}

	cfg := USBFSConfig{
		FD:        fd,
		CtrlIface: DefaultUSBFSCtrlIface,
		DataIface: DefaultUSBFSDataIface,
		EPIn:      DefaultUSBFSBulkInEP,
		EPOut:     DefaultUSBFSBulkOutEP,
		Baud:      DefaultBaudRate,
		TimeoutMs: DefaultUSBFSTimeoutMs,
	}

	q := u.Query()
	parseOptUint := func(key string, bits int) (uint64, bool, error) {
		v := strings.TrimSpace(q.Get(key))
		if v == "" {
			return 0, false, nil
		}
		n, perr := strconv.ParseUint(v, 0, bits)
		if perr != nil {
			return 0, true, fmt.Errorf("%w: bad %s=%q", ErrBadUSBFSURI, key, v)
		}
		return n, true, nil
	}
	if v, ok, err := parseOptUint("in", 8); err != nil {
		return USBFSConfig{}, err
	} else if ok {
		if v&0x80 == 0 || v&0x0F == 0 {
			return USBFSConfig{}, fmt.Errorf("%w: bulk IN endpoint 0x%02x must have bit 7 set", ErrBadUSBFSURI, v)
		}
		cfg.EPIn = uint8(v)
	}
	if v, ok, err := parseOptUint("out", 8); err != nil {
		return USBFSConfig{}, err
	} else if ok {
		if v&0x80 != 0 || v&0x0F == 0 {
			return USBFSConfig{}, fmt.Errorf("%w: bulk OUT endpoint 0x%02x must have bit 7 clear", ErrBadUSBFSURI, v)
		}
		cfg.EPOut = uint8(v)
	}
	if v, ok, err := parseOptUint("ctrl", 32); err != nil {
		return USBFSConfig{}, err
	} else if ok {
		cfg.CtrlIface = uint32(v)
	}
	if v, ok, err := parseOptUint("data", 32); err != nil {
		return USBFSConfig{}, err
	} else if ok {
		cfg.DataIface = uint32(v)
	}
	if v, ok, err := parseOptUint("if", 32); err != nil {
		return USBFSConfig{}, err
	} else if ok {
		cfg.DataIface = uint32(v)
	}
	if v, ok, err := parseOptUint("baud", 32); err != nil {
		return USBFSConfig{}, err
	} else if ok && v > 0 {
		cfg.Baud = uint32(v)
	}
	if v, ok, err := parseOptUint("timeout", 32); err != nil {
		return USBFSConfig{}, err
	} else if ok && v > 0 {
		cfg.TimeoutMs = uint32(v)
	}

	return cfg, nil
}

// DialOptions controls optional simulator/transport configuration during DialWithOptions.
type DialOptions struct {
	Model   string // EXPEED 7 model name when dialing "sim" (default "Z8")
	CardDir string // optional host directory attached as card root for "sim"
	Baud    uint32 // serial baud rate (default 115200)
}

// Dial opens a SAPP NKNS v1 link from spec:
//   - "sim" or "sim:<MODEL>" — in-memory SimDevice over io.Pipe
//   - "unix://<path>"        — Unix domain socket (e.g. QEMU serial chardev)
//   - "tcp://<host:port>"    — TCP socket (e.g. QEMU telnet/tcp chardev)
//   - "usbfd://<fd>[?...]"   — Linux/Android Termux unrooted USB Host usbfs
//   - "stdio"                — stdin/stdout pipe
//   - "" or "auto"           — auto-detect first CDC-ACM serial port
//   - "<tty/COM path>"       — USB CDC-ACM serial port in raw mode
func Dial(spec string) (io.ReadWriteCloser, error) {
	return DialWithOptions(spec, DialOptions{})
}

// DialWithOptions opens a SAPP NKNS v1 link with optional simulator/serial settings.
func DialWithOptions(spec string, opts DialOptions) (io.ReadWriteCloser, error) {
	spec = strings.TrimSpace(spec)
	baud := opts.Baud
	if baud == 0 {
		baud = DefaultBaudRate
	}

	if spec == "sim" || strings.HasPrefix(spec, "sim:") {
		model := opts.Model
		if strings.HasPrefix(spec, "sim:") {
			model = strings.TrimPrefix(spec, "sim:")
		}
		if model == "" {
			model = "Z8"
		}
		sim, err := NewSimDevice(model)
		if err != nil {
			return nil, err
		}
		if opts.CardDir != "" {
			sim.AttachCardDir(opts.CardDir)
		}
		return sim.StartPipe(), nil
	}

	if strings.HasPrefix(spec, "unix://") {
		return DialSocket("unix", strings.TrimPrefix(spec, "unix://"))
	}
	if strings.HasPrefix(spec, "tcp://") {
		return DialSocket("tcp", strings.TrimPrefix(spec, "tcp://"))
	}
	if strings.HasPrefix(spec, "usbfd://") {
		cfg, err := ParseUSBFSURI(spec)
		if err != nil {
			return nil, err
		}
		return OpenUSBFS(cfg)
	}
	if spec == "stdio" {
		return &stdioConn{r: os.Stdin, w: os.Stdout}, nil
	}
	if spec == "" || spec == "auto" {
		ports := DetectSerialPorts()
		if len(ports) == 0 {
			return nil, fmt.Errorf("%w (specify --port <tty|COM|unix://...|usbfd://FD|sim>)", ErrNoSerialPort)
		}
		return OpenSerial(ports[0], baud)
	}
	return OpenSerial(spec, baud)
}

// DialSocket connects to a Unix or TCP socket carrying NKNS v1 frames (for QEMU
// chardev or remote bridge testing).
func DialSocket(network, address string) (io.ReadWriteCloser, error) {
	return net.DialTimeout(network, address, DefaultDialTimeout)
}

// pipeEnd pairs one reader and one writer from two opposite io.Pipes to form a
// full-duplex in-memory connection.
type pipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeEnd) Close() error {
	e1 := p.w.Close()
	e2 := p.r.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

// NewPipeConn returns a full-duplex pair of in-memory io.ReadWriteClosers.
func NewPipeConn() (client io.ReadWriteCloser, server io.ReadWriteCloser) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	return &pipeEnd{r: s2cR, w: c2sW}, &pipeEnd{r: c2sR, w: s2cW}
}

type stdioConn struct {
	r io.Reader
	w io.Writer
}

func (s *stdioConn) Read(b []byte) (int, error)  { return s.r.Read(b) }
func (s *stdioConn) Write(b []byte) (int, error) { return s.w.Write(b) }
func (s *stdioConn) Close() error                { return nil }
