// SPDX-License-Identifier: Apache-2.0
// Pure-Go USB CDC-ACM host console client for Nikon Z 8 on-demand NKNACM.BIN
// takeover (`nknopen z8 cmos acm-console`). Supports macOS/Linux/Windows native
// serial ports (zero third-party deps), unix:///tcp:// sockets for QEMU testing,
// non-interactive one-shot `--cmd`, interactive REPL, and `--exit-to-ptp`.
package z8

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Default USB CDC-ACM console settings.
const (
	DefaultACMBaudRate    uint32 = 115200
	DefaultACMReadTimeout        = 3 * time.Second
	DefaultACMIdleTimeout        = 200 * time.Millisecond
	DefaultACMPrompt             = "nknacm>"
)

// Sentinel errors returned by ACM serial helpers.
var (
	ErrACMTimeout           = errors.New("acm: read timeout")
	ErrACMNoPort            = errors.New("acm: no USB CDC-ACM serial port detected")
	ErrACMSerialUnsupported = errors.New("acm: native serial ports unsupported on this OS")
)

type acmPort interface {
	io.ReadWriteCloser
	SetReadTimeout(d time.Duration)
	FlushInput()
}

// netConnACMPort adapts a net.Conn (unix:// or tcp://) to acmPort.
type netConnACMPort struct {
	conn    net.Conn
	timeout time.Duration
}

func (n *netConnACMPort) SetReadTimeout(d time.Duration) { n.timeout = d }
func (n *netConnACMPort) FlushInput()                    {}
func (n *netConnACMPort) Close() error                   { return n.conn.Close() }
func (n *netConnACMPort) Write(p []byte) (int, error)    { return n.conn.Write(p) }
func (n *netConnACMPort) Read(p []byte) (int, error) {
	if n.timeout > 0 {
		_ = n.conn.SetReadDeadline(time.Now().Add(n.timeout))
	} else {
		_ = n.conn.SetReadDeadline(time.Time{})
	}
	k, err := n.conn.Read(p)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return k, ErrACMTimeout
	}
	return k, err
}

// AcmClient speaks line-oriented text commands to Nikon Z 8's on-demand
// NKNACM.BIN USB CDC-ACM console (or any mock io.ReadWriter in tests).
type AcmClient struct {
	rw          io.ReadWriter
	closer      io.Closer
	port        acmPort
	PortName    string
	Prompt      string
	ReadTimeout time.Duration
	IdleTimeout time.Duration
}

// NewAcmClient wraps an existing io.ReadWriter (serial port, socket, or mock)
// as an AcmClient.
func NewAcmClient(rw io.ReadWriter, portName string) *AcmClient {
	c := &AcmClient{
		rw:          rw,
		PortName:    portName,
		Prompt:      DefaultACMPrompt,
		ReadTimeout: DefaultACMReadTimeout,
		IdleTimeout: DefaultACMIdleTimeout,
	}
	if cl, ok := rw.(io.Closer); ok {
		c.closer = cl
	}
	if ap, ok := rw.(acmPort); ok {
		c.port = ap
	}
	return c
}

// DetectACMPorts returns candidate USB CDC-ACM serial device paths on the host OS.
func DetectACMPorts() []string {
	return detectACMSerialPorts()
}

// OpenACM opens a USB CDC-ACM console connection. portSpec may be:
//   - "" or "auto"      — auto-discover /dev/cu.usbmodem* (macOS), /dev/ttyACM* (Linux), COM* (Windows)
//   - "unix://<path>"   — Unix domain socket (e.g. QEMU USB-ACM chardev)
//   - "tcp://<h:p>"     — TCP socket
//   - "<device path>"   — explicit serial port path
func OpenACM(portSpec string, baud uint32) (*AcmClient, error) {
	spec := strings.TrimSpace(portSpec)
	if baud == 0 {
		baud = DefaultACMBaudRate
	}
	if strings.HasPrefix(spec, "unix://") {
		addr := strings.TrimPrefix(spec, "unix://")
		conn, err := net.DialTimeout("unix", addr, 5*time.Second)
		if err != nil {
			return nil, fmt.Errorf("acm: dial %s: %w", spec, err)
		}
		return NewAcmClient(&netConnACMPort{conn: conn}, spec), nil
	}
	if strings.HasPrefix(spec, "tcp://") {
		addr := strings.TrimPrefix(spec, "tcp://")
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			return nil, fmt.Errorf("acm: dial %s: %w", spec, err)
		}
		return NewAcmClient(&netConnACMPort{conn: conn}, spec), nil
	}
	if spec == "" || strings.EqualFold(spec, "auto") {
		ports := detectACMSerialPorts()
		if len(ports) == 0 {
			return nil, fmt.Errorf("%w (run 'nknopen z8 cmos acm-enter' first or specify --port)", ErrACMNoPort)
		}
		// If multiple serial ports exist, probe each for a live NKNACM prompt/banner.
		if len(ports) > 1 {
			for _, cand := range ports {
				p, err := openACMSerial(cand, baud)
				if err != nil {
					continue
				}
				cli := NewAcmClient(p, cand)
				if cli.probeBanner(350 * time.Millisecond) {
					return cli, nil
				}
				_ = cli.Close()
			}
		}
		// Fall back to the first openable candidate port.
		var lastErr error
		for _, cand := range ports {
			p, err := openACMSerial(cand, baud)
			if err == nil {
				return NewAcmClient(p, cand), nil
			}
			lastErr = err
		}
		return nil, fmt.Errorf("acm: failed to open any detected port (%v): %w", ports, lastErr)
	}
	p, err := openACMSerial(spec, baud)
	if err != nil {
		return nil, err
	}
	return NewAcmClient(p, spec), nil
}

// Close closes the underlying transport if it implements io.Closer.
func (c *AcmClient) Close() error {
	if c.closer != nil {
		return c.closer.Close()
	}
	return nil
}

// knownPromptSuffix reports whether raw currently ends with an NKNACM prompt.
func (c *AcmClient) knownPromptSuffix(raw string) (matched string, ok bool) {
	trimmed := strings.TrimRight(raw, " \t")
	candidates := []string{c.Prompt, "nknacm>", "z8acm>", "nkn>"}
	for _, p := range candidates {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.HasSuffix(trimmed, p) {
			return p, true
		}
	}
	return "", false
}

func (c *AcmClient) probeBanner(timeout time.Duration) bool {
	if _, err := c.rw.Write([]byte("\r\n")); err != nil {
		return false
	}
	txt, gotPrompt, _ := c.readUntilPrompt(timeout)
	low := strings.ToLower(txt)
	return gotPrompt || strings.Contains(low, "nknacm") || strings.Contains(low, "nknprobe")
}

// readUntilPrompt reads bytes until a recognized prompt suffix appears, EOF is
// reached, or read/idle timeouts expire.
func (c *AcmClient) readUntilPrompt(timeout time.Duration) (string, bool, error) {
	if timeout <= 0 {
		timeout = c.ReadTimeout
	}
	if timeout <= 0 {
		timeout = DefaultACMReadTimeout
	}
	idle := c.IdleTimeout
	if idle <= 0 {
		idle = DefaultACMIdleTimeout
	}

	var buf bytes.Buffer
	tmp := make([]byte, 512)
	deadline := time.Now().Add(timeout)

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return buf.String(), false, nil
		}
		if c.port != nil {
			step := rem
			if buf.Len() > 0 && idle < step {
				step = idle
			}
			c.port.SetReadTimeout(step)
		}
		n, err := c.rw.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			if _, ok := c.knownPromptSuffix(buf.String()); ok {
				return buf.String(), true, nil
			}
		}
		if err != nil {
			if errors.Is(err, ErrACMTimeout) {
				if buf.Len() > 0 {
					return buf.String(), false, nil
				}
				if time.Now().Before(deadline) {
					continue
				}
				return buf.String(), false, nil
			}
			if errors.Is(err, io.EOF) {
				_, gotPrompt := c.knownPromptSuffix(buf.String())
				return buf.String(), gotPrompt, io.EOF
			}
			return buf.String(), false, err
		}
		// Plain io.ReadWriter without timeout: stop if a prompt arrived or zero bytes returned.
		if c.port == nil && n == 0 {
			return buf.String(), false, nil
		}
	}
}

// cleanResponse normalizes CRLF to LF and trims echoed command & trailing prompt.
func (c *AcmClient) cleanResponse(cmd, raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	lines := strings.Split(s, "\n")
	cmdTrim := strings.TrimSpace(cmd)
	if len(lines) > 0 && cmdTrim != "" && strings.TrimSpace(lines[0]) == cmdTrim {
		lines = lines[1:]
	}
	for len(lines) > 0 {
		last := strings.TrimSpace(lines[len(lines)-1])
		if last == "" {
			lines = lines[:len(lines)-1]
			continue
		}
		if _, ok := c.knownPromptSuffix(last); ok && len(last) <= len(c.Prompt)+8 {
			lines = lines[:len(lines)-1]
			continue
		}
		break
	}
	return strings.Join(lines, "\n")
}

// ExecCommand sends one line command to NKNACM and returns its cleaned output.
func (c *AcmClient) ExecCommand(cmd string, timeout time.Duration) (string, error) {
	line := strings.TrimRight(cmd, "\r\n")
	if _, err := c.rw.Write([]byte(line + "\r\n")); err != nil {
		return "", fmt.Errorf("acm: write %q: %w", line, err)
	}
	raw, _, err := c.readUntilPrompt(timeout)
	if err != nil && !errors.Is(err, io.EOF) {
		return c.cleanResponse(line, raw), fmt.Errorf("acm: read response for %q: %w", line, err)
	}
	return c.cleanResponse(line, raw), nil
}

// ExitToPTP sends the "exit" command to NKNACM.BIN so it halts DWC3 CDC-ACM,
// restores Nikon's USB0 EXSUSBDP state, and re-enumerates as stock MTP/PTP.
// A clean USB disconnect (EOF / ENXIO / EIO) during exit is treated as success.
func (c *AcmClient) ExitToPTP() (string, error) {
	if _, err := c.rw.Write([]byte("exit\r\n")); err != nil {
		return "", fmt.Errorf("acm: write exit: %w", err)
	}
	raw, _, err := c.readUntilPrompt(1500 * time.Millisecond)
	cleaned := c.cleanResponse("exit", raw)
	if err != nil && !errors.Is(err, io.EOF) && !isACMDisconnectErr(err) {
		return cleaned, fmt.Errorf("acm: exit read error: %w", err)
	}
	return cleaned, nil
}

func isACMDisconnectErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "device not configured") ||
		strings.Contains(msg, "input/output error") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "closed")
}

// RunInteractive runs a line-oriented interactive console session copying
// commands from in to NKNACM and printing responses to out. Entering "exit"
// triggers ExitToPTP() cleanly; "quit" disconnects the host without exiting ACM.
func (c *AcmClient) RunInteractive(in io.Reader, out io.Writer, exitOnEOF bool) error {
	// Wake banner/prompt non-fatally.
	_, _ = c.rw.Write([]byte("\r\n"))
	if banner, _, err := c.readUntilPrompt(500 * time.Millisecond); err == nil || errors.Is(err, io.EOF) {
		if txt := c.cleanResponse("", banner); txt != "" {
			fmt.Fprintln(out, txt)
		}
	}

	promptLabel := c.Prompt
	if promptLabel == "" {
		promptLabel = DefaultACMPrompt
	}
	fmt.Fprintf(out, "Connected to %s (type 'help' for camera commands, 'exit' to return USB0 to MTP/PTP, 'quit' to detach)\n", c.PortName)

	sc := bufio.NewScanner(in)
	for {
		fmt.Fprintf(out, "%s ", promptLabel)
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return err
			}
			fmt.Fprintln(out)
			if exitOnEOF {
				resp, err := c.ExitToPTP()
				if resp != "" {
					fmt.Fprintln(out, resp)
				}
				return err
			}
			return nil
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if low == "quit" || low == "detach" {
			return nil
		}
		if low == "exit" {
			resp, err := c.ExitToPTP()
			if resp != "" {
				fmt.Fprintln(out, resp)
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(out, "=> Sent exit to NKNACM; USB0 returning to Nikon MTP/PTP.")
			return nil
		}
		resp, err := c.ExecCommand(line, c.ReadTimeout)
		if resp != "" {
			fmt.Fprintln(out, resp)
		}
		if err != nil {
			return err
		}
	}
}
