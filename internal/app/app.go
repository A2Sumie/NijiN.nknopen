// Package app wires the tool together: configuration, edition (public vs full),
// logging and the confirmation gate for dangerous operations.
package app

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/cloud"
	"nknopen/internal/i18n"
	"nknopen/internal/transport"
)

// Version of the tool.
const Version = "1.0.0"

// Edition identifies the build flavour.
//
//	public — the shipping build: curated local feature surface, cloud layer
//	         implemented but switched off by default.
//	full   — the private build for the maintainer: cloud on by default and the
//	         complete command surface.
type Edition string

// Config is the runtime configuration.
type Config struct {
	Edition    Edition
	Cloud      cloud.Config
	Transport  string // usb | wpd | icusb | ptpip | sim | null | replay
	PTPIPAddr  string // host:port for --transport ptpip (default 192.168.1.1:15740)
	ReplayPath string // one recorded PTP container (hex) per line
	LogPath    string
	Lang       string // locale code (default: en)
	Verbose    bool
}

// DefaultConfig returns the shipping configuration of this build.
func DefaultConfig() Config {
	cfg := Config{
		Edition:   edition(),
		Cloud:     cloud.DefaultConfig(),
		Transport: defaultTransport(),
		LogPath:   filepath.Join(os.TempDir(), "nknopen.log"),
		Lang:      i18n.DefaultLocale,
	}
	cfg.Cloud.Enabled = cloudEnabledByDefault()
	if cfg.Edition == "full" {
		cfg.Cloud.Enabled = true
	}
	return cfg
}

// App is the running tool.
type App struct {
	Cfg     Config
	Log     *Log
	Session transport.Session
	Trans   transport.Transport
	EULA    cloud.EULAAcceptance
	in      *bufio.Reader

	// ConfirmOverride skips the interactive confirmation gate. It is only set
	// by the explicit --yes flag for scripted use; dangerous operations are
	// never silently executed without it.
	ConfirmOverride bool
}

// New builds the application object.
func New(cfg Config) *App {
	if cfg.Lang != "" {
		_ = i18n.SetLocale(cfg.Lang)
	}
	return &App{Cfg: cfg, Log: NewLog(cfg.LogPath)}
}

// Input returns the single buffered command-input stream. The UI and the
// confirmation gate must share it so neither reader can steal buffered lines.
func (a *App) Input() *bufio.Reader {
	if a.in == nil {
		a.in = bufio.NewReader(os.Stdin)
	}
	return a.in
}

// Transport returns the configured transport (or the first available one).
func (a *App) Transport() (transport.Transport, error) {
	reg := transport.Registry()
	t, ok := reg[a.Cfg.Transport]
	if !ok {
		return nil, fmt.Errorf(i18n.T("app.transport_unavailable"),
			a.Cfg.Transport, strings.Join(transport.Names(), ", "))
	}
	if a.Cfg.PTPIPAddr != "" {
		if p, ok := t.(*transport.PTPIPTransport); ok {
			p.Addr = a.Cfg.PTPIPAddr
		}
	}
	if a.Cfg.ReplayPath != "" {
		r, ok := t.(*transport.ReplayTransport)
		if !ok {
			return nil, fmt.Errorf("%s", i18n.T("app.replay_requires_transport"))
		}
		if err := r.Load(a.Cfg.ReplayPath); err != nil {
			return nil, err
		}
	}
	a.Trans = t
	return t, nil
}

// ConfirmDangerous is the gate for write/reset operations. The user must type
// the confirmation word; nothing is hidden, everything is explicit.
func (a *App) ConfirmDangerous(desc string) bool {
	if a.ConfirmOverride {
		a.Log.Write("confirm", desc+" (--yes)", true)
		return true
	}
	fmt.Print(i18n.Tf("app.confirm.prompt", desc))
	line, err := a.Input().ReadString('\n')
	if err != nil {
		return false
	}
	ok := strings.TrimSpace(line) == "YES"
	a.Log.Write("confirm", desc, ok)
	return ok
}

// Log is a tiny append-only log used by the probe page and the CLI.
type Log struct {
	Path string
}

// NewLog creates the log object.
func NewLog(path string) *Log { return &Log{Path: path} }

// Write appends one line.
func (l *Log) Write(kind, detail string, ok bool) {
	if l == nil || l.Path == "" {
		return
	}
	f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	status := "ok"
	if !ok {
		status = "fail"
	}
	fmt.Fprintf(f, "%s\t%s\t%s\t%s\n", time.Now().Format("2006-01-02 15:04:05"), kind, status, detail)
}

// Banner renders the tool identity block.
func (a *App) Banner() string {
	return i18n.Tf("app.banner",
		Version, a.Cfg.Edition, a.Cfg.Transport, cloudState(a.Cfg.Cloud.Enabled), i18n.Locale())
}

func cloudState(on bool) string {
	if on {
		return i18n.T("app.cloud.on")
	}
	return i18n.T("app.cloud.off")
}
