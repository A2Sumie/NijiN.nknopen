// ptpd is a loopback-only, read-only PTP test daemon for a locally attached camera.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/opcode"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

const defaultListenAddr = "127.0.0.1:17863"

type reply struct {
	OK        bool                     `json:"ok"`
	Error     string                   `json:"error,omitempty"`
	Device    string                   `json:"device,omitempty"`
	Devices   []transport.Device       `json:"devices,omitempty"`
	Summary   *transport.DeviceSummary `json:"summary,omitempty"`
	Code      uint16                   `json:"code,omitempty"`
	Params    []uint32                 `json:"params,omitempty"`
	Bytes     int                      `json:"bytes,omitempty"`
	DataHex   string                   `json:"dataHex,omitempty"`
	Note      string                   `json:"note,omitempty"`
	MaintOpen bool                     `json:"maintOpen"`
	ReadOnly  bool                     `json:"readOnly"`
}

type worker struct {
	transport transport.Transport
	session   transport.Session
	device    string
	areaOpen  bool
	jobs      chan func()
}

func newWorker(trName string) (*worker, error) {
	reg := transport.Registry()
	tr, ok := reg[trName]
	if !ok || tr == nil {
		return nil, fmt.Errorf("transport %q unavailable (have: %s)", trName, strings.Join(transport.Names(), ", "))
	}
	return &worker{transport: tr, jobs: make(chan func())}, nil
}

func (w *worker) run() {
	for job := range w.jobs {
		job()
	}
	_ = w.close()
}

func (w *worker) submit(job func()) {
	done := make(chan struct{})
	w.jobs <- func() {
		defer close(done)
		job()
	}
	<-done
}

func (w *worker) open() error {
	if w.session != nil {
		return nil
	}
	devs, err := w.transport.Enumerate()
	if err != nil {
		return err
	}
	id := ""
	for _, dev := range devs {
		if strings.Contains(strings.ToLower(dev.ID), "vid_04b0") {
			id = dev.ID
			break
		}
	}
	if id == "" && w.transport.Name() == "sim" && len(devs) > 0 {
		id = devs[0].ID
	}
	if id == "" {
		return fmt.Errorf("no Nikon WPD device found")
	}
	sess, err := w.transport.Open(id)
	if err != nil {
		return err
	}
	w.session = sess
	w.device = id
	w.areaOpen = false
	return nil
}

func (w *worker) ensureMaintLocked() error {
	if w.session == nil {
		return fmt.Errorf("device is not open")
	}
	if w.areaOpen {
		return nil
	}
	res, err := w.session.Exec((&cmds.Builder{}).AreaOpen())
	if err != nil {
		return err
	}
	if !res.OK {
		return fmt.Errorf("0xf001 maintenance enable failed: 0x%04x", res.Code)
	}
	w.areaOpen = true
	return nil
}

func (w *worker) close() error {
	if w.session == nil {
		return nil
	}
	if w.areaOpen {
		_, _ = w.session.Exec((&cmds.Builder{}).AreaClose())
		w.areaOpen = false
	}
	err := w.session.Close()
	w.session = nil
	w.device = ""
	return err
}

func (w *worker) exec(cmd cmds.Command, autoMaint bool) reply {
	var out reply
	w.submit(func() {
		out.ReadOnly = true
		out.Device = w.device
		if w.session == nil {
			out.Error = "device is not open"
			return
		}
		if autoMaint && cmds.NeedsMaint(cmd) {
			if err := w.ensureMaintLocked(); err != nil {
				out.Error = err.Error()
				out.MaintOpen = w.areaOpen
				return
			}
		}
		res, err := w.session.Exec(cmd)
		if cmds.IsMaintOpen(cmd) && res.OK {
			w.areaOpen = true
		} else if (cmds.IsMaintClose(cmd) || cmd.Wire.Code == ptp.OCCloseSession) && res.OK {
			w.areaOpen = false
		}
		out.MaintOpen = w.areaOpen
		out.Code = res.Code
		out.Params = res.Params
		out.Bytes = len(res.Data)
		out.DataHex = hex.EncodeToString(res.Data)
		out.Note = res.Note
		out.OK = err == nil && res.OK
		if err != nil {
			out.Error = err.Error()
		} else if res.Err != "" {
			out.Error = res.Err
		} else if !res.OK {
			out.Error = fmt.Sprintf("PTP response 0x%04x", res.Code)
		}
	})
	return out
}

type readRequest struct {
	Opcode   string   `json:"opcode"`
	Params   []uint32 `json:"params"`
	ReadSize uint64   `json:"readSize"`
	NoMaint  bool     `json:"noMaint,omitempty"`
}

type addrReadRequest struct {
	Addr      string `json:"addr"`
	Size      uint64 `json:"size"`
	AllowMMIO bool   `json:"allowMMIO,omitempty"`
}

func parseOpcode(s string) (uint16, error) {
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"), 16, 16)
	return uint16(v), err
}

func readCommand(req readRequest) (cmds.Command, error) {
	code, err := parseOpcode(req.Opcode)
	if err != nil {
		return cmds.Command{}, err
	}
	b := &cmds.Builder{}
	switch code {
	case 0x1001:
		if req.ReadSize == 0 {
			return b.GetDeviceInfo(), nil
		}
	case 0x1014, 0x1015, 0x94ff:
	default:
		return cmds.Command{}, fmt.Errorf("read-only daemon accepts opcodes 0x1001, 0x1014, 0x1015 and 0x94ff")
	}
	cmd := b.Raw(code, req.Params, nil)
	cmd.Name = "ptpd.read"
	cmd.Desc = "ptpd read-only request"
	cmd.Danger = false
	cmd.Msg = propkey.DataToRead(code, req.ReadSize, req.Params...)
	return cmd, nil
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

func main() {
	reg := transport.Registry()
	defaultTr := "wpd"
	if _, ok := reg["usb"]; ok {
		defaultTr = "usb"
	} else if _, ok := reg["wpd"]; !ok {
		defaultTr = "sim"
	}
	listen := flag.String("listen", defaultListenAddr, "loopback listen address")
	trName := flag.String("transport", defaultTr, "transport (usb|wpd|icusb|ptpip|sim)")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	w, err := newWorker(*trName)
	if err != nil {
		log.Fatalf("transport: %v", err)
	}
	go w.run()
	if err := func() error {
		var openErr error
		w.submit(func() { openErr = w.open() })
		return openErr
	}(); err != nil {
		log.Fatalf("open camera: %v", err)
	}
	log.Printf("camera open (%s): %s", *trName, w.device)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(rw http.ResponseWriter, _ *http.Request) {
		out := reply{ReadOnly: true}
		w.submit(func() {
			out.OK = w.session != nil
			out.Device = w.device
			out.MaintOpen = w.areaOpen
		})
		writeJSON(rw, out)
	})
	mux.HandleFunc("/devices", func(rw http.ResponseWriter, _ *http.Request) {
		out := reply{ReadOnly: true}
		w.submit(func() {
			devs, err := w.transport.Enumerate()
			out.Devices = devs
			out.MaintOpen = w.areaOpen
			out.OK = err == nil
			if err != nil {
				out.Error = err.Error()
			}
		})
		writeJSON(rw, out)
	})
	mux.HandleFunc("/device-props", func(rw http.ResponseWriter, _ *http.Request) {
		out := reply{ReadOnly: true}
		w.submit(func() {
			out.Device = w.device
			out.MaintOpen = w.areaOpen
			sr, ok := w.session.(transport.DeviceSummaryReader)
			if !ok {
				out.Error = "transport does not support WPD DEVICE properties"
				return
			}
			sum, err := sr.ReadDeviceSummary()
			if err != nil {
				out.Error = err.Error()
				return
			}
			out.Summary = &sum
			out.OK = true
		})
		writeJSON(rw, out)
	})
	mux.HandleFunc("/get-device-info", func(rw http.ResponseWriter, _ *http.Request) {
		writeJSON(rw, w.exec((&cmds.Builder{}).GetDeviceInfo(), false))
	})
	mux.HandleFunc("/area", func(rw http.ResponseWriter, r *http.Request) {
		var req struct {
			Open bool `json:"open"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(rw, reply{Error: err.Error(), ReadOnly: true})
			return
		}
		b := &cmds.Builder{}
		if req.Open {
			writeJSON(rw, w.exec(b.AreaOpen(), false))
		} else {
			writeJSON(rw, w.exec(b.AreaClose(), false))
		}
	})
	mux.HandleFunc("/session", func(rw http.ResponseWriter, r *http.Request) {
		var req struct {
			Open bool `json:"open"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(rw, reply{Error: err.Error(), ReadOnly: true})
			return
		}
		b := &cmds.Builder{}
		if req.Open {
			writeJSON(rw, w.exec(b.OpenSession(1), false))
		} else {
			writeJSON(rw, w.exec(b.CloseSession(1), false))
		}
	})
	mux.HandleFunc("/read", func(rw http.ResponseWriter, r *http.Request) {
		var req readRequest
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(rw, reply{Error: err.Error(), ReadOnly: true})
			return
		}
		cmd, err := readCommand(req)
		if err != nil {
			writeJSON(rw, reply{Error: err.Error(), ReadOnly: true})
			return
		}
		writeJSON(rw, w.exec(cmd, !req.NoMaint))
	})
	mux.HandleFunc("/addr-read", func(rw http.ResponseWriter, r *http.Request) {
		var req addrReadRequest
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(rw, reply{Error: err.Error(), ReadOnly: true})
			return
		}
		addr, err := strconv.ParseUint(strings.ReplaceAll(strings.TrimSpace(req.Addr), "_", ""), 0, 64)
		if err != nil {
			writeJSON(rw, reply{Error: fmt.Sprintf("invalid addr %q: %v", req.Addr, err), ReadOnly: true})
			return
		}
		size := req.Size
		if size == 0 {
			size = 64
		}
		if err := opcode.ValidateZ8AddrSpan(addr, size, false, req.AllowMMIO); err != nil {
			writeJSON(rw, reply{Error: err.Error(), ReadOnly: true})
			return
		}
		var out reply
		w.submit(func() {
			out.ReadOnly = true
			out.Device = w.device
			if err := w.ensureMaintLocked(); err != nil {
				out.Error = err.Error()
				out.MaintOpen = w.areaOpen
				return
			}
			b := &cmds.Builder{}
			buf := make([]byte, 0, size)
			opts := cmds.AddrOptions{AllowMMIO: req.AllowMMIO}
			for off := uint64(0); off < size; {
				chunk := uint32(opcode.MaxAddrTransfer)
				if size-off < uint64(chunk) {
					chunk = uint32(size - off)
				}
				res, err := w.session.Exec(b.AddrReadOpts(addr+off, chunk, opts))
				out.Code = res.Code
				out.Params = res.Params
				out.MaintOpen = w.areaOpen
				if err != nil {
					out.Error = err.Error()
					return
				}
				if !res.OK {
					out.Error = fmt.Sprintf("PTP response 0x%04x", res.Code)
					if rule := opcode.CheckZ8Denylist(addr+off, chunk); rule != nil {
						out.Error += fmt.Sprintf(" (denylist rule #%d %s)", rule.ID, rule.Name)
					}
					return
				}
				buf = append(buf, res.Data...)
				off += uint64(chunk)
			}
			out.OK = true
			out.Bytes = len(buf)
			out.DataHex = hex.EncodeToString(buf)
			out.Note = fmt.Sprintf("0xf032 read [0x%010x,+0x%x)", addr, len(buf))
		})
		writeJSON(rw, out)
	})

	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	mux.HandleFunc("/shutdown", func(rw http.ResponseWriter, _ *http.Request) {
		out := reply{ReadOnly: true}
		w.submit(func() {
			err := w.close()
			out.MaintOpen = w.areaOpen
			out.OK = err == nil
			if err != nil {
				out.Error = err.Error()
			}
		})
		writeJSON(rw, out)
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = server.Shutdown(context.Background())
		}()
	})

	log.Printf("ptpd listening on http://%s (read-only)", *listen)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
	close(w.jobs)
	log.Printf("ptpd stopped")
}
