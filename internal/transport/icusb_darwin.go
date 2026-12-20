//go:build darwin

// Package transport — macOS USB PTP transport backed by Apple ImageCaptureCore.
//
// Avoids claiming the USB interface directly (which conflicts with macOS
// ptpcamerad / icdd) and keeps CGO_ENABLED=0 pure-Go cross-compilation intact by
// delegating USB transactions to a lightweight ImageCaptureCore Swift helper
// (`NKNOPEN_MAC_PTP_HELPER` or `z8_mac_ptp_hotctrl` in PATH).
package transport

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

type icUSBTransport struct {
	HelperPath string
}

func (t *icUSBTransport) Name() string { return "icusb" }

func (t *icUSBTransport) resolveHelper() (string, error) {
	if t.HelperPath != "" {
		return t.HelperPath, nil
	}
	if env := os.Getenv("NKNOPEN_MAC_PTP_HELPER"); env != "" {
		if st, err := os.Stat(env); err == nil && !st.IsDir() {
			return env, nil
		}
	}
	if p, err := exec.LookPath("z8_mac_ptp_hotctrl"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("icusb: helper z8_mac_ptp_hotctrl not found (set NKNOPEN_MAC_PTP_HELPER or use --transport ptpip)")
}

type helperDevice struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Serial string `json:"serial,omitempty"`
}

type helperExecReply struct {
	RespCode   uint16   `json:"respCode"`
	RespParams []uint32 `json:"respParams"`
	DataHex    string   `json:"dataHex"`
	Error      string   `json:"error,omitempty"`
}

func (t *icUSBTransport) Enumerate() ([]Device, error) {
	bin, err := t.resolveHelper()
	if err != nil {
		return nil, err
	}
	out, err := exec.Command(bin, "enumerate-json").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("icusb: enumerate failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	var rawDevs []helperDevice
	if err := json.Unmarshal(out, &rawDevs); err != nil {
		return nil, fmt.Errorf("icusb: invalid helper JSON: %w", err)
	}
	devs := make([]Device, 0, len(rawDevs))
	for _, d := range rawDevs {
		devs = append(devs, Device{ID: d.ID, Name: d.Name})
	}
	return devs, nil
}

func (t *icUSBTransport) Open(id string) (Session, error) {
	bin, err := t.resolveHelper()
	if err != nil {
		return nil, err
	}
	return &icUSBSession{bin: bin, devID: id}, nil
}

type icUSBSession struct {
	bin   string
	devID string
}

func (s *icUSBSession) Close() error { return nil }

func (s *icUSBSession) Exec(c cmds.Command) (Result, error) {
	if r, blocked := Refused(c); blocked {
		return r, nil
	}
	var pStrs []string
	for _, p := range c.Wire.Params {
		pStrs = append(pStrs, fmt.Sprintf("0x%x", p))
	}
	args := []string{
		"exec-json",
		"--opcode", fmt.Sprintf("0x%04x", c.Wire.Code),
		"--params", strings.Join(pStrs, ","),
	}
	if s.devID != "" {
		args = append(args, "--device", s.devID)
	}
	payload := outboundData(c)
	if len(payload) > 0 {
		args = append(args, "--data-hex", hex.EncodeToString(payload))
	}
	out, err := exec.Command(s.bin, args...).CombinedOutput()
	if err != nil {
		err := fmt.Errorf("icusb: helper failed: %w (%s)", err, strings.TrimSpace(string(out)))
		return Result{Err: err.Error()}, err
	}
	var rep helperExecReply
	if err := json.Unmarshal(out, &rep); err != nil {
		err := fmt.Errorf("icusb: bad helper reply: %w", err)
		return Result{Err: err.Error()}, err
	}
	if rep.Error != "" {
		err := fmt.Errorf("icusb: %s", rep.Error)
		return Result{Err: err.Error()}, err
	}
	var inData []byte
	if rep.DataHex != "" {
		inData, err = hex.DecodeString(rep.DataHex)
		if err != nil {
			return Result{Err: err.Error()}, err
		}
	}
	res := Result{
		Data:       inData,
		Params:     rep.RespParams,
		Containers: []ptp.Container{c.Wire},
		Note:       "icusb",
	}
	if len(payload) > 0 {
		res.Containers = append(res.Containers, ptp.NewData(c.Wire.Code, c.Wire.TransID, payload))
	} else if len(inData) > 0 {
		res.Containers = append(res.Containers, ptp.NewData(c.Wire.Code, c.Wire.TransID, inData))
	}
	res.Containers = append(res.Containers, ptp.NewResponse(rep.RespCode, c.Wire.TransID, rep.RespParams...))
	eff, ok := ptp.CheckResponse(c.Wire.Code, rep.RespCode, rep.RespParams, cmds.IsMaintOpen(c))
	res.OK = ok
	if ok {
		res.Code = rep.RespCode
	} else {
		res.Code = eff
	}
	return res, nil
}
