// Command wirecheck re-encodes a recorded transaction log through the nknopen
// command builders and the PTP container codec, one container per output line.
//
// It is the implementation side of the byte-exact capture comparison: the
// verifier feeds a recorded session log (command/data/response transactions)
// and compares these encodings against the raw USB capture bytes.
//
// Usage:
//
//	go run ./cmd/wirecheck sessions.jsonl
//
// Output (JSON Lines): {"frame":N,"kind":"command|data_in|response","tid":N,"opcode":N,"hex":"..."}
//
// This is a development/verification tool; it is not part of the shipped
// executables' feature surface.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

type tx struct {
	TID        int    `json:"tid"`
	Frame      int    `json:"frame"`
	Opcode     int    `json:"opcode"`
	Params     []int  `json:"params"`
	DataIn     string `json:"data_in"`
	DataInLen  int    `json:"data_in_len"`
	DataInFrm  int    `json:"data_in_frame"`
	Resp       int    `json:"resp"`
	RespFrame  int    `json:"resp_frame"`
	RespParams []int  `json:"resp_params"`
}

type out struct {
	Frame  int    `json:"frame"`
	Kind   string `json:"kind"`
	TID    int    `json:"tid"`
	Code   int    `json:"code"`   // container code (opcode for cmd/data, response code for resp)
	Opcode int    `json:"opcode"` // request opcode of the transaction
	Hex    string `json:"hex"`
}

func u32s(ps []int) []uint32 {
	out := make([]uint32, 0, len(ps))
	for _, p := range ps {
		out = append(out, uint32(p))
	}
	return out
}

// buildCommand maps one recorded transaction onto the nknopen command builder
// and returns the command's wire container with the recorded transaction id.
func buildCommand(x tx) (cmds.Command, error) {
	b := &cmds.Builder{}
	p := u32s(x.Params)
	var c cmds.Command
	switch {
	case x.Opcode == 0x94ff && len(p) == 5:
		c = b.MemRead(p[0], p[1], p[2], p[3])
	case x.Opcode == 0x94fd && len(p) == 5 && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[4] == 0:
		c = b.MemAreaCtrl(p[0])
	case x.Opcode == 0x1014 && len(p) == 1:
		c = b.DevicePropDesc(p[0])
	case x.Opcode == 0x1015 && len(p) == 1:
		c = b.DevicePropRead(p[0])
	default:
		c = b.Raw(uint16(x.Opcode), p, nil)
	}
	c.Wire.TransID = uint32(x.TID)
	return c, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: wirecheck sessions.jsonl")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<22), 1<<24)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	n := 0
	enc := json.NewEncoder(w)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var x tx
		if err := json.Unmarshal(line, &x); err != nil {
			fmt.Fprintln(os.Stderr, "decode:", err)
			os.Exit(1)
		}
		c, err := buildCommand(x)
		if err != nil {
			fmt.Fprintln(os.Stderr, "build:", err)
			os.Exit(1)
		}
		_ = enc.Encode(out{Frame: x.Frame, Kind: "command", TID: x.TID,
			Code: x.Opcode, Opcode: x.Opcode, Hex: hex.EncodeToString(c.Wire.Encode())})

		if x.DataIn != "" {
			payload, err := hex.DecodeString(x.DataIn)
			if err != nil {
				fmt.Fprintln(os.Stderr, "data hex:", err)
				os.Exit(1)
			}
			d := ptp.NewData(uint16(x.Opcode), uint32(x.TID), payload)
			_ = enc.Encode(out{Frame: x.DataInFrm, Kind: "data_in", TID: x.TID,
				Code: x.Opcode, Opcode: x.Opcode, Hex: hex.EncodeToString(d.Encode())})
		}

		r := ptp.ResponseOK(uint16(x.Opcode), uint32(x.TID))
		_ = enc.Encode(out{Frame: x.RespFrame, Kind: "response", TID: x.TID,
			Code: int(r.Code), Opcode: x.Opcode, Hex: hex.EncodeToString(r.Encode())})
		n++
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "wirecheck: %d transactions re-encoded through the nknopen builders\n", n)
}
