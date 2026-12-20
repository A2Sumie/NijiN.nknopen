// Package verify is the protocol regression suite: 81 named checks covering the
// PTP container codec, the recorded opcode dataset, byte-level command
// construction against golden vectors, the PROPERTYKEY envelope,
// the etext round trip, the cloud templates, the feature surface, Nikon Z8
// v3.12 0xF001/0xF002 maintenance + 0xF032/0xF033 bounded 64-bit address rules,
// and EXPEED 7 SAPP cardprep / firmware validation / NKNS v1 recovery & backup.
//
// The same suite runs in `go test` and inside the executable (`nknopen selftest`),
// so the Windows build can be validated on the target machine without a Go
// toolchain. Golden vectors are produced by scripts/gen_golden.py from the
// author's earlier protocol work, kept outside this repository.
package verify

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/cardprep"
	"nknopen/internal/cloud"
	"nknopen/internal/cmds"
	"nknopen/internal/etext"
	"nknopen/internal/fwunpack"
	"nknopen/internal/opcode"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
	"nknopen/internal/sapp"
	"nknopen/internal/sappimg"
	"nknopen/internal/transport"
)

//go:embed data/golden.json
var goldenRaw []byte

// recordedOpcodesSeen and recordedCallsiteCount mirror data/opcode_dataset.json
// (cross-checked in verify_test.go) so selftest verifies all 35 recorded opcodes
// and 50 callsites without embedding the raw JSON test fixture in binaries.
var recordedOpcodesSeen = []uint16{
	0x5011, 0x90c0, 0x94fd, 0x94fe, 0x94ff,
	0xd015, 0xd045, 0xd10c, 0xd15d, 0xd20e, 0xd235,
	0xfc01, 0xfc02, 0xfc1d, 0xfc32, 0xfc35, 0xfc66, 0xfc73, 0xfc82, 0xfcc1,
	0xfd1d, 0xfd31, 0xfd35, 0xfd66, 0xfd80, 0xfdb2, 0xfdc1,
	0xfe1d, 0xfe31, 0xfe34, 0xfe35, 0xfe42, 0xfe66, 0xfeb2, 0xfec1,
}

const recordedCallsiteCount = 50

type goldenVector struct {
	Kind    string `json:"kind"`
	Src     string `json:"source"`
	Frame   int    `json:"frame"`
	Code    int    `json:"code"`
	TransID int    `json:"trans_id"`
	Params  []int  `json:"params"`
	Hex     string `json:"hex"`
	PayLen  int    `json:"payload_len"`
	Source  string `json:"source_site"`
}

type goldenFile struct {
	Vectors []goldenVector `json:"vectors"`
}

type datasetCallsite struct {
	Site   string   `json:"site"`
	Ctor   string   `json:"ctor"`
	Eax    string   `json:"eax"`
	Edx    string   `json:"edx"`
	Ecx    *string  `json:"ecx"`
	Pushes []string `json:"pushes"`
	Func   string   `json:"func"`
}

type datasetFile struct {
	OpCodesSeen []string                     `json:"opcodes_seen"`
	OpCodes     map[string][]datasetCallsite `json:"opcodes"`
}

// Check is one named regression assertion.
type Check struct {
	ID    int
	Group string
	Name  string
	Run   func() error
}

var checks []Check

func add(group, name string, fn func() error) {
	checks = append(checks, Check{ID: len(checks) + 1, Group: group, Name: name, Run: fn})
}

// Count returns the number of registered checks.
func Count() int { return len(checks) }

// All returns the check list.
func All() []Check { return checks }

// Result records one check outcome.
type Result struct {
	Check
	Err error
}

// RunAll executes every check and returns the results.
func RunAll() []Result {
	out := make([]Result, 0, len(checks))
	for _, c := range checks {
		out = append(out, Result{Check: c, Err: c.Run()})
	}
	return out
}

// Summary renders a human-readable report and the pass/fail counts.
func Summary(results []Result) (string, int, int) {
	var sb strings.Builder
	pass := 0
	for _, r := range results {
		status := "PASS"
		if r.Err != nil {
			status = "FAIL"
		} else {
			pass++
		}
		fmt.Fprintf(&sb, "[%02d] %-24s %-6s %s", r.ID, r.Group, status, r.Name)
		if r.Err != nil {
			fmt.Fprintf(&sb, "  -- %v", r.Err)
		}
		sb.WriteString("\n")
	}
	fmt.Fprintf(&sb, "\n%d/%d checks passed\n", pass, len(results))
	return sb.String(), pass, len(results)
}

// ---------------- helpers ----------------

func fail(format string, args ...any) error { return fmt.Errorf(format, args...) }

func loadGolden() (goldenFile, error) {
	var g goldenFile
	err := json.Unmarshal(goldenRaw, &g)
	return g, err
}

func hexEqual(want, got []byte) error {
	if !bytes.Equal(want, got) {
		return fail("bytes differ\n  want %s\n  got  %s", hex.EncodeToString(want), hex.EncodeToString(got))
	}
	return nil
}

// goldenOf selects the vectors of one kind and source ("wire" = captured
// container bytes, "ctor" = dataset call-shape encodings).
func goldenOf(g goldenFile, kind, src string) []goldenVector {
	out := []goldenVector{}
	for _, v := range g.Vectors {
		if v.Kind == kind && v.Src == src {
			out = append(out, v)
		}
	}
	return out
}

func toU32(ps []int) []uint32 {
	out := make([]uint32, 0, len(ps))
	for _, p := range ps {
		out = append(out, uint32(p))
	}
	return out
}

// wireDataLen returns the recorded data-phase length of one transaction id.
func wireDataLen(g goldenFile, tid int) (int, bool) {
	for _, v := range g.Vectors {
		if v.Kind == "data" && v.Src == "wire" && v.TransID == tid {
			return v.PayLen, true
		}
	}
	return 0, false
}

// wireCommand finds the captured command container for a parameter block.
func wireCommand(g goldenFile, code int, params []int) (goldenVector, bool) {
	for _, v := range goldenOf(g, "command", "wire") {
		if v.Code != code || len(v.Params) != len(params) {
			continue
		}
		same := true
		for i := range params {
			if v.Params[i] != params[i] {
				same = false
				break
			}
		}
		if same {
			return v, true
		}
	}
	return goldenVector{}, false
}

// matchWire compares a builder-produced command container against the captured
// container bytes of one transaction.
func matchWire(v goldenVector, c cmds.Command) error {
	c.Wire.TransID = uint32(v.TransID)
	want, err := hex.DecodeString(v.Hex)
	if err != nil {
		return err
	}
	if err := hexEqual(want, c.Wire.Encode()); err != nil {
		return fail("frame %d opcode 0x%04x: %v", v.Frame, v.Code, err)
	}
	return nil
}

// ---------------- the 63 checks ----------------

func init() {
	// ---- A. PTP container codec (8) ----
	add("A/ptp", "header is 12 bytes", func() error {
		if ptp.HeaderSize != 12 {
			return fail("header size %d", ptp.HeaderSize)
		}
		return nil
	})
	add("A/ptp", "command encode/decode round trip", func() error {
		c := ptp.NewCommand(0x94ff, 5, 0xf006, 0, 0x40, 0, 0)
		got, err := ptp.Decode(c.Encode())
		if err != nil {
			return err
		}
		if got.Code != 0x94ff || got.Type != ptp.TypeCommand || len(got.Params) != 5 {
			return fail("decoded %+v", got)
		}
		return nil
	})
	add("A/ptp", "data container carries payload", func() error {
		c := ptp.NewData(0xfdb2, 3, []byte{1, 2, 3, 4, 5})
		got, err := ptp.Decode(c.Encode())
		if err != nil {
			return err
		}
		if got.Type != ptp.TypeData || len(got.Payload) != 5 {
			return fail("decoded %+v", got)
		}
		return nil
	})
	add("A/ptp", "response containers match the recorded family shapes", func() error {
		mem := ptp.ResponseOK(0x94ff, 9)
		if mem.Type != ptp.TypeResponse || len(mem.Params) != 5 || mem.Params[0] != uint32(ptp.RCOK) {
			return fail("memory-family response %+v", mem)
		}
		if raw := mem.Encode(); len(raw) != 32 {
			return fail("memory-family response %dB want 32", len(raw))
		}
		std := ptp.ResponseOK(0x1015, 9)
		if len(std.Params) != 0 {
			return fail("standard response params %v", std.Params)
		}
		if raw := std.Encode(); len(raw) != 12 {
			return fail("standard response %dB want 12 (bare OK)", len(raw))
		}
		got, err := ptp.Decode(mem.Encode())
		if err != nil {
			return err
		}
		if got.Type != ptp.TypeResponse || got.Params[0] != 0x2001 {
			return fail("decoded %+v", got)
		}
		return nil
	})
	add("A/ptp", "length field includes header", func() error {
		raw := ptp.NewCommand(0x1002, 1, 1).Encode()
		if int(raw[0]) != len(raw) {
			return fail("length byte %d want %d", raw[0], len(raw))
		}
		return nil
	})
	add("A/ptp", "short buffer rejected", func() error {
		if _, err := ptp.Decode([]byte{1, 2, 3}); !errors.Is(err, ptp.ErrShortBuffer) {
			return fail("err=%v", err)
		}
		return nil
	})
	add("A/ptp", "bad length rejected", func() error {
		buf := make([]byte, 16)
		buf[0] = 200
		if _, err := ptp.Decode(buf); !errors.Is(err, ptp.ErrBadLength) {
			return fail("err=%v", err)
		}
		return nil
	})
	add("A/ptp", "params are little-endian words", func() error {
		raw := ptp.NewCommand(0x1002, 1, 0x01020304).Encode()
		if raw[12] != 0x04 || raw[15] != 0x01 {
			return fail("param bytes %x", raw[12:16])
		}
		return nil
	})

	// ---- B. opcode dataset vs recorded callsites (12) ----
	add("B/dataset", "dataset has 36 opcodes", func() error {
		if len(opcode.Dataset) != 36 {
			return fail("dataset size %d", len(opcode.Dataset))
		}
		return nil
	})
	add("B/dataset", "dataset codes match the recorded opcode set", func() error {
		want := map[uint16]bool{}
		for _, code := range recordedOpcodesSeen {
			want[code] = true
		}
		for _, c := range opcode.Dataset {
			if c.Code == 0x90c2 {
				// Documented in OPCODE_DATASET §2 (callsites 0x481e2c/0x481e51,
				// SetDateTime) but absent from the machine-readable scan: the
				// scanner only records constructor immediates and this one is
				// reached through the dispatcher. Kept in the table on purpose.
				continue
			}
			if !want[c.Code] {
				return fail("0x%04x not in recorded set", c.Code)
			}
			delete(want, c.Code)
		}
		if len(want) != 0 {
			return fail("recorded set has %d extra opcodes", len(want))
		}
		return nil
	})
	add("B/dataset", "every opcode has a direction", func() error {
		for _, c := range opcode.Dataset {
			if c.Dir != opcode.DirRead && c.Dir != opcode.DirWrite &&
				c.Dir != opcode.DirCommand && c.Dir != opcode.DirSession {
				return fail("0x%04x bad direction", c.Code)
			}
		}
		return nil
	})
	add("B/dataset", "argc families are 0/1/3/5", func() error {
		for _, c := range opcode.Dataset {
			switch c.Argc {
			case 0, 1, 3, 5:
			default:
				return fail("0x%04x argc=%d", c.Code, c.Argc)
			}
		}
		return nil
	})
	add("B/dataset", "fc family is command direction", func() error {
		for _, c := range opcode.Dataset {
			if c.Code&0xff00 == 0xfc00 && c.Dir != opcode.DirCommand {
				return fail("0x%04x dir=%s", c.Code, c.Dir)
			}
		}
		return nil
	})
	add("B/dataset", "fd family is write direction", func() error {
		for _, c := range opcode.Dataset {
			if c.Code&0xff00 == 0xfd00 && c.Dir != opcode.DirWrite {
				return fail("0x%04x dir=%s", c.Code, c.Dir)
			}
		}
		return nil
	})
	add("B/dataset", "fe family is read direction", func() error {
		for _, c := range opcode.Dataset {
			if c.Code&0xff00 == 0xfe00 && c.Dir != opcode.DirRead {
				return fail("0x%04x dir=%s", c.Code, c.Dir)
			}
		}
		return nil
	})
	add("B/dataset", "0x94ff is the memory read opcode", func() error {
		c, ok := opcode.ByCode(0x94ff)
		if !ok || c.Dir != opcode.DirRead || c.Argc != 5 {
			return fail("%+v", c)
		}
		return nil
	})
	add("B/dataset", "0x94fd is no-data control and 0x94fe is memory write", func() error {
		ctrl, ok1 := opcode.ByCode(0x94fd)
		wr, ok2 := opcode.ByCode(0x94fe)
		if !ok1 || ctrl.Dir != opcode.DirCommand || ctrl.Argc != 5 {
			return fail("0x94fd %+v", ctrl)
		}
		if !ok2 || wr.Dir != opcode.DirWrite || wr.Argc != 5 {
			return fail("0x94fe %+v", wr)
		}
		return nil
	})
	add("B/dataset", "0xfdb2/0xfeb2 form the block pair", func() error {
		w, ok1 := opcode.ByCode(0xfdb2)
		r, ok2 := opcode.ByCode(0xfeb2)
		if !ok1 || !ok2 || w.Dir != opcode.DirWrite || r.Dir != opcode.DirRead {
			return fail("pair broken")
		}
		return nil
	})
	add("B/dataset", "callsite count matches the recorded dataset", func() error {
		if got := len(opcode.AllCallsites()); got != recordedCallsiteCount {
			return fail("callsites %d want %d", got, recordedCallsiteCount)
		}
		return nil
	})
	add("B/dataset", "callsite opcode equals its map key", func() error {
		for _, c := range opcode.Dataset {
			for _, cs := range opcode.Callsites(c.Code) {
				if cs.Opcode != c.Code {
					return fail("site %s opcode 0x%04x", cs.Site, cs.Opcode)
				}
			}
		}
		return nil
	})

	// ---- C. byte-level command construction vs the wire record (13) ----
	add("C/wire", "command containers are byte-exact", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		vecs := goldenOf(g, "command", "wire")
		if len(vecs) == 0 {
			return fail("no wire command vectors")
		}
		for _, v := range vecs {
			want, err := hex.DecodeString(v.Hex)
			if err != nil {
				return err
			}
			got := ptp.NewCommand(uint16(v.Code), uint32(v.TransID), toU32(v.Params)...).Encode()
			if err := hexEqual(want, got); err != nil {
				return fail("frame %d opcode 0x%04x: %v", v.Frame, v.Code, err)
			}
		}
		return nil
	})
	add("C/wire", "response containers match the recorded family shapes", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		byTID := map[int]int{}
		for _, v := range goldenOf(g, "command", "wire") {
			byTID[v.TransID] = v.Code
		}
		vecs := goldenOf(g, "response", "wire")
		if len(vecs) == 0 {
			return fail("no wire response vectors")
		}
		for _, v := range vecs {
			op, ok := byTID[v.TransID]
			if !ok {
				return fail("response tid %d has no command", v.TransID)
			}
			want, err := hex.DecodeString(v.Hex)
			if err != nil {
				return err
			}
			if err := hexEqual(want, ptp.ResponseOK(uint16(op), uint32(v.TransID)).Encode()); err != nil {
				return fail("frame %d opcode 0x%04x: %v", v.Frame, op, err)
			}
			// recorded shapes: 0x94xx -> 32B/5 params [0x2001,0,0,0,0],
			// standard ops -> 12B bare OK.
			if ptp.IsMemoryFamily(uint16(op)) {
				if len(want) != 32 || v.Params[0] != int(ptp.RCOK) {
					return fail("frame %d: memory-family response %dB", v.Frame, len(want))
				}
			} else if len(want) != 12 {
				return fail("frame %d: standard response %dB", v.Frame, len(want))
			}
		}
		return nil
	})
	add("C/wire", "data containers carry the recorded payload length", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		vecs := goldenOf(g, "data", "wire")
		if len(vecs) == 0 {
			return fail("no wire data vectors")
		}
		for _, v := range vecs {
			payload := make([]byte, v.PayLen)
			for i := range payload {
				payload[i] = byte(i)
			}
			got := ptp.NewData(uint16(v.Code), uint32(v.TransID), payload)
			raw := got.Encode()
			want, err := hex.DecodeString(v.Hex) // captured 12-byte header
			if err != nil {
				return err
			}
			if err := hexEqual(want, raw[:12]); err != nil {
				return fail("frame %d opcode 0x%04x: %v", v.Frame, v.Code, err)
			}
		}
		return nil
	})
	add("C/wire", "0x94ff block is [area,addr/记录号,len,flags,0]", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		b := &cmds.Builder{}
		n := 0
		for _, v := range goldenOf(g, "command", "wire") {
			if v.Code != 0x94ff {
				continue
			}
			n++
			if len(v.Params) != 5 || v.Params[4] != 0 {
				return fail("frame %d params %v", v.Frame, v.Params)
			}
			p := toU32(v.Params)
			if err := matchWire(v, b.MemRead(p[0], p[1], p[2], p[3])); err != nil {
				return err
			}
		}
		if n == 0 {
			return fail("no captured 0x94ff reads")
		}
		return nil
	})
	add("C/wire", "0x94fd area control is the no-data form", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		b := &cmds.Builder{}
		n := 0
		for _, v := range goldenOf(g, "command", "wire") {
			if v.Code != 0x94fd {
				continue
			}
			n++
			if len(v.Params) != 5 || (v.Params[0] != 0xf001 && v.Params[0] != 0xf002) {
				return fail("frame %d params %v", v.Frame, v.Params)
			}
			for _, p := range v.Params[1:] {
				if p != 0 {
					return fail("frame %d params %v", v.Frame, v.Params)
				}
			}
			if _, ok := wireDataLen(g, v.TransID); ok {
				return fail("frame %d: control form must have no data phase", v.Frame)
			}
			if err := matchWire(v, b.MemAreaCtrl(uint32(v.Params[0]))); err != nil {
				return err
			}
		}
		if n < 6 {
			return fail("captured 0x94fd control transactions %d", n)
		}
		return nil
	})
	add("C/wire", "error log read is 0x94ff(0xf04c,0,0x3c)", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		v, ok := wireCommand(g, 0x94ff, []int{0xf04c, 0, 0x3c, 0, 0})
		if !ok {
			return fail("no captured error-log read")
		}
		b := &cmds.Builder{}
		for _, fam := range []string{"Accident", "Sequence", "MeteringSensor"} {
			c := b.ErrorLog(fam)
			if c.Wire.Code != 0x94ff {
				return fail("%s sends 0x%04x (0xfe3x family is not the recorded path)", fam, c.Wire.Code)
			}
			if err := matchWire(v, c); err != nil {
				return err
			}
		}
		if n, ok := wireDataLen(g, v.TransID); !ok || n != 0x3c {
			return fail("error-log data length %d want 0x3c (5x12B slots)", n)
		}
		return nil
	})
	add("C/wire", "version reads are 0xf003 records 4/5/6/8/9/0xc", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		b := &cmds.Builder{}
		seen := map[uint32]bool{}
		for _, v := range goldenOf(g, "command", "wire") {
			if v.Code != 0x94ff || len(v.Params) != 5 || v.Params[0] != 0xf003 {
				continue
			}
			rec := uint32(v.Params[1])
			if v.Params[2] != 0x80 {
				return fail("frame %d record length 0x%x want 0x80", v.Frame, v.Params[2])
			}
			if n, ok := wireDataLen(g, v.TransID); !ok || n != 0x80 {
				return fail("frame %d record data %dB want 0x80", v.Frame, n)
			}
			if err := matchWire(v, b.VersionRecord(rec)); err != nil {
				return err
			}
			seen[rec] = true
		}
		for _, rec := range []uint32{4, 5, 6, 8, 9, 0xc} {
			if !seen[rec] {
				return fail("record 0x%x missing from the capture", rec)
			}
		}
		if len(opcode.VersionRecords) != len(seen) {
			return fail("VersionRecords %d vs captured %d", len(opcode.VersionRecords), len(seen))
		}
		for src, rec := range opcode.VersionRecords {
			v, ok := wireCommand(g, 0x94ff, []int{0xf003, int(rec), 0x80, 0, 0})
			if !ok {
				return fail("%s: no captured record 0x%x", src, rec)
			}
			if err := matchWire(v, b.Version(src)); err != nil {
				return err
			}
		}
		return nil
	})
	add("C/wire", "shutter total / temperature probes", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		b := &cmds.Builder{}
		sh, ok := wireCommand(g, 0x94ff, []int{0xf046, 8, 4, 0, 0})
		if !ok {
			return fail("no captured shutter-total read")
		}
		if err := matchWire(sh, b.ShutterTotal()); err != nil {
			return err
		}
		if n, ok := wireDataLen(g, sh.TransID); !ok || n != 4 {
			return fail("shutter total data %dB want 4 (u32)", n)
		}
		tp, ok := wireCommand(g, 0x94ff, []int{0xf271, 1, 0, 0, 0})
		if !ok {
			return fail("no captured temperature read")
		}
		if err := matchWire(tp, b.Temperature()); err != nil {
			return err
		}
		if n, ok := wireDataLen(g, tp.TransID); !ok || n != 40 {
			return fail("temperature data %dB want 40 (whole record)", n)
		}
		return nil
	})
	add("C/golden", "ctor containers for the non-wire opcode families", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		vecs := goldenOf(g, "command", "ctor")
		if len(vecs) == 0 {
			return fail("no ctor vectors")
		}
		for _, v := range vecs {
			want, err := hex.DecodeString(v.Hex)
			if err != nil {
				return err
			}
			got := ptp.NewCommand(uint16(v.Code), uint32(v.TransID), toU32(v.Params)...).Encode()
			if err := hexEqual(want, got); err != nil {
				return fail("opcode 0x%04x (%s): %v", v.Code, v.Source, err)
			}
		}
		return nil
	})
	add("C/golden", "standard PTP property commands match the capture", func() error {
		g, err := loadGolden()
		if err != nil {
			return err
		}
		b := &cmds.Builder{}
		n := 0
		for _, v := range goldenOf(g, "command", "wire") {
			if v.Code != 0x1014 && v.Code != 0x1015 {
				continue
			}
			n++
			if len(v.Params) != 1 {
				return fail("frame %d params %v", v.Frame, v.Params)
			}
			c := b.DevicePropRead(uint32(v.Params[0]))
			if v.Code == 0x1014 {
				c = b.DevicePropDesc(uint32(v.Params[0]))
			}
			if err := matchWire(v, c); err != nil {
				return err
			}
		}
		if n != 4 {
			return fail("captured property commands %d want 4", n)
		}
		return nil
	})
	add("C/builder", "mem read/write emit the 5-word wire block", func() error {
		b := &cmds.Builder{}
		r := b.MemRead(0xf271, 1, 0, 0)
		want := []uint32{0xf271, 1, 0, 0, 0}
		if len(r.Wire.Params) != 5 {
			return fail("read params %v", r.Wire.Params)
		}
		for i := range want {
			if r.Wire.Params[i] != want[i] {
				return fail("read param[%d]=0x%x want 0x%x", i, r.Wire.Params[i], want[i])
			}
		}
		if r.Ctor.Opcode != 0x94ff || r.Ctor.Argc != 5 {
			return fail("ctor %+v", r.Ctor)
		}
		w := b.MemWrite(0xf022, 0x10, 0, []byte{1, 2, 3, 4})
		wantW := []uint32{0xf022, 0x10, 4, 0, 0}
		if w.Wire.Code != 0x94fe || w.Ctor.Opcode != 0x94fe || len(w.Wire.Params) != 5 {
			return fail("write wire=%+v ctor=%+v", w.Wire, w.Ctor)
		}
		for i := range wantW {
			if w.Wire.Params[i] != wantW[i] {
				return fail("write param[%d]=0x%x want 0x%x", i, w.Wire.Params[i], wantW[i])
			}
		}
		if len(w.Wire.Payload) != 4 {
			return fail("write payload %dB", len(w.Wire.Payload))
		}
		szWrite := b.MemWrite(0xf02a, 0, 0, []byte{9})
		if szWrite.Wire.Params[3] != 3 {
			return fail("0xf02a SZ write flags=%d want 3", szWrite.Wire.Params[3])
		}
		return nil
	})
	add("C/builder", "block write/read-back pair", func() error {
		b := &cmds.Builder{}
		w := b.BlockWrite([]byte("Gq"))
		r := b.BlockReadBack(1)
		if w.Ctor.Opcode != 0xfdb2 || r.Ctor.Opcode != 0xfeb2 {
			return fail("opcodes 0x%x/0x%x", w.Ctor.Opcode, r.Ctor.Opcode)
		}
		if w.Ctor.Pushes[1] != 2 {
			return fail("write length param %d", w.Ctor.Pushes[1])
		}
		if r.Ctor.Pushes[1] != 1 {
			return fail("read-back slot param %d", r.Ctor.Pushes[1])
		}
		return nil
	})
	add("C/builder", "d0xx mode command uses 0x1016 SetDevicePropValue", func() error {
		b := &cmds.Builder{}
		c := b.ModeCommand(0xd015, "test", "test")
		if c.Wire.Code != ptp.OCSetDevicePropValue || len(c.Wire.Params) != 1 || c.Wire.Params[0] != 0xd015 {
			return fail("wire %+v", c.Wire)
		}
		if !bytes.Equal(c.Wire.Payload, []byte{0x01}) {
			return fail("payload %x", c.Wire.Payload)
		}
		if len(c.Msg.Calls) != 3 {
			return fail("calls %d", len(c.Msg.Calls))
		}
		return nil
	})

	// ---- D. PROPERTYKEY envelope (10) ----
	add("D/propkey", "MTP extension category matches the captured block", func() error {
		want := "5850544d2e1a0641a357771e0819fc56"
		if hex.EncodeToString(propkey.CategoryMTPExt[:]) != want {
			return fail("guid %s", propkey.CategoryMTPExt)
		}
		return nil
	})
	add("D/propkey", "common category matches the captured block", func() error {
		want := "9c2a42f0c85d4044b5bd5df28835658a"
		if hex.EncodeToString(propkey.CategoryCommon[:]) != want {
			return fail("guid %s", propkey.CategoryCommon)
		}
		return nil
	})
	add("D/propkey", "device properties block matches the capture", func() error {
		want := "9a97d42643e626469e2b736dc0c92fdc"
		if hex.EncodeToString(propkey.CategoryDevice[:]) != want {
			return fail("guid %s", propkey.CategoryDevice)
		}
		return nil
	})
	add("D/propkey", "CLSID/IID blocks match the capture", func() error {
		if hex.EncodeToString(propkey.CLSIDPortableDeviceValues[:]) != "03d5150c17d0ce4790167b3f978721cc" {
			return fail("CLSID mismatch")
		}
		if hex.EncodeToString(propkey.IIDPortableDeviceValues[:]) != "f2f648685531864fb6f5263eeeab3143" {
			return fail("IID mismatch")
		}
		return nil
	})
	add("D/propkey", "property ids match the SDK and device-property tables", func() error {
		if propkey.PIDOperationCode != 1001 || propkey.PIDOperationParams != 1002 ||
			propkey.PIDTransferContext != 1006 || propkey.PIDTotalDataSize != 1007 ||
			propkey.PIDNumBytesToRead != 1008 || propkey.PIDNumBytesToWrite != 1010 ||
			propkey.PIDTransferData != 1012 {
			return fail("pid table drift")
		}
		for code, want := range map[uint32]struct {
			name string
			size int
			kind string
		}{
			ptp.PropBatteryLevel: {"BatteryLevel", 11, "desc"},
			ptp.PropDateTime:     {"DateTime", 33, "string"},
			ptp.PropAuthor:       {"Author", 19, "string"},
			ptp.PropCopyright:    {"Copyright", 7, "string"},
			ptp.PropUSBSpeed:     {"USBSpeed", 1, "u8"},
		} {
			p, ok := ptp.DevicePropByCode(code)
			if !ok || p.Name != want.name || p.Size != want.size || p.Kind != want.kind {
				return fail("device prop 0x%04x = %+v", code, p)
			}
		}
		return nil
	})
	add("D/propkey", "command keys cover the six MTP commands", func() error {
		if uint32(propkey.CmdNoDataPhase) != 12 || uint32(propkey.CmdDataToRead) != 13 ||
			uint32(propkey.CmdDataToWrite) != 14 || uint32(propkey.CmdReadData) != 15 ||
			uint32(propkey.CmdWriteData) != 16 || uint32(propkey.CmdEndTransfer) != 17 {
			return fail("cmd key drift")
		}
		return nil
	})
	add("D/propkey", "no-data-phase message shape", func() error {
		m := propkey.NoDataPhase(0x90c0, 1, 2, 3)
		if len(m.Calls) != 1 || m.Calls[0].Cmd != propkey.CmdNoDataPhase {
			return fail("%+v", m.Calls)
		}
		if len(m.Calls[0].Props) != 2 {
			return fail("props %d", len(m.Calls[0].Props))
		}
		return nil
	})
	add("D/propkey", "read flow is execute/read/end", func() error {
		m := propkey.DataToRead(0x94ff, 64, 0xf006)
		if len(m.Calls) != 3 || m.Calls[0].Cmd != propkey.CmdDataToRead ||
			m.Calls[1].Cmd != propkey.CmdReadData || m.Calls[2].Cmd != propkey.CmdEndTransfer {
			return fail("%+v", m.Calls)
		}
		return nil
	})
	add("D/propkey", "write flow is execute/write/end", func() error {
		m := propkey.DataToWrite(0x94fe, []byte{1, 2, 3}, 0xf004)
		if len(m.Calls) != 3 || m.Calls[0].Cmd != propkey.CmdDataToWrite ||
			m.Calls[1].Cmd != propkey.CmdWriteData || m.Calls[2].Cmd != propkey.CmdEndTransfer {
			return fail("%+v", m.Calls)
		}
		return nil
	})
	add("D/propkey", "marshal is deterministic", func() error {
		m := propkey.DataToWrite(0xfdb2, []byte("Gq"), 0, 2, 0, 0, 0, 0)
		a := m.Marshal()
		b := m.Marshal()
		if !bytes.Equal(a, b) || len(a) < 8 {
			return fail("marshal unstable")
		}
		if string(a[:2]) != "M1" {
			return fail("magic %q", a[:2])
		}
		return nil
	})
	add("D/propkey", "opcode buffer starts with the 0x13 marker", func() error {
		b := propkey.OpcodeBuffer()
		if b[0] != 0x13 || b[1] != 0x00 {
			return fail("marker %x", b[:2])
		}
		for _, x := range b[2:] {
			if x != 0 {
				return fail("buffer not zero-filled")
			}
		}
		return nil
	})

	// ---- E. etext round trip (8) ----
	add("E/etext", "RSA modulus is 1024-bit", func() error {
		n, _ := etext.RSAPublicKey()
		if n.BitLen() != 1024 {
			return fail("bitlen %d", n.BitLen())
		}
		return nil
	})
	add("E/etext", "RSA exponent is 65537", func() error {
		_, e := etext.RSAPublicKey()
		if e.Cmp(big.NewInt(65537)) != 0 {
			return fail("e=%v", e)
		}
		return nil
	})
	add("E/etext", "ciphertext is 128 bytes", func() error {
		ct, err := etext.RSAPkcs1v15Encrypt([]byte("hello"))
		if err != nil {
			return err
		}
		if len(ct) != 128 {
			return fail("len %d", len(ct))
		}
		return nil
	})
	add("E/etext", "short body round trip is the rsa mode", func() error {
		body := []byte("acc_login=admin&acc_password=TEST&t_sign=1729000000")
		e, err := etext.Encode(body)
		if err != nil {
			return err
		}
		d, err := etext.DecodeEnvelope(e)
		if err != nil {
			return err
		}
		if d.Mode != "rsa" || len(d.Cipher) != 128 || d.PayLen != 172 {
			return fail("%+v", d)
		}
		return nil
	})
	add("E/etext", "envelope header fields are consistent", func() error {
		e, err := etext.Encode([]byte("x=1"))
		if err != nil {
			return err
		}
		d, err := etext.DecodeEnvelope(e)
		if err != nil {
			return err
		}
		if d.PayOff+d.PayLen+d.SufLen != d.RawLen {
			return fail("%+v", d)
		}
		if d.PayOff < 128 || d.SufLen < 128 {
			return fail("junk sizes %+v", d)
		}
		return nil
	})
	add("E/etext", "randomisation changes every encoding", func() error {
		a, _ := etext.Encode([]byte("x=1"))
		b, _ := etext.Encode([]byte("x=1"))
		if a == b {
			return fail("identical encodings")
		}
		return nil
	})
	add("E/etext", "long body round trip is the plain mode", func() error {
		body := bytes.Repeat([]byte("L"), 200)
		e, err := etext.Encode(body)
		if err != nil {
			return err
		}
		d, err := etext.DecodeEnvelope(e)
		if err != nil {
			return err
		}
		if d.Mode != "plain" || !bytes.Equal(d.Body, body) {
			return fail("%+v", d)
		}
		return nil
	})
	add("E/etext", "self test passes", func() error { return etext.SelfTest() })

	// ---- F. cloud templates and tokens (7) ----
	add("F/cloud", "five endpoints recorded", func() error {
		if len(cloud.Endpoints) != 5 {
			return fail("endpoints %d", len(cloud.Endpoints))
		}
		for _, p := range cloud.Endpoints {
			if !strings.HasPrefix(p, "tss/") {
				return fail("endpoint %s", p)
			}
		}
		return nil
	})
	add("F/cloud", "body templates keep their format slots", func() error {
		if !strings.Contains(cloud.TmplLogin, "t_sign=%d") ||
			!strings.Contains(cloud.TmplBackend, "action=%s") ||
			!strings.Contains(cloud.TmplTelemetry, "_SQ00=%s") ||
			!strings.Contains(cloud.TmplDevReport, "_UUID=%s") {
			return fail("template drift")
		}
		return nil
	})
	add("F/cloud", "token table has the eight recorded codes", func() error {
		want := map[string]string{
			"action_kgd": "2hR6", "action_fetch": "Hu8I4", "action_triplet": "yc9EJ",
			"p0_camdata": "7WsP", "p0_cameep": "liHX", "p0_digdata": "kz63",
			"factory_a": "IrYt", "factory_b": "JrqX",
		}
		for k, v := range want {
			t, ok := cloud.Tokens[k]
			if !ok || t.Code != v {
				return fail("token %s = %v", k, t)
			}
		}
		return nil
	})
	add("F/cloud", "T1 template renders nine slots", func() error {
		s := cloud.BodyT1(cloud.Identity{VID: 0x04b0, PID: 0x0451, SQ0: "A", SQ1: "B",
			SQ2: "C", P0: "7WsP", P1: "p1", P2: "p2", P3: "p3"})
		if !strings.Contains(s, "UsbVid=04b0") || !strings.Contains(s, "Param03=p3") {
			return fail("t1=%s", s)
		}
		return nil
	})
	add("F/cloud", "KGD body wraps T1 with the action token", func() error {
		cfg := cloud.DefaultConfig()
		cfg.Login, cfg.Password = "u", "p"
		s := cloud.BodyKGD(cfg, "7WsP", 12345)
		if !strings.Contains(s, "action=2hR6") || !strings.Contains(s, "Param00=7WsP") {
			return fail("kgd=%s", s)
		}
		return nil
	})
	add("F/cloud", "cloud is off by default and refuses to send", func() error {
		cfg := cloud.DefaultConfig()
		if cfg.Enabled {
			return fail("cloud enabled by default")
		}
		c := cloud.NewClient(cfg)
		req, err := c.Prepare("account", "acc_login=u&acc_password=p&t_sign=1")
		if err != nil {
			return err
		}
		if _, err := c.Do(req); !errors.Is(err, cloud.ErrDisabled) {
			return fail("err=%v", err)
		}
		return nil
	})
	add("F/cloud", "response parser decodes records and vectors", func() error {
		payload := []byte("Accident Err 01: 0000\nDetail: test\nDate Time: 2026-01-01" +
			strings.Repeat("-", 61) + "1, 0, 0, 0, 0, 0, 0, 0\x86no error|no error|no error|no error|no error|no error|no error|no error")
		r := cloud.ParseResponse(payload)
		if len(r.Errors) != 1 || r.Errors[0].Type != "Accident" {
			return fail("errors %+v", r.Errors)
		}
		if len(r.Vectors) != 1 || len(r.Vectors[0].Flags) != 8 {
			return fail("vectors %+v", r.Vectors)
		}
		return nil
	})

	// ---- G. feature surface and safety (4) ----
	add("G/surface", "memory areas are 19 read / 17 write", func() error {
		if len(opcode.ReadAreas) != 19 || len(opcode.WriteAreas()) != 17 {
			return fail("areas %d/%d", len(opcode.ReadAreas), len(opcode.WriteAreas()))
		}
		// the five readout areas carry a wire-closed id/width/flags triple
		bound := 0
		for _, a := range opcode.ReadAreas {
			name, closed := opcode.WireAreaBinding[a.AreaID]
			if !closed {
				continue
			}
			bound++
			if name != a.Name || a.Size != opcode.WireAreaSize[a.AreaID] {
				return fail("%s: area 0x%x size 0x%x", a.Name, a.AreaID, a.Size)
			}
			if a.Flags != opcode.WireAreaFlags[a.AreaID] {
				return fail("%s: flags %d", a.Name, a.Flags)
			}
		}
		if bound != 5 {
			return fail("closed area bindings %d want 5", bound)
		}
		// width anchor: the captured block reads of each closed area must sum to
		// two full passes (probe reads fall outside the block rule and drop out).
		// This is what pins Adjust_Info = 0x5ED80 (the old 0x5EE80 could not
		// satisfy it: 11 x 0x8000 + 0x6d80 = 0x5ED80).
		g, err := loadGolden()
		if err != nil {
			return err
		}
		if opcode.WireAreaSize[0xf025] != 0x5ed80 {
			return fail("Adjust_Info width 0x%x want 0x5ED80", opcode.WireAreaSize[0xf025])
		}
		for area, size := range opcode.WireAreaSize {
			sum := 0
			for _, v := range goldenOf(g, "command", "wire") {
				if v.Code != 0x94ff || len(v.Params) != 5 || uint32(v.Params[0]) != area {
					continue
				}
				addr, ln := uint32(v.Params[1]), uint32(v.Params[2])
				if ln != 0x8000 && addr+ln != size {
					continue // probe read
				}
				n, ok := wireDataLen(g, v.TransID)
				if !ok || uint32(n) != ln {
					return fail("frame %d: data %dB != requested 0x%x", v.Frame, n, ln)
				}
				sum += n
			}
			if uint32(sum) != 2*size {
				return fail("area 0x%x: captured block reads %dB want %dB (2 passes)", area, sum, 2*size)
			}
		}
		// selector table: 选择子 = case 号（0x0a..0x13 按闭合表回填；旧"顺序猜"表作废）
		if len(opcode.SelectorTable) != 12 {
			return fail("selector table %d rows want 12 (0x0a..0x15)", len(opcode.SelectorTable))
		}
		for i, sp := range opcode.SelectorTable {
			if sp.Selector != uint32(0x0a+i) {
				return fail("selector row %d = 0x%x want 0x%x", i, sp.Selector, 0x0a+i)
			}
			if sp.Selector >= 0x0a && sp.Selector <= 0x13 {
				if sp.Case != sp.Selector {
					return fail("selector 0x%x: case %d want %d (选择子=case 号)", sp.Selector, sp.Case, sp.Selector)
				}
				if sp.ReadID != 0 && sp.WriteID != 0 && sp.WriteID != sp.ReadID+1 {
					return fail("selector 0x%x: read/write 0x%x/0x%x not differ-by-1", sp.Selector, sp.ReadID, sp.WriteID)
				}
			}
			if sp.ReadID == 0 && sp.WriteID == 0 && sp.Selector != 0x14 {
				return fail("selector 0x%x: both directions empty", sp.Selector)
			}
		}
		// the five closed areas sit at selectors 0x0a..0x0e (= case 10..14)
		byName := map[string]opcode.Area{}
		for _, a := range opcode.ReadAreas {
			byName[a.Name] = a
		}
		for _, sp := range opcode.SelectorTable[:5] {
			a, ok := byName[sp.Name]
			if !ok {
				return fail("selector 0x%x: name %s not in ReadAreas", sp.Selector, sp.Name)
			}
			if a.AreaID != sp.ReadID || a.Size != sp.Size || a.File != sp.File {
				return fail("selector 0x%x: %s area 0x%x size 0x%x file %q",
					sp.Selector, sp.Name, a.AreaID, a.Size, a.File)
			}
			if opcode.WireAreaBinding[sp.ReadID] != sp.Name {
				return fail("selector 0x%x: wire binding mismatch for 0x%x", sp.Selector, sp.ReadID)
			}
			if !strings.HasPrefix(sp.Grade, "A") {
				return fail("selector 0x%x: grade %q", sp.Selector, sp.Grade)
			}
		}
		// documented exceptions: 0x15 is the only read/write pair differing by 2
		if s := opcode.SelectorTable[11]; s.Selector != 0x15 || s.ReadID != 0xf006 || s.WriteID != 0xf004 {
			return fail("selector 0x15 row %+v", s)
		}
		return nil
	})
	add("G/surface", "calibration file sets are 10 and 3", func() error {
		if len(opcode.DigitalCalFiles) != 10 || len(opcode.CameraCalFiles) != 3 {
			return fail("files %d/%d", len(opcode.DigitalCalFiles), len(opcode.CameraCalFiles))
		}
		return nil
	})
	add("G/surface", "dangerous operations are flagged", func() error {
		b := &cmds.Builder{}
		dangerous := []cmds.Command{
			b.FactoryReset(), b.Refurbish(), b.Raw(0x94fd, []uint32{1}, []byte{1}),
		}
		for _, c := range dangerous {
			if !c.Danger {
				return fail("%s not flagged", c.Name)
			}
		}
		for _, c := range []cmds.Command{
			b.SetReferenceBodyFlag(true),
			b.ShipmentWrite("mpu_eeprom"),
			b.ShipmentWrite("mpu_from"),
			b.ShipmentWrite("icu"),
		} {
			if !c.Refused || !strings.Contains(c.RefuseReason, "写域未定谳") {
				return fail("%s must refuse to send (fail-safe): refused=%v reason=%q",
					c.Name, c.Refused, c.RefuseReason)
			}
			if !c.Danger {
				return fail("%s lost its danger flag", c.Name)
			}
		}
		if err := verifyAdvancedGuards(b); err != nil {
			return err
		}
		refusedSamples := append([]cmds.Command{
			b.SetReferenceBodyFlag(true),
			b.ShipmentWrite("mpu_eeprom"), b.ShipmentWrite("mpu_from"),
			b.ShipmentWrite("icu"),
		}, verifyAdvancedRefusalList(b)...)
		for _, want := range cmds.RefusedSemanticWrites {
			found := false
			for _, c := range refusedSamples {
				if c.Name == want || strings.HasPrefix(c.Name, want) {
					found = true
				}
			}
			if !found {
				return fail("refusal list missing %s", want)
			}
		}
		return nil
	})
	add("G/surface", "required local features are exposed", func() error {
		b := &cmds.Builder{}
		names := []string{}
		for _, c := range []cmds.Command{
			b.ReadSerial(),
			b.CalBackupDigital(), b.CalBackupCamera(),
			b.ErrorLog("Accident"), b.GetDeviceInfo(), b.Version("ICU"),
			b.FactoryReset(), b.Refurbish(), b.Reboot(), b.ResetKind("CustomSettings"),
			b.MemRead(0xf006, 0, 16, 0), b.MemWrite(0xf025, 0, 0, []byte{1}),
			b.BlockWrite([]byte("Gq")), b.ModeCommand(0xd235, "mode", "mode"),
			b.AreaOpen(), b.AreaClose(), b.ShutterTotal(), b.Temperature(),
			b.VersionRecord(4), b.DevicePropRead(ptp.PropUSBSpeed),
			b.DevicePropDesc(ptp.PropBatteryLevel),
			b.AddrRead(0x0a02808000, 16), b.AddrWrite(0x0a02808000, []byte{1, 2, 3, 4}),
			b.Z8NvramReset(1), b.ChangeCameraMode(1),
		} {
			names = append(names, c.Name)
		}
		for _, want := range []string{"read_serial",
			"cal.backup_digital", "cal.backup_camera", "errlog.Accident",
			"device_info", "version.ICU", "factory_reset", "refurbish", "reboot",
			"reset.CustomSettings", "mem_read", "mem_write", "block_write", "mode",
			"area_open", "area_close", "shutter_total", "temperature",
			"version_record.0x4", "device_prop.", "device_prop_desc.",
			"addr_read", "addr_write", "z8_nvram_reset", "camera_mode.1"} {
			found := false
			for _, n := range names {
				if n == want || strings.HasPrefix(n, want) {
					found = true
				}
			}
			if !found {
				return fail("missing feature %s", want)
			}
		}
		return verifyAdvancedSurface(b)
	})

	// ---- H. Z8 v3.12 maintenance (0xF001/0xF002) & bounded 64-bit R/W (0xF032/0xF033) (9) ----
	add("H/z8service", "PTP UTF-16LE string codec matches 33B DateTime wire shape", func() error {
		b := &cmds.Builder{}
		ts := time.Date(2026, 10, 20, 12, 30, 45, 0, time.UTC)
		c := b.SetDateTime(ts)
		if c.Wire.Code != ptp.OCSetDevicePropValue || len(c.Wire.Params) != 1 || c.Wire.Params[0] != ptp.PropDateTime {
			return fail("wire %+v", c.Wire)
		}
		if len(c.Data) != 33 || c.Data[0] != 16 || c.Data[31] != 0 || c.Data[32] != 0 {
			return fail("payload len=%d head=%d tail=%x", len(c.Data), c.Data[0], c.Data[len(c.Data)-2:])
		}
		s, err := ptp.DecodePTPString(c.Data)
		if err != nil || s != "20261020T123045" {
			return fail("decoded=%q err=%v", s, err)
		}
		return nil
	})
	add("H/z8service", "ResetKind pairings and MemCommit flush mapping", func() error {
		b := &cmds.Builder{}
		want := map[string]uint32{
			"ShootingMenu":      0xd045,
			"CustomSettings":    0xd20e,
			"WhiteBalance":      0xd15d,
			"MovieShootingMenu": 0xd015,
			"MovieWhiteBalance": 0xd235,
		}
		for k, prop := range want {
			c := b.ResetKind(k)
			if c.Wire.Code != ptp.OCSetDevicePropValue || len(c.Wire.Params) != 1 || c.Wire.Params[0] != prop {
				return fail("%s -> %+v", k, c.Wire)
			}
		}
		if err := verifyAdvancedZ8Service(b); err != nil {
			return err
		}
		fl := b.MemCommit(0xf02a)
		if fl.Wire.Code != 0x94fd || fl.Wire.Params[0] != 0xf02c || fl.Wire.Params[1] != 0x1f {
			return fail("MemCommit(0xf02a) %+v", fl.Wire)
		}
		return nil
	})
	add("H/z8service", "dual-layer 0x94xx response unwraps r1 status word", func() error {
		if eff, ok := ptp.CheckResponse(0x94ff, 0x2001, []uint32{0x201d, 0, 0, 0, 0}, false); ok || eff != 0x201d {
			return fail("denylist r1 unwrap: eff=0x%x ok=%v", eff, ok)
		}
		if eff, ok := ptp.CheckResponse(0x94fd, 0x2001, []uint32{0x201e, 0, 0, 0, 0}, true); !ok || eff != 0x201e {
			return fail("idempotent 0xf001 r1=0x201e: eff=0x%x ok=%v", eff, ok)
		}
		if eff, ok := ptp.CheckResponse(0x94ff, 0xa004, nil, false); ok || eff != 0xa004 {
			return fail("outer 0xa004: eff=0x%x ok=%v", eff, ok)
		}
		return nil
	})
	add("H/z8service", "0xf032/0xf033 64-bit parameter packing [sub,lo32,hi32,len,0]", func() error {
		b := &cmds.Builder{}
		addr := uint64(0x0a02808124)
		r := b.AddrRead(addr, 0x40)
		if r.Blocked() != "" || r.Wire.Code != 0x94ff {
			return fail("AddrRead %+v blocked=%q", r.Wire, r.Blocked())
		}
		wantR := []uint32{0xf032, 0x02808124, 0x0000000a, 0x40, 0}
		for i := range wantR {
			if r.Wire.Params[i] != wantR[i] {
				return fail("AddrRead param[%d]=0x%x want 0x%x", i, r.Wire.Params[i], wantR[i])
			}
		}
		w := b.AddrWrite(addr, []byte{0xde, 0xad, 0xbe, 0xef})
		if w.Blocked() != "" || !w.Danger || w.Wire.Code != 0x94fe {
			return fail("AddrWrite %+v blocked=%q danger=%v", w.Wire, w.Blocked(), w.Danger)
		}
		wantW := []uint32{0xf033, 0x02808124, 0x0000000a, 4, 0}
		for i := range wantW {
			if w.Wire.Params[i] != wantW[i] {
				return fail("AddrWrite param[%d]=0x%x want 0x%x", i, w.Wire.Params[i], wantW[i])
			}
		}
		return nil
	})
	add("H/z8service", "0xf032/0xf033 enforce 1..0x400 size and 64-bit overflow", func() error {
		b := &cmds.Builder{}
		if c := b.AddrRead(0x0a02808000, 0); c.Blocked() == "" {
			return fail("len=0 accepted")
		}
		if c := b.AddrRead(0x0a02808000, 0x401); c.Blocked() == "" {
			return fail("len=0x401 accepted")
		}
		if c := b.AddrWrite(0x0a02808000, make([]byte, 0x401)); c.Blocked() == "" {
			return fail("write len=0x401 accepted")
		}
		if c := b.AddrReadOpts(0xfffffffffffffff0, 0x20, cmds.AddrOptions{Force: true}); c.Blocked() == "" {
			return fail("64-bit overflow accepted")
		}
		return nil
	})
	add("H/z8service", "0x40800918 five-rule denylist and EL1 unmapped/RO safety guard", func() error {
		b := &cmds.Builder{}
		for _, denyAddr := range []uint64{0x0a02ab2000, 0x0a0f800100, 0x0040160000, 0x0046480000} {
			if opcode.CheckZ8Denylist(denyAddr, 16) == nil {
				return fail("0x%x missed by CheckZ8Denylist", denyAddr)
			}
			if w := b.AddrWrite(denyAddr, []byte{1, 2, 3, 4}); w.Blocked() == "" {
				return fail("AddrWrite accepted denylisted 0x%x", denyAddr)
			}
		}
		// OCROM (64 KiB silicon bound): readable within [0x08000000..0x0800ffff], write-blocked, past-end blocked.
		if r := b.AddrRead(0x0008000000, 16); r.Blocked() != "" {
			return fail("OCROM read blocked: %s", r.Blocked())
		}
		if r := b.AddrRead(0x000800fff0, 16); r.Blocked() != "" {
			return fail("OCROM tail read blocked: %s", r.Blocked())
		}
		if r := b.AddrRead(0x0008010000, 16); r.Blocked() == "" {
			return fail("OCROM past-64KiB read accepted")
		}
		if w := b.AddrWrite(0x0008000000, []byte{1, 2, 3, 4}); w.Blocked() == "" {
			return fail("OCROM write accepted")
		}
		// OCSRAM (128 KiB silicon bound): accessible within [0x08200000..0x0821ffff], past-end blocked.
		if r := b.AddrRead(0x000821fff0, 16); r.Blocked() != "" {
			return fail("OCSRAM tail read blocked: %s", r.Blocked())
		}
		if r := b.AddrRead(0x0008220000, 16); r.Blocked() == "" {
			return fail("OCSRAM past-128KiB read accepted")
		}
		// Unmapped VA hole: blocked in both directions.
		if r := b.AddrRead(0x0000deadbeef, 16); r.Blocked() == "" {
			return fail("unmapped read accepted")
		}
		// MMIO: requires AllowMMIO and safe alignment.
		if r := b.AddrRead(0x0010000000, 4); r.Blocked() == "" {
			return fail("MMIO read without AllowMMIO accepted")
		}
		if r := b.AddrReadOpts(0x0010000000, 6, cmds.AddrOptions{AllowMMIO: true}); r.Blocked() == "" {
			return fail("MMIO 6B unaligned memcpy length accepted")
		}
		if r := b.AddrReadOpts(0x0010000000, 4, cmds.AddrOptions{AllowMMIO: true}); r.Blocked() != "" {
			return fail("aligned MMIO read with AllowMMIO blocked: %s", r.Blocked())
		}
		return nil
	})
	add("H/z8service", "sim enforces 0xf001 gate (0xa004) and clears on 0xf002/CloseSession", func() error {
		sim := transport.NewSim()
		sess, err := sim.Open("")
		if err != nil {
			return err
		}
		defer sess.Close()
		b := &cmds.Builder{}
		// Without 0xf001 -> 0xa004.
		if res, err := sess.Exec(b.Version("ICU")); err != nil || res.OK || res.Code != ptp.RCNikonInvalidStatus {
			return fail("pre-0xf001 got %+v err=%v", res, err)
		}
		// Open 0xf001 -> OK, second 0xf001 -> idempotent r1=0x201e.
		if res, err := sess.Exec(b.AreaOpen()); err != nil || !res.OK {
			return fail("AreaOpen %+v err=%v", res, err)
		}
		if res, err := sess.Exec(b.AreaOpen()); err != nil || !res.OK || len(res.Params) == 0 || res.Params[0] != 0x201e {
			return fail("second AreaOpen %+v err=%v", res, err)
		}
		if res, err := sess.Exec(b.Version("ICU")); err != nil || !res.OK || cmds.DecodeVersionRecord(res.Data) != "031200" {
			return fail("Version(ICU) %+v err=%v", res, err)
		}
		// Close 0xf002 -> gate re-locks.
		if res, err := sess.Exec(b.AreaClose()); err != nil || !res.OK {
			return fail("AreaClose %+v err=%v", res, err)
		}
		if res, err := sess.Exec(b.ShutterTotal()); err != nil || res.OK || res.Code != ptp.RCNikonInvalidStatus {
			return fail("post-0xf002 got %+v err=%v", res, err)
		}
		// CloseSession (0x1003) also clears 0xf001.
		_, _ = sess.Exec(b.AreaOpen())
		_, _ = sess.Exec(b.CloseSession(1))
		if res, err := sess.Exec(b.ShutterTotal()); err != nil || res.OK || res.Code != ptp.RCNikonInvalidStatus {
			return fail("post-CloseSession got %+v err=%v", res, err)
		}
		return nil
	})
	add("H/z8service", "sim 0xf032/0xf033 64-bit R/W round-trip and denylist r1=0x201d", func() error {
		sim := transport.NewSim()
		sess, err := sim.Open("")
		if err != nil {
			return err
		}
		defer sess.Close()
		b := &cmds.Builder{}
		return transport.ExecWithMaint(sess, b, true, func() error {
			payload := []byte("NKNOPEN-Z8-64BIT")
			addr := uint64(0x0a02809000)
			wRes, err := sess.Exec(b.AddrWrite(addr, payload))
			if err != nil || !wRes.OK || len(wRes.Params) < 2 || wRes.Params[1] != uint32(len(payload)) {
				return fail("0xf033 write %+v err=%v", wRes, err)
			}
			rRes, err := sess.Exec(b.AddrRead(addr, uint32(len(payload))))
			if err != nil || !rRes.OK || !bytes.Equal(rRes.Data, payload) {
				return fail("0xf032 readback %+v err=%v", rRes, err)
			}
			// Rule 3 (SNOR) and Rule 5 (dynamic RID 0x08 mirror) must return [0x2001, r1=0x201d].
			for _, bad := range []uint64{0x0040160000, sim.RID08VA + 0x10} {
				badRes, err := sess.Exec(b.AddrRead(bad, 16))
				if err != nil || badRes.OK || badRes.Code != ptp.RCInvalidDevicePropValue {
					return fail("denylist 0x%x got %+v err=%v", bad, badRes, err)
				}
			}
			return nil
		})
	})
	add("H/z8service", "sim 0x1016 DateTime sync round-trip and 0xd10c RO protection", func() error {
		sim := transport.NewSim()
		sess, err := sim.Open("")
		if err != nil {
			return err
		}
		defer sess.Close()
		b := &cmds.Builder{}
		ts := time.Date(2026, 11, 22, 13, 45, 9, 0, time.UTC)
		if res, err := sess.Exec(b.SetDateTime(ts)); err != nil || !res.OK {
			return fail("SetDateTime %+v err=%v", res, err)
		}
		rd, err := sess.Exec(b.DevicePropRead(ptp.PropDateTime))
		if err != nil || !rd.OK {
			return fail("read 0x5011 %+v err=%v", rd, err)
		}
		got, err := ptp.DecodePTPString(rd.Data)
		if err != nil || got != "20261122T134509" {
			return fail("clock=%q err=%v", got, err)
		}
		// Writing read-only 0xd10c USBSpeed via 0x1016 must be rejected with 0x200f.
		roWrite := b.ModeCommand(0xd10c, "bad_usb_write", "bad")
		if res, err := sess.Exec(roWrite); err != nil || res.OK || res.Code != ptp.RCAccessDenied {
			return fail("0xd10c write got %+v err=%v", res, err)
		}
		return nil
	})

	// ---- I. EXPEED 7 SAPP cardprep, firmware validation & NKNS v1 recovery/backup (8) ----
	add("I/sapp", "EXPEED 7 model table covers 7 bodies with disjoint NOR danger zones", func() error {
		if len(sappimg.Models) != 7 {
			return fail("models=%d want 7", len(sappimg.Models))
		}
		for _, m := range sappimg.Models {
			if m.TotalUnits*m.NORUnitSize != sappimg.NORSize128MiB || m.BootEndOffset() != 0x160000 {
				return fail("%s geometry mismatch", m.Name)
			}
			if !m.IsBootDangerUnit(0) || !m.IsWritableEGUnit(m.EGUnitStart) || !m.IsTailDangerUnit(m.TailDangerStart) {
				return fail("%s zone helpers broken", m.Name)
			}
		}
		if zr, ok := sappimg.ModelByName("ZR"); !ok || zr.LoadAddr != sappimg.LoadAddrZR || zr.EGEndOffset() != 0x6400000 {
			return fail("ZR geometry drift: %+v", zr)
		}
		return nil
	})
	add("I/sapp", "SAPP header pack/verify round-trip (Z8, Z9 4096B padding, ZR load addr)", func() error {
		body := make([]byte, 64)
		binary.LittleEndian.PutUint32(body[0:4], 0xD503201F)
		for _, name := range []string{"Z8", "Z9", "ZR"} {
			img, err := sappimg.PackSAPP(name, body)
			if err != nil {
				return err
			}
			info, err := sappimg.VerifySAPP(img)
			if err != nil {
				return err
			}
			if info.ModelName != name || info.BodyOffset != 0x1600 {
				return fail("%s header mismatch: %+v", name, info)
			}
			if name == "Z9" && len(img)%4096 != 0 {
				return fail("Z9 not 4096B aligned: %d", len(img))
			}
		}
		return nil
	})
	add("I/sapp", "EG and LI validation enforce AArch64/NISI, CRC-16-XMODEM, and reject encrypted containers", func() error {
		eg := make([]byte, 2048)
		binary.LittleEndian.PutUint32(eg[0:4], 0x14000010)
		crc := sappimg.CRC16XMODEM(eg)
		egCRC := append(append([]byte(nil), eg...), byte(crc>>8), byte(crc))
		info, err := sappimg.ValidateEG("Z8", egCRC)
		if err != nil || !info.HasCRC16 || info.PayloadSize != len(eg) {
			return fail("EG trailer validate: %+v err=%v", info, err)
		}
		enc := append([]byte(nil), eg...)
		copy(enc[0x260:0x280], bytes.Repeat([]byte{' '}, 32))
		if _, err := sappimg.ValidateEG("Z8", enc); !errors.Is(err, sappimg.ErrEncryptedImage) {
			return fail("encrypted EG not rejected: %v", err)
		}
		li := make([]byte, 2*sappimg.NANDPageSize)
		copy(li[:4], "NISI")
		if liInfo, err := sappimg.ValidateLI(li); err != nil || liInfo.LogicalPages != 2 {
			return fail("LI validate: %+v err=%v", liInfo, err)
		}
		return nil
	})
	add("I/sapp", "cardprep lossless GPT-to-MBR zeroes primary+backup GPT and preserves data", func() error {
		tmp, err := os.MkdirTemp("", "nknopen-selftest-gpt-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		const totalSec, partStart, partSec = 256, 64, 128
		disk := make([]byte, totalSec*512)
		disk[cardprep.MBRTableOffset+4] = cardprep.MBRTypeGPTProt
		binary.LittleEndian.PutUint32(disk[cardprep.MBRTableOffset+8:cardprep.MBRTableOffset+12], 1)
		binary.LittleEndian.PutUint32(disk[cardprep.MBRTableOffset+12:cardprep.MBRTableOffset+16], totalSec-1)
		disk[510], disk[511] = 0x55, 0xAA
		entries := make([]byte, 128*128)
		copy(entries[0:16], []byte{0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7})
		entries[16] = 1
		binary.LittleEndian.PutUint64(entries[32:40], partStart)
		binary.LittleEndian.PutUint64(entries[40:48], partStart+partSec-1)
		eCRC := crc32.ChecksumIEEE(entries)
		bakHdr := uint64(totalSec - 1)
		bakEnt := bakHdr - 32
		writeHdr := func(my, alt, ent uint64) {
			h := disk[my*512 : (my+1)*512]
			copy(h[0:8], cardprep.GPTSignature)
			binary.LittleEndian.PutUint32(h[8:12], cardprep.GPTRevision1)
			binary.LittleEndian.PutUint32(h[12:16], cardprep.GPTMinHeaderSize)
			binary.LittleEndian.PutUint64(h[24:32], my)
			binary.LittleEndian.PutUint64(h[32:40], alt)
			binary.LittleEndian.PutUint64(h[40:48], 34)
			binary.LittleEndian.PutUint64(h[48:56], bakEnt-1)
			binary.LittleEndian.PutUint64(h[72:80], ent)
			binary.LittleEndian.PutUint32(h[80:84], 128)
			binary.LittleEndian.PutUint32(h[84:88], 128)
			binary.LittleEndian.PutUint32(h[88:92], eCRC)
			binary.LittleEndian.PutUint32(h[16:20], crc32.ChecksumIEEE(h[:cardprep.GPTMinHeaderSize]))
		}
		copy(disk[2*512:2*512+len(entries)], entries)
		writeHdr(1, bakHdr, 2)
		copy(disk[bakEnt*512:bakEnt*512+uint64(len(entries))], entries)
		writeHdr(bakHdr, 1, bakEnt)
		part := disk[partStart*512 : (partStart+partSec)*512]
		copy(part[82:90], "FAT32   ")
		part[510], part[511] = 0x55, 0xAA
		copy(part[1024:1040], "PRESERVE-PAYLOAD")
		wantPart := append([]byte(nil), part...)
		imgPath := filepath.Join(tmp, "card.raw")
		if err := os.WriteFile(imgPath, disk, 0o644); err != nil {
			return err
		}
		res, err := cardprep.ConvertGPTToMBR(imgPath)
		if err != nil {
			return err
		}
		if !res.After.BootFWReady || !res.PrimaryGPTZeroed || !res.BackupGPTZeroed || res.MBRPartType != cardprep.MBRTypeFAT32LBA {
			return fail("convert result unexpected: %+v", res)
		}
		after, err := os.ReadFile(imgPath)
		if err != nil {
			return err
		}
		if !bytes.Equal(after[partStart*512:(partStart+partSec)*512], wantPart) {
			return fail("partition data modified during GPT->MBR conversion")
		}
		return nil
	})
	add("I/sapp", "cardprep rejects 4K/>2TiB disks, parks SAPPLED*.BIN, stages NKNREC.TXT", func() error {
		empty := bytes.NewReader(make([]byte, 4096))
		if _, err := cardprep.InspectReaderAt(empty, 4096, 4096); !errors.Is(err, cardprep.ErrUnsupportedSectorSize) {
			return fail("4K sector not rejected: %v", err)
		}
		if _, err := cardprep.InspectReaderAt(empty, int64(4)<<40, 512); !errors.Is(err, cardprep.ErrCapacityExceeds2TiB) {
			return fail(">2TiB not rejected: %v", err)
		}
		tmp, err := os.MkdirTemp("", "nknopen-selftest-stage-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		mount := filepath.Join(tmp, "mnt")
		if err := os.MkdirAll(mount, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(mount, "SAPPLED_OLD.BIN"), []byte("old"), 0o644); err != nil {
			return err
		}
		src := filepath.Join(tmp, "new.raw")
		if err := os.WriteFile(src, []byte("new-sapp"), 0o644); err != nil {
			return err
		}
		st, err := cardprep.StageBootFile(mount, src)
		if err != nil || len(st.Parked) != 1 || st.Parked[0].To != "PARK.BIN" {
			return fail("StageBootFile: %+v err=%v", st, err)
		}
		eg := make([]byte, 1024)
		binary.LittleEndian.PutUint32(eg[0:4], 0x14000010)
		egSrc := filepath.Join(tmp, "eg.raw")
		if err := os.WriteFile(egSrc, eg, 0o644); err != nil {
			return err
		}
		offRes, err := cardprep.StageOfflineRecovery(mount, "Z8", egSrc)
		if err != nil || len(offRes.SHA256Hex) != 64 {
			return fail("StageOfflineRecovery: %+v err=%v", offRes, err)
		}
		return nil
	})
	add("I/sapp", "NKNS v1 binary framing round-trip and CRC-32 corruption rejection", func() error {
		f := sapp.Frame{Version: sapp.ProtoVersion, Flags: sapp.FlagResp, Opcode: sapp.OpHello, Seq: 7, Payload: []byte("NKNS")}
		raw, err := sapp.EncodeFrame(f)
		if err != nil {
			return err
		}
		got, err := sapp.DecodeFrame(raw)
		if err != nil || got.Seq != 7 || !bytes.Equal(got.Payload, f.Payload) {
			return fail("decode mismatch: %+v err=%v", got, err)
		}
		raw[len(raw)-1] ^= 0xFF
		if _, err := sapp.DecodeFrame(raw); !errors.Is(err, sapp.ErrFrameCRC) {
			return fail("corrupt CRC not rejected: %v", err)
		}
		return nil
	})
	add("I/sapp", "NKNS v1 SimDevice FlashEG enforces danger blocks and preserves boot+tail CRCs", func() error {
		sim, err := sapp.NewSimDevice("Z8")
		if err != nil {
			return err
		}
		c := sapp.NewClient(sim.StartPipe())
		defer c.Close()
		u0, err := c.NorHash(0, 0x10000)
		if err != nil {
			return err
		}
		if err := c.NorEraseUnit(0, u0.CRC32, sapp.FlagAllowTailDanger); !sapp.IsProtoStatus(err, sapp.StatusDangerBlocked) {
			return fail("boot unit 0 erase not blocked: %v", err)
		}
		eg := make([]byte, 64*1024)
		binary.LittleEndian.PutUint32(eg[0:4], 0x14000010)
		res, err := c.FlashEG("Z8", eg, nil)
		if err != nil || res.UnitsWritten != 1 || res.BootCRCBefore != res.BootCRCAfter || res.TailCRCBefore != res.TailCRCAfter {
			return fail("FlashEG failed: %+v err=%v", res, err)
		}
		return nil
	})
	add("I/sapp", "NKNS v1 SimDevice BackupAll, MemRead fault trap, NAND NISI, and usbfd:// parser", func() error {
		cfg, err := sapp.ParseUSBFSURI("usbfd://9?in=0x81&out=0x02&data=1")
		if err != nil || cfg.FD != 9 || cfg.EPIn != 0x81 || cfg.EPOut != 0x02 {
			return fail("ParseUSBFSURI: %+v err=%v", cfg, err)
		}
		sim, err := sapp.NewSimDevice("Z8")
		if err != nil {
			return err
		}
		c := sapp.NewClient(sim.StartPipe())
		defer c.Close()
		lpn0, err := c.NandReadLogical(0)
		if err != nil || string(lpn0[:4]) != "NISI" {
			return fail("NAND LPN0=%q err=%v", lpn0[:4], err)
		}
		if _, err := c.MemRead(0x0000DEAD0000, 16); !sapp.IsProtoStatus(err, sapp.StatusFaultTrapped) {
			return fail("MemRead fault trap got %v", err)
		}
		tmp, err := os.MkdirTemp("", "nknopen-selftest-bak-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		man, err := c.BackupAll(context.Background(), tmp, sapp.BackupOptions{NORBytes: 64 * 1024, NANDPhysPages: 4, NANDLogicalPages: 4})
		if err != nil || len(man.Files) != 3 {
			return fail("BackupAll: %+v err=%v", man, err)
		}
		return nil
	})
	add("I/lensff", "LENSFF/MLZ zero-key quadratic polynomial & NikonF 512B XOR round-trip, segments, grid, and CRC-16", func() error {
		hdr := make([]byte, fwunpack.LensFFHeaderSize)
		binary.LittleEndian.PutUint32(hdr[0:4], 0x0100001E)
		binary.LittleEndian.PutUint32(hdr[4:8], 0x00000110)
		copy(hdr[8:14], fwunpack.LensFFMagic)

		seg := make([]byte, fwunpack.MLZGridCellSize*2)
		seg[0], seg[1] = 0x04, 0x01
		copy(seg[2:6], hdr[0:4])
		copy(seg[6:10], hdr[4:8])
		copy(seg[10:18], fwunpack.MLZMarker)
		cell := seg[fwunpack.MLZGridCellSize:]
		cell[0], cell[1], cell[2], cell[3], cell[4], cell[5] = 0x04, 0x01, 0x00, 0x00, 0x02, 0xFF
		cell[6] = 0xA5

		packed, crc, err := fwunpack.PackLensFFMLZ(hdr, seg, 0x37, 0xB1, 0x19)
		if err != nil {
			return err
		}
		info, err := fwunpack.UnpackLensFFBytes(packed, "selftest_mlz.bin")
		if err != nil {
			return err
		}
		if info.Cipher != fwunpack.LensCipherMLZPoly || info.PolyC0 != 0x37 || info.PolyC1 != 0xB1 || info.PolyC2 != 0x19 || info.ComputedCRC16 != crc {
			return fail("MLZ recovery mismatch: %+v", info)
		}
		if !bytes.Equal(info.PlainBody, seg) || len(info.Segments) != 1 || info.Segments[0].Grid == nil || info.Segments[0].Grid.NonFFCells != 1 {
			return fail("MLZ segment/grid mismatch: segs=%d", len(info.Segments))
		}
		bad := append([]byte(nil), packed...)
		bad[len(bad)-1] ^= 0xFF
		if _, err := fwunpack.UnpackLensFFBytes(bad, "bad.bin"); err == nil {
			return fail("corrupt LENSFF CRC-16 not rejected")
		}

		// NikonF 512B repeating XOR recovery from zero-padded [0x200:0x400].
		fPlain := make([]byte, 0x600)
		copy(fPlain[10:18], fwunpack.LensFMarker)
		fPlain[0x400] = 0x5A
		var tile [fwunpack.LensFXOR512Period]byte
		for i := range tile {
			tile[i] = byte((i*29 + 0x11) & 0xFF)
		}
		fRaw := make([]byte, fwunpack.LensFFHeaderSize+len(fPlain)+fwunpack.LensFFCRCLen)
		copy(fRaw[:fwunpack.LensFFHeaderSize], hdr)
		for i, b := range fPlain {
			fRaw[fwunpack.LensFFHeaderSize+i] = b ^ tile[i&(fwunpack.LensFXOR512Period-1)]
		}
		fCRC := sappimg.CRC16XMODEM(fRaw[:len(fRaw)-2])
		binary.BigEndian.PutUint16(fRaw[len(fRaw)-2:], fCRC)
		fInfo, err := fwunpack.UnpackLensFFBytes(fRaw, "selftest_f.bin")
		if err != nil || fInfo.Cipher != fwunpack.LensCipherF512 || !bytes.Equal(fInfo.PlainBody, fPlain) {
			return fail("NikonF 512B XOR recovery failed: err=%v", err)
		}
		return nil
	})
}
