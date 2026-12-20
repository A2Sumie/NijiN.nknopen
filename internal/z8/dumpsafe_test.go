// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

type stubDumpSession struct {
	calls int
	fn    func(call int, c cmds.Command) (transport.Result, error)
}

func (s *stubDumpSession) Exec(c cmds.Command) (transport.Result, error) {
	s.calls++
	return s.fn(s.calls, c)
}

func (s *stubDumpSession) Close() error { return nil }

func TestOCROMAndOCSRAMSiliconBounds(t *testing.T) {
	var foundOCROM, foundOCSRAM bool
	for _, seg := range SafeRAMSegments {
		switch seg.Name {
		case "OCROM":
			foundOCROM = true
			if seg.StartVA != 0x0008000000 || seg.Length != 0x00010000 {
				t.Fatalf("OCROM segment = [0x%x,+0x%x), want [0x8000000,+0x10000)", seg.StartVA, seg.Length)
			}
		case "OCSRAM":
			foundOCSRAM = true
			if seg.StartVA != 0x0008200000 || seg.Length != 0x00020000 {
				t.Fatalf("OCSRAM segment = [0x%x,+0x%x), want [0x8200000,+0x20000)", seg.StartVA, seg.Length)
			}
		}
		if err := CheckLiveSafeAccess(seg.StartVA, seg.Length, false, false); err != nil {
			t.Fatalf("segment %s failed safety check: %v", seg.Name, err)
		}
	}
	if !foundOCROM || !foundOCSRAM {
		t.Fatalf("missing OCROM (%v) or OCSRAM (%v) in SafeRAMSegments", foundOCROM, foundOCSRAM)
	}
	if err := CheckLiveSafeAccess(0x0008010000, 16, false, false); err == nil {
		t.Fatal("OCROM read at 0x0008010000 (past 64KiB silicon bound) must be blocked")
	}
	if err := CheckLiveSafeAccess(0x0008220000, 16, false, false); err == nil {
		t.Fatal("OCSRAM read at 0x0008220000 (past 128KiB silicon bound) must be blocked")
	}
}

func TestDumpSafeEarlyAbortAndErrorPropagation(t *testing.T) {
	b := &cmds.Builder{}
	dir := t.TempDir()

	// Inject fatal USB I/O error during CaptureDGOSnapshot (first 0xF032 call)
	// and verify remaining RAM segments are NOT attempted (no timeout cascade).
	var f04aP2 uint32
	sess := &stubDumpSession{
		fn: func(_ int, c cmds.Command) (transport.Result, error) {
			if c.Wire.Code == 0x94ff && len(c.Wire.Params) >= 2 {
				switch c.Wire.Params[0] {
				case 0xf04a:
					f04aP2 = c.Wire.Params[1]
					return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}, Data: make([]byte, 0x38)}, nil
				case 0xf032:
					return transport.Result{}, errors.New("IOKit ReadPipeTO kr=0xe00002eb")
				}
			}
			return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}, Data: []byte{1, 2, 3, 4}}, nil
		},
	}

	manifest, err := DumpAccessibleRegions(sess, b, DumpOptions{
		Scope:     DumpScopeCore,
		OutDir:    dir,
		SkipAreas: true,
		MaxSegLen: 1024,
	})
	if err == nil {
		t.Fatal("expected DumpAccessibleRegions to return non-nil error when DGO snapshot hits fatal I/O error")
	}
	if f04aP2 != 0x38 {
		t.Fatalf("0xF04A sent p2=0x%x, want 0x38", f04aP2)
	}
	if manifest == nil || manifest.DGOSnapshotError == "" || len(manifest.Errors) == 0 {
		t.Fatalf("manifest did not record DGOSnapshotError/Errors: %+v", manifest)
	}
	// Must have written dump_manifest.json even on failure.
	if _, statErr := os.Stat(filepath.Join(dir, "dump_manifest.json")); statErr != nil {
		t.Fatalf("dump_manifest.json missing after abort: %v", statErr)
	}
	// Must NOT have started any RAM segment artifacts after fatal DGO snapshot I/O abort.
	for _, art := range manifest.Artifacts {
		if art.Kind == "mem_f032" {
			t.Fatalf("expected early abort before RAM segments, but saw %+v", art)
		}
	}
}

func TestDumpSafeExtraRangeForceAddrAdvisory(t *testing.T) {
	b := &cmds.Builder{}
	extra := []DumpRAMSegment{{
		Name:      "EXTRA_1",
		FileName:  "mem_extra_1_0x0008010000.bin",
		StartVA:   0x0008010000, // beyond 64KiB OCROM safe bound
		Length:    64,
		AllowSkip: true,
	}}
	var sawForcedAddr bool
	sess := &stubDumpSession{
		fn: func(_ int, c cmds.Command) (transport.Result, error) {
			if c.Wire.Code == 0x94ff && len(c.Wire.Params) >= 4 && c.Wire.Params[0] == 0xf032 {
				va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
				ln := c.Wire.Params[3]
				if va == 0x0008010000 {
					sawForcedAddr = true
				}
				return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}, Data: make([]byte, ln)}, nil
			}
			return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}, Data: make([]byte, 0x38)}, nil
		},
	}

	// Default (ForceAddr=false): must refuse with helpful --force-addr hint.
	if _, err := DumpAccessibleRegions(sess, b, DumpOptions{
		Scope:         DumpScopeAreas,
		OutDir:        t.TempDir(),
		SkipAreas:     true,
		SkipRAM:       true,
		ExtraSegments: extra,
	}); err == nil || !strings.Contains(err.Error(), "--force-addr") {
		t.Fatalf("expected default block with --force-addr hint, got err=%v", err)
	}
	if sawForcedAddr {
		t.Fatal("should not send 0xF032 for out-of-bounds extra range without ForceAddr=true")
	}

	// Opt-in (ForceAddr=true): prints advisory WARNING and sends 0xF032 cleanly.
	var logBuf bytes.Buffer
	outDir := t.TempDir()
	manifest, err := DumpAccessibleRegions(sess, b, DumpOptions{
		Scope:         DumpScopeAreas,
		OutDir:        outDir,
		SkipAreas:     true,
		SkipRAM:       true,
		ForceAddr:     true,
		ExtraSegments: extra,
		Progress:      &logBuf,
	})
	if err != nil {
		t.Fatalf("ForceAddr=true dump failed: %v", err)
	}
	if !sawForcedAddr {
		t.Fatal("expected ForceAddr=true to send 0xF032 for 0x0008010000")
	}
	if !strings.Contains(logBuf.String(), "WARNING: --force-addr active") {
		t.Fatalf("expected advisory warning in progress log, got:\n%s", logBuf.String())
	}
	if manifest.TotalBytesDumped < 64 {
		t.Fatalf("expected >=64B dumped, got %d", manifest.TotalBytesDumped)
	}
	if st, err := os.Stat(filepath.Join(outDir, "mem_extra_1_0x0008010000.bin")); err != nil || st.Size() != 64 {
		t.Fatalf("expected 64B extra dump file, stat=%v err=%v", st, err)
	}
}

func TestExtractMappedL3SpansAndGuardPageSkip(t *testing.T) {
	// Build a minimal 3-page AArch64 4KB-granule page-table pool at ptBase:
	//   page 0 (ptBase+0x0000): L1 table, entry[40] (0x0a_0000_0000) -> page 1
	//   page 1 (ptBase+0x1000): L2 table, entry[54] (0x0a_06c0_0000) -> page 2
	//   page 2 (ptBase+0x2000): L3 table with two stacks separated by an unmapped 4K guard page:
	//     stack 1: pages 1..2 (0x0a06c01000..0x0a06c02fff, 8 KiB)
	//     guard  : page 3     (0x0a06c03000, unmapped!)
	//     stack 2: page 4     (0x0a06c04000..0x0a06c04fff, 4 KiB)
	const ptBase = uint64(0x0a04b8c000)
	pt := make([]byte, 3*4096)
	binary.LittleEndian.PutUint64(pt[40*8:], (ptBase+0x1000)|3)
	binary.LittleEndian.PutUint64(pt[4096+54*8:], (ptBase+0x2000)|3)
	for _, i3 := range []uint64{1, 2, 4} {
		pa := uint64(0x0a06c00000) + i3*4096
		binary.LittleEndian.PutUint64(pt[2*4096+int(i3)*8:], pa|0x74f)
	}

	spans := ExtractMappedL3Spans(pt, ptBase, 0x0a06c00000, 0x0a07000000)
	if len(spans) != 2 {
		t.Fatalf("got %d spans %+v, want 2", len(spans), spans)
	}
	if spans[0].StartVA != 0x0a06c01000 || spans[0].Length != 8192 {
		t.Fatalf("span[0] = %+v, want [0x0a06c01000, 8192)", spans[0])
	}
	if spans[1].StartVA != 0x0a06c04000 || spans[1].Length != 4096 {
		t.Fatalf("span[1] = %+v, want [0x0a06c04000, 4096)", spans[1])
	}

	// Verify dumpMappedThreadStacks never reads the unmapped guard page 0x0a06c03000.
	b := &cmds.Builder{}
	sess := &stubDumpSession{
		fn: func(_ int, c cmds.Command) (transport.Result, error) {
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			ln := c.Wire.Params[3]
			if va >= 0x0a06c03000 && va < 0x0a06c04000 {
				t.Fatalf("attempted to read unmapped guard page VA 0x%010x", va)
			}
			fill := bytes.Repeat([]byte{0xA5}, int(ln))
			return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK)}, Data: fill}, nil
		},
	}
	dir := t.TempDir()
	art, fatal := dumpMappedThreadStacks(sess, b, spans, 0x0a06c00000, dir, func(string, ...any) {})
	if fatal || art.Status != "ok" || art.ActualLen != 12288 {
		t.Fatalf("unexpected stack dump result: fatal=%v art=%+v", fatal, art)
	}
	raw, err := os.ReadFile(filepath.Join(dir, art.FileName))
	if err != nil || len(raw) != 0x5000 {
		t.Fatalf("stitched file len=%d err=%v, want 0x5000", len(raw), err)
	}
	if raw[0x1000] != 0xA5 || raw[0x3000] != 0x00 || raw[0x4000] != 0xA5 {
		t.Fatalf("stitched alignment mismatch: @0x1000=%02x @0x3000=%02x @0x4000=%02x", raw[0x1000], raw[0x3000], raw[0x4000])
	}
}
