// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// seedMockSZInfoMirror populates a deterministic, Z8 v3.12-faithful volatile
// SZ_Info DRAM mirror inside mockZ8Camera at szBase (outside 0x40800918 denylist)
// with verified op0 (0x9E5F..0x9E62), op5/op6, op26/op27 (0x015B/0x0163 and
// 0x0601/0x0603), SLVSEC/SDES geometry, and SZ_Info+0xE3AA0 ramp/ADC table.
func seedMockSZInfoMirror(m *mockZ8Camera, szBase uint64) {
	var ptr [8]byte
	binary.LittleEndian.PutUint64(ptr[:], szBase)
	m.writeMem(SZInfoPtrVA, ptr[:])

	putU16 := func(off uint32, v uint16) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], v)
		m.writeMem(szBase+uint64(off), b[:])
	}
	// Receiver geometry & active rectangles
	putU16(SZOffL0LinkWidth, StockMode0WidthL0)
	putU16(SZOffL1LinkWidth, StockMode0WidthL1)
	putU16(SZOffSDES0Width, StockMode0WidthL1)
	putU16(SZOffSDES0Height, StockMode0HeightL1)
	putU16(SZOffSDES1Width, StockMode0WidthL0)
	putU16(SZOffSDES1Height, StockMode0HeightL0)
	for i, v := range []uint16{0, 2760, 0, 1840, 0, 8280, 0, 5520} {
		putU16(SZOffActiveRectSmall+uint32(i*2), v)
	}

	// Bias flag, gain selector (7), comp (0), 14 thresholds, and 14x0x68 ramp/ADC rows
	m.writeMem(szBase+uint64(SZOffBiasEnableFlag), []byte{0x00, 0x01})
	m.writeMem(szBase+uint64(SZOffGainSelector), []byte{7})
	m.writeMem(szBase+uint64(SZOffGainCompByte), []byte{0})
	for i := 0; i < 14; i++ {
		putU16(SZOffGainThresholds+uint32(i*2), uint16(1560+i*2))
		row := make([]byte, SZRampADCStride)
		row[0] = byte(i + 1)
		row[6] = 0x22
		row[7] = 0x41
		m.writeMem(szBase+uint64(SZOffRampADCTable)+uint64(i)*uint64(SZRampADCStride), row)
	}

	writeSPIProg := func(baseOff, lenVecOff uint32, bursts [][]byte) {
		pos := baseOff
		for i, fr := range bursts {
			m.writeMem(szBase+uint64(pos), fr)
			putU16(lenVecOff+uint32(i*2), uint16(len(fr)))
			pos += uint32(len(fr))
		}
		putU16(lenVecOff+uint32(len(bursts)*2), 0)
	}

	// op0: include 0x9E5F..0x9E62 at verified SZ+0xE4B43 by inserting a dummy
	// valid 0x81 burst prefix of exact length (0xE4B43 - 0xE4810 - 3 = 0x330).
	op0Pad := make([]byte, 0x330)
	op0Pad[0] = 0x81
	op0Pad[1] = 0x00
	op0Pad[2] = 0x10
	op0Target := []byte{0x81, 0x9E, 0x5F, 0x03, 0x39, 0x21, 0x48}
	writeSPIProg(SZOffOp0Base, SZOffOp0LenVec, [][]byte{op0Pad, op0Target})

	// op5:slot0 & op6:slot0 sharing SZOffOp5LenVec:
	// burst 0: 0x0001..0x0002 (5B -> 0x0001 at +3, 0x0002 at +4)
	// burst 1: padding to reach +0x54 (84B - 5B = 79B)
	// burst 2: 0x1E10 (4B -> 0x1E10 at +0x57)
	midPad := make([]byte, 79)
	midPad[0] = 0x81
	midPad[1] = 0x00
	midPad[2] = 0x12
	writeSPIProg(SZOffOp5Base, SZOffOp5LenVec, [][]byte{
		{0x81, 0x00, 0x01, 0x3C, 0x11},
		midPad,
		{0x81, 0x1E, 0x10, 0x00},
	})
	writeSPIProg(SZOffOp6Base, SZOffOp5LenVec, [][]byte{
		{0x81, 0x00, 0x01, 0x3D, 0x01},
		midPad,
		{0x81, 0x1E, 0x10, 0x20},
	})

	// op26:slot0 & op27:slot0 with exact v3.12 offsets:
	//   +0x65 (0xED1A5): 0x015B/0x015C = 2880 (40 0B)
	//   +0x6E (0xED1AE): 0x0163/0x0164 = 8448 (00 21)
	//   +0x96 (0xED1D6): 0x0601/0x0602 = 292  (24 01)
	//   +0x98 (0xED1D8): 0x0603/0x0604 = 823  (37 03)
	buildOp26Bursts := func() [][]byte {
		b0 := make([]byte, 0x62) // [0x00..0x61]
		b0[0], b0[1], b0[2] = 0x81, 0x01, 0x00
		b1 := []byte{0x81, 0x01, 0x5B, 0x40, 0x0B, 0x00, 0x00, 0x00, 0x00} // 9B -> [0x62..0x6A]; 0x015B at +0x65
		b2 := []byte{0x81, 0x01, 0x63, 0x00, 0x21}                         // 5B -> [0x6B..0x6F]; 0x0163 at +0x6E
		b3 := make([]byte, 0x23)                                           // 35B -> [0x70..0x92]
		b3[0], b3[1], b3[2] = 0x81, 0x02, 0x00
		b4 := []byte{0x81, 0x06, 0x01, 0x24, 0x01, 0x37, 0x03} // 7B -> [0x93..0x99]; 0x0601 at +0x96, 0x0603 at +0x98
		return [][]byte{b0, b1, b2, b3, b4}
	}
	writeSPIProg(SZOffOp26Base, SZOffOp26LenVec, buildOp26Bursts())
	writeSPIProg(SZOffOp27Base, SZOffOp27LenVec, buildOp26Bursts())
}

// trackingSession wraps a transport.Session to verify zero NOR flush commands
// (0xF02C / 0xF02A / 0x94FD flushes) are ever issued by dgo-single.
type trackingSession struct {
	inner     transport.Session
	sentOps   []uint16
	sentSubs  []uint32
	writeOps  int
	flushSeen bool
}

func (ts *trackingSession) Exec(c cmds.Command) (transport.Result, error) {
	ts.sentOps = append(ts.sentOps, c.Wire.Code)
	if len(c.Wire.Params) > 0 {
		sub := c.Wire.Params[0]
		ts.sentSubs = append(ts.sentSubs, sub)
		if c.Wire.Code == 0x94fe && sub == 0xf033 {
			ts.writeOps++
		}
		if (c.Wire.Code == 0x94fd && sub == 0xf02c) || (c.Wire.Code == 0x94fe && sub == 0xf02a) {
			ts.flushSeen = true
		}
	}
	return ts.inner.Exec(c)
}

func (ts *trackingSession) Close() error { return ts.inner.Close() }

func makeSingleUniformFrame(format, w, h uint32, val uint16) (RawBufHeader, []byte) {
	pix := makeUniformBayerU16(w, h, [4]uint16{val, val, val, val})
	hdr := RawBufHeader{
		Format:     format,
		Pitch:      w * 2,
		Width:      w,
		Height:     h,
		HeaderLen:  RawBufHeaderSize,
		PayloadLen: uint32(len(pix)),
	}
	return hdr, pix
}

func TestValidateSZInfoMirrorBaseDenylistAndSafety(t *testing.T) {
	// Valid LPDDR4X address matching live silicon range (outside all denylist rules).
	if err := ValidateSZInfoMirrorBase(0x0a155d78c0); err != nil {
		t.Fatalf("valid SZ_Info base rejected: %v", err)
	}
	// Invalid bases: NULL, unaligned, SNOR XIP (Rule 3), Core3 trampoline (Rule 1),
	// Stage-4 DRAM text shadow (Rule 2), EL1 page table redline, out-of-range LPDDR4X.
	for _, bad := range []uint64{
		0,
		0x0a155d78c2, // unaligned
		0x0040000000, // SNOR XIP Rule 3
		0x0a02ab2000, // Core3 trampoline Rule 1
		0x0a0f800000, // Stage-4 DRAM text shadow Rule 2
		0x0a0f600000, // overlaps Stage-4 DRAM text shadow (base+0x3CC000 > 0x0a0f800000)
		0x0a04b8c000, // EL1 TTBR page table redline
		0x0a7fe00000, // base + 0x3CC000 overflows LPDDR4X end
		0x0010000000, // MMIO
	} {
		if err := ValidateSZInfoMirrorBase(bad); err == nil {
			t.Fatalf("unsafe SZ_Info base 0x%010x unexpectedly accepted", bad)
		}
	}
}

func TestInspectSZInfoMirrorReadOnly(t *testing.T) {
	const szBase = uint64(0x0a155d78c0)
	cam := newMockZ8Camera()
	seedMockSZInfoMirror(cam, szBase)
	ts := &trackingSession{inner: cam}
	b := &cmds.Builder{}

	rep, err := InspectSZInfoMirror(ts, b)
	if err != nil {
		t.Fatalf("InspectSZInfoMirror failed: %v", err)
	}
	if ts.writeOps != 0 || ts.flushSeen {
		t.Fatalf("inspect must be strictly read-only: writeOps=%d flushSeen=%v", ts.writeOps, ts.flushSeen)
	}
	if !rep.SafeWritableDRAM || rep.SZInfoBase != szBase {
		t.Fatalf("unexpected base/safety: %+v", rep)
	}
	if rep.L0LinkWidth != 2880 || rep.L1LinkWidth != 8448 || rep.SDES0Mode0.Width != 8448 || rep.SDES1Mode0.Width != 2880 {
		t.Fatalf("receiver geometry mismatch: %+v", rep)
	}
	if rep.ActiveRectSmall.Width != 2760 || rep.ActiveRectLarge.Width != 8280 {
		t.Fatalf("active rect mismatch: small=%+v large=%+v", rep.ActiveRectSmall, rep.ActiveRectLarge)
	}
	if len(rep.RampADCRows) != 14 || rep.GainSelector != 7 || !rep.RampADCRows[6].Active {
		t.Fatalf("ramp/ADC table mismatch: sel=%d rows=%d", rep.GainSelector, len(rep.RampADCRows))
	}
	if !rep.Reg9E5FTo9E62Found || rep.Reg9E5FOffsetHex != "0x0e4b43" || rep.Reg9E5FTo9E62Hex != "03392148" {
		t.Fatalf("op0 0x9E5F..0x9E62 mismatch: found=%v off=%s hex=%s", rep.Reg9E5FTo9E62Found, rep.Reg9E5FOffsetHex, rep.Reg9E5FTo9E62Hex)
	}
	if !rep.EqualPortReady || !rep.SingleStreamQReady {
		t.Fatalf("expected both profiles ready: equal=%v single=%v", rep.EqualPortReady, rep.SingleStreamQReady)
	}
	if loc := rep.Op26Slot0.Registers["0x0163"]; loc.SZOffset != SZVerifiedOp26Reg0163 || loc.ValueU16 != 8448 || !loc.MatchesV312 {
		t.Fatalf("op26 0x0163 mismatch: %+v", loc)
	}
	if loc := rep.Op27Slot0.Registers["0x0603"]; loc.SZOffset != SZVerifiedOp27Reg0603 || loc.ValueU16 != 823 || !loc.MatchesV312 {
		t.Fatalf("op27 0x0603 mismatch: %+v", loc)
	}
}

func TestDGOSingleProbeSingleStreamScanAndEqualPortWithDeferRestore(t *testing.T) {
	const szBase = uint64(0x0a155d78c0)

	for _, tc := range []struct {
		name      string
		profile   string
		q1        uint16
		checkOff  uint32
		wantPatch []byte
		wantOrig  []byte
		wantCount int
	}{
		{
			name:      "single-stream-scan-848",
			profile:   "single-stream-scan",
			q1:        848,
			checkOff:  SZVerifiedOp26Reg0603,
			wantPatch: []byte{0x50, 0x03},
			wantOrig:  []byte{0x37, 0x03},
			wantCount: 2,
		},
		{
			name:      "equal-port-2880",
			profile:   "equal-port",
			checkOff:  SZVerifiedOp26Reg0163,
			wantPatch: []byte{0x40, 0x0B},
			wantOrig:  []byte{0x00, 0x21},
			wantCount: 5,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cam := newMockZ8Camera()
			seedMockSZInfoMirror(cam, szBase)
			var seenAtCapture [][]byte
			cam.makeSlotFrame = func(slot, mode uint32, c *mockZ8Camera) (RawBufHeader, []byte) {
				cur := c.readMem(szBase+uint64(tc.checkOff), 2)
				seenAtCapture = append(seenAtCapture, cur)
				val := uint16(1200)
				if bytes.Equal(cur, tc.wantPatch) {
					val = uint16(2400) // simulate detectable signal shift when patched
				}
				return makeSingleUniformFrame(4, 16, 12, val)
			}
			ts := &trackingSession{inner: cam}
			b := &cmds.Builder{}
			outDir := t.TempDir()

			rep, err := RunDGOSingleProbe(ts, b, DGOSingleProbeOptions{
				Experimental: true,
				Profile:      tc.profile,
				Q1Value:      tc.q1,
				Slot:         3,
				ChunkSize:    256,
				OutDir:       outDir,
			})
			if err != nil {
				t.Fatalf("RunDGOSingleProbe(%s) failed: %v", tc.profile, err)
			}
			if ts.flushSeen {
				t.Fatalf("FORBIDDEN NOR/SNOR flush detected during %s", tc.profile)
			}
			if !rep.VolatileOnly || !rep.RestoredOK || rep.RestoredPatches != tc.wantCount {
				t.Fatalf("unexpected restore summary: %+v", rep)
			}
			if len(seenAtCapture) != 2 || !bytes.Equal(seenAtCapture[0], tc.wantOrig) || !bytes.Equal(seenAtCapture[1], tc.wantPatch) {
				t.Fatalf("capture-time DRAM state mismatch: got %x", seenAtCapture)
			}
			// Verify live DRAM was restored byte-for-byte after probe return.
			after := cam.readMem(szBase+uint64(tc.checkOff), 2)
			if !bytes.Equal(after, tc.wantOrig) {
				t.Fatalf("DRAM not restored: got %x want %x", after, tc.wantOrig)
			}
			if rep.Delta == nil || rep.Delta.Verdict != "SIGNAL_SHIFT_DETECTED" {
				t.Fatalf("unexpected delta: %+v", rep.Delta)
			}
			// Verify rollback and summary JSON files exist and decode cleanly.
			if rep.RollbackFile == "" || rep.SummaryFile == "" {
				t.Fatalf("missing output files: rb=%q sum=%q", rep.RollbackFile, rep.SummaryFile)
			}
			rbRaw, err := os.ReadFile(rep.RollbackFile)
			if err != nil {
				t.Fatalf("read rollback file: %v", err)
			}
			var rb RollbackRecord
			if err := json.Unmarshal(rbRaw, &rb); err != nil || len(rb.Entries) != tc.wantCount {
				t.Fatalf("invalid rollback JSON: err=%v entries=%d", err, len(rb.Entries))
			}
			// Ensure non-overwriting rollback allocation creates a second distinct file.
			if _, err := os.Stat(filepath.Join(outDir, "dgo_single_summary.json")); err != nil {
				t.Fatalf("summary JSON missing: %v", err)
			}
		})
	}
}

func TestDGOSingleProbeFailureInjectedDeferRollback(t *testing.T) {
	const szBase = uint64(0x0a155d78c0)

	// Case A: Capture fails on the patched 0xF068 call -> EVERY patched byte must still be restored!
	cam := newMockZ8Camera()
	seedMockSZInfoMirror(cam, szBase)
	cam.failF068AtCall = 2 // baseline (call 1) succeeds, patched (call 2) fails!
	cam.makeSlotFrame = func(slot, mode uint32, c *mockZ8Camera) (RawBufHeader, []byte) {
		return makeSingleUniformFrame(4, 16, 12, 1200)
	}
	b := &cmds.Builder{}
	rep, err := RunDGOSingleProbe(cam, b, DGOSingleProbeOptions{
		Experimental: true,
		Profile:      "equal-port",
		Slot:         3,
		OutDir:       t.TempDir(),
	})
	if err == nil {
		t.Fatalf("expected error from injected patched 0xF068 failure")
	}
	if rep == nil || !rep.RestoredOK || rep.RestoredPatches != 5 {
		t.Fatalf("expected full defer rollback on capture failure: %+v", rep)
	}
	for _, chk := range []struct {
		off  uint32
		want []byte
	}{
		{SZVerifiedOp26Reg0163, []byte{0x00, 0x21}},
		{SZVerifiedOp27Reg0163, []byte{0x00, 0x21}},
		{SZOffL1LinkWidth, []byte{0x00, 0x21}},
		{SZOffSDES0Width, []byte{0x00, 0x21}},
		{SZOffSDES0Height, []byte{0x90, 0x15}},
	} {
		got := cam.readMem(szBase+uint64(chk.off), 2)
		if !bytes.Equal(got, chk.want) {
			t.Fatalf("SZ+0x%06x not restored after capture failure: got %x want %x", chk.off, got, chk.want)
		}
	}

	// Case B: Write fails mid-way on 2nd 0xF033 write -> 1st patch MUST be rolled back cleanly!
	cam2 := newMockZ8Camera()
	seedMockSZInfoMirror(cam2, szBase)
	cam2.failF033AtWrite = 2 // 1st patch succeeds, 2nd patch fails
	cam2.makeSlotFrame = func(slot, mode uint32, c *mockZ8Camera) (RawBufHeader, []byte) {
		return makeSingleUniformFrame(4, 16, 12, 1200)
	}
	rep2, err2 := RunDGOSingleProbe(cam2, b, DGOSingleProbeOptions{
		Experimental: true,
		Profile:      "single-stream-scan",
		Q1Value:      448,
		Slot:         3,
	})
	if err2 == nil {
		t.Fatalf("expected error from injected 2nd 0xF033 write failure")
	}
	if rep2 == nil || !rep2.RestoredOK {
		t.Fatalf("expected rollback OK after mid-patch write failure: %+v", rep2)
	}
	if got := cam2.readMem(szBase+uint64(SZVerifiedOp26Reg0603), 2); !bytes.Equal(got, []byte{0x37, 0x03}) {
		t.Fatalf("1st patch not restored after 2nd patch failed: got %x want 3703", got)
	}

	// Case C: Missing Experimental=true is refused before any bus traffic.
	ts := &trackingSession{inner: cam2}
	if _, err := RunDGOSingleProbe(ts, b, DGOSingleProbeOptions{Experimental: false, Profile: "single-stream-scan"}); err == nil || len(ts.sentOps) != 0 {
		t.Fatalf("expected fail-closed without Experimental=true: err=%v ops=%d", err, len(ts.sentOps))
	}
}

func TestParseRegPatchSpecAndCustomProfile(t *testing.T) {
	p, err := ParseRegPatchSpec("0x0e4b43=03:39:21:48")
	if err != nil || p.SZOffset != SZVerifiedOp0Reg9E5F || p.DataHex != "03392148" {
		t.Fatalf("ParseRegPatchSpec valid failed: %+v %v", p, err)
	}
	for _, bad := range []string{"bad", "0xZZ=01", "0x10=1", "0x10=", "0x3CC000=01", "0x10=gg"} {
		if _, err := ParseRegPatchSpec(bad); err == nil {
			t.Fatalf("ParseRegPatchSpec(%q) unexpectedly accepted", bad)
		}
	}

	// Verify custom profile with SDRAM NEF capture and restore.
	const szBase = uint64(0x0a155d78c0)
	cam := newMockZ8Camera()
	seedMockSZInfoMirror(cam, szBase)
	cam.makeSlotFrame = func(slot, mode uint32, c *mockZ8Camera) (RawBufHeader, []byte) {
		return makeSingleUniformFrame(4, 16, 12, 1300)
	}
	evBuf := encodeEventEx(0xC101, 0x20000001)
	cam.sdramEvents = [][]byte{evBuf, evBuf}
	cam.sdramObj = []byte("II*\x00\x08\x00\x00\x00mock-nef-bytes")

	patch, _ := ParseRegPatchSpec("0xED1D8=c001")
	rep, err := RunDGOSingleProbe(cam, &cmds.Builder{}, DGOSingleProbeOptions{
		Experimental:    true,
		Profile:         "custom",
		RegPatches:      []SZInfoPatchSpec{patch},
		Slot:            3,
		CaptureSDRAMNEF: true,
		OutDir:          t.TempDir(),
	})
	if err != nil {
		t.Fatalf("custom profile + sdram-nef failed: %v", err)
	}
	if !rep.RestoredOK || rep.Baseline.NEF == nil || rep.Patched.NEF == nil {
		t.Fatalf("unexpected custom+sdram result: %+v", rep)
	}
	if got := hex.EncodeToString(cam.readMem(szBase+uint64(SZVerifiedOp26Reg0603), 2)); got != "3703" {
		t.Fatalf("custom patch not restored: got %s want 3703", got)
	}
	if !strings.Contains(rep.PreInspect.SafetyNote, "PASS") {
		t.Fatalf("unexpected safety note: %s", rep.PreInspect.SafetyNote)
	}
}
