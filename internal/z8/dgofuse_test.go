// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestP0OfflineChecksAndRedlines(t *testing.T) {
	n, err := RunP0OfflineChecks()
	if err != nil {
		t.Fatalf("P0 offline checks failed after %d checks: %v", n, err)
	}
	if n < 10 {
		t.Fatalf("expected >=10 P0 checks, got %d", n)
	}
}

func TestRollbackNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rb.json")
	rec := RollbackRecord{
		ProbeID:   "test",
		CreatedAt: "2026-12-09T00:00:00Z",
		Entries: []RollbackEntry{{
			Label:       "canary",
			AddressHex:  "0x0a02984664",
			OriginalHex: "00000000",
			PatchedHex:  "4e4b3031",
		}},
	}
	if err := SaveRollbackNoOverwrite(path, rec); err != nil {
		t.Fatalf("first save failed: %v", err)
	}
	if err := SaveRollbackNoOverwrite(path, rec); err == nil {
		t.Fatalf("expected second save to refuse overwriting existing rollback file")
	}
	loaded, err := LoadRollback(path)
	if err != nil || len(loaded.Entries) != 1 || loaded.Entries[0].OriginalHex != "00000000" {
		t.Fatalf("LoadRollback mismatch: %+v err=%v", loaded, err)
	}
}

func TestDGOCalPackUnpackAndFailClosed(t *testing.T) {
	cal := DefaultIMX609Cal(DGOModeCompand14B)
	cal.VSLHCGQ4[2][7] = -123
	cal.VSLLCGQ4[3][19] = 211
	cal.UpdateCRC()

	raw := cal.PackCal()
	if len(raw) != DGOCalSize {
		t.Fatalf("packed cal size = %d, want %d", len(raw), DGOCalSize)
	}
	unpacked, err := UnpackDGOCal(raw)
	if err != nil {
		t.Fatalf("UnpackDGOCal failed: %v", err)
	}
	if unpacked.CRC32 != cal.CRC32 || unpacked.VSLHCGQ4[2][7] != -123 || unpacked.VSLLCGQ4[3][19] != 211 {
		t.Fatalf("roundtrip mismatch: crc=%x/%x", unpacked.CRC32, cal.CRC32)
	}

	hcg := []uint16{1000, 2000, 12000, 15000, 994, 4000, 14000, 16000}
	lcg := []uint16{1008, 1170, 2800, 8000, 1004, 1500, 5000, 14500}
	out := make([]uint16, len(hcg))
	sentinel := uint16(0xBEEF)
	for i := range out {
		out[i] = sentinel
	}

	// Bad CRC must fail closed without touching RawOut.
	badCal := *unpacked
	badCal.CRC32 ^= 1
	rc := DGOFuseFrame(&DGOJob{HCGIn: hcg, LCGIn: lcg, RawOut: out, Cal: &badCal, Width: 4, Height: 2, StridePx: 4})
	if rc != DGOErrBadCRC {
		t.Fatalf("expected DGOErrBadCRC (%d), got %d", DGOErrBadCRC, rc)
	}
	for i, v := range out {
		if v != sentinel {
			t.Fatalf("bad CRC modified RawOut[%d] = 0x%x", i, v)
		}
	}

	// Mode OFF must fail closed.
	offCal := *unpacked
	offCal.DGOMode = DGOModeOff
	rc = DGOFuseFrame(&DGOJob{HCGIn: hcg, LCGIn: lcg, RawOut: out, Cal: &offCal, Width: 4, Height: 2, StridePx: 4})
	if rc != DGOErrFailsafeOff {
		t.Fatalf("expected DGOErrFailsafeOff (%d), got %d", DGOErrFailsafeOff, rc)
	}

	// All 3 valid modes succeed and preserve sub-1008 negative read-noise tail (no zero-clamping hole at 1008).
	for _, mode := range []uint8{DGOModeCompand14B, DGOModeLinear14B, DGOModeLinear16BDbg} {
		mCal := *unpacked
		mCal.DGOMode = mode
		rc = DGOFuseFrame(&DGOJob{HCGIn: hcg, LCGIn: lcg, RawOut: out, Cal: &mCal, Width: 4, Height: 2, StridePx: 4, YOffset: 4})
		if rc != DGOOK {
			t.Fatalf("mode %d failed: rc=%d", mode, rc)
		}
		if out[4] >= 1008 {
			t.Fatalf("mode %d lost negative sub-OB noise tail: hcg=994 -> out=%d", mode, out[4])
		}
	}
}

func TestProjectCal3to1AndAux12(t *testing.T) {
	full := DefaultIMX609Cal(DGOModeCompand14B)
	full.VSLHCGQ4[1][2+3*5] = -77 // (3*3 + 2) & 3 = 3; wait test r=1 -> (3*1 + 2)&3 = 1!
	p2, err := ProjectCal3to1(full, 2, 2, 16)
	if err != nil {
		t.Fatalf("ProjectCal3to1(dy=2) failed: %v", err)
	}
	if p2.PDAFRowPeriod != 4 || p2.PDAFRowPhase != 1 {
		t.Fatalf("dy=2 PDAF projection wrong: (%d, %d)", p2.PDAFRowPeriod, p2.PDAFRowPhase)
	}
	if p2.VSLHCGQ4[1][5] != -77 {
		t.Fatalf("dy=2 VSL projection mismatch: got %d want -77", p2.VSLHCGQ4[1][5])
	}
	p0, err := ProjectCal3to1(full, 0, 1, 16)
	if err != nil {
		t.Fatalf("ProjectCal3to1(dy=0) failed: %v", err)
	}
	if p0.PDAFRowPeriod != 0 || p0.PDAFRowPhase != 0 {
		t.Fatalf("dy=0 PDAF projection should disable PDAF, got (%d, %d)", p0.PDAFRowPeriod, p0.PDAFRowPhase)
	}
	aux := ScaleAux12To14([]uint16{252, 1024, 4095})
	if aux[0] != 1008 || aux[1] != 4096 || aux[2] != 16380 {
		t.Fatalf("ScaleAux12To14 mismatch: %v", aux)
	}

	// Verify YOffset + StridePx > Width matches full-frame slice bit-for-bit across all 3 modes.
	cal := DefaultIMX609Cal(DGOModeCompand14B)
	cal.OBHCGQ4 = [4]int32{994*16 + 3, 1001*16 + 7, 1019*16 + 11, 1011*16 + 15}
	cal.OBLCGQ4 = [4]int32{1003*16 + 5, 1013*16 + 9, 988*16 + 2, 1022*16 + 13}
	cal.GainQ12 = [4]uint16{25100, 25398, 25610, 24950}
	cal.PDAFHCGGainQ12 = 5689
	cal.PDAFLCGGainQ12 = 5611
	for r := 0; r < 4; r++ {
		for c := 0; c < 32; c++ {
			cal.VSLHCGQ4[r][c] = int16((r*37 + c*19 - 200))
			cal.VSLLCGQ4[r][c] = int16((r*23 - c*17 + 150))
		}
	}
	cal.UpdateCRC()
	const fw, fh, yOff, sh, stride = 19, 18, 5, 10, 27
	hFull := make([]uint16, fw*fh)
	lFull := make([]uint16, fw*fh)
	for i := range hFull {
		hFull[i] = uint16((i * 997) % 16384)
		lFull[i] = uint16((i * 431) % 16384)
	}
	hStrip := make([]uint16, stride*sh)
	lStrip := make([]uint16, stride*sh)
	for r := 0; r < sh; r++ {
		copy(hStrip[r*stride:r*stride+fw], hFull[(yOff+r)*fw:(yOff+r+1)*fw])
		copy(lStrip[r*stride:r*stride+fw], lFull[(yOff+r)*fw:(yOff+r+1)*fw])
	}
	for _, mode := range []uint8{DGOModeCompand14B, DGOModeLinear14B, DGOModeLinear16BDbg} {
		mc := *cal
		mc.DGOMode = mode
		outFull := make([]uint16, fw*fh)
		outStrip := make([]uint16, stride*sh)
		if rc := DGOFuseFrame(&DGOJob{HCGIn: hFull, LCGIn: lFull, RawOut: outFull, Cal: &mc, Width: fw, Height: fh, StridePx: fw}); rc != DGOOK {
			t.Fatalf("full mode %d rc=%d", mode, rc)
		}
		if rc := DGOFuseFrame(&DGOJob{HCGIn: hStrip, LCGIn: lStrip, RawOut: outStrip, Cal: &mc, Width: fw, Height: sh, StridePx: stride, YOffset: yOff}); rc != DGOOK {
			t.Fatalf("strip mode %d rc=%d", mode, rc)
		}
		for r := 0; r < sh; r++ {
			for c := 0; c < fw; c++ {
				if outStrip[r*stride+c] != outFull[(yOff+r)*fw+c] {
					t.Fatalf("mode %d strip mismatch at (%d,%d): got %d want %d", mode, r, c, outStrip[r*stride+c], outFull[(yOff+r)*fw+c])
				}
			}
		}
	}
}

func TestLiveViewAndEventsDecoders(t *testing.T) {
	// 1024B LiveViewEx v2.1 header + fake JPEG SOI/EOI
	buf := make([]byte, 0x404)
	binary.BigEndian.PutUint16(buf[0x000:0x002], 2)
	binary.BigEndian.PutUint16(buf[0x002:0x004], 1)
	binary.BigEndian.PutUint32(buf[0x008:0x00c], 0x400)
	binary.BigEndian.PutUint32(buf[0x00c:0x010], 4)
	binary.BigEndian.PutUint16(buf[0x010:0x012], 1024)
	binary.BigEndian.PutUint16(buf[0x012:0x014], 680)
	binary.BigEndian.PutUint16(buf[0x01c:0x01e], 1024)
	binary.BigEndian.PutUint16(buf[0x01e:0x020], 680)
	buf[0x02a] = 2 // in focus
	buf[0x02c] = 1 // 1 box
	binary.BigEndian.PutUint16(buf[0x030:0x032], 80)
	binary.BigEndian.PutUint16(buf[0x032:0x034], 80)
	binary.BigEndian.PutUint16(buf[0x034:0x036], 512)
	binary.BigEndian.PutUint16(buf[0x036:0x038], 340)
	// +0x340 is Little-Endian!
	binary.LittleEndian.PutUint32(buf[0x340:0x344], 0x12345678)
	binary.BigEndian.PutUint32(buf[0x348:0x34c], uint32(int32(65536*3))) // +3.0 deg roll
	binary.BigEndian.PutUint32(buf[0x34c:0x350], 0xffffffff)            // invalid pitch
	buf[0x356] = 0x07                                                   // 3 PDAF bits
	copy(buf[0x400:], []byte{0xff, 0xd8, 0xff, 0xd9})

	hdr, jpg, err := DecodeLiveViewExHeader(buf)
	if err != nil {
		t.Fatalf("DecodeLiveViewExHeader: %v", err)
	}
	if hdr.MajorVersion != 2 || hdr.MinorVersion != 1 || hdr.OverlayFlagsLE != 0x12345678 ||
		len(hdr.Boxes) != 1 || hdr.ActivePDAFPoints != 3 || len(jpg) != 4 ||
		math.Abs(hdr.RollDeg-3.0) > 1e-6 || !math.IsNaN(hdr.PitchDeg) {
		t.Fatalf("unexpected decoded LV header: %+v jpgLen=%d", hdr, len(jpg))
	}

	// 0x941C GetEventEx with 1 2-param event (0xC120)
	evBuf := make([]byte, 4+4+8)
	binary.LittleEndian.PutUint32(evBuf[0:4], 1)
	binary.LittleEndian.PutUint16(evBuf[4:6], 0xC120)
	binary.LittleEndian.PutUint16(evBuf[6:8], 2)
	binary.LittleEndian.PutUint32(evBuf[8:12], 0x0001)
	binary.LittleEndian.PutUint32(evBuf[12:16], 0x0001D005)
	evs, err := DecodeEventsEx(evBuf)
	if err != nil || len(evs) != 1 || evs[0].Name != "ExtendedDevicePropChanged" || evs[0].Params[1] != 0x0001D005 {
		t.Fatalf("DecodeEventsEx mismatch: %+v err=%v", evs, err)
	}
	_ = os.DevNull
}
