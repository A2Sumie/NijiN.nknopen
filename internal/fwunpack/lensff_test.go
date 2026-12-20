// SPDX-License-Identifier: Apache-2.0
// Synthetic clean-room unit tests for Nikon LENSFF / MLZ ("NikonML ") and
// F-Lens ("NikonF  ") zero-key decryption, segment parsing, 262-byte sparse grid
// extraction, and outer CRC-16-XMODEM repacking. Zero real firmware bytes.
package fwunpack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"nknopen/internal/sappimg"
)

func makeSyntheticLensFFHeader(w0, w1 uint32) []byte {
	hdr := make([]byte, LensFFHeaderSize)
	binary.LittleEndian.PutUint32(hdr[0:4], w0)
	binary.LittleEndian.PutUint32(hdr[4:8], w1)
	copy(hdr[LensFFMagicOff:LensFFMagicOff+LensFFMagicLen], LensFFMagic)
	return hdr
}

func makeSyntheticMLZSegment(modelWord, verWord uint32, flags [2]byte, gridBanks []uint8) []byte {
	hdrRec := make([]byte, MLZGridCellSize)
	hdrRec[0] = 0x04
	hdrRec[1] = 0x01
	binary.LittleEndian.PutUint32(hdrRec[2:6], modelWord)
	binary.LittleEndian.PutUint32(hdrRec[6:10], verWord)
	copy(hdrRec[MLZMarkerOff:MLZMarkerOff+MLZMarkerLen], MLZMarker)
	hdrRec[18] = flags[0]
	hdrRec[19] = flags[1]

	out := append([]byte(nil), hdrRec...)
	for i, bk := range gridBanks {
		cell := make([]byte, MLZGridCellSize)
		cell[0] = 0x04
		cell[1] = 0x01
		cell[2] = 0x00
		cell[3] = byte(i)
		cell[4] = bk
		cell[5] = 0xFF
		if i%2 == 0 {
			for j := 0; j < MLZGridSlotSize; j++ {
				cell[MLZGridHdrSize+j] = byte((i*31 + j) & 0xFF)
			}
		} else {
			for j := 0; j < MLZGridSlotSize; j++ {
				cell[MLZGridHdrSize+j] = 0xFF
			}
		}
		out = append(out, cell...)
	}
	return out
}

func TestLensFFMLZSingleDualAndGridRoundTrip(t *testing.T) {
	// Dual-segment native MLZ with 262-byte sparse grid slots and arbitrary polynomial key.
	const (
		w0 = uint32(0x0100001E)
		w1 = uint32(0x00000110)
	)
	hdr := makeSyntheticLensFFHeader(w0, w1)
	seg0 := makeSyntheticMLZSegment(w0, w1, [2]byte{0x01, 0x01}, []uint8{0x00, 0x00, 0x02, 0x02})
	seg1 := makeSyntheticMLZSegment(w0, w1, [2]byte{0x01, 0x00}, []uint8{0x01, 0x01})
	plain := append(append([]byte(nil), seg0...), seg1...)

	// Test multiple arbitrary (c0, c1, c2) tuples to prove zero hardcoded key assumptions.
	tuples := [][3]byte{
		{0x2C, 0xFD, 0x1D},
		{0x00, 0x01, 0x01},
		{0x94, 0xA3, 0x77},
		{0xFF, 0x00, 0xFE},
	}
	for _, kt := range tuples {
		packed, crc, err := PackLensFFMLZ(hdr, plain, kt[0], kt[1], kt[2])
		if err != nil {
			t.Fatalf("PackLensFFMLZ(%#x): %v", kt, err)
		}
		if DetectPackageKind(packed) != KindLensFFPackage {
			t.Fatalf("DetectPackageKind got %v, want KindLensFFPackage", DetectPackageKind(packed))
		}
		info, err := UnpackLensFFBytes(packed, "dual.bin")
		if err != nil {
			t.Fatalf("UnpackLensFFBytes(%#x): %v", kt, err)
		}
		if info.Cipher != LensCipherMLZPoly {
			t.Fatalf("cipher=%q want %q", info.Cipher, LensCipherMLZPoly)
		}
		if info.PolyC0 != kt[0] || info.PolyC1 != kt[1] || info.PolyC2 != kt[2] {
			t.Fatalf("recovered poly=(%#02x,%#02x,%#02x) want (%#02x,%#02x,%#02x)",
				info.PolyC0, info.PolyC1, info.PolyC2, kt[0], kt[1], kt[2])
		}
		if info.StoredCRC16 != crc || info.ComputedCRC16 != crc {
			t.Fatalf("crc mismatch stored=%#04x computed=%#04x want=%#04x", info.StoredCRC16, info.ComputedCRC16, crc)
		}
		if !bytes.Equal(info.PlainBody, plain) {
			t.Fatalf("decrypted body mismatch for key %#x", kt)
		}
		if len(info.Segments) != 2 {
			t.Fatalf("segments=%d want 2", len(info.Segments))
		}
		if info.Segments[0].Offset != 0 || info.Segments[0].Length != len(seg0) || info.Segments[0].SegFlags != [2]byte{0x01, 0x01} {
			t.Fatalf("seg0 unexpected: %+v", info.Segments[0])
		}
		if info.Segments[1].Offset != len(seg0) || info.Segments[1].Length != len(seg1) || info.Segments[1].SegFlags != [2]byte{0x01, 0x00} {
			t.Fatalf("seg1 unexpected: %+v", info.Segments[1])
		}
		if info.Segments[0].Grid == nil || info.Segments[0].Grid.TotalCells != 4 || info.Segments[0].Grid.NonFFCells != 2 {
			t.Fatalf("seg0 grid unexpected: %+v", info.Segments[0].Grid)
		}
		if !bytes.Equal(info.Segments[0].Grid.Banks, []uint8{0x00, 0x02}) {
			t.Fatalf("seg0 banks=%v want [0 2]", info.Segments[0].Grid.Banks)
		}
		if len(info.Segments[0].Grid.LinearPayload) != 4*MLZGridSlotSize {
			t.Fatalf("seg0 linear payload=%d want %d", len(info.Segments[0].Grid.LinearPayload), 4*MLZGridSlotSize)
		}
		if info.Segments[1].Grid == nil || info.Segments[1].Grid.TotalCells != 2 || info.Segments[1].Grid.NonFFCells != 1 {
			t.Fatalf("seg1 grid unexpected: %+v", info.Segments[1].Grid)
		}

		// Re-packing decrypted output with recovered parameters must reproduce packed byte-for-byte.
		repacked, _, err := PackLensFFMLZ(info.Header[:], info.PlainBody, info.PolyC0, info.PolyC1, info.PolyC2)
		if err != nil {
			t.Fatalf("repack: %v", err)
		}
		if !bytes.Equal(repacked, packed) {
			t.Fatalf("repack mismatch for key %#x", kt)
		}
	}
}

func TestLensFFThirdPartyMLZHeaderDifference(t *testing.T) {
	// Third-party Z adapters/lenses set raw[3]=0x01 while plain[5]=0x00, and have no 262B sparse grid.
	hdr := makeSyntheticLensFFHeader(0x01000901, 0x00000204)
	plain := make([]byte, 1024)
	plain[0] = 0x04
	plain[1] = 0x01
	plain[2] = hdr[0]
	plain[3] = hdr[1]
	plain[4] = 0x00
	plain[5] = 0x00 // intentionally differs from hdr[3]=0x01
	copy(plain[6:10], hdr[4:8])
	copy(plain[10:18], MLZMarker)
	for i := 20; i < len(plain); i++ {
		plain[i] = byte((i * 13) ^ 0x5A)
	}

	packed, _, err := PackLensFFMLZ(hdr, plain, 0x09, 0xFD, 0x1D)
	if err != nil {
		t.Fatalf("PackLensFFMLZ: %v", err)
	}
	info, err := UnpackLensFFBytes(packed, "thirdparty.bin")
	if err != nil {
		t.Fatalf("UnpackLensFFBytes: %v", err)
	}
	if !bytes.Equal(info.PlainBody, plain) {
		t.Fatalf("third-party plain mismatch")
	}
	if len(info.Segments) != 1 || info.Segments[0].SegFlags != [2]byte{0x00, 0x00} {
		t.Fatalf("unexpected third-party segments: %+v", info.Segments)
	}
	if info.Segments[0].Grid != nil {
		t.Fatalf("expected nil grid for non-grid third-party payload")
	}
}

func TestLensFFNikonFXOR512Recovery(t *testing.T) {
	hdr := makeSyntheticLensFFHeader(0x000003A4, 0x00000101)
	plain := make([]byte, 0x1000)
	plain[0] = 0x00
	plain[1] = 0x10
	copy(plain[2:6], hdr[0:4])
	copy(plain[6:10], hdr[4:8])
	copy(plain[10:18], LensFMarker)
	// Leave [0x200:0x400] zero-padded (matches NikonF container layout), fill code at 0x400+.
	for i := 0x400; i < len(plain); i++ {
		plain[i] = byte((i*7 + 0x33) & 0xFF)
	}

	var keyTile [LensFXOR512Period]byte
	for i := range keyTile {
		keyTile[i] = byte((i*37 + 0xA5) & 0xFF)
	}
	cipherBody := make([]byte, len(plain))
	for i, b := range plain {
		cipherBody[i] = b ^ keyTile[i&(LensFXOR512Period-1)]
	}

	raw := make([]byte, LensFFHeaderSize+len(cipherBody)+LensFFCRCLen)
	copy(raw[:LensFFHeaderSize], hdr)
	copy(raw[LensFFHeaderSize:LensFFHeaderSize+len(cipherBody)], cipherBody)
	crc := sappimg.CRC16XMODEM(raw[:len(raw)-LensFFCRCLen])
	binary.BigEndian.PutUint16(raw[len(raw)-LensFFCRCLen:], crc)

	tmp := filepath.Join(t.TempDir(), "flens.bin")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	info, err := UnpackLensFFFile(tmp)
	if err != nil {
		t.Fatalf("UnpackLensFFFile: %v", err)
	}
	if info.Cipher != LensCipherF512 {
		t.Fatalf("cipher=%q want %q", info.Cipher, LensCipherF512)
	}
	if info.Marker != LensFMarker {
		t.Fatalf("marker=%q want %q", info.Marker, LensFMarker)
	}
	if info.XOR512Tile != keyTile {
		t.Fatalf("recovered 512B tile mismatch")
	}
	if !bytes.Equal(info.PlainBody, plain) {
		t.Fatalf("decrypted NikonF body mismatch")
	}
}

func TestLensFFRejectsTamperedCRCAndCipher(t *testing.T) {
	hdr := makeSyntheticLensFFHeader(0x0100001E, 0x00000110)
	plain := makeSyntheticMLZSegment(0x0100001E, 0x00000110, [2]byte{0x00, 0x00}, []uint8{0x00})
	packed, _, err := PackLensFFMLZ(hdr, plain, 0x2C, 0xFD, 0x1D)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tamper CRC trailer -> must fail.
	badCRC := append([]byte(nil), packed...)
	badCRC[len(badCRC)-1] ^= 0x01
	if _, err := UnpackLensFFBytes(badCRC, "badcrc.bin"); !errors.Is(err, ErrBadContainer) {
		t.Fatalf("expected ErrBadContainer for bad CRC, got %v", err)
	}

	// 2. Tamper cipher byte inside [10:18] marker AND re-seal outer CRC -> must reject unrecognized cipher.
	badCipher := append([]byte(nil), packed...)
	badCipher[LensFFHeaderSize+13] ^= 0x55
	newCRC := sappimg.CRC16XMODEM(badCipher[:len(badCipher)-LensFFCRCLen])
	binary.BigEndian.PutUint16(badCipher[len(badCipher)-LensFFCRCLen:], newCRC)
	if _, err := UnpackLensFFBytes(badCipher, "badcipher.bin"); !errors.Is(err, ErrBadContainer) {
		t.Fatalf("expected ErrBadContainer for tampered cipher, got %v", err)
	}

	// 3. Passing LENSFF into legacy camera UnpackBytes must fail clearly without claiming raw module.
	if _, err := UnpackBytes(packed, "lens.bin", ""); !errors.Is(err, ErrNotLegacyPackage) {
		t.Fatalf("expected ErrNotLegacyPackage from legacy UnpackBytes, got %v", err)
	}
}
