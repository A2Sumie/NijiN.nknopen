// SPDX-License-Identifier: Apache-2.0
// Clean-room, zero-hardcoded-key Nikon lens LENSFF container support:
//   - Cipher Family A: Z-mount MLZ ("NikonML ") quadratic polynomial keystream
//     recovered algebraically in O(1) from constant second differences at [10:18].
//   - Cipher Family B: F-mount LENSFF ("NikonF  ") 512-byte repeating XOR key
//     recovered from the zero-padded [0x200:0x400] plaintext tile.
//   - Outer trailing big-endian CRC-16-XMODEM verification and symmetric repacking.
//   - Multi-segment "NikonML " boundary discovery and 262-byte (0x106) sparse
//     flash-slot grid extraction.
package fwunpack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"sort"

	"nknopen/internal/sappimg"
)

const (
	LensFFHeaderSize = 0x20
	LensFFMagicOff   = 0x08
	LensFFMagicLen   = 6
	LensFFMagic      = "LENSFF"
	LensFFCRCLen     = 2
	LensFFMinSize    = LensFFHeaderSize + 18 + LensFFCRCLen

	MLZMarkerOff  = 10
	MLZMarkerLen  = 8
	MLZMarker     = "NikonML "
	LensFMarker   = "NikonF  "
	LensFMarkerPx = "NikonF"

	LensFXOR512Period = 512
	LensFXOR512TileAt = 0x200

	MLZGridCellSize = 262 // 6-byte header (04 01 00 idx bank FF) + 256-byte slot
	MLZGridHdrSize  = 6
	MLZGridSlotSize = 256
)

// LensCipherKind identifies which algebraic key recovery decrypted a LENSFF body.
type LensCipherKind string

const (
	LensCipherMLZPoly LensCipherKind = "mlz-poly"
	LensCipherF512    LensCipherKind = "lensf-xor512"
)

// MLZGridInfo summarizes a 262-byte (0x106) sparse slot grid inside an MLZ segment.
type MLZGridInfo struct {
	FirstCellOffset int
	TotalCells      int
	NonFFCells      int
	Banks           []uint8
	LinearPayload   []byte
}

// MLZSegment describes one "NikonML " segment inside a decrypted MLZ image.
type MLZSegment struct {
	Index       int
	Offset      int
	Length      int
	Prefix      [2]byte
	ModelWord   uint32
	VersionWord uint32
	Marker      string
	SegFlags    [2]byte
	Data        []byte
	Grid        *MLZGridInfo
}

// LensFFInfo holds a fully verified and decrypted LENSFF lens firmware package.
type LensFFInfo struct {
	SourcePath    string
	FileSize      int
	Header        [LensFFHeaderSize]byte
	HeaderWord0   uint32
	HeaderWord1   uint32
	StoredCRC16   uint16
	ComputedCRC16 uint16
	Cipher        LensCipherKind
	PolyC0        byte
	PolyC1        byte
	PolyC2        byte
	XOR512Tile    [LensFXOR512Period]byte
	Marker        string
	PlainBody     []byte
	Segments      []MLZSegment
}

// IsLensFFPackage reports whether raw carries the 32-byte LENSFF outer header
// ("LENSFF" at offset 0x08 followed by 18 zero bytes) and at least minimal body+CRC.
func IsLensFFPackage(raw []byte) bool {
	if len(raw) < LensFFMinSize {
		return false
	}
	if string(raw[LensFFMagicOff:LensFFMagicOff+LensFFMagicLen]) != LensFFMagic {
		return false
	}
	return allZero(raw[LensFFMagicOff+LensFFMagicLen : LensFFHeaderSize])
}

// RecoverMLZPolyParams recovers the quadratic polynomial keystream parameters
// (c0, c1, c2) mod 256 in O(1) directly from the 8-byte "NikonML " marker at
// body[10:18], verifying that all 6 consecutive second differences match c2.
func RecoverMLZPolyParams(body []byte) (c0, c1, c2 byte, ok bool) {
	if len(body) < MLZMarkerOff+MLZMarkerLen {
		return 0, 0, 0, false
	}
	var ks [MLZMarkerLen]byte
	for j := 0; j < MLZMarkerLen; j++ {
		ks[j] = body[MLZMarkerOff+j] ^ MLZMarker[j]
	}
	diff2 := byte(ks[2] - 2*ks[1] + ks[0])
	for j := 1; j <= MLZMarkerLen-3; j++ {
		if byte(ks[j+2]-2*ks[j+1]+ks[j]) != diff2 {
			return 0, 0, 0, false
		}
	}
	k := ks[0]
	d := byte(ks[1] - ks[0])
	for step := 0; step < MLZMarkerOff; step++ {
		d = byte(d - diff2)
		k = byte(k - d)
	}
	return k, d, diff2, true
}

// DecryptMLZPoly applies the quadratic polynomial XOR keystream
// ks[i] = (c0 + c1*i + c2*i*(i-1)/2) mod 256 to body.
func DecryptMLZPoly(body []byte, c0, c1, c2 byte) []byte {
	out := make([]byte, len(body))
	k := c0
	d := c1
	for i := range body {
		out[i] = body[i] ^ k
		k += d
		d += c2
	}
	return out
}

// EncryptMLZPoly applies the identical symmetric quadratic polynomial XOR stream.
func EncryptMLZPoly(plain []byte, c0, c1, c2 byte) []byte {
	return DecryptMLZPoly(plain, c0, c1, c2)
}

// PackLensFFMLZ encrypts an MLZ plaintext body with (c0, c1, c2), prepends the
// 32-byte LENSFF outer header, and appends the unencrypted big-endian
// CRC-16-XMODEM checksum over header || encrypted_body.
func PackLensFFMLZ(header32, plainBody []byte, c0, c1, c2 byte) ([]byte, uint16, error) {
	if len(header32) != LensFFHeaderSize {
		return nil, 0, fmt.Errorf("%w: LENSFF header must be %d bytes, got %d", ErrBadContainer, LensFFHeaderSize, len(header32))
	}
	if string(header32[LensFFMagicOff:LensFFMagicOff+LensFFMagicLen]) != LensFFMagic ||
		!allZero(header32[LensFFMagicOff+LensFFMagicLen:LensFFHeaderSize]) {
		return nil, 0, fmt.Errorf("%w: invalid LENSFF outer header (need 'LENSFF' at +0x08 followed by 18 zero bytes)", ErrBadContainer)
	}
	if len(plainBody) < MLZMarkerOff+MLZMarkerLen {
		return nil, 0, fmt.Errorf("%w: MLZ plaintext body too short (%d bytes)", ErrBadContainer, len(plainBody))
	}
	if string(plainBody[MLZMarkerOff:MLZMarkerOff+MLZMarkerLen]) != MLZMarker {
		return nil, 0, fmt.Errorf("%w: MLZ plaintext missing %q marker at +0x%x", ErrBadContainer, MLZMarker, MLZMarkerOff)
	}

	cipherBody := EncryptMLZPoly(plainBody, c0, c1, c2)
	out := make([]byte, LensFFHeaderSize+len(cipherBody)+LensFFCRCLen)
	copy(out[:LensFFHeaderSize], header32)
	copy(out[LensFFHeaderSize:LensFFHeaderSize+len(cipherBody)], cipherBody)
	crc := sappimg.CRC16XMODEM(out[:len(out)-LensFFCRCLen])
	binary.BigEndian.PutUint16(out[len(out)-LensFFCRCLen:], crc)
	return out, crc, nil
}

// DecryptLensFXOR512 recovers the 512-byte repeating XOR key tile from the
// zero-padded plaintext region at body[0x200:0x400], decrypts body, and verifies
// the "NikonF" marker at plain[10:18].
func DecryptLensFXOR512(body []byte) ([]byte, [LensFXOR512Period]byte, error) {
	var tile [LensFXOR512Period]byte
	if len(body) < LensFXOR512TileAt+LensFXOR512Period {
		return nil, tile, fmt.Errorf("%w: F-lens body too short (%dB < 0x400)", ErrBadContainer, len(body))
	}
	copy(tile[:], body[LensFXOR512TileAt:LensFXOR512TileAt+LensFXOR512Period])
	plain := make([]byte, len(body))
	for i, b := range body {
		plain[i] = b ^ tile[i&(LensFXOR512Period-1)]
	}
	if !bytes.HasPrefix(plain[MLZMarkerOff:MLZMarkerOff+MLZMarkerLen], []byte(LensFMarkerPx)) {
		return nil, tile, fmt.Errorf("%w: 512-byte XOR decryption did not produce %q marker at +0x%x", ErrBadContainer, LensFMarker, MLZMarkerOff)
	}
	return plain, tile, nil
}

// ParseMLZSegments scans a decrypted MLZ image for all segment headers where
// "NikonML " sits at segStart+10 and segStart[0:2] == {0x04, 0x01}.
func ParseMLZSegments(plain []byte) []MLZSegment {
	needle := []byte(MLZMarker)
	var starts []int
	for pos := 0; pos+len(needle) <= len(plain); {
		rel := bytes.Index(plain[pos:], needle)
		if rel < 0 {
			break
		}
		idx := pos + rel
		if idx >= MLZMarkerOff && plain[idx-MLZMarkerOff] == 0x04 && plain[idx-MLZMarkerOff+1] == 0x01 {
			segStart := idx - MLZMarkerOff
			if len(starts) == 0 || segStart >= starts[len(starts)-1]+MLZMarkerOff+MLZMarkerLen {
				starts = append(starts, segStart)
			}
		}
		pos = idx + 1
	}

	segs := make([]MLZSegment, 0, len(starts))
	for i, st := range starts {
		end := len(plain)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		segSlice := plain[st:end]
		seg := MLZSegment{
			Index:  i,
			Offset: st,
			Length: end - st,
			Marker: MLZMarker,
			Data:   segSlice,
		}
		if len(segSlice) >= 20 {
			seg.Prefix = [2]byte{segSlice[0], segSlice[1]}
			seg.ModelWord = binary.LittleEndian.Uint32(segSlice[2:6])
			seg.VersionWord = binary.LittleEndian.Uint32(segSlice[6:10])
			seg.SegFlags = [2]byte{segSlice[18], segSlice[19]}
		}
		segs = append(segs, seg)
	}
	return segs
}

func isMLZGridCellHeader(b []byte) bool {
	return len(b) >= MLZGridHdrSize &&
		b[0] == 0x04 && b[1] == 0x01 && b[2] == 0x00 && b[5] == 0xFF
}

func isAllFF(b []byte) bool {
	for _, x := range b {
		if x != 0xFF {
			return false
		}
	}
	return true
}

// ExtractMLZGridSlots detects a 262-byte (0x106) sparse flash-slot grid inside
// a decrypted MLZ segment (6-byte header 04 01 00 {idx} {bank} FF + 256-byte
// payload), returning slot statistics and the stripped linear slot payload.
func ExtractMLZGridSlots(segData []byte) (*MLZGridInfo, bool) {
	if len(segData) < MLZGridCellSize*2 {
		return nil, false
	}

	firstOff := -1
	if isMLZGridCellHeader(segData[MLZGridCellSize:]) {
		firstOff = MLZGridCellSize
	} else {
		limit := len(segData) - MLZGridCellSize
		if limit > 0x400 {
			limit = 0x400
		}
		for off := MLZMarkerOff + MLZMarkerLen; off <= limit; off++ {
			if !isMLZGridCellHeader(segData[off:]) {
				continue
			}
			if off+2*MLZGridCellSize <= len(segData) && isMLZGridCellHeader(segData[off+MLZGridCellSize:]) {
				firstOff = off
				break
			}
			if off+MLZGridCellSize == len(segData) {
				firstOff = off
				break
			}
		}
	}
	if firstOff < 0 {
		return nil, false
	}

	bankSeen := make(map[uint8]bool)
	totalCells := 0
	nonFFCells := 0
	maxCells := (len(segData) - firstOff) / MLZGridCellSize
	linear := make([]byte, 0, maxCells*MLZGridSlotSize)

	for off := firstOff; off+MLZGridCellSize <= len(segData); off += MLZGridCellSize {
		cell := segData[off : off+MLZGridCellSize]
		if !isMLZGridCellHeader(cell) {
			break
		}
		totalCells++
		bankSeen[cell[4]] = true
		slot := cell[MLZGridHdrSize:]
		if !isAllFF(slot) {
			nonFFCells++
		}
		linear = append(linear, slot...)
	}
	if totalCells == 0 {
		return nil, false
	}

	banks := make([]uint8, 0, len(bankSeen))
	for bk := range bankSeen {
		banks = append(banks, bk)
	}
	sort.Slice(banks, func(i, j int) bool { return banks[i] < banks[j] })

	return &MLZGridInfo{
		FirstCellOffset: firstOff,
		TotalCells:      totalCells,
		NonFFCells:      nonFFCells,
		Banks:           banks,
		LinearPayload:   linear,
	}, true
}

// UnpackLensFFBytes verifies the LENSFF outer header and trailing big-endian
// CRC-16-XMODEM, then recovers keys algebraically (MLZ quadratic polynomial or
// NikonF 512-byte repeating XOR) with zero hardcoded keys.
func UnpackLensFFBytes(raw []byte, sourcePath string) (*LensFFInfo, error) {
	if !IsLensFFPackage(raw) {
		return nil, fmt.Errorf("%w: not a LENSFF lens firmware container", ErrBadContainer)
	}
	storedCRC := binary.BigEndian.Uint16(raw[len(raw)-LensFFCRCLen:])
	calcCRC := sappimg.CRC16XMODEM(raw[:len(raw)-LensFFCRCLen])
	if calcCRC != storedCRC {
		return nil, fmt.Errorf("%w: LENSFF outer CRC-16-XMODEM mismatch (stored 0x%04x, computed 0x%04x)", ErrBadContainer, storedCRC, calcCRC)
	}

	info := &LensFFInfo{
		SourcePath:    sourcePath,
		FileSize:      len(raw),
		HeaderWord0:   binary.LittleEndian.Uint32(raw[0:4]),
		HeaderWord1:   binary.LittleEndian.Uint32(raw[4:8]),
		StoredCRC16:   storedCRC,
		ComputedCRC16: calcCRC,
	}
	copy(info.Header[:], raw[:LensFFHeaderSize])
	body := raw[LensFFHeaderSize : len(raw)-LensFFCRCLen]

	// Cipher Family A: Z-mount MLZ ("NikonML ") quadratic polynomial keystream.
	if c0, c1, c2, ok := RecoverMLZPolyParams(body); ok {
		plain := DecryptMLZPoly(body, c0, c1, c2)
		if string(plain[MLZMarkerOff:MLZMarkerOff+MLZMarkerLen]) == MLZMarker &&
			bytes.Equal(plain[2:4], raw[0:2]) &&
			bytes.Equal(plain[6:10], raw[4:8]) {
			info.Cipher = LensCipherMLZPoly
			info.PolyC0 = c0
			info.PolyC1 = c1
			info.PolyC2 = c2
			info.Marker = MLZMarker
			info.PlainBody = plain
			info.Segments = ParseMLZSegments(plain)
			for i := range info.Segments {
				if grid, hasGrid := ExtractMLZGridSlots(info.Segments[i].Data); hasGrid {
					info.Segments[i].Grid = grid
				}
			}
			return info, nil
		}
	}

	// Cipher Family B: F-mount LENSFF ("NikonF  ") 512-byte repeating XOR key.
	if plain, tile, err := DecryptLensFXOR512(body); err == nil {
		info.Cipher = LensCipherF512
		info.XOR512Tile = tile
		info.Marker = string(plain[MLZMarkerOff : MLZMarkerOff+MLZMarkerLen])
		info.PlainBody = plain
		return info, nil
	}

	return nil, fmt.Errorf("%w: unrecognized LENSFF body cipher (failed MLZ quadratic recovery and NikonF 512B XOR recovery)", ErrBadContainer)
}

// UnpackLensFFFile reads, verifies, and decrypts a LENSFF lens firmware file.
func UnpackLensFFFile(path string) (*LensFFInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnpackLensFFBytes(raw, path)
}
