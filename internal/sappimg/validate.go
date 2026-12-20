// Package sappimg validates unpacked Nikon firmware images (EG main RTOS and
// LI Linux NISI volumes) before any flash write or offline staging.
package sappimg

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Sentinel errors returned by ValidateEG and ValidateLI.
var (
	ErrBadImage          = errors.New("sappimg: invalid firmware image")
	ErrEncryptedImage    = errors.New("sappimg: appears to be an encrypted or packed outer firmware container")
	ErrCRC16Mismatch     = errors.New("sappimg: CRC-16-XMODEM trailer mismatch")
	ErrImageExceedsSpace = errors.New("sappimg: image exceeds target flash region capacity")
)

const (
	encHeaderPadOffset = 0x260
	encHeaderPadLen    = 32
)

var encHeaderSpacePad = bytes.Repeat([]byte{' '}, encHeaderPadLen)

// ImageInfo describes a validated unpacked EG or LI firmware image.
type ImageInfo struct {
	Kind          string // "EG" or "LI"
	Model         string // canonical model name for EG; empty for LI
	RawSize       int
	PayloadSize   int
	HasCRC16      bool
	CRC16         uint16
	FirstWord     uint32
	Magic         string // "NISI" for LI
	LogicalPages  uint32 // PayloadSize / 2048 for LI
	RawSHA256     [32]byte
	PayloadSHA256 [32]byte
}

// RawSHA256Hex returns the lowercase hex SHA-256 of the raw file bytes.
func (i ImageInfo) RawSHA256Hex() string {
	return hex.EncodeToString(i.RawSHA256[:])
}

// PayloadSHA256Hex returns the lowercase hex SHA-256 of the flashable payload bytes
// (after stripping any verified 2-byte CRC-16-XMODEM trailer).
func (i ImageInfo) PayloadSHA256Hex() string {
	return hex.EncodeToString(i.PayloadSHA256[:])
}

// CRC16XMODEM computes the standard CRC-16-XMODEM (poly 0x1021, init 0x0000).
func CRC16XMODEM(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// IsValidAArch64Insn checks whether word is a plausible allocated AArch64
// instruction per the SAPP validation contract: non-zero, non-0xFFFFFFFF, and
// op0 = (word >> 25) & 0xF not in unallocated encodings {0, 1, 3}.
func IsValidAArch64Insn(word uint32) bool {
	if word == 0x00000000 || word == 0xFFFFFFFF {
		return false
	}
	op0 := (word >> 25) & 0xF
	return op0 != 0 && op0 != 1 && op0 != 3
}

func checkOuterContainer(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("%w: empty image", ErrBadImage)
	}
	if uint64(len(data)) >= uint64(NORSize128MiB) {
		return fmt.Errorf("%w: image size %d >= 128 MiB", ErrBadImage, len(data))
	}
	if len(data) >= encHeaderPadOffset+encHeaderPadLen &&
		bytes.Equal(data[encHeaderPadOffset:encHeaderPadOffset+encHeaderPadLen], encHeaderSpacePad) {
		return fmt.Errorf("%w: detected 32-byte space header padding at 0x%x", ErrEncryptedImage, encHeaderPadOffset)
	}
	return nil
}

// ValidateEG validates an unpacked EXPEED 7 main RTOS (EG) image destined for
// NOR 0x160000+. It rejects encrypted containers, NISI volumes, SAPP boot
// payloads, invalid AArch64 entry words, corrupt CRC-16-XMODEM trailers, and
// images larger than the model's writable EG window.
func ValidateEG(modelName string, data []byte) (ImageInfo, error) {
	m, ok := ModelByName(modelName)
	if !ok {
		return ImageInfo{}, fmt.Errorf("%w: %q", ErrUnknownModel, modelName)
	}
	if err := checkOuterContainer(data); err != nil {
		return ImageInfo{}, err
	}
	if len(data) < 4 {
		return ImageInfo{}, fmt.Errorf("%w: EG image too short (%d bytes)", ErrBadImage, len(data))
	}
	if string(data[:4]) == "NISI" {
		return ImageInfo{}, fmt.Errorf("%w: starts with NISI (this is a Linux LI volume, not EG)", ErrBadImage)
	}
	if len(data) > SAPPBodyOffset &&
		binary.LittleEndian.Uint32(data[0:4]) == SAPPBranchInsn &&
		string(data[SAPPHeaderOffset+0x10:SAPPHeaderOffset+0x14]) == SAPPMagic &&
		data[SAPPHeaderOffset+0x24] == SAPPHeaderVersion {
		return ImageInfo{}, fmt.Errorf("%w: input is a SAPP boot image, not an EG firmware body", ErrBadImage)
	}

	firstWord := binary.LittleEndian.Uint32(data[:4])
	if !IsValidAArch64Insn(firstWord) {
		return ImageInfo{}, fmt.Errorf("%w: first word 0x%08x is not a valid allocated AArch64 instruction (encrypted or corrupt)", ErrEncryptedImage, firstWord)
	}

	var payloadLen int
	var hasCRC bool
	var crcVal uint16

	switch len(data) % 4 {
	case 0:
		payloadLen = len(data)
	default:
		if len(data) < 6 {
			return ImageInfo{}, fmt.Errorf("%w: truncated EG image (%d bytes)", ErrBadImage, len(data))
		}
		wantCRC := binary.BigEndian.Uint16(data[len(data)-2:])
		gotCRC := CRC16XMODEM(data[:len(data)-2])
		if gotCRC == wantCRC {
			payloadLen = len(data) - 2
			hasCRC = true
			crcVal = gotCRC
		} else if len(data)%4 == 2 {
			return ImageInfo{}, fmt.Errorf("%w: got 0x%04x, trailer 0x%04x", ErrCRC16Mismatch, gotCRC, wantCRC)
		} else {
			return ImageInfo{}, fmt.Errorf("%w: EG image size %d is not 4-byte aligned and CRC-16-XMODEM trailer mismatch (got 0x%04x, trailer 0x%04x)",
				ErrCRC16Mismatch, len(data), gotCRC, wantCRC)
		}
	}

	if uint32(payloadLen) > m.EGWindowBytes() {
		return ImageInfo{}, fmt.Errorf("%w: EG payload %d bytes exceeds %s window %d bytes (0x%x)",
			ErrImageExceedsSpace, payloadLen, m.Name, m.EGWindowBytes(), m.EGWindowBytes())
	}

	return ImageInfo{
		Kind:          "EG",
		Model:         m.Name,
		RawSize:       len(data),
		PayloadSize:   payloadLen,
		HasCRC16:      hasCRC,
		CRC16:         crcVal,
		FirstWord:     firstWord,
		RawSHA256:     sha256.Sum256(data),
		PayloadSHA256: sha256.Sum256(data[:payloadLen]),
	}, nil
}

// ValidateLI validates an unpacked Linux NISI volume (LI) destined for logical
// NAND LPN 0+. It enforces the "NISI" magic, 2048B page framing (or +2B
// CRC-16-XMODEM trailer), and the 55,104 logical page ceiling.
func ValidateLI(data []byte) (ImageInfo, error) {
	if err := checkOuterContainer(data); err != nil {
		return ImageInfo{}, err
	}
	if len(data) < int(NANDPageSize) {
		return ImageInfo{}, fmt.Errorf("%w: LI image too short (%d bytes < %d)", ErrBadImage, len(data), NANDPageSize)
	}
	if string(data[:4]) != "NISI" {
		return ImageInfo{}, fmt.Errorf("%w: LI image must start with \"NISI\" (got %x)", ErrEncryptedImage, data[:4])
	}

	var payloadLen int
	var hasCRC bool
	var crcVal uint16

	switch len(data) % int(NANDPageSize) {
	case 0:
		payloadLen = len(data)
	case 2:
		wantCRC := binary.BigEndian.Uint16(data[len(data)-2:])
		gotCRC := CRC16XMODEM(data[:len(data)-2])
		if gotCRC != wantCRC {
			return ImageInfo{}, fmt.Errorf("%w: got 0x%04x, trailer 0x%04x", ErrCRC16Mismatch, gotCRC, wantCRC)
		}
		payloadLen = len(data) - 2
		hasCRC = true
		crcVal = gotCRC
	default:
		return ImageInfo{}, fmt.Errorf("%w: LI size %d must be a multiple of %d (or +%d CRC-16-XMODEM trailer)",
			ErrBadImage, len(data), NANDPageSize, 2)
	}

	pages := uint32(payloadLen) / NANDPageSize
	if pages == 0 || pages > NANDMaxLogicalPages {
		return ImageInfo{}, fmt.Errorf("%w: LI logical pages %d exceeds max %d", ErrImageExceedsSpace, pages, NANDMaxLogicalPages)
	}

	return ImageInfo{
		Kind:          "LI",
		RawSize:       len(data),
		PayloadSize:   payloadLen,
		HasCRC16:      hasCRC,
		CRC16:         crcVal,
		FirstWord:     binary.LittleEndian.Uint32(data[:4]),
		Magic:         "NISI",
		LogicalPages:  pages,
		RawSHA256:     sha256.Sum256(data),
		PayloadSHA256: sha256.Sum256(data[:payloadLen]),
	}, nil
}
