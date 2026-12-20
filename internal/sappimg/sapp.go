// Package sappimg packs and verifies Nikon BootFW SAPP boot images.
package sappimg

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Nikon BootFW SAPP header constants.
const (
	SAPPHeaderOffset  = 0x1500
	SAPPBodyOffset    = 0x1600
	SAPPBranchOpcode  = uint32(0x14000000)
	SAPPBranchInsn    = SAPPBranchOpcode | (SAPPBodyOffset >> 2) // B +0x1600 (0x14000580)
	SAPPMagic         = "SAPP"
	SAPPHeaderVersion = uint8(0x04)
	SAPPZ9Alignment   = 4096
)

// Sentinel errors returned by PackSAPP and VerifySAPP.
var (
	ErrUnknownModel = errors.New("sappimg: unknown EXPEED 7 model")
	ErrEmptyBody    = errors.New("sappimg: empty SAPP payload body")
	ErrBadSAPP      = errors.New("sappimg: invalid SAPP boot image")
)

// HeaderInfo summarizes a verified SAPP boot image header.
type HeaderInfo struct {
	BranchInsn uint32
	BodyOffset uint32
	LoadAddr   uint64
	Magic      string
	Version    uint8
	ModelDisc  uint8
	ModelName  string
	TotalSize  int
	BodySize   int
	Aligned4K  bool
}

// PackSAPP wraps a raw AArch64 EL3 payload body with the Nikon BootFW SAPP
// header for modelName. For Z9, total length is zero-padded to a 4096B boundary.
func PackSAPP(modelName string, rawBody []byte) ([]byte, error) {
	m, ok := ModelByName(modelName)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownModel, modelName)
	}
	if len(rawBody) == 0 {
		return nil, ErrEmptyBody
	}
	if uint64(SAPPBodyOffset)+uint64(len(rawBody)) >= uint64(NORSize128MiB) {
		return nil, fmt.Errorf("%w: body too large (%d bytes)", ErrBadSAPP, len(rawBody))
	}

	total := SAPPBodyOffset + len(rawBody)
	if m.Pad4096 && total%SAPPZ9Alignment != 0 {
		total = ((total + SAPPZ9Alignment - 1) / SAPPZ9Alignment) * SAPPZ9Alignment
	}

	out := make([]byte, total)
	binary.LittleEndian.PutUint32(out[0x0000:0x0004], SAPPBranchInsn)
	binary.LittleEndian.PutUint64(out[SAPPHeaderOffset+0x00:SAPPHeaderOffset+0x08], m.LoadAddr)
	copy(out[SAPPHeaderOffset+0x10:SAPPHeaderOffset+0x14], SAPPMagic)
	out[SAPPHeaderOffset+0x24] = SAPPHeaderVersion
	out[SAPPHeaderOffset+0x25] = m.Disc
	copy(out[SAPPBodyOffset:], rawBody)
	return out, nil
}

// VerifySAPP validates a Nikon BootFW SAPP boot image and returns its header metadata.
func VerifySAPP(img []byte) (HeaderInfo, error) {
	if len(img) <= SAPPBodyOffset {
		return HeaderInfo{}, fmt.Errorf("%w: length %d <= 0x%x header size", ErrBadSAPP, len(img), SAPPBodyOffset)
	}
	branch := binary.LittleEndian.Uint32(img[0x0000:0x0004])
	if branch&0xFC000000 != SAPPBranchOpcode {
		return HeaderInfo{}, fmt.Errorf("%w: offset 0x0000 word 0x%08x is not AArch64 unconditional B", ErrBadSAPP, branch)
	}
	bodyOff := (branch & 0x03FFFFFF) << 2
	if bodyOff != SAPPBodyOffset {
		return HeaderInfo{}, fmt.Errorf("%w: branch target offset 0x%x != required 0x%x", ErrBadSAPP, bodyOff, SAPPBodyOffset)
	}

	magic := string(img[SAPPHeaderOffset+0x10 : SAPPHeaderOffset+0x14])
	if magic != SAPPMagic {
		return HeaderInfo{}, fmt.Errorf("%w: offset 0x1510 magic %q != %q", ErrBadSAPP, magic, SAPPMagic)
	}
	ver := img[SAPPHeaderOffset+0x24]
	if ver != SAPPHeaderVersion {
		return HeaderInfo{}, fmt.Errorf("%w: offset 0x1524 version 0x%02x != 0x%02x", ErrBadSAPP, ver, SAPPHeaderVersion)
	}
	disc := img[SAPPHeaderOffset+0x25]
	m, ok := ModelByDisc(disc)
	if !ok {
		return HeaderInfo{}, fmt.Errorf("%w: unknown model discriminator 0x%02x", ErrBadSAPP, disc)
	}
	loadAddr := binary.LittleEndian.Uint64(img[SAPPHeaderOffset+0x00 : SAPPHeaderOffset+0x08])
	if loadAddr != m.LoadAddr {
		return HeaderInfo{}, fmt.Errorf("%w: load_addr 0x%x != expected 0x%x for %s", ErrBadSAPP, loadAddr, m.LoadAddr, m.Name)
	}
	if m.Pad4096 && len(img)%SAPPZ9Alignment != 0 {
		return HeaderInfo{}, fmt.Errorf("%w: %s image size %d is not a multiple of %d bytes", ErrBadSAPP, m.Name, len(img), SAPPZ9Alignment)
	}

	return HeaderInfo{
		BranchInsn: branch,
		BodyOffset: bodyOff,
		LoadAddr:   loadAddr,
		Magic:      magic,
		Version:    ver,
		ModelDisc:  disc,
		ModelName:  m.Name,
		TotalSize:  len(img),
		BodySize:   len(img) - SAPPBodyOffset,
		Aligned4K:  len(img)%SAPPZ9Alignment == 0,
	}, nil
}

// VerifySAPPAllowCustom validates a SAPP image like VerifySAPP but also accepts
// any model discriminator (0x00..0xFF) with valid EXPEED 7 load addresses
// (0x840200000 or 0x800200000).
func VerifySAPPAllowCustom(img []byte) (HeaderInfo, error) {
	if len(img) <= SAPPBodyOffset {
		return HeaderInfo{}, fmt.Errorf("%w: length %d <= 0x%x header size", ErrBadSAPP, len(img), SAPPBodyOffset)
	}
	branch := binary.LittleEndian.Uint32(img[0x0000:0x0004])
	if branch&0xFC000000 != SAPPBranchOpcode {
		return HeaderInfo{}, fmt.Errorf("%w: offset 0x0000 word 0x%08x is not AArch64 unconditional B", ErrBadSAPP, branch)
	}
	bodyOff := (branch & 0x03FFFFFF) << 2
	if bodyOff != SAPPBodyOffset {
		return HeaderInfo{}, fmt.Errorf("%w: branch target offset 0x%x != required 0x%x", ErrBadSAPP, bodyOff, SAPPBodyOffset)
	}
	magic := string(img[SAPPHeaderOffset+0x10 : SAPPHeaderOffset+0x14])
	if magic != SAPPMagic {
		return HeaderInfo{}, fmt.Errorf("%w: offset 0x1510 magic %q != %q", ErrBadSAPP, magic, SAPPMagic)
	}
	ver := img[SAPPHeaderOffset+0x24]
	if ver != SAPPHeaderVersion {
		return HeaderInfo{}, fmt.Errorf("%w: offset 0x1524 version 0x%02x != 0x%02x", ErrBadSAPP, ver, SAPPHeaderVersion)
	}
	disc := img[SAPPHeaderOffset+0x25]
	loadAddr := binary.LittleEndian.Uint64(img[SAPPHeaderOffset+0x00 : SAPPHeaderOffset+0x08])
	if loadAddr != 0x840200000 && loadAddr != 0x800200000 {
		return HeaderInfo{}, fmt.Errorf("%w: unsupported EXPEED 7 load_addr 0x%x", ErrBadSAPP, loadAddr)
	}
	name := fmt.Sprintf("CUSTOM(0x%02x)", disc)
	if m, ok := ModelByDisc(disc); ok {
		name = m.Name
	}
	return HeaderInfo{
		BranchInsn: branch,
		BodyOffset: bodyOff,
		LoadAddr:   loadAddr,
		Magic:      magic,
		Version:    ver,
		ModelDisc:  disc,
		ModelName:  name,
		TotalSize:  len(img),
		BodySize:   len(img) - SAPPBodyOffset,
		Aligned4K:  len(img)%SAPPZ9Alignment == 0,
	}, nil
}

// PatchCustomSAPP clones a verified generic/base SAPP image, sets offset 0x1525
// to any disc (0x00..0xFF), ensures 4096-byte alignment, and returns the patched image.
func PatchCustomSAPP(baseImg []byte, disc uint8) ([]byte, HeaderInfo, error) {
	if _, err := VerifySAPPAllowCustom(baseImg); err != nil {
		return nil, HeaderInfo{}, err
	}
	total := len(baseImg)
	if total%SAPPZ9Alignment != 0 {
		total = ((total + SAPPZ9Alignment - 1) / SAPPZ9Alignment) * SAPPZ9Alignment
	}
	out := make([]byte, total)
	copy(out, baseImg)
	out[SAPPHeaderOffset+0x25] = disc
	info, err := VerifySAPPAllowCustom(out)
	if err != nil {
		return nil, HeaderInfo{}, err
	}
	return out, info, nil
}
