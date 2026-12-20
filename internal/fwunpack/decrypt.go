// SPDX-License-Identifier: Apache-2.0
// Legacy Nikon firmware package detection, XOR decryption, directory parsing,
// CRC-16-XMODEM validation, and transparent EG/LI module extraction.
package fwunpack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nknopen/internal/sappimg"
)

const (
	headerSize      = 0x20
	spaceLabelLen   = 0x20
	dirOffsetInBody = 0x20
	newerSpaceOff   = 0x260
	trailerSize     = 16
	maxModuleCount  = 64
)

var spaceLabel32 = bytes.Repeat([]byte{' '}, spaceLabelLen)

// ModuleEntry describes one validated module inside a decrypted Nikon package.
type ModuleEntry struct {
	Name   string
	Offset uint32 // relative to body start (file offset = 0x20 + Offset)
	Length uint32 // includes trailing 2-byte big-endian CRC-16-XMODEM
	Data   []byte // slice of decrypted body [Offset : Offset+Length]
}

// PackageInfo holds a fully decrypted and CRC-verified legacy Nikon package.
type PackageInfo struct {
	SourcePath string
	KeySource  string
	Plain      []byte // full decrypted image (header + plaintext body)
	Modules    []ModuleEntry
}

// PackageKind classifies raw input bytes for transparent EG/LI resolution.
type PackageKind int

const (
	KindRawModule PackageKind = iota
	KindLegacyNikonPackage
	KindNewerNikonPackage
	KindLensFFPackage
)

// DetectPackageKind inspects Nikon outer firmware container headers:
//   - 32 ASCII spaces at offset 0x20 (legacy camera package)
//   - 32 ASCII spaces at offset 0x260 (newer camera package)
//   - ASCII "LENSFF" at offset 0x08 followed by 18 zero bytes (Z/F lens package)
func DetectPackageKind(raw []byte) PackageKind {
	if len(raw) >= headerSize+spaceLabelLen &&
		bytes.Equal(raw[headerSize:headerSize+spaceLabelLen], spaceLabel32) {
		return KindLegacyNikonPackage
	}
	if len(raw) >= newerSpaceOff+spaceLabelLen &&
		bytes.Equal(raw[newerSpaceOff:newerSpaceOff+spaceLabelLen], spaceLabel32) {
		return KindNewerNikonPackage
	}
	if IsLensFFPackage(raw) {
		return KindLensFFPackage
	}
	return KindRawModule
}

// IsLegacyNikonPackage reports whether raw has the legacy Nikon outer container
// header layout (32 ASCII spaces at offset 0x20).
func IsLegacyNikonPackage(raw []byte) bool {
	return DetectPackageKind(raw) == KindLegacyNikonPackage
}

// DecryptLegacy applies the 3-table XOR cipher to a legacy Nikon firmware
// container, preserving the 32B header and 32B space label verbatim.
func DecryptLegacy(raw []byte, key KeyTables) ([]byte, error) {
	switch DetectPackageKind(raw) {
	case KindNewerNikonPackage:
		return nil, ErrNewerScheme
	case KindLensFFPackage:
		return nil, fmt.Errorf("%w: input is a LENSFF lens package (use UnpackLensFFBytes / sapp lens-unpack)", ErrNotLegacyPackage)
	case KindRawModule:
		return nil, ErrNotLegacyPackage
	}
	if len(raw) <= headerSize+spaceLabelLen+trailerSize {
		return nil, fmt.Errorf("%w: file too short (%d bytes)", ErrBadContainer, len(raw))
	}

	out := make([]byte, len(raw))
	copy(out[:headerSize+spaceLabelLen], raw[:headerSize+spaceLabelLen])

	bodyLen := len(raw) - headerSize
	t1 := &key.T1
	t2 := &key.T2
	t3 := &key.T3
	for off := spaceLabelLen; off < bodyLen; {
		secIdx := off >> 8
		k23 := t2[secIdx&0xFF] ^ t3[(secIdx>>8)&0xFF]
		secEnd := (secIdx + 1) << 8
		if secEnd > bodyLen {
			secEnd = bodyLen
		}
		for i := off; i < secEnd; i++ {
			out[headerSize+i] = raw[headerSize+i] ^ t1[i&0xFF] ^ k23
		}
		off = secEnd
	}
	return out, nil
}

// ParseAndValidateBody parses the decrypted body directory (starting at file
// offset 0x20) and checks every structural invariant, every module
// CRC-16-XMODEM trailer, and the outer package CRC-16-XMODEM trailer.
func ParseAndValidateBody(body []byte) ([]ModuleEntry, error) {
	if len(body) < dirOffsetInBody+16+32+trailerSize {
		return nil, fmt.Errorf("%w: truncated body (%d bytes)", ErrBadContainer, len(body))
	}
	if !bytes.Equal(body[:spaceLabelLen], spaceLabel32) {
		return nil, fmt.Errorf("%w: invalid 32-byte space label", ErrBadContainer)
	}

	count := binary.BigEndian.Uint32(body[dirOffsetInBody : dirOffsetInBody+4])
	dirSize := binary.BigEndian.Uint32(body[dirOffsetInBody+4 : dirOffsetInBody+8])
	if count == 0 || count > maxModuleCount {
		return nil, fmt.Errorf("%w: invalid module count %d", ErrBadContainer, count)
	}
	wantDirSize := uint32(48 + 32*count)
	if dirSize != wantDirSize {
		return nil, fmt.Errorf("%w: directory size %d != expected %d for %d modules", ErrBadContainer, dirSize, wantDirSize, count)
	}
	if !allZero(body[dirOffsetInBody+8 : dirOffsetInBody+16]) {
		return nil, fmt.Errorf("%w: nonzero directory reserved bytes", ErrBadContainer)
	}

	payloadEnd := uint32(len(body) - trailerSize)
	if dirSize+2*count > payloadEnd {
		return nil, fmt.Errorf("%w: directory extends beyond trailer", ErrBadContainer)
	}

	mods := make([]ModuleEntry, 0, count)
	expectOff := dirSize
	for i := uint32(0); i < count; i++ {
		entOff := dirOffsetInBody + 16 + i*32
		name, ok := parseModuleName(body[entOff : entOff+16])
		if !ok {
			return nil, fmt.Errorf("%w: invalid module %d name", ErrBadContainer, i+1)
		}
		start := binary.BigEndian.Uint32(body[entOff+16 : entOff+20])
		length := binary.BigEndian.Uint32(body[entOff+20 : entOff+24])
		if !allZero(body[entOff+24 : entOff+32]) {
			return nil, fmt.Errorf("%w: module %d (%s) nonzero reserved bytes", ErrBadContainer, i+1, name)
		}
		if start != expectOff {
			return nil, fmt.Errorf("%w: module %d (%s) offset 0x%x != expected 0x%x", ErrBadContainer, i+1, name, start, expectOff)
		}
		if length < 2 || start+length > payloadEnd {
			return nil, fmt.Errorf("%w: module %d (%s) length 0x%x out of bounds", ErrBadContainer, i+1, name, length)
		}
		modSlice := body[start : start+length]
		storedCRC := binary.BigEndian.Uint16(modSlice[length-2:])
		calcCRC := sappimg.CRC16XMODEM(modSlice[:length-2])
		if calcCRC != storedCRC {
			return nil, fmt.Errorf("%w: module %d (%s) CRC-16 mismatch (stored 0x%04x, computed 0x%04x)", ErrBadContainer, i+1, name, storedCRC, calcCRC)
		}
		mods = append(mods, ModuleEntry{
			Name:   name,
			Offset: start,
			Length: length,
			Data:   modSlice,
		})
		expectOff = start + length
	}
	if expectOff != payloadEnd {
		return nil, fmt.Errorf("%w: last module ends at 0x%x != trailer 0x%x", ErrBadContainer, expectOff, payloadEnd)
	}

	if !allZero(body[len(body)-trailerSize+2:]) {
		return nil, fmt.Errorf("%w: nonzero trailer padding", ErrBadContainer)
	}
	pkgStored := binary.BigEndian.Uint16(body[len(body)-trailerSize : len(body)-trailerSize+2])
	pkgCalc := sappimg.CRC16XMODEM(body[:len(body)-trailerSize])
	if pkgCalc != pkgStored {
		return nil, fmt.Errorf("%w: package CRC-16 mismatch (stored 0x%04x, computed 0x%04x)", ErrBadContainer, pkgStored, pkgCalc)
	}
	return mods, nil
}

// UnpackFile decrypts and validates a legacy Nikon .bin firmware package using
// external key discovery (ResolveKey).
func UnpackFile(firmwarePath, explicitKeyPath string) (*PackageInfo, error) {
	raw, err := os.ReadFile(firmwarePath)
	if err != nil {
		return nil, err
	}
	return UnpackBytes(raw, firmwarePath, explicitKeyPath)
}

// UnpackBytes decrypts and validates a legacy Nikon .bin container from memory.
func UnpackBytes(raw []byte, firmwarePath, explicitKeyPath string) (*PackageInfo, error) {
	return UnpackBytesWithOptions(raw, firmwarePath, explicitKeyPath, VolatileOptions{})
}

// UnpackBytesWithOptions decrypts and validates a legacy Nikon .bin container
// using the 5-tier key resolution precedence (explicit flag -> env -> local cache
// -> remote A2Sumie/NijiN.nknvolatile -> local BYOK recovery).
func UnpackBytesWithOptions(raw []byte, firmwarePath, explicitKeyPath string, opts VolatileOptions) (*PackageInfo, error) {
	switch DetectPackageKind(raw) {
	case KindNewerNikonPackage:
		return nil, ErrNewerScheme
	case KindLensFFPackage:
		return nil, fmt.Errorf("%w: input is a LENSFF lens package (use UnpackLensFFBytes / sapp lens-unpack)", ErrNotLegacyPackage)
	case KindRawModule:
		return nil, ErrNotLegacyPackage
	}
	key, err := ResolveKeyWithOptions(explicitKeyPath, firmwarePath, opts)
	if err != nil && strings.TrimSpace(explicitKeyPath) == "" {
		// Single-file Z 8 v3.11/v3.12 local BYOK fallback when offline/no cache.
		if zk, zerr := RecoverZ8Tables(raw); zerr == nil {
			if plain, derr := DecryptLegacy(raw, zk); derr == nil {
				if mods, perr := ParseAndValidateBody(plain[headerSize:]); perr == nil {
					return &PackageInfo{
						SourcePath: firmwarePath,
						KeySource:  zk.Source,
						Plain:      plain,
						Modules:    mods,
					}, nil
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	plain, err := DecryptLegacy(raw, key)
	if err != nil {
		return nil, err
	}
	mods, err := ParseAndValidateBody(plain[headerSize:])
	if err != nil {
		return nil, err
	}
	return &PackageInfo{
		SourcePath: firmwarePath,
		KeySource:  key.Source,
		Plain:      plain,
		Modules:    mods,
	}, nil
}

// FindModule locates a module by prefix (case-insensitive, e.g. "eg" or "li").
// If multiple "eg" modules exist (e.g. master/slave on EXPEED 6), it returns
// the largest one (main RTOS application).
func (p *PackageInfo) FindModule(prefix string) (ModuleEntry, bool) {
	want := strings.ToLower(strings.TrimSpace(prefix))
	var best ModuleEntry
	found := false
	for _, m := range p.Modules {
		if strings.HasPrefix(strings.ToLower(m.Name), want) {
			if !found || m.Length > best.Length {
				best = m
				found = true
			}
		}
	}
	return best, found
}

// ResolvedModule holds bytes ready for sappimg.ValidateEG / ValidateLI along
// with provenance metadata when transparently extracted from a Nikon package.
type ResolvedModule struct {
	Data         []byte
	Unpacked     bool
	ModuleName   string
	KeySource    string
	Package      *PackageInfo // non-nil when unpacked from an outer container
	CompanionLI  *ModuleEntry // non-nil if outer package also contains a verified LI module
}

// ResolveModuleFile transparently accepts EITHER an already-unpacked EG/LI
// module file OR an official legacy Nikon .bin firmware package (auto-unpacking
// the requested prefix, "eg" or "li", via external key.json or volatile repo).
func ResolveModuleFile(path, wantPrefix, explicitKeyPath string) (ResolvedModule, error) {
	return ResolveModuleFileWithOptions(path, wantPrefix, explicitKeyPath, VolatileOptions{})
}

// ResolveModuleFileWithOptions resolves an EG/LI module with explicit volatile options.
func ResolveModuleFileWithOptions(path, wantPrefix, explicitKeyPath string, opts VolatileOptions) (ResolvedModule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ResolvedModule{}, err
	}
	switch DetectPackageKind(raw) {
	case KindRawModule:
		return ResolvedModule{Data: raw}, nil
	case KindNewerNikonPackage:
		return ResolvedModule{}, fmt.Errorf("%w: %s (supply already-unpacked %s image)", ErrNewerScheme, filepath.Base(path), strings.ToUpper(wantPrefix))
	case KindLensFFPackage:
		return ResolvedModule{}, fmt.Errorf("%w: %s is a LENSFF lens firmware package, not a camera %s image", ErrNotLegacyPackage, filepath.Base(path), strings.ToUpper(wantPrefix))
	case KindLegacyNikonPackage:
		pkg, err := UnpackBytesWithOptions(raw, path, explicitKeyPath, opts)
		if err != nil {
			return ResolvedModule{}, err
		}
		mod, ok := pkg.FindModule(wantPrefix)
		if !ok {
			return ResolvedModule{}, fmt.Errorf("%w: prefix %q not found in %s", ErrModuleNotFound, wantPrefix, filepath.Base(path))
		}
		res := ResolvedModule{
			Data:       mod.Data,
			Unpacked:   true,
			ModuleName: mod.Name,
			KeySource:  pkg.KeySource,
			Package:    pkg,
		}
		if strings.EqualFold(wantPrefix, "eg") {
			if li, ok := pkg.FindModule("li"); ok {
				liCopy := li
				res.CompanionLI = &liCopy
			}
		}
		return res, nil
	default:
		return ResolvedModule{Data: raw}, nil
	}
}

func parseModuleName(raw []byte) (string, bool) {
	end := len(raw)
	for end > 0 && raw[end-1] == 0 {
		end--
	}
	if end < 3 {
		return "", false
	}
	for i := 0; i < end; i++ {
		b := raw[i]
		if b == 0 {
			return "", false
		}
		if i == 0 {
			if !isAlphaNumUnderscore(b) {
				return "", false
			}
		} else {
			if !isAlphaNumUnderscore(b) && b != '.' {
				return "", false
			}
		}
	}
	return string(raw[:end]), true
}

func isAlphaNumUnderscore(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
