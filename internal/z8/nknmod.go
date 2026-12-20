// SPDX-License-Identifier: Apache-2.0
// Clean-room parser, validator, and card stager for the Nikon Z8 v3.12
// external module container format ("NKNM" v1, A:\NKNMOD\NKNMOD.BIN), matching
// firmware/nknmod/nknmod_abi.h and ml_stub.c byte-for-byte.
package z8

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
)

// Verified "NKNM" v1 container constants (from firmware/nknmod/nknmod_abi.h).
const (
	NKNModHeaderSize    = 64
	NKNModMagic         = uint32(0x4D4E4B4E) // little-endian ASCII "NKNM"
	NKNModVersion       = uint32(1)
	NKNModLoadVA        = uint64(0x00000000412A4000) // Stage-4A Cave #2 low (1.86 MiB; high 1.5 MiB = Menu FBs)
	NKNModLegacyLoadVA  = uint64(0x0000000040990000) // Stage-4B Cave #1 legacy (384 KiB)
	NKNModCave1Lo       = uint64(0x00000000408C0000)
	NKNModCave1Hi       = uint64(0x00000000409F0000)
	NKNModCave2Lo       = uint64(0x00000000412A4000)
	NKNModCave2Hi       = uint64(0x0000000041600000)
	NKNModCodeWindowMax = uint32(0x001DC000) // 1,904 KiB = 1.86 MiB (Cave #2 low before Menu FBs)
	NKNModMaxPayload    = uint32(0x001DC000) // Max payload before 1.5 MiB Menu FBs
	NKNModFileName      = "NKNMOD.BIN"
)

// IsValidNKNModBase reports whether loadVA is a 4 KiB-aligned base inside
// verified Stage-4B Cave #1 [0x408C0000, 0x409F0000) or Stage-4A Cave #2 [0x412A4000, 0x41600000).
func IsValidNKNModBase(loadVA uint64) bool {
	if (loadVA & 0xFFF) != 0 {
		return false
	}
	return (loadVA >= NKNModCave1Lo && loadVA < NKNModCave1Hi) ||
		(loadVA >= NKNModCave2Lo && loadVA < NKNModCave2Hi)
}

// IsValidNKNModRange matches nknmod_va_range_valid() in firmware/nknmod/nknmod_abi.h.
func IsValidNKNModRange(loadVA uint64, payloadSize uint32) bool {
	if payloadSize == 0 || payloadSize > NKNModMaxPayload || (loadVA&0xFFF) != 0 {
		return false
	}
	end := loadVA + uint64(payloadSize)
	if end < loadVA {
		return false
	}
	if loadVA >= NKNModCave1Lo && end <= NKNModCave1Hi {
		return true
	}
	if loadVA >= NKNModCave2Lo && end <= NKNModCave2Hi {
		return true
	}
	return false
}

// NKNModMaxForLoadVA returns the verified payload byte ceiling for loadVA.
func NKNModMaxForLoadVA(loadVA uint64) uint32 {
	switch loadVA {
	case NKNProbeLoadVA:
		return NKNProbeMaxSize
	case NKNAcmLoadVA:
		return NKNAcmMaxSize
	}
	if (loadVA & 0xFFF) == 0 {
		if loadVA >= NKNModCave1Lo && loadVA < NKNModCave1Hi {
			return uint32(NKNModCave1Hi - loadVA)
		}
		if loadVA >= NKNModCave2Lo && loadVA < NKNModCave2Hi {
			rem := uint32(NKNModCave2Hi - loadVA)
			if rem > NKNModMaxPayload {
				return NKNModMaxPayload
			}
			return rem
		}
	}
	return NKNModMaxPayload
}

func decodeCStrASCII(b []byte) string {
	n := bytes.IndexByte(b, 0)
	if n >= 0 {
		b = b[:n]
	}
	var sb strings.Builder
	for _, ch := range b {
		if ch >= 0x20 && ch < 0x7f {
			sb.WriteByte(ch)
		}
	}
	return strings.TrimSpace(sb.String())
}

// NKNModHeader represents the 64-byte "NKNM" v1 header at offset 0 of NKNMOD.BIN.
type NKNModHeader struct {
	Magic           uint32    `json:"magic"`
	MagicASCII      string    `json:"magic_ascii"`
	Version         uint32    `json:"version"`
	Flags           uint32    `json:"flags"`
	PayloadSize     uint32    `json:"payload_size"`
	PayloadCRC32    uint32    `json:"payload_crc32"`
	PayloadCRC32Hex string    `json:"payload_crc32_hex"`
	EntryOff        uint32    `json:"entry_off"`
	LoadVA          uint64    `json:"load_va"`
	LoadVAHex       string    `json:"load_va_hex"`
	EntryVA         uint64    `json:"entry_va"`
	EntryVAHex      string    `json:"entry_va_hex"`
	BuildTag        string    `json:"build_tag,omitempty"`
	Reserved        [4]uint64 `json:"reserved"`
}

// NKNModInfo summarizes parsed header fields and validation results for a module image.
type NKNModInfo struct {
	Path             string       `json:"path,omitempty"`
	FileSize         int64        `json:"file_size"`
	Header           NKNModHeader `json:"header"`
	ComputedCRC32    uint32       `json:"computed_crc32"`
	ComputedCRC32Hex string       `json:"computed_crc32_hex"`
	CRCMatch         bool         `json:"crc_match"`
	TrailingBytes    int64        `json:"trailing_bytes,omitempty"`
	Valid            bool         `json:"valid"`
	Errors           []string     `json:"errors,omitempty"`
}

// StageNKNOverlayResult records one optional companion overlay (NKNPROBE.BIN / NKNACM.BIN)
// atomically staged alongside NKNMOD.BIN.
type StageNKNOverlayResult struct {
	FileName         string      `json:"file_name"`
	SourcePath       string      `json:"source_path"`
	DestPath         string      `json:"dest_path"`
	BytesWritten     int64       `json:"bytes_written"`
	ReadbackVerified bool        `json:"readback_verified"`
	Info             *NKNModInfo `json:"info"`
}

// StageNKNModResult summarizes an atomic, readback-verified card stage operation.
type StageNKNModResult struct {
	SourcePath       string                  `json:"source_path"`
	DestPath         string                  `json:"dest_path"`
	BytesWritten     int64                   `json:"bytes_written"`
	ReadbackVerified bool                    `json:"readback_verified"`
	Info             *NKNModInfo             `json:"info"`
	StagedOverlays   []StageNKNOverlayResult `json:"staged_overlays,omitempty"`
}

func formatMagicASCII(m uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], m)
	var sb strings.Builder
	for _, ch := range b {
		if ch >= 0x20 && ch < 0x7f {
			sb.WriteByte(ch)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

// BuildNKNMod wraps raw AArch64 module payload bytes in a valid 64-byte "NKNM" v1 container.
func BuildNKNMod(payload []byte, entryOff, flags uint32) ([]byte, error) {
	return BuildNKNContainer(payload, NKNModLoadVA, NKNModMaxPayload, entryOff, flags)
}

// BuildNKNContainer wraps raw AArch64 overlay/module bytes in a 64-byte "NKNM" v1 container
// targeting an explicit loadVA and maxPayload ceiling.
func BuildNKNContainer(payload []byte, loadVA uint64, maxPayload, entryOff, flags uint32) ([]byte, error) {
	return BuildNKNContainerWithTag(payload, loadVA, maxPayload, entryOff, flags, "")
}

// BuildNKNContainerWithTag wraps payload bytes in a 64-byte "NKNM" v1 container
// with an optional NUL-terminated build tag (<= 23 ASCII bytes) stored in reserved[0..2].
func BuildNKNContainerWithTag(payload []byte, loadVA uint64, maxPayload, entryOff, flags uint32, buildTag string) ([]byte, error) {
	if len(payload) == 0 {
		return nil, fmt.Errorf("NKNM payload cannot be empty")
	}
	if uint64(len(payload)) > uint64(maxPayload) {
		return nil, fmt.Errorf("NKNM payload size 0x%x exceeds max 0x%x", len(payload), maxPayload)
	}
	if entryOff >= uint32(len(payload)) || (entryOff&3) != 0 {
		return nil, fmt.Errorf("NKNM entry_off 0x%x must be 4-byte aligned and < payload_size 0x%x", entryOff, len(payload))
	}
	crc := crc32.ChecksumIEEE(payload)
	out := make([]byte, NKNModHeaderSize+len(payload))
	binary.LittleEndian.PutUint32(out[0:4], NKNModMagic)
	binary.LittleEndian.PutUint32(out[4:8], NKNModVersion)
	binary.LittleEndian.PutUint32(out[8:12], flags)
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint32(out[16:20], crc)
	binary.LittleEndian.PutUint32(out[20:24], entryOff)
	binary.LittleEndian.PutUint64(out[24:32], loadVA)
	if buildTag != "" {
		tb := []byte(buildTag)
		if len(tb) > 23 {
			tb = tb[:23]
		}
		copy(out[32:56], tb)
	}
	copy(out[NKNModHeaderSize:], payload)
	return out, nil
}

// ParseNKNMod decodes the 64-byte "NKNM" v1 header for NKNMOD.BIN (Cave #2 0x412A4000 or legacy Cave #1 0x40990000).
func ParseNKNMod(raw []byte) (*NKNModInfo, error) {
	return ParseNKNContainer(raw, NKNModLoadVA, NKNModMaxPayload)
}

// ParseNKNContainer decodes the 64-byte "NKNM" v1 header and evaluates every
// loader invariant against expectedLoadVA and maxPayload. If expectedLoadVA == 0,
// any verified Cave #1/#2 NKNMOD base or NKNPROBE/NKNACM overlay load VA is accepted.
func ParseNKNContainer(raw []byte, expectedLoadVA uint64, maxPayload uint32) (*NKNModInfo, error) {
	if len(raw) < NKNModHeaderSize {
		return nil, fmt.Errorf("NKNM container too short: %dB < %dB header", len(raw), NKNModHeaderSize)
	}
	hdr := NKNModHeader{
		Magic:        binary.LittleEndian.Uint32(raw[0:4]),
		Version:      binary.LittleEndian.Uint32(raw[4:8]),
		Flags:        binary.LittleEndian.Uint32(raw[8:12]),
		PayloadSize:  binary.LittleEndian.Uint32(raw[12:16]),
		PayloadCRC32: binary.LittleEndian.Uint32(raw[16:20]),
		EntryOff:     binary.LittleEndian.Uint32(raw[20:24]),
		LoadVA:       binary.LittleEndian.Uint64(raw[24:32]),
		BuildTag:     decodeCStrASCII(raw[32:56]),
	}
	for i := 0; i < 4; i++ {
		hdr.Reserved[i] = binary.LittleEndian.Uint64(raw[32+i*8 : 40+i*8])
	}
	hdr.MagicASCII = formatMagicASCII(hdr.Magic)
	hdr.PayloadCRC32Hex = fmt.Sprintf("0x%08x", hdr.PayloadCRC32)
	hdr.LoadVAHex = fmt.Sprintf("0x%016x", hdr.LoadVA)
	hdr.EntryVA = hdr.LoadVA + uint64(hdr.EntryOff)
	hdr.EntryVAHex = fmt.Sprintf("0x%016x", hdr.EntryVA)

	info := &NKNModInfo{
		FileSize: int64(len(raw)),
		Header:   hdr,
	}

	if maxPayload == 0 {
		maxPayload = NKNModMaxForLoadVA(hdr.LoadVA)
	} else if expectedLoadVA == NKNModLoadVA && IsValidNKNModBase(hdr.LoadVA) {
		if caveMax := NKNModMaxForLoadVA(hdr.LoadVA); caveMax < maxPayload {
			maxPayload = caveMax
		}
	}

	var errs []string
	if hdr.Magic != NKNModMagic {
		errs = append(errs, fmt.Sprintf("bad magic 0x%08x (%q), want 0x%08x (\"NKNM\")",
			hdr.Magic, hdr.MagicASCII, NKNModMagic))
	}
	if hdr.Version != NKNModVersion {
		errs = append(errs, fmt.Sprintf("unsupported version %d, want %d", hdr.Version, NKNModVersion))
	}
	if expectedLoadVA == 0 {
		if !IsValidNKNModBase(hdr.LoadVA) && hdr.LoadVA != NKNProbeLoadVA && hdr.LoadVA != NKNAcmLoadVA {
			errs = append(errs, fmt.Sprintf("invalid load_va 0x%016x (want Cave #2 0x%08x, Cave #1 0x%08x, 0x%08x, or 0x%08x)",
				hdr.LoadVA, NKNModLoadVA, NKNModLegacyLoadVA, NKNProbeLoadVA, NKNAcmLoadVA))
		}
	} else if expectedLoadVA == NKNModLoadVA {
		if !IsValidNKNModBase(hdr.LoadVA) {
			errs = append(errs, fmt.Sprintf("invalid load_va 0x%016x, want Cave #2 [0x%08x..0x%08x) or Cave #1 [0x%08x..0x%08x)",
				hdr.LoadVA, NKNModCave2Lo, NKNModCave2Hi, NKNModCave1Lo, NKNModCave1Hi))
		}
	} else {
		if hdr.LoadVA != expectedLoadVA {
			errs = append(errs, fmt.Sprintf("invalid load_va 0x%016x, want 0x%016x", hdr.LoadVA, expectedLoadVA))
		}
	}
	if hdr.PayloadSize == 0 {
		errs = append(errs, "payload_size is 0")
	} else if hdr.PayloadSize > maxPayload {
		errs = append(errs, fmt.Sprintf("payload_size 0x%x (%d B) exceeds max 0x%x (%d B)",
			hdr.PayloadSize, hdr.PayloadSize, maxPayload, maxPayload))
	}
	if hdr.PayloadSize > 0 && hdr.EntryOff >= hdr.PayloadSize {
		errs = append(errs, fmt.Sprintf("entry_off 0x%x >= payload_size 0x%x", hdr.EntryOff, hdr.PayloadSize))
	}
	if (hdr.EntryOff & 3) != 0 {
		errs = append(errs, fmt.Sprintf("entry_off 0x%x is not 4-byte aligned", hdr.EntryOff))
	}

	needTotal := uint64(NKNModHeaderSize) + uint64(hdr.PayloadSize)
	if uint64(len(raw)) < needTotal {
		errs = append(errs, fmt.Sprintf("file truncated: %d B < header(%d) + payload(%d) = %d B",
			len(raw), NKNModHeaderSize, hdr.PayloadSize, needTotal))
	} else {
		info.TrailingBytes = int64(uint64(len(raw)) - needTotal)
		if hdr.PayloadSize > 0 {
			payload := raw[NKNModHeaderSize : NKNModHeaderSize+hdr.PayloadSize]
			calc := crc32.ChecksumIEEE(payload)
			info.ComputedCRC32 = calc
			info.ComputedCRC32Hex = fmt.Sprintf("0x%08x", calc)
			info.CRCMatch = calc == hdr.PayloadCRC32
			if !info.CRCMatch {
				errs = append(errs, fmt.Sprintf("IEEE CRC-32 mismatch: computed 0x%08x != header 0x%08x",
					calc, hdr.PayloadCRC32))
			}
		}
	}

	info.Errors = errs
	info.Valid = len(errs) == 0
	return info, nil
}

// VerifyNKNContainer validates a raw "NKNM" v1 container against expectedLoadVA/maxPayload.
func VerifyNKNContainer(raw []byte, expectedLoadVA uint64, maxPayload uint32) (*NKNModInfo, error) {
	info, err := ParseNKNContainer(raw, expectedLoadVA, maxPayload)
	if err != nil {
		return nil, err
	}
	if !info.Valid {
		return info, fmt.Errorf("invalid NKNM container: %s", strings.Join(info.Errors, "; "))
	}
	return info, nil
}

// VerifyNKNProbe validates an A:\NKNPROBE.BIN "NKNM" v1 container (load_va 0x40B00000, <= 64 KiB).
func VerifyNKNProbe(raw []byte) (*NKNModInfo, error) {
	return VerifyNKNContainer(raw, NKNProbeLoadVA, NKNProbeMaxSize)
}

// VerifyNKNAcm validates an A:\NKNACM.BIN "NKNM" v1 container (load_va 0x40B10000, <= 64 KiB).
func VerifyNKNAcm(raw []byte) (*NKNModInfo, error) {
	return VerifyNKNContainer(raw, NKNAcmLoadVA, NKNAcmMaxSize)
}

// VerifyNKNMod parses and validates an "NKNM" v1 container, returning an error
// if any header field or IEEE CRC-32 check fails.
func VerifyNKNMod(raw []byte) (*NKNModInfo, error) {
	info, err := ParseNKNMod(raw)
	if err != nil {
		return nil, err
	}
	if !info.Valid {
		return info, fmt.Errorf("invalid NKNM container: %s", strings.Join(info.Errors, "; "))
	}
	return info, nil
}

// VerifyNKNModFile reads and validates an "NKNM" v1 file on disk.
func VerifyNKNModFile(path string) (*NKNModInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	info, verr := VerifyNKNMod(raw)
	if info != nil {
		info.Path = path
	}
	return info, verr
}

// StageNKNModToDir validates an "NKNM" v1 module file (header + IEEE CRC-32)
// BEFORE atomically writing it to <cardRoot>/NKNMOD/NKNMOD.BIN, syncing to
// storage, and verifying exact readback + CRC-32 from the card.
func StageNKNModToDir(modPath, cardRoot string) (*StageNKNModResult, error) {
	raw, err := os.ReadFile(modPath)
	if err != nil {
		return nil, fmt.Errorf("read source module %s: %w", modPath, err)
	}
	info, err := VerifyNKNMod(raw)
	if err != nil {
		return nil, fmt.Errorf("refusing to stage invalid module %s: %w", modPath, err)
	}
	info.Path = modPath

	st, err := os.Stat(cardRoot)
	if err != nil {
		return nil, fmt.Errorf("card directory %s: %w", cardRoot, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("card path %s is not a directory", cardRoot)
	}

	destDir := filepath.Join(cardRoot, CardParentDir)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, fmt.Errorf("create %s: %w", destDir, err)
	}
	destPath := filepath.Join(destDir, NKNModFileName)
	tmpFile, err := os.CreateTemp(destDir, ".nknmod-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %s: %w", destDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write temp file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("sync temp file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return nil, fmt.Errorf("atomic rename to %s: %w", destPath, err)
	}
	cleanupTmp = false

	// Readback verification directly from the card destination.
	rbRaw, err := os.ReadFile(destPath)
	if err != nil {
		return nil, fmt.Errorf("readback %s failed: %w", destPath, err)
	}
	if !bytes.Equal(rbRaw, raw) {
		return nil, fmt.Errorf("readback byte mismatch on %s (wrote %dB, read %dB)", destPath, len(raw), len(rbRaw))
	}
	rbInfo, err := VerifyNKNMod(rbRaw)
	if err != nil {
		return nil, fmt.Errorf("readback verification failed on %s: %w", destPath, err)
	}
	rbInfo.Path = destPath

	res := &StageNKNModResult{
		SourcePath:       modPath,
		DestPath:         destPath,
		BytesWritten:     int64(len(raw)),
		ReadbackVerified: true,
		Info:             rbInfo,
	}

	// Automatically stage companion overlays (NKNPROBE.BIN / NKNACM.BIN) when present
	// alongside the source NKNMOD.BIN (e.g. in dist/nknmod/).
	srcDir := filepath.Dir(modPath)
	overlays := []struct {
		name   string
		loadVA uint64
		maxSz  uint32
	}{
		{NKNProbeFileName, NKNProbeLoadVA, NKNProbeMaxSize},
		{NKNAcmFileName, NKNAcmLoadVA, NKNAcmMaxSize},
	}
	for _, ovl := range overlays {
		ovlSrc := filepath.Join(srcDir, ovl.name)
		ovlRaw, rerr := os.ReadFile(ovlSrc)
		if rerr != nil {
			if os.IsNotExist(rerr) {
				continue
			}
			return res, fmt.Errorf("read companion overlay %s: %w", ovlSrc, rerr)
		}
		if _, verr := VerifyNKNContainer(ovlRaw, ovl.loadVA, ovl.maxSz); verr != nil {
			return res, fmt.Errorf("refusing to stage invalid companion overlay %s: %w", ovlSrc, verr)
		}
		ovlDest := filepath.Join(destDir, ovl.name)
		if err := atomicWriteReadbackNKN(destDir, ovlDest, ovlRaw, ovl.loadVA, ovl.maxSz); err != nil {
			return res, fmt.Errorf("stage companion overlay %s: %w", ovl.name, err)
		}
		ovlInfo, _ := VerifyNKNContainer(ovlRaw, ovl.loadVA, ovl.maxSz)
		if ovlInfo != nil {
			ovlInfo.Path = ovlDest
		}
		res.StagedOverlays = append(res.StagedOverlays, StageNKNOverlayResult{
			FileName:         ovl.name,
			SourcePath:       ovlSrc,
			DestPath:         ovlDest,
			BytesWritten:     int64(len(ovlRaw)),
			ReadbackVerified: true,
			Info:             ovlInfo,
		})
	}
	return res, nil
}

func atomicWriteReadbackNKN(cardRoot, destPath string, raw []byte, expectedLoadVA uint64, maxSz uint32) error {
	tmpFile, err := os.CreateTemp(cardRoot, ".nknovl-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", cardRoot, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanupTmp = false

	rbRaw, err := os.ReadFile(destPath)
	if err != nil {
		return fmt.Errorf("readback %s: %w", destPath, err)
	}
	if !bytes.Equal(rbRaw, raw) {
		return fmt.Errorf("readback byte mismatch on %s (wrote %dB, read %dB)", destPath, len(raw), len(rbRaw))
	}
	if _, err := VerifyNKNContainer(rbRaw, expectedLoadVA, maxSz); err != nil {
		return fmt.Errorf("readback verify %s: %w", destPath, err)
	}
	return nil
}
