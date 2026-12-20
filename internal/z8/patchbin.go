// SPDX-License-Identifier: Apache-2.0
// Clean-room, zero-Nikon-bytes Nikon Z 8 v3.12 official .bin firmware deep
// inspector, ml_stub.txt manifest parser/validator, guard-word & canary
// verifier, ARMv8 FEAT_CRC32 static scanner, and surgical Cave #0 patch/revert
// wrapper on top of internal/fwunpack.
//
// Zero Nikon firmware bytes, zero XOR tables, and zero outer SHA-1 auth
// suffixes are embedded in this file.
package z8

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"nknopen/internal/fwunpack"
	"nknopen/internal/sappimg"
)

// Verified Nikon Z 8 v3.12 ml_stub.txt & EG surgical geometry constants (zero firmware bytes).
const (
	Z8V312NORBaseVA     uint32 = 0x40000000
	Z8V312EGBaseVA      uint32 = fwunpack.Z8V312EGBaseVA // 0x40160000
	Z8V312Cave0NOROff   uint32 = 0x00196000              // VA 0x40196000 - 0x40000000
	Z8V312CanaryNOROff  uint32 = 0x001C0000              // VA 0x401C0000 - 0x40000000
	Z8V312HookNOROff    uint32 = 0x00D6AFB8              // VA 0x40D6AFB8 - 0x40000000
	Z8V312CanaryEGOff   int    = 0x00060000              // 0x401C0000 - 0x40160000
	Z8V312CanarySize    int    = 0x00001000              // 4 KiB untouched canary page
	Z8V312GuardPrevOp   uint32 = 0x941066CC              // EG +0xC0AFB4 (VA 0x40D6AFB4)
	Z8V312GuardNextOp   uint32 = 0xA9417BF3              // EG +0xC0AFBC (VA 0x40D6AFBC)
	Z8V312HookStockOp   uint32 = fwunpack.Z8V312HookStockOp
	Z8V312HookPatchOp   uint32 = fwunpack.Z8V312HookPatchOp
	Z8V312ExpectedModel string = "Z8"
	Z8V312ExpectedFWVer string = "Ver.03.12.00"
	z8BinHeaderSize     int    = 32
	z8BinTrailerSize    int    = 16
	z8BinDirOffset      int    = 32
)

var (
	// ErrStubManifest indicates an invalid, incomplete, or mismatched ml_stub.txt manifest.
	ErrStubManifest = errors.New("z8: ml_stub manifest validation failed")
	// ErrBinGuard indicates EG guard opcodes or canary page invariants failed.
	ErrBinGuard = errors.New("z8: Z 8 v3.12 EG guard/canary check failed")
)

// StubManifest holds parsed metadata from dist/nknmod/ml_stub.txt (NKNSTUB=1).
type StubManifest struct {
	Path       string `json:"path,omitempty"`
	Version    uint32 `json:"nknstub"`
	Model      string `json:"model"`
	FWVer      string `json:"fw_ver"`
	StubFile   string `json:"stub_file"`
	StubSize   int    `json:"stub_size"`
	StubCRC32  uint32 `json:"stub_crc32"`
	StubCRCHex string `json:"stub_crc32_hex"`
	CaveOff    uint32 `json:"cave_off"`
	CanaryOff  uint32 `json:"canary_off"`
	HookOff    uint32 `json:"hook_off"`
	HookStock  uint32 `json:"hook_stock"`
	HookPatch  uint32 `json:"hook_patch"`
	GuardPrev  uint32 `json:"guard_prev"`
	GuardNext  uint32 `json:"guard_next"`
}

// ParseStubManifest parses an ASCII KEY=VALUE ml_stub.txt manifest and validates
// all required Z 8 v3.12 surgical patcher invariants.
func ParseStubManifest(raw []byte) (*StubManifest, error) {
	kv := make(map[string]string)
	for lineNo, rawLine := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%w: line %d missing '=': %q", ErrStubManifest, lineNo+1, line)
		}
		kv[strings.ToUpper(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}

	reqKeys := []string{
		"NKNSTUB", "MODEL", "FW_VER", "STUB_FILE", "STUB_SIZE", "STUB_CRC32",
		"CAVE_OFF", "CANARY_OFF", "HOOK_OFF", "HOOK_STOCK", "HOOK_PATCH",
		"GUARD_PREV", "GUARD_NEXT",
	}
	for _, k := range reqKeys {
		if strings.TrimSpace(kv[k]) == "" {
			return nil, fmt.Errorf("%w: missing required key %s", ErrStubManifest, k)
		}
	}

	parseU32 := func(k string) (uint32, error) {
		v, err := strconv.ParseUint(kv[k], 0, 32)
		if err != nil {
			return 0, fmt.Errorf("%w: invalid %s=%q: %v", ErrStubManifest, k, kv[k], err)
		}
		return uint32(v), nil
	}

	ver, err := parseU32("NKNSTUB")
	if err != nil {
		return nil, err
	}
	stubSz, err := parseU32("STUB_SIZE")
	if err != nil {
		return nil, err
	}
	stubCRC, err := parseU32("STUB_CRC32")
	if err != nil {
		return nil, err
	}
	caveOff, err := parseU32("CAVE_OFF")
	if err != nil {
		return nil, err
	}
	canaryOff, err := parseU32("CANARY_OFF")
	if err != nil {
		return nil, err
	}
	hookOff, err := parseU32("HOOK_OFF")
	if err != nil {
		return nil, err
	}
	hookStock, err := parseU32("HOOK_STOCK")
	if err != nil {
		return nil, err
	}
	hookPatch, err := parseU32("HOOK_PATCH")
	if err != nil {
		return nil, err
	}
	guardPrev, err := parseU32("GUARD_PREV")
	if err != nil {
		return nil, err
	}
	guardNext, err := parseU32("GUARD_NEXT")
	if err != nil {
		return nil, err
	}

	m := &StubManifest{
		Version:    ver,
		Model:      kv["MODEL"],
		FWVer:      kv["FW_VER"],
		StubFile:   kv["STUB_FILE"],
		StubSize:   int(stubSz),
		StubCRC32:  stubCRC,
		StubCRCHex: fmt.Sprintf("0x%08x", stubCRC),
		CaveOff:    caveOff,
		CanaryOff:  canaryOff,
		HookOff:    hookOff,
		HookStock:  hookStock,
		HookPatch:  hookPatch,
		GuardPrev:  guardPrev,
		GuardNext:  guardNext,
	}
	if err := ValidateStubManifest(m, nil); err != nil {
		return nil, err
	}
	return m, nil
}

// LoadStubManifest reads and validates an ml_stub.txt manifest file from disk.
func LoadStubManifest(path string) (*StubManifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrStubManifest, path, err)
	}
	m, err := ParseStubManifest(raw)
	if err != nil {
		return nil, err
	}
	m.Path = path
	return m, nil
}

// ValidateStubManifest checks manifest constants against Z 8 v3.12 invariants,
// and when stub is non-nil, verifies exact size, 4-byte alignment, and IEEE CRC-32.
func ValidateStubManifest(m *StubManifest, stub []byte) error {
	if m == nil {
		return fmt.Errorf("%w: nil manifest", ErrStubManifest)
	}
	if m.Version != 1 {
		return fmt.Errorf("%w: unsupported NKNSTUB=%d (want 1)", ErrStubManifest, m.Version)
	}
	if !strings.EqualFold(m.Model, Z8V312ExpectedModel) {
		return fmt.Errorf("%w: unsupported MODEL=%q (want %s)", ErrStubManifest, m.Model, Z8V312ExpectedModel)
	}
	if m.FWVer != Z8V312ExpectedFWVer {
		return fmt.Errorf("%w: unsupported FW_VER=%q (want %s)", ErrStubManifest, m.FWVer, Z8V312ExpectedFWVer)
	}
	if m.StubSize <= 0 || m.StubSize > fwunpack.Z8V312Cave0Limit {
		return fmt.Errorf("%w: STUB_SIZE=%d out of range 1..%d", ErrStubManifest, m.StubSize, fwunpack.Z8V312Cave0Limit)
	}
	if m.StubSize&3 != 0 {
		return fmt.Errorf("%w: STUB_SIZE=%d not 4-byte aligned", ErrStubManifest, m.StubSize)
	}
	if m.CaveOff != Z8V312Cave0NOROff {
		return fmt.Errorf("%w: CAVE_OFF=0x%08x != expected 0x%08x", ErrStubManifest, m.CaveOff, Z8V312Cave0NOROff)
	}
	if m.CanaryOff != Z8V312CanaryNOROff {
		return fmt.Errorf("%w: CANARY_OFF=0x%08x != expected 0x%08x", ErrStubManifest, m.CanaryOff, Z8V312CanaryNOROff)
	}
	if m.HookOff != Z8V312HookNOROff {
		return fmt.Errorf("%w: HOOK_OFF=0x%08x != expected 0x%08x", ErrStubManifest, m.HookOff, Z8V312HookNOROff)
	}
	if m.HookStock != Z8V312HookStockOp {
		return fmt.Errorf("%w: HOOK_STOCK=0x%08x != expected 0x%08x", ErrStubManifest, m.HookStock, Z8V312HookStockOp)
	}
	if m.HookPatch != Z8V312HookPatchOp {
		return fmt.Errorf("%w: HOOK_PATCH=0x%08x != expected 0x%08x", ErrStubManifest, m.HookPatch, Z8V312HookPatchOp)
	}
	if m.GuardPrev != Z8V312GuardPrevOp {
		return fmt.Errorf("%w: GUARD_PREV=0x%08x != expected 0x%08x", ErrStubManifest, m.GuardPrev, Z8V312GuardPrevOp)
	}
	if m.GuardNext != Z8V312GuardNextOp {
		return fmt.Errorf("%w: GUARD_NEXT=0x%08x != expected 0x%08x", ErrStubManifest, m.GuardNext, Z8V312GuardNextOp)
	}

	if stub != nil {
		if len(stub) != m.StubSize {
			return fmt.Errorf("%w: stub length %d B != manifest STUB_SIZE %d B", ErrStubManifest, len(stub), m.StubSize)
		}
		gotCRC := crc32.ChecksumIEEE(stub)
		if gotCRC != m.StubCRC32 {
			return fmt.Errorf("%w: stub CRC-32 0x%08x != manifest STUB_CRC32 0x%08x", ErrStubManifest, gotCRC, m.StubCRC32)
		}
	}
	return nil
}

// ResolveStubFromManifest locates the stub binary named by m.StubFile inside the
// manifest's directory (trying exact name, lowercase, and uppercase fallbacks)
// and validates its size & IEEE CRC-32 against m.
func ResolveStubFromManifest(manifestPath string, m *StubManifest) (string, []byte, error) {
	if m == nil {
		return "", nil, fmt.Errorf("%w: nil manifest", ErrStubManifest)
	}
	dir := filepath.Dir(manifestPath)
	cands := []string{
		filepath.Join(dir, m.StubFile),
		filepath.Join(dir, strings.ToLower(m.StubFile)),
		filepath.Join(dir, strings.ToUpper(m.StubFile)),
		filepath.Join(dir, "ml_stub.bin"),
	}
	seen := make(map[string]bool)
	var chosen string
	var data []byte
	var lastErr error
	for _, p := range cands {
		clean := filepath.Clean(p)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		b, err := os.ReadFile(clean)
		if err == nil {
			chosen = clean
			data = b
			break
		}
		lastErr = err
	}
	if chosen == "" {
		return "", nil, fmt.Errorf("%w: could not find %s beside %s (%v)", ErrStubManifest, m.StubFile, manifestPath, lastErr)
	}
	if err := ValidateStubManifest(m, data); err != nil {
		return "", nil, err
	}
	return chosen, data, nil
}

// DecodeARM64CRC32Mnemonic returns "crc32b", "crc32h", "crc32w", or "crc32x" if
// insn is an ARMv8 FEAT_CRC32 IEEE data-processing instruction, else "".
func DecodeARM64CRC32Mnemonic(insn uint32) string {
	if (insn & 0x7FE0F000) != 0x1AC04000 {
		return ""
	}
	sf := (insn >> 31) & 1
	sz := (insn >> 10) & 3
	switch {
	case sf == 0 && sz == 0:
		return "crc32b"
	case sf == 0 && sz == 1:
		return "crc32h"
	case sf == 0 && sz == 2:
		return "crc32w"
	case sf == 1 && sz == 3:
		return "crc32x"
	default:
		return ""
	}
}

// CountARM64CRC32Insns counts static IEEE FEAT_CRC32 instructions in a 4-byte-aligned AArch64 binary.
func CountARM64CRC32Insns(blob []byte) map[string]int {
	counts := make(map[string]int)
	limit := len(blob) &^ 3
	for off := 0; off < limit; off += 4 {
		insn := binary.LittleEndian.Uint32(blob[off : off+4])
		if mn := DecodeARM64CRC32Mnemonic(insn); mn != "" {
			counts[mn]++
		}
	}
	return counts
}

// Z8BinModuleInfo describes one decrypted module inside a Nikon Z 8 v3.12 package.
type Z8BinModuleInfo struct {
	Index          int    `json:"index"`
	Name           string `json:"name"`
	Offset         uint32 `json:"offset"`
	Length         uint32 `json:"length"`
	CRC16Hex       string `json:"crc16_hex"`
	CRC16OK        bool   `json:"crc16_ok"`
	SHA256         string `json:"sha256"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	WhitelistOK    bool   `json:"whitelist_ok"`
	IsEG           bool   `json:"is_eg"`
}

// Z8BinEGDeepInfo extends fwunpack.Z8EGInspection with guard words, canary check,
// Cave #0 metrics, ARMv8 FEAT_CRC32 counts, and optional manifest cross-check.
type Z8BinEGDeepInfo struct {
	fwunpack.Z8EGInspection
	GuardPrevWord   uint32         `json:"guard_prev_word"`
	GuardPrevHex    string         `json:"guard_prev_hex"`
	GuardPrevOK     bool           `json:"guard_prev_ok"`
	GuardNextWord   uint32         `json:"guard_next_word"`
	GuardNextHex    string         `json:"guard_next_hex"`
	GuardNextOK     bool           `json:"guard_next_ok"`
	CanaryChecked   bool           `json:"canary_checked"`
	CanaryNonZero   int            `json:"canary_nonzero_bytes"`
	CanaryOK        bool           `json:"canary_ok"`
	Cave0UsedBytes  int            `json:"cave0_used_bytes"`
	Cave0CRC32Hex   string         `json:"cave0_crc32_hex"`
	Cave0SHA256     string         `json:"cave0_sha256"`
	Cave0CRC32Insns map[string]int `json:"cave0_crc32_insns,omitempty"`
	ManifestChecked bool           `json:"manifest_checked,omitempty"`
	ManifestOK      bool           `json:"manifest_ok,omitempty"`
}

// Z8BinInspectReport is the structured output of nknopen z8 inspect-bin.
type Z8BinInspectReport struct {
	Schema          string            `json:"schema"`
	Path            string            `json:"path,omitempty"`
	PackageBytes    int               `json:"package_bytes"`
	PackageSHA256   string            `json:"package_sha256"`
	OuterContextHex string            `json:"outer_context_hex"`
	OuterContextOK  bool              `json:"outer_context_ok"`
	KeySource       string            `json:"key_source"`
	AuthSource      string            `json:"auth_source"`
	AuthSavedTo     string            `json:"auth_saved_to,omitempty"`
	OuterSHA1OK     bool              `json:"outer_sha1_ok"`
	BodyCRC16Hex    string            `json:"body_crc16_hex"`
	BodyCRC16OK     bool              `json:"body_crc16_ok"`
	AllModuleCRCsOK bool              `json:"all_module_crcs_ok"`
	WhitelistOK     bool              `json:"whitelist_ok"`
	ModuleCount     int               `json:"module_count"`
	Modules         []Z8BinModuleInfo `json:"modules"`
	EG              Z8BinEGDeepInfo   `json:"eg"`
	Manifest        *StubManifest     `json:"manifest,omitempty"`
}

// Z8InspectBinOptions configures InspectZ8Bin / InspectZ8BinWithLayout.
type Z8InspectBinOptions struct {
	FirmwarePath string
	KeyPath      string
	Stub         []byte
	Manifest     *StubManifest
	Auth         fwunpack.AuthOptions
	// CanaryOff / CanarySize default to Z8V312CanaryEGOff / Z8V312CanarySize for DefaultZ8V312Layout;
	// set CanaryOff < 0 to skip canary check on compact synthetic test layouts without a canary page.
	CanaryOff  int
	CanarySize int
}

// Z8PatchBinOptions configures PatchZ8Bin / PatchZ8BinWithLayout.
type Z8PatchBinOptions struct {
	fwunpack.Z8PatchOptions
	Manifest     *StubManifest
	ManifestPath string
	CanaryOff    int
	CanarySize   int
}

// Z8PatchBinReport embeds fwunpack.Z8PatchReport (preserving 100% JSON compatibility
// with scripts/verify_z8_patchbin_e2e.py) while exposing manifest & guard metadata.
type Z8PatchBinReport struct {
	fwunpack.Z8PatchReport
	StubCRC32Hex     string         `json:"stub_crc32_hex,omitempty"`
	StubCRC32Insns   map[string]int `json:"stub_crc32_insns,omitempty"`
	ManifestVerified bool           `json:"manifest_verified,omitempty"`
	ManifestPath     string         `json:"manifest_path,omitempty"`
	GuardsOK         bool           `json:"guards_ok"`
	CanaryOK         bool           `json:"canary_ok"`
}

func validateEGGuardsAndCanary(eg []byte, hookOff, canaryOff, canarySize int, checkCanary bool) (prevW, nextW uint32, prevOK, nextOK bool, canaryNZ int, canaryOK bool, err error) {
	if hookOff < 4 || hookOff+8 > len(eg) {
		return 0, 0, false, false, 0, false, fmt.Errorf("%w: hook offset 0x%x out of EG bounds (%d B)", ErrBinGuard, hookOff, len(eg))
	}
	prevW = binary.LittleEndian.Uint32(eg[hookOff-4 : hookOff])
	nextW = binary.LittleEndian.Uint32(eg[hookOff+4 : hookOff+8])
	prevOK = prevW == Z8V312GuardPrevOp
	nextOK = nextW == Z8V312GuardNextOp

	canaryOK = true
	if checkCanary {
		if canaryOff < 0 || canarySize <= 0 || canaryOff+canarySize > len(eg) {
			return prevW, nextW, prevOK, nextOK, 0, false, fmt.Errorf("%w: canary range [0x%x..+0x%x] out of EG bounds (%d B)", ErrBinGuard, canaryOff, canarySize, len(eg))
		}
		for _, b := range eg[canaryOff : canaryOff+canarySize] {
			if b != 0 {
				canaryNZ++
			}
		}
		canaryOK = canaryNZ == 0
	}
	return prevW, nextW, prevOK, nextOK, canaryNZ, canaryOK, nil
}

func cave0UsedLen(cave []byte) int {
	last := len(cave)
	for last > 0 && cave[last-1] == 0 {
		last--
	}
	// Round up to 4-byte AArch64 instruction boundary when non-zero.
	if rem := last & 3; rem != 0 && last+(4-rem) <= len(cave) {
		last += 4 - rem
	}
	return last
}

// InspectZ8Bin performs strict read-only decryption, outer SHA-1 authentication,
// 5-module CRC-16 + SHA-256 whitelist validation, EG guard-word & canary
// verification, and optional ml_stub.txt / ml_stub.bin cross-checking on an
// official (or patched/upgraded) Nikon Z 8 v3.12 .bin package.
func InspectZ8Bin(raw []byte, opts Z8InspectBinOptions) (*Z8BinInspectReport, error) {
	if opts.CanaryOff == 0 && opts.CanarySize == 0 {
		opts.CanaryOff = Z8V312CanaryEGOff
		opts.CanarySize = Z8V312CanarySize
	}
	return InspectZ8BinWithLayout(fwunpack.DefaultZ8V312Layout(), raw, opts)
}

// InspectZ8BinWithLayout runs the full deep inspection pipeline against a
// caller-supplied Z8PackageLayout (used by both real Z 8 v3.12 and compact
// synthetic unit-test fixtures).
func InspectZ8BinWithLayout(layout fwunpack.Z8PackageLayout, raw []byte, opts Z8InspectBinOptions) (*Z8BinInspectReport, error) {
	if opts.Manifest != nil {
		if err := ValidateStubManifest(opts.Manifest, opts.Stub); err != nil {
			return nil, err
		}
	}
	if len(raw) != layout.PackageBytes {
		return nil, fmt.Errorf("%w: unsupported package length %d (expected Z 8 v3.12 %d bytes)",
			fwunpack.ErrPatchRejected, len(raw), layout.PackageBytes)
	}
	if !fwunpack.IsLegacyNikonPackage(raw) {
		return nil, fmt.Errorf("%w: input is not a legacy Nikon firmware package", fwunpack.ErrNotLegacyPackage)
	}
	outerCtx := hex.EncodeToString(raw[sha1.Size:z8BinHeaderSize])
	outerCtxOK := layout.OuterContextHex == "" || strings.EqualFold(outerCtx, layout.OuterContextHex)
	if !outerCtxOK {
		return nil, fmt.Errorf("%w: outer header context raw[20:32] whitelist mismatch (got %s, want official Z 8 v3.12 %s)",
			fwunpack.ErrPatchRejected, outerCtx, layout.OuterContextHex)
	}

	key, plain, mods, err := fwunpack.ResolveZ8TablesAndDecryptWithOptions(raw, opts.FirmwarePath, opts.KeyPath, opts.Auth.Volatile)
	if err != nil {
		return nil, err
	}
	if len(mods) != len(layout.Modules) {
		return nil, fmt.Errorf("%w: module count %d != expected %d", fwunpack.ErrPatchRejected, len(mods), len(layout.Modules))
	}

	body := plain[z8BinHeaderSize:]
	bodyCRC := binary.BigEndian.Uint16(body[len(body)-z8BinTrailerSize : len(body)-z8BinTrailerSize+2])
	bodyCRCOK := sappimg.CRC16XMODEM(body[:len(body)-z8BinTrailerSize+2]) == 0
	if !bodyCRCOK {
		return nil, fmt.Errorf("%w: package body CRC-16 mismatch", fwunpack.ErrPatchRejected)
	}

	_, authSrc, savedTo, err := fwunpack.ResolveZ8AuthAppend(raw, body, opts.Auth)
	if err != nil {
		return nil, err
	}

	modInfos := make([]Z8BinModuleInfo, len(mods))
	allModCRCsOK := true
	whitelistOK := true
	for i, spec := range layout.Modules {
		m := mods[i]
		if m.Offset != spec.Offset || m.Length != spec.Length {
			return nil, fmt.Errorf("%w: module[%d] (%s) layout (off=%d len=%d) != expected (off=%d len=%d)",
				fwunpack.ErrPatchRejected, i, m.Name, m.Offset, m.Length, spec.Offset, spec.Length)
		}
		isEG := i == layout.EGIndex
		if !isEG && m.Name != spec.Name {
			return nil, fmt.Errorf("%w: module[%d] name %q != expected %q (wrong camera or firmware base)",
				fwunpack.ErrPatchRejected, i, m.Name, spec.Name)
		}
		mcrc := binary.BigEndian.Uint16(m.Data[len(m.Data)-2:])
		mcrcOK := sappimg.CRC16XMODEM(m.Data) == 0
		if !mcrcOK {
			allModCRCsOK = false
		}
		sum := sha256.Sum256(m.Data)
		shaHex := hex.EncodeToString(sum[:])
		wlOK := true
		if !isEG && spec.SHA256 != "" {
			wlOK = strings.EqualFold(shaHex, spec.SHA256)
			if !wlOK {
				return nil, fmt.Errorf("%w: untouched module[%d] (%s) SHA-256 whitelist mismatch (got %s, want %s)",
					fwunpack.ErrPatchRejected, i, m.Name, shaHex, spec.SHA256)
			}
		}
		modInfos[i] = Z8BinModuleInfo{
			Index:          i,
			Name:           m.Name,
			Offset:         m.Offset,
			Length:         m.Length,
			CRC16Hex:       fmt.Sprintf("0x%04x", mcrc),
			CRC16OK:        mcrcOK,
			SHA256:         shaHex,
			ExpectedSHA256: spec.SHA256,
			WhitelistOK:    wlOK,
			IsEG:           isEG,
		}
	}

	egMod := mods[layout.EGIndex]
	eg := egMod.Data
	if len(opts.Stub) > 0 {
		if len(opts.Stub) > layout.Cave0Limit {
			return nil, fmt.Errorf("%w: stub length %d exceeds Cave #0 limit %d", fwunpack.ErrPatchRejected, len(opts.Stub), layout.Cave0Limit)
		}
		if len(opts.Stub)&3 != 0 {
			return nil, fmt.Errorf("%w: stub length %d is not 4-byte aligned", fwunpack.ErrPatchRejected, len(opts.Stub))
		}
	}

	canonSHA, err := fwunpack.ComputeCanonicalEGSHA256(layout, eg)
	if err != nil {
		return nil, err
	}
	if layout.CanonicalEGSHA256 != "" && !strings.EqualFold(canonSHA, layout.CanonicalEGSHA256) {
		return nil, fmt.Errorf(
			"%w: canonical normalized EG SHA-256 whitelist mismatch (got %s, want official Z 8 v3.12 %s): EG contains unauthorized modifications outside the 6 allowed Cave #0 / hook / version / CRC windows",
			fwunpack.ErrPatchRejected, canonSHA, layout.CanonicalEGSHA256,
		)
	}
	modInfos[layout.EGIndex].ExpectedSHA256 = layout.CanonicalEGSHA256
	modInfos[layout.EGIndex].WhitelistOK = true

	rtIdent := string(eg[layout.RuntimeIDOff : layout.RuntimeIDOff+8])
	trIdent := string(eg[len(eg)-fwunpack.Z8V312TrailerBackOff : len(eg)-3])
	if trIdent != rtIdent {
		return nil, fmt.Errorf("%w: EG runtime identity %q != trailer identity %q", fwunpack.ErrPatchRejected, rtIdent, trIdent)
	}
	pubVer, err := fwunpack.DecodePublicVersionWords(eg[layout.PubVerOff : layout.PubVerOff+12])
	if err != nil {
		return nil, err
	}
	if pubVer != rtIdent[:5] {
		return nil, fmt.Errorf("%w: EG public version %q != runtime identity version %q", fwunpack.ErrPatchRejected, pubVer, rtIdent[:5])
	}
	wantModName := fwunpack.FormatEGModuleName(rtIdent[:5], rtIdent[6:8])
	if egMod.Name != wantModName {
		return nil, fmt.Errorf("%w: directory EG name %q != expected %q for identity %q", fwunpack.ErrPatchRejected, egMod.Name, wantModName, rtIdent)
	}

	hookWord := binary.LittleEndian.Uint32(eg[layout.HookOff : layout.HookOff+4])
	cave := eg[layout.Cave0Off : layout.Cave0Off+layout.Cave0Limit]
	caveNZ := 0
	for _, b := range cave {
		if b != 0 {
			caveNZ++
		}
	}
	usedLen := cave0UsedLen(cave)
	caveCRC := crc32.ChecksumIEEE(cave[:usedLen])
	caveSum := sha256.Sum256(cave)

	var state string
	switch hookWord {
	case Z8V312HookStockOp:
		if caveNZ != 0 {
			return nil, fmt.Errorf("%w: stock hook 0x%08x present, but Cave #0 has %d non-zero bytes",
				fwunpack.ErrPatchRejected, hookWord, caveNZ)
		}
		state = "stock-ready"
	case Z8V312HookPatchOp:
		if len(opts.Stub) > 0 {
			padded := make([]byte, layout.Cave0Limit)
			copy(padded, opts.Stub)
			if bytes.Equal(cave, padded) {
				state = "already-patched"
			} else {
				state = "patched-different-stub"
			}
		} else {
			state = "patched"
		}
	default:
		return nil, fmt.Errorf("%w: unexpected opcode at hook offset 0x%x: got 0x%08x",
			fwunpack.ErrPatchRejected, layout.HookOff, hookWord)
	}

	checkCanary := opts.CanaryOff >= 0 && opts.CanarySize > 0
	prevW, nextW, prevOK, nextOK, canaryNZ, canaryOK, err := validateEGGuardsAndCanary(
		eg, layout.HookOff, opts.CanaryOff, opts.CanarySize, checkCanary,
	)
	if err != nil {
		return nil, err
	}
	if !prevOK {
		return nil, fmt.Errorf("%w: GUARD_PREV at EG +0x%x is 0x%08x (want 0x%08x)",
			ErrBinGuard, layout.HookOff-4, prevW, Z8V312GuardPrevOp)
	}
	if !nextOK {
		return nil, fmt.Errorf("%w: GUARD_NEXT at EG +0x%x is 0x%08x (want 0x%08x)",
			ErrBinGuard, layout.HookOff+4, nextW, Z8V312GuardNextOp)
	}
	if checkCanary && !canaryOK {
		return nil, fmt.Errorf("%w: canary page EG +0x%x..+0x%x has %d non-zero bytes (must be 0)",
			ErrBinGuard, opts.CanaryOff, opts.CanarySize, canaryNZ)
	}

	var crcInsns map[string]int
	if usedLen > 0 {
		if m := CountARM64CRC32Insns(cave[:usedLen]); len(m) > 0 {
			crcInsns = m
		}
	}

	manifestChecked := opts.Manifest != nil
	manifestOK := false
	if opts.Manifest != nil {
		manifestOK = true
		// If patched and no --stub was provided, also check whether embedded Cave #0 stub matches manifest!
		if hookWord == Z8V312HookPatchOp && len(opts.Stub) == 0 && opts.Manifest.StubSize <= len(cave) {
			emb := cave[:opts.Manifest.StubSize]
			tailZero := true
			for _, b := range cave[opts.Manifest.StubSize:] {
				if b != 0 {
					tailZero = false
					break
				}
			}
			if tailZero && crc32.ChecksumIEEE(emb) == opts.Manifest.StubCRC32 {
				state = "already-patched"
			}
		}
	}

	pkgSum := sha256.Sum256(raw)
	return &Z8BinInspectReport{
		Schema:          "nknopen.z8.inspect_bin.v1",
		Path:            opts.FirmwarePath,
		PackageBytes:    len(raw),
		PackageSHA256:   hex.EncodeToString(pkgSum[:]),
		OuterContextHex: outerCtx,
		OuterContextOK:  outerCtxOK,
		KeySource:       key.Source,
		AuthSource:      authSrc,
		AuthSavedTo:     savedTo,
		OuterSHA1OK:     true,
		BodyCRC16Hex:    fmt.Sprintf("0x%04x", bodyCRC),
		BodyCRC16OK:     bodyCRCOK,
		AllModuleCRCsOK: allModCRCsOK,
		WhitelistOK:     whitelistOK,
		ModuleCount:     len(mods),
		Modules:         modInfos,
		EG: Z8BinEGDeepInfo{
			Z8EGInspection: fwunpack.Z8EGInspection{
				ModuleName:        egMod.Name,
				EGLength:          len(eg),
				RuntimeIdentity:   rtIdent,
				TrailerIdentity:   trIdent,
				PublicVersion:     pubVer,
				HookWord:          hookWord,
				HookWordHex:       fmt.Sprintf("0x%08x", hookWord),
				Cave0NonZero:      caveNZ,
				CanonicalEGSHA256: canonSHA,
				State:             state,
			},
			GuardPrevWord:   prevW,
			GuardPrevHex:    fmt.Sprintf("0x%08x", prevW),
			GuardPrevOK:     prevOK,
			GuardNextWord:   nextW,
			GuardNextHex:    fmt.Sprintf("0x%08x", nextW),
			GuardNextOK:     nextOK,
			CanaryChecked:   checkCanary,
			CanaryNonZero:   canaryNZ,
			CanaryOK:        canaryOK,
			Cave0UsedBytes:  usedLen,
			Cave0CRC32Hex:   fmt.Sprintf("0x%08x", caveCRC),
			Cave0SHA256:     hex.EncodeToString(caveSum[:]),
			Cave0CRC32Insns: crcInsns,
			ManifestChecked: manifestChecked,
			ManifestOK:      manifestOK,
		},
		Manifest: opts.Manifest,
	}, nil
}

// PatchZ8Bin applies surgical Cave #0 ml_stub patching or stock reversion to an
// official Nikon Z 8 v3.12 package, validating any supplied ml_stub.txt manifest
// before delegating to fwunpack.PatchOrRevertZ8V312 (ensuring 100% byte-for-byte
// parity with firmware/nknmod/patch_z8_bin.py).
func PatchZ8Bin(raw []byte, opts Z8PatchBinOptions) ([]byte, *Z8PatchBinReport, error) {
	if opts.Manifest != nil {
		if opts.Revert {
			return nil, nil, fmt.Errorf("%w: --manifest cannot be used with --revert", fwunpack.ErrPatchRejected)
		}
		if err := ValidateStubManifest(opts.Manifest, opts.Stub); err != nil {
			return nil, nil, err
		}
	}
	outRaw, baseRep, err := fwunpack.PatchOrRevertZ8V312(raw, opts.Z8PatchOptions)
	if err != nil {
		return nil, nil, err
	}
	rep := &Z8PatchBinReport{
		Z8PatchReport:    *baseRep,
		ManifestVerified: opts.Manifest != nil,
		ManifestPath:     opts.ManifestPath,
		// Canonical Z8V312CanonicalEGSHA256 hashes GUARD_PREV, GUARD_NEXT, and the
		// full 0x401C0000 canary page verbatim outside the 6 surgical windows.
		GuardsOK: true,
		CanaryOK: true,
	}
	if len(opts.Stub) > 0 {
		rep.StubCRC32Hex = fmt.Sprintf("0x%08x", crc32.ChecksumIEEE(opts.Stub))
		if m := CountARM64CRC32Insns(opts.Stub); len(m) > 0 {
			rep.StubCRC32Insns = m
		}
	}
	return outRaw, rep, nil
}

// VerifyZ8Bin independently verifies a patched or stock Z 8 v3.12 package,
// optionally validating a supplied ml_stub.txt manifest first.
func VerifyZ8Bin(patchedRaw, baselineRaw, stub []byte, manifest *StubManifest, patchedPath, explicitKeyPath string, authOpts fwunpack.AuthOptions) (*fwunpack.Z8VerifyReport, error) {
	if manifest != nil {
		if err := ValidateStubManifest(manifest, stub); err != nil {
			return nil, err
		}
	}
	return fwunpack.VerifyZ8V312(patchedRaw, baselineRaw, stub, patchedPath, explicitKeyPath, authOpts)
}

// PatchZ8BinWithLayout performs surgical patching/reversion on an arbitrary
// Z8PackageLayout (used by internal/z8 unit tests for synthetic fixtures).
func PatchZ8BinWithLayout(layout fwunpack.Z8PackageLayout, raw []byte, opts Z8PatchBinOptions) ([]byte, *Z8PatchBinReport, error) {
	if opts.KeepVersion && strings.TrimSpace(opts.Version) != "" {
		return nil, nil, fmt.Errorf("%w: --version and --keep-version are mutually exclusive", fwunpack.ErrPatchRejected)
	}
	if opts.Revert && (len(opts.Stub) > 0 || opts.Manifest != nil) {
		return nil, nil, fmt.Errorf("%w: --stub/--manifest cannot be used with --revert", fwunpack.ErrPatchRejected)
	}
	if !opts.Revert && len(opts.Stub) == 0 {
		return nil, nil, fmt.Errorf("%w: --stub is required in patch mode", fwunpack.ErrPatchRejected)
	}
	if opts.Manifest != nil {
		if err := ValidateStubManifest(opts.Manifest, opts.Stub); err != nil {
			return nil, nil, err
		}
	}

	inInspect, err := InspectZ8BinWithLayout(layout, raw, Z8InspectBinOptions{
		FirmwarePath: opts.FirmwarePath,
		KeyPath:      opts.KeyPath,
		Stub:         opts.Stub,
		Manifest:     opts.Manifest,
		Auth:         opts.Auth,
		CanaryOff:    opts.CanaryOff,
		CanarySize:   opts.CanarySize,
	})
	if err != nil {
		return nil, nil, err
	}

	key, plain, mods, err := fwunpack.ResolveZ8TablesAndDecryptWithOptions(raw, opts.FirmwarePath, opts.KeyPath, opts.Auth.Volatile)
	if err != nil {
		return nil, nil, err
	}
	inBody := plain[z8BinHeaderSize:]
	k8, authSrc, savedTo, err := fwunpack.ResolveZ8AuthAppend(raw, inBody, opts.Auth)
	if err != nil {
		return nil, nil, err
	}

	inVer := inInspect.EG.RuntimeIdentity[:5]
	inTag := inInspect.EG.RuntimeIdentity[6:8]
	verArg := strings.TrimSpace(opts.Version)
	tagArg := strings.TrimSpace(opts.Tag)

	var mode, outVer, outTag string
	if opts.Revert {
		mode = "revert"
		switch {
		case opts.KeepVersion:
			if err := fwunpack.ValidateZ8Version(inVer); err != nil {
				return nil, nil, err
			}
			outVer, outTag = inVer, inTag
		case verArg != "":
			if err := fwunpack.ValidateZ8Version(verArg); err != nil {
				return nil, nil, err
			}
			outVer, outTag = verArg, "s0"
		default:
			outVer, outTag = "03.12", "00"
		}
		if tagArg != "" {
			if err := fwunpack.ValidateZ8Tag(tagArg); err != nil {
				return nil, nil, err
			}
			outTag = tagArg
		}
	} else {
		switch inInspect.EG.State {
		case "stock-ready":
			mode = "patch"
		case "patched-different-stub", "already-patched":
			if !opts.Upgrade {
				return nil, nil, fmt.Errorf("%w: input EG is already hooked (%s); pass --upgrade to replace the Cave #0 stub",
					fwunpack.ErrPatchRejected, inInspect.EG.State)
			}
			mode = "upgrade"
		default:
			return nil, nil, fmt.Errorf("%w: unsupported EG state %q", fwunpack.ErrPatchRejected, inInspect.EG.State)
		}
		switch {
		case opts.KeepVersion:
			if err := fwunpack.ValidateZ8Version(inVer); err != nil {
				return nil, nil, err
			}
			outVer, outTag = inVer, inTag
		case verArg != "":
			if err := fwunpack.ValidateZ8Version(verArg); err != nil {
				return nil, nil, err
			}
			outVer, outTag = verArg, "m0"
		default:
			return nil, nil, fmt.Errorf("%w: specify --version NN.NN (e.g. 03.13) or --keep-version", fwunpack.ErrPatchRejected)
		}
		if tagArg != "" {
			if err := fwunpack.ValidateZ8Tag(tagArg); err != nil {
				return nil, nil, err
			}
			outTag = tagArg
		}
	}

	pubWords, err := fwunpack.EncodePublicVersionWords(outVer)
	if err != nil {
		return nil, nil, err
	}
	outIdent := outVer + "." + outTag
	outModName := fwunpack.FormatEGModuleName(outVer, outTag)

	outBody := make([]byte, len(inBody))
	copy(outBody, inBody)
	egDirNameOff := z8BinDirOffset + 16 + layout.EGIndex*32
	clear(outBody[egDirNameOff : egDirNameOff+16])
	copy(outBody[egDirNameOff:egDirNameOff+16], outModName)

	egMod := mods[layout.EGIndex]
	outEG := outBody[int(egMod.Offset) : int(egMod.Offset)+int(egMod.Length)]
	clear(outEG[layout.Cave0Off : layout.Cave0Off+layout.Cave0Limit])
	if opts.Revert {
		binary.LittleEndian.PutUint32(outEG[layout.HookOff:layout.HookOff+4], Z8V312HookStockOp)
	} else {
		copy(outEG[layout.Cave0Off:layout.Cave0Off+layout.Cave0Limit], opts.Stub)
		binary.LittleEndian.PutUint32(outEG[layout.HookOff:layout.HookOff+4], Z8V312HookPatchOp)
	}
	copy(outEG[layout.PubVerOff:layout.PubVerOff+12], pubWords[:])
	copy(outEG[layout.RuntimeIDOff:layout.RuntimeIDOff+8], outIdent)
	copy(outEG[len(outEG)-fwunpack.Z8V312TrailerBackOff:len(outEG)-3], outIdent)

	egCRC := sappimg.CRC16XMODEM(outEG[:len(outEG)-2])
	binary.BigEndian.PutUint16(outEG[len(outEG)-2:], egCRC)

	bodyCRC := sappimg.CRC16XMODEM(outBody[:len(outBody)-z8BinTrailerSize])
	binary.BigEndian.PutUint16(outBody[len(outBody)-z8BinTrailerSize:len(outBody)-z8BinTrailerSize+2], bodyCRC)
	clear(outBody[len(outBody)-z8BinTrailerSize+2:])

	outPlain := make([]byte, len(raw))
	outerDigest := fwunpack.ComputeOuterSHA1(outBody, k8)
	copy(outPlain[0:sha1.Size], outerDigest[:])
	copy(outPlain[sha1.Size:z8BinHeaderSize], raw[sha1.Size:z8BinHeaderSize])
	copy(outPlain[z8BinHeaderSize:], outBody)

	outRaw, err := fwunpack.EncryptLegacy(outPlain, key)
	if err != nil {
		return nil, nil, err
	}

	// Mandatory round-trip inspect verification.
	var expectStub []byte
	if !opts.Revert {
		expectStub = opts.Stub
	}
	postInspect, err := InspectZ8BinWithLayout(layout, outRaw, Z8InspectBinOptions{
		KeyPath:    opts.KeyPath,
		Stub:       expectStub,
		Manifest:   opts.Manifest,
		Auth:       opts.Auth,
		CanaryOff:  opts.CanaryOff,
		CanarySize: opts.CanarySize,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("post-patch round-trip inspect failed: %w", err)
	}
	if opts.Revert && postInspect.EG.HookWord != Z8V312HookStockOp {
		return nil, nil, fmt.Errorf("%w: post-revert hook mismatch (%s)", fwunpack.ErrPatchRejected, postInspect.EG.HookWordHex)
	}
	if !opts.Revert && postInspect.EG.State != "already-patched" {
		return nil, nil, fmt.Errorf("%w: post-patch EG state %q != already-patched", fwunpack.ErrPatchRejected, postInspect.EG.State)
	}

	untouched := make([]string, 0, len(mods)-1)
	for i, m := range mods {
		if i != layout.EGIndex {
			untouched = append(untouched, m.Name)
		}
	}

	rep := &Z8PatchBinReport{
		Z8PatchReport: fwunpack.Z8PatchReport{
			Mode:             mode,
			InputIdentity:    inInspect.EG.RuntimeIdentity,
			OutputIdentity:   outIdent,
			InputModuleName:  inInspect.EG.ModuleName,
			OutputModuleName: outModName,
			StubLength:       len(opts.Stub),
			KeySource:        key.Source,
			AuthSource:       authSrc,
			AuthSavedTo:      savedTo,
			EGCRC16Hex:       fmt.Sprintf("0x%04x", egCRC),
			BodyCRC16Hex:     fmt.Sprintf("0x%04x", bodyCRC),
			Verify: fwunpack.Z8VerifyReport{
				PackageBytes:       len(outRaw),
				KeySource:          key.Source,
				AuthSource:         authSrc,
				AuthSavedTo:        savedTo,
				OuterSHA1OK:        true,
				BodyCRC16OK:        true,
				AllModuleCRCsOK:    true,
				WhitelistOK:        true,
				EG:                 postInspect.EG.Z8EGInspection,
				BaselineCompared:   true,
				OuterContextMatch:  true,
				UntouchedModulesOK: true,
				UntouchedModules:   untouched,
				UnexpectedEGDiffs:  0,
				BaselineIdentity:   inInspect.EG.RuntimeIdentity,
				BaselineModuleName: inInspect.EG.ModuleName,
			},
		},
		ManifestVerified: opts.Manifest != nil,
		ManifestPath:     opts.ManifestPath,
		GuardsOK:         postInspect.EG.GuardPrevOK && postInspect.EG.GuardNextOK,
		CanaryOK:         postInspect.EG.CanaryOK,
	}
	if len(opts.Stub) > 0 {
		rep.StubCRC32Hex = fmt.Sprintf("0x%08x", crc32.ChecksumIEEE(opts.Stub))
		if m := CountARM64CRC32Insns(opts.Stub); len(m) > 0 {
			rep.StubCRC32Insns = m
		}
	}
	return outRaw, rep, nil
}

// PrintZ8BinInspectReport formats a human-readable deep inspection report to w.
func PrintZ8BinInspectReport(w io.Writer, rep *Z8BinInspectReport) {
	if w == nil || rep == nil {
		return
	}
	title := rep.Path
	if title == "" {
		title = "<buffer>"
	}
	fmt.Fprintf(w, "INSPECT OK: %s (%d B)\n", title, rep.PackageBytes)
	fmt.Fprintf(w, "  Package SHA-256 : %s\n", rep.PackageSHA256)
	fmt.Fprintf(w, "  Outer Context   : %s (whitelist=%v)\n", rep.OuterContextHex, rep.OuterContextOK)
	fmt.Fprintf(w, "  XOR Key         : %s\n", rep.KeySource)
	fmt.Fprintf(w, "  Outer SHA-1     : verified (%s)\n", rep.AuthSource)
	if rep.AuthSavedTo != "" {
		fmt.Fprintf(w, "  Auth Cached     : %s (mode 0600)\n", rep.AuthSavedTo)
	}
	fmt.Fprintf(w, "  Body CRC-16     : %s (ok=%v, all_modules_crc_ok=%v, whitelist_ok=%v)\n",
		rep.BodyCRC16Hex, rep.BodyCRC16OK, rep.AllModuleCRCsOK, rep.WhitelistOK)
	fmt.Fprintf(w, "  Modules (%d):\n", rep.ModuleCount)
	for _, m := range rep.Modules {
		role := "untouched"
		if m.IsEG {
			role = "EG(sec2)"
		}
		fmt.Fprintf(w, "    [%d] %-16s off=%8d len=%8d crc16=%s(ok=%v) wl=%v [%s] sha256=%s\n",
			m.Index, m.Name, m.Offset, m.Length, m.CRC16Hex, m.CRC16OK, m.WhitelistOK, role, m.SHA256[:16]+"...")
	}
	eg := rep.EG
	fmt.Fprintf(w, "  EG Identity     : %s (public %s, trailer %s, dir %s)\n",
		eg.RuntimeIdentity, eg.PublicVersion, eg.TrailerIdentity, eg.ModuleName)
	fmt.Fprintf(w, "  EG Canonical    : %s (whitelist PASS)\n", eg.CanonicalEGSHA256)
	fmt.Fprintf(w, "  EG State        : %s (hook %s)\n", eg.State, eg.HookWordHex)
	fmt.Fprintf(w, "  EG Guards       : PREV=%s(ok=%v) NEXT=%s(ok=%v)\n",
		eg.GuardPrevHex, eg.GuardPrevOK, eg.GuardNextHex, eg.GuardNextOK)
	if eg.CanaryChecked {
		fmt.Fprintf(w, "  EG Canary 4 KiB : nonzero=%d B (ok=%v)\n", eg.CanaryNonZero, eg.CanaryOK)
	}
	fmt.Fprintf(w, "  EG Cave #0      : nonzero=%d B, used=%d B, crc32=%s\n",
		eg.Cave0NonZero, eg.Cave0UsedBytes, eg.Cave0CRC32Hex)
	if len(eg.Cave0CRC32Insns) > 0 {
		keys := make([]string, 0, len(eg.Cave0CRC32Insns))
		for k := range eg.Cave0CRC32Insns {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, eg.Cave0CRC32Insns[k]))
		}
		fmt.Fprintf(w, "  FEAT_CRC32 Ops  : %s\n", strings.Join(parts, ", "))
	}
	if rep.Manifest != nil {
		fmt.Fprintf(w, "  Stub Manifest   : %s (MODEL=%s %s, size=%d B, crc32=%s, verified=%v)\n",
			rep.Manifest.StubFile, rep.Manifest.Model, rep.Manifest.FWVer, rep.Manifest.StubSize, rep.Manifest.StubCRCHex, eg.ManifestOK)
	}
}
