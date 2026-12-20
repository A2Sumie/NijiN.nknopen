// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// Pure-Go Nikon Z 8 (v3.12 / EX2070 / SC2007) Wave-4 Memory Card Stager &
// Integrity Verifier. Stages ALL NKNMOD files under a single parent folder
// <card>/NKNMOD/ so the card root stays spotless (only DCIM/, NIKON/, NKNMOD/,
// plus opt-in SAPP ML_STUB.BIN/.TXT when --include-stub is passed):
//   - \NKNMOD\         : NKNMOD.BIN, NKNPROBE.BIN, NKNACM.BIN ("NKNM" v1 + CRC-32),
//                        optional NKNBOOT.CFG ("NKNB" v1 64 B + CRC-32),
//                        optional NKNMOD.CFG ("NKNC" v1 + optional "NKX2" TLV)
//   - \NKNMOD\NKNEXT\  : *.NKX extensions (CBRS v1.1/v2, NPUP, SCOP, POSE, FPRI, SEYE)
//   - \NKNMOD\LOG\     : *.ZLG cinema video log curves ("NZLG" v1 2048 B + CRC-32)
//   - \NKNMOD\LUT\     : *.ZLT hardware film & signature LUTs (6 Signature + 51 Film = 57 <= 64; "ZLT1" v1 1024 B + CRC-32 + HW bounds)
//   - \NKNMOD\NKNMDL\  : *.ZMD / raw *.BIN AF models (HARD-REFUSES Slot 5 / 760 / 0x02F8)
//   - \NKNMOD\FACE\    : optional FACES.DB ("NFDB" v1 6,464 B + dual CRC-32)
//   - \NKNMOD\PROF\    : Quick Profiles (*.CFG, "NKNC" + optional "NKX2")
//   - \NKNMOD\GYRO\    : *.GCSV v1.3 / *.BIM ("CBIM" v1) telemetry logs (verified in audit)
//   - VerifyCard auto-detects BOTH unified (\NKNMOD\) and legacy card-root layouts.
//
// Safety invariants:
//   1. Pre-validates every file in RAM before touching the destination card.
//   2. Atomic same-directory temp write + fsync + rename + full readback CRC-32 verify.
//   3. Never deletes or modifies DCIM/, NIKON/, or existing user media files.
//   4. Unconditional IPU Slot-5 (760 / 0x02F8 AE/AWB/ADL) hard lockout.
package z8

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Frozen Z 8 v3.12 card layout & scanner capacity constants.
const (
	ZLGMagic          uint32 = 0x474C5A4E // "NZLG" LE
	ZLGVersion        uint32 = 1
	ZLGFileSize              = 2048
	ZLGMaxFiles              = 30
	ZLTMaxFiles              = 64
	NKNExtMaxEntries         = 16
	NKNExtFilenameMax        = 15
	NKNMdlMaxFiles           = 32
	NKDRManifestMagic uint32 = 0x52444B4E // "NKDR" LE (Route-1 drop-in MANIFEST.BIN)
	NKRMRemapMagic    uint32 = 0x4D524B4E // "NKRM" LE (Route-1 drop-in REMAP.BIN)
	NKDRABIVer        uint16 = 1
	NKDRManifestSize         = 256
	NKRMRemapSize            = 256
	NKDRCRCOff               = 0xFC
	NKDRFlagHasRemap  uint32 = 1 << 2
	NKDRMaxDirs              = 16
	MLStubMaxBytes           = 4096
	CardParentDir            = "NKNMOD"
)

// CardWaveDirs lists the NKNMOD subdirectories created inside <card>/NKNMOD/ during staging.
var CardWaveDirs = []string{"NKNEXT", "NKNMDL", "LOG", "LUT", "PROF", "FACE", "GYRO", "SND"}

// SignatureLUTNames lists the 6 canonical custom Signature LUTs (dist/signature-luts/zlt/).
var SignatureLUTNames = []string{
	"01DAILY.ZLT",
	"02SILK.ZLT",
	"03URBAN.ZLT",
	"04ALPIN.ZLT",
	"05INDR.ZLT",
	"06ACTN.ZLT",
}

var legacyRootNKNModNames = []string{
	"NKNMOD.BIN", "NKNPROBE.BIN", "NKNACM.BIN", "NKNBOOT.CFG", "NKNMOD.CFG", "NKNSTAR.CFG",
	"NKNMOD.LOG", "NKNDIAG.BIN", "NKNJOB.BIN", "NKNRES.BIN",
	"NKNEXT", "NKNMDL", "NKNLOG", "NKNLUT", "NKNCFG", "NKNGYRO", "NKNSND",
}

var protectedUserDirs = map[string]bool{
	"DCIM":  true,
	"NIKON": true,
}

var protectedUserExts = map[string]bool{
	".NEF":  true,
	".NRW":  true,
	".JPG":  true,
	".JPEG": true,
	".HIF":  true,
	".HEIF": true,
	".MOV":  true,
	".MP4":  true,
	".WAV":  true,
	".NDF":  true,
	".XMP":  true,
}

// CardFileCheck records validation and readback verification status for one card file.
type CardFileCheck struct {
	RelPath          string         `json:"rel_path"`
	Category         string         `json:"category"`
	Kind             string         `json:"kind"`
	Size             int            `json:"size"`
	Valid            bool           `json:"valid"`
	CRC32Hex         string         `json:"crc32_hex,omitempty"`
	DisplayName      string         `json:"display_name,omitempty"`
	Slot5Blocked     bool           `json:"slot5_blocked,omitempty"`
	ReadbackVerified bool           `json:"readback_verified,omitempty"`
	Meta             map[string]any `json:"meta,omitempty"`
	Warnings         []string       `json:"warnings,omitempty"`
	Errors           []string       `json:"errors,omitempty"`
}

// CardStageSummary aggregates counts and byte totals across categories.
type CardStageSummary struct {
	TotalFiles           int              `json:"total_files"`
	TotalBytes           int64            `json:"total_bytes"`
	CategoryCounts       map[string]int   `json:"category_counts"`
	CategoryBytes        map[string]int64 `json:"category_bytes"`
	WarningsCount        int              `json:"warnings_count"`
	ErrorsCount          int              `json:"errors_count"`
	Slot5ViolationsCount int              `json:"slot5_violations_count"`
}

// CardStageReport holds the full structured result of StageCard or VerifyCard.
type CardStageReport struct {
	Mode            string           `json:"mode"`             // "stage" or "verify"
	Layout          string           `json:"layout,omitempty"` // "unified" (\NKNMOD\) or "legacy" (root)
	Dest            string           `json:"dest"`
	OK              bool             `json:"ok"`
	DryRun          bool             `json:"dry_run"`
	Summary         CardStageSummary `json:"summary"`
	Slot5Violations []string         `json:"slot5_violations,omitempty"`
	Warnings        []string         `json:"warnings,omitempty"`
	Errors          []string         `json:"errors,omitempty"`
	Files           []CardFileCheck  `json:"files"`
}

// CardStageOptions configures StageCard.
type CardStageOptions struct {
	DistDir          string
	BootOrder        string // optional: sd-first|cfe-first|cf-first|sd-only|cfe-only|cf-only
	BootSeq          uint32 // monotonic NKNBOOT.CFG counter (0 defaults to 1)
	BootCustomPath   string // optional A:\... or B:\... custom path
	IncludeStub      bool   // stage ML_STUB.BIN + ML_STUB.TXT
	IncludeExt       bool   // stage \NKNEXT\*.NKX
	IncludePresets   bool   // stage \NKNMOD\LOG\*.ZLG & \NKNMOD\LUT\*.ZLT (Film + Signature LUTs)
	IncludeModels    bool   // stage \NKNMOD\NKNMDL\*.ZMD / *.BIN
	IncludeFacesPath string // optional FACES.DB path to validate and stage to \NKNMOD\FACE\FACES.DB
	ExtDir           string // explicit override directory for *.NKX
	LogDir           string // explicit override directory for *.ZLG
	LutDir           string // explicit override directory for Film *.ZLT (Signature LUTs auto-merged unless NoSignatureLuts)
	SignatureLutDir  string // explicit override directory for custom Signature *.ZLT (default: auto-discover dist/signature-luts/zlt)
	NoSignatureLuts  bool   // opt out of auto-discovered custom Signature LUTs (01DAILY..06ACTN.ZLT)
	ModelsDir         string   // explicit override directory for *.ZMD/*.BIN and Route-1 drop-in subdirs
	DisableModules    []string // optional NKX2_TAG_MOD_MASK (0x001C) module slugs/aliases to disable in NKNMOD.CFG
	EnableModules     []string // optional NKX2_TAG_MOD_MASK (0x001C) module slugs/aliases to re-enable (e.g. with DisableAllModules)
	DisableAllModules bool     // optional: start NKNMOD.CFG module mask at 0x0 (only core + EnableModules active)
	DryRun            bool
	Progress          io.Writer
}

// ParseCardBootOrder accepts both nknopen (cfe-first/cfe-only) and
// stage_z8_card.py (cf-first/cf-only) media boot-order tokens.
func ParseCardBootOrder(s string) (NKNBootOrder, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sd-first", "sd_first":
		return NKNBootSDFirst, nil
	case "cfe-first", "cfe_first", "cf-first", "cf_first":
		return NKNBootCFEFirst, nil
	case "sd-only", "sd_only":
		return NKNBootSDOnly, nil
	case "cfe-only", "cfe_only", "cf-only", "cf_only":
		return NKNBootCFEOnly, nil
	default:
		return 0, fmt.Errorf("invalid --boot-order %q (want sd-first|cfe-first|sd-only|cfe-only)", s)
	}
}

// isProtectedCardRelPath enforces the hard safety guard: staging must NEVER
// write into DCIM/, NIKON/, escape the card root, or touch user media files.
func isProtectedCardRelPath(rel string) bool {
	if rel == "" || filepath.IsAbs(rel) {
		return true
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return true
	}
	parts := strings.Split(clean, string(filepath.Separator))
	if len(parts) > 0 && protectedUserDirs[strings.ToUpper(parts[0])] {
		return true
	}
	ext := strings.ToUpper(filepath.Ext(clean))
	return protectedUserExts[ext]
}

func stripStarDisplayName(raw string) (string, bool) {
	s := strings.TrimLeft(raw, " ")
	starred := false
	if strings.HasPrefix(s, "*") {
		starred = true
		s = strings.TrimLeft(s, "* ")
	}
	return strings.TrimSpace(s), starred
}

func findEntryCI(dir, targetName string) (string, bool) {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return "", false
	}
	direct := filepath.Join(dir, targetName)
	if _, err := os.Stat(direct); err == nil {
		return direct, true
	}
	dents, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	want := strings.ToLower(targetName)
	names := make([]string, 0, len(dents))
	for _, de := range dents {
		n := de.Name()
		if n == "" || strings.HasPrefix(n, ".") {
			continue
		}
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		return strings.ToUpper(names[i]) < strings.ToUpper(names[j])
	})
	for _, n := range names {
		if strings.ToLower(n) == want {
			return filepath.Join(dir, n), true
		}
	}
	return "", false
}

func listFilesByExtCI(dir string, exts ...string) []string {
	dents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	want := make(map[string]bool, len(exts))
	for _, e := range exts {
		want[strings.ToLower(e)] = true
	}
	var out []string
	for _, de := range dents {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		if want[strings.ToLower(filepath.Ext(name))] {
			out = append(out, filepath.Join(dir, name))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		bi, bj := filepath.Base(out[i]), filepath.Base(out[j])
		ui, uj := strings.ToUpper(bi), strings.ToUpper(bj)
		if ui != uj {
			return ui < uj
		}
		return bi < bj
	})
	return out
}

func discoverCardSubdir(candidates []string, exts ...string) string {
	for _, d := range candidates {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			if len(listFilesByExtCI(d, exts...)) > 0 {
				return d
			}
		}
	}
	return ""
}

func cardFilenameIsSlot5(filename string) bool {
	stem := afmStemUpper(filename)
	if stem == "" {
		return false
	}
	return afmHasTok(stem, "760", 1) ||
		afmHasTok(stem, "02F8", 2) ||
		afmHasTok(stem, "2F8", 2) ||
		afmHasTok(stem, "SCN", 0) ||
		afmHasTok(stem, "SCENE", 0) ||
		afmHasTok(stem, "S5", 2) ||
		afmHasTok(stem, "SLOT5", 2) ||
		afmHasTok(stem, "SLOT_5", 2) ||
		afmHasTok(stem, "SLOT-5", 2)
}

// ============================================================================
// Per-Format Validators
// ============================================================================

// ValidateNKNMCardFile validates an "NKNM" v1 binary (NKNMOD/NKNPROBE/NKNACM).
func ValidateNKNMCardFile(data []byte, relPath, expectedRole string) CardFileCheck {
	res := CardFileCheck{
		RelPath:  relPath,
		Category: "root",
		Kind:     "NKNM",
		Size:     len(data),
	}
	var expectVA uint64
	var maxPay uint32
	switch strings.ToUpper(expectedRole) {
	case "NKNMOD":
		expectVA = NKNModLoadVA
		maxPay = NKNModCodeWindowMax
	case "NKNPROBE":
		expectVA = NKNProbeLoadVA
		maxPay = NKNProbeMaxSize
	case "NKNACM":
		expectVA = NKNAcmLoadVA
		maxPay = NKNAcmMaxSize
	}

	info, err := ParseNKNContainer(data, expectVA, maxPay)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.CRC32Hex = info.ComputedCRC32Hex
	res.Meta = map[string]any{
		"version":      info.Header.Version,
		"flags":        info.Header.Flags,
		"load_va":      info.Header.LoadVAHex,
		"entry_off":    fmt.Sprintf("0x%x", info.Header.EntryOff),
		"payload_size": info.Header.PayloadSize,
		"build_tag":    info.Header.BuildTag,
	}
	if info.TrailingBytes > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("NKNM has %d trailing byte(s) beyond header + payload", info.TrailingBytes))
	}
	res.Errors = append(res.Errors, info.Errors...)
	if base := filepath.Base(relPath); len(base) > NKNExtFilenameMax {
		res.Warnings = append(res.Warnings, fmt.Sprintf("NKNM filename %q exceeds firmware %d-char limit", base, NKNExtFilenameMax))
	}
	res.Valid = len(res.Errors) == 0
	return res
}

func parseMLStubTxt(txtData []byte) (map[string]string, []string) {
	kv := make(map[string]string)
	var errs []string
	for i, b := range txtData {
		if b > 0x7F {
			return kv, []string{fmt.Sprintf("ML_STUB.TXT contains non-ASCII byte 0x%02x at offset %d", b, i)}
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(txtData), "\r\n", "\n"), "\n")
	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			errs = append(errs, fmt.Sprintf("ML_STUB.TXT line %d missing '=': %q", idx+1, line))
			continue
		}
		k := strings.ToUpper(strings.TrimSpace(line[:eq]))
		v := strings.TrimSpace(line[eq+1:])
		kv[k] = v
	}
	return kv, errs
}

// ValidateMLStubCardFiles validates Cave #0 ML_STUB.BIN and optional ML_STUB.TXT manifest.
func ValidateMLStubCardFiles(binData, txtData []byte, binRel, txtRel string, requireTxt bool) (CardFileCheck, *CardFileCheck) {
	binCRC := crc32.ChecksumIEEE(binData)
	binRes := CardFileCheck{
		RelPath:  binRel,
		Category: "root",
		Kind:     "ML_STUB",
		Size:     len(binData),
		CRC32Hex: fmt.Sprintf("0x%08x", binCRC),
	}
	if len(binData) < 4 || len(binData) > MLStubMaxBytes || (len(binData)&3) != 0 {
		binRes.Errors = append(binRes.Errors,
			fmt.Sprintf("ML_STUB.BIN size %d B invalid (want 4..%d B, 4-byte aligned)", len(binData), MLStubMaxBytes))
	}
	if txtData == nil {
		if requireTxt {
			binRes.Errors = append(binRes.Errors, "Missing ML_STUB.TXT manifest required to verify ML_STUB.BIN CRC-32")
		} else {
			binRes.Warnings = append(binRes.Warnings, "ML_STUB.TXT absent; ML_STUB.BIN size checked but manifest CRC not cross-checked")
		}
		binRes.Valid = len(binRes.Errors) == 0
		return binRes, nil
	}

	txtRes := &CardFileCheck{
		RelPath:  txtRel,
		Category: "root",
		Kind:     "ML_STUB_TXT",
		Size:     len(txtData),
		CRC32Hex: fmt.Sprintf("0x%08x", crc32.ChecksumIEEE(txtData)),
		Meta:     map[string]any{},
	}
	kv, perrs := parseMLStubTxt(txtData)
	txtRes.Errors = append(txtRes.Errors, perrs...)

	if kv["NKNSTUB"] != "1" {
		txtRes.Errors = append(txtRes.Errors, fmt.Sprintf("ML_STUB.TXT NKNSTUB=%q (want \"1\")", kv["NKNSTUB"]))
	}
	if strings.ToUpper(kv["MODEL"]) != "Z8" {
		txtRes.Errors = append(txtRes.Errors, fmt.Sprintf("ML_STUB.TXT MODEL=%q (want \"Z8\")", kv["MODEL"]))
	}
	if szStr, ok := kv["STUB_SIZE"]; !ok {
		txtRes.Errors = append(txtRes.Errors, "ML_STUB.TXT missing STUB_SIZE")
	} else {
		wantSz, serr := strconv.ParseUint(szStr, 0, 64)
		if serr != nil {
			txtRes.Errors = append(txtRes.Errors, fmt.Sprintf("ML_STUB.TXT invalid STUB_SIZE=%q", szStr))
		} else if int(wantSz) != len(binData) {
			msg := fmt.Sprintf("ML_STUB.BIN size %d B != ML_STUB.TXT STUB_SIZE=%d", len(binData), wantSz)
			binRes.Errors = append(binRes.Errors, msg)
			txtRes.Errors = append(txtRes.Errors, msg)
		}
	}
	if crcStr, ok := kv["STUB_CRC32"]; !ok {
		txtRes.Errors = append(txtRes.Errors, "ML_STUB.TXT missing STUB_CRC32")
	} else {
		wantCRC, cerr := strconv.ParseUint(crcStr, 0, 32)
		if cerr != nil {
			txtRes.Errors = append(txtRes.Errors, fmt.Sprintf("ML_STUB.TXT invalid STUB_CRC32=%q", crcStr))
		} else {
			txtRes.Meta["stub_crc32"] = fmt.Sprintf("0x%08x", wantCRC)
			if uint32(wantCRC) != binCRC {
				msg := fmt.Sprintf("ML_STUB.BIN CRC-32 0x%08x != ML_STUB.TXT STUB_CRC32=0x%08x", binCRC, uint32(wantCRC))
				binRes.Errors = append(binRes.Errors, msg)
				txtRes.Errors = append(txtRes.Errors, msg)
			}
		}
	}

	binRes.Valid = len(binRes.Errors) == 0
	txtRes.Valid = len(txtRes.Errors) == 0
	return binRes, txtRes
}

// ValidateNKNBootCardFile validates a 64-byte "NKNB" v1 NKNBOOT.CFG image.
func ValidateNKNBootCardFile(data []byte, relPath string) CardFileCheck {
	res := CardFileCheck{
		RelPath:  relPath,
		Category: "root",
		Kind:     "NKNB",
		Size:     len(data),
	}
	cfg, err := ParseNKNBootCfg(data)
	if err != nil {
		if len(data) == NKNBootSize {
			res.CRC32Hex = fmt.Sprintf("0x%08x", crc32.ChecksumIEEE(data[:NKNBootCRCLen]))
		}
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.CRC32Hex = cfg.CRC32Hex
	res.Meta = map[string]any{
		"version":         cfg.Version,
		"boot_order":      cfg.BootOrder,
		"boot_order_name": cfg.BootOrderName,
		"flags":           cfg.Flags,
		"seq":             cfg.Seq,
		"custom_path":     cfg.CustomPath,
	}
	if base := filepath.Base(relPath); len(base) > NKNExtFilenameMax {
		res.Warnings = append(res.Warnings, fmt.Sprintf("NKNBOOT filename %q exceeds firmware %d-char limit", base, NKNExtFilenameMax))
	}
	res.Valid = true
	return res
}

// ValidateNKNCCardFile validates an "NKNC" v1 + optional "NKX2" v1 config/profile file.
func ValidateNKNCCardFile(data []byte, relPath, category string) CardFileCheck {
	res := CardFileCheck{
		RelPath:  relPath,
		Category: category,
		Kind:     "NKNC",
		Size:     len(data),
	}
	f, err := ParseNKNCFile(data)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.CRC32Hex = fmt.Sprintf("0x%08x", f.V1CRC32)
	res.Meta = map[string]any{
		"version":      f.Version,
		"body_len":     f.BodyLen,
		"has_nkx2":     f.HasNKX2,
		"profile_name": f.Ext.ProfileName,
		"ui_lang":      f.Ext.UILangName,
	}
	if f.HasNKX2 && !f.NKX2Valid {
		res.Errors = append(res.Errors, fmt.Sprintf("NKX2 trailer invalid: %s", f.NKX2Error))
	}
	if base := filepath.Base(relPath); len(base) > NKNExtFilenameMax {
		res.Warnings = append(res.Warnings, fmt.Sprintf("NKNC filename %q exceeds firmware %d-char limit", base, NKNExtFilenameMax))
	}
	res.Valid = len(res.Errors) == 0
	return res
}

// ValidateNKNXCardFile validates a 128-byte "NKNX" v1.0/v1.1 extension (\NKNEXT\*.NKX).
func ValidateNKNXCardFile(data []byte, relPath string) CardFileCheck {
	res := CardFileCheck{
		RelPath:  relPath,
		Category: "NKNEXT",
		Kind:     "NKNX",
		Size:     len(data),
	}
	rep, err := VerifyNKNExt(data)
	if rep != nil && rep.Info != nil {
		h := rep.Info.Header
		res.DisplayName = h.DisplayName
		res.CRC32Hex = rep.PayloadCRC32Hex
		res.Meta = map[string]any{
			"abi_ver":        h.ABIVer,
			"abi_profile":    rep.ABIProfile,
			"ext_id":         fmt.Sprintf("0x%08x", h.ExtID),
			"ext_id_ascii":   h.ExtIDASCII,
			"known_ext_name": rep.KnownExtName,
			"ext_kind":       h.ExtKind,
			"flags":          fmt.Sprintf("0x%08x", h.Flags),
			"min_host_caps":  fmt.Sprintf("0x%08x", h.MinHostCaps),
			"payload_size":   h.PayloadSize,
			"min_scratch_kb": h.MinScratchKB,
			"short_tag":      h.ShortTag,
			"version_str":    h.VersionStr,
			"header_crc32":   rep.HeaderCRC32Hex,
		}
		if rep.Info.TrailingBytes > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("NKNX has %d trailing byte(s)", rep.Info.TrailingBytes))
		}
		res.Errors = append(res.Errors, rep.Errors...)
	} else if err != nil {
		res.Errors = append(res.Errors, err.Error())
	}
	if base := filepath.Base(relPath); len(base) > NKNExtFilenameMax {
		res.Warnings = append(res.Warnings, fmt.Sprintf("NKNX filename %q exceeds firmware %d-char scanner limit", base, NKNExtFilenameMax))
	}
	res.Valid = len(res.Errors) == 0
	return res
}

// ValidateZLGCardFile validates a 2048-byte "NZLG" v1 cinema video log preset (\NKNLOG\*.ZLG).
func ValidateZLGCardFile(data []byte, relPath string) CardFileCheck {
	res := CardFileCheck{
		RelPath:  relPath,
		Category: "NKNLOG",
		Kind:     "NZLG",
		Size:     len(data),
	}
	if len(data) != ZLGFileSize {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLG invalid size %d B (want exact %d B)", len(data), ZLGFileSize))
		return res
	}
	le := binary.LittleEndian
	magic := le.Uint32(data[0x00:0x04])
	ver := le.Uint32(data[0x04:0x08])
	flags := le.Uint32(data[0x08:0x0C])
	storedCRC := le.Uint32(data[0x0C:0x10])
	calcCRC := crc32.ChecksumIEEE(data[0x10:])
	res.CRC32Hex = fmt.Sprintf("0x%08x", calcCRC)

	rawLabel := decodeCStrASCII(data[0x10:0x28])
	cleanLabel, starred := stripStarDisplayName(rawLabel)
	if cleanLabel == "" {
		cleanLabel = strings.TrimSuffix(filepath.Base(relPath), filepath.Ext(relPath))
	}
	mdtaTag := decodeCStrASCII(data[0x28:0x40])
	res.DisplayName = cleanLabel
	res.Meta = map[string]any{
		"version":  ver,
		"flags":    fmt.Sprintf("0x%08x", flags),
		"starred":  starred,
		"mdta_tag": mdtaTag,
	}

	if magic != ZLGMagic {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLG bad magic 0x%08x (%q), want 0x%08x (\"NZLG\")",
			magic, formatMagicASCII(magic), ZLGMagic))
	}
	if ver != ZLGVersion {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLG unsupported version %d, want %d", ver, ZLGVersion))
	}
	if calcCRC != storedCRC {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLG IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x", calcCRC, storedCRC))
	}

	var max15, max12 uint16
	for i := 0; i < 229; i++ {
		v15 := le.Uint16(data[0x60+i*2 : 0x62+i*2])
		if v15 > max15 {
			max15 = v15
		}
		v12 := le.Uint16(data[0x22C+i*2 : 0x22E+i*2])
		if v12 > max12 {
			max12 = v12
		}
	}
	if max15 > 32767 {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLG lut15 entry %d exceeds 15-bit ceiling 32767", max15))
	}
	if max12 > 4095 {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLG lut12 entry %d exceeds 12-bit ceiling 4095", max12))
	}
	if base := filepath.Base(relPath); len(base) > 14 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("ZLG filename %q exceeds firmware 14-char scanner limit", base))
	}
	res.Valid = len(res.Errors) == 0
	return res
}

// ValidateZLTCardFile validates a 1024-byte "ZLT1" v1 hardware film LUT (\NKNLUT\*.ZLT).
func ValidateZLTCardFile(data []byte, relPath string) CardFileCheck {
	res := CardFileCheck{
		RelPath:  relPath,
		Category: "NKNLUT",
		Kind:     "ZLT1",
		Size:     len(data),
	}
	z, err := ParseZLT(data)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.CRC32Hex = fmt.Sprintf("0x%08x", z.ComputedCRC32)
	cleanName, starred := stripStarDisplayName(decodeCStrASCII(data[0x10:0x28]))
	if cleanName == "" {
		cleanName = strings.TrimSuffix(filepath.Base(relPath), filepath.Ext(relPath))
	}
	res.DisplayName = cleanName
	res.Meta = map[string]any{
		"version":     z.Version,
		"flags":       fmt.Sprintf("0x%08x", z.Flags),
		"monochrome":  z.Monochrome,
		"has_m2_luma": z.HasM2Luma,
		"starred":     starred,
	}
	res.Errors = append(res.Errors, z.Errors...)

	// Enforce SC2007 CPXS [-512, 511] & CpxsYy [0, 2047] hardware register ceilings.
	minCpxs, maxCpxs := z.Cpxs[0], z.Cpxs[0]
	for _, v := range z.Cpxs {
		if v < minCpxs {
			minCpxs = v
		}
		if v > maxCpxs {
			maxCpxs = v
		}
	}
	if minCpxs < -512 || maxCpxs > 511 {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLT cpxs value out of SC2007 [-512, 511] range (min=%d, max=%d)", minCpxs, maxCpxs))
	}
	minYy, maxYy := z.CpxsYy[0], z.CpxsYy[0]
	for _, v := range z.CpxsYy {
		if v < minYy {
			minYy = v
		}
		if v > maxYy {
			maxYy = v
		}
	}
	if minYy < 0 || maxYy > 2047 {
		res.Errors = append(res.Errors, fmt.Sprintf("ZLT cpxs_yy value out of [0, 2047] range (min=%d, max=%d)", minYy, maxYy))
	}
	if base := filepath.Base(relPath); len(base) > 14 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("ZLT filename %q exceeds firmware 14-char scanner limit", base))
	}
	res.Valid = len(res.Errors) == 0
	return res
}

// ValidateAFModelCardFile validates .ZMD / raw .BIN AF models with UNCONDITIONAL
// IPU Slot-5 (760 / 0x02F8 AE/AWB/ADL) lockout across headers, sizes, and filenames.
func ValidateAFModelCardFile(data []byte, relPath string) CardFileCheck {
	fname := filepath.Base(relPath)
	rep := InspectAFModelBytes(data, fname)
	res := CardFileCheck{
		RelPath:      relPath,
		Category:     "NKNMDL",
		Kind:         rep.Format,
		Size:         len(data),
		CRC32Hex:     rep.PayloadCRC32Hex,
		Slot5Blocked: rep.BlockedSlot5,
		Meta:         map[string]any{},
	}
	if rep.ZMD != nil && rep.ZMD.Header.DisplayName != "" {
		res.DisplayName = rep.ZMD.Header.DisplayName
	}
	if rep.DetectedEngine != "" {
		res.Meta["engine"] = rep.DetectedEngine
	}
	if rep.DetectedSlot != nil {
		res.Meta["target_slot"] = *rep.DetectedSlot
		res.Meta["slot_alias"] = rep.DetectedSlotAlias
	}
	if rep.SlotInferredBy != "" {
		res.Meta["inferred_by"] = rep.SlotInferredBy
	}
	res.Errors = append(res.Errors, rep.Errors...)

	// Defense-in-depth: filename Slot-5 guard even if binary is malformed/unrecognized.
	if cardFilenameIsSlot5(fname) && !res.Slot5Blocked {
		res.Slot5Blocked = true
		res.Errors = append(res.Errors, slot5LockoutErrorMsg)
	}
	res.Valid = len(res.Errors) == 0 && !res.Slot5Blocked
	return res
}

func isValidDropInSubfileName(name string) bool {
	if name == "" || len(name) >= 16 {
		return false
	}
	if strings.ContainsAny(name, `/\:`) || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] > 0x7E {
			return false
		}
	}
	return true
}

func listDropInSubdirs(dir string) []string {
	dents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, de := range dents {
		if !de.IsDir() {
			continue
		}
		name := de.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		sub := filepath.Join(dir, name)
		if _, hasManifest := findEntryCI(sub, "MANIFEST.BIN"); hasManifest {
			out = append(out, sub)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToUpper(filepath.Base(out[i])) < strings.ToUpper(filepath.Base(out[j]))
	})
	return out
}

// ValidateDropInDirCardFiles validates an unpacked Route-1 drop-in model folder
// containing MANIFEST.BIN ("NKDR" v1, 256 B) + WEIGHTS.BIN + optional REMAP.BIN
// ("NKRM" v1, 256 B), matching firmware/nknmod/mod_npu_dropin.h byte-for-byte
// with UNCONDITIONAL IPU Slot-5 (5 / 760 / 0x02F8 AE/AWB/ADL) hard lockout.
func ValidateDropInDirCardFiles(dirPath, relDir string) ([]CardFileCheck, []plannedCardWrite) {
	le := binary.LittleEndian
	dirName := filepath.Base(dirPath)
	mfPath, hasMF := findEntryCI(dirPath, "MANIFEST.BIN")
	if !hasMF {
		return nil, nil
	}

	mfRel := relDir + "/MANIFEST.BIN"
	mfChk := CardFileCheck{
		RelPath:  mfRel,
		Category: "NKNMDL",
		Kind:     "NKDR",
		Meta:     map[string]any{"dropin_dir": dirName},
	}
	if cardFilenameIsSlot5(dirName) {
		mfChk.Slot5Blocked = true
		mfChk.Errors = append(mfChk.Errors, slot5LockoutErrorMsg)
	}

	mfRaw, err := os.ReadFile(mfPath)
	if err != nil {
		mfChk.Errors = append(mfChk.Errors, fmt.Sprintf("Read MANIFEST.BIN failed: %v", err))
		return []CardFileCheck{mfChk}, nil
	}
	mfChk.Size = len(mfRaw)
	if len(mfRaw) != NKDRManifestSize {
		mfChk.Errors = append(mfChk.Errors, fmt.Sprintf("MANIFEST.BIN size %d != %d B", len(mfRaw), NKDRManifestSize))
		return []CardFileCheck{mfChk}, nil
	}

	magic := le.Uint32(mfRaw[0x00:0x04])
	abiVer := le.Uint16(mfRaw[0x04:0x06])
	mfSize := le.Uint16(mfRaw[0x06:0x08])
	camID := le.Uint32(mfRaw[0x08:0x0C])
	fwVer := le.Uint32(mfRaw[0x0C:0x10])
	coproc := le.Uint16(mfRaw[0x10:0x12])
	targetSlot := mfRaw[0x12]
	rpcOrMsg := le.Uint32(mfRaw[0x14:0x18])
	flags := le.Uint32(mfRaw[0x18:0x1C])
	weightsSize := le.Uint32(mfRaw[0x24:0x28])
	weightsCRC := le.Uint32(mfRaw[0x28:0x2C])
	remapSize := le.Uint32(mfRaw[0x38:0x3C])
	remapCRC := le.Uint32(mfRaw[0x3C:0x40])
	weightsFile := decodeCStrASCII(mfRaw[0x84:0x94])
	remapFile := decodeCStrASCII(mfRaw[0x94:0xA4])
	dispName := decodeCStrASCII(mfRaw[0xA4:0xC0])
	storedCRC := le.Uint32(mfRaw[NKDRCRCOff : NKDRCRCOff+4])
	calcCRC := crc32.ChecksumIEEE(mfRaw[:NKDRCRCOff])

	mfChk.DisplayName = dispName
	mfChk.CRC32Hex = fmt.Sprintf("0x%08x", calcCRC)
	mfChk.Meta["coproc_kind"] = coproc
	mfChk.Meta["target_slot"] = targetSlot
	mfChk.Meta["rpc_or_msg_id"] = fmt.Sprintf("0x%04x", rpcOrMsg)
	mfChk.Meta["weights_size"] = weightsSize
	mfChk.Meta["weights_crc32"] = fmt.Sprintf("0x%08x", weightsCRC)

	if magic != NKDRManifestMagic {
		mfChk.Errors = append(mfChk.Errors, fmt.Sprintf("MANIFEST.BIN bad magic 0x%08x (want 0x%08x \"NKDR\")", magic, NKDRManifestMagic))
	}
	if abiVer != NKDRABIVer || mfSize != NKDRManifestSize {
		mfChk.Errors = append(mfChk.Errors, fmt.Sprintf("MANIFEST.BIN unsupported abi_ver=%d size=%d", abiVer, mfSize))
	}
	if calcCRC != storedCRC {
		mfChk.Errors = append(mfChk.Errors, fmt.Sprintf("MANIFEST.BIN IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x", calcCRC, storedCRC))
	}
	if camID != NKNExtCamZ8 || fwVer != NKNExtFWZ8312 {
		mfChk.Errors = append(mfChk.Errors, fmt.Sprintf("MANIFEST.BIN wrong camera/fw (cam=0x%04x fw=0x%08x)", camID, fwVer))
	}

	// UNCONDITIONAL IPU Slot-5 (5 / 760 / 0x02F8 AE/AWB/ADL) lockout!
	isIPU := coproc >= 1 && coproc <= 3
	if (isIPU && targetSlot == 5) || rpcOrMsg == 0x02F8 || rpcOrMsg == 5 {
		mfChk.Slot5Blocked = true
		mfChk.Errors = append(mfChk.Errors, slot5LockoutErrorMsg)
	}

	if weightsFile == "" {
		weightsFile = "WEIGHTS.BIN"
	}
	if !isValidDropInSubfileName(weightsFile) {
		mfChk.Errors = append(mfChk.Errors, fmt.Sprintf("MANIFEST.BIN invalid weights_file %q", weightsFile))
	}
	mfChk.Valid = len(mfChk.Errors) == 0 && !mfChk.Slot5Blocked

	checks := []CardFileCheck{mfChk}
	var writes []plannedCardWrite
	if mfChk.Valid {
		writes = append(writes, plannedCardWrite{relPath: mfRel, fileIndex: 0, data: mfRaw})
	}

	// Validate WEIGHTS.BIN (exact size, IEEE CRC-32, header sanity, Slot-5 lockout).
	if isValidDropInSubfileName(weightsFile) {
		wDst := strings.ToUpper(weightsFile)
		wRel := relDir + "/" + wDst
		wChk := CardFileCheck{
			RelPath:  wRel,
			Category: "NKNMDL",
			Kind:     "DROPIN_WEIGHTS",
			Meta:     map[string]any{"dropin_dir": dirName, "target_slot": targetSlot},
		}
		if mfChk.Slot5Blocked {
			wChk.Slot5Blocked = true
			wChk.Errors = append(wChk.Errors, slot5LockoutErrorMsg)
		}
		wPath, hasW := findEntryCI(dirPath, weightsFile)
		if !hasW {
			wChk.Errors = append(wChk.Errors, fmt.Sprintf("Missing declared drop-in weights file %s", weightsFile))
		} else if wRaw, rerr := os.ReadFile(wPath); rerr != nil {
			wChk.Errors = append(wChk.Errors, fmt.Sprintf("Read %s failed: %v", wPath, rerr))
		} else {
			wChk.Size = len(wRaw)
			wCRC := crc32.ChecksumIEEE(wRaw)
			wChk.CRC32Hex = fmt.Sprintf("0x%08x", wCRC)
			if uint32(len(wRaw)) != weightsSize {
				wChk.Errors = append(wChk.Errors, fmt.Sprintf("WEIGHTS.BIN size %d != manifest weights_size %d", len(wRaw), weightsSize))
			}
			if wCRC != weightsCRC {
				wChk.Errors = append(wChk.Errors, fmt.Sprintf("WEIGHTS.BIN IEEE CRC-32 0x%08x != manifest weights_crc32 0x%08x", wCRC, weightsCRC))
			}
			// Verify valid PCNNP / XM6NeuPro binary format & Slot-5 safety.
			mrep := InspectModelBytes(wRaw)
			if !mrep.Valid {
				wChk.Errors = append(wChk.Errors, mrep.Errors...)
			}
			wChk.Valid = len(wChk.Errors) == 0 && !wChk.Slot5Blocked && mfChk.Valid
			if wChk.Valid {
				writes = append(writes, plannedCardWrite{relPath: wRel, fileIndex: len(checks), data: wRaw})
			}
		}
		checks = append(checks, wChk)
	}

	// Optional or required REMAP.BIN ("NKRM" v1, 256 B).
	hasRemapFlag := (flags & NKDRFlagHasRemap) != 0
	if remapFile == "" {
		remapFile = "REMAP.BIN"
	}
	rPath, hasRFile := findEntryCI(dirPath, remapFile)
	if hasRemapFlag || hasRFile {
		rDst := strings.ToUpper(remapFile)
		rRel := relDir + "/" + rDst
		rChk := CardFileCheck{
			RelPath:  rRel,
			Category: "NKNMDL",
			Kind:     "NKRM",
			Meta:     map[string]any{"dropin_dir": dirName},
		}
		if !isValidDropInSubfileName(remapFile) {
			rChk.Errors = append(rChk.Errors, fmt.Sprintf("MANIFEST.BIN invalid remap_file %q", remapFile))
		} else if !hasRFile {
			rChk.Errors = append(rChk.Errors, fmt.Sprintf("MANIFEST.BIN sets HAS_REMAP but %s is missing", remapFile))
		} else if rRaw, rerr := os.ReadFile(rPath); rerr != nil {
			rChk.Errors = append(rChk.Errors, fmt.Sprintf("Read %s failed: %v", rPath, rerr))
		} else {
			rChk.Size = len(rRaw)
			rCRC := crc32.ChecksumIEEE(rRaw)
			rChk.CRC32Hex = fmt.Sprintf("0x%08x", rCRC)
			if len(rRaw) != NKRMRemapSize {
				rChk.Errors = append(rChk.Errors, fmt.Sprintf("REMAP.BIN size %d != %d B", len(rRaw), NKRMRemapSize))
			} else {
				rmMagic := le.Uint32(rRaw[0x00:0x04])
				rmVer := le.Uint16(rRaw[0x04:0x06])
				rmSz := le.Uint16(rRaw[0x06:0x08])
				rmSlot := rRaw[0x08]
				rmWCRC := le.Uint32(rRaw[0xEC:0xF0])
				rmStoredCRC := le.Uint32(rRaw[NKDRCRCOff : NKDRCRCOff+4])
				rmCalcCRC := crc32.ChecksumIEEE(rRaw[:NKDRCRCOff])
				if rmMagic != NKRMRemapMagic || rmVer != NKDRABIVer || rmSz != NKRMRemapSize {
					rChk.Errors = append(rChk.Errors, fmt.Sprintf("REMAP.BIN invalid header (magic=0x%08x ver=%d sz=%d)", rmMagic, rmVer, rmSz))
				}
				if rmCalcCRC != rmStoredCRC {
					rChk.Errors = append(rChk.Errors, fmt.Sprintf("REMAP.BIN table IEEE CRC-32 mismatch: 0x%08x != 0x%08x", rmCalcCRC, rmStoredCRC))
				}
				if isIPU && rmSlot == 5 {
					rChk.Slot5Blocked = true
					rChk.Errors = append(rChk.Errors, slot5LockoutErrorMsg)
				}
				if rmSlot != targetSlot {
					rChk.Errors = append(rChk.Errors, fmt.Sprintf("REMAP.BIN target_slot %d != manifest target_slot %d", rmSlot, targetSlot))
				}
				if rmWCRC != weightsCRC {
					rChk.Errors = append(rChk.Errors, fmt.Sprintf("REMAP.BIN weights_crc32 0x%08x != manifest weights_crc32 0x%08x", rmWCRC, weightsCRC))
				}
				if hasRemapFlag && remapSize != 0 && uint32(len(rRaw)) != remapSize {
					rChk.Errors = append(rChk.Errors, fmt.Sprintf("REMAP.BIN size %d != manifest remap_size %d", len(rRaw), remapSize))
				}
				if hasRemapFlag && remapCRC != 0 && rCRC != remapCRC {
					rChk.Errors = append(rChk.Errors, fmt.Sprintf("REMAP.BIN full CRC-32 0x%08x != manifest remap_crc32 0x%08x", rCRC, remapCRC))
				}
			}
			rChk.Valid = len(rChk.Errors) == 0 && !rChk.Slot5Blocked && mfChk.Valid
			if rChk.Valid {
				writes = append(writes, plannedCardWrite{relPath: rRel, fileIndex: len(checks), data: rRaw})
			}
		}
		checks = append(checks, rChk)
	}

	// If any file in the drop-in directory failed validation or hit Slot-5, drop all planned writes for that dir.
	for _, c := range checks {
		if !c.Valid || c.Slot5Blocked {
			return checks, nil
		}
	}
	return checks, writes
}

// ValidateFaceDBCardFile validates FACES.DB ("NFDB" v1, 6,464 B) under
// \NKNMOD\FACE\FACES.DB (or legacy \NKNMDL\FACES.DB).
func ValidateFaceDBCardFile(data []byte, relPath string) CardFileCheck {
	rep := VerifyFaceDB(data)
	cat := "FACE"
	if strings.Contains(strings.ToUpper(relPath), "NKNMDL/") {
		cat = "NKNMDL"
	}
	res := CardFileCheck{
		RelPath:  relPath,
		Category: cat,
		Kind:     "NFDB",
		Size:     len(data),
		CRC32Hex: rep.ComputedPayloadCRC,
		Valid:    rep.Valid,
		Warnings: append([]string(nil), rep.Warnings...),
		Errors:   append([]string(nil), rep.Errors...),
		Meta: map[string]any{
			"active_count":  rep.ActiveCount,
			"enabled_count": rep.EnabledCount,
			"has_tier2":     rep.HasTier2,
			"header_crc32":  rep.ComputedHeaderCRC,
		},
	}
	return res
}

// ValidateGyroCardFile validates a \NKNGYRO\*.GCSV or *.BIM telemetry file.
func ValidateGyroCardFile(data []byte, relPath string) CardFileCheck {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".bim" || IsCBIM(data) {
		res := CardFileCheck{
			RelPath:  relPath,
			Category: "NKNGYRO",
			Kind:     "CBIM",
			Size:     len(data),
		}
		pkt, err := ParseCBIM(data)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			return res
		}
		sum := SummarizeCBIM(pkt)
		res.CRC32Hex = sum.PayloadCRC32Hex
		res.Meta = map[string]any{
			"frame_count":  sum.FrameCount,
			"sample_count": sum.SampleCount,
			"compact_16b":  sum.Compact16B,
			"has_accel":    sum.HasAccel,
			"header_crc32": sum.HeaderCRC32Hex,
		}
		res.Valid = true
		return res
	}
	res := CardFileCheck{
		RelPath:  relPath,
		Category: "NKNGYRO",
		Kind:     "GCSV",
		Size:     len(data),
		CRC32Hex: fmt.Sprintf("0x%08x", crc32.ChecksumIEEE(data)),
	}
	sum, err := ValidateGyroflowGCSV(data)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.Meta = map[string]any{
		"version":        sum.Version,
		"sample_count":   sum.SampleCount,
		"sample_rate_hz": sum.SampleRateHz,
		"has_accel":      sum.HasAccel,
	}
	res.Valid = true
	return res
}

// ============================================================================
// Duplicate & Cross-File Audit Helpers
// ============================================================================

func checkDuplicateDisplayNames(files []CardFileCheck, category string) []string {
	seen := make(map[string][]string)
	for _, f := range files {
		if f.Category != category || f.DisplayName == "" {
			continue
		}
		k := strings.ToLower(f.DisplayName)
		seen[k] = append(seen[k], f.RelPath)
	}
	var keys []string
	for k, paths := range seen {
		if len(paths) > 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var errs []string
	for _, k := range keys {
		errs = append(errs, fmt.Sprintf("Duplicate %s display_name %q across: %s", category, k, strings.Join(seen[k], ", ")))
	}
	return errs
}

func checkDuplicateExtIDs(files []CardFileCheck) []string {
	seen := make(map[string][]string)
	for _, f := range files {
		if f.Category != "NKNEXT" || !f.Valid || f.Meta == nil {
			continue
		}
		eid, _ := f.Meta["ext_id"].(string)
		if eid != "" && eid != "0x00000000" {
			seen[eid] = append(seen[eid], f.RelPath)
		}
	}
	var keys []string
	for k, paths := range seen {
		if len(paths) > 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var errs []string
	for _, k := range keys {
		errs = append(errs, fmt.Sprintf("Duplicate NKNEXT ext_id %s across: %s", k, strings.Join(seen[k], ", ")))
	}
	return errs
}

func checkObsoleteCevaHDRWarnings(files []CardFileCheck) []string {
	cbrsID := fmt.Sprintf("0x%08x", NKNExtIDCevaBurst)
	chdrID := fmt.Sprintf("0x%08x", NKNExtIDCevaHDR)
	hasCBRS := false
	var chdrPaths []string
	for _, f := range files {
		if f.Category != "NKNEXT" || !f.Valid || f.Meta == nil {
			continue
		}
		eid, _ := f.Meta["ext_id"].(string)
		if eid == cbrsID {
			hasCBRS = true
		} else if eid == chdrID {
			chdrPaths = append(chdrPaths, f.RelPath)
		}
	}
	if hasCBRS && len(chdrPaths) > 0 {
		return []string{
			fmt.Sprintf("Obsolete standalone CevaHDR (%s) coexists with unified CEVABRST.NKX (\"CBRS\"), which already integrates HDR Fusion",
				strings.Join(chdrPaths, ", ")),
		}
	}
	return nil
}

func finalizeCardReport(rep *CardStageReport) *CardStageReport {
	catCounts := make(map[string]int)
	catBytes := make(map[string]int64)
	var totalBytes int64
	for _, f := range rep.Files {
		catCounts[f.Category]++
		catBytes[f.Category] += int64(f.Size)
		totalBytes += int64(f.Size)
		for _, w := range f.Warnings {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s: %s", f.RelPath, w))
		}
		for _, e := range f.Errors {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %s", f.RelPath, e))
		}
		if f.Slot5Blocked {
			rep.Slot5Violations = append(rep.Slot5Violations, fmt.Sprintf("%s: %s", f.RelPath, slot5LockoutErrorMsg))
		}
	}
	rep.Summary = CardStageSummary{
		TotalFiles:           len(rep.Files),
		TotalBytes:           totalBytes,
		CategoryCounts:       catCounts,
		CategoryBytes:        catBytes,
		WarningsCount:        len(rep.Warnings),
		ErrorsCount:          len(rep.Errors),
		Slot5ViolationsCount: len(rep.Slot5Violations),
	}
	rep.OK = len(rep.Errors) == 0 && len(rep.Slot5Violations) == 0
	return rep
}

func atomicWriteCardFileVerified(cardRoot, relPath string, data []byte) (uint32, error) {
	if isProtectedCardRelPath(relPath) {
		return 0, fmt.Errorf("SAFETY REFUSAL: path %q targets protected camera/user media area", relPath)
	}
	destPath := filepath.Join(cardRoot, filepath.FromSlash(relPath))
	parent := filepath.Dir(destPath)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return 0, fmt.Errorf("create directory %s: %w", parent, err)
	}
	tmpFile, err := os.CreateTemp(parent, ".z8stage-*.tmp")
	if err != nil {
		return 0, fmt.Errorf("create temp file in %s: %w", parent, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return 0, fmt.Errorf("write temp file for %s: %w", relPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return 0, fmt.Errorf("sync temp file for %s: %w", relPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return 0, fmt.Errorf("close temp file for %s: %w", relPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return 0, fmt.Errorf("atomic rename to %s: %w", destPath, err)
	}
	cleanupTmp = false

	// Mandatory full readback byte-compare & IEEE CRC-32 verification.
	rb, err := os.ReadFile(destPath)
	if err != nil {
		return 0, fmt.Errorf("readback %s failed: %w", destPath, err)
	}
	wantCRC := crc32.ChecksumIEEE(data)
	gotCRC := crc32.ChecksumIEEE(rb)
	if !bytes.Equal(rb, data) || gotCRC != wantCRC {
		return 0, fmt.Errorf("readback verification mismatch on %s (wrote %d B crc=0x%08x, read %d B crc=0x%08x)",
			relPath, len(data), wantCRC, len(rb), gotCRC)
	}
	return gotCRC, nil
}

// ============================================================================
// StageCard & VerifyCard
// ============================================================================

type zltSourceEntry struct {
	dstName string
	srcPath string
}

func sameFilePath(a, b string) bool {
	if a == b {
		return true
	}
	ai, errA := os.Stat(a)
	bi, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ai, bi)
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && absA == absB
}

func discoverSignatureLutDir(distDir, lutDir string) string {
	distAbs, err := filepath.Abs(distDir)
	if err != nil {
		distAbs = filepath.Clean(distDir)
	}
	parent := filepath.Dir(distAbs)
	candidates := []string{
		filepath.Join(distDir, "signature-luts", "zlt"),
		filepath.Join(distDir, "signature-luts"),
		filepath.Join(parent, "signature-luts", "zlt"),
		filepath.Join(parent, "signature-luts"),
	}
	if d := strings.TrimSpace(lutDir); d != "" {
		if abs, aerr := filepath.Abs(d); aerr == nil {
			anc := filepath.Dir(abs)
			for i := 0; i < 3; i++ {
				next := filepath.Dir(anc)
				if anc == next {
					break
				}
				candidates = append(candidates,
					filepath.Join(anc, "signature-luts", "zlt"),
					filepath.Join(anc, "signature-luts"),
				)
				anc = next
			}
		}
	}
	return discoverCardSubdir(candidates, ".zlt")
}

func mergeZLTSources(groups ...[]string) ([]zltSourceEntry, []string) {
	seen := make(map[string]string)
	var errs []string
	for _, grp := range groups {
		for _, src := range grp {
			dstName := strings.ToUpper(filepath.Base(src))
			if prev, ok := seen[dstName]; ok {
				if sameFilePath(prev, src) {
					continue
				}
				errs = append(errs, fmt.Sprintf("Duplicate .ZLT filename collision for %s/LUT/%s: %s vs %s",
					CardParentDir, dstName, prev, src))
				continue
			}
			seen[dstName] = src
		}
	}
	out := make([]zltSourceEntry, 0, len(seen))
	for name, src := range seen {
		out = append(out, zltSourceEntry{dstName: name, srcPath: src})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].dstName < out[j].dstName })
	return out, errs
}

type plannedCardWrite struct {
	relPath   string
	fileIndex int
	data      []byte
}

// StageCard pre-validates every candidate file in RAM and atomically stages
// the verified Wave-4 tree under <cardDir>/NKNMOD/ (or previews without touching
// disk when opts.DryRun is true). Existing DCIM/, NIKON/, and user media files
// are never touched, and card root stays completely clean (only NKNMOD/, plus
// opt-in SAPP ML_STUB.BIN/.TXT when IncludeStub is true).
func StageCard(cardDir string, opts CardStageOptions) *CardStageReport {
	rep := &CardStageReport{
		Mode:   "stage",
		Layout: "unified",
		Dest:   cardDir,
		DryRun: opts.DryRun,
		Files:  []CardFileCheck{},
	}
	if strings.TrimSpace(cardDir) == "" {
		rep.Errors = append(rep.Errors, "Destination card directory is required")
		return finalizeCardReport(rep)
	}
	if st, err := os.Stat(cardDir); err == nil && !st.IsDir() {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Destination %s exists and is not a directory", cardDir))
		return finalizeCardReport(rep)
	}
	distDir := strings.TrimSpace(opts.DistDir)
	if distDir == "" {
		distDir = filepath.Join("dist", "nknmod")
	}
	distDir = filepath.Clean(distDir)
	if st, err := os.Stat(distDir); err != nil || !st.IsDir() {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Source distribution directory not found: %s", distDir))
		return finalizeCardReport(rep)
	}

	var planned []plannedCardWrite
	addPlanned := func(chk CardFileCheck, rel string, raw []byte) {
		idx := len(rep.Files)
		rep.Files = append(rep.Files, chk)
		if chk.Valid && !chk.Slot5Blocked {
			planned = append(planned, plannedCardWrite{relPath: rel, fileIndex: idx, data: raw})
		}
	}

	// 1. NKNMOD/NKNMOD.BIN (required) + optional NKNMOD/NKNPROBE.BIN & NKNMOD/NKNACM.BIN.
	rootSpecs := []struct {
		fname    string
		role     string
		required bool
	}{
		{NKNModFileName, "NKNMOD", true},
		{NKNProbeFileName, "NKNPROBE", false},
		{NKNAcmFileName, "NKNACM", false},
	}
	for _, spec := range rootSpecs {
		src, ok := findEntryCI(distDir, spec.fname)
		if !ok {
			if spec.required {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Missing required NKNMOD binary in %s: %s", distDir, spec.fname))
			} else {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("Optional companion binary not found in %s: %s (skipped)", distDir, spec.fname))
			}
			continue
		}
		raw, rerr := os.ReadFile(src)
		if rerr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", src, rerr))
			continue
		}
		rel := CardParentDir + "/" + spec.fname
		chk := ValidateNKNMCardFile(raw, rel, spec.role)
		addPlanned(chk, rel, raw)
	}

	// 2. Optional ML_STUB.BIN + ML_STUB.TXT (BootFW/SAPP requires these at card root).
	if opts.IncludeStub {
		stubBinSrc, hasBin := findEntryCI(distDir, "ml_stub.bin")
		stubTxtSrc, hasTxt := findEntryCI(distDir, "ml_stub.txt")
		if !hasBin {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Missing required bootloader stub binary in %s: ml_stub.bin", distDir))
		} else {
			bdata, berr := os.ReadFile(stubBinSrc)
			if berr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", stubBinSrc, berr))
			} else {
				var tdata []byte
				if hasTxt {
					var terr error
					tdata, terr = os.ReadFile(stubTxtSrc)
					if terr != nil {
						rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", stubTxtSrc, terr))
						tdata = nil
					}
				}
				bchk, tchk := ValidateMLStubCardFiles(bdata, tdata, "ML_STUB.BIN", "ML_STUB.TXT", true)
				bIdx := len(rep.Files)
				rep.Files = append(rep.Files, bchk)
				tIdx := -1
				if tchk != nil {
					tIdx = len(rep.Files)
					rep.Files = append(rep.Files, *tchk)
				}
				if bchk.Valid && tchk != nil && tchk.Valid && tdata != nil {
					planned = append(planned,
						plannedCardWrite{relPath: "ML_STUB.BIN", fileIndex: bIdx, data: bdata},
						plannedCardWrite{relPath: "ML_STUB.TXT", fileIndex: tIdx, data: tdata},
					)
				}
			}
		}
	}

	// 3. Optional NKNMOD/NKNBOOT.CFG ("NKNB" v1 64 B).
	if strings.TrimSpace(opts.BootOrder) != "" {
		ord, oerr := ParseCardBootOrder(opts.BootOrder)
		if oerr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("NKNBOOT.CFG: %v", oerr))
		} else {
			seq := opts.BootSeq
			if seq == 0 {
				seq = 1
			}
			bootRaw, berr := EncodeNKNBootCfg(&NKNBootCfg{
				BootOrder:  ord,
				Seq:        seq,
				CustomPath: strings.TrimSpace(opts.BootCustomPath),
			})
			if berr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("NKNBOOT.CFG: %v", berr))
			} else {
				rel := CardParentDir + "/" + NKNBootFileName
				bchk := ValidateNKNBootCardFile(bootRaw, rel)
				addPlanned(bchk, rel, bootRaw)
			}
		}
	}

	// 3b. Optional NKNMOD/NKNMOD.CFG module enable/disable bitmask (NKX2_TAG_MOD_MASK = 0x001C).
	if opts.DisableAllModules || len(opts.DisableModules) > 0 || len(opts.EnableModules) > 0 {
		var cfgFile *NKNCV2File
		existingCfgPath := filepath.Join(cardDir, CardParentDir, "NKNMOD.CFG")
		if rawExisting, rerr := os.ReadFile(existingCfgPath); rerr == nil {
			if parsed, perr := ParseNKNCFile(rawExisting); perr == nil && (!parsed.HasNKX2 || parsed.NKX2Valid) {
				cfgFile = parsed
			}
		}
		if cfgFile == nil {
			cfgFile = NewDefaultNKNCV2File()
		}
		mask := ModMaskDefault
		if cfgFile.Ext.ModMask != nil {
			mask = cfgFile.Ext.ModMask.Mask
		}
		if opts.DisableAllModules {
			mask = 0
		}
		if len(opts.DisableModules) > 0 {
			disBits, _, perr := ParseModuleMaskTokens(opts.DisableModules)
			if perr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("NKNMOD.CFG --disable: %v", perr))
			} else {
				mask &^= disBits
			}
		}
		if len(opts.EnableModules) > 0 {
			enBits, _, perr := ParseModuleMaskTokens(opts.EnableModules)
			if perr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("NKNMOD.CFG --enable: %v", perr))
			} else {
				mask |= enBits
			}
		}
		if len(rep.Errors) == 0 {
			if mask == ModMaskDefault {
				cfgFile.Ext.ModMask = nil
			} else {
				cfgFile.Ext.ModMask = NewNKX2ModMask(mask)
			}
			cfgRaw, cerr := EncodeNKNCFile(cfgFile)
			if cerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("NKNMOD.CFG encode failed: %v", cerr))
			} else {
				rel := CardParentDir + "/NKNMOD.CFG"
				cchk := ValidateNKNCCardFile(cfgRaw, rel, "root")
				addPlanned(cchk, rel, cfgRaw)
			}
		}
	}

	// 4. Optional \NKNMOD\NKNEXT\*.NKX (all Wave-4 extensions when present).
	if opts.IncludeExt || strings.TrimSpace(opts.ExtDir) != "" {
		var nkxSources []string
		if d := strings.TrimSpace(opts.ExtDir); d != "" {
			if st, err := os.Stat(d); err != nil || !st.IsDir() {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Extension source directory not found: %s", d))
			} else {
				nkxSources = listFilesByExtCI(d, ".nkx")
			}
		} else {
			found := discoverCardSubdir([]string{
				filepath.Join(distDir, "NKNEXT"),
				filepath.Join(distDir, "ext"),
				distDir,
				filepath.Join(filepath.Dir(distDir), "nknext"),
				filepath.Join(filepath.Dir(distDir), "NKNEXT"),
			}, ".nkx")
			if found != "" {
				nkxSources = listFilesByExtCI(found, ".nkx")
			}
		}
		if len(nkxSources) == 0 {
			rep.Warnings = append(rep.Warnings, `No .NKX extension files found to stage into \NKNMOD\NKNEXT\`)
		}
		if len(nkxSources) > NKNExtMaxEntries {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Found %d .NKX files; Z 8 loader cap is %d", len(nkxSources), NKNExtMaxEntries))
		}
		for _, src := range nkxSources {
			dstName := strings.ToUpper(filepath.Base(src))
			rel := CardParentDir + "/NKNEXT/" + dstName
			raw, rerr := os.ReadFile(src)
			if rerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", src, rerr))
				continue
			}
			chk := ValidateNKNXCardFile(raw, rel)
			addPlanned(chk, rel, raw)
		}
		rep.Errors = append(rep.Errors, checkDuplicateExtIDs(rep.Files)...)
		rep.Warnings = append(rep.Warnings, checkObsoleteCevaHDRWarnings(rep.Files)...)
	}

	// 5. Optional \NKNMOD\LOG\*.ZLG & \NKNMOD\LUT\*.ZLT presets.
	if opts.IncludePresets || strings.TrimSpace(opts.LogDir) != "" {
		var zlgSources []string
		if d := strings.TrimSpace(opts.LogDir); d != "" {
			if st, err := os.Stat(d); err != nil || !st.IsDir() {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Video Log preset directory not found: %s", d))
			} else {
				zlgSources = listFilesByExtCI(d, ".zlg")
			}
		} else {
			found := discoverCardSubdir([]string{
				filepath.Join(distDir, "presets"),
				filepath.Join(distDir, "LOG"),
				filepath.Join(distDir, "NKNLOG"),
				filepath.Join(distDir, "log"),
			}, ".zlg")
			if found != "" {
				zlgSources = listFilesByExtCI(found, ".zlg")
			}
		}
		if len(zlgSources) == 0 {
			rep.Warnings = append(rep.Warnings, `No .ZLG video log presets found to stage into \NKNMOD\LOG\`)
		}
		if len(zlgSources) > ZLGMaxFiles {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Found %d .ZLG files; Z 8 scanner cap is %d", len(zlgSources), ZLGMaxFiles))
		}
		for _, src := range zlgSources {
			dstName := strings.ToUpper(filepath.Base(src))
			rel := CardParentDir + "/LOG/" + dstName
			raw, rerr := os.ReadFile(src)
			if rerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", src, rerr))
				continue
			}
			chk := ValidateZLGCardFile(raw, rel)
			addPlanned(chk, rel, raw)
		}
		rep.Errors = append(rep.Errors, checkDuplicateDisplayNames(rep.Files, "NKNLOG")...)
	}

	sigLutDir := strings.TrimSpace(opts.SignatureLutDir)
	if sigLutDir != "" && opts.NoSignatureLuts {
		rep.Errors = append(rep.Errors, "Conflicting options: SignatureLutDir cannot be combined with NoSignatureLuts")
	}

	if opts.IncludePresets || strings.TrimSpace(opts.LutDir) != "" || sigLutDir != "" {
		var filmZLTSources []string
		if opts.IncludePresets || strings.TrimSpace(opts.LutDir) != "" {
			if d := strings.TrimSpace(opts.LutDir); d != "" {
				if st, err := os.Stat(d); err != nil || !st.IsDir() {
					rep.Errors = append(rep.Errors, fmt.Sprintf("Film LUT directory not found: %s", d))
				} else {
					filmZLTSources = listFilesByExtCI(d, ".zlt")
				}
			} else {
				distAbs, aerr := filepath.Abs(distDir)
				if aerr != nil {
					distAbs = distDir
				}
				parent := filepath.Dir(distAbs)
				found := discoverCardSubdir([]string{
					filepath.Join(distDir, "luts"),
					filepath.Join(distDir, "LUT"),
					filepath.Join(distDir, "NKNLUT"),
					filepath.Join(distDir, "zlt"),
					filepath.Join(parent, "luts"),
					filepath.Join(parent, "film-luts", "zlt"),
					filepath.Join(parent, "film-luts", "z8_nknlut_top16", "NKNLUT"),
				}, ".zlt")
				if found != "" {
					filmZLTSources = listFilesByExtCI(found, ".zlt")
				}
			}
		}

		var sigZLTSources []string
		if !opts.NoSignatureLuts || sigLutDir != "" {
			if sigLutDir != "" {
				if st, err := os.Stat(sigLutDir); err != nil || !st.IsDir() {
					rep.Errors = append(rep.Errors, fmt.Sprintf("Signature LUT directory not found: %s", sigLutDir))
				} else {
					sigZLTSources = listFilesByExtCI(sigLutDir, ".zlt")
					if len(sigZLTSources) == 0 {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("No .ZLT signature LUTs found in %s", sigLutDir))
					}
				}
			} else {
				if foundSig := discoverSignatureLutDir(distDir, opts.LutDir); foundSig != "" {
					sigZLTSources = listFilesByExtCI(foundSig, ".zlt")
				}
			}
		}

		mergedZLTs, mergeErrs := mergeZLTSources(sigZLTSources, filmZLTSources)
		rep.Errors = append(rep.Errors, mergeErrs...)
		if len(mergedZLTs) == 0 {
			rep.Warnings = append(rep.Warnings, `No .ZLT film/signature LUTs found to stage into \NKNMOD\LUT\`)
		}
		if len(mergedZLTs) > ZLTMaxFiles {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Found %d .ZLT files; Z 8 scanner cap is %d", len(mergedZLTs), ZLTMaxFiles))
		}
		for _, ent := range mergedZLTs {
			rel := CardParentDir + "/LUT/" + ent.dstName
			raw, rerr := os.ReadFile(ent.srcPath)
			if rerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", ent.srcPath, rerr))
				continue
			}
			chk := ValidateZLTCardFile(raw, rel)
			addPlanned(chk, rel, raw)
		}
		rep.Errors = append(rep.Errors, checkDuplicateDisplayNames(rep.Files, "NKNLUT")...)
	}

	// 6. \NKNMOD\NKNMDL\ models (*.ZMD / *.BIN + Route-1 drop-in subdirs, HARD Slot-5 lockout)
	//    + optional \NKNMOD\FACE\FACES.DB.
	if opts.IncludeModels || strings.TrimSpace(opts.ModelsDir) != "" {
		var mdlSources []string
		var dropinDirs []string
		if d := strings.TrimSpace(opts.ModelsDir); d != "" {
			if st, err := os.Stat(d); err != nil || !st.IsDir() {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Models source directory not found: %s", d))
			} else {
				mdlSources = listFilesByExtCI(d, ".zmd", ".bin")
				dropinDirs = listDropInSubdirs(d)
			}
		} else {
			parent := filepath.Dir(distDir)
			mdlCandidates := []string{
				filepath.Join(distDir, "NKNMDL"),
				filepath.Join(distDir, "models"),
				filepath.Join(parent, "NKNMDL"),
				filepath.Join(parent, "models"),
				filepath.Join(parent, "nknext"),
			}
			found := discoverCardSubdir(mdlCandidates, ".zmd", ".bin")
			if found == "" {
				for _, c := range mdlCandidates {
					if len(listDropInSubdirs(c)) > 0 {
						found = c
						break
					}
				}
			}
			if found != "" {
				mdlSources = listFilesByExtCI(found, ".zmd", ".bin")
				dropinDirs = listDropInSubdirs(found)
			}
		}
		if len(mdlSources) > NKNMdlMaxFiles {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Found %d model files; Z 8 scanner cap is %d", len(mdlSources), NKNMdlMaxFiles))
		}
		for _, src := range mdlSources {
			dstName := strings.ToUpper(filepath.Base(src))
			rel := CardParentDir + "/NKNMDL/" + dstName
			raw, rerr := os.ReadFile(src)
			if rerr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", src, rerr))
				continue
			}
			chk := ValidateAFModelCardFile(raw, rel)
			addPlanned(chk, rel, raw)
		}
		if len(dropinDirs) > NKDRMaxDirs {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Found %d Route-1 drop-in model dirs; Z 8 scanner cap is %d", len(dropinDirs), NKDRMaxDirs))
		}
		for _, subDir := range dropinDirs {
			dstDirName := strings.ToUpper(filepath.Base(subDir))
			relDir := CardParentDir + "/NKNMDL/" + dstDirName
			chks, pws := ValidateDropInDirCardFiles(subDir, relDir)
			baseIdx := len(rep.Files)
			rep.Files = append(rep.Files, chks...)
			for _, pw := range pws {
				pw.fileIndex += baseIdx
				planned = append(planned, pw)
			}
		}
	}

	if fPath := strings.TrimSpace(opts.IncludeFacesPath); fPath != "" {
		raw, rerr := os.ReadFile(fPath)
		if rerr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Read FACES.DB %s failed: %v", fPath, rerr))
		} else {
			rel := CardParentDir + "/FACE/" + FaceDBFileName
			chk := ValidateFaceDBCardFile(raw, rel)
			addPlanned(chk, rel, raw)
		}
	}

	// Finalize pre-flight checks BEFORE creating or overwriting a single byte on card!
	finalizeCardReport(rep)
	if !rep.OK || opts.DryRun {
		return rep
	}

	// Phase 2: Create unified <cardDir>/NKNMOD/ hierarchy and write every verified
	// file atomically with full readback CRC-32 verification. Never alters user media.
	parentRoot := filepath.Join(cardDir, CardParentDir)
	if err := os.MkdirAll(parentRoot, 0o755); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Create %s directory failed: %v", parentRoot, err))
		rep.OK = false
		rep.Summary.ErrorsCount = len(rep.Errors)
		return rep
	}
	for _, sub := range CardWaveDirs {
		if err := os.MkdirAll(filepath.Join(parentRoot, sub), 0o755); err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Create %s/%s directory failed: %v", CardParentDir, sub, err))
			rep.OK = false
			rep.Summary.ErrorsCount = len(rep.Errors)
			return rep
		}
	}

	for i, pw := range planned {
		rbCRC, werr := atomicWriteCardFileVerified(cardDir, pw.relPath, pw.data)
		if werr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Stage %s failed: %v", pw.relPath, werr))
			rep.OK = false
			rep.Summary.ErrorsCount = len(rep.Errors)
			return rep
		}
		rep.Files[pw.fileIndex].ReadbackVerified = true
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "  [%2d/%2d] staged & verified %-32s %8d B  crc32=0x%08x\n",
				i+1, len(planned), pw.relPath, len(pw.data), rbCRC)
		}
	}

	return rep
}

func collectCardSubdirs(baseDir string, names ...string) []string {
	var dirs []string
	seen := make(map[string]bool)
	for _, name := range names {
		if d, ok := findEntryCI(baseDir, name); ok {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				key := strings.ToUpper(filepath.Base(d))
				if !seen[key] {
					seen[key] = true
					dirs = append(dirs, d)
				}
			}
		}
	}
	return dirs
}

// VerifyCard audits an existing Z 8 card tree end-to-end without mutating any
// file (fails loudly on CRC mismatch, truncation, duplicates, or Slot-5 models).
// Auto-detects BOTH the unified <card>/NKNMOD/ parent-folder layout and legacy
// card-root layout (including flat dist/nknmod build directories).
func VerifyCard(cardDir string) *CardStageReport {
	rep := &CardStageReport{
		Mode:  "verify",
		Dest:  cardDir,
		Files: []CardFileCheck{},
	}
	st, err := os.Stat(cardDir)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Card directory not found: %s", cardDir))
		return finalizeCardReport(rep)
	}
	if !st.IsDir() {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Card path is not a directory: %s", cardDir))
		return finalizeCardReport(rep)
	}

	// Auto-detect unified (\NKNMOD\) vs legacy (card root) layout.
	baseDir := cardDir
	relPrefix := ""
	rep.Layout = "legacy"
	if modDir, ok := findEntryCI(cardDir, CardParentDir); ok {
		if mst, merr := os.Stat(modDir); merr == nil && mst.IsDir() {
			_, hasUnifiedMod := findEntryCI(modDir, NKNModFileName)
			_, hasLegacyMod := findEntryCI(cardDir, NKNModFileName)
			if hasUnifiedMod || !hasLegacyMod {
				baseDir = modDir
				relPrefix = filepath.Base(modDir) + "/"
				rep.Layout = "unified"
			}
		}
	}

	// 1. Core NKNM binaries, manifests, and configs inside baseDir.
	rootSpecs := []struct {
		fname    string
		role     string
		required bool
	}{
		{NKNModFileName, "NKNMOD", true},
		{NKNProbeFileName, "NKNPROBE", false},
		{NKNAcmFileName, "NKNACM", false},
	}
	for _, spec := range rootSpecs {
		p, ok := findEntryCI(baseDir, spec.fname)
		if !ok {
			if spec.required {
				rep.Errors = append(rep.Errors, fmt.Sprintf("Missing required NKNMOD binary: %s%s", relPrefix, spec.fname))
			} else {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("Optional companion binary absent: %s%s", relPrefix, spec.fname))
			}
			continue
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", p, rerr))
			continue
		}
		rep.Files = append(rep.Files, ValidateNKNMCardFile(raw, relPrefix+filepath.Base(p), spec.role))
	}

	// Optional SAPP bootloader stub stays at cardDir root.
	stubBinP, hasStubBin := findEntryCI(cardDir, "ML_STUB.BIN")
	stubTxtP, hasStubTxt := findEntryCI(cardDir, "ML_STUB.TXT")
	if hasStubBin {
		bdata, berr := os.ReadFile(stubBinP)
		if berr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", stubBinP, berr))
		} else {
			var tdata []byte
			txtRel := "ML_STUB.TXT"
			if hasStubTxt {
				txtRel = filepath.Base(stubTxtP)
				tdata, _ = os.ReadFile(stubTxtP)
			}
			bchk, tchk := ValidateMLStubCardFiles(bdata, tdata, filepath.Base(stubBinP), txtRel, false)
			rep.Files = append(rep.Files, bchk)
			if tchk != nil {
				rep.Files = append(rep.Files, *tchk)
			}
		}
	} else if hasStubTxt {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Orphan %s present without ML_STUB.BIN", filepath.Base(stubTxtP)))
	}

	if bootP, ok := findEntryCI(baseDir, NKNBootFileName); ok {
		if raw, rerr := os.ReadFile(bootP); rerr == nil {
			rep.Files = append(rep.Files, ValidateNKNBootCardFile(raw, relPrefix+filepath.Base(bootP)))
		} else {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", bootP, rerr))
		}
	}
	if rootCfgP, ok := findEntryCI(baseDir, "NKNMOD.CFG"); ok {
		if raw, rerr := os.ReadFile(rootCfgP); rerr == nil {
			rep.Files = append(rep.Files, ValidateNKNCCardFile(raw, relPrefix+filepath.Base(rootCfgP), "root"))
		} else {
			rep.Errors = append(rep.Errors, fmt.Sprintf("Read %s failed: %v", rootCfgP, rerr))
		}
	}

	// 2. NKNEXT/*.NKX.
	if extD, ok := findEntryCI(baseDir, "NKNEXT"); ok {
		if st, err := os.Stat(extD); err == nil && st.IsDir() {
			files := listFilesByExtCI(extD, ".nkx")
			if len(files) > NKNExtMaxEntries {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf(`\%sNKNEXT\ contains %d files (loader cap %d)`, relPrefix, len(files), NKNExtMaxEntries))
			}
			for _, p := range files {
				if raw, rerr := os.ReadFile(p); rerr == nil {
					rep.Files = append(rep.Files, ValidateNKNXCardFile(raw, relPrefix+filepath.Base(extD)+"/"+filepath.Base(p)))
				}
			}
			rep.Errors = append(rep.Errors, checkDuplicateExtIDs(rep.Files)...)
			rep.Warnings = append(rep.Warnings, checkObsoleteCevaHDRWarnings(rep.Files)...)
		}
	}

	// 3. LOG/*.ZLG (and NKNLOG/*.ZLG alias).
	logTotal := 0
	for _, logD := range collectCardSubdirs(baseDir, "LOG", "NKNLOG") {
		files := listFilesByExtCI(logD, ".zlg")
		logTotal += len(files)
		for _, p := range files {
			if raw, rerr := os.ReadFile(p); rerr == nil {
				rep.Files = append(rep.Files, ValidateZLGCardFile(raw, relPrefix+filepath.Base(logD)+"/"+filepath.Base(p)))
			}
		}
	}
	if logTotal > ZLGMaxFiles {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(`Video log presets count %d exceeds scanner cap %d`, logTotal, ZLGMaxFiles))
	}
	rep.Errors = append(rep.Errors, checkDuplicateDisplayNames(rep.Files, "NKNLOG")...)

	// 4. LUT/*.ZLT (and NKNLUT/*.ZLT alias).
	lutTotal := 0
	for _, lutD := range collectCardSubdirs(baseDir, "LUT", "NKNLUT") {
		files := listFilesByExtCI(lutD, ".zlt")
		lutTotal += len(files)
		for _, p := range files {
			if raw, rerr := os.ReadFile(p); rerr == nil {
				rep.Files = append(rep.Files, ValidateZLTCardFile(raw, relPrefix+filepath.Base(lutD)+"/"+filepath.Base(p)))
			}
		}
	}
	if lutTotal > ZLTMaxFiles {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(`Film LUT count %d exceeds scanner cap %d`, lutTotal, ZLTMaxFiles))
	}
	rep.Errors = append(rep.Errors, checkDuplicateDisplayNames(rep.Files, "NKNLUT")...)

	// 5. NKNMDL/*.ZMD, *.BIN (Slot-5 lockout) & FACE/FACES.DB (or legacy NKNMDL/FACES.DB).
	if mdlD, ok := findEntryCI(baseDir, "NKNMDL"); ok {
		if st, err := os.Stat(mdlD); err == nil && st.IsDir() {
			files := listFilesByExtCI(mdlD, ".zmd", ".bin")
			if len(files) > NKNMdlMaxFiles {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf(`\%sNKNMDL\ contains %d files (scanner cap %d)`, relPrefix, len(files), NKNMdlMaxFiles))
			}
			for _, p := range files {
				if raw, rerr := os.ReadFile(p); rerr == nil {
					rep.Files = append(rep.Files, ValidateAFModelCardFile(raw, relPrefix+filepath.Base(mdlD)+"/"+filepath.Base(p)))
				}
			}
			dropDirs := listDropInSubdirs(mdlD)
			if len(dropDirs) > NKDRMaxDirs {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf(`\%sNKNMDL\ contains %d Route-1 drop-in dirs (scanner cap %d)`, relPrefix, len(dropDirs), NKDRMaxDirs))
			}
			for _, subDir := range dropDirs {
				relDir := relPrefix + filepath.Base(mdlD) + "/" + filepath.Base(subDir)
				chks, _ := ValidateDropInDirCardFiles(subDir, relDir)
				rep.Files = append(rep.Files, chks...)
			}
			if facesP, hasFaces := findEntryCI(mdlD, FaceDBFileName); hasFaces {
				if raw, rerr := os.ReadFile(facesP); rerr == nil {
					rep.Files = append(rep.Files, ValidateFaceDBCardFile(raw, relPrefix+filepath.Base(mdlD)+"/"+filepath.Base(facesP)))
				}
			}
		}
	}
	if faceD, ok := findEntryCI(baseDir, "FACE"); ok {
		if st, err := os.Stat(faceD); err == nil && st.IsDir() {
			if facesP, hasFaces := findEntryCI(faceD, FaceDBFileName); hasFaces {
				if raw, rerr := os.ReadFile(facesP); rerr == nil {
					rep.Files = append(rep.Files, ValidateFaceDBCardFile(raw, relPrefix+filepath.Base(faceD)+"/"+filepath.Base(facesP)))
				}
			}
		}
	}

	// 6. PROF/*.CFG (and NKNCFG/*.CFG alias).
	customCnt := 0
	for _, cfgD := range collectCardSubdirs(baseDir, "PROF", "NKNCFG") {
		files := listFilesByExtCI(cfgD, ".cfg")
		for _, p := range files {
			if raw, rerr := os.ReadFile(p); rerr == nil {
				rep.Files = append(rep.Files, ValidateNKNCCardFile(raw, relPrefix+filepath.Base(cfgD)+"/"+filepath.Base(p), "NKNCFG"))
			}
			up := strings.ToUpper(filepath.Base(p))
			isQuick := len(up) == 6 && up[0] == 'P' && up[1] >= '1' && up[1] <= '6' && strings.HasSuffix(up, ".CFG")
			if !isQuick {
				customCnt++
			}
		}
	}
	if customCnt > NKNProfMaxCustom {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(`Quick profile folder contains %d custom profiles (firmware cap %d)`, customCnt, NKNProfMaxCustom))
	}

	// 7. Co-located DCIM/*/*.GCSV / *.BIM (#1016, read-only audit) plus legacy GYRO/NKNGYRO fallback.
	if dcimDir, ok := findEntryCI(cardDir, "DCIM"); ok {
		if dents, derr := os.ReadDir(dcimDir); derr == nil {
			sort.Slice(dents, func(i, j int) bool {
				return strings.ToUpper(dents[i].Name()) < strings.ToUpper(dents[j].Name())
			})
			for _, de := range dents {
				if !de.IsDir() || strings.HasPrefix(de.Name(), ".") {
					continue
				}
				subDir := filepath.Join(dcimDir, de.Name())
				for _, p := range listFilesByExtCI(subDir, ".gcsv", ".bim") {
					if raw, rerr := os.ReadFile(p); rerr == nil {
						rel := filepath.Base(dcimDir) + "/" + de.Name() + "/" + filepath.Base(p)
						rep.Files = append(rep.Files, ValidateGyroCardFile(raw, rel))
					}
				}
			}
		}
	}
	for _, gyroD := range collectCardSubdirs(baseDir, "GYRO", "NKNGYRO") {
		files := listFilesByExtCI(gyroD, ".gcsv", ".bim")
		for _, p := range files {
			if raw, rerr := os.ReadFile(p); rerr == nil {
				rep.Files = append(rep.Files, ValidateGyroCardFile(raw, relPrefix+filepath.Base(gyroD)+"/"+filepath.Base(p)))
			}
		}
	}

	// 8. When unified layout is active, warn non-fatally on stray legacy root
	// NKNMOD artifacts AND still enforce Slot-5 lockout on legacy root \NKNMDL\.
	if rep.Layout == "unified" {
		for _, legacyName := range legacyRootNKNModNames {
			if stray, ok := findEntryCI(cardDir, legacyName); ok {
				rep.Warnings = append(rep.Warnings,
					fmt.Sprintf("Legacy root NKNMOD artifact coexists with unified NKNMOD/: %s (safe to remove after migration)", filepath.Base(stray)))
			}
		}
		if legMdl, ok := findEntryCI(cardDir, "NKNMDL"); ok {
			if lst, lerr := os.Stat(legMdl); lerr == nil && lst.IsDir() {
				for _, p := range listFilesByExtCI(legMdl, ".zmd", ".bin") {
					if raw, rerr := os.ReadFile(p); rerr == nil {
						chk := ValidateAFModelCardFile(raw, filepath.Base(legMdl)+"/"+filepath.Base(p))
						if chk.Slot5Blocked {
							rep.Files = append(rep.Files, chk)
						}
					}
				}
				for _, subDir := range listDropInSubdirs(legMdl) {
					chks, _ := ValidateDropInDirCardFiles(subDir, filepath.Base(legMdl)+"/"+filepath.Base(subDir))
					for _, chk := range chks {
						if chk.Slot5Blocked {
							rep.Files = append(rep.Files, chk)
						}
					}
				}
			}
		}
	}

	return finalizeCardReport(rep)
}

func formatCardBytes(n int64) string {
	if n >= 1024*1024 {
		return fmt.Sprintf("%.2f MiB (%d B)", float64(n)/(1024.0*1024.0), n)
	}
	if n >= 1024 {
		return fmt.Sprintf("%.1f KiB (%d B)", float64(n)/1024.0, n)
	}
	return fmt.Sprintf("%d B", n)
}

// FormatCardStageReport renders a clear human-readable staging/verification report.
func FormatCardStageReport(w io.Writer, rep *CardStageReport) {
	if w == nil || rep == nil {
		return
	}
	status := "PASS"
	if !rep.OK {
		status = "FAIL"
	}
	dryTag := ""
	if rep.DryRun {
		dryTag = " [DRY-RUN]"
	}
	action := "Stage"
	if rep.Mode == "verify" {
		action = "Verify"
	}
	fmt.Fprintf(w, "Nikon Z 8 Card %s%s: %s\n", action, dryTag, status)
	fmt.Fprintf(w, "  Target     : %s\n", rep.Dest)
	if rep.Layout != "" {
		fmt.Fprintf(w, "  Layout     : %s\n", rep.Layout)
	}
	fmt.Fprintf(w, "  Total      : %d file(s), %s\n\n", rep.Summary.TotalFiles, formatCardBytes(rep.Summary.TotalBytes))
	fmt.Fprintf(w, "  %-10s %6s %12s  %s\n", "CATEGORY", "FILES", "BYTES", "STATUS")
	fmt.Fprintf(w, "  %-10s %6s %12s  %s\n", "----------", "------", "------------", "------------------------")

	orderedCats := []string{"root", "NKNEXT", "NKNLOG", "NKNLUT", "NKNMDL", "NKNCFG"}
	if rep.Summary.CategoryCounts["FACE"] > 0 {
		orderedCats = append(orderedCats, "FACE")
	}
	if rep.Summary.CategoryCounts["NKNGYRO"] > 0 {
		orderedCats = append(orderedCats, "NKNGYRO")
	}
	for _, cat := range orderedCats {
		cnt := rep.Summary.CategoryCounts[cat]
		sz := rep.Summary.CategoryBytes[cat]
		bad, s5 := 0, 0
		for _, f := range rep.Files {
			if f.Category != cat {
				continue
			}
			if f.Slot5Blocked {
				s5++
			}
			if !f.Valid {
				bad++
			}
		}
		st := "OK"
		switch {
		case s5 > 0:
			st = fmt.Sprintf("BLOCKED_SLOT5 (%d)", s5)
		case bad > 0:
			st = fmt.Sprintf("FAIL (%d invalid)", bad)
		case cnt == 0:
			st = "empty"
		}
		fmt.Fprintf(w, "  %-10s %6d %12d  %s\n", cat, cnt, sz, st)
	}

	if len(rep.Slot5Violations) > 0 {
		fmt.Fprintln(w, "\nSLOT-5 HARD-BLOCK VIOLATIONS:")
		for _, v := range rep.Slot5Violations {
			fmt.Fprintf(w, "  [!] %s\n", v)
		}
	}
	if len(rep.Warnings) > 0 {
		fmt.Fprintf(w, "\nWARNINGS (%d):\n", len(rep.Warnings))
		for _, warn := range rep.Warnings {
			fmt.Fprintf(w, "  [W] %s\n", warn)
		}
	}
	if len(rep.Errors) > 0 {
		fmt.Fprintf(w, "\nERRORS (%d):\n", len(rep.Errors))
		for _, e := range rep.Errors {
			fmt.Fprintf(w, "  [E] %s\n", e)
		}
	}
}
