// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Clean-room host codecs and validators for Nikon Z 8 (v3.12) NKNMOD v2
// Wave-1/Wave-2 card formats:
//   - NKNBOOT.CFG ("NKNB" v1, 64 B) persistent media boot order & custom path
//   - NKNMOD.CFG / \NKNCFG\*.CFG ("NKNC" 64 B + optional "NKX2" v1 TLV trailer)
//   - Multi-copy NKNMOD.BIN ("NKNM" v1) header & IEEE CRC-32 inspector
//   - \NKNEXT\*.NKX ("NKNX" v1, 128 B header) extension inspector & packer
//   - Gyroflow .gcsv IMU telemetry log validator
//
// Zero camera firmware bytes are embedded. All binary layouts, constants, and
// CRC-32 spans match firmware/nknmod/{nknmod_abi.h,nknprobe_abi.h,nkn_ext_abi.h,
// mod_cfg.h,mod_cfg.c,ml_stub.c} byte-for-byte.
package z8

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"strconv"
	"strings"
)

// ============================================================================
// 1. NKNBOOT.CFG ("NKNB" v1, 64 B) — firmware/nknmod/nknmod_abi.h & ml_stub.c
// ============================================================================

const (
	NKNBootMagic         uint32 = 0x424E4B4E // "NKNB" LE
	NKNBootVersion       uint16 = 1
	NKNBootSize                 = 64
	NKNBootCRCLen               = 60 // bytes [0x00..0x3B]
	NKNBootCustomPathOff        = 0x0C
	NKNBootCustomPathCap        = 32
	NKNBootFileName             = "NKNBOOT.CFG"
)

// NKNBootOrder matches enum nknboot_order in firmware/nknmod/nknmod_abi.h.
type NKNBootOrder uint8

const (
	NKNBootSDFirst    NKNBootOrder = 0 // B:\NKNMOD.BIN -> A:\NKNMOD.BIN
	NKNBootCFEFirst   NKNBootOrder = 1 // A:\NKNMOD.BIN -> B:\NKNMOD.BIN
	NKNBootSDOnly     NKNBootOrder = 2 // B:\NKNMOD.BIN only
	NKNBootCFEOnly    NKNBootOrder = 3 // A:\NKNMOD.BIN only
	NKNBootOrderCount NKNBootOrder = 4
)

// String returns the canonical CLI/display name for NKNBootOrder.
func (o NKNBootOrder) String() string {
	switch o {
	case NKNBootSDFirst:
		return "sd-first"
	case NKNBootCFEFirst:
		return "cfe-first"
	case NKNBootSDOnly:
		return "sd-only"
	case NKNBootCFEOnly:
		return "cfe-only"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(o))
	}
}

// ParseNKNBootOrder parses a CLI boot-order token ("sd-first"|"cfe-first"|"sd-only"|"cfe-only").
func ParseNKNBootOrder(s string) (NKNBootOrder, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sd-first", "sd_first":
		return NKNBootSDFirst, nil
	case "cfe-first", "cfe_first":
		return NKNBootCFEFirst, nil
	case "sd-only", "sd_only":
		return NKNBootSDOnly, nil
	case "cfe-only", "cfe_only":
		return NKNBootCFEOnly, nil
	default:
		return 0, fmt.Errorf("invalid NKNBOOT order %q (want sd-first|cfe-first|sd-only|cfe-only)", s)
	}
}

// ValidateNKNBootCustomPath validates an optional NKNBOOT.CFG custom_path against
// the exact rules enforced by ml_stub.c:valid_custom_path():
// empty is valid; otherwise [A|B]:\..., length 5..31, printable ASCII (0x20..0x7E),
// no '/', no extra ':', no "..", no "\\", and no trailing '\'.
func ValidateNKNBootCustomPath(p string) error {
	if p == "" {
		return nil
	}
	if len(p) < 5 || len(p) >= NKNBootCustomPathCap {
		return fmt.Errorf("NKNBOOT custom_path %q length %d out of bounds (want 5..%d)", p, len(p), NKNBootCustomPathCap-1)
	}
	if (p[0] != 'A' && p[0] != 'B') || p[1] != ':' || p[2] != '\\' {
		return fmt.Errorf("NKNBOOT custom_path %q must start with A:\\ or B:\\", p)
	}
	prev := byte('\\')
	for i := 3; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c > 0x7E || c == '/' || c == ':' {
			return fmt.Errorf("NKNBOOT custom_path %q contains disallowed byte 0x%02x at offset %d", p, c, i)
		}
		if c == prev && (c == '.' || c == '\\') {
			return fmt.Errorf("NKNBOOT custom_path %q contains disallowed sequence %q", p, string([]byte{prev, c}))
		}
		prev = c
	}
	if prev == '\\' {
		return fmt.Errorf("NKNBOOT custom_path %q must not end with '\\'", p)
	}
	return nil
}

// NKNBootCfg represents the 64-byte "NKNB" v1 NKNBOOT.CFG struct (nknboot_cfg_t).
type NKNBootCfg struct {
	Magic         uint32       `json:"magic"`
	Version       uint16       `json:"version"`
	BootOrder     NKNBootOrder `json:"boot_order"`
	BootOrderName string       `json:"boot_order_name"`
	Flags         uint8        `json:"flags"`
	Seq           uint32       `json:"seq"`
	CustomPath    string       `json:"custom_path,omitempty"`
	Reserved      [4]uint32    `json:"reserved,omitempty"`
	CRC32         uint32       `json:"crc32"`
	CRC32Hex      string       `json:"crc32_hex"`
}

// ParseNKNBootCfg parses and validates a 64-byte "NKNB" v1 NKNBOOT.CFG image.
func ParseNKNBootCfg(raw []byte) (*NKNBootCfg, error) {
	if len(raw) != NKNBootSize {
		return nil, fmt.Errorf("NKNBOOT.CFG invalid size %d B (want exact %d B)", len(raw), NKNBootSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNBootMagic {
		return nil, fmt.Errorf("NKNBOOT.CFG bad magic 0x%08x (want 0x%08x \"NKNB\")", magic, NKNBootMagic)
	}
	ver := le.Uint16(raw[0x04:0x06])
	if ver != NKNBootVersion {
		return nil, fmt.Errorf("NKNBOOT.CFG unsupported version %d (want %d)", ver, NKNBootVersion)
	}
	order := NKNBootOrder(raw[0x06])
	if order >= NKNBootOrderCount {
		return nil, fmt.Errorf("NKNBOOT.CFG invalid boot_order %d (want 0..%d)", order, NKNBootOrderCount-1)
	}
	flags := raw[0x07]
	seq := le.Uint32(raw[0x08:0x0C])

	pathField := raw[NKNBootCustomPathOff : NKNBootCustomPathOff+NKNBootCustomPathCap]
	nulIdx := bytes.IndexByte(pathField, 0)
	if nulIdx < 0 {
		return nil, fmt.Errorf("NKNBOOT.CFG custom_path is not NUL-terminated within %d bytes", NKNBootCustomPathCap)
	}
	customPath := string(pathField[:nulIdx])
	if err := ValidateNKNBootCustomPath(customPath); err != nil {
		return nil, err
	}

	var reserved [4]uint32
	for i := 0; i < 4; i++ {
		reserved[i] = le.Uint32(raw[0x2C+i*4 : 0x30+i*4])
	}
	wantCRC := le.Uint32(raw[0x3C:0x40])
	gotCRC := crc32.ChecksumIEEE(raw[:NKNBootCRCLen])
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("NKNBOOT.CFG IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x", gotCRC, wantCRC)
	}

	return &NKNBootCfg{
		Magic:         magic,
		Version:       ver,
		BootOrder:     order,
		BootOrderName: order.String(),
		Flags:         flags,
		Seq:           seq,
		CustomPath:    customPath,
		Reserved:      reserved,
		CRC32:         wantCRC,
		CRC32Hex:      fmt.Sprintf("0x%08x", wantCRC),
	}, nil
}

// EncodeNKNBootCfg serializes cfg into an exact 64-byte "NKNB" v1 NKNBOOT.CFG
// matching ml_stub.c and mod_cfg.c byte-for-byte.
func EncodeNKNBootCfg(cfg *NKNBootCfg) ([]byte, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil NKNBootCfg")
	}
	if cfg.Magic != 0 && cfg.Magic != NKNBootMagic {
		return nil, fmt.Errorf("NKNBOOT.CFG bad magic 0x%08x (want 0 or 0x%08x)", cfg.Magic, NKNBootMagic)
	}
	if cfg.Version != 0 && cfg.Version != NKNBootVersion {
		return nil, fmt.Errorf("NKNBOOT.CFG unsupported version %d (want 0 or %d)", cfg.Version, NKNBootVersion)
	}
	if cfg.BootOrder >= NKNBootOrderCount {
		return nil, fmt.Errorf("NKNBOOT.CFG invalid boot_order %d (want 0..%d)", cfg.BootOrder, NKNBootOrderCount-1)
	}
	if err := ValidateNKNBootCustomPath(cfg.CustomPath); err != nil {
		return nil, err
	}

	out := make([]byte, NKNBootSize)
	le := binary.LittleEndian
	le.PutUint32(out[0x00:0x04], NKNBootMagic)
	le.PutUint16(out[0x04:0x06], NKNBootVersion)
	out[0x06] = byte(cfg.BootOrder)
	out[0x07] = cfg.Flags
	le.PutUint32(out[0x08:0x0C], cfg.Seq)
	copy(out[NKNBootCustomPathOff:NKNBootCustomPathOff+NKNBootCustomPathCap], cfg.CustomPath)
	for i := 0; i < 4; i++ {
		le.PutUint32(out[0x2C+i*4:0x30+i*4], cfg.Reserved[i])
	}
	crc := crc32.ChecksumIEEE(out[:NKNBootCRCLen])
	le.PutUint32(out[0x3C:0x40], crc)
	return out, nil
}

// FormatNKNBootCfg writes a human-readable summary of a parsed NKNBOOT.CFG.
func FormatNKNBootCfg(w io.Writer, cfg *NKNBootCfg, source string) {
	if w == nil || cfg == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 NKNBOOT Config (NKNB v%d, 64 B, crc32=%s)\n", cfg.Version, cfg.CRC32Hex)
	if source != "" {
		fmt.Fprintf(w, "  File        : %s\n", source)
	}
	fmt.Fprintf(w, "  Boot Order  : %s (%d)\n", cfg.BootOrderName, cfg.BootOrder)
	fmt.Fprintf(w, "  Sequence    : %d\n", cfg.Seq)
	fmt.Fprintf(w, "  Flags       : 0x%02x\n", cfg.Flags)
	if cfg.CustomPath != "" {
		fmt.Fprintf(w, "  Custom Path : %s\n", cfg.CustomPath)
	} else {
		fmt.Fprintf(w, "  Custom Path : (none)\n")
	}
}

// ============================================================================
// 2. NKNC 64 B + "NKX2" v1 TLV Trailer — firmware/nknmod/nknprobe_abi.h & mod_cfg.c
// ============================================================================

const (
	NKNCV2BodyLen        uint16 = 48 // NKNC_BODY_LEN in nknprobe_abi.h (16 B hdr + 48 B body = 64 B)
	NKNCV2BaseSize              = 64
	NKNCKeyDisarmed             = 44
	NKNCKeyNEFEnumV2            = 45
	NKNCKeyMFPDAFDots           = 46
	NKNCKeyLensHUDFields        = 47

	NKX2Magic       uint32 = 0x32584B4E // "NKX2" LE
	NKX2Version     uint16 = 1
	NKX2HdrSize            = 16
	NKX2MaxTLVBytes        = 1968 // 2048 - 64 (NKNC v1) - 16 (NKX2 hdr)
	NKX2MaxFileSize        = 2048 // NKNMOD_DMA_BOUNCE_SIZE
	NKX2UnkTLVCap          = 512  // NKN_CFG_UNK_TLV_CAP
	NKX2StrCap             = 16   // char[16] fixed NUL-terminated TLV string

	NKX2TagProfileName    uint16 = 0x0001 // char[16]
	NKX2TagActiveProf     uint16 = 0x0002 // u8[4]: [0]=prof_id, [1]=hud_prof_pill, [2..3]=0
	NKX2TagActiveProfFile uint16 = 0x0003 // char[16]
	NKX2TagActiveProfCRC  uint16 = 0x0004 // u32
	NKX2TagLUTNameHash    uint16 = 0x0005 // u32
	NKX2TagVLogNameHash   uint16 = 0x0006 // u32
	NKX2TagWAVNameHash    uint16 = 0x0007 // u32
	NKX2TagUILang         uint16 = 0x0010 // u8: 0=EN, 1=JA, 2=ZH
	NKX2TagAFModels       uint16 = 0x0011 // u32[8]: [0]=boot_en + [1..7]=slot CRC-32s
	NKX2TagGyroCfg        uint16 = 0x0012 // u8[4]: [0]=gyro_mode (0..3), [1]=gyro_ibis_comp (0..1), [2]=gyro_flags, [3]=0
	NKX2TagMyMenu         uint16 = 0x0013 // v1 TLV (4..68 B): 4 B hdr + LE u16 pins[0..20] + recent[0..12]
	NKX2TagFocusShift     uint16 = 0x0014 // 24 B FNV-16 protected Focus Shift config & KV snapshot (mod_focus_shift.h)
	NKX2TagMetaDisable    uint16 = 0x0015 // 1 B Debug metadata-disable bitmask (0 = all normal recording ON)
	NKX2TagExtAFCfg       uint16 = 0x0016 // 8 B External AF mode + per-category KP prefs + +/-40% shift + axis
	NKX2TagExtAFMode      uint16 = NKX2TagExtAFCfg
	NKX2TagPUSCfg         uint16 = 0x0017 // 12 B Scoped PUS Countermeasure config TLV (mod_pus.h)
	NKX2TagCinemaMon      uint16 = 0x0018 // 2 B Cinema Shutter Angle + LV Boost config TLV
	NKX2TagCustomFPS      uint16 = 0x0019 // 1 B Custom Cinema FPS preset
	NKX2TagUIPrefs        uint16 = 0x001A // 8..76 B UI habits + opt-in My Menu 2 TLV (ui_prefs.h)
	NKX2TagPBQuick        uint16 = 0x001B // 48 B Playback Quick-Launch + Shooting BKT Merge TLV
	NKX2TagModMask        uint16 = 0x001C // 8 B LE (u32 mask_lo, u32 mask_hi): 1=enabled, 0=disabled; absent = all-1s

	NKX2ModMaskSize = 8
	ModMaskDefault  uint64 = 0xFFFFFFFFFFFFFFFF
	ModMaskDefined  uint64 = 0x00000000003FFFFF

	ModBitStillRawPre       uint64 = 1 << 0
	ModBitStillCHSpeed      uint64 = 1 << 1
	ModBitStillFormats      uint64 = 1 << 2
	ModBitStillWAV          uint64 = 1 << 3
	ModBitVideoOpenGate     uint64 = 1 << 4
	ModBitVideoLogPortrait  uint64 = 1 << 5
	ModBitVideoCinemaMon    uint64 = 1 << 6
	ModBitVideoGyro         uint64 = 1 << 7
	ModBitFocusMFHUD        uint64 = 1 << 8
	ModBitFocusExtAI        uint64 = 1 << 9
	ModBitFocusFacePrio     uint64 = 1 << 10
	ModBitFocusPUS          uint64 = 1 << 11
	ModBitFocusTools        uint64 = 1 << 12
	ModBitExposureETTR      uint64 = 1 << 13
	ModBitExposureFlash     uint64 = 1 << 14
	ModBitFilmLUT           uint64 = 1 << 15
	ModBitSensorDXCMOS      uint64 = 1 << 16
	ModBitPBWorkbench       uint64 = 1 << 17
	ModBitPBBKTClover       uint64 = 1 << 18
	ModBitUSBIO             uint64 = 1 << 19
	ModBitNativeUITouch     uint64 = 1 << 20
	ModBitDebugTools        uint64 = 1 << 21

	NKX2PUSCfgVersion   uint8  = 1
	NKX2PUSCfgSize             = 12
	NKX2PUSDblTapMinMs  uint16 = 250
	NKX2PUSDblTapMaxMs  uint16 = 600
	NKX2PUSDblTapDefMs  uint16 = 400
	NKX2PUSRetireYawMin uint8  = 30
	NKX2PUSRetireYawMax uint8  = 120
	NKX2PUSRetireYawDef uint8  = 60

	PUSTrigOff         uint8 = 0
	PUSTrigDblS1       uint8 = 1 // Default: Double-Tap Half-Press
	PUSTrigDblAFON     uint8 = 2
	PUSTrigAFONConfirm uint8 = 3
	PUSTrigRingPush    uint8 = 4
	PUSTrigTouchOnly   uint8 = 5
	PUSTrigMenuOnly    uint8 = 6
	PUSTrigCount       uint8 = 7

	PUSMarginAutoDoF uint8 = 0 // Default: Auto 1.5x DoF
	PUSMargin0p2m    uint8 = 1
	PUSMargin0p5m    uint8 = 2
	PUSMargin1p0m    uint8 = 3
	PUSMarginEncFine uint8 = 4
	PUSMarginEncMed  uint8 = 5
	PUSMarginEncWide uint8 = 6
	PUSMarginCount   uint8 = 7

	PUSSurfAuto        uint8 = 0 // Default: Auto-classify from 29x17 PDAF
	PUSSurfMeshFence   uint8 = 1
	PUSSurfDirtyGlass  uint8 = 2
	PUSSurfBarsFoliage uint8 = 3
	PUSSurfCount       uint8 = 4

	PUSCfgFlagRetireYaw60   uint16 = 1 << 0
	PUSCfgFlagReTapToggle   uint16 = 1 << 1
	PUSCfgFlagLensStbyClr   uint16 = 1 << 2
	PUSCfgFlagActiveLimiter uint16 = 1 << 3
	PUSCfgFlagWideAPHint    uint16 = 1 << 4
	PUSCfgFlagCevaDePUSHint uint16 = 1 << 5
	PUSCfgFlagValidMask     uint16 = 0x003F
	PUSCfgFlagDefault       uint16 = PUSCfgFlagRetireYaw60 | PUSCfgFlagReTapToggle |
		PUSCfgFlagLensStbyClr | PUSCfgFlagActiveLimiter | PUSCfgFlagWideAPHint

	NKX2ExtAFStock  uint8 = 0
	NKX2ExtAFHybrid uint8 = 1
	NKX2ExtAFFull   uint8 = 2
	NKX2ExtAFCount  uint8 = 3

	NKX2ExtAFHeadingAlign uint8 = 1 << 0
	NKX2ExtAFSkelPolShift uint8 = 1
	NKX2ExtAFSkelPolMask  uint8 = 0x06 // bits [2:1] zero-is-default: 0=Fallback-Only, 1=Off, 2=Full Acquire
	NKX2ExtAFKPFlagsMask  uint8 = NKX2ExtAFHeadingAlign | NKX2ExtAFSkelPolMask

	NKX2ExtAFSkelOff          uint8 = 0
	NKX2ExtAFSkelFallbackOnly uint8 = 1 // Default (wire 0 -> preserves 64 B legacy NKNC)
	NKX2ExtAFSkelFullAcquire  uint8 = 2
	NKX2ExtAFSkelCount        uint8 = 3

	NKX2MetaDisVideoMdtaNCTG uint8 = 1 << 0 // Suppress Video Log mdta/keys & NCTG tag 0x26
	NKX2MetaDisVideoColrVUI  uint8 = 1 << 1 // Suppress Video Log colr/nclc/nclx & HEVC VUI
	NKX2MetaDisGyroSidecar   uint8 = 1 << 2 // Suppress Gyro .GCSV & .BIM card sidecars
	NKX2MetaDisStillExifTags uint8 = 1 << 3 // Suppress Still custom EXIF/MakerNote/0x9204
	NKX2MetaDisWBCbrsTags    uint8 = 1 << 4 // Suppress Playback Workbench/CevaBurst UserComment tags
	NKX2MetaDisDiagCardLogs  uint8 = 1 << 5 // Suppress NKNMOD.LOG / NKNDIAG.BIN card writes
	NKX2MetaDisAll           uint8 = 0x3F

	MyMenuTLVVersion     uint8 = 1
	MyMenuTLVHeaderSize        = 4
	MyMenuMaxPins              = 20
	MyMenuMaxRecent            = 12
	MyMenuTLVMaxBytes          = MyMenuTLVHeaderSize + 2*(MyMenuMaxPins+MyMenuMaxRecent) // 68 B
	MyMenuFlagRecentTab  uint8 = 1 << 0
	MyMenuFlagOpenMyMenu uint8 = 1 << 1
	MyMenuFlagMask       uint8 = MyMenuFlagRecentTab | MyMenuFlagOpenMyMenu

	MyMenuModePinned    uint8 = 0
	MyMenuModeRecent    uint8 = 1
	MyMenuStartLastUsed uint8 = 0
	MyMenuStartMyMenu   uint8 = 1

	MyMenuItemFlagPinnable    uint8 = 1 << 0
	MyMenuItemFlagRecent      uint8 = 1 << 1
	MyMenuItemFlagDestructive uint8 = 1 << 2

	FocusShiftNKX2Magic   uint16 = 0x5346 // "FS" LE (MOD_FSHIFT_NKX2_MAGIC)
	FocusShiftNKX2Version uint8  = 1
	FocusShiftNKX2Size           = 24

	FocusShiftDelayStock3s uint8 = 0
	FocusShiftDelayFast1s  uint8 = 1
	FocusShiftDelayInstant uint8 = 2
	FocusShiftDelayCount   uint8 = 3

	FocusShiftFastFlagS1Hold   uint8 = 1 << 0
	FocusShiftFastFlagKeepWarm uint8 = 1 << 1
	FocusShiftFastFlagAll      uint8 = FocusShiftFastFlagS1Hold | FocusShiftFastFlagKeepWarm

	FocusShiftStepStock   uint8 = 0
	FocusShiftStepUnclamp uint8 = 1
	FocusShiftStepFine15x uint8 = 2
	FocusShiftStepFine20x uint8 = 3
	FocusShiftStepCount   uint8 = 4

	FocusShiftPersistOff        uint8 = 0
	FocusShiftPersistAfterStack uint8 = 1
	FocusShiftPersistAlways     uint8 = 2
	FocusShiftPersistCount      uint8 = 3

	NKX2UILangEN uint8 = 0
	NKX2UILangJA uint8 = 1
	NKX2UILangZH uint8 = 2

	NKX2GyroModeOff      uint8 = 0
	NKX2GyroModeVideo    uint8 = 1
	NKX2GyroModeStillPre uint8 = 2
	NKX2GyroModeAll      uint8 = 3

	NKNProfMaxSlots   = 6
	NKNProfMaxCustom  = 10
	NKNProfSlotCustom = uint8(0xFF)
)

// NKX2UILangName returns the canonical language code ("en", "ja", "zh") for NKX2_TAG_UI_LANG.
func NKX2UILangName(lang uint8) string {
	switch lang {
	case NKX2UILangEN:
		return "en"
	case NKX2UILangJA:
		return "ja"
	case NKX2UILangZH:
		return "zh"
	default:
		return fmt.Sprintf("unknown(%d)", lang)
	}
}

// ParseNKX2UILang parses an OSD UI language flag ("en"|"ja"|"zh").
func ParseNKX2UILang(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "en", "0":
		return NKX2UILangEN, nil
	case "ja", "jp", "1":
		return NKX2UILangJA, nil
	case "zh", "cn", "2":
		return NKX2UILangZH, nil
	default:
		return 0, fmt.Errorf("invalid NKNMOD UI language %q (want en|ja|zh)", s)
	}
}

// NKX2GyroModeName returns the canonical display label for NKX2_TAG_GYRO_CFG[0].
func NKX2GyroModeName(mode uint8) string {
	switch mode {
	case NKX2GyroModeOff:
		return "Off"
	case NKX2GyroModeVideo:
		return "Video"
	case NKX2GyroModeStillPre:
		return "Still+PRE"
	case NKX2GyroModeAll:
		return "All"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

// ValidateNKX2ProfileName checks that name fits inside NKX2_TAG_PROFILE_NAME (<= 15 printable ASCII bytes).
func ValidateNKX2ProfileName(name string) error {
	if len(name) >= NKX2StrCap {
		return fmt.Errorf("profile name %q too long (%d B, max %d B)", name, len(name), NKX2StrCap-1)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c > 0x7E {
			return fmt.Errorf("profile name %q contains non-printable ASCII byte 0x%02x at offset %d", name, c, i)
		}
	}
	return nil
}

// NKX2TLV holds one preserved unknown TLV record from an NKX2 trailer.
type NKX2TLV struct {
	Tag   uint16 `json:"tag"`
	Value []byte `json:"value"`
}

// MyMenuCatalogEntry describes one stable logical menu item matching
// k_menu_catalog[] in firmware/nknmod/mod_my_menu.c (77 items, tabs 0..7).
type MyMenuCatalogEntry struct {
	ID      uint16 `json:"id"`
	IDHex   string `json:"id_hex"`
	Tab     uint8  `json:"tab"`
	TabName string `json:"tab_name"`
	Row     uint8  `json:"row"`
	Slug    string `json:"slug"`
	Label   string `json:"label"`
	Flags   uint8  `json:"flags"`
}

const (
	mmItemStd = MyMenuItemFlagPinnable | MyMenuItemFlagRecent
	mmItemAct = MyMenuItemFlagPinnable | MyMenuItemFlagDestructive
)

// MyMenuCatalog is the canonical 82-entry NKNMOD logical item registry sorted
// strictly ascending by ID, matching firmware/nknmod/mod_my_menu.{h,c} 1:1.
var MyMenuCatalog = []MyMenuCatalogEntry{
	// Tab 0: Still (11 rows, 0x0001..0x000B)
	{ID: 0x0001, IDHex: "0x0001", Tab: 0, TabName: "still", Row: 0, Slug: "still.raw_pre", Label: "RAW Pre-Release", Flags: mmItemStd},
	{ID: 0x0002, IDHex: "0x0002", Tab: 0, TabName: "still", Row: 1, Slug: "still.nef_prev_qual", Label: "NEF Preview Quality", Flags: mmItemStd},
	{ID: 0x0003, IDHex: "0x0003", Tab: 0, TabName: "still", Row: 2, Slug: "still.nef_prev_size", Label: "NEF Preview Size", Flags: mmItemStd},
	{ID: 0x0004, IDHex: "0x0004", Tab: 0, TabName: "still", Row: 3, Slug: "still.sdr_heif", Label: "10-bit SDR HEIF", Flags: mmItemStd},
	{ID: 0x0005, IDHex: "0x0005", Tab: 0, TabName: "still", Row: 4, Slug: "still.heraw_target", Label: "HE RAW Target", Flags: mmItemStd},
	{ID: 0x0006, IDHex: "0x0006", Tab: 0, TabName: "still", Row: 5, Slug: "still.heraw_bpp", Label: "HE RAW BPP", Flags: mmItemStd},
	{ID: 0x0007, IDHex: "0x0007", Tab: 0, TabName: "still", Row: 6, Slug: "still.shutter_wav", Label: "Shutter Sound WAV", Flags: mmItemStd},
	{ID: 0x0008, IDHex: "0x0008", Tab: 0, TabName: "still", Row: 7, Slug: "still.shutter_wav_scope", Label: "Shutter Sound Scope", Flags: mmItemStd},
	{ID: 0x0009, IDHex: "0x0009", Tab: 0, TabName: "still", Row: 8, Slug: "still.reset", Label: "Reset Still", Flags: mmItemAct},
	{ID: 0x000A, IDHex: "0x000a", Tab: 0, TabName: "still", Row: 9, Slug: "still.live_synth", Label: "Live Synth", Flags: mmItemStd},
	{ID: 0x000B, IDHex: "0x000b", Tab: 0, TabName: "still", Row: 10, Slug: "still.pb_bkt_shortcut", Label: "Playback BKT Key", Flags: mmItemStd},

	// Tab 1: Video (10 rows, 0x0101..0x010A)
	{ID: 0x0101, IDHex: "0x0101", Tab: 1, TabName: "video", Row: 0, Slug: "video.opengate", Label: "3:2 Open Gate", Flags: mmItemStd},
	{ID: 0x0102, IDHex: "0x0102", Tab: 1, TabName: "video", Row: 1, Slug: "video.desqueeze", Label: "Anamorphic Desqueeze", Flags: mmItemStd},
	{ID: 0x0103, IDHex: "0x0103", Tab: 1, TabName: "video", Row: 2, Slug: "video.portrait_rot", Label: "Portrait Auto-Rotate", Flags: mmItemStd},
	{ID: 0x0104, IDHex: "0x0104", Tab: 1, TabName: "video", Row: 3, Slug: "video.log_curve", Label: "Video Log Curve", Flags: mmItemStd},
	{ID: 0x0105, IDHex: "0x0105", Tab: 1, TabName: "video", Row: 4, Slug: "video.nraw_target", Label: "N-RAW Target", Flags: mmItemStd},
	{ID: 0x0106, IDHex: "0x0106", Tab: 1, TabName: "video", Row: 5, Slug: "video.nraw_bpp", Label: "N-RAW BPP", Flags: mmItemStd},
	{ID: 0x0107, IDHex: "0x0107", Tab: 1, TabName: "video", Row: 6, Slug: "video.prores_qual", Label: "ProRes 422 Quality", Flags: mmItemStd},
	{ID: 0x0108, IDHex: "0x0108", Tab: 1, TabName: "video", Row: 7, Slug: "video.h265_br", Label: "H.265 Bitrate", Flags: mmItemStd},
	{ID: 0x0109, IDHex: "0x0109", Tab: 1, TabName: "video", Row: 8, Slug: "video.gyro_log", Label: "Gyro Motion Log", Flags: mmItemStd},
	{ID: 0x010A, IDHex: "0x010a", Tab: 1, TabName: "video", Row: 9, Slug: "video.gyro_frame", Label: "IBIS Compensation", Flags: mmItemStd},

	// Tab 2: Focus (17 rows, 0x0201..0x0211)
	{ID: 0x0201, IDHex: "0x0201", Tab: 2, TabName: "focus", Row: 0, Slug: "focus.guide", Label: "Focus Guide", Flags: mmItemStd},
	{ID: 0x0202, IDHex: "0x0202", Tab: 2, TabName: "focus", Row: 1, Slug: "focus.guide_act", Label: "Focus Guide Trigger", Flags: mmItemStd},
	{ID: 0x0203, IDHex: "0x0203", Tab: 2, TabName: "focus", Row: 2, Slug: "focus.guide_dir", Label: "Focus Guide Direction", Flags: mmItemStd},
	{ID: 0x0204, IDHex: "0x0204", Tab: 2, TabName: "focus", Row: 3, Slug: "focus.subj_detect", Label: "Subject Detection", Flags: mmItemStd},
	{ID: 0x0205, IDHex: "0x0205", Tab: 2, TabName: "focus", Row: 4, Slug: "focus.pdaf_dots", Label: "PDAF Box Dots", Flags: mmItemStd},
	{ID: 0x0206, IDHex: "0x0206", Tab: 2, TabName: "focus", Row: 5, Slug: "focus.lens_hud", Label: "Focal & Magnification", Flags: mmItemStd},
	{ID: 0x0207, IDHex: "0x0207", Tab: 2, TabName: "focus", Row: 6, Slug: "focus.lens_hud_fields", Label: "Lens HUD Fields", Flags: mmItemStd},
	{ID: 0x0208, IDHex: "0x0208", Tab: 2, TabName: "focus", Row: 7, Slug: "focus.mag_thresh", Label: "Magnification Threshold", Flags: mmItemStd},
	{ID: 0x0209, IDHex: "0x0209", Tab: 2, TabName: "focus", Row: 8, Slug: "focus.lv_sharpen", Label: "LiveView Sharpen", Flags: mmItemStd},
	{ID: 0x020A, IDHex: "0x020a", Tab: 2, TabName: "focus", Row: 9, Slug: "focus.edge_overlay", Label: "Focus Peaking Edge", Flags: mmItemStd},
	{ID: 0x020B, IDHex: "0x020b", Tab: 2, TabName: "focus", Row: 10, Slug: "focus.lv_status_hud", Label: "LiveView Status HUD", Flags: mmItemStd},
	{ID: 0x020C, IDHex: "0x020c", Tab: 2, TabName: "focus", Row: 11, Slug: "focus.af_model", Label: "AF Models", Flags: mmItemStd},
	{ID: 0x020D, IDHex: "0x020d", Tab: 2, TabName: "focus", Row: 12, Slug: "focus.focus_shift", Label: "Focus Shift Turbo", Flags: mmItemStd},
	{ID: 0x020E, IDHex: "0x020e", Tab: 2, TabName: "focus", Row: 13, Slug: "focus.focus_limiter", Label: "Focus Limiter", Flags: mmItemStd},
	{ID: 0x020F, IDHex: "0x020f", Tab: 2, TabName: "focus", Row: 14, Slug: "focus.trap_focus", Label: "Trap Focus", Flags: mmItemStd},
	{ID: 0x0210, IDHex: "0x0210", Tab: 2, TabName: "focus", Row: 15, Slug: "focus.focus_pull", Label: "A-B Focus Pull", Flags: mmItemStd},
	{ID: 0x0211, IDHex: "0x0211", Tab: 2, TabName: "focus", Row: 16, Slug: "focus.ext_af", Label: "External AF Bus", Flags: mmItemStd},

	// Tab 3: Exposure (7 rows, 0x0301..0x0307)
	{ID: 0x0301, IDHex: "0x0301", Tab: 3, TabName: "exposure", Row: 0, Slug: "exposure.auto_ettr", Label: "Auto Exposure (RAW)", Flags: mmItemStd},
	{ID: 0x0302, IDHex: "0x0302", Tab: 3, TabName: "exposure", Row: 1, Slug: "exposure.hi_ceil", Label: "Highlight Ceiling", Flags: mmItemStd},
	{ID: 0x0303, IDHex: "0x0303", Tab: 3, TabName: "exposure", Row: 2, Slug: "exposure.lock_shift", Label: "Lock Exposure Shift", Flags: mmItemStd},
	{ID: 0x0304, IDHex: "0x0304", Tab: 3, TabName: "exposure", Row: 3, Slug: "exposure.flash_mode", Label: "Flash Mode", Flags: mmItemStd},
	{ID: 0x0305, IDHex: "0x0305", Tab: 3, TabName: "exposure", Row: 4, Slug: "exposure.flash_comp", Label: "Flash Exposure Comp", Flags: mmItemStd},
	{ID: 0x0306, IDHex: "0x0306", Tab: 3, TabName: "exposure", Row: 5, Slug: "exposure.flash_scope", Label: "Flash Comp Scope", Flags: mmItemStd},
	{ID: 0x0307, IDHex: "0x0307", Tab: 3, TabName: "exposure", Row: 6, Slug: "exposure.auto_mintv", Label: "Auto-ISO Min Shutter", Flags: mmItemStd},

	// Tab 4: LUT (7 rows, 0x0401..0x0407)
	{ID: 0x0401, IDHex: "0x0401", Tab: 4, TabName: "lut", Row: 0, Slug: "lut.pc_lut", Label: "Picture Control LUT", Flags: mmItemStd},
	{ID: 0x0402, IDHex: "0x0402", Tab: 4, TabName: "lut", Row: 1, Slug: "lut.target_slot", Label: "Target Picture Slot", Flags: mmItemStd},
	{ID: 0x0403, IDHex: "0x0403", Tab: 4, TabName: "lut", Row: 2, Slug: "lut.auto_select", Label: "Auto-Select Slot", Flags: mmItemStd},
	{ID: 0x0404, IDHex: "0x0404", Tab: 4, TabName: "lut", Row: 3, Slug: "lut.rescan", Label: `Rescan \NKNLUT\`, Flags: mmItemStd},
	{ID: 0x0405, IDHex: "0x0405", Tab: 4, TabName: "lut", Row: 4, Slug: "lut.refresh", Label: "Refresh LiveView LUT", Flags: mmItemStd},
	{ID: 0x0406, IDHex: "0x0406", Tab: 4, TabName: "lut", Row: 5, Slug: "lut.reset", Label: "Reset LUT", Flags: mmItemAct},
	{ID: 0x0407, IDHex: "0x0407", Tab: 4, TabName: "lut", Row: 6, Slug: "lut.native_ui", Label: "Camera Menu Labels", Flags: mmItemStd},

	// Tab 5: Sensor (8 rows, 0x0501..0x0508)
	{ID: 0x0501, IDHex: "0x0501", Tab: 5, TabName: "sensor", Row: 0, Slug: "sensor.dx_fullframe", Label: "DX Lens Full-Frame", Flags: mmItemStd},
	{ID: 0x0502, IDHex: "0x0502", Tab: 5, TabName: "sensor", Row: 1, Slug: "sensor.hcg_iso", Label: "Dual-Gain ISO Point", Flags: mmItemStd},
	{ID: 0x0503, IDHex: "0x0503", Tab: 5, TabName: "sensor", Row: 2, Slug: "sensor.bh_fix", Label: "Black-Level Hole Fix", Flags: mmItemStd},
	{ID: 0x0504, IDHex: "0x0504", Tab: 5, TabName: "sensor", Row: 3, Slug: "sensor.alt_gain", Label: "Dual-Gain Alt Shoot", Flags: mmItemStd},
	{ID: 0x0505, IDHex: "0x0505", Tab: 5, TabName: "sensor", Row: 4, Slug: "sensor.timing_trim", Label: "Readout Speed Trim", Flags: mmItemStd},
	{ID: 0x0506, IDHex: "0x0506", Tab: 5, TabName: "sensor", Row: 5, Slug: "sensor.adc_sync", Label: "ADC Ramp Sync", Flags: mmItemStd},
	{ID: 0x0507, IDHex: "0x0507", Tab: 5, TabName: "sensor", Row: 6, Slug: "sensor.link_guard", Label: "Sensor Link Guard", Flags: mmItemStd},
	{ID: 0x0508, IDHex: "0x0508", Tab: 5, TabName: "sensor", Row: 7, Slug: "sensor.reset", Label: "Reset Sensor", Flags: mmItemAct},

	// Tab 6: Debug (10 rows, 0x0601..0x060A)
	{ID: 0x0601, IDHex: "0x0601", Tab: 6, TabName: "debug", Row: 0, Slug: "debug.usb_mode", Label: "USB Data Mode", Flags: mmItemStd},
	{ID: 0x0602, IDHex: "0x0602", Tab: 6, TabName: "debug", Row: 1, Slug: "debug.usb_speed", Label: "USB Link Speed", Flags: mmItemStd},
	{ID: 0x0603, IDHex: "0x0603", Tab: 6, TabName: "debug", Row: 2, Slug: "debug.ptp_access", Label: "PTP Debug Access", Flags: mmItemStd},
	{ID: 0x0604, IDHex: "0x0604", Tab: 6, TabName: "debug", Row: 3, Slug: "debug.save_log", Label: "Save Diagnostic Log", Flags: mmItemStd},
	{ID: 0x0605, IDHex: "0x0605", Tab: 6, TabName: "debug", Row: 4, Slug: "debug.dump_mem", Label: "Dump Memory", Flags: mmItemStd},
	{ID: 0x0606, IDHex: "0x0606", Tab: 6, TabName: "debug", Row: 5, Slug: "debug.cmos_probe", Label: "CMOS Probe Overlay", Flags: mmItemStd},
	{ID: 0x0607, IDHex: "0x0607", Tab: 6, TabName: "debug", Row: 6, Slug: "debug.usb_acm", Label: "USB-ACM Console", Flags: mmItemStd},
	{ID: 0x0608, IDHex: "0x0608", Tab: 6, TabName: "debug", Row: 7, Slug: "debug.disarm", Label: "Disable Mods (Stock Mode)", Flags: mmItemAct},
	{ID: 0x0609, IDHex: "0x0609", Tab: 6, TabName: "debug", Row: 8, Slug: "debug.safe_exit", Label: "Safe Exit", Flags: mmItemAct},
	{ID: 0x060A, IDHex: "0x060A", Tab: 6, TabName: "debug", Row: 9, Slug: "debug.meta_rec", Label: "Metadata Recording", Flags: mmItemStd},

	// Tab 7: System (12 rows, 0x0701..0x070C)
	{ID: 0x0701, IDHex: "0x0701", Tab: 7, TabName: "system", Row: 0, Slug: "system.language", Label: "Language", Flags: mmItemStd},
	{ID: 0x0702, IDHex: "0x0702", Tab: 7, TabName: "system", Row: 1, Slug: "system.cfg_profiles", Label: "Config Profiles", Flags: mmItemStd},
	{ID: 0x0703, IDHex: "0x0703", Tab: 7, TabName: "system", Row: 2, Slug: "system.ext_nkx", Label: "Card Extensions", Flags: mmItemStd},
	{ID: 0x0704, IDHex: "0x0704", Tab: 7, TabName: "system", Row: 3, Slug: "system.ext_params", Label: "Extension Settings", Flags: mmItemStd},
	{ID: 0x0705, IDHex: "0x0705", Tab: 7, TabName: "system", Row: 4, Slug: "system.boot_media", Label: "Boot Media Order", Flags: mmItemStd},
	{ID: 0x0706, IDHex: "0x0706", Tab: 7, TabName: "system", Row: 5, Slug: "system.switch_copy", Label: "Switch NKNMOD", Flags: mmItemStd},
	{ID: 0x0707, IDHex: "0x0707", Tab: 7, TabName: "system", Row: 6, Slug: "system.default_tab", Label: "When Menu Opens", Flags: mmItemStd},
	{ID: 0x0708, IDHex: "0x0708", Tab: 7, TabName: "system", Row: 7, Slug: "system.native_fnh", Label: "Native fn-h Menu", Flags: mmItemStd},
	{ID: 0x0709, IDHex: "0x0709", Tab: 7, TabName: "system", Row: 8, Slug: "system.imenu_badges", Label: "i-Menu Live Badges", Flags: mmItemStd},
	{ID: 0x070A, IDHex: "0x070A", Tab: 7, TabName: "system", Row: 9, Slug: "system.my_menu2", Label: "My Menu 2", Flags: mmItemStd},
	{ID: 0x070B, IDHex: "0x070B", Tab: 7, TabName: "system", Row: 10, Slug: "system.auto_close", Label: "Menu Auto-Close", Flags: mmItemStd},
	{ID: 0x070C, IDHex: "0x070C", Tab: 7, TabName: "system", Row: 11, Slug: "system.restore_defaults", Label: "Restore Defaults", Flags: mmItemAct},
}

// LookupMyMenuItemByID resolves a stable 16-bit logical menu item ID via binary search.
func LookupMyMenuItemByID(id uint16) (*MyMenuCatalogEntry, bool) {
	if id == 0 {
		return nil, false
	}
	lo, hi := 0, len(MyMenuCatalog)
	for lo < hi {
		mid := lo + (hi-lo)/2
		cur := MyMenuCatalog[mid].ID
		if cur == id {
			return &MyMenuCatalog[mid], true
		}
		if cur < id {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return nil, false
}

// LookupMyMenuItemByTabRow resolves a (logical_tab, row) pair into its catalog entry.
func LookupMyMenuItemByTabRow(tab, row uint8) (*MyMenuCatalogEntry, bool) {
	for i := range MyMenuCatalog {
		if MyMenuCatalog[i].Tab == tab && MyMenuCatalog[i].Row == row {
			return &MyMenuCatalog[i], true
		}
	}
	return nil, false
}

func normalizeMyMenuSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.ReplaceAll(s, "-", "_")
}

// ParseMyMenuItemToken parses a My Menu item selector (catalog slug like
// "video.opengate", hex ID like "0x0101", or "tab:row" like "1:0" / "video:0")
// into its verified 16-bit logical item ID.
func ParseMyMenuItemToken(tok string) (uint16, error) {
	raw := strings.TrimSpace(tok)
	if raw == "" {
		return 0, fmt.Errorf("empty My Menu item token")
	}
	norm := normalizeMyMenuSlug(raw)
	for i := range MyMenuCatalog {
		if MyMenuCatalog[i].Slug == norm {
			return MyMenuCatalog[i].ID, nil
		}
	}
	// Accept tab:row syntax (numeric or tab name, e.g. "1:0" or "video:0").
	if strings.Contains(raw, ":") {
		parts := strings.SplitN(raw, ":", 2)
		tabTok := strings.ToLower(strings.TrimSpace(parts[0]))
		rowVal, rerr := strconv.ParseUint(strings.TrimSpace(parts[1]), 0, 8)
		if rerr == nil {
			var tabNum uint8
			tabOK := false
			if tv, terr := strconv.ParseUint(tabTok, 0, 8); terr == nil && tv < 8 {
				tabNum = uint8(tv)
				tabOK = true
			} else {
				for i := range MyMenuCatalog {
					if MyMenuCatalog[i].TabName == tabTok {
						tabNum = MyMenuCatalog[i].Tab
						tabOK = true
						break
					}
				}
			}
			if tabOK {
				if e, ok := LookupMyMenuItemByTabRow(tabNum, uint8(rowVal)); ok {
					return e.ID, nil
				}
			}
		}
	}
	// Accept 0xHHHH hex ID (or bare 4-digit hex if starts with 0x).
	if strings.HasPrefix(strings.ToLower(raw), "0x") {
		if v, err := strconv.ParseUint(raw, 0, 16); err == nil {
			if e, ok := LookupMyMenuItemByID(uint16(v)); ok {
				return e.ID, nil
			}
			return 0, fmt.Errorf("unknown My Menu item ID 0x%04x", uint16(v))
		}
	}
	return 0, fmt.Errorf("unknown My Menu item %q (run 'nknopen z8 profile catalog' to list all %d valid slugs)", tok, len(MyMenuCatalog))
}

// NKX2MyMenu mirrors the NKX2_TAG_MY_MENU (0x0013) v1 TLV payload (4..68 B).
type NKX2MyMenu struct {
	TabMode            uint8    `json:"tab_mode"`                       // 0=my_menu, 1=recent
	TabModeName        string   `json:"tab_mode_name,omitempty"`        // "my_menu" | "recent"
	DefaultOSDTab      uint8    `json:"default_osd_tab"`                // 0=last_used, 1=my_menu
	DefaultOSDTabName  string   `json:"default_osd_tab_name,omitempty"` // "last_used" | "my_menu"
	Pins               []uint16 `json:"pins,omitempty"`                 // <= 20 unique stable IDs
	PinNames           []string `json:"pin_names,omitempty"`            // human slugs e.g. "video.opengate"
	Recent             []uint16 `json:"recent,omitempty"`               // <= 12 unique MRU IDs
	RecentNames        []string `json:"recent_names,omitempty"`
	PrunedCount        int      `json:"pruned_count,omitempty"`
}

// MyMenuTabModeName returns "my_menu" or "recent".
func MyMenuTabModeName(mode uint8) string {
	switch mode {
	case MyMenuModePinned:
		return "my_menu"
	case MyMenuModeRecent:
		return "recent"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

// MyMenuStartTabName returns "last_used" or "my_menu".
func MyMenuStartTabName(start uint8) string {
	switch start {
	case MyMenuStartLastUsed:
		return "last_used"
	case MyMenuStartMyMenu:
		return "my_menu"
	default:
		return fmt.Sprintf("unknown(%d)", start)
	}
}

// IsDefault returns true when My Menu holds all default values and can be omitted
// to preserve 64-byte legacy NKNC v1 compatibility.
func (m *NKX2MyMenu) IsDefault() bool {
	if m == nil {
		return true
	}
	return len(m.Pins) == 0 && len(m.Recent) == 0 &&
		m.TabMode == MyMenuModePinned && m.DefaultOSDTab == MyMenuStartLastUsed
}

// RefreshNames populates human-readable mode names and catalog slugs on m.
func (m *NKX2MyMenu) RefreshNames() {
	if m == nil {
		return
	}
	m.TabModeName = MyMenuTabModeName(m.TabMode)
	m.DefaultOSDTabName = MyMenuStartTabName(m.DefaultOSDTab)
	if len(m.Pins) > 0 {
		m.PinNames = make([]string, len(m.Pins))
		for i, id := range m.Pins {
			if e, ok := LookupMyMenuItemByID(id); ok {
				m.PinNames[i] = e.Slug
			} else {
				m.PinNames[i] = fmt.Sprintf("0x%04x", id)
			}
		}
	} else {
		m.PinNames = nil
	}
	if len(m.Recent) > 0 {
		m.RecentNames = make([]string, len(m.Recent))
		for i, id := range m.Recent {
			if e, ok := LookupMyMenuItemByID(id); ok {
				m.RecentNames[i] = e.Slug
			} else {
				m.RecentNames[i] = fmt.Sprintf("0x%04x", id)
			}
		}
	} else {
		m.RecentNames = nil
	}
}

// EncodeNKX2MyMenu encodes m into the exact 4..68 B wire format matching
// firmware/nknmod/mod_my_menu.c:mod_my_menu_serialize_tlv().
func EncodeNKX2MyMenu(m *NKX2MyMenu) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("nil NKX2MyMenu")
	}
	if m.TabMode > MyMenuModeRecent {
		return nil, fmt.Errorf("My Menu invalid tab_mode %d (want 0..1)", m.TabMode)
	}
	if m.DefaultOSDTab > MyMenuStartMyMenu {
		return nil, fmt.Errorf("My Menu invalid default_osd_tab %d (want 0..1)", m.DefaultOSDTab)
	}
	if len(m.Pins) > MyMenuMaxPins {
		return nil, fmt.Errorf("My Menu pin count %d exceeds cap %d", len(m.Pins), MyMenuMaxPins)
	}
	if len(m.Recent) > MyMenuMaxRecent {
		return nil, fmt.Errorf("My Menu recent count %d exceeds cap %d", len(m.Recent), MyMenuMaxRecent)
	}

	seenPins := make(map[uint16]bool, len(m.Pins))
	for _, id := range m.Pins {
		e, ok := LookupMyMenuItemByID(id)
		if !ok || (e.Flags&MyMenuItemFlagPinnable) == 0 {
			return nil, fmt.Errorf("My Menu unknown or non-pinnable pin ID 0x%04x", id)
		}
		if seenPins[id] {
			return nil, fmt.Errorf("My Menu duplicate pin ID 0x%04x (%s)", id, e.Slug)
		}
		seenPins[id] = true
	}
	seenRec := make(map[uint16]bool, len(m.Recent))
	for _, id := range m.Recent {
		e, ok := LookupMyMenuItemByID(id)
		if !ok || (e.Flags&MyMenuItemFlagRecent) == 0 {
			return nil, fmt.Errorf("My Menu unknown or recent-ineligible item ID 0x%04x", id)
		}
		if seenRec[id] {
			return nil, fmt.Errorf("My Menu duplicate recent ID 0x%04x (%s)", id, e.Slug)
		}
		seenRec[id] = true
	}

	var flags uint8
	if m.TabMode == MyMenuModeRecent {
		flags |= MyMenuFlagRecentTab
	}
	if m.DefaultOSDTab == MyMenuStartMyMenu {
		flags |= MyMenuFlagOpenMyMenu
	}
	out := make([]byte, MyMenuTLVHeaderSize+2*(len(m.Pins)+len(m.Recent)))
	out[0] = MyMenuTLVVersion
	out[1] = flags
	out[2] = uint8(len(m.Pins))
	out[3] = uint8(len(m.Recent))
	pos := MyMenuTLVHeaderSize
	le := binary.LittleEndian
	for _, id := range m.Pins {
		le.PutUint16(out[pos:pos+2], id)
		pos += 2
	}
	for _, id := range m.Recent {
		le.PutUint16(out[pos:pos+2], id)
		pos += 2
	}
	return out, nil
}

// DecodeNKX2MyMenu validates and decodes a 4..68 B NKX2_TAG_MY_MENU payload,
// mirroring firmware/nknmod/mod_my_menu.c:mod_my_menu_deserialize_tlv().
func DecodeNKX2MyMenu(raw []byte) (*NKX2MyMenu, error) {
	if len(raw) < MyMenuTLVHeaderSize {
		return nil, fmt.Errorf("NKX2 My Menu TLV too short: %d B < %d B", len(raw), MyMenuTLVHeaderSize)
	}
	ver := raw[0]
	flags := raw[1]
	rawP := int(raw[2])
	rawR := int(raw[3])
	if ver != MyMenuTLVVersion {
		return nil, fmt.Errorf("NKX2 My Menu unsupported version %d (want %d)", ver, MyMenuTLVVersion)
	}
	if flags&^MyMenuFlagMask != 0 {
		return nil, fmt.Errorf("NKX2 My Menu reserved flag bits set: 0x%02x", flags)
	}
	if rawP > MyMenuMaxPins || rawR > MyMenuMaxRecent {
		return nil, fmt.Errorf("NKX2 My Menu counts out of bounds: pins=%d (max %d), recent=%d (max %d)",
			rawP, MyMenuMaxPins, rawR, MyMenuMaxRecent)
	}
	expectLen := MyMenuTLVHeaderSize + 2*(rawP+rawR)
	if len(raw) != expectLen {
		return nil, fmt.Errorf("NKX2 My Menu TLV length %d != expected %d (4 + 2*(%d+%d))", len(raw), expectLen, rawP, rawR)
	}

	le := binary.LittleEndian
	pos := MyMenuTLVHeaderSize
	var pins []uint16
	seenPins := make(map[uint16]bool, rawP)
	pruned := 0
	for i := 0; i < rawP; i++ {
		id := le.Uint16(raw[pos : pos+2])
		pos += 2
		e, ok := LookupMyMenuItemByID(id)
		if !ok || (e.Flags&MyMenuItemFlagPinnable) == 0 || seenPins[id] {
			pruned++
			continue
		}
		seenPins[id] = true
		pins = append(pins, id)
	}
	var recent []uint16
	seenRec := make(map[uint16]bool, rawR)
	for i := 0; i < rawR; i++ {
		id := le.Uint16(raw[pos : pos+2])
		pos += 2
		e, ok := LookupMyMenuItemByID(id)
		if !ok || (e.Flags&MyMenuItemFlagRecent) == 0 || seenRec[id] {
			pruned++
			continue
		}
		seenRec[id] = true
		recent = append(recent, id)
	}

	mm := &NKX2MyMenu{
		TabMode:       MyMenuModePinned,
		DefaultOSDTab: MyMenuStartLastUsed,
		Pins:          pins,
		Recent:        recent,
		PrunedCount:   pruned,
	}
	if flags&MyMenuFlagRecentTab != 0 {
		mm.TabMode = MyMenuModeRecent
	}
	if flags&MyMenuFlagOpenMyMenu != 0 {
		mm.DefaultOSDTab = MyMenuStartMyMenu
	}
	mm.RefreshNames()
	return mm, nil
}

// NKX2FocusShiftSavedCfg mirrors mod_fshift_saved_cfg_t (12 B) in mod_focus_shift.h.
type NKX2FocusShiftSavedCfg struct {
	Shots     uint16 `json:"shots"`      // 1..300
	StepWidth uint8  `json:"step_width"` // 1..10
	IntervalS uint8  `json:"interval_s"` // 0..30
	ExpLock   bool   `json:"exp_lock"`
	AutoReset bool   `json:"auto_reset"`
	NewFolder bool   `json:"new_folder"`
	ResetNum  bool   `json:"reset_num"`
	Options   uint8  `json:"options"` // 0=PixelShift, 1=Off (Pure Focus Shift)
}

// NKX2FocusShift mirrors the 24-byte FNV-16 protected NKX2_TAG_FOCUS_SHIFT (0x0014)
// blob encoded by firmware/nknmod/mod_focus_shift.c:mod_focus_shift_pack_nkx2().
type NKX2FocusShift struct {
	Enabled        bool                   `json:"enabled"`
	SavedCfgValid  bool                   `json:"saved_cfg_valid"`
	StickyArmed    bool                   `json:"sticky_armed"`
	StartDelayMode uint8                  `json:"start_delay_mode"`
	StartDelayName string                 `json:"start_delay_name,omitempty"`
	FastFlags      uint8                  `json:"fast_flags"`
	StepLUTMode    uint8                  `json:"step_lut_mode"`
	StepLUTName    string                 `json:"step_lut_name,omitempty"`
	PersistMode    uint8                  `json:"persist_mode"`
	PersistName    string                 `json:"persist_name,omitempty"`
	SavedCfg       NKX2FocusShiftSavedCfg `json:"saved_cfg"`
	FNV16          uint16                 `json:"fnv16,omitempty"`
	FNV16Hex       string                 `json:"fnv16_hex,omitempty"`
}

func fnv16FocusShift(buf []byte) uint16 {
	var h uint32 = 0x811C9DC5
	for _, b := range buf {
		h ^= uint32(b)
		h *= 16777619
	}
	return uint16((h ^ (h >> 16)) & 0xFFFF)
}

// FocusShiftDelayName returns the canonical name for enum fshift_start_delay_mode.
func FocusShiftDelayName(mode uint8) string {
	switch mode {
	case FocusShiftDelayStock3s:
		return "stock_3s"
	case FocusShiftDelayFast1s:
		return "fast_1s"
	case FocusShiftDelayInstant:
		return "instant"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

// FocusShiftStepLUTName returns the canonical name for enum fshift_step_lut_mode.
func FocusShiftStepLUTName(mode uint8) string {
	switch mode {
	case FocusShiftStepStock:
		return "stock"
	case FocusShiftStepUnclamp:
		return "unclamp"
	case FocusShiftStepFine15x:
		return "fine_1.5x"
	case FocusShiftStepFine20x:
		return "fine_2.0x"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

// FocusShiftPersistName returns the canonical name for enum fshift_persist_mode.
func FocusShiftPersistName(mode uint8) string {
	switch mode {
	case FocusShiftPersistOff:
		return "off"
	case FocusShiftPersistAfterStack:
		return "after_stack"
	case FocusShiftPersistAlways:
		return "always"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

// EncodeNKX2FocusShift serializes fs into the exact 24-byte FNV-16 protected blob
// matching firmware/nknmod/mod_focus_shift.c:mod_focus_shift_pack_nkx2().
func EncodeNKX2FocusShift(fs *NKX2FocusShift) ([]byte, error) {
	if fs == nil {
		return nil, fmt.Errorf("nil NKX2FocusShift")
	}
	if fs.StartDelayMode >= FocusShiftDelayCount {
		return nil, fmt.Errorf("Focus Shift invalid start_delay_mode %d (want 0..%d)", fs.StartDelayMode, FocusShiftDelayCount-1)
	}
	if fs.StepLUTMode >= FocusShiftStepCount {
		return nil, fmt.Errorf("Focus Shift invalid step_lut_mode %d (want 0..%d)", fs.StepLUTMode, FocusShiftStepCount-1)
	}
	if fs.PersistMode >= FocusShiftPersistCount {
		return nil, fmt.Errorf("Focus Shift invalid persist_mode %d (want 0..%d)", fs.PersistMode, FocusShiftPersistCount-1)
	}
	out := make([]byte, FocusShiftNKX2Size)
	le := binary.LittleEndian
	le.PutUint16(out[0:2], FocusShiftNKX2Magic)
	out[2] = FocusShiftNKX2Version
	var hdrFlags uint8
	if fs.Enabled {
		hdrFlags |= 1 << 0
	}
	if fs.SavedCfgValid {
		hdrFlags |= 1 << 1
	}
	if fs.StickyArmed {
		hdrFlags |= 1 << 2
	}
	out[3] = hdrFlags
	out[4] = fs.StartDelayMode
	out[5] = fs.FastFlags & FocusShiftFastFlagAll
	out[6] = fs.StepLUTMode
	out[7] = fs.PersistMode
	le.PutUint16(out[8:10], fs.SavedCfg.Shots)
	out[10] = fs.SavedCfg.StepWidth
	out[11] = fs.SavedCfg.IntervalS
	if fs.SavedCfg.ExpLock {
		out[12] = 1
	}
	if fs.SavedCfg.AutoReset {
		out[13] = 1
	}
	if fs.SavedCfg.NewFolder {
		out[14] = 1
	}
	if fs.SavedCfg.ResetNum {
		out[15] = 1
	}
	if fs.SavedCfg.Options != 0 {
		out[16] = 1
	}
	csum := fnv16FocusShift(out[:22])
	le.PutUint16(out[22:24], csum)
	return out, nil
}

// DecodeNKX2FocusShift validates and decodes a 24-byte NKX2_TAG_FOCUS_SHIFT (0x0014)
// blob matching firmware/nknmod/mod_focus_shift.c:mod_focus_shift_unpack_nkx2().
func DecodeNKX2FocusShift(raw []byte) (*NKX2FocusShift, error) {
	if len(raw) != FocusShiftNKX2Size {
		return nil, fmt.Errorf("NKX2 Focus Shift TLV length %d != %d B", len(raw), FocusShiftNKX2Size)
	}
	le := binary.LittleEndian
	magic := le.Uint16(raw[0:2])
	if magic != FocusShiftNKX2Magic {
		return nil, fmt.Errorf("NKX2 Focus Shift bad magic 0x%04x (want 0x%04x \"FS\")", magic, FocusShiftNKX2Magic)
	}
	if raw[2] != FocusShiftNKX2Version {
		return nil, fmt.Errorf("NKX2 Focus Shift unsupported version %d (want %d)", raw[2], FocusShiftNKX2Version)
	}
	expect := fnv16FocusShift(raw[:22])
	stored := le.Uint16(raw[22:24])
	if expect != stored {
		return nil, fmt.Errorf("NKX2 Focus Shift FNV-16 mismatch: computed 0x%04x != stored 0x%04x", expect, stored)
	}
	dly := raw[4]
	flg := raw[5] & FocusShiftFastFlagAll
	lut := raw[6]
	prs := raw[7]
	if dly >= FocusShiftDelayCount || lut >= FocusShiftStepCount || prs >= FocusShiftPersistCount {
		return nil, fmt.Errorf("NKX2 Focus Shift enum out of range (delay=%d lut=%d persist=%d)", dly, lut, prs)
	}
	hdrFlags := raw[3]
	shots := le.Uint16(raw[8:10])
	stepW := raw[10]
	intS := raw[11]
	if hdrFlags&(1<<1) != 0 {
		if shots < 1 {
			shots = 1
		} else if shots > 300 {
			shots = 300
		}
		if stepW < 1 {
			stepW = 1
		} else if stepW > 10 {
			stepW = 10
		}
		if intS > 30 {
			intS = 30
		}
	}
	opts := uint8(0)
	if raw[16] != 0 {
		opts = 1
	}
	return &NKX2FocusShift{
		Enabled:        hdrFlags&(1<<0) != 0,
		SavedCfgValid:  hdrFlags&(1<<1) != 0,
		StickyArmed:    hdrFlags&(1<<2) != 0,
		StartDelayMode: dly,
		StartDelayName: FocusShiftDelayName(dly),
		FastFlags:      flg,
		StepLUTMode:    lut,
		StepLUTName:    FocusShiftStepLUTName(lut),
		PersistMode:    prs,
		PersistName:    FocusShiftPersistName(prs),
		SavedCfg: NKX2FocusShiftSavedCfg{
			Shots:     shots,
			StepWidth: stepW,
			IntervalS: intS,
			ExpLock:   raw[12] != 0,
			AutoReset: raw[13] != 0,
			NewFolder: raw[14] != 0,
			ResetNum:  raw[15] != 0,
			Options:   opts,
		},
		FNV16:    stored,
		FNV16Hex: fmt.Sprintf("0x%04x", stored),
	}, nil
}

// NKNCExt mirrors nkn_cfg_ext_t in firmware/nknmod/mod_cfg.h.
type NKNCExt struct {
	ProfileName    string          `json:"profile_name,omitempty"`
	ActiveProfID   uint8           `json:"active_prof_id,omitempty"`
	HUDProfPill    bool            `json:"hud_prof_pill,omitempty"`
	UILang          uint8           `json:"ui_lang"`
	UILangName      string          `json:"ui_lang_name"`
	MetaDisableMask uint8           `json:"meta_disable_mask,omitempty"`
	ActiveProfFile string          `json:"active_prof_file,omitempty"`
	ActiveProfCRC  uint32          `json:"active_prof_crc,omitempty"`
	LUTNameHash    uint32          `json:"lut_name_hash,omitempty"`
	VLogNameHash   uint32          `json:"vlog_name_hash,omitempty"`
	WAVNameHash    uint32          `json:"wav_name_hash,omitempty"`
	AFModels       [8]uint32       `json:"af_models,omitempty"`
	GyroMode       uint8           `json:"gyro_mode,omitempty"`
	GyroIBISComp   uint8           `json:"gyro_ibis_comp,omitempty"`
	GyroFlags      uint8           `json:"gyro_flags,omitempty"`
	ExtAFMode      uint8           `json:"ext_af_mode,omitempty"`
	ExtAFKPPpl     uint8           `json:"ext_af_kp_ppl,omitempty"`
	ExtAFKPAni     uint8           `json:"ext_af_kp_ani,omitempty"`
	ExtAFKPVeh     uint8           `json:"ext_af_kp_veh,omitempty"`
	ExtAFKPAero    uint8           `json:"ext_af_kp_aero,omitempty"`
	ExtAFKPBiasX   int8            `json:"ext_af_kp_bias_x,omitempty"`
	ExtAFKPBiasY   int8            `json:"ext_af_kp_bias_y,omitempty"`
	ExtAFKPFlags   uint8           `json:"ext_af_kp_flags,omitempty"`
	MyMenu         *NKX2MyMenu     `json:"my_menu,omitempty"`
	FocusShift     *NKX2FocusShift `json:"focus_shift,omitempty"`
	PUSCfg         *NKX2PUSCfg     `json:"pus_cfg,omitempty"`
	ModMask        *NKX2ModMask    `json:"mod_mask,omitempty"`
	UnknownTLVs    []NKX2TLV       `json:"unknown_tlvs,omitempty"`
}

// ModuleMaskEntry describes one granular optional module bit in NKX2_TAG_MOD_MASK (0x001C)
// matching docs/Z8_MODULE_MASK_ABI.md 1:1. Core DISP+i, System, Disarm/SafeExit,
// shutdown rollback, and IPU Slot-5 lockout are permanently protected and have no bit.
type ModuleMaskEntry struct {
	Bit     uint8    `json:"bit"`
	Mask    uint64   `json:"mask"`
	MaskHex string   `json:"mask_hex"`
	CMacro  string   `json:"c_macro"`
	Slug    string   `json:"slug"`
	Aliases []string `json:"aliases,omitempty"`
	Group   string   `json:"group"`
	Label   string   `json:"label"`
	Summary string   `json:"summary"`
}

// ModuleMaskCatalog lists all 22 frozen granular module bits (bits 0..21).
var ModuleMaskCatalog = []ModuleMaskEntry{
	{Bit: 0, Mask: ModBitStillRawPre, MaskHex: "0x00000001", CMacro: "NKN_MOD_BIT_STILL_RAW_PRE", Slug: "still-raw-pre", Aliases: []string{"raw-pre", "raw_pre"}, Group: "still", Label: "RAW Pre-Release", Summary: "RAW Pre-Release Capture (5..16 fr ring buffer)"},
	{Bit: 1, Mask: ModBitStillCHSpeed, MaskHex: "0x00000002", CMacro: "NKN_MOD_BIT_STILL_CH_SPEED", Slug: "still-ch-speed", Aliases: []string{"ch-speed", "ch_speed"}, Group: "still", Label: "CH Burst Speed", Summary: "Continuous High (CH) custom FPS / burst cadence override"},
	{Bit: 2, Mask: ModBitStillFormats, MaskHex: "0x00000004", CMacro: "NKN_MOD_BIT_STILL_FORMATS", Slug: "still-formats", Aliases: []string{"formats", "nef-heraw-heif"}, Group: "still", Label: "NEF / HE-RAW / HEIF", Summary: "NEF Preview Quality/Size, HE-RAW Target/BPP, 10-bit SDR HEIF"},
	{Bit: 3, Mask: ModBitStillWAV, MaskHex: "0x00000008", CMacro: "NKN_MOD_BIT_STILL_WAV", Slug: "still-wav", Aliases: []string{"wav", "shutter-wav"}, Group: "still", Label: "Shutter Sound WAV", Summary: "Custom Shutter Sound .WAV playback & scope"},
	{Bit: 4, Mask: ModBitVideoOpenGate, MaskHex: "0x00000010", CMacro: "NKN_MOD_BIT_VIDEO_OPENGATE", Slug: "video-opengate", Aliases: []string{"opengate", "nraw"}, Group: "video", Label: "Open Gate & Codecs", Summary: "3:2 Open Gate, Anamorphic Desqueeze, N-RAW / ProRes / H.265 / Custom FPS"},
	{Bit: 5, Mask: ModBitVideoLogPortrait, MaskHex: "0x00000020", CMacro: "NKN_MOD_BIT_VIDEO_LOG_PORTRAIT", Slug: "video-log", Aliases: []string{"vlog", "log-portrait"}, Group: "video", Label: "Video Log & Portrait", Summary: "Custom Video Log curves (.ZLG) & Portrait Auto-Rotate"},
	{Bit: 6, Mask: ModBitVideoCinemaMon, MaskHex: "0x00000040", CMacro: "NKN_MOD_BIT_VIDEO_CINEMA_MON", Slug: "cinema-mon", Aliases: []string{"cinema", "shutter-angle"}, Group: "video", Label: "Cinema Monitor & Angle", Summary: "Cinema Shutter Angle, LV Boost & NKNSCOP.NKX scopes"},
	{Bit: 7, Mask: ModBitVideoGyro, MaskHex: "0x00000080", CMacro: "NKN_MOD_BIT_VIDEO_GYRO", Slug: "gyro", Aliases: []string{"gyro-log", "gcsv"}, Group: "video", Label: "Gyro Motion Logger", Summary: "Passive 0-IBIS-Hook Gyroflow .GCSV / .BIM logger"},
	{Bit: 8, Mask: ModBitFocusMFHUD, MaskHex: "0x00000100", CMacro: "NKN_MOD_BIT_FOCUS_MF_HUD", Slug: "focus-mf-hud", Aliases: []string{"mf-hud", "peaking", "lens-hud"}, Group: "focus", Label: "MF Guide / Peaking / HUD", Summary: "MF Focus Guide, PDAF Dots, Lens/Status HUD, LV Sharpen, Peaking"},
	{Bit: 9, Mask: ModBitFocusExtAI, MaskHex: "0x00000200", CMacro: "NKN_MOD_BIT_FOCUS_EXT_AI", Slug: "ext-ai", Aliases: []string{"ai", "dual-npu", "af-model"}, Group: "focus", Label: "External AI & Dual-NPU", Summary: "External AF Bus (0x410EDD44), Dual-NPU M0+Slot8, Route-1 Drop-Ins, |Gx| assist"},
	{Bit: 10, Mask: ModBitFocusFacePrio, MaskHex: "0x00000400", CMacro: "NKN_MOD_BIT_FOCUS_FACE_PRIO", Slug: "face-prio", Aliases: []string{"faceprio", "faces"}, Group: "focus", Label: "Face Priority AF", Summary: "Registered Face Priority AF (FACEPRIO.NKX + FACES.DB)"},
	{Bit: 11, Mask: ModBitFocusPUS, MaskHex: "0x00000800", CMacro: "NKN_MOD_BIT_FOCUS_PUS", Slug: "pus", Aliases: []string{"focus-pus", "obstruction"}, Group: "focus", Label: "PUS Obstruction Filter", Summary: "Scoped Foreground Obstruction / PUS Countermeasure"},
	{Bit: 12, Mask: ModBitFocusTools, MaskHex: "0x00001000", CMacro: "NKN_MOD_BIT_FOCUS_TOOLS", Slug: "focus-tools", Aliases: []string{"focus-shift", "focus-pull"}, Group: "focus", Label: "Focus Shift / Limiter / Pull", Summary: "Focus Shift Turbo, Focus Limiter, Trap Focus, A-B Focus Pull"},
	{Bit: 13, Mask: ModBitExposureETTR, MaskHex: "0x00002000", CMacro: "NKN_MOD_BIT_EXPOSURE_ETTR", Slug: "exposure-ettr", Aliases: []string{"ettr", "auto-ettr"}, Group: "exposure", Label: "Auto-ETTR & Min Shutter", Summary: "Auto-ETTR / ETTL RAW metering, Highlight Ceiling, Auto-ISO Min Shutter"},
	{Bit: 14, Mask: ModBitExposureFlash, MaskHex: "0x00004000", CMacro: "NKN_MOD_BIT_EXPOSURE_FLASH", Slug: "exposure-flash", Aliases: []string{"flash", "fec"}, Group: "exposure", Label: "Flash Overrides", Summary: "Flash Mode, Flash Exposure Comp (FEC), Flash Comp Scope"},
	{Bit: 15, Mask: ModBitFilmLUT, MaskHex: "0x00008000", CMacro: "NKN_MOD_BIT_FILM_LUT", Slug: "film-lut", Aliases: []string{"lut", "luts"}, Group: "lut", Label: "Hardware 3D Film LUTs", Summary: "Hardware 3D Picture Control Film & Signature LUTs (.ZLT)"},
	{Bit: 16, Mask: ModBitSensorDXCMOS, MaskHex: "0x00010000", CMacro: "NKN_MOD_BIT_SENSOR_DX_CMOS", Slug: "sensor-cmos", Aliases: []string{"sensor", "dx-unlock", "cmos"}, Group: "sensor", Label: "DX Unlock & CMOS", Summary: "DX Full-Frame Unlock, HCG ISO, Black-Level Fix, Alt Gain, Timing/ADC"},
	{Bit: 17, Mask: ModBitPBWorkbench, MaskHex: "0x00020000", CMacro: "NKN_MOD_BIT_PB_WORKBENCH", Slug: "pb-workbench", Aliases: []string{"workbench", "burst-merge", "cevabrst"}, Group: "playback", Label: "Playback Burst & Workbench", Summary: "CEVABRST.NKX 8-mode merge & Playback Workbench / Split-Wipe"},
	{Bit: 18, Mask: ModBitPBBKTClover, MaskHex: "0x00040000", CMacro: "NKN_MOD_BIT_PB_BKT_CLOVER", Slug: "pb-bkt-clover", Aliases: []string{"clover", "bkt-hijack", "live-synth"}, Group: "playback", Label: "Clover & BKT Merge", Summary: "Playback Clover BKT shortcut & Shooting BKT Merge / Live Synth"},
	{Bit: 19, Mask: ModBitUSBIO, MaskHex: "0x00080000", CMacro: "NKN_MOD_BIT_USB_IO", Slug: "usb-io", Aliases: []string{"usb", "usb-ssd", "uvc"}, Group: "usb", Label: "USB SSD / UVC / Debug", Summary: "USB-C SSD recording, UVC output, USB data/speed/PTP debug, USB-ACM"},
	{Bit: 20, Mask: ModBitNativeUITouch, MaskHex: "0x00100000", CMacro: "NKN_MOD_BIT_NATIVE_UI_TOUCH", Slug: "native-ui-touch", Aliases: []string{"native-ui", "h-menu", "i-badge", "touch"}, Group: "ui", Label: "Native UI & Touch", Summary: "Native fn-h Menu, i-Menu Badges, Native Labels, Continuous Touch"},
	{Bit: 21, Mask: ModBitDebugTools, MaskHex: "0x00200000", CMacro: "NKN_MOD_BIT_DEBUG_TOOLS", Slug: "debug-tools", Aliases: []string{"debug", "tools-tab"}, Group: "debug", Label: "Debug / Tools Tab", Summary: "Debug/Tools OSD Tab (Save Log, Dump Mem, CMOS Probe, Meta Rec; Disarm/SafeExit kept)"},
}

// NKX2ModMask mirrors the 8-byte LE NKX2_TAG_MOD_MASK (0x001C) payload
// (u32 mask_lo, u32 mask_hi; 1=enabled, 0=disabled; absent = all-1s).
type NKX2ModMask struct {
	Mask          uint64   `json:"mask"`
	MaskLo        uint32   `json:"mask_lo"`
	MaskHi        uint32   `json:"mask_hi"`
	MaskHex       string   `json:"mask_hex"`
	EnabledCount  int      `json:"enabled_count"`
	DisabledCount int      `json:"disabled_count"`
	DisabledSlugs []string `json:"disabled_slugs,omitempty"`
}

// DefaultNKX2ModMask returns an all-enabled (0xFFFFFFFF_FFFFFFFF) module mask.
func DefaultNKX2ModMask() *NKX2ModMask {
	m := &NKX2ModMask{Mask: ModMaskDefault}
	m.RefreshNames()
	return m
}

// NewNKX2ModMask constructs a refreshed NKX2ModMask from a 64-bit mask.
func NewNKX2ModMask(mask uint64) *NKX2ModMask {
	m := &NKX2ModMask{Mask: mask}
	m.RefreshNames()
	return m
}

// IsDefault reports whether m is nil or has all 64 bits enabled (0xFFFFFFFF_FFFFFFFF).
func (m *NKX2ModMask) IsDefault() bool {
	return m == nil || m.Mask == ModMaskDefault
}

// IsEnabled reports whether module bit b (0..63) is enabled in m.
func (m *NKX2ModMask) IsEnabled(bit uint8) bool {
	if m == nil {
		return true
	}
	if bit >= 64 {
		return false
	}
	return (m.Mask & (uint64(1) << bit)) != 0
}

// RefreshNames updates derived lo/hi/hex fields and disabled module slug list.
func (m *NKX2ModMask) RefreshNames() {
	if m == nil {
		return
	}
	m.MaskLo = uint32(m.Mask)
	m.MaskHi = uint32(m.Mask >> 32)
	m.MaskHex = fmt.Sprintf("0x%016x", m.Mask)
	m.DisabledSlugs = nil
	en, dis := 0, 0
	for _, e := range ModuleMaskCatalog {
		if (m.Mask & e.Mask) != 0 {
			en++
		} else {
			dis++
			m.DisabledSlugs = append(m.DisabledSlugs, e.Slug)
		}
	}
	m.EnabledCount = en
	m.DisabledCount = dis
}

// EncodeNKX2ModMask encodes m into exact 8 bytes LE (u32 mask_lo, u32 mask_hi).
func EncodeNKX2ModMask(m *NKX2ModMask) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("nil NKX2ModMask")
	}
	out := make([]byte, NKX2ModMaskSize)
	binary.LittleEndian.PutUint32(out[0:4], uint32(m.Mask))
	binary.LittleEndian.PutUint32(out[4:8], uint32(m.Mask>>32))
	return out, nil
}

// DecodeNKX2ModMask parses an exact 8-byte NKX2_TAG_MOD_MASK (0x001C) payload.
func DecodeNKX2ModMask(raw []byte) (*NKX2ModMask, error) {
	if len(raw) != NKX2ModMaskSize {
		return nil, fmt.Errorf("NKX2 mod_mask TLV length %d != %d B", len(raw), NKX2ModMaskSize)
	}
	lo := binary.LittleEndian.Uint32(raw[0:4])
	hi := binary.LittleEndian.Uint32(raw[4:8])
	return NewNKX2ModMask(uint64(lo) | (uint64(hi) << 32)), nil
}

func normModSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.ReplaceAll(s, "_", "-")
}

// LookupModuleMaskEntry resolves a module slug, alias, C macro, or bit index (0..21).
func LookupModuleMaskEntry(tok string) (*ModuleMaskEntry, error) {
	raw := strings.TrimSpace(tok)
	if raw == "" {
		return nil, fmt.Errorf("empty module token")
	}
	norm := normModSlug(raw)
	upper := strings.ToUpper(raw)
	for i := range ModuleMaskCatalog {
		e := &ModuleMaskCatalog[i]
		if e.Slug == norm || e.CMacro == upper {
			return e, nil
		}
		for _, a := range e.Aliases {
			if normModSlug(a) == norm {
				return e, nil
			}
		}
	}
	if v, err := strconv.ParseUint(raw, 0, 8); err == nil {
		for i := range ModuleMaskCatalog {
			if uint64(ModuleMaskCatalog[i].Bit) == v {
				return &ModuleMaskCatalog[i], nil
			}
		}
	}
	return nil, fmt.Errorf("unknown module %q (run 'nknopen z8 profile modules --list' to list all %d module slugs)", tok, len(ModuleMaskCatalog))
}

// ParseModuleMaskTokens parses one or more comma-separated module slugs/aliases/bits
// into a combined 64-bit mask and deduplicated canonical slug list.
func ParseModuleMaskTokens(items []string) (uint64, []string, error) {
	var mask uint64
	var slugs []string
	seen := make(map[uint8]bool)
	for _, rawItem := range items {
		for _, tok := range strings.Split(rawItem, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			e, err := LookupModuleMaskEntry(tok)
			if err != nil {
				return 0, nil, err
			}
			mask |= e.Mask
			if !seen[e.Bit] {
				seen[e.Bit] = true
				slugs = append(slugs, e.Slug)
			}
		}
	}
	return mask, slugs, nil
}

// NewDefaultNKNCV2File constructs a clean default 64-byte NKNC v1 config struct
// ready for NKX2 extension editing and encoding.
func NewDefaultNKNCV2File() *NKNCV2File {
	f := &NKNCV2File{
		Magic:   NKNCMagic,
		Version: NKNCVersion,
		BodyLen: NKNCV2BodyLen,
		Summary: "Stock",
		Ext: NKNCExt{
			UILang:     NKX2UILangEN,
			UILangName: NKX2UILangName(NKX2UILangEN),
		},
	}
	f.V1CRC32 = crc32.ChecksumIEEE(f.Body[:])
	f.V1CRC32Hex = fmt.Sprintf("0x%08x", f.V1CRC32)
	f.SnapshotCRC32 = NKNCSnapshotCRC32(f.Body, &f.Ext)
	return f
}

// NKX2PUSCfg mirrors the 12-byte mod_pus_cfg_t serialized inside NKX2_TAG_PUS_CFG (0x0017)
// in firmware/nknmod/mod_pus.h & mod_pus.c.
type NKX2PUSCfg struct {
	Version          uint8    `json:"version"`
	TriggerMode      uint8    `json:"trigger_mode"`
	TriggerModeName  string   `json:"trigger_mode_name,omitempty"`
	MarginMode       uint8    `json:"margin_mode"`
	MarginModeName   string   `json:"margin_mode_name,omitempty"`
	SurfaceClass     uint8    `json:"surface_class"`
	SurfaceClassName string   `json:"surface_class_name,omitempty"`
	DblTapMs         uint16   `json:"dbl_tap_ms"`
	Flags            uint16   `json:"flags"`
	FlagsHex         string   `json:"flags_hex,omitempty"`
	FlagNames        []string `json:"flag_names,omitempty"`
	RetireYawDeg     uint8    `json:"retire_yaw_deg"`
}

// DefaultNKX2PUSCfg returns the factory default mod_pus_cfg_t matching mod_pus_cfg_defaults().
func DefaultNKX2PUSCfg() *NKX2PUSCfg {
	p := &NKX2PUSCfg{
		Version:      NKX2PUSCfgVersion,
		TriggerMode:  PUSTrigDblS1,
		MarginMode:   PUSMarginAutoDoF,
		SurfaceClass: PUSSurfAuto,
		DblTapMs:     NKX2PUSDblTapDefMs,
		Flags:        PUSCfgFlagDefault,
		RetireYawDeg: NKX2PUSRetireYawDef,
	}
	p.RefreshNames()
	return p
}

// PUSTriggerModeName returns the canonical token for enum mod_pus_trigger_mode.
func PUSTriggerModeName(v uint8) string {
	switch v {
	case PUSTrigOff:
		return "off"
	case PUSTrigDblS1:
		return "dbl_s1"
	case PUSTrigDblAFON:
		return "dbl_afon"
	case PUSTrigAFONConfirm:
		return "afon_confirm"
	case PUSTrigRingPush:
		return "ring_push"
	case PUSTrigTouchOnly:
		return "touch_only"
	case PUSTrigMenuOnly:
		return "menu_only"
	default:
		return fmt.Sprintf("unknown(%d)", v)
	}
}

// ParsePUSTriggerMode parses a CLI trigger mode name or numeric value (0..6).
func ParsePUSTriggerMode(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "off", "disabled":
		return PUSTrigOff, nil
	case "1", "dbl_s1", "dbl-s1", "s1":
		return PUSTrigDblS1, nil
	case "2", "dbl_afon", "dbl-afon", "afon":
		return PUSTrigDblAFON, nil
	case "3", "afon_confirm", "afon-confirm", "confirm":
		return PUSTrigAFONConfirm, nil
	case "4", "ring_push", "ring-push", "ring":
		return PUSTrigRingPush, nil
	case "5", "touch_only", "touch-only", "touch":
		return PUSTrigTouchOnly, nil
	case "6", "menu_only", "menu-only", "menu":
		return PUSTrigMenuOnly, nil
	default:
		return 0, fmt.Errorf("invalid PUS trigger mode %q (want off|dbl_s1|dbl_afon|afon_confirm|ring_push|touch_only|menu_only)", s)
	}
}

// PUSMarginModeName returns the canonical token for enum mod_pus_margin_mode.
func PUSMarginModeName(v uint8) string {
	switch v {
	case PUSMarginAutoDoF:
		return "auto_dof"
	case PUSMargin0p2m:
		return "0.2m"
	case PUSMargin0p5m:
		return "0.5m"
	case PUSMargin1p0m:
		return "1.0m"
	case PUSMarginEncFine:
		return "enc_fine"
	case PUSMarginEncMed:
		return "enc_med"
	case PUSMarginEncWide:
		return "enc_wide"
	default:
		return fmt.Sprintf("unknown(%d)", v)
	}
}

// ParsePUSMarginMode parses a CLI margin mode token or numeric value (0..6).
func ParsePUSMarginMode(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "auto_dof", "auto-dof", "auto":
		return PUSMarginAutoDoF, nil
	case "1", "0.2m", "0p2m":
		return PUSMargin0p2m, nil
	case "2", "0.5m", "0p5m":
		return PUSMargin0p5m, nil
	case "3", "1.0m", "1p0m", "1m":
		return PUSMargin1p0m, nil
	case "4", "enc_fine", "enc-fine", "fine":
		return PUSMarginEncFine, nil
	case "5", "enc_med", "enc-med", "med":
		return PUSMarginEncMed, nil
	case "6", "enc_wide", "enc-wide", "wide":
		return PUSMarginEncWide, nil
	default:
		return 0, fmt.Errorf("invalid PUS margin mode %q (want auto_dof|0.2m|0.5m|1.0m|enc_fine|enc_med|enc_wide)", s)
	}
}

// PUSSurfaceClassName returns the canonical token for enum mod_pus_surface_class.
func PUSSurfaceClassName(v uint8) string {
	switch v {
	case PUSSurfAuto:
		return "auto"
	case PUSSurfMeshFence:
		return "mesh_fence"
	case PUSSurfDirtyGlass:
		return "dirty_glass"
	case PUSSurfBarsFoliage:
		return "bars_foliage"
	default:
		return fmt.Sprintf("unknown(%d)", v)
	}
}

// ParsePUSSurfaceClass parses a CLI surface class token or numeric value (0..3).
func ParsePUSSurfaceClass(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "auto":
		return PUSSurfAuto, nil
	case "1", "mesh_fence", "mesh-fence", "fence", "mesh":
		return PUSSurfMeshFence, nil
	case "2", "dirty_glass", "dirty-glass", "glass":
		return PUSSurfDirtyGlass, nil
	case "3", "bars_foliage", "bars-foliage", "bars", "foliage":
		return PUSSurfBarsFoliage, nil
	default:
		return 0, fmt.Errorf("invalid PUS surface class %q (want auto|mesh_fence|dirty_glass|bars_foliage)", s)
	}
}

// FormatPUSCfgFlags decodes PUS_CFG_F_* bitmask bits 0..5 into canonical tokens.
func FormatPUSCfgFlags(flags uint16) []string {
	type bitName struct {
		bit  uint16
		name string
	}
	defs := []bitName{
		{PUSCfgFlagRetireYaw60, "retire_yaw"},
		{PUSCfgFlagReTapToggle, "retap_toggle"},
		{PUSCfgFlagLensStbyClr, "lens_stby_clr"},
		{PUSCfgFlagActiveLimiter, "active_limiter"},
		{PUSCfgFlagWideAPHint, "wide_ap_hint"},
		{PUSCfgFlagCevaDePUSHint, "ceva_depus_hint"},
	}
	var out []string
	for _, d := range defs {
		if flags&d.bit != 0 {
			out = append(out, d.name)
		}
	}
	return out
}

// RefreshNames populates derived human-readable labels on p.
func (p *NKX2PUSCfg) RefreshNames() {
	if p == nil {
		return
	}
	p.TriggerModeName = PUSTriggerModeName(p.TriggerMode)
	p.MarginModeName = PUSMarginModeName(p.MarginMode)
	p.SurfaceClassName = PUSSurfaceClassName(p.SurfaceClass)
	p.FlagsHex = fmt.Sprintf("0x%04x", p.Flags)
	p.FlagNames = FormatPUSCfgFlags(p.Flags)
}

// Sanitize clamps all fields in-place matching firmware/nknmod/mod_pus.c:mod_pus_cfg_sanitize().
func (p *NKX2PUSCfg) Sanitize() {
	if p == nil {
		return
	}
	p.Version = NKX2PUSCfgVersion
	if p.TriggerMode >= PUSTrigCount {
		p.TriggerMode = PUSTrigDblS1
	}
	if p.MarginMode >= PUSMarginCount {
		p.MarginMode = PUSMarginAutoDoF
	}
	if p.SurfaceClass >= PUSSurfCount {
		p.SurfaceClass = PUSSurfAuto
	}
	if p.DblTapMs < NKX2PUSDblTapMinMs {
		p.DblTapMs = NKX2PUSDblTapMinMs
	} else if p.DblTapMs > NKX2PUSDblTapMaxMs {
		p.DblTapMs = NKX2PUSDblTapMaxMs
	}
	p.Flags &= PUSCfgFlagValidMask
	if p.RetireYawDeg < NKX2PUSRetireYawMin {
		p.RetireYawDeg = NKX2PUSRetireYawMin
	} else if p.RetireYawDeg > NKX2PUSRetireYawMax {
		p.RetireYawDeg = NKX2PUSRetireYawMax
	}
	p.RefreshNames()
}

// IsDefault returns true when p is nil or matches mod_pus_cfg_is_default() after sanitization.
func (p *NKX2PUSCfg) IsDefault() bool {
	if p == nil {
		return true
	}
	cp := *p
	cp.Sanitize()
	return cp.TriggerMode == PUSTrigDblS1 &&
		cp.MarginMode == PUSMarginAutoDoF &&
		cp.SurfaceClass == PUSSurfAuto &&
		cp.DblTapMs == NKX2PUSDblTapDefMs &&
		cp.Flags == PUSCfgFlagDefault &&
		cp.RetireYawDeg == NKX2PUSRetireYawDef
}

// EncodeNKX2PUSCfg serializes p into the exact 12-byte LE wire format matching
// firmware/nknmod/mod_pus.c:mod_pus_serialize_tlv().
func EncodeNKX2PUSCfg(p *NKX2PUSCfg) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("nil NKX2PUSCfg")
	}
	cp := *p
	cp.Sanitize()
	out := make([]byte, NKX2PUSCfgSize)
	out[0] = cp.Version
	out[1] = cp.TriggerMode
	out[2] = cp.MarginMode
	out[3] = cp.SurfaceClass
	binary.LittleEndian.PutUint16(out[4:6], cp.DblTapMs)
	binary.LittleEndian.PutUint16(out[6:8], cp.Flags)
	out[8] = cp.RetireYawDeg
	// out[9..11] remain 0 (reserved)
	return out, nil
}

// DecodeNKX2PUSCfg parses and sanitizes a 12-byte NKX2_TAG_PUS_CFG (0x0017) TLV
// value matching firmware/nknmod/mod_pus.c:mod_pus_deserialize_tlv().
func DecodeNKX2PUSCfg(raw []byte) (*NKX2PUSCfg, error) {
	if len(raw) != NKX2PUSCfgSize {
		return nil, fmt.Errorf("NKX2 PUS config TLV length %d != %d B", len(raw), NKX2PUSCfgSize)
	}
	if raw[0] != NKX2PUSCfgVersion {
		return nil, fmt.Errorf("NKX2 PUS config unsupported version %d (want %d)", raw[0], NKX2PUSCfgVersion)
	}
	p := &NKX2PUSCfg{
		Version:      raw[0],
		TriggerMode:  raw[1],
		MarginMode:   raw[2],
		SurfaceClass: raw[3],
		DblTapMs:     binary.LittleEndian.Uint16(raw[4:6]),
		Flags:        binary.LittleEndian.Uint16(raw[6:8]),
		RetireYawDeg: raw[8],
	}
	p.Sanitize()
	return p, nil
}

// NKNCV2File represents a complete NKNC v1 (+ optional NKX2 v1 trailer) settings/profile file.
type NKNCV2File struct {
	Magic         uint32   `json:"magic"`
	Version       uint16   `json:"version"`
	BodyLen       uint16   `json:"body_len"`
	V1CRC32       uint32   `json:"v1_crc32"`
	V1CRC32Hex    string   `json:"v1_crc32_hex"`
	Reserved      uint32   `json:"reserved,omitempty"`
	Body          [48]byte `json:"-"`
	Summary       string   `json:"summary"`
	HasNKX2       bool     `json:"has_nkx2"`
	NKX2Valid     bool     `json:"nkx2_valid"`
	NKX2Version   uint16   `json:"nkx2_version,omitempty"`
	NKX2TLVBytes  uint16   `json:"nkx2_tlv_bytes,omitempty"`
	NKX2CRC32     uint32   `json:"nkx2_crc32,omitempty"`
	NKX2CRC32Hex  string   `json:"nkx2_crc32_hex,omitempty"`
	NKX2Flags     uint32   `json:"nkx2_flags,omitempty"`
	NKX2Error     string   `json:"nkx2_error,omitempty"`
	Ext           NKNCExt  `json:"ext"`
	SnapshotCRC32 uint32   `json:"snapshot_crc32"`
}

func nkx2TLVStreamValid(p []byte) bool {
	pos := 0
	for pos < len(p) {
		if pos+4 > len(p) {
			return false
		}
		tlen := int(binary.LittleEndian.Uint16(p[pos+2 : pos+4]))
		if pos+4+tlen > len(p) {
			return false
		}
		pos += 4 + tlen
	}
	return true
}

func nkx2ReadFixedStr(val []byte, capBytes int) string {
	lim := len(val)
	if lim >= capBytes {
		lim = capBytes - 1
	}
	end := 0
	for end < lim && val[end] != 0 {
		end++
	}
	return string(val[:end])
}

// NKNCSnapshotCRC32 computes the exact settings fingerprint matching
// mod_cfg_snapshot_crc32() in firmware/nknmod/mod_cfg.c:
//   - Base 100 bytes unchanged when both MyMenu and FocusShift TLVs are absent
//     (100% backwards-compatible with legacy/Wave-3 profiles).
//   - When either is non-empty, appends [u8 mm_len][u8 fs_len][my_menu_tlv][focus_shift_tlv]
//     (capped 68 / 24 B) and computes IEEE CRC-32 over 102 + mm_len + fs_len bytes.
// NKX2ExtAFModeName returns the canonical display label for NKX2TagExtAFCfg mode.
func NKX2ExtAFModeName(mode uint8) string {
	switch mode {
	case NKX2ExtAFStock:
		return "stock"
	case NKX2ExtAFHybrid:
		return "hybrid"
	case NKX2ExtAFFull:
		return "full"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

// NKX2ExtAFSkelPolicyName returns the canonical label for the 3-state POSESKEL policy.
func NKX2ExtAFSkelPolicyName(pol uint8) string {
	switch pol {
	case NKX2ExtAFSkelOff:
		return "off"
	case NKX2ExtAFSkelFallbackOnly:
		return "fallback_only"
	case NKX2ExtAFSkelFullAcquire:
		return "full_acquire"
	default:
		return fmt.Sprintf("unknown(%d)", pol)
	}
}

func nkx2ExtAFNormalizeFlags(raw uint8) uint8 {
	f := raw & NKX2ExtAFKPFlagsMask
	if ((f & NKX2ExtAFSkelPolMask) >> NKX2ExtAFSkelPolShift) >= NKX2ExtAFSkelCount {
		f &= NKX2ExtAFHeadingAlign
	}
	return f
}

// ExtAFSkelPolicy decodes the 3-state POSESKEL policy (0=Off, 1=FallbackOnly [default], 2=FullAcquire)
// from zero-is-default wire bits [2:1] of ExtAFKPFlags.
func (ext *NKNCExt) ExtAFSkelPolicy() uint8 {
	if ext == nil {
		return NKX2ExtAFSkelFallbackOnly
	}
	wire := (nkx2ExtAFNormalizeFlags(ext.ExtAFKPFlags) & NKX2ExtAFSkelPolMask) >> NKX2ExtAFSkelPolShift
	switch wire {
	case 1:
		return NKX2ExtAFSkelOff
	case 2:
		return NKX2ExtAFSkelFullAcquire
	default:
		return NKX2ExtAFSkelFallbackOnly
	}
}

// SetExtAFSkelPolicy stores logical POSESKEL policy (0=Off, 1=FallbackOnly, 2=FullAcquire)
// into zero-is-default wire bits [2:1] of ExtAFKPFlags while preserving heading-align bit 0.
func (ext *NKNCExt) SetExtAFSkelPolicy(pol uint8) {
	if ext == nil {
		return
	}
	var wire uint8
	switch pol {
	case NKX2ExtAFSkelOff:
		wire = 1
	case NKX2ExtAFSkelFullAcquire:
		wire = 2
	default:
		wire = 0
	}
	ext.ExtAFKPFlags = (ext.ExtAFKPFlags & NKX2ExtAFHeadingAlign) | (wire << NKX2ExtAFSkelPolShift)
}

func nkx2ExtAFClampBias(v int8) int8 {
	if v < -40 {
		return -40
	}
	if v > 40 {
		return 40
	}
	return v
}

func nkx2ExtAFIsDefault(ext *NKNCExt) bool {
	if ext == nil {
		return true
	}
	return ext.ExtAFMode == 0 &&
		ext.ExtAFKPPpl == 0 &&
		ext.ExtAFKPAni == 0 &&
		ext.ExtAFKPVeh == 0 &&
		ext.ExtAFKPAero == 0 &&
		ext.ExtAFKPBiasX == 0 &&
		ext.ExtAFKPBiasY == 0 &&
		nkx2ExtAFNormalizeFlags(ext.ExtAFKPFlags) == 0
}

func nkx2ExtAFEncodeBytes(ext *NKNCExt) [8]byte {
	var raw [8]byte
	if ext == nil {
		return raw
	}
	if ext.ExtAFMode < NKX2ExtAFCount {
		raw[0] = ext.ExtAFMode
	}
	if ext.ExtAFKPPpl <= 5 {
		raw[1] = ext.ExtAFKPPpl
	}
	if ext.ExtAFKPAni <= 3 {
		raw[2] = ext.ExtAFKPAni
	}
	if ext.ExtAFKPVeh <= 3 {
		raw[3] = ext.ExtAFKPVeh
	}
	if ext.ExtAFKPAero <= 3 {
		raw[4] = ext.ExtAFKPAero
	}
	raw[5] = byte(nkx2ExtAFClampBias(ext.ExtAFKPBiasX))
	raw[6] = byte(nkx2ExtAFClampBias(ext.ExtAFKPBiasY))
	raw[7] = nkx2ExtAFNormalizeFlags(ext.ExtAFKPFlags)
	return raw
}

func NKNCSnapshotCRC32(body [48]byte, ext *NKNCExt) uint32 {
	var buf [100 + 2 + 68 + FocusShiftNKX2Size + 8 + NKX2PUSCfgSize + NKX2ModMaskSize]byte
	copy(buf[:48], body[:])
	buf[NKNCKeyDisarmed] = 0
	le := binary.LittleEndian
	total := 100
	if ext != nil {
		le.PutUint32(buf[48:52], ext.LUTNameHash)
		le.PutUint32(buf[52:56], ext.VLogNameHash)
		le.PutUint32(buf[56:60], ext.WAVNameHash)
		le.PutUint32(buf[60:64], uint32(ext.UILang))
		for k := 0; k < 8; k++ {
			le.PutUint32(buf[64+k*4:68+k*4], ext.AFModels[k])
		}
		if ext.GyroMode <= NKX2GyroModeAll {
			buf[96] = ext.GyroMode
		}
		if ext.GyroIBISComp != 0 {
			buf[97] = 1
		}
		buf[98] = ext.GyroFlags
		buf[99] = ext.MetaDisableMask & NKX2MetaDisAll

		var mmRaw, fsRaw []byte
		if ext.MyMenu != nil && !ext.MyMenu.IsDefault() {
			if b, err := EncodeNKX2MyMenu(ext.MyMenu); err == nil {
				if len(b) > 68 {
					b = b[:68]
				}
				mmRaw = b
			}
		}
		if ext.FocusShift != nil {
			if b, err := EncodeNKX2FocusShift(ext.FocusShift); err == nil {
				if len(b) > FocusShiftNKX2Size {
					b = b[:FocusShiftNKX2Size]
				}
				fsRaw = b
			}
		}
		if len(mmRaw) > 0 || len(fsRaw) > 0 {
			buf[100] = uint8(len(mmRaw))
			buf[101] = uint8(len(fsRaw))
			total = 102
			copy(buf[total:], mmRaw)
			total += len(mmRaw)
			copy(buf[total:], fsRaw)
			total += len(fsRaw)
		}
		if !nkx2ExtAFIsDefault(ext) {
			eaf := nkx2ExtAFEncodeBytes(ext)
			copy(buf[total:], eaf[:])
			total += len(eaf)
		}
		if ext.PUSCfg != nil && !ext.PUSCfg.IsDefault() {
			if pusRaw, err := EncodeNKX2PUSCfg(ext.PUSCfg); err == nil {
				copy(buf[total:], pusRaw)
				total += len(pusRaw)
			}
		}
		if ext.ModMask != nil && !ext.ModMask.IsDefault() {
			if mmb, err := EncodeNKX2ModMask(ext.ModMask); err == nil {
				copy(buf[total:], mmb)
				total += len(mmb)
			}
		}
	}
	return crc32.ChecksumIEEE(buf[:total])
}

// NKNCProfileSummary produces the concise feature summary matching prof_format_summary() in mod_cfg.c.
func NKNCProfileSummary(body [48]byte, ext ...*NKNCExt) string {
	preTok := [...]string{"", "PRE 5fr", "PRE 8fr", "PRE 11fr", "PRE 14fr", "PRE 16fr"}
	desqTok := [...]string{"", "1.25x", "1.33x", "1.5x", "1.6x", "1.8x", "2.0x"}
	var toks []string

	if body[7] != 0 {
		switch body[7] {
		case 1:
			toks = append(toks, "OG 8K")
		case 2:
			toks = append(toks, "OG 4K")
		case 3:
			toks = append(toks, "OG 5K")
		default:
			toks = append(toks, "OG 3:2")
		}
	}
	if int(body[28]) > 0 && int(body[28]) < len(desqTok) {
		toks = append(toks, desqTok[body[28]])
	}
	if int(body[0]) > 0 && int(body[0]) < len(preTok) {
		toks = append(toks, preTok[body[0]])
	}
	if body[32] != 0 {
		toks = append(toks, "LUT")
	}
	if body[43] != 0 {
		toks = append(toks, "VLOG")
	}
	if body[20] > 0 && body[20] < 6 {
		if body[20] <= 3 {
			toks = append(toks, "ETTR")
		} else {
			toks = append(toks, "ETTL")
		}
	}
	if body[14] != 0 {
		toks = append(toks, "MF")
	}
	if body[17] != 0 {
		toks = append(toks, "SUBJ")
	}
	if body[42] != 0 {
		toks = append(toks, "HEIF")
	}
	if body[35] != 0 {
		toks = append(toks, "ALT")
	}
	if body[36] != 0 {
		toks = append(toks, "FAST")
	}
	if body[33] != 0 {
		toks = append(toks, "HCG")
	}
	if body[34] != 0 {
		toks = append(toks, "BH")
	}
	if body[5] != 0 {
		toks = append(toks, "HERAW")
	}
	if body[8] != 0 {
		toks = append(toks, "NRAW")
	}
	if body[3] != 0 {
		toks = append(toks, "NEF")
	}
	if body[12] != 0 {
		toks = append(toks, "DX")
	}
	if body[13] != 0 || body[29] != 0 {
		toks = append(toks, "USM")
	}
	if body[18] != 0 {
		toks = append(toks, "HUD")
	}
	if body[39] != 0 {
		toks = append(toks, "PORT")
	}
	if body[40] != 0 {
		toks = append(toks, "WAV")
	}
	if body[24] != 0 {
		toks = append(toks, "MTV")
	}
	if len(ext) > 0 && ext[0] != nil && ext[0].GyroMode != 0 {
		toks = append(toks, "GYRO")
	}
	if len(ext) > 0 && ext[0] != nil && ext[0].ExtAFMode != 0 {
		toks = append(toks, "EXTAF")
	}
	if len(toks) == 0 {
		return "Stock"
	}
	return strings.Join(toks, ", ")
}

// ParseNKNCFile decodes a legacy 64 B (or 33..48 B body) "NKNC" v1 file and any
// appended "NKX2" v1 TLV trailer.
//
// Matching mod_cfg.c:cfg_parse_bounce(), invalid v1 headers or v1 CRC-32 errors
// fail hard, while a corrupt/malformed NKX2 trailer is cleanly isolated: the valid
// v1 Body is preserved, Ext remains at safe defaults, HasNKX2=true, NKX2Valid=false,
// and NKX2Error explains why the trailer was isolated.
func ParseNKNCFile(raw []byte) (*NKNCV2File, error) {
	if len(raw) < int(NKNCHdrSize) {
		return nil, fmt.Errorf("NKNC file too short: %d B < %d B header", len(raw), NKNCHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNCMagic {
		return nil, fmt.Errorf("NKNC bad magic 0x%08x (want 0x%08x \"NKNC\")", magic, NKNCMagic)
	}
	ver := le.Uint16(raw[0x04:0x06])
	if ver != NKNCVersion {
		return nil, fmt.Errorf("NKNC unsupported version %d (want %d)", ver, NKNCVersion)
	}
	blen := le.Uint16(raw[0x06:0x08])
	if blen < NKNCLegacyBodyLen || blen > NKNCBodyCap {
		return nil, fmt.Errorf("NKNC invalid body_len %d (want %d..%d)", blen, NKNCLegacyBodyLen, NKNCBodyCap)
	}
	xoff := int(NKNCHdrSize) + int(blen)
	if len(raw) < xoff {
		return nil, fmt.Errorf("NKNC file truncated: %d B < %d B", len(raw), xoff)
	}
	v1CRC := le.Uint32(raw[0x08:0x0C])
	reserved := le.Uint32(raw[0x0C:0x10])
	gotV1CRC := crc32.ChecksumIEEE(raw[NKNCHdrSize:xoff])
	if gotV1CRC != v1CRC {
		return nil, fmt.Errorf("NKNC v1 IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x", gotV1CRC, v1CRC)
	}

	f := &NKNCV2File{
		Magic:      magic,
		Version:    ver,
		BodyLen:    blen,
		V1CRC32:    v1CRC,
		V1CRC32Hex: fmt.Sprintf("0x%08x", v1CRC),
		Reserved:   reserved,
		Ext: NKNCExt{
			UILang:     NKX2UILangEN,
			UILangName: NKX2UILangName(NKX2UILangEN),
		},
	}
	copy(f.Body[:], raw[NKNCHdrSize:xoff])
	f.Summary = NKNCProfileSummary(f.Body)

	// No trailing bytes: pure legacy NKNC v1 file.
	if len(raw) == xoff {
		f.SnapshotCRC32 = NKNCSnapshotCRC32(f.Body, &f.Ext)
		return f, nil
	}

	// Trailing bytes present: parse & validate optional NKX2 v1 trailer with isolation.
	f.HasNKX2 = true
	isolate := func(reason string) (*NKNCV2File, error) {
		f.NKX2Valid = false
		f.NKX2Error = reason
		f.Ext = NKNCExt{
			UILang:     NKX2UILangEN,
			UILangName: NKX2UILangName(NKX2UILangEN),
		}
		f.SnapshotCRC32 = NKNCSnapshotCRC32(f.Body, &f.Ext)
		return f, nil
	}

	if len(raw) < xoff+NKX2HdrSize {
		return isolate(fmt.Sprintf("NKX2 trailer truncated: %d trailing B < %d B header", len(raw)-xoff, NKX2HdrSize))
	}
	xh := raw[xoff : xoff+NKX2HdrSize]
	xmagic := le.Uint32(xh[0x00:0x04])
	xver := le.Uint16(xh[0x04:0x06])
	xlen := le.Uint16(xh[0x06:0x08])
	xcrc := le.Uint32(xh[0x08:0x0C])
	xflags := le.Uint32(xh[0x0C:0x10])

	f.NKX2Version = xver
	f.NKX2TLVBytes = xlen
	f.NKX2CRC32 = xcrc
	f.NKX2CRC32Hex = fmt.Sprintf("0x%08x", xcrc)
	f.NKX2Flags = xflags

	if xmagic != NKX2Magic {
		return isolate(fmt.Sprintf("NKX2 bad magic 0x%08x (want 0x%08x \"NKX2\")", xmagic, NKX2Magic))
	}
	if xver != NKX2Version {
		return isolate(fmt.Sprintf("NKX2 unsupported version %d (want %d)", xver, NKX2Version))
	}
	if int(xlen) > NKX2MaxTLVBytes {
		return isolate(fmt.Sprintf("NKX2 tlv_bytes %d exceeds max %d", xlen, NKX2MaxTLVBytes))
	}
	if xoff+NKX2HdrSize+int(xlen) > len(raw) {
		return isolate(fmt.Sprintf("NKX2 TLV payload truncated: have %d B, need %d B", len(raw)-(xoff+NKX2HdrSize), xlen))
	}

	tlvStream := raw[xoff+NKX2HdrSize : xoff+NKX2HdrSize+int(xlen)]
	gotXCRC := crc32.ChecksumIEEE(tlvStream)
	if gotXCRC != xcrc {
		return isolate(fmt.Sprintf("NKX2 IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x", gotXCRC, xcrc))
	}
	if !nkx2TLVStreamValid(tlvStream) {
		return isolate("NKX2 malformed TLV framing")
	}

	pos := 0
	for pos < len(tlvStream) {
		tag := le.Uint16(tlvStream[pos : pos+2])
		tlen := int(le.Uint16(tlvStream[pos+2 : pos+4]))
		val := tlvStream[pos+4 : pos+4+tlen]
		handled := true

		switch tag {
		case NKX2TagProfileName:
			f.Ext.ProfileName = nkx2ReadFixedStr(val, NKX2StrCap)
		case NKX2TagActiveProf:
			if tlen >= 2 {
				f.Ext.ActiveProfID = val[0]
				f.Ext.HUDProfPill = val[1] != 0
			}
		case NKX2TagActiveProfFile:
			f.Ext.ActiveProfFile = nkx2ReadFixedStr(val, NKX2StrCap)
		case NKX2TagActiveProfCRC:
			if tlen == 4 {
				f.Ext.ActiveProfCRC = le.Uint32(val)
			}
		case NKX2TagLUTNameHash:
			if tlen == 4 {
				f.Ext.LUTNameHash = le.Uint32(val)
			}
		case NKX2TagVLogNameHash:
			if tlen == 4 {
				f.Ext.VLogNameHash = le.Uint32(val)
			}
		case NKX2TagWAVNameHash:
			if tlen == 4 {
				f.Ext.WAVNameHash = le.Uint32(val)
			}
		case NKX2TagUILang:
			if tlen >= 1 {
				if val[0] <= NKX2UILangZH {
					f.Ext.UILang = val[0]
				} else {
					f.Ext.UILang = NKX2UILangEN
				}
			}
		case NKX2TagAFModels:
			if tlen == 32 {
				for k := 0; k < 8; k++ {
					f.Ext.AFModels[k] = le.Uint32(val[k*4 : k*4+4])
				}
			}
		case NKX2TagGyroCfg:
			if tlen >= 2 {
				if val[0] <= NKX2GyroModeAll {
					f.Ext.GyroMode = val[0]
				} else {
					f.Ext.GyroMode = NKX2GyroModeOff
				}
				if val[1] != 0 {
					f.Ext.GyroIBISComp = 1
				} else {
					f.Ext.GyroIBISComp = 0
				}
				if tlen >= 3 {
					f.Ext.GyroFlags = val[2]
				}
			}
		case NKX2TagMyMenu:
			if mm, derr := DecodeNKX2MyMenu(val); derr == nil {
				f.Ext.MyMenu = mm
			}
		case NKX2TagFocusShift:
			if fsCfg, derr := DecodeNKX2FocusShift(val); derr == nil {
				f.Ext.FocusShift = fsCfg
			}
		case NKX2TagMetaDisable:
			if tlen >= 1 {
				f.Ext.MetaDisableMask = val[0] & NKX2MetaDisAll
			}
		case NKX2TagExtAFCfg:
			if tlen >= 1 {
				if val[0] < NKX2ExtAFCount {
					f.Ext.ExtAFMode = val[0]
				} else {
					f.Ext.ExtAFMode = NKX2ExtAFStock
				}
				if tlen >= 2 && val[1] <= 5 {
					f.Ext.ExtAFKPPpl = val[1]
				}
				if tlen >= 3 && val[2] <= 3 {
					f.Ext.ExtAFKPAni = val[2]
				}
				if tlen >= 4 && val[3] <= 3 {
					f.Ext.ExtAFKPVeh = val[3]
				}
				if tlen >= 5 && val[4] <= 3 {
					f.Ext.ExtAFKPAero = val[4]
				}
				if tlen >= 6 {
					f.Ext.ExtAFKPBiasX = nkx2ExtAFClampBias(int8(val[5]))
				}
				if tlen >= 7 {
					f.Ext.ExtAFKPBiasY = nkx2ExtAFClampBias(int8(val[6]))
				}
				if tlen >= 8 {
					f.Ext.ExtAFKPFlags = nkx2ExtAFNormalizeFlags(val[7])
				}
			}
		case NKX2TagPUSCfg:
			if pusCfg, derr := DecodeNKX2PUSCfg(val); derr == nil {
				f.Ext.PUSCfg = pusCfg
			}
		case NKX2TagModMask:
			if mmCfg, derr := DecodeNKX2ModMask(val); derr == nil && !mmCfg.IsDefault() {
				f.Ext.ModMask = mmCfg
			}
		default:
			handled = false
		}

		if !handled {
			cp := make([]byte, tlen)
			copy(cp, val)
			f.Ext.UnknownTLVs = append(f.Ext.UnknownTLVs, NKX2TLV{Tag: tag, Value: cp})
		}
		pos += 4 + tlen
	}

	f.Ext.UILangName = NKX2UILangName(f.Ext.UILang)
	f.NKX2Valid = true
	f.Summary = NKNCProfileSummary(f.Body, &f.Ext)
	f.SnapshotCRC32 = NKNCSnapshotCRC32(f.Body, &f.Ext)
	return f, nil
}

func appendNKX2TLV(dst []byte, tag uint16, val []byte) []byte {
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:2], tag)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(val)))
	dst = append(dst, hdr[:]...)
	return append(dst, val...)
}

func appendNKX2Str16(dst []byte, tag uint16, s string) ([]byte, error) {
	if len(s) >= NKX2StrCap {
		return nil, fmt.Errorf("NKX2 tag 0x%04x string %q exceeds %d bytes", tag, s, NKX2StrCap-1)
	}
	if strings.IndexByte(s, 0) >= 0 {
		return nil, fmt.Errorf("NKX2 tag 0x%04x string contains embedded NUL", tag)
	}
	var raw [NKX2StrCap]byte
	copy(raw[:], s)
	return appendNKX2TLV(dst, tag, raw[:]), nil
}

func appendNKX2U32(dst []byte, tag uint16, v uint32) []byte {
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], v)
	return appendNKX2TLV(dst, tag, raw[:])
}

// EncodeNKNCFile serializes f into a 64-byte NKNC v1 file plus optional NKX2 v1
// TLV trailer, matching firmware/nknmod/mod_cfg.c:cfg_encode_to_bounce() byte-for-byte.
//
// When all NKX2 extended fields are at their defaults and UnknownTLVs is empty,
// the NKX2 trailer is omitted for exact 64-byte backward compatibility.
func EncodeNKNCFile(f *NKNCV2File) ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("nil NKNCV2File")
	}
	if f.Ext.UILang > NKX2UILangZH {
		return nil, fmt.Errorf("NKX2 invalid ui_lang %d (want 0..%d)", f.Ext.UILang, NKX2UILangZH)
	}
	if f.Ext.GyroMode > NKX2GyroModeAll {
		return nil, fmt.Errorf("NKX2 invalid gyro_mode %d (want 0..%d)", f.Ext.GyroMode, NKX2GyroModeAll)
	}
	if f.Ext.GyroIBISComp > 1 {
		return nil, fmt.Errorf("NKX2 invalid gyro_ibis_comp %d (want 0..1)", f.Ext.GyroIBISComp)
	}

	le := binary.LittleEndian
	base := make([]byte, NKNCV2BaseSize)
	le.PutUint32(base[0x00:0x04], NKNCMagic)
	le.PutUint16(base[0x04:0x06], NKNCVersion)
	le.PutUint16(base[0x06:0x08], NKNCV2BodyLen)
	copy(base[0x10:0x40], f.Body[:])
	le.PutUint32(base[0x08:0x0C], crc32.ChecksumIEEE(base[0x10:0x40]))
	le.PutUint32(base[0x0C:0x10], 0)

	var tlv []byte
	var err error
	ext := &f.Ext

	if ext.ProfileName != "" {
		if tlv, err = appendNKX2Str16(tlv, NKX2TagProfileName, ext.ProfileName); err != nil {
			return nil, err
		}
	}
	if ext.ActiveProfID != 0 || ext.HUDProfPill {
		pill := byte(0)
		if ext.HUDProfPill {
			pill = 1
		}
		tlv = appendNKX2TLV(tlv, NKX2TagActiveProf, []byte{ext.ActiveProfID, pill, 0, 0})
	}
	if ext.ActiveProfFile != "" {
		if tlv, err = appendNKX2Str16(tlv, NKX2TagActiveProfFile, ext.ActiveProfFile); err != nil {
			return nil, err
		}
	}
	if ext.ActiveProfCRC != 0 {
		tlv = appendNKX2U32(tlv, NKX2TagActiveProfCRC, ext.ActiveProfCRC)
	}
	if ext.LUTNameHash != 0 {
		tlv = appendNKX2U32(tlv, NKX2TagLUTNameHash, ext.LUTNameHash)
	}
	if ext.VLogNameHash != 0 {
		tlv = appendNKX2U32(tlv, NKX2TagVLogNameHash, ext.VLogNameHash)
	}
	if ext.WAVNameHash != 0 {
		tlv = appendNKX2U32(tlv, NKX2TagWAVNameHash, ext.WAVNameHash)
	}
	if ext.UILang != NKX2UILangEN {
		tlv = appendNKX2TLV(tlv, NKX2TagUILang, []byte{ext.UILang})
	}
	var afAny uint32
	for _, v := range ext.AFModels {
		afAny |= v
	}
	if afAny != 0 {
		var afRaw [32]byte
		for k := 0; k < 8; k++ {
			le.PutUint32(afRaw[k*4:k*4+4], ext.AFModels[k])
		}
		tlv = appendNKX2TLV(tlv, NKX2TagAFModels, afRaw[:])
	}
	if ext.GyroMode != 0 || ext.GyroIBISComp != 0 || ext.GyroFlags != 0 {
		tlv = appendNKX2TLV(tlv, NKX2TagGyroCfg, []byte{ext.GyroMode, ext.GyroIBISComp, ext.GyroFlags, 0})
	}
	if ext.MyMenu != nil && !ext.MyMenu.IsDefault() {
		mmRaw, merr := EncodeNKX2MyMenu(ext.MyMenu)
		if merr != nil {
			return nil, merr
		}
		tlv = appendNKX2TLV(tlv, NKX2TagMyMenu, mmRaw)
	}
	if ext.FocusShift != nil {
		fsRaw, ferr := EncodeNKX2FocusShift(ext.FocusShift)
		if ferr != nil {
			return nil, ferr
		}
		tlv = appendNKX2TLV(tlv, NKX2TagFocusShift, fsRaw)
	}
	if md := ext.MetaDisableMask & NKX2MetaDisAll; md != 0 {
		tlv = appendNKX2TLV(tlv, NKX2TagMetaDisable, []byte{md})
	}
	if !nkx2ExtAFIsDefault(ext) {
		eaf := nkx2ExtAFEncodeBytes(ext)
		tlv = appendNKX2TLV(tlv, NKX2TagExtAFCfg, eaf[:])
	}
	if ext.PUSCfg != nil && !ext.PUSCfg.IsDefault() {
		pusRaw, perr := EncodeNKX2PUSCfg(ext.PUSCfg)
		if perr != nil {
			return nil, perr
		}
		tlv = appendNKX2TLV(tlv, NKX2TagPUSCfg, pusRaw)
	}
	if ext.ModMask != nil && !ext.ModMask.IsDefault() {
		mmRaw, merr := EncodeNKX2ModMask(ext.ModMask)
		if merr != nil {
			return nil, merr
		}
		tlv = appendNKX2TLV(tlv, NKX2TagModMask, mmRaw)
	}
	for _, u := range ext.UnknownTLVs {
		if len(u.Value) > 0xFFFF {
			return nil, fmt.Errorf("NKX2 unknown TLV tag 0x%04x value length %d exceeds uint16", u.Tag, len(u.Value))
		}
		tlv = appendNKX2TLV(tlv, u.Tag, u.Value)
	}

	if len(tlv) == 0 {
		return base, nil
	}
	if len(tlv) > NKX2MaxTLVBytes {
		return nil, fmt.Errorf("NKX2 TLV payload %d B exceeds max %d B", len(tlv), NKX2MaxTLVBytes)
	}

	out := make([]byte, NKNCV2BaseSize+NKX2HdrSize+len(tlv))
	copy(out[:NKNCV2BaseSize], base)
	xh := out[NKNCV2BaseSize : NKNCV2BaseSize+NKX2HdrSize]
	le.PutUint32(xh[0x00:0x04], NKX2Magic)
	le.PutUint16(xh[0x04:0x06], NKX2Version)
	le.PutUint16(xh[0x06:0x08], uint16(len(tlv)))
	le.PutUint32(xh[0x08:0x0C], crc32.ChecksumIEEE(tlv))
	le.PutUint32(xh[0x0C:0x10], 0)
	copy(out[NKNCV2BaseSize+NKX2HdrSize:], tlv)
	return out, nil
}

// FormatNKNCFile writes a concise human-readable summary of an NKNC (+ optional NKX2) file.
func FormatNKNCFile(w io.Writer, f *NKNCV2File, source string) {
	if w == nil || f == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 NKNMOD Config/Profile (NKNC v%d, body=%d B, v1_crc=%s)\n",
		f.Version, f.BodyLen, f.V1CRC32Hex)
	if source != "" {
		fmt.Fprintf(w, "  File          : %s\n", source)
	}
	fmt.Fprintf(w, "  Summary       : %s\n", f.Summary)
	fmt.Fprintf(w, "  Disarmed      : %v\n", f.Body[NKNCKeyDisarmed] != 0)
	fmt.Fprintf(w, "  Snapshot CRC  : 0x%08x\n", f.SnapshotCRC32)
	if !f.HasNKX2 {
		fmt.Fprintf(w, "  NKX2 Trailer  : absent (legacy 64 B compatible)\n")
		return
	}
	if !f.NKX2Valid {
		fmt.Fprintf(w, "  NKX2 Trailer  : ISOLATED CORRUPT (%s)\n", f.NKX2Error)
		return
	}
	fmt.Fprintf(w, "  NKX2 Trailer  : v%d (%d B TLVs, crc=%s)\n", f.NKX2Version, f.NKX2TLVBytes, f.NKX2CRC32Hex)
	fmt.Fprintf(w, "  UI Language   : %s (%d)\n", f.Ext.UILangName, f.Ext.UILang)
	if f.Ext.ProfileName != "" {
		fmt.Fprintf(w, "  Profile Name  : %q\n", f.Ext.ProfileName)
	}
	if f.Ext.ActiveProfID != 0 || f.Ext.HUDProfPill {
		fmt.Fprintf(w, "  Active Prof   : id=%d hud_pill=%v\n", f.Ext.ActiveProfID, f.Ext.HUDProfPill)
	}
	if f.Ext.ActiveProfFile != "" {
		fmt.Fprintf(w, "  Active File   : %s (crc=0x%08x)\n", f.Ext.ActiveProfFile, f.Ext.ActiveProfCRC)
	}
	if f.Ext.LUTNameHash != 0 || f.Ext.VLogNameHash != 0 || f.Ext.WAVNameHash != 0 {
		fmt.Fprintf(w, "  Asset Hashes  : lut=0x%08x vlog=0x%08x wav=0x%08x\n",
			f.Ext.LUTNameHash, f.Ext.VLogNameHash, f.Ext.WAVNameHash)
	}
	var afAny uint32
	for _, v := range f.Ext.AFModels {
		afAny |= v
	}
	if afAny != 0 {
		fmt.Fprintf(w, "  AF Models     : boot_en=%d slots=[0x%08x 0x%08x 0x%08x 0x%08x 0x%08x 0x%08x 0x%08x]\n",
			f.Ext.AFModels[0], f.Ext.AFModels[1], f.Ext.AFModels[2], f.Ext.AFModels[3],
			f.Ext.AFModels[4], f.Ext.AFModels[5], f.Ext.AFModels[6], f.Ext.AFModels[7])
	}
	if f.Ext.GyroMode != 0 || f.Ext.GyroIBISComp != 0 || f.Ext.GyroFlags != 0 {
		ibisLabel := "Body Raw"
		if f.Ext.GyroIBISComp != 0 {
			ibisLabel = "IBIS Comp"
		}
		fmt.Fprintf(w, "  Gyro Logger   : %s (%d), %s (%d), flags=0x%02x\n",
			NKX2GyroModeName(f.Ext.GyroMode), f.Ext.GyroMode,
			ibisLabel, f.Ext.GyroIBISComp, f.Ext.GyroFlags)
	}
	if f.Ext.MetaDisableMask != 0 {
		fmt.Fprintf(w, "  Meta Disable  : 0x%02x\n", f.Ext.MetaDisableMask&NKX2MetaDisAll)
	}
	if !nkx2ExtAFIsDefault(&f.Ext) {
		fmt.Fprintf(w, "  External AF   : %s (%d)  skel=%s (%d)  kp=[ppl=%d ani=%d veh=%d aero=%d]  shift=(%+d%%,%+d%%)  flags=0x%02x\n",
			NKX2ExtAFModeName(f.Ext.ExtAFMode), f.Ext.ExtAFMode,
			NKX2ExtAFSkelPolicyName(f.Ext.ExtAFSkelPolicy()), f.Ext.ExtAFSkelPolicy(),
			f.Ext.ExtAFKPPpl, f.Ext.ExtAFKPAni, f.Ext.ExtAFKPVeh, f.Ext.ExtAFKPAero,
			f.Ext.ExtAFKPBiasX, f.Ext.ExtAFKPBiasY, f.Ext.ExtAFKPFlags)
	}
	if f.Ext.MyMenu != nil {
		mm := f.Ext.MyMenu
		mm.RefreshNames()
		fmt.Fprintf(w, "  My Menu       : tab_view=%s (%d)  default_tab=%s (%d)  pins=%d  recent=%d\n",
			mm.TabModeName, mm.TabMode, mm.DefaultOSDTabName, mm.DefaultOSDTab, len(mm.Pins), len(mm.Recent))
		if len(mm.Pins) > 0 {
			items := make([]string, len(mm.Pins))
			for i, id := range mm.Pins {
				items[i] = fmt.Sprintf("0x%04x(%s)", id, mm.PinNames[i])
			}
			fmt.Fprintf(w, "    Pinned      : %s\n", strings.Join(items, ", "))
		}
		if len(mm.Recent) > 0 {
			items := make([]string, len(mm.Recent))
			for i, id := range mm.Recent {
				items[i] = fmt.Sprintf("0x%04x(%s)", id, mm.RecentNames[i])
			}
			fmt.Fprintf(w, "    Recent      : %s\n", strings.Join(items, ", "))
		}
	}
	if f.Ext.FocusShift != nil {
		fs := f.Ext.FocusShift
		var fastToks []string
		if fs.FastFlags&FocusShiftFastFlagS1Hold != 0 {
			fastToks = append(fastToks, "half_press_hold")
		}
		if fs.FastFlags&FocusShiftFastFlagKeepWarm != 0 {
			fastToks = append(fastToks, "keep_warm")
		}
		fastStr := "none"
		if len(fastToks) > 0 {
			fastStr = strings.Join(fastToks, "|")
		}
		fmt.Fprintf(w, "  Focus Shift   : enabled=%v  delay=%s  lut=%s  persist=%s  sticky=%v  fast=[%s]  fnv16=%s\n",
			fs.Enabled, FocusShiftDelayName(fs.StartDelayMode), FocusShiftStepLUTName(fs.StepLUTMode),
			FocusShiftPersistName(fs.PersistMode), fs.StickyArmed, fastStr, fs.FNV16Hex)
		if fs.SavedCfgValid {
			optName := "Off"
			if fs.SavedCfg.Options == 0 {
				optName = "PixelShift"
			}
			fmt.Fprintf(w, "    Saved KVs   : shots=%d  step=%d  interval=%ds  exp_lock=%v  auto_reset=%v  options=%s\n",
				fs.SavedCfg.Shots, fs.SavedCfg.StepWidth, fs.SavedCfg.IntervalS,
				fs.SavedCfg.ExpLock, fs.SavedCfg.AutoReset, optName)
		}
	}
	if f.Ext.PUSCfg != nil {
		pc := f.Ext.PUSCfg
		pc.RefreshNames()
		flagStr := "none"
		if len(pc.FlagNames) > 0 {
			flagStr = strings.Join(pc.FlagNames, "|")
		}
		fmt.Fprintf(w, "  PUS Counter   : trigger=%s (%d)  margin=%s (%d)  surface=%s (%d)  dbl_tap=%dms  retire_yaw=%ddeg  flags=%s [%s]\n",
			pc.TriggerModeName, pc.TriggerMode, pc.MarginModeName, pc.MarginMode,
			pc.SurfaceClassName, pc.SurfaceClass, pc.DblTapMs, pc.RetireYawDeg, pc.FlagsHex, flagStr)
	}
	if f.Ext.ModMask != nil && !f.Ext.ModMask.IsDefault() {
		mm := f.Ext.ModMask
		mm.RefreshNames()
		disList := "none"
		if len(mm.DisabledSlugs) > 0 {
			disList = strings.Join(mm.DisabledSlugs, ", ")
		}
		fmt.Fprintf(w, "  Module Mask   : %s (enabled=%d/%d, disabled=%d: %s)\n",
			mm.MaskHex, mm.EnabledCount, len(ModuleMaskCatalog), mm.DisabledCount, disList)
	}
	if len(f.Ext.UnknownTLVs) > 0 {
		tags := make([]string, len(f.Ext.UnknownTLVs))
		for i, u := range f.Ext.UnknownTLVs {
			tags[i] = fmt.Sprintf("0x%04x(%dB)", u.Tag, len(u.Value))
		}
		fmt.Fprintf(w, "  Unknown TLVs  : %d [%s]\n", len(f.Ext.UnknownTLVs), strings.Join(tags, ", "))
	}
}

// ============================================================================
// 3. Multi-Copy NKNMOD.BIN Header Inspector — firmware/nknmod/nknmod_abi.h
// ============================================================================

// NKNModBinInfo holds strictly validated header and payload metadata for an
// "NKNM" v1 container (NKNMOD.BIN / NKNPROBE.BIN / NKNACM.BIN).
type NKNModBinInfo struct {
	Magic           uint32 `json:"magic"`
	Version         uint32 `json:"version"`
	Flags           uint32 `json:"flags"`
	PayloadSize     uint32 `json:"payload_size"`
	PayloadCRC32    uint32 `json:"payload_crc32"`
	PayloadCRC32Hex string `json:"payload_crc32_hex"`
	EntryOff        uint32 `json:"entry_off"`
	LoadVA          uint64 `json:"load_va"`
	LoadVAHex       string `json:"load_va_hex"`
	EntryVA         uint64 `json:"entry_va"`
	EntryVAHex      string `json:"entry_va_hex"`
	BuildTag        string `json:"build_tag,omitempty"`
	TargetKind      string `json:"target_kind"`
	FileSize        int    `json:"file_size"`
	TrailingBytes   int    `json:"trailing_bytes,omitempty"`
}

// InspectNKNModBin validates an "NKNM" v1 binary (64-byte header, strict
// nknmod_va_range_valid() / overlay load-VA bounds, entry alignment, and full
// payload IEEE CRC-32) and extracts LoadVA, PayloadSize, and BuildTag.
func InspectNKNModBin(raw []byte) (*NKNModBinInfo, error) {
	if len(raw) < NKNModHeaderSize {
		return nil, fmt.Errorf("NKNM image too short: %d B < %d B header", len(raw), NKNModHeaderSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNModMagic {
		return nil, fmt.Errorf("NKNM bad magic 0x%08x (want 0x%08x \"NKNM\")", magic, NKNModMagic)
	}
	ver := le.Uint32(raw[0x04:0x08])
	if ver != NKNModVersion {
		return nil, fmt.Errorf("NKNM unsupported version %d (want %d)", ver, NKNModVersion)
	}
	flags := le.Uint32(raw[0x08:0x0C])
	payloadSize := le.Uint32(raw[0x0C:0x10])
	payloadCRC := le.Uint32(raw[0x10:0x14])
	entryOff := le.Uint32(raw[0x14:0x18])
	loadVA := le.Uint64(raw[0x18:0x20])
	buildTag := decodeCStrASCII(raw[0x20:0x38])

	if payloadSize == 0 {
		return nil, fmt.Errorf("NKNM payload_size is 0")
	}
	if (loadVA & 0xFFF) != 0 {
		return nil, fmt.Errorf("NKNM load_va 0x%016x is not 4 KiB aligned", loadVA)
	}
	endVA := loadVA + uint64(payloadSize)
	if endVA < loadVA {
		return nil, fmt.Errorf("NKNM load_va + payload_size overflow")
	}

	// Match nknmod_abi.h:nknmod_va_range_valid() plus companion overlays.
	targetKind := ""
	switch {
	case loadVA >= NKNModLoadVA && endVA <= NKNModLoadVA+uint64(NKNModCodeWindowMax):
		targetKind = "NKNMOD_CAVE2"
	case loadVA >= NKNModLegacyLoadVA && endVA <= NKNModCave1Hi:
		targetKind = "NKNMOD_CAVE1"
	case loadVA == NKNProbeLoadVA && payloadSize <= NKNProbeMaxSize:
		targetKind = "NKNPROBE"
	case loadVA == NKNAcmLoadVA && payloadSize <= NKNAcmMaxSize:
		targetKind = "NKNACM"
	default:
		return nil, fmt.Errorf("NKNM load range [0x%016x..0x%016x) (%d B) outside verified Z 8 caves/overlays",
			loadVA, endVA, payloadSize)
	}

	if entryOff >= payloadSize || (entryOff&3) != 0 {
		return nil, fmt.Errorf("NKNM invalid entry_off 0x%x (must be 4-byte aligned and < 0x%x)", entryOff, payloadSize)
	}
	needTotal := uint64(NKNModHeaderSize) + uint64(payloadSize)
	if uint64(len(raw)) < needTotal {
		return nil, fmt.Errorf("NKNM truncated: %d B < %d B (header + payload)", len(raw), needTotal)
	}
	calcCRC := crc32.ChecksumIEEE(raw[NKNModHeaderSize : NKNModHeaderSize+payloadSize])
	if calcCRC != payloadCRC {
		return nil, fmt.Errorf("NKNM payload IEEE CRC-32 mismatch: computed 0x%08x != header 0x%08x", calcCRC, payloadCRC)
	}

	return &NKNModBinInfo{
		Magic:           magic,
		Version:         ver,
		Flags:           flags,
		PayloadSize:     payloadSize,
		PayloadCRC32:    payloadCRC,
		PayloadCRC32Hex: fmt.Sprintf("0x%08x", payloadCRC),
		EntryOff:        entryOff,
		LoadVA:          loadVA,
		LoadVAHex:       fmt.Sprintf("0x%016x", loadVA),
		EntryVA:         loadVA + uint64(entryOff),
		EntryVAHex:      fmt.Sprintf("0x%016x", loadVA+uint64(entryOff)),
		BuildTag:        buildTag,
		TargetKind:      targetKind,
		FileSize:        len(raw),
		TrailingBytes:   int(uint64(len(raw)) - needTotal),
	}, nil
}

// ============================================================================
// 4. "NKNX" v1 External Extension Container — firmware/nknmod/nkn_ext_abi.h
// ============================================================================

const (
	NKNExtHdrMagic       uint32 = 0x584E4B4E // "NKNX" LE
	NKNExtHostMagic      uint32 = 0x48584B4E // "NKXH" LE
	NKNExtHostV1BaseSize        = 272        // NKN_EXT_HOST_V1_BASE_SIZE (16 B hdr + 32 fn ptrs)
	NKNExtHostV1FullSize        = 368        // sizeof(nkn_ext_host_t) v1.1 (16 B hdr + 44 fn ptrs)
	NKNExtABIVer         uint16 = 1
	NKNExtHdrSize               = 128
	NKNExtHdrCRCLen             = 124 // bytes [0x00..0x7B]
	NKNExtExecVA         uint64 = 0x0000000040990000
	NKNExtCodeMaxSize    uint32 = 0x00040000 // 256 KiB
	NKNExtScratchSize    uint32 = 0x00020000 // 128 KiB
	NKNExtExtScratchSize uint32 = 0x0001FF00 // 127.75 KiB (256 B loader priv tail)
	NKNExtCamZ8          uint32 = 0x00002070
	NKNExtFWZ8312        uint32 = 0x00031200

	NKNExtIDCevaBurst uint32 = 0x53524243 // "CBRS"
	NKNExtIDNPUP      uint32 = 0x5055504E // "NPUP"

	NKNExtKindPBProcessor uint32 = 1
	NKNExtKindNPUPipeline uint32 = 2
	NKNExtKindLVTool      uint32 = 3
	NKNExtKindRAWTool     uint32 = 4
	NKNExtKindDiag        uint32 = 5

	// Extension container flags (NKN_EXT_F_*).
	NKNExtFlagPlaybackOnly   uint32 = 1 << 0
	NKNExtFlagNeedsCEVA      uint32 = 1 << 1
	NKNExtFlagNeedsIPU       uint32 = 1 << 2
	NKNExtFlagNeedsCapDRAM   uint32 = 1 << 3
	NKNExtFlagPersistentHook uint32 = 1 << 4
	NKNExtFlagSupportsCancel uint32 = 1 << 5

	// Host capability bits (NKN_HOST_CAP_*).
	NKNHostCapCore        uint32 = 1 << 0
	NKNHostCapArena       uint32 = 1 << 1
	NKNHostCapFS          uint32 = 1 << 2
	NKNHostCapPlaybackDB  uint32 = 1 << 3
	NKNHostCapRetouchZLT  uint32 = 1 << 4
	NKNHostCapCevaDSP     uint32 = 1 << 5
	NKNHostCapIPUNPU      uint32 = 1 << 6
	NKNHostCapTDECRaw     uint32 = 1 << 7
	NKNHostCapUIPreview   uint32 = 1 << 8
	NKNHostCapTouch       uint32 = 1 << 9
	NKNHostCapCfgTLV      uint32 = 1 << 10
	NKNHostCapCapDRAM     uint32 = 1 << 11
	NKNHostCapNPUCtrl     uint32 = 1 << 12
	NKNHostCapUIIntervene uint32 = 1 << 13
)

// FormatNKNExtFlags decodes NKN_EXT_F_* bits into symbolic flag names.
func FormatNKNExtFlags(flags uint32) []string {
	bits := []struct {
		bit  uint32
		name string
	}{
		{NKNExtFlagPlaybackOnly, "PLAYBACK_ONLY"},
		{NKNExtFlagNeedsCEVA, "NEEDS_CEVA"},
		{NKNExtFlagNeedsIPU, "NEEDS_IPU"},
		{NKNExtFlagNeedsCapDRAM, "NEEDS_CAP_DRAM"},
		{NKNExtFlagPersistentHook, "PERSISTENT_HOOK"},
		{NKNExtFlagSupportsCancel, "SUPPORTS_CANCEL"},
	}
	var out []string
	for _, b := range bits {
		if flags&b.bit != 0 {
			out = append(out, b.name)
		}
	}
	return out
}

// FormatNKNExtHostCaps decodes NKN_HOST_CAP_* bits into symbolic capability names.
func FormatNKNExtHostCaps(caps uint32) []string {
	bits := []struct {
		bit  uint32
		name string
	}{
		{NKNHostCapCore, "CORE"},
		{NKNHostCapArena, "ARENA"},
		{NKNHostCapFS, "FS"},
		{NKNHostCapPlaybackDB, "PLAYBACK_DB"},
		{NKNHostCapRetouchZLT, "RETOUCH_ZLT"},
		{NKNHostCapCevaDSP, "CEVA_DSP"},
		{NKNHostCapIPUNPU, "IPU_NPU"},
		{NKNHostCapTDECRaw, "TDEC_RAW"},
		{NKNHostCapUIPreview, "UI_PREVIEW"},
		{NKNHostCapTouch, "TOUCH"},
		{NKNHostCapCfgTLV, "CFG_TLV"},
		{NKNHostCapCapDRAM, "CAP_DRAM"},
		{NKNHostCapNPUCtrl, "NPU_CTRL"},
		{NKNHostCapUIIntervene, "UI_INTERVENE"},
	}
	var out []string
	for _, b := range bits {
		if caps&b.bit != 0 {
			out = append(out, b.name)
		}
	}
	return out
}

// NKNExtKindName returns a human-readable label for enum nkn_ext_kind.
func NKNExtKindName(kind uint32) string {
	switch kind {
	case NKNExtKindPBProcessor:
		return "pb_processor"
	case NKNExtKindNPUPipeline:
		return "npu_pipeline"
	case NKNExtKindLVTool:
		return "lv_tool"
	case NKNExtKindRAWTool:
		return "raw_tool"
	case NKNExtKindDiag:
		return "diag"
	default:
		return fmt.Sprintf("unknown(%d)", kind)
	}
}

// NKNExtHeader mirrors the frozen 128-byte nkn_ext_hdr_t in firmware/nknmod/nkn_ext_abi.h.
type NKNExtHeader struct {
	Magic        uint32 `json:"magic"`
	ABIVer       uint16 `json:"abi_ver"`
	HdrSize      uint16 `json:"hdr_size"`
	ExtID        uint32 `json:"ext_id"`
	ExtIDASCII   string `json:"ext_id_ascii"`
	ExtKind      uint32 `json:"ext_kind"`
	ExtKindName  string `json:"ext_kind_name"`
	Flags        uint32 `json:"flags"`
	TargetCamID  uint32 `json:"target_cam_id"`
	TargetFWVer  uint32 `json:"target_fw_ver"`
	MinHostCaps  uint32 `json:"min_host_caps"`
	LoadExecVA   uint64 `json:"load_exec_va"`
	EntryOff     uint32 `json:"entry_off"`
	PayloadSize  uint32 `json:"payload_size"`
	PayloadCRC32 uint32 `json:"payload_crc32"`
	MinScratchKB uint32 `json:"min_scratch_kb"`
	DisplayName  string `json:"display_name"`
	ShortTag     string `json:"short_tag"`
	VersionStr   string `json:"version_str"`
	Desc         string `json:"desc"`
	HeaderCRC32  uint32 `json:"header_crc32"`
}

// NKNExtInfo summarizes a validated "NKNX" v1 (*.NKX) external extension container.
type NKNExtInfo struct {
	Header        NKNExtHeader `json:"header"`
	FileSize      int          `json:"file_size"`
	TrailingBytes int          `json:"trailing_bytes,omitempty"`
}

func putNKNExtStr(dst []byte, fieldName, val string) error {
	if len(val) >= len(dst) {
		return fmt.Errorf("NKNX %s %q too long (%d B, max %d B)", fieldName, val, len(val), len(dst)-1)
	}
	if strings.IndexByte(val, 0) >= 0 {
		return fmt.Errorf("NKNX %s contains embedded NUL", fieldName)
	}
	copy(dst, val)
	return nil
}

// PackNKNExt wraps an AArch64 extension payload in the frozen 128-byte "NKNX" v1 header
// with both payload_crc32 and header_crc32 sealed using standard IEEE CRC-32.
func PackNKNExt(hdr *NKNExtHeader, payload []byte) ([]byte, error) {
	if hdr == nil {
		return nil, fmt.Errorf("nil NKNExtHeader")
	}
	if hdr.ExtID == 0 {
		return nil, fmt.Errorf("NKNX ext_id must be non-zero 4CC")
	}
	if hdr.ExtKind < NKNExtKindPBProcessor || hdr.ExtKind > NKNExtKindDiag {
		return nil, fmt.Errorf("NKNX invalid ext_kind %d (want 1..5)", hdr.ExtKind)
	}
	if len(payload) == 0 || uint64(len(payload)) > uint64(NKNExtCodeMaxSize) {
		return nil, fmt.Errorf("NKNX payload size %d out of bounds (want 1..%d)", len(payload), NKNExtCodeMaxSize)
	}
	if hdr.EntryOff >= uint32(len(payload)) || (hdr.EntryOff&3) != 0 {
		return nil, fmt.Errorf("NKNX entry_off 0x%x must be 4-byte aligned and < payload_size 0x%x", hdr.EntryOff, len(payload))
	}
	camID := hdr.TargetCamID
	if camID == 0 {
		camID = NKNExtCamZ8
	}
	fwVer := hdr.TargetFWVer
	if fwVer == 0 {
		fwVer = NKNExtFWZ8312
	}
	loadVA := hdr.LoadExecVA
	if loadVA == 0 {
		loadVA = NKNExtExecVA
	}
	if loadVA != NKNExtExecVA {
		return nil, fmt.Errorf("NKNX load_exec_va 0x%016x != expected 0x%016x", loadVA, NKNExtExecVA)
	}
	if uint64(hdr.MinScratchKB)*1024 > uint64(NKNExtExtScratchSize) {
		return nil, fmt.Errorf("NKNX min_scratch_kb %d exceeds available %d B", hdr.MinScratchKB, NKNExtExtScratchSize)
	}

	out := make([]byte, NKNExtHdrSize+len(payload))
	le := binary.LittleEndian
	le.PutUint32(out[0x00:0x04], NKNExtHdrMagic)
	le.PutUint16(out[0x04:0x06], NKNExtABIVer)
	le.PutUint16(out[0x06:0x08], NKNExtHdrSize)
	le.PutUint32(out[0x08:0x0C], hdr.ExtID)
	le.PutUint32(out[0x0C:0x10], hdr.ExtKind)
	le.PutUint32(out[0x10:0x14], hdr.Flags)
	le.PutUint32(out[0x14:0x18], camID)
	le.PutUint32(out[0x18:0x1C], fwVer)
	le.PutUint32(out[0x1C:0x20], hdr.MinHostCaps)
	le.PutUint64(out[0x20:0x28], loadVA)
	le.PutUint32(out[0x28:0x2C], hdr.EntryOff)
	le.PutUint32(out[0x2C:0x30], uint32(len(payload)))
	le.PutUint32(out[0x30:0x34], crc32.ChecksumIEEE(payload))
	le.PutUint32(out[0x34:0x38], hdr.MinScratchKB)
	if err := putNKNExtStr(out[0x38:0x54], "display_name", hdr.DisplayName); err != nil {
		return nil, err
	}
	if err := putNKNExtStr(out[0x54:0x5C], "short_tag", hdr.ShortTag); err != nil {
		return nil, err
	}
	if err := putNKNExtStr(out[0x5C:0x6C], "version_str", hdr.VersionStr); err != nil {
		return nil, err
	}
	if err := putNKNExtStr(out[0x6C:0x7C], "desc", hdr.Desc); err != nil {
		return nil, err
	}
	le.PutUint32(out[0x7C:0x80], crc32.ChecksumIEEE(out[:NKNExtHdrCRCLen]))
	copy(out[NKNExtHdrSize:], payload)
	return out, nil
}

// InspectNKNExt parses and validates a "NKNX" v1 external extension binary,
// verifying header_crc32 ([0x00..0x7B]), arena bounds, and payload_crc32.
func InspectNKNExt(raw []byte) (*NKNExtInfo, error) {
	if len(raw) < NKNExtHdrSize {
		return nil, fmt.Errorf("NKNX container too short: %d B < %d B header", len(raw), NKNExtHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNExtHdrMagic {
		return nil, fmt.Errorf("NKNX bad magic 0x%08x (want 0x%08x \"NKNX\")", magic, NKNExtHdrMagic)
	}
	abiVer := le.Uint16(raw[0x04:0x06])
	if abiVer != NKNExtABIVer {
		return nil, fmt.Errorf("NKNX unsupported abi_ver %d (want %d)", abiVer, NKNExtABIVer)
	}
	hdrSize := le.Uint16(raw[0x06:0x08])
	if hdrSize != NKNExtHdrSize {
		return nil, fmt.Errorf("NKNX invalid hdr_size %d (want %d)", hdrSize, NKNExtHdrSize)
	}
	wantHdrCRC := le.Uint32(raw[0x7C:0x80])
	gotHdrCRC := crc32.ChecksumIEEE(raw[:NKNExtHdrCRCLen])
	if gotHdrCRC != wantHdrCRC {
		return nil, fmt.Errorf("NKNX header IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x", gotHdrCRC, wantHdrCRC)
	}

	extID := le.Uint32(raw[0x08:0x0C])
	extKind := le.Uint32(raw[0x0C:0x10])
	if extID == 0 {
		return nil, fmt.Errorf("NKNX ext_id is 0")
	}
	if extKind < NKNExtKindPBProcessor || extKind > NKNExtKindDiag {
		return nil, fmt.Errorf("NKNX invalid ext_kind %d (want 1..5)", extKind)
	}
	camID := le.Uint32(raw[0x14:0x18])
	fwVer := le.Uint32(raw[0x18:0x1C])
	if camID != NKNExtCamZ8 || fwVer != NKNExtFWZ8312 {
		return nil, fmt.Errorf("NKNX incompatible target cam=0x%08x fw=0x%08x (want Z8 0x%08x / v3.12 0x%08x)",
			camID, fwVer, NKNExtCamZ8, NKNExtFWZ8312)
	}

	loadVA := le.Uint64(raw[0x20:0x28])
	entryOff := le.Uint32(raw[0x28:0x2C])
	payloadSize := le.Uint32(raw[0x2C:0x30])
	payloadCRC := le.Uint32(raw[0x30:0x34])
	minScratchKB := le.Uint32(raw[0x34:0x38])

	if loadVA != NKNExtExecVA {
		return nil, fmt.Errorf("NKNX bad load_exec_va 0x%016x (want 0x%016x)", loadVA, NKNExtExecVA)
	}
	if payloadSize == 0 || payloadSize > NKNExtCodeMaxSize {
		return nil, fmt.Errorf("NKNX payload_size %d out of bounds (want 1..%d)", payloadSize, NKNExtCodeMaxSize)
	}
	if entryOff >= payloadSize || (entryOff&3) != 0 {
		return nil, fmt.Errorf("NKNX invalid entry_off 0x%x (must be 4-byte aligned and < 0x%x)", entryOff, payloadSize)
	}
	if uint64(minScratchKB)*1024 > uint64(NKNExtExtScratchSize) {
		return nil, fmt.Errorf("NKNX min_scratch_kb %d exceeds available %d B", minScratchKB, NKNExtExtScratchSize)
	}
	needTotal := uint64(NKNExtHdrSize) + uint64(payloadSize)
	if uint64(len(raw)) < needTotal {
		return nil, fmt.Errorf("NKNX truncated: %d B < %d B", len(raw), needTotal)
	}
	gotPayCRC := crc32.ChecksumIEEE(raw[NKNExtHdrSize : NKNExtHdrSize+payloadSize])
	if gotPayCRC != payloadCRC {
		return nil, fmt.Errorf("NKNX payload IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x", gotPayCRC, payloadCRC)
	}

	return &NKNExtInfo{
		Header: NKNExtHeader{
			Magic:        magic,
			ABIVer:       abiVer,
			HdrSize:      hdrSize,
			ExtID:        extID,
			ExtIDASCII:   formatMagicASCII(extID),
			ExtKind:      extKind,
			ExtKindName:  NKNExtKindName(extKind),
			Flags:        le.Uint32(raw[0x10:0x14]),
			TargetCamID:  le.Uint32(raw[0x14:0x18]),
			TargetFWVer:  le.Uint32(raw[0x18:0x1C]),
			MinHostCaps:  le.Uint32(raw[0x1C:0x20]),
			LoadExecVA:   loadVA,
			EntryOff:     entryOff,
			PayloadSize:  payloadSize,
			PayloadCRC32: payloadCRC,
			MinScratchKB: minScratchKB,
			DisplayName:  nkx2ReadFixedStr(raw[0x38:0x54], 28),
			ShortTag:     nkx2ReadFixedStr(raw[0x54:0x5C], 8),
			VersionStr:   nkx2ReadFixedStr(raw[0x5C:0x6C], 16),
			Desc:         nkx2ReadFixedStr(raw[0x6C:0x7C], 16),
			HeaderCRC32:  wantHdrCRC,
		},
		FileSize:      len(raw),
		TrailingBytes: int(uint64(len(raw)) - needTotal),
	}, nil
}

// FormatNKNExtInfo writes a human-readable summary of a validated "NKNX" v1 container.
func FormatNKNExtInfo(w io.Writer, info *NKNExtInfo, source string) {
	if w == nil || info == nil {
		return
	}
	h := &info.Header
	fmt.Fprintf(w, "Nikon Z 8 NKNEXT Container (NKNX abi_v%d, %d B)\n", h.ABIVer, info.FileSize)
	if source != "" {
		fmt.Fprintf(w, "  File          : %s\n", source)
	}
	fmt.Fprintf(w, "  Ext ID / Kind : %q (0x%08x) / %s (%d)\n", h.ExtIDASCII, h.ExtID, h.ExtKindName, h.ExtKind)
	fmt.Fprintf(w, "  Display Name  : %q [%s] v%s\n", h.DisplayName, h.ShortTag, h.VersionStr)
	if h.Desc != "" {
		fmt.Fprintf(w, "  Description   : %s\n", h.Desc)
	}
	fmt.Fprintf(w, "  Target        : cam=0x%08x fw=0x%08x\n", h.TargetCamID, h.TargetFWVer)
	flagsList := FormatNKNExtFlags(h.Flags)
	if len(flagsList) == 0 {
		flagsList = []string{"none"}
	}
	capsList := FormatNKNExtHostCaps(h.MinHostCaps)
	if len(capsList) == 0 {
		capsList = []string{"none"}
	}
	fmt.Fprintf(w, "  Flags         : 0x%08x [%s]\n", h.Flags, strings.Join(flagsList, "|"))
	fmt.Fprintf(w, "  Min Host Caps : 0x%08x [%s]\n", h.MinHostCaps, strings.Join(capsList, "|"))
	fmt.Fprintf(w, "  Load / Entry  : 0x%016x + 0x%x (scratch >= %d KiB)\n", h.LoadExecVA, h.EntryOff, h.MinScratchKB)
	fmt.Fprintf(w, "  Payload Size  : %d B (max %d B)\n", h.PayloadSize, NKNExtCodeMaxSize)
	fmt.Fprintf(w, "  CRC-32        : header=0x%08x payload=0x%08x (VERIFIED)\n", h.HeaderCRC32, h.PayloadCRC32)
	if info.TrailingBytes > 0 {
		fmt.Fprintf(w, "  Trailing      : %d B\n", info.TrailingBytes)
	}
}

// ============================================================================
// 5. Gyroflow .gcsv Telemetry Validator
// ============================================================================

const (
	GCSVMagicHeader = "GYROFLOW IMU LOG"
	radToDeg        = 180.0 / math.Pi
)

// GCSVSummary contains validated header metadata, timing statistics, and
// angular velocity extrema for a Gyroflow .gcsv IMU log.
type GCSVSummary struct {
	Version          string            `json:"version"`
	ID               string            `json:"id"`
	Orientation      string            `json:"orientation"`
	TScale           float64           `json:"tscale"`
	GScale           float64           `json:"gscale"`
	AScale           float64           `json:"ascale,omitempty"`
	HasAccel         bool              `json:"has_accel"`
	FrameReadoutMs   float64           `json:"frame_readout_ms,omitempty"`
	NoteFields       map[string]string `json:"note_fields,omitempty"`
	Columns          []string          `json:"columns"`
	Metadata         map[string]string `json:"metadata,omitempty"`
	SampleCount      int               `json:"sample_count"`
	FirstTimestamp   int64             `json:"first_timestamp"`
	LastTimestamp    int64             `json:"last_timestamp"`
	DurationSec      float64           `json:"duration_sec"`
	SampleRateHz     float64           `json:"sample_rate_hz"`
	MinDtTicks       int64             `json:"min_dt_ticks,omitempty"`
	MaxDtTicks       int64             `json:"max_dt_ticks,omitempty"`
	AvgDtTicks       float64           `json:"avg_dt_ticks,omitempty"`
	MaxGapRatio      float64           `json:"max_gap_ratio,omitempty"`
	SyncOK           bool              `json:"sync_ok"`
	SyncStatus       string            `json:"sync_status"`
	MinGyroRadS      [3]float64        `json:"min_gyro_rad_s"`
	MaxGyroRadS      [3]float64        `json:"max_gyro_rad_s"`
	MinAngVelRadS    float64           `json:"min_ang_vel_rad_s"`
	MaxAngVelRadS    float64           `json:"max_ang_vel_rad_s"`
	MaxAngVelMagRadS float64           `json:"max_ang_vel_mag_rad_s"`
	MaxAngVelMagDegS float64           `json:"max_ang_vel_mag_deg_s"`
	AccelMinG        [3]float64        `json:"accel_min_g,omitempty"`
	AccelMaxG        [3]float64        `json:"accel_max_g,omitempty"`
	GravityNormMeanG float64           `json:"gravity_norm_mean_g,omitempty"`
	PeakAccelDevMg   float64           `json:"peak_accel_dev_mg,omitempty"`
	HorizonValid     bool              `json:"horizon_valid,omitempty"`
	EstRollDeg       float64           `json:"est_roll_deg,omitempty"`
	EstPitchDeg      float64           `json:"est_pitch_deg,omitempty"`
	TripodStill      bool              `json:"tripod_still,omitempty"`
}

// ValidateGyroflowOrientation validates a 3-character Gyroflow orientation permutation
// (e.g. "XYZ", "YxZ", "zyx"), where each of {x, y, z} appears exactly once (case encodes sign).
func ValidateGyroflowOrientation(ori string) error {
	if len(ori) != 3 {
		return fmt.Errorf("gcsv invalid orientation %q (must be 3 axis characters from {x,y,z,X,Y,Z})", ori)
	}
	var seen [3]bool
	for i := 0; i < 3; i++ {
		switch ori[i] {
		case 'x', 'X':
			seen[0] = true
		case 'y', 'Y':
			seen[1] = true
		case 'z', 'Z':
			seen[2] = true
		default:
			return fmt.Errorf("gcsv invalid orientation %q: unexpected character %q", ori, ori[i])
		}
	}
	if !seen[0] || !seen[1] || !seen[2] {
		return fmt.Errorf("gcsv invalid orientation %q: must include each of X, Y, Z once", ori)
	}
	return nil
}

func parsePositiveFiniteFloat(field, s string) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0, fmt.Errorf("gcsv invalid %s %q (want positive finite number)", field, s)
	}
	return v, nil
}

// ValidateGyroflowGCSV parses and validates a Gyroflow .gcsv IMU log, enforcing:
//   - "GYROFLOW IMU LOG" magic header on line 1
//   - required header keys: version, id, orientation, tscale (>0), gscale (>0)
//   - column header containing t, gx, gy, gz
//   - strictly monotonic integer timestamps (t[i] > t[i-1]) and finite gyro values
//   - effective sample rate (Hz), duration, sync cadence check, and min/max angular velocity.
func ValidateGyroflowGCSV(raw []byte) (*GCSVSummary, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("gcsv input is empty")
	}
	text := string(raw)
	text = strings.TrimPrefix(text, "\xef\xbb\xbf") // strip optional UTF-8 BOM
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")

	// Find first non-empty line? Spec requires line 1 to be GYROFLOW IMU LOG.
	firstLine := strings.TrimSpace(lines[0])
	firstParts := strings.Split(firstLine, ",")
	if strings.TrimSpace(firstParts[0]) != GCSVMagicHeader {
		return nil, fmt.Errorf("gcsv missing %q header on line 1 (got %q)", GCSVMagicHeader, firstLine)
	}
	for _, extra := range firstParts[1:] {
		if strings.TrimSpace(extra) != "" {
			return nil, fmt.Errorf("gcsv unexpected trailing token on line 1: %q", firstLine)
		}
	}

	meta := make(map[string]string)
	var columns []string
	colRowIdx := -1
	tIdx, gxIdx, gyIdx, gzIdx := -1, -1, -1, -1
	axIdx, ayIdx, azIdx := -1, -1, -1

	for i := 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		if k == "t" && len(parts) >= 4 {
			columns = make([]string, len(parts))
			for ci, c := range parts {
				cname := strings.ToLower(strings.TrimSpace(c))
				columns[ci] = cname
				switch cname {
				case "t":
					tIdx = ci
				case "gx":
					gxIdx = ci
				case "gy":
					gyIdx = ci
				case "gz":
					gzIdx = ci
				case "ax":
					axIdx = ci
				case "ay":
					ayIdx = ci
				case "az":
					azIdx = ci
				}
			}
			colRowIdx = i
			break
		}
		if len(parts) < 2 {
			return nil, fmt.Errorf("gcsv line %d: malformed header entry %q (want key,value)", i+1, line)
		}
		val := strings.TrimSpace(strings.Join(parts[1:], ","))
		meta[k] = val
	}

	if colRowIdx < 0 {
		return nil, fmt.Errorf("gcsv missing data column header row (t,gx,gy,gz)")
	}
	if tIdx < 0 || gxIdx < 0 || gyIdx < 0 || gzIdx < 0 {
		return nil, fmt.Errorf("gcsv column header %v missing required t,gx,gy,gz columns", columns)
	}

	ver := strings.TrimSpace(meta["version"])
	if ver == "" {
		return nil, fmt.Errorf("gcsv missing required header key \"version\"")
	}
	id := strings.TrimSpace(meta["id"])
	if id == "" {
		return nil, fmt.Errorf("gcsv missing required header key \"id\"")
	}
	ori := strings.TrimSpace(meta["orientation"])
	if ori == "" {
		return nil, fmt.Errorf("gcsv missing required header key \"orientation\"")
	}
	if err := ValidateGyroflowOrientation(ori); err != nil {
		return nil, err
	}
	tscaleStr, ok := meta["tscale"]
	if !ok || strings.TrimSpace(tscaleStr) == "" {
		return nil, fmt.Errorf("gcsv missing required header key \"tscale\"")
	}
	tscale, err := parsePositiveFiniteFloat("tscale", tscaleStr)
	if err != nil {
		return nil, err
	}
	gscaleStr, ok := meta["gscale"]
	if !ok || strings.TrimSpace(gscaleStr) == "" {
		return nil, fmt.Errorf("gcsv missing required header key \"gscale\"")
	}
	gscale, err := parsePositiveFiniteFloat("gscale", gscaleStr)
	if err != nil {
		return nil, err
	}

	var ascale float64
	if rawAS, hasAS := meta["ascale"]; hasAS && strings.TrimSpace(rawAS) != "" {
		ascale, err = parsePositiveFiniteFloat("ascale", rawAS)
		if err != nil {
			return nil, err
		}
	}
	var frameReadoutMs float64
	if rawRO, hasRO := meta["frame_readout_time"]; hasRO && strings.TrimSpace(rawRO) != "" {
		if v, rerr := strconv.ParseFloat(strings.TrimSpace(rawRO), 64); rerr == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
			frameReadoutMs = v
		}
	}
	var noteFields map[string]string
	if rawNote := strings.TrimSpace(meta["note"]); rawNote != "" {
		for _, tok := range strings.Split(rawNote, ";") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if kv := strings.SplitN(tok, "=", 2); len(kv) == 2 {
				k := strings.TrimSpace(kv[0])
				v := strings.TrimSpace(kv[1])
				if k != "" {
					if noteFields == nil {
						noteFields = make(map[string]string)
					}
					noteFields[k] = v
				}
			}
		}
	}

	hasAccel := axIdx >= 0 && ayIdx >= 0 && azIdx >= 0
	effAScale := ascale
	if effAScale == 0 {
		effAScale = 1.0
	}
	minCols := len(columns)

	var (
		count       int
		firstT      int64
		prevT       int64
		minDt       int64
		maxDt       int64
		minGyro     = [3]float64{math.Inf(1), math.Inf(1), math.Inf(1)}
		maxGyro     = [3]float64{math.Inf(-1), math.Inf(-1), math.Inf(-1)}
		minAngVel   = math.Inf(1)
		maxAngVel   = math.Inf(-1)
		maxVelMag   float64
		minAccelG   = [3]float64{math.Inf(1), math.Inf(1), math.Inf(1)}
		maxAccelG   = [3]float64{math.Inf(-1), math.Inf(-1), math.Inf(-1)}
		sumAccelG   [3]float64
		accelSample [][3]float64
	)

	for i := colRowIdx + 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < minCols {
			return nil, fmt.Errorf("gcsv line %d: got %d columns, want at least %d", i+1, len(parts), minCols)
		}
		ts, terr := strconv.ParseInt(strings.TrimSpace(parts[tIdx]), 10, 64)
		if terr != nil {
			return nil, fmt.Errorf("gcsv line %d: invalid integer timestamp %q: %w", i+1, parts[tIdx], terr)
		}
		if count > 0 {
			if ts <= prevT {
				return nil, fmt.Errorf("gcsv line %d: non-monotonic timestamp %d <= previous %d", i+1, ts, prevT)
			}
			dt := ts - prevT
			if count == 1 || dt < minDt {
				minDt = dt
			}
			if count == 1 || dt > maxDt {
				maxDt = dt
			}
		} else {
			firstT = ts
		}
		prevT = ts

		gyroIdx := [3]int{gxIdx, gyIdx, gzIdx}
		var w [3]float64
		for axis, ci := range gyroIdx {
			v, perr := strconv.ParseFloat(strings.TrimSpace(parts[ci]), 64)
			if perr != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, fmt.Errorf("gcsv line %d: invalid gyro value %q in column %s", i+1, parts[ci], columns[ci])
			}
			omega := v * gscale
			w[axis] = omega
			if omega < minGyro[axis] {
				minGyro[axis] = omega
			}
			if omega > maxGyro[axis] {
				maxGyro[axis] = omega
			}
			if omega < minAngVel {
				minAngVel = omega
			}
			if omega > maxAngVel {
				maxAngVel = omega
			}
		}
		if hasAccel {
			var ag [3]float64
			for axis, ci := range [3]int{axIdx, ayIdx, azIdx} {
				v, perr := strconv.ParseFloat(strings.TrimSpace(parts[ci]), 64)
				if perr != nil || math.IsNaN(v) || math.IsInf(v, 0) {
					return nil, fmt.Errorf("gcsv line %d: invalid accel value %q in column %s", i+1, parts[ci], columns[ci])
				}
				g := v * effAScale
				ag[axis] = g
				if g < minAccelG[axis] {
					minAccelG[axis] = g
				}
				if g > maxAccelG[axis] {
					maxAccelG[axis] = g
				}
				sumAccelG[axis] += g
			}
			accelSample = append(accelSample, ag)
		}
		mag := math.Sqrt(w[0]*w[0] + w[1]*w[1] + w[2]*w[2])
		if mag > maxVelMag {
			maxVelMag = mag
		}
		count++
	}

	if count == 0 {
		return nil, fmt.Errorf("gcsv contains zero IMU samples")
	}

	summary := &GCSVSummary{
		Version:          ver,
		ID:               id,
		Orientation:      ori,
		TScale:           tscale,
		GScale:           gscale,
		AScale:           ascale,
		HasAccel:         hasAccel,
		FrameReadoutMs:   frameReadoutMs,
		NoteFields:       noteFields,
		Columns:          columns,
		Metadata:         meta,
		SampleCount:      count,
		FirstTimestamp:   firstT,
		LastTimestamp:    prevT,
		MinGyroRadS:      minGyro,
		MaxGyroRadS:      maxGyro,
		MinAngVelRadS:    minAngVel,
		MaxAngVelRadS:    maxAngVel,
		MaxAngVelMagRadS: maxVelMag,
		MaxAngVelMagDegS: maxVelMag * radToDeg,
	}
	if hasAccel && len(accelSample) > 0 {
		n := float64(len(accelSample))
		meanG := [3]float64{sumAccelG[0] / n, sumAccelG[1] / n, sumAccelG[2] / n}
		gravNorm := math.Sqrt(meanG[0]*meanG[0] + meanG[1]*meanG[1] + meanG[2]*meanG[2])
		var peakDevG float64
		for _, ag := range accelSample {
			dx, dy, dz := ag[0]-meanG[0], ag[1]-meanG[1], ag[2]-meanG[2]
			d := math.Sqrt(dx*dx + dy*dy + dz*dz)
			if d > peakDevG {
				peakDevG = d
			}
		}
		summary.AccelMinG = minAccelG
		summary.AccelMaxG = maxAccelG
		summary.GravityNormMeanG = gravNorm
		summary.PeakAccelDevMg = peakDevG * 1000.0
		// Estimate horizon tilt using Z8 PCB mapping for Nikon_Z8 logs, canonical CAM_YUP otherwise.
		r, u, f := meanG[0], meanG[1], meanG[2]
		if strings.Contains(strings.ToLower(id), "nikon_z8") && strings.EqualFold(ori, "XYZ") {
			r, u, f = meanG[1], -meanG[0], meanG[2]
		}
		if gravNorm >= 0.5 && gravNorm <= 1.5 {
			summary.HorizonValid = true
			summary.EstRollDeg = math.Atan2(r, u) * radToDeg
			summary.EstPitchDeg = math.Atan2(f, math.Hypot(r, u)) * radToDeg
		}
		summary.TripodStill = count >= 2 && maxVelMag <= 0.0035 && summary.PeakAccelDevMg <= 80.0
	}

	if count == 1 {
		summary.SyncOK = false
		summary.SyncStatus = "insufficient_samples (need >= 2 for sample rate)"
		return summary, nil
	}

	spanTicks := prevT - firstT
	summary.DurationSec = float64(spanTicks) * tscale
	summary.SampleRateHz = float64(count-1) / summary.DurationSec
	summary.MinDtTicks = minDt
	summary.MaxDtTicks = maxDt
	summary.AvgDtTicks = float64(spanTicks) / float64(count-1)
	if summary.AvgDtTicks > 0 {
		summary.MaxGapRatio = float64(maxDt) / summary.AvgDtTicks
	}
	if summary.MaxGapRatio <= 3.0 {
		summary.SyncOK = true
		summary.SyncStatus = fmt.Sprintf("OK (monotonic, dt=%.3f..%.3f ms, gap_ratio=%.2fx)",
			float64(minDt)*tscale*1000.0, float64(maxDt)*tscale*1000.0, summary.MaxGapRatio)
	} else {
		summary.SyncOK = false
		summary.SyncStatus = fmt.Sprintf("WARN (monotonic, timestamp gap detected: max_dt=%.3f ms = %.2fx avg)",
			float64(maxDt)*tscale*1000.0, summary.MaxGapRatio)
	}
	return summary, nil
}

// FormatGCSVSummary renders a human-readable report for `nknopen z8 gyro inspect`.
func FormatGCSVSummary(w io.Writer, s *GCSVSummary, source string) {
	if w == nil || s == nil {
		return
	}
	fmt.Fprintf(w, "Gyroflow IMU Log (.gcsv v%s)\n", s.Version)
	if source != "" {
		fmt.Fprintf(w, "  File        : %s\n", source)
	}
	fmt.Fprintf(w, "  Camera ID   : %s\n", s.ID)
	fmt.Fprintf(w, "  Orientation : %s\n", s.Orientation)
	if s.FrameReadoutMs > 0 {
		fmt.Fprintf(w, "  Readout     : %.3f ms\n", s.FrameReadoutMs)
	}
	if rawNote := strings.TrimSpace(s.Metadata["note"]); rawNote != "" {
		fmt.Fprintf(w, "  Note        : %s\n", rawNote)
	}
	fmt.Fprintf(w, "  Scales      : tscale=%g s/tick  gscale=%g rad/s", s.TScale, s.GScale)
	if s.AScale > 0 {
		fmt.Fprintf(w, "  ascale=%g", s.AScale)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  Samples     : %d (accel=%v)\n", s.SampleCount, s.HasAccel)
	fmt.Fprintf(w, "  Duration    : %.3f s (ticks %d..%d)\n", s.DurationSec, s.FirstTimestamp, s.LastTimestamp)
	fmt.Fprintf(w, "  Sample Rate : %.2f Hz\n", s.SampleRateHz)
	fmt.Fprintf(w, "  Ang Vel     : min=%+.4f max=%+.4f rad/s (peak |w|=%.4f rad/s / %.2f deg/s)\n",
		s.MinAngVelRadS, s.MaxAngVelRadS, s.MaxAngVelMagRadS, s.MaxAngVelMagDegS)
	if s.HasAccel {
		fmt.Fprintf(w, "  Accel (g)   : x=[%+.3f..%+.3f] y=[%+.3f..%+.3f] z=[%+.3f..%+.3f]  |g|=%.3fg  peak_dev=%.1f mg\n",
			s.AccelMinG[0], s.AccelMaxG[0], s.AccelMinG[1], s.AccelMaxG[1],
			s.AccelMinG[2], s.AccelMaxG[2], s.GravityNormMeanG, s.PeakAccelDevMg)
		if s.HorizonValid {
			fmt.Fprintf(w, "  Horizon Est : roll=%+.2f deg  pitch=%+.2f deg  tripod_still=%v\n",
				s.EstRollDeg, s.EstPitchDeg, s.TripodStill)
		}
	}
	fmt.Fprintf(w, "  Sync Check  : %s\n", s.SyncStatus)
}
