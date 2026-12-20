// SPDX-License-Identifier: Apache-2.0
// Clean-room host client and wire codecs for Nikon Z 8 (v3.12) USB Auto-Debug,
// Remote NKNMOD Control ("NMCT" v1, CMD 29), OSD Framebuffer PNG Grab, and
// Card Filesystem Bridge ("NFSL" v1, CMD 30..33).
//
// Zero camera firmware bytes are included. All command IDs, flags, key indices,
// and struct offsets match firmware/nknmod/nknprobe_abi.h and osd_layer1.c
// byte-for-byte.
package z8

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"io"
	"strconv"
	"strings"
	"time"
)

// Frozen wire constants matching firmware/nknmod/nknprobe_abi.h (CMD 29..33).
const (
	NKNPrbCmdModCtl   uint32 = 29 // arg0=sub_op|(flags<<16), arg1=key/cnt/act, arg2=val -> 256B nkn_mod_ctl_state_t
	NKNPrbCmdFSList   uint32 = 30 // arg0=start_idx, payload=dir path -> SCRATCH nknprb_fs_list_hdr_t + ents[]
	NKNPrbCmdFSRead   uint32 = 31 // arg0=off_lo, arg1=off_hi, arg2=len(<=61440), payload=path -> SCRATCH + 16B resp
	NKNPrbCmdFSWrite  uint32 = 32 // arg0=flags, arg1=data_len(<=61440 in SCRATCH), payload=path -> u32 written
	NKNPrbCmdFSUnlink uint32 = 33 // arg0=op(0=delete,1=mkdir), payload=path

	NKNMCtlMagic     uint32 = 0x54434D4E // "NMCT" LE
	NKNMCtlVersion   uint16 = 1
	NKNMCtlStateSize uint32 = 256
	NKNMCtlMaxBatch  int    = 64
	NKNMCtlCfgCap      int = 48
	NKNMCtlKeyCount    int = 48 // NKNC body indices 0..47 (frozen 48 B prefix)
	NKNMCtlExtKeyCount int = 59 // CMD 29 keys 0..58 (48 NKNC body + 6 Wave-3/4 + 5 Wave-5/CMOS virtual keys)

	NKNMCtlOpGetAll          uint32 = 0
	NKNMCtlOpSetKey          uint32 = 1
	NKNMCtlOpSetBatch        uint32 = 2
	NKNMCtlOpSnapshotSave    uint32 = 3
	NKNMCtlOpSnapshotRestore uint32 = 4
	NKNMCtlOpAction          uint32 = 5

	NKNMCtlFEphemeral  uint16 = 1 << 0 // Do not persist changes to NKNMOD.CFG
	NKNMCtlFResetFirst uint16 = 1 << 1 // SET_BATCH: reset all mods before applying

	NKNMCtlStFEphemeral uint8 = 1 << 0
	NKNMCtlStFSnapValid uint8 = 1 << 1
	NKNMCtlStFAutoProbe uint8 = 1 << 2
	NKNMCtlStFDisarmed  uint8 = 1 << 3

	NKNMCtlActOSDSet      uint32 = 1  // arg2: 0=close, 1=open, 2=toggle
	NKNMCtlActOSDNav      uint32 = 2  // arg2: (tab<<8) | cursor
	NKNMCtlActResetStill  uint32 = 3
	NKNMCtlActResetSensor uint32 = 4
	NKNMCtlActResetAll    uint32 = 5
	NKNMCtlActDumpLog     uint32 = 6  // write X:\NKNMOD.LOG immediately
	NKNMCtlActScanFolders uint32 = 7  // rescan \NKNLOG\, \NKNLUT\, \NKNSND\
	NKNMCtlActOSDClutGet  uint32 = 8  // payload = 512 B our_clut[0x80..0xFF] (128 x u32 ABGR)
	NKNMCtlActSaveCfg     uint32 = 9  // flush NKNMOD.CFG immediately
	NKNMCtlActKeyInject   uint32 = 10 // arg2: 1=UP,2=DN,3=LT,4=RT,5=OK,6=MENU,7=TOGGLE

	NKNMCtlKeyUp     uint32 = 1
	NKNMCtlKeyDown   uint32 = 2
	NKNMCtlKeyLeft   uint32 = 3
	NKNMCtlKeyRight  uint32 = 4
	NKNMCtlKeyOK     uint32 = 5
	NKNMCtlKeyMenu   uint32 = 6
	NKNMCtlKeyToggle uint32 = 7

	NKNPrbFSListMagic    uint32 = 0x4C53464E // "NFSL" LE
	NKNPrbFSListVersion  uint16 = 1
	NKNPrbFSListHdrSize  uint32 = 32
	NKNPrbFSEntrySize    uint32 = 40
	NKNPrbFSReadRespSize uint32 = 16
	NKNPrbFSChunkMax     uint32 = 61440 // 60 KiB per FS_READ / FS_WRITE chunk
	NKNPrbFSEntDir       uint8  = 0x10
	NKNPrbFSWriteFCreate uint32 = 1 << 0 // Delete existing & create new
	NKNPrbFSWriteFAppend uint32 = 1 << 1 // Append to existing file
	NKNPrbFSUnlinkDelete uint32 = 0
	NKNPrbFSUnlinkMkdir  uint32 = 1
)

// ModCtlOpName returns the symbolic name for a NKNMCTL_OP_* sub-operation.
func ModCtlOpName(op uint32) string {
	switch op {
	case NKNMCtlOpGetAll:
		return "GET_ALL"
	case NKNMCtlOpSetKey:
		return "SET_KEY"
	case NKNMCtlOpSetBatch:
		return "SET_BATCH"
	case NKNMCtlOpSnapshotSave:
		return "SNAPSHOT_SAVE"
	case NKNMCtlOpSnapshotRestore:
		return "SNAPSHOT_RESTORE"
	case NKNMCtlOpAction:
		return "ACTION"
	default:
		return fmt.Sprintf("OP_%d", op)
	}
}

// ModCtlActionName returns the symbolic name for a NKNMCTL_ACT_* action ID.
func ModCtlActionName(act uint32) string {
	switch act {
	case NKNMCtlActOSDSet:
		return "OSD_SET"
	case NKNMCtlActOSDNav:
		return "OSD_NAV"
	case NKNMCtlActResetStill:
		return "RESET_STILL"
	case NKNMCtlActResetSensor:
		return "RESET_SENSOR"
	case NKNMCtlActResetAll:
		return "RESET_ALL"
	case NKNMCtlActDumpLog:
		return "DUMP_LOG"
	case NKNMCtlActScanFolders:
		return "SCAN_FOLDERS"
	case NKNMCtlActOSDClutGet:
		return "OSD_CLUT_GET"
	case NKNMCtlActSaveCfg:
		return "SAVE_CFG"
	case NKNMCtlActKeyInject:
		return "KEY_INJECT"
	default:
		return fmt.Sprintf("ACT_%d", act)
	}
}

// FormatUSBLiveSpeed formats nkn_mod_ctl_state_t.usb_live_speed (0=none, 1=HS, 2=SS).
func FormatUSBLiveSpeed(spd uint8) string {
	switch spd {
	case 0:
		return "none"
	case 1:
		return "HS"
	case 2:
		return "SS"
	default:
		return fmt.Sprintf("spd_%d", spd)
	}
}

// ParseModCtlKeyInject parses a button name or integer 1..7 for NKNMCTL_ACT_KEY_INJECT.
func ParseModCtlKeyInject(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "up", "1":
		return NKNMCtlKeyUp, nil
	case "dn", "down", "2":
		return NKNMCtlKeyDown, nil
	case "lt", "left", "3":
		return NKNMCtlKeyLeft, nil
	case "rt", "right", "4":
		return NKNMCtlKeyRight, nil
	case "ok", "enter", "5":
		return NKNMCtlKeyOK, nil
	case "menu", "6":
		return NKNMCtlKeyMenu, nil
	case "toggle", "osd", "7":
		return NKNMCtlKeyToggle, nil
	default:
		return 0, fmt.Errorf("invalid key-inject target %q (want up|down|left|right|ok|menu|toggle or 1..7)", s)
	}
}

// ParseModCtlAction parses CLI action name and optional argument into (actionID, arg).
func ParseModCtlAction(name, argStr string) (uint32, uint32, error) {
	a := strings.ToLower(strings.TrimSpace(name))
	argStr = strings.TrimSpace(argStr)
	switch a {
	case "osd-close":
		return NKNMCtlActOSDSet, 0, nil
	case "osd-open":
		return NKNMCtlActOSDSet, 1, nil
	case "osd-toggle":
		return NKNMCtlActOSDSet, 2, nil
	case "osd-set":
		switch strings.ToLower(argStr) {
		case "0", "close", "off":
			return NKNMCtlActOSDSet, 0, nil
		case "1", "open", "on":
			return NKNMCtlActOSDSet, 1, nil
		case "2", "toggle":
			return NKNMCtlActOSDSet, 2, nil
		default:
			return 0, 0, fmt.Errorf("osd-set requires arg 0|1|2 (close|open|toggle), got %q", argStr)
		}
	case "osd-nav":
		if argStr == "" {
			return 0, 0, fmt.Errorf("osd-nav requires <tab>,<cursor> (or raw uint32)")
		}
		sep := ""
		if strings.Contains(argStr, ",") {
			sep = ","
		} else if strings.Contains(argStr, ":") {
			sep = ":"
		}
		if sep != "" {
			parts := strings.SplitN(argStr, sep, 2)
			tab, err1 := strconv.ParseUint(strings.TrimSpace(parts[0]), 0, 8)
			cur, err2 := strconv.ParseUint(strings.TrimSpace(parts[1]), 0, 8)
			if err1 != nil || err2 != nil {
				return 0, 0, fmt.Errorf("invalid osd-nav %q (want tab,cursor)", argStr)
			}
			return NKNMCtlActOSDNav, uint32((tab << 8) | cur), nil
		}
		v, err := strconv.ParseUint(argStr, 0, 32)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid osd-nav arg %q: %w", argStr, err)
		}
		return NKNMCtlActOSDNav, uint32(v), nil
	case "reset-still":
		return NKNMCtlActResetStill, 0, nil
	case "reset-sensor":
		return NKNMCtlActResetSensor, 0, nil
	case "reset-all":
		return NKNMCtlActResetAll, 0, nil
	case "dump-log":
		return NKNMCtlActDumpLog, 0, nil
	case "scan", "scan-folders":
		return NKNMCtlActScanFolders, 0, nil
	case "save-cfg":
		return NKNMCtlActSaveCfg, 0, nil
	case "key", "key-inject":
		k, err := ParseModCtlKeyInject(argStr)
		if err != nil {
			return 0, 0, err
		}
		return NKNMCtlActKeyInject, k, nil
	default:
		return 0, 0, fmt.Errorf("unknown mod action %q (want osd-open|osd-close|osd-toggle|osd-nav|reset-still|reset-sensor|reset-all|dump-log|scan|save-cfg|key)", name)
	}
}

// ============================================================================
// 1. Wire Structs & Byte-Exact LE Codecs (CMD 29..33)
// ============================================================================

// ModCtlPair matches nkn_mod_ctl_pair_t (4 bytes LE: u16 key, u16 val).
type ModCtlPair struct {
	Key uint16 `json:"key"`
	Val uint16 `json:"val"`
}

// EncodeModCtlPairs encodes pairs into len(pairs)*4 little-endian wire bytes.
func EncodeModCtlPairs(pairs []ModCtlPair) []byte {
	buf := make([]byte, len(pairs)*4)
	le := binary.LittleEndian
	for i, p := range pairs {
		le.PutUint16(buf[i*4:i*4+2], p.Key)
		le.PutUint16(buf[i*4+2:i*4+4], p.Val)
	}
	return buf
}

// DecodeModCtlPairs decodes 4-byte LE {u16 key, u16 val} entries.
func DecodeModCtlPairs(raw []byte) ([]ModCtlPair, error) {
	if len(raw)%4 != 0 {
		return nil, fmt.Errorf("mod_ctl pairs length %d not a multiple of 4", len(raw))
	}
	n := len(raw) / 4
	out := make([]ModCtlPair, n)
	le := binary.LittleEndian
	for i := 0; i < n; i++ {
		out[i] = ModCtlPair{
			Key: le.Uint16(raw[i*4 : i*4+2]),
			Val: le.Uint16(raw[i*4+2 : i*4+4]),
		}
	}
	return out, nil
}

// ModCtlState matches nkn_mod_ctl_state_t (exact 256 bytes LE) in nknprobe_abi.h.
type ModCtlState struct {
	Magic           uint32   `json:"magic"`
	Version         uint16   `json:"version"`
	StateSize       uint16   `json:"state_size"`
	BuildTag        string   `json:"build_tag"`
	ActivePatches   uint32   `json:"active_patches"`
	PatchFailCount  uint32   `json:"patch_fail_count"`
	LoopTicks       uint32   `json:"loop_ticks"`
	OSDOpen         uint8    `json:"osd_open"`
	ActiveTab       uint8    `json:"active_tab"`
	Cursor          uint8    `json:"cursor"`
	PickerOpen      uint8    `json:"picker_open"`
	USBConnected    uint8    `json:"usb_connected"`
	USBLiveSpeed    uint8    `json:"usb_live_speed"`
	SlotChar        uint8    `json:"slot_char"`
	CtlFlags        uint8    `json:"ctl_flags"`
	Cfg             [48]byte `json:"cfg"`
	OGActiveMask    uint32   `json:"og_active_mask"`
	OGLivePack      uint32   `json:"og_live_pack"`
	VLogHitsPack    uint32   `json:"vlog_hits_pack"`
	HEIFHits        uint32   `json:"heif_hits"`
	HEIFRICCHits    uint32   `json:"heif_ricc_hits"`
	HEIFHSFCFB      uint32   `json:"heif_hsfc_fb"`
	BHEQWBHits      uint32   `json:"bheq_wb_hits"`
	CMOSAltFlips    uint32   `json:"cmos_alt_flips"`
	CMOSSlvsAborted uint32   `json:"cmos_slvs_aborted"`
	RawPrePack      uint32   `json:"rawpre_pack"`
	CHSpeedMs       uint32   `json:"ch_speed_ms"`
	ETTRExif6th     int16    `json:"ettr_exif_6th"`
	DXDetected      uint8    `json:"dx_detected"`
	OSDFBSlot       uint8    `json:"osd_fb_slot"`
	OSDW            uint16   `json:"osd_w"`
	OSDH            uint16   `json:"osd_h"`
	OSDFBVA         uint64   `json:"osd_fb_va"`
	OSDStride       uint32   `json:"osd_stride"`
	LogDumps        uint32   `json:"log_dumps"`
	MemDumps        uint32   `json:"mem_dumps"`
	FilesPack       uint32   `json:"files_pack"`
	LastActionRC    uint32   `json:"last_action_rc"`
	ReservedAC      uint32   `json:"reserved_ac,omitempty"`
	StatusMsg       string   `json:"status_msg"`

	// Convenience derived JSON fields.
	OSDFBVAHex string `json:"osd_fb_va_hex,omitempty"`
	Slot       string `json:"slot,omitempty"`
	USBSpeed   string `json:"usb_speed,omitempty"`
	Ephemeral  bool   `json:"ephemeral"`
	SnapValid  bool   `json:"snapshot_valid"`
	AutoProbe  bool   `json:"auto_probe"`
}

// VLogHits unpacks vlog_hits_pack into (m1_hits, lut15_hits, mdta_hits).
func (s *ModCtlState) VLogHits() (m1, lut15, mdta uint32) {
	return s.VLogHitsPack & 0xFFF, (s.VLogHitsPack >> 12) & 0xFFF, (s.VLogHitsPack >> 24) & 0xFF
}

// RawPreInfo unpacks rawpre_pack into (phase, count, evict).
func (s *ModCtlState) RawPreInfo() (phase, count uint8, evict uint16) {
	return uint8(s.RawPrePack & 0xFF), uint8((s.RawPrePack >> 8) & 0xFF), uint16((s.RawPrePack >> 16) & 0xFFFF)
}

// ScannedFiles unpacks files_pack into (vlog_files, lut_files, wav_files).
func (s *ModCtlState) ScannedFiles() (vlog uint16, lut, wav uint8) {
	return uint16(s.FilesPack & 0xFFFF), uint8((s.FilesPack >> 16) & 0xFF), uint8((s.FilesPack >> 24) & 0xFF)
}

func copyCStrN(dst []byte, s string) {
	if len(dst) == 0 {
		return
	}
	b := []byte(s)
	if len(b) >= len(dst) {
		b = b[:len(dst)-1]
	}
	copy(dst, b)
}

// EncodeModCtlState serializes a ModCtlState to exact 256 bytes LE.
func EncodeModCtlState(s *ModCtlState) []byte {
	buf := make([]byte, NKNMCtlStateSize)
	if s == nil {
		return buf
	}
	le := binary.LittleEndian
	magic := s.Magic
	if magic == 0 {
		magic = NKNMCtlMagic
	}
	ver := s.Version
	if ver == 0 {
		ver = NKNMCtlVersion
	}
	sz := s.StateSize
	if sz == 0 {
		sz = uint16(NKNMCtlStateSize)
	}
	le.PutUint32(buf[0x00:0x04], magic)
	le.PutUint16(buf[0x04:0x06], ver)
	le.PutUint16(buf[0x06:0x08], sz)
	copyCStrN(buf[0x08:0x18], s.BuildTag)
	le.PutUint32(buf[0x18:0x1C], s.ActivePatches)
	le.PutUint32(buf[0x1C:0x20], s.PatchFailCount)
	le.PutUint32(buf[0x20:0x24], s.LoopTicks)
	buf[0x24] = s.OSDOpen
	buf[0x25] = s.ActiveTab
	buf[0x26] = s.Cursor
	buf[0x27] = s.PickerOpen
	buf[0x28] = s.USBConnected
	buf[0x29] = s.USBLiveSpeed
	buf[0x2A] = s.SlotChar
	buf[0x2B] = s.CtlFlags
	copy(buf[0x2C:0x5C], s.Cfg[:])
	le.PutUint32(buf[0x5C:0x60], s.OGActiveMask)
	le.PutUint32(buf[0x60:0x64], s.OGLivePack)
	le.PutUint32(buf[0x64:0x68], s.VLogHitsPack)
	le.PutUint32(buf[0x68:0x6C], s.HEIFHits)
	le.PutUint32(buf[0x6C:0x70], s.HEIFRICCHits)
	le.PutUint32(buf[0x70:0x74], s.HEIFHSFCFB)
	le.PutUint32(buf[0x74:0x78], s.BHEQWBHits)
	le.PutUint32(buf[0x78:0x7C], s.CMOSAltFlips)
	le.PutUint32(buf[0x7C:0x80], s.CMOSSlvsAborted)
	le.PutUint32(buf[0x80:0x84], s.RawPrePack)
	le.PutUint32(buf[0x84:0x88], s.CHSpeedMs)
	le.PutUint16(buf[0x88:0x8A], uint16(s.ETTRExif6th))
	buf[0x8A] = s.DXDetected
	buf[0x8B] = s.OSDFBSlot
	le.PutUint16(buf[0x8C:0x8E], s.OSDW)
	le.PutUint16(buf[0x8E:0x90], s.OSDH)
	le.PutUint64(buf[0x90:0x98], s.OSDFBVA)
	le.PutUint32(buf[0x98:0x9C], s.OSDStride)
	le.PutUint32(buf[0x9C:0xA0], s.LogDumps)
	le.PutUint32(buf[0xA0:0xA4], s.MemDumps)
	le.PutUint32(buf[0xA4:0xA8], s.FilesPack)
	le.PutUint32(buf[0xA8:0xAC], s.LastActionRC)
	le.PutUint32(buf[0xAC:0xB0], s.ReservedAC)
	copyCStrN(buf[0xB0:0x100], s.StatusMsg)
	return buf
}

// DecodeModCtlState parses the 256-byte nkn_mod_ctl_state_t response from CMD 29.
func DecodeModCtlState(raw []byte) (*ModCtlState, error) {
	if len(raw) < int(NKNMCtlStateSize) {
		return nil, fmt.Errorf("mod_ctl state too short: %dB < %dB", len(raw), NKNMCtlStateSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNMCtlMagic {
		return nil, fmt.Errorf("mod_ctl bad magic 0x%08x (want 0x%08x \"NMCT\")", magic, NKNMCtlMagic)
	}
	ver := le.Uint16(raw[0x04:0x06])
	if ver != NKNMCtlVersion {
		return nil, fmt.Errorf("mod_ctl unsupported version %d (want %d)", ver, NKNMCtlVersion)
	}
	st := &ModCtlState{
		Magic:           magic,
		Version:         ver,
		StateSize:       le.Uint16(raw[0x06:0x08]),
		BuildTag:        decodeCStrASCII(raw[0x08:0x18]),
		ActivePatches:   le.Uint32(raw[0x18:0x1C]),
		PatchFailCount:  le.Uint32(raw[0x1C:0x20]),
		LoopTicks:       le.Uint32(raw[0x20:0x24]),
		OSDOpen:         raw[0x24],
		ActiveTab:       raw[0x25],
		Cursor:          raw[0x26],
		PickerOpen:      raw[0x27],
		USBConnected:    raw[0x28],
		USBLiveSpeed:    raw[0x29],
		SlotChar:        raw[0x2A],
		CtlFlags:        raw[0x2B],
		OGActiveMask:    le.Uint32(raw[0x5C:0x60]),
		OGLivePack:      le.Uint32(raw[0x60:0x64]),
		VLogHitsPack:    le.Uint32(raw[0x64:0x68]),
		HEIFHits:        le.Uint32(raw[0x68:0x6C]),
		HEIFRICCHits:    le.Uint32(raw[0x6C:0x70]),
		HEIFHSFCFB:      le.Uint32(raw[0x70:0x74]),
		BHEQWBHits:      le.Uint32(raw[0x74:0x78]),
		CMOSAltFlips:    le.Uint32(raw[0x78:0x7C]),
		CMOSSlvsAborted: le.Uint32(raw[0x7C:0x80]),
		RawPrePack:      le.Uint32(raw[0x80:0x84]),
		CHSpeedMs:       le.Uint32(raw[0x84:0x88]),
		ETTRExif6th:     int16(le.Uint16(raw[0x88:0x8A])),
		DXDetected:      raw[0x8A],
		OSDFBSlot:       raw[0x8B],
		OSDW:            le.Uint16(raw[0x8C:0x8E]),
		OSDH:            le.Uint16(raw[0x8E:0x90]),
		OSDFBVA:         le.Uint64(raw[0x90:0x98]),
		OSDStride:       le.Uint32(raw[0x98:0x9C]),
		LogDumps:        le.Uint32(raw[0x9C:0xA0]),
		MemDumps:        le.Uint32(raw[0xA0:0xA4]),
		FilesPack:       le.Uint32(raw[0xA4:0xA8]),
		LastActionRC:    le.Uint32(raw[0xA8:0xAC]),
		ReservedAC:      le.Uint32(raw[0xAC:0xB0]),
		StatusMsg:       decodeCStrASCII(raw[0xB0:0x100]),
	}
	copy(st.Cfg[:], raw[0x2C:0x5C])
	st.OSDFBVAHex = fmt.Sprintf("0x%016x", st.OSDFBVA)
	if st.SlotChar >= 0x20 && st.SlotChar < 0x7F {
		st.Slot = string(rune(st.SlotChar))
	}
	st.USBSpeed = FormatUSBLiveSpeed(st.USBLiveSpeed)
	st.Ephemeral = (st.CtlFlags & NKNMCtlStFEphemeral) != 0
	st.SnapValid = (st.CtlFlags & NKNMCtlStFSnapValid) != 0
	st.AutoProbe = (st.CtlFlags & NKNMCtlStFAutoProbe) != 0
	return st, nil
}

// FSListHeader matches nknprb_fs_list_hdr_t (32 bytes LE) in nknprobe_abi.h.
type FSListHeader struct {
	Magic      uint32 `json:"magic"`
	Version    uint16 `json:"version"`
	HdrSize    uint16 `json:"hdr_size"`
	TotalFound uint32 `json:"total_found"`
	StartIdx   uint32 `json:"start_idx"`
	Count      uint32 `json:"count"`
	TotalBytes uint32 `json:"total_bytes"`
	Truncated  uint32 `json:"truncated"`
	Reserved   uint32 `json:"reserved,omitempty"`
}

// EncodeFSListHeader serializes a FSListHeader to exact 32 bytes LE.
func EncodeFSListHeader(h FSListHeader) []byte {
	buf := make([]byte, NKNPrbFSListHdrSize)
	le := binary.LittleEndian
	magic := h.Magic
	if magic == 0 {
		magic = NKNPrbFSListMagic
	}
	ver := h.Version
	if ver == 0 {
		ver = NKNPrbFSListVersion
	}
	hsz := h.HdrSize
	if hsz == 0 {
		hsz = uint16(NKNPrbFSListHdrSize)
	}
	totBytes := h.TotalBytes
	if totBytes == 0 {
		totBytes = uint32(hsz) + h.Count*NKNPrbFSEntrySize
	}
	le.PutUint32(buf[0x00:0x04], magic)
	le.PutUint16(buf[0x04:0x06], ver)
	le.PutUint16(buf[0x06:0x08], hsz)
	le.PutUint32(buf[0x08:0x0C], h.TotalFound)
	le.PutUint32(buf[0x0C:0x10], h.StartIdx)
	le.PutUint32(buf[0x10:0x14], h.Count)
	le.PutUint32(buf[0x14:0x18], totBytes)
	le.PutUint32(buf[0x18:0x1C], h.Truncated)
	le.PutUint32(buf[0x1C:0x20], h.Reserved)
	return buf
}

// DecodeFSListHeader parses a 32-byte nknprb_fs_list_hdr_t.
func DecodeFSListHeader(raw []byte) (FSListHeader, error) {
	if len(raw) < int(NKNPrbFSListHdrSize) {
		return FSListHeader{}, fmt.Errorf("fs_list header too short: %dB < %dB", len(raw), NKNPrbFSListHdrSize)
	}
	le := binary.LittleEndian
	h := FSListHeader{
		Magic:      le.Uint32(raw[0x00:0x04]),
		Version:    le.Uint16(raw[0x04:0x06]),
		HdrSize:    le.Uint16(raw[0x06:0x08]),
		TotalFound: le.Uint32(raw[0x08:0x0C]),
		StartIdx:   le.Uint32(raw[0x0C:0x10]),
		Count:      le.Uint32(raw[0x10:0x14]),
		TotalBytes: le.Uint32(raw[0x14:0x18]),
		Truncated:  le.Uint32(raw[0x18:0x1C]),
		Reserved:   le.Uint32(raw[0x1C:0x20]),
	}
	if h.Magic != NKNPrbFSListMagic {
		return h, fmt.Errorf("fs_list bad magic 0x%08x (want 0x%08x \"NFSL\")", h.Magic, NKNPrbFSListMagic)
	}
	if h.Version != NKNPrbFSListVersion {
		return h, fmt.Errorf("fs_list unsupported version %d (want %d)", h.Version, NKNPrbFSListVersion)
	}
	if h.HdrSize < uint16(NKNPrbFSListHdrSize) {
		return h, fmt.Errorf("fs_list invalid hdr_size %d", h.HdrSize)
	}
	return h, nil
}

// FSEntry matches nknprb_fs_ent_t (40 bytes LE) in nknprobe_abi.h.
type FSEntry struct {
	Size  uint32 `json:"size"`
	Attr  uint8  `json:"attr"`
	IsDir bool   `json:"is_dir"`
	Name  string `json:"name"`
}

// EncodeFSEntry serializes an FSEntry to exact 40 bytes LE.
func EncodeFSEntry(e FSEntry) []byte {
	buf := make([]byte, NKNPrbFSEntrySize)
	binary.LittleEndian.PutUint32(buf[0x00:0x04], e.Size)
	attr := e.Attr
	if e.IsDir {
		attr |= NKNPrbFSEntDir
	}
	buf[0x04] = attr
	copyCStrN(buf[0x08:0x28], e.Name)
	return buf
}

// DecodeFSEntry decodes one 40-byte nknprb_fs_ent_t.
func DecodeFSEntry(raw []byte) (FSEntry, error) {
	if len(raw) < int(NKNPrbFSEntrySize) {
		return FSEntry{}, fmt.Errorf("fs_ent too short: %dB < %dB", len(raw), NKNPrbFSEntrySize)
	}
	attr := raw[0x04]
	return FSEntry{
		Size:  binary.LittleEndian.Uint32(raw[0x00:0x04]),
		Attr:  attr,
		IsDir: (attr & NKNPrbFSEntDir) != 0,
		Name:  decodeCStrASCII(raw[0x08:0x28]),
	}, nil
}

// FSReadResp matches nknprb_fs_read_resp_t (16 bytes LE) in nknprobe_abi.h.
type FSReadResp struct {
	BytesRead uint32 `json:"bytes_read"`
	EOF       uint32 `json:"eof"`
	CRC32     uint32 `json:"crc32"`
	CachedFD  uint32 `json:"cached_fd"`
}

// EncodeFSReadResp serializes an FSReadResp to exact 16 bytes LE.
func EncodeFSReadResp(r FSReadResp) []byte {
	buf := make([]byte, NKNPrbFSReadRespSize)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], r.BytesRead)
	le.PutUint32(buf[0x04:0x08], r.EOF)
	le.PutUint32(buf[0x08:0x0C], r.CRC32)
	le.PutUint32(buf[0x0C:0x10], r.CachedFD)
	return buf
}

// DecodeFSReadResp parses a 16-byte nknprb_fs_read_resp_t.
func DecodeFSReadResp(raw []byte) (FSReadResp, error) {
	if len(raw) < int(NKNPrbFSReadRespSize) {
		return FSReadResp{}, fmt.Errorf("fs_read resp too short: %dB < %dB", len(raw), NKNPrbFSReadRespSize)
	}
	le := binary.LittleEndian
	return FSReadResp{
		BytesRead: le.Uint32(raw[0x00:0x04]),
		EOF:       le.Uint32(raw[0x04:0x08]),
		CRC32:     le.Uint32(raw[0x08:0x0C]),
		CachedFD:  le.Uint32(raw[0x0C:0x10]),
	}, nil
}

// ============================================================================
// 2. Human-Readable NKNMOD Key Registry (CMD 29 Indices 0..53)
// ============================================================================

// ModCtlKeySpec maps a friendly CLI key name & enum aliases to its frozen CMD 29 / NKNC key index.
type ModCtlKeySpec struct {
	Index      uint16
	Name       string
	Aliases    []string
	Signed     bool
	Values     map[string]int
	ValueNames map[int]string
	Desc       string
}

// ModCtlKeyTable maps CMD 29 indices 0..53 matching firmware/nknmod/nknmod_main.c & headers.
var ModCtlKeyTable = []ModCtlKeySpec{
	{
		Index: 0, Name: "rawpre", Aliases: []string{"rawpre.depth_idx"},
		Values:     map[string]int{"off": 0, "5": 1, "8": 2, "11": 3, "14": 4, "16": 5},
		ValueNames: map[int]string{0: "off", 1: "5", 2: "8", 3: "11", 4: "14", 5: "16"},
		Desc:       "CH RAW Pre-Release buffer depth (0=off, 1=5, 2=8, 3=11, 4=14, 5=16)",
	},
	{
		Index: 1, Name: "ch_slot", Aliases: []string{"ch.target_slot"},
		Values:     map[string]int{"20fps": 0, "15fps": 1, "12fps": 2, "10fps": 3},
		ValueNames: map[int]string{0: "20fps", 1: "15fps", 2: "12fps", 3: "10fps"},
		Desc:       "CH overclock target slot",
	},
	{
		Index: 2, Name: "ch_speed", Aliases: []string{"ch.mode"},
		Values:     map[string]int{"off": 0, "stock": 0, "24": 1, "25": 2, "28": 3, "30": 4},
		ValueNames: map[int]string{0: "off", 1: "24", 2: "25", 3: "28", 4: "30"},
		Desc:       "CH burst speed pacer override (off/24/25/28/30 fps)",
	},
	{
		Index: 3, Name: "nef_qual", Aliases: []string{"jpeg.nef_mode"},
		Values: map[string]int{
			"stock": 0, "ul": 1, "eco": 2, "max": 3, "q100": 3,
			"q30": 4, "q20": 5, "q10": 6, "128k": 7, "320k": 8,
			"512k": 9, "640k": 10, "1m": 11, "2m": 12, "1.2m": 13,
		},
		ValueNames: map[int]string{
			0: "stock", 1: "ul", 2: "eco", 3: "q100", 4: "q30", 5: "q20", 6: "q10",
			7: "128k", 8: "320k", 9: "512k", 10: "640k", 11: "1m", 12: "2m", 13: "1.2m",
		},
		Desc: "NEF embedded JPEG preview quality (mod_jpeg_qual.h enum nef_prev_mode 0..13)",
	},
	{
		Index: 4, Name: "nef_size", Aliases: []string{"jpeg.jpg_mode"},
		Values:     map[string]int{"l": 0, "stock": 0, "m": 1, "med": 1, "s": 2, "small": 2, "1080p": 3},
		ValueNames: map[int]string{0: "l", 1: "m", 2: "s", 3: "1080p"},
		Desc:       "NEF embedded JPEG preview size (0=l/stock, 1=m, 2=s, 3=1080p)",
	},
	{
		Index: 5, Name: "heraw_target", Aliases: []string{"heraw.hijack"},
		Values:     map[string]int{"off": 0, "he_star": 1, "star": 1, "he": 2},
		ValueNames: map[int]string{0: "off", 1: "he_star", 2: "he"},
		Desc:       "Stills HE-RAW hijack slot",
	},
	{
		Index: 6, Name: "heraw_bpp", Aliases: []string{"heraw.bpp_idx"},
		Values: map[string]int{
			"1.00": 0, "1.50": 1, "2.00": 2, "2.50": 3, "3.00": 4, "3.50": 5,
			"4.00": 6, "4.50": 7, "5.00": 8, "5.50": 9, "6.00": 10, "6.50": 11,
			"7.00": 12, "7.50": 13, "8.00": 14,
		},
		ValueNames: map[int]string{
			0: "1.00", 1: "1.50", 2: "2.00", 3: "2.50", 4: "3.00", 5: "3.50",
			6: "4.00", 7: "4.50", 8: "5.00", 9: "5.50", 10: "6.00", 11: "6.50",
			12: "7.00", 13: "7.50", 14: "8.00",
		},
		Desc: "Stills HE-RAW target BPP preset (0..14)",
	},
	{
		Index: 7, Name: "opengate", Aliases: []string{"og.mode"},
		Values: map[string]int{
			"off": 0, "8k32": 1, "8k": 1, "4k32": 2, "4k": 2,
			"5k4dx": 3, "5kdx": 3, "all": 4, "all50": 5, "all60": 6,
		},
		ValueNames: map[int]string{
			0: "off", 1: "8k32", 2: "4k32", 3: "5k4dx", 4: "all", 5: "all50", 6: "all60",
		},
		Desc: "3:2 Open Gate video mode",
	},
	{
		Index: 8, Name: "nraw_target", Aliases: []string{"og.nraw_hijack"},
		Values:     map[string]int{"off": 0, "high": 1, "hq": 1, "normal": 2},
		ValueNames: map[int]string{0: "off", 1: "high", 2: "normal"},
		Desc:       "N-RAW quality hijack slot",
	},
	{
		Index: 9, Name: "nraw_bpp", Aliases: []string{"og.nraw_bpp_idx"},
		Values: map[string]int{
			"1.00": 0, "1.25": 1, "1.50": 2, "1.75": 3, "2.00": 4, "2.25": 5,
			"2.50": 6, "2.75": 7, "3.00": 8, "3.50": 9, "4.00": 10, "4.50": 11,
			"5.00": 12, "5.50": 13, "6.00": 14, "7.00": 15,
		},
		ValueNames: map[int]string{
			0: "1.00", 1: "1.25", 2: "1.50", 3: "1.75", 4: "2.00", 5: "2.25",
			6: "2.50", 7: "2.75", 8: "3.00", 9: "3.50", 10: "4.00", 11: "4.50",
			12: "5.00", 13: "5.50", 14: "6.00", 15: "7.00",
		},
		Desc: "N-RAW target BPP preset (0..15)",
	},
	{
		Index: 10, Name: "prores", Aliases: []string{"og.prores422"},
		Values:     map[string]int{"hq": 0, "422": 1, "lt": 2, "proxy": 3},
		ValueNames: map[int]string{0: "hq", 1: "422", 2: "lt", 3: "proxy"},
		Desc:       "ProRes 422 quality mode (hq/422/lt/proxy)",
	},
	{
		Index: 11, Name: "h265", Aliases: []string{"og.h265_br"},
		Values:     map[string]int{"100": 0, "stock": 0, "60": 1, "45": 2, "30": 3, "20": 4},
		ValueNames: map[int]string{0: "100", 1: "60", 2: "45", 3: "30", 4: "20"},
		Desc:       "H.265 custom bitrate percentage (100/60/45/30/20)",
	},
	{
		Index: 12, Name: "dx_unlock", Aliases: []string{"dx.enabled"},
		Values:     map[string]int{"off": 0, "on": 1},
		ValueNames: map[int]string{0: "off", 1: "on"},
		Desc:       "DX crop unlock enable",
	},
	{
		Index: 13, Name: "luma_hw", Aliases: []string{"luma.hw_level"},
		Values:     map[string]int{"off": 0, "low": 1, "med": 2, "high": 3, "max": 4},
		ValueNames: map[int]string{0: "off", 1: "low", 2: "med", 3: "high", 4: "max"},
		Desc:       "LiveView HW Luma USM sharpen level",
	},
	{
		Index: 14, Name: "mf_range", Aliases: []string{"mf.mode"},
		Values: map[string]int{
			"off": 0, "target_dof": 1, "guide_only": 2, "native_only": 3,
			"vernier": 4, "multi_depth": 5,
		},
		ValueNames: map[int]string{
			0: "off", 1: "target_dof", 2: "guide_only", 3: "native_only",
			4: "vernier", 5: "multi_depth",
		},
		Desc: "MF Focus Guide & PDAF distance bar mode",
	},
	{
		Index: 15, Name: "mf_trigger", Aliases: []string{"mf.trigger"},
		Values: map[string]int{
			"mf_always": 0, "all_always": 1, "mf_ring_s1": 2, "mf_s1_wake": 3,
			"all_s1_wake": 4, "mf_zoom_detent": 5, "all_zoom_detent": 6, "all_zoom_only": 7,
		},
		ValueNames: map[int]string{
			0: "mf_always", 1: "all_always", 2: "mf_ring_s1", 3: "mf_s1_wake",
			4: "all_s1_wake", 5: "mf_zoom_detent", 6: "all_zoom_detent", 7: "all_zoom_only",
		},
		Desc: "MF Focus Guide trigger mode",
	},
	{
		Index: 16, Name: "mf_dir", Aliases: []string{"mf.dir"},
		Values:     map[string]int{"normal": 0, "rev": 1, "reversed": 1},
		ValueNames: map[int]string{0: "normal", 1: "rev"},
		Desc:       "MF Focus Guide polarity",
	},
	{
		Index: 17, Name: "mf_subj", Aliases: []string{"mf.subj", "subj_detect"},
		Values:     map[string]int{"off": 0, "on": 1, "mf": 1, "af_sp": 2, "af": 2, "mf_af": 3, "both": 3},
		ValueNames: map[int]string{0: "off", 1: "mf", 2: "af_sp", 3: "mf_af"},
		Desc:       "Subject Detection tracking (0=off, 1=MF, 2=AF Single, 3=MF+AF Single)",
	},
	{
		Index: 18, Name: "lens_hud", Aliases: []string{"lens.trigger"},
		Values:     map[string]int{"off": 0, "always": 1, "zoom_only": 2, "mag_only": 3, "zoom_or_mag": 4},
		ValueNames: map[int]string{0: "off", 1: "always", 2: "zoom_only", 3: "mag_only", 4: "zoom_or_mag"},
		Desc:       "Optical Lens Telemetry HUD trigger",
	},
	{
		Index: 19, Name: "lens_mag", Aliases: []string{"lens.mag_thresh"},
		Values: map[string]int{
			"0.05x": 0, "0.10x": 1, "0.20x": 2, "0.25x": 3, "0.33x": 4, "0.50x": 5, "1.00x": 6,
		},
		ValueNames: map[int]string{
			0: "0.05x", 1: "0.10x", 2: "0.20x", 3: "0.25x", 4: "0.33x", 5: "0.50x", 6: "1.00x",
		},
		Desc: "Lens HUD magnification threshold",
	},
	{
		Index: 20, Name: "ettr", Aliases: []string{"ettr.mode"},
		Values: map[string]int{
			"off": 0, "0.3pct": 1, "0.1pct": 2, "1.0pct": 3, "ettl_1.0": 4, "ettl_1.67": 5,
		},
		ValueNames: map[int]string{
			0: "off", 1: "0.3pct", 2: "0.1pct", 3: "1.0pct", 4: "ettl_1.0", 5: "ettl_1.67",
		},
		Desc: "Auto-ETTR / ETTL metering mode",
	},
	{
		Index: 21, Name: "ettr_ceil", Aliases: []string{"ettr.ceil_off"},
		Values:     map[string]int{"-0.1": 0, "0.0": 1, "-0.2": 2, "-0.33": 3, "-0.5": 4},
		ValueNames: map[int]string{0: "-0.1", 1: "0.0", 2: "-0.2", 3: "-0.33", 4: "-0.5"},
		Desc:       "ETTR highlight ceiling offset",
	},
	{
		Index: 22, Name: "flash_mode", Aliases: []string{"ettr.flash_mode"},
		Values:     map[string]int{"ttl_bl": 0, "ttl_std": 1, "manual": 2},
		ValueNames: map[int]string{0: "ttl_bl", 1: "ttl_std", 2: "manual"},
		Desc:       "Flash i-TTL mode",
	},
	{
		Index: 23, Name: "flash_e3", Aliases: []string{"ettr.flash_e3"},
		Values:     map[string]int{"entire": 0, "bg_only": 1, "bg": 1},
		ValueNames: map[int]string{0: "entire", 1: "bg_only"},
		Desc:       "Flash e3 exposure comp scope",
	},
	{
		Index: 24, Name: "auto_mintv", Aliases: []string{"ettr.auto_mintv"},
		Values: map[string]int{
			"off": 0, "+0.33": 1, "+0.50": 2, "+1.00": 3, "+1.50": 4, "+2.00": 5,
			"-0.33": 6, "-0.50": 7, "-1.00": 8, "-1.50": 9,
		},
		ValueNames: map[int]string{
			0: "off", 1: "+0.33", 2: "+0.50", 3: "+1.00", 4: "+1.50", 5: "+2.00",
			6: "-0.33", 7: "-0.50", 8: "-1.00", 9: "-1.50",
		},
		Desc: "Auto-ISO minimum shutter speed fractional offset",
	},
	{
		Index: 25, Name: "lut_target", Aliases: []string{"lut.target"},
		Values:     map[string]int{"sepia": 0, "c13": 0},
		ValueNames: map[int]string{0: "c13"},
		Desc:       "Custom LUT target Creative Picture Control index (0..15)",
	},
	{
		Index: 26, Name: "lut_auto_pc", Aliases: []string{"lut.auto_pc"},
		Values:     map[string]int{"off": 0, "on": 1},
		ValueNames: map[int]string{0: "off", 1: "on"},
		Desc:       "Auto-select hijacked Picture Control when LUT active",
	},
	{
		Index: 27, Name: "flash_fec", Aliases: []string{"ettr.fec"},
		Signed: true,
		Desc:   "Flash exposure compensation (signed int8, -18..+18 in 1/6 EV steps)",
	},
	{
		Index: 28, Name: "desqueeze", Aliases: []string{"og.desqueeze"},
		Values: map[string]int{
			"off": 0, "1.00x": 0, "1.25x": 1, "1.33x": 2,
			"1.50x": 3, "1.60x": 4, "1.80x": 5, "2.00x": 6,
		},
		ValueNames: map[int]string{
			0: "1.00x", 1: "1.25x", 2: "1.33x", 3: "1.50x", 4: "1.60x", 5: "1.80x", 6: "2.00x",
		},
		Desc: "LCD+EVF anamorphic desqueeze ratio",
	},
	{
		Index: 29, Name: "luma_neon", Aliases: []string{"luma.neon_level"},
		Values:     map[string]int{"off": 0, "low": 1, "med": 2, "high": 3},
		ValueNames: map[int]string{0: "off", 1: "low", 2: "med", 3: "high"},
		Desc:       "NEON Y-plane focus-edge overlay level",
	},
	{
		Index: 30, Name: "hud", Aliases: []string{"hud_bar_mode"},
		Values:     map[string]int{"auto": 0, "always": 1, "on": 1, "off": 2, "compact": 3, "bottom": 4},
		ValueNames: map[int]string{0: "auto", 1: "always", 2: "off", 3: "compact", 4: "bottom"},
		Desc:       "HUD status bar display mode (0=auto, 1=always, 2=off, 3=compact, 4=bottom)",
	},
	{
		Index: 31, Name: "auto_probe", Aliases: []string{"auto_load_probe"},
		Values:     map[string]int{"on": 0, "default": 0, "off": 2},
		ValueNames: map[int]string{0: "on", 1: "on", 2: "off"},
		Desc:       "Auto-load NKNPROBE.BIN on boot/USB (0=on, 2=off)",
	},
	{
		Index: 32, Name: "lut", Aliases: []string{"lut.slot"},
		Values:     map[string]int{"off": 0},
		ValueNames: map[int]string{0: "off"},
		Desc:       "Active Custom LUT slot (0=off, 1..16)",
	},
	{
		Index: 33, Name: "hcg", Aliases: []string{"hcg_mode"},
		Values: map[string]int{
			"stock": 0, "off": 0, "iso400": 1, "iso640": 2, "iso800": 3,
			"iso1000": 4, "iso1250": 5, "iso1600": 6, "iso2000": 7, "lcg": 8, "force_lcg": 8,
		},
		ValueNames: map[int]string{
			0: "stock", 1: "iso400", 2: "iso640", 3: "iso800",
			4: "iso1000", 5: "iso1250", 6: "iso1600", 7: "iso2000", 8: "lcg",
		},
		Desc: "HCG dual-base ISO crossover override",
	},
	{
		Index: 34, Name: "bheq", Aliases: []string{"black_hole_mode"},
		Values:     map[string]int{"stock": 0, "off": 0, "unity": 1, "equalize": 2, "bypass": 3},
		ValueNames: map[int]string{0: "stock", 1: "unity", 2: "equalize", 3: "bypass"},
		Desc:       "Black-level hole workaround (stock/unity/equalize/bypass)",
	},
	{
		Index: 35, Name: "alt", Aliases: []string{"alt_gain_mode"},
		Values:     map[string]int{"off": 0, "pair": 1, "burst": 2, "video": 3},
		ValueNames: map[int]string{0: "off", 1: "pair", 2: "burst", 3: "video"},
		Desc:       "Alternating LCG/HCG dual-gain output mode",
	},
	{
		Index: 36, Name: "timing", Aliases: []string{"timing_mode"},
		Values:     map[string]int{"stock": 0, "off": 0, "safe": 1, "fast": 2},
		ValueNames: map[int]string{0: "stock", 1: "safe", 2: "fast"},
		Desc:       "IMX609 HMAX readout timing optimization (stock/safe/fast)",
	},
	{
		Index: 37, Name: "ramp_comp", Aliases: []string{"timing_op38_sync"},
		Values:     map[string]int{"on": 0, "sync": 0, "off": 1},
		ValueNames: map[int]string{0: "on", 1: "off"},
		Desc:       "Sync IMX609 op38 ramp compensation to HMAX/2 (0=on, 1=off)",
	},
	{
		Index: 38, Name: "slvs_guard", Aliases: []string{"timing_slvs_guard_off"},
		Values:     map[string]int{"on": 0, "guard": 0, "off": 1},
		ValueNames: map[int]string{0: "on", 1: "off"},
		Desc:       "SLVS-EC error auto-revert guard (0=on, 1=off)",
	},
	{
		Index: 39, Name: "portrait", Aliases: []string{"portrait_vid"},
		Values: map[string]int{
			"off": 0, "auto": 1, "auto90": 1, "auto_all": 2,
			"cw90": 3, "90": 3, "ccw90": 4, "cw270": 4, "270": 4,
		},
		ValueNames: map[int]string{
			0: "off", 1: "auto", 2: "auto_all", 3: "cw90", 4: "ccw90",
		},
		Desc: "Portrait video tkhd auto-rotation",
	},
	{
		Index: 40, Name: "wav", Aliases: []string{"shutter_wav"},
		Values:     map[string]int{"off": 0},
		ValueNames: map[int]string{0: "off"},
		Desc:       "Custom electronic shutter sound WAV slot (0=off, 1..32)",
	},
	{
		Index: 41, Name: "wav_scope", Aliases: []string{"shutter_wav_scope"},
		Values:     map[string]int{"single_burst": 0, "all": 0, "single": 1, "single_only": 1},
		ValueNames: map[int]string{0: "single_burst", 1: "single_only"},
		Desc:       "Custom shutter WAV scope (0=single+burst, 1=single_only)",
	},
	{
		Index: 42, Name: "sdr_heif", Aliases: []string{"heif"},
		Values:     map[string]int{"off": 0, "on": 1},
		ValueNames: map[int]string{0: "off", 1: "on"},
		Desc:       "10-bit SDR HEIF (.HIF) + Adobe RGB rICC enable",
	},
	{
		Index: 43, Name: "vlog", Aliases: []string{"video_log"},
		Values: map[string]int{
			"off": 0, "nlog": 0, "log3g10": 1, "dwg": 2, "logc3": 3, "logc4": 4,
			"slog3cine": 5, "slog3": 6, "clog2": 7, "clog3": 8, "vlog": 9,
			"bmd": 10, "dlog": 11, "dlog2": 12, "flog2": 13, "flog2c": 14,
			"nlog_clean": 15, "applelog2": 16, "acescct": 17,
		},
		ValueNames: map[int]string{
			0: "off", 1: "log3g10", 2: "dwg", 3: "logc3", 4: "logc4",
			5: "slog3cine", 6: "slog3", 7: "clog2", 8: "clog3", 9: "vlog",
			10: "bmd", 11: "dlog", 12: "dlog2", 13: "flog2", 14: "flog2c",
			15: "nlog_clean", 16: "applelog2", 17: "acescct",
		},
		Desc: "Hardware linear-to-Log video curve (0=off, 1..17=built-in, 18..47=.ZLG)",
	},
	{
		Index: 44, Name: "disarmed", Aliases: []string{"disarm"},
		Values:     map[string]int{"armed": 0, "off": 0, "disarmed": 1, "on": 1},
		ValueNames: map[int]string{0: "armed", 1: "disarmed"},
		Desc:       "Disarmed stock bypass state (0=armed, 1=disarmed)",
	},
	{
		Index: 45, Name: "nef_enum_v2", Aliases: []string{"nef_v2"},
		Values:     map[string]int{"legacy": 0, "v2": 1},
		ValueNames: map[int]string{0: "legacy", 1: "v2"},
		Desc:       "NEF preview enum v2 schema flag",
	},
	{
		Index: 46, Name: "mf_pdaf_dots", Aliases: []string{"pdaf_dots", "mf.pdaf_dots"},
		Values:     map[string]int{"box": 0, "box_src": 0, "off": 1, "src": 2, "source": 2},
		ValueNames: map[int]string{0: "box", 1: "off", 2: "src"},
		Desc:       "In-box PDAF dots & defocus-source indicator (0=box+src, 1=off, 2=src only)",
	},
	{
		Index: 47, Name: "lens_hud_fields", Aliases: []string{"lens_fields", "lens.fields"},
		Values:     map[string]int{"default": 13, "f_mag_dist": 13, "f_eff_mag": 7, "f_eff_dist": 11, "eff_mag_dist": 14},
		ValueNames: map[int]string{13: "f+Mag+Dist", 7: "f+Eff+Mag", 11: "f+Eff+Dist", 14: "Eff+Mag+Dist"},
		Desc:       "4-choose-3 Lens HUD fields bitmask (b0=f, b1=Eff, b2=Mag, b3=Dist)",
	},
	{
		Index: 48, Name: "ui_lang", Aliases: []string{"lang", "osd_lang"},
		Values:     map[string]int{"en": 0, "ja": 1, "zh": 2},
		ValueNames: map[int]string{0: "en", 1: "ja", 2: "zh"},
		Desc:       "NKNMOD OSD UI language (0=en, 1=ja, 2=zh)",
	},
	{
		Index: 49, Name: "gyro_mode", Aliases: []string{"gyro", "gyro.mode"},
		Values:     map[string]int{"off": 0, "video": 1, "still_pre": 2, "still": 2, "all": 3},
		ValueNames: map[int]string{0: "off", 1: "video", 2: "still_pre", 3: "all"},
		Desc:       "6-axis IMU Gyroflow / burst sidecar logger mode (0=off, 1=video, 2=still_pre, 3=all)",
	},
	{
		Index: 50, Name: "ibis_comp", Aliases: []string{"gyro_ibis_comp", "gyro.ibis_comp"},
		Values:     map[string]int{"raw": 0, "passive": 0, "off": 0, "ibis": 1, "on": 1},
		ValueNames: map[int]string{0: "raw", 1: "ibis"},
		Desc:       "Gyro IBIS subtraction mode (0=body raw, 1=IBIS-compensated)",
	},
	{
		Index: 51, Name: "pb_bkt_shortcut", Aliases: []string{"pb_bkt", "bkt_shortcut"},
		Values:     map[string]int{"off": 0, "on": 1, "auto": 1},
		ValueNames: map[int]string{0: "off", 1: "on"},
		Desc:       "Playback burst/bracket auto-shortcut (0=off, 1=on)",
	},
	{
		Index: 52, Name: "native_ui", Aliases: []string{"native_ui_en"},
		Values:     map[string]int{"off": 0, "on": 1},
		ValueNames: map[int]string{0: "off", 1: "on"},
		Desc:       "Native Nikon menu UI sync enable (0=off, 1=on)",
	},
	{
		Index: 53, Name: "live_synth_mode", Aliases: []string{"live_synth", "synth_mode"},
		Values: map[string]int{
			"off": 0, "live_nd": 1, "live_comp": 2, "lighten": 3,
			"darken": 4, "crowd_trim": 5, "hdr": 6,
		},
		ValueNames: map[int]string{
			0: "off", 1: "live_nd", 2: "live_comp", 3: "lighten",
			4: "darken", 5: "crowd_trim", 6: "hdr",
		},
		Desc: "Live Tripod Creative Synthesis HUD mode (0=off, 1=live_nd, 2=live_comp, 3=lighten, 4=darken, 5=crowd_trim, 6=hdr)",
	},
	{
		Index: 54, Name: "shutter_angle", Aliases: []string{"cinema_angle", "sa"},
		Values: map[string]int{
			"off": 0, "45": 1, "90": 2, "144": 3, "172.8": 4,
			"180": 5, "216": 6, "270": 7, "360": 8,
		},
		ValueNames: map[int]string{
			0: "off", 1: "45", 2: "90", 3: "144", 4: "172.8",
			5: "180", 6: "216", 7: "270", 8: "360",
		},
		Desc: "Cinema Shutter Angle auto-FPS sync (mod_cinema_mon: 0=off, 1..8=45..360 deg)",
	},
	{
		Index: 55, Name: "lv_boost", Aliases: []string{"cinema_lvb", "lvb"},
		Values: map[string]int{
			"off": 0, "mode1": 1, "2ev": 1, "+2ev": 1, "mode2": 2, "4ev": 2, "+4ev": 2,
		},
		ValueNames: map[int]string{
			0: "off", 1: "+2ev", 2: "+4ev",
		},
		Desc: "Display-only PRE-OSD Live View Boost (mod_cinema_mon: 0=off, 1=+2EV, 2=+4EV)",
	},
	{
		Index: 56, Name: "uvc_comp", Aliases: []string{"uvc_ptp", "uvc_composite"},
		Values:     map[string]int{"off": 0, "on": 1},
		ValueNames: map[int]string{0: "off", 1: "on"},
		Desc:       "USB UVC+UAC+PTP Composite webcam mode (0=off, 1=on)",
	},
	{
		Index: 57, Name: "usb_rec", Aliases: []string{"host_ssd", "usb_ssd", "usbrec"},
		Values: map[string]int{
			"off": 0, "cardless": 1, "host_ssd": 1, "dual": 2, "direct_ssd": 3,
		},
		ValueNames: map[int]string{
			0: "off", 1: "cardless", 2: "dual", 3: "direct_ssd",
		},
		Desc: "USB-C Host-SSD 0x94F2 / Direct-SSD external recording (0=off, 1=cardless, 2=dual, 3=direct_ssd)",
	},
	{
		Index: 58, Name: "custom_fps", Aliases: []string{"cinema_fps", "sz_fps"},
		Values: map[string]int{
			"off": 0, "stock": 0, "24.5p": 1, "24.50": 1, "1.5x": 1, "hmax1344": 1,
		},
		ValueNames: map[int]string{
			0: "off", 1: "24.50fps_1.5x",
		},
		Desc: "Cross-ctx_m SZ_Info Custom Cinema FPS / Timing (0=off/stock, 1=24.50fps 1.5x HMAX=1344; applies on Photo<->Movie switch)",
	},
}

// LookupModCtlKey finds a key spec by primary name, alias, or numeric index 0..58.
func LookupModCtlKey(name string) (*ModCtlKeySpec, bool) {
	k := strings.ToLower(strings.TrimSpace(name))
	if k == "" {
		return nil, false
	}
	for i := range ModCtlKeyTable {
		spec := &ModCtlKeyTable[i]
		if strings.EqualFold(spec.Name, k) {
			return spec, true
		}
		for _, al := range spec.Aliases {
			if strings.EqualFold(al, k) {
				return spec, true
			}
		}
	}
	if n, err := strconv.Atoi(k); err == nil && n >= 0 && n < len(ModCtlKeyTable) {
		return &ModCtlKeyTable[n], true
	}
	return nil, false
}

// ParseModCtlKeyVal parses a "key=val" CLI expression into a wire ModCtlPair.
// Both named enum aliases and raw integers are accepted for every key.
func ParseModCtlKeyVal(expr string) (ModCtlPair, *ModCtlKeySpec, error) {
	parts := strings.SplitN(strings.TrimSpace(expr), "=", 2)
	if len(parts) != 2 {
		return ModCtlPair{}, nil, fmt.Errorf("invalid key=val expression %q (expected KEY=VAL)", expr)
	}
	keyStr := strings.TrimSpace(parts[0])
	valStr := strings.TrimSpace(parts[1])
	spec, ok := LookupModCtlKey(keyStr)
	if !ok {
		return ModCtlPair{}, nil, fmt.Errorf("unknown NKNMOD key %q (valid keys: 0..%d or friendly names like opengate, vlog, sdr_heif, gyro_mode, ui_lang)", keyStr, len(ModCtlKeyTable)-1)
	}
	valLow := strings.ToLower(valStr)
	if spec.Values != nil {
		if v, exists := spec.Values[valLow]; exists {
			return ModCtlPair{Key: spec.Index, Val: uint16(v)}, spec, nil
		}
	}
	if spec.Signed {
		sv, err := strconv.ParseInt(valStr, 0, 8)
		if err != nil {
			return ModCtlPair{}, spec, fmt.Errorf("invalid signed value %q for %s: %w", valStr, spec.Name, err)
		}
		return ModCtlPair{Key: spec.Index, Val: uint16(uint8(int8(sv)))}, spec, nil
	}
	uv, err := strconv.ParseUint(valStr, 0, 16)
	if err != nil || uv > 0xFF {
		return ModCtlPair{}, spec, fmt.Errorf("invalid value %q for %s (not a known alias or uint8 0..255)", valStr, spec.Name)
	}
	return ModCtlPair{Key: spec.Index, Val: uint16(uv)}, spec, nil
}

// FormatModCtlKeyVal formats a live cfg[key] byte using its friendly enum name if known.
func FormatModCtlKeyVal(key uint16, raw byte) string {
	if int(key) < len(ModCtlKeyTable) {
		spec := &ModCtlKeyTable[key]
		if spec.Signed {
			return fmt.Sprintf("%+d", int8(raw))
		}
		if spec.ValueNames != nil {
			if lbl, ok := spec.ValueNames[int(raw)]; ok {
				return fmt.Sprintf("%s(%d)", lbl, raw)
			}
		}
	}
	return fmt.Sprintf("%d", raw)
}

// PrintModCtlState renders a concise human-readable summary of live NKNMOD state.
func PrintModCtlState(w io.Writer, st *ModCtlState) {
	if w == nil || st == nil {
		return
	}
	m1, lut15, mdta := st.VLogHits()
	rpPhase, rpCnt, rpEvict := st.RawPreInfo()
	fVLog, fLUT, fWAV := st.ScannedFiles()

	fmt.Fprintf(w, "Nikon Z 8 NKNMOD Control State (NMCT v%d, build=%q, slot=%s)\n",
		st.Version, st.BuildTag, st.Slot)
	fmt.Fprintf(w, "  Core      : patches=%d fail=%d ticks=%d usb=%d(%s) ephem=%v snap=%v auto_probe=%v rc=%d\n",
		st.ActivePatches, st.PatchFailCount, st.LoopTicks, st.USBConnected, st.USBSpeed,
		st.Ephemeral, st.SnapValid, st.AutoProbe, st.LastActionRC)
	fmt.Fprintf(w, "  OSD       : open=%d tab=%d cursor=%d picker=%d fb_slot=%d geom=%dx%d stride=%d va=%s\n",
		st.OSDOpen, st.ActiveTab, st.Cursor, st.PickerOpen, st.OSDFBSlot,
		st.OSDW, st.OSDH, st.OSDStride, st.OSDFBVAHex)
	fmt.Fprintf(w, "  Counters  : og_mask=0x%x vlog(m1=%d,lut15=%d,mdta=%d) heif(hits=%d,ricc=%d,hsfc_fb=%d)\n",
		st.OGActiveMask, m1, lut15, mdta, st.HEIFHits, st.HEIFRICCHits, st.HEIFHSFCFB)
	fmt.Fprintf(w, "              bheq_wb=%d alt_flips=%d slvs_abort=%d rawpre(p=%d,c=%d,ev=%d) ch_ms=%d ettr=%+d/6EV\n",
		st.BHEQWBHits, st.CMOSAltFlips, st.CMOSSlvsAborted, rpPhase, rpCnt, rpEvict, st.CHSpeedMs, st.ETTRExif6th)
	fmt.Fprintf(w, "  Files     : vlog=%d lut=%d wav=%d | dumps(log=%d,mem=%d) dx_hw=%d\n",
		fVLog, fLUT, fWAV, st.LogDumps, st.MemDumps, st.DXDetected)
	if st.StatusMsg != "" {
		fmt.Fprintf(w, "  Status    : %s\n", st.StatusMsg)
	}
	var nonZero []string
	for i := 0; i < NKNMCtlKeyCount && i < len(ModCtlKeyTable); i++ {
		if st.Cfg[i] != 0 {
			nonZero = append(nonZero, fmt.Sprintf("%s=%s", ModCtlKeyTable[i].Name, FormatModCtlKeyVal(uint16(i), st.Cfg[i])))
		}
	}
	if len(nonZero) == 0 {
		fmt.Fprintln(w, "  ActiveCfg : (all default 0)")
	} else {
		fmt.Fprintf(w, "  ActiveCfg : %s\n", strings.Join(nonZero, "  "))
	}
}

// ============================================================================
// 3. ProbeClient Remote NKNMOD Control Methods (CMD 29)
// ============================================================================

func (c *ProbeClient) modCtlRPC(subOp uint32, flags uint16, arg1, arg2 uint32, reqPayload []byte) (*ModCtlState, error) {
	arg0 := uint64(subOp&0xFFFF) | (uint64(flags) << 16)
	_, pay, err := c.Submit(NKNPrbCmdModCtl, 0, [4]uint64{arg0, uint64(arg1), uint64(arg2), 0}, reqPayload)
	if err != nil {
		return nil, fmt.Errorf("MOD_CTL(%s): %w", ModCtlOpName(subOp), err)
	}
	return DecodeModCtlState(pay)
}

// ModCtlGetAll queries the live 256-byte NKNMOD control & telemetry state (CMD 29 op 0).
func (c *ProbeClient) ModCtlGetAll() (*ModCtlState, error) {
	return c.modCtlRPC(NKNMCtlOpGetAll, 0, 0, 0, nil)
}

// ModCtlSetKey updates a single NKNMOD setting (key 0..53) with optional NKNMCtlF* flags.
func (c *ProbeClient) ModCtlSetKey(key, val uint16, flags uint16) (*ModCtlState, error) {
	if int(key) >= NKNMCtlExtKeyCount {
		return nil, fmt.Errorf("MOD_CTL key %d out of range (0..%d)", key, NKNMCtlExtKeyCount-1)
	}
	return c.modCtlRPC(NKNMCtlOpSetKey, flags, uint32(key), uint32(val), nil)
}

// ModCtlSetBatch applies 1..64 setting pairs atomically with optional NKNMCtlF* flags.
func (c *ProbeClient) ModCtlSetBatch(pairs []ModCtlPair, flags uint16) (*ModCtlState, error) {
	if len(pairs) == 0 || len(pairs) > NKNMCtlMaxBatch {
		return nil, fmt.Errorf("MOD_CTL SET_BATCH pair count %d out of range (1..%d)", len(pairs), NKNMCtlMaxBatch)
	}
	for _, p := range pairs {
		if int(p.Key) >= NKNMCtlExtKeyCount {
			return nil, fmt.Errorf("MOD_CTL SET_BATCH key %d out of range (0..%d)", p.Key, NKNMCtlExtKeyCount-1)
		}
	}
	return c.modCtlRPC(NKNMCtlOpSetBatch, flags, uint32(len(pairs)), 0, EncodeModCtlPairs(pairs))
}

// ModCtlSnapshotSave saves the live NKNMOD NKNC config in on-camera RAM for safe rollback.
func (c *ProbeClient) ModCtlSnapshotSave() (*ModCtlState, error) {
	return c.modCtlRPC(NKNMCtlOpSnapshotSave, 0, 0, 0, nil)
}

// ModCtlSnapshotRestore restores the RAM-saved NKNC config and clears ephemeral mode.
func (c *ProbeClient) ModCtlSnapshotRestore() (*ModCtlState, error) {
	return c.modCtlRPC(NKNMCtlOpSnapshotRestore, 0, 0, 0, nil)
}

// ModCtlAction executes one NKNMCTL_ACT_* control action and returns the updated state.
func (c *ProbeClient) ModCtlAction(act, arg uint32) (*ModCtlState, error) {
	return c.modCtlRPC(NKNMCtlOpAction, 0, act, arg, nil)
}

// ModCtlGetOSDClut fetches the 128 x uint32 ABGR8888 CLUT[0x80..0xFF] via NKNMCTL_ACT_OSD_CLUT_GET (8).
func (c *ProbeClient) ModCtlGetOSDClut() ([128]uint32, error) {
	var clut [128]uint32
	arg0 := uint64(NKNMCtlOpAction)
	_, pay, err := c.Submit(NKNPrbCmdModCtl, 0, [4]uint64{arg0, uint64(NKNMCtlActOSDClutGet), 0, 0}, nil)
	if err != nil {
		return clut, fmt.Errorf("MOD_CTL(OSD_CLUT_GET): %w", err)
	}
	if len(pay) < 512 {
		return clut, fmt.Errorf("MOD_CTL(OSD_CLUT_GET) short CLUT payload: %dB < 512B", len(pay))
	}
	le := binary.LittleEndian
	for i := 0; i < 128; i++ {
		clut[i] = le.Uint32(pay[i*4 : i*4+4])
	}
	return clut, nil
}

// DecodeOSDFrameToPNG converts a raw 8-bit indexed Region 9 OSD framebuffer + 128-entry
// ABGR8888 CLUT (0xAABBGGRR, matching osd_layer1.c argb_to_abgr) into a lossless PNG.
// Pixel 0x00 is transparent; 0x80..0xFF map through clut[px-0x80].
func DecodeOSDFrameToPNG(fb []byte, width, height uint16, stride uint32, clut [128]uint32) ([]byte, error) {
	if width == 0 || height == 0 {
		return nil, fmt.Errorf("invalid OSD dimensions %dx%d", width, height)
	}
	if stride < uint32(width) {
		return nil, fmt.Errorf("invalid OSD stride %d < width %d", stride, width)
	}
	need := uint64(stride) * uint64(height)
	if uint64(len(fb)) < need {
		return nil, fmt.Errorf("OSD framebuffer too short: %dB < %dB (%dx%d stride=%d)", len(fb), need, width, height, stride)
	}
	img := image.NewNRGBA(image.Rect(0, 0, int(width), int(height)))
	for y := 0; y < int(height); y++ {
		rowOff := y * int(stride)
		for x := 0; x < int(width); x++ {
			px := fb[rowOff+x]
			if px < 0x80 {
				continue // 0x00 transparent (NRGBA zero-initialized)
			}
			// osd_layer1.c argb_to_abgr packs SC2007 GRCH1_FMT3=0x03020100 as 0xAABBGGRR:
			// bits 7..0 = R, 15..8 = G, 23..16 = B, 31..24 = A (straight non-premultiplied alpha).
			w := clut[px-0x80]
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8(w),
				G: uint8(w >> 8),
				B: uint8(w >> 16),
				A: uint8(w >> 24),
			})
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, fmt.Errorf("encode OSD PNG: %w", err)
	}
	return out.Bytes(), nil
}

// GrabOSDToPNG reads live Region 9 OSD framebuffer + ABGR8888 CLUT and renders a PNG screenshot.
// If openIfClosed is true and the OSD menu is currently closed, it opens the OSD first.
func (c *ProbeClient) GrabOSDToPNG(openIfClosed bool) ([]byte, *ModCtlState, error) {
	st, err := c.ModCtlGetAll()
	if err != nil {
		return nil, nil, err
	}
	if openIfClosed && st.OSDOpen == 0 {
		st, err = c.ModCtlAction(NKNMCtlActOSDSet, 1)
		if err != nil {
			return nil, nil, fmt.Errorf("open OSD for grab: %w", err)
		}
		if st.OSDFBVA == 0 || st.OSDW == 0 || st.OSDH == 0 {
			if !c.DisableInitialWait {
				time.Sleep(50 * time.Millisecond)
			}
			st, err = c.ModCtlGetAll()
			if err != nil {
				return nil, nil, err
			}
		}
	}
	if st.OSDFBVA == 0 || st.OSDW == 0 || st.OSDH == 0 || st.OSDStride < uint32(st.OSDW) {
		return nil, st, fmt.Errorf("OSD framebuffer not active (open=%d va=0x%016x geom=%dx%d stride=%d; pass --open if closed)",
			st.OSDOpen, st.OSDFBVA, st.OSDW, st.OSDH, st.OSDStride)
	}
	totalBytes := uint64(st.OSDStride) * uint64(st.OSDH)
	if totalBytes == 0 || totalBytes > 4*1024*1024 {
		return nil, st, fmt.Errorf("OSD framebuffer size %dB out of safe bounds", totalBytes)
	}
	clut, err := c.ModCtlGetOSDClut()
	if err != nil {
		return nil, st, err
	}
	var fb []byte
	if c.hasNativePTP() {
		mr, merr := c.NativeMemReadEx(st.OSDFBVA, uint32(totalBytes), 0)
		if merr != nil {
			return nil, st, fmt.Errorf("read OSD FB @ %s (%dB): %w", st.OSDFBVAHex, totalBytes, merr)
		}
		if mr.Faulted {
			return nil, st, fmt.Errorf("read OSD FB @ %s faulted (ESR=%s FAR=%s)", st.OSDFBVAHex, mr.FaultESRHex, mr.FaultFARHex)
		}
		fb = mr.Data
	} else {
		fb, err = c.readFallbackSpan(st.OSDFBVA, uint32(totalBytes))
		if err != nil {
			return nil, st, fmt.Errorf("read OSD FB @ %s (%dB): %w", st.OSDFBVAHex, totalBytes, err)
		}
	}
	pngBytes, err := DecodeOSDFrameToPNG(fb, st.OSDW, st.OSDH, st.OSDStride, clut)
	if err != nil {
		return nil, st, err
	}
	return pngBytes, st, nil
}

// ============================================================================
// 4. ProbeClient Card Filesystem Bridge Methods (CMD 30..33)
// ============================================================================

func encodeCamPathPayload(camPath string) ([]byte, error) {
	p := strings.TrimSpace(camPath)
	if p == "" {
		return nil, fmt.Errorf("camera path cannot be empty")
	}
	if len(p) < 3 || len(p) > 63 {
		return nil, fmt.Errorf("camera path length %d out of bounds (want 3..63 chars, e.g. A:\\NKNMOD.CFG)", len(p))
	}
	out := make([]byte, len(p)+1)
	copy(out, p)
	out[len(p)] = 0 // NUL-terminated for C firmware safety
	return out, nil
}

func (c *ProbeClient) readScratchBytes(off, length uint32) ([]byte, error) {
	if length == 0 {
		return nil, nil
	}
	if uint64(off)+uint64(length) > uint64(NKNProbeScratchSize) {
		return nil, fmt.Errorf("scratch read [%d..%d) exceeds %dB", off, uint64(off)+uint64(length), NKNProbeScratchSize)
	}
	return c.readFallbackSpan(NKNProbeScratchVA+uint64(off), length)
}

func (c *ProbeClient) writeScratchBytes(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) > int(NKNProbeScratchSize) {
		return fmt.Errorf("scratch write %dB exceeds %dB", len(data), NKNProbeScratchSize)
	}
	if c.hasNativePTP() {
		// Slice into <=32 KiB chunks for macOS icusb safety using NKNPTP_OUT_WRITE_SCRATCH(off).
		const maxSlice = int(NKNMemDefaultChunk)
		for off := 0; off < len(data); off += maxSlice {
			end := off + maxSlice
			if end > len(data) {
				end = len(data)
			}
			chunk := data[off:end]
			res, err := c.sess.Exec(nknPTPOutCmd(c.b, chunk, NKNPTPOutWriteScratch, uint32(off)))
			if err != nil {
				return fmt.Errorf("0x94F1 WRITE_SCRATCH(off=%d, %dB) transport: %w", off, len(chunk), err)
			}
			if !res.OK {
				return fmt.Errorf("0x94F1 WRITE_SCRATCH(off=%d, %dB) rejected: %s", off, len(chunk), res.String())
			}
		}
		return nil
	}
	const sliceMax = 16384
	for off := 0; off < len(data); off += sliceMax {
		end := off + sliceMax
		if end > len(data) {
			end = len(data)
		}
		chunk := data[off:end]
		if err := c.withMaint(func() error {
			return WriteRAM(c.sess, c.b, NKNProbeScratchVA+uint64(off), chunk, false)
		}); err != nil {
			return fmt.Errorf("fallback WRITE_SCRATCH(off=%d, %dB): %w", off, len(chunk), err)
		}
	}
	return nil
}

// FSList enumerates a camera card directory (e.g. "A:\\", "A:\\DCIM\\100NCZ_8") via CMD 30,
// automatically paginating across multiple calls when hdr.Truncated != 0.
func (c *ProbeClient) FSList(dirPath string) ([]FSEntry, error) {
	pathPay, err := encodeCamPathPayload(dirPath)
	if err != nil {
		return nil, err
	}
	var all []FSEntry
	var startIdx uint32
	for page := 0; page < 1024; page++ {
		_, pay, err := c.Submit(NKNPrbCmdFSList, 0, [4]uint64{uint64(startIdx)}, pathPay)
		if err != nil {
			return nil, fmt.Errorf("FS_LIST(%q, start=%d): %w", dirPath, startIdx, err)
		}
		var hdr FSListHeader
		var inlineBuf []byte
		if len(pay) >= int(NKNPrbFSListHdrSize) {
			if h, herr := DecodeFSListHeader(pay); herr == nil {
				hdr = h
				if len(pay) >= int(h.HdrSize)+int(h.Count)*int(NKNPrbFSEntrySize) {
					inlineBuf = pay
				}
			}
		}
		if hdr.Magic == 0 {
			hdrRaw, rerr := c.readScratchBytes(0, NKNPrbFSListHdrSize)
			if rerr != nil {
				return nil, fmt.Errorf("FS_LIST(%q) read scratch header: %w", dirPath, rerr)
			}
			hdr, err = DecodeFSListHeader(hdrRaw)
			if err != nil {
				return nil, err
			}
		}
		if hdr.Count > 0 {
			entsBytes := hdr.Count * NKNPrbFSEntrySize
			var entBuf []byte
			if inlineBuf != nil {
				entBuf = inlineBuf[hdr.HdrSize : uint32(hdr.HdrSize)+entsBytes]
			} else {
				entBuf, err = c.readScratchBytes(uint32(hdr.HdrSize), entsBytes)
				if err != nil {
					return nil, fmt.Errorf("FS_LIST(%q) read %d entries: %w", dirPath, hdr.Count, err)
				}
			}
			for i := uint32(0); i < hdr.Count; i++ {
				off := int(i * NKNPrbFSEntrySize)
				ent, derr := DecodeFSEntry(entBuf[off : off+int(NKNPrbFSEntrySize)])
				if derr != nil {
					return nil, derr
				}
				all = append(all, ent)
			}
		}
		if hdr.Truncated == 0 || hdr.Count == 0 {
			break
		}
		startIdx += hdr.Count
	}
	return all, nil
}

// FSReadFile streams a camera card file in 60 KiB chunks via CMD 31 + NKNPRB_SCRATCH_VA,
// verifying the firmware-computed per-chunk IEEE CRC-32 on every chunk.
func (c *ProbeClient) FSReadFile(camPath string, progress io.Writer) ([]byte, error) {
	pathPay, err := encodeCamPathPayload(camPath)
	if err != nil {
		return nil, err
	}
	var out []byte
	var offset uint64
	for {
		offLo := uint64(uint32(offset))
		offHi := uint64(uint32(offset >> 32))
		_, pay, err := c.Submit(NKNPrbCmdFSRead, 0, [4]uint64{offLo, offHi, uint64(NKNPrbFSChunkMax), 0}, pathPay)
		if err != nil {
			return nil, fmt.Errorf("FS_READ(%q, off=%d): %w", camPath, offset, err)
		}
		resp, err := DecodeFSReadResp(pay)
		if err != nil {
			return nil, fmt.Errorf("FS_READ(%q, off=%d): %w", camPath, offset, err)
		}
		if resp.BytesRead > NKNPrbFSChunkMax {
			return nil, fmt.Errorf("FS_READ(%q, off=%d) invalid bytes_read %d > %d", camPath, offset, resp.BytesRead, NKNPrbFSChunkMax)
		}
		if resp.BytesRead > 0 {
			chunk, rerr := c.readScratchBytes(0, resp.BytesRead)
			if rerr != nil {
				return nil, fmt.Errorf("FS_READ(%q, off=%d) read scratch (%dB): %w", camPath, offset, resp.BytesRead, rerr)
			}
			gotCRC := crc32.ChecksumIEEE(chunk)
			if gotCRC != resp.CRC32 {
				return nil, fmt.Errorf("FS_READ(%q, off=%d) CRC-32 mismatch: host=0x%08x fw=0x%08x",
					camPath, offset, gotCRC, resp.CRC32)
			}
			out = append(out, chunk...)
			offset += uint64(resp.BytesRead)
			if progress != nil {
				fmt.Fprintf(progress, "[fs pull] %s: %d B (eof=%d cached=%d)\n", camPath, offset, resp.EOF, resp.CachedFD)
			}
		}
		if resp.EOF != 0 || resp.BytesRead == 0 {
			break
		}
	}
	return out, nil
}

// FSWriteFile writes data to a camera card file via WRITE_SCRATCH + CMD 32 in 60 KiB chunks:
//   - Single-chunk file (len <= 60 KiB): flags = CREATE
//   - Multi-chunk file: first = CREATE|APPEND, middle = APPEND, final = 0 (close)
func (c *ProbeClient) FSWriteFile(camPath string, data []byte, progress io.Writer) error {
	pathPay, err := encodeCamPathPayload(camPath)
	if err != nil {
		return err
	}
	chunkMax := int(NKNPrbFSChunkMax)
	total := len(data)

	// Single-chunk path (including 0-byte empty file).
	if total <= chunkMax {
		if total > 0 {
			if err := c.writeScratchBytes(data); err != nil {
				return fmt.Errorf("FS_WRITE(%q) stage scratch: %w", camPath, err)
			}
		}
		_, pay, err := c.Submit(NKNPrbCmdFSWrite, 0, [4]uint64{uint64(NKNPrbFSWriteFCreate), uint64(total)}, pathPay)
		if err != nil {
			return fmt.Errorf("FS_WRITE(%q, %dB): %w", camPath, total, err)
		}
		if len(pay) >= 4 {
			if wr := binary.LittleEndian.Uint32(pay[:4]); int(wr) != total {
				return fmt.Errorf("FS_WRITE(%q) short write: fw=%d want=%d", camPath, wr, total)
			}
		}
		if progress != nil {
			fmt.Fprintf(progress, "[fs push] %s: %d / %d B (100.0%%)\n", camPath, total, total)
		}
		return nil
	}

	// Multi-chunk streaming path: CREATE|APPEND -> APPEND* -> 0 (final close).
	nChunks := (total + chunkMax - 1) / chunkMax
	for i := 0; i < nChunks; i++ {
		off := i * chunkMax
		end := off + chunkMax
		if end > total {
			end = total
		}
		chunk := data[off:end]
		if err := c.writeScratchBytes(chunk); err != nil {
			return fmt.Errorf("FS_WRITE(%q, chunk %d/%d) stage scratch: %w", camPath, i+1, nChunks, err)
		}
		var flags uint32
		switch {
		case i == 0:
			flags = NKNPrbFSWriteFCreate | NKNPrbFSWriteFAppend
		case i < nChunks-1:
			flags = NKNPrbFSWriteFAppend
		default:
			flags = 0 // final chunk closes cached write handle
		}
		_, pay, err := c.Submit(NKNPrbCmdFSWrite, 0, [4]uint64{uint64(flags), uint64(len(chunk))}, pathPay)
		if err != nil {
			return fmt.Errorf("FS_WRITE(%q, chunk %d/%d, flags=0x%x): %w", camPath, i+1, nChunks, flags, err)
		}
		if len(pay) >= 4 {
			if wr := binary.LittleEndian.Uint32(pay[:4]); int(wr) != len(chunk) {
				return fmt.Errorf("FS_WRITE(%q, chunk %d/%d) short write: fw=%d want=%d", camPath, i+1, nChunks, wr, len(chunk))
			}
		}
		if progress != nil {
			fmt.Fprintf(progress, "[fs push] %s: %d / %d B (%.1f%%)\n",
				camPath, end, total, 100.0*float64(end)/float64(total))
		}
	}
	return nil
}

// FSDelete removes a file on the camera card via CMD 33 (op=0 delete).
func (c *ProbeClient) FSDelete(camPath string) error {
	pathPay, err := encodeCamPathPayload(camPath)
	if err != nil {
		return err
	}
	if _, _, err := c.Submit(NKNPrbCmdFSUnlink, 0, [4]uint64{uint64(NKNPrbFSUnlinkDelete)}, pathPay); err != nil {
		return fmt.Errorf("FS_UNLINK(delete, %q): %w", camPath, err)
	}
	return nil
}

// FSMkdir creates a directory on the camera card via CMD 33 (op=1 mkdir).
func (c *ProbeClient) FSMkdir(camPath string) error {
	pathPay, err := encodeCamPathPayload(camPath)
	if err != nil {
		return err
	}
	if _, _, err := c.Submit(NKNPrbCmdFSUnlink, 0, [4]uint64{uint64(NKNPrbFSUnlinkMkdir)}, pathPay); err != nil {
		return fmt.Errorf("FS_UNLINK(mkdir, %q): %w", camPath, err)
	}
	return nil
}
