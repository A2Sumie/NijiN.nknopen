// SPDX-License-Identifier: Apache-2.0
// Clean-room codecs and host clients for Nikon Z 8 (v3.12) NKNMOD persistent
// compressed diagnostic ring ("NKDL" v1, 128 KiB @ 0x0e_1018_0000) and
// persistent user settings file ("NKNC" v1, A:\NKNMOD.CFG).
//
// Zero camera firmware bytes are included. All struct layouts, constants, and
// event IDs match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// "NKDL" v1 Persistent Compressed Diagnostic Ring (128 KiB)
// ============================================================================

const (
	NKDLVA        uint64 = 0x0000000E10180000
	NKDLPA        uint64 = 0x0000000A10180000
	NKDLTotalSize uint32 = 0x00020000 // 128 KiB
	NKDLHdrSize   uint32 = 0x40       // 64 B
	NKDLDataSize  uint32 = NKDLTotalSize - NKDLHdrSize
	NKDLMagic     uint32 = 0x4C444B4E // "NKDL" LE
	NKDLVersion   uint16 = 1
	NKDLRecRepeat uint8  = 0xFF
)

// NKDL event IDs matching enum nkdl_evt in firmware/nknmod/nknprobe_abi.h.
const (
	NKDLEvtBoot       uint8 = 0x01
	NKDLEvtResume     uint8 = 0x02
	NKDLEvtPark       uint8 = 0x03
	NKDLEvtUserExit   uint8 = 0x04
	NKDLEvtCfgLoad    uint8 = 0x05
	NKDLEvtCfgSave    uint8 = 0x06
	NKDLEvtPatchFail  uint8 = 0x07
	NKDLEvtGRCH1Rearm uint8 = 0x08
	NKDLEvtRawPre     uint8 = 0x09
	NKDLEvtCHSpeed    uint8 = 0x0A
	NKDLEvtOvlLoad    uint8 = 0x0B
	NKDLEvtOvlUnload  uint8 = 0x0C
	NKDLEvtMF         uint8 = 0x0D
	NKDLEvtLens       uint8 = 0x0E
	NKDLEvtOSD        uint8 = 0x0F
	NKDLEvtSetting    uint8 = 0x10
	NKDLEvtShutdown   uint8 = 0x11
	NKDLEvtLogDump    uint8 = 0x12
	NKDLEvtCrash         uint8 = 0x13
	NKDLEvtOTAReload     uint8 = 0x14
	NKDLEvtCMOSSlvsAbort uint8 = 0x15
	NKDLEvtCHShot        uint8 = 0x16
	NKDLEvtOGTrans       uint8 = 0x17
	NKDLEvtBHEQWB        uint8 = 0x18
	NKDLEvtHWErr         uint8 = 0x19
	NKDLEvtMemDump       uint8 = 0x1A
	NKDLEvtSDRHEIF       uint8 = 0x1B
	NKDLEvtCHShotTS      uint8 = 0x1C
	NKDLEvtCHShotVD      uint8 = 0x1D
	NKDLEvtUSBAttach     uint8 = 0x1E
	NKDLEvtModCtl        uint8 = 0x1F
)

// NKDL_EVT_GRCH1_REARM clobber mask bits.
const (
	NKDLG1Fmt      uint32 = 1 << 0
	NKDLG1Pal      uint32 = 1 << 1
	NKDLG1Pal1     uint32 = 1 << 2
	NKDLG1Region   uint32 = 1 << 3
	NKDLG1Enable   uint32 = 1 << 4
	NKDLG1ZOrder   uint32 = 1 << 5
	NKDLG1Suppress uint32 = 1 << 6
)

// NKDLHeader matches nkdl_hdr_t (64 bytes LE) byte-for-byte.
type NKDLHeader struct {
	Magic      uint32 `json:"magic"`
	Version    uint16 `json:"version"`
	HdrSize    uint16 `json:"hdr_size"`
	DataSize   uint32 `json:"data_size"`
	BootGen    uint32 `json:"boot_gen"`
	WrOff      uint32 `json:"wr_off"`
	TailOff    uint32 `json:"tail_off"`
	TailMs     uint32 `json:"tail_ms"`
	LastMs     uint32 `json:"last_ms"`
	EvtTotal   uint32 `json:"evt_total"`
	RepPending uint32 `json:"rep_pending"`
	RepLastMs  uint32 `json:"rep_last_ms"`
	LastEvt    uint32 `json:"last_evt"`
	LastA0     uint32 `json:"last_a0"`
	LastA1     uint32 `json:"last_a1"`
	TickKHz    uint32 `json:"tick_khz"`
	ResumeGen  uint32 `json:"resume_gen"`
}

// NKDLEvent represents one decoded (and RLE-collapsed) diagnostic log entry.
type NKDLEvent struct {
	Index      int    `json:"index"`
	TimeMs     uint64 `json:"time_ms"`
	LastTimeMs uint64 `json:"last_time_ms,omitempty"`
	Count      uint64 `json:"count"`
	EventID    uint8  `json:"event_id"`
	Name       string `json:"name"`
	A0         uint64 `json:"a0"`
	A1         uint64 `json:"a1"`
	Detail     string `json:"detail"`
}

// NKDLReport holds the decoded header, events, and optional raw bytes from NKDL.
type NKDLReport struct {
	CapturedAt    string      `json:"captured_at"`
	Source        string      `json:"source"`
	RingVAHex     string      `json:"ring_va_hex,omitempty"`
	Header        NKDLHeader  `json:"header"`
	UsedBytes     uint32      `json:"used_bytes"`
	Events        []NKDLEvent `json:"events"`
	DecodedTotal  uint64      `json:"decoded_total"`
	DecodeWarning string      `json:"decode_warning,omitempty"`
	RawBytes      []byte      `json:"-"`
}

// EncodeNKDLHeader serializes a 64-byte NKDLHeader in little-endian wire format.
func EncodeNKDLHeader(h NKDLHeader) []byte {
	buf := make([]byte, NKDLHdrSize)
	le := binary.LittleEndian
	magic := h.Magic
	if magic == 0 {
		magic = NKDLMagic
	}
	ver := h.Version
	if ver == 0 {
		ver = NKDLVersion
	}
	hsz := h.HdrSize
	if hsz == 0 {
		hsz = uint16(NKDLHdrSize)
	}
	dsz := h.DataSize
	if dsz == 0 {
		dsz = NKDLDataSize
	}
	le.PutUint32(buf[0x00:], magic)
	le.PutUint16(buf[0x04:], ver)
	le.PutUint16(buf[0x06:], hsz)
	le.PutUint32(buf[0x08:], dsz)
	le.PutUint32(buf[0x0C:], h.BootGen)
	le.PutUint32(buf[0x10:], h.WrOff)
	le.PutUint32(buf[0x14:], h.TailOff)
	le.PutUint32(buf[0x18:], h.TailMs)
	le.PutUint32(buf[0x1C:], h.LastMs)
	le.PutUint32(buf[0x20:], h.EvtTotal)
	le.PutUint32(buf[0x24:], h.RepPending)
	le.PutUint32(buf[0x28:], h.RepLastMs)
	le.PutUint32(buf[0x2C:], h.LastEvt)
	le.PutUint32(buf[0x30:], h.LastA0)
	le.PutUint32(buf[0x34:], h.LastA1)
	le.PutUint32(buf[0x38:], h.TickKHz)
	le.PutUint32(buf[0x3C:], h.ResumeGen)
	return buf
}

// DecodeNKDLHeader parses the 64-byte NKDL header.
func DecodeNKDLHeader(raw []byte) (NKDLHeader, error) {
	if len(raw) < int(NKDLHdrSize) {
		return NKDLHeader{}, fmt.Errorf("NKDL header too short: %dB < %dB", len(raw), NKDLHdrSize)
	}
	le := binary.LittleEndian
	h := NKDLHeader{
		Magic:      le.Uint32(raw[0x00:0x04]),
		Version:    le.Uint16(raw[0x04:0x06]),
		HdrSize:    le.Uint16(raw[0x06:0x08]),
		DataSize:   le.Uint32(raw[0x08:0x0C]),
		BootGen:    le.Uint32(raw[0x0C:0x10]),
		WrOff:      le.Uint32(raw[0x10:0x14]),
		TailOff:    le.Uint32(raw[0x14:0x18]),
		TailMs:     le.Uint32(raw[0x18:0x1C]),
		LastMs:     le.Uint32(raw[0x1C:0x20]),
		EvtTotal:   le.Uint32(raw[0x20:0x24]),
		RepPending: le.Uint32(raw[0x24:0x28]),
		RepLastMs:  le.Uint32(raw[0x28:0x2C]),
		LastEvt:    le.Uint32(raw[0x2C:0x30]),
		LastA0:     le.Uint32(raw[0x30:0x34]),
		LastA1:     le.Uint32(raw[0x34:0x38]),
		TickKHz:    le.Uint32(raw[0x38:0x3C]),
		ResumeGen:  le.Uint32(raw[0x3C:0x40]),
	}
	if h.Magic != NKDLMagic {
		return h, fmt.Errorf("NKDL bad magic 0x%08x (want 0x%08x \"NKDL\")", h.Magic, NKDLMagic)
	}
	if h.Version != NKDLVersion {
		return h, fmt.Errorf("NKDL unsupported version %d (want %d)", h.Version, NKDLVersion)
	}
	if h.HdrSize < uint16(NKDLHdrSize) {
		return h, fmt.Errorf("NKDL invalid hdr_size %d", h.HdrSize)
	}
	if h.DataSize == 0 || h.DataSize > NKDLDataSize {
		return h, fmt.Errorf("NKDL invalid data_size %d (max %d)", h.DataSize, NKDLDataSize)
	}
	return h, nil
}

// AppendULEB128 appends an unsigned LEB128 varint to dst.
func AppendULEB128(dst []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if v == 0 {
			return dst
		}
	}
}

// DecodeZigZag64 decodes an unsigned zigzag-encoded integer to signed int64.
func DecodeZigZag64(u uint64) int64 {
	return int64((u >> 1) ^ -(u & 1))
}

// NKDLEventName returns the symbolic name for a NKDL v1 event ID.
func NKDLEventName(id uint8) string {
	switch id {
	case NKDLEvtBoot:
		return "BOOT"
	case NKDLEvtResume:
		return "RESUME"
	case NKDLEvtPark:
		return "PARK"
	case NKDLEvtUserExit:
		return "USER_EXIT"
	case NKDLEvtCfgLoad:
		return "CFG_LOAD"
	case NKDLEvtCfgSave:
		return "CFG_SAVE"
	case NKDLEvtPatchFail:
		return "PATCH_FAIL"
	case NKDLEvtGRCH1Rearm:
		return "GRCH1_REARM"
	case NKDLEvtRawPre:
		return "RAWPRE"
	case NKDLEvtCHSpeed:
		return "CH_SPEED"
	case NKDLEvtOvlLoad:
		return "OVL_LOAD"
	case NKDLEvtOvlUnload:
		return "OVL_UNLOAD"
	case NKDLEvtMF:
		return "MF"
	case NKDLEvtLens:
		return "LENS"
	case NKDLEvtOSD:
		return "OSD"
	case NKDLEvtSetting:
		return "SETTING"
	case NKDLEvtShutdown:
		return "SHUTDOWN"
	case NKDLEvtLogDump:
		return "LOG_DUMP"
	case NKDLEvtCrash:
		return "CRASH"
	case NKDLEvtOTAReload:
		return "OTA_RELOAD"
	case NKDLEvtCMOSSlvsAbort:
		return "CMOS_SLVS_ABORT"
	case NKDLEvtCHShot:
		return "CH_SHOT"
	case NKDLEvtOGTrans:
		return "OG_TRANS"
	case NKDLEvtBHEQWB:
		return "BHEQ_WB"
	case NKDLEvtHWErr:
		return "HW_ERR"
	case NKDLEvtMemDump:
		return "MEM_DUMP"
	case NKDLEvtSDRHEIF:
		return "SDR_HEIF"
	case NKDLEvtCHShotTS:
		return "CH_SHOT_TS"
	case NKDLEvtCHShotVD:
		return "CH_SHOT_VD"
	case NKDLEvtUSBAttach:
		return "USB_ATTACH"
	case NKDLEvtModCtl:
		return "MOD_CTL"
	default:
		return fmt.Sprintf("EVT_0x%02X", id)
	}
}

func formatNKDLSlot(a uint64) string {
	if a >= 0x20 && a < 0x7f {
		return fmt.Sprintf("%c:", rune(a))
	}
	return fmt.Sprintf("0x%x", a)
}

func formatGRCH1ClobberMask(m uint64) string {
	var parts []string
	if m&uint64(NKDLG1Fmt) != 0 {
		parts = append(parts, "FMT")
	}
	if m&uint64(NKDLG1Pal) != 0 {
		parts = append(parts, "PAL0")
	}
	if m&uint64(NKDLG1Pal1) != 0 {
		parts = append(parts, "PAL1")
	}
	if m&uint64(NKDLG1Region) != 0 {
		parts = append(parts, "REGION")
	}
	if m&uint64(NKDLG1Enable) != 0 {
		parts = append(parts, "ENABLE")
	}
	if m&uint64(NKDLG1ZOrder) != 0 {
		parts = append(parts, "ZORDER")
	}
	if m&uint64(NKDLG1Suppress) != 0 {
		parts = append(parts, "SUPPRESS")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

func formatNKDLMFFlags(f uint64) string {
	var parts []string
	if f&(1<<0) != 0 {
		parts = append(parts, "valid")
	}
	if f&(1<<1) != 0 {
		parts = append(parts, "in_focus")
	}
	if f&(1<<2) != 0 {
		parts = append(parts, "native_bar")
	}
	if f&(1<<3) != 0 {
		parts = append(parts, "guide")
	}
	if f&(1<<4) != 0 {
		parts = append(parts, "bar")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// FormatNKDLEventDetail formats human-readable semantics for (id, a0, a1).
func FormatNKDLEventDetail(id uint8, a0, a1 uint64) string {
	switch id {
	case NKDLEvtBoot:
		return fmt.Sprintf("boot_gen=%d payload_crc32=0x%08x", a0, a1)
	case NKDLEvtResume:
		return fmt.Sprintf("resume_gen=%d parked=%dms", a0, a1)
	case NKDLEvtPark:
		return fmt.Sprintf("reason=%d rollbacks=%d", a0, a1)
	case NKDLEvtUserExit:
		return fmt.Sprintf("rollbacks=%d", a1)
	case NKDLEvtCfgLoad:
		rcName := map[uint64]string{0: "ok", 1: "absent", 2: "bad_hdr", 3: "bad_crc"}[a0]
		if rcName == "" {
			rcName = fmt.Sprintf("rc=%d", a0)
		}
		return fmt.Sprintf("status=%s(%d) slot=%s", rcName, a0, formatNKDLSlot(a1))
	case NKDLEvtCfgSave:
		rcName := map[uint64]string{0: "ok", 1: "open_err", 2: "write_err", 3: "blocked"}[a0]
		if rcName == "" {
			rcName = fmt.Sprintf("rc=%d", a0)
		}
		return fmt.Sprintf("status=%s(%d) slot=%s", rcName, a0, formatNKDLSlot(a1))
	case NKDLEvtPatchFail:
		return fmt.Sprintf("patch_fails=%d active_patches=%d", a0, a1)
	case NKDLEvtGRCH1Rearm:
		return fmt.Sprintf("clobber=0x%x[%s] pal_sel=%d", a0, formatGRCH1ClobberMask(a0), a1)
	case NKDLEvtRawPre:
		return fmt.Sprintf("phase=%d buffered=%d", a0, a1)
	case NKDLEvtCHSpeed:
		return fmt.Sprintf("mode=%d slot=%d", a0, a1)
	case NKDLEvtOvlLoad:
		return fmt.Sprintf("ovl=%s err=%d", OverlayIDName(uint32(a0)), a1)
	case NKDLEvtOvlUnload:
		return fmt.Sprintf("ovl=%s", OverlayIDName(uint32(a0)))
	case NKDLEvtMF:
		return fmt.Sprintf("flags=0x%x[%s] defocus=%+dum", a0, formatNKDLMFFlags(a0), DecodeZigZag64(a1))
	case NKDLEvtLens:
		return fmt.Sprintf("f_nom=%.1fmm f_act=%.1fmm", float64(a0)/10.0, float64(a1)/10.0)
	case NKDLEvtOSD:
		st := "close"
		if a0 != 0 {
			st = "open"
		}
		return fmt.Sprintf("osd=%s active_patches=%d", st, a1)
	case NKDLEvtSetting:
		ok := "refused"
		if a1 != 0 {
			ok = "ok"
		}
		return fmt.Sprintf("tab=%d row=%d (%s)", a0>>8, a0&0xff, ok)
	case NKDLEvtShutdown:
		return fmt.Sprintf("bs_state=%d sw0=0x%x", a0, a1)
	case NKDLEvtLogDump:
		return fmt.Sprintf("rc=%d bytes=%d", a0, a1)
	case NKDLEvtCrash:
		return fmt.Sprintf("elr_lo=0x%08x esr=0x%08x (%s)", a0, a1, DescribeEL1ESR(a1))
	case NKDLEvtOTAReload:
		targetName := map[uint64]string{1: "PROBE", 2: "MOD", 3: "ACM"}[a0]
		if targetName == "" {
			targetName = fmt.Sprintf("target_%d", a0)
		}
		if a1 == 'A' || a1 == 'B' {
			return fmt.Sprintf("target=%s(%d) slot=%c:", targetName, a0, rune(a1))
		}
		return fmt.Sprintf("target=%s(%d) rc_or_slot=0x%x", targetName, a0, a1)
	case NKDLEvtCMOSSlvsAbort:
		return fmt.Sprintf("slvs_err_delta=0x%x ram_vd_cnt=%d", a0, a1)
	case NKDLEvtCHShot:
		shotIdx := a0 & 0xFF
		x24 := (a0 >> 8) & 0xF
		curMs := (a0 >> 12) & 0xFF
		ac69 := (a0 >> 20) & 1
		bfMask := (a0 >> 21) & 7
		x26 := (a0 >> 24) & 0xFF
		leadPad := a1 & 0xFFFF
		afcUs := (a1 >> 16) & 0xFFFF
		return fmt.Sprintf("shot=%d x24=%d x26=%d cur_ms=%d ac69=%d bf=0x%x f52=%dus afc=%dus",
			shotIdx, x24, x26, curMs, ac69, bfMask, leadPad, afcUs)
	case NKDLEvtCHShotTS:
		dt810_850 := a0 & 0xFFFF
		dt850_870 := (a0 >> 16) & 0xFFFF
		dtB498_870 := a1 & 0xFFFF
		dtB498_ac70 := (a1 >> 16) & 0xFFFF
		return fmt.Sprintf("prep=%dus sched=%dus since_exp=%dus sro_done=%dus",
			dt810_850, dt850_870, dtB498_870, dtB498_ac70)
	case NKDLEvtCHShotVD:
		vdFireLat := a0 & 0xFFFF
		expDt := (a0 >> 16) & 0xFFFF
		cnt0 := a1 & 0xFF
		feQ := (a1 >> 8) & 0xF
		parSkips := (a1 >> 12) & 0xFFF
		b1f8Ms := (a1 >> 24) & 0xFF
		return fmt.Sprintf("fire_lat=%dus exp_dt=%dus cnt0=%d fe_q=%d par_skips=%d afc_ms=%d",
			vdFireLat, expDt, cnt0, feQ, parSkips, b1f8Ms)
	case NKDLEvtOGTrans:
		isMovie := a0 & 0xF
		area := (a0 >> 4) & 0xF
		res := (a0 >> 8) & 0xFF
		fps := (a0 >> 16) & 0xFF
		codec := (a0 >> 24) & 0xFF
		ogMask := a1 & 0xFF
		slot6 := (a1 >> 8) & 0xF
		nrawMatch := (a1 >> 12) & 0xF
		seed := a1 >> 16
		areaStr := fmt.Sprintf("%d", area)
		if area == 4 {
			areaStr = "4(FX)"
		} else if area == 5 {
			areaStr = "5(DX)"
		}
		codecStr := fmt.Sprintf("%d", codec)
		switch codec {
		case 3:
			codecStr = "3(ProResRAW)"
		case 4:
			codecStr = "4(N-RAW)"
		}
		return fmt.Sprintf("movie=%d area=%s res=%d fps=%d codec=%s og_mask=0x%x slot6_2760=%d nraw_match=%d seed=%d",
			isMovie, areaStr, res, fps, codecStr, ogMask, slot6, nrawMatch, seed)
	case NKDLEvtBHEQWB:
		bh := a0 & 0xF
		hcg := (a0 >> 4) & 0xF
		alt := (a0 >> 8) & 0xF
		flip := a0 >> 12
		ppcR := a1 & 0xFFFF
		ppcB := (a1 >> 16) & 0xFFFF
		return fmt.Sprintf("bh=%d hcg=%d alt=%d flip=%d ppc_r=0x%04x(%.3fx) ppc_b=0x%04x(%.3fx)",
			bh, hcg, alt, flip, ppcR, float64(ppcR)/4096.0, ppcB, float64(ppcB)/4096.0)
	case NKDLEvtHWErr:
		if a0 == 7 {
			return fmt.Sprintf("subsys=RX_SDES_MISMATCH(7) rx_h=%d sdes_h=%d (0x%08x)",
				(a1>>16)&0xFFFF, a1&0xFFFF, a1)
		}
		subsysName := map[uint64]string{
			1: "SLVS0",
			2: "SLVS1",
			3: "SRO",
			4: "CAPST_STALL",
			5: "DISP1_CLOBBER",
			6: "PATCH_MISMATCH",
			7: "RX_SDES_MISMATCH",
		}[a0]
		if subsysName == "" {
			subsysName = fmt.Sprintf("SUBSYS_%d", a0)
		}
		return fmt.Sprintf("subsys=%s(%d) err_mask=0x%08x", subsysName, a0, a1)
	case NKDLEvtMemDump:
		preset := a0 >> 16
		runNum := a0 & 0xFFFF
		if a1&(1<<31) != 0 {
			errCode := a1 & 0x7FFFFFFF
			return fmt.Sprintf("preset=%d DUMP%04d ERR=0x%x(%d)", preset, runNum, errCode, errCode)
		}
		return fmt.Sprintf("preset=%d DUMP%04d total=%dKiB (%.1fMiB)", preset, runNum, a1, float64(a1)/1024.0)
	case NKDLEvtSDRHEIF:
		kind := a0 & 0xFF
		adobergb := (a0 >> 8) & 0xFF
		kindName := map[uint64]string{
			1: "meta_enq",
			2: "hevc",
			3: "mux",
			4: "hsfc_fb",
		}[kind]
		if kindName == "" {
			kindName = fmt.Sprintf("kind_%d", kind)
		}
		return fmt.Sprintf("kind=%s(%d) adobergb=%d val=0x%x(%d)", kindName, kind, adobergb, a1, a1)
	case NKDLEvtUSBAttach:
		conn := a0 & 0xF
		spd := (a0 >> 4) & 0xF
		probeOK := (a0 >> 8) & 0xFF
		spdStr := map[uint64]string{0: "none", 1: "HS", 2: "SS"}[spd]
		if spdStr == "" {
			spdStr = fmt.Sprintf("spd_%d", spd)
		}
		return fmt.Sprintf("conn=%d speed=%s(%d) probe_ok=%d load_rc=%d", conn, spdStr, spd, probeOK, int32(a1))
	case NKDLEvtModCtl:
		subOp := a0 & 0xFF
		key := (a0 >> 8) & 0xFF
		ephem := (a0 >> 16) & 0xFF
		return fmt.Sprintf("op=%s(%d) key=%d ephem=%d val=%d(0x%x)", ModCtlOpName(uint32(subOp)), subOp, key, ephem, a1, a1)
	default:
		return fmt.Sprintf("a0=0x%x a1=0x%x", a0, a1)
	}
}

// DecodeNKDLStream decodes a linear byte stream corresponding to [hdr.TailOff .. hdr.WrOff)
// together with hdr metadata (including any unflushed rep_pending repeat count).
func DecodeNKDLStream(hdr NKDLHeader, stream []byte) *NKDLReport {
	rep := &NKDLReport{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Header:     hdr,
		UsedBytes:  uint32(len(stream)),
		Events:     []NKDLEvent{},
	}

	pos := 0
	readByte := func() (byte, bool) {
		if pos >= len(stream) {
			return 0, false
		}
		b := stream[pos]
		pos++
		return b, true
	}
	readULEB := func() (uint64, bool) {
		var val uint64
		var shift uint
		for i := 0; i < 10; i++ {
			b, ok := readByte()
			if !ok {
				return 0, false
			}
			val |= uint64(b&0x7f) << shift
			if b&0x80 == 0 {
				return val, true
			}
			shift += 7
		}
		return 0, false
	}

	first := true
	curMs := uint64(hdr.TailMs)

	for pos < len(stream) {
		tag, ok := readByte()
		if !ok {
			break
		}
		if tag == NKDLRecRepeat {
			dtMs, ok1 := readULEB()
			cnt, ok2 := readULEB()
			if !ok1 || !ok2 {
				rep.DecodeWarning = fmt.Sprintf("truncated repeat record at stream offset %d", pos)
				break
			}
			if first {
				curMs = uint64(hdr.TailMs)
				first = false
			} else {
				curMs += dtMs
			}
			if len(rep.Events) > 0 {
				last := &rep.Events[len(rep.Events)-1]
				last.Count += cnt
				last.LastTimeMs = curMs
				rep.DecodedTotal += cnt
			}
			continue
		}
		if tag >= 0x01 && tag <= 0x7E {
			dtMs, ok1 := readULEB()
			a0, ok2 := readULEB()
			a1, ok3 := readULEB()
			if !ok1 || !ok2 || !ok3 {
				rep.DecodeWarning = fmt.Sprintf("truncated event 0x%02x at stream offset %d", tag, pos)
				break
			}
			if first {
				curMs = uint64(hdr.TailMs)
				first = false
			} else {
				curMs += dtMs
			}
			rep.Events = append(rep.Events, NKDLEvent{
				Index:      len(rep.Events),
				TimeMs:     curMs,
				LastTimeMs: curMs,
				Count:      1,
				EventID:    tag,
				Name:       NKDLEventName(tag),
				A0:         a0,
				A1:         a1,
				Detail:     FormatNKDLEventDetail(tag, a0, a1),
			})
			rep.DecodedTotal++
			continue
		}
		rep.DecodeWarning = fmt.Sprintf("unknown NKDL tag 0x%02x at stream offset %d", tag, pos)
		break
	}

	// Append any unflushed RLE repeats recorded in the header.
	if hdr.RepPending > 0 {
		if len(rep.Events) > 0 {
			last := &rep.Events[len(rep.Events)-1]
			if uint32(last.EventID) == hdr.LastEvt &&
				uint32(last.A0) == hdr.LastA0 &&
				uint32(last.A1) == hdr.LastA1 {
				last.Count += uint64(hdr.RepPending)
				last.LastTimeMs = uint64(hdr.RepLastMs)
				rep.DecodedTotal += uint64(hdr.RepPending)
				return rep
			}
		}
		if hdr.LastEvt >= 0x01 && hdr.LastEvt <= 0x7E {
			id := uint8(hdr.LastEvt)
			rep.Events = append(rep.Events, NKDLEvent{
				Index:      len(rep.Events),
				TimeMs:     uint64(hdr.RepLastMs),
				LastTimeMs: uint64(hdr.RepLastMs),
				Count:      uint64(hdr.RepPending),
				EventID:    id,
				Name:       NKDLEventName(id),
				A0:         uint64(hdr.LastA0),
				A1:         uint64(hdr.LastA1),
				Detail:     FormatNKDLEventDetail(id, uint64(hdr.LastA0), uint64(hdr.LastA1)),
			})
			rep.DecodedTotal += uint64(hdr.RepPending)
		}
	}
	return rep
}

// DecodeNKDLImage decodes a full (up to 128 KiB) raw NKDL image (64 B header + circular data ring).
func DecodeNKDLImage(raw []byte) (*NKDLReport, error) {
	hdr, err := DecodeNKDLHeader(raw)
	if err != nil {
		return nil, err
	}
	dataStart := int(hdr.HdrSize)
	if len(raw) < dataStart {
		return nil, fmt.Errorf("NKDL image too short for hdr_size %d (got %dB)", dataStart, len(raw))
	}
	dataRing := raw[dataStart:]
	ringSize := hdr.DataSize
	if uint32(len(dataRing)) < ringSize {
		ringSize = uint32(len(dataRing))
	}

	used := hdr.WrOff - hdr.TailOff
	truncated := false
	if used > ringSize {
		used = ringSize
		truncated = true
	}

	stream := make([]byte, 0, used)
	if used > 0 && ringSize > 0 {
		startIdx := hdr.TailOff % hdr.DataSize
		if startIdx >= ringSize {
			return nil, fmt.Errorf("NKDL tail index %d out of range for image data %dB", startIdx, ringSize)
		}
		firstChunk := ringSize - startIdx
		if firstChunk > used {
			firstChunk = used
		}
		stream = append(stream, dataRing[startIdx:startIdx+firstChunk]...)
		rem := used - firstChunk
		if rem > 0 {
			stream = append(stream, dataRing[:rem]...)
		}
	}

	rep := DecodeNKDLStream(hdr, stream)
	if truncated && rep.DecodeWarning == "" {
		rep.DecodeWarning = fmt.Sprintf("NKDL used bytes (%d) exceeded data_size (%d); clamped", hdr.WrOff-hdr.TailOff, ringSize)
	}
	rep.RawBytes = append([]byte(nil), raw...)
	return rep, nil
}

// ReadDiagRing reads and decodes the camera's 128 KiB persistent NKDL diagnostic ring.
// When NKNPROBE.BIN's native PTP extension (0x94F0) is active, it pulls the full
// 128 KiB ring in a single zero-maint transaction. Otherwise it falls back to
// 0xF032 in brief <=16 KiB 0xF001..0xF002 windows (active-only unless fullRaw).
func (c *ProbeClient) ReadDiagRing(fullRaw bool) (*NKDLReport, error) {
	if c.hasNativePTP() {
		img, err := c.nativeReadNKDL(0, 0)
		if err != nil {
			return nil, fmt.Errorf("read NKDL via 0x94F0: %w", err)
		}
		rep, err := DecodeNKDLImage(img)
		if err != nil {
			return nil, err
		}
		rep.Source = "live_native_ptp"
		va := c.nativeInfo.NKDLVA
		if va == 0 {
			va = NKDLVA
		}
		rep.RingVAHex = fmt.Sprintf("0x%016x", va)
		return rep, nil
	}

	ringVA := NKDLVA
	ringTotal := NKDLTotalSize

	// Check mailbox for advertised diag_ring_va/size (graceful fallback to frozen defaults).
	if mhdr, err := c.ReadMailboxHeader(); err == nil && mhdr.Magic == NKNProbeMboxMagic {
		if mhdr.DiagRingVA != 0 {
			ringVA = mhdr.DiagRingVA
		}
		if mhdr.DiagRingSize >= NKDLHdrSize && mhdr.DiagRingSize <= NKDLTotalSize {
			ringTotal = mhdr.DiagRingSize
		}
	}

	// Read 64 B NKDL header inside a brief maint window.
	var hdrRaw []byte
	if err := c.withMaint(func() error {
		var rerr error
		hdrRaw, rerr = ReadRAM(c.sess, c.b, ringVA, uint64(NKDLHdrSize), false)
		return rerr
	}); err != nil {
		return nil, fmt.Errorf("read NKDL header @ 0x%010x: %w", ringVA, err)
	}
	hdr, err := DecodeNKDLHeader(hdrRaw)
	if err != nil {
		return nil, err
	}

	// Helper reading byte spans in <=16 KiB slices, closing 0xF002 between slices.
	const sliceMax uint64 = 16384
	readSpan := func(va, n uint64) ([]byte, error) {
		out := make([]byte, 0, n)
		var off uint64
		for off < n {
			chunk := n - off
			if chunk > sliceMax {
				chunk = sliceMax
			}
			var part []byte
			if rerr := c.withMaint(func() error {
				var e error
				part, e = ReadRAM(c.sess, c.b, va+off, chunk, false)
				return e
			}); rerr != nil {
				return nil, rerr
			}
			out = append(out, part...)
			off += chunk
		}
		return out, nil
	}

	if fullRaw {
		want := uint64(hdr.HdrSize) + uint64(hdr.DataSize)
		if want > uint64(ringTotal) {
			want = uint64(ringTotal)
		}
		body, err := readSpan(ringVA+uint64(NKDLHdrSize), want-uint64(NKDLHdrSize))
		if err != nil {
			return nil, fmt.Errorf("read full NKDL ring (%dB): %w", want, err)
		}
		img := make([]byte, 0, want)
		img = append(img, hdrRaw...)
		img = append(img, body...)
		rep, err := DecodeNKDLImage(img)
		if err != nil {
			return nil, err
		}
		rep.Source = "live_full"
		rep.RingVAHex = fmt.Sprintf("0x%016x", ringVA)
		return rep, nil
	}

	// Fast active-only read: pull only [tail_off .. wr_off).
	used := hdr.WrOff - hdr.TailOff
	if used > hdr.DataSize {
		used = hdr.DataSize
	}
	dataVA := ringVA + uint64(hdr.HdrSize)
	stream := make([]byte, 0, used)
	if used > 0 {
		startIdx := hdr.TailOff % hdr.DataSize
		firstChunk := hdr.DataSize - startIdx
		if firstChunk > used {
			firstChunk = used
		}
		p1, err := readSpan(dataVA+uint64(startIdx), uint64(firstChunk))
		if err != nil {
			return nil, fmt.Errorf("read NKDL active span 1 (%dB): %w", firstChunk, err)
		}
		stream = append(stream, p1...)
		if rem := used - firstChunk; rem > 0 {
			p2, err := readSpan(dataVA, uint64(rem))
			if err != nil {
				return nil, fmt.Errorf("read NKDL active span 2 (%dB): %w", rem, err)
			}
			stream = append(stream, p2...)
		}
	}

	rep := DecodeNKDLStream(hdr, stream)
	rep.Source = "live_active"
	rep.RingVAHex = fmt.Sprintf("0x%016x", ringVA)
	return rep, nil
}

// PrintNKDLReport renders a human-readable `dmesg`-style diagnostic log to w.
func PrintNKDLReport(w io.Writer, rep *NKDLReport, tailN int) {
	if w == nil || rep == nil {
		return
	}
	h := rep.Header
	fmt.Fprintf(w, "Nikon Z 8 NKNMOD Persistent Diagnostic Ring (NKDL v%d, %s)\n", h.Version, rep.Source)
	fmt.Fprintf(w, "  Boot/Resume : boot_gen=%d resume_gen=%d tick_khz=%d\n", h.BootGen, h.ResumeGen, h.TickKHz)
	fmt.Fprintf(w, "  Ring Usage  : used=%d/%d B (%.1f%%) wr=%d tail=%d evt_total=%d decoded=%d records=%d rep_pending=%d\n",
		rep.UsedBytes, h.DataSize, 100.0*float64(rep.UsedBytes)/float64(maxU32(h.DataSize, 1)),
		h.WrOff, h.TailOff, h.EvtTotal, rep.DecodedTotal, len(rep.Events), h.RepPending)
	if rep.DecodeWarning != "" {
		fmt.Fprintf(w, "  Warning     : %s\n", rep.DecodeWarning)
	}
	evs := rep.Events
	if tailN > 0 && len(evs) > tailN {
		fmt.Fprintf(w, "  ... (%d earlier records omitted; showing last %d)\n", len(evs)-tailN, tailN)
		evs = evs[len(evs)-tailN:]
	}
	for _, e := range evs {
		repStr := ""
		if e.Count > 1 {
			repStr = fmt.Sprintf("  [x%d .. %.3fs]", e.Count, float64(e.LastTimeMs)/1000.0)
		}
		fmt.Fprintf(w, "  [%9.3f] %-12s %s%s\n", float64(e.TimeMs)/1000.0, e.Name, e.Detail, repStr)
	}
}

func maxU32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// ============================================================================
// "NKNC" v1 Persistent Settings File (A:\NKNMOD.CFG, fallback B:\NKNMOD.CFG)
// ============================================================================

const (
	NKNCMagic         uint32 = 0x434E4B4E // "NKNC" LE
	NKNCVersion       uint16 = 1
	NKNCHdrSize       uint32 = 16
	NKNCLegacyBodyLen uint16 = 33
	NKNCBodyLen       uint16 = 45
	NKNCBodyCap       uint16 = 48
	NKNCFile          string = "NKNMOD.CFG"
)

// NKNCFieldSpec defines one byte slot in the NKNC v1 body[39] (legacy body[33]) layout.
type NKNCFieldSpec struct {
	Index  int
	Key    string
	Signed bool
	Desc   string
}

// NKNCFields matches the frozen body[39] index table in firmware/nknmod/mod_cfg.c & nknprobe_abi.h.
var NKNCFields = []NKNCFieldSpec{
	{0, "rawpre.depth_idx", false, "CH RAW-PRE pre-burst buffer depth index"},
	{1, "ch.target_slot", false, "CH overclocked burst target slot"},
	{2, "ch.mode", false, "CH burst pacer mode"},
	{3, "jpeg.nef_mode", false, "NEF+JPEG NEF compression mode"},
	{4, "jpeg.jpg_mode", false, "NEF+JPEG JPEG quality mode"},
	{5, "heraw.hijack", false, "HE-RAW hijack enable"},
	{6, "heraw.bpp_idx", false, "HE-RAW bits-per-pixel index"},
	{7, "og.mode", false, "Open Gate video mode"},
	{8, "og.nraw_hijack", false, "Open Gate N-RAW hijack enable"},
	{9, "og.nraw_bpp_idx", false, "Open Gate N-RAW BPP index"},
	{10, "og.prores422", false, "Open Gate ProRes 422 toggle"},
	{11, "og.h265_br", false, "Open Gate H.265 bitrate level"},
	{12, "dx.enabled", false, "DX crop unlock enable"},
	{13, "luma.hw_level", false, "Luma / waveform hardware level"},
	{14, "mf.mode", false, "MF Focus Guide mode"},
	{15, "mf.trigger", false, "MF Focus Guide trigger mode"},
	{16, "mf.dir", false, "MF Focus Guide direction"},
	{17, "mf.subj", false, "MF Focus Guide subject tracking"},
	{18, "lens.trigger", false, "Lens HUD trigger mode"},
	{19, "lens.mag_thresh", false, "Lens HUD magnification threshold"},
	{20, "ettr.mode", false, "ETTR / aETTR mode"},
	{21, "ettr.ceil_off", false, "ETTR highlight ceiling offset"},
	{22, "ettr.flash_mode", false, "ETTR flash mode"},
	{23, "ettr.flash_e3", false, "ETTR flash E3 mode"},
	{24, "ettr.auto_mintv", false, "Auto-ISO minimum shutter speed offset"},
	{25, "lut.target", false, "Custom LUT target"},
	{26, "lut.auto_pc", false, "Custom LUT auto Picture Control"},
	{27, "ettr.fec", true, "Flash Exposure Compensation (signed int8, 1/6 EV steps)"},
	{28, "og.desqueeze", false, "Open Gate anamorphic desqueeze mode"},
	{29, "luma.neon_level", false, "Luma NEON overlay level"},
	{30, "hud_bar_mode", false, "HUD status bar display mode"},
	{31, "auto_load_probe", false, "Auto-load A:\\NKNPROBE.BIN on boot (0=off, 1=on)"},
	{32, "lut.slot", false, "Active Custom LUT slot index"},
	{33, "hcg_mode", false, "HCG dual-base ISO threshold override (0=Stock(500), 1=ISO400, 2=ISO640, 3=ISO800, 4=ISO1000, 5=ForceLCG)"},
	{34, "black_hole_mode", false, "Black-level hole workaround (0=Off, 1=Unity1.0x SH, 2=Equalize SH, 3=HWBypass bit5 SH)"},
	{35, "alt_gain_mode", false, "Alternating-gain capture mode (0=Off, 1=StillPair, 2=StillCont, 3=VideoRAW)"},
	{36, "timing_mode", false, "Readout timing HMAX optimization tier (0=Off, 1=Safe672, 2=Fast600, 3=Turbo586)"},
	{37, "timing_op38_sync", false, "Sync IMX609 op38 ramp period 0x0601..0x0604 to HMAX/2 (0=Off, 1=SyncHMAX/2)"},
	{38, "timing_slvs_guard_off", false, "Timing SLVS-EC auto-revert guard disable (0=On(Auto-Revert), 1=Off)"},
	{39, "portrait_vid.mode", false, "Portrait video auto-rotation mode"},
	{40, "shutter_wav.slot", false, "Custom electronic shutter sound WAV slot"},
	{41, "shutter_wav.scope", false, "Custom shutter sound scope (0=Single+Burst, 1=Single Only)"},
	{42, "sdr_heif.mode", false, "10-bit SDR HEIF capture mode"},
	{43, "video_log.slot", false, "Custom video log curve slot"},
	{44, "disarmed", false, "Safe Stock Disarmed mode (0=Armed, 1=Disarmed Rearm-only UI on boot)"},
}

// NKNCEntry is one decoded named setting from NKNMOD.CFG.
type NKNCEntry struct {
	Index  int    `json:"index"`
	Key    string `json:"key"`
	Raw    uint8  `json:"raw"`
	Value  int    `json:"value"`
	Signed bool   `json:"signed,omitempty"`
	Desc   string `json:"desc"`
}

// NKNCConfig represents a validated "NKNC" v1 NKNMOD.CFG file.
type NKNCConfig struct {
	Magic    uint32      `json:"magic"`
	Version  uint16      `json:"version"`
	BodyLen  uint16      `json:"body_len"`
	CRC32    uint32      `json:"crc32"`
	CRC32Hex string      `json:"crc32_hex"`
	Valid    bool        `json:"valid"`
	Body     []byte      `json:"-"`
	Entries  []NKNCEntry `json:"entries"`
}

// NewDefaultNKNCConfig returns a clean zero-initialized NKNC v1 config with auto_load_probe=1.
func NewDefaultNKNCConfig() *NKNCConfig {
	body := make([]byte, NKNCBodyLen)
	body[31] = 1 // auto_load_probe default ON
	cfg, _ := DecodeNKNC(EncodeNKNC(body))
	return cfg
}

// EncodeNKNC serializes body bytes into a valid "NKNC" v1 file with IEEE CRC-32.
func EncodeNKNC(body []byte) []byte {
	n := len(body)
	if n > int(NKNCBodyCap) {
		n = int(NKNCBodyCap)
	}
	out := make([]byte, int(NKNCHdrSize)+n)
	le := binary.LittleEndian
	le.PutUint32(out[0x00:0x04], NKNCMagic)
	le.PutUint16(out[0x04:0x06], NKNCVersion)
	le.PutUint16(out[0x06:0x08], uint16(n))
	le.PutUint32(out[0x08:0x0C], crc32.ChecksumIEEE(body[:n]))
	le.PutUint32(out[0x0C:0x10], 0)
	copy(out[0x10:], body[:n])
	return out
}

// DecodeNKNC parses and validates an "NKNC" v1 NKNMOD.CFG file.
func DecodeNKNC(raw []byte) (*NKNCConfig, error) {
	if len(raw) < int(NKNCHdrSize) {
		return nil, fmt.Errorf("NKNC file too short: %dB < %dB", len(raw), NKNCHdrSize)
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
	bodyLen := le.Uint16(raw[0x06:0x08])
	if bodyLen < NKNCLegacyBodyLen || bodyLen > NKNCBodyCap {
		return nil, fmt.Errorf("NKNC invalid body_len %d (want %d..%d)", bodyLen, NKNCLegacyBodyLen, NKNCBodyCap)
	}
	if len(raw) < int(NKNCHdrSize)+int(bodyLen) {
		return nil, fmt.Errorf("NKNC file truncated: got %dB, need %dB", len(raw), int(NKNCHdrSize)+int(bodyLen))
	}
	wantCRC := le.Uint32(raw[0x08:0x0C])
	body := append([]byte(nil), raw[NKNCHdrSize:NKNCHdrSize+uint32(bodyLen)]...)
	gotCRC := crc32.ChecksumIEEE(body)
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("NKNC CRC-32 mismatch: got 0x%08x want 0x%08x", gotCRC, wantCRC)
	}

	entries := make([]NKNCEntry, 0, len(body))
	for i, b := range body {
		if i < len(NKNCFields) {
			spec := NKNCFields[i]
			val := int(b)
			if spec.Signed {
				val = int(int8(b))
			}
			entries = append(entries, NKNCEntry{
				Index:  i,
				Key:    spec.Key,
				Raw:    b,
				Value:  val,
				Signed: spec.Signed,
				Desc:   spec.Desc,
			})
		} else {
			entries = append(entries, NKNCEntry{
				Index: i,
				Key:   fmt.Sprintf("reserved_%02d", i),
				Raw:   b,
				Value: int(b),
				Desc:  "Reserved / future setting byte",
			})
		}
	}
	return &NKNCConfig{
		Magic:    magic,
		Version:  ver,
		BodyLen:  bodyLen,
		CRC32:    wantCRC,
		CRC32Hex: fmt.Sprintf("0x%08x", wantCRC),
		Valid:    true,
		Body:     body,
		Entries:  entries,
	}, nil
}

// LoadNKNCFile reads and validates an NKNMOD.CFG file from disk.
func LoadNKNCFile(path string) (*NKNCConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return DecodeNKNC(raw)
}

// SetNKNCKey updates one setting by key name (or numeric index) inside cfg,
// recomputing CRC32 and Entries cleanly.
func (cfg *NKNCConfig) SetNKNCKey(key, valStr string) error {
	if cfg == nil {
		return fmt.Errorf("nil NKNCConfig")
	}
	k := strings.ToLower(strings.TrimSpace(key))
	idx := -1
	signed := false
	for _, spec := range NKNCFields {
		if strings.EqualFold(spec.Key, k) {
			idx = spec.Index
			signed = spec.Signed
			break
		}
	}
	if idx < 0 {
		if n, err := strconv.Atoi(k); err == nil && n >= 0 && n < int(NKNCBodyCap) {
			idx = n
			if idx < len(NKNCFields) {
				signed = NKNCFields[idx].Signed
			}
		} else {
			return fmt.Errorf("unknown NKNMOD.CFG setting key %q", key)
		}
	}
	var rawByte uint8
	if signed {
		v, err := strconv.ParseInt(strings.TrimSpace(valStr), 0, 8)
		if err != nil {
			return fmt.Errorf("invalid signed int8 value %q for %s: %w", valStr, key, err)
		}
		rawByte = uint8(int8(v))
	} else {
		v, err := strconv.ParseUint(strings.TrimSpace(valStr), 0, 8)
		if err != nil {
			return fmt.Errorf("invalid uint8 value %q for %s: %w", valStr, key, err)
		}
		rawByte = uint8(v)
	}
	if len(cfg.Body) <= idx {
		newLen := int(NKNCBodyLen)
		if idx+1 > newLen {
			newLen = idx + 1
		}
		grown := make([]byte, newLen)
		copy(grown, cfg.Body)
		cfg.Body = grown
	}
	cfg.Body[idx] = rawByte
	updated, err := DecodeNKNC(EncodeNKNC(cfg.Body))
	if err != nil {
		return err
	}
	*cfg = *updated
	return nil
}

// PrintNKNCConfig renders a validated NKNMOD.CFG cleanly to w.
func PrintNKNCConfig(w io.Writer, cfg *NKNCConfig, source string) {
	if w == nil || cfg == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 NKNMOD Persistent Config (NKNC v%d, body=%dB, crc32=%s)\n",
		cfg.Version, cfg.BodyLen, cfg.CRC32Hex)
	if source != "" {
		fmt.Fprintf(w, "  File : %s\n", source)
	}
	for _, e := range cfg.Entries {
		if e.Signed {
			fmt.Fprintf(w, "  [%2d] %-22s = %+4d (0x%02x)  # %s\n", e.Index, e.Key, e.Value, e.Raw, e.Desc)
		} else {
			fmt.Fprintf(w, "  [%2d] %-22s = %4d (0x%02x)  # %s\n", e.Index, e.Key, e.Value, e.Raw, e.Desc)
		}
	}
}
