// SPDX-License-Identifier: Apache-2.0
// Clean-room decoder, encoder, and forensic formatter for Nikon Z 8 (v3.12)
// live context snapshots ("NKLC" v1, LIVE_CTX.BIN) produced by NKNMOD.BIN /
// NKNPROBE.BIN across all 18 TLV tags (0x0001..0x0012).
//
// Zero camera firmware bytes are included. All struct layouts, offsets, and
// TLV tag IDs match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"strconv"
	"strings"
	"time"
)

// Frozen wire constants for "NKLC" v1 Live Context Snapshot (LIVE_CTX.BIN).
const (
	NKLCMagic   uint32 = 0x434C4B4E // "NKLC" LE
	NKLCVersion uint16 = 1
	NKLCHdrSize uint16 = 64
	NKLCTLVSize uint32 = 16
	NKLCBlkSize uint32 = 16

	// nklc_hdr_t.flags
	NKLCFlagFromProbe   uint32 = 1 << 0
	NKLCFlagMMUOn       uint32 = 1 << 1
	NKLCFlagBS3SkipMMIO uint32 = 1 << 2
	NKLCFlagTruncated   uint32 = 1 << 3
	NKLCFlagHasPTWalk   uint32 = 1 << 4

	// nklc_tlv_t.flags
	NKLCTLVFlagOK        uint16 = 0
	NKLCTLVFlagNullPtr   uint16 = 1 << 0
	NKLCTLVFlagUnmapped  uint16 = 1 << 1
	NKLCTLVFlagFaulted   uint16 = 1 << 2
	NKLCTLVFlagSkipped   uint16 = 1 << 3
	NKLCTLVFlagSubblocks uint16 = 1 << 4
	NKLCTLVFlagMMIO32    uint16 = 1 << 5

	// nklc_mem_blk_t.status (enum NKLC_BLK_* in nknprobe_abi.h)
	NKLCBlkOK       uint16 = 0
	NKLCBlkUnmapped uint16 = 1
	NKLCBlkFaulted  uint16 = 2
	NKLCBlkSkipped  uint16 = 3

	// TLV tags (0x0001..0x0012)
	NKLCTagDiagV1V4       uint16 = 0x0001
	NKLCTagHookCtl        uint16 = 0x0002
	NKLCTagExtCtl         uint16 = 0x0003
	NKLCTagCMOSCtl        uint16 = 0x0004
	NKLCTagNKNModState    uint16 = 0x0005
	NKLCTagProbeMbox      uint16 = 0x0006
	NKLCTagNKDLRing       uint16 = 0x0007
	NKLCTagNKCRRing       uint16 = 0x0008
	NKLCTagRTOSGlobals    uint16 = 0x0009
	NKLCTagPPCSLV         uint16 = 0x000A
	NKLCTagDerefVideoReq  uint16 = 0x000B
	NKLCTagDerefCapstDesc uint16 = 0x000C
	NKLCTagDerefCapstMeta uint16 = 0x000D
	NKLCTagDerefSZInfo    uint16 = 0x000E
	NKLCTagMMIODisp1      uint16 = 0x000F
	NKLCTagMMIOSensorISP  uint16 = 0x0010
	NKLCTagMIPUShadows    uint16 = 0x0011
	NKLCTagTTBR0Map       uint16 = 0x0012

	// Named sub-block IDs inside 0x0009 RTOS_GLOBALS (1..24)
	NKLCRTOSSwitchState    uint16 = 1
	NKLCRTOSBootShutdown   uint16 = 2
	NKLCRTOSReleaseFSM     uint16 = 3
	NKLCRTOSLVTiming       uint16 = 4
	NKLCRTOSSensorCtx      uint16 = 5
	NKLCRTOSSensorSH       uint16 = 6
	NKLCRTOSReg0084Blk     uint16 = 7
	NKLCRTOSAppReq         uint16 = 8
	NKLCRTOSVideoCapstPtrs uint16 = 9
	NKLCRTOSCapstGlobal    uint16 = 10
	NKLCRTOSLvRawRing      uint16 = 11
	NKLCRTOSLvRawMeta      uint16 = 12
	NKLCRTOSMediaSlots     uint16 = 13
	NKLCRTOSMediaSlotsPtr  uint16 = 14
	NKLCRTOSExcMMU         uint16 = 15
	NKLCRTOSExcMMUHeads    uint16 = 16
	NKLCRTOSSLVS_RX_FF40   uint16 = 17
	NKLCRTOSSDESGeom       uint16 = 18
	NKLCRTOSSROCnts        uint16 = 19
	NKLCRTOSLVReg3TO       uint16 = 20
	NKLCRTOSShutInh        uint16 = 21
	NKLCRTOSDisp1U1Ctx     uint16 = 22
	NKLCRTOSProRSFSM       uint16 = 23
	NKLCRTOSTEncFSM        uint16 = 24

	// Z 8 v3.12 0x0E_xxxx_xxxx RW alias delta over 0x0A_xxxx_xxxx DRAM VA
	z8AliasVADelta uint64 = 0x0000000400000000

	// Key internal struct magics & offsets
	nknHookCtlMagic uint32 = 0x4C544348 // "HCTL"
	nknExtCtlMagic  uint32 = 0x4C544345 // "ECTL"
	nknCMOSCtlMagic uint32 = 0x534F4D43 // "CMOS"
	nknDiagV2Magic  uint32 = 0x32444D4E // "NMD2"
	nknDiagV3Magic  uint32 = 0x33444D4E // "NMD3"
	nknDiagV4Magic  uint32 = 0x34444D4E // "NMD4"

	extCtlCHRingOff = 0x1E8
	extCtlV2MinLen  = 0x380
	extCtlV2RingOff = 0x1F0
	ppcslvBank0Word = 0x01000100
	ppcslvBank1Word = 0x02000200
	ppcslvBank2Word = 0x04000400
)

var nklcRTOSSubNames = [24]string{
	"SWITCH_STATE",
	"BOOT_SHUTDOWN",
	"RELEASE_FSM",
	"LV_TIMING",
	"SENSOR_CTX",
	"SENSOR_SH",
	"REG0084_BLK",
	"APP_REQ",
	"VIDEO_CAPST_PTRS",
	"CAPST_GLOBAL",
	"LVRAW_RING",
	"LVRAW_META",
	"MEDIA_SLOTS",
	"MEDIA_SLOTS_PTR",
	"EXC_MMU",
	"EXC_MMU_HEADS",
	"SLVS_RX_FF40",
	"SDES_GEOM",
	"SRO_CNTS",
	"LVREG3_TO",
	"SHUT_INH",
	"DISP1_U1_CTX",
	"PRORS_FSM",
	"TENC_FSM",
}

// NKLCTagName returns the symbolic name for a NKLC v1 TLV tag.
func NKLCTagName(tag uint16) string {
	switch tag {
	case NKLCTagDiagV1V4:
		return "DIAG_V1_V4"
	case NKLCTagHookCtl:
		return "HOOK_CTL"
	case NKLCTagExtCtl:
		return "EXT_CTL"
	case NKLCTagCMOSCtl:
		return "CMOS_CTL"
	case NKLCTagNKNModState:
		return "NKNMOD_STATE"
	case NKLCTagProbeMbox:
		return "PROBE_MBOX"
	case NKLCTagNKDLRing:
		return "NKDL_RING"
	case NKLCTagNKCRRing:
		return "NKCR_RING"
	case NKLCTagRTOSGlobals:
		return "RTOS_GLOBALS"
	case NKLCTagPPCSLV:
		return "PPCSLV"
	case NKLCTagDerefVideoReq:
		return "DEREF_VIDEO_REQ"
	case NKLCTagDerefCapstDesc:
		return "DEREF_CAPST_DESC"
	case NKLCTagDerefCapstMeta:
		return "DEREF_CAPST_META"
	case NKLCTagDerefSZInfo:
		return "DEREF_SZ_INFO"
	case NKLCTagMMIODisp1:
		return "MMIO_DISP1"
	case NKLCTagMMIOSensorISP:
		return "MMIO_SENSOR_ISP"
	case NKLCTagMIPUShadows:
		return "MIPU_SHADOWS"
	case NKLCTagTTBR0Map:
		return "TTBR0_MAP"
	default:
		return fmt.Sprintf("TAG_0x%04X", tag)
	}
}

// FormatNKLCFlags formats nklc_hdr_t.flags bitmask cleanly.
func FormatNKLCFlags(f uint32) string {
	var parts []string
	if f&NKLCFlagFromProbe != 0 {
		parts = append(parts, "FROM_PROBE")
	}
	if f&NKLCFlagMMUOn != 0 {
		parts = append(parts, "MMU_ON")
	}
	if f&NKLCFlagBS3SkipMMIO != 0 {
		parts = append(parts, "BS3_SKIP_MMIO")
	}
	if f&NKLCFlagTruncated != 0 {
		parts = append(parts, "TRUNCATED")
	}
	if f&NKLCFlagHasPTWalk != 0 {
		parts = append(parts, "HAS_PT_WALK")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// FormatNKLCTLVFlags formats nklc_tlv_t.flags bitmask cleanly.
func FormatNKLCTLVFlags(f uint16) string {
	if f == 0 {
		return "OK"
	}
	var parts []string
	if f&NKLCTLVFlagNullPtr != 0 {
		parts = append(parts, "NULL_PTR")
	}
	if f&NKLCTLVFlagUnmapped != 0 {
		parts = append(parts, "UNMAPPED")
	}
	if f&NKLCTLVFlagFaulted != 0 {
		parts = append(parts, "FAULTED")
	}
	if f&NKLCTLVFlagSkipped != 0 {
		parts = append(parts, "SKIPPED")
	}
	if f&NKLCTLVFlagSubblocks != 0 {
		parts = append(parts, "SUBBLOCKS")
	}
	if f&NKLCTLVFlagMMIO32 != 0 {
		parts = append(parts, "MMIO32")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%04x", f)
	}
	return strings.Join(parts, "|")
}

// FormatNKLCBlockStatus formats nklc_mem_blk_t.status enum (NKLC_BLK_*).
func FormatNKLCBlockStatus(st uint16) string {
	switch st {
	case NKLCBlkOK:
		return "OK"
	case NKLCBlkUnmapped:
		return "UNMAPPED"
	case NKLCBlkFaulted:
		return "FAULTED"
	case NKLCBlkSkipped:
		return "SKIPPED"
	default:
		return fmt.Sprintf("BLK_ST_%d", st)
	}
}

func align8u32(n uint32) uint32 {
	return (n + 7) &^ 7
}

// NKLCHeader matches nklc_hdr_t (64 bytes LE) byte-for-byte.
type NKLCHeader struct {
	Magic        uint32 `json:"magic"`
	Version      uint16 `json:"version"`
	HdrSize      uint16 `json:"hdr_size"`
	TotalLen     uint32 `json:"total_len"`
	CRC32        uint32 `json:"crc32"`
	CRC32Hex     string `json:"crc32_hex"`
	CNTPCT       uint64 `json:"cntpct"`
	CNTFRQHz     uint32 `json:"cntfrq_hz"`
	UptimeMs     uint32 `json:"uptime_ms"`
	Flags        uint32 `json:"flags"`
	FlagsStr     string `json:"flags_str"`
	SectionCount uint16 `json:"section_count"`
	PresetID     uint16 `json:"preset_id"`
	ModCRC32     uint32 `json:"mod_crc32"`
	ModCRC32Hex  string `json:"mod_crc32_hex"`
	RTCEpoch     uint32 `json:"rtc_epoch"`
	BuildTag     string `json:"build_tag,omitempty"`
}

// NKLCRawSection is an input section for EncodeLiveCtx.
type NKLCRawSection struct {
	Tag   uint16
	Flags uint16
	SrcVA uint64
	Data  []byte
}

// NKLCMemBlock decodes one 16 B nklc_mem_blk_t + payload inside a subblock TLV.
type NKLCMemBlock struct {
	VA        uint64 `json:"va"`
	VAHex     string `json:"va_hex"`
	Len       uint32 `json:"len"`
	SubID     uint16 `json:"sub_id"`
	Name      string `json:"name,omitempty"`
	Status    uint16 `json:"status"`
	StatusStr string `json:"status_str"`
	Summary   string `json:"summary,omitempty"`
	Decoded   any    `json:"decoded,omitempty"`
	RawData   []byte `json:"-"`
}

// LiveCtxSection represents one decoded TLV inside an NKLC snapshot.
type LiveCtxSection struct {
	Index      int            `json:"index"`
	Tag        uint16         `json:"tag"`
	TagHex     string         `json:"tag_hex"`
	Name       string         `json:"name"`
	Flags      uint16         `json:"flags"`
	FlagsStr   string         `json:"flags_str"`
	Len        uint32         `json:"len"`
	SrcVA      uint64         `json:"src_va"`
	SrcVAHex   string         `json:"src_va_hex"`
	Summary    []string       `json:"summary,omitempty"`
	SubBlocks  []NKLCMemBlock `json:"subblocks,omitempty"`
	Decoded    any            `json:"decoded,omitempty"`
	Alerts     []string       `json:"alerts,omitempty"`
	DecodeWarn string         `json:"decode_warn,omitempty"`
	RawData    []byte         `json:"-"`
}

// LiveCtxReport holds a verified, decoded NKLC v1 snapshot.
type LiveCtxReport struct {
	CapturedAt    string           `json:"captured_at"`
	Source        string           `json:"source,omitempty"`
	Header        NKLCHeader       `json:"header"`
	CRCValid      bool             `json:"crc_valid"`
	ComputedCRC32 uint32           `json:"computed_crc32"`
	Alerts        []string         `json:"alerts,omitempty"`
	Sections      []LiveCtxSection `json:"sections"`
	RawBytes      []byte           `json:"-"`
}

// LiveCtxPrintOpts configures PrintLiveCtx formatting.
type LiveCtxPrintOpts struct {
	SectionFilter string
	NKDLTail      int
}

// EncodeNKLCMemBlock serializes one nklc_mem_blk_t (16 B) + aligned payload.
func EncodeNKLCMemBlock(va uint64, subID, status uint16, data []byte) []byte {
	aligned := int(align8u32(uint32(len(data))))
	buf := make([]byte, int(NKLCBlkSize)+aligned)
	le := binary.LittleEndian
	le.PutUint64(buf[0x00:0x08], va)
	le.PutUint32(buf[0x08:0x0C], uint32(len(data)))
	le.PutUint16(buf[0x0C:0x0E], subID)
	le.PutUint16(buf[0x0E:0x10], status)
	copy(buf[NKLCBlkSize:], data)
	return buf
}

// EncodeNKLCSection serializes one nklc_tlv_t (16 B) + aligned payload.
func EncodeNKLCSection(sec NKLCRawSection) []byte {
	aligned := int(align8u32(uint32(len(sec.Data))))
	buf := make([]byte, int(NKLCTLVSize)+aligned)
	le := binary.LittleEndian
	le.PutUint16(buf[0x00:0x02], sec.Tag)
	le.PutUint16(buf[0x02:0x04], sec.Flags)
	le.PutUint32(buf[0x04:0x08], uint32(len(sec.Data)))
	le.PutUint64(buf[0x08:0x10], sec.SrcVA)
	copy(buf[NKLCTLVSize:], sec.Data)
	return buf
}

// EncodeLiveCtx builds a valid NKLC v1 binary image with sealed IEEE CRC-32 over [64..total_len).
func EncodeLiveCtx(hdr NKLCHeader, sections []NKLCRawSection) []byte {
	var body []byte
	for _, s := range sections {
		body = append(body, EncodeNKLCSection(s)...)
	}
	hdrSz := hdr.HdrSize
	if hdrSz < NKLCHdrSize {
		hdrSz = NKLCHdrSize
	}
	totalLen := uint32(hdrSz) + uint32(len(body))
	out := make([]byte, totalLen)
	copy(out[hdrSz:], body)

	le := binary.LittleEndian
	magic := hdr.Magic
	if magic == 0 {
		magic = NKLCMagic
	}
	ver := hdr.Version
	if ver == 0 {
		ver = NKLCVersion
	}
	crc := crc32.ChecksumIEEE(out[hdrSz:totalLen])

	le.PutUint32(out[0x00:0x04], magic)
	le.PutUint16(out[0x04:0x06], ver)
	le.PutUint16(out[0x06:0x08], hdrSz)
	le.PutUint32(out[0x08:0x0C], totalLen)
	le.PutUint32(out[0x0C:0x10], crc)
	le.PutUint64(out[0x10:0x18], hdr.CNTPCT)
	le.PutUint32(out[0x18:0x1C], hdr.CNTFRQHz)
	le.PutUint32(out[0x1C:0x20], hdr.UptimeMs)
	le.PutUint32(out[0x20:0x24], hdr.Flags)
	le.PutUint16(out[0x24:0x26], uint16(len(sections)))
	le.PutUint16(out[0x26:0x28], hdr.PresetID)
	le.PutUint32(out[0x28:0x2C], hdr.ModCRC32)
	le.PutUint32(out[0x2C:0x30], hdr.RTCEpoch)
	if hdr.BuildTag != "" {
		tb := []byte(hdr.BuildTag)
		if len(tb) > 15 {
			tb = tb[:15]
		}
		copy(out[0x30:0x40], tb)
	}
	return out
}

// DecodeNKLCHeader parses and sanity-checks the 64-byte NKLC v1 header.
func DecodeNKLCHeader(raw []byte) (NKLCHeader, error) {
	if len(raw) < int(NKLCHdrSize) {
		return NKLCHeader{}, fmt.Errorf("NKLC header too short: %dB < %dB", len(raw), NKLCHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKLCMagic {
		return NKLCHeader{}, fmt.Errorf("NKLC bad magic 0x%08x (want 0x%08x \"NKLC\")", magic, NKLCMagic)
	}
	ver := le.Uint16(raw[0x04:0x06])
	if ver != NKLCVersion {
		return NKLCHeader{}, fmt.Errorf("NKLC unsupported version %d (want %d)", ver, NKLCVersion)
	}
	hdrSz := le.Uint16(raw[0x06:0x08])
	if hdrSz < NKLCHdrSize {
		return NKLCHeader{}, fmt.Errorf("NKLC invalid hdr_size %d (want >= %d)", hdrSz, NKLCHdrSize)
	}
	totalLen := le.Uint32(raw[0x08:0x0C])
	if totalLen < uint32(hdrSz) {
		return NKLCHeader{}, fmt.Errorf("NKLC invalid total_len %d < hdr_size %d", totalLen, hdrSz)
	}
	crc := le.Uint32(raw[0x0C:0x10])
	flags := le.Uint32(raw[0x20:0x24])
	modCRC := le.Uint32(raw[0x28:0x2C])

	return NKLCHeader{
		Magic:        magic,
		Version:      ver,
		HdrSize:      hdrSz,
		TotalLen:     totalLen,
		CRC32:        crc,
		CRC32Hex:     fmt.Sprintf("0x%08x", crc),
		CNTPCT:       le.Uint64(raw[0x10:0x18]),
		CNTFRQHz:     le.Uint32(raw[0x18:0x1C]),
		UptimeMs:     le.Uint32(raw[0x1C:0x20]),
		Flags:        flags,
		FlagsStr:     FormatNKLCFlags(flags),
		SectionCount: le.Uint16(raw[0x24:0x26]),
		PresetID:     le.Uint16(raw[0x26:0x28]),
		ModCRC32:     modCRC,
		ModCRC32Hex:  fmt.Sprintf("0x%08x", modCRC),
		RTCEpoch:     le.Uint32(raw[0x2C:0x30]),
		BuildTag:     decodeCStrASCII(raw[0x30:0x40]),
	}, nil
}

// DecodeLiveCtx verifies IEEE CRC-32 over [hdr_size..total_len) and decodes all 18 NKLC TLV types.
func DecodeLiveCtx(raw []byte) (*LiveCtxReport, error) {
	hdr, err := DecodeNKLCHeader(raw)
	if err != nil {
		return nil, err
	}
	if uint64(hdr.TotalLen) > uint64(len(raw)) {
		return nil, fmt.Errorf("NKLC truncated: total_len=%dB > buffer=%dB", hdr.TotalLen, len(raw))
	}
	gotCRC := crc32.ChecksumIEEE(raw[hdr.HdrSize:hdr.TotalLen])
	if gotCRC != hdr.CRC32 {
		return nil, fmt.Errorf("NKLC CRC-32 mismatch: got 0x%08x want 0x%08x", gotCRC, hdr.CRC32)
	}

	rep := &LiveCtxReport{
		CapturedAt:    time.Now().UTC().Format(time.RFC3339),
		Header:        hdr,
		CRCValid:      true,
		ComputedCRC32: gotCRC,
		Sections:      make([]LiveCtxSection, 0, hdr.SectionCount),
		RawBytes:      append([]byte(nil), raw[:hdr.TotalLen]...),
	}
	if hdr.Flags&NKLCFlagBS3SkipMMIO != 0 {
		rep.Alerts = append(rep.Alerts, "BS3_SKIP_MMIO active: camera in BootShutDown State 3 (clock-gated MMIO skipped)")
	}
	if hdr.Flags&NKLCFlagTruncated != 0 {
		rep.Alerts = append(rep.Alerts, "NKLC snapshot TRUNCATED (output buffer ceiling reached)")
	}

	le := binary.LittleEndian
	off := uint32(hdr.HdrSize)
	for idx := 0; off+NKLCTLVSize <= hdr.TotalLen; idx++ {
		if hdr.SectionCount > 0 && idx >= int(hdr.SectionCount) {
			break
		}
		tag := le.Uint16(raw[off+0x00 : off+0x02])
		flags := le.Uint16(raw[off+0x02 : off+0x04])
		slen := le.Uint32(raw[off+0x04 : off+0x08])
		srcVA := le.Uint64(raw[off+0x08 : off+0x10])

		dataStart := off + NKLCTLVSize
		if uint64(dataStart)+uint64(slen) > uint64(hdr.TotalLen) {
			return nil, fmt.Errorf("NKLC TLV #%d (tag=0x%04x %s) len=%d overflows total_len=%d at off=0x%x",
				idx, tag, NKLCTagName(tag), slen, hdr.TotalLen, off)
		}
		payload := append([]byte(nil), raw[dataStart:dataStart+slen]...)

		sec := LiveCtxSection{
			Index:    idx,
			Tag:      tag,
			TagHex:   fmt.Sprintf("0x%04x", tag),
			Name:     NKLCTagName(tag),
			Flags:    flags,
			FlagsStr: FormatNKLCTLVFlags(flags),
			Len:      slen,
			SrcVA:    srcVA,
			SrcVAHex: fmt.Sprintf("0x%016x", srcVA),
			RawData:  payload,
		}
		decodeNKLCSection(&sec)
		for _, a := range sec.Alerts {
			rep.Alerts = append(rep.Alerts, fmt.Sprintf("[%s] %s", sec.Name, a))
		}
		rep.Sections = append(rep.Sections, sec)

		nextOff := uint64(dataStart) + uint64(align8u32(slen))
		if nextOff > uint64(hdr.TotalLen) {
			break
		}
		off = uint32(nextOff)
	}

	return rep, nil
}

func parseNKLCMemBlocks(raw []byte) ([]NKLCMemBlock, string) {
	le := binary.LittleEndian
	var blocks []NKLCMemBlock
	var off uint32
	for off+NKLCBlkSize <= uint32(len(raw)) {
		va := le.Uint64(raw[off+0x00 : off+0x08])
		blen := le.Uint32(raw[off+0x08 : off+0x0C])
		subID := le.Uint16(raw[off+0x0C : off+0x0E])
		st := le.Uint16(raw[off+0x0E : off+0x10])
		start := off + NKLCBlkSize
		if uint64(start)+uint64(blen) > uint64(len(raw)) {
			return blocks, fmt.Sprintf("subblock sub_id=%d len=%d overflows parent %dB at off=0x%x", subID, blen, len(raw), off)
		}
		data := append([]byte(nil), raw[start:start+blen]...)
		blocks = append(blocks, NKLCMemBlock{
			VA:        va,
			VAHex:     fmt.Sprintf("0x%016x", va),
			Len:       blen,
			SubID:     subID,
			Status:    st,
			StatusStr: FormatNKLCBlockStatus(st),
			RawData:   data,
		})
		next := uint64(start) + uint64(align8u32(blen))
		if next > uint64(len(raw)) {
			break
		}
		off = uint32(next)
	}
	return blocks, ""
}

func decodeNKLCSection(sec *LiveCtxSection) {
	if sec.Flags&NKLCTLVFlagFaulted != 0 {
		sec.Alerts = append(sec.Alerts, fmt.Sprintf("section faulted at %s", sec.SrcVAHex))
	}
	if sec.Flags&NKLCTLVFlagUnmapped != 0 {
		sec.Alerts = append(sec.Alerts, fmt.Sprintf("section unmapped at %s", sec.SrcVAHex))
	}
	if len(sec.RawData) == 0 {
		sec.Summary = []string{fmt.Sprintf("(empty payload; flags=%s)", sec.FlagsStr)}
		return
	}

	switch sec.Tag {
	case NKLCTagDiagV1V4:
		decodeSectionDiagV1V4(sec)
	case NKLCTagHookCtl:
		decodeSectionHookCtl(sec)
	case NKLCTagExtCtl:
		decodeSectionExtCtl(sec)
	case NKLCTagCMOSCtl:
		decodeSectionCMOSCtl(sec)
	case NKLCTagNKNModState:
		decodeSectionNKNModState(sec)
	case NKLCTagProbeMbox:
		decodeSectionProbeMbox(sec)
	case NKLCTagNKDLRing:
		decodeSectionNKDL(sec)
	case NKLCTagNKCRRing:
		decodeSectionNKCR(sec)
	case NKLCTagRTOSGlobals:
		decodeSectionRTOSGlobals(sec)
	case NKLCTagPPCSLV:
		decodeSectionPPCSLV(sec)
	case NKLCTagDerefVideoReq:
		decodeSectionVideoReq(sec)
	case NKLCTagDerefCapstDesc:
		decodeSectionCapstDesc(sec)
	case NKLCTagDerefCapstMeta:
		decodeSectionCapstMeta(sec)
	case NKLCTagDerefSZInfo:
		decodeSectionSZInfo(sec)
	case NKLCTagMMIODisp1:
		decodeSectionMMIODisp1(sec)
	case NKLCTagMMIOSensorISP:
		decodeSectionMMIOSensorISP(sec)
	case NKLCTagMIPUShadows:
		decodeSectionMIPUShadows(sec)
	case NKLCTagTTBR0Map:
		decodeSectionTTBR0Map(sec)
	default:
		sec.Summary = []string{fmt.Sprintf("raw %d B head=%s", len(sec.RawData), previewHex(sec.RawData, 32))}
	}
}

func previewHex(b []byte, maxN int) string {
	if len(b) > maxN {
		return hex.EncodeToString(b[:maxN]) + "..."
	}
	return hex.EncodeToString(b)
}

func rdU32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off : off+4])
}

func rdS32(b []byte, off int) int32 {
	return int32(rdU32(b, off))
}

func rdU64(b []byte, off int) uint64 {
	if off < 0 || off+8 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint64(b[off : off+8])
}

func rdU16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off : off+2])
}

// ---- 0x0001 DIAG_V1_V4 ----

type LiveCtxDiagV1V4 struct {
	V1            *NKNModDiagSummary `json:"v1,omitempty"`
	V2Valid       bool               `json:"v2_valid"`
	ActiveTab     uint32             `json:"active_tab,omitempty"`
	ActivePatches uint32             `json:"active_patches,omitempty"`
	PatchFails    uint32             `json:"patch_fail_count,omitempty"`
	RawPreDepth   uint32             `json:"rawpre_depth,omitempty"`
	RawPrePhase   uint32             `json:"rawpre_phase,omitempty"`
	CHSpeedMode   uint32             `json:"ch_speed_mode,omitempty"`
	OpenGateOn    uint32             `json:"opengate_on,omitempty"`
	ExitReason    uint32             `json:"exit_reason,omitempty"`
	Disp1SkipBS3  uint32             `json:"disp1_skipped_bs3,omitempty"`
	V3Valid       bool               `json:"v3_valid"`
	NefPrevMode   uint32             `json:"nef_prev_mode,omitempty"`
	LutSlot       uint32             `json:"lut_slot,omitempty"`
	MFRangeMode   uint32             `json:"mf_range_mode,omitempty"`
	MFDefocusQ8   int32              `json:"mf_defocus_q8um,omitempty"`
	NRAWTencHits  uint32             `json:"nraw_tenc_hits,omitempty"`
	V4Valid       bool               `json:"v4_valid"`
	SwHookActive  uint32             `json:"sw_hook_active,omitempty"`
	HERawHits     uint32             `json:"heraw_tenc_hits,omitempty"`
	StubBuild     string             `json:"stub_build,omitempty"`
	ModBuild      string             `json:"mod_build,omitempty"`
	ProbeBuild    string             `json:"probe_build,omitempty"`
}

func decodeSectionDiagV1V4(sec *LiveCtxSection) {
	b := sec.RawData
	out := &LiveCtxDiagV1V4{}
	if len(b) >= 128 {
		v1, err := DecodeNKNModDiag(b[:128])
		if err == nil {
			out.V1 = &v1
			sec.Summary = append(sec.Summary, fmt.Sprintf("v1(NMDG): valid=%v status=%d slot=%q ready=%v ticks=%d osd_open=%d exited=%v crc=%s",
				v1.Valid, v1.Status, v1.SlotChar, v1.ModReady, v1.LoopTicks, rdU32(b, 0x60), v1.ModExited, v1.PayloadCRC32))
		}
	}
	if len(b) >= 256 && rdU32(b, 0x80) == nknDiagV2Magic {
		v2 := b[0x80:0x100]
		out.V2Valid = true
		out.ActiveTab = rdU32(v2, 0x08)
		out.ActivePatches = rdU32(v2, 0x0C)
		out.RawPreDepth = rdU32(v2, 0x10)
		out.RawPrePhase = rdU32(v2, 0x14)
		out.CHSpeedMode = rdU32(v2, 0x18)
		out.OpenGateOn = rdU32(v2, 0x1C)
		out.ExitReason = rdU32(v2, 0x50)
		out.Disp1SkipBS3 = rdU32(v2, 0x58)
		out.PatchFails = rdU32(v2, 0x6C)
		sec.Summary = append(sec.Summary, fmt.Sprintf("v2(NMD2): patches=%d(fails=%d) rawpre=%d/ph%d ch_mode=%d og=%d exit=%d bs3_skip=%d",
			out.ActivePatches, out.PatchFails, out.RawPreDepth, out.RawPrePhase, out.CHSpeedMode, out.OpenGateOn, out.ExitReason, out.Disp1SkipBS3))
		if out.PatchFails > 0 {
			sec.Alerts = append(sec.Alerts, fmt.Sprintf("patch_fail_count=%d", out.PatchFails))
		}
	}
	if len(b) >= 384 && rdU32(b, 0x100) == nknDiagV3Magic {
		v3 := b[0x100:0x180]
		out.V3Valid = true
		out.NefPrevMode = rdU32(v3, 0x04)
		out.LutSlot = rdU32(v3, 0x18)
		out.MFRangeMode = rdU32(v3, 0x2C)
		out.MFDefocusQ8 = rdS32(v3, 0x48)
		out.NRAWTencHits = rdU32(v3, 0x74)
		sec.Summary = append(sec.Summary, fmt.Sprintf("v3(NMD3): nef_prev=%d lut_slot=%d mf_mode=%d defocus=%+.1fum nraw_hits=%d",
			out.NefPrevMode, out.LutSlot, out.MFRangeMode, float64(out.MFDefocusQ8)/256.0, out.NRAWTencHits))
	}
	if len(b) >= 512 && rdU32(b, 0x180) == nknDiagV4Magic {
		v4 := b[0x180:0x200]
		out.V4Valid = true
		out.SwHookActive = rdU32(v4, 0x04)
		out.HERawHits = rdU32(v4, 0x1C)
		out.StubBuild = decodeCStrASCII(v4[0x40:0x50])
		out.ModBuild = decodeCStrASCII(v4[0x50:0x60])
		out.ProbeBuild = decodeCStrASCII(v4[0x60:0x70])
		sec.Summary = append(sec.Summary, fmt.Sprintf("v4(NMD4): sw_hook=%d heraw_hits=%d builds=[stub=%s mod=%s probe=%s]",
			out.SwHookActive, out.HERawHits, out.StubBuild, out.ModBuild, out.ProbeBuild))
	}
	sec.Decoded = out
}

// ---- 0x0002 HOOK_CTL ----

type LiveCtxHookCtl struct {
	Magic            uint32 `json:"magic"`
	Valid            bool   `json:"valid"`
	LumaHWLevel      uint32 `json:"luma_hw_level"`
	CHSpeedMode      uint32 `json:"ch_speed_mode"`
	CHSpeedSlotIdx   uint32 `json:"ch_speed_slot_idx"`
	CHSpeedTargetMs  uint32 `json:"ch_speed_target_ms"`
	CHSpeedHits      uint32 `json:"ch_speed_hits"`
	RawPreS1Buf      uint32 `json:"rawpre_s1_buffering"`
	RawPreFlushReq   uint32 `json:"rawpre_flush_req"`
	OGTargetMask     uint32 `json:"og_target_mask"`
	OGActiveMask     uint32 `json:"og_active_mask"`
	OGSzSlot62760    uint32 `json:"og_sz_slot6_2760"`
	OGLiveIsMovie    uint32 `json:"og_live_is_movie"`
	OGLiveArea       uint32 `json:"og_live_area"`
	OGLiveFPS        uint32 `json:"og_live_fps"`
	OGLiveRes        uint32 `json:"og_live_res"`
	OGLiveCodec      uint32 `json:"og_live_codec"`
	NRAWHijackSlot   uint32 `json:"nraw_hijack_slot"`
	NRAWActiveMatch  uint32 `json:"nraw_active_match"`
	NRAWTencHits     uint32 `json:"nraw_tenc_hits"`
	HERawHijackSlot  uint32 `json:"heraw_hijack_slot"`
	HERawTencHits    uint32 `json:"heraw_tenc_hits"`
	OSDZOrderOn      uint32 `json:"osd_zorder_on"`
	OSDEnGuard       uint32 `json:"osd_en_guard"`
	OSDEnMask        uint32 `json:"osd_en_mask"`
	OSDHookHits      uint32 `json:"osd_hook_hits"`
	SwHookEn         uint32 `json:"sw_hook_en"`
	SwChordSwallows  uint32 `json:"sw_chord_swallows"`
}

func decodeSectionHookCtl(sec *LiveCtxSection) {
	b := sec.RawData
	m := rdU32(b, 0x00)
	out := &LiveCtxHookCtl{
		Magic:           m,
		Valid:           m == nknHookCtlMagic,
		LumaHWLevel:     rdU32(b, 0x04),
		CHSpeedMode:     rdU32(b, 0x20),
		CHSpeedSlotIdx:  rdU32(b, 0x24),
		CHSpeedTargetMs: rdU32(b, 0x28),
		CHSpeedHits:     rdU32(b, 0x34),
		RawPreS1Buf:     rdU32(b, 0x38),
		RawPreFlushReq:  rdU32(b, 0x3C),
		OGTargetMask:    rdU32(b, 0x44),
		OGActiveMask:    rdU32(b, 0x48),
		OGSzSlot62760:   rdU32(b, 0x54),
		OGLiveIsMovie:   rdU32(b, 0x60),
		OGLiveArea:      rdU32(b, 0x64),
		OGLiveFPS:       rdU32(b, 0x68),
		OGLiveRes:       rdU32(b, 0x6C),
		OGLiveCodec:     rdU32(b, 0x70),
		NRAWHijackSlot:  rdU32(b, 0x108),
		NRAWActiveMatch: rdU32(b, 0x110),
		NRAWTencHits:    rdU32(b, 0x118),
		SwHookEn:        rdU32(b, 0x164),
		SwChordSwallows: rdU32(b, 0x16C),
		HERawHijackSlot: rdU32(b, 0x17C),
		HERawTencHits:   rdU32(b, 0x184),
		OSDZOrderOn:     rdU32(b, 0x1A4),
		OSDEnGuard:      rdU32(b, 0x1A8),
		OSDEnMask:       rdU32(b, 0x1AC),
		OSDHookHits:     rdU32(b, 0x1B4),
	}
	sec.Decoded = out
	sec.Summary = []string{
		fmt.Sprintf("magic=0x%08x(valid=%v) CH(mode=%d slot=%d target=%dms hits=%d) RAWPRE(s1=%d flush=%d)",
			out.Magic, out.Valid, out.CHSpeedMode, out.CHSpeedSlotIdx, out.CHSpeedTargetMs, out.CHSpeedHits, out.RawPreS1Buf, out.RawPreFlushReq),
		fmt.Sprintf("OG(tgt=0x%x act=0x%x s6_2760=%d movie=%d area=%d res=%d fps=%d codec=%d) NRAW(slot=%d match=%d hits=%d)",
			out.OGTargetMask, out.OGActiveMask, out.OGSzSlot62760, out.OGLiveIsMovie, out.OGLiveArea, out.OGLiveRes, out.OGLiveFPS, out.OGLiveCodec,
			out.NRAWHijackSlot, out.NRAWActiveMatch, out.NRAWTencHits),
		fmt.Sprintf("HERAW(slot=%d hits=%d) OSD_HW(zord=%d en_g=%d mask=0x%x hits=%d) SW(en=%d chords=%d)",
			out.HERawHijackSlot, out.HERawTencHits, out.OSDZOrderOn, out.OSDEnGuard, out.OSDEnMask, out.OSDHookHits, out.SwHookEn, out.SwChordSwallows),
	}
}

// ---- 0x0003 EXT_CTL (including 6-word ch_tr_ring[16][6] @ +0x1F0 or legacy ch_ring @ +0x1E8) ----

type LiveCtxCHRingEntry struct {
	Index      int      `json:"index"`
	ShotIdx    uint32   `json:"shot_idx"`
	CurMs      uint32   `json:"cur_ms"`
	DtUs       uint32   `json:"dt_us"`
	VDAccum    int32    `json:"vd_accum"`
	Flags      uint32   `json:"flags,omitempty"`
	X24        uint32   `json:"x24,omitempty"`
	X26        uint32   `json:"x26,omitempty"`
	AC69       uint32   `json:"ac69,omitempty"`
	BFMask     uint32   `json:"bf_mask,omitempty"`
	LeadPadUs  uint32   `json:"lead_pad_us,omitempty"`
	AFCUs      uint32   `json:"afc_us,omitempty"`
	PrepUs     uint32   `json:"prep_us,omitempty"`
	SchedUs    uint32   `json:"sched_us,omitempty"`
	SinceExpUs uint32   `json:"since_exp_us,omitempty"`
	SRODoneUs  uint32   `json:"sro_done_us,omitempty"`
	FireLatUs  uint32   `json:"fire_lat_us,omitempty"`
	ExpDtUs    uint32   `json:"exp_dt_us,omitempty"`
	Cnt0       uint32   `json:"cnt0,omitempty"`
	FEQ        uint32   `json:"fe_q,omitempty"`
	ParSkips   uint32   `json:"par_skips,omitempty"`
	AFCMs      uint32   `json:"afc_ms,omitempty"`
	RawWords   []uint32 `json:"raw_words"`
}

type LiveCtxExtCtl struct {
	Magic            uint32               `json:"magic"`
	Valid            bool                 `json:"valid"`
	PvidMode         uint32               `json:"pvid_mode"`
	PvidHits         uint32               `json:"pvid_hits"`
	WavActive        uint32               `json:"wav_active"`
	WavHits          uint32               `json:"wav_hits"`
	HEIFMode         uint32               `json:"heif_mode"`
	HEIFHits         uint32               `json:"heif_hits"`
	HEIFRiccHits     uint32               `json:"heif_ricc_hits"`
	HEIFHsfcFB       uint32               `json:"heif_hsfc_fallbacks"`
	VLogActive       uint32               `json:"vlog_active"`
	VLogMode         uint32               `json:"vlog_mode"`
	CHTargetUs       uint32               `json:"ch_target_us"`
	CHTickKHz        uint32               `json:"ch_tick_khz"`
	CHLastLVUs       uint32               `json:"ch_last_lv_us"`
	CHStockSlotMs    uint32               `json:"ch_stock_slot_ms"`
	CHLastShot       uint32               `json:"ch_pll_last_shot"`
	CHThrottled      uint32               `json:"ch_throttled"`
	CHVDAccum        int32                `json:"ch_vd_accum"`
	OSDNikonSup      uint32               `json:"osd_nikon_suppress"`
	OSDStopHits      uint32               `json:"osd_stop_hits"`
	CHCurMsApplied   uint32               `json:"ch_cur_ms_applied"`
	CHVDParitySkips  uint32               `json:"ch_vd_parity_skips"`
	RawPreBlkHits    uint32               `json:"rawpre_blk_hits"`
	OGSeedHits       uint32               `json:"og_seed_hits"`
	CHTrWr           uint32               `json:"ch_tr_wr,omitempty"`
	CHTrRd           uint32               `json:"ch_tr_rd,omitempty"`
	CHLastW21Sp34    uint32               `json:"ch_last_w21_sp34,omitempty"`
	CHPrevB498       uint32               `json:"ch_prev_b498,omitempty"`
	CHPrevA870       uint32               `json:"ch_prev_a870,omitempty"`
	OGPendingReenter uint32               `json:"og_pending_reenter,omitempty"`
	CHRingStride     int                  `json:"ch_ring_stride,omitempty"`
	CHRing           []LiveCtxCHRingEntry `json:"ch_ring,omitempty"`
}

func decodeSectionExtCtl(sec *LiveCtxSection) {
	b := sec.RawData
	m := rdU32(b, 0x00)
	out := &LiveCtxExtCtl{
		Magic:           m,
		Valid:           m == nknExtCtlMagic,
		PvidMode:        rdU32(b, 0x04),
		PvidHits:        rdU32(b, 0x14),
		WavActive:       rdU32(b, 0x18),
		WavHits:         rdU32(b, 0x24),
		HEIFMode:        rdU32(b, 0x28),
		HEIFHits:        rdU32(b, 0x2C),
		HEIFRiccHits:    rdU32(b, 0x30),
		HEIFHsfcFB:      rdU32(b, 0x34),
		VLogActive:      rdU32(b, 0x40),
		VLogMode:        rdU32(b, 0x44),
		CHTargetUs:      rdU32(b, 0x98),
		CHTickKHz:       rdU32(b, 0x9C),
		CHLastLVUs:      rdU32(b, 0xA4),
		CHStockSlotMs:   rdU32(b, 0xA8),
		CHLastShot:      rdU32(b, 0xAC),
		CHThrottled:     rdU32(b, 0x1C8),
		CHVDAccum:       rdS32(b, 0x1CC),
		OSDNikonSup:     rdU32(b, 0x1D0),
		OSDStopHits:     rdU32(b, 0x1D4),
		CHCurMsApplied:  rdU32(b, 0x1D8),
		CHVDParitySkips: rdU32(b, 0x1DC),
		RawPreBlkHits:   rdU32(b, 0x1E0),
		OGSeedHits:      rdU32(b, 0x1E4),
	}

	isV2Ring := len(b) >= extCtlV2MinLen
	if isV2Ring {
		out.CHTrWr = rdU32(b, 0x1E8)
		out.CHTrRd = rdU32(b, 0x1EC)
		out.CHLastW21Sp34 = rdU32(b, 0x370)
		out.CHPrevB498 = rdU32(b, 0x374)
		out.CHPrevA870 = rdU32(b, 0x378)
		out.OGPendingReenter = rdU32(b, 0x37C)
		out.CHRingStride = 24
		for i := 0; i < 16; i++ {
			off := extCtlV2RingOff + i*24
			words := []uint32{
				rdU32(b, off+0), rdU32(b, off+4), rdU32(b, off+8),
				rdU32(b, off+12), rdU32(b, off+16), rdU32(b, off+20),
			}
			if (words[0] | words[1] | words[2] | words[3] | words[4] | words[5]) == 0 {
				continue
			}
			w0, w1, w2, w3, w4, w5 := words[0], words[1], words[2], words[3], words[4], words[5]
			out.CHRing = append(out.CHRing, LiveCtxCHRingEntry{
				Index:      i,
				ShotIdx:    w0 & 0xFF,
				X24:        (w0 >> 8) & 0xF,
				CurMs:      (w0 >> 12) & 0xFF,
				AC69:       (w0 >> 20) & 1,
				BFMask:     (w0 >> 21) & 7,
				X26:        (w0 >> 24) & 0xFF,
				LeadPadUs:  w1 & 0xFFFF,
				AFCUs:      (w1 >> 16) & 0xFFFF,
				PrepUs:     w2 & 0xFFFF,
				SchedUs:    (w2 >> 16) & 0xFFFF,
				SinceExpUs: w3 & 0xFFFF,
				SRODoneUs:  (w3 >> 16) & 0xFFFF,
				FireLatUs:  w4 & 0xFFFF,
				ExpDtUs:    (w4 >> 16) & 0xFFFF,
				DtUs:       (w4 >> 16) & 0xFFFF,
				Cnt0:       w5 & 0xFF,
				FEQ:        (w5 >> 8) & 0xF,
				ParSkips:   (w5 >> 12) & 0xFFF,
				AFCMs:      (w5 >> 24) & 0xFF,
				RawWords:   words,
			})
		}
	} else if len(b) > extCtlCHRingOff {
		rem := len(b) - extCtlCHRingOff
		stride := 16
		if rem >= 16*32 && rem <= 16*32+64 {
			stride = 32
		} else if rem >= 16*24 && rem < 16*32 {
			stride = 24
		}
		out.CHRingStride = stride
		for i := 0; i < 16; i++ {
			off := extCtlCHRingOff + i*stride
			if off+stride > len(b) {
				break
			}
			nw := stride / 4
			words := make([]uint32, nw)
			allZero := true
			for w := 0; w < nw; w++ {
				words[w] = rdU32(b, off+w*4)
				if words[w] != 0 {
					allZero = false
				}
			}
			if allZero {
				continue
			}
			ent := LiveCtxCHRingEntry{
				Index:    i,
				ShotIdx:  words[0] & 0xFFFF,
				CurMs:    words[0] >> 16,
				DtUs:     words[1],
				VDAccum:  int32(words[2]),
				RawWords: words,
			}
			if nw >= 4 {
				ent.Flags = words[3]
			}
			out.CHRing = append(out.CHRing, ent)
		}
	}

	sec.Decoded = out
	sec.Summary = []string{
		fmt.Sprintf("magic=0x%08x(valid=%v) CH_PLL(target=%dus lv=%dus cur_ms=%d stock=%dms last_shot=%d thr=%d vd_acc=%+d par_skips=%d)",
			out.Magic, out.Valid, out.CHTargetUs, out.CHLastLVUs, out.CHCurMsApplied, out.CHStockSlotMs,
			out.CHLastShot, out.CHThrottled, out.CHVDAccum, out.CHVDParitySkips),
		fmt.Sprintf("HEIF(mode=%d hits=%d ricc=%d hsfc_fb=%d) VLOG(act=%d mode=%d) PVID(mode=%d hits=%d) WAV(act=%d hits=%d)",
			out.HEIFMode, out.HEIFHits, out.HEIFRiccHits, out.HEIFHsfcFB, out.VLogActive, out.VLogMode,
			out.PvidMode, out.PvidHits, out.WavActive, out.WavHits),
		fmt.Sprintf("OSD(sup=0x%x stop_hits=%d) rawpre_blk=%d og_seed=%d og_pend=%d ch_tr=(wr=%d rd=%d) ch_ring_populated=%d/16 (stride=%dB)",
			out.OSDNikonSup, out.OSDStopHits, out.RawPreBlkHits, out.OGSeedHits, out.OGPendingReenter,
			out.CHTrWr, out.CHTrRd, len(out.CHRing), out.CHRingStride),
	}
	for _, e := range out.CHRing {
		if isV2Ring {
			sec.Summary = append(sec.Summary, fmt.Sprintf("  ch_ring[%2d]: shot=%d x24=%d x26=%d cur=%dms ac69=%d bf=0x%x f52=%dus afc=%dus prep=%dus sched=%dus exp_dt=%dus fire=%dus cnt0=%d fe_q=%d par=%d",
				e.Index, e.ShotIdx, e.X24, e.X26, e.CurMs, e.AC69, e.BFMask, e.LeadPadUs, e.AFCUs,
				e.PrepUs, e.SchedUs, e.ExpDtUs, e.FireLatUs, e.Cnt0, e.FEQ, e.ParSkips))
		} else {
			sec.Summary = append(sec.Summary, fmt.Sprintf("  ch_ring[%2d]: shot=%d cur_ms=%d w1=%d(0x%x) w2=%+d flags=0x%x",
				e.Index, e.ShotIdx, e.CurMs, e.DtUs, e.DtUs, e.VDAccum, e.Flags))
		}
	}
}

// ---- 0x0004 CMOS_CTL ----

type LiveCtxCMOSCtl struct {
	Magic         uint32    `json:"magic"`
	Valid         bool      `json:"valid"`
	BHMode        uint32    `json:"bh_mode"`
	AltMode       uint32    `json:"alt_mode"`
	AltStillIdx   uint32    `json:"alt_still_idx"`
	AltPairSeq    uint32    `json:"alt_pair_seq"`
	AltAELocked   uint32    `json:"alt_ae_locked"`
	PPCHits       uint32    `json:"ppc_hits"`
	BHBypassHits  uint32    `json:"bh_bypass_hits"`
	AltStillFlips uint32    `json:"alt_still_flips"`
	AltVideoFlips uint32    `json:"alt_video_flips"`
	AltExifTags   uint32    `json:"alt_exif_tags"`
	CRAHits       uint32    `json:"cra_hits"`
	LastStockPPC  [4]uint32 `json:"last_stock_ppc"`
	LastStockCRA  [4]uint16 `json:"last_stock_cra"`
	SPairActive   uint32    `json:"s_pair_active"`
	SPairStarted  uint32    `json:"s_pair_pairs_started"`
	SHPPCApplied  uint32    `json:"sh_ppc_applied"`
	WBCompHits    uint32    `json:"wb_comp_hits"`
}

func decodeSectionCMOSCtl(sec *LiveCtxSection) {
	b := sec.RawData
	m := rdU32(b, 0x00)
	out := &LiveCtxCMOSCtl{
		Magic:         m,
		Valid:         m == nknCMOSCtlMagic,
		BHMode:        rdU32(b, 0x04),
		AltMode:       rdU32(b, 0x08),
		AltStillIdx:   rdU32(b, 0x0C),
		AltPairSeq:    rdU32(b, 0x10),
		AltAELocked:   rdU32(b, 0x14),
		PPCHits:       rdU32(b, 0x28),
		BHBypassHits:  rdU32(b, 0x30),
		AltStillFlips: rdU32(b, 0x34),
		AltVideoFlips: rdU32(b, 0x38),
		AltExifTags:   rdU32(b, 0x3C),
		CRAHits:       rdU32(b, 0x350),
		LastStockPPC:  [4]uint32{rdU32(b, 0x358), rdU32(b, 0x35C), rdU32(b, 0x360), rdU32(b, 0x364)},
		LastStockCRA:  [4]uint16{rdU16(b, 0x368), rdU16(b, 0x36A), rdU16(b, 0x36C), rdU16(b, 0x36E)},
		SPairActive:   rdU32(b, 0x378),
		SPairStarted:  rdU32(b, 0x384),
		SHPPCApplied:  rdU32(b, 0x3B0),
		WBCompHits:    rdU32(b, 0x3B4),
	}
	sec.Decoded = out
	sec.Summary = []string{
		fmt.Sprintf("magic=0x%08x(valid=%v) bh=%d alt=%d pair_seq=%d ae_lock=%d spair=%d(%d)",
			out.Magic, out.Valid, out.BHMode, out.AltMode, out.AltPairSeq, out.AltAELocked, out.SPairActive, out.SPairStarted),
		fmt.Sprintf("hits: ppc=%d cra=%d byp=%d wb_comp=%d alt_s=%d alt_v=%d exif=%d sh_ppc_applied=%d",
			out.PPCHits, out.CRAHits, out.BHBypassHits, out.WBCompHits, out.AltStillFlips, out.AltVideoFlips, out.AltExifTags, out.SHPPCApplied),
		fmt.Sprintf("last_stock_ppc=[0x%x,0x%x,0x%x,0x%x] last_stock_cra=[0x%x,0x%x,0x%x,0x%x]",
			out.LastStockPPC[0], out.LastStockPPC[1], out.LastStockPPC[2], out.LastStockPPC[3],
			out.LastStockCRA[0], out.LastStockCRA[1], out.LastStockCRA[2], out.LastStockCRA[3]),
	}
}

// ---- 0x0005 NKNMOD_STATE ----

type LiveCtxModState struct {
	Initialized     uint32 `json:"initialized"`
	OSDOpen         uint32 `json:"osd_open"`
	HUDBarMode      uint32 `json:"hud_bar_mode"`
	ActiveTab       uint32 `json:"active_tab"`
	Cursor          uint32 `json:"cursor"`
	PPCUnityOn      uint32 `json:"ppc_unity_on"`
	DGOMode         uint32 `json:"dgo_mode"`
	LogDumps        uint32 `json:"log_dumps"`
	LoopTicks       uint32 `json:"loop_ticks"`
	OSDDraws        uint32 `json:"osd_draws"`
	ExitReason      uint32 `json:"exit_reason"`
	Disp1SkippedBS3 uint32 `json:"disp1_skipped_bs3"`
}

func decodeSectionNKNModState(sec *LiveCtxSection) {
	b := sec.RawData
	// If payload starts with hook_ctl ("HCTL"), root fields begin at +0x1C8; else +0x00.
	base := 0
	if len(b) >= 0x2B8 && rdU32(b, 0x00) == nknHookCtlMagic {
		base = 0x1C8
	}
	if len(b) >= base+0xF0 {
		out := &LiveCtxModState{
			Initialized:     rdU32(b, base+0x00),
			OSDOpen:         rdU32(b, base+0x04),
			HUDBarMode:      rdU32(b, base+0x08),
			ActiveTab:       rdU32(b, base+0x10),
			Cursor:          rdU32(b, base+0x14),
			PPCUnityOn:      rdU32(b, base+0x2C),
			DGOMode:         rdU32(b, base+0x54),
			LogDumps:        rdU32(b, base+0xD8),
			LoopTicks:       rdU32(b, base+0xE0),
			OSDDraws:        rdU32(b, base+0xE4),
			ExitReason:      rdU32(b, base+0xE8),
			Disp1SkippedBS3: rdU32(b, base+0xEC),
		}
		sec.Decoded = out
		sec.Summary = []string{
			fmt.Sprintf("init=%d osd_open=%d tab=%d cur=%d ticks=%d osd_draws=%d log_dumps=%d ppc_unity=%d dgo=%d exit=%d bs3_skip=%d",
				out.Initialized, out.OSDOpen, out.ActiveTab, out.Cursor, out.LoopTicks, out.OSDDraws,
				out.LogDumps, out.PPCUnityOn, out.DGOMode, out.ExitReason, out.Disp1SkippedBS3),
		}
		return
	}
	sec.Summary = []string{fmt.Sprintf("nknmod_state %d B head=%s", len(b), previewHex(b, 32))}
}

// ---- 0x0006 PROBE_MBOX ----

func decodeSectionProbeMbox(sec *LiveCtxSection) {
	hdr, err := DecodeProbeMailboxHeader(sec.RawData)
	if err != nil {
		sec.DecodeWarn = err.Error()
		sec.Summary = []string{err.Error()}
		return
	}
	sec.Decoded = hdr
	sec.Summary = []string{
		fmt.Sprintf("magic=0x%016x abi=v%d ovl=%s(state=0x%x) hb=%d faults=%d last_load_err=%d",
			hdr.Magic, hdr.ABIVersion, OverlayIDName(hdr.OvlActiveID), hdr.OvlState, hdr.FWHeartbeat, hdr.FaultCount, hdr.LastLoadErr),
		fmt.Sprintf("spi8(vd=%d ovr=%d sniff=%d inj=%d rst=%d) nkdl(gen=%d cfg=0x%x) last_cmd=%d st=%s",
			hdr.VDSeq, hdr.ActiveOverrides, hdr.Spi8SniffTotal, hdr.Spi8InjectTotal, hdr.Spi8RestoreTotal,
			hdr.NKDLBootGen, hdr.CfgFlags, hdr.Cmd, ProbeStatusName(hdr.Status)),
	}
	if hdr.FaultCount > 0 {
		sec.Alerts = append(sec.Alerts, fmt.Sprintf("probe trapped %d EL1 fault(s) (last ESR=0x%016x FAR=0x%016x)",
			hdr.FaultCount, hdr.FaultESR, hdr.FaultFAR))
	}
}

// ---- 0x0007 NKDL_RING ----

func decodeSectionNKDL(sec *LiveCtxSection) {
	rep, err := DecodeNKDLImage(sec.RawData)
	if err != nil {
		sec.DecodeWarn = err.Error()
		sec.Summary = []string{err.Error()}
		return
	}
	rep.Source = "NKLC_TLV_0x0007"
	sec.Decoded = rep
	sec.Summary = []string{
		fmt.Sprintf("NKDL v%d boot=%d resume=%d used=%d/%dB evt_total=%d decoded=%d records=%d",
			rep.Header.Version, rep.Header.BootGen, rep.Header.ResumeGen, rep.UsedBytes,
			rep.Header.DataSize, rep.Header.EvtTotal, rep.DecodedTotal, len(rep.Events)),
	}
}

// ---- 0x0008 NKCR_RING ----

// DecodeCrashRingCompat decodes either a full 8256 B NKCR ring or a compact
// NKLC-embedded NKCR payload (64 B header with wr_seq==0 and zero slots).
func DecodeCrashRingCompat(raw []byte) (*CrashRingReport, error) {
	if len(raw) == int(NKCRHdrSize) {
		le := binary.LittleEndian
		magic := le.Uint32(raw[0x00:0x04])
		ver := le.Uint16(raw[0x04:0x06])
		hdrSz := le.Uint16(raw[0x06:0x08])
		recSz := le.Uint32(raw[0x08:0x0C])
		capN := le.Uint32(raw[0x0C:0x10])
		wrSeq := le.Uint32(raw[0x10:0x14])
		if magic == NKCRMagic && ver == NKCRVersion && hdrSz >= uint16(NKCRHdrSize) &&
			recSz == NKCRRecSize && wrSeq == 0 {
			lastELR := le.Uint64(raw[0x18:0x20])
			lastESR := le.Uint64(raw[0x20:0x28])
			lastFAR := le.Uint64(raw[0x28:0x30])
			return &CrashRingReport{
				CapturedAt: time.Now().UTC().Format(time.RFC3339),
				Header: CrashRingHeader{
					Magic:        magic,
					Version:      ver,
					HdrSize:      hdrSz,
					RecSize:      recSz,
					Capacity:     capN,
					WrSeq:        0,
					TotalCrashes: 0,
					TickKHz:      le.Uint32(raw[0x14:0x18]),
					LastELR:      lastELR,
					LastELRHex:   fmt.Sprintf("0x%016x", lastELR),
					LastESR:      lastESR,
					LastESRHex:   fmt.Sprintf("0x%016x", lastESR),
					LastFAR:      lastFAR,
					LastFARHex:   fmt.Sprintf("0x%016x", lastFAR),
					LastCNTPCT:   le.Uint64(raw[0x30:0x38]),
					Reserved:     [2]uint32{le.Uint32(raw[0x38:0x3C]), le.Uint32(raw[0x3C:0x40])},
				},
				Records:  []CrashRecord{},
				RawBytes: append([]byte(nil), raw...),
			}, nil
		}
	}
	return DecodeCrashRing(raw)
}

func decodeSectionNKCR(sec *LiveCtxSection) {
	rep, err := DecodeCrashRingCompat(sec.RawData)
	if err != nil {
		sec.DecodeWarn = err.Error()
		sec.Summary = []string{err.Error()}
		return
	}
	rep.Source = "NKLC_TLV_0x0008"
	sec.Decoded = rep
	sec.Summary = []string{
		fmt.Sprintf("NKCR v%d crashes=%d valid=%d corrupt=%d last_elr=%s last_esr=%s",
			rep.Header.Version, rep.Header.TotalCrashes, rep.ValidCount, rep.CorruptCount,
			rep.Header.LastELRHex, rep.Header.LastESRHex),
	}
	if rep.Header.TotalCrashes > 0 || rep.ValidCount > 0 {
		sec.Alerts = append(sec.Alerts, fmt.Sprintf("%d EL1 crash(es) recorded (last ELR=%s ESR=%s)",
			rep.Header.TotalCrashes, rep.Header.LastELRHex, rep.Header.LastESRHex))
	}
}

// ---- 0x0009 RTOS_GLOBALS (15 named logical groups across 16 subblocks) ----

func normZ8AliasVA(va uint64) uint64 {
	if va >= 0x0000000E00000000 && va < 0x0000000F00000000 {
		return va - z8AliasVADelta
	}
	return va
}

func resolveRTOSSubName(subID uint16, va uint64, zeroBased bool) string {
	// Cross-check canonical Z 8 v3.12 VAs (accepting both 0x0A and 0x0E aliases).
	va0a := normZ8AliasVA(va)
	switch {
	case va0a == 0x0a0320169c:
		return "SWITCH_STATE"
	case va0a == 0x0a03417b40:
		return "BOOT_SHUTDOWN"
	case va0a >= 0x0a03bd0600 && va0a <= 0x0a03bd0620:
		return "RELEASE_FSM"
	case va0a >= 0x0a03e1be80 && va0a <= 0x0a03e1c070:
		return "LV_TIMING"
	case va0a == SensorCtxVA:
		return "SENSOR_CTX"
	case va0a == SensorShadowVA:
		return "SENSOR_SH"
	case va0a == 0x0a0496f428 || va0a == 0x0a04970000 || va0a == Reg0084StagingVA:
		return "REG0084_BLK"
	case va0a == AppLiveVA || va0a == AppSavedVA:
		return "APP_REQ"
	case va0a == 0x0a03bc21c0 || va0a == 0x0a03bc21d8:
		return "VIDEO_CAPST_PTRS"
	case va0a == 0x0a03bc4300 || va0a == 0x0a03bc433e || va0a == 0x0a03bc4350:
		return "CAPST_GLOBAL"
	case va0a == LvRawSlotsVA:
		return "LVRAW_RING"
	case va0a == 0x0a047da600 || va0a == LvRawTypedLenVA:
		return "LVRAW_META"
	case va0a == 0x0a048225b0 || va0a == 0x0a04822b00:
		return "MEDIA_SLOTS"
	case va0a == 0x0a04822af0 || va0a == 0x0a04822af8:
		return "MEDIA_SLOTS_PTR"
	case va0a == 0x0a02800180:
		return "EXC_MMU_TTBR0"
	case va0a == 0x0a04b6bf40:
		return "EXC_MMU"
	case va0a == 0x0a0496ff40:
		return "SLVS_RX_FF40"
	case va0a == 0x0a0297a7c0:
		return "SDES_GEOM"
	case va0a == 0x0a02b0e2a4:
		return "SRO_CNTS"
	case va0a == 0x0a02b06410:
		return "LVREG3_TO"
	case va0a == 0x0a02f20e60:
		return "SHUT_INH"
	case va0a == 0x0a02e70f70:
		return "DISP1_U1_CTX"
	case va0a == 0x0a031c1810:
		return "PRORS_FSM"
	case va0a == 0x0a02f27af0:
		return "TENC_FSM"
	}
	idx := int(subID)
	if !zeroBased {
		idx--
	}
	if idx >= 0 && idx < len(nklcRTOSSubNames) {
		return nklcRTOSSubNames[idx]
	}
	return fmt.Sprintf("RTOS_SUB_%d", subID)
}

func blkOffsetForVA(blk *NKLCMemBlock, targetVA uint64, width uint64) (int, bool) {
	if targetVA >= blk.VA && targetVA+width <= blk.VA+uint64(len(blk.RawData)) {
		return int(targetVA - blk.VA), true
	}
	b0a := normZ8AliasVA(blk.VA)
	t0a := normZ8AliasVA(targetVA)
	if (b0a != blk.VA || t0a != targetVA) && t0a >= b0a && t0a+width <= b0a+uint64(len(blk.RawData)) {
		return int(t0a - b0a), true
	}
	return 0, false
}

func rdAtVA32(blk *NKLCMemBlock, targetVA uint64) (uint32, bool) {
	off, ok := blkOffsetForVA(blk, targetVA, 4)
	if !ok {
		return 0, false
	}
	return rdU32(blk.RawData, off), true
}

func rdAtVA64(blk *NKLCMemBlock, targetVA uint64) (uint64, bool) {
	off, ok := blkOffsetForVA(blk, targetVA, 8)
	if !ok {
		return 0, false
	}
	return rdU64(blk.RawData, off), true
}

func rdAtVA16(blk *NKLCMemBlock, targetVA uint64) (uint16, bool) {
	off, ok := blkOffsetForVA(blk, targetVA, 2)
	if !ok {
		return 0, false
	}
	return rdU16(blk.RawData, off), true
}

func rdAtVA8(blk *NKLCMemBlock, targetVA uint64) (uint8, bool) {
	off, ok := blkOffsetForVA(blk, targetVA, 1)
	if !ok {
		return 0, false
	}
	return blk.RawData[off], true
}

func decodeSectionRTOSGlobals(sec *LiveCtxSection) {
	blocks, warn := parseNKLCMemBlocks(sec.RawData)
	if warn != "" {
		sec.DecodeWarn = warn
	}
	zeroBased := false
	for _, blk := range blocks {
		if blk.SubID == 0 {
			zeroBased = true
			break
		}
	}

	var rxW, rxH, sdesW, sdesH uint16

	for i := range blocks {
		blk := &blocks[i]
		blk.Name = resolveRTOSSubName(blk.SubID, blk.VA, zeroBased)
		d := blk.RawData
		if len(d) == 0 {
			blk.Summary = fmt.Sprintf("(empty; status=%s)", blk.StatusStr)
			continue
		}
		switch blk.Name {
		case "SWITCH_STATE":
			sw0, sw1, sw2 := rdU32(d, 0), rdU32(d, 4), rdU32(d, 8)
			mainOn := (sw0 & 0x200) != 0
			s1 := (sw0 & 0x80000000) != 0
			s2 := (sw0 & 0x40000000) != 0
			blk.Summary = fmt.Sprintf("sw=[0x%08x, 0x%08x, 0x%08x] MAIN_ON=%v S1=%v S2=%v", sw0, sw1, sw2, mainOn, s1, s2)
		case "BOOT_SHUTDOWN":
			bs := rdU32(d, 0x00)
			req := rdU32(d, 0x1C)
			q := rdU32(d, 0x38)
			blk.Summary = fmt.Sprintf("bs_state=%d shut_req=%d shut_q=%d", bs, req, q)
			if bs == 3 {
				sec.Alerts = append(sec.Alerts, "BootShutDown bs_state==3 (SHUTDOWN/clock-gated)")
			}
		case "RELEASE_FSM":
			var parts []string
			if v, ok := rdAtVA32(blk, 0x0a03bd0604); ok {
				parts = append(parts, fmt.Sprintf("s1_mask=0x%x", v))
			}
			if v, ok := rdAtVA32(blk, 0x0a03bd061c); ok {
				parts = append(parts, fmt.Sprintf("fsm=%d", v))
			}
			if v, ok := rdAtVA32(blk, 0x0a03bd0668); ok {
				parts = append(parts, fmt.Sprintf("shots=%d", v))
			}
			if v, ok := rdAtVA32(blk, 0x0a03bd0670); ok {
				parts = append(parts, fmt.Sprintf("max_shots=%d", v))
			}
			if v, ok := rdAtVA32(blk, 0x0a03bd0674); ok {
				parts = append(parts, fmt.Sprintf("rem=%d", v))
			}
			if v, ok := rdAtVA32(blk, 0x0a03bd0684); ok {
				parts = append(parts, fmt.Sprintf("cur_ms=%d", v))
			}
			if len(parts) == 0 {
				parts = append(parts, fmt.Sprintf("w0=0x%08x w1=0x%08x (%dB)", rdU32(d, 0), rdU32(d, 4), len(d)))
			}
			blk.Summary = strings.Join(parts, " ")
		case "LV_TIMING":
			if v, ok := rdAtVA32(blk, 0x0a03e1c06c); ok {
				blk.Summary = fmt.Sprintf("lv_period_us=%d (%.1fHz)", v, safeHz(v))
			} else if len(d) >= 4 {
				v0 := rdU32(d, 0)
				blk.Summary = fmt.Sprintf("lv_period_us=%d (%.1fHz)", v0, safeHz(v0))
			}
		case "SENSOR_CTX", "SENSOR_SH":
			if len(d) >= int(SensorCtxSize) {
				sc := DecodeSensorCtxBytes(blk.VA, d[:SensorCtxSize])
				blk.Decoded = sc
				extra := ""
				if blk.Name == "SENSOR_SH" {
					var ep []string
					if v, ok := rdAtVA32(blk, 0x0a0496f428); ok {
						ep = append(ep, fmt.Sprintf("vd_phase=%d", v))
					}
					if v, ok := rdAtVA64(blk, 0x0a0496f430); ok {
						ep = append(ep, fmt.Sprintf("ram_vd=%d", v))
					}
					if v, ok := rdAtVA8(blk, 0x0a0496f62c); ok {
						ep = append(ep, fmt.Sprintf("dual=%d", v))
					}
					if v, ok := rdAtVA64(blk, SZInfoPtrVA); ok {
						ep = append(ep, fmt.Sprintf("sz_info=0x%016x", v))
					}
					if len(ep) > 0 {
						extra = " " + strings.Join(ep, " ")
					}
				}
				blk.Summary = fmt.Sprintf("mode=%d HMAX=%d VMAX=%d PPC=[0x%x,0x%x,0x%x,0x%x] phase=%d%s",
					sc.ModeID, sc.HMAX, sc.VMAX, sc.PPC[0], sc.PPC[1], sc.PPC[2], sc.PPC[3], sc.Phase, extra)
			} else {
				blk.Summary = fmt.Sprintf("short sensor block (%dB < %dB)", len(d), SensorCtxSize)
			}
		case "REG0084_BLK":
			var parts []string
			if v, ok := rdAtVA64(blk, 0x0a0496f430); ok {
				parts = append(parts, fmt.Sprintf("ram_vd=%d", v))
			}
			if v, ok := rdAtVA64(blk, SZInfoPtrVA); ok {
				parts = append(parts, fmt.Sprintf("sz_info=0x%016x", v))
			}
			if r84, ok := rdAtVA8(blk, Reg0084StagingVA); ok {
				parts = append(parts, fmt.Sprintf("reg0084=0x%02x(%s)", r84, DescribeReg0084(r84)))
			} else if len(d) >= 1 {
				parts = append(parts, fmt.Sprintf("b0=0x%02x (%dB)", d[0], len(d)))
			}
			blk.Summary = strings.Join(parts, " ")
		case "APP_REQ":
			if len(d) >= 0x38 {
				priSv := RationalPair{Scale: rdU32(d, 0x08), Val: rdU32(d, 0x0C)}
				priTv := RationalPair{Scale: rdU32(d, 0x10), Val: rdU32(d, 0x14)}
				secSv := RationalPair{Scale: rdU32(d, 0x28), Val: rdU32(d, 0x2C)}
				secTv := RationalPair{Scale: rdU32(d, 0x30), Val: rdU32(d, 0x34)}
				blk.Summary = fmt.Sprintf("PriSv=(%d,%d) PriTv=(%d,%d) SecSv=(%d,%d) SecTv=(%d,%d)",
					priSv.Scale, priSv.Val, priTv.Scale, priTv.Val, secSv.Scale, secSv.Val, secTv.Scale, secTv.Val)
			} else {
				blk.Summary = fmt.Sprintf("%dB head=%s", len(d), previewHex(d, 16))
			}
		case "VIDEO_CAPST_PTRS":
			if vreq, ok := rdAtVA64(blk, 0x0a03bc21d8); ok {
				blk.Summary = fmt.Sprintf("vreq_ptr(+0x18)=0x%016x p0=0x%016x p1=0x%016x",
					vreq, rdU64(d, 0), rdU64(d, 8))
			} else {
				var ptrs []string
				for o := 0; o+8 <= len(d) && len(ptrs) < 6; o += 8 {
					ptrs = append(ptrs, fmt.Sprintf("p[%d]=0x%016x", o/8, rdU64(d, o)))
				}
				blk.Summary = strings.Join(ptrs, " ")
			}
		case "CAPST_GLOBAL":
			var parts []string
			if b3e, ok := rdAtVA16(blk, 0x0a03bc433e); ok {
				parts = append(parts, fmt.Sprintf("busy_433e=0x%04x", b3e))
			}
			if dp, ok := rdAtVA64(blk, 0x0a03bc4350); ok {
				parts = append(parts, fmt.Sprintf("capst_desc_ptr=0x%016x", dp))
			}
			if len(parts) == 0 {
				parts = append(parts, fmt.Sprintf("%dB w0=0x%08x w1=0x%08x", len(d), rdU32(d, 0), rdU32(d, 4)))
			}
			blk.Summary = strings.Join(parts, " ")
		case "LVRAW_RING":
			active := 0
			for s := 0; s*int(LvRawSlotStride)+8 <= len(d); s++ {
				if rdU64(d, s*int(LvRawSlotStride)) != 0 {
					active++
				}
			}
			blk.Summary = fmt.Sprintf("slots_active=%d/%d (%dB)", active, len(d)/int(LvRawSlotStride), len(d))
		case "LVRAW_META":
			if tl, ok := rdAtVA32(blk, LvRawTypedLenVA); ok {
				bp, _ := rdAtVA64(blk, LvRawTypedLenVA+4)
				blk.Summary = fmt.Sprintf("typed_len=%d backing_ptr=0x%016x", tl, bp)
			} else {
				blk.Summary = fmt.Sprintf("typed_len=%d backing_ptr=0x%016x", rdU32(d, 0), rdU64(d, 4))
			}
		case "MEDIA_SLOTS":
			if fl, ok := rdAtVA32(blk, 0x0a048225b8); ok {
				blk.Summary = fmt.Sprintf("init_flag(+0x08)=0x%08x w0=0x%08x (%dB)", fl, rdU32(d, 0), len(d))
			} else {
				blk.Summary = fmt.Sprintf("%dB w0=0x%08x w1=0x%08x", len(d), rdU32(d, 0), rdU32(d, 4))
			}
		case "MEDIA_SLOTS_PTR":
			if mp, ok := rdAtVA64(blk, 0x0a04822af8); ok {
				blk.Summary = fmt.Sprintf("media_slots_ptr=0x%016x", mp)
			} else {
				blk.Summary = fmt.Sprintf("media_slots_ptr=0x%016x", rdU64(d, 0))
			}
		case "EXC_MMU_TTBR0":
			blk.Summary = fmt.Sprintf("ttbr0_anchor=[0x%016x, 0x%016x]", rdU64(d, 0), rdU64(d, 8))
		case "EXC_MMU", "EXC_MMU_HEADS":
			blk.Summary = fmt.Sprintf("sync_head=0x%016x serror_head=0x%016x", rdU64(d, 0), rdU64(d, 24))
		case "SLVS_RX_FF40":
			obL := rdU16(d, 0x00)
			obV := rdU16(d, 0x02)
			rxW = rdU16(d, 0x04)
			rxH = rdU16(d, 0x06)
			blk.Summary = fmt.Sprintf("OB=(%d,%d) RX=%dx%d", obL, obV, rxW, rxH)
		case "SDES_GEOM":
			sdesH = rdU16(d, 0x02)
			sdesW = rdU16(d, 0x06)
			blk.Summary = fmt.Sprintf("SDES=%dx%d (tag=%d)", sdesW, sdesH, rdU16(d, 0x08))
		case "SRO_CNTS":
			vd := rdU32(d, 0x00) & 0xFFFF
			sof := rdU32(d, 0x08) & 0xFFFF
			eof := rdU32(d, 0x0C) & 0xFFFF
			blk.Summary = fmt.Sprintf("vd=%d sof=%d eof=%d", vd, sof, eof)
		case "LVREG3_TO":
			to25 := rdU32(d, 0x94) & 0xFFFF
			to31 := rdU32(d, 0xC4) & 0xFFFF
			to2b := rdU32(d, 0xAC) & 0xFFFF
			blk.Summary = fmt.Sprintf("to25=%d to31=%d to2b=%d", to25, to31, to2b)
			if to25 > 0 || to31 > 0 || to2b > 0 {
				sec.Alerts = append(sec.Alerts, fmt.Sprintf("LVREG3 timeout counters nonzero: to25=%d to31=%d to2b=%d", to25, to31, to2b))
			}
		case "SHUT_INH":
			inh68 := rdU32(d, 0x08)
			inh6c := rdU32(d, 0x0C)
			blk.Summary = fmt.Sprintf("inh68=0x%08x inh6c=0x%08x flg=0x%08x", inh68, inh6c, rdU32(d, 0x10))
		case "DISP1_U1_CTX":
			bufW := rdU16(d, 0x1C)
			y0 := rdU16(d, 0x26)
			y1 := rdU16(d, 0x2A)
			dx := rdU16(d, 0x2C)
			dy := rdU16(d, 0x2E)
			panW := rdU16(d, 0x42)
			panH := rdU16(d, 0x44)
			blk.Summary = fmt.Sprintf("bufW=%d srcY=%d..%d dst=(%d,%d) panel=%dx%d", bufW, y0, y1, dx, dy, panW, panH)
		case "PRORS_FSM":
			blk.Summary = fmt.Sprintf("w0=0x%08x state=%d", rdU32(d, 0x00), rdU32(d, 0x08))
		case "TENC_FSM":
			blk.Summary = fmt.Sprintf("w0=0x%08x w1=0x%08x state=%d", rdU32(d, 0x00), rdU32(d, 0x04), rdU32(d, 0x08))
		default:
			blk.Summary = fmt.Sprintf("%dB w0=0x%08x w1=0x%08x", len(d), rdU32(d, 0), rdU32(d, 4))
		}
	}

	if rxH > 0 && sdesH > 0 && rxH < sdesH {
		sec.Alerts = append(sec.Alerts, fmt.Sprintf("RX_H < SDES_H MISMATCH: SLVS_RX=%dx%d < SDES=%dx%d (SRO EOF stall / LV freeze!)", rxW, rxH, sdesW, sdesH))
	}

	sec.SubBlocks = blocks
	sec.Summary = append(sec.Summary, fmt.Sprintf("%d RTOS subblock(s):", len(blocks)))
	for _, blk := range blocks {
		sec.Summary = append(sec.Summary, fmt.Sprintf("  [%2d] %-17s @ %s (%4dB, %s): %s",
			blk.SubID, blk.Name, blk.VAHex, blk.Len, blk.StatusStr, blk.Summary))
	}
}

func safeHz(us uint32) float64 {
	if us == 0 {
		return 0
	}
	return 1e6 / float64(us)
}

// ---- 0x000A PPCSLV ----

type LiveCtxPPCSLV struct {
	Word00     uint32 `json:"word_00"`
	Word04     uint32 `json:"word_04"`
	Word08     uint32 `json:"word_08"`
	Word60     uint32 `json:"word_60"`
	Word60Hex  string `json:"word_60_hex"`
	Ch0Bank    uint8  `json:"ch0_bank"`
	Ch1Bank    uint8  `json:"ch1_bank"`
	HWErr      bool   `json:"hw_err"`
	Healthy    bool   `json:"healthy"`
	NonZeroCnt int    `json:"nonzero_u32_count"`
}

func isHealthyPPCSLVBankWord(w60 uint32) bool {
	return w60 == ppcslvBank0Word || w60 == ppcslvBank1Word || w60 == ppcslvBank2Word
}

func decodePPCSLVBytes(b []byte) *LiveCtxPPCSLV {
	w60 := rdU32(b, 0x60)
	nz := 0
	for o := 0; o+4 <= len(b); o += 4 {
		if rdU32(b, o) != 0 {
			nz++
		}
	}
	return &LiveCtxPPCSLV{
		Word00:     rdU32(b, 0x00),
		Word04:     rdU32(b, 0x04),
		Word08:     rdU32(b, 0x08),
		Word60:     w60,
		Word60Hex:  fmt.Sprintf("0x%08x", w60),
		Ch0Bank:    uint8((w60 >> 8) & 0xFF),
		Ch1Bank:    uint8((w60 >> 24) & 0xFF),
		HWErr:      false,
		Healthy:    len(b) >= 0x64 && isHealthyPPCSLVBankWord(w60),
		NonZeroCnt: nz,
	}
}

func formatPPCSLVState(p *LiveCtxPPCSLV) string {
	if p.Healthy {
		return fmt.Sprintf("OK SRO_DMA_BANK ch0=0x%02x ch1=0x%02x", p.Ch0Bank, p.Ch1Bank)
	}
	if p.Word60 == 0 {
		return "IDLE (0x00000000)"
	}
	return fmt.Sprintf("SRO_DMA ch0=0x%02x ch1=0x%02x", p.Ch0Bank, p.Ch1Bank)
}

func decodeSectionPPCSLV(sec *LiveCtxSection) {
	if sec.Flags&NKLCTLVFlagSubblocks != 0 {
		blocks, warn := parseNKLCMemBlocks(sec.RawData)
		if warn != "" {
			sec.DecodeWarn = warn
		}
		subNames := [...]string{"PPCSLV", "SRO_CB0", "SRO_CB1"}
		var primary *LiveCtxPPCSLV
		for i := range blocks {
			blk := &blocks[i]
			if blk.SubID >= 1 && int(blk.SubID) <= len(subNames) {
				blk.Name = subNames[blk.SubID-1]
			} else {
				blk.Name = fmt.Sprintf("PPCSLV_SUB_%d", blk.SubID)
			}
			if blk.SubID == 1 || normZ8AliasVA(blk.VA) == 0x0a02f23800 {
				p := decodePPCSLVBytes(blk.RawData)
				primary = p
				blk.Decoded = p
				blk.Summary = fmt.Sprintf("PPCSLV[+0x60]=%s [%s] +0x00=0x%08x +0x04=0x%08x (nonzero_u32=%d)",
					p.Word60Hex, formatPPCSLVState(p), p.Word00, p.Word04, p.NonZeroCnt)
			} else {
				blk.Summary = fmt.Sprintf("%dB w0=0x%08x w1=0x%08x w2=0x%08x",
					blk.Len, rdU32(blk.RawData, 0), rdU32(blk.RawData, 4), rdU32(blk.RawData, 8))
			}
		}
		sec.SubBlocks = blocks
		if primary != nil {
			sec.Decoded = primary
		}
		for _, blk := range blocks {
			sec.Summary = append(sec.Summary, fmt.Sprintf("[%d] %-7s @ %s (%dB, %s): %s",
				blk.SubID, blk.Name, blk.VAHex, blk.Len, blk.StatusStr, blk.Summary))
		}
		return
	}

	out := decodePPCSLVBytes(sec.RawData)
	sec.Decoded = out

	sec.Summary = []string{
		fmt.Sprintf("PPCSLV[+0x60]=%s [%s] | +0x00=0x%08x +0x04=0x%08x +0x08=0x%08x (nonzero_u32=%d)",
			out.Word60Hex, formatPPCSLVState(out), out.Word00, out.Word04, out.Word08, out.NonZeroCnt),
	}
}

// ---- 0x000B DEREF_VIDEO_REQ ----

type LiveCtxVideoReq struct {
	SubCase   uint32 `json:"sub_case"`
	SubFlag   uint32 `json:"sub_flag"`
	IsStandby uint32 `json:"is_standby"`
	Area      uint32 `json:"area"`
	AreaName  string `json:"area_name"`
	Res       uint32 `json:"res"`
	FPS       uint32 `json:"fps"`
	NRAWQual  uint32 `json:"nraw_qual"`
	Codec     uint32 `json:"codec"`
	CodecName string `json:"codec_name"`
}

func decodeSectionVideoReq(sec *LiveCtxSection) {
	b := sec.RawData
	area := rdU32(b, 0x388)
	codec := rdU32(b, 0x3A0)
	areaName := fmt.Sprintf("area_%d", area)
	if area == 4 {
		areaName = "FX"
	} else if area == 5 {
		areaName = "DX"
	}
	codecName := fmt.Sprintf("codec_%d", codec)
	switch codec {
	case 0:
		codecName = "H264/None"
	case 1:
		codecName = "H265_8b"
	case 2:
		codecName = "H265_10b"
	case 3:
		codecName = "ProRes_RAW"
	case 4:
		codecName = "N-RAW"
	case 5:
		codecName = "ProRes_422"
	}
	out := &LiveCtxVideoReq{
		SubCase:   rdU32(b, 0x00),
		SubFlag:   rdU32(b, 0x04),
		IsStandby: rdU32(b, 0x0C),
		Area:      area,
		AreaName:  areaName,
		Res:       rdU32(b, 0x38C),
		FPS:       rdU32(b, 0x390),
		NRAWQual:  rdU32(b, 0x398),
		Codec:     codec,
		CodecName: codecName,
	}
	sec.Decoded = out
	qualStr := fmt.Sprintf("%d", out.NRAWQual)
	if out.NRAWQual == 1 {
		qualStr = "1(High)"
	} else if out.NRAWQual == 2 {
		qualStr = "2(Normal)"
	}
	sec.Summary = []string{
		fmt.Sprintf("sub_case(+0x00)=%d sub_flag(+0x04)=%d is_standby(+0x0C)=%d",
			out.SubCase, out.SubFlag, out.IsStandby),
		fmt.Sprintf("area(+0x388)=%d(%s) res(+0x38C)=%d fps(+0x390)=%d nraw_qual(+0x398)=%s codec(+0x3A0)=%d(%s)",
			out.Area, out.AreaName, out.Res, out.FPS, qualStr, out.Codec, out.CodecName),
	}
}

// ---- 0x000C DEREF_CAPST_DESC ----

type LiveCtxCapstDesc struct {
	MetaVA    uint64    `json:"meta_va"`
	MetaVAHex string    `json:"meta_va_hex"`
	HeadWords [4]uint32 `json:"head_words"`
}

func decodeSectionCapstDesc(sec *LiveCtxSection) {
	b := sec.RawData
	metaVA := rdU64(b, 0x790)
	out := &LiveCtxCapstDesc{
		MetaVA:    metaVA,
		MetaVAHex: fmt.Sprintf("0x%016x", metaVA),
		HeadWords: [4]uint32{rdU32(b, 0x00), rdU32(b, 0x04), rdU32(b, 0x08), rdU32(b, 0x0C)},
	}
	sec.Decoded = out
	sec.Summary = []string{
		fmt.Sprintf("meta_va(+0x790)=%s | head=[0x%08x, 0x%08x, 0x%08x, 0x%08x] (%dB)",
			out.MetaVAHex, out.HeadWords[0], out.HeadWords[1], out.HeadWords[2], out.HeadWords[3], len(b)),
	}
}

// ---- 0x000D DEREF_CAPST_META ----

type LiveCtxCapstMeta struct {
	ToneMode2FC uint32    `json:"tone_mode_2fc,omitempty"`
	Has2FC      bool      `json:"has_2fc"`
	HeadWords   [4]uint32 `json:"head_words"`
	NonZeroCnt  int       `json:"nonzero_u32_count"`
}

func decodeSectionCapstMeta(sec *LiveCtxSection) {
	b := sec.RawData
	nz := 0
	for o := 0; o+4 <= len(b); o += 4 {
		if rdU32(b, o) != 0 {
			nz++
		}
	}
	out := &LiveCtxCapstMeta{
		Has2FC:      len(b) >= 0x300,
		ToneMode2FC: rdU32(b, 0x2FC),
		HeadWords:   [4]uint32{rdU32(b, 0x00), rdU32(b, 0x04), rdU32(b, 0x08), rdU32(b, 0x0C)},
		NonZeroCnt:  nz,
	}
	sec.Decoded = out
	extra := ""
	if out.Has2FC {
		extra = fmt.Sprintf(" shoot_param[+0x2FC]=0x%08x", out.ToneMode2FC)
	}
	sec.Summary = []string{
		fmt.Sprintf("capst_meta (%dB, nonzero_u32=%d)%s head=[0x%08x, 0x%08x, 0x%08x, 0x%08x]",
			len(b), nz, extra, out.HeadWords[0], out.HeadWords[1], out.HeadWords[2], out.HeadWords[3]),
	}
}

// ---- 0x000E DEREF_SZ_INFO ----

func decodeSectionSZInfo(sec *LiveCtxSection) {
	if sec.Flags&NKLCTLVFlagSubblocks != 0 {
		blocks, warn := parseNKLCMemBlocks(sec.RawData)
		if warn != "" {
			sec.DecodeWarn = warn
		}
		szNames := [...]string{"SZ_HDR", "SZ_TIMING_ROWS", "SZ_OPT_3340", "SZ_HCG_LUT_WB", "SZ_TAIL_6200"}
		for i := range blocks {
			blk := &blocks[i]
			if blk.SubID >= 1 && int(blk.SubID) <= len(szNames) {
				blk.Name = szNames[blk.SubID-1]
			} else {
				blk.Name = fmt.Sprintf("SZ_SUB_%d", blk.SubID)
			}
			blk.Summary = fmt.Sprintf("%dB w0=0x%08x w1=0x%08x", blk.Len, rdU32(blk.RawData, 0), rdU32(blk.RawData, 4))
		}
		sec.SubBlocks = blocks
		sec.Summary = append(sec.Summary, fmt.Sprintf("%d SZ_Info subblock(s) from %s:", len(blocks), sec.SrcVAHex))
		for _, blk := range blocks {
			sec.Summary = append(sec.Summary, fmt.Sprintf("  [%d] %-14s @ %s (%4dB, %s): %s",
				blk.SubID, blk.Name, blk.VAHex, blk.Len, blk.StatusStr, blk.Summary))
		}
		return
	}
	sec.Summary = []string{
		fmt.Sprintf("SZ_Info slice @ %s (%dB) head=[0x%08x, 0x%08x, 0x%08x, 0x%08x]",
			sec.SrcVAHex, len(sec.RawData), rdU32(sec.RawData, 0), rdU32(sec.RawData, 4),
			rdU32(sec.RawData, 8), rdU32(sec.RawData, 12)),
	}
}

// ---- 0x000F MMIO_DISP1 (GRCH0 / GRCH1 / DIRECT / RESIZER / ARM) ----

type LiveCtxMMIOReg struct {
	Addr    uint64 `json:"addr"`
	AddrHex string `json:"addr_hex"`
	Name    string `json:"name"`
	Val     uint32 `json:"val"`
	ValHex  string `json:"val_hex"`
	Note    string `json:"note,omitempty"`
}

var knownDisp1Regs = []struct {
	Addr uint64
	Name string
}{
	{0x15484100, "DIRECT_CTRL"},
	{0x15484110, "DIRECT_ARM"},
	{0x15484200, "DIRECT_FMT"},
	{0x15484208, "DIRECT_SRC_SIZE"},
	{0x15484268, "DIRECT_WIN_EN"},
	{0x15484270, "DIRECT_POS_X"},
	{0x15484274, "DIRECT_POS_Y"},
	{0x15484400, "DIRECT_SCALER_EN"},
	{0x15484404, "DIRECT_SCALER_H"},
	{0x15484408, "DIRECT_SCALER_V"},
	{0x1548440C, "DIRECT_SCALER_OFF"},
	{0x15484800, "DIRECT_RESIZER_DST"},
	{0x15484804, "DIRECT_RESIZER_EN"},
	{0x15485200, "DISP1_OUT0_CTRL"},
	{0x15485224, "DISP1_ZORDER_LAT0"},
	{0x15485280, "DISP1_OUT1_CTRL"},
	{0x154852A4, "DISP1_ZORDER_LAT1"},
	{0x15485480, "DISP1_ZORDER"},
	{0x15486100, "GRCH0_CTRL"},
	{0x15486110, "GRCH0_ARM"},
	{0x15486200, "GRCH0_FMT0"},
	{0x15486204, "GRCH0_IN_SIZE"},
	{0x15486400, "GRCH0_R0_SIZE"},
	{0x15486640, "GRCH0_REG_ENABLE"},
	{0x15487100, "GRCH1_CTRL"},
	{0x15487110, "GRCH1_ARM"},
	{0x15487200, "GRCH1_FMT0"},
	{0x15487204, "GRCH1_IN_SIZE"},
	{0x15487210, "GRCH1_FMT3"},
	{0x15487640, "GRCH1_REG_ENABLE"},
	{0x15487684, "GRCH1_UPDATE_REQ"},
	{0x15487810, "GRCH1_RESIZE"},
	{0x15487814, "GRCH1_RSZ_H"},
	{0x15487818, "GRCH1_RSZ_V"},
	{0x15487860, "GRCH1_CSC"},
	{0x154878A0, "GRCH1_PAL_SEL"},
}

func describeDisp1Reg(addr uint64, val uint32) string {
	switch addr {
	case 0x15484100:
		if val&3 == 3 {
			return "LV_ACTIVE"
		}
		return fmt.Sprintf("state=%d", val&3)
	case 0x15484200:
		if val&0x1F == 4 {
			return "NV12_LV"
		}
		return fmt.Sprintf("fmt=%d", val&0x1F)
	case 0x15484208, 0x15484800, 0x15486204, 0x15486400, 0x15487204:
		return fmt.Sprintf("%dx%d", val&0xFFFF, (val>>16)&0x3FFF)
	case 0x15485480:
		return fmt.Sprintf("planes=[%d,%d,%d,%d]", val&3, (val>>4)&3, (val>>8)&3, (val>>12)&3)
	case 0x15486110, 0x15487110:
		if val&1 != 0 {
			return "ARMED"
		}
		return "DISARMED"
	case 0x15487200:
		if val&7 == 7 {
			return "CLUT8_IDX"
		}
		return fmt.Sprintf("fmt=%d", val&7)
	case 0x15487640:
		return fmt.Sprintf("ours=0x%x nikon=0x%x", val&0x1C0, val&0x23F)
	}
	return ""
}

func collectNamedMMIORegs(sec *LiveCtxSection, table []struct {
	Addr uint64
	Name string
}, descFn func(uint64, uint32) string) []LiveCtxMMIOReg {
	var regs []LiveCtxMMIOReg
	if sec.Flags&NKLCTLVFlagSubblocks != 0 {
		blocks, warn := parseNKLCMemBlocks(sec.RawData)
		if warn != "" {
			sec.DecodeWarn = warn
		}
		sec.SubBlocks = blocks
		for i := range blocks {
			blk := &blocks[i]
			matched := 0
			for _, spec := range table {
				if v, ok := rdAtVA32(blk, spec.Addr); ok {
					note := ""
					if descFn != nil {
						note = descFn(spec.Addr, v)
					}
					regs = append(regs, LiveCtxMMIOReg{
						Addr:    spec.Addr,
						AddrHex: fmt.Sprintf("0x%08x", spec.Addr),
						Name:    spec.Name,
						Val:     v,
						ValHex:  fmt.Sprintf("0x%08x", v),
						Note:    note,
					})
					matched++
				}
			}
			if matched == 0 && len(blk.RawData) >= 4 {
				// Record the first word of an unnamed MMIO subblock.
				v := rdU32(blk.RawData, 0)
				regs = append(regs, LiveCtxMMIOReg{
					Addr:    blk.VA,
					AddrHex: fmt.Sprintf("0x%08x", blk.VA),
					Name:    fmt.Sprintf("MMIO_0x%08x", blk.VA),
					Val:     v,
					ValHex:  fmt.Sprintf("0x%08x", v),
				})
			}
			blk.Summary = fmt.Sprintf("%dB (%d named regs)", blk.Len, matched)
		}
		return regs
	}

	// Flat MMIO block starting at sec.SrcVA.
	flat := NKLCMemBlock{VA: sec.SrcVA, RawData: sec.RawData}
	for _, spec := range table {
		if v, ok := rdAtVA32(&flat, spec.Addr); ok {
			note := ""
			if descFn != nil {
				note = descFn(spec.Addr, v)
			}
			regs = append(regs, LiveCtxMMIOReg{
				Addr:    spec.Addr,
				AddrHex: fmt.Sprintf("0x%08x", spec.Addr),
				Name:    spec.Name,
				Val:     v,
				ValHex:  fmt.Sprintf("0x%08x", v),
				Note:    note,
			})
		}
	}
	return regs
}

func decodeSectionMMIODisp1(sec *LiveCtxSection) {
	regs := collectNamedMMIORegs(sec, knownDisp1Regs, describeDisp1Reg)
	sec.Decoded = regs
	if len(regs) == 0 {
		sec.Summary = []string{fmt.Sprintf("DISP1 MMIO (%dB @ %s, no known register offsets matched)", len(sec.RawData), sec.SrcVAHex)}
		return
	}
	sec.Summary = append(sec.Summary, fmt.Sprintf("DISP1 decoded %d register(s):", len(regs)))
	for _, r := range regs {
		if r.Note != "" {
			sec.Summary = append(sec.Summary, fmt.Sprintf("  %-18s (%s) = %s  [%s]", r.Name, r.AddrHex, r.ValHex, r.Note))
		} else {
			sec.Summary = append(sec.Summary, fmt.Sprintf("  %-18s (%s) = %s", r.Name, r.AddrHex, r.ValHex))
		}
	}
}

// ---- 0x0010 MMIO_SENSOR_ISP ----

var knownSensorISPRegs = []struct {
	Addr uint64
	Name string
}{
	{0x15083000, "TG_CH1_CTRL"},
	{0x15083004, "TG_CH1_HMAX"},
	{0x1508300C, "TG_CH1_VMAX"},
	{0x15085024, "SLVS0_ERR0"},
	{0x15085108, "SLVS0_STATUS"},
	{0x15085110, "SLVS0_ERR1"},
	{0x15085118, "SLVS0_ERR2"},
	{0x1508511C, "SLVS0_ERR3"},
	{0x15085128, "SLVS0_DIMS"},
	{0x15085424, "SLVS1_ERR0"},
	{0x15085508, "SLVS1_STATUS"},
	{0x15085510, "SLVS1_ERR1"},
	{0x15085518, "SLVS1_ERR2"},
	{0x1508551C, "SLVS1_ERR3"},
	{0x15085528, "SLVS1_DIMS"},
	{0x150D3100, "SRO_STATUS"},
	{0x150D3204, "SRO_CNT0"},
}

func decodeSectionMMIOSensorISP(sec *LiveCtxSection) {
	regs := collectNamedMMIORegs(sec, knownSensorISPRegs, nil)
	sec.Decoded = regs
	if len(regs) == 0 {
		sec.Summary = []string{fmt.Sprintf("SENSOR/ISP MMIO (%dB @ %s)", len(sec.RawData), sec.SrcVAHex)}
		return
	}
	sec.Summary = append(sec.Summary, fmt.Sprintf("SENSOR/ISP decoded %d register(s):", len(regs)))
	for _, r := range regs {
		mark := ""
		if strings.Contains(r.Name, "_ERR") && r.Val != 0 {
			mark = "  [NONZERO_ERR!]"
			sec.Alerts = append(sec.Alerts, fmt.Sprintf("%s (%s) = %s", r.Name, r.AddrHex, r.ValHex))
		}
		sec.Summary = append(sec.Summary, fmt.Sprintf("  %-14s (%s) = %s%s", r.Name, r.AddrHex, r.ValHex, mark))
	}
}

// ---- 0x0011 MIPU_SHADOWS ----

func decodeSectionMIPUShadows(sec *LiveCtxSection) {
	if sec.Flags&NKLCTLVFlagSubblocks != 0 {
		blocks, warn := parseNKLCMemBlocks(sec.RawData)
		if warn != "" {
			sec.DecodeWarn = warn
		}
		shadowNames := [...]string{"MIPU_DESC", "STILL_SH", "LV_SH"}
		for i := range blocks {
			blk := &blocks[i]
			if blk.SubID >= 1 && int(blk.SubID) <= len(shadowNames) {
				blk.Name = shadowNames[blk.SubID-1]
			} else {
				blk.Name = fmt.Sprintf("SHADOW_%d", blk.SubID)
			}
			if blk.Name == "MIPU_DESC" && len(blk.RawData) >= 0x58 {
				blk.Summary = fmt.Sprintf("still_sh=0x%016x lv_sh=0x%016x (%dB)",
					rdU64(blk.RawData, 0x38), rdU64(blk.RawData, 0x50), blk.Len)
			} else {
				blk.Summary = fmt.Sprintf("%dB head=%s", blk.Len, previewHex(blk.RawData, 16))
			}
		}
		sec.SubBlocks = blocks
		sec.Summary = append(sec.Summary, fmt.Sprintf("%d MIPU shadow subblock(s):", len(blocks)))
		for _, blk := range blocks {
			sec.Summary = append(sec.Summary, fmt.Sprintf("  [%d] %-10s @ %s (%4dB, %s): %s",
				blk.SubID, blk.Name, blk.VAHex, blk.Len, blk.StatusStr, blk.Summary))
		}
		return
	}
	nz := 0
	for o := 0; o+4 <= len(sec.RawData); o += 4 {
		if rdU32(sec.RawData, o) != 0 {
			nz++
		}
	}
	sec.Summary = []string{
		fmt.Sprintf("MIPU shadow block @ %s (%dB, nonzero_u32=%d, head=%s)",
			sec.SrcVAHex, len(sec.RawData), nz, previewHex(sec.RawData, 24)),
	}
}

// ---- 0x0012 TTBR0_MAP ----

func decodeSectionTTBR0Map(sec *LiveCtxSection) {
	rep, err := DecodePTWalk(sec.RawData)
	if err != nil {
		sec.DecodeWarn = err.Error()
		sec.Summary = []string{err.Error()}
		return
	}
	rep.Source = "NKLC_TLV_0x0012"
	sec.Decoded = rep
	sec.Summary = []string{
		fmt.Sprintf("NPTW v%d TTBR0=%s regions=%d pt_pages=%d leaves=%d bad_pa=%d truncated=%v",
			rep.Header.Version, rep.Header.TTBR0Hex, rep.Header.RegionCount,
			rep.Header.PTPages, rep.Header.LeafCount, rep.Header.BadPACount, rep.Header.Truncated),
	}
}

func matchesSectionFilter(sec LiveCtxSection, filter string) bool {
	f := strings.TrimSpace(filter)
	if f == "" {
		return true
	}
	if strings.EqualFold(sec.Name, f) || strings.Contains(strings.ToUpper(sec.Name), strings.ToUpper(f)) {
		return true
	}
	if v, err := strconv.ParseUint(f, 0, 16); err == nil && uint16(v) == sec.Tag {
		return true
	}
	return false
}

// PrintLiveCtx renders a human-readable forensic report for a decoded NKLC v1 snapshot.
func PrintLiveCtx(w io.Writer, rep *LiveCtxReport, opts LiveCtxPrintOpts) {
	if w == nil || rep == nil {
		return
	}
	h := rep.Header
	src := rep.Source
	if src == "" {
		src = "LIVE_CTX.BIN"
	}
	fmt.Fprintf(w, "Nikon Z 8 Live Context Snapshot (NKLC v%d, %s)\n", h.Version, src)
	fmt.Fprintf(w, "  Build / Mod : build=%q mod_crc32=%s preset=%d rtc_epoch=%d\n",
		h.BuildTag, h.ModCRC32Hex, h.PresetID, h.RTCEpoch)
	fmt.Fprintf(w, "  Timing      : uptime=%dms cntpct=%d cntfrq=%dHz\n",
		h.UptimeMs, h.CNTPCT, h.CNTFRQHz)
	fmt.Fprintf(w, "  Integrity   : total_len=%dB sections=%d crc32=%s (VALID=%v) flags=%s\n",
		h.TotalLen, h.SectionCount, h.CRC32Hex, rep.CRCValid, h.FlagsStr)

	if len(rep.Alerts) > 0 {
		fmt.Fprintf(w, "  ALERTS (%d):\n", len(rep.Alerts))
		for _, a := range rep.Alerts {
			fmt.Fprintf(w, "    ! %s\n", a)
		}
	}

	shown := 0
	for _, sec := range rep.Sections {
		if !matchesSectionFilter(sec, opts.SectionFilter) {
			continue
		}
		shown++
		fmt.Fprintf(w, "\n--- [%s] %s (len=%dB, src=%s, flags=%s) ---\n",
			sec.TagHex, sec.Name, sec.Len, sec.SrcVAHex, sec.FlagsStr)
		if sec.DecodeWarn != "" {
			fmt.Fprintf(w, "  WARN: %s\n", sec.DecodeWarn)
		}
		switch sec.Tag {
		case NKLCTagNKDLRing:
			if nkdl, ok := sec.Decoded.(*NKDLReport); ok && nkdl != nil {
				PrintNKDLReport(w, nkdl, opts.NKDLTail)
				continue
			}
		case NKLCTagNKCRRing:
			if nkcr, ok := sec.Decoded.(*CrashRingReport); ok && nkcr != nil {
				PrintCrashRingReport(w, nkcr)
				continue
			}
		case NKLCTagTTBR0Map:
			if ptw, ok := sec.Decoded.(*PTWalkReport); ok && ptw != nil {
				PrintPTWalk(w, ptw, PTWalkPrintOpts{})
				continue
			}
		}
		for _, line := range sec.Summary {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}
	if opts.SectionFilter != "" && shown == 0 {
		fmt.Fprintf(w, "\n(no sections matched --section %q)\n", opts.SectionFilter)
	}
}
