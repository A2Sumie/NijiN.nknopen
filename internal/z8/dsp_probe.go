// SPDX-License-Identifier: Apache-2.0
// Clean-room host transport for Nikon Z 8 (v3.12) EXPEED 7 MIPU/DISP1
// interventional DSP probe (NKNPRB_CMD_DSP_PROBE = 34) via NKNPROBE.BIN.
//
// Zero camera firmware bytes are included. All opcodes, magics, flags, and
// wire struct layouts match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"strings"
)

// Frozen DSP probe command, sub-op, magic, flag, and selector constants (nknprobe_abi.h).
const (
	NKNPrbCmdDSPProbe uint32 = 34
	NKNPrbStDSPArmed  uint32 = 1 << 11

	NKNDSPStatMagic uint32 = 0x53505344 // "DSPS" LE
	NKNDSPInjMagic  uint32 = 0x49505344 // "DSPI" LE
	NKNDSPSampMagic uint32 = 0x4D505344 // "DSPM" LE
	NKNDSPDumpMagic uint32 = 0x44505344 // "DSPD" LE
	NKNDSPRegPMagic uint32 = 0x52505344 // "DSPR" LE
	NKNDSPBlkPMagic uint32 = 0x42505344 // "DSPB" LE
	NKNDSPABIVer    uint32 = 1

	NKNDSPOpStatus     uint32 = 0
	NKNDSPOpArm        uint32 = 1
	NKNDSPOpDisarm     uint32 = 2
	NKNDSPOpSetInj     uint32 = 3
	NKNDSPOpClearInj   uint32 = 4
	NKNDSPOpSampleLV   uint32 = 5
	NKNDSPOpDumpShadow uint32 = 6
	NKNDSPOpPatchRegs  uint32 = 7
	NKNDSPOpPatchBlk   uint32 = 8

	NKNDSPTgtLV    uint32 = 1 << 0
	NKNDSPTgtStill uint32 = 1 << 1
	NKNDSPTgtBoth  uint32 = NKNDSPTgtLV | NKNDSPTgtStill

	NKNDSPInjFLut1Const uint32 = 1 << 0
	NKNDSPInjFM2Ovr     uint32 = 1 << 1
	NKNDSPInjFApplyNow  uint32 = 1 << 2
	NKNDSPInjFAlsoMMIO  uint32 = 1 << 3
	NKNDSPInjFKeepAux   uint32 = 1 << 4

	NKNDSPSampFValidLV    uint32 = 1 << 0
	NKNDSPSampFVDWaited   uint32 = 1 << 1
	NKNDSPSampFVDTimeout  uint32 = 1 << 2
	NKNDSPSampFDispActive uint32 = 1 << 3
	NKNDSPSampFNV12Fault  uint32 = 1 << 4
	NKNDSPSampFM2Valid    uint32 = 1 << 5

	NKNDSPDumpSelLVSh      uint32 = 0
	NKNDSPDumpSelStillSh   uint32 = 1
	NKNDSPDumpSelLVMMIO    uint32 = 2
	NKNDSPDumpSelStillMMIO uint32 = 3
	NKNDSPDumpSelDISP1     uint32 = 4
	NKNDSPDumpSelDISPVA    uint32 = 5

	NKNDSPDefaultTTLMs uint32 = 60000
	NKNDSPMaxTTLMs     uint32 = 300000
	NKNDSPMaxRegOvr    uint32 = 32
	NKNDSPMaxBlkOvr    uint32 = 512

	NKNDSPInjReqSize  uint32 = 64
	NKNDSPStatusSize  uint32 = 192
	NKNDSPSampleSize  uint32 = 160
	NKNDSPDumpRespSz  uint32 = 32
)

// DSPDumpSelName returns the canonical name for a NKNDSP_DUMP_SEL_* selector.
func DSPDumpSelName(sel uint32) string {
	switch sel {
	case NKNDSPDumpSelLVSh:
		return "lv-sh"
	case NKNDSPDumpSelStillSh:
		return "still-sh"
	case NKNDSPDumpSelLVMMIO:
		return "lv-mmio"
	case NKNDSPDumpSelStillMMIO:
		return "still-mmio"
	case NKNDSPDumpSelDISP1:
		return "disp1"
	case NKNDSPDumpSelDISPVA:
		return "disp-va"
	default:
		return fmt.Sprintf("sel-%d", sel)
	}
}

// ParseDSPDumpSel parses a selector string into NKNDSPDumpSel*.
func ParseDSPDumpSel(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "lv-sh", "lv_sh", "lv":
		return NKNDSPDumpSelLVSh, nil
	case "1", "still-sh", "still_sh", "still", "video":
		return NKNDSPDumpSelStillSh, nil
	case "2", "lv-mmio", "lv_mmio":
		return NKNDSPDumpSelLVMMIO, nil
	case "3", "still-mmio", "still_mmio":
		return NKNDSPDumpSelStillMMIO, nil
	case "4", "disp1", "disp":
		return NKNDSPDumpSelDISP1, nil
	case "5", "disp-va", "disp_va", "va":
		return NKNDSPDumpSelDISPVA, nil
	default:
		return 0, fmt.Errorf("unknown dsp dump selector %q (want lv-sh|still-sh|lv-mmio|still-mmio|disp1|disp-va)", s)
	}
}

// ParseDSPTarget parses lv|still|both into NKNDSPTgt*.
func ParseDSPTarget(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "lv", "1":
		return NKNDSPTgtLV, nil
	case "still", "video", "2":
		return NKNDSPTgtStill, nil
	case "both", "all", "3":
		return NKNDSPTgtBoth, nil
	default:
		return 0, fmt.Errorf("unknown dsp target %q (want lv|still|both)", s)
	}
}

// DSPInjReq matches nknprb_dsp_inj_req_t (64 bytes LE).
type DSPInjReq struct {
	Flags      uint32   `json:"flags"`
	TargetMask uint32   `json:"target_mask"`
	TTLMs      uint32   `json:"ttl_ms"`
	Lut1R15    uint16   `json:"lut1_r15"`
	Lut1G15    uint16   `json:"lut1_g15"`
	Lut1B15    uint16   `json:"lut1_b15"`
	M2         [9]int16 `json:"m2"`
}

// EncodeDSPInjReq serializes DSPInjReq into exact 64 bytes LE.
func EncodeDSPInjReq(r DSPInjReq) []byte {
	buf := make([]byte, NKNDSPInjReqSize)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], NKNDSPInjMagic)
	le.PutUint32(buf[0x04:0x08], r.Flags)
	le.PutUint32(buf[0x08:0x0C], r.TargetMask)
	le.PutUint32(buf[0x0C:0x10], r.TTLMs)
	le.PutUint16(buf[0x10:0x12], r.Lut1R15&0x7FFF)
	le.PutUint16(buf[0x12:0x14], r.Lut1G15&0x7FFF)
	le.PutUint16(buf[0x14:0x16], r.Lut1B15&0x7FFF)
	for i := 0; i < 9; i++ {
		le.PutUint16(buf[0x18+i*2:0x1A+i*2], uint16(r.M2[i]))
	}
	return buf
}

// DSPStatus matches nknprb_dsp_status_t (192 bytes LE).
type DSPStatus struct {
	Magic           uint32    `json:"magic"`
	Version         uint32    `json:"version"`
	Armed           bool      `json:"armed"`
	InjFlags        uint32    `json:"inj_flags"`
	TargetMask      uint32    `json:"target_mask"`
	TTLRemMs        uint32    `json:"ttl_rem_ms"`
	Lut1Hits        [2]uint32 `json:"lut1_hits"`
	M2Hits          [2]uint32 `json:"m2_hits"`
	Lut1InjCnt      [2]uint32 `json:"lut1_inj_cnt"`
	M2InjCnt        [2]uint32 `json:"m2_inj_cnt"`
	RegOvrCount     uint32    `json:"reg_ovr_count"`
	BlkOvrLen       uint32    `json:"blk_ovr_len"`
	LVShVA          uint64    `json:"lv_sh_va"`
	LVShVAHex       string    `json:"lv_sh_va_hex"`
	StillShVA       uint64    `json:"still_sh_va"`
	StillShVAHex    string    `json:"still_sh_va_hex"`
	LastBase        [2]uint64 `json:"last_base"`
	LastBaseHex     [2]string `json:"last_base_hex"`
	RamVDCnt        uint64    `json:"ram_vd_cnt"`
	Lut1RGB         [3]uint16 `json:"lut1_rgb"`
	BlkOvrOff       uint16    `json:"blk_ovr_off"`
	LastM2LV        [9]int16  `json:"last_m2_lv"`
	LastM2Still     [9]int16  `json:"last_m2_still"`
	OvrM2           [9]int16  `json:"ovr_m2"`
	ShadowSavedMask uint32    `json:"shadow_saved_mask"`
	InFlight        uint32    `json:"in_flight"`
	Lut1HookOp      uint32    `json:"lut1_hook_op"`
	M2HookOp        uint32    `json:"m2_hook_op"`
	AutoDisarmCnt   uint32    `json:"auto_disarm_cnt"`
}

// DecodeDSPStatus parses a 192-byte nknprb_dsp_status_t wire payload.
func DecodeDSPStatus(raw []byte) (*DSPStatus, error) {
	if len(raw) < int(NKNDSPStatusSize) {
		return nil, fmt.Errorf("dsp_status too short: %dB < %dB", len(raw), NKNDSPStatusSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNDSPStatMagic {
		return nil, fmt.Errorf("dsp_status bad magic 0x%08x (want 0x%08x \"DSPS\")", magic, NKNDSPStatMagic)
	}
	st := &DSPStatus{
		Magic:           magic,
		Version:         le.Uint32(raw[0x04:0x08]),
		Armed:           le.Uint32(raw[0x08:0x0C]) != 0,
		InjFlags:        le.Uint32(raw[0x0C:0x10]),
		TargetMask:      le.Uint32(raw[0x10:0x14]),
		TTLRemMs:        le.Uint32(raw[0x14:0x18]),
		Lut1Hits:        [2]uint32{le.Uint32(raw[0x18:0x1C]), le.Uint32(raw[0x1C:0x20])},
		M2Hits:          [2]uint32{le.Uint32(raw[0x20:0x24]), le.Uint32(raw[0x24:0x28])},
		Lut1InjCnt:      [2]uint32{le.Uint32(raw[0x28:0x2C]), le.Uint32(raw[0x2C:0x30])},
		M2InjCnt:        [2]uint32{le.Uint32(raw[0x30:0x34]), le.Uint32(raw[0x34:0x38])},
		RegOvrCount:     le.Uint32(raw[0x38:0x3C]),
		BlkOvrLen:       le.Uint32(raw[0x3C:0x40]),
		LVShVA:          le.Uint64(raw[0x40:0x48]),
		StillShVA:       le.Uint64(raw[0x48:0x50]),
		LastBase:        [2]uint64{le.Uint64(raw[0x50:0x58]), le.Uint64(raw[0x58:0x60])},
		RamVDCnt:        le.Uint64(raw[0x60:0x68]),
		Lut1RGB:         [3]uint16{le.Uint16(raw[0x68:0x6A]), le.Uint16(raw[0x6A:0x6C]), le.Uint16(raw[0x6C:0x6E])},
		BlkOvrOff:       le.Uint16(raw[0x6E:0x70]),
		ShadowSavedMask: le.Uint32(raw[0xA8:0xAC]),
		InFlight:        le.Uint32(raw[0xAC:0xB0]),
		Lut1HookOp:      le.Uint32(raw[0xB0:0xB4]),
		M2HookOp:        le.Uint32(raw[0xB4:0xB8]),
		AutoDisarmCnt:   le.Uint32(raw[0xB8:0xBC]),
	}
	st.LVShVAHex = fmt.Sprintf("0x%010x", st.LVShVA)
	st.StillShVAHex = fmt.Sprintf("0x%010x", st.StillShVA)
	st.LastBaseHex = [2]string{fmt.Sprintf("0x%010x", st.LastBase[0]), fmt.Sprintf("0x%010x", st.LastBase[1])}
	for i := 0; i < 9; i++ {
		st.LastM2LV[i] = int16(le.Uint16(raw[0x70+i*2 : 0x72+i*2]))
		st.LastM2Still[i] = int16(le.Uint16(raw[0x82+i*2 : 0x84+i*2]))
		st.OvrM2[i] = int16(le.Uint16(raw[0x94+i*2 : 0x96+i*2]))
	}
	return st, nil
}

// DSPSample matches nknprb_dsp_sample_t (160 bytes LE).
type DSPSample struct {
	Magic      uint32    `json:"magic"`
	Version    uint32    `json:"version"`
	Flags      uint32    `json:"flags"`
	ValidLV    bool      `json:"valid_lv"`
	DispActive bool      `json:"disp_active"`
	TSUs       uint32    `json:"ts_us"`
	RamVDCnt   uint64    `json:"ram_vd_cnt"`
	YVA        uint64    `json:"y_va"`
	YVAHex     string    `json:"y_va_hex"`
	UVVA       uint64    `json:"uv_va"`
	UVVAHex    string    `json:"uv_va_hex"`
	DispCtrl   uint32    `json:"disp_ctrl"`
	DispFmt    uint32    `json:"disp_fmt"`
	SrcW       uint16    `json:"src_w"`
	SrcH       uint16    `json:"src_h"`
	YStride    uint16    `json:"y_stride"`
	UVStride   uint16    `json:"uv_stride"`
	PatchX     uint16    `json:"patch_x"`
	PatchY     uint16    `json:"patch_y"`
	PatchW     uint16    `json:"patch_w"`
	PatchH     uint16    `json:"patch_h"`
	YMeanQ8    uint32    `json:"y_mean_q8"`
	CbMeanQ8   uint32    `json:"cb_mean_q8"`
	CrMeanQ8   uint32    `json:"cr_mean_q8"`
	YVarQ8     uint32    `json:"y_var_q8"`
	YMean      float64   `json:"y_mean"`
	CbMean     float64   `json:"cb_mean"`
	CrMean     float64   `json:"cr_mean"`
	YStd       float64   `json:"y_std"`
	YMin       uint8     `json:"y_min"`
	YMax       uint8     `json:"y_max"`
	CbMin      uint8     `json:"cb_min"`
	CbMax      uint8     `json:"cb_max"`
	CrMin      uint8     `json:"cr_min"`
	CrMax      uint8     `json:"cr_max"`
	DispCSC    [7]uint32 `json:"disp_csc"`
	MipuM2Raw  [5]uint32 `json:"mipu_m2_raw"`
	MipuM2     [9]int16  `json:"mipu_m2"`
	RawYHex    string    `json:"raw_y_hex"`
	RawUVHex   string    `json:"raw_uv_hex"`
	Lut1HitsLV uint32    `json:"lut1_hits_lv"`
	M2HitsLV   uint32    `json:"m2_hits_lv"`
}

func unpackS12(u uint32) int16 {
	v := int16(u & 0x0FFF)
	if (v & 0x0800) != 0 {
		v |= ^int16(0x0FFF)
	}
	return v
}

// DecodeDSPSample parses a 160-byte nknprb_dsp_sample_t wire payload.
func DecodeDSPSample(raw []byte) (*DSPSample, error) {
	if len(raw) < int(NKNDSPSampleSize) {
		return nil, fmt.Errorf("dsp_sample too short: %dB < %dB", len(raw), NKNDSPSampleSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNDSPSampMagic {
		return nil, fmt.Errorf("dsp_sample bad magic 0x%08x (want 0x%08x \"DSPM\")", magic, NKNDSPSampMagic)
	}
	flags := le.Uint32(raw[0x08:0x0C])
	yMeanQ8 := le.Uint32(raw[0x40:0x44])
	cbMeanQ8 := le.Uint32(raw[0x44:0x48])
	crMeanQ8 := le.Uint32(raw[0x48:0x4C])
	yVarQ8 := le.Uint32(raw[0x4C:0x50])
	s := &DSPSample{
		Magic:      magic,
		Version:    le.Uint32(raw[0x04:0x08]),
		Flags:      flags,
		ValidLV:    (flags & NKNDSPSampFValidLV) != 0,
		DispActive: (flags & NKNDSPSampFDispActive) != 0,
		TSUs:       le.Uint32(raw[0x0C:0x10]),
		RamVDCnt:   le.Uint64(raw[0x10:0x18]),
		YVA:        le.Uint64(raw[0x18:0x20]),
		UVVA:       le.Uint64(raw[0x20:0x28]),
		DispCtrl:   le.Uint32(raw[0x28:0x2C]),
		DispFmt:    le.Uint32(raw[0x2C:0x30]),
		SrcW:       le.Uint16(raw[0x30:0x32]),
		SrcH:       le.Uint16(raw[0x32:0x34]),
		YStride:    le.Uint16(raw[0x34:0x36]),
		UVStride:   le.Uint16(raw[0x36:0x38]),
		PatchX:     le.Uint16(raw[0x38:0x3A]),
		PatchY:     le.Uint16(raw[0x3A:0x3C]),
		PatchW:     le.Uint16(raw[0x3C:0x3E]),
		PatchH:     le.Uint16(raw[0x3E:0x40]),
		YMeanQ8:    yMeanQ8,
		CbMeanQ8:   cbMeanQ8,
		CrMeanQ8:   crMeanQ8,
		YVarQ8:     yVarQ8,
		YMean:      float64(yMeanQ8) / 256.0,
		CbMean:     float64(cbMeanQ8) / 256.0,
		CrMean:     float64(crMeanQ8) / 256.0,
		YStd:       math.Sqrt(float64(yVarQ8) / 256.0),
		YMin:       raw[0x50],
		YMax:       raw[0x51],
		CbMin:      raw[0x52],
		CbMax:      raw[0x53],
		CrMin:      raw[0x54],
		CrMax:      raw[0x55],
		RawYHex:    hex.EncodeToString(raw[0x88:0x90]),
		RawUVHex:   hex.EncodeToString(raw[0x90:0x98]),
		Lut1HitsLV: le.Uint32(raw[0x98:0x9C]),
		M2HitsLV:   le.Uint32(raw[0x9C:0xA0]),
	}
	s.YVAHex = fmt.Sprintf("0x%010x", s.YVA)
	s.UVVAHex = fmt.Sprintf("0x%010x", s.UVVA)
	for i := 0; i < 7; i++ {
		s.DispCSC[i] = le.Uint32(raw[0x58+i*4 : 0x5C+i*4])
	}
	for i := 0; i < 5; i++ {
		s.MipuM2Raw[i] = le.Uint32(raw[0x74+i*4 : 0x78+i*4])
	}
	for i := 0; i < 4; i++ {
		s.MipuM2[i*2] = unpackS12(s.MipuM2Raw[i])
		s.MipuM2[i*2+1] = unpackS12(s.MipuM2Raw[i] >> 16)
	}
	s.MipuM2[8] = unpackS12(s.MipuM2Raw[4])
	return s, nil
}

// DSPDumpResp matches nknprb_dsp_dump_resp_t (32 bytes LE).
type DSPDumpResp struct {
	Magic    uint32 `json:"magic"`
	Sel      uint32 `json:"sel"`
	SelName  string `json:"sel_name"`
	SrcVA    uint64 `json:"src_va"`
	SrcVAHex string `json:"src_va_hex"`
	ByteLen  uint32 `json:"byte_len"`
	CRC32    uint32 `json:"crc32"`
	CRC32Hex string `json:"crc32_hex"`
	Faulted  bool   `json:"faulted"`
	VDLo     uint32 `json:"vd_lo"`
}

// DecodeDSPDumpResp parses a 32-byte nknprb_dsp_dump_resp_t wire payload.
func DecodeDSPDumpResp(raw []byte) (*DSPDumpResp, error) {
	if len(raw) < int(NKNDSPDumpRespSz) {
		return nil, fmt.Errorf("dsp_dump_resp too short: %dB < %dB", len(raw), NKNDSPDumpRespSz)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNDSPDumpMagic {
		return nil, fmt.Errorf("dsp_dump_resp bad magic 0x%08x (want 0x%08x \"DSPD\")", magic, NKNDSPDumpMagic)
	}
	sel := le.Uint32(raw[0x04:0x08])
	srcVA := le.Uint64(raw[0x08:0x10])
	crc := le.Uint32(raw[0x14:0x18])
	return &DSPDumpResp{
		Magic:    magic,
		Sel:      sel,
		SelName:  DSPDumpSelName(sel),
		SrcVA:    srcVA,
		SrcVAHex: fmt.Sprintf("0x%010x", srcVA),
		ByteLen:  le.Uint32(raw[0x10:0x14]),
		CRC32:    crc,
		CRC32Hex: fmt.Sprintf("0x%08x", crc),
		Faulted:  le.Uint32(raw[0x18:0x1C]) != 0,
		VDLo:     le.Uint32(raw[0x1C:0x20]),
	}, nil
}

// DSPRegPair matches nknprb_dsp_reg_pair_t (8 bytes LE).
type DSPRegPair struct {
	Off uint32 `json:"off"`
	Val uint32 `json:"val"`
}

// DSPRegPatchReq matches nknprb_dsp_reg_patch_req_t.
type DSPRegPatchReq struct {
	Flags      uint32       `json:"flags"`
	TargetMask uint32       `json:"target_mask"`
	Pairs      []DSPRegPair `json:"pairs"`
}

// EncodeDSPRegPatchReq validates and encodes DSPRegPatchReq.
func EncodeDSPRegPatchReq(r DSPRegPatchReq) ([]byte, error) {
	if len(r.Pairs) > int(NKNDSPMaxRegOvr) {
		return nil, fmt.Errorf("too many reg pairs: %d > %d", len(r.Pairs), NKNDSPMaxRegOvr)
	}
	buf := make([]byte, 16+len(r.Pairs)*8)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], NKNDSPRegPMagic)
	le.PutUint32(buf[0x04:0x08], r.Flags)
	le.PutUint32(buf[0x08:0x0C], r.TargetMask)
	le.PutUint32(buf[0x0C:0x10], uint32(len(r.Pairs)))
	for i, p := range r.Pairs {
		if p.Off < 0x1500 || p.Off > 0x6FFC || (p.Off&3) != 0 {
			return nil, fmt.Errorf("reg pair[%d] offset 0x%x out of [0x1500..0x6FFC] 4B-aligned", i, p.Off)
		}
		le.PutUint32(buf[16+i*8:20+i*8], p.Off)
		le.PutUint32(buf[20+i*8:24+i*8], p.Val)
	}
	return buf, nil
}

// DSPBlkPatchReq matches nknprb_dsp_blk_patch_req_t.
type DSPBlkPatchReq struct {
	Flags      uint32 `json:"flags"`
	TargetMask uint32 `json:"target_mask"`
	Off        uint16 `json:"off"`
	Data       []byte `json:"data"`
}

// EncodeDSPBlkPatchReq validates and encodes DSPBlkPatchReq.
func EncodeDSPBlkPatchReq(r DSPBlkPatchReq) ([]byte, error) {
	n := len(r.Data)
	if n > int(NKNDSPMaxBlkOvr) || (n&3) != 0 {
		return nil, fmt.Errorf("blk data len %d invalid (must be 0..%d, 4B-aligned)", n, NKNDSPMaxBlkOvr)
	}
	if n > 0 && (r.Off < 0x1500 || (r.Off&3) != 0 || uint32(r.Off)+uint32(n) > 0x7000) {
		return nil, fmt.Errorf("blk range [0x%x,+0x%x) out of [0x1500..0x7000)", r.Off, n)
	}
	buf := make([]byte, 16+n)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], NKNDSPBlkPMagic)
	le.PutUint32(buf[0x04:0x08], r.Flags)
	le.PutUint32(buf[0x08:0x0C], r.TargetMask)
	le.PutUint16(buf[0x0C:0x0E], r.Off)
	le.PutUint16(buf[0x0E:0x10], uint16(n))
	copy(buf[16:], r.Data)
	return buf, nil
}

// ---------------- ProbeClient DSP Methods ----------------

func (c *ProbeClient) DSPStatus() (*DSPStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpStatus)}, nil)
	if err != nil {
		return nil, fmt.Errorf("dsp status: %w", err)
	}
	return DecodeDSPStatus(pay)
}

func (c *ProbeClient) DSPArm(ttlMs uint32) (*DSPStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpArm), uint64(ttlMs)}, nil)
	if err != nil {
		return nil, fmt.Errorf("dsp arm: %w", err)
	}
	return DecodeDSPStatus(pay)
}

func (c *ProbeClient) DSPDisarm() (*DSPStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpDisarm)}, nil)
	if err != nil {
		return nil, fmt.Errorf("dsp disarm: %w", err)
	}
	return DecodeDSPStatus(pay)
}

func (c *ProbeClient) DSPSetInj(req DSPInjReq) (*DSPStatus, error) {
	raw := EncodeDSPInjReq(req)
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpSetInj)}, raw)
	if err != nil {
		return nil, fmt.Errorf("dsp set-inj: %w", err)
	}
	return DecodeDSPStatus(pay)
}

func (c *ProbeClient) DSPClearInj() (*DSPStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpClearInj)}, nil)
	if err != nil {
		return nil, fmt.Errorf("dsp clear-inj: %w", err)
	}
	return DecodeDSPStatus(pay)
}

func (c *ProbeClient) DSPSampleLV(patchW, patchH, waitVDs uint32, dxPct, dyPct int8) (*DSPSample, error) {
	arg1 := (patchW & 0xFFFF) | ((patchH & 0xFFFF) << 16)
	arg2 := (waitVDs & 0xFF) | (uint32(uint8(dxPct)) << 16) | (uint32(uint8(dyPct)) << 24)
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpSampleLV), uint64(arg1), uint64(arg2)}, nil)
	if err != nil {
		return nil, fmt.Errorf("dsp sample-lv: %w", err)
	}
	return DecodeDSPSample(pay)
}

func (c *ProbeClient) DSPDumpShadow(sel uint32) (*DSPDumpResp, []byte, error) {
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpDumpShadow), uint64(sel)}, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("dsp dump-shadow(sel=%d): %w", sel, err)
	}
	resp, err := DecodeDSPDumpResp(pay)
	if err != nil {
		return nil, nil, err
	}
	if resp.ByteLen == 0 {
		return resp, nil, nil
	}
	data, err := c.readFallbackSpan(NKNProbeScratchVA, resp.ByteLen)
	if err != nil {
		return resp, nil, fmt.Errorf("read staged dsp dump (%dB): %w", resp.ByteLen, err)
	}
	gotCRC := crc32.ChecksumIEEE(data)
	if gotCRC != resp.CRC32 {
		return resp, data, fmt.Errorf("dsp dump crc mismatch: got 0x%08x want 0x%08x", gotCRC, resp.CRC32)
	}
	return resp, data, nil
}

func (c *ProbeClient) DSPPatchRegs(req DSPRegPatchReq) (*DSPStatus, error) {
	raw, err := EncodeDSPRegPatchReq(req)
	if err != nil {
		return nil, err
	}
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpPatchRegs)}, raw)
	if err != nil {
		return nil, fmt.Errorf("dsp patch-regs: %w", err)
	}
	return DecodeDSPStatus(pay)
}

func (c *ProbeClient) DSPPatchBlk(req DSPBlkPatchReq) (*DSPStatus, error) {
	raw, err := EncodeDSPBlkPatchReq(req)
	if err != nil {
		return nil, err
	}
	_, pay, err := c.Submit(NKNPrbCmdDSPProbe, 0, [4]uint64{uint64(NKNDSPOpPatchBlk)}, raw)
	if err != nil {
		return nil, fmt.Errorf("dsp patch-blk: %w", err)
	}
	return DecodeDSPStatus(pay)
}

// PrintDSPStatus writes a concise human-readable DSP probe status summary.
func PrintDSPStatus(w io.Writer, st *DSPStatus) {
	if w == nil || st == nil {
		return
	}
	state := "DISARMED"
	if st.Armed {
		state = fmt.Sprintf("ARMED (ttl_rem=%dms)", st.TTLRemMs)
	}
	fmt.Fprintf(w, "Nikon Z 8 EXPEED 7 DSP Probe [%s]\n", state)
	fmt.Fprintf(w, "  Shadows     : LV=%s  STILL=%s  VD=%d\n", st.LVShVAHex, st.StillShVAHex, st.RamVDCnt)
	fmt.Fprintf(w, "  Hook Hits   : LUT1(LV=%d,ST=%d)  M2(LV=%d,ST=%d)  in_flight=%d\n",
		st.Lut1Hits[0], st.Lut1Hits[1], st.M2Hits[0], st.M2Hits[1], st.InFlight)
	fmt.Fprintf(w, "  Injections  : flags=0x%x tgt=0x%x LUT1=(%d,%d,%d) reg_ovr=%d blk=%dB@0x%x saved=0x%x\n",
		st.InjFlags, st.TargetMask, st.Lut1RGB[0], st.Lut1RGB[1], st.Lut1RGB[2],
		st.RegOvrCount, st.BlkOvrLen, st.BlkOvrOff, st.ShadowSavedMask)
	fmt.Fprintf(w, "  Last M2 LV  : %v\n", st.LastM2LV)
	fmt.Fprintf(w, "  Last Base   : LV=%s  STILL=%s\n", st.LastBaseHex[0], st.LastBaseHex[1])
}

// PrintDSPSample writes a concise live NV12 patch sample summary.
func PrintDSPSample(w io.Writer, s *DSPSample) {
	if w == nil || s == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 LiveView NV12 Sample [valid=%v disp_active=%v VD=%d]\n",
		s.ValidLV, s.DispActive, s.RamVDCnt)
	fmt.Fprintf(w, "  DISP1 U1    : ctrl=0x%x fmt=0x%x %dx%d stride=(%d,%d) Y=%s UV=%s\n",
		s.DispCtrl, s.DispFmt, s.SrcW, s.SrcH, s.YStride, s.UVStride, s.YVAHex, s.UVVAHex)
	fmt.Fprintf(w, "  Patch       : (%d,%d) %dx%d  Y=%.2f [min=%d max=%d std=%.2f]  Cb=%.2f [%d..%d]  Cr=%.2f [%d..%d]\n",
		s.PatchX, s.PatchY, s.PatchW, s.PatchH,
		s.YMean, s.YMin, s.YMax, s.YStd,
		s.CbMean, s.CbMin, s.CbMax,
		s.CrMean, s.CrMin, s.CrMax)
	fmt.Fprintf(w, "  Live M2 LV  : %v  (rawY=%s rawUV=%s)\n", s.MipuM2, s.RawYHex, s.RawUVHex)
}
