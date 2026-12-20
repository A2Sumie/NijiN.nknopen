// SPDX-License-Identifier: Apache-2.0
// Clean-room host transport for Nikon Z 8 (v3.12 / EXPEED 7 SC2007) unified
// 5-coprocessor dynamic probe (NKNPRB_CMD_CEVA_PROBE = 35) via NKNPROBE.BIN:
//   - DSP #0 (CEVA-XM6 XM6_SEN), DSP #1 (CEVA-XM6 XM6_CV), DSP #2 (NeuPro-S NP2K)
//   - Nikon IPU / CvAcc / PCNNP v2.1
//   - CEVA-TeakLite-4 Core1B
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
	"strings"
)

// Frozen CEVA/NeuPro/IPU/TL4 probe constants (nknprobe_abi.h).
const (
	NKNPrbCmdCEVAProbe uint32 = 35
	NKNPrbStCEVAArmed  uint32 = 1 << 12

	NKNCEVAStatMagic     uint32 = 0x53564543 // "CEVS" LE
	NKNCEVARingMagic     uint32 = 0x52564543 // "CEVR" LE
	NKNCEVAExecReqMagic  uint32 = 0x58564543 // "CEVX" LE
	NKNCEVAExecRespMagic uint32 = 0x59564543 // "CEVY" LE
	NKNCEVADumpMagic     uint32 = 0x44564543 // "CEVD" LE
	NKNCEVAABIVersion    uint32 = 1

	NKNCEVAOpStatus      uint32 = 0
	NKNCEVAOpSniffArm    uint32 = 1
	NKNCEVAOpSniffDisarm uint32 = 2
	NKNCEVAOpSniffRead   uint32 = 3
	NKNCEVAOpExecSync    uint32 = 4
	NKNCEVAOpDumpMem     uint32 = 5

	NKNCEVAHookBDSP uint32 = 1 << 0
	NKNCEVAHookIPU  uint32 = 1 << 1
	NKNCEVAHookTL4  uint32 = 1 << 2
	NKNCEVAHookAll  uint32 = NKNCEVAHookBDSP | NKNCEVAHookIPU | NKNCEVAHookTL4

	NKNCEVARecBDSPTx  uint8 = 1
	NKNCEVARecBDSPRx  uint8 = 2
	NKNCEVARecIPUTx   uint8 = 3
	NKNCEVARecIPURx   uint8 = 4
	NKNCEVARecTL4Sync uint8 = 5

	NKNCEVARecFSnapA uint8 = 1 << 0
	NKNCEVARecFSnapB uint8 = 1 << 1

	NKNCEVAExecTgtBDSP uint32 = 0
	NKNCEVAExecTgtTL4  uint32 = 1
	NKNCEVAExecTgtIPU  uint32 = 2

	NKNCEVAExecFSkipCheck uint32 = 1 << 0

	NKNCEVADumpBDSPCBs   uint32 = 0
	NKNCEVADumpNP2KData  uint32 = 1
	NKNCEVADumpNP2KFtab  uint32 = 2
	NKNCEVADumpKRANTime  uint32 = 3
	NKNCEVADumpIPUState  uint32 = 4
	NKNCEVADumpIPUOut    uint32 = 5
	NKNCEVADumpTL4State  uint32 = 6
	NKNCEVADumpBusWins   uint32 = 7
	NKNCEVADumpNP2KM1    uint32 = 8
	NKNCEVADumpNP2KM2    uint32 = 9
	NKNCEVADumpIPUModels uint32 = 10

	NKNCEVARingCap       uint32 = 64
	NKNCEVADefaultTTLMs  uint32 = 60000
	NKNCEVAMaxTTLMs      uint32 = 300000
	NKNCEVADumpChunkMax  uint32 = 61440
	NKNCEVAStatusSize    uint32 = 256
	NKNCEVARecSize       uint32 = 192
	NKNCEVARingHdrSize   uint32 = 32
	NKNCEVAExecReqSize   uint32 = 80
	NKNCEVAExecRespSize  uint32 = 96
	NKNCEVADumpRespSize  uint32 = 32
)

// IsCEVAIdentBusPA checks Nikon Z 8 SC2007 Bank-A / Bank-B ident bus windows.
func IsCEVAIdentBusPA(pa uint64) bool {
	return (pa >= 0x0A00000000 && pa < 0x0A40000000) ||
		(pa >= 0x0840000000 && pa < 0x08C0000000)
}

// CEVADumpSelName returns the canonical name for a NKNCEVA_DUMP_* selector.
func CEVADumpSelName(sel uint32) string {
	switch sel {
	case NKNCEVADumpBDSPCBs:
		return "bdsp-cbs"
	case NKNCEVADumpNP2KData:
		return "np2k-data"
	case NKNCEVADumpNP2KFtab:
		return "np2k-ftab"
	case NKNCEVADumpKRANTime:
		return "kran-time"
	case NKNCEVADumpIPUState:
		return "ipu-state"
	case NKNCEVADumpIPUOut:
		return "ipu-out"
	case NKNCEVADumpTL4State:
		return "tl4-state"
	case NKNCEVADumpBusWins:
		return "bus-wins"
	case NKNCEVADumpNP2KM1:
		return "np2k-m1"
	case NKNCEVADumpNP2KM2:
		return "np2k-m2"
	case NKNCEVADumpIPUModels:
		return "ipu-models"
	default:
		return fmt.Sprintf("sel-%d", sel)
	}
}

// ParseCEVADumpSel parses a selector string into NKNCEVADump*.
func ParseCEVADumpSel(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "bdsp-cbs", "bdsp_cbs", "bdsp":
		return NKNCEVADumpBDSPCBs, nil
	case "1", "np2k-data", "np2k_data":
		return NKNCEVADumpNP2KData, nil
	case "2", "np2k-ftab", "np2k_ftab", "ftab":
		return NKNCEVADumpNP2KFtab, nil
	case "3", "kran-time", "kran_time", "kran":
		return NKNCEVADumpKRANTime, nil
	case "4", "ipu-state", "ipu_state", "ipu":
		return NKNCEVADumpIPUState, nil
	case "5", "ipu-out", "ipu_out":
		return NKNCEVADumpIPUOut, nil
	case "6", "tl4-state", "tl4_state", "tl4":
		return NKNCEVADumpTL4State, nil
	case "7", "bus-wins", "bus_wins", "bus":
		return NKNCEVADumpBusWins, nil
	case "8", "np2k-m1", "np2k_m1", "m1":
		return NKNCEVADumpNP2KM1, nil
	case "9", "np2k-m2", "np2k_m2", "m2":
		return NKNCEVADumpNP2KM2, nil
	case "10", "ipu-models", "ipu_models", "pcnnp":
		return NKNCEVADumpIPUModels, nil
	default:
		return 0, fmt.Errorf("unknown ceva dump selector %q (want bdsp-cbs|np2k-data|np2k-ftab|kran-time|ipu-state|ipu-out|tl4-state|bus-wins|np2k-m1|np2k-m2|ipu-models)", s)
	}
}

// ParseCEVAHookMask parses comma-separated hook names (all|bdsp|ipu|tl4 or numeric mask).
func ParseCEVAHookMask(s string) (uint32, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "all" || s == "7" {
		return NKNCEVAHookAll, nil
	}
	var mask uint32
	for _, tok := range strings.Split(s, ",") {
		switch strings.TrimSpace(tok) {
		case "bdsp", "xm6", "np2k", "1":
			mask |= NKNCEVAHookBDSP
		case "ipu", "pcnnp", "2":
			mask |= NKNCEVAHookIPU
		case "tl4", "4":
			mask |= NKNCEVAHookTL4
		case "all":
			mask |= NKNCEVAHookAll
		default:
			return 0, fmt.Errorf("unknown ceva hook %q (want all|bdsp|ipu|tl4)", tok)
		}
	}
	if mask == 0 {
		return 0, fmt.Errorf("empty hook mask")
	}
	return mask, nil
}

// ParseCEVAExecTarget parses bdsp|tl4|ipu into NKNCEVAExecTgt*.
func ParseCEVAExecTarget(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "bdsp", "xm6", "np2k", "dsp":
		return NKNCEVAExecTgtBDSP, nil
	case "1", "tl4":
		return NKNCEVAExecTgtTL4, nil
	case "2", "ipu", "pcnnp":
		return NKNCEVAExecTgtIPU, nil
	default:
		return 0, fmt.Errorf("unknown ceva exec target %q (want bdsp|tl4|ipu)", s)
	}
}

// CEVARecKindName returns a short label for nknprb_ceva_rec_t.kind.
func CEVARecKindName(kind uint8) string {
	switch kind {
	case NKNCEVARecBDSPTx:
		return "BDSP_TX"
	case NKNCEVARecBDSPRx:
		return "BDSP_RX"
	case NKNCEVARecIPUTx:
		return "IPU_TX"
	case NKNCEVARecIPURx:
		return "IPU_RX"
	case NKNCEVARecTL4Sync:
		return "TL4_SYNC"
	default:
		return fmt.Sprintf("KIND_%d", kind)
	}
}

// BDspFuncName returns the verified Z 8 v3.12 operator name for (dspID, funcID).
func BDspFuncName(dspID uint8, funcID uint32) string {
	switch dspID {
	case 0: // XM6_SEN
		switch funcID {
		case 0x00:
			return "CPC_Init"
		case 0x02:
			return "VSL_Init"
		case 0x04:
			return "ClusterPixelCorrection"
		case 0x06:
			return "Nrmap"
		case 0x07:
			return "FaceMap_RGB_P888"
		case 0x08:
			return "FaceMap_RGB_I12"
		case 0x09:
			return "D_Lighting"
		case 0x0A:
			return "HdrComposition"
		case 0x0B:
			return "LongExposeNR"
		case 0x0C:
			return "RGBLUT"
		case 0x0D:
			return "Bishou"
		case 0x0E:
			return "ImageComposition"
		case 0x0F:
			return "ImageCompYCC2RGBA"
		case 0x10:
			return "ImageCompLv"
		case 0x11:
			return "SeqComp_Votemask"
		case 0x12:
			return "SeqComp_Prepare"
		case 0x13:
			return "SeqComp_Update"
		case 0x14:
			return "SeqComp_Last"
		case 0x21:
			return "NlgCirc_1"
		case 0x22:
			return "NlgCirc_2"
		}
	case 1: // XM6_CV
		switch funcID {
		case 0x16:
			return "CMdcsk_Xm6Api"
		case 0x18:
			return "MovingDetector"
		case 0x19:
			return "KRAN_Initialize"
		case 0x1A:
			return "KRAN_RunKLTRANSAC"
		case 0x1B:
			return "KRAN_RunFAST"
		}
	case 2: // NP2K (NeuPro-S)
		switch funcID {
		case 0x1D:
			return "CCdnnNetwork_Init"
		case 0x1E:
			return "CCdnnNetwork_Release"
		case 0x1F:
			return "CAnimalDetectionApi"
		case 0x20:
			return "CVehicleDetectionApi"
		}
	}
	return fmt.Sprintf("DSP%d_fn0x%02x", dspID, funcID)
}

// IPUMsgName returns the verified Z 8 v3.12 PCNNP v2.1 model name for msgID.
func IPUMsgName(msgID uint32) string {
	switch msgID {
	case 0x02BC:
		return "PCNNP_0_FaceHead_384x256"
	case 0x02C6:
		return "PCNNP_1_Dense32x32_FP16"
	case 0x02D0:
		return "PCNNP_2_Crop12_32x32"
	case 0x02E4:
		return "PCNNP_3_Det2Scale30_384x256"
	case 0x02E8:
		return "PCNNP_6_Det2ScaleA_384x256"
	case 0x02EE:
		return "PCNNP_4_Det2Scale26_384x256"
	case 0x02F2:
		return "PCNNP_7_Det2ScaleB_384x256"
	case 0x02F8:
		return "PCNNP_5_Classify7_384x256"
	case 0x0302:
		return "PCNNP_8_Airplane_384x256"
	case 0x038E:
		return "IPU_Init"
	case 0x03E8:
		return "IPU_SubCrop_Slot1_2"
	default:
		return fmt.Sprintf("IPU_0x%04x", msgID)
	}
}

// TL4ChanName returns the verified Z 8 v3.12 CEVA-TL4 channel name.
func TL4ChanName(ch uint32) string {
	switch ch {
	case 0:
		return "TL4_PDAF"
	case 1:
		return "TL4_LPCM"
	case 2:
		return "TL4_AAC"
	default:
		return fmt.Sprintf("TL4_CH%d", ch)
	}
}

// CEVAStatus matches nknprb_ceva_status_t (256 bytes LE).
type CEVAStatus struct {
	Magic           uint32    `json:"magic"`
	Version         uint32    `json:"version"`
	ArmedMask       uint32    `json:"armed_mask"`
	TTLRemMs        uint32    `json:"ttl_rem_ms"`
	RingHead        uint32    `json:"ring_head"`
	RingCap         uint32    `json:"ring_cap"`
	RingDropped     uint32    `json:"ring_dropped"`
	InFlight        uint32    `json:"in_flight"`
	DSPState        [3]uint32 `json:"dsp_state"`
	DSPFullFlags    uint32    `json:"dsp_full_flags"`
	DSPQ0Cnt        [3]uint32 `json:"dsp_q0_cnt"`
	NP2KLoadedMask  uint32    `json:"np2k_loaded_mask"`
	DSPQ1Cnt        [3]uint32 `json:"dsp_q1_cnt"`
	NP2KInit        uint32    `json:"np2k_init"`
	DSPActiveFn0    [3]uint32 `json:"dsp_active_fn0"`
	NP2KPrivVA      uint32    `json:"np2k_priv_va"`
	DSPActiveFn1    [3]uint32 `json:"dsp_active_fn1"`
	IPUReady        uint32    `json:"ipu_ready"`
	DSPMMIOSt54     [3]uint32 `json:"dsp_mmio_st54"`
	IPUAssetsLoaded uint32    `json:"ipu_assets_loaded"`
	NP2KLastMsg     [4]uint32 `json:"np2k_last_msg"`
	IPUFifoCnt      uint32    `json:"ipu_fifo_cnt"`
	IPUIrqStat      uint32    `json:"ipu_irq_stat"`
	IPUIrqMask      uint32    `json:"ipu_irq_mask"`
	IPUReset        uint32    `json:"ipu_reset"`
	IPUIrqCnt       uint32    `json:"ipu_irq_cnt"`
	IPUTraceSt      uint32    `json:"ipu_trace_st"`
	IPUModelMask    uint32    `json:"ipu_model_mask"`
	IPUDescW        uint16    `json:"ipu_desc_w"`
	IPUDescH        uint16    `json:"ipu_desc_h"`
	IPUDescCycles   [4]uint32 `json:"ipu_desc_cycles"`
	IPUDescSlot     uint16    `json:"ipu_desc_slot"`
	IPUDescNumDet   uint16    `json:"ipu_desc_num_det"`
	TL4Stat54       uint32    `json:"tl4_stat54"`
	TL4Stat60       uint32    `json:"tl4_stat60"`
	TL4ChMask       uint32    `json:"tl4_ch_mask"`
	TL4Booted       uint32    `json:"tl4_booted"`
	TL4RPCCnt       uint32    `json:"tl4_rpc_cnt"`
	BDSPTxHits      uint32    `json:"bdsp_tx_hits"`
	BDSPRxHits      uint32    `json:"bdsp_rx_hits"`
	IPUTxHits       uint32    `json:"ipu_tx_hits"`
	IPURxHits       uint32    `json:"ipu_rx_hits"`
	TL4Hits         uint32    `json:"tl4_hits"`
	AutoDisarmCnt   uint32    `json:"auto_disarm_cnt"`
	IPUDescInPA     uint64    `json:"ipu_desc_in_pa"`
	IPUDescInPAHex  string    `json:"ipu_desc_in_pa_hex"`
	IPUDescOutPA    uint64    `json:"ipu_desc_out_pa"`
	IPUDescOutPAHex string    `json:"ipu_desc_out_pa_hex"`
}

// DecodeCEVAStatus parses a 256-byte nknprb_ceva_status_t wire payload.
func DecodeCEVAStatus(raw []byte) (*CEVAStatus, error) {
	if len(raw) < int(NKNCEVAStatusSize) {
		return nil, fmt.Errorf("ceva_status too short: %dB < %dB", len(raw), NKNCEVAStatusSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNCEVAStatMagic {
		return nil, fmt.Errorf("ceva_status bad magic 0x%08x (want 0x%08x \"CEVS\")", magic, NKNCEVAStatMagic)
	}
	dims := le.Uint32(raw[0xAC:0xB0])
	slotDet := le.Uint32(raw[0xC0:0xC4])
	inPA := le.Uint64(raw[0xF0:0xF8])
	outPA := le.Uint64(raw[0xF8:0x100])
	st := &CEVAStatus{
		Magic:           magic,
		Version:         le.Uint32(raw[0x04:0x08]),
		ArmedMask:       le.Uint32(raw[0x08:0x0C]),
		TTLRemMs:        le.Uint32(raw[0x0C:0x10]),
		RingHead:        le.Uint32(raw[0x10:0x14]),
		RingCap:         le.Uint32(raw[0x14:0x18]),
		RingDropped:     le.Uint32(raw[0x18:0x1C]),
		InFlight:        le.Uint32(raw[0x1C:0x20]),
		DSPState:        [3]uint32{le.Uint32(raw[0x20:0x24]), le.Uint32(raw[0x24:0x28]), le.Uint32(raw[0x28:0x2C])},
		DSPFullFlags:    le.Uint32(raw[0x2C:0x30]),
		DSPQ0Cnt:        [3]uint32{le.Uint32(raw[0x30:0x34]), le.Uint32(raw[0x34:0x38]), le.Uint32(raw[0x38:0x3C])},
		NP2KLoadedMask:  le.Uint32(raw[0x3C:0x40]),
		DSPQ1Cnt:        [3]uint32{le.Uint32(raw[0x40:0x44]), le.Uint32(raw[0x44:0x48]), le.Uint32(raw[0x48:0x4C])},
		NP2KInit:        le.Uint32(raw[0x4C:0x50]),
		DSPActiveFn0:    [3]uint32{le.Uint32(raw[0x50:0x54]), le.Uint32(raw[0x54:0x58]), le.Uint32(raw[0x58:0x5C])},
		NP2KPrivVA:      le.Uint32(raw[0x5C:0x60]),
		DSPActiveFn1:    [3]uint32{le.Uint32(raw[0x60:0x64]), le.Uint32(raw[0x64:0x68]), le.Uint32(raw[0x68:0x6C])},
		IPUReady:        le.Uint32(raw[0x6C:0x70]),
		DSPMMIOSt54:     [3]uint32{le.Uint32(raw[0x70:0x74]), le.Uint32(raw[0x74:0x78]), le.Uint32(raw[0x78:0x7C])},
		IPUAssetsLoaded: le.Uint32(raw[0x7C:0x80]),
		NP2KLastMsg: [4]uint32{
			le.Uint32(raw[0x80:0x84]), le.Uint32(raw[0x84:0x88]),
			le.Uint32(raw[0x88:0x8C]), le.Uint32(raw[0x8C:0x90]),
		},
		IPUFifoCnt:   le.Uint32(raw[0x90:0x94]),
		IPUIrqStat:   le.Uint32(raw[0x94:0x98]),
		IPUIrqMask:   le.Uint32(raw[0x98:0x9C]),
		IPUReset:     le.Uint32(raw[0x9C:0xA0]),
		IPUIrqCnt:    le.Uint32(raw[0xA0:0xA4]),
		IPUTraceSt:   le.Uint32(raw[0xA4:0xA8]),
		IPUModelMask: le.Uint32(raw[0xA8:0xAC]),
		IPUDescW:     uint16(dims & 0xFFFF),
		IPUDescH:     uint16(dims >> 16),
		IPUDescCycles: [4]uint32{
			le.Uint32(raw[0xB0:0xB4]), le.Uint32(raw[0xB4:0xB8]),
			le.Uint32(raw[0xB8:0xBC]), le.Uint32(raw[0xBC:0xC0]),
		},
		IPUDescSlot:     uint16(slotDet & 0xFFFF),
		IPUDescNumDet:   uint16(slotDet >> 16),
		TL4Stat54:       le.Uint32(raw[0xC4:0xC8]),
		TL4Stat60:       le.Uint32(raw[0xC8:0xCC]),
		TL4ChMask:       le.Uint32(raw[0xCC:0xD0]),
		TL4Booted:       le.Uint32(raw[0xD0:0xD4]),
		TL4RPCCnt:       le.Uint32(raw[0xD4:0xD8]),
		BDSPTxHits:      le.Uint32(raw[0xD8:0xDC]),
		BDSPRxHits:      le.Uint32(raw[0xDC:0xE0]),
		IPUTxHits:       le.Uint32(raw[0xE0:0xE4]),
		IPURxHits:       le.Uint32(raw[0xE4:0xE8]),
		TL4Hits:         le.Uint32(raw[0xE8:0xEC]),
		AutoDisarmCnt:   le.Uint32(raw[0xEC:0xF0]),
		IPUDescInPA:     inPA,
		IPUDescInPAHex:  fmt.Sprintf("0x%010x", inPA),
		IPUDescOutPA:    outPA,
		IPUDescOutPAHex: fmt.Sprintf("0x%010x", outPA),
	}
	return st, nil
}

// CEVARec matches nknprb_ceva_rec_t (192 bytes LE).
type CEVARec struct {
	Seq          uint32 `json:"seq"`
	TSUs         uint32 `json:"ts_us"`
	DurUs        uint32 `json:"dur_us"`
	Kind         uint8  `json:"kind"`
	KindName     string `json:"kind_name"`
	UnitID       uint8  `json:"unit_id"`
	Prio         uint8  `json:"prio"`
	Flags        uint8  `json:"flags"`
	FuncOrMsg    uint32 `json:"func_or_msg"`
	Symbol       string `json:"symbol"`
	ResultStatus uint32 `json:"result_status"`
	Aux0         uint32 `json:"aux0"`
	Aux1         uint32 `json:"aux1"`
	Ptr0         uint64 `json:"ptr0"`
	Ptr1         uint64 `json:"ptr1"`
	Ptr2         uint64 `json:"ptr2"`
	Ptr3         uint64 `json:"ptr3"`
	SnapAHex     string `json:"snap_a_hex,omitempty"`
	SnapBHex     string `json:"snap_b_hex,omitempty"`
}

// CEVARingHdr matches nknprb_ceva_ring_hdr_t (32 bytes LE).
type CEVARingHdr struct {
	Magic       uint32 `json:"magic"`
	Version     uint32 `json:"version"`
	RingHead    uint32 `json:"ring_head"`
	RingDropped uint32 `json:"ring_dropped"`
	StartSeq    uint32 `json:"start_seq"`
	Count       uint32 `json:"count"`
	ByteLen     uint32 `json:"byte_len"`
	CRC32       uint32 `json:"crc32"`
	CRC32Hex    string `json:"crc32_hex"`
}

// CEVARingDump combines the 32 B CEVR header and decoded records.
type CEVARingDump struct {
	Header  CEVARingHdr `json:"header"`
	Records []CEVARec   `json:"records"`
}

// DecodeCEVARingHdr parses a 32-byte nknprb_ceva_ring_hdr_t.
func DecodeCEVARingHdr(raw []byte) (*CEVARingHdr, error) {
	if len(raw) < int(NKNCEVARingHdrSize) {
		return nil, fmt.Errorf("ceva_ring_hdr too short: %dB < %dB", len(raw), NKNCEVARingHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNCEVARingMagic {
		return nil, fmt.Errorf("ceva_ring_hdr bad magic 0x%08x (want 0x%08x \"CEVR\")", magic, NKNCEVARingMagic)
	}
	crc := le.Uint32(raw[0x1C:0x20])
	return &CEVARingHdr{
		Magic:       magic,
		Version:     le.Uint32(raw[0x04:0x08]),
		RingHead:    le.Uint32(raw[0x08:0x0C]),
		RingDropped: le.Uint32(raw[0x0C:0x10]),
		StartSeq:    le.Uint32(raw[0x10:0x14]),
		Count:       le.Uint32(raw[0x14:0x18]),
		ByteLen:     le.Uint32(raw[0x18:0x1C]),
		CRC32:       crc,
		CRC32Hex:    fmt.Sprintf("0x%08x", crc),
	}, nil
}

// DecodeCEVARingDump validates IEEE CRC-32 and decodes a full CEVR staged blob.
func DecodeCEVARingDump(raw []byte) (*CEVARingDump, error) {
	hdr, err := DecodeCEVARingHdr(raw)
	if err != nil {
		return nil, err
	}
	wantLen := NKNCEVARingHdrSize + hdr.Count*NKNCEVARecSize
	if hdr.ByteLen != wantLen || uint32(len(raw)) < wantLen {
		return nil, fmt.Errorf("ceva_ring length mismatch: hdr.byte_len=%d want=%d got=%d", hdr.ByteLen, wantLen, len(raw))
	}
	chk := make([]byte, wantLen)
	copy(chk, raw[:wantLen])
	chk[0x1C], chk[0x1D], chk[0x1E], chk[0x1F] = 0, 0, 0, 0
	if gotCRC := crc32.ChecksumIEEE(chk); gotCRC != hdr.CRC32 {
		return nil, fmt.Errorf("ceva_ring crc32 mismatch: got 0x%08x want 0x%08x", gotCRC, hdr.CRC32)
	}
	le := binary.LittleEndian
	recs := make([]CEVARec, hdr.Count)
	for i := uint32(0); i < hdr.Count; i++ {
		off := NKNCEVARingHdrSize + i*NKNCEVARecSize
		b := raw[off : off+NKNCEVARecSize]
		kind := b[0x0C]
		unit := b[0x0D]
		fn := le.Uint32(b[0x10:0x14])
		var sym string
		switch kind {
		case NKNCEVARecBDSPTx, NKNCEVARecBDSPRx:
			sym = BDspFuncName(unit, fn)
		case NKNCEVARecIPUTx, NKNCEVARecIPURx:
			sym = IPUMsgName(fn)
		case NKNCEVARecTL4Sync:
			sym = TL4ChanName(fn)
		default:
			sym = fmt.Sprintf("0x%x", fn)
		}
		flags := b[0x0F]
		r := CEVARec{
			Seq:          le.Uint32(b[0x00:0x04]),
			TSUs:         le.Uint32(b[0x04:0x08]),
			DurUs:        le.Uint32(b[0x08:0x0C]),
			Kind:         kind,
			KindName:     CEVARecKindName(kind),
			UnitID:       unit,
			Prio:         b[0x0E],
			Flags:        flags,
			FuncOrMsg:    fn,
			Symbol:       sym,
			ResultStatus: le.Uint32(b[0x14:0x18]),
			Aux0:         le.Uint32(b[0x18:0x1C]),
			Aux1:         le.Uint32(b[0x1C:0x20]),
			Ptr0:         le.Uint64(b[0x20:0x28]),
			Ptr1:         le.Uint64(b[0x28:0x30]),
			Ptr2:         le.Uint64(b[0x30:0x38]),
			Ptr3:         le.Uint64(b[0x38:0x40]),
		}
		if (flags & NKNCEVARecFSnapA) != 0 {
			r.SnapAHex = hex.EncodeToString(b[0x40:0x80])
		}
		if (flags & NKNCEVARecFSnapB) != 0 {
			r.SnapBHex = hex.EncodeToString(b[0x80:0xC0])
		}
		recs[i] = r
	}
	return &CEVARingDump{Header: *hdr, Records: recs}, nil
}

// CEVAExecReq matches nknprb_ceva_exec_req_t (80 bytes LE).
type CEVAExecReq struct {
	Target        uint32 `json:"target"`
	UnitID        uint32 `json:"unit_id"`
	FuncOrMsg     uint32 `json:"func_or_msg"`
	Prio          uint32 `json:"prio"`
	ParamSize     uint32 `json:"param_size"`
	TimeoutMs     uint32 `json:"timeout_ms"`
	Flags         uint32 `json:"flags"`
	InParamPA     uint64 `json:"in_param_pa"`
	OutParamPA    uint64 `json:"out_param_pa"`
	InCleanLen    uint32 `json:"in_clean_len"`
	OutInvLen     uint32 `json:"out_inv_len"`
	ExtraCleanLen uint32 `json:"extra_clean_len"`
	ExtraInvLen   uint32 `json:"extra_inv_len"`
	ExtraCleanPA  uint64 `json:"extra_clean_pa"`
	ExtraInvPA    uint64 `json:"extra_inv_pa"`
}

// EncodeCEVAExecReq validates ident PA bus rules and serializes into 80 bytes LE.
func EncodeCEVAExecReq(r CEVAExecReq) ([]byte, error) {
	if r.Target > NKNCEVAExecTgtIPU {
		return nil, fmt.Errorf("ceva exec bad target %d (want 0..2)", r.Target)
	}
	if r.InParamPA != 0 && !IsCEVAIdentBusPA(r.InParamPA) {
		return nil, fmt.Errorf("in_param_pa 0x%x outside SC2007 ident Bank-A/Bank-B bus windows", r.InParamPA)
	}
	if r.OutParamPA != 0 && !IsCEVAIdentBusPA(r.OutParamPA) {
		return nil, fmt.Errorf("out_param_pa 0x%x outside SC2007 ident Bank-A/Bank-B bus windows", r.OutParamPA)
	}
	buf := make([]byte, NKNCEVAExecReqSize)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], NKNCEVAExecReqMagic)
	le.PutUint32(buf[0x04:0x08], r.Target)
	le.PutUint32(buf[0x08:0x0C], r.UnitID)
	le.PutUint32(buf[0x0C:0x10], r.FuncOrMsg)
	le.PutUint32(buf[0x10:0x14], r.Prio)
	le.PutUint32(buf[0x14:0x18], r.ParamSize)
	le.PutUint32(buf[0x18:0x1C], r.TimeoutMs)
	le.PutUint32(buf[0x1C:0x20], r.Flags)
	le.PutUint64(buf[0x20:0x28], r.InParamPA)
	le.PutUint64(buf[0x28:0x30], r.OutParamPA)
	le.PutUint32(buf[0x30:0x34], r.InCleanLen)
	le.PutUint32(buf[0x34:0x38], r.OutInvLen)
	le.PutUint32(buf[0x38:0x3C], r.ExtraCleanLen)
	le.PutUint32(buf[0x3C:0x40], r.ExtraInvLen)
	le.PutUint64(buf[0x40:0x48], r.ExtraCleanPA)
	le.PutUint64(buf[0x48:0x50], r.ExtraInvPA)
	return buf, nil
}

// CEVAExecResp matches nknprb_ceva_exec_resp_t (96 bytes LE).
type CEVAExecResp struct {
	Magic         uint32    `json:"magic"`
	Target        uint32    `json:"target"`
	ExecRC        uint32    `json:"exec_rc"`
	ResultStatus  uint32    `json:"result_status"`
	DurUs         uint32    `json:"dur_us"`
	StateBefore   uint32    `json:"state_before"`
	StateAfter    uint32    `json:"state_after"`
	Aux0          uint32    `json:"aux0"`
	AuxCycles     [4]uint32 `json:"aux_cycles"`
	InParamPA     uint64    `json:"in_param_pa"`
	InParamPAHex  string    `json:"in_param_pa_hex"`
	OutParamPA    uint64    `json:"out_param_pa"`
	OutParamPAHex string    `json:"out_param_pa_hex"`
	OutHeadHex    string    `json:"out_head_hex"`
}

// DecodeCEVAExecResp parses a 96-byte nknprb_ceva_exec_resp_t wire payload.
func DecodeCEVAExecResp(raw []byte) (*CEVAExecResp, error) {
	if len(raw) < int(NKNCEVAExecRespSize) {
		return nil, fmt.Errorf("ceva_exec_resp too short: %dB < %dB", len(raw), NKNCEVAExecRespSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNCEVAExecRespMagic {
		return nil, fmt.Errorf("ceva_exec_resp bad magic 0x%08x (want 0x%08x \"CEVY\")", magic, NKNCEVAExecRespMagic)
	}
	inPA := le.Uint64(raw[0x30:0x38])
	outPA := le.Uint64(raw[0x38:0x40])
	return &CEVAExecResp{
		Magic:        magic,
		Target:       le.Uint32(raw[0x04:0x08]),
		ExecRC:       le.Uint32(raw[0x08:0x0C]),
		ResultStatus: le.Uint32(raw[0x0C:0x10]),
		DurUs:        le.Uint32(raw[0x10:0x14]),
		StateBefore:  le.Uint32(raw[0x14:0x18]),
		StateAfter:   le.Uint32(raw[0x18:0x1C]),
		Aux0:         le.Uint32(raw[0x1C:0x20]),
		AuxCycles: [4]uint32{
			le.Uint32(raw[0x20:0x24]), le.Uint32(raw[0x24:0x28]),
			le.Uint32(raw[0x28:0x2C]), le.Uint32(raw[0x2C:0x30]),
		},
		InParamPA:     inPA,
		InParamPAHex:  fmt.Sprintf("0x%010x", inPA),
		OutParamPA:    outPA,
		OutParamPAHex: fmt.Sprintf("0x%010x", outPA),
		OutHeadHex:    hex.EncodeToString(raw[0x40:0x60]),
	}, nil
}

// CEVADumpResp matches nknprb_ceva_dump_resp_t (32 bytes LE).
type CEVADumpResp struct {
	Magic     uint32 `json:"magic"`
	Sel       uint32 `json:"sel"`
	SelName   string `json:"sel_name"`
	SrcVA     uint64 `json:"src_va"`
	SrcVAHex  string `json:"src_va_hex"`
	TotalSize uint32 `json:"total_size"`
	ByteLen   uint32 `json:"byte_len"`
	CRC32     uint32 `json:"crc32"`
	CRC32Hex  string `json:"crc32_hex"`
	Faulted   bool   `json:"faulted"`
}

// DecodeCEVADumpResp parses a 32-byte nknprb_ceva_dump_resp_t wire payload.
func DecodeCEVADumpResp(raw []byte) (*CEVADumpResp, error) {
	if len(raw) < int(NKNCEVADumpRespSize) {
		return nil, fmt.Errorf("ceva_dump_resp too short: %dB < %dB", len(raw), NKNCEVADumpRespSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNCEVADumpMagic {
		return nil, fmt.Errorf("ceva_dump_resp bad magic 0x%08x (want 0x%08x \"CEVD\")", magic, NKNCEVADumpMagic)
	}
	sel := le.Uint32(raw[0x04:0x08])
	srcVA := le.Uint64(raw[0x08:0x10])
	crc := le.Uint32(raw[0x18:0x1C])
	return &CEVADumpResp{
		Magic:     magic,
		Sel:       sel,
		SelName:   CEVADumpSelName(sel),
		SrcVA:     srcVA,
		SrcVAHex:  fmt.Sprintf("0x%010x", srcVA),
		TotalSize: le.Uint32(raw[0x10:0x14]),
		ByteLen:   le.Uint32(raw[0x14:0x18]),
		CRC32:     crc,
		CRC32Hex:  fmt.Sprintf("0x%08x", crc),
		Faulted:   le.Uint32(raw[0x1C:0x20]) != 0,
	}, nil
}

// ---------------- ProbeClient CEVA/NeuPro/IPU/TL4 Methods ----------------

func (c *ProbeClient) CEVAStatus() (*CEVAStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdCEVAProbe, 0, [4]uint64{uint64(NKNCEVAOpStatus)}, nil)
	if err != nil {
		return nil, fmt.Errorf("ceva status: %w", err)
	}
	return DecodeCEVAStatus(pay)
}

func (c *ProbeClient) CEVASniffArm(hookMask, ttlMs uint32) (*CEVAStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdCEVAProbe, 0, [4]uint64{
		uint64(NKNCEVAOpSniffArm), uint64(hookMask), uint64(ttlMs),
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("ceva sniff-arm: %w", err)
	}
	return DecodeCEVAStatus(pay)
}

func (c *ProbeClient) CEVASniffDisarm() (*CEVAStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdCEVAProbe, 0, [4]uint64{uint64(NKNCEVAOpSniffDisarm)}, nil)
	if err != nil {
		return nil, fmt.Errorf("ceva sniff-disarm: %w", err)
	}
	return DecodeCEVAStatus(pay)
}

func (c *ProbeClient) CEVASniffRead(startSeq uint32, reset bool) (*CEVARingDump, []byte, error) {
	var flags uint64
	if reset {
		flags = 1
	}
	_, pay, err := c.Submit(NKNPrbCmdCEVAProbe, 0, [4]uint64{
		uint64(NKNCEVAOpSniffRead), uint64(startSeq), flags,
	}, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("ceva sniff-read: %w", err)
	}
	hdr, err := DecodeCEVARingHdr(pay)
	if err != nil {
		return nil, nil, err
	}
	raw, err := c.readFallbackSpan(NKNProbeScratchVA, hdr.ByteLen)
	if err != nil {
		return nil, nil, fmt.Errorf("read staged ceva ring (%dB): %w", hdr.ByteLen, err)
	}
	dump, err := DecodeCEVARingDump(raw)
	if err != nil {
		return nil, raw, err
	}
	return dump, raw, nil
}

func (c *ProbeClient) CEVAExecSync(req CEVAExecReq) (*CEVAExecResp, error) {
	raw, err := EncodeCEVAExecReq(req)
	if err != nil {
		return nil, err
	}
	_, pay, err := c.Submit(NKNPrbCmdCEVAProbe, 0, [4]uint64{uint64(NKNCEVAOpExecSync)}, raw)
	if err != nil {
		return nil, fmt.Errorf("ceva exec-sync: %w", err)
	}
	return DecodeCEVAExecResp(pay)
}

func (c *ProbeClient) CEVADumpChunk(sel, byteOff uint32) (*CEVADumpResp, []byte, error) {
	_, pay, err := c.Submit(NKNPrbCmdCEVAProbe, 0, [4]uint64{
		uint64(NKNCEVAOpDumpMem), uint64(sel), uint64(byteOff),
	}, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("ceva dump(sel=%d,off=%d): %w", sel, byteOff, err)
	}
	resp, err := DecodeCEVADumpResp(pay)
	if err != nil {
		return nil, nil, err
	}
	if resp.ByteLen == 0 {
		return resp, nil, nil
	}
	data, err := c.readFallbackSpan(NKNProbeScratchVA, resp.ByteLen)
	if err != nil {
		return resp, nil, fmt.Errorf("read staged ceva dump (%dB): %w", resp.ByteLen, err)
	}
	if gotCRC := crc32.ChecksumIEEE(data); gotCRC != resp.CRC32 {
		return resp, data, fmt.Errorf("ceva dump crc mismatch at off=%d: got 0x%08x want 0x%08x", byteOff, gotCRC, resp.CRC32)
	}
	return resp, data, nil
}

// CEVADumpMem pulls the full selector (auto-paging 60 KiB chunks for large regions).
// If maxBytes > 0, stops after at most maxBytes bytes.
func (c *ProbeClient) CEVADumpMem(sel, maxBytes uint32, progress io.Writer) (*CEVADumpResp, []byte, error) {
	first, chunk, err := c.CEVADumpChunk(sel, 0)
	if err != nil {
		return first, chunk, err
	}
	target := first.TotalSize
	if maxBytes > 0 && maxBytes < target {
		target = maxBytes
	}
	if uint32(len(chunk)) >= target {
		out := chunk[:target]
		summary := *first
		summary.ByteLen = uint32(len(out))
		summary.CRC32 = crc32.ChecksumIEEE(out)
		summary.CRC32Hex = fmt.Sprintf("0x%08x", summary.CRC32)
		return &summary, out, nil
	}
	buf := make([]byte, 0, target)
	buf = append(buf, chunk...)
	anyFault := first.Faulted
	for uint32(len(buf)) < target {
		off := uint32(len(buf))
		if progress != nil {
			fmt.Fprintf(progress, "\r  dumping %s: %d / %d B (%.1f%%)",
				first.SelName, off, target, 100.0*float64(off)/float64(target))
		}
		cr, cd, cerr := c.CEVADumpChunk(sel, off)
		if cerr != nil {
			return first, buf, cerr
		}
		anyFault = anyFault || cr.Faulted
		if len(cd) == 0 {
			break
		}
		rem := target - uint32(len(buf))
		if uint32(len(cd)) > rem {
			cd = cd[:rem]
		}
		buf = append(buf, cd...)
	}
	if progress != nil {
		fmt.Fprintf(progress, "\r  dumping %s: %d / %d B (100.0%%)\n", first.SelName, len(buf), target)
	}
	summary := *first
	summary.ByteLen = uint32(len(buf))
	summary.CRC32 = crc32.ChecksumIEEE(buf)
	summary.CRC32Hex = fmt.Sprintf("0x%08x", summary.CRC32)
	summary.Faulted = anyFault
	return &summary, buf, nil
}

// PrintCEVAStatus writes a concise 5-coprocessor summary.
func PrintCEVAStatus(w io.Writer, st *CEVAStatus) {
	if w == nil || st == nil {
		return
	}
	armStr := "DISARMED"
	if st.ArmedMask != 0 {
		armStr = fmt.Sprintf("ARMED mask=0x%x ttl_rem=%dms in_flight=%d", st.ArmedMask, st.TTLRemMs, st.InFlight)
	}
	fmt.Fprintf(w, "Nikon Z 8 EXPEED 7 Coprocessor Probe [%s]\n", armStr)
	fmt.Fprintf(w, "  Ring        : head=%d cap=%d dropped=%d  hits(BDSP=%d/%d IPU=%d/%d TL4=%d) auto_disarm=%d\n",
		st.RingHead, st.RingCap, st.RingDropped,
		st.BDSPTxHits, st.BDSPRxHits, st.IPUTxHits, st.IPURxHits, st.TL4Hits, st.AutoDisarmCnt)
	names := [3]string{"DSP#0 XM6_SEN", "DSP#1 XM6_CV ", "DSP#2 NP2K   "}
	for i := 0; i < 3; i++ {
		fmt.Fprintf(w, "  %s: state=%d q=(%d,%d) act=(0x%x,0x%x) mmio54=0x%08x\n",
			names[i], st.DSPState[i], st.DSPQ0Cnt[i], st.DSPQ1Cnt[i],
			st.DSPActiveFn0[i], st.DSPActiveFn1[i], st.DSPMMIOSt54[i])
	}
	fmt.Fprintf(w, "  NP2K Detail : init=%d priv=0x%08x loaded_mask=0x%02x full=0x%x last_msg=%08x/%08x/%08x/%08x\n",
		st.NP2KInit, st.NP2KPrivVA, st.NP2KLoadedMask, st.DSPFullFlags,
		st.NP2KLastMsg[0], st.NP2KLastMsg[1], st.NP2KLastMsg[2], st.NP2KLastMsg[3])
	fmt.Fprintf(w, "  IPU / PCNNP : ready=%d assets=0x%x models=0x%03x irq_cnt=%d fifo=%d irq=0x%x/0x%x rst=0x%x\n",
		st.IPUReady, st.IPUAssetsLoaded, st.IPUModelMask, st.IPUIrqCnt,
		st.IPUFifoCnt, st.IPUIrqStat, st.IPUIrqMask, st.IPUReset)
	fmt.Fprintf(w, "  IPU Desc    : %dx%d slot=%d det=%d cyc=%v in=%s out=%s\n",
		st.IPUDescW, st.IPUDescH, st.IPUDescSlot, st.IPUDescNumDet,
		st.IPUDescCycles, st.IPUDescInPAHex, st.IPUDescOutPAHex)
	fmt.Fprintf(w, "  CEVA-TL4    : booted=%d ch_mask=0x%x rpc_cnt=%d stat54=0x%08x stat60=0x%08x\n",
		st.TL4Booted, st.TL4ChMask, st.TL4RPCCnt, st.TL4Stat54, st.TL4Stat60)
}

// PrintCEVARecords prints decoded CEVA sniffer ring records.
func PrintCEVARecords(w io.Writer, d *CEVARingDump) {
	if w == nil || d == nil {
		return
	}
	fmt.Fprintf(w, "CEVA Trace Ring [head=%d dropped=%d showing=%d start_seq=%d crc32=%s]\n",
		d.Header.RingHead, d.Header.RingDropped, d.Header.Count, d.Header.StartSeq, d.Header.CRC32Hex)
	for _, r := range d.Records {
		fmt.Fprintf(w, "  #%04d %9dus %-8s u=%d p=%d %-24s rc=0x%x dur=%dus p0=0x%010x p1=0x%010x\n",
			r.Seq, r.TSUs, r.KindName, r.UnitID, r.Prio, r.Symbol, r.ResultStatus, r.DurUs, r.Ptr0, r.Ptr1)
	}
}

// PrintCEVAExecResp prints a synchronous execution result.
func PrintCEVAExecResp(w io.Writer, r *CEVAExecResp) {
	if w == nil || r == nil {
		return
	}
	fmt.Fprintf(w, "CEVA ExecSync [target=%d exec_rc=%d status=0x%x dur=%dus state=%d->%d]\n",
		r.Target, r.ExecRC, r.ResultStatus, r.DurUs, r.StateBefore, r.StateAfter)
	fmt.Fprintf(w, "  in=%s out=%s aux0=%d cycles=%v\n",
		r.InParamPAHex, r.OutParamPAHex, r.Aux0, r.AuxCycles)
	fmt.Fprintf(w, "  out_head=%s\n", r.OutHeadHex)
}
