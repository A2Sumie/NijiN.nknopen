// SPDX-License-Identifier: Apache-2.0
// Clean-room Nikon Z 8 (v3.12 / EXPEED 7 SC2007 + IMX609) live CMOS/MMIO probe
// host client communicating with Cave #1 NKNMOD.BIN and external card overlays
// (A:\NKNPROBE.BIN, A:\NKNACM.BIN) via the frozen NKNPRB01 shared DRAM mailbox
// over USB 3.2 PTP 0xF032 (read) / 0xF033 (write).
//
// Zero camera firmware bytes are included. All addresses, struct offsets, and
// opcodes match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// Frozen NKNMOD diagnostic & NKNPROBE/NKNACM overlay arena addresses (Z 8 v3.12).
// All 0x0e_xxxx RW alias VAs lie in EL1 L1[56] Normal WB-RWA and pass Z 8's
// 0x40800918 validator (outside Rule 2 [0x0a0f800000..0x0a10c2b000]).
const (
	NKNModDiagVA          uint64 = 0x0000000E0FFF0000
	NKNModDiagSize        uint32 = 128
	NKNModDiagMagic       uint32 = 0x47444D4E // "NMDG" LE
	NKNModReadyToken      uint32 = 0x20260312
	NKNModSampleMagic     uint32 = 0x444F4D5A // "ZMOD" LE

	NKNProbeLoadVA        uint64 = 0x0000000040B00000
	NKNProbeRWVA          uint64 = 0x0000000E10100000
	NKNProbeMaxSize       uint32 = 0x00010000 // 64 KiB
	NKNProbeFileName             = "NKNPROBE.BIN"

	NKNAcmLoadVA          uint64 = 0x0000000040B10000
	NKNAcmRWVA            uint64 = 0x0000000E10110000
	NKNAcmMaxSize         uint32 = 0x00010000 // 64 KiB
	NKNAcmFileName               = "NKNACM.BIN"

	NKNProbeMboxVA        uint64 = 0x0000000E10120000
	NKNProbeMboxPA        uint64 = 0x0000000A10120000
	NKNProbeMboxSize      uint32 = 4096
	NKNProbeMboxHdrSize   uint32 = 256
	NKNProbePayloadMax    uint32 = 3840

	NKNProbeSpi8RingVA    uint64 = 0x0000000E10130000
	NKNProbeSpi8RingPA    uint64 = 0x0000000A10130000
	NKNProbeSpi8RingBytes uint32 = 65536
	NKNProbeSpi8RingCap   uint32 = 4096
	NKNProbeSpi8RecSize   uint32 = 16

	NKNProbeScratchVA     uint64 = 0x0000000E10140000
	NKNProbeScratchSize   uint32 = 65536

	NKNProbeMboxMagic     uint64 = 0x31304252504E4B4E // "NKNPRB01" LE
	NKNProbeABIVersion    uint32 = 1
	NKNProbeMMIOScanMax   uint32 = 480
	NKNProbeMMIOReadMax   uint32 = 960
	NKNProbeSpi8ReadMax   uint32 = 256
	NKNProbeSnapMagic     uint32 = 0x504E5343 // "CSNP" LE
	NKNProbeSnapVersion   uint32 = 1
	NKNProbeSnapMaxRegs   uint32 = 40
	NKNProbeSnapSize      uint32 = 0x608 // 1544 B
)

// Frozen byte offsets inside nknprobe_mbox_t (verified by _Static_assert in nknprobe_abi.h).
const (
	MboxOffMagic           = 0x00
	MboxOffABIVersion      = 0x08
	MboxOffMboxSize        = 0x0C
	MboxOffReqSeq          = 0x10
	MboxOffAckSeq          = 0x14
	MboxOffCmd             = 0x18
	MboxOffFlags           = 0x1C
	MboxOffStatus          = 0x20
	MboxOffReqLen          = 0x24
	MboxOffRespLen         = 0x28
	MboxOffOvlState        = 0x2C
	MboxOffArg0            = 0x30
	MboxOffArg1            = 0x38
	MboxOffArg2            = 0x40
	MboxOffArg3            = 0x48
	MboxOffFaultESR        = 0x50
	MboxOffFaultFAR        = 0x58
	MboxOffFaultELR        = 0x60
	MboxOffFaultCount      = 0x68
	MboxOffLastLoadErr     = 0x6C
	MboxOffRingVA          = 0x70
	MboxOffRingCap         = 0x78
	MboxOffRingHead        = 0x7C
	MboxOffRingTail        = 0x80
	MboxOffRingDropped     = 0x84
	MboxOffVDSeq           = 0x88
	MboxOffActiveOverrides = 0x8C
	MboxOffSpi8SniffTotal  = 0x90
	MboxOffSpi8InjectTotal = 0x94
	MboxOffSpi8RestoreTot  = 0x98
	MboxOffOvlActiveID     = 0x9C
	MboxOffOvlLoadVA       = 0xA0
	MboxOffOvlPayloadSize  = 0xA8
	MboxOffOvlCRC32        = 0xAC
	MboxOffFWHeartbeat     = 0xB0
	MboxOffACMRXBytes      = 0xB4
	MboxOffACMTXBytes      = 0xB8
	MboxOffACMCmdCount     = 0xBC
	MboxOffAuxBufVA        = 0xC0
	MboxOffAuxBufSize      = 0xC8
	MboxOffDiagRingSize    = 0xCC
	MboxOffDiagRingVA      = 0xD0
	MboxOffCfgFlags        = 0xD8
	MboxOffNKDLBootGen     = 0xDC
	MboxOffPayload         = 0x100
)

// Persistent config & warm-resume flags in nknprobe_mbox_t.cfg_flags (+0xD8).
const (
	NKNCFlagLoaded    uint32 = 1 << 0
	NKNCFlagAutoProbe uint32 = 1 << 1
	NKNCFlagResumed   uint32 = 1 << 2
	NKNCFlagDisarmed  uint32 = 1 << 3
)

// Overlay status bitmask in nknprobe_mbox_t.ovl_state.
const (
	NKNPrbStProbeLoaded    uint32 = 1 << 0
	NKNPrbStAcmLoaded      uint32 = 1 << 1
	NKNPrbStFaultGuardOn   uint32 = 1 << 2
	NKNPrbStSpi8HookOn     uint32 = 1 << 3
	NKNPrbStSpi8SniffOn    uint32 = 1 << 4
	NKNPrbStAcmUSBUp       uint32 = 1 << 5
	NKNPrbStAcmConfigured  uint32 = 1 << 6
	NKNPrbStAcmExitReq     uint32 = 1 << 7
	NKNPrbStMmioOvrActive  uint32 = 1 << 8
	NKNPrbStTimingErrAbort uint32 = 1 << 9
	NKNPrbStPTPExtOn       uint32 = 1 << 10
)

// SPI8 sniffer record flags in nknprobe_spi8_rec_t.flags.
const (
	NKNPrbSpi8RecWrite     uint8 = 1 << 0
	NKNPrbSpi8RecInjected  uint8 = 1 << 1
	NKNPrbSpi8RecRestored  uint8 = 1 << 2
	NKNPrbSpi8RecVDStart   uint8 = 1 << 3
	NKNPrbSpi8RecBurstCont uint8 = 1 << 4
)

// Command flags in nknprobe_mbox_t.flags.
const (
	NKNPrbFlagVDSync     uint32 = 1 << 0
	NKNPrbFlagNoReadOrig uint32 = 1 << 1
	NKNPrbFlagTGTrig     uint32 = 1 << 2
	NKNPrbFlagAbortOnErr uint32 = 1 << 3
)

// CMD_SPI8_SNIFF_CTL arg0 sub-operations.
const (
	NKNPrbSniffStop       uint32 = 0
	NKNPrbSniffStart      uint32 = 1
	NKNPrbSniffReset      uint32 = 2
	NKNPrbSniffStartReset uint32 = 3
)

// Mailbox command opcodes (enum nknprobe_cmd).
const (
	NKNPrbCmdNOP           uint32 = 0
	NKNPrbCmdPing          uint32 = 1
	NKNPrbCmdLoadProbe     uint32 = 2
	NKNPrbCmdUnloadProbe   uint32 = 3
	NKNPrbCmdSpi8SniffCtl  uint32 = 4
	NKNPrbCmdSpi8Read      uint32 = 5
	NKNPrbCmdSpi8Write     uint32 = 6
	NKNPrbCmdSpi8Restore   uint32 = 7
	NKNPrbCmdMMIORead32    uint32 = 8
	NKNPrbCmdMMIOWrite32   uint32 = 9
	NKNPrbCmdMMIOScan      uint32 = 10
	NKNPrbCmdSnapshotCMOS  uint32 = 11
	NKNPrbCmdEnterACM      uint32 = 12
	NKNPrbCmdExitACM       uint32 = 13
	NKNPrbCmdSpi8DumpRange uint32 = 14
	NKNPrbCmdTimingMeasure uint32 = 15
	NKNPrbCmdDgoState      uint32 = 16
	NKNPrbCmdTimingApply   uint32 = 17
	NKNPrbCmdJobStart      uint32 = 18
	NKNPrbCmdJobStatus     uint32 = 19
	NKNPrbCmdJobAbort      uint32 = 20
)

// Mailbox completion status codes (enum nknprobe_status).
const (
	NKNPrbOK          int32 = 0
	NKNPrbErrUnknown  int32 = -1
	NKNPrbErrNoOvl    int32 = -2
	NKNPrbErrNotFound int32 = -3
	NKNPrbErrBadHdr   int32 = -4
	NKNPrbErrBadCRC   int32 = -5
	NKNPrbErrIO       int32 = -6
	NKNPrbErrBadArg   int32 = -7
	NKNPrbErrFault    int32 = -8
	NKNPrbErrFull     int32 = -9
	NKNPrbErrBusy     int32 = -10
	NKNPrbErrHookFail int32 = -11
	NKNPrbErrSLVSEC   int32 = -12
	NKNPrbErrTimeout  int32 = -13
	NKNPrbErrAborted  int32 = -14
)

// Active overlay IDs (enum nknovl_id).
const (
	NKNOvlIDNone  uint32 = 0
	NKNOvlIDProbe uint32 = 1
	NKNOvlIDAcm   uint32 = 2
)

// ProbeStatusName returns a human-readable label for a mailbox status code.
func ProbeStatusName(st int32) string {
	switch st {
	case NKNPrbOK:
		return "OK"
	case NKNPrbErrUnknown:
		return "ERR_UNKNOWN"
	case NKNPrbErrNoOvl:
		return "ERR_NO_OVL"
	case NKNPrbErrNotFound:
		return "ERR_NOT_FOUND"
	case NKNPrbErrBadHdr:
		return "ERR_BAD_HDR"
	case NKNPrbErrBadCRC:
		return "ERR_BAD_CRC"
	case NKNPrbErrIO:
		return "ERR_IO"
	case NKNPrbErrBadArg:
		return "ERR_BAD_ARG"
	case NKNPrbErrFault:
		return "ERR_FAULT"
	case NKNPrbErrFull:
		return "ERR_FULL"
	case NKNPrbErrBusy:
		return "ERR_BUSY"
	case NKNPrbErrHookFail:
		return "ERR_HOOK_FAIL"
	case NKNPrbErrSLVSEC:
		return "ERR_SLVSEC"
	case NKNPrbErrTimeout:
		return "ERR_TIMEOUT"
	case NKNPrbErrAborted:
		return "ERR_ABORTED"
	default:
		return fmt.Sprintf("ERR(%d)", st)
	}
}

// OverlayIDName returns a readable name for ovl_active_id.
func OverlayIDName(id uint32) string {
	switch id {
	case NKNOvlIDNone:
		return "NONE"
	case NKNOvlIDProbe:
		return "NKNPROBE"
	case NKNOvlIDAcm:
		return "NKNACM"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", id)
	}
}

// ProbeStatusError is returned when the mailbox completes with status != 0.
type ProbeStatusError struct {
	Cmd         uint32
	Status      int32
	FaultESR    uint64
	FaultFAR    uint64
	FaultELR    uint64
	LastLoadErr uint32
}

func (e *ProbeStatusError) Error() string {
	if e.Status == NKNPrbErrFault {
		return fmt.Sprintf("probe cmd=%d FAULT (ESR=0x%016x, FAR=0x%016x, ELR=0x%016x)",
			e.Cmd, e.FaultESR, e.FaultFAR, e.FaultELR)
	}
	return fmt.Sprintf("probe cmd=%d failed: %s (%d, last_load_err=%d)",
		e.Cmd, ProbeStatusName(e.Status), e.Status, e.LastLoadErr)
}

// FaultInfo holds trapped EL1 synchronous Data Abort / SError details.
type FaultInfo struct {
	ESR     uint64 `json:"esr"`
	ESRHx   string `json:"esr_hex"`
	FAR     uint64 `json:"far"`
	FARHex  string `json:"far_hex"`
	ELR     uint64 `json:"elr,omitempty"`
	ELRHex  string `json:"elr_hex,omitempty"`
	Summary string `json:"summary"`
}

// DescribeEL1ESR decodes AArch64 ESR_EL1 EC and DFSC fields for human readability.
func DescribeEL1ESR(esr uint64) string {
	if esr == 0 {
		return "OK"
	}
	ec := (esr >> 26) & 0x3f
	iss := esr & 0x01ffffff
	switch ec {
	case 0x25:
		dfsc := iss & 0x3f
		wnr := (iss >> 6) & 1
		rw := "READ"
		if wnr != 0 {
			rw = "WRITE"
		}
		return fmt.Sprintf("DataAbort(%s, DFSC=0x%02x)", rw, dfsc)
	case 0x2f:
		return fmt.Sprintf("SError(ISS=0x%06x)", iss)
	default:
		return fmt.Sprintf("EC=0x%02x ISS=0x%06x", ec, iss)
	}
}

func makeFaultInfo(esr, far, elr uint64) *FaultInfo {
	return &FaultInfo{
		ESR:     esr,
		ESRHx:   fmt.Sprintf("0x%016x", esr),
		FAR:     far,
		FARHex:  fmt.Sprintf("0x%016x", far),
		ELR:     elr,
		ELRHex:  fmt.Sprintf("0x%016x", elr),
		Summary: DescribeEL1ESR(esr),
	}
}

// NKNModDiagSummary decodes the 128-byte v1 NKNMOD loader diagnostic record at 0x0e_0fff_0000.
type NKNModDiagSummary struct {
	Valid         bool   `json:"valid"`
	Magic         uint32 `json:"magic"`
	MagicASCII    string `json:"magic_ascii"`
	ABIVersion    uint32 `json:"abi_version"`
	Status        uint32 `json:"status"`
	SlotChar      string `json:"slot_char"`
	PayloadSize   uint32 `json:"payload_size"`
	PayloadCRC32  string `json:"payload_crc32_hex"`
	ModMagic      uint32 `json:"mod_magic"`
	ModRan        bool   `json:"mod_ran"`
	ModReady      bool   `json:"mod_ready"`
	ModRetVal     uint32 `json:"mod_ret_val"`
	LoopTicks     uint32 `json:"loop_ticks"`
	ModExited     bool   `json:"mod_exited"`
}

// DecodeNKNModDiag parses the 128-byte nknmod_diag_t record from 0x0e_0fff_0000.
func DecodeNKNModDiag(raw []byte) (NKNModDiagSummary, error) {
	if len(raw) < int(NKNModDiagSize) {
		return NKNModDiagSummary{}, fmt.Errorf("nknmod diag too short: %dB < %dB", len(raw), NKNModDiagSize)
	}
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(raw[off : off+4]) }
	magic := u32(0x00)
	slot := u32(0x1c)
	slotStr := ""
	if slot >= 0x20 && slot < 0x7f {
		slotStr = string(rune(slot))
	}
	retVal := u32(0x4c)
	return NKNModDiagSummary{
		Valid:        magic == NKNModDiagMagic,
		Magic:        magic,
		MagicASCII:   formatMagicASCII(magic),
		ABIVersion:   u32(0x04),
		Status:       u32(0x08),
		SlotChar:     slotStr,
		PayloadSize:  u32(0x30),
		PayloadCRC32: fmt.Sprintf("0x%08x", u32(0x34)),
		ModMagic:     u32(0x3c),
		ModRan:       u32(0x40) != 0,
		ModReady:     retVal == NKNModReadyToken,
		ModRetVal:    retVal,
		LoopTicks:    u32(0x74),
		ModExited:    u32(0x7c) != 0,
	}, nil
}

// ProbeMailboxHeader matches the first 256 bytes of nknprobe_mbox_t byte-for-byte.
type ProbeMailboxHeader struct {
	Magic            uint64 `json:"magic"`
	ABIVersion       uint32 `json:"abi_version"`
	MboxSize         uint32 `json:"mbox_size"`
	ReqSeq           uint32 `json:"req_seq"`
	AckSeq           uint32 `json:"ack_seq"`
	Cmd              uint32 `json:"cmd"`
	Flags            uint32 `json:"flags"`
	Status           int32  `json:"status"`
	ReqLen           uint32 `json:"req_len"`
	RespLen          uint32 `json:"resp_len"`
	OvlState         uint32 `json:"ovl_state"`
	Arg0             uint64 `json:"arg0"`
	Arg1             uint64 `json:"arg1"`
	Arg2             uint64 `json:"arg2"`
	Arg3             uint64 `json:"arg3"`
	FaultESR         uint64 `json:"fault_esr"`
	FaultFAR         uint64 `json:"fault_far"`
	FaultELR         uint64 `json:"fault_elr"`
	FaultCount       uint32 `json:"fault_count"`
	LastLoadErr      uint32 `json:"last_load_err"`
	RingVA           uint64 `json:"ring_va"`
	RingCap          uint32 `json:"ring_cap"`
	RingHead         uint32 `json:"ring_head"`
	RingTail         uint32 `json:"ring_tail"`
	RingDropped      uint32 `json:"ring_dropped"`
	VDSeq            uint32 `json:"vd_seq"`
	ActiveOverrides  uint32 `json:"active_overrides"`
	Spi8SniffTotal   uint32 `json:"spi8_sniff_total"`
	Spi8InjectTotal  uint32 `json:"spi8_inject_total"`
	Spi8RestoreTotal uint32 `json:"spi8_restore_total"`
	OvlActiveID      uint32 `json:"ovl_active_id"`
	OvlLoadVA        uint64 `json:"ovl_load_va"`
	OvlPayloadSize   uint32 `json:"ovl_payload_size"`
	OvlCRC32         uint32 `json:"ovl_crc32"`
	FWHeartbeat      uint32 `json:"fw_heartbeat"`
	ACMRXBytes       uint32 `json:"acm_rx_bytes"`
	ACMTXBytes       uint32 `json:"acm_tx_bytes"`
	ACMCmdCount      uint32 `json:"acm_cmd_count"`
	AuxBufVA         uint64 `json:"aux_buf_va"`
	AuxBufSize       uint32 `json:"aux_buf_size"`
	DiagRingSize     uint32 `json:"diag_ring_size"`
	DiagRingVA       uint64 `json:"diag_ring_va"`
	CfgFlags         uint32 `json:"cfg_flags"`
	NKDLBootGen      uint32 `json:"nkdl_boot_gen"`
}

// ProbeMailbox represents the complete 4096-byte shared DRAM mailbox.
type ProbeMailbox struct {
	Header  ProbeMailboxHeader
	Payload []byte
}

// EncodeProbeMailboxHeader serializes a ProbeMailboxHeader to exactly 256 bytes LE.
func EncodeProbeMailboxHeader(h ProbeMailboxHeader) []byte {
	buf := make([]byte, NKNProbeMboxHdrSize)
	le := binary.LittleEndian
	le.PutUint64(buf[MboxOffMagic:], h.Magic)
	le.PutUint32(buf[MboxOffABIVersion:], h.ABIVersion)
	le.PutUint32(buf[MboxOffMboxSize:], h.MboxSize)
	le.PutUint32(buf[MboxOffReqSeq:], h.ReqSeq)
	le.PutUint32(buf[MboxOffAckSeq:], h.AckSeq)
	le.PutUint32(buf[MboxOffCmd:], h.Cmd)
	le.PutUint32(buf[MboxOffFlags:], h.Flags)
	le.PutUint32(buf[MboxOffStatus:], uint32(h.Status))
	le.PutUint32(buf[MboxOffReqLen:], h.ReqLen)
	le.PutUint32(buf[MboxOffRespLen:], h.RespLen)
	le.PutUint32(buf[MboxOffOvlState:], h.OvlState)
	le.PutUint64(buf[MboxOffArg0:], h.Arg0)
	le.PutUint64(buf[MboxOffArg1:], h.Arg1)
	le.PutUint64(buf[MboxOffArg2:], h.Arg2)
	le.PutUint64(buf[MboxOffArg3:], h.Arg3)
	le.PutUint64(buf[MboxOffFaultESR:], h.FaultESR)
	le.PutUint64(buf[MboxOffFaultFAR:], h.FaultFAR)
	le.PutUint64(buf[MboxOffFaultELR:], h.FaultELR)
	le.PutUint32(buf[MboxOffFaultCount:], h.FaultCount)
	le.PutUint32(buf[MboxOffLastLoadErr:], h.LastLoadErr)
	le.PutUint64(buf[MboxOffRingVA:], h.RingVA)
	le.PutUint32(buf[MboxOffRingCap:], h.RingCap)
	le.PutUint32(buf[MboxOffRingHead:], h.RingHead)
	le.PutUint32(buf[MboxOffRingTail:], h.RingTail)
	le.PutUint32(buf[MboxOffRingDropped:], h.RingDropped)
	le.PutUint32(buf[MboxOffVDSeq:], h.VDSeq)
	le.PutUint32(buf[MboxOffActiveOverrides:], h.ActiveOverrides)
	le.PutUint32(buf[MboxOffSpi8SniffTotal:], h.Spi8SniffTotal)
	le.PutUint32(buf[MboxOffSpi8InjectTotal:], h.Spi8InjectTotal)
	le.PutUint32(buf[MboxOffSpi8RestoreTot:], h.Spi8RestoreTotal)
	le.PutUint32(buf[MboxOffOvlActiveID:], h.OvlActiveID)
	le.PutUint64(buf[MboxOffOvlLoadVA:], h.OvlLoadVA)
	le.PutUint32(buf[MboxOffOvlPayloadSize:], h.OvlPayloadSize)
	le.PutUint32(buf[MboxOffOvlCRC32:], h.OvlCRC32)
	le.PutUint32(buf[MboxOffFWHeartbeat:], h.FWHeartbeat)
	le.PutUint32(buf[MboxOffACMRXBytes:], h.ACMRXBytes)
	le.PutUint32(buf[MboxOffACMTXBytes:], h.ACMTXBytes)
	le.PutUint32(buf[MboxOffACMCmdCount:], h.ACMCmdCount)
	le.PutUint64(buf[MboxOffAuxBufVA:], h.AuxBufVA)
	le.PutUint32(buf[MboxOffAuxBufSize:], h.AuxBufSize)
	le.PutUint32(buf[MboxOffDiagRingSize:], h.DiagRingSize)
	le.PutUint64(buf[MboxOffDiagRingVA:], h.DiagRingVA)
	le.PutUint32(buf[MboxOffCfgFlags:], h.CfgFlags)
	le.PutUint32(buf[MboxOffNKDLBootGen:], h.NKDLBootGen)
	return buf
}

// DecodeProbeMailboxHeader parses the 256-byte mailbox header from raw bytes.
func DecodeProbeMailboxHeader(raw []byte) (ProbeMailboxHeader, error) {
	if len(raw) < int(NKNProbeMboxHdrSize) {
		return ProbeMailboxHeader{}, fmt.Errorf("probe mailbox header too short: %dB < %dB", len(raw), NKNProbeMboxHdrSize)
	}
	le := binary.LittleEndian
	return ProbeMailboxHeader{
		Magic:            le.Uint64(raw[MboxOffMagic:]),
		ABIVersion:       le.Uint32(raw[MboxOffABIVersion:]),
		MboxSize:         le.Uint32(raw[MboxOffMboxSize:]),
		ReqSeq:           le.Uint32(raw[MboxOffReqSeq:]),
		AckSeq:           le.Uint32(raw[MboxOffAckSeq:]),
		Cmd:              le.Uint32(raw[MboxOffCmd:]),
		Flags:            le.Uint32(raw[MboxOffFlags:]),
		Status:           int32(le.Uint32(raw[MboxOffStatus:])),
		ReqLen:           le.Uint32(raw[MboxOffReqLen:]),
		RespLen:          le.Uint32(raw[MboxOffRespLen:]),
		OvlState:         le.Uint32(raw[MboxOffOvlState:]),
		Arg0:             le.Uint64(raw[MboxOffArg0:]),
		Arg1:             le.Uint64(raw[MboxOffArg1:]),
		Arg2:             le.Uint64(raw[MboxOffArg2:]),
		Arg3:             le.Uint64(raw[MboxOffArg3:]),
		FaultESR:         le.Uint64(raw[MboxOffFaultESR:]),
		FaultFAR:         le.Uint64(raw[MboxOffFaultFAR:]),
		FaultELR:         le.Uint64(raw[MboxOffFaultELR:]),
		FaultCount:       le.Uint32(raw[MboxOffFaultCount:]),
		LastLoadErr:      le.Uint32(raw[MboxOffLastLoadErr:]),
		RingVA:           le.Uint64(raw[MboxOffRingVA:]),
		RingCap:          le.Uint32(raw[MboxOffRingCap:]),
		RingHead:         le.Uint32(raw[MboxOffRingHead:]),
		RingTail:         le.Uint32(raw[MboxOffRingTail:]),
		RingDropped:      le.Uint32(raw[MboxOffRingDropped:]),
		VDSeq:            le.Uint32(raw[MboxOffVDSeq:]),
		ActiveOverrides:  le.Uint32(raw[MboxOffActiveOverrides:]),
		Spi8SniffTotal:   le.Uint32(raw[MboxOffSpi8SniffTotal:]),
		Spi8InjectTotal:  le.Uint32(raw[MboxOffSpi8InjectTotal:]),
		Spi8RestoreTotal: le.Uint32(raw[MboxOffSpi8RestoreTot:]),
		OvlActiveID:      le.Uint32(raw[MboxOffOvlActiveID:]),
		OvlLoadVA:        le.Uint64(raw[MboxOffOvlLoadVA:]),
		OvlPayloadSize:   le.Uint32(raw[MboxOffOvlPayloadSize:]),
		OvlCRC32:         le.Uint32(raw[MboxOffOvlCRC32:]),
		FWHeartbeat:      le.Uint32(raw[MboxOffFWHeartbeat:]),
		ACMRXBytes:       le.Uint32(raw[MboxOffACMRXBytes:]),
		ACMTXBytes:       le.Uint32(raw[MboxOffACMTXBytes:]),
		ACMCmdCount:      le.Uint32(raw[MboxOffACMCmdCount:]),
		AuxBufVA:         le.Uint64(raw[MboxOffAuxBufVA:]),
		AuxBufSize:       le.Uint32(raw[MboxOffAuxBufSize:]),
		DiagRingSize:     le.Uint32(raw[MboxOffDiagRingSize:]),
		DiagRingVA:       le.Uint64(raw[MboxOffDiagRingVA:]),
		CfgFlags:         le.Uint32(raw[MboxOffCfgFlags:]),
		NKDLBootGen:      le.Uint32(raw[MboxOffNKDLBootGen:]),
	}, nil
}

// EncodeProbeMailbox serializes a full 4096-byte nknprobe_mbox_t image.
func EncodeProbeMailbox(m *ProbeMailbox) []byte {
	out := make([]byte, NKNProbeMboxSize)
	copy(out[:NKNProbeMboxHdrSize], EncodeProbeMailboxHeader(m.Header))
	if len(m.Payload) > 0 {
		n := len(m.Payload)
		if n > int(NKNProbePayloadMax) {
			n = int(NKNProbePayloadMax)
		}
		copy(out[MboxOffPayload:MboxOffPayload+n], m.Payload[:n])
	}
	return out
}

// DecodeProbeMailbox decodes a full 4096-byte nknprobe_mbox_t image.
func DecodeProbeMailbox(raw []byte) (*ProbeMailbox, error) {
	if len(raw) < int(NKNProbeMboxSize) {
		return nil, fmt.Errorf("probe mailbox too short: %dB < %dB", len(raw), NKNProbeMboxSize)
	}
	hdr, err := DecodeProbeMailboxHeader(raw[:NKNProbeMboxHdrSize])
	if err != nil {
		return nil, err
	}
	payLen := int(hdr.RespLen)
	if payLen > int(NKNProbePayloadMax) {
		payLen = int(NKNProbePayloadMax)
	}
	return &ProbeMailbox{
		Header:  hdr,
		Payload: append([]byte(nil), raw[MboxOffPayload:MboxOffPayload+payLen]...),
	}, nil
}

// ---------------- IMX609 SPI8 Register Decoder & Ring Records ----------------

// IMX609RegInfo describes one known IMX609AQJ SPI8 register verified on Z 8 v3.12.
type IMX609RegInfo struct {
	Name string
	Desc string
}

// KnownIMX609Regs maps verified Z 8 v3.12 IMX609 SPI8 register addresses
// (cross-checked against Z 8 v3.12 SPI8 burst tables and dynamic VD writers).
var KnownIMX609Regs = map[uint16]IMX609RegInfo{
	0x0000: {"STANDBY", "Sensor standby / SW reset (DO NOT TOUCH)"},
	0x0001: {"MODE_ID", "IMX609 master mode selector (DO NOT TOUCH)"},
	0x0002: {"MODE_OPT", "Operating sub-mode flags (0x11=DualStream, 0x10=Still, 0x00=Video)"},
	0x0004: {"MODE", "Readout operating mode"},
	0x0005: {"BIT_DEPTH", "ADC bit depth"},
	0x0012: {"OUT_CFG0", "Output / ADC configuration 0 (0x44=FX 14b, 0x04=12b, 0x0c=M0)"},
	0x0013: {"OUT_CFG1", "Output / ADC configuration 1"},
	0x0014: {"PLL_CFG_LO", "Sensor PLL / clock config low (DO NOT TOUCH)"},
	0x0015: {"PLL_CFG_HI", "Sensor PLL / clock config high (DO NOT TOUCH)"},
	0x0016: {"CHIP_ID_HI", "IMX609 chip ID high (0x06; DO NOT TOUCH)"},
	0x0017: {"CHIP_ID_LO", "IMX609 chip ID low (0x09; DO NOT TOUCH)"},
	0x0018: {"SLVS_LANES", "SLVS-EC lane count (0x0c=12L, 0x06=6L; DO NOT TOUCH)"},
	0x001B: {"OUT_FMT", "Output packing / format control"},
	0x001D: {"OUT_CFG2", "Secondary / mode output configuration"},
	0x001E: {"READY", "Sensor ready status"},
	0x0021: {"YH_LO", "Active macro-row count YH[7:0] (460=5520r/12r)"},
	0x0022: {"YH_HI", "Active macro-row count YH[15:8]"},
	0x0023: {"ROI_CTL", "ROI / readout sub-option control"},
	0x0029: {"STREAM_ALT", "Mode 0 alternate stream option"},
	0x0032: {"PARAM_HOLD", "Register parameter group hold (0=release, 1=hold; DO NOT LEAVE 1)"},
	0x0041: {"STREAM_GATE", "VD stream sync latch / gate (DO NOT LEAVE 0)"},
	0x0043: {"DUAL_STREAM", "Dual-stream enable (1=Mode 0 Pri+Sec, 0=Single-stream 12L split)"},
	0x004A: {"EXP_OPT0", "Exposure / multi-exposure candidate option 0"},
	0x004B: {"EXP_OPT1", "Exposure / multi-exposure candidate option 1"},
	0x004D: {"SHR0_LO", "Primary shutter SHR0[7:0] (14b LE in XHS units)"},
	0x004E: {"SHR0_HI", "Primary shutter SHR0[13:8]"},
	0x004F: {"SVR0_LO", "Primary SVR0[7:0] (12b LE in XVS units)"},
	0x0050: {"SVR0_HI", "Primary SVR0[11:8]"},
	0x0052: {"SHR1_LO", "Secondary shutter SHR1[7:0] (14b LE in XHS units)"},
	0x0053: {"SHR1_HI", "Secondary shutter SHR1[13:8]"},
	0x0054: {"SVR1_LO", "Secondary SVR1[7:0] (12b LE in XVS units)"},
	0x0055: {"SVR1_HI", "Secondary SVR1[11:8]"},
	0x005D: {"SHUTTER_OPT0", "Shutter timing / mode option 0"},
	0x005E: {"SHUTTER_OPT1", "Shutter timing / mode option 1"},
	0x0065: {"PGC0_LO", "Primary analog gain code PGC0[7:0] (u16 LE)"},
	0x0066: {"PGC0_HI", "Primary analog gain code PGC0[15:8]"},
	0x0067: {"PGC1_LO", "Secondary analog gain code PGC1[7:0] (u16 LE)"},
	0x0068: {"PGC1_HI", "Secondary analog gain code PGC1[15:8]"},
	0x0069: {"GAIN_COMMIT", "VD gain / parameter batch commit strobe"},
	0x006A: {"PGA_CTL", "PGA / dual-gain channel routing control"},
	0x006B: {"PGA_EN0", "Primary PGA enable"},
	0x006C: {"BAND0", "Primary gain band selector"},
	0x006D: {"PGA_EN1", "Secondary PGA enable"},
	0x006E: {"BAND1", "Secondary gain band selector"},
	0x007B: {"ANALOG_EN", "Analog front-end enable"},
	0x007C: {"SPL0_LO", "Primary SPL0[7:0] (u16 LE)"},
	0x007D: {"SPL0_HI", "Primary SPL0[15:8]"},
	0x007E: {"SPL1_LO", "Secondary SPL1[7:0] (u16 LE)"},
	0x007F: {"SPL1_HI", "Secondary SPL1[15:8]"},
	0x0084: {"DGO_CTRL", "FDG_SEL dual-gain (b0=PriHCG, b1=SecHCG, b2..b7=unverified)"},
	0x0085: {"FDG_MASK", "FDG companion mask (0x03 in op0; adjacent to 0x0084)"},
	0x0086: {"FDG_MODE", "FDG companion mode (0x00 in op0; adjacent to 0x0084)"},
	0x0090: {"DCG_OPT0", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0091: {"DCG_OPT1", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0092: {"DCG_OPT2", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0093: {"DCG_OPT3", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0094: {"DCG_OPT4", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0095: {"DCG_OPT5", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0096: {"DCG_OPT6", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0097: {"DCG_OPT7", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x0098: {"DCG_OPT8", "Zeroed in all 15 mode slots (DO NOT TOUCH)"},
	0x00D0: {"CLK_GATE", "Sensor clock/power gate (DO NOT TOUCH)"},
	0x00E0: {"FGAIN_CTL", "Fine digital gain control"},
	0x00E2: {"FGAIN0_B0", "Primary fine digital gain FGAIN0 byte 0 (u24 Q10)"},
	0x00E3: {"FGAIN0_B1", "Primary fine digital gain FGAIN0 byte 1"},
	0x00E4: {"FGAIN0_B2", "Primary fine digital gain FGAIN0 byte 2"},
	0x00E6: {"FGAIN1_B0", "Secondary fine digital gain FGAIN1 byte 0 (u24 Q10)"},
	0x00E7: {"FGAIN1_B1", "Secondary fine digital gain FGAIN1 byte 1"},
	0x00E8: {"FGAIN1_B2", "Secondary fine digital gain FGAIN1 byte 2"},
	0x010C: {"SPI_SPEED", "SPI8 clock/read mode (0=20MHz, 1=5MHz read)"},
	0x0159: {"SLVS_L0_EN", "SLVS-EC Link 0 TX enable (DO NOT TOUCH)"},
	0x015B: {"SLVS_L0_W_LO", "SLVS-EC Link 0 line width[7:0] (u16 LE; M0=2880, M1=4224)"},
	0x015C: {"SLVS_L0_W_HI", "SLVS-EC Link 0 line width[15:8]"},
	0x015D: {"SLVS_L0_EQ", "SLVS-EC Link 0 PHY trim (DO NOT TOUCH)"},
	0x015E: {"SLVS_L0_MISC", "SLVS-EC Link 0 PHY companion (writable; handle with care)"},
	0x015F: {"SLVS_L1_EN", "SLVS-EC Link 1 TX enable (DO NOT TOUCH)"},
	0x0163: {"SLVS_L1_W_LO", "SLVS-EC Link 1 line width[7:0] (u16 LE; M0=8448, M1=4224)"},
	0x0164: {"SLVS_L1_W_HI", "SLVS-EC Link 1 line width[15:8]"},
	0x0165: {"SLVS_L1_EQ", "SLVS-EC Link 1 PHY trim (DO NOT TOUCH)"},
	0x0166: {"SLVS_L1_MISC", "SLVS-EC Link 1 PHY companion (Mode 13 active 0x41 -> 0x00)"},
	0x021A: {"CAL_MODE", "Per-mode calibration / readout profile byte"},
	0x02E0: {"CORE_OPT_2E0", "Writable core sensor option register (verified 0-shift in Mode 0)"},
	0x0601: {"Q0_TIM_LO", "Mode local timing Q0[7:0] (u16 LE)"},
	0x0602: {"Q0_TIM_HI", "Mode local timing Q0[15:8]"},
	0x0603: {"Q1_TIM_LO", "Mode local timing Q1[7:0] (u16 LE)"},
	0x0604: {"Q1_TIM_HI", "Mode local timing Q1[15:8]"},
	0x061E: {"DRAIN_PACE_LO", "Stacked-DRAM drain pacing word[7:0] (M1=1576, M4=784)"},
	0x061F: {"DRAIN_PACE_HI", "Stacked-DRAM drain pacing word[15:8]"},
	0x0B39: {"VMAX_LO", "IMX609 VMAX[7:0] (u16 LE; 0xFFFF in external-XVS slave modes)"},
	0x0B3A: {"VMAX_HI", "IMX609 VMAX[15:8]"},
	0x1300: {"CALIB_CTL", "On-chip ADC calibration control [2:0] (stock 0x05; b0=col cal, b2=ref/temp cal)"},
	0x1400: {"POST_ADC_GAIN", "Post-ADC digital gain switch (0x00=1.0x stock, 0x01=6.52x / +2.70 EV step)"},
	0x1600: {"OTP_CAL_TOP", "Top-half factory OTP ADC linearization page enable (stock 0x02)"},
	0x1E10: {"MODE_TAIL", "Mode head tail control (op5=0x00, op6=0x20)"},
	0x3EC0: {"STREAM_COMMIT", "Ramp/stream parameter commit"},
	0x9600: {"OTP_CAL_BOT", "Bottom-half factory OTP ADC linearization page enable (stock 0x02)"},
}

// DescribeIMX609Reg returns the symbolic name and value interpretation for reg/val.
func DescribeIMX609Reg(reg uint16, val uint8) (name, detail string) {
	info, ok := KnownIMX609Regs[reg]
	if !ok {
		return fmt.Sprintf("REG_0x%04X", reg), ""
	}
	switch reg {
	case 0x0084:
		base := DescribeReg0084(val)
		if val&0xfc != 0 {
			return info.Name, fmt.Sprintf("%s [upper b2..b7=0x%02x]", base, val&0xfc)
		}
		return info.Name, base
	case 0x0043:
		if val&1 != 0 {
			return info.Name, "DUAL_STREAM(Pri+Sec)"
		}
		return info.Name, "SINGLE_STREAM(12L_SPLIT)"
	case 0x010C:
		if val&1 != 0 {
			return info.Name, "5MHz_READ_MODE"
		}
		return info.Name, "20MHz_WRITE_MODE"
	case 0x0000:
		if val == 0 {
			return info.Name, "STREAMING"
		}
		return info.Name, fmt.Sprintf("STANDBY(0x%02x)", val)
	case 0x1300:
		return info.Name, fmt.Sprintf("calib[2:0]=0x%02x (b0_col=%d b1_aux=%d b2_ref=%d)", val&0x07, val&1, (val>>1)&1, (val>>2)&1)
	case 0x1400:
		if val&1 != 0 {
			return info.Name, "POST_ADC_6.52x(+2.70EV)"
		}
		return info.Name, "UNITY_1.0x(stock)"
	default:
		return info.Name, info.Desc
	}
}

// Spi8RingRecord matches the 16-byte nknprobe_spi8_rec_t ring entry.
type Spi8RingRecord struct {
	Seq       uint32 `json:"seq,omitempty"`
	VDSeq     uint32 `json:"vd_seq"`
	TSUs      uint32 `json:"ts_us"`
	RegAddr   uint16 `json:"reg_addr"`
	RegHex    string `json:"reg_hex"`
	RegName   string `json:"reg_name,omitempty"`
	RegDetail string `json:"reg_detail,omitempty"`
	Val       uint8  `json:"val"`
	ValHex    string `json:"val_hex"`
	Flags     uint8  `json:"flags"`
	FlagStr   string `json:"flag_str"`
	Extra     uint32 `json:"extra"`
	FrameLen  uint16 `json:"frame_len"`
	OrigVal   uint8  `json:"orig_val,omitempty"`
}

// FormatSpi8Flags formats NKNPrbSpi8Rec* flags compactly.
func FormatSpi8Flags(f uint8) string {
	var parts []string
	if f&NKNPrbSpi8RecWrite != 0 {
		parts = append(parts, "WR")
	} else {
		parts = append(parts, "RD")
	}
	if f&NKNPrbSpi8RecInjected != 0 {
		parts = append(parts, "INJ")
	}
	if f&NKNPrbSpi8RecRestored != 0 {
		parts = append(parts, "RST")
	}
	if f&NKNPrbSpi8RecVDStart != 0 {
		parts = append(parts, "VD")
	}
	if f&NKNPrbSpi8RecBurstCont != 0 {
		parts = append(parts, "BURST")
	}
	return strings.Join(parts, "|")
}

// EncodeSpi8RingRecord serializes a Spi8RingRecord to exactly 16 bytes LE.
func EncodeSpi8RingRecord(r Spi8RingRecord) []byte {
	var buf [NKNProbeSpi8RecSize]byte
	le := binary.LittleEndian
	le.PutUint32(buf[0:4], r.VDSeq)
	le.PutUint32(buf[4:8], r.TSUs)
	le.PutUint16(buf[8:10], r.RegAddr)
	buf[10] = r.Val
	buf[11] = r.Flags
	le.PutUint32(buf[12:16], r.Extra)
	return buf[:]
}

// DecodeSpi8RingRecord decodes one 16-byte nknprobe_spi8_rec_t entry.
func DecodeSpi8RingRecord(raw []byte) (Spi8RingRecord, error) {
	if len(raw) < int(NKNProbeSpi8RecSize) {
		return Spi8RingRecord{}, fmt.Errorf("spi8 ring record too short: %dB < %dB", len(raw), NKNProbeSpi8RecSize)
	}
	le := binary.LittleEndian
	reg := le.Uint16(raw[8:10])
	val := raw[10]
	flags := raw[11]
	extra := le.Uint32(raw[12:16])
	name, detail := DescribeIMX609Reg(reg, val)
	return Spi8RingRecord{
		VDSeq:     le.Uint32(raw[0:4]),
		TSUs:      le.Uint32(raw[4:8]),
		RegAddr:   reg,
		RegHex:    fmt.Sprintf("0x%04x", reg),
		RegName:   name,
		RegDetail: detail,
		Val:       val,
		ValHex:    fmt.Sprintf("0x%02x", val),
		Flags:     flags,
		FlagStr:   FormatSpi8Flags(flags),
		Extra:     extra,
		FrameLen:  uint16(extra & 0xffff),
		OrigVal:   uint8((extra >> 16) & 0xff),
	}, nil
}

// ---------------- Status, Write, MMIO & Snapshot Report Types ----------------

// CMOSStatusReport combines NKNMOD loader diag (0x0e_0fff_0000) and NKNPRB01 mailbox state.
type CMOSStatusReport struct {
	CapturedAt       string             `json:"captured_at"`
	Diag             NKNModDiagSummary  `json:"nknmod_diag"`
	MailboxPresent   bool               `json:"mailbox_present"`
	ABIVersion       uint32             `json:"abi_version"`
	ActiveOverlay    string             `json:"active_overlay"`
	ActiveOverlayID  uint32             `json:"active_overlay_id"`
	ProbeLoaded      bool               `json:"probe_loaded"`
	ACMLoaded        bool               `json:"acm_loaded"`
	FaultGuardActive bool               `json:"fault_guard_active"`
	Spi8HookActive   bool               `json:"spi8_hook_active"`
	Spi8SniffActive  bool               `json:"spi8_sniff_active"`
	ACMUSBUp         bool               `json:"acm_usb_up"`
	ACMConfigured    bool               `json:"acm_configured"`
	PTPExtActive     bool               `json:"ptp_ext_active"`
	OvlLoadVAHex     string             `json:"ovl_load_va_hex"`
	OvlPayloadSize   uint32             `json:"ovl_payload_size"`
	OvlCRC32Hex      string             `json:"ovl_crc32_hex"`
	VDSeq            uint32             `json:"vd_seq"`
	ActiveOverrides  uint32             `json:"active_overrides"`
	Spi8SniffTotal   uint32             `json:"spi8_sniff_total"`
	Spi8InjectTotal  uint32             `json:"spi8_inject_total"`
	Spi8RestoreTotal uint32             `json:"spi8_restore_total"`
	RingHead         uint32             `json:"ring_head"`
	RingTail         uint32             `json:"ring_tail"`
	RingCap          uint32             `json:"ring_cap"`
	RingDropped      uint32             `json:"ring_dropped"`
	FaultCount       uint32             `json:"fault_count"`
	LastLoadErr      uint32             `json:"last_load_err"`
	FWHeartbeat      uint32             `json:"fw_heartbeat"`
	ACMRXBytes       uint32             `json:"acm_rx_bytes"`
	ACMTXBytes       uint32             `json:"acm_tx_bytes"`
	ACMCmdCount      uint32             `json:"acm_cmd_count"`
	DiagRingVAHex    string             `json:"diag_ring_va_hex,omitempty"`
	DiagRingSize     uint32             `json:"diag_ring_size,omitempty"`
	CfgLoaded        bool               `json:"cfg_loaded"`
	AutoLoadProbe    bool               `json:"auto_load_probe"`
	WarmResumed      bool               `json:"warm_resumed"`
	NKDLBootGen      uint32             `json:"nkdl_boot_gen,omitempty"`
	Mailbox          ProbeMailboxHeader `json:"mailbox"`
}

// Spi8WriteOptions configures CMD_SPI8_WRITE.
type Spi8WriteOptions struct {
	Reg        uint16
	Val        uint8
	Mask       uint8  // 0 defaults to 0xFF
	VDSync     bool   // true => NKNPrbFlagVDSync
	NoReadOrig bool   // true => NKNPrbFlagNoReadOrig
	TTLVDs     uint32 // 0 = persist until restore/unload
}

// Spi8WriteResult decodes the 4-byte response of CMD_SPI8_WRITE.
type Spi8WriteResult struct {
	Reg        uint16 `json:"reg"`
	RegHex     string `json:"reg_hex"`
	RegName    string `json:"reg_name"`
	PrevVal    uint8  `json:"prev_val"`
	PrevValHex string `json:"prev_val_hex"`
	AppliedVal uint8  `json:"applied_val"`
	AppliedHex string `json:"applied_val_hex"`
	SlotIdx    uint8  `json:"slot_idx"`
	RespFlags  uint8  `json:"resp_flags"`
	VDSync     bool   `json:"vd_sync"`
	TTLVDs     uint32 `json:"ttl_vds"`
	VDSeq      uint32 `json:"vd_seq"`
}

// MMIOReadResult summarizes CMD_MMIO_READ32 (including fault-guarded trapping).
type MMIOReadResult struct {
	Addr     uint64     `json:"addr"`
	AddrHex  string     `json:"addr_hex"`
	Step     uint32     `json:"step"`
	Values   []uint32   `json:"values,omitempty"`
	Faulted  bool       `json:"faulted"`
	Fault    *FaultInfo `json:"fault,omitempty"`
}

// MMIOScanEntry holds one word from CMD_MMIO_SCAN.
type MMIOScanEntry struct {
	Addr    uint64 `json:"addr"`
	AddrHex string `json:"addr_hex"`
	Val     uint32 `json:"val"`
	ValHex  string `json:"val_hex"`
	ESR     uint32 `json:"esr"`
	Faulted bool   `json:"faulted"`
	ESRDesc string `json:"esr_desc,omitempty"`
}

// MMIOScanResult summarizes a fault-guarded SC2007 MMIO address sweep.
type MMIOScanResult struct {
	CapturedAt string          `json:"captured_at"`
	Start      uint64          `json:"start"`
	StartHex   string          `json:"start_hex"`
	ByteLen    uint64          `json:"byte_len"`
	Step       uint32          `json:"step"`
	TotalWords int             `json:"total_words"`
	ValidWords int             `json:"valid_words"`
	FaultWords int             `json:"fault_words"`
	NonZero    int             `json:"nonzero_words"`
	Entries    []MMIOScanEntry `json:"entries"`
}

// CMOSSnapReg decodes one 16-byte nknprobe_reg_snap_t entry.
type CMOSSnapReg struct {
	Addr    uint64 `json:"addr"`
	AddrHex string `json:"addr_hex"`
	Val     uint32 `json:"val"`
	ValHex  string `json:"val_hex"`
	ESR     uint32 `json:"esr"`
	Faulted bool   `json:"faulted"`
	ESRDesc string `json:"esr_desc,omitempty"`
}

// CMOSSnapshot decodes nknprobe_cmos_snap_t (1544 B) + optional SPI8 ring tail.
type CMOSSnapshot struct {
	CapturedAt       string           `json:"captured_at"`
	Magic            uint32           `json:"magic"`
	Version          uint32           `json:"version"`
	VDSeq            uint32           `json:"vd_seq"`
	TSUs             uint32           `json:"ts_us"`
	Reg0084Stage     uint8            `json:"reg0084_stage"`
	Reg0084Desc      string           `json:"reg0084_desc"`
	Spi8Hz           uint32           `json:"spi8_hz"`
	SZInfoPtr        uint64           `json:"sz_info_ptr"`
	SZInfoPtrHex     string           `json:"sz_info_ptr_hex"`
	ActiveOverrides  uint32           `json:"active_overrides"`
	Spi8SniffTotal   uint32           `json:"spi8_sniff_total"`
	RingHead         uint32           `json:"ring_head"`
	RingDropped      uint32           `json:"ring_dropped"`
	CTX              DecodedSensorCtx `json:"ctx"`
	SH               DecodedSensorCtx `json:"sh"`
	Regs             []CMOSSnapReg    `json:"regs"`
	RingTail         []Spi8RingRecord `json:"ring_tail,omitempty"`
}

// DecodeCMOSSnapshot decodes a 0x608-byte nknprobe_cmos_snap_t payload.
func DecodeCMOSSnapshot(raw []byte) (*CMOSSnapshot, error) {
	if len(raw) < int(NKNProbeSnapSize) {
		return nil, fmt.Errorf("cmos snapshot too short: %dB < %dB", len(raw), NKNProbeSnapSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x000:0x004])
	if magic != NKNProbeSnapMagic {
		return nil, fmt.Errorf("cmos snapshot bad magic 0x%08x (want 0x%08x \"CSNP\")", magic, NKNProbeSnapMagic)
	}
	ver := le.Uint32(raw[0x004:0x008])
	reg84 := uint8(le.Uint32(raw[0x010:0x014]) & 0xff)
	szPtr := le.Uint64(raw[0x018:0x020])
	regCnt := le.Uint32(raw[0x030:0x034])
	if regCnt > NKNProbeSnapMaxRegs {
		regCnt = NKNProbeSnapMaxRegs
	}
	ctxDec := DecodeSensorCtxBytes(SensorCtxVA, raw[0x038:0x038+SensorCtxSize])
	shDec := DecodeSensorCtxBytes(SensorShadowVA, raw[0x1E0:0x1E0+SensorCtxSize])

	regs := make([]CMOSSnapReg, 0, regCnt)
	for i := uint32(0); i < regCnt; i++ {
		off := 0x388 + int(i)*16
		addr := le.Uint64(raw[off : off+8])
		val := le.Uint32(raw[off+8 : off+12])
		esr := le.Uint32(raw[off+12 : off+16])
		rec := CMOSSnapReg{
			Addr:    addr,
			AddrHex: fmt.Sprintf("0x%08x", addr),
			Val:     val,
			ValHex:  fmt.Sprintf("0x%08x", val),
			ESR:     esr,
			Faulted: esr != 0,
		}
		if esr != 0 {
			rec.ESRDesc = DescribeEL1ESR(uint64(esr))
		}
		regs = append(regs, rec)
	}

	return &CMOSSnapshot{
		CapturedAt:      time.Now().UTC().Format(time.RFC3339),
		Magic:           magic,
		Version:         ver,
		VDSeq:           le.Uint32(raw[0x008:0x00C]),
		TSUs:            le.Uint32(raw[0x00C:0x010]),
		Reg0084Stage:    reg84,
		Reg0084Desc:     DescribeReg0084(reg84),
		Spi8Hz:          le.Uint32(raw[0x014:0x018]),
		SZInfoPtr:       szPtr,
		SZInfoPtrHex:    fmt.Sprintf("0x%016x", szPtr),
		ActiveOverrides: le.Uint32(raw[0x020:0x024]),
		Spi8SniffTotal:  le.Uint32(raw[0x024:0x028]),
		RingHead:        le.Uint32(raw[0x028:0x02C]),
		RingDropped:     le.Uint32(raw[0x02C:0x030]),
		CTX:             ctxDec,
		SH:              shDec,
		Regs:            regs,
	}, nil
}

// ---------------- ProbeClient (PTP 0xF032/0xF033 Mailbox RPC) ----------------

// ProbeClient communicates with NKNMOD/NKNPROBE/NKNACM over a Z 8 PTP session.
// When AutoMaint is true, ProbeClient opens 0xF001 ONLY around brief 0xF032/0xF033
// mailbox/ring transactions (and 0xF068/0xF069 RAW pulls) and IMMEDIATELY closes
// 0xF002 before waiting/polling for firmware execution, because real Nikon Z 8
// silicon pauses Sensor VD and IMX609 SPI8 while 0xF001 Maintenance Mode stays open.
type ProbeClient struct {
	sess               transport.Session
	b                  *cmds.Builder
	AutoMaint          bool
	DisableNativePTP   bool // disable 0x94F0/0x94F1 auto-probe and force 0xF032/0xF033 mailbox
	PollInterval       time.Duration // poll interval for fast non-sensor commands (default 20ms)
	SensorPollInterval time.Duration // outside-maint poll interval for sensor/VD commands (default 120ms)
	CmdTimeout         time.Duration
	DisableInitialWait bool // test hook to skip initial post-submit sleep
	nativePTP          nativePTPState
	nativeInfo         NativePTPInfo
}

// NewProbeClient creates a mailbox client on an active Z 8 PTP session.
// AutoMaint defaults to false for backward compatibility with callers already
// holding an outer ExecWithMaint scope or offline mock tests.
func NewProbeClient(sess transport.Session, b *cmds.Builder) *ProbeClient {
	return &ProbeClient{
		sess:               sess,
		b:                  b,
		AutoMaint:          false,
		PollInterval:       20 * time.Millisecond,
		SensorPollInterval: 120 * time.Millisecond,
		CmdTimeout:         5 * time.Second,
	}
}

// NewProbeClientMaint creates a mailbox client with explicit release-between-polls
// 0xF001/0xF002 maintenance mode handling.
func NewProbeClientMaint(sess transport.Session, b *cmds.Builder, autoMaint bool) *ProbeClient {
	c := NewProbeClient(sess, b)
	c.AutoMaint = autoMaint
	return c
}

// withMaint wraps a short PTP memory/RAW transaction in 0xF001..0xF002 when
// c.AutoMaint is true, or executes fn directly when false.
func (c *ProbeClient) withMaint(fn func() error) error {
	if !c.AutoMaint {
		return fn()
	}
	return transport.ExecWithMaint(c.sess, c.b, true, fn)
}

func isSensorProbeCmd(cmd uint32) bool {
	switch cmd {
	case NKNPrbCmdSpi8Read,
		NKNPrbCmdSpi8Write,
		NKNPrbCmdSpi8Restore,
		NKNPrbCmdSpi8DumpRange,
		NKNPrbCmdTimingMeasure,
		NKNPrbCmdDgoState,
		NKNPrbCmdTimingApply,
		NKNPrbCmdJobAbort:
		return true
	default:
		return false
	}
}

func (c *ProbeClient) submitTimingProfile(cmd uint32) (initialWait, pollInterval time.Duration) {
	fastPoll := c.PollInterval
	if fastPoll <= 0 {
		fastPoll = 20 * time.Millisecond
	}
	if !c.AutoMaint {
		return 0, fastPoll
	}
	sensorPoll := c.SensorPollInterval
	if sensorPoll <= 0 {
		sensorPoll = 120 * time.Millisecond
	}
	if isSensorProbeCmd(cmd) {
		pollInterval = sensorPoll
		if !c.DisableInitialWait {
			if cmd == NKNPrbCmdTimingMeasure {
				initialWait = 250 * time.Millisecond
			} else {
				initialWait = 120 * time.Millisecond
			}
		}
		return initialWait, pollInterval
	}
	pollInterval = fastPoll
	if !c.DisableInitialWait {
		initialWait = 40 * time.Millisecond
	}
	return initialWait, pollInterval
}

func (c *ProbeClient) readDiagRaw() (NKNModDiagSummary, error) {
	raw, err := ReadRAM(c.sess, c.b, NKNModDiagVA, uint64(NKNModDiagSize), false)
	if err != nil {
		return NKNModDiagSummary{}, fmt.Errorf("read NKNMOD diag @ 0x%010x: %w", NKNModDiagVA, err)
	}
	return DecodeNKNModDiag(raw)
}

func (c *ProbeClient) readMailboxHeaderRaw() (ProbeMailboxHeader, error) {
	raw, err := ReadRAM(c.sess, c.b, NKNProbeMboxVA, uint64(NKNProbeMboxHdrSize), false)
	if err != nil {
		return ProbeMailboxHeader{}, fmt.Errorf("read probe mailbox @ 0x%010x: %w", NKNProbeMboxVA, err)
	}
	return DecodeProbeMailboxHeader(raw)
}

// ReadDiag reads the 128-byte NKNMOD v1 diagnostic record at 0x0e_0fff_0000.
func (c *ProbeClient) ReadDiag() (NKNModDiagSummary, error) {
	if c.hasNativePTP() {
		raw, err := c.nativeReadMem(NKNModDiagVA, NKNModDiagSize)
		if err != nil {
			return NKNModDiagSummary{}, fmt.Errorf("read NKNMOD diag via 0x94F0: %w", err)
		}
		return DecodeNKNModDiag(raw)
	}
	var out NKNModDiagSummary
	err := c.withMaint(func() error {
		var rerr error
		out, rerr = c.readDiagRaw()
		return rerr
	})
	return out, err
}

// ReadMailboxHeader reads the 256-byte NKNPRB01 mailbox header via 0x94F0 or PTP 0xF032.
func (c *ProbeClient) ReadMailboxHeader() (ProbeMailboxHeader, error) {
	if c.hasNativePTP() {
		raw, err := c.nativeReadMem(NKNProbeMboxVA, NKNProbeMboxHdrSize)
		if err != nil {
			return ProbeMailboxHeader{}, fmt.Errorf("read probe mailbox via 0x94F0: %w", err)
		}
		return DecodeProbeMailboxHeader(raw)
	}
	var out ProbeMailboxHeader
	err := c.withMaint(func() error {
		var rerr error
		out, rerr = c.readMailboxHeaderRaw()
		return rerr
	})
	return out, err
}

// Submit executes one synchronous mailbox RPC. When NKNPROBE.BIN's zero-maint
// native PTP extension (0x94F0/0x94F1) is active, eligible commands execute
// directly without ever entering 0xF001 Maintenance Mode. Otherwise it falls
// back cleanly to the frozen 0xF032/0xF033 release-between-polls protocol.
func (c *ProbeClient) Submit(cmd, flags uint32, args [4]uint64, reqPayload []byte) (ProbeMailboxHeader, []byte, error) {
	if len(reqPayload) > int(NKNProbePayloadMax) {
		return ProbeMailboxHeader{}, nil, fmt.Errorf("probe payload %dB exceeds max %dB", len(reqPayload), NKNProbePayloadMax)
	}

	// Fast zero-maint path via 0x94F0 / 0x94F1 when NKNPROBE PTP extension is live!
	if c.hasNativePTP() && canUseNativeDirectMboxExec(cmd, flags, args, reqPayload) {
		return c.nativeMboxExec(cmd, args, reqPayload)
	}
	// If unloading NKNPROBE or entering ACM, invalidate cached native PTP state
	// and execute via standard 0xF032/0xF033 so 0x407dea74 can unhook cleanly.
	if cmd == NKNPrbCmdUnloadProbe || cmd == NKNPrbCmdEnterACM || cmd == NKNPrbCmdExitACM {
		c.nativePTP = nativePTPUnavailable
	}

	// Zero-maint fallback for commands needing flags != 0, arg3 != 0, or 64-bit args
	// while native PTP is active (uses whitelisted 0x94F1 WRITE_MEM + 0x94F0 READ_MEM!).
	useNativeMem := c.hasNativePTP() &&
		cmd != NKNPrbCmdLoadProbe && cmd != NKNPrbCmdUnloadProbe &&
		cmd != NKNPrbCmdEnterACM && cmd != NKNPrbCmdExitACM
	memRead := func(va uint64, n uint32) ([]byte, error) {
		if useNativeMem {
			return c.nativeReadMem(va, n)
		}
		return ReadRAM(c.sess, c.b, va, uint64(n), false)
	}
	memWrite := func(va uint64, data []byte) error {
		if useNativeMem {
			return c.nativeWriteMem(va, data)
		}
		return WriteRAM(c.sess, c.b, va, data, false)
	}
	runBracket := func(fn func() error) error {
		if useNativeMem {
			return fn()
		}
		return c.withMaint(fn)
	}

	// Phase 1: submit inside one brief 0xF001..0xF002 window (or zero-maint native PTP).
	var hdr ProbeMailboxHeader
	var nextSeq uint32
	if err := runBracket(func() error {
		hdrBytes, err := memRead(NKNProbeMboxVA, NKNProbeMboxHdrSize)
		if err != nil {
			return fmt.Errorf("read probe mailbox @ 0x%010x: %w", NKNProbeMboxVA, err)
		}
		hdr, err = DecodeProbeMailboxHeader(hdrBytes)
		if err != nil {
			return err
		}
		if hdr.Magic != NKNProbeMboxMagic {
			return fmt.Errorf("NKNPRB01 mailbox not initialized @ 0x%010x (magic=0x%016x; ensure NKNMOD.BIN is running)",
				NKNProbeMboxVA, hdr.Magic)
		}
		if hdr.ABIVersion != NKNProbeABIVersion {
			return fmt.Errorf("NKNPRB01 ABI version %d unsupported (want %d)", hdr.ABIVersion, NKNProbeABIVersion)
		}

		nextSeq = hdr.ReqSeq
		if hdr.AckSeq > nextSeq {
			nextSeq = hdr.AckSeq
		}
		nextSeq++
		if nextSeq == 0 {
			nextSeq = 1
		}

		// Write payload first (if present).
		if len(reqPayload) > 0 {
			if err := memWrite(NKNProbeMboxVA+MboxOffPayload, reqPayload); err != nil {
				return fmt.Errorf("write mailbox payload: %w", err)
			}
		}

		// Write cmd + flags (+0x18..+0x1F).
		var cmdFlags [8]byte
		binary.LittleEndian.PutUint32(cmdFlags[0:4], cmd)
		binary.LittleEndian.PutUint32(cmdFlags[4:8], flags)
		if err := memWrite(NKNProbeMboxVA+MboxOffCmd, cmdFlags[:]); err != nil {
			return fmt.Errorf("write mailbox cmd/flags: %w", err)
		}

		// Write req_len (+0x24..+0x27) without touching firmware-owned status/resp_len/ovl_state.
		var reqLenBuf [4]byte
		binary.LittleEndian.PutUint32(reqLenBuf[:], uint32(len(reqPayload)))
		if err := memWrite(NKNProbeMboxVA+MboxOffReqLen, reqLenBuf[:]); err != nil {
			return fmt.Errorf("write mailbox req_len: %w", err)
		}

		// Write arg0..arg3 (+0x30..+0x4F).
		var argBuf [32]byte
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint64(argBuf[i*8:(i+1)*8], args[i])
		}
		if err := memWrite(NKNProbeMboxVA+MboxOffArg0, argBuf[:]); err != nil {
			return fmt.Errorf("write mailbox args: %w", err)
		}

		// Write req_seq LAST (+0x10..+0x13) to arm firmware dispatch.
		var seqBuf [4]byte
		binary.LittleEndian.PutUint32(seqBuf[:], nextSeq)
		if err := memWrite(NKNProbeMboxVA+MboxOffReqSeq, seqBuf[:]); err != nil {
			return fmt.Errorf("write mailbox req_seq: %w", err)
		}
		return nil
	}); err != nil {
		return hdr, nil, err
	}

	// Phase 2: wait outside 0xF001 so Z 8 Sensor VD & IMX609 SPI8 run unpaused,
	// polling with brief 0xF001..0xF002 windows (or zero-maint native PTP).
	timeout := c.CmdTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	initialWait, poll := c.submitTimingProfile(cmd)
	deadline := time.Now().Add(timeout)
	if initialWait > 0 {
		if maxInit := timeout / 2; initialWait > maxInit {
			initialWait = maxInit
		}
		if initialWait > 0 {
			time.Sleep(initialWait)
		}
	}

	var respHdr ProbeMailboxHeader
	var respPayload []byte
	for {
		done := false
		if err := runBracket(func() error {
			hdrBytes, rerr := memRead(NKNProbeMboxVA, NKNProbeMboxHdrSize)
			if rerr != nil {
				return fmt.Errorf("read probe mailbox @ 0x%010x: %w", NKNProbeMboxVA, rerr)
			}
			respHdr, rerr = DecodeProbeMailboxHeader(hdrBytes)
			if rerr != nil {
				return rerr
			}
			if respHdr.AckSeq != nextSeq {
				return nil
			}
			done = true
			if respHdr.RespLen > 0 {
				want := respHdr.RespLen
				if want > NKNProbePayloadMax {
					want = NKNProbePayloadMax
				}
				respPayload, rerr = memRead(NKNProbeMboxVA+MboxOffPayload, want)
				if rerr != nil {
					return fmt.Errorf("read mailbox resp payload (%dB): %w", want, rerr)
				}
			}
			return nil
		}); err != nil {
			return respHdr, nil, err
		}
		if done {
			break
		}
		if !time.Now().Before(deadline) {
			return respHdr, nil, fmt.Errorf("probe cmd=%d timed out after %s waiting for ack_seq=%d (last ack=%d, heartbeat=%d)",
				cmd, timeout, nextSeq, respHdr.AckSeq, respHdr.FWHeartbeat)
		}
		time.Sleep(poll)
	}

	if respHdr.Status != NKNPrbOK {
		return respHdr, respPayload, &ProbeStatusError{
			Cmd:         cmd,
			Status:      respHdr.Status,
			FaultESR:    respHdr.FaultESR,
			FaultFAR:    respHdr.FaultFAR,
			FaultELR:    respHdr.FaultELR,
			LastLoadErr: respHdr.LastLoadErr,
		}
	}
	if cmd == NKNPrbCmdLoadProbe {
		// Re-probe native PTP on the next command now that NKNPROBE.BIN is loaded!
		c.nativePTP = nativePTPUnknown
	}
	return respHdr, respPayload, nil
}

// ReadStatus reads NKNMOD diag (0x0e_0fff_0000) and NKNPRB01 mailbox telemetry.
func (c *ProbeClient) ReadStatus() (*CMOSStatusReport, error) {
	var diag NKNModDiagSummary
	var hdr ProbeMailboxHeader
	if c.hasNativePTP() {
		var err error
		diag, err = c.ReadDiag()
		if err != nil {
			return nil, err
		}
		hdr, err = c.ReadMailboxHeader()
		if err != nil {
			return nil, err
		}
	} else if err := c.withMaint(func() error {
		var err error
		diag, err = c.readDiagRaw()
		if err != nil {
			return err
		}
		hdr, err = c.readMailboxHeaderRaw()
		return err
	}); err != nil {
		return nil, err
	}
	present := hdr.Magic == NKNProbeMboxMagic
	st := hdr.OvlState
	return &CMOSStatusReport{
		CapturedAt:       time.Now().UTC().Format(time.RFC3339),
		Diag:             diag,
		MailboxPresent:   present,
		ABIVersion:       hdr.ABIVersion,
		ActiveOverlay:    OverlayIDName(hdr.OvlActiveID),
		ActiveOverlayID:  hdr.OvlActiveID,
		ProbeLoaded:      st&NKNPrbStProbeLoaded != 0,
		ACMLoaded:        st&NKNPrbStAcmLoaded != 0,
		FaultGuardActive: st&NKNPrbStFaultGuardOn != 0,
		Spi8HookActive:   st&NKNPrbStSpi8HookOn != 0,
		Spi8SniffActive:  st&NKNPrbStSpi8SniffOn != 0,
		ACMUSBUp:         st&NKNPrbStAcmUSBUp != 0,
		ACMConfigured:    st&NKNPrbStAcmConfigured != 0,
		PTPExtActive:     st&NKNPrbStPTPExtOn != 0,
		OvlLoadVAHex:     fmt.Sprintf("0x%016x", hdr.OvlLoadVA),
		OvlPayloadSize:   hdr.OvlPayloadSize,
		OvlCRC32Hex:      fmt.Sprintf("0x%08x", hdr.OvlCRC32),
		VDSeq:            hdr.VDSeq,
		ActiveOverrides:  hdr.ActiveOverrides,
		Spi8SniffTotal:   hdr.Spi8SniffTotal,
		Spi8InjectTotal:  hdr.Spi8InjectTotal,
		Spi8RestoreTotal: hdr.Spi8RestoreTotal,
		RingHead:         hdr.RingHead,
		RingTail:         hdr.RingTail,
		RingCap:          hdr.RingCap,
		RingDropped:      hdr.RingDropped,
		FaultCount:       hdr.FaultCount,
		LastLoadErr:      hdr.LastLoadErr,
		FWHeartbeat:      hdr.FWHeartbeat,
		ACMRXBytes:       hdr.ACMRXBytes,
		ACMTXBytes:       hdr.ACMTXBytes,
		ACMCmdCount:      hdr.ACMCmdCount,
		DiagRingVAHex:    fmt.Sprintf("0x%016x", hdr.DiagRingVA),
		DiagRingSize:     hdr.DiagRingSize,
		CfgLoaded:        hdr.CfgFlags&NKNCFlagLoaded != 0,
		AutoLoadProbe:    hdr.CfgFlags&NKNCFlagAutoProbe != 0,
		WarmResumed:      hdr.CfgFlags&NKNCFlagResumed != 0,
		NKDLBootGen:      hdr.NKDLBootGen,
		Mailbox:          hdr,
	}, nil
}

// Ping verifies NKNMOD mailbox liveness via CMD_PING -> "PONG".
func (c *ProbeClient) Ping() (string, error) {
	_, pay, err := c.Submit(NKNPrbCmdPing, 0, [4]uint64{}, nil)
	if err != nil {
		return "", err
	}
	return string(pay), nil
}

// LoadProbe hands-free loads A:\NKNPROBE.BIN into Cave #1 tail (0x40B00000).
func (c *ProbeClient) LoadProbe() (ProbeMailboxHeader, error) {
	hdr, _, err := c.Submit(NKNPrbCmdLoadProbe, 0, [4]uint64{}, nil)
	return hdr, err
}

// UnloadProbe cleanly unloads NKNPROBE.BIN and rolls back all hooks/overrides.
func (c *ProbeClient) UnloadProbe() (ProbeMailboxHeader, error) {
	hdr, _, err := c.Submit(NKNPrbCmdUnloadProbe, 0, [4]uint64{}, nil)
	return hdr, err
}

// Spi8SniffControl starts, stops, or resets the IMX609 SPI8 ring sniffer.
func (c *ProbeClient) Spi8SniffControl(op uint32) (ProbeMailboxHeader, error) {
	hdr, _, err := c.Submit(NKNPrbCmdSpi8SniffCtl, 0, [4]uint64{uint64(op)}, nil)
	return hdr, err
}

// DrainSpi8Ring reads all new SPI8 sniffer records since cursor via zero-maint
// 0x94F0 READ_RING when native PTP is active, or inside one brief 0xF001..0xF002
// window when falling back to 0xF032.
func (c *ProbeClient) DrainSpi8Ring(cursor uint32) (records []Spi8RingRecord, nextCursor uint32, hostOverrun uint32, fwDropped uint32, err error) {
	nextCursor = cursor
	useNative := c.hasNativePTP()
	runFn := func(fn func() error) error {
		if useNative {
			return fn()
		}
		return c.withMaint(fn)
	}
	err = runFn(func() error {
		var hdr ProbeMailboxHeader
		var rerr error
		if useNative {
			hdr, rerr = c.ReadMailboxHeader()
		} else {
			hdr, rerr = c.readMailboxHeaderRaw()
		}
		if rerr != nil {
			return rerr
		}
		if hdr.Magic != NKNProbeMboxMagic {
			return fmt.Errorf("probe mailbox not present")
		}
		ringVA := hdr.RingVA
		if ringVA == 0 {
			ringVA = NKNProbeSpi8RingVA
		}
		ringCap := hdr.RingCap
		if ringCap == 0 {
			ringCap = NKNProbeSpi8RingCap
		}
		head := hdr.RingHead
		fwDropped = hdr.RingDropped

		// Unsigned wrap-safe distance from cursor to monotonic head.
		avail := head - cursor
		if avail == 0 {
			nextCursor = head
			return nil
		}
		if avail > ringCap {
			hostOverrun = avail - ringCap
			cursor = head - ringCap
			avail = ringCap
		}

		readSlots := func(startSlot, count uint32, baseSeq uint32) error {
			if count == 0 {
				return nil
			}
			var raw []byte
			var rrErr error
			if useNative {
				off := startSlot * NKNProbeSpi8RecSize
				byteLen := count * NKNProbeSpi8RecSize
				raw, rrErr = c.nativeReadRing(off, byteLen)
			} else {
				va := ringVA + uint64(startSlot)*uint64(NKNProbeSpi8RecSize)
				byteLen := uint64(count) * uint64(NKNProbeSpi8RecSize)
				raw, rrErr = ReadRAM(c.sess, c.b, va, byteLen, false)
			}
			if rrErr != nil {
				return rrErr
			}
			if uint32(len(raw)) < count*NKNProbeSpi8RecSize {
				return fmt.Errorf("spi8 ring short read: got %dB want %dB", len(raw), count*NKNProbeSpi8RecSize)
			}
			for i := uint32(0); i < count; i++ {
				off := int(i) * int(NKNProbeSpi8RecSize)
				rec, derr := DecodeSpi8RingRecord(raw[off : off+int(NKNProbeSpi8RecSize)])
				if derr != nil {
					return derr
				}
				rec.Seq = baseSeq + i
				records = append(records, rec)
			}
			return nil
		}

		records = make([]Spi8RingRecord, 0, avail)
		startSlot := cursor % ringCap
		firstChunk := ringCap - startSlot
		if firstChunk > avail {
			firstChunk = avail
		}
		if rerr := readSlots(startSlot, firstChunk, cursor); rerr != nil {
			return rerr
		}
		rem := avail - firstChunk
		if rem > 0 {
			if rerr := readSlots(0, rem, cursor+firstChunk); rerr != nil {
				return rerr
			}
		}
		nextCursor = head
		return nil
	})
	if err != nil {
		return nil, cursor, hostOverrun, fwDropped, err
	}
	return records, nextCursor, hostOverrun, fwDropped, nil
}

// Spi8SniffOptions configures live SPI8 ring streaming.
type Spi8SniffOptions struct {
	Duration    time.Duration
	Interval    time.Duration
	NoReset     bool
	KeepRunning bool
}

// Spi8SniffSummary summarizes a completed SPI8 sniffing window.
type Spi8SniffSummary struct {
	RecordsDrained int    `json:"records_drained"`
	HostOverruns   uint32 `json:"host_overruns"`
	FWDropped      uint32 `json:"fw_dropped"`
	StartCursor    uint32 `json:"start_cursor"`
	EndCursor      uint32 `json:"end_cursor"`
	ElapsedMs      int64  `json:"elapsed_ms"`
}

// Spi8SniffStream starts the SPI8 sniffer, drains live records until duration
// elapses or ctx is cancelled, invokes onRecord for each entry, and stops the
// sniffer on return unless KeepRunning is set.
func (c *ProbeClient) Spi8SniffStream(ctx context.Context, opts Spi8SniffOptions, onRecord func(Spi8RingRecord)) (*Spi8SniffSummary, error) {
	dur := opts.Duration
	if dur <= 0 {
		dur = 5 * time.Second
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}

	ctlOp := NKNPrbSniffStartReset
	if opts.NoReset {
		ctlOp = NKNPrbSniffStart
	}
	startHdr, err := c.Spi8SniffControl(ctlOp)
	if err != nil {
		return nil, err
	}
	if !opts.KeepRunning {
		defer func() {
			_, _ = c.Spi8SniffControl(NKNPrbSniffStop)
		}()
	}

	cursor := startHdr.RingHead
	if !opts.NoReset {
		cursor = 0
	}
	sum := &Spi8SniffSummary{StartCursor: cursor}
	t0 := time.Now()
	deadline := t0.Add(dur)

	drainOnce := func() error {
		recs, nextCur, overrun, fwDrop, derr := c.DrainSpi8Ring(cursor)
		if derr != nil {
			return derr
		}
		cursor = nextCur
		sum.HostOverruns += overrun
		sum.FWDropped = fwDrop
		for _, r := range recs {
			sum.RecordsDrained++
			if onRecord != nil {
				onRecord(r)
			}
		}
		return nil
	}

	for {
		if err := drainOnce(); err != nil {
			sum.EndCursor = cursor
			sum.ElapsedMs = time.Since(t0).Milliseconds()
			return sum, err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		sleep := interval
		if rem < sleep {
			sleep = rem
		}
		select {
		case <-ctx.Done():
			sum.EndCursor = cursor
			sum.ElapsedMs = time.Since(t0).Milliseconds()
			return sum, nil
		case <-time.After(sleep):
		}
	}
	// Final drain right before stopping.
	_ = drainOnce()
	sum.EndCursor = cursor
	sum.ElapsedMs = time.Since(t0).Milliseconds()
	return sum, nil
}

// Spi8Read reads count consecutive IMX609 SPI8 register bytes starting at reg.
func (c *ProbeClient) Spi8Read(reg uint16, count uint32) ([]byte, error) {
	if count == 0 {
		return nil, fmt.Errorf("spi8-read count must be >= 1")
	}
	if uint32(reg)+count > 0x10000 {
		return nil, fmt.Errorf("spi8-read range 0x%04x+%d overflows 16-bit IMX609 address space", reg, count)
	}
	out := make([]byte, 0, count)
	var off uint32
	for off < count {
		chunk := count - off
		if chunk > NKNProbeSpi8ReadMax {
			chunk = NKNProbeSpi8ReadMax
		}
		_, pay, err := c.Submit(NKNPrbCmdSpi8Read, 0, [4]uint64{uint64(uint32(reg) + off), uint64(chunk)}, nil)
		if err != nil {
			return nil, err
		}
		if uint32(len(pay)) < chunk {
			return nil, fmt.Errorf("spi8-read 0x%04x short reply: got %dB want %dB", uint32(reg)+off, len(pay), chunk)
		}
		out = append(out, pay[:chunk]...)
		off += chunk
	}
	return out, nil
}

// Spi8Write writes or VD-sync injects an IMX609 SPI8 register via CMD_SPI8_WRITE.
func (c *ProbeClient) Spi8Write(opts Spi8WriteOptions) (*Spi8WriteResult, error) {
	mask := opts.Mask
	if mask == 0 {
		mask = 0xff
	}
	var flags uint32
	if opts.VDSync {
		flags |= NKNPrbFlagVDSync
	}
	if opts.NoReadOrig {
		flags |= NKNPrbFlagNoReadOrig
	}
	hdr, pay, err := c.Submit(NKNPrbCmdSpi8Write, flags, [4]uint64{
		uint64(opts.Reg),
		uint64(opts.Val),
		uint64(mask),
		uint64(opts.TTLVDs),
	}, nil)
	if err != nil {
		return nil, err
	}
	var prevVal, appliedVal, slotIdx, respFlags uint8
	if len(pay) >= 4 {
		prevVal, appliedVal, slotIdx, respFlags = pay[0], pay[1], pay[2], pay[3]
	} else {
		appliedVal = opts.Val
	}
	name, _ := DescribeIMX609Reg(opts.Reg, appliedVal)
	return &Spi8WriteResult{
		Reg:        opts.Reg,
		RegHex:     fmt.Sprintf("0x%04x", opts.Reg),
		RegName:    name,
		PrevVal:    prevVal,
		PrevValHex: fmt.Sprintf("0x%02x", prevVal),
		AppliedVal: appliedVal,
		AppliedHex: fmt.Sprintf("0x%02x", appliedVal),
		SlotIdx:    slotIdx,
		RespFlags:  respFlags,
		VDSync:     opts.VDSync,
		TTLVDs:     opts.TTLVDs,
		VDSeq:      hdr.VDSeq,
	}, nil
}

// Spi8Restore restores one IMX609 register (0..0xFFFF) or all active overrides (0xFFFFFFFF).
func (c *ProbeClient) Spi8Restore(reg uint32) (uint32, error) {
	_, pay, err := c.Submit(NKNPrbCmdSpi8Restore, 0, [4]uint64{uint64(reg)}, nil)
	if err != nil {
		return 0, err
	}
	if len(pay) >= 4 {
		return binary.LittleEndian.Uint32(pay[0:4]), nil
	}
	return 0, nil
}

// MmioRead32 performs fault-guarded 32-bit MMIO read(s) via CMD_MMIO_READ32.
// If the camera traps a Data Abort / SError, it returns Faulted=true and
// populated Fault (ESR/FAR/ELR) with err == nil so callers can report it cleanly.
func (c *ProbeClient) MmioRead32(addr uint64, count, step uint32) (*MMIOReadResult, error) {
	if count == 0 {
		return nil, fmt.Errorf("mmio-read count must be >= 1")
	}
	if step == 0 {
		step = 4
	}
	res := &MMIOReadResult{
		Addr:    addr,
		AddrHex: fmt.Sprintf("0x%08x", addr),
		Step:    step,
		Values:  make([]uint32, 0, count),
	}
	var done uint32
	for done < count {
		chunk := count - done
		if chunk > NKNProbeMMIOReadMax {
			chunk = NKNProbeMMIOReadMax
		}
		curAddr := addr + uint64(done)*uint64(step)
		_, pay, err := c.Submit(NKNPrbCmdMMIORead32, 0, [4]uint64{curAddr, uint64(chunk), uint64(step)}, nil)
		if err != nil {
			var pse *ProbeStatusError
			if errors.As(err, &pse) && pse.Status == NKNPrbErrFault {
				res.Faulted = true
				res.Fault = makeFaultInfo(pse.FaultESR, pse.FaultFAR, pse.FaultELR)
				return res, nil
			}
			return res, err
		}
		nWords := uint32(len(pay) / 4)
		for i := uint32(0); i < nWords; i++ {
			res.Values = append(res.Values, binary.LittleEndian.Uint32(pay[i*4:(i+1)*4]))
		}
		done += chunk
	}
	return res, nil
}

// MmioWrite32 performs a fault-guarded 32-bit MMIO write via CMD_MMIO_WRITE32.
func (c *ProbeClient) MmioWrite32(addr uint64, val, mask uint32) (oldVal uint32, fault *FaultInfo, err error) {
	_, pay, err := c.Submit(NKNPrbCmdMMIOWrite32, 0, [4]uint64{addr, uint64(val), uint64(mask)}, nil)
	if err != nil {
		var pse *ProbeStatusError
		if errors.As(err, &pse) && pse.Status == NKNPrbErrFault {
			return 0, makeFaultInfo(pse.FaultESR, pse.FaultFAR, pse.FaultELR), nil
		}
		return 0, nil, err
	}
	if len(pay) >= 4 {
		oldVal = binary.LittleEndian.Uint32(pay[0:4])
	}
	return oldVal, nil, nil
}

// MmioScan sweeps [start, start+byteLen) in increments of step (default 4) using
// NKNPROBE.BIN's EL1 fault guard, automatically chunking <= 480 words per RPC.
func (c *ProbeClient) MmioScan(start, byteLen uint64, step uint32, progress io.Writer) (*MMIOScanResult, error) {
	if byteLen == 0 {
		return nil, fmt.Errorf("mmio-scan length must be > 0")
	}
	if step == 0 {
		step = 4
	}
	if step%4 != 0 {
		return nil, fmt.Errorf("mmio-scan step %d must be a multiple of 4", step)
	}
	totalWords := (byteLen + uint64(step) - 1) / uint64(step)
	res := &MMIOScanResult{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Start:      start,
		StartHex:   fmt.Sprintf("0x%08x", start),
		ByteLen:    byteLen,
		Step:       step,
		Entries:    make([]MMIOScanEntry, 0, totalWords),
	}

	var done uint64
	for done < totalWords {
		chunkWords := totalWords - done
		if chunkWords > uint64(NKNProbeMMIOScanMax) {
			chunkWords = uint64(NKNProbeMMIOScanMax)
		}
		curStart := start + done*uint64(step)
		chunkBytes := chunkWords * uint64(step)
		_, pay, err := c.Submit(NKNPrbCmdMMIOScan, 0, [4]uint64{curStart, chunkBytes, uint64(step)}, nil)
		if err != nil {
			return res, err
		}
		nEntries := uint64(len(pay) / 8)
		if nEntries < chunkWords {
			return res, fmt.Errorf("mmio-scan @ 0x%08x short reply: got %d entries want %d", curStart, nEntries, chunkWords)
		}
		for i := uint64(0); i < chunkWords; i++ {
			off := int(i * 8)
			val := binary.LittleEndian.Uint32(pay[off : off+4])
			esr := binary.LittleEndian.Uint32(pay[off+4 : off+8])
			eAddr := curStart + i*uint64(step)
			ent := MMIOScanEntry{
				Addr:    eAddr,
				AddrHex: fmt.Sprintf("0x%08x", eAddr),
				Val:     val,
				ValHex:  fmt.Sprintf("0x%08x", val),
				ESR:     esr,
				Faulted: esr != 0,
			}
			if esr != 0 {
				ent.ESRDesc = DescribeEL1ESR(uint64(esr))
				res.FaultWords++
			} else {
				res.ValidWords++
				if val != 0 {
					res.NonZero++
				}
			}
			res.Entries = append(res.Entries, ent)
		}
		done += chunkWords
		if progress != nil && totalWords > uint64(NKNProbeMMIOScanMax) {
			fmt.Fprintf(progress, "  mmio-scan: %d/%d words (valid=%d fault=%d)\n", done, totalWords, res.ValidWords, res.FaultWords)
		}
	}
	res.TotalWords = len(res.Entries)
	return res, nil
}

// SnapshotCMOS executes CMD_SNAPSHOT_CMOS and optionally appends up to ringTail
// recent entries from the SPI8 sniffer ring.
func (c *ProbeClient) SnapshotCMOS(ringTail int) (*CMOSSnapshot, error) {
	_, pay, err := c.Submit(NKNPrbCmdSnapshotCMOS, 0, [4]uint64{}, nil)
	if err != nil {
		return nil, err
	}
	snap, err := DecodeCMOSSnapshot(pay)
	if err != nil {
		return nil, err
	}
	if ringTail > 0 && snap.RingHead > 0 {
		n := uint32(ringTail)
		if n > NKNProbeSpi8RingCap {
			n = NKNProbeSpi8RingCap
		}
		if n > snap.RingHead {
			n = snap.RingHead
		}
		startCur := snap.RingHead - n
		if recs, _, _, _, derr := c.DrainSpi8Ring(startCur); derr == nil {
			snap.RingTail = recs
		}
	}
	return snap, nil
}

// EnterACM requests Cave #1 NKNMOD to load A:\NKNACM.BIN and switch USB0 to CDC-ACM
// after graceMs milliseconds (default 150ms when 0, max 2000ms).
func (c *ProbeClient) EnterACM(graceMs uint32) (ProbeMailboxHeader, error) {
	if graceMs > 2000 {
		graceMs = 2000
	}
	hdr, _, err := c.Submit(NKNPrbCmdEnterACM, 0, [4]uint64{uint64(graceMs)}, nil)
	return hdr, err
}

// ExitACM requests NKNACM unload and USB0 restore back to Nikon MTP/PTP.
func (c *ProbeClient) ExitACM() (ProbeMailboxHeader, error) {
	hdr, _, err := c.Submit(NKNPrbCmdExitACM, 0, [4]uint64{}, nil)
	return hdr, err
}

// ---------------- Automated IMX609 SPI8 Characterization Sweep ----------------

// Spi8SweepOptions configures `nknopen z8 cmos spi8-sweep`.
type Spi8SweepOptions struct {
	Reg          uint16
	Vals         []uint8
	Mask         uint8
	VDSync       bool
	TTLVDs       uint32
	SettleDelay  time.Duration
	CaptureMode  string // "sdram-nef", "l1-bayer", or "none"
	RawSlot      uint32 // 0xF068 slot for l1-bayer (default DefaultRawPullSlot=3)
	RawMode      uint32 // 0xF068 mode (0 or 1)
	ChunkSize    uint32 // 0xF069 chunk size
	Partial64    bool   // for sdram-nef: use 0x9431 + 0x90C3
	SkipBaseline bool
	OutDir       string
	Progress     io.Writer
}

// Spi8SweepStep records the result of one sweep point (baseline or injected value).
type Spi8SweepStep struct {
	Index      int                 `json:"index"`
	Label      string              `json:"label"`
	IsBaseline bool                `json:"is_baseline"`
	RegHex     string              `json:"reg_hex"`
	TargetVal  uint8               `json:"target_val"`
	TargetHex  string              `json:"target_hex"`
	WriteRes   *Spi8WriteResult    `json:"write_result,omitempty"`
	Readback   *uint8              `json:"readback_val,omitempty"`
	ReadbackHx string              `json:"readback_hex,omitempty"`
	Capture    string              `json:"capture_mode"`
	OutFile    string              `json:"out_file,omitempty"`
	RawStats   *FrameStats         `json:"bayer_stats,omitempty"`
	RawHeader  *RawBufHeader       `json:"bayer_header,omitempty"`
	NEF        *SDRAMCaptureResult `json:"sdram_nef,omitempty"`
	ElapsedMs  int64               `json:"elapsed_ms"`
}

// Spi8SweepReport is persisted as sweep_report.json at the end of RunSpi8Sweep.
type Spi8SweepReport struct {
	StartedAt     string          `json:"started_at"`
	CompletedAt   string          `json:"completed_at,omitempty"`
	Reg           uint16          `json:"reg"`
	RegHex        string          `json:"reg_hex"`
	RegName       string          `json:"reg_name"`
	Mask          uint8           `json:"mask"`
	VDSync        bool            `json:"vd_sync"`
	TTLVDs        uint32          `json:"ttl_vds"`
	CaptureMode   string          `json:"capture_mode"`
	OutDir        string          `json:"out_dir,omitempty"`
	ReportFile    string          `json:"report_file,omitempty"`
	Steps         []Spi8SweepStep `json:"steps"`
	RestoredOK    bool            `json:"restored_ok"`
	RestoredCount uint32          `json:"restored_count"`
	RestoreError  string          `json:"restore_error,omitempty"`
	SweepError    string          `json:"sweep_error,omitempty"`
}

// RunSpi8Sweep executes an automated IMX609 SPI8 register sweep over USB 3.2 PTP,
// pulling full Bayer (0xF068/0xF069) or zero-card SDRAM NEF (0x9207) at each
// value, and ALWAYS runs Spi8Restore in defer even on capture error or Ctrl-C.
func (c *ProbeClient) RunSpi8Sweep(ctx context.Context, opts Spi8SweepOptions) (report *Spi8SweepReport, retErr error) {
	if len(opts.Vals) == 0 {
		return nil, fmt.Errorf("spi8-sweep requires at least one value in --vals")
	}
	mode := strings.ToLower(strings.TrimSpace(opts.CaptureMode))
	if mode == "" {
		mode = "sdram-nef"
	}
	switch mode {
	case "sdram-nef", "l1-bayer", "none":
	default:
		return nil, fmt.Errorf("invalid --capture-mode %q (want sdram-nef|l1-bayer|none)", opts.CaptureMode)
	}
	rawSlot := opts.RawSlot
	if rawSlot == 0 {
		rawSlot = DefaultRawPullSlot
	}
	if mode == "l1-bayer" {
		if err := ValidateRawBufSlot(rawSlot); err != nil {
			return nil, fmt.Errorf("l1-bayer slot: %w", err)
		}
	}
	mask := opts.Mask
	if mask == 0 {
		mask = 0xff
	}
	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = DefaultRawPullChunk
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return nil, fmt.Errorf("create out-dir %s: %w", opts.OutDir, err)
		}
	}

	regName, _ := DescribeIMX609Reg(opts.Reg, 0)
	report = &Spi8SweepReport{
		StartedAt:   time.Now().UTC().Format(time.RFC3339),
		Reg:         opts.Reg,
		RegHex:      fmt.Sprintf("0x%04x", opts.Reg),
		RegName:     regName,
		Mask:        mask,
		VDSync:      opts.VDSync,
		TTLVDs:      opts.TTLVDs,
		CaptureMode: mode,
		OutDir:      opts.OutDir,
	}

	// Defer #1 (runs LAST): write sweep_report.json after restore completes.
	defer func() {
		report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		if retErr != nil && report.SweepError == "" {
			report.SweepError = retErr.Error()
		}
		if opts.OutDir != "" {
			repPath := filepath.Join(opts.OutDir, "sweep_report.json")
			report.ReportFile = repPath
			if raw, merr := json.MarshalIndent(report, "", "  "); merr == nil {
				_ = os.WriteFile(repPath, append(raw, '\n'), 0o644)
			}
		}
	}()

	// Defer #2 (runs FIRST): unconditionally restore IMX609 SPI8 override on any exit path.
	wroteAny := false
	defer func() {
		if !wroteAny {
			report.RestoredOK = true
			return
		}
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[sweep] Restoring IMX609 SPI8 reg 0x%04x...\n", opts.Reg)
		}
		cnt, rerr := c.Spi8Restore(uint32(opts.Reg))
		if rerr != nil {
			// Fallback: attempt restore-all so the sensor is never left overridden.
			cnt2, rerr2 := c.Spi8Restore(0xffffffff)
			if rerr2 == nil {
				report.RestoredOK = true
				report.RestoredCount = cnt2
				return
			}
			report.RestoredOK = false
			report.RestoreError = fmt.Sprintf("restore 0x%04x: %v (fallback all: %v)", opts.Reg, rerr, rerr2)
			if retErr == nil {
				retErr = fmt.Errorf("spi8-sweep restore failed: %s", report.RestoreError)
			} else {
				retErr = fmt.Errorf("%w (AND restore failed: %s)", retErr, report.RestoreError)
			}
			return
		}
		report.RestoredOK = true
		report.RestoredCount = cnt
	}()

	captureStep := func(step *Spi8SweepStep, fileStem string) error {
		switch mode {
		case "none":
			return nil
		case "l1-bayer":
			var rawRes *RawPullResult
			err := c.withMaint(func() error {
				var perr error
				rawRes, perr = PullRawBuffer(c.sess, c.b, RawPullOptions{
					Slot:      rawSlot,
					Mode:      opts.RawMode,
					ChunkSize: chunkSize,
					Progress:  opts.Progress,
				})
				return perr
			})
			if err != nil {
				return fmt.Errorf("l1-bayer capture (%s): %w", step.Label, err)
			}
			hdrCopy := rawRes.Header
			step.RawHeader = &hdrCopy
			step.RawStats = rawRes.Stats
			if opts.OutDir != "" {
				p := filepath.Join(opts.OutDir, fileStem+".raw")
				if err := os.WriteFile(p, rawRes.Data, 0o644); err != nil {
					return fmt.Errorf("write %s: %w", p, err)
				}
				step.OutFile = p
			}
			return nil
		case "sdram-nef":
			nefRes, err := CaptureSDRAMNEF(c.sess, c.b, SDRAMCaptureOptions{
				UsePartial64: opts.Partial64,
				Progress:     opts.Progress,
			})
			if err != nil {
				return fmt.Errorf("sdram-nef capture (%s): %w", step.Label, err)
			}
			if opts.OutDir != "" {
				ext := ".nef"
				if nefRes.FormatHint == "JPEG" {
					ext = ".jpg"
				}
				p := filepath.Join(opts.OutDir, fileStem+ext)
				if err := os.WriteFile(p, nefRes.Data, 0o644); err != nil {
					return fmt.Errorf("write %s: %w", p, err)
				}
				nefRes.OutFile = p
				step.OutFile = p
			}
			step.NEF = nefRes
			return nil
		}
		return nil
	}

	stepIdx := 0
	if !opts.SkipBaseline {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		t0 := time.Now()
		step := Spi8SweepStep{
			Index:      stepIdx,
			Label:      "baseline",
			IsBaseline: true,
			RegHex:     report.RegHex,
			Capture:    mode,
		}
		if rb, rerr := c.Spi8Read(opts.Reg, 1); rerr == nil && len(rb) == 1 {
			v := rb[0]
			step.Readback = &v
			step.ReadbackHx = fmt.Sprintf("0x%02x", v)
			step.TargetVal = v
			step.TargetHex = step.ReadbackHx
		}
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[sweep] Step %d (baseline, reg 0x%04x=%s) capturing mode=%s...\n",
				stepIdx, opts.Reg, step.ReadbackHx, mode)
		}
		if err := captureStep(&step, "step00_baseline"); err != nil {
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			return report, err
		}
		step.ElapsedMs = time.Since(t0).Milliseconds()
		report.Steps = append(report.Steps, step)
		stepIdx++
	}

	for _, val := range opts.Vals {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		t0 := time.Now()
		label := fmt.Sprintf("val_0x%02x", val)
		step := Spi8SweepStep{
			Index:     stepIdx,
			Label:     label,
			RegHex:    report.RegHex,
			TargetVal: val,
			TargetHex: fmt.Sprintf("0x%02x", val),
			Capture:   mode,
		}
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[sweep] Step %d: inject reg 0x%04x <= 0x%02x (mask=0x%02x vd_sync=%v ttl=%d)...\n",
				stepIdx, opts.Reg, val, mask, opts.VDSync, opts.TTLVDs)
		}
		wroteAny = true
		wres, err := c.Spi8Write(Spi8WriteOptions{
			Reg:    opts.Reg,
			Val:    val,
			Mask:   mask,
			VDSync: opts.VDSync,
			TTLVDs: opts.TTLVDs,
		})
		if err != nil {
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			return report, fmt.Errorf("step %d (%s) spi8-write: %w", stepIdx, label, err)
		}
		step.WriteRes = wres

		if opts.SettleDelay > 0 {
			select {
			case <-ctx.Done():
				step.ElapsedMs = time.Since(t0).Milliseconds()
				report.Steps = append(report.Steps, step)
				return report, ctx.Err()
			case <-time.After(opts.SettleDelay):
			}
		}

		if rb, rerr := c.Spi8Read(opts.Reg, 1); rerr == nil && len(rb) == 1 {
			v := rb[0]
			step.Readback = &v
			step.ReadbackHx = fmt.Sprintf("0x%02x", v)
		}

		stem := fmt.Sprintf("step%02d_reg%04x_val%02x", stepIdx, opts.Reg, val)
		if err := captureStep(&step, stem); err != nil {
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			return report, err
		}
		step.ElapsedMs = time.Since(t0).Milliseconds()
		report.Steps = append(report.Steps, step)
		stepIdx++
	}

	return report, nil
}
