// SPDX-License-Identifier: Apache-2.0
// Clean-room host-side developer diagnostic library for Nikon Z 8 (v3.12)
// Z-Mount lenses, FTZ, and E->Z electronic adapters:
//   - LensService mount dialect, static/dynamic identity banks & adapter fingerprint
//   - 1000 Hz 42-byte SPI1 hotline packet decoder (HOT6/HOT7/cookie/OIS/checksum)
//   - Sub-CPU SPI3 command queue, active transaction, wire TX/RX & per-category error ring
//   - AF engine dispatcher shadows, 7-slot & 100-slot command rings, OLS tracker, rational sensitivity (a,b,c)
//   - 29x17 (493-cell) PDAF triple-map decoder & side-by-side ASCII heatmap renderer
//   - Z-lens EEPROM optical correction working rings (Vignetting Q12, CRA, LDC 54-float, Lateral CA Q20)
//   - Optional IMX609 14-bit Bayer Dual-Gain HCG / WB / per-unit Q14 CCM / NEF optical context
//
// Design policy (Gate 6G-3): host developer tool ONLY; zero camera-side NKNMOD.BIN
// AF servo modifications and zero embedded Nikon firmware bytes.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Verified Nikon Z 8 (v3.12) segment bases, DRAM bounds, LensService, AF, PDAF,
// Optical EEPROM, and IMX609 Bayer telemetry virtual addresses.
const (
	// Segment base virtual addresses (matching S4.BIN / S4RO.BIN / SNORUSR.BIN / RAM.BIN).
	Z8SegS4BaseVA     uint64 = 0x0040200000
	Z8SegS4Length     uint64 = 0x01400000
	Z8SegS4ROBaseVA   uint64 = 0x0041600000
	Z8SegSNORBaseVA   uint64 = 0x0045980000
	Z8SegSNORLength   uint64 = 0x02680000
	Z8SegSZSNORVA     uint64 = 0x0047E80000
	Z8SegRAMBaseVA    uint64 = 0x0A02800000
	Z8SegRAMWBAliasVA uint64 = 0x0E02800000
	Z8SegRAMLength    uint64 = 0x05000000
	Z8SegSZHeapBaseVA uint64 = 0x0A10E00000
	Z8SegISPA0BaseVA  uint64 = 0x0A12E00000

	// Hard volatile DRAM write guardrail: NEVER allow writes outside [0x0A00000000, 0x0A40000000).
	Z8DRAMSafeLoVA uint64 = 0x0A00000000
	Z8DRAMSafeHiVA uint64 = 0x0A40000000

	// LensService mount, identity, static/dynamic double-buffered banks & fault VAs.
	VALensMountClass  uint64 = 0x0A045A58E0 // u32: 0=None/NonCPU, 1=Class-1 Z/FTZ/E->Z, 2=MF, 3=Class-3 Native Z
	VALensMountMode   uint64 = 0x0A045C5704 // u32: 0=None, 1=F/FTZ, 2=Z-Mount
	VALensMountSub    uint64 = 0x0A0298205C // u32: sub-mount companion
	VALensNonCPUSlot  uint64 = 0x0A03D70178 // u32: Non-CPU profile slot (0..19)
	VALensFSMState    uint64 = 0x0A045A58C4 // u32: 10=ACTIVE (focus cmds 0x0F..0x18 allowed), 11=DEFER
	VALensIPCBusy     uint64 = 0x0A045A58CC // u32: 1=Sub-CPU IPC in flight, 0=idle
	VALensFaultCode   uint64 = 0x0A045B6878 // u32: non-zero triggers LensService fault callback
	VALensDynBank     uint64 = 0x0A045B70C0 // u32 & 1 -> dynamic bank index
	VALensStaBank     uint64 = 0x0A045B70C4 // u32 & 1 -> static bank index
	VALensMagicIDs    uint64 = 0x0A02982344 // char[4] "LENS" + u32[3] lens_id shadow
	VALensStaticBase  uint64 = 0x0A045BB100 // z_buf11 base; stride 0x51E3
	VALensOptBase     uint64 = 0x0A045BB1BB // z_bank 0x0A static optical EEPROM; stride 0x51E3
	LensStaticStride  uint64 = 0x51E3
	VALensZBuf13Base  uint64 = 0x0A045C54C6 // stride 0x11B
	VALensZBuf12Base  uint64 = 0x0A045C557A // stride 0x11B
	LensZBufStride    uint64 = 0x11B
	VALensFocalCache  uint64 = 0x0A029820B8 // u32: 0.1 mm nominal focal length
	VALensDistMMSvc   uint64 = 0x0A02982390 // s32[4]: debounced [mm, mft, mm, mft]
	VALensDistMMPkt   uint64 = 0x0A03BB7808 // s32: AF display packet distance (mm)
	VALensDistLUTBase uint64 = 0x0A029F89DC // 4096 x 16 B {s32 near_mm, std_mm, imp0_mft, imp1_mft}
	VAAFLensCache     uint64 = 0x0A037D2A40 // 0x80 B AF lens cache
	VAAFPupilPtr      uint64 = 0x0A037D2FF0 // u64 -> chief-ray pupil struct (+0x0C/+0x10 u32 Q8 mm)
	VALensZoomMoving  uint64 = 0x0A045B6AF0 // u8: 1 while zoom ring moving
	VALensFocusMoving uint64 = 0x0A045B6A98 // u8: 1 while focus ring moving
	VALensVRMask      uint64 = 0x0A045A5738 // u32: bit14=VR active, bit13=VR delta
	VALensVRCached    uint64 = 0x0A045B6A64 // u8: cached prop 0x14C VR flag

	// Z-Lens EEPROM optical correction live working rings.
	VALensQ12Shift   uint64 = 0x0A045B1D70 // u8: 12
	VALensQ20Shift   uint64 = 0x0A045B1D74 // u8: 20
	VALensVigIdx     uint64 = 0x0A045AD948 // u8: 0..4
	VALensVigRing    uint64 = 0x0A045A598C // 5 slots x 0x198C B
	LensVigStride    uint64 = 0x198C
	VALensCRAIdx     uint64 = 0x0A045B1DD8 // u8 & 7
	VALensCRARing    uint64 = 0x0A045B1DDC // 8 slots x 0x178 B
	LensCRAStride    uint64 = 0x178
	VALensLDCIdx     uint64 = 0x0A045B1D78 // u8 & 7
	VALensLDCRing    uint64 = 0x0A02982148 // 8 slots x 0x28 B {u64 type, u64 ptr, u64 size}
	LensLDCStride    uint64 = 0x28
	VALensCAIdx      uint64 = 0x0A045B1D6C // u8: 0..4
	VALensCARing     uint64 = 0x0A045AD94C // 5 slots x 0x0DA0 B
	LensCAStride     uint64 = 0x0DA0
	LensLDCFloatCnt  int    = 54 // 0xD8 B = 54 float32

	// Sub-CPU SPI3 Command Queue, Active Transaction, Wire Buffers & Error Ring.
	VALensActiveCmd   uint64 = 0x0A045A53C0 // +0x08 cmd_id, +0x18 cookie, +0x20 payload_ptr, +0x28 enq_ts_us
	VALensActivePay   uint64 = 0x0A045A53F0 // 100 B active command payload copy
	VALensNextCookie  uint64 = 0x0A045A5454 // u8: monotonic cookie assigned on dequeue
	VALensLastExecTS  uint64 = 0x0A045B6B70 // u64: last executed command enqueue timestamp copy
	VALensQTotalSeq   uint64 = 0x0A045C572C // u32: monotonic enqueue sequence counter
	VALensQPending    uint64 = 0x0A045C5730 // u16: currently queued commands (max 32)
	VALensQFree       uint64 = 0x0A045C5740 // u16: free pool slots (32 when idle)
	VALensQStallCnt   uint64 = 0x0A045C6C54 // u16: queue stall counter
	VALensQStallFlg   uint64 = 0x0A045C6C60 // u8: bit 0 set if queue wait > ~100 ms
	VAIPCInFlight     uint64 = 0x0A045B6FC8 // u8: 1 while waiting on Sub-CPU callback
	VAIPCLastCh       uint64 = 0x0A045B6FF8 // u32: last Sub-CPU IPC channel
	VAIPCLastSubcmd   uint64 = 0x0A045B7000 // u32: last Z-Mount 0x1B subcmd
	VAIPCLastErr      uint64 = 0x0A02982342 // u8: ch + 0x64 set on IPC error/NACK/timeout
	VAIPCTXBuf        uint64 = 0x0A045B7100 // 8 KiB raw Sub-CPU SPI3 TX buffer
	VAIPCRXBuf        uint64 = 0x0A045B9100 // 8 KiB raw Sub-CPU SPI3 RX buffer
	VAErrRingEn       uint64 = 0x0A045B7050 // u8: LensService diagnostic error ring enable
	VAErrRingDepth    uint64 = 0x0A045B7064 // u32: slots per error category
	VAErrRingBufPtr   uint64 = 0x0A045B7068 // u64: 32 B/record ring buffer VA
	VAErrRingCurPtr   uint64 = 0x0A045B7070 // u64: per-category u16 cursor array (stride 4 B)
	VALensTransMatrix uint64 = 0x0A02A1B138 // cmd * 0x50 + state * 4: 0=OK, 1=DEFER, 2=DROP
	VAWireTblZ        uint64 = 0x0A02A13A18 // 74 x 0x30 B Z-Mount (ch 0x1B) wire descriptors
	VAWireTblMain     uint64 = 0x0A02A12938 // 90 x 0x30 B Main / Fast-Z / F-Mount wire descriptors

	// 1000 Hz DMA Hotline Ring & AF Alignment Copy.
	VAHotlineAnchorTS  uint64 = 0x0A045A5960 // u64: anchor timestamp (us)
	VAHotlineAnchorIdx uint64 = 0x0A045A597C // u32: anchor ring slot index
	VAHotlineState     uint64 = 0x0A045A5980 // u32: 3=active
	VAHotlineEnabled   uint64 = 0x0A045A5984 // u8: 1=active
	VAHotlineSuspend   uint64 = 0x0A045B6B20 // u8: non-zero suspends hotline reads
	VAHotlineBusyZ3    uint64 = 0x0A045B6AA8 // u32: Class-3 motor busy mirror
	VAHotlineMFZ3      uint64 = 0x0A045B6AAC // u8: Class-3 MF ring status
	VAHotlineDMA1K     uint64 = 0x0A161E82C0 // 1000 x 42 B live DMA ring
	VAHotlineDMA20K    uint64 = 0x0A161F2700 // 20000 x 42 B extended DMA ring
	VAAFHotlineCopy    uint64 = 0x0A037DF440 // AF's local copy of latest 42 B hotline burst
	VAAFHotlineErr     uint64 = 0x0A037E56C0 // u16: bit0=ring read fail, bit1=decode fail
	HotlinePacketBytes int    = 42

	// AF Engine Lens Dispatcher & Live Encoder.
	VAAFLastCmdID     uint64 = 0x0A037D1F08 // s32: dedup last cmd_id
	VAAFLastCmdTS     uint64 = 0x0A037D1F0C // u32: dedup timestamp (us)
	VAAFLastCmdVel    uint64 = 0x0A037D1F10 // s32: dedup last velocity
	VAAFLastCmdPos    uint64 = 0x0A037D1F14 // s32: dedup last target pos
	VAHotlinePosCache uint64 = 0x0A037D1F20 // s32: cached live focus encoder step
	VAAFLastCmdShadow uint64 = 0x0A037D2040 // 0x94 B copy of last AF-to-lens command struct
	VAAFCmdRing7Ptr   uint64 = 0x0A03766608 // u64: +0x145C -> 7-slot AF cmd ring; +0x1510 -> 3-slot synth ring
	VAAFCmdRing7En    uint64 = 0x0A03766610 // u8: 1=enabled
	VAAFCmdRing100En  uint64 = 0x0A0376688C // u8: 1=enabled
	VAAFCmdRing100Ptr uint64 = 0x0A03766890 // u64: +0xFF214 -> 100-slot AF cmd ring

	// AF Servo Loop, 8-State Synthesizer, OLS Tracker, Sensitivity & Tuning Block 0x25.
	VAAFParamBlkPtr  uint64 = 0x0A03751398 // u64: pointer to DRAM Tuning Block 0x25 ("AF\0\0")
	ParamMainOffset  uint64 = 0x0C04
	ParamMainSize    int    = 0x0340 // 832 bytes
	SNORBlk25VA      uint64 = 0x00462F0800
	SNORParamMainVA  uint64 = 0x00462F1404
	AFBlkMagic       uint32 = 0x00004641 // "AF\0\0" LE
	VAAFFarLim       uint64 = 0x0A037664D8 // s32: far focus limiter clamp
	VAAFNearLim      uint64 = 0x0A037664DC // s32: near focus limiter clamp
	VAAFModeState    uint64 = 0x0A037567D8 // u32: internal AF controller mode state
	VAAFCurDrive     uint64 = 0x0A037DB940 // 0x20 B: cur(vel, target, t_ref, aux), prev(...)
	VAAFFreezeLock   uint64 = 0x0A037DBA40 // u8: non-zero forces State 6 Freeze
	VAAFShutterLagMs uint64 = 0x0A037DBA70 // u32: computed shutter lag (ms)
	VAAFPtrLensSpd   uint64 = 0x0A037DBA80 // u64: +0x02 open_f_q8, +0x24 near_spd, +0x2C far_spd
	VAAFPtrParamMain uint64 = 0x0A037DBA88 // u64: cached param_main pointer
	VAAFPtrSensABC   uint64 = 0x0A037DBA90 // u64: s32[3] (a, b, c) where c = Q8 steps/mm
	VAAFPtrOLSOut0   uint64 = 0x0A037DBAA0 // u64: OLS bank output 0
	VAAFPtrOLSOut1   uint64 = 0x0A037DBAA8 // u64: OLS bank output 1 (+0x38 act, +0x40 vel, +0x44 pos, +0x48 t)
	VAAFPtrConfPct   uint64 = 0x0A037DBAB8 // u64: u8 confidence % (0..100)
	VAAFPtrOLSBlk    uint64 = 0x0A037DBAC0 // u64: 64-sample OLS ring (0x0A037DBF50)
	VAAFSynthRec     uint64 = 0x0A037DBC08 // 0x48 B synthesizer telemetry record
	VAAFOLSRing      uint64 = 0x0A037DBF50 // 64 x 0x2C B; +0x1988 low_conf_cnt, +0x19E4 accel, +0x19E8 r2_q8
	VACDAFStabRing   uint64 = 0x0A02920520 // u32[3]: hybrid CDAF stability counters

	// AF Custom Settings & Mode KVs.
	VAFocusModeStill uint64 = 0x0A03D4849C // u32: 0=MF, 1=AF-S, 2=AF-C
	VAAFAreaStill    uint64 = 0x0A03D484A0 // u32: 0..13
	VAA3BlockedKV    uint64 = 0x0A03D6C6BC // u32: 0..4 (UI 1..5)
	VAA3BlockedDer   uint64 = 0x0A03D7CA68 // u32: derived 0..4
	VAA3MotionKV     uint64 = 0x0A03D6C980 // u32: 0=Steady, 1=Erratic
	VAA3MotionDer    uint64 = 0x0A03D7CA70 // u32: derived 0/1
	VASubjGate       uint64 = 0x0A03BB7390 // u8: master Subject Detection active flag

	// 29x17 PDAF Triple-Map VAs.
	VAPDAFDefocus     uint64 = 0x0A038E45B0 // s32[493]: Q8 um (0x7FFFFFFF = invalid)
	VAPDAFRawGrade    uint64 = 0x0A038E58F2 // u16[493]: 0=High, 1=Good, 2=Low, 3=Reject, 0xFFFF=Unmeasured
	VAPDAFPackedGrade uint64 = 0x0A038E5CCC // u16[493]: {0, 4, 10, 15}
	VAPDAFWinValid    uint64 = 0x0A038FBE4C // u8: 1=winning cell valid
	VAPDAFWinCol      uint64 = 0x0A038FBE50 // s16: 0..28
	VAPDAFWinRow      uint64 = 0x0A038FBE52 // s16: 0..16
	PDAFCols          int    = 29
	PDAFRows          int    = 17
	PDAFCells         int    = PDAFCols * PDAFRows
	PDAFInvalid       int32  = 0x7FFFFFFF

	// IMX609 Bayer / Dual-Gain HCG / WB / Unit CCM / NEF KVs (B01..B12 from optical telemetry RE).
	VABayerSZInfoPtr   uint64 = 0x0A0496F6A0 // u64: volatile SZ_Info DRAM base ptr
	VABayerReg0084SPI  uint64 = 0x0A0497000C // u8[4]: 00 84 <val> 81 (bit0=PriHCG, bit1=SecHCG)
	VABayerSensorCtx   uint64 = 0x0A029BDCE8 // +0x10 PriSv, +0x28 SecSv, +0x13A band, +0x13C FGAIN0, +0x144 FGAIN1
	VABayerSROClamp    uint64 = 0x0A049700A0 // u16[2]: min, max (0, 16383)
	VABayerSROSat      uint64 = 0x0A04970B1C // u16[2]: knee, sat ceiling
	VABayerSROPPC      uint64 = 0x0A049713C0 // u32[4] Q12 + u16[4] CRA Q12 at +0x10
	VABayerWBLVQ9      uint64 = 0x0A039016C8 // u16[5] Q9 + u16[4] G_norm/CCT at +0x0A
	VABayerWBAWBQ11    uint64 = 0x0A03901680 // u16[10] Q11 raw AWB candidates
	VABayerUnitCCMQ14  uint64 = 0x0A03900064 // u16 en + s16[9] M_unit + s16[9] M_unit_inv (Q14)
	VABayerNEFWBKVs    uint64 = 0x0A03D482DC // +0x00 RawRecord, +0x04 RawAdBits, +0x24 WbMode
	VABayerHSCState    uint64 = 0x0A03BD0628 // +0x00 HSC active, +0x18 cont, +0x24 rel_mode
)

// VerifiedS4OpcodeSpec pairs a Stage-4 .text function symbol with its verified v3.12 entry VA & opcode.
type VerifiedS4OpcodeSpec struct {
	Name   string `json:"name"`
	VA     uint64 `json:"va"`
	Opcode uint32 `json:"opcode"`
}

// VerifiedZ8LensS4Opcodes holds all 19 verified Nikon Z 8 v3.12 Stage-4 Lens/AF entry opcodes.
var VerifiedZ8LensS4Opcodes = []VerifiedS4OpcodeSpec{
	{"Z8_LENS_GET_POS", 0x40DEE2B4, 0xF81F0FFE},
	{"Z8_LENS_RAW_ENC", 0x41068A7C, 0xF81F0FFE},
	{"Z8_LENS_HOTLINE_RING", 0x41068E00, 0x14004650},
	{"Z8_LENS_HOTLINE_SLOT_DEC", 0x41068E1C, 0x14004592},
	{"Z8_LENS_CMD0F_STOP", 0x41067B44, 0xD10143FF},
	{"Z8_LENS_CMD11_VEL", 0x41067C80, 0xD10143FF},
	{"Z8_LENS_CONSUMER", 0x4106B808, 0xD10503FF},
	{"Z8_LENS_SUBP_TX", 0x4109D428, 0xD10243FF},
	{"Z8_LENS_SUBP_CB", 0x4109BECC, 0xD100C3FF},
	{"Z8_AF_LENS_DISP", 0x40DEDC00, 0xF81D0FF6},
	{"Z8_AF_DEFOCUS_TO_PULSE", 0x40DB76B0, 0xF81D0FF6},
	{"Z8_AF_PULSE_TO_DEFOCUS", 0x40DB78F8, 0xA9BB6BFB},
	{"Z8_AF_8STATE_SYNTH", 0x40E0E530, 0xD10483FF},
	{"Z8_AF_SYNTH_WRAP", 0x40E10498, 0xD100C3FF},
	{"Z8_AF_OLS_TRACKER", 0x40E121A8, 0xD10203FF},
	{"Z8_AF_BLOCKED_GATE", 0x40E17A08, 0xD10143FF},
	{"Z8_AF_ROW_TS_ALIGN", 0x40E1BC00, 0xD10443FF},
	{"Z8_AF_FAR_LIM", 0x40DB743C, 0xD28C9B08},
	{"Z8_AF_NEAR_LIM", 0x40DB7454, 0xD28C9B88},
}

var (
	// ErrLensMemAccess indicates a VA read/write failure or safety-bound violation.
	ErrLensMemAccess = errors.New("z8 lens: memory access error")
	// ErrLensSafetyBlock indicates a write or bench actuation was refused by safety interlocks.
	ErrLensSafetyBlock = errors.New("z8 lens: safety interlock blocked operation")
)

// ValidateDRAMWriteBounds enforces the hard rail prohibiting writes outside volatile
// DRAM [0x0A00000000, 0x0A40000000). SNOR, flash, ROM, and executable code writes are NEVER permitted.
func ValidateDRAMWriteBounds(va uint64, length int) error {
	if length <= 0 {
		return fmt.Errorf("%w: invalid write length %d", ErrLensSafetyBlock, length)
	}
	end := va + uint64(length)
	if end < va || va < Z8DRAMSafeLoVA || end > Z8DRAMSafeHiVA {
		return fmt.Errorf(
			"%w: write to 0x%010X..0x%010X is outside volatile DRAM [0x%010X, 0x%010X); SNOR/ROM/code writes are forbidden",
			ErrLensSafetyBlock, va, end, Z8DRAMSafeLoVA, Z8DRAMSafeHiVA,
		)
	}
	return nil
}

// ============================================================================
// 1. Memory Transport Backends (Live ProbeClient + Offline Fulldump + Overlay)
// ============================================================================

// LensMemBackend abstracts 64-bit VA memory reads and safety-guarded volatile DRAM writes.
type LensMemBackend interface {
	Read(va uint64, length uint32) ([]byte, error)
	WriteDRAM(va uint64, data []byte) error
	Close() error
}

// ProbeLensBackend implements LensMemBackend over a live *ProbeClient using
// zero-0xF001 native PTP 0x94F0/0x94F1 (falling back to mailbox CMD 26 for reads).
// Writes are disabled by default (AllowWrite=false) and always clamped to volatile DRAM.
type ProbeLensBackend struct {
	Client     *ProbeClient
	AllowWrite bool
}

// NewProbeLensBackend constructs a read-only (default) or explicitly write-enabled
// ProbeLensBackend wrapping cli.
func NewProbeLensBackend(cli *ProbeClient, allowWrite bool) *ProbeLensBackend {
	return &ProbeLensBackend{Client: cli, AllowWrite: allowWrite}
}

func (p *ProbeLensBackend) Read(va uint64, length uint32) ([]byte, error) {
	if p == nil || p.Client == nil {
		return nil, fmt.Errorf("%w: nil ProbeClient", ErrLensMemAccess)
	}
	res, err := p.Client.ProbeRead64(va, length, NKNMemFlagDCacheClnInv)
	if err != nil {
		return nil, fmt.Errorf("%w: read 0x%010X (+0x%X): %v", ErrLensMemAccess, va, length, err)
	}
	if res.Faulted {
		return nil, fmt.Errorf("%w: EL1 read fault at 0x%010X (ESR=%s FAR=%s)",
			ErrLensMemAccess, va, res.FaultESRHex, res.FaultFARHex)
	}
	if len(res.Data) < int(length) {
		return nil, fmt.Errorf("%w: short read at 0x%010X: got %d want %d", ErrLensMemAccess, va, len(res.Data), length)
	}
	return res.Data[:length], nil
}

func (p *ProbeLensBackend) WriteDRAM(va uint64, data []byte) error {
	if err := ValidateDRAMWriteBounds(va, len(data)); err != nil {
		return err
	}
	if p == nil || p.Client == nil {
		return fmt.Errorf("%w: nil ProbeClient", ErrLensMemAccess)
	}
	if !p.AllowWrite {
		return fmt.Errorf("%w: WriteDRAM called on read-only ProbeLensBackend", ErrLensSafetyBlock)
	}
	res, err := p.Client.NativeMemWriteEx(va, data, NKNMemFlagAllowDRAM|NKNMemFlagDCacheClnInv)
	if err != nil {
		return fmt.Errorf("%w: write 0x%010X (+%d B): %v", ErrLensMemAccess, va, len(data), err)
	}
	if res.Faulted {
		return fmt.Errorf("%w: EL1 write fault at 0x%010X (ESR=%s FAR=%s)",
			ErrLensMemAccess, va, res.FaultESRHex, res.FaultFARHex)
	}
	return nil
}

func (p *ProbeLensBackend) Close() error { return nil }

type dumpSegment struct {
	baseVA uint64
	endVA  uint64
	file   *os.File
	mem    []byte // optional in-memory backing (synthetic tests)
}

type dramOverlay struct {
	baseVA uint64
	buf    []byte
}

// DumpLensBackend maps local Z 8 v3.12 fulldump segments (S4.BIN, S4RO.BIN,
// SNORUSR.BIN, RAM.BIN + WB alias, SZHEAP.BIN, ISPA0.BIN) using O(1) ReadAt
// plus optional mutable volatile DRAM overlays for offline testing.
type DumpLensBackend struct {
	DumpDir            string
	AllowOverlayWrites bool

	mu       sync.Mutex
	segments []dumpSegment
	files    []*os.File
	overlays []dramOverlay
}

// OpenDumpLensBackend opens any present Z 8 v3.12 dump segments in dumpDir.
func OpenDumpLensBackend(dumpDir string, allowOverlayWrites bool) (*DumpLensBackend, error) {
	be := &DumpLensBackend{
		DumpDir:            dumpDir,
		AllowOverlayWrites: allowOverlayWrites,
	}
	defs := []struct {
		name   string
		baseVA uint64
	}{
		{"S4.BIN", Z8SegS4BaseVA},
		{"S4RO.BIN", Z8SegS4ROBaseVA},
		{"SNORUSR.BIN", Z8SegSNORBaseVA},
		{"RAM.BIN", Z8SegRAMBaseVA},
		{"RAM.BIN", Z8SegRAMWBAliasVA},
		{"SZHEAP.BIN", Z8SegSZHeapBaseVA},
		{"ISPA0.BIN", Z8SegISPA0BaseVA},
	}
	opened := make(map[string]*os.File)
	sizes := make(map[string]uint64)
	for _, d := range defs {
		f, ok := opened[d.name]
		if !ok {
			p := filepath.Join(dumpDir, d.name)
			st, err := os.Stat(p)
			if err != nil || st.IsDir() || st.Size() <= 0 {
				continue
			}
			fh, err := os.Open(p)
			if err != nil {
				_ = be.Close()
				return nil, fmt.Errorf("%w: open %s: %v", ErrLensMemAccess, p, err)
			}
			f = fh
			opened[d.name] = f
			sizes[d.name] = uint64(st.Size())
			be.files = append(be.files, f)
		}
		be.segments = append(be.segments, dumpSegment{
			baseVA: d.baseVA,
			endVA:  d.baseVA + sizes[d.name],
			file:   f,
		})
	}
	if len(be.segments) == 0 {
		return nil, fmt.Errorf("%w: no Z 8 dump segments found in %s", ErrLensMemAccess, dumpDir)
	}
	return be, nil
}

// NewMemoryLensBackend creates a pure in-memory LensMemBackend (for unit tests
// and offline synthetic self-tests).
func NewMemoryLensBackend(allowWrites bool) *DumpLensBackend {
	return &DumpLensBackend{
		DumpDir:            "<memory>",
		AllowOverlayWrites: allowWrites,
	}
}

// MountROSegment maps a read-only byte slice at baseVA (for tests/synthetic dumps).
func (d *DumpLensBackend) MountROSegment(baseVA uint64, data []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := append([]byte(nil), data...)
	d.segments = append(d.segments, dumpSegment{
		baseVA: baseVA,
		endVA:  baseVA + uint64(len(cp)),
		mem:    cp,
	})
}

// MountOverlay maps a mutable volatile DRAM overlay covering [baseVA, baseVA+len(data)).
func (d *DumpLensBackend) MountOverlay(baseVA uint64, data []byte) error {
	if err := ValidateDRAMWriteBounds(baseVA, len(data)); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := append([]byte(nil), data...)
	d.overlays = append(d.overlays, dramOverlay{baseVA: baseVA, buf: cp})
	return nil
}

func (d *DumpLensBackend) Read(va uint64, length uint32) ([]byte, error) {
	if length == 0 {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	end := va + uint64(length)
	if end < va {
		return nil, fmt.Errorf("%w: VA wrap at 0x%010X +%d", ErrLensMemAccess, va, length)
	}
	for i := len(d.overlays) - 1; i >= 0; i-- {
		ov := d.overlays[i]
		if ov.baseVA <= va && end <= ov.baseVA+uint64(len(ov.buf)) {
			off := va - ov.baseVA
			out := make([]byte, length)
			copy(out, ov.buf[off:off+uint64(length)])
			return out, nil
		}
	}
	for _, seg := range d.segments {
		if seg.baseVA <= va && end <= seg.endVA {
			off := va - seg.baseVA
			out := make([]byte, length)
			if seg.mem != nil {
				copy(out, seg.mem[off:off+uint64(length)])
				return out, nil
			}
			n, err := seg.file.ReadAt(out, int64(off))
			if err != nil || n != int(length) {
				return nil, fmt.Errorf("%w: ReadAt 0x%010X (+0x%X): n=%d err=%v", ErrLensMemAccess, va, length, n, err)
			}
			return out, nil
		}
	}
	return nil, fmt.Errorf("%w: VA 0x%010X (+0x%X) not mapped in %s", ErrLensMemAccess, va, length, d.DumpDir)
}

func (d *DumpLensBackend) WriteDRAM(va uint64, data []byte) error {
	if err := ValidateDRAMWriteBounds(va, len(data)); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.AllowOverlayWrites {
		return fmt.Errorf("%w: DumpLensBackend is read-only unless AllowOverlayWrites=true", ErrLensSafetyBlock)
	}
	end := va + uint64(len(data))
	for i := len(d.overlays) - 1; i >= 0; i-- {
		ov := d.overlays[i]
		if ov.baseVA <= va && end <= ov.baseVA+uint64(len(ov.buf)) {
			off := va - ov.baseVA
			copy(ov.buf[off:off+uint64(len(data))], data)
			return nil
		}
	}
	return fmt.Errorf("%w: no mutable DRAM overlay covering 0x%010X (+%d B)", ErrLensMemAccess, va, len(data))
}

func (d *DumpLensBackend) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, f := range d.files {
		_ = f.Close()
	}
	d.files = nil
	return nil
}

// Typed read helpers over LensMemBackend.
func readTry(be LensMemBackend, va uint64, length uint32) []byte {
	if be == nil || va == 0 || length == 0 {
		return nil
	}
	b, err := be.Read(va, length)
	if err != nil || len(b) != int(length) {
		return nil
	}
	return b
}

func readU8(be LensMemBackend, va uint64) (uint8, error) {
	b, err := be.Read(va, 1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func readU16(be LensMemBackend, va uint64) (uint16, error) {
	b, err := be.Read(va, 2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func readS16(be LensMemBackend, va uint64) (int16, error) {
	v, err := readU16(be, va)
	return int16(v), err
}

func readU32(be LensMemBackend, va uint64) (uint32, error) {
	b, err := be.Read(va, 4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func readS32(be LensMemBackend, va uint64) (int32, error) {
	v, err := readU32(be, va)
	return int32(v), err
}

func readU64(be LensMemBackend, va uint64) (uint64, error) {
	b, err := be.Read(va, 8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

// ============================================================================
// 2. Enum Dictionaries, Optical Math & 42-Byte 1 kHz Hotline Packet Decoder
// ============================================================================

var avF10LUT = []int{
	10, 11, 12, 14, 16, 18, 20, 22, 25, 28,
	32, 35, 40, 45, 50, 56, 63, 71, 80, 90,
	100, 110, 130, 140, 160, 180, 200, 220, 250, 290,
	320, 360, 400, 450,
}

// Av192ToFNum converts Z-Mount 192/EV absolute Av (384 = f/1.0) to nominal 1/3-stop f-number.
func Av192ToFNum(avRaw uint16) *float64 {
	if avRaw < 384 || avRaw >= 0x0C00 {
		return nil
	}
	idx := (int(avRaw-384)*3 + 96) / 192
	if idx < 0 {
		idx = 0
	}
	if idx >= len(avF10LUT) {
		idx = len(avF10LUT) - 1
	}
	v := float64(avF10LUT[idx]) / 10.0
	return &v
}

// Av192ToFNumExact converts Z-Mount 192/EV absolute Av to continuous 2^((av-384)/384) f-number.
func Av192ToFNumExact(avRaw uint16) *float64 {
	if avRaw < 384 || avRaw >= 0x0C00 {
		return nil
	}
	ev := float64(int(avRaw)-384) / 192.0
	v := math.Round(math.Pow(2.0, ev/2.0)*100.0) / 100.0
	return &v
}

// Dist117ToMM converts Z-Mount d117 encoding to metric focus distance in mm (nil = INF/invalid).
func Dist117ToMM(d117 uint16) *int {
	if d117 >= 0xFFF0 || d117 < 4096 {
		return nil
	}
	valM := math.Pow(2.0, float64(int(d117)-20480)/3072.0)
	if valM > 1000.0 {
		return nil
	}
	mm := int(math.Round(valM * 1000.0))
	if mm < 10 {
		mm = 10
	}
	return &mm
}

// Dist117LUTIndex computes the rounded 12-bit index into 0x0A029F89DC (0x41082bec).
func Dist117LUTIndex(d117 uint16) int {
	idx := int(d117>>4) + int((d117>>3)&1)
	if idx < 0 {
		return 0
	}
	if idx >= 4096 {
		return 4095
	}
	return idx
}

// ExitPupilDiopterToMM converts Z-Mount exit pupil diopter code via 0x40DB7E90 (20000.0 / code).
func ExitPupilDiopterToMM(code int16) *float64 {
	if code <= 0 || code == 0x7FFF {
		return nil
	}
	v := math.Round((20000.0/float64(code))*100.0) / 100.0
	return &v
}

// DecodeVel16 is the inverse of Z 8 0x40DEE9D8 Nikon vel16 float encoder (signed pulses/unit).
func DecodeVel16(mant uint16, expSign uint8) float64 {
	if mant == 0 && expSign == 0 {
		return 0.0
	}
	neg := (expSign & 0x01) != 0
	expCode := int((expSign & 0xFE) >> 1)
	shift := 24 - expCode
	var mag float64
	if shift <= 24 {
		mag = float64(mant) * math.Pow(2.0, float64(24-shift))
	} else {
		mag = float64(mant) / math.Pow(2.0, float64(shift-24))
	}
	if neg {
		return -mag
	}
	return mag
}

// MountModeName returns the human-readable name for 0x0A045C5704.
func MountModeName(v uint32) string {
	switch v {
	case 0:
		return "None"
	case 1:
		return "F/FTZ"
	case 2:
		return "Z-Mount"
	default:
		return fmt.Sprintf("Unknown(%d)", v)
	}
}

// MountClassName returns the human-readable name for 0x0A045A58E0.
func MountClassName(v uint32) string {
	switch v {
	case 0:
		return "None/Non-CPU"
	case 1:
		return "Class-1 (Z/FTZ C0/E* + 42B Hotline)"
	case 2:
		return "Class-2 (Passive/MF)"
	case 3:
		return "Class-3 (Native Z 70 B*/7E 02-03)"
	default:
		return fmt.Sprintf("Unknown(%d)", v)
	}
}

// FocusModeName returns the human-readable name for 0x0A03D4849C.
func FocusModeName(v uint32) string {
	switch v {
	case 0:
		return "MF"
	case 1:
		return "AF-S"
	case 2:
		return "AF-C"
	case 4:
		return "AF-F"
	default:
		return fmt.Sprintf("Mode(%d)", v)
	}
}

// AFAreaName returns the human-readable name for 0x0A03D484A0.
func AFAreaName(v uint32) string {
	switch v {
	case 0:
		return "Pinpoint"
	case 1:
		return "Single-Point"
	case 2:
		return "Dynamic-S"
	case 3:
		return "Wide-S"
	case 4:
		return "Wide-L"
	case 5:
		return "3D-Tracking"
	case 6:
		return "Auto-Area"
	case 7:
		return "Dynamic-M"
	case 8:
		return "Dynamic-L"
	case 11:
		return "Subject-Track(Movie)"
	case 12:
		return "Wide-C1"
	case 13:
		return "Wide-C2"
	default:
		return fmt.Sprintf("Area(%d)", v)
	}
}

// AFSynthStateName returns the human-readable name for 8-state AF drive synthesizer 0x40E0E530.
func AFSynthStateName(v uint8) string {
	switch v {
	case 0:
		return "DeadbandHold"
	case 1:
		return "StaticRecenter"
	case 2:
		return "SlowLeadExtrap"
	case 3:
		return "ContVelTrack"
	case 4:
		return "BurstPredDrive"
	case 5:
		return "ContVelActive"
	case 6:
		return "FreezeLock"
	case 7:
		return "AbortTrackLost"
	default:
		return fmt.Sprintf("State(%d)", v)
	}
}

// AFDispCmdName returns the symbolic name for 0x40DEDC00 cmd_id.
func AFDispCmdName(cid uint32) string {
	switch cid {
	case 0:
		return "NOP_0"
	case 1:
		return "NOP_1"
	case 2:
		return "HOLD/NOP_2"
	case 3:
		return "PRED_T0(0x14)"
	case 4:
		return "PRED_T1(0x14)"
	case 5:
		return "VEL_DRIVE(0x11)"
	case 6:
		return "ABS/REL_DRIVE(0x10/0x12)"
	case 7:
		return "SERVO_CFG(0x13)"
	case 8:
		return "PRED_ALT(0x14)"
	case 9:
		return "SCAN/AUX(0x15)"
	case 10:
		return "FOCUS_STOP(0x0F)"
	case 11:
		return "CTRL_MODE(0x18)"
	case 12:
		return "FOCUS_STOP_ALT(0x0F)"
	case 13:
		return "MISC_13"
	case 14:
		return "PRED_SYNC(0x14)"
	default:
		return fmt.Sprintf("CMD_%d", cid)
	}
}

// LensErrCatName returns the symbolic name for LensService error-ring categories.
func LensErrCatName(cat int) string {
	switch cat {
	case 0x0C:
		return "Hotline1kHz(CRC/Seq)"
	case 0x16:
		return "SubCpuIPC(NACK/Timeout)"
	default:
		return fmt.Sprintf("cat_0x%02X", cat)
	}
}

// ClassifyLensMountType classifies Native Nikkor Z vs E->Z/3rd-Party Adapter vs FTZ vs Non-CPU.
func ClassifyLensMountType(mountMode, mountClass uint32, vendor string, subID uint16) string {
	if mountMode == 0 && mountClass == 0 {
		return "None/Non-CPU"
	}
	if mountMode == 1 {
		return "F-Mount (FTZ Adapter)"
	}
	if mountMode == 2 {
		vUp := strings.ToUpper(strings.TrimSpace(vendor))
		if subID == 0xFE03 || (vUp != "" && vUp != "NIKON") {
			if vUp != "" {
				return fmt.Sprintf("Z-Mount Electronic Adapter / 3rd-Party (%s, sub_id=0x%04X)", vUp, subID)
			}
			return fmt.Sprintf("Z-Mount Electronic Adapter (sub_id=0x%04X)", subID)
		}
		if mountClass == 3 {
			return "Native Nikkor Z (Class-3)"
		}
		return "Native Z / Class-1 Protocol"
	}
	return fmt.Sprintf("MountMode=%d/Class=%d", mountMode, mountClass)
}

// HotlineHot6Bits decodes byte [6] of the 42-byte 1 kHz SPI1 hotline packet.
type HotlineHot6Bits struct {
	B7          uint8 `json:"b7"`
	B6          uint8 `json:"b6"`
	B54         uint8 `json:"b5_4"`
	MotorMoving uint8 `json:"motor_moving"`
	B2          uint8 `json:"b2"`
	B1          uint8 `json:"b1"`
	B0          uint8 `json:"b0"`
}

// HotlineHot7Bits decodes byte [7] of the 42-byte 1 kHz SPI1 hotline packet.
type HotlineHot7Bits struct {
	B5         uint8 `json:"b5"`
	B4         uint8 `json:"b4"`
	B32        uint8 `json:"b3_2"`
	MFOverride uint8 `json:"mf_override"`
}

// HotlinePacket is the decoded 42-byte (0x2A B) Z-Mount 1 kHz SPI1 hotline frame.
type HotlinePacket struct {
	Hdr            uint8           `json:"hdr"`
	HdrOK          bool            `json:"hdr_ok"`
	Seq            uint8           `json:"seq"`
	EncPos         int32           `json:"enc_pos"`
	Hot6           uint8           `json:"hot6"`
	Hot6Bits       HotlineHot6Bits `json:"hot6_bits"`
	Hot7           uint8           `json:"hot7"`
	Hot7Bits       HotlineHot7Bits `json:"hot7_bits"`
	AcceptedCookie uint8           `json:"accepted_cookie"`
	DFState        uint8           `json:"df_state"`
	VRFresh        uint8           `json:"vr_fresh"`
	OISX           int32           `json:"ois_x"`
	OISY           int32           `json:"ois_y"`
	CsumByte       uint8           `json:"csum_byte"`
	CsumOK         bool            `json:"csum_ok"`
}

// DecodeHotlinePacket parses a 42-byte SPI1 hotline burst (verified 0x4107A2E4 / 0x4117A3FC).
func DecodeHotlinePacket(pkt []byte) (HotlinePacket, error) {
	if len(pkt) != HotlinePacketBytes {
		return HotlinePacket{}, fmt.Errorf("hotline packet must be %d B, got %d B", HotlinePacketBytes, len(pkt))
	}
	le := binary.LittleEndian
	hdr := pkt[0]
	hot6 := pkt[6]
	hot7 := pkt[7]
	var sum byte
	for _, b := range pkt {
		sum += b
	}
	return HotlinePacket{
		Hdr:    hdr,
		HdrOK:  hdr == 0x55,
		Seq:    pkt[1],
		EncPos: int32(le.Uint32(pkt[2:6])),
		Hot6:   hot6,
		Hot6Bits: HotlineHot6Bits{
			B7:          (hot6 >> 7) & 1,
			B6:          (hot6 >> 6) & 1,
			B54:         (hot6 >> 4) & 3,
			MotorMoving: (hot6 >> 3) & 1,
			B2:          (hot6 >> 2) & 1,
			B1:          (hot6 >> 1) & 1,
			B0:          hot6 & 1,
		},
		Hot7: hot7,
		Hot7Bits: HotlineHot7Bits{
			B5:         (hot7 >> 5) & 1,
			B4:         (hot7 >> 4) & 1,
			B32:        (hot7 >> 2) & 3,
			MFOverride: hot7 & 3,
		},
		AcceptedCookie: pkt[8],
		DFState:        pkt[9],
		VRFresh:        pkt[10],
		OISX:           int32(le.Uint32(pkt[13:17])),
		OISY:           int32(le.Uint32(pkt[17:21])),
		CsumByte:       pkt[41],
		CsumOK:         hdr == 0x55 && sum == 0,
	}, nil
}

// ============================================================================
// 3. 29x17 PDAF Triple-Map Decoder & ASCII Heatmap Renderer
// ============================================================================

// PDAFCell summarizes one cell in the 29x17 PDAF grid.
type PDAFCell struct {
	DefocusUM *float64 `json:"d_um"`
	Packed    uint16   `json:"packed"`
	Raw       uint16   `json:"raw"`
	Class     string   `json:"cls"`
}

// PDAFWinningCell describes the active winning PDAF cell.
type PDAFWinningCell struct {
	Valid       bool     `json:"valid"`
	Col         int      `json:"col"`
	Row         int      `json:"row"`
	DefocusUM   *float64 `json:"defocus_um,omitempty"`
	PackedGrade *uint16  `json:"packed_grade,omitempty"`
	RawGrade    *uint16  `json:"raw_grade,omitempty"`
	Class       string   `json:"cls,omitempty"`
}

// PDAFCounts partitions all 493 PDAF cells across the 5 verified reliability classes.
type PDAFCounts struct {
	ValidHigh        int `json:"valid_high"`
	ValidGood        int `json:"valid_good"`
	LowConf          int `json:"low_conf"`
	MeasuredRejected int `json:"measured_rejected"`
	Unmeasured       int `json:"unmeasured"`
}

// PDAFGridSummary matches the pdaf object schema of z8_lens_af_devtools.py.
type PDAFGridSummary struct {
	Cols              int            `json:"cols"`
	Rows              int            `json:"rows"`
	Counts            PDAFCounts     `json:"counts"`
	ValidTotal        int            `json:"valid_total"`
	PackedHist        map[uint16]int `json:"packed_hist"`
	RawHist           map[uint16]int `json:"raw_hist"`
	BorderRejectRatio float64        `json:"border_reject_ratio"`
	CenterRejectRatio float64        `json:"center_reject_ratio"`
	DefocusMinUM      *float64       `json:"defocus_min_um"`
	DefocusMaxUM      *float64       `json:"defocus_max_um"`
	DefocusMedianUM   *float64       `json:"defocus_median_um"`
	WinningCell       PDAFWinningCell `json:"winning_cell"`
	Grid              [][]PDAFCell   `json:"grid"`
}

// PDAFReport wraps PDAFGridSummary with chief-ray exit pupil and vignetting alerts.
type PDAFReport struct {
	Schema          string          `json:"schema"`
	CapturedAt      string          `json:"captured_at"`
	ChiefRayPupilVA string          `json:"chief_ray_pupil_va,omitempty"`
	ChiefRayPO1MM   *float64        `json:"chief_ray_po1_mm,omitempty"`
	ChiefRayPO2MM   *float64        `json:"chief_ray_po2_mm,omitempty"`
	PDAF            PDAFGridSummary `json:"pdaf"`
	Alerts          []string        `json:"alerts,omitempty"`
}

func round2(v float64) float64 { return math.Round(v*100.0) / 100.0 }
func round3(v float64) float64 { return math.Round(v*1000.0) / 1000.0 }
func round4(v float64) float64 { return math.Round(v*10000.0) / 10000.0 }

// ParsePDAFGrid classifies all 493 PDAF cells across defocus_q8, packed {0,4,10,15},
// and unpacked raw {0..3, 0xFFFF} maps.
func ParsePDAFGrid(defs []int32, pgrades, ugrades []uint16, winValid uint8, winCol, winRow int16) PDAFGridSummary {
	var counts PDAFCounts
	packedHist := make(map[uint16]int)
	rawHist := make(map[uint16]int)
	var validUM []float64
	borderMeas, borderRej := 0, 0
	centerMeas, centerRej := 0, 0

	grid := make([][]PDAFCell, PDAFRows)
	for r := 0; r < PDAFRows; r++ {
		row := make([]PDAFCell, PDAFCols)
		isBorderRow := r <= 2 || r >= PDAFRows-3
		for c := 0; c < PDAFCols; c++ {
			idx := r*PDAFCols + c
			var dQ8 int32 = PDAFInvalid
			var pg uint16 = 15
			var ug uint16 = 0xFFFF
			if idx < len(defs) {
				dQ8 = defs[idx]
			}
			if idx < len(pgrades) {
				pg = pgrades[idx]
			}
			if idx < len(ugrades) {
				ug = ugrades[idx]
			}
			packedHist[pg]++
			rawHist[ug]++
			isBorder := isBorderRow || c <= 3 || c >= PDAFCols-4

			var dPtr *float64
			var cls string
			switch {
			case dQ8 != PDAFInvalid && (pg == 0 || pg == 4) && (ug == 0 || ug == 1):
				dUM := float64(dQ8) / 256.0
				validUM = append(validUM, dUM)
				rVal := round2(dUM)
				dPtr = &rVal
				if pg == 0 && ug == 0 {
					cls = "valid_high"
					counts.ValidHigh++
				} else {
					cls = "valid_good"
					counts.ValidGood++
				}
				if isBorder {
					borderMeas++
				} else {
					centerMeas++
				}
			case pg == 10 || ug == 2:
				if dQ8 != PDAFInvalid {
					rVal := round2(float64(dQ8) / 256.0)
					dPtr = &rVal
				}
				cls = "low_conf"
				counts.LowConf++
				if isBorder {
					borderMeas++
				} else {
					centerMeas++
				}
			case pg == 15 && ug == 3:
				cls = "measured_rejected"
				counts.MeasuredRejected++
				if isBorder {
					borderMeas++
					borderRej++
				} else {
					centerMeas++
					centerRej++
				}
			default:
				cls = "unmeasured"
				counts.Unmeasured++
			}
			row[c] = PDAFCell{
				DefocusUM: dPtr,
				Packed:    pg,
				Raw:       ug,
				Class:     cls,
			}
		}
		grid[r] = row
	}

	win := PDAFWinningCell{
		Valid: winValid != 0,
		Col:   int(winCol),
		Row:   int(winRow),
	}
	if win.Row >= 0 && win.Row < PDAFRows && win.Col >= 0 && win.Col < PDAFCols {
		widx := win.Row*PDAFCols + win.Col
		if widx < len(defs) && defs[widx] != PDAFInvalid {
			v := round2(float64(defs[widx]) / 256.0)
			win.DefocusUM = &v
		}
		if widx < len(pgrades) {
			pg := pgrades[widx]
			win.PackedGrade = &pg
		}
		if widx < len(ugrades) {
			ug := ugrades[widx]
			win.RawGrade = &ug
		}
		win.Class = grid[win.Row][win.Col].Class
	}

	var bRatio, cRatio float64
	if borderMeas > 0 {
		bRatio = round3(float64(borderRej) / float64(borderMeas))
	}
	if centerMeas > 0 {
		cRatio = round3(float64(centerRej) / float64(centerMeas))
	}

	var dMin, dMax, dMed *float64
	if len(validUM) > 0 {
		sort.Float64s(validUM)
		lo := round2(validUM[0])
		hi := round2(validUM[len(validUM)-1])
		med := round2(validUM[len(validUM)/2])
		dMin, dMax, dMed = &lo, &hi, &med
	}

	return PDAFGridSummary{
		Cols:              PDAFCols,
		Rows:              PDAFRows,
		Counts:            counts,
		ValidTotal:        counts.ValidHigh + counts.ValidGood,
		PackedHist:        packedHist,
		RawHist:           rawHist,
		BorderRejectRatio: bRatio,
		CenterRejectRatio: cRatio,
		DefocusMinUM:      dMin,
		DefocusMaxUM:      dMax,
		DefocusMedianUM:   dMed,
		WinningCell:       win,
		Grid:              grid,
	}
}

// RenderPDAFASCIIHeatmap renders side-by-side 29x17 defocus polarity and grade heatmaps.
func RenderPDAFASCIIHeatmap(pdaf PDAFGridSummary) string {
	wr, wc := -1, -1
	if pdaf.WinningCell.Valid {
		wr, wc = pdaf.WinningCell.Row, pdaf.WinningCell.Col
	}
	var sb strings.Builder
	sb.WriteString("29x17 PDAF Defocus Map (left) & Reliability Grade Map (right):\n")
	sb.WriteString("  Defocus: [*]=|d|<=15um  [+]=+15..100um  [#]>+100um  [-]= -15..-100um  [=]<-100um  [?]=low-conf  [x]=rej  [.]=unmeas\n")
	sb.WriteString("  Grade  : [H]=ValidHigh(0)  [G]=ValidGood(4)  [L]=LowConf(10)  [X]=Rej(15/raw3)  [.]=Unmeas  (@=winning cell)\n")
	var hdr strings.Builder
	for c := 0; c < PDAFCols; c++ {
		hdr.WriteByte(byte('0' + c%10))
	}
	fmt.Fprintf(&sb, "  r\\c %s   |  %s\n", hdr.String(), hdr.String())
	for r := 0; r < PDAFRows && r < len(pdaf.Grid); r++ {
		var dc, gc strings.Builder
		for c := 0; c < PDAFCols && c < len(pdaf.Grid[r]); c++ {
			cell := pdaf.Grid[r][c]
			var dCh, gCh byte = '.', '.'
			switch {
			case (cell.Class == "valid_high" || cell.Class == "valid_good") && cell.DefocusUM != nil:
				d := *cell.DefocusUM
				switch {
				case math.Abs(d) <= 15.0:
					dCh = '*'
				case d > 100.0:
					dCh = '#'
				case d > 0.0:
					dCh = '+'
				case d < -100.0:
					dCh = '='
				default:
					dCh = '-'
				}
				if cell.Class == "valid_high" {
					gCh = 'H'
				} else {
					gCh = 'G'
				}
			case cell.Class == "low_conf":
				dCh, gCh = '?', 'L'
			case cell.Class == "measured_rejected":
				dCh, gCh = 'x', 'X'
			}
			if r == wr && c == wc {
				dCh, gCh = '@', '@'
			}
			dc.WriteByte(dCh)
			gc.WriteByte(gCh)
		}
		fmt.Fprintf(&sb, "  %02d  %s   |  %s", r, dc.String(), gc.String())
		if r+1 < PDAFRows {
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

func readPDAFGridFromBackend(be LensMemBackend) (PDAFGridSummary, error) {
	defRaw, err := be.Read(VAPDAFDefocus, uint32(PDAFCells*4))
	if err != nil {
		return PDAFGridSummary{}, err
	}
	pgRaw, err := be.Read(VAPDAFPackedGrade, uint32(PDAFCells*2))
	if err != nil {
		return PDAFGridSummary{}, err
	}
	ugRaw, err := be.Read(VAPDAFRawGrade, uint32(PDAFCells*2))
	if err != nil {
		return PDAFGridSummary{}, err
	}
	winValid, err := readU8(be, VAPDAFWinValid)
	if err != nil {
		return PDAFGridSummary{}, err
	}
	winCol, err := readS16(be, VAPDAFWinCol)
	if err != nil {
		return PDAFGridSummary{}, err
	}
	winRow, err := readS16(be, VAPDAFWinRow)
	if err != nil {
		return PDAFGridSummary{}, err
	}
	le := binary.LittleEndian
	defs := make([]int32, PDAFCells)
	pgs := make([]uint16, PDAFCells)
	ugs := make([]uint16, PDAFCells)
	for i := 0; i < PDAFCells; i++ {
		defs[i] = int32(le.Uint32(defRaw[i*4 : i*4+4]))
		pgs[i] = le.Uint16(pgRaw[i*2 : i*2+2])
		ugs[i] = le.Uint16(ugRaw[i*2 : i*2+2])
	}
	return ParsePDAFGrid(defs, pgs, ugs, winValid, winCol, winRow), nil
}

// ============================================================================
// 4. Structured Telemetry & Diagnostic Snapshots (Info / Snapshot / Optical / Adapter / MountLog)
// ============================================================================

// LensIdentitySnapshot holds mount dialect, static/dynamic lens identity, and optical summary.
type LensIdentitySnapshot struct {
	MountMode          uint32   `json:"mount_mode"`
	MountModeName      string   `json:"mount_mode_name"`
	MountClass         uint32   `json:"mount_class"`
	MountClassName     string   `json:"mount_class_name"`
	MountSub           uint32   `json:"mount_sub"`
	MountClassification string  `json:"mount_classification"`
	NonCPUSlot         uint32   `json:"non_cpu_slot"`
	LensMagic          string   `json:"lens_magic"`
	LensFSMState       uint32   `json:"lens_fsm_state"`
	FocusCmdsAllowed   bool     `json:"focus_cmds_allowed"`
	LensIPCBusy        bool     `json:"lens_ipc_busy"`
	LensFaultCode      uint32   `json:"lens_fault_code"`
	DynBankCounter     uint32   `json:"b_dyn"`
	StaBankCounter     uint32   `json:"b_sta"`
	LensID             string   `json:"lens_id"`
	StaticTypeID04     string   `json:"static_type_id_04"`
	SubID              string   `json:"sub_id"`
	FWVer              string   `json:"fw_ver"`
	LensName           string   `json:"lens_name"`
	Vendor             string   `json:"vendor"`
	IsZoom             bool     `json:"is_zoom"`
	FocalRangeMM       [2]int   `json:"focal_range_mm"`
	FNomMM             float64  `json:"f_nom_mm"`
	FEffMM             float64  `json:"f_eff_mm"`
	FZInfMM            float64  `json:"f_zinf_mm"`
	OpenAvRaw          uint16   `json:"open_av_raw"`
	CurAvRaw           uint16   `json:"cur_av_raw"`
	OpenF              *float64 `json:"open_f"`
	CurF               *float64 `json:"cur_f"`
	D117Raw            uint16   `json:"d117_raw"`
	DistMM             *int     `json:"dist_mm"`
	DistMMPkt          int32    `json:"dist_mm_pkt"`
	DNorm              uint16   `json:"dnorm"`
	FNorm              uint16   `json:"fnorm"`
	MagX               *float64 `json:"mag_x"`
	BreathingScale     *float64 `json:"breathing_scale,omitempty"`
	ExitPupilPO1MM     *float64 `json:"exit_pupil_po1_mm,omitempty"`
	ExitPupilPO2MM     *float64 `json:"exit_pupil_po2_mm,omitempty"`
	EncStrokeSteps     uint32   `json:"enc_stroke_steps"`
	MaxVelRaw          uint32   `json:"max_vel_raw"`
	SlowVelRaw         uint32   `json:"slow_vel_raw"`
	AFCacheLensID      string   `json:"af_cache_lens_id"`
	AFCacheStroke      uint32   `json:"af_cache_stroke"`
	VRMaskHex          string   `json:"vr_mask_hex"`
	VRActive           bool     `json:"vr_active"`
	VRCachedFlag       uint8    `json:"vr_cached_flag"`
	ZoomRingMoving     bool     `json:"zoom_ring_moving"`
	FocusRingMoving    bool     `json:"focus_ring_moving"`
}

// LensBusSnapshot holds Sub-CPU SPI3 queue, active transaction, IPC state & error ring counts.
type LensBusSnapshot struct {
	ActiveCmdID    uint32         `json:"active_cmd_id"`
	ActiveCookie   uint8          `json:"active_cookie"`
	NextCookie     uint8          `json:"next_cookie"`
	ActiveEnqTSUS  uint64         `json:"active_enq_ts_us"`
	LastExecTSUS   uint64         `json:"last_exec_ts_us"`
	QueuePending   uint16         `json:"queue_pending"`
	QueueFree      uint16         `json:"queue_free"`
	QueueTotalSeq  uint32         `json:"queue_total_seq"`
	QueueStallFlag bool           `json:"queue_stall_flag"`
	QueueStallCnt  uint16         `json:"queue_stall_cnt"`
	IPCInFlight    bool           `json:"ipc_inflight"`
	IPCLastCh      string         `json:"ipc_last_ch"`
	IPCLastSubcmd  string         `json:"ipc_last_subcmd"`
	IPCLastErr     uint8          `json:"ipc_last_err"`
	TXPreviewHex   string         `json:"tx_preview_hex"`
	RXPreviewHex   string         `json:"rx_preview_hex"`
	ErrRingEnabled bool           `json:"err_ring_enabled"`
	ErrRingDepth   uint32         `json:"err_ring_depth"`
	ErrRingCounts  map[string]int `json:"err_ring_counts"`
}

// LensHotlineSnapshot holds 1 kHz SPI1 hotline health and the 3 latest local-copy bursts.
type LensHotlineSnapshot struct {
	Enabled       bool            `json:"enabled"`
	State         uint32          `json:"state"`
	Suspended     bool            `json:"suspended"`
	AnchorTSUS    uint64          `json:"anchor_ts_us"`
	AnchorIdx     uint32          `json:"anchor_idx"`
	AlignErrMask  uint16          `json:"align_err_mask"`
	SeqContiguous bool            `json:"seq_contiguous"`
	BusyZ3        uint32          `json:"busy_z3"`
	MFZ3          uint8           `json:"mf_z3"`
	LatestPkts    []HotlinePacket `json:"latest_pkts"`
}

// AFCmdRingEntry decodes one 24-byte record from Nikon's 7-slot or 100-slot AF command ring.
type AFCmdRingEntry struct {
	Slot         int    `json:"slot"`
	DedupDropped bool   `json:"dedup_dropped"`
	CmdID        uint32 `json:"cmd_id"`
	CmdName      string `json:"cmd_name"`
	TSUS         uint32 `json:"ts_us"`
	TargetPos    *int32 `json:"target_pos"`
	VelRaw       *int32 `json:"vel_raw"`
}

// LensMotorCmdSnapshot holds live focus encoder, AF dedup/shadow state, and 7-slot cmd ring.
type LensMotorCmdSnapshot struct {
	LiveEncPos      int32            `json:"live_enc_pos"`
	DedupLastCmdID  int32            `json:"dedup_last_cmd_id"`
	DedupLastTSUS   uint32           `json:"dedup_last_ts_us"`
	DedupLastVel    int32            `json:"dedup_last_vel"`
	DedupLastPos    int32            `json:"dedup_last_pos"`
	ShadowCmdID     uint32           `json:"shadow_cmd_id"`
	ShadowCmdName   string           `json:"shadow_cmd_name"`
	ShadowVel       int32            `json:"shadow_vel"`
	ShadowTargetPos int32            `json:"shadow_target_pos"`
	CmdRing7        []AFCmdRingEntry `json:"cmdring7"`
}

// OLSSampleEntry decodes one 0x2C B entry from the 64-sample AF OLS ring.
type OLSSampleEntry struct {
	DefocusQ8 int32   `json:"defocus_q8"`
	DefocusUM float64 `json:"defocus_um"`
	TargetPos int32   `json:"target_pos"`
	FiltPos   int32   `json:"filt_pos"`
	TMs       int32   `json:"t_ms"`
	EncPos    int32   `json:"enc_pos"`
	Blocked   bool    `json:"blocked"`
	FrameID   int32   `json:"frame_id"`
}

// RationalSensABC holds the live lens rational defocus-to-pulse sensitivity tuple (a, b, c).
type RationalSensABC struct {
	A              int32 `json:"a"`
	B              int32 `json:"b"`
	CQ8StepsPerMM  int32 `json:"c_q8_steps_per_mm"`
}

// AFServoSnapshot holds live AF mode, synthesizer state, OLS tracker & sensitivity telemetry.
type AFServoSnapshot struct {
	FocusMode          uint32           `json:"focus_mode"`
	FocusModeName      string           `json:"focus_mode_name"`
	AFArea             uint32           `json:"af_area"`
	AFAreaName         string           `json:"af_area_name"`
	A3BlockedLevel     uint32           `json:"a3_blocked_level"`
	A3SubjectMotion    string           `json:"a3_subject_motion"`
	SubjDetectGate     bool             `json:"subj_detect_gate"`
	AFFreezeLock       bool             `json:"af_freeze_lock"`
	ShutterLagMs       uint32           `json:"shutter_lag_ms"`
	FarLimEnc          int32            `json:"far_lim_enc"`
	NearLimEnc         int32            `json:"near_lim_enc"`
	CurDriveVel        int32            `json:"cur_drive_vel"`
	CurDriveTarget     int32            `json:"cur_drive_target"`
	CurDriveTRefMs     int32            `json:"cur_drive_tref_ms"`
	PrevDriveTarget    int32            `json:"prev_drive_target"`
	SynthState         uint8            `json:"synth_state"`
	SynthStateName     string           `json:"synth_state_name"`
	SynthDriveMode     uint8            `json:"synth_drive_mode"`
	SynthTMs           uint32           `json:"synth_t_ms"`
	SynthTargetPos     int32            `json:"synth_target_pos"`
	SynthVel           int32            `json:"synth_vel"`
	SensABC            RationalSensABC  `json:"sens_abc"`
	StepsPerMM         *float64         `json:"steps_per_mm"`
	UMPerStep          *float64         `json:"um_per_step"`
	OpenFQ8            uint16           `json:"open_f_q8"`
	InFocusDeadbandUM  float64          `json:"in_focus_deadband_um"`
	OLSTrackingActive  bool             `json:"ols_tracking_active"`
	OLSVelQ16          int32            `json:"ols_vel_q16"`
	OLSRefPos          int32            `json:"ols_ref_pos"`
	OLSRefTMs          int32            `json:"ols_ref_t_ms"`
	OLSAccel           *int32           `json:"ols_accel"`
	OLSR2              *float64         `json:"ols_r2"`
	OLSLowConfCnt      uint16           `json:"ols_low_conf_cnt"`
	OLSCadenceHz       *float64         `json:"ols_cadence_hz"`
	OLSRecentSamples   []OLSSampleEntry `json:"ols_recent_samples"`
	ConfPct            *uint8           `json:"conf_pct"`
	CDAFStabilityRing  [3]uint32        `json:"cdaf_stability_ring"`
}

// ParamMainSnapshot summarizes live volatile DRAM param_main vs SNOR stock defaults.
type ParamMainSnapshot struct {
	BlockPtrVA   string         `json:"block_ptr_va"`
	LiveVA       string         `json:"live_va"`
	LiveReadable bool           `json:"live_readable"`
	Live         map[string]any `json:"live"`
	SNORStock    map[string]any `json:"snor_stock"`
}

// LensAFSnapshot is the complete 100% read-only diagnostic snapshot matching
// schema nknopen.z8.lens_af_snapshot.v1 from scripts/z8_lens_af_devtools.py.
type LensAFSnapshot struct {
	Schema     string               `json:"schema"`
	CapturedAt string               `json:"captured_at"`
	Lens       LensIdentitySnapshot `json:"lens"`
	Bus        LensBusSnapshot      `json:"bus"`
	Hotline    LensHotlineSnapshot  `json:"hotline"`
	MotorCmd   LensMotorCmdSnapshot `json:"motor_cmd"`
	AFServo    AFServoSnapshot      `json:"af_servo"`
	PDAF       PDAFGridSummary      `json:"pdaf"`
	ParamMain  ParamMainSnapshot    `json:"param_main"`
	Alerts     []string             `json:"alerts"`
}

// LensInfoReport is the compact output of `nknopen z8 lens info`.
type LensInfoReport struct {
	Schema     string               `json:"schema"`
	CapturedAt string               `json:"captured_at"`
	Lens       LensIdentitySnapshot `json:"lens"`
	LiveEncPos int32                `json:"live_enc_pos"`
	HotlineOK  bool                 `json:"hotline_ok"`
	Alerts     []string             `json:"alerts,omitempty"`
}

func decodeASCIIZ(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7F {
			sb.WriteByte(c)
		}
	}
	return strings.TrimSpace(sb.String())
}

func spaceHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02x", v)
	}
	return strings.Join(parts, " ")
}

func readLensIdentity(be LensMemBackend) (LensIdentitySnapshot, error) {
	mountClass, err := readU32(be, VALensMountClass)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	mountMode, err := readU32(be, VALensMountMode)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	mountSub, err := readU32(be, VALensMountSub)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	nonCPUSlot := uint32(0)
	if b := readTry(be, VALensNonCPUSlot, 4); b != nil {
		nonCPUSlot = binary.LittleEndian.Uint32(b)
	}
	fsmState, err := readU32(be, VALensFSMState)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	ipcBusy, err := readU32(be, VALensIPCBusy)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	lensFault, err := readU32(be, VALensFaultCode)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	bDyn, err := readU32(be, VALensDynBank)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	bSta, err := readU32(be, VALensStaBank)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}

	lensMagic := ""
	if mb := readTry(be, VALensMagicIDs, 4); mb != nil {
		lensMagic = decodeASCIIZ(mb)
	}

	zbVA := VALensStaticBase + uint64(bSta&1)*LensStaticStride
	z12VA := VALensZBuf12Base + uint64(bDyn&1)*LensZBufStride
	z13VA := VALensZBuf13Base + uint64(bDyn&1)*LensZBufStride

	zbRaw, err := be.Read(zbVA, 0xC0)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	z12Raw, err := be.Read(z12VA, 0x40)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}
	z13Raw, err := be.Read(z13VA, 0xB4)
	if err != nil {
		// Fall back to 0x80 B if partial mock buffer.
		z13Raw, err = be.Read(z13VA, 0x80)
		if err != nil {
			return LensIdentitySnapshot{}, err
		}
	}
	afLCRaw, err := be.Read(VAAFLensCache, 0x80)
	if err != nil {
		return LensIdentitySnapshot{}, err
	}

	le := binary.LittleEndian
	lensID := le.Uint16(zbRaw[0x02:0x04])
	staticType04 := le.Uint16(zbRaw[0x04:0x06])
	fwVer := le.Uint16(zbRaw[0x0A:0x0C])
	cap18 := zbRaw[0x18]
	fWide := int(le.Uint16(zbRaw[0x36:0x38]))
	fTele := int(le.Uint16(zbRaw[0x3A:0x3C]))
	subID := le.Uint16(zbRaw[0x6E:0x70])
	lensName := decodeASCIIZ(zbRaw[0x76:0xB6])
	vendor := decodeASCIIZ(zbRaw[0xB6:0xBB])

	openAv := le.Uint16(z12Raw[0x00:0x02])
	curAv := le.Uint16(z12Raw[0x04:0x06])
	if curAv == 0 {
		curAv = le.Uint16(z12Raw[0x06:0x08])
	}
	fNomFrac := le.Uint16(z12Raw[0x0A:0x0C])
	fNomInt := le.Uint16(z12Raw[0x0C:0x0E])
	fEffFrac := le.Uint16(z12Raw[0x0E:0x10])
	fEffInt := le.Uint16(z12Raw[0x10:0x12])
	po1Code := int16(le.Uint16(z12Raw[0x12:0x14]))
	po2Code := int16(le.Uint16(z12Raw[0x1A:0x1C]))
	d117 := le.Uint16(z12Raw[0x2E:0x30])
	dnorm := le.Uint16(z12Raw[0x30:0x32])
	fnorm := le.Uint16(z12Raw[0x32:0x34])

	fZInfFrac := le.Uint16(z13Raw[0x05:0x07])
	fZInfInt := le.Uint16(z13Raw[0x07:0x09])
	encStroke := le.Uint32(z13Raw[0x25:0x29])
	maxVel := le.Uint32(z13Raw[0x2F:0x33])
	slowVel := le.Uint32(z13Raw[0x33:0x37])
	magQ14 := le.Uint16(z13Raw[0x66:0x68])

	focalCache0p1, _ := readU32(be, VALensFocalCache)
	distMMSvc, _ := readS32(be, VALensDistMMSvc)
	distMMPkt, _ := readS32(be, VALensDistMMPkt)

	fNom := float64(fNomInt) + float64(fNomFrac)/65536.0
	if focalCache0p1 > 0 && focalCache0p1 < 20000 {
		fNom = math.Round(float64(focalCache0p1)) / 10.0
	}
	fEff := round3(float64(fEffInt) + float64(fEffFrac)/65536.0)
	fZInf := round3(float64(fZInfInt) + float64(fZInfFrac)/65536.0)

	var distMM *int
	if distMMSvc > 0 {
		v := int(distMMSvc)
		distMM = &v
	} else {
		distMM = Dist117ToMM(d117)
	}

	var magX *float64
	var breathScale *float64
	if magQ14 != 0xFFFF {
		m := round4(float64(magQ14) / 16384.0)
		magX = &m
		if fZInf > 0 && fEff > 0 {
			s := round4((1.0 + float64(magQ14)/16384.0) * (fEff / fZInf))
			breathScale = &s
		}
	}

	vrMask := uint32(0)
	if vb := readTry(be, VALensVRMask, 4); vb != nil {
		vrMask = le.Uint32(vb)
	}
	vrCached := uint8(0)
	if vb := readTry(be, VALensVRCached, 1); vb != nil {
		vrCached = vb[0]
	}
	zoomMov := false
	if zb := readTry(be, VALensZoomMoving, 1); zb != nil {
		zoomMov = zb[0] != 0
	}
	focusMov := false
	if fb := readTry(be, VALensFocusMoving, 1); fb != nil {
		focusMov = fb[0] != 0
	}

	return LensIdentitySnapshot{
		MountMode:           mountMode,
		MountModeName:       MountModeName(mountMode),
		MountClass:          mountClass,
		MountClassName:      MountClassName(mountClass),
		MountSub:            mountSub,
		MountClassification: ClassifyLensMountType(mountMode, mountClass, vendor, subID),
		NonCPUSlot:          nonCPUSlot,
		LensMagic:           lensMagic,
		LensFSMState:        fsmState,
		FocusCmdsAllowed:    fsmState == 10,
		LensIPCBusy:         ipcBusy != 0,
		LensFaultCode:       lensFault,
		DynBankCounter:      bDyn,
		StaBankCounter:      bSta,
		LensID:              fmt.Sprintf("0x%04X", lensID),
		StaticTypeID04:      fmt.Sprintf("0x%04X", staticType04),
		SubID:               fmt.Sprintf("0x%04X", subID),
		FWVer:               fmt.Sprintf("0x%04X", fwVer),
		LensName:            lensName,
		Vendor:              vendor,
		IsZoom:              ((cap18 >> 1) & 1) != 0 || (fWide > 0 && fTele > fWide),
		FocalRangeMM:        [2]int{fWide, fTele},
		FNomMM:              fNom,
		FEffMM:              fEff,
		FZInfMM:             fZInf,
		OpenAvRaw:           openAv,
		CurAvRaw:            curAv,
		OpenF:               Av192ToFNum(openAv),
		CurF:                Av192ToFNum(curAv),
		D117Raw:             d117,
		DistMM:              distMM,
		DistMMPkt:           distMMPkt,
		DNorm:               dnorm,
		FNorm:               fnorm,
		MagX:                magX,
		BreathingScale:      breathScale,
		ExitPupilPO1MM:      ExitPupilDiopterToMM(po1Code),
		ExitPupilPO2MM:      ExitPupilDiopterToMM(po2Code),
		EncStrokeSteps:      encStroke,
		MaxVelRaw:           maxVel,
		SlowVelRaw:          slowVel,
		AFCacheLensID:       fmt.Sprintf("0x%04X", le.Uint16(afLCRaw[0x08:0x0A])),
		AFCacheStroke:       le.Uint32(afLCRaw[0x2C:0x30]),
		VRMaskHex:           fmt.Sprintf("0x%08X", vrMask),
		VRActive:            (vrMask & 0x4000) != 0,
		VRCachedFlag:        vrCached,
		ZoomRingMoving:      zoomMov,
		FocusRingMoving:     focusMov,
	}, nil
}

func readLensBus(be LensMemBackend, txPreviewLen, rxPreviewLen uint32) (LensBusSnapshot, error) {
	actRaw, err := be.Read(VALensActiveCmd, 0x30)
	if err != nil {
		return LensBusSnapshot{}, err
	}
	le := binary.LittleEndian
	nextCookie, _ := readU8(be, VALensNextCookie)
	lastExecTS, _ := readU64(be, VALensLastExecTS)
	qTotalSeq, _ := readU32(be, VALensQTotalSeq)
	qPending, _ := readU16(be, VALensQPending)
	qFree, _ := readU16(be, VALensQFree)
	qStallCnt, _ := readU16(be, VALensQStallCnt)
	qStallFlg, _ := readU8(be, VALensQStallFlg)
	ipcInFlight, _ := readU8(be, VAIPCInFlight)
	ipcLastCh, _ := readU32(be, VAIPCLastCh)
	ipcLastSub, _ := readU32(be, VAIPCLastSubcmd)
	ipcLastErr, _ := readU8(be, VAIPCLastErr)
	txPrev := readTry(be, VAIPCTXBuf, txPreviewLen)
	rxPrev := readTry(be, VAIPCRXBuf, rxPreviewLen)

	errRingEn, _ := readU8(be, VAErrRingEn)
	errRingDepth, _ := readU32(be, VAErrRingDepth)
	errRingCurPtr, _ := readU64(be, VAErrRingCurPtr)
	errCounts := make(map[string]int)
	if curBytes := readTry(be, errRingCurPtr, 32*4); curBytes != nil {
		for cat := 0; cat < 32; cat++ {
			cval := int(le.Uint16(curBytes[cat*4 : cat*4+2]))
			if cval != 0 {
				errCounts[LensErrCatName(cat)] = cval
			}
		}
	}

	return LensBusSnapshot{
		ActiveCmdID:    le.Uint32(actRaw[0x08:0x0C]),
		ActiveCookie:   actRaw[0x18],
		NextCookie:     nextCookie,
		ActiveEnqTSUS:  le.Uint64(actRaw[0x28:0x30]),
		LastExecTSUS:   lastExecTS,
		QueuePending:   qPending,
		QueueFree:      qFree,
		QueueTotalSeq:  qTotalSeq,
		QueueStallFlag: (qStallFlg & 1) != 0,
		QueueStallCnt:  qStallCnt,
		IPCInFlight:    ipcInFlight != 0,
		IPCLastCh:      fmt.Sprintf("0x%02X", ipcLastCh),
		IPCLastSubcmd:  fmt.Sprintf("0x%02X", ipcLastSub),
		IPCLastErr:     ipcLastErr,
		TXPreviewHex:   spaceHex(txPrev),
		RXPreviewHex:   spaceHex(rxPrev),
		ErrRingEnabled: errRingEn != 0,
		ErrRingDepth:   errRingDepth,
		ErrRingCounts:  errCounts,
	}, nil
}

func readLensHotline(be LensMemBackend) (LensHotlineSnapshot, error) {
	hotEn, err := readU8(be, VAHotlineEnabled)
	if err != nil {
		return LensHotlineSnapshot{}, err
	}
	hotState, _ := readU32(be, VAHotlineState)
	hotSusp, _ := readU8(be, VAHotlineSuspend)
	hotAnchorTS, _ := readU64(be, VAHotlineAnchorTS)
	hotAnchorIdx, _ := readU32(be, VAHotlineAnchorIdx)
	hotAlignErr, _ := readU16(be, VAAFHotlineErr)
	busyZ3, _ := readU32(be, VAHotlineBusyZ3)
	mfZ3, _ := readU8(be, VAHotlineMFZ3)

	raw, err := be.Read(VAAFHotlineCopy, uint32(HotlinePacketBytes*3))
	if err != nil {
		return LensHotlineSnapshot{}, err
	}
	pkts := make([]HotlinePacket, 3)
	allHdrOK := true
	for i := 0; i < 3; i++ {
		p, derr := DecodeHotlinePacket(raw[i*HotlinePacketBytes : (i+1)*HotlinePacketBytes])
		if derr != nil {
			return LensHotlineSnapshot{}, derr
		}
		pkts[i] = p
		if !p.HdrOK {
			allHdrOK = false
		}
	}
	seqContig := allHdrOK
	if seqContig {
		for i := 0; i+1 < len(pkts); i++ {
			if byte(pkts[i+1].Seq-pkts[i].Seq) != 1 {
				seqContig = false
				break
			}
		}
	}
	return LensHotlineSnapshot{
		Enabled:       hotEn != 0,
		State:         hotState,
		Suspended:     hotSusp != 0,
		AnchorTSUS:    hotAnchorTS,
		AnchorIdx:     hotAnchorIdx,
		AlignErrMask:  hotAlignErr,
		SeqContiguous: seqContig,
		BusyZ3:        busyZ3,
		MFZ3:          mfZ3,
		LatestPkts:    pkts,
	}, nil
}

func readAFCmdRing(be LensMemBackend, baseVA uint64, capSlots int) []AFCmdRingEntry {
	buf := readTry(be, baseVA, uint32(4+capSlots*24))
	if buf == nil {
		return nil
	}
	le := binary.LittleEndian
	widx := int(le.Uint16(buf[0:2]))
	cnt := int(le.Uint16(buf[2:4]))
	n := cnt
	if n > capSlots {
		n = capSlots
	}
	entries := make([]AFCmdRingEntry, 0, n)
	for i := 0; i < n; i++ {
		idx := ((widx - cnt + i) % capSlots + capSlots) % capSlots
		off := 4 + idx*24
		dedup := le.Uint32(buf[off : off+4])
		cid := le.Uint32(buf[off+4 : off+8])
		tsU := le.Uint32(buf[off+8 : off+12])
		posV := int32(le.Uint32(buf[off+12 : off+16]))
		velV := int32(le.Uint32(buf[off+16 : off+20]))
		var posPtr, velPtr *int32
		if posV != PDAFInvalid {
			v := posV
			posPtr = &v
		}
		if velV != PDAFInvalid {
			v := velV
			velPtr = &v
		}
		entries = append(entries, AFCmdRingEntry{
			Slot:         idx,
			DedupDropped: dedup != 0,
			CmdID:        cid,
			CmdName:      AFDispCmdName(cid),
			TSUS:         tsU,
			TargetPos:    posPtr,
			VelRaw:       velPtr,
		})
	}
	return entries
}

func buildLensAlerts(lns LensIdentitySnapshot, bus LensBusSnapshot, hot LensHotlineSnapshot, pd *PDAFGridSummary) []string {
	var alerts []string
	if lns.LensFSMState != 10 {
		action := "SILENTLY DROPPED"
		if lns.LensFSMState == 11 {
			action = "DEFERRED"
		}
		alerts = append(alerts, fmt.Sprintf(
			"LensService FSM state=%d (!=10): ALL focus commands 0x0F..0x18 are %s by 0x0A02A1B138!",
			lns.LensFSMState, action,
		))
	}
	if lns.LensFaultCode != 0 {
		alerts = append(alerts, fmt.Sprintf("LensService fault_code=0x%X (non-zero at 0x0A045B6878)", lns.LensFaultCode))
	}
	if bus.IPCLastErr != 0 {
		alerts = append(alerts, fmt.Sprintf("Last Sub-CPU SPI3 IPC error=0x%02X (ch=0x%02X)", bus.IPCLastErr, byte(bus.IPCLastErr-0x64)))
	}
	if bus.QueueStallFlag {
		alerts = append(alerts, fmt.Sprintf("LensService command queue stall flag set (stall_cnt=%d)", bus.QueueStallCnt))
	}
	if hot.AlignErrMask != 0 {
		alerts = append(alerts, fmt.Sprintf("1 kHz hotline alignment fault mask=0x%04X (bit0=read_fail, bit1=decode_fail)", hot.AlignErrMask))
	}
	if hot.Enabled && !hot.SeqContiguous {
		alerts = append(alerts, "1 kHz hotline local copy sequence numbers are non-contiguous or invalid header")
	}
	for i, p := range hot.LatestPkts {
		if hot.Enabled && !p.CsumOK {
			alerts = append(alerts, fmt.Sprintf("1 kHz hotline packet[%d] checksum/header invalid (hdr=0x%02X csum=0x%02X)", i, p.Hdr, p.CsumByte))
			break
		}
	}
	if pd != nil && pd.BorderRejectRatio > 0.65 && pd.CenterRejectRatio < 0.25 {
		alerts = append(alerts, fmt.Sprintf(
			"High border PDAF rejection (%.0f%% vs center %.0f%%): check CMD 0x12 exit-pupil/vignetting reporting (0x40DF9A58)",
			pd.BorderRejectRatio*100, pd.CenterRejectRatio*100,
		))
	}
	return alerts
}

// CaptureLensInfo captures a fast 100% read-only lens + mount + adapter summary.
func CaptureLensInfo(be LensMemBackend) (*LensInfoReport, error) {
	lns, err := readLensIdentity(be)
	if err != nil {
		return nil, err
	}
	encLive, _ := readS32(be, VAHotlinePosCache)
	hot, _ := readLensHotline(be)
	bus, _ := readLensBus(be, 8, 8)
	hotOK := hot.Enabled && hot.AlignErrMask == 0 && hot.SeqContiguous && len(hot.LatestPkts) > 0 && hot.LatestPkts[0].CsumOK
	return &LensInfoReport{
		Schema:     "nknopen.z8.lens_info.v1",
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Lens:       lns,
		LiveEncPos: encLive,
		HotlineOK:  hotOK,
		Alerts:     buildLensAlerts(lns, bus, hot, nil),
	}, nil
}

// CaptureLensSnapshot captures a complete 100% read-only LensService + Bus +
// 1 kHz Hotline + AF Servo + 29x17 PDAF + param_main diagnostic snapshot.
func CaptureLensSnapshot(be LensMemBackend) (*LensAFSnapshot, error) {
	ts := time.Now().UTC().Format(time.RFC3339)
	le := binary.LittleEndian

	lns, err := readLensIdentity(be)
	if err != nil {
		return nil, err
	}
	bus, err := readLensBus(be, 24, 24)
	if err != nil {
		return nil, err
	}
	hot, err := readLensHotline(be)
	if err != nil {
		return nil, err
	}

	encLive, _ := readS32(be, VAHotlinePosCache)
	afDedupCmd, _ := readS32(be, VAAFLastCmdID)
	afDedupTS, _ := readU32(be, VAAFLastCmdTS)
	afDedupVel, _ := readS32(be, VAAFLastCmdVel)
	afDedupPos, _ := readS32(be, VAAFLastCmdPos)
	shadowRaw, err := be.Read(VAAFLastCmdShadow, 0x50)
	if err != nil {
		return nil, err
	}
	shadowCmdID := le.Uint32(shadowRaw[0x00:0x04])
	shadowVel := int32(le.Uint32(shadowRaw[0x20:0x24]))
	shadowTgt := int32(le.Uint32(shadowRaw[0x24:0x28]))

	var cmdring7 []AFCmdRingEntry
	if cr7En, _ := readU8(be, VAAFCmdRing7En); cr7En == 1 {
		if cr7Base, berr := readU64(be, VAAFCmdRing7Ptr); berr == nil && cr7Base != 0 {
			cmdring7 = readAFCmdRing(be, cr7Base+0x145C, 7)
		}
	}
	if cmdring7 == nil {
		cmdring7 = []AFCmdRingEntry{}
	}

	// AF Servo Loop, Sensitivity (a,b,c), OLS Tracker & Custom Settings
	focusMode, _ := readU32(be, VAFocusModeStill)
	afArea, _ := readU32(be, VAAFAreaStill)
	a3Blocked, _ := readU32(be, VAA3BlockedDer)
	a3Motion, _ := readU32(be, VAA3MotionDer)
	subjGate, _ := readU8(be, VASubjGate)
	afFreeze, _ := readU8(be, VAAFFreezeLock)
	shutterLag, _ := readU32(be, VAAFShutterLagMs)
	farLim, _ := readS32(be, VAAFFarLim)
	nearLim, _ := readS32(be, VAAFNearLim)
	var cdafStab [3]uint32
	if cb := readTry(be, VACDAFStabRing, 12); cb != nil {
		for i := 0; i < 3; i++ {
			cdafStab[i] = le.Uint32(cb[i*4 : i*4+4])
		}
	}

	var curDrv [8]int32
	if db := readTry(be, VAAFCurDrive, 32); db != nil {
		for i := 0; i < 8; i++ {
			curDrv[i] = int32(le.Uint32(db[i*4 : i*4+4]))
		}
	}
	synthRaw := readTry(be, VAAFSynthRec, 0x48)
	var synthState, synthDrvMode uint8
	var synthTMs uint32
	var synthTgt, synthVel int32
	if len(synthRaw) >= 0x14 {
		synthState = synthRaw[0x03]
		synthDrvMode = synthRaw[0x04]
		synthTMs = le.Uint32(synthRaw[0x08:0x0C])
		synthTgt = int32(le.Uint32(synthRaw[0x0C:0x10]))
		synthVel = int32(le.Uint32(synthRaw[0x10:0x14]))
	}

	sensPtr, _ := readU64(be, VAAFPtrSensABC)
	var sensA, sensB, sensC int32
	if sb := readTry(be, sensPtr, 12); sb != nil {
		sensA = int32(le.Uint32(sb[0:4]))
		sensB = int32(le.Uint32(sb[4:8]))
		sensC = int32(le.Uint32(sb[8:12]))
	}
	var stepsPerMM, umPerStep *float64
	if sensC > 0 {
		sp := round3(float64(sensC) / 256.0)
		up := round4(256000.0 / float64(sensC))
		stepsPerMM, umPerStep = &sp, &up
	}

	lspdPtr, _ := readU64(be, VAAFPtrLensSpd)
	var openFQ8 uint16
	if lb := readTry(be, lspdPtr, 0x3C); lb != nil {
		openFQ8 = le.Uint16(lb[0x02:0x04])
	}
	deadbandUM := 15.0
	if openFQ8 > 0 && openFQ8 < 0x2D4 {
		deadbandUM = 5.0
	}

	olsOut1Ptr, _ := readU64(be, VAAFPtrOLSOut1)
	var olsActive bool
	var olsVel, olsRefPos, olsRefT int32
	if ob := readTry(be, olsOut1Ptr, 0x78); ob != nil {
		olsActive = ob[0x38] != 0
		olsVel = int32(le.Uint32(ob[0x40:0x44]))
		olsRefPos = int32(le.Uint32(ob[0x44:0x48]))
		olsRefT = int32(le.Uint32(ob[0x48:0x4C]))
	}

	confPtr, _ := readU64(be, VAAFPtrConfPct)
	var confPct *uint8
	if cb := readTry(be, confPtr, 1); cb != nil {
		v := cb[0]
		confPct = &v
	}

	olsBlkPtr, _ := readU64(be, VAAFPtrOLSBlk)
	olsSamples := make([]OLSSampleEntry, 0, 5)
	var olsLowConf uint16
	var olsAccel *int32
	var olsR2 *float64
	if olsHead := readTry(be, olsBlkPtr, 5*0x2C); olsHead != nil {
		for i := 0; i < 5; i++ {
			off := i * 0x2C
			dQ8 := int32(le.Uint32(olsHead[off : off+4]))
			olsSamples = append(olsSamples, OLSSampleEntry{
				DefocusQ8: dQ8,
				DefocusUM: round2(float64(dQ8) / 256.0),
				TargetPos: int32(le.Uint32(olsHead[off+4 : off+8])),
				FiltPos:   int32(le.Uint32(olsHead[off+8 : off+12])),
				TMs:       int32(le.Uint32(olsHead[off+12 : off+16])),
				EncPos:    int32(le.Uint32(olsHead[off+16 : off+20])),
				Blocked:   le.Uint32(olsHead[off+28:off+32]) != 0,
				FrameID:   int32(le.Uint32(olsHead[off+32 : off+36])),
			})
		}
	}
	if olsTail := readTry(be, olsBlkPtr+0x1988, 0x64); olsTail != nil {
		olsLowConf = le.Uint16(olsTail[0:2])
		accRaw := int32(le.Uint32(olsTail[0x19E4-0x1988 : 0x19E4-0x1988+4]))
		r2Raw := int32(le.Uint32(olsTail[0x19E8-0x1988 : 0x19E8-0x1988+4]))
		if accRaw != PDAFInvalid {
			v := accRaw
			olsAccel = &v
		}
		if r2Raw != PDAFInvalid {
			v := round3(float64(r2Raw) / 256.0)
			olsR2 = &v
		}
	}

	var cadenceHz *float64
	if len(olsSamples) >= 3 {
		var sumDt int64
		var dtCnt int
		for i := 0; i+1 < len(olsSamples); i++ {
			if olsSamples[i].TMs > olsSamples[i+1].TMs {
				sumDt += int64(olsSamples[i].TMs - olsSamples[i+1].TMs)
				dtCnt++
			}
		}
		if dtCnt > 0 && sumDt > 0 {
			avgDt := float64(sumDt) / float64(dtCnt)
			hz := math.Round((1000.0/avgDt)*10.0) / 10.0
			cadenceHz = &hz
		}
	}

	pdaf, err := readPDAFGridFromBackend(be)
	if err != nil {
		return nil, err
	}

	afBlkPtr, _ := readU64(be, VAAFParamBlkPtr)
	pmLiveVA := afBlkPtr + ParamMainOffset
	var pmLive, pmSNOR map[string]any
	if pmLiveBytes := readTry(be, pmLiveVA, uint32(ParamMainSize)); pmLiveBytes != nil {
		pmLive, _ = DecodeParamMainBytes(pmLiveBytes)
	}
	if pmSNORBytes := readTry(be, SNORParamMainVA, uint32(ParamMainSize)); pmSNORBytes != nil {
		pmSNOR, _ = DecodeParamMainBytes(pmSNORBytes)
	}

	a3MotionStr := "Steady"
	if a3Motion != 0 {
		a3MotionStr = "Erratic"
	}

	alerts := buildLensAlerts(lns, bus, hot, &pdaf)
	if alerts == nil {
		alerts = []string{}
	}

	return &LensAFSnapshot{
		Schema:     "nknopen.z8.lens_af_snapshot.v1",
		CapturedAt: ts,
		Lens:       lns,
		Bus:        bus,
		Hotline:    hot,
		MotorCmd: LensMotorCmdSnapshot{
			LiveEncPos:      encLive,
			DedupLastCmdID:  afDedupCmd,
			DedupLastTSUS:   afDedupTS,
			DedupLastVel:    afDedupVel,
			DedupLastPos:    afDedupPos,
			ShadowCmdID:     shadowCmdID,
			ShadowCmdName:   AFDispCmdName(shadowCmdID),
			ShadowVel:       shadowVel,
			ShadowTargetPos: shadowTgt,
			CmdRing7:        cmdring7,
		},
		AFServo: AFServoSnapshot{
			FocusMode:         focusMode,
			FocusModeName:     FocusModeName(focusMode),
			AFArea:            afArea,
			AFAreaName:        AFAreaName(afArea),
			A3BlockedLevel:    a3Blocked + 1,
			A3SubjectMotion:   a3MotionStr,
			SubjDetectGate:    subjGate != 0,
			AFFreezeLock:      afFreeze != 0,
			ShutterLagMs:      shutterLag,
			FarLimEnc:         farLim,
			NearLimEnc:        nearLim,
			CurDriveVel:       curDrv[0],
			CurDriveTarget:    curDrv[1],
			CurDriveTRefMs:    curDrv[2],
			PrevDriveTarget:   curDrv[5],
			SynthState:        synthState,
			SynthStateName:    AFSynthStateName(synthState),
			SynthDriveMode:    synthDrvMode,
			SynthTMs:          synthTMs,
			SynthTargetPos:    synthTgt,
			SynthVel:          synthVel,
			SensABC:           RationalSensABC{A: sensA, B: sensB, CQ8StepsPerMM: sensC},
			StepsPerMM:        stepsPerMM,
			UMPerStep:         umPerStep,
			OpenFQ8:           openFQ8,
			InFocusDeadbandUM: deadbandUM,
			OLSTrackingActive: olsActive,
			OLSVelQ16:         olsVel,
			OLSRefPos:         olsRefPos,
			OLSRefTMs:         olsRefT,
			OLSAccel:          olsAccel,
			OLSR2:             olsR2,
			OLSLowConfCnt:     olsLowConf,
			OLSCadenceHz:      cadenceHz,
			OLSRecentSamples:  olsSamples,
			ConfPct:           confPct,
			CDAFStabilityRing: cdafStab,
		},
		PDAF: pdaf,
		ParamMain: ParamMainSnapshot{
			BlockPtrVA:   fmt.Sprintf("0x%010X", afBlkPtr),
			LiveVA:       fmt.Sprintf("0x%010X", pmLiveVA),
			LiveReadable: pmLive != nil,
			Live:         pmLive,
			SNORStock:    pmSNOR,
		},
		Alerts: alerts,
	}, nil
}

// CapturePDAFReport captures the 29x17 PDAF triple-map plus active chief-ray pupil context.
func CapturePDAFReport(be LensMemBackend) (*PDAFReport, error) {
	pdaf, err := readPDAFGridFromBackend(be)
	if err != nil {
		return nil, err
	}
	rep := &PDAFReport{
		Schema:     "nknopen.z8.lens_pdaf.v1",
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		PDAF:       pdaf,
	}
	if pPtr, perr := readU64(be, VAAFPupilPtr); perr == nil && pPtr != 0 {
		rep.ChiefRayPupilVA = fmt.Sprintf("0x%010X", pPtr)
		if pb := readTry(be, pPtr+0x0C, 8); pb != nil {
			po1 := round2(float64(binary.LittleEndian.Uint32(pb[0:4])) / 256.0)
			po2 := round2(float64(binary.LittleEndian.Uint32(pb[4:8])) / 256.0)
			rep.ChiefRayPO1MM = &po1
			rep.ChiefRayPO2MM = &po2
		}
	}
	if pdaf.BorderRejectRatio > 0.65 && pdaf.CenterRejectRatio < 0.25 {
		rep.Alerts = append(rep.Alerts, fmt.Sprintf(
			"High border PDAF rejection (%.0f%% vs center %.0f%%): check CMD 0x12 exit-pupil/vignetting reporting (0x40DF9A58)",
			pdaf.BorderRejectRatio*100, pdaf.CenterRejectRatio*100,
		))
	}
	return rep, nil
}

// ============================================================================
// 5. Optical Telemetry & Z-Lens EEPROM Correction Rings (+ Optional Bayer)
// ============================================================================

// OpticalDistLUTRow decodes one 16-byte entry from 0x0A029F89DC.
type OpticalDistLUTRow struct {
	Index   int   `json:"index"`
	NearMM  int32 `json:"near_mm"`
	StdMM   int32 `json:"std_mm"`
	Imp0Mft int32 `json:"imp0_mft"`
	Imp1Mft int32 `json:"imp1_mft"`
}

// OpticalVignetteRing summarizes the live Q12 Vignetting working ring (0x0A045A598C).
type OpticalVignetteRing struct {
	ActiveIdx   uint8     `json:"active_idx"`
	SlotVA      string    `json:"slot_va"`
	Version     uint8     `json:"version"`
	QShift      uint8     `json:"q_shift"`
	Knots12thEV []uint8   `json:"knots_12th_ev"`
	SampleQ12   []int32   `json:"sample_q12"`
	SampleGain  []float64 `json:"sample_gain"`
}

// OpticalCRARing summarizes the live Color Shading / CRA working ring (0x0A045B1DDC).
type OpticalCRARing struct {
	ActiveIdx uint8  `json:"active_idx"`
	SlotVA    string `json:"slot_va"`
	HeaderU32 uint32 `json:"header_u32"`
}

// OpticalLDCRing summarizes the live 54-float Distortion (FRECT) descriptor (0x0A02982148).
type OpticalLDCRing struct {
	ActiveIdx uint8     `json:"active_idx"`
	DescVA    string    `json:"desc_va"`
	Type      uint64    `json:"type"`
	DataPtrVA string    `json:"data_ptr_va"`
	DataSize  uint64    `json:"data_size"`
	Coeffs    []float32 `json:"coeffs,omitempty"`
}

// OpticalLateralCARing summarizes the live Q20 Lateral CA working ring (0x0A045AD94C).
type OpticalLateralCARing struct {
	ActiveIdx   uint8     `json:"active_idx"`
	SlotVA      string    `json:"slot_va"`
	Version     uint8     `json:"version"`
	QShift      uint8     `json:"q_shift"`
	Knots12thEV []uint8   `json:"knots_12th_ev"`
	SampleQ20   []int32   `json:"sample_q20"`
	SampleDelta []float64 `json:"sample_delta"`
}

// OpticalBayerContext holds B01..B12 IMX609 Dual-Gain HCG, WB, CCM & NEF pipeline context.
type OpticalBayerContext struct {
	SZInfoBaseVA   string      `json:"sz_info_base_va"`
	Reg0084Hex     string      `json:"reg_0084_hex"`
	PriHCG         bool        `json:"pri_hcg"`
	SecHCG         bool        `json:"sec_hcg"`
	SensorMode     uint32      `json:"sensor_mode"`
	PriSvDen       int32       `json:"pri_sv_den"`
	PriSvNum       int32       `json:"pri_sv_num"`
	PriISOApprox   *float64    `json:"pri_iso_approx,omitempty"`
	SecSvDen       int32       `json:"sec_sv_den"`
	SecSvNum       int32       `json:"sec_sv_num"`
	SecISOApprox   *float64    `json:"sec_iso_approx,omitempty"`
	GainBand       uint16      `json:"gain_band"`
	FGAIN0         uint32      `json:"fgain0"`
	FGAIN1         uint32      `json:"fgain1"`
	AnalogGain0    *float64    `json:"analog_gain0,omitempty"`
	SROClamp       [2]uint16   `json:"sro_clamp"`
	SROSat         [2]uint16   `json:"sro_sat"`
	SROPPCQ12      [4]uint32   `json:"sro_ppc_q12"`
	SROCRAQ12      [4]uint16   `json:"sro_cra_q12"`
	WBLVRGain      float64     `json:"wb_lv_r_gain"`
	WBLVBGain      float64     `json:"wb_lv_b_gain"`
	WBLVCCTK       uint16      `json:"wb_lv_cct_k"`
	UnitCCMEnabled bool        `json:"unit_ccm_enabled"`
	UnitCCMQ14     [9]int16    `json:"unit_ccm_q14"`
	RawRecord      uint32      `json:"raw_record"`
	RawAdBits      uint32      `json:"raw_ad_bits"`
	WbMode         uint32      `json:"wb_mode"`
	HSCActive      uint32      `json:"hsc_active"`
}

// LensOpticalReport is the output of `nknopen z8 lens optical`.
type LensOpticalReport struct {
	Schema          string                `json:"schema"`
	CapturedAt      string                `json:"captured_at"`
	Lens            LensIdentitySnapshot  `json:"lens"`
	OpenFExact      *float64              `json:"open_f_exact,omitempty"`
	CurFExact       *float64              `json:"cur_f_exact,omitempty"`
	LDCInterpA2     uint16                `json:"ldc_interp_a2"`
	BetaQ14         uint16                `json:"beta_q14"`
	ChiefRayPupilVA string                `json:"chief_ray_pupil_va,omitempty"`
	ChiefRayPO1MM   *float64              `json:"chief_ray_po1_mm,omitempty"`
	ChiefRayPO2MM   *float64              `json:"chief_ray_po2_mm,omitempty"`
	DistLUT         *OpticalDistLUTRow    `json:"dist_lut,omitempty"`
	DistDebounced   [4]int32              `json:"dist_debounced"`
	Vignette        *OpticalVignetteRing  `json:"vignette,omitempty"`
	CRA             *OpticalCRARing       `json:"cra,omitempty"`
	LDC             *OpticalLDCRing       `json:"ldc,omitempty"`
	LateralCA       *OpticalLateralCARing `json:"lateral_ca,omitempty"`
	Bayer           *OpticalBayerContext  `json:"bayer,omitempty"`
}

// CaptureOpticalTelemetry reads all L01..L13 lens optical & Z-lens EEPROM correction rings
// (and optionally B01..B12 IMX609 Bayer / Dual-Gain / WB / CCM state when includeBayer is true).
func CaptureOpticalTelemetry(be LensMemBackend, includeBayer bool) (*LensOpticalReport, error) {
	lns, err := readLensIdentity(be)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian

	rep := &LensOpticalReport{
		Schema:     "nknopen.z8.lens_optical.v1",
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Lens:       lns,
		OpenFExact: Av192ToFNumExact(lns.OpenAvRaw),
		CurFExact:  Av192ToFNumExact(lns.CurAvRaw),
	}

	z13VA := VALensZBuf13Base + uint64(lns.DynBankCounter&1)*LensZBufStride
	if z13 := readTry(be, z13VA+0x64, 4); z13 != nil {
		rep.LDCInterpA2 = le.Uint16(z13[0:2])
		rep.BetaQ14 = le.Uint16(z13[2:4])
	}

	if pPtr, perr := readU64(be, VAAFPupilPtr); perr == nil && pPtr != 0 {
		rep.ChiefRayPupilVA = fmt.Sprintf("0x%010X", pPtr)
		if pb := readTry(be, pPtr+0x0C, 8); pb != nil {
			po1 := round2(float64(le.Uint32(pb[0:4])) / 256.0)
			po2 := round2(float64(le.Uint32(pb[4:8])) / 256.0)
			rep.ChiefRayPO1MM = &po1
			rep.ChiefRayPO2MM = &po2
		}
	}

	lutIdx := Dist117LUTIndex(lns.D117Raw)
	if lb := readTry(be, VALensDistLUTBase+uint64(lutIdx)*16, 16); lb != nil {
		rep.DistLUT = &OpticalDistLUTRow{
			Index:   lutIdx,
			NearMM:  int32(le.Uint32(lb[0:4])),
			StdMM:   int32(le.Uint32(lb[4:8])),
			Imp0Mft: int32(le.Uint32(lb[8:12])),
			Imp1Mft: int32(le.Uint32(lb[12:16])),
		}
	}
	if db := readTry(be, VALensDistMMSvc, 16); db != nil {
		for i := 0; i < 4; i++ {
			rep.DistDebounced[i] = int32(le.Uint32(db[i*4 : i*4+4]))
		}
	}

	q12Shift := uint8(12)
	if b := readTry(be, VALensQ12Shift, 1); b != nil {
		q12Shift = b[0]
	}
	q20Shift := uint8(20)
	if b := readTry(be, VALensQ20Shift, 1); b != nil {
		q20Shift = b[0]
	}

	// 1. Vignetting Q12 working ring
	if idxB := readTry(be, VALensVigIdx, 1); idxB != nil && idxB[0] < 5 {
		slotVA := VALensVigRing + uint64(idxB[0])*LensVigStride
		if hdr := readTry(be, slotVA, 0x2C+20*4); hdr != nil {
			var knots []uint8
			for _, k := range hdr[4:40] {
				if k == 0xFF {
					break
				}
				knots = append(knots, k)
			}
			scale := float64(uint64(1) << q12Shift)
			sampleQ := make([]int32, 0, 20)
			sampleG := make([]float64, 0, 20)
			for i := 0; i < 20; i++ {
				q := int32(le.Uint32(hdr[0x2C+i*4 : 0x2C+i*4+4]))
				sampleQ = append(sampleQ, q)
				sampleG = append(sampleG, round4(float64(q)/scale))
			}
			rep.Vignette = &OpticalVignetteRing{
				ActiveIdx:   idxB[0],
				SlotVA:      fmt.Sprintf("0x%010X", slotVA),
				Version:     hdr[0],
				QShift:      q12Shift,
				Knots12thEV: knots,
				SampleQ12:   sampleQ,
				SampleGain:  sampleG,
			}
		}
	}

	// 2. Color Shading / CRA ring
	if idxB := readTry(be, VALensCRAIdx, 1); idxB != nil {
		idx := idxB[0] & 7
		slotVA := VALensCRARing + uint64(idx)*LensCRAStride
		if hdr := readTry(be, slotVA, 4); hdr != nil {
			rep.CRA = &OpticalCRARing{
				ActiveIdx: idx,
				SlotVA:    fmt.Sprintf("0x%010X", slotVA),
				HeaderU32: le.Uint32(hdr),
			}
		}
	}

	// 3. Distortion / LDC 54-float descriptor
	if idxB := readTry(be, VALensLDCIdx, 1); idxB != nil {
		idx := idxB[0] & 7
		descVA := VALensLDCRing + uint64(idx)*LensLDCStride
		if desc := readTry(be, descVA, 24); desc != nil {
			typ := le.Uint64(desc[0:8])
			ptr := le.Uint64(desc[8:16])
			sz := le.Uint64(desc[16:24])
			ldc := &OpticalLDCRing{
				ActiveIdx: idx,
				DescVA:    fmt.Sprintf("0x%010X", descVA),
				Type:      typ,
				DataPtrVA: fmt.Sprintf("0x%010X", ptr),
				DataSize:  sz,
			}
			if typ == 3 && sz == uint64(LensLDCFloatCnt*4) && ptr != 0 {
				if fb := readTry(be, ptr, uint32(sz)); fb != nil {
					coeffs := make([]float32, LensLDCFloatCnt)
					for i := 0; i < LensLDCFloatCnt; i++ {
						coeffs[i] = math.Float32frombits(le.Uint32(fb[i*4 : i*4+4]))
					}
					ldc.Coeffs = coeffs
				}
			}
			rep.LDC = ldc
		}
	}

	// 4. Lateral CA Q20 working ring
	if idxB := readTry(be, VALensCAIdx, 1); idxB != nil && idxB[0] < 5 {
		slotVA := VALensCARing + uint64(idxB[0])*LensCAStride
		if hdr := readTry(be, slotVA, 0x10+12*4); hdr != nil {
			knots := append([]uint8(nil), hdr[4:12]...)
			scale := float64(uint64(1) << q20Shift)
			sq := make([]int32, 0, 12)
			sd := make([]float64, 0, 12)
			for i := 0; i < 12; i++ {
				q := int32(le.Uint32(hdr[0x10+i*4 : 0x10+i*4+4]))
				sq = append(sq, q)
				sd = append(sd, math.Round((float64(q)/scale)*1e6)/1e6)
			}
			rep.LateralCA = &OpticalLateralCARing{
				ActiveIdx:   idxB[0],
				SlotVA:      fmt.Sprintf("0x%010X", slotVA),
				Version:     hdr[0],
				QShift:      q20Shift,
				Knots12thEV: knots,
				SampleQ20:   sq,
				SampleDelta: sd,
			}
		}
	}

	if includeBayer {
		rep.Bayer = readOpticalBayerContext(be)
	}
	return rep, nil
}

func readOpticalBayerContext(be LensMemBackend) *OpticalBayerContext {
	le := binary.LittleEndian
	bc := &OpticalBayerContext{}
	if szPtr, err := readU64(be, VABayerSZInfoPtr); err == nil {
		bc.SZInfoBaseVA = fmt.Sprintf("0x%010X", szPtr)
	}
	if reg := readTry(be, VABayerReg0084SPI, 4); reg != nil {
		bc.Reg0084Hex = spaceHex(reg)
		bc.PriHCG = (reg[2] & 1) != 0
		bc.SecHCG = (reg[2] & 2) != 0
	}
	if ctx := readTry(be, VABayerSensorCtx, 0x30); ctx != nil {
		bc.SensorMode = le.Uint32(ctx[0:4])
		bc.PriSvDen = int32(le.Uint32(ctx[0x10:0x14]))
		bc.PriSvNum = int32(le.Uint32(ctx[0x14:0x18]))
		bc.SecSvDen = int32(le.Uint32(ctx[0x28:0x2C]))
		bc.SecSvNum = int32(le.Uint32(ctx[0x2C:0x30]))
		if bc.PriSvDen > 0 {
			iso := math.Round(3.125*math.Pow(2.0, float64(bc.PriSvNum)/float64(bc.PriSvDen))*10.0) / 10.0
			bc.PriISOApprox = &iso
		}
		if bc.SecSvDen > 0 {
			iso := math.Round(3.125*math.Pow(2.0, float64(bc.SecSvNum)/float64(bc.SecSvDen))*10.0) / 10.0
			bc.SecISOApprox = &iso
		}
	}
	if pga := readTry(be, VABayerSensorCtx+0x138, 0x18); pga != nil {
		bc.GainBand = le.Uint16(pga[2:4])
		bc.FGAIN0 = le.Uint32(pga[4:8])
		bc.FGAIN1 = le.Uint32(pga[12:16])
		if bc.FGAIN0 < 4096 {
			g := round3(4096.0 / float64(4096-bc.FGAIN0))
			bc.AnalogGain0 = &g
		}
	}
	if cl := readTry(be, VABayerSROClamp, 4); cl != nil {
		bc.SROClamp = [2]uint16{le.Uint16(cl[0:2]), le.Uint16(cl[2:4])}
	}
	if sat := readTry(be, VABayerSROSat, 4); sat != nil {
		bc.SROSat = [2]uint16{le.Uint16(sat[0:2]), le.Uint16(sat[2:4])}
	}
	if ppc := readTry(be, VABayerSROPPC, 24); ppc != nil {
		for i := 0; i < 4; i++ {
			bc.SROPPCQ12[i] = le.Uint32(ppc[i*4 : i*4+4])
			bc.SROCRAQ12[i] = le.Uint16(ppc[16+i*2 : 16+i*2+2])
		}
	}
	if wb := readTry(be, VABayerWBLVQ9, 18); wb != nil {
		bc.WBLVRGain = round4(float64(le.Uint16(wb[0:2])) / 512.0)
		bc.WBLVBGain = round4(float64(le.Uint16(wb[2:4])) / 512.0)
		bc.WBLVCCTK = le.Uint16(wb[12:14])
	}
	if ccm := readTry(be, VABayerUnitCCMQ14, 38); ccm != nil {
		bc.UnitCCMEnabled = le.Uint16(ccm[0:2]) != 0
		for i := 0; i < 9; i++ {
			bc.UnitCCMQ14[i] = int16(le.Uint16(ccm[2+i*2 : 4+i*2]))
		}
	}
	if kv := readTry(be, VABayerNEFWBKVs, 40); kv != nil {
		bc.RawRecord = le.Uint32(kv[0:4])
		bc.RawAdBits = le.Uint32(kv[4:8])
		bc.WbMode = le.Uint32(kv[0x24:0x28])
	}
	if hsc := readTry(be, VABayerHSCState, 4); hsc != nil {
		bc.HSCActive = le.Uint32(hsc)
	}
	return bc
}

// ============================================================================
// 6. E->Z Adapter Diagnostics (`adapter`) & Mount Bus Transaction Log (`mount-log`)
// ============================================================================

// WireTableCheck verifies key Z-Mount and Main/F-Mount SPI3 wire descriptors & FSM matrix.
type WireTableCheck struct {
	Checked       bool   `json:"checked"`
	ZB2OK         bool   `json:"z_b2_ok"`
	ZE3OK         bool   `json:"z_e3_ok"`
	FE4OK         bool   `json:"f_e4_ok"`
	FC0OK         bool   `json:"f_c0_ok"`
	FSMMatrixOK   bool   `json:"fsm_matrix_ok"`
	Detail        string `json:"detail"`
}

// S4OpcodeAudit checks the 19 verified Stage-4 S4.BIN entry opcodes.
type S4OpcodeAudit struct {
	Checked  bool     `json:"checked"`
	Matched  int      `json:"matched"`
	Total    int      `json:"total"`
	Mismatch []string `json:"mismatch,omitempty"`
}

// LensAdapterReport is the output of `nknopen z8 lens adapter`.
type LensAdapterReport struct {
	Schema            string               `json:"schema"`
	CapturedAt        string               `json:"captured_at"`
	Verdict           string               `json:"verdict"` // PASS | WARN | FAIL
	DedupWindowMs     int                  `json:"dedup_window_ms"`
	HotlineDecoder    string               `json:"hotline_decoder"`
	CookieEchoMatched bool                 `json:"cookie_echo_matched"`
	Lens              LensIdentitySnapshot `json:"lens"`
	Bus               LensBusSnapshot      `json:"bus"`
	Hotline           LensHotlineSnapshot  `json:"hotline"`
	WireCheck         WireTableCheck       `json:"wire_check"`
	S4Audit           S4OpcodeAudit        `json:"s4_audit"`
	Alerts            []string             `json:"alerts"`
}

// CaptureAdapterDiagnostics performs a 100% read-only E->Z adapter & mount protocol check.
func CaptureAdapterDiagnostics(be LensMemBackend, checkS4 bool) (*LensAdapterReport, error) {
	lns, err := readLensIdentity(be)
	if err != nil {
		return nil, err
	}
	bus, err := readLensBus(be, 32, 32)
	if err != nil {
		return nil, err
	}
	hot, err := readLensHotline(be)
	if err != nil {
		return nil, err
	}

	dedupMs := 20
	hotDec := "Class-1 0x4107A2E4 (full HOT6/HOT7/cookie/OIS)"
	if lns.MountClass == 3 {
		dedupMs = 14
		hotDec = "Class-3 0x4107A3BC (seq+enc, busy@0x0A045B6AA8)"
	}

	cookieMatched := true
	if hot.Enabled && len(hot.LatestPkts) > 0 && bus.ActiveCookie != 0 {
		cookieMatched = hot.LatestPkts[0].AcceptedCookie == bus.ActiveCookie
	}

	// Verify wire descriptor tables & FSM transition matrix (when mapped).
	wc := WireTableCheck{}
	le := binary.LittleEndian
	zB2 := readTry(be, VAWireTblZ+0x19*0x30, 6)
	zE3 := readTry(be, VAWireTblZ+0x3B*0x30, 6)
	fE4 := readTry(be, VAWireTblMain+0x49*0x30, 6)
	fC0 := readTry(be, VAWireTblMain+0x3B*0x30, 6)
	if zB2 != nil && zE3 != nil && fE4 != nil && fC0 != nil {
		wc.Checked = true
		wc.ZB2OK = le.Uint16(zB2[0:2]) == 0xB270 && le.Uint16(zB2[2:4]) == 16
		wc.ZE3OK = le.Uint16(zE3[0:2]) == 0xE370 && le.Uint16(zE3[2:4]) == 4
		wc.FE4OK = le.Uint16(fE4[0:2]) == 0x00E4 && le.Uint16(fE4[2:4]) == 16
		wc.FC0OK = le.Uint16(fC0[0:2]) == 0x00C0 && le.Uint16(fC0[2:4]) == 18
		fsmOK := true
		for cmd := uint64(0x0F); cmd <= 0x18; cmd++ {
			row := readTry(be, VALensTransMatrix+cmd*0x50, 80)
			if row == nil {
				fsmOK = false
				break
			}
			for s := 0; s < 20; s++ {
				v := int32(le.Uint32(row[s*4 : s*4+4]))
				want := int32(2)
				if s == 10 {
					want = 0
				} else if s == 11 {
					want = 1
				}
				if v != want {
					fsmOK = false
					break
				}
			}
		}
		wc.FSMMatrixOK = fsmOK
		wc.Detail = fmt.Sprintf("Z 0x70 B2=%v E3=%v | F 0xE4=%v 0xC0=%v | FSM[0x0F..0x18]=%v",
			wc.ZB2OK, wc.ZE3OK, wc.FE4OK, wc.FC0OK, wc.FSMMatrixOK)
	}

	s4 := S4OpcodeAudit{Total: len(VerifiedZ8LensS4Opcodes)}
	if checkS4 {
		s4.Checked = true
		for _, spec := range VerifiedZ8LensS4Opcodes {
			b := readTry(be, spec.VA, 4)
			if b == nil {
				s4.Mismatch = append(s4.Mismatch, fmt.Sprintf("%s@0x%08X:unmapped", spec.Name, spec.VA))
				continue
			}
			got := le.Uint32(b)
			if got == spec.Opcode {
				s4.Matched++
			} else {
				s4.Mismatch = append(s4.Mismatch, fmt.Sprintf("%s@0x%08X=0x%08X!=0x%08X", spec.Name, spec.VA, got, spec.Opcode))
			}
		}
	}

	alerts := buildLensAlerts(lns, bus, hot, nil)
	if !cookieMatched {
		alerts = append(alerts, fmt.Sprintf("Hotline accepted_cookie (%d) != LensService active_cookie (%d)", hot.LatestPkts[0].AcceptedCookie, bus.ActiveCookie))
	}
	if len(bus.ErrRingCounts) > 0 {
		alerts = append(alerts, fmt.Sprintf("Non-zero LensService error-ring categories: %s", formatErrRingCounts(bus.ErrRingCounts)))
	}
	if alerts == nil {
		alerts = []string{}
	}

	verdict := "PASS"
	if lns.LensFSMState != 10 || lns.LensFaultCode != 0 || bus.IPCLastErr != 0 || hot.AlignErrMask != 0 {
		verdict = "FAIL"
	} else if len(alerts) > 0 || (s4.Checked && len(s4.Mismatch) > 0) {
		verdict = "WARN"
	}

	return &LensAdapterReport{
		Schema:            "nknopen.z8.lens_adapter.v1",
		CapturedAt:        time.Now().UTC().Format(time.RFC3339),
		Verdict:           verdict,
		DedupWindowMs:     dedupMs,
		HotlineDecoder:    hotDec,
		CookieEchoMatched: cookieMatched,
		Lens:              lns,
		Bus:               bus,
		Hotline:           hot,
		WireCheck:         wc,
		S4Audit:           s4,
		Alerts:            alerts,
	}, nil
}

// LensErrRingRecord holds one raw 32-byte LensService error-ring entry.
type LensErrRingRecord struct {
	Category     int    `json:"category"`
	CategoryName string `json:"category_name"`
	Slot         int    `json:"slot"`
	RawHex       string `json:"raw_hex"`
}

// LensMountLogReport is the output of `nknopen z8 lens mount-log`.
type LensMountLogReport struct {
	Schema         string              `json:"schema"`
	CapturedAt     string              `json:"captured_at"`
	LensFSMState   uint32              `json:"lens_fsm_state"`
	MountModeName  string              `json:"mount_mode_name"`
	MountClassName string              `json:"mount_class_name"`
	Bus            LensBusSnapshot     `json:"bus"`
	ActivePayload  string              `json:"active_payload_hex"`
	TXHex          string              `json:"tx_hex"`
	RXHex          string              `json:"rx_hex"`
	RXStatusByte   *uint8              `json:"rx_status_byte,omitempty"`
	RXFlagsByte    *uint8              `json:"rx_flags_byte,omitempty"`
	RXSubcodeHex   string              `json:"rx_subcode_hex,omitempty"`
	ErrRingRecords []LensErrRingRecord `json:"err_ring_records"`
	CmdRing7       []AFCmdRingEntry    `json:"cmdring7"`
	CmdRing100En   bool                `json:"cmdring100_enabled"`
	CmdRing100     []AFCmdRingEntry    `json:"cmdring100,omitempty"`
	ShadowCmdHex   string              `json:"shadow_cmd_hex"`
}

// CaptureMountLog dumps Sub-CPU SPI3 TX/RX wire buffers, active slot payload,
// per-category error ring records, and AF 7-slot/100-slot command rings.
func CaptureMountLog(be LensMemBackend, txBytes, rxBytes int, allCats bool) (*LensMountLogReport, error) {
	if txBytes <= 0 {
		txBytes = 64
	}
	if txBytes > 512 {
		txBytes = 512
	}
	if rxBytes <= 0 {
		rxBytes = 64
	}
	if rxBytes > 512 {
		rxBytes = 512
	}

	mountMode, err := readU32(be, VALensMountMode)
	if err != nil {
		return nil, err
	}
	mountClass, _ := readU32(be, VALensMountClass)
	fsmState, _ := readU32(be, VALensFSMState)
	bus, err := readLensBus(be, uint32(txBytes), uint32(rxBytes))
	if err != nil {
		return nil, err
	}

	actPay := readTry(be, VALensActivePay, 100)
	txBuf := readTry(be, VAIPCTXBuf, uint32(txBytes))
	rxBuf := readTry(be, VAIPCRXBuf, uint32(rxBytes))
	shadowRaw := readTry(be, VAAFLastCmdShadow, 0x94)

	var rxStatus, rxFlags *uint8
	rxSubHex := ""
	if len(rxBuf) >= 5 {
		s, f := rxBuf[1], rxBuf[2]
		rxStatus, rxFlags = &s, &f
		rxSubHex = fmt.Sprintf("0x%02X%02X", rxBuf[3], rxBuf[4])
	}

	// Read actual 32-byte error ring records for non-zero categories (or all when requested).
	errRecs := make([]LensErrRingRecord, 0)
	errBufPtr, _ := readU64(be, VAErrRingBufPtr)
	errCurPtr, _ := readU64(be, VAErrRingCurPtr)
	depth := int(bus.ErrRingDepth)
	if depth > 16 {
		depth = 16
	}
	if errBufPtr != 0 && errCurPtr != 0 && depth > 0 {
		if curs := readTry(be, errCurPtr, 32*4); curs != nil {
			for cat := 0; cat < 32; cat++ {
				cnt := int(binary.LittleEndian.Uint16(curs[cat*4 : cat*4+2]))
				if cnt == 0 && !allCats {
					continue
				}
				slotsToRead := cnt
				if slotsToRead > depth || allCats {
					slotsToRead = depth
				}
				for s := 0; s < slotsToRead; s++ {
					recVA := errBufPtr + uint64((cat*depth+s)*32)
					if rb := readTry(be, recVA, 32); rb != nil {
						allZ := true
						for _, b := range rb {
							if b != 0 {
								allZ = false
								break
							}
						}
						if allZ && !allCats {
							continue
						}
						errRecs = append(errRecs, LensErrRingRecord{
							Category:     cat,
							CategoryName: LensErrCatName(cat),
							Slot:         s,
							RawHex:       hex.EncodeToString(rb),
						})
					}
				}
			}
		}
	}

	var cr7 []AFCmdRingEntry
	if cr7En, _ := readU8(be, VAAFCmdRing7En); cr7En == 1 {
		if cr7Base, berr := readU64(be, VAAFCmdRing7Ptr); berr == nil && cr7Base != 0 {
			cr7 = readAFCmdRing(be, cr7Base+0x145C, 7)
		}
	}
	if cr7 == nil {
		cr7 = []AFCmdRingEntry{}
	}

	cr100En, _ := readU8(be, VAAFCmdRing100En)
	var cr100 []AFCmdRingEntry
	if cr100En == 1 {
		if cr100Base, berr := readU64(be, VAAFCmdRing100Ptr); berr == nil && cr100Base != 0 {
			cr100 = readAFCmdRing(be, cr100Base+0xFF214, 100)
		}
	}

	return &LensMountLogReport{
		Schema:         "nknopen.z8.lens_mount_log.v1",
		CapturedAt:     time.Now().UTC().Format(time.RFC3339),
		LensFSMState:   fsmState,
		MountModeName:  MountModeName(mountMode),
		MountClassName: MountClassName(mountClass),
		Bus:            bus,
		ActivePayload:  spaceHex(actPay),
		TXHex:          spaceHex(txBuf),
		RXHex:          spaceHex(rxBuf),
		RXStatusByte:   rxStatus,
		RXFlagsByte:    rxFlags,
		RXSubcodeHex:   rxSubHex,
		ErrRingRecords: errRecs,
		CmdRing7:       cr7,
		CmdRing100En:   cr100En == 1,
		CmdRing100:     cr100,
		ShadowCmdHex:   spaceHex(shadowRaw),
	}, nil
}

// ============================================================================
// 7. Human-Readable Terminal Formatters
// ============================================================================

func fmtFloatPtr(p *float64, prec int, na string) string {
	if p == nil {
		return na
	}
	return fmt.Sprintf("%.*f", prec, *p)
}

func fmtIntPtr(p *int, na string) string {
	if p == nil {
		return na
	}
	return fmt.Sprintf("%d", *p)
}

func fmtU8Ptr(p *uint8, na string) string {
	if p == nil {
		return na
	}
	return fmt.Sprintf("%d", *p)
}

func fmtU16Ptr(p *uint16, na string) string {
	if p == nil {
		return na
	}
	return fmt.Sprintf("%d", *p)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// FormatLensInfo renders a compact lens & mount identity summary.
func FormatLensInfo(rep *LensInfoReport) string {
	if rep == nil {
		return ""
	}
	l := rep.Lens
	name := l.LensName
	if name == "" {
		name = "(no ASCII name)"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Nikon Z 8 Lens & Mount Info (%s) ===\n", rep.CapturedAt)
	fmt.Fprintf(&sb, "  Lens           : %s (vendor=%q, ID=%s, sub=%s, FW=%s, magic=%q)\n",
		name, l.Vendor, l.LensID, l.SubID, l.FWVer, l.LensMagic)
	fmt.Fprintf(&sb, "  Mount          : %s / %s\n", l.MountModeName, l.MountClassName)
	fmt.Fprintf(&sb, "  Classification : %s\n", l.MountClassification)
	fmt.Fprintf(&sb, "  Optics         : %.1fmm (range %d-%dmm, eff=%.1fmm, zinf=%.1fmm) | F/%s (open F/%s)\n",
		l.FNomMM, l.FocalRangeMM[0], l.FocalRangeMM[1], l.FEffMM, l.FZInfMM,
		fmtFloatPtr(l.CurF, 1, "-"), fmtFloatPtr(l.OpenF, 1, "-"))
	fmt.Fprintf(&sb, "  Focus & Stroke : dist=%smm (d117=0x%04X) | live_enc=%d | stroke=%d steps | mag=%sx (breath=%s)\n",
		fmtIntPtr(l.DistMM, "INF"), l.D117Raw, rep.LiveEncPos, l.EncStrokeSteps,
		fmtFloatPtr(l.MagX, 4, "-"), fmtFloatPtr(l.BreathingScale, 4, "-"))
	fmt.Fprintf(&sb, "  Bus & VR       : FSM=%d (%s) | hotline_ok=%v | VR=%v (mask=%s) | zoom_mov=%v focus_mov=%v\n",
		l.LensFSMState, map[bool]string{true: "ACTIVE", false: "DROPPING_FOCUS!"}[l.FocusCmdsAllowed],
		rep.HotlineOK, l.VRActive, l.VRMaskHex, l.ZoomRingMoving, l.FocusRingMoving)
	if len(rep.Alerts) > 0 {
		sb.WriteString("  Alerts:\n")
		for _, a := range rep.Alerts {
			fmt.Fprintf(&sb, "    ! %s\n", a)
		}
	}
	return sb.String()
}

// FormatLensSnapshot formats a complete LensAFSnapshot matching z8_lens_af_devtools.py.
func FormatLensSnapshot(snap *LensAFSnapshot, showHeatmap bool) string {
	if snap == nil {
		return ""
	}
	l := snap.Lens
	bus := snap.Bus
	hot := snap.Hotline
	mc := snap.MotorCmd
	af := snap.AFServo
	pd := snap.PDAF
	win := pd.WinningCell

	name := l.LensName
	if name == "" {
		name = "(no ASCII name)"
	}
	fsmTag := "DROPPING_FOCUS!"
	if l.FocusCmdsAllowed {
		fsmTag = "OK"
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Nikon Z 8 Lens & AF-Servo Dev Snapshot (%s) ===\n", snap.CapturedAt)
	fmt.Fprintf(&sb, "[LENS] %s | ID=%s sub=%s FW=%s vendor=%q | %s / %s\n",
		name, l.LensID, l.SubID, l.FWVer, l.Vendor, l.MountModeName, l.MountClassName)
	fmt.Fprintf(&sb, "       Focal=%.1fmm (range %d-%dmm, eff=%.1fmm) | F/%s (open F/%s) | Dist=%smm | Stroke=%d steps\n",
		l.FNomMM, l.FocalRangeMM[0], l.FocalRangeMM[1], l.FEffMM,
		fmtFloatPtr(l.CurF, 1, "-"), fmtFloatPtr(l.OpenF, 1, "-"),
		fmtIntPtr(l.DistMM, "INF"), l.EncStrokeSteps)
	fmt.Fprintf(&sb, "[BUS ] FSM=%d (%s) | IPC busy=%d ch=%s sub=%s err=0x%02X fault=0x%X | Q pend=%d/32 seq=%d cookie=%d/%d\n",
		l.LensFSMState, fsmTag, boolToInt(l.LensIPCBusy), bus.IPCLastCh, bus.IPCLastSubcmd,
		bus.IPCLastErr, l.LensFaultCode, bus.QueuePending, bus.QueueTotalSeq, bus.ActiveCookie, bus.NextCookie)
	if len(hot.LatestPkts) > 0 {
		p0 := hot.LatestPkts[0]
		fmt.Fprintf(&sb, "[HOT ] en=%d st=%d align_err=0x%04X seq_ok=%v | latest: seq=%d enc=%d moving=%d mf=%d cookie_ack=%d csum_ok=%v\n",
			boolToInt(hot.Enabled), hot.State, hot.AlignErrMask, hot.SeqContiguous,
			p0.Seq, p0.EncPos, p0.Hot6Bits.MotorMoving, p0.Hot7Bits.MFOverride, p0.AcceptedCookie, p0.CsumOK)
	}
	fmt.Fprintf(&sb, "[AF  ] %s / %s | a3=%d(%s) | SubjGate=%d Freeze=%d | Synth=%d(%s) Cadence=%sHz Conf=%s%%\n",
		af.FocusModeName, af.AFAreaName, af.A3BlockedLevel, af.A3SubjectMotion,
		boolToInt(af.SubjDetectGate), boolToInt(af.AFFreezeLock),
		af.SynthState, af.SynthStateName, fmtFloatPtr(af.OLSCadenceHz, 1, "-"), fmtU8Ptr(af.ConfPct, "-"))
	fmt.Fprintf(&sb, "[LOOP] LiveEnc=%d Target=%d Err=%+d steps | Sens c=%d (%s um/step, deadband=+/-%.1fum) | OLS vel=%d R2=%s low_conf=%d\n",
		mc.LiveEncPos, af.CurDriveTarget, mc.LiveEncPos-af.CurDriveTarget,
		af.SensABC.CQ8StepsPerMM, fmtFloatPtr(af.UMPerStep, 4, "-"), af.InFocusDeadbandUM,
		af.OLSVelQ16, fmtFloatPtr(af.OLSR2, 3, "-"), af.OLSLowConfCnt)
	fmt.Fprintf(&sb, "[PDAF] valid=%d/493 (High=%d, Good=%d, LowConf=%d, Rej=%d, Unmeas=%d) | Win(%d,%d)=%sum packed=%s raw=%s\n",
		pd.ValidTotal, pd.Counts.ValidHigh, pd.Counts.ValidGood, pd.Counts.LowConf,
		pd.Counts.MeasuredRejected, pd.Counts.Unmeasured,
		win.Col, win.Row, fmtFloatPtr(win.DefocusUM, 2, "-"),
		fmtU16Ptr(win.PackedGrade, "-"), fmtU16Ptr(win.RawGrade, "-"))
	if len(snap.Alerts) > 0 {
		sb.WriteString("[ALERTS]\n")
		for _, a := range snap.Alerts {
			fmt.Fprintf(&sb, "  ! %s\n", a)
		}
	}
	if showHeatmap {
		sb.WriteByte('\n')
		sb.WriteString(RenderPDAFASCIIHeatmap(pd))
		sb.WriteByte('\n')
	}
	return sb.String()
}

// FormatPDAFReport renders the PDAF summary + optional ASCII heatmap.
func FormatPDAFReport(rep *PDAFReport, showHeatmap bool) string {
	if rep == nil {
		return ""
	}
	pd := rep.PDAF
	win := pd.WinningCell
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Nikon Z 8 29x17 PDAF Triple-Map (%s) ===\n", rep.CapturedAt)
	fmt.Fprintf(&sb, "  Cells      : valid=%d/493 (High=%d, Good=%d, LowConf=%d, Rej=%d, Unmeas=%d)\n",
		pd.ValidTotal, pd.Counts.ValidHigh, pd.Counts.ValidGood, pd.Counts.LowConf, pd.Counts.MeasuredRejected, pd.Counts.Unmeasured)
	fmt.Fprintf(&sb, "  Rejection  : border=%.1f%% | center=%.1f%%\n", pd.BorderRejectRatio*100, pd.CenterRejectRatio*100)
	fmt.Fprintf(&sb, "  Defocus um : min=%s | median=%s | max=%s\n",
		fmtFloatPtr(pd.DefocusMinUM, 2, "-"), fmtFloatPtr(pd.DefocusMedianUM, 2, "-"), fmtFloatPtr(pd.DefocusMaxUM, 2, "-"))
	fmt.Fprintf(&sb, "  Winner     : valid=%v pos=(%d,%d) defocus=%sum packed=%s raw=%s class=%s\n",
		win.Valid, win.Col, win.Row, fmtFloatPtr(win.DefocusUM, 2, "-"),
		fmtU16Ptr(win.PackedGrade, "-"), fmtU16Ptr(win.RawGrade, "-"), win.Class)
	if rep.ChiefRayPupilVA != "" {
		fmt.Fprintf(&sb, "  Pupil PO   : ptr=%s PO1=%smm PO2=%smm\n",
			rep.ChiefRayPupilVA, fmtFloatPtr(rep.ChiefRayPO1MM, 2, "-"), fmtFloatPtr(rep.ChiefRayPO2MM, 2, "-"))
	}
	for _, a := range rep.Alerts {
		fmt.Fprintf(&sb, "  ! %s\n", a)
	}
	if showHeatmap {
		sb.WriteByte('\n')
		sb.WriteString(RenderPDAFASCIIHeatmap(pd))
		sb.WriteByte('\n')
	}
	return sb.String()
}

// FormatOpticalTelemetry renders Z-lens optical & EEPROM correction rings (+ optional Bayer).
func FormatOpticalTelemetry(rep *LensOpticalReport) string {
	if rep == nil {
		return ""
	}
	l := rep.Lens
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Nikon Z 8 Lens Optical Telemetry & EEPROM Rings (%s) ===\n", rep.CapturedAt)
	fmt.Fprintf(&sb, "  Lens         : %s (%s) | ID=%s sub=%s | %s\n",
		l.LensName, l.Vendor, l.LensID, l.SubID, l.MountClassification)
	fmt.Fprintf(&sb, "  Focal/Breath : f_nom=%.1fmm f_eff=%.3fmm f_zinf=%.3fmm | beta=%sx (Q14=0x%04X) | scale=%s | a2=0x%04X\n",
		l.FNomMM, l.FEffMM, l.FZInfMM, fmtFloatPtr(l.MagX, 4, "-"), rep.BetaQ14, fmtFloatPtr(l.BreathingScale, 4, "-"), rep.LDCInterpA2)
	fmt.Fprintf(&sb, "  Aperture     : open=F/%s (exact F/%s, raw=0x%04X) | cur=F/%s (exact F/%s, raw=0x%04X)\n",
		fmtFloatPtr(l.OpenF, 1, "-"), fmtFloatPtr(rep.OpenFExact, 2, "-"), l.OpenAvRaw,
		fmtFloatPtr(l.CurF, 1, "-"), fmtFloatPtr(rep.CurFExact, 2, "-"), l.CurAvRaw)
	fmt.Fprintf(&sb, "  Distance     : d117=0x%04X (dnorm=%d fnorm=%d) | debounced=%dmm (%dmft)\n",
		l.D117Raw, l.DNorm, l.FNorm, rep.DistDebounced[0], rep.DistDebounced[1])
	if rep.DistLUT != nil {
		fmt.Fprintf(&sb, "  Dist LUT     : idx=0x%03X -> near=%dmm std=%dmm imp=%d/%dmft\n",
			rep.DistLUT.Index, rep.DistLUT.NearMM, rep.DistLUT.StdMM, rep.DistLUT.Imp0Mft, rep.DistLUT.Imp1Mft)
	}
	fmt.Fprintf(&sb, "  Exit Pupils  : z12 PO1=%smm PO2=%smm | PDAF chief-ray PO1=%smm PO2=%smm (%s)\n",
		fmtFloatPtr(l.ExitPupilPO1MM, 2, "-"), fmtFloatPtr(l.ExitPupilPO2MM, 2, "-"),
		fmtFloatPtr(rep.ChiefRayPO1MM, 2, "-"), fmtFloatPtr(rep.ChiefRayPO2MM, 2, "-"), rep.ChiefRayPupilVA)
	if rep.Vignette != nil {
		fmt.Fprintf(&sb, "  Vignette Q%d : slot[%d]=%s ver=%d knots=%d sample_q12[15]=%d (gain=%.4fx)\n",
			rep.Vignette.QShift, rep.Vignette.ActiveIdx, rep.Vignette.SlotVA, rep.Vignette.Version,
			len(rep.Vignette.Knots12thEV),
			func() int32 {
				if len(rep.Vignette.SampleQ12) > 15 {
					return rep.Vignette.SampleQ12[15]
				}
				return 0
			}(),
			func() float64 {
				if len(rep.Vignette.SampleGain) > 15 {
					return rep.Vignette.SampleGain[15]
				}
				return 0
			}())
	}
	if rep.CRA != nil {
		fmt.Fprintf(&sb, "  CRA Ring     : slot[%d]=%s hdr=0x%08X\n", rep.CRA.ActiveIdx, rep.CRA.SlotVA, rep.CRA.HeaderU32)
	}
	if rep.LDC != nil {
		fPreview := ""
		if len(rep.LDC.Coeffs) >= 6 {
			fPreview = fmt.Sprintf(" f[0..5]=[%.4f, %.4f, %.4f, %.4f, %.4f, %.4f]",
				rep.LDC.Coeffs[0], rep.LDC.Coeffs[1], rep.LDC.Coeffs[2],
				rep.LDC.Coeffs[3], rep.LDC.Coeffs[4], rep.LDC.Coeffs[5])
		}
		fmt.Fprintf(&sb, "  LDC (FRECT)  : slot[%d]=%s type=%d ptr=%s size=0x%X (%d floats)%s\n",
			rep.LDC.ActiveIdx, rep.LDC.DescVA, rep.LDC.Type, rep.LDC.DataPtrVA, rep.LDC.DataSize, len(rep.LDC.Coeffs), fPreview)
	}
	if rep.LateralCA != nil {
		c0 := int32(0)
		if len(rep.LateralCA.SampleQ20) > 0 {
			c0 = rep.LateralCA.SampleQ20[0]
		}
		fmt.Fprintf(&sb, "  Lateral CA   : slot[%d]=%s ver=%d Q%d knots=%v q20[0]=%d\n",
			rep.LateralCA.ActiveIdx, rep.LateralCA.SlotVA, rep.LateralCA.Version, rep.LateralCA.QShift, rep.LateralCA.Knots12thEV, c0)
	}
	if rep.Bayer != nil {
		b := rep.Bayer
		fmt.Fprintf(&sb, "  IMX609 Bayer : Reg0084=[%s] PriHCG=%v SecHCG=%v | PriISO~%s SecISO~%s | FGAIN0=0x%04X (%sx)\n",
			b.Reg0084Hex, b.PriHCG, b.SecHCG, fmtFloatPtr(b.PriISOApprox, 0, "-"), fmtFloatPtr(b.SecISOApprox, 0, "-"),
			b.FGAIN0, fmtFloatPtr(b.AnalogGain0, 2, "-"))
		fmt.Fprintf(&sb, "               : Clamp=%v Sat=%v | WB R=%.4fx B=%.4fx CCT=%dK | UnitCCM=%v | RawRec=%d RawBits=%d HSC=%d\n",
			b.SROClamp, b.SROSat, b.WBLVRGain, b.WBLVBGain, b.WBLVCCTK, b.UnitCCMEnabled, b.RawRecord, b.RawAdBits, b.HSCActive)
	}
	return sb.String()
}

// FormatAdapterDiagnostics renders the E->Z adapter bring-up diagnostic report.
func FormatAdapterDiagnostics(rep *LensAdapterReport) string {
	if rep == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Nikon Z 8 E->Z Adapter & Mount Protocol Diagnostics [%s] (%s) ===\n", rep.Verdict, rep.CapturedAt)
	fmt.Fprintf(&sb, "  Lens / Adapter : %s (%s) | ID=%s sub=%s | %s\n",
		rep.Lens.LensName, rep.Lens.Vendor, rep.Lens.LensID, rep.Lens.SubID, rep.Lens.MountClassification)
	fmt.Fprintf(&sb, "  Protocol Rules : %s | dedup=%dms | hotline=%s\n",
		rep.Lens.MountClassName, rep.DedupWindowMs, rep.HotlineDecoder)
	fmt.Fprintf(&sb, "  LensService    : FSM=%d (focus_allowed=%v) | fault=0x%X | IPC busy=%v inflight=%v ch=%s sub=%s err=0x%02X\n",
		rep.Lens.LensFSMState, rep.Lens.FocusCmdsAllowed, rep.Lens.LensFaultCode,
		rep.Lens.LensIPCBusy, rep.Bus.IPCInFlight, rep.Bus.IPCLastCh, rep.Bus.IPCLastSubcmd, rep.Bus.IPCLastErr)
	fmt.Fprintf(&sb, "  Queue & Cookie : pend=%d/32 free=%d seq=%d stall=%v(%d) | active_cookie=%d next=%d echo_ok=%v\n",
		rep.Bus.QueuePending, rep.Bus.QueueFree, rep.Bus.QueueTotalSeq, rep.Bus.QueueStallFlag, rep.Bus.QueueStallCnt,
		rep.Bus.ActiveCookie, rep.Bus.NextCookie, rep.CookieEchoMatched)
	fmt.Fprintf(&sb, "  1kHz Hotline   : en=%v state=%d susp=%v align_err=0x%04X seq_ok=%v\n",
		rep.Hotline.Enabled, rep.Hotline.State, rep.Hotline.Suspended, rep.Hotline.AlignErrMask, rep.Hotline.SeqContiguous)
	for i, p := range rep.Hotline.LatestPkts {
		fmt.Fprintf(&sb, "    pkt[%d] hdr=0x%02X(ok=%v) seq=%3d enc=%6d moving=%d mf=%d ck_ack=%d ois=(%d,%d) csum_ok=%v\n",
			i, p.Hdr, p.HdrOK, p.Seq, p.EncPos, p.Hot6Bits.MotorMoving, p.Hot7Bits.MFOverride, p.AcceptedCookie, p.OISX, p.OISY, p.CsumOK)
	}
	if rep.WireCheck.Checked {
		fmt.Fprintf(&sb, "  Wire & FSM Tbl : %s\n", rep.WireCheck.Detail)
	}
	if rep.S4Audit.Checked {
		fmt.Fprintf(&sb, "  Stage-4 Opcodes: %d/%d matched\n", rep.S4Audit.Matched, rep.S4Audit.Total)
		for _, m := range rep.S4Audit.Mismatch {
			fmt.Fprintf(&sb, "    ! %s\n", m)
		}
	}
	if len(rep.Alerts) > 0 {
		sb.WriteString("  Alerts:\n")
		for _, a := range rep.Alerts {
			fmt.Fprintf(&sb, "    ! %s\n", a)
		}
	}
	return sb.String()
}

// FormatMountLog renders the mount bus transaction, error ring & AF command ring report.
func FormatMountLog(rep *LensMountLogReport) string {
	if rep == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Nikon Z 8 Mount Bus & AF Command Ring Log (%s) ===\n", rep.CapturedAt)
	fmt.Fprintf(&sb, "  Mount / FSM    : %s / %s | FSM=%d | IPC ch=%s sub=%s err=0x%02X\n",
		rep.MountModeName, rep.MountClassName, rep.LensFSMState, rep.Bus.IPCLastCh, rep.Bus.IPCLastSubcmd, rep.Bus.IPCLastErr)
	fmt.Fprintf(&sb, "  Active Slot    : cmd_id=%d cookie=%d/%d enq_ts=%d last_exec=%d pend=%d/32 seq=%d\n",
		rep.Bus.ActiveCmdID, rep.Bus.ActiveCookie, rep.Bus.NextCookie, rep.Bus.ActiveEnqTSUS,
		rep.Bus.LastExecTSUS, rep.Bus.QueuePending, rep.Bus.QueueTotalSeq)
	fmt.Fprintf(&sb, "  SPI3 TX Buf    : %s\n", rep.TXHex)
	fmt.Fprintf(&sb, "  SPI3 RX Buf    : %s (status=%s flags=%s sub=%s)\n",
		rep.RXHex, fmtU8Ptr(rep.RXStatusByte, "-"), fmtU8Ptr(rep.RXFlagsByte, "-"), rep.RXSubcodeHex)
	fmt.Fprintf(&sb, "  Error Ring     : enabled=%v depth=%d counts=%s (%d records)\n",
		rep.Bus.ErrRingEnabled, rep.Bus.ErrRingDepth, formatErrRingCounts(rep.Bus.ErrRingCounts), len(rep.ErrRingRecords))
	for _, r := range rep.ErrRingRecords {
		fmt.Fprintf(&sb, "    [%s slot=%d] %s\n", r.CategoryName, r.Slot, r.RawHex)
	}
	fmt.Fprintf(&sb, "  AF CmdRing7    : %d entries\n", len(rep.CmdRing7))
	for _, e := range rep.CmdRing7 {
		posS, velS := "-", "-"
		if e.TargetPos != nil {
			posS = fmt.Sprintf("%d", *e.TargetPos)
		}
		if e.VelRaw != nil {
			velS = fmt.Sprintf("%d", *e.VelRaw)
		}
		fmt.Fprintf(&sb, "    slot[%d] ts=%d cmd=%2d %-22s tgt=%-7s vel=%-7s dedup=%v\n",
			e.Slot, e.TSUS, e.CmdID, e.CmdName, posS, velS, e.DedupDropped)
	}
	if rep.CmdRing100En {
		fmt.Fprintf(&sb, "  AF CmdRing100  : enabled (%d entries)\n", len(rep.CmdRing100))
	}
	return sb.String()
}

func formatErrRingCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	return strings.Join(parts, ", ")
}
