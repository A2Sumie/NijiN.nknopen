// SPDX-License-Identifier: Apache-2.0
// Z8 v3.12 IMX609 DGO live telemetry snapshot, isolated secondary-CG reversible
// probe arm/restore, and honest safe hot-execution feasibility reporting.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// Z8 v3.12 verified DGO & sensor pipeline DRAM virtual addresses.
const (
	SensorCtxVA       uint64 = 0x0a029bdce8 // Active Context CTX (0x1a8 B)
	SensorShadowVA    uint64 = 0x0a0496f278 // Capture Shadow SH (0x1a8 B)
	SensorCtxSize     uint64 = 0x1a8
	AppLiveVA         uint64 = 0x0a03bbb590 // Live App Request Record (0xA8 B; req at +8)
	AppSavedVA        uint64 = 0x0a03bbb890 // Cached App Snapshot (0xA8 B; req at +8)
	AppSaved2VA       uint64 = 0x0a03bbb7e8 // Secondary Cached Snapshot (0xA8 B)
	AppRecordSize     uint64 = 0xa8
	TgDebugVA         uint64 = 0x0a0496f060 // 500B fixed TgDebug record (0x1f4 B)
	TgDebugSize       uint64 = 0x1f4
	SZInfoPtrVA       uint64 = 0x0a0496f6a0 // FPTR -> SZ_Info DRAM mirror pointer (u64)
	Reg0084StagingVA  uint64 = 0x0a0497000e // SPI_6 Reg 0x0084 FDG_SEL staging byte
	IMX609PGCVA       uint64 = 0x0a02aa9226 // 14x16B = 224B Stream 0 ISO/PGC/FDG/DGAIN table
	IMX609PGCSize     uint64 = 224
	LvRawSlotsVA      uint64 = 0x0a03b84b38 // 18 x 0x70B BackEnd LvRaw save slots
	LvRawSlotCount    int    = 18
	LvRawSlotStride   uint64 = 0x70
	LvRawTypedLenVA   uint64 = 0x0a047da664 // u32 remaining len
	LvRawTypedPtrVA   uint64 = 0x0a047da668 // u64 backing ptr
	CtxPPCOffset      uint64 = 0x148        // 4 x u32 frontend PPC pre-multiplier ([+0x148..+0x154], 16B)
	PPCUnityQ12       uint32 = 0x1000       // 1.0x Q12 unity PPC pre-gain (avoids 1008 one's-complement -0.5 ADU bias)
	CtxPhaseOffset    uint64 = 0x174        // u32 phase (0=CTX, 1=SH)
	AppReqOffset      uint64 = 0x08         // exposure request offset inside 0xA8 APP record
	AppReqSecSvOffset uint64 = 0x20         // Secondary Sv (scale, val) inside req (+0x28 in APP)
	AppReqPriTvOffset uint64 = 0x08         // Primary Tv inside req (+0x10 in APP)
	AppReqSecTvOffset uint64 = 0x28         // Secondary Tv inside req (+0x30 in APP)
)

// RationalPair encodes a Z8 exposure Sv/Tv rational pair <scale, val>.
type RationalPair struct {
	Scale uint32 `json:"scale"`
	Val   uint32 `json:"val"`
}

// GainDerived decodes <u16 PGA, u8 band, u8 pad, u32 DGAIN>.
type GainDerived struct {
	PGA   uint16 `json:"pga"`
	Band  uint8  `json:"band"`
	DGAIN uint32 `json:"dgain"`
}

// DecodedSensorCtx decodes key fields of CTX (0x0a029bdce8) or SH (0x0a0496f278).
type DecodedSensorCtx struct {
	VA         string       `json:"va"`
	ModeID     uint32       `json:"mode_id"`
	PriSv      RationalPair `json:"pri_sv"`
	PriTv      RationalPair `json:"pri_tv"`
	SecSv      RationalPair `json:"sec_sv"`
	SecTv      RationalPair `json:"sec_tv"`
	D4         uint8        `json:"d4_hdr_mode"`
	D5         uint8        `json:"d5_two_row"`
	VMAX       uint16       `json:"vmax"`
	HMAX       uint16       `json:"hmax"`
	PriSHR     uint16       `json:"pri_shr"`
	PriSVR     uint16       `json:"pri_svr"`
	PriSPL     uint16       `json:"pri_spl"`
	SecSHR     uint16       `json:"sec_shr"`
	SecSVR     uint16       `json:"sec_svr"`
	SecSPL     uint16       `json:"sec_spl"`
	PriGain    GainDerived  `json:"pri_gain"`
	SecGain    GainDerived  `json:"sec_gain"`
	PPC        [4]uint32    `json:"ppc_q12"`
	Phase      uint32       `json:"phase"`
	RawHeadHex string       `json:"raw_head_hex"`
}

// DecodedAppRecord decodes key request tuples of APP_LIVE / APP_SAVED / APP_SAVED2.
type DecodedAppRecord struct {
	VA    string       `json:"va"`
	PriSv RationalPair `json:"pri_sv"`
	PriTv RationalPair `json:"pri_tv"`
	SecSv RationalPair `json:"sec_sv"`
	SecTv RationalPair `json:"sec_tv"`
}

// DecodedTgDebug decodes key fields of the 500B TgDebug record at 0x0a0496f060.
type DecodedTgDebug struct {
	Magic    string      `json:"magic"`
	Event27  uint8       `json:"event_0x27"`
	SHR      uint32      `json:"shr"`
	VMAX     uint32      `json:"vmax"`
	SPL      uint16      `json:"spl"`
	SVR      uint16      `json:"svr"`
	PriGain  GainDerived `json:"pri_gain"`
	SecGain  GainDerived `json:"sec_gain"`
	ValidTag bool        `json:"valid_tag"`
}

// IMX609PGCRow decodes one 16B entry of the 14-row IMX609 ISO/PGC table.
type IMX609PGCRow struct {
	Index  int    `json:"index"`
	RawHex string `json:"raw_hex"`
	PGC    uint16 `json:"pgc"`
	Band   uint8  `json:"band"`
	DGAIN  uint16 `json:"dgain"`
}

// LvRawSlotInfo summarizes one non-zero BackEnd LvRaw slot.
type LvRawSlotInfo struct {
	Slot       int    `json:"slot"`
	BackingPtr string `json:"backing_ptr"`
	ByteLen    uint32 `json:"byte_len"`
}

// DGOSnapshot captures a complete read-only live view of Z8's IMX609 DGO state.
type DGOSnapshot struct {
	CapturedAt         string           `json:"captured_at"`
	CTX                DecodedSensorCtx `json:"ctx"`
	SH                 DecodedSensorCtx `json:"sh"`
	AppLive            DecodedAppRecord `json:"app_live"`
	AppSaved           DecodedAppRecord `json:"app_saved"`
	AppSaved2          DecodedAppRecord `json:"app_saved2"`
	TgDebug            DecodedTgDebug   `json:"tg_debug"`
	SZInfoPtr          uint64           `json:"sz_info_ptr"`
	SZInfoPtrHex       string           `json:"sz_info_ptr_hex"`
	SZInfoMirrorMapped bool             `json:"sz_info_mirror_mapped"`
	CTXPPCUnityLocked  bool             `json:"ctx_ppc_unity_locked"`
	SHPPCUnityLocked   bool             `json:"sh_ppc_unity_locked"`
	Reg0084Staging     uint8            `json:"reg_0084_staging"`
	Reg0084Desc        string           `json:"reg_0084_desc"`
	GLimitHex          string           `json:"g_limit_hex"`
	PGCTable           []IMX609PGCRow   `json:"pgc_table"`
	LvRawTypedLen      uint32           `json:"lvraw_typed_len"`
	LvRawTypedPtr      string           `json:"lvraw_typed_ptr"`
	ActiveLvSlots      []LvRawSlotInfo  `json:"active_lvraw_slots"`
	ActiveSlotCount    int              `json:"active_lvraw_slot_count"`
}

// DecodeSensorCtxBytes decodes a 0x1a8-byte CTX or SH buffer.
func DecodeSensorCtxBytes(va uint64, raw []byte) DecodedSensorCtx {
	d := DecodedSensorCtx{VA: fmt.Sprintf("0x%010x", va)}
	if len(raw) < int(SensorCtxSize) {
		return d
	}
	u16 := func(off int) uint16 { return binary.LittleEndian.Uint16(raw[off : off+2]) }
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(raw[off : off+4]) }
	d.ModeID = u32(0x00)
	d.PriSv = RationalPair{Scale: u32(0x10), Val: u32(0x14)}
	d.PriTv = RationalPair{Scale: u32(0x18), Val: u32(0x1c)}
	d.SecSv = RationalPair{Scale: u32(0x28), Val: u32(0x2c)}
	d.SecTv = RationalPair{Scale: u32(0x30), Val: u32(0x34)}
	d.D4 = raw[0xd4]
	d.D5 = raw[0xd5]
	d.VMAX = u16(0xea)
	d.HMAX = u16(0xf6)
	d.PriSHR = u16(0x126)
	d.PriSVR = u16(0x128)
	d.PriSPL = u16(0x12a)
	d.SecSHR = u16(0x12c)
	d.SecSVR = u16(0x12e)
	d.SecSPL = u16(0x130)
	d.PriGain = GainDerived{PGA: u16(0x138), Band: raw[0x13a], DGAIN: u32(0x13c)}
	d.SecGain = GainDerived{PGA: u16(0x140), Band: raw[0x142], DGAIN: u32(0x144)}
	for i := 0; i < 4; i++ {
		d.PPC[i] = u32(int(CtxPPCOffset) + i*4)
	}
	d.Phase = u32(int(CtxPhaseOffset))
	d.RawHeadHex = hex.EncodeToString(raw[:32])
	return d
}

// DecodeAppRecordBytes decodes an 0xA8-byte APP_LIVE/APP_SAVED buffer.
func DecodeAppRecordBytes(va uint64, raw []byte) DecodedAppRecord {
	d := DecodedAppRecord{VA: fmt.Sprintf("0x%010x", va)}
	if len(raw) < int(AppRecordSize) {
		return d
	}
	req := raw[AppReqOffset:]
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(req[off : off+4]) }
	d.PriSv = RationalPair{Scale: u32(0x00), Val: u32(0x04)}
	d.PriTv = RationalPair{Scale: u32(0x08), Val: u32(0x0c)}
	d.SecSv = RationalPair{Scale: u32(0x20), Val: u32(0x24)}
	d.SecTv = RationalPair{Scale: u32(0x28), Val: u32(0x2c)}
	return d
}

// DecodeTgDebugBytes decodes key telemetry fields of the 500B TgDebug record.
func DecodeTgDebugBytes(raw []byte) DecodedTgDebug {
	d := DecodedTgDebug{}
	if len(raw) < int(TgDebugSize) {
		return d
	}
	end := bytes.IndexByte(raw[:16], 0)
	if end < 0 {
		end = 16
	}
	d.Magic = string(raw[:end])
	d.ValidTag = d.Magic == "TgDebug"
	d.Event27 = raw[0x27]
	u16 := func(off int) uint16 { return binary.LittleEndian.Uint16(raw[off : off+2]) }
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(raw[off : off+4]) }
	d.SHR = u32(0x16c)
	d.VMAX = u32(0x170)
	d.SPL = u16(0x174)
	d.SVR = u16(0x176)
	d.PriGain = GainDerived{PGA: u16(0x17c), Band: uint8(u16(0x17e)), DGAIN: u32(0x180)}
	d.SecGain = GainDerived{PGA: u16(0x184), Band: uint8(u16(0x186)), DGAIN: u32(0x188)}
	return d
}

// DescribeReg0084 decodes IMX609 Reg 0x0084 (FDG_SEL) bit0=PriCG, bit1=SecCG.
func DescribeReg0084(v uint8) string {
	pri := "LCG"
	if v&0x01 != 0 {
		pri = "HCG"
	}
	sec := "LCG"
	if v&0x02 != 0 {
		sec = "HCG"
	}
	return fmt.Sprintf("0x%02x (Pri=%s, Sec=%s)", v, pri, sec)
}

// CaptureDGOSnapshot reads all live Z8 v3.12 DGO diagnostic structs via 0xF032 (strictly read-only).
func CaptureDGOSnapshot(sess transport.Session, b *cmds.Builder) (*DGOSnapshot, error) {
	ctxRaw, err := ReadRAM(sess, b, SensorCtxVA, SensorCtxSize, false)
	if err != nil {
		return nil, fmt.Errorf("read CTX: %w", err)
	}
	shRaw, err := ReadRAM(sess, b, SensorShadowVA, SensorCtxSize, false)
	if err != nil {
		return nil, fmt.Errorf("read SH: %w", err)
	}
	liveRaw, err := ReadRAM(sess, b, AppLiveVA, AppRecordSize, false)
	if err != nil {
		return nil, fmt.Errorf("read APP_LIVE: %w", err)
	}
	savedRaw, err := ReadRAM(sess, b, AppSavedVA, AppRecordSize, false)
	if err != nil {
		return nil, fmt.Errorf("read APP_SAVED: %w", err)
	}
	saved2Raw, err := ReadRAM(sess, b, AppSaved2VA, AppRecordSize, false)
	if err != nil {
		return nil, fmt.Errorf("read APP_SAVED2: %w", err)
	}
	tgRaw, err := ReadRAM(sess, b, TgDebugVA, TgDebugSize, false)
	if err != nil {
		return nil, fmt.Errorf("read TgDebug: %w", err)
	}
	fptrRaw, err := ReadRAM(sess, b, SZInfoPtrVA, 8, false)
	if err != nil {
		return nil, fmt.Errorf("read FPTR: %w", err)
	}
	reg84Raw, err := ReadRAM(sess, b, Reg0084StagingVA, 1, false)
	if err != nil {
		return nil, fmt.Errorf("read 0x0084 staging: %w", err)
	}
	glimRaw, err := ReadRAM(sess, b, GLimitVA, 4, false)
	if err != nil {
		return nil, fmt.Errorf("read G_LIMIT: %w", err)
	}
	pgcRaw, err := ReadRAM(sess, b, IMX609PGCVA, IMX609PGCSize, false)
	if err != nil {
		return nil, fmt.Errorf("read IMX609 PGC: %w", err)
	}
	typedRaw, err := ReadRAM(sess, b, LvRawTypedLenVA, 12, false)
	if err != nil {
		return nil, fmt.Errorf("read LvRaw typed desc: %w", err)
	}
	slotsRaw, err := ReadRAM(sess, b, LvRawSlotsVA, uint64(LvRawSlotCount)*LvRawSlotStride, false)
	if err != nil {
		return nil, fmt.Errorf("read LvRaw slots: %w", err)
	}

	szPtr := binary.LittleEndian.Uint64(fptrRaw)
	ctxDec := DecodeSensorCtxBytes(SensorCtxVA, ctxRaw)
	shDec := DecodeSensorCtxBytes(SensorShadowVA, shRaw)
	snap := &DGOSnapshot{
		CapturedAt:         time.Now().UTC().Format(time.RFC3339),
		CTX:                ctxDec,
		SH:                 shDec,
		AppLive:            DecodeAppRecordBytes(AppLiveVA, liveRaw),
		AppSaved:           DecodeAppRecordBytes(AppSavedVA, savedRaw),
		AppSaved2:          DecodeAppRecordBytes(AppSaved2VA, saved2Raw),
		TgDebug:            DecodeTgDebugBytes(tgRaw),
		SZInfoPtr:          szPtr,
		SZInfoPtrHex:       fmt.Sprintf("0x%016x", szPtr),
		SZInfoMirrorMapped: IsLPDDR4XPointer(szPtr),
		CTXPPCUnityLocked:  IsPPCUnity(ctxDec.PPC),
		SHPPCUnityLocked:   IsPPCUnity(shDec.PPC),
		Reg0084Staging:     reg84Raw[0],
		Reg0084Desc:        DescribeReg0084(reg84Raw[0]),
		GLimitHex:          hex.EncodeToString(glimRaw),
		LvRawTypedLen:      binary.LittleEndian.Uint32(typedRaw[0:4]),
		LvRawTypedPtr:      fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(typedRaw[4:12])),
	}

	for i := 0; i < 14; i++ {
		row := pgcRaw[i*16 : (i+1)*16]
		snap.PGCTable = append(snap.PGCTable, IMX609PGCRow{
			Index:  i,
			RawHex: hex.EncodeToString(row),
			PGC:    binary.LittleEndian.Uint16(row[0:2]),
			Band:   row[2],
			DGAIN:  binary.LittleEndian.Uint16(row[3:5]),
		})
	}

	for i := 0; i < LvRawSlotCount; i++ {
		off := i * int(LvRawSlotStride)
		slot := slotsRaw[off : off+int(LvRawSlotStride)]
		// Look for a valid LPDDR4X backing pointer (0x0a_xxxxxxxx) in the slot header.
		var ptr uint64
		var blen uint32
		for p := 0; p+8 <= len(slot); p += 8 {
			cand := binary.LittleEndian.Uint64(slot[p : p+8])
			if cand >= 0x0a00000000 && cand < 0x0a80000000 {
				ptr = cand
				if p+12 <= len(slot) {
					blen = binary.LittleEndian.Uint32(slot[p+8 : p+12])
				}
				break
			}
		}
		if ptr != 0 {
			snap.ActiveLvSlots = append(snap.ActiveLvSlots, LvRawSlotInfo{
				Slot:       i,
				BackingPtr: fmt.Sprintf("0x%010x", ptr),
				ByteLen:    blen,
			})
		}
	}
	snap.ActiveSlotCount = len(snap.ActiveLvSlots)
	return snap, nil
}

// IsLPDDR4XPointer reports whether ptr lies in Z8's mapped 2 GiB LPDDR4X window.
func IsLPDDR4XPointer(ptr uint64) bool {
	return ptr >= 0x0a00000000 && ptr < 0x0a80000000
}

// IsPPCUnity reports whether all four Q12 PPC pre-gain words equal 0x1000 (1.0x).
func IsPPCUnity(ppc [4]uint32) bool {
	return ppc[0] == PPCUnityQ12 && ppc[1] == PPCUnityQ12 &&
		ppc[2] == PPCUnityQ12 && ppc[3] == PPCUnityQ12
}

// PPCGainX converts four Q12 PPC pre-gain words to floating-point gain factors.
func PPCGainX(ppc [4]uint32) [4]float64 {
	return [4]float64{
		float64(ppc[0]) / float64(PPCUnityQ12),
		float64(ppc[1]) / float64(PPCUnityQ12),
		float64(ppc[2]) / float64(PPCUnityQ12),
		float64(ppc[3]) / float64(PPCUnityQ12),
	}
}

// DGOStatusReport summarizes live Z8 v3.12 DGO telemetry including the volatile
// SZ_Info DRAM mirror pointer (*(u64*)0x0a0496f6a0) and frontend PPC pre-gain
// words ([CTX+0x148..0x154] and [SH+0x148..0x154], 4 x uint32 Q12).
type DGOStatusReport struct {
	CapturedAt          string           `json:"captured_at"`
	SZInfoPtrVA         string           `json:"sz_info_ptr_va"`
	SZInfoMirrorBase    uint64           `json:"sz_info_mirror_base"`
	SZInfoMirrorBaseHex string           `json:"sz_info_mirror_base_hex"`
	SZInfoMirrorMapped  bool             `json:"sz_info_mirror_mapped"`
	CTXPPCVA            string           `json:"ctx_ppc_va"`
	CTXPPC              [4]uint32        `json:"ctx_ppc_q12"`
	CTXPPCGainX         [4]float64       `json:"ctx_ppc_gain_x"`
	CTXPPCUnityLocked   bool             `json:"ctx_ppc_unity_locked"`
	SHPPCVA             string           `json:"sh_ppc_va"`
	SHPPC               [4]uint32        `json:"sh_ppc_q12"`
	SHPPCGainX          [4]float64       `json:"sh_ppc_gain_x"`
	SHPPCUnityLocked    bool             `json:"sh_ppc_unity_locked"`
	PPCBiasStatus       string           `json:"ppc_bias_status"`
	Reg0084Staging      uint8            `json:"reg_0084_staging"`
	Reg0084Desc         string           `json:"reg_0084_desc"`
	CTX                 DecodedSensorCtx `json:"ctx"`
	SH                  DecodedSensorCtx `json:"sh"`
	AppLive             DecodedAppRecord `json:"app_live"`
	AppSaved            DecodedAppRecord `json:"app_saved"`
	LvRawTypedPtr       string           `json:"lvraw_typed_ptr"`
	LvRawTypedLen       uint32           `json:"lvraw_typed_len"`
	ActiveSlotCount     int              `json:"active_lvraw_slot_count"`
	Snapshot            *DGOSnapshot     `json:"snapshot,omitempty"`
}

// ReadDGOStatus performs a strictly read-only 0xF032 inspection of Z8's live
// DGO pipeline, reporting the volatile SZ_Info DRAM mirror base and CTX/SH PPC
// pre-gain words alongside exposure tuples and Reg 0x0084 staging state.
func ReadDGOStatus(sess transport.Session, b *cmds.Builder) (*DGOStatusReport, error) {
	snap, err := CaptureDGOSnapshot(sess, b)
	if err != nil {
		return nil, err
	}
	biasStatus := "unity-locked (0x1000 = 1.0x; no 1008 one's-complement -0.5 ADU shadow bias)"
	if !snap.CTXPPCUnityLocked || !snap.SHPPCUnityLocked {
		biasStatus = fmt.Sprintf(
			"NON-UNITY PPC (CTX=[0x%x,0x%x,0x%x,0x%x] SH=[0x%x,0x%x,0x%x,0x%x]): 1008 one's-complement -0.5 ADU bias trap active; lock to 0x1000 via --lock-ppc-gain",
			snap.CTX.PPC[0], snap.CTX.PPC[1], snap.CTX.PPC[2], snap.CTX.PPC[3],
			snap.SH.PPC[0], snap.SH.PPC[1], snap.SH.PPC[2], snap.SH.PPC[3],
		)
	}
	return &DGOStatusReport{
		CapturedAt:          snap.CapturedAt,
		SZInfoPtrVA:         fmt.Sprintf("0x%010x", SZInfoPtrVA),
		SZInfoMirrorBase:    snap.SZInfoPtr,
		SZInfoMirrorBaseHex: snap.SZInfoPtrHex,
		SZInfoMirrorMapped:  snap.SZInfoMirrorMapped,
		CTXPPCVA:            fmt.Sprintf("0x%010x", SensorCtxVA+CtxPPCOffset),
		CTXPPC:              snap.CTX.PPC,
		CTXPPCGainX:         PPCGainX(snap.CTX.PPC),
		CTXPPCUnityLocked:   snap.CTXPPCUnityLocked,
		SHPPCVA:             fmt.Sprintf("0x%010x", SensorShadowVA+CtxPPCOffset),
		SHPPC:               snap.SH.PPC,
		SHPPCGainX:          PPCGainX(snap.SH.PPC),
		SHPPCUnityLocked:    snap.SHPPCUnityLocked,
		PPCBiasStatus:       biasStatus,
		Reg0084Staging:      snap.Reg0084Staging,
		Reg0084Desc:         snap.Reg0084Desc,
		CTX:                 snap.CTX,
		SH:                  snap.SH,
		AppLive:             snap.AppLive,
		AppSaved:            snap.AppSaved,
		LvRawTypedPtr:       snap.LvRawTypedPtr,
		LvRawTypedLen:       snap.LvRawTypedLen,
		ActiveSlotCount:     snap.ActiveSlotCount,
		Snapshot:            snap,
	}, nil
}

// IsolatedDGOSchedule returns a verified isolated secondary-CG exposure tuple.
//   - schedule="96" (default): Pri Sv=(96,492), Sec Sv=(96,492 [0x00] | 736 [0x02]),
//     Pri/Sec Tv=(96,960) -> identical PGA=0, band=1, DGAIN=1511, SHR=905 across both states.
//   - schedule="equiv-frac": body-calibrated threshold straddle (threshold byte 44):
//     Pri Sv=(192,1407), Sec Sv=(192,1407 [0x00] | 64,469 [0x02]), Tv=(192,1920)
//     where 1407/192 == 469/64 identically, while floor(44*192/6)=1408 > 1407 and floor(44*64/6)=469 <= 469.
func IsolatedDGOSchedule(secHCG bool) (priSv, priTv, secSv, secTv RationalPair) {
	return IsolatedDGOScheduleMode("96", secHCG)
}

// IsolatedDGOScheduleMode selects between "96" and "equiv-frac" isolated secondary-CG schedules.
func IsolatedDGOScheduleMode(mode string, secHCG bool) (priSv, priTv, secSv, secTv RationalPair) {
	if mode == "equiv-frac" {
		priSv = RationalPair{Scale: 192, Val: 1407}
		priTv = RationalPair{Scale: 192, Val: 1920}
		secTv = RationalPair{Scale: 192, Val: 1920}
		if secHCG {
			secSv = RationalPair{Scale: 64, Val: 469} // floor(44*64/6)=469 -> HCG (0x02)
		} else {
			secSv = RationalPair{Scale: 192, Val: 1407} // floor(44*192/6)=1408 -> LCG (0x00)
		}
		return
	}
	priSv = RationalPair{Scale: 96, Val: 492}
	priTv = RationalPair{Scale: 96, Val: 960}
	secTv = RationalPair{Scale: 96, Val: 960}
	if secHCG {
		secSv = RationalPair{Scale: 96, Val: 736} // Reg 0x0084 = 0x02 (Pri=LCG, Sec=HCG)
	} else {
		secSv = RationalPair{Scale: 96, Val: 492} // Reg 0x0084 = 0x00 (Pri=LCG, Sec=LCG)
	}
	return
}

func encodePair(p RationalPair) []byte {
	var buf [8]byte
	binary.LittleEndian.PutUint32(buf[0:4], p.Scale)
	binary.LittleEndian.PutUint32(buf[4:8], p.Val)
	return buf[:]
}

// ArmIsolatedSecondaryCG applies the reversible isolated secondary-CG exposure
// schedule consistently across CTX, SH, APP_LIVE, and APP_SAVED (plus optional
// PPC 0x1000 unity lock), persisting a non-overwriting RollbackRecord first.
func ArmIsolatedSecondaryCG(sess transport.Session, b *cmds.Builder, stateDir string, secHCG, lockPPC bool) (string, *RollbackRecord, error) {
	return ArmIsolatedSecondaryCGSchedule(sess, b, stateDir, "96", secHCG, lockPPC)
}

// ArmIsolatedSecondaryCGSchedule arms either the "96" or "equiv-frac" schedule.
func ArmIsolatedSecondaryCGSchedule(sess transport.Session, b *cmds.Builder, stateDir, schedule string, secHCG, lockPPC bool) (string, *RollbackRecord, error) {
	if _, err := VerifyAllAnchors(sess, b); err != nil {
		return "", nil, fmt.Errorf("arm DGO schedule refused (anchor mismatch): %w", err)
	}
	priSv, priTv, secSv, secTv := IsolatedDGOScheduleMode(schedule, secHCG)

	type patchOp struct {
		label string
		addr  uint64
		data  []byte
	}
	priBlock := append(encodePair(priSv), encodePair(priTv)...)
	secBlock := append(encodePair(secSv), encodePair(secTv)...)
	ops := []patchOp{
		{"ctx_pri_sv_tv", SensorCtxVA + 0x10, priBlock},
		{"ctx_sec_sv_tv", SensorCtxVA + 0x28, secBlock},
		{"sh_pri_sv_tv", SensorShadowVA + 0x10, priBlock},
		{"sh_sec_sv_tv", SensorShadowVA + 0x28, secBlock},
		{"app_live_pri_sv_tv", AppLiveVA + AppReqOffset, priBlock},
		{"app_live_sec_sv_tv", AppLiveVA + AppReqOffset + AppReqSecSvOffset, secBlock},
		{"app_saved_pri_sv_tv", AppSavedVA + AppReqOffset, priBlock},
		{"app_saved_sec_sv_tv", AppSavedVA + AppReqOffset + AppReqSecSvOffset, secBlock},
	}
	if lockPPC {
		var ppc [16]byte
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint32(ppc[i*4:(i+1)*4], 0x1000)
		}
		ops = append(ops,
			patchOp{"ctx_ppc_unity", SensorCtxVA + CtxPPCOffset, ppc[:]},
			patchOp{"sh_ppc_unity", SensorShadowVA + CtxPPCOffset, ppc[:]},
		)
	}

	probeID := "dgo-arm-sec-lcg-0x00"
	if secHCG {
		probeID = "dgo-arm-sec-hcg-0x02"
	}
	rb := RollbackRecord{
		ProbeID:   probeID,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	for _, op := range ops {
		orig, err := ReadRAM(sess, b, op.addr, uint64(len(op.data)), false)
		if err != nil {
			return "", nil, fmt.Errorf("pre-read %s @ 0x%010x: %w", op.label, op.addr, err)
		}
		rb.Entries = append(rb.Entries, RollbackEntry{
			Label:       op.label,
			AddressHex:  fmt.Sprintf("0x%010x", op.addr),
			OriginalHex: hex.EncodeToString(orig),
			PatchedHex:  hex.EncodeToString(op.data),
		})
	}

	rbPath := filepath.Join(stateDir, fmt.Sprintf("%s_rollback_%s.json", probeID, time.Now().UTC().Format("20060102T150405Z")))
	if err := SaveRollbackNoOverwrite(rbPath, rb); err != nil {
		return "", nil, err
	}

	for i, op := range ops {
		if err := WriteRAM(sess, b, op.addr, op.data, false); err != nil {
			return rbPath, &rb, fmt.Errorf("write %s failed at step %d (use rollback %s): %w", op.label, i, rbPath, err)
		}
		got, err := ReadRAM(sess, b, op.addr, uint64(len(op.data)), false)
		if err != nil || !bytes.Equal(got, op.data) {
			return rbPath, &rb, fmt.Errorf("verify %s mismatch (use rollback %s): err=%v", op.label, rbPath, err)
		}
	}
	return rbPath, &rb, nil
}

// HotExecPlane summarizes the four candidate DGO synthesis execution planes honestly.
type HotExecPlane struct {
	Plane       string `json:"plane"`
	Privilege   string `json:"privilege"`
	FlashRisk   string `json:"flash_risk"`
	LiveSafeNow bool   `json:"live_safe_now"`
	Summary     string `json:"summary"`
}

// HotExecFeasibilityMatrix returns the verified safe hot-execution assessment.
func HotExecFeasibilityMatrix() []HotExecPlane {
	return []HotExecPlane{
		{
			Plane:       "1. PTP 0xF032/0xF033 Data-Only + Host/Android Native DGO Kernel",
			Privilege:   "Secure EL1 RAM data R/W + Host/Mobile CPU execution",
			FlashRisk:   "ZERO (100% volatile DRAM, auto-clears on power-off)",
			LiveSafeNow: true,
			Summary:     "Recommended live workflow: drive volatile CTX/SH/APP_LIVE/APP_SAVED + read telemetry/LvRaw over 0xF032/0xF033, run bit-exact 3-mode DGO synthesis kernel on host/Android.",
		},
		{
			Plane:       "2. Direct EL1 Shellcode Injection via 0xF033",
			Privilege:   "Secure EL1 (blocked by PXN=1/UXN=1 + no DC CVAU/IC IVAU)",
			FlashRisk:   "Zero flash, HIGH live crash risk (6s EX2070 watchdog cut)",
			LiveSafeNow: false,
			Summary:     "Physically unsafe: all 0xF033-writable DRAM in sec2 is non-executable (PXN=1/UXN=1), 0xF033 performs zero cache maintenance, and live SMP TTBR0 mutation without BBM/TLBI faults EL1.",
		},
		{
			Plane:       "3. Core-3 Linux (sec4_li2070) Userspace NEON via OS_COM",
			Privilege:   "Non-Secure EL1 Linux on cpu@3 (shares OS_COM 0x0a0f000000)",
			FlashRisk:   "Zero if RAM-only",
			LiveSafeNow: false,
			Summary:     "Future candidate for on-camera volatile ARM64 NEON ELF execution without EL1 XN hazards; requires controlled OS_COM command qualification first.",
		},
		{
			Plane:       "4. SAPP EL3 (nknboot) / Flashed sec2 Cave #2 (0x412a3280)",
			Privilege:   "EL3 offline (no imaging stack) / Flashed EL1 native (2,536B cave)",
			FlashRisk:   "Low for SAPP read-only / HIGH for single-slot RID 0x02 flash",
			LiveSafeNow: false,
			Summary:     "SAPP boots before sec2 (offline backup/rescue only); Cave #2 is QEMU/Unicorn 0-LSB verified and should not be flashed prior to physical IMX609 DGO proof and qual=2 SAPP bring-up.",
		},
	}
}

// SZInfoGainRecord decodes one 6B/16B factory gain calibration record from ICU_SZ_INFO.
type SZInfoGainRecord struct {
	PGCWord          uint16 `json:"pgc_word"`
	Byte2            uint8  `json:"byte2"`
	DigitalGainField uint32 `json:"digital_gain_field"`
}

// SensorSlotFingerprint summarizes one ICU_SZ_INFO CMOS mode program slot.
type SensorSlotFingerprint struct {
	Name              string           `json:"name"`
	RecordOffsetHex   string           `json:"record_offset_hex"`
	BytesRead         int              `json:"bytes_read"`
	NonZeroBytes      int              `json:"nonzero_bytes"`
	First10BytesHex   string           `json:"first_10_bytes_hex"`
	AllZero           bool             `json:"all_zero,omitempty"`
	FirstBurstHex     string           `json:"first_burst_hex,omitempty"`
	SelectedRegisters map[string]uint8 `json:"selected_registers,omitempty"`
}

// SDESRect summarizes a receiver or crop rectangle from ICU_SZ_INFO.
type SDESRect struct {
	X      uint16 `json:"x,omitempty"`
	Width  uint16 `json:"width"`
	Y      uint16 `json:"y,omitempty"`
	Height uint16 `json:"height"`
}

// DGOFactoryFingerprint captures the read-only Z8 v3.12 ICU_SZ_INFO (0x94FF/0xF029 sel=3)
// gain-selection calibration + CMOS mode0/op5/op6/op26 readout fingerprint.
type DGOFactoryFingerprint struct {
	CapturedAt         string                  `json:"captured_at"`
	ICUVersion         string                  `json:"icu_version"`
	GainSelector       uint8                   `json:"gain_selector"`
	ThresholdBytes     []uint8                 `json:"threshold_bytes_14"`
	SelectedThreshold  uint8                   `json:"selected_threshold_byte"`
	ThresholdsByScale  map[string]uint32       `json:"thresholds_by_scale"`
	MainRows5And6      []SZInfoGainRecord      `json:"main_rows_5_6"`
	SecondaryRow5      []SZInfoGainRecord      `json:"secondary_row_5"`
	SecondaryRow6      []SZInfoGainRecord      `json:"secondary_row_6"`
	CompensationByte   uint8                   `json:"compensation_byte"`
	RepeatIdentical    bool                    `json:"repeat_identical"`
	Slot14PositiveCtrl bool                    `json:"slot14_positive_ctrl_ok"`
	ModeSlots          []SensorSlotFingerprint `json:"mode_slots"`
	SDES0Mode0         SDESRect                `json:"sdes0_mode0"`
	SDES1Mode0         SDESRect                `json:"sdes1_mode0"`
	ActiveRectSmall    SDESRect                `json:"active_rect_small_f13e0"`
	ActiveRectLarge    SDESRect                `json:"active_rect_large_f13e8"`
	Mode0LocalTimingQ0 uint16                  `json:"mode0_reg_0601_0602_q0"`
	Mode0LocalTimingQ1 uint16                  `json:"mode0_reg_0603_0604_q1"`
	Op26Slot0DecodedOK bool                    `json:"op26_slot0_decoded_ok"`
}

func decodeSZGainRec(raw []byte) SZInfoGainRecord {
	if len(raw) < 6 {
		return SZInfoGainRecord{}
	}
	return SZInfoGainRecord{
		PGCWord:          binary.LittleEndian.Uint16(raw[0:2]),
		Byte2:            raw[2],
		DigitalGainField: uint32(raw[3]) | (uint32(raw[4]) << 8) | (uint32(raw[5]) << 16),
	}
}

func readSZInfoChunked(sess transport.Session, b *cmds.Builder, off, size uint32) ([]byte, error) {
	out := make([]byte, 0, size)
	for done := uint32(0); done < size; {
		n := size - done
		if n > 128 {
			n = 128
		}
		res, err := sess.Exec(b.MemRead(0xf029, off+done, n, 3))
		if err != nil {
			return nil, err
		}
		if !DualLayerOK(res) || uint32(len(res.Data)) != n {
			return nil, fmt.Errorf("0xF029(sel=3) @ 0x%x+%d failed: %s len=%d", off+done, n, res.String(), len(res.Data))
		}
		out = append(out, res.Data...)
		done += n
	}
	return out, nil
}

func decodeSPIBurstRegs(blob []byte, lengths []uint16) (firstBurst string, regs map[uint16]uint8, ok bool) {
	regs = make(map[uint16]uint8)
	pos := 0
	for i, ln := range lengths {
		n := int(ln)
		if n < 4 || pos+n > len(blob) || blob[pos] != 0x81 {
			return "", nil, false
		}
		fr := blob[pos : pos+n]
		if i == 0 {
			firstBurst = hex.EncodeToString(fr)
		}
		base := binary.BigEndian.Uint16(fr[1:3])
		for k := 3; k < n; k++ {
			regs[base+uint16(k-3)] = fr[k]
		}
		pos += n
	}
	return firstBurst, regs, true
}

func parseLengthVec(raw []byte) []uint16 {
	var lens []uint16
	for i := 0; i+2 <= len(raw); i += 2 {
		v := binary.LittleEndian.Uint16(raw[i : i+2])
		if v == 0 {
			break
		}
		lens = append(lens, v)
	}
	return lens
}

// CaptureDGOFactoryFingerprint reads Z8 v3.12's live body-calibrated conversion-gain
// tables and CMOS op5/op6/op26 readout fingerprint strictly read-only via 0x94FF/0xF029(sel=3).
func CaptureDGOFactoryFingerprint(sess transport.Session, b *cmds.Builder) (*DGOFactoryFingerprint, error) {
	vres, err := sess.Exec(b.VersionRecord(4))
	if err != nil {
		return nil, err
	}
	icuVer := ""
	if vres.OK {
		icuVer = cmds.DecodeVersionRecord(vres.Data)
	}
	fp := &DGOFactoryFingerprint{
		CapturedAt:        time.Now().UTC().Format(time.RFC3339),
		ICUVersion:        icuVer,
		ThresholdsByScale: map[string]uint32{},
	}

	readGainSet := func() ([]byte, error) {
		var all []byte
		for _, q := range [][2]uint32{
			{0xe4450, 1},         // gain_selector
			{0xe3990, 28},        // gain_thresholds (14 x 2B)
			{0xe39b0 + 5*16, 32}, // main rows 5 & 6
			{0xe40b0 + 5*48, 12}, // secondary row 5 (first 2 subrecords)
			{0xe40b0 + 6*48, 12}, // secondary row 6 (first 2 subrecords)
			{0xe4750, 1},         // compensation byte
		} {
			d, err := readSZInfoChunked(sess, b, q[0], q[1])
			if err != nil {
				return nil, err
			}
			all = append(all, d...)
		}
		return all, nil
	}

	g1, err := readGainSet()
	if err != nil {
		return nil, fmt.Errorf("read body gain cal pass 1: %w", err)
	}
	g2, err := readGainSet()
	if err != nil {
		return nil, fmt.Errorf("read body gain cal pass 2: %w", err)
	}
	fp.RepeatIdentical = bytes.Equal(g1, g2)
	fp.GainSelector = g1[0]
	for i := 0; i < 14; i++ {
		fp.ThresholdBytes = append(fp.ThresholdBytes, g1[1+i*2])
	}
	if fp.GainSelector >= 1 && int(fp.GainSelector) <= len(fp.ThresholdBytes) {
		fp.SelectedThreshold = fp.ThresholdBytes[fp.GainSelector-1]
		for _, scale := range []uint32{64, 96, 192, 384} {
			fp.ThresholdsByScale[fmt.Sprintf("scale_%d", scale)] = (uint32(fp.SelectedThreshold) * scale) / 6
		}
	}
	rows56 := g1[29 : 29+32]
	fp.MainRows5And6 = []SZInfoGainRecord{decodeSZGainRec(rows56[0:16]), decodeSZGainRec(rows56[16:32])}
	sec5 := g1[61 : 61+12]
	sec6 := g1[73 : 73+12]
	fp.SecondaryRow5 = []SZInfoGainRecord{decodeSZGainRec(sec5[0:6]), decodeSZGainRec(sec5[6:12])}
	fp.SecondaryRow6 = []SZInfoGainRecord{decodeSZGainRec(sec6[0:6]), decodeSZGainRec(sec6[6:12])}
	fp.CompensationByte = g1[85]

	// Read op5/op6 burst length vector (0xE79D0, 256B) and key slots (0, 1, 14, gap15, gap16, op6:0)
	lenRaw, err := readSZInfoChunked(sess, b, 0xe79d0, 0x100)
	if err != nil {
		return nil, fmt.Errorf("read op5/op6 lengths: %w", err)
	}
	lens := parseLengthVec(lenRaw)
	const stride = uint32(0x1b0)
	const mainBase = uint32(0xe5810)
	const altBase = uint32(0xe74c0)
	ctrl14, _ := hex.DecodeString("81000134008100120800")
	slotDefs := []struct {
		name  string
		off   uint32
		isGap bool
	}{
		{"op5:slot14", mainBase + 14*stride, false},
		{"op5:slot0", mainBase, false},
		{"op5:slot1", mainBase + stride, false},
		{"op6:slot0", altBase, false},
		{"op5:gap15", mainBase + 15*stride, true},
		{"op5:gap16", mainBase + 16*stride, true},
	}
	for _, sd := range slotDefs {
		raw, err := readSZInfoChunked(sess, b, sd.off, stride)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", sd.name, err)
		}
		nz := 0
		for _, bb := range raw {
			if bb != 0 {
				nz++
			}
		}
		if sd.name == "op5:slot14" {
			fp.Slot14PositiveCtrl = bytes.HasPrefix(raw, ctrl14)
		}
		entry := SensorSlotFingerprint{
			Name:            sd.name,
			RecordOffsetHex: fmt.Sprintf("0x%x", sd.off),
			BytesRead:       len(raw),
			NonZeroBytes:    nz,
			First10BytesHex: hex.EncodeToString(raw[:10]),
		}
		if sd.isGap {
			entry.AllZero = nz == 0
		} else if len(lens) > 0 {
			if fb, regs, ok := decodeSPIBurstRegs(raw, lens); ok {
				entry.FirstBurstHex = fb
				sel := make(map[string]uint8)
				for _, addr := range []uint16{0x0001, 0x0002, 0x0012, 0x0039, 0x005d, 0x005e, 0x1e10} {
					if v, exists := regs[addr]; exists {
						sel[fmt.Sprintf("0x%04x", addr)] = v
					}
				}
				entry.SelectedRegisters = sel
			}
		}
		fp.ModeSlots = append(fp.ModeSlots, entry)
	}

	// Read Mode 0 SDES0/SDES1 receiver geometry + SZ_Info active rectangles + op0x26 local timing Q words (0x0601..0604)
	if w0, err := readSZInfoChunked(sess, b, 0x0dca, 2); err == nil {
		if h0, err := readSZInfoChunked(sess, b, 0x0dd0, 2); err == nil {
			fp.SDES0Mode0 = SDESRect{Width: binary.LittleEndian.Uint16(w0), Height: binary.LittleEndian.Uint16(h0)}
		}
	}
	if w1, err := readSZInfoChunked(sess, b, 0x1dc8, 2); err == nil {
		if h1, err := readSZInfoChunked(sess, b, 0x1dce, 2); err == nil {
			fp.SDES1Mode0 = SDESRect{Width: binary.LittleEndian.Uint16(w1), Height: binary.LittleEndian.Uint16(h1)}
		}
	}
	if rects, err := readSZInfoChunked(sess, b, 0xf13e0, 16); err == nil {
		fp.ActiveRectSmall = SDESRect{
			X: binary.LittleEndian.Uint16(rects[0:2]), Width: binary.LittleEndian.Uint16(rects[2:4]),
			Y: binary.LittleEndian.Uint16(rects[4:6]), Height: binary.LittleEndian.Uint16(rects[6:8]),
		}
		fp.ActiveRectLarge = SDESRect{
			X: binary.LittleEndian.Uint16(rects[8:10]), Width: binary.LittleEndian.Uint16(rects[10:12]),
			Y: binary.LittleEndian.Uint16(rects[12:14]), Height: binary.LittleEndian.Uint16(rects[14:16]),
		}
	}
	if op26LensRaw, err := readSZInfoChunked(sess, b, 0xeef40, 0x100); err == nil {
		op26Lens := parseLengthVec(op26LensRaw)
		if len(op26Lens) > 0 {
			if op26Slot0, err := readSZInfoChunked(sess, b, 0xed140, 0x200); err == nil {
				if _, regs, ok := decodeSPIBurstRegs(op26Slot0, op26Lens); ok {
					fp.Op26Slot0DecodedOK = true
					fp.Mode0LocalTimingQ0 = uint16(regs[0x0601]) | (uint16(regs[0x0602]) << 8)
					fp.Mode0LocalTimingQ1 = uint16(regs[0x0603]) | (uint16(regs[0x0604]) << 8)
				}
			}
		}
	}
	return fp, nil
}

// CrossModelDGOProfile documents why DGO probe strategies cannot be copy-pasted
// across different cameras/sensors, grounded in static + Unicorn cross-model audits.
type CrossModelDGOProfile struct {
	Camera           string `json:"camera"`
	Sensor           string `json:"sensor"`
	Architecture     string `json:"architecture"`
	KeyRegisters     string `json:"key_registers"`
	TransferToZ8Rule string `json:"transfer_to_z8_rule"`
}

// CrossModelDGOMatrix returns the verified multi-camera DGO comparison table.
func CrossModelDGOMatrix() []CrossModelDGOProfile {
	return []CrossModelDGOProfile{
		{
			Camera:           "Panasonic S1M2 (fw 1.50)",
			Sensor:           "IMX820-class partially stacked (24.1 MP)",
			Architecture:     "Single-stream on-chip 14-bit DGO (drive 23 / IMS 3); HMAX 1050->2488 (2.37x); normal CG & B-group=0",
			KeyRegisters:     "0x0001:00->19, 0x005E:00->03, 0x852B:0->1, 0x8DC1 thresholds, 0x8D21 knee pairs, 643 regs in 0x9000..0x9FFF",
			TransferToZ8Rule: "DO NOT COPY registers (only 2/766 overlap; 0x0065..68 is sync on S1M2 vs dual PGA on Z8). Transfer only single-stream physical proof criteria.",
		},
		{
			Camera:           "Sony a7R VI (fw 1.02)",
			Sensor:           "IMX01D (66.45 MP, 72 modes / 8 DualGain)",
			Architecture:     "Single-stream on-chip DualGain (16/14b desc, 0..18dB cap); forces MCONV_HI=0; H stretches 1.9x..2.58x (+1.3..1.6 EV DR)",
			KeyRegisters:     "0x00E2 (Mconv bit1/3 forced 0), 0x5206..5208 (19b coeff), 0x521A (3b idx), boot 0x5618..561B=01 00 4A 3D",
			TransferToZ8Rule: "DO NOT COPY registers (0/392 Z8 program matches). Transfer detection sequence: mode gate + normal HCG cleared + discrete coeff + H-time stretch.",
		},
		{
			Camera:           "Sony a7 V (fw 2.00)",
			Sensor:           "IMX910 (33 MP stills DualGain 8000->8100 / 8400->8500)",
			Architecture:     "Single-stream stills DualGain (16/14b desc); forces MCONV_HI=0; H 972->2998 (3.084x); 832 preset fields (1888+44B)",
			KeyRegisters:     "Long mode-switch packet 1888+44B (772 changed payload bytes); counterexample 8480 has identical B-table H=2998 without DGO",
			TransferToZ8Rule: "DO NOT rely on H-time alone. Cross-audit isolated Z8's sole surviving local timing word across A1+A2 rewrites: 0x0603/0604 (823->848/448).",
		},
		{
			Camera:           "Sony a1 / a1 II (fw 4.00)",
			Sensor:           "IMX610 (50.1 MP stacked, delta=0 bottom logic die twin of IMX609)",
			Architecture:     "Single 8-Lane SLVS-EC time-mux; 4 companion modes (A001/A201) are 6:1 (1440x960/12b vs 8640x5760/14b); Mconv +13.82dB (4.91x)",
			KeyRegisters:     "100% delta=0 core RTL with IMX609: 0x000C SDO, 0x004D..55 SHS/SVR, 0x0065..68 PGA, 0x007C..7F SPL, 0x0084 bit0/1 CG",
			TransferToZ8Rule: "RTL register map transfers directly (delta=0), but readout ratio differs (6:1 time-mux vs Z8 3:1 dual 8+8-Lane); a1 II menu DGO strings are unreferenced.",
		},
		{
			Camera:           "Nikon Z8 (fw 3.12)",
			Sensor:           "IMX609AQJ (45.7 MP stacked, 8+8-Lane dual SLVS-EC)",
			Architecture:     "Track A: Mode 0 dual-stream 3:1 (SDES0 8280x5520/14b + SDES1 2760x1840/12b -> LvRaw 2880x1874), FDG +15.85dB (6.20x). Track B: single-stream 0x0603/0604.",
			KeyRegisters:     "0x0084 bit0/1 (Pri/Sec CG), two-writer op9(SH) + op10(APP_LIVE/APP_SAVED); schedules (96,492/736) or equiv-frac (192,1407 vs 64,469); op26 0x0601/0603 (292/823)",
			TransferToZ8Rule: "Require physical pixel proof: paired LvRaw+NEF 3x3 polyphase shot covariance + clipped-patch challenge + optical timing (never MakerNote 0x0096 or software ISO).",
		},
	}
}
