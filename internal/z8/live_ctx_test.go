// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

func TestLiveCtxAll18TLVsRoundTripAndCRCReject(t *testing.T) {
	le := binary.LittleEndian

	// 0x0001 DIAG_V1_V4 (512 B)
	diag := make([]byte, 512)
	le.PutUint32(diag[0x00:], NKNModDiagMagic)
	le.PutUint32(diag[0x04:], 1)
	le.PutUint32(diag[0x08:], 9)
	le.PutUint32(diag[0x1C:], uint32('A'))
	le.PutUint32(diag[0x4C:], NKNModReadyToken)
	le.PutUint32(diag[0x74:], 4200)
	le.PutUint32(diag[0x80:], nknDiagV2Magic)
	le.PutUint32(diag[0x80+0x0C:], 45) // active_patches
	le.PutUint32(diag[0x100:], nknDiagV3Magic)
	defocusQ8 := int32(-2560) // -10.0um
	le.PutUint32(diag[0x100+0x48:], uint32(defocusQ8))
	le.PutUint32(diag[0x180:], nknDiagV4Magic)
	copy(diag[0x180+0x50:], []byte("261214F"))

	// 0x0002 HOOK_CTL (0x1C8 B)
	hctl := make([]byte, 0x1C8)
	le.PutUint32(hctl[0x00:], nknHookCtlMagic)
	le.PutUint32(hctl[0x20:], 4)  // CH 30fps
	le.PutUint32(hctl[0x28:], 33) // 33ms
	le.PutUint32(hctl[0x48:], 1)  // OG active mask
	le.PutUint32(hctl[0x1AC:], 0x1C0)

	// 0x0003 EXT_CTL (0x1E8 + 16*16 = 0x2E8 B) with ch_ring[16] @ +0x1E8
	ectl := make([]byte, extCtlCHRingOff+16*16)
	le.PutUint32(ectl[0x00:], nknExtCtlMagic)
	le.PutUint32(ectl[0x98:], 33333)
	le.PutUint32(ectl[0xA4:], 8342)
	le.PutUint32(ectl[0x1D8:], 33)
	le.PutUint32(ectl[0x1DC:], 2)
	// Populate ch_ring[0]
	le.PutUint32(ectl[extCtlCHRingOff+0:], (33<<16)|3)
	le.PutUint32(ectl[extCtlCHRingOff+4:], 41670)
	vdAcc := int32(-120)
	le.PutUint32(ectl[extCtlCHRingOff+8:], uint32(vdAcc))
	le.PutUint32(ectl[extCtlCHRingOff+12:], 0x03)

	// 0x0004 CMOS_CTL (0x3B8 B)
	cctl := make([]byte, 0x3B8)
	le.PutUint32(cctl[0x00:], nknCMOSCtlMagic)
	le.PutUint32(cctl[0x04:], 2) // BHEQ
	le.PutUint32(cctl[0x28:], 17)
	le.PutUint32(cctl[0x358:], 0x1100)
	le.PutUint32(cctl[0x3B4:], 17)

	// 0x0005 NKNMOD_STATE (hook_ctl + root fields = 0x2C0 B)
	mstate := make([]byte, 0x2C0)
	copy(mstate, hctl)
	le.PutUint32(mstate[0x1C8:], 1)    // initialized
	le.PutUint32(mstate[0x2A8:], 4200) // loop_ticks

	// 0x0006 PROBE_MBOX (256 B)
	mbox := EncodeProbeMailboxHeader(ProbeMailboxHeader{
		Magic:       NKNProbeMboxMagic,
		ABIVersion:  NKNProbeABIVersion,
		MboxSize:    NKNProbeMboxSize,
		OvlActiveID: NKNOvlIDProbe,
		OvlState:    NKNPrbStProbeLoaded | NKNPrbStPTPExtOn,
		FWHeartbeat: 999,
		NKDLBootGen: 8,
	})

	// 0x0007 NKDL_RING with all new 0x15..0x1B events!
	var nkdlStream []byte
	emit := func(id uint8, dt, a0, a1 uint64) {
		nkdlStream = append(nkdlStream, id)
		nkdlStream = AppendULEB128(nkdlStream, dt)
		nkdlStream = AppendULEB128(nkdlStream, a0)
		nkdlStream = AppendULEB128(nkdlStream, a1)
	}
	emit(NKDLEvtCMOSSlvsAbort, 0, 0x10, 5000)
	emit(NKDLEvtCHShot, 33, (33<<16)|4, (33340&0xFFFFF)|(1<<20)|(1<<21)|(uint64(1020)<<22))
	emit(NKDLEvtOGTrans, 10, 1|(4<<4)|(2<<8)|(30<<16)|(4<<24), 1|(1<<8)|(1<<12)|(2<<16))
	emit(NKDLEvtBHEQWB, 5, 2|(3<<4)|(1<<8)|(1<<12), 0x1000|(0x1200<<16))
	emit(NKDLEvtHWErr, 10, 4, 0xdead0001)
	emit(NKDLEvtMemDump, 50, (2<<16)|17, 81920)
	emit(NKDLEvtSDRHEIF, 5, 3|(1<<8), 42)
	nkdlRaw := make([]byte, int(NKDLHdrSize)+len(nkdlStream))
	copy(nkdlRaw[:NKDLHdrSize], EncodeNKDLHeader(NKDLHeader{
		BootGen:  8,
		DataSize: NKDLDataSize,
		WrOff:    uint32(len(nkdlStream)),
		TailMs:   1000,
		LastMs:   1113,
		EvtTotal: 7,
		TickKHz:  24000,
	}))
	copy(nkdlRaw[NKDLHdrSize:], nkdlStream)

	// 0x0008 NKCR_RING
	nkcrRaw := EncodeCrashRing(CrashRingHeader{
		Capacity: NKCRDefaultCap, WrSeq: 1, TickKHz: 24000,
		LastELR: 0x412A4100, LastESR: 0x96000004, LastFAR: 0x15487640,
	}, []CrashRecord{{
		SlotIndex: 0, Seq: 1, CPU: 1, BootGen: 8,
		ELR: 0x412A4100, ESR: 0x96000004, FAR: 0x15487640,
	}})

	// 0x0009 RTOS_GLOBALS (all 15 named subblocks)
	var rtosBuf []byte
	swData := make([]byte, 16)
	le.PutUint32(swData[0:], 0x80000200) // MAIN_ON + S1
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a0320169c, NKLCRTOSSwitchState, 0, swData)...)
	bsData := make([]byte, 0x40)
	le.PutUint32(bsData[0:], 2) // run
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a03417b40, NKLCRTOSBootShutdown, 0, bsData)...)
	relData := make([]byte, 0x90)
	le.PutUint32(relData[0x68:], 12) // shots_started
	le.PutUint32(relData[0x84:], 33) // cur_ms
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a03bd0600, NKLCRTOSReleaseFSM, 0, relData)...)
	lvData := make([]byte, 4)
	le.PutUint32(lvData[0:], 8342)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a03e1c06c, NKLCRTOSLVTiming, 0, lvData)...)
	ctxData := make([]byte, SensorCtxSize)
	le.PutUint32(ctxData[0x00:], 12)
	le.PutUint16(ctxData[0xF6:], 808)
	le.PutUint16(ctxData[0xEA:], 988)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(SensorCtxVA, NKLCRTOSSensorCtx, 0, ctxData)...)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(SensorShadowVA, NKLCRTOSSensorSH, 0, ctxData)...)
	reg84Data := make([]byte, 16)
	reg84Data[0x0E] = 0x03
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a04970000, NKLCRTOSReg0084Blk, 0, reg84Data)...)
	appData := make([]byte, 0x40)
	le.PutUint32(appData[0x08:], 100)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(AppLiveVA, NKLCRTOSAppReq, 0, appData)...)
	ptrData := make([]byte, 16)
	le.PutUint64(ptrData[0:], 0x0a11000000)
	le.PutUint64(ptrData[8:], 0x0a12000000)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a04000000, NKLCRTOSVideoCapstPtrs, 0, ptrData)...)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a03bc433e, NKLCRTOSCapstGlobal, 0, make([]byte, 16))...)
	lvRing := make([]byte, LvRawSlotStride*2)
	le.PutUint64(lvRing[0:], 0x0a20000000)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(LvRawSlotsVA, NKLCRTOSLvRawRing, 0, lvRing)...)
	lvMeta := make([]byte, 12)
	le.PutUint32(lvMeta[0:], 24)
	le.PutUint64(lvMeta[4:], 0x0a21000000)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(LvRawTypedLenVA, NKLCRTOSLvRawMeta, 0, lvMeta)...)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a04822b00, NKLCRTOSMediaSlots, 0, make([]byte, 16))...)
	mPtr := make([]byte, 8)
	le.PutUint64(mPtr[0:], 0x0a04822b00)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a04822af8, NKLCRTOSMediaSlotsPtr, 0, mPtr)...)
	excData := make([]byte, 32)
	le.PutUint64(excData[0:], 0x0e10121100)
	rtosBuf = append(rtosBuf, EncodeNKLCMemBlock(0x0a04b6bf40, NKLCRTOSExcMMU, 0, excData)...)

	// 0x000A PPCSLV with healthy SRO DMA bank 2 @ +0x60 = 0x04000400
	ppcslv := make([]byte, 0x80)
	le.PutUint32(ppcslv[0x60:], ppcslvBank2Word)

	// 0x000B DEREF_VIDEO_REQ
	vreq := make([]byte, 0x3B0)
	le.PutUint32(vreq[0x00:], 1)
	le.PutUint32(vreq[0x04:], 0)
	le.PutUint32(vreq[0x0C:], 0)
	le.PutUint32(vreq[0x388:], 4) // FX
	le.PutUint32(vreq[0x38C:], 7)
	le.PutUint32(vreq[0x390:], 30)
	le.PutUint32(vreq[0x398:], 1) // High
	le.PutUint32(vreq[0x3A0:], 4) // N-RAW

	// 0x000C DEREF_CAPST_DESC
	cdesc := make([]byte, 0x7A0)
	le.PutUint64(cdesc[0x790:], 0x0a13550000)

	// 0x000D DEREF_CAPST_META
	cmeta := make([]byte, 0x310)
	le.PutUint32(cmeta[0x2FC:], 0x00000002)

	// 0x000E DEREF_SZ_INFO
	szRaw := make([]byte, 32)
	le.PutUint32(szRaw[0:], 0x5A53494E)

	// 0x000F MMIO_DISP1 (subblocks covering DIRECT + ZORDER + GRCH0 + GRCH1)
	var disp1Buf []byte
	dirBlk := make([]byte, 0x810)
	le.PutUint32(dirBlk[0x100:], 3)           // DIRECT_CTRL
	le.PutUint32(dirBlk[0x200:], 4)           // DIRECT_FMT NV12
	le.PutUint32(dirBlk[0x800:], (664<<16)|1008) // DIRECT_RESIZER_DST
	disp1Buf = append(disp1Buf, EncodeNKLCMemBlock(0x15484000, 1, 0, dirBlk)...)
	zordBlk := make([]byte, 4)
	le.PutUint32(zordBlk[0:], 0x00002310)
	disp1Buf = append(disp1Buf, EncodeNKLCMemBlock(0x15485480, 2, 0, zordBlk)...)
	g0Blk := make([]byte, 0x650)
	le.PutUint32(g0Blk[0x110:], 1)
	le.PutUint32(g0Blk[0x640:], 0x0F)
	disp1Buf = append(disp1Buf, EncodeNKLCMemBlock(0x15486000, 3, 0, g0Blk)...)
	g1Blk := make([]byte, 0x8B0)
	le.PutUint32(g1Blk[0x110:], 1)
	le.PutUint32(g1Blk[0x200:], 0x05030027)
	le.PutUint32(g1Blk[0x204:], (664<<16)|1008)
	le.PutUint32(g1Blk[0x640:], 0x1C3)
	disp1Buf = append(disp1Buf, EncodeNKLCMemBlock(0x15487000, 4, 0, g1Blk)...)

	// 0x0010 MMIO_SENSOR_ISP (subblock with SLVS0_ERR1 non-zero)
	var sensBuf []byte
	slvsBlk := make([]byte, 0x130)
	le.PutUint32(slvsBlk[0x108:], 1)
	le.PutUint32(slvsBlk[0x110:], 0x00000040) // SLVS0_ERR1 non-zero
	sensBuf = append(sensBuf, EncodeNKLCMemBlock(0x15085000, 1, 0, slvsBlk)...)

	// 0x0011 MIPU_SHADOWS
	mipuRaw := make([]byte, 64)
	le.PutUint32(mipuRaw[0:], 0x12345678)

	// 0x0012 TTBR0_MAP
	ptwRaw := EncodePTWalk(&PTWalkReport{
		Header: PTWalkHeader{TTBR0EL1: 0x0a04b8c000, SCTLREL1: 0x1005, PTPages: 4, LeafCount: 64},
		Regions: []PTWalkRegion{
			{VAStart: 0x0040000000, Size: 0x08000000, PAStart: 0x0040000000, MAIRAttr: 0xFF, MinLvl: 2, MaxLvl: 2, Flags: PTWFlagExec | PTWFlagPTPDeny},
		},
	})

	sections := []NKLCRawSection{
		{Tag: NKLCTagDiagV1V4, SrcVA: NKNModDiagVA, Data: diag},
		{Tag: NKLCTagHookCtl, SrcVA: 0x0e0ff70000, Data: hctl},
		{Tag: NKLCTagExtCtl, SrcVA: 0x0e0ff8e000, Data: ectl},
		{Tag: NKLCTagCMOSCtl, SrcVA: 0x0e0ff8f000, Data: cctl},
		{Tag: NKLCTagNKNModState, SrcVA: 0x0e0ff70000, Data: mstate},
		{Tag: NKLCTagProbeMbox, SrcVA: NKNProbeMboxVA, Data: mbox},
		{Tag: NKLCTagNKDLRing, SrcVA: NKDLVA, Data: nkdlRaw},
		{Tag: NKLCTagNKCRRing, SrcVA: NKCRVA, Data: nkcrRaw},
		{Tag: NKLCTagRTOSGlobals, Flags: NKLCTLVFlagSubblocks, SrcVA: 0, Data: rtosBuf},
		{Tag: NKLCTagPPCSLV, SrcVA: 0x0a02f23800, Data: ppcslv},
		{Tag: NKLCTagDerefVideoReq, SrcVA: 0x0a11000000, Data: vreq},
		{Tag: NKLCTagDerefCapstDesc, SrcVA: 0x0a12000000, Data: cdesc},
		{Tag: NKLCTagDerefCapstMeta, SrcVA: 0x0a13550000, Data: cmeta},
		{Tag: NKLCTagDerefSZInfo, SrcVA: 0x0a155d78c0, Data: szRaw},
		{Tag: NKLCTagMMIODisp1, Flags: NKLCTLVFlagSubblocks | NKLCTLVFlagMMIO32, SrcVA: 0x15484000, Data: disp1Buf},
		{Tag: NKLCTagMMIOSensorISP, Flags: NKLCTLVFlagSubblocks | NKLCTLVFlagMMIO32, SrcVA: 0x15085000, Data: sensBuf},
		{Tag: NKLCTagMIPUShadows, SrcVA: 0x00409f1000, Data: mipuRaw},
		{Tag: NKLCTagTTBR0Map, SrcVA: 0x0a04b8c000, Data: ptwRaw},
	}

	blob := EncodeLiveCtx(NKLCHeader{
		CNTPCT:   123456789,
		CNTFRQHz: 24000000,
		UptimeMs: 5144,
		Flags:    NKLCFlagFromProbe | NKLCFlagMMUOn | NKLCFlagHasPTWalk,
		PresetID: 2,
		ModCRC32: 0xa1ed0ea2,
		RTCEpoch: 1797200000,
		BuildTag: "261214F",
	}, sections)

	// 1. Round-trip decode verifies CRC and all 18 TLVs!
	rep, err := DecodeLiveCtx(blob)
	if err != nil {
		t.Fatalf("DecodeLiveCtx: %v", err)
	}
	if !rep.CRCValid || len(rep.Sections) != 18 || rep.Header.BuildTag != "261214F" {
		t.Fatalf("header/sections mismatch: crc=%v secs=%d hdr=%+v", rep.CRCValid, len(rep.Sections), rep.Header)
	}
	if len(rep.Sections[8].SubBlocks) != 15 {
		t.Fatalf("RTOS_GLOBALS subblock count=%d want 15", len(rep.Sections[8].SubBlocks))
	}

	// Render full report and verify key decoded symbols across all 18 TLVs.
	var buf bytes.Buffer
	PrintLiveCtx(&buf, rep, LiveCtxPrintOpts{})
	out := buf.String()
	for _, want := range []string{
		"NKLC v1", "261214F", "FROM_PROBE|MMU_ON|HAS_PT_WALK",
		"DIAG_V1_V4", "HOOK_CTL", "EXT_CTL", "ch_ring[ 0]", "CMOS_CTL", "NKNMOD_STATE", "PROBE_MBOX",
		"NKDL_RING", "CMOS_SLVS_ABORT", "CH_SHOT", "OG_TRANS", "BHEQ_WB", "HW_ERR", "CAPST_STALL", "MEM_DUMP", "DUMP0017", "SDR_HEIF",
		"NKCR_RING", "RTOS_GLOBALS", "SWITCH_STATE", "BOOT_SHUTDOWN", "RELEASE_FSM", "LV_TIMING",
		"SENSOR_CTX", "SENSOR_SH", "REG0084_BLK", "APP_REQ", "VIDEO_CAPST_PTRS", "CAPST_GLOBAL",
		"LVRAW_RING", "LVRAW_META", "MEDIA_SLOTS", "MEDIA_SLOTS_PTR", "EXC_MMU",
		"PPCSLV", "0x04000400", "SRO_DMA_BANK",
		"DEREF_VIDEO_REQ", "area(+0x388)=4(FX)", "codec(+0x3A0)=4(N-RAW)",
		"DEREF_CAPST_DESC", "0x0000000a13550000",
		"DEREF_CAPST_META", "shoot_param[+0x2FC]=0x00000002",
		"DEREF_SZ_INFO",
		"MMIO_DISP1", "DIRECT_CTRL", "DIRECT_RESIZER_DST", "GRCH0_ARM", "GRCH1_REG_ENABLE", "1008x664",
		"MMIO_SENSOR_ISP", "SLVS0_ERR1", "NONZERO_ERR",
		"MIPU_SHADOWS",
		"TTBR0_MAP", "DENY(R3)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("PrintLiveCtx missing %q", want)
		}
	}

	// 2. Section filter isolates a single TLV cleanly.
	var secBuf bytes.Buffer
	PrintLiveCtx(&secBuf, rep, LiveCtxPrintOpts{SectionFilter: "PPCSLV"})
	if !strings.Contains(secBuf.String(), "0x04000400") || strings.Contains(secBuf.String(), "TTBR0_MAP") {
		t.Fatalf("--section PPCSLV filter failed:\n%s", secBuf.String())
	}

	// 3. Bad CRC-32 MUST be rejected!
	badCRC := append([]byte(nil), blob...)
	badCRC[len(badCRC)-1] ^= 0x01
	if _, err := DecodeLiveCtx(badCRC); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected CRC-32 mismatch error, got %v", err)
	}

	// 4. Bad magic MUST be rejected!
	badMagic := append([]byte(nil), blob...)
	badMagic[0] ^= 0xFF
	if _, err := DecodeLiveCtx(badMagic); err == nil {
		t.Fatal("expected bad magic error")
	}
}

// TestLiveCtxFirmwareExactLayout mirrors mod_mmu_util.h byte-for-byte:
//   - 0x0008 NKCR_RING: 64 B header-only payload when wr_seq == 0
//   - 0x0009 RTOS_GLOBALS: 16 subblocks using 0x0E_xxxx_xxxx RW alias VAs
//   - 0x000A PPCSLV: 3 subblocks (PPCSLV + SRO_CB0 + SRO_CB1) with NKLC_SF_SUBBLOCKS
//   - 0x000E DEREF_SZ_INFO: 5 named subblocks
//   - 0x0011 MIPU_SHADOWS: 3 named subblocks (MIPU_DESC + STILL_SH + LV_SH)
//   - nklc_mem_blk_t.status enum (NKLC_BLK_OK/UNMAPPED/FAULTED/SKIPPED)
func TestLiveCtxFirmwareExactLayout(t *testing.T) {
	le := binary.LittleEndian

	// Compact 64 B zero-crash NKCR header (capacity=8, wr_seq=0) matching mod_mmu_util.h nklc_emit_nkcr()
	nkcrZero := make([]byte, NKCRHdrSize)
	le.PutUint32(nkcrZero[0x00:], NKCRMagic)
	le.PutUint16(nkcrZero[0x04:], NKCRVersion)
	le.PutUint16(nkcrZero[0x06:], uint16(NKCRHdrSize))
	le.PutUint32(nkcrZero[0x08:], NKCRRecSize)
	le.PutUint32(nkcrZero[0x0C:], NKCRDefaultCap)
	le.PutUint32(nkcrZero[0x10:], 0) // wr_seq == 0
	le.PutUint32(nkcrZero[0x14:], 24000)

	// 0x0009 RTOS_GLOBALS (16 subblocks via 0x0E alias)
	var rtos []byte
	sw := make([]byte, 256)
	le.PutUint32(sw[0:], 0x00000200)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E0320169C, 1, NKLCBlkOK, sw)...)
	bs := make([]byte, 128)
	le.PutUint32(bs[0:], 3) // bs_state == 3 triggers alert
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E03417B40, 2, NKLCBlkOK, bs)...)
	rel := make([]byte, 256)
	le.PutUint32(rel[0x68:], 7)
	le.PutUint32(rel[0x84:], 33)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E03BD0600, 3, NKLCBlkOK, rel)...)
	lvt := make([]byte, 128)
	le.PutUint32(lvt[0x6C:], 8341)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E03E1C000, 4, NKLCBlkOK, lvt)...)
	ctx := make([]byte, 424)
	le.PutUint32(ctx[0:], 9)
	le.PutUint16(ctx[0xF6:], 720)
	le.PutUint16(ctx[0xEA:], 1000)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E029BDCE8, 5, NKLCBlkOK, ctx)...)
	sh := make([]byte, 1024)
	copy(sh, ctx)
	le.PutUint32(sh[0x1B0:], 2)        // 0x0E0496F428 vd_phase
	le.PutUint64(sh[0x1B8:], 12345)    // 0x0E0496F430 ram_vd_cnt
	sh[0x3B4] = 1                      // 0x0E0496F62C dual_stream
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E0496F278, 6, NKLCBlkOK, sh)...)
	r84 := make([]byte, 64)
	r84[0x0E] = 0x02
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E04970000, 7, NKLCBlkOK, r84)...)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E03BBB590, 8, NKLCBlkOK, make([]byte, 128))...)
	vcp := make([]byte, 128)
	le.PutUint64(vcp[0x18:], 0x0A11223344) // vreq_ptr @ 0x0E03BC21D8
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E03BC21C0, 9, NKLCBlkOK, vcp)...)
	cg := make([]byte, 256)
	le.PutUint16(cg[0x3E:], 0x0001)        // busy_433e
	le.PutUint64(cg[0x50:], 0x0A55667788)  // capst_desc_ptr
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E03BC4300, 10, NKLCBlkOK, cg)...)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E03B84B38, 11, NKLCBlkOK, make([]byte, 256))...)
	lvm := make([]byte, 256)
	le.PutUint32(lvm[0x64:], 42)           // typed_len @ 0x0E047DA664
	le.PutUint64(lvm[0x68:], 0x0A33000000) // backing_ptr
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E047DA600, 12, NKLCBlkOK, lvm)...)
	ms := make([]byte, 128)
	le.PutUint32(ms[0x08:], 1)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E048225B0, 13, NKLCBlkOK, ms)...)
	msp := make([]byte, 64)
	le.PutUint64(msp[0x08:], 0x0A04822B00)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E04822AF0, 14, NKLCBlkOK, msp)...)
	ttAnchor := make([]byte, 64)
	le.PutUint64(ttAnchor[0:], 0x0A04B8C000)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E02800180, 15, NKLCBlkOK, ttAnchor)...)
	excH := make([]byte, 64)
	le.PutUint64(excH[0:], 0x0E10121100)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E04B6BF40, 16, NKLCBlkOK, excH)...)

	// 0x000A PPCSLV as 3 subblocks (PPCSLV + SRO_CB0 + SRO_CB1)
	var ppcSub []byte
	p0 := make([]byte, 256)
	le.PutUint32(p0[0x60:], ppcslvBank2Word)
	ppcSub = append(ppcSub, EncodeNKLCMemBlock(0x0E02F23800, 1, NKLCBlkOK, p0)...)
	ppcSub = append(ppcSub, EncodeNKLCMemBlock(0x0E02F21780, 2, NKLCBlkOK, make([]byte, 256))...)
	ppcSub = append(ppcSub, EncodeNKLCMemBlock(0x0E047CAE40, 3, NKLCBlkUnmapped, nil)...)

	// 0x000E DEREF_SZ_INFO (5 subblocks)
	var szSub []byte
	for i := uint16(1); i <= 5; i++ {
		szSub = append(szSub, EncodeNKLCMemBlock(0x0A155D78C0+uint64(i)*0x100, i, NKLCBlkOK, make([]byte, 16))...)
	}

	// 0x0011 MIPU_SHADOWS (3 subblocks: MIPU_DESC + STILL_SH + LV_SH)
	var mipuSub []byte
	mdesc := make([]byte, 0x60)
	le.PutUint64(mdesc[0x38:], 0x0A19000000)
	le.PutUint64(mdesc[0x50:], 0x0A19100000)
	mipuSub = append(mipuSub, EncodeNKLCMemBlock(0x0E028086A8, 1, NKLCBlkOK, mdesc)...)
	mipuSub = append(mipuSub, EncodeNKLCMemBlock(0x0A19000000, 2, NKLCBlkOK, make([]byte, 64))...)
	mipuSub = append(mipuSub, EncodeNKLCMemBlock(0x0A19100000, 3, NKLCBlkSkipped, nil)...)

	blob := EncodeLiveCtx(NKLCHeader{
		Flags:    NKLCFlagFromProbe | NKLCFlagMMUOn | NKLCFlagBS3SkipMMIO,
		PresetID: 0x0100,
		BuildTag: "261214F",
	}, []NKLCRawSection{
		{Tag: NKLCTagNKCRRing, SrcVA: NKCRVA, Data: nkcrZero},
		{Tag: NKLCTagRTOSGlobals, Flags: NKLCTLVFlagSubblocks, Data: rtos},
		{Tag: NKLCTagPPCSLV, Flags: NKLCTLVFlagSubblocks, Data: ppcSub},
		{Tag: NKLCTagDerefSZInfo, Flags: NKLCTLVFlagSubblocks, SrcVA: 0x0A155D78C0, Data: szSub},
		{Tag: NKLCTagMIPUShadows, Flags: NKLCTLVFlagSubblocks, Data: mipuSub},
	})

	rep, err := DecodeLiveCtx(blob)
	if err != nil {
		t.Fatalf("DecodeLiveCtx firmware-exact: %v", err)
	}
	if rep.Sections[0].DecodeWarn != "" {
		t.Fatalf("compact 64 B zero-crash NKCR unexpectedly warned: %s", rep.Sections[0].DecodeWarn)
	}
	if len(rep.Sections[1].SubBlocks) != 16 {
		t.Fatalf("RTOS_GLOBALS subblocks = %d, want 16", len(rep.Sections[1].SubBlocks))
	}
	if len(rep.Sections[2].SubBlocks) != 3 || rep.Sections[2].SubBlocks[2].StatusStr != "UNMAPPED" {
		t.Fatalf("PPCSLV subblocks unexpected: %+v", rep.Sections[2].SubBlocks)
	}
	if FormatNKLCBlockStatus(NKLCBlkFaulted) != "FAULTED" || FormatNKLCBlockStatus(NKLCBlkSkipped) != "SKIPPED" {
		t.Fatal("FormatNKLCBlockStatus enum mismatch")
	}

	var buf bytes.Buffer
	PrintLiveCtx(&buf, rep, LiveCtxPrintOpts{})
	out := buf.String()
	for _, want := range []string{
		"BS3_SKIP_MMIO", "bs_state==3",
		"ram_vd=12345", "dual=1", "vreq_ptr(+0x18)=0x0000000a11223344",
		"busy_433e=0x0001", "capst_desc_ptr=0x0000000a55667788",
		"typed_len=42", "EXC_MMU_TTBR0", "0x0000000a04b8c000",
		"PPCSLV", "SRO_CB0", "SRO_CB1", "UNMAPPED", "0x04000400",
		"SZ_HDR", "SZ_TIMING_ROWS", "SZ_HCG_LUT_WB", "SZ_TAIL_6200",
		"MIPU_DESC", "STILL_SH", "LV_SH", "SKIPPED",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("PrintLiveCtx firmware-exact missing %q:\n%s", want, out)
		}
	}
}

// stage4DbgSession simulates NKNPROBE.BIN Stage 4 native PTP (0x94F0 0x0A..0x0C,
// 0x94F1 0x09, READ_MEM SKIP_UNMAPPED) and mailbox CMD 25..28 fallbacks.
type stage4DbgSession struct {
	*nativePTPSession
	ptwRaw          []byte
	nklcRaw         []byte
	vaProbeResp     *VAProbeResult
	ptwChunkLimit   uint32
	nklcChunkLimit  uint32
	rejectStage4    bool
	dumpPollRemain  int
	dumpStatus      MemDumpFileStatus
	lastPTWParams   []uint32
	lastLiveParams  []uint32
	lastDumpParams  []uint32
	lastDumpReq     MemDumpFileReq
	lastReadFlags   uint32
	lastMailboxCmd  uint32
	lastMailboxArgs [4]uint64
	lastMailboxPay  []byte
}

func newStage4DbgSession(nativeEnabled bool) *stage4DbgSession {
	n := newNativePTPSession(nativeEnabled)
	ptwRaw := EncodePTWalk(&PTWalkReport{
		Header: PTWalkHeader{
			TTBR0EL1: 0x0A04B8C000, TCREL1: 0x280803518, MAIREL1: 0xFFBB440400,
			SCTLREL1: 0x30C5183D, PTPages: 12, LeafCount: 128,
		},
		Regions: []PTWalkRegion{
			{VAStart: 0x0040000000, Size: 0x08000000, PAStart: 0x0040000000, MAIRAttr: 0xFF, MinLvl: 2, MaxLvl: 2, Flags: PTWFlagExec | PTWFlagPTPDeny},
			{VAStart: 0x0015484000, Size: 0x00004000, PAStart: 0x0015484000, MAIRAttr: 0x00, MinLvl: 3, MaxLvl: 3, Flags: PTWFlagDevice | PTWFlagWritable},
		},
	})
	nklcRaw := EncodeLiveCtx(NKLCHeader{
		CNTPCT: 24000000, CNTFRQHz: 24000000, UptimeMs: 1000,
		Flags: NKLCFlagFromProbe | NKLCFlagMMUOn | NKLCFlagHasPTWalk, PresetID: 0x0100, BuildTag: "261214F",
	}, []NKLCRawSection{
		{Tag: NKLCTagTTBR0Map, SrcVA: 0x0A04B8C000, Data: ptwRaw},
	})
	s := &stage4DbgSession{
		nativePTPSession: n,
		ptwRaw:           ptwRaw,
		nklcRaw:          nklcRaw,
		vaProbeResp: &VAProbeResult{
			VA: 0x0040990000, Len: 8192, MappedPages: 1, UnmappedPages: 1,
			MAIRAttr: 0xFF, IsDevice: false, IsWritable: true, FST: 0,
			FirstPAREL1: 0xFF00000040990000, PA: 0x0040990000, FirstHoleVA: 0x0040991000,
		},
		dumpPollRemain: 1,
	}
	n.writeMem(0x0E0FF70000, []byte{0x48, 0x43, 0x54, 0x4C, 1, 2, 3, 4})
	return s
}

func (s *stage4DbgSession) handleStage4Mailbox() bool {
	h := s.readMboxHdr()
	if h.Cmd < NKNPrbCmdPTWalk || h.Cmd > NKNPrbCmdLiveCtx {
		return false
	}
	s.lastMailboxCmd = h.Cmd
	s.lastMailboxArgs = [4]uint64{h.Arg0, h.Arg1, h.Arg2, h.Arg3}
	if h.ReqLen > 0 {
		s.lastMailboxPay = s.readMem(NKNProbeMboxVA+MboxOffPayload, h.ReqLen)
	} else {
		s.lastMailboxPay = nil
	}
	switch h.Cmd {
	case NKNPrbCmdPTWalk:
		s.writeMem(NKNProbeScratchVA, s.ptwRaw)
		// Copy header-only into payload so test verifies SCRATCH pull when total_bytes > len(pay)!
		s.writeMem(NKNProbeMboxVA+MboxOffPayload, s.ptwRaw[:PTWalkHdrSize])
		h.RespLen = uint32(PTWalkHdrSize)
		h.Arg0 = uint64(len(s.ptwRaw))
		h.Arg1 = 2
		h.Status = NKNPrbOK
	case NKNPrbCmdMemRead64:
		va := h.Arg0
		ln := uint32(h.Arg1)
		flags := uint32(h.Arg2)
		s.lastReadFlags = flags
		data := s.readMem(va, ln)
		if flags&NKNMemFlagToScratch != 0 {
			s.writeMem(NKNProbeScratchVA, data)
			h.RespLen = 0
		} else {
			s.writeMem(NKNProbeMboxVA+MboxOffPayload, data)
			h.RespLen = ln
		}
		h.Arg0 = uint64(ln)
		h.Arg1 = 0
		h.Arg2 = (0xFF << 56) | (va & 0x0000FFFFFFFFF000) // valid Normal-WB PAR_EL1
		h.Arg3 = 0
		h.Status = NKNPrbOK
	case NKNPrbCmdMemDumpFile:
		subOp := uint32(h.Arg0)
		if subOp == NKNDumpOpStart {
			fname := decodeCStrASCII(s.lastMailboxPay)
			st := NKNDumpStateDone
			done := h.Arg2
			if s.dumpPollRemain > 0 {
				st = NKNDumpStateRunning
				done = h.Arg2 / 2
			}
			s.dumpStatus = MemDumpFileStatus{
				State: st, LastRC: 0, VA: h.Arg1, TotalLen: h.Arg2, DoneLen: done,
				CRC32: 0x12345678, ElapsedMs: 15, Path: fname,
			}
		} else if subOp == NKNDumpOpStatus {
			if s.dumpPollRemain > 0 {
				s.dumpPollRemain--
				if s.dumpPollRemain == 0 {
					s.dumpStatus.State = NKNDumpStateDone
					s.dumpStatus.DoneLen = s.dumpStatus.TotalLen
				}
			}
		}
		enc := EncodeMemDumpStatus(&s.dumpStatus)
		s.writeMem(NKNProbeMboxVA+MboxOffPayload, enc)
		h.RespLen = NKNProbeDumpStatusSize
		h.Status = NKNPrbOK
	case NKNPrbCmdLiveCtx:
		s.writeMem(NKNProbeScratchVA, s.nklcRaw)
		s.writeMem(NKNProbeMboxVA+MboxOffPayload, s.nklcRaw[:NKLCHdrSize])
		h.RespLen = uint32(NKLCHdrSize)
		h.Arg0 = uint64(len(s.nklcRaw))
		h.Arg1 = NKNProbeScratchVA
		h.Status = NKNPrbOK
	}
	h.AckSeq = h.ReqSeq
	s.writeMboxHdr(h)
	return true
}

func (s *stage4DbgSession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case NKNPTPOpIn:
		if s.enabled {
			sub := c.Wire.Params[0]
			switch sub {
			case NKNPTPInPTWalk:
				s.op94F0Calls++
				if s.rejectStage4 {
					return transport.Result{OK: false, Code: ptp.RCInvalidParameter}, nil
				}
				s.lastPTWParams = append([]uint32(nil), c.Wire.Params...)
				off := c.Wire.Params[2]
				reqLen := c.Wire.Params[3]
				if off >= uint32(len(s.ptwRaw)) {
					return transport.Result{OK: false, Code: ptp.RCInvalidParameter}, nil
				}
				end := uint32(len(s.ptwRaw))
				if reqLen > 0 && off+reqLen < end {
					end = off + reqLen
				}
				if s.ptwChunkLimit > 0 && end-off > s.ptwChunkLimit {
					end = off + s.ptwChunkLimit
				}
				chunk := s.ptwRaw[off:end]
				eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{uint32(len(chunk))}, false)
				return transport.Result{OK: ok, Code: eff, Params: []uint32{uint32(len(chunk))}, Data: chunk}, nil

			case NKNPTPInLiveCtx:
				s.op94F0Calls++
				if s.rejectStage4 {
					return transport.Result{OK: false, Code: ptp.RCInvalidParameter}, nil
				}
				s.lastLiveParams = append([]uint32(nil), c.Wire.Params...)
				off := c.Wire.Params[2]
				reqLen := c.Wire.Params[3]
				if off >= uint32(len(s.nklcRaw)) {
					return transport.Result{OK: false, Code: ptp.RCInvalidParameter}, nil
				}
				end := uint32(len(s.nklcRaw))
				if reqLen > 0 && off+reqLen < end {
					end = off + reqLen
				}
				if s.nklcChunkLimit > 0 && end-off > s.nklcChunkLimit {
					end = off + s.nklcChunkLimit
				}
				chunk := s.nklcRaw[off:end]
				eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{uint32(len(chunk))}, false)
				return transport.Result{OK: ok, Code: eff, Params: []uint32{uint32(len(chunk))}, Data: chunk}, nil

			case NKNPTPInVAProbe:
				s.op94F0Calls++
				data := EncodeVAProbe(s.vaProbeResp)
				eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, []uint32{uint32(len(data))}, false)
				return transport.Result{OK: ok, Code: eff, Params: []uint32{uint32(len(data))}, Data: data}, nil

			case NKNPTPInReadMem:
				s.op94F0Calls++
				va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
				ln := c.Wire.Params[3]
				flags := uint32(0)
				if len(c.Wire.Params) >= 5 {
					flags = c.Wire.Params[4]
				}
				s.lastReadFlags = flags
				data := s.readMem(va, ln)
				params := []uint32{ln}
				if flags&NKNMemFlagSkipUnmapped != 0 {
					// Matches ovl_ptp.c line 228: resp_p[1] = unmapped_pages, resp_n = 2!
					params = []uint32{ln, 1}
				}
				eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
				return transport.Result{OK: ok, Code: eff, Params: params, Data: data}, nil

			case NKNPTPInMboxExec:
				if len(c.Wire.Params) >= 2 && c.Wire.Params[1] >= NKNPrbCmdPTWalk && c.Wire.Params[1] <= NKNPrbCmdLiveCtx {
					s.op94F0Calls++
					h := s.readMboxHdr()
					h.Cmd = c.Wire.Params[1]
					h.Flags = 0
					h.ReqLen = 0
					h.Arg0 = uint64(c.Wire.Params[2])
					h.Arg1 = uint64(c.Wire.Params[3])
					h.Arg2 = uint64(c.Wire.Params[4])
					h.Arg3 = 0
					h.ReqSeq++
					s.writeMboxHdr(h)
					s.handleStage4Mailbox()
					rh := s.readMboxHdr()
					out := make([]byte, int(NKNProbeMboxHdrSize)+int(rh.RespLen))
					copy(out[:NKNProbeMboxHdrSize], EncodeProbeMailboxHeader(rh))
					if rh.RespLen > 0 {
						copy(out[NKNProbeMboxHdrSize:], s.readMem(NKNProbeMboxVA+MboxOffPayload, rh.RespLen))
					}
					params := []uint32{uint32(len(out)), uint32(rh.Status), rh.RespLen}
					eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
					return transport.Result{OK: ok, Code: eff, Params: params, Data: out}, nil
				}
			}
		}
	case NKNPTPOpOut:
		if s.enabled && len(c.Wire.Params) >= 5 && c.Wire.Params[0] == NKNPTPOutMemDumpFile {
			s.op94F1Calls++
			s.lastDumpParams = append([]uint32(nil), c.Wire.Params...)
			payload := c.Data
			if len(payload) == 0 {
				payload = c.Wire.Payload
			}
			req, err := DecodeMemDumpReq(payload)
			if err != nil {
				return transport.Result{OK: false, Code: ptp.RCInvalidParameter}, nil
			}
			s.lastDumpReq = req
			h := s.readMboxHdr()
			h.Cmd = NKNPrbCmdMemDumpFile
			h.Arg0 = uint64(c.Wire.Params[1])
			h.Arg1 = uint64(c.Wire.Params[2]) | (uint64(c.Wire.Params[3]) << 32)
			h.Arg2 = uint64(c.Wire.Params[4])
			h.Arg3 = uint64(req.Flags&0xFFFF) | (uint64(req.SlotChar&0xFFFF) << 16)
			h.ReqLen = uint32(len(req.Fname))
			h.ReqSeq++
			s.writeMboxHdr(h)
			s.writeMem(NKNProbeMboxVA+MboxOffPayload, []byte(req.Fname))
			s.handleStage4Mailbox()
			params := []uint32{s.dumpStatus.State, uint32(s.dumpStatus.DoneLen), s.dumpStatus.CRC32}
			eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params}, nil
		}
	case 0x94fe:
		// Intercept legacy 0xF033 write to mbox.req_seq for mailbox CMD 25..28 fallback!
		if len(c.Wire.Params) >= 3 && c.Wire.Params[0] == 0xf033 {
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			res, err := s.nativePTPSession.Exec(c)
			if err == nil && va == NKNProbeMboxVA+MboxOffReqSeq {
				s.handleStage4Mailbox()
			}
			return res, err
		}
	}
	return s.nativePTPSession.Exec(c)
}

func TestProbeDbgNativePTPAndMailboxFallback(t *testing.T) {
	b := &cmds.Builder{}

	// 1. Native PTP path (zero 0xF001!) including chunked PT_WALK + LIVE_CTX + SKIP_UNMAPPED + dump64 --wait
	sess := newStage4DbgSession(true)
	sess.ptwChunkLimit = 96
	sess.nklcChunkLimit = 100
	cli := NewProbeClient(sess, b)

	ptw, err := cli.PTWalk()
	if err != nil {
		t.Fatalf("native PTWalk: %v", err)
	}
	if ptw.Source != "live_native_ptp" || len(ptw.Regions) != 2 || len(sess.lastPTWParams) != 4 || sess.lastPTWParams[1] != 0 {
		t.Fatalf("native PTWalk unexpected: src=%s regs=%d params=%v", ptw.Source, len(ptw.Regions), sess.lastPTWParams)
	}

	lctx, err := cli.LiveCtxSnap()
	if err != nil {
		t.Fatalf("native LiveCtxSnap: %v", err)
	}
	if lctx.Source != "live_native_ptp" || len(lctx.Sections) != 1 || len(sess.lastLiveParams) != 4 || sess.lastLiveParams[1] != 0 {
		t.Fatalf("native LiveCtxSnap unexpected: src=%s secs=%d params=%v", lctx.Source, len(lctx.Sections), sess.lastLiveParams)
	}

	vp, err := cli.VAProbe(0x0040990000, 8192)
	if err != nil || vp.MappedPages != 1 || vp.UnmappedPages != 1 || vp.FirstHoleVA != 0x0040991000 {
		t.Fatalf("native VAProbe unexpected: %+v err=%v", vp, err)
	}

	rr, err := cli.ProbeRead64(0x0E0FF70000, 8, NKNMemFlagSkipUnmapped)
	if err != nil || rr.Faulted || rr.BytesCopied != 8 || sess.lastReadFlags != NKNMemFlagSkipUnmapped {
		t.Fatalf("native ProbeRead64 SKIP_UNMAPPED unexpected: %+v flags=0x%x err=%v", rr, sess.lastReadFlags, err)
	}

	st, err := cli.MemDumpFile(0x0E0FF70000, 4096, MemDumpFileReq{
		Flags: NKNMemFlagSkipUnmapped, SlotChar: 'A', Fname: "TESTDUMP.BIN",
	}, true, time.Millisecond)
	if err != nil {
		t.Fatalf("native MemDumpFile --wait: %v", err)
	}
	if st.State != NKNDumpStateDone || st.DoneLen != 4096 || st.Path != "TESTDUMP.BIN" {
		t.Fatalf("native MemDumpFile final status unexpected: %+v", st)
	}
	if len(sess.lastDumpParams) != 5 || sess.lastDumpParams[1] != NKNDumpOpStart || sess.lastDumpReq.Fname != "TESTDUMP.BIN" {
		t.Fatalf("native MemDumpFile wire params mismatch: params=%v req=%+v", sess.lastDumpParams, sess.lastDumpReq)
	}
	if sess.f001Calls != 0 {
		t.Fatalf("native PTP Stage 4 commands unexpectedly sent %d 0xF001 calls", sess.f001Calls)
	}

	// 2. CaptureDiagBundleExtras: writes pt_walk.json + live_ctx.bin + live_ctx_decoded.txt when supported,
	//    and gracefully skips on older probes returning 0x2006!
	outDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(outDir, "SUMMARY.txt"), []byte("Base Summary\n"), 0o644)
	sum := &DiagBundleSummary{OutDir: outDir, Files: []DiagBundleFile{{Name: "SUMMARY.txt", Bytes: 13}}}
	extras := cli.CaptureDiagBundleExtras(outDir, sum, nil)
	if !extras.PTWalkCaptured || extras.PTWalkRegions != 2 || !extras.LiveCtxCaptured || extras.LiveCtxSections != 1 {
		t.Fatalf("CaptureDiagBundleExtras unexpected: %+v", extras)
	}
	for _, fn := range []string{"pt_walk.json", "live_ctx.bin", "live_ctx_decoded.txt", "manifest.json"} {
		if _, err := os.Stat(filepath.Join(outDir, fn)); err != nil {
			t.Fatalf("CaptureDiagBundleExtras missing %s: %v", fn, err)
		}
	}
	rawMan, _ := os.ReadFile(filepath.Join(outDir, "manifest.json"))
	var manCheck DiagBundleSummary
	if err := json.Unmarshal(rawMan, &manCheck); err != nil || len(manCheck.Files) != 4 {
		t.Fatalf("manifest.json invalid: err=%v files=%d", err, len(manCheck.Files))
	}

	sess.rejectStage4 = true
	legacyDir := t.TempDir()
	legacySum := &DiagBundleSummary{OutDir: legacyDir}
	legacyExtras := cli.CaptureDiagBundleExtras(legacyDir, legacySum, nil)
	if legacyExtras.PTWalkCaptured || legacyExtras.LiveCtxCaptured {
		t.Fatalf("older probe should gracefully skip extras, got %+v", legacyExtras)
	}

	// 3. Mailbox CMD 25..28 fallback path (native PTP disabled)
	mbSess := newStage4DbgSession(false)
	mbCli := NewProbeClient(mbSess, b)
	mbCli.DisableNativePTP = true

	ptw2, err := mbCli.PTWalk()
	if err != nil || ptw2.Source != "live_mailbox" || len(ptw2.Regions) != 2 {
		t.Fatalf("mailbox CMD 25 PTWalk failed: %+v err=%v", ptw2, err)
	}
	lctx2, err := mbCli.LiveCtxSnap()
	if err != nil || lctx2.Source != "live_mailbox" || len(lctx2.Sections) != 1 {
		t.Fatalf("mailbox CMD 28 LiveCtxSnap failed: %+v err=%v", lctx2, err)
	}
	rr2, err := mbCli.ProbeRead64(0x0E0FF70000, 8, NKNMemFlagSkipUnmapped)
	if err != nil || rr2.BytesCopied != 8 || !bytes.Equal(rr2.Data[:4], []byte("HCTL")) {
		t.Fatalf("mailbox CMD 26 ProbeRead64 failed: %+v err=%v", rr2, err)
	}
	vp2, err := mbCli.VAProbe(0x0E0FF70000, 4096)
	if err != nil || vp2.Source != "live_mailbox" || !vp2.AllMapped || vp2.AttrName != "Norm-WB" {
		t.Fatalf("mailbox CMD 26 VAProbe fallback failed: %+v err=%v", vp2, err)
	}
	st2, err := mbCli.MemDumpFile(0x0E0FF70000, 8192, MemDumpFileReq{
		Flags: NKNMemFlagSkipUnmapped, SlotChar: 'B', Fname: "MBDUMP.BIN",
	}, true, time.Millisecond)
	if err != nil || st2.State != NKNDumpStateDone || st2.Path != "MBDUMP.BIN" {
		t.Fatalf("mailbox CMD 27 MemDumpFile failed: %+v err=%v", st2, err)
	}
}

func TestLiveCtxRTOS17To24AndExtCtlV26WordRing(t *testing.T) {
	le := binary.LittleEndian

	// Build 0x380-byte EXT_CTL v2 with 6-word ch_tr_ring[16][6] @ +0x1F0 & og_pending_reenter @ +0x37C
	ectl := make([]byte, extCtlV2MinLen)
	le.PutUint32(ectl[0x00:], nknExtCtlMagic)
	le.PutUint32(ectl[0x98:], 33333)
	le.PutUint32(ectl[0x1E8:], 1) // ch_tr_wr
	le.PutUint32(ectl[0x1EC:], 1) // ch_tr_rd
	// Slot 0 @ +0x1F0 (6 u32 words)
	le.PutUint32(ectl[0x1F0+0:], 2|(4<<8)|(33<<12)|(1<<20)|(3<<21)|(12<<24))
	le.PutUint32(ectl[0x1F0+4:], 18000|(6000<<16))
	le.PutUint32(ectl[0x1F0+8:], 1100|(400<<16))
	le.PutUint32(ectl[0x1F0+12:], 29000|(16000<<16))
	le.PutUint32(ectl[0x1F0+16:], 1900|(33368<<16))
	le.PutUint32(ectl[0x1F0+20:], 6|(2<<8)|(5<<12)|(10<<24))
	le.PutUint32(ectl[0x370:], 18000|(6000<<16))
	le.PutUint32(ectl[0x37C:], 1) // og_pending_reenter

	// Build RTOS_GLOBALS sub_id = 17..24 with RX_H (2344) < SDES_H (2756) MISMATCH!
	var rtos []byte
	slvs := make([]byte, 32)
	le.PutUint16(slvs[0:], 42)
	le.PutUint16(slvs[2:], 38)
	le.PutUint16(slvs[4:], 4140)
	le.PutUint16(slvs[6:], 2344)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E0496FF40, NKLCRTOSSLVS_RX_FF40, NKLCBlkOK, slvs)...)

	sdes := make([]byte, 64)
	le.PutUint16(sdes[2:], 2756)
	le.PutUint16(sdes[6:], 4140)
	le.PutUint16(sdes[8:], 1008)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E0297A7C0, NKLCRTOSSDESGeom, NKLCBlkOK, sdes)...)

	sro := make([]byte, 32)
	le.PutUint32(sro[0:], 0x06BE06BE)
	le.PutUint32(sro[8:], 0x06BE06BE)
	le.PutUint32(sro[12:], 0x02FB02FB)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E02B0E2A4, NKLCRTOSSROCnts, NKLCBlkOK, sro)...)

	lv3 := make([]byte, 256)
	le.PutUint32(lv3[0x94:], 0x000A000A) // to25=10
	le.PutUint32(lv3[0xC4:], 0x000A000A) // to31=10
	le.PutUint32(lv3[0xAC:], 0x00010001) // to2b=1
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E02B06410, NKLCRTOSLVReg3TO, NKLCBlkOK, lv3)...)

	shut := make([]byte, 32)
	le.PutUint32(shut[8:], 0x01040020)
	le.PutUint32(shut[12:], 0x00000040)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E02F20E60, NKLCRTOSShutInh, NKLCBlkOK, shut)...)

	u1 := make([]byte, 128)
	le.PutUint16(u1[0x1C:], 1024)
	le.PutUint16(u1[0x2A:], 576)
	le.PutUint16(u1[0x2E:], 54)
	le.PutUint16(u1[0x42:], 1024)
	le.PutUint16(u1[0x44:], 682)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E02E70F70, NKLCRTOSDisp1U1Ctx, NKLCBlkOK, u1)...)

	prors := make([]byte, 32)
	le.PutUint32(prors[0:], 0x494D51)
	le.PutUint32(prors[8:], 1)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E031C1810, NKLCRTOSProRSFSM, NKLCBlkOK, prors)...)

	tenc := make([]byte, 48)
	le.PutUint32(tenc[0:], 0x2C986C0)
	le.PutUint32(tenc[4:], 0x0A)
	le.PutUint32(tenc[8:], 1)
	rtos = append(rtos, EncodeNKLCMemBlock(0x0E02F27AF0, NKLCRTOSTEncFSM, NKLCBlkOK, tenc)...)

	blob := EncodeLiveCtx(NKLCHeader{
		Flags:    NKLCFlagMMUOn,
		PresetID: 0,
		BuildTag: "261214G",
	}, []NKLCRawSection{
		{Tag: NKLCTagExtCtl, SrcVA: 0x0E0FF8E000, Data: ectl},
		{Tag: NKLCTagRTOSGlobals, Flags: NKLCTLVFlagSubblocks, Data: rtos},
	})

	rep, err := DecodeLiveCtx(blob)
	if err != nil {
		t.Fatalf("DecodeLiveCtx: %v", err)
	}
	ext := rep.Sections[0].Decoded.(*LiveCtxExtCtl)
	if ext.OGPendingReenter != 1 || ext.CHTrWr != 1 || len(ext.CHRing) != 1 || ext.CHRingStride != 24 {
		t.Fatalf("EXT_CTL v2 decode mismatch: %+v", ext)
	}
	if ext.CHRing[0].ShotIdx != 2 || ext.CHRing[0].X24 != 4 || ext.CHRing[0].ExpDtUs != 33368 || ext.CHRing[0].Cnt0 != 6 {
		t.Fatalf("EXT_CTL v2 6-word ring mismatch: %+v", ext.CHRing[0])
	}
	var buf bytes.Buffer
	PrintLiveCtx(&buf, rep, LiveCtxPrintOpts{})
	out := buf.String()
	for _, want := range []string{
		"261214G", "og_pend=1", "ch_tr=(wr=1 rd=1)", "exp_dt=33368us",
		"SLVS_RX_FF40", "RX=4140x2344", "SDES_GEOM", "SDES=4140x2756",
		"SRO_CNTS", "LVREG3_TO", "to25=10 to31=10 to2b=1",
		"SHUT_INH", "0x01040020", "DISP1_U1_CTX", "panel=1024x682",
		"PRORS_FSM", "TENC_FSM", "RX_H < SDES_H MISMATCH",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("PrintLiveCtx missing %q:\n%s", want, out)
		}
	}
}
