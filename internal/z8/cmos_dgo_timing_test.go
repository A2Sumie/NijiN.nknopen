// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// TestCMD14To17WireABIOffsets verifies exact binary wire layouts and offsets for
// CTMG (0x628 B), CDGO (0x4B0 B), and TPLY req/resp (0xA0 B) against nknprobe_abi.h.
func TestCMD14To17WireABIOffsets(t *testing.T) {
	le := binary.LittleEndian

	// 1. CTMG (nknprobe_timing_report_t, 0x628 = 1576 B)
	trIn := &TimingReport{
		Magic:            NKNProbeTimingMagic,
		Version:          NKNProbeTimingVersion,
		CntFrqHz:         24_000_000,
		SamplesCollected: 3,
		SOFSamples:       2,
		ElapsedUs:        45000,
		VDSeqStart:       10,
		VDSeqEnd:         13,
		VDPeriodMinUs:    12200,
		VDPeriodAvgUs:    12300,
		VDPeriodMaxUs:    12400,
		SOFToEOFMinUs:    11280,
		SOFToEOFAvgUs:    11310,
		SOFToEOFMaxUs:    11340,
		VBlankAvgUs:      990,
		Flags:            NKNPrbTimingFVDRAMLive | NKNPrbTimingFSOFLive,
		RAMVDStart:       1000,
		RAMVDEnd:         1003,
		CtxMode:          12,
		CtxHMAX:          896,
		CtxVMAX:          988,
		RAMVDPhase:       2,
		TGRegs: []CMOSSnapReg{
			{Addr: SC2007TGCh1HMAXAddr, Val: (895 << 16) | 895, ESR: 0},
			{Addr: SC2007TGCh1VMAXAddr, Val: 987, ESR: 0},
		},
		LinkErrRegs: []CMOSSnapReg{
			{Addr: SC2007SLVSECL0GlobalErr, Val: 0, ESR: 0},
			{Addr: SC2007SLVSECL0ECCErr, Val: 0, ESR: 0x96000004},
		},
		IMXTimingRegs: []IMX609RegRead{
			{Reg: 0x0b39, Val: 0xdc, OK: true},
			{Reg: 0x0b3a, Val: 0x03, OK: true},
		},
		VDPeriodsUs: []uint32{12200, 12300, 12400},
		SOFToEOFUs:  []uint32{11280, 11340},
	}
	rawTR := EncodeTimingReport(trIn)
	if NKNProbeTimingSize != 0x628 || len(rawTR) != int(NKNProbeTimingSize) {
		t.Fatalf("CTMG size=%d want %d", len(rawTR), NKNProbeTimingSize)
	}
	if string(rawTR[0:4]) != "CTMG" {
		t.Fatalf("CTMG magic bytes = %q", string(rawTR[0:4]))
	}
	if got := le.Uint32(rawTR[0x020:0x024]); got != 12200 {
		t.Fatalf("CTMG +0x020 vd_period_min_us=%d want 12200", got)
	}
	if got := le.Uint32(rawTR[0x02C:0x030]); got != 11280 {
		t.Fatalf("CTMG +0x02C sof_to_eof_min_us=%d want 11280", got)
	}
	if got := le.Uint32(rawTR[0x03C:0x040]); got != (NKNPrbTimingFVDRAMLive | NKNPrbTimingFSOFLive) {
		t.Fatalf("CTMG +0x03C flags=0x%x", got)
	}
	if got := le.Uint64(rawTR[0x040:0x048]); got != 1000 {
		t.Fatalf("CTMG +0x040 ram_vd_start=%d", got)
	}
	if got := le.Uint32(rawTR[0x050:0x054]); got != 12 {
		t.Fatalf("CTMG +0x050 ctx_mode=%d", got)
	}
	if got := le.Uint64(rawTR[0x068:0x070]); got != SC2007TGCh1HMAXAddr {
		t.Fatalf("CTMG +0x068 tg_regs[0].addr=0x%x", got)
	}
	if got := le.Uint64(rawTR[0x268:0x270]); got != SC2007SLVSECL0GlobalErr {
		t.Fatalf("CTMG +0x268 link_err_regs[0].addr=0x%x", got)
	}
	if got := le.Uint16(rawTR[0x468:0x46A]); got != 0x0b39 {
		t.Fatalf("CTMG +0x468 imx_timing_regs[0].reg=0x%x", got)
	}
	if got := le.Uint32(rawTR[0x528:0x52C]); got != 12200 {
		t.Fatalf("CTMG +0x528 vd_periods_us[0]=%d", got)
	}
	if got := le.Uint32(rawTR[0x5A8:0x5AC]); got != 11280 {
		t.Fatalf("CTMG +0x5A8 sof_to_eof_us[0]=%d", got)
	}

	trOut, err := DecodeTimingReport(rawTR)
	if err != nil {
		t.Fatalf("DecodeTimingReport: %v", err)
	}
	if trOut.CtxMode != 12 || trOut.CtxHMAX != 896 || trOut.CtxVMAX != 988 ||
		trOut.VDPeriodAvgUs != 12300 || trOut.SOFToEOFAvgUs != 11310 ||
		len(trOut.TGRegs) != 2 || len(trOut.LinkErrRegs) != 2 || !trOut.LinkErrRegs[1].Faulted ||
		len(trOut.IMXTimingRegs) != 2 || trOut.IMXTimingRegs[0].Val != 0xdc ||
		len(trOut.VDPeriodsUs) != 3 || len(trOut.SOFToEOFUs) != 2 {
		t.Fatalf("DecodeTimingReport round-trip mismatch: %+v", trOut)
	}

	// 2. CDGO (nknprobe_dgo_state_t, 0x4B0 = 1200 B)
	page0 := make([]byte, 256)
	page0[0x16] = 0x06
	page0[0x17] = 0x09
	page0[0x43] = 0x01
	page0[0x84] = 0x06 // Sec=HCG + upper b2 set!
	dgoIn := &DGOStateReport{
		Magic:               NKNProbeDgoMagic,
		Version:             NKNProbeDgoVersion,
		VDSeq:               99,
		TSUs:                555000,
		Reg0084Stage:        0x02,
		DualStreamFlag:      true,
		Spi8Hz:              20_000_000,
		ActiveSpi8Overrides: 1,
		ActiveMMIOOverrides: 2,
		IMXPage0OK:          true,
		SZInfoPtr:           0x0a155d78c0,
		RAMVDCnt:            7777,
		CTX: DGOStreamCtx{
			ModeID: 0, HMAX: 586, VMAX: 1024,
			PriSv: RationalPair{96, 492}, PriTv: RationalPair{96, 960},
			SecSv: RationalPair{96, 736}, SecTv: RationalPair{96, 960},
			PPC: [4]uint32{0x1000, 0x1000, 0x1000, 0x1000},
		},
		SH: DGOStreamCtx{
			ModeID: 0, HMAX: 586, VMAX: 1024,
			PriSv: RationalPair{96, 492}, PriTv: RationalPair{96, 960},
			SecSv: RationalPair{96, 492}, SecTv: RationalPair{96, 960},
			PPC: [4]uint32{0x1040, 0x1020, 0x1010, 0x1008},
		},
		IMXPage0: page0,
		IMXExtra: []IMX609RegRead{
			{Reg: 0x015b, Val: 0x40, OK: true},
			{Reg: 0x0b39, Val: 0xff, OK: true},
		},
		SC2007Regs: []CMOSSnapReg{
			{Addr: SC2007SLVSECL0GlobalErr, Val: 0x00000000, ESR: 0},
			{Addr: SC2007SLVSECL1GlobalErr, Val: 0x00000003, ESR: 0},
		},
	}
	rawDGO := EncodeDGOStateReport(dgoIn)
	if NKNProbeDgoSize != 0x4B0 || len(rawDGO) != int(NKNProbeDgoSize) {
		t.Fatalf("CDGO size=%d want %d", len(rawDGO), NKNProbeDgoSize)
	}
	if string(rawDGO[0:4]) != "CDGO" {
		t.Fatalf("CDGO magic bytes = %q", string(rawDGO[0:4]))
	}
	if got := le.Uint32(rawDGO[0x010:0x014]); got != 0x02 {
		t.Fatalf("CDGO +0x010 reg0084_stage=0x%x", got)
	}
	if got := le.Uint64(rawDGO[0x030:0x038]); got != 0x0a155d78c0 {
		t.Fatalf("CDGO +0x030 sz_info_ptr=0x%x", got)
	}
	if got := le.Uint16(rawDGO[0x044:0x046]); got != 586 {
		t.Fatalf("CDGO +0x044 ctx_hmax=%d", got)
	}
	if got := le.Uint32(rawDGO[0x078:0x07C]); got != 0 {
		t.Fatalf("CDGO +0x078 sh_mode=%d", got)
	}
	if rawDGO[0x0B0+0x84] != 0x06 {
		t.Fatalf("CDGO +0x0B0 imx_page0[0x84]=0x%02x want 0x06", rawDGO[0x0B0+0x84])
	}
	if got := le.Uint16(rawDGO[0x1B0:0x1B2]); got != 0x015b {
		t.Fatalf("CDGO +0x1B0 imx_extra[0].reg=0x%x", got)
	}
	if got := le.Uint64(rawDGO[0x230:0x238]); got != SC2007SLVSECL0GlobalErr {
		t.Fatalf("CDGO +0x230 sc2007_regs[0].addr=0x%x", got)
	}

	dgoOut, err := DecodeDGOStateReport(rawDGO)
	if err != nil {
		t.Fatalf("DecodeDGOStateReport: %v", err)
	}
	if dgoOut.Reg0084Live != 0x06 || dgoOut.Reg0084UpperBits != 0x04 ||
		!dgoOut.DualStreamFlag || !strings.Contains(dgoOut.ReadoutTopology, "DUAL_STREAM") ||
		!dgoOut.CTX.PPCUnity || dgoOut.SH.PPCUnity || dgoOut.LinkErrTotal != 3 {
		t.Fatalf("DecodeDGOStateReport mismatch: %+v", dgoOut)
	}

	// 3. TPLY req & resp (0xA0 = 160 B) + blacklist/TTL safety checks
	reqIn := TimingApplyRequest{
		TTLVDs:     10,
		FallbackMs: 5000,
		Flags:      NKNPrbFlagTGTrig | NKNPrbFlagAbortOnErr | NKNPrbFlagVDSync,
		MMIO: []TimingApplyMMIOReq{
			{Addr: SC2007TGCh1HMAXAddr, Val: (807 << 16) | 807, Mask: 0xFFFFFFFF},
		},
		Spi8: []TimingApplySpi8Req{
			{Reg: 0x0B39, Val: 0x20, Mask: 0xFF},
		},
	}
	rawReq, err := EncodeTimingApplyRequest(reqIn)
	if err != nil {
		t.Fatalf("EncodeTimingApplyRequest: %v", err)
	}
	if len(rawReq) != int(NKNProbeTApplySize) || string(rawReq[0:4]) != "TPLY" {
		t.Fatalf("TPLY req len=%d magic=%q", len(rawReq), string(rawReq[0:4]))
	}
	if got := le.Uint64(rawReq[0x20:0x28]); got != SC2007TGCh1HMAXAddr {
		t.Fatalf("TPLY req +0x20 mmio[0].addr=0x%x", got)
	}
	if got := le.Uint16(rawReq[0x60:0x62]); got != 0x0B39 {
		t.Fatalf("TPLY req +0x60 spi8[0].reg=0x%x", got)
	}
	decReq, err := DecodeTimingApplyRequest(rawReq)
	if err != nil || decReq.TTLVDs != 10 || len(decReq.MMIO) != 1 || len(decReq.Spi8) != 1 {
		t.Fatalf("DecodeTimingApplyRequest mismatch: %+v err=%v", decReq, err)
	}

	// Blacklisted DO-NOT-TOUCH register & TTL > 60 MUST be rejected before wire encoding!
	for _, badReg := range []uint16{0x0000, 0x0057, 0x008E, 0x0090, 0x2300} {
		if _, err := EncodeTimingApplyRequest(TimingApplyRequest{
			TTLVDs: 8,
			Spi8:   []TimingApplySpi8Req{{Reg: badReg, Val: 0x01, Mask: 0xFF}},
		}); err == nil {
			t.Fatalf("expected DO-NOT-TOUCH 0x%04x to be rejected", badReg)
		}
	}
	if _, err := EncodeTimingApplyRequest(TimingApplyRequest{TTLVDs: 61}); err == nil {
		t.Fatal("expected ttl_vds=61 (>60) to be rejected")
	}

	respIn := &TimingApplyResponse{
		TTLVDs:          10,
		VDSeqArmed:      44,
		ActiveMMIOTotal: 1,
		ActiveSpi8Total: 1,
		MMIO: []TimingApplyMMIOResp{
			{Addr: SC2007TGCh1HMAXAddr, OrigVal: (895 << 16) | 895, AppliedVal: (807 << 16) | 807},
		},
		Spi8: []TimingApplySpi8Resp{
			{Reg: 0x0B39, OrigVal: 0xDC, AppliedVal: 0x20, SlotIdx: 2},
		},
	}
	rawResp := EncodeTimingApplyResponse(respIn)
	if len(rawResp) != int(NKNProbeTApplySize) || string(rawResp[0:4]) != "TPLY" {
		t.Fatalf("TPLY resp len=%d magic=%q", len(rawResp), string(rawResp[0:4]))
	}
	decResp, err := DecodeTimingApplyResponse(rawResp)
	if err != nil || decResp.VDSeqArmed != 44 || decResp.MMIOApplied != 1 || decResp.Spi8Applied != 1 ||
		decResp.MMIO[0].AppliedVal != ((807<<16)|807) || decResp.Spi8[0].SlotIdx != 2 {
		t.Fatalf("DecodeTimingApplyResponse mismatch: %+v err=%v", decResp, err)
	}
}

// makeSyntheticHDRBayer14 builds a deterministic 14-bit LE Bayer frame (64x64)
// with a left shadow half and right highlight half, controllable shadow noise σ,
// highlight level, optional 2-row or 2-col interleaving gain factor, and optional
// trailing dead rows to test every Single-Stream DGO Classifier verdict rigorously.
func makeSyntheticHDRBayer14(w, h uint32, shadowBase, shadowSigma, highlightBase, rowAltGain, colAltGain float64, bitMax uint16, trailingDeadRows int) []byte {
	pitch := w * 2
	raw := make([]byte, int(pitch*h))
	// Deterministic Box-Muller-like zero-mean noise via LCG so tests never flake.
	var seed uint64 = 0x123456789abcdef1
	nextNormal := func() float64 {
		// Sum of 6 uniforms - 3 gives std = sqrt(6/12) = 0.7071; scale by sqrt(2) -> exact std 1.0.
		var acc float64
		for k := 0; k < 6; k++ {
			seed = seed*6364136223846793005 + 1442695040888963407
			u := float64((seed>>33)&0x7fffffff) / float64(0x80000000)
			acc += u
		}
		return (acc - 3.0) * math.Sqrt2
	}
	const ob = 1008.0
	for y := uint32(0); y < h; y++ {
		if trailingDeadRows > 0 && int(y) >= int(h)-trailingDeadRows {
			continue // leave all zeros -> EOF truncation!
		}
		rowGain := 1.0
		if rowAltGain > 1.0 && ((y/2)&1) == 1 {
			rowGain = rowAltGain
		}
		for x := uint32(0); x < w; x++ {
			colGain := 1.0
			if colAltGain > 1.0 && ((x/2)&1) == 1 {
				colGain = colAltGain
			}
			var net float64
			if x < w/2 {
				net = shadowBase
			} else {
				net = highlightBase
			}
			val := ob + net*rowGain*colGain + nextNormal()*shadowSigma
			if val < 0 {
				val = 0
			}
			if val > float64(bitMax) {
				val = float64(bitMax)
			}
			off := int(y*pitch + x*2)
			binary.LittleEndian.PutUint16(raw[off:off+2], uint16(math.Round(val)))
		}
	}
	return raw
}

// TestSingleStreamDGOClassifierSynthetic14Bit proves the Bayer analyzer & classifier
// cleanly separate STOCK_LCG, STOCK_HCG (clipped & normalized), HIT_FUSED_DGO,
// HIT_INTERLEAVED_DGO (rows & cols), HIT_FORMAT_CHANGE, and LINK_ERR.
func TestSingleStreamDGOClassifierSynthetic14Bit(t *testing.T) {
	const w, h uint32 = 64, 64
	const pitch uint32 = w * 2
	hdr := RawBufHeader{Format: 4, Pitch: pitch, Width: w, Height: h, HeaderLen: 24, PayloadLen: pitch * h}

	// Baselines:
	//   Base-LCG: shadow net=120 ADU, σ=18 ADU; highlight net=12800 ADU (p99.9 ~13850, clip=0%)
	//   Base-HCG (raw 6x gain): shadow net=720 ADU, σ=8 ADU; highlight clips hard at 16383 (clip=50%)
	rawLCG := makeSyntheticHDRBayer14(w, h, 120, 18.0, 12800, 1.0, 1.0, 16383, 0)
	rawHCG := makeSyntheticHDRBayer14(w, h, 720, 8.0, 12800*6.0, 1.0, 1.0, 16383, 0)

	baseLCG, err := AnalyzeBayerDGO(rawLCG, w, h, pitch, 14)
	if err != nil {
		t.Fatalf("AnalyzeBayerDGO(LCG): %v", err)
	}
	baseHCG, err := AnalyzeBayerDGO(rawHCG, w, h, pitch, 14)
	if err != nil {
		t.Fatalf("AnalyzeBayerDGO(HCG): %v", err)
	}
	if baseLCG.DarkNoiseSigma < 14.0 || baseLCG.DarkNoiseSigma > 22.0 {
		t.Fatalf("Base-LCG dark noise σ=%.2f out of expected [14..22]", baseLCG.DarkNoiseSigma)
	}
	if baseLCG.P999 < 13500 || baseLCG.ClipPct > 0.5 {
		t.Fatalf("Base-LCG highlight stats unexpected: p99.9=%d clip=%.2f%%", baseLCG.P999, baseLCG.ClipPct)
	}
	if baseHCG.ClipPct < 40.0 {
		t.Fatalf("Base-HCG expected highlight clipping >40%%, got %.2f%%", baseHCG.ClipPct)
	}

	// 1. STOCK_LCG
	cLCG := ClassifySingleStreamDGO(baseLCG, baseHCG, baseLCG, AnalyzeFrameIntegrity(rawLCG, hdr, &hdr, 16383), 0)
	if cLCG.Verdict != DGOVerdictStockLCG {
		t.Fatalf("LCG classified as %s (%s), want STOCK_LCG", cLCG.Verdict, cLCG.Reason)
	}

	// 2a. STOCK_HCG (raw clipped high-gain)
	cHCG := ClassifySingleStreamDGO(baseLCG, baseHCG, baseHCG, AnalyzeFrameIntegrity(rawHCG, hdr, &hdr, 16383), 0)
	if cHCG.Verdict != DGOVerdictStockHCG {
		t.Fatalf("Raw HCG classified as %s (%s), want STOCK_HCG", cHCG.Verdict, cHCG.Reason)
	}

	// 2b. STOCK_HCG (gain-normalized HCG: low shadow noise σ=5.0 BUT saturated early at ~3000 ADU)
	rawHCGNorm := makeSyntheticHDRBayer14(w, h, 120, 5.0, 2200, 1.0, 1.0, 16383, 0)
	stHCGNorm, _ := AnalyzeBayerDGO(rawHCGNorm, w, h, pitch, 14)
	cHCGNorm := ClassifySingleStreamDGO(baseLCG, baseHCG, stHCGNorm, AnalyzeFrameIntegrity(rawHCGNorm, hdr, &hdr, 16383), 0)
	if cHCGNorm.Verdict != DGOVerdictStockHCG {
		t.Fatalf("Normalized HCG classified as %s (%s), want STOCK_HCG", cHCGNorm.Verdict, cHCGNorm.Reason)
	}

	// 3. HIT_FUSED_DGO: HCG-like dark noise (σ=5.0 <= 0.65*18) + LCG-like unclipped bright headroom (p99.9 ~13800)
	rawFused := makeSyntheticHDRBayer14(w, h, 120, 5.0, 12800, 1.0, 1.0, 16383, 0)
	stFused, _ := AnalyzeBayerDGO(rawFused, w, h, pitch, 14)
	cFused := ClassifySingleStreamDGO(baseLCG, baseHCG, stFused, AnalyzeFrameIntegrity(rawFused, hdr, &hdr, 16383), 0)
	if cFused.Verdict != DGOVerdictFusedDGO {
		t.Fatalf("Fused DGO classified as %s (%s), want HIT_FUSED_DGO (σ=%.2f vs %.2f, p99.9=%d vs %d)",
			cFused.Verdict, cFused.Reason, stFused.DarkNoiseSigma, baseLCG.DarkNoiseSigma, stFused.P999, baseLCG.P999)
	}

	// 4a. HIT_INTERLEAVED_DGO (2-row alternating HCG/LCG Bayer macro-rows)
	rawRowInt := makeSyntheticHDRBayer14(w, h, 400, 10.0, 3000, 2.5, 1.0, 16383, 0)
	stRowInt, _ := AnalyzeBayerDGO(rawRowInt, w, h, pitch, 14)
	cRowInt := ClassifySingleStreamDGO(baseLCG, baseHCG, stRowInt, AnalyzeFrameIntegrity(rawRowInt, hdr, &hdr, 16383), 0)
	if cRowInt.Verdict != DGOVerdictInterleavedDGO || stRowInt.OddEvenRowRatio <= 1.15 {
		t.Fatalf("Row-interleaved DGO classified as %s (rowRatio=%.3f), want HIT_INTERLEAVED_DGO", cRowInt.Verdict, stRowInt.OddEvenRowRatio)
	}

	// 4b. HIT_INTERLEAVED_DGO (2-col alternating HCG/LCG Bayer macro-cols)
	rawColInt := makeSyntheticHDRBayer14(w, h, 400, 10.0, 3000, 1.0, 2.2, 16383, 0)
	stColInt, _ := AnalyzeBayerDGO(rawColInt, w, h, pitch, 14)
	cColInt := ClassifySingleStreamDGO(baseLCG, baseHCG, stColInt, AnalyzeFrameIntegrity(rawColInt, hdr, &hdr, 16383), 0)
	if cColInt.Verdict != DGOVerdictInterleavedDGO || stColInt.OddEvenColRatio <= 1.15 {
		t.Fatalf("Col-interleaved DGO classified as %s (colRatio=%.3f), want HIT_INTERLEAVED_DGO", cColInt.Verdict, stColInt.OddEvenColRatio)
	}

	// 5. HIT_FORMAT_CHANGE (clean switch to 12-bit scale <= 4095 with 0 link errors)
	raw12 := makeUniformBayerU16(w, h, [4]uint16{1200, 1210, 1210, 1220})
	st12, _ := AnalyzeBayerDGO(raw12, w, h, pitch, 0)
	cFmt := ClassifySingleStreamDGO(baseLCG, baseHCG, st12, AnalyzeFrameIntegrity(raw12, hdr, &hdr, 16383), 0)
	if cFmt.Verdict != DGOVerdictFormatChange {
		t.Fatalf("12-bit format switch classified as %s (%s), want HIT_FORMAT_CHANGE", cFmt.Verdict, cFmt.Reason)
	}

	// 6a. LINK_ERR from SLVS-EC link error counter delta > 0
	cLink := ClassifySingleStreamDGO(baseLCG, baseHCG, stFused, AnalyzeFrameIntegrity(rawFused, hdr, &hdr, 16383), 2)
	if cLink.Verdict != DGOVerdictLinkErr {
		t.Fatalf("Link error delta classified as %s, want LINK_ERR", cLink.Verdict)
	}

	// 6b. LINK_ERR from trailing dead/truncated rows detected by AnalyzeFrameIntegrity
	rawTrunc := makeSyntheticHDRBayer14(w, h, 120, 5.0, 12800, 1.0, 1.0, 16383, 6)
	integTrunc := AnalyzeFrameIntegrity(rawTrunc, hdr, &hdr, 16383)
	if integTrunc.Clean || integTrunc.TrailingDeadRows != 6 {
		t.Fatalf("expected 6 trailing dead rows, got %+v", integTrunc)
	}
	cTrunc := ClassifySingleStreamDGO(baseLCG, baseHCG, stFused, integTrunc, 0)
	if cTrunc.Verdict != DGOVerdictLinkErr {
		t.Fatalf("Truncated frame classified as %s, want LINK_ERR", cTrunc.Verdict)
	}
}

// TestTimingIdleTickBudgetAndDeltaClamps verifies exact idle H/V tick math across
// M0, M6 (Open Gate), M7 (8.3K 16:9), and M12 (DX 5.4K), plus ApplyTimingDelta clamps.
func TestTimingIdleTickBudgetAndDeltaClamps(t *testing.T) {
	// M0 Dual-Stream: HMAX=586 (0 idle H), ActiveHLines=460 -> 3.744 ms = 1/267 s
	b0 := ComputeTimingBudget(LookupIMX609Mode(0), 586, 1024, 8333, 3744, 4589)
	if b0.IdleHTicksVsSLVSEC != 0 || math.Abs(b0.ActiveReadoutMs-3.744) > 0.01 || b0.IdleVBlankLines != 564 {
		t.Fatalf("M0 budget mismatch: %+v", b0)
	}

	// M6 8.3K 3:2 Open Gate 12b: 132 idle H-ticks (16.3%), 1246 idle V-blank lines (47.4%!)
	b6 := ComputeTimingBudget(LookupIMX609Mode(6), 808, 2626, 29470, 15490, 13980)
	if b6.IdleHTicksVsSLVSEC != 132 || b6.IdleVBlankLines != 1246 || b6.IdleVBlankPct < 47.0 || b6.EstMaxFPSHeadroom < 65.0 {
		t.Fatalf("M6 Open Gate budget mismatch: %+v", b6)
	}

	// M12 DX 5.4K: HMAX=896 vs 586 floor -> 310 idle H-ticks (34.6% speedup!)
	b12 := ComputeTimingBudget(LookupIMX609Mode(12), 896, 988, 12295, 11312, 983)
	if b12.IdleHTicksVsFastest != 310 || math.Abs(b12.EstMaxReadoutSpeedupPct-34.6) > 0.2 {
		t.Fatalf("M12 DX 5.4K budget mismatch: %+v", b12)
	}

	// Timing deltas & sanity clamps (never 0, never below floor)
	deltas, err := ParseTimingDeltas("-2%,-5%,-10%,-50%,-100")
	if err != nil || len(deltas) != 5 || !deltas[0].IsPercent || deltas[4].IsPercent {
		t.Fatalf("ParseTimingDeltas unexpected: %+v err=%v", deltas, err)
	}
	v1, cl1, err := ApplyTimingDelta(896, deltas[2], 586, 65535) // -10% => 806
	if err != nil || cl1 || v1 != 806 {
		t.Fatalf("ApplyTimingDelta(-10%% of 896) = (%d, %v, %v), want (806, false, nil)", v1, cl1, err)
	}
	v2, cl2, err := ApplyTimingDelta(896, deltas[3], 586, 65535) // -50% => 448 -> clamped to 586!
	if err != nil || !cl2 || v2 != 586 {
		t.Fatalf("ApplyTimingDelta(-50%% of 896) = (%d, %v, %v), want (586, true, nil)", v2, cl2, err)
	}

	// Custom candidate parser + DO-NOT-TOUCH validation
	cands, err := ParseCustomDGORegs("0x0084:0x04,0x08;0x0085/0x0f:0x01")
	if err != nil || len(cands) != 3 || cands[2].Mask != 0x0f || ValidateDGOCandidates(cands) != nil {
		t.Fatalf("ParseCustomDGORegs unexpected: %+v err=%v", cands, err)
	}
	badCands, _ := ParseCustomDGORegs("0x0000:0x01")
	if err := ValidateDGOCandidates(badCands); err == nil {
		t.Fatal("expected DO-NOT-TOUCH 0x0000 to fail ValidateDGOCandidates")
	}
	for _, prof := range []string{"safe", "broad"} {
		p, err := BuiltinDGOCandidateProfile(prof)
		if err != nil || len(p) == 0 || ValidateDGOCandidates(p) != nil {
			t.Fatalf("builtin profile %q failed validation: len=%d err=%v", prof, len(p), err)
		}
	}
}

// fakeDgoTimingSession extends fakeProbeSession with CMD 14..17 support to test
// Spi8DumpRange, ReadDGOState, RunDgoSingleScan, RunTimingAudit, and RunTimingProbe end-to-end.
type fakeDgoTimingSession struct {
	*fakeProbeSession
	ctxMode         uint32
	tgHMAX          uint32
	tgVMAX          uint32
	origTGHMAX      uint32
	origTGVMAX      uint32
	mmioActive      bool
	slvsErrL0       uint32
	errAtHMAXBelow  uint32 // triggers SLVS-EC link error when tgHMAX < threshold
	errAtSpi8Reg    uint16 // triggers SLVS-EC link error when this reg != 0
}

func newFakeDgoTimingSession() *fakeDgoTimingSession {
	base := newFakeProbeSession()
	// Populate rich IMX609 page 0..1 defaults.
	base.spi8Regs[0x0016] = 0x06
	base.spi8Regs[0x0017] = 0x09
	base.spi8Regs[0x0043] = 0x00
	base.spi8Regs[0x0084] = 0x00
	base.spi8Regs[0x0085] = 0x03
	base.spi8Regs[0x0086] = 0x00
	base.spi8Regs[0x0b39] = 0xdc
	base.spi8Regs[0x0b3a] = 0x03

	s := &fakeDgoTimingSession{
		fakeProbeSession: base,
		ctxMode:          12, // M12 DX 5.4K (HMAX=896, VMAX=988, 34.6% idle H-ticks!)
		tgHMAX:           896,
		tgVMAX:           988,
		origTGHMAX:       896,
		origTGVMAX:       988,
		errAtHMAXBelow:   760,
		errAtSpi8Reg:     0x0086,
	}

	const w, h uint32 = 64, 64
	const pitch uint32 = w * 2
	base.makeSlotFrame = func(slot, mode uint32, _ *mockZ8Camera) (RawBufHeader, []byte) {
		var px []byte
		r84 := base.spi8Regs[0x0084]
		switch {
		case r84 == 0x04: // Fused Single-Stream DGO hit!
			px = makeSyntheticHDRBayer14(w, h, 120, 4.5, 12800, 1.0, 1.0, 16383, 0)
		case r84 == 0x08: // 2-row interleaved DGO hit!
			px = makeSyntheticHDRBayer14(w, h, 400, 10.0, 3000, 2.4, 1.0, 16383, 0)
		case r84 == 0x01: // Base-HCG (raw 6x gain clipping highlights)
			px = makeSyntheticHDRBayer14(w, h, 720, 8.0, 12800*6.0, 1.0, 1.0, 16383, 0)
		default: // Base-LCG
			px = makeSyntheticHDRBayer14(w, h, 120, 18.0, 12800, 1.0, 1.0, 16383, 0)
		}
		return RawBufHeader{Format: 4, Pitch: pitch, Width: w, Height: h, HeaderLen: 24, PayloadLen: uint32(len(px))}, px
	}
	return s
}

func (s *fakeDgoTimingSession) Exec(c cmds.Command) (transport.Result, error) {
	if c.Wire.Code == 0x94fe && len(c.Wire.Params) >= 3 && c.Wire.Params[0] == 0xf033 {
		va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
		if va == NKNProbeMboxVA+MboxOffReqSeq {
			res, err := s.mockZ8Camera.Exec(c)
			s.handleExtendedMailboxCmd()
			return res, err
		}
	}
	return s.fakeProbeSession.Exec(c)
}

func (s *fakeDgoTimingSession) handleExtendedMailboxCmd() {
	h := s.readMboxHdr()
	if h.ReqSeq == h.AckSeq {
		return
	}
	switch h.Cmd {
	case NKNPrbCmdSpi8Restore:
		target := uint32(h.Arg0)
		if target == NKNProbeRestoreAll || target == NKNProbeRestoreMMIO {
			s.tgHMAX = s.origTGHMAX
			s.tgVMAX = s.origTGVMAX
			s.mmioActive = false
			h.OvlState &^= NKNPrbStMmioOvrActive
			s.writeMboxHdr(h)
		}
		s.fakeProbeSession.handleMailboxCmd()
		return
	case NKNPrbCmdSpi8DumpRange:
		s.cmdHistory = append(s.cmdHistory, h.Cmd)
		start := uint16(h.Arg0)
		length := uint32(h.Arg1)
		out := make([]byte, length)
		for i := uint32(0); i < length; i++ {
			out[i] = s.spi8Regs[uint16(uint32(start)+i)]
		}
		s.writeMem(NKNProbeMboxVA+MboxOffPayload, out)
		h.Status = NKNPrbOK
		h.RespLen = length
		h.AckSeq = h.ReqSeq
		s.writeMboxHdr(h)
		return
	case NKNPrbCmdTimingMeasure:
		s.cmdHistory = append(s.cmdHistory, h.Cmd)
		if s.tgHMAX < s.errAtHMAXBelow {
			s.slvsErrL0 |= 0x00000001
		}
		lineUs := float64(s.tgHMAX) * 1e6 / float64(IMX609INCKHz)
		sofUs := uint32(math.Round(909.0 * lineUs))
		vdUs := uint32(math.Round(float64(s.tgVMAX) * lineUs))
		vblankUs := uint32(0)
		if vdUs > sofUs {
			vblankUs = vdUs - sofUs
		}
		tr := &TimingReport{
			CntFrqHz:         24_000_000,
			SamplesCollected: 4,
			SOFSamples:       4,
			ElapsedUs:        vdUs * 4,
			VDPeriodMinUs:    vdUs,
			VDPeriodAvgUs:    vdUs,
			VDPeriodMaxUs:    vdUs,
			SOFToEOFMinUs:    sofUs,
			SOFToEOFAvgUs:    sofUs,
			SOFToEOFMaxUs:    sofUs,
			VBlankAvgUs:      vblankUs,
			Flags:            NKNPrbTimingFVDRAMLive | NKNPrbTimingFSOFLive,
			CtxMode:          s.ctxMode,
			CtxHMAX:          uint16(s.tgHMAX),
			CtxVMAX:          uint16(s.tgVMAX),
			TGRegs: []CMOSSnapReg{
				{Addr: SC2007TGCh1HMAXAddr, Val: ((s.tgHMAX - 1) << 16) | (s.tgHMAX - 1)},
				{Addr: SC2007TGCh1VMAXAddr, Val: s.tgVMAX - 1},
			},
			LinkErrRegs: []CMOSSnapReg{
				{Addr: SC2007SLVSECL0GlobalErr, Val: s.slvsErrL0},
				{Addr: SC2007SLVSECL1GlobalErr, Val: 0},
			},
			IMXTimingRegs: []IMX609RegRead{
				{Reg: 0x0b39, Val: s.spi8Regs[0x0b39], OK: true},
				{Reg: 0x0b3a, Val: s.spi8Regs[0x0b3a], OK: true},
			},
			VDPeriodsUs: []uint32{vdUs, vdUs, vdUs, vdUs},
			SOFToEOFUs:  []uint32{sofUs, sofUs, sofUs, sofUs},
		}
		pay := EncodeTimingReport(tr)
		s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
		h.Status = NKNPrbOK
		h.RespLen = uint32(len(pay))
		h.AckSeq = h.ReqSeq
		s.writeMboxHdr(h)
		return
	case NKNPrbCmdDgoState:
		s.cmdHistory = append(s.cmdHistory, h.Cmd)
		if s.errAtSpi8Reg != 0 && s.spi8Regs[s.errAtSpi8Reg] != 0 {
			s.slvsErrL0 |= 0x00000010
		}
		page0 := make([]byte, 256)
		for i := 0; i < 256; i++ {
			page0[i] = s.spi8Regs[uint16(i)]
		}
		st := &DGOStateReport{
			VDSeq:               h.VDSeq,
			TSUs:                123456,
			Reg0084Stage:        s.spi8Regs[0x0084],
			DualStreamFlag:      s.ctxMode == 0,
			Spi8Hz:              20_000_000,
			ActiveSpi8Overrides: h.ActiveOverrides,
			IMXPage0OK:          true,
			SZInfoPtr:           0x0a05123400,
			RAMVDCnt:            100,
			CTX:                 DGOStreamCtx{ModeID: s.ctxMode, HMAX: uint16(s.tgHMAX), VMAX: uint16(s.tgVMAX), PPC: [4]uint32{0x1000, 0x1000, 0x1000, 0x1000}},
			SH:                  DGOStreamCtx{ModeID: s.ctxMode, HMAX: uint16(s.tgHMAX), VMAX: uint16(s.tgVMAX), PPC: [4]uint32{0x1000, 0x1000, 0x1000, 0x1000}},
			IMXPage0:            page0,
			SC2007Regs: []CMOSSnapReg{
				{Addr: SC2007SLVSECL0GlobalErr, Val: s.slvsErrL0},
				{Addr: SC2007SLVSECL1GlobalErr, Val: 0},
			},
		}
		pay := EncodeDGOStateReport(st)
		s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
		h.Status = NKNPrbOK
		h.RespLen = uint32(len(pay))
		h.AckSeq = h.ReqSeq
		s.writeMboxHdr(h)
		return
	case NKNPrbCmdTimingApply:
		s.cmdHistory = append(s.cmdHistory, h.Cmd)
		reqBytes := s.readMem(NKNProbeMboxVA+MboxOffPayload, NKNProbeTApplySize)
		req, err := DecodeTimingApplyRequest(reqBytes)
		if err != nil {
			h.Status = NKNPrbErrBadArg
			h.AckSeq = h.ReqSeq
			s.writeMboxHdr(h)
			return
		}
		resp := &TimingApplyResponse{
			TTLVDs:     req.TTLVDs,
			VDSeqArmed: h.VDSeq,
		}
		for _, m := range req.MMIO {
			var orig uint32
			switch m.Addr {
			case SC2007TGCh1HMAXAddr:
				orig = ((s.tgHMAX - 1) << 16) | (s.tgHMAX - 1)
				s.tgHMAX = (m.Val & 0xFFFF) + 1
				s.mmioActive = true
			case SC2007TGCh1VMAXAddr:
				orig = s.tgVMAX - 1
				s.tgVMAX = m.Val + 1
				s.mmioActive = true
			}
			resp.MMIO = append(resp.MMIO, TimingApplyMMIOResp{Addr: m.Addr, OrigVal: orig, AppliedVal: m.Val})
		}
		for _, sp := range req.Spi8 {
			orig := s.spi8Regs[sp.Reg]
			if _, ok := s.spi8Orig[sp.Reg]; !ok {
				s.spi8Orig[sp.Reg] = orig
			}
			s.spi8Regs[sp.Reg] = sp.Val
			resp.Spi8 = append(resp.Spi8, TimingApplySpi8Resp{Reg: sp.Reg, OrigVal: orig, AppliedVal: sp.Val})
		}
		if s.mmioActive {
			h.OvlState |= NKNPrbStMmioOvrActive
			resp.ActiveMMIOTotal = uint32(len(resp.MMIO))
		}
		resp.ActiveSpi8Total = uint32(len(s.spi8Orig))
		pay := EncodeTimingApplyResponse(resp)
		s.writeMem(NKNProbeMboxVA+MboxOffPayload, pay)
		h.Status = NKNPrbOK
		h.RespLen = uint32(len(pay))
		h.AckSeq = h.ReqSeq
		s.writeMboxHdr(h)
		return
	default:
		s.fakeProbeSession.handleMailboxCmd()
	}
}

func TestEndToEndSpi8DumpDiffDgoSingleScanAndTimingProbe(t *testing.T) {
	f := newFakeDgoTimingSession()
	cli := NewProbeClient(f, &cmds.Builder{})
	cli.PollInterval = time.Millisecond

	// 1. Cross-page Spi8DumpRange (>3840 B multi-chunk!) + side-by-side diff
	dumpBase, err := cli.Spi8DumpRange(0x0000, 4096)
	if err != nil || dumpBase.Length != 4096 || dumpBase.Entries[0x16].Val != 0x06 || dumpBase.Entries[0x17].Val != 0x09 {
		t.Fatalf("Spi8DumpRange(4096) failed: err=%v len=%d", err, dumpBase.Length)
	}
	basePath := filepath.Join(t.TempDir(), "base.json")
	rawBase, _ := json.MarshalIndent(dumpBase, "", "  ")
	if err := os.WriteFile(basePath, rawBase, 0o644); err != nil {
		t.Fatal(err)
	}
	f.spi8Regs[0x0084] = 0x05 // b0(0->1),b2(0->1)
	dumpCur, err := cli.Spi8DumpRange(0x0000, 0x200)
	if err != nil {
		t.Fatalf("Spi8DumpRange(0x200): %v", err)
	}
	loadedBase, err := LoadSpi8DumpFile(basePath)
	if err != nil {
		t.Fatalf("LoadSpi8DumpFile: %v", err)
	}
	diff := DiffSpi8Dumps(loadedBase, dumpCur)
	if diff.ChangedCount != 1 || diff.Changes[0].Reg != 0x0084 || diff.Changes[0].ChangedBits != "b0(0->1),b2(0->1)" {
		t.Fatalf("DiffSpi8Dumps mismatch: %+v", diff)
	}
	f.spi8Regs[0x0084] = 0x00

	// 2. ReadDGOState + RunTimingAudit
	dgoSt, err := cli.ReadDGOState()
	if err != nil || dgoSt.DualStreamFlag || !strings.Contains(dgoSt.ReadoutTopology, "SINGLE_STREAM") || dgoSt.CTX.ModeID != 12 {
		t.Fatalf("ReadDGOState unexpected: %+v err=%v", dgoSt, err)
	}
	audit, err := cli.RunTimingAudit(6, 1000)
	if err != nil || audit.LiveTGHMAX != 896 || audit.Budget.IdleHTicksVsFastest != 310 {
		t.Fatalf("RunTimingAudit unexpected: %+v err=%v", audit, err)
	}

	// 3. RunDgoSingleScan: detects HIT_FUSED_DGO (0x0084=0x04), HIT_INTERLEAVED_DGO (0x0084=0x08),
	//    STOCK_LCG (0x0084=0x10), and LINK_ERR (0x0086=0x01) + ranks hits + always restores!
	scanDir := t.TempDir()
	scanRep, err := cli.RunDgoSingleScan(context.Background(), DgoSingleScanOptions{
		Profile:     "custom",
		CustomRegs:  "0x0084:0x10,0x04,0x08;0x0086:0x01",
		VDSync:      true,
		TTLVDs:      6,
		CaptureMode: "l1-bayer",
		RawSlot:     3,
		OutDir:      scanDir,
	})
	if err != nil {
		t.Fatalf("RunDgoSingleScan failed: %v", err)
	}
	if !scanRep.RestoredOK || f.spi8Regs[0x0084] != 0x00 || f.spi8Regs[0x0086] != 0x00 {
		t.Fatalf("dgo-single-scan did not restore cleanly: restored=%v r84=0x%02x r86=0x%02x",
			scanRep.RestoredOK, f.spi8Regs[0x0084], f.spi8Regs[0x0086])
	}
	if scanRep.HitCount != 2 || len(scanRep.RankedHits) != 4 {
		t.Fatalf("expected 2 hits / 4 steps, got hits=%d steps=%d", scanRep.HitCount, len(scanRep.RankedHits))
	}
	if scanRep.RankedHits[0].Classification.Verdict != DGOVerdictFusedDGO ||
		scanRep.RankedHits[1].Classification.Verdict != DGOVerdictInterleavedDGO ||
		scanRep.RankedHits[3].Classification.Verdict != DGOVerdictLinkErr {
		t.Fatalf("ranked verdicts mismatch: [0]=%s [1]=%s [2]=%s [3]=%s",
			scanRep.RankedHits[0].Classification.Verdict, scanRep.RankedHits[1].Classification.Verdict,
			scanRep.RankedHits[2].Classification.Verdict, scanRep.RankedHits[3].Classification.Verdict)
	}
	if _, err := os.Stat(filepath.Join(scanDir, "dgo_single_report.json")); err != nil {
		t.Fatalf("dgo_single_report.json missing: %v", err)
	}

	// 4. RunTimingProbe with --abort-on-err:
	//    M12 base HMAX=896; -5% (851) CLEAN, -10% (806) CLEAN, -20% (717 < 760) triggers SLVS-EC LINK_ERR,
	//    -25% MUST NOT RUN (aborted early!) AND TG HMAX MUST be restored back to 896!
	f.slvsErrL0 = 0
	probeDir := t.TempDir()
	tpRep, err := cli.RunTimingProbe(context.Background(), TimingProbeOptions{
		Target:      "xhs",
		DeltasSpec:  "-5%,-10%,-20%,-25%",
		TTLVDs:      8,
		Frames:      4,
		CaptureMode: "l1-bayer",
		RawSlot:     3,
		AbortOnErr:  true,
		OutDir:      probeDir,
	})
	if err != nil {
		t.Fatalf("RunTimingProbe failed: %v", err)
	}
	if !tpRep.AbortedOnError || len(tpRep.Steps) != 3 {
		t.Fatalf("expected abort-on-err after step 3 (-20%%), got aborted=%v steps=%d", tpRep.AbortedOnError, len(tpRep.Steps))
	}
	if tpRep.Steps[0].Verdict != "CLEAN_SPEEDUP" || tpRep.Steps[1].Verdict != "CLEAN_SPEEDUP" || tpRep.Steps[2].Verdict != "LINK_ERR" {
		t.Fatalf("unexpected step verdicts: [0]=%s [1]=%s [2]=%s",
			tpRep.Steps[0].Verdict, tpRep.Steps[1].Verdict, tpRep.Steps[2].Verdict)
	}
	if tpRep.BestCleanIndex != 2 || tpRep.MaxCleanSpeedupPct < 9.5 || !tpRep.RestoredOK || f.tgHMAX != 896 {
		t.Fatalf("timing-probe best/restore mismatch: best=%d speedup=%.2f%% restored=%v tgHMAX=%d",
			tpRep.BestCleanIndex, tpRep.MaxCleanSpeedupPct, tpRep.RestoredOK, f.tgHMAX)
	}
	if _, err := os.Stat(filepath.Join(probeDir, "timing_probe_report.json")); err != nil {
		t.Fatalf("timing_probe_report.json missing: %v", err)
	}
	if !bytes.Contains(mustRead(t, filepath.Join(probeDir, "timing_probe_report.json")), []byte(`"aborted_on_error": true`)) {
		t.Fatal("timing_probe_report.json missing aborted_on_error: true")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return b
}

// TestAutoMaintSensorCommandsReleaseF002BeforePoll proves that with AutoMaint=true,
// Submit closes 0xF002 BEFORE polling ack_seq on SPI8_READ, SPI8_DUMP_RANGE,
// DGO_STATE, and TIMING_MEASURE (including multi-poll outside 0xF001), and that
// RunDgoSingleScan and RunTimingProbe succeed end-to-end without holding 0xF001 open.
func TestAutoMaintSensorCommandsReleaseF002BeforePoll(t *testing.T) {
	ext := newFakeDgoTimingSession()
	sess := newMaintDeadlockSession(ext.fakeProbeSession, ext.handleExtendedMailboxCmd)
	// Require 2 0xF002 releases for TIMING_MEASURE so poll #1 sees ack!=req,
	// closes 0xF002, lets camera finish outside maint, and poll #2 completes cleanly!
	sess.releaseDelayForCmd[NKNPrbCmdTimingMeasure] = 2

	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.SensorPollInterval = time.Millisecond
	cli.DisableInitialWait = true

	// 1. SPI8_READ
	sess.ops = nil
	if data, err := cli.Spi8Read(0x0016, 2); err != nil || !bytes.Equal(data, []byte{0x06, 0x09}) {
		t.Fatalf("AutoMaint Spi8Read = (%x, %v)", data, err)
	}
	assertF002BeforePoll(t, "SPI8_READ", sess.ops)

	// 2. SPI8_DUMP_RANGE
	sess.ops = nil
	if rep, err := cli.Spi8DumpRange(0x0000, 0x40); err != nil || rep.Length != 0x40 || rep.Entries[0x16].Val != 0x06 {
		t.Fatalf("AutoMaint Spi8DumpRange = (%+v, %v)", rep, err)
	}
	assertF002BeforePoll(t, "SPI8_DUMP_RANGE", sess.ops)

	// 3. DGO_STATE
	sess.ops = nil
	if st, err := cli.ReadDGOState(); err != nil || st.CTX.ModeID != 12 {
		t.Fatalf("AutoMaint ReadDGOState = (%+v, %v)", st, err)
	}
	assertF002BeforePoll(t, "DGO_STATE", sess.ops)

	// 4. TIMING_MEASURE (2-poll release cycle!)
	sess.ops = nil
	if meas, err := cli.MeasureTiming(4, 1000); err != nil || meas.SamplesCollected != 4 || meas.CtxHMAX != 896 {
		t.Fatalf("AutoMaint MeasureTiming = (%+v, %v)", meas, err)
	}
	assertF002BeforePoll(t, "TIMING_MEASURE", sess.ops)
	// Verify we performed >= 2 distinct F001..F002 poll cycles after submit!
	pollHdrCount := 0
	for _, op := range sess.ops {
		if op == "F032:HDR" {
			pollHdrCount++
		}
	}
	// 1 HDR read during submit + 2 HDR reads across poll 1 (pending) and poll 2 (complete) = 3!
	if pollHdrCount < 3 {
		t.Fatalf("expected >= 3 F032:HDR reads (submit + 2 polls) for delayed TIMING_MEASURE, got %d in %v", pollHdrCount, sess.ops)
	}

	// 5. End-to-end RunDgoSingleScan & RunTimingProbe with AutoMaint=true
	sess.releaseDelayForCmd[NKNPrbCmdTimingMeasure] = 1
	scanRep, err := cli.RunDgoSingleScan(context.Background(), DgoSingleScanOptions{
		Profile:     "custom",
		CustomRegs:  "0x0084:0x04",
		VDSync:      true,
		TTLVDs:      6,
		CaptureMode: "l1-bayer",
		RawSlot:     3,
	})
	if err != nil || !scanRep.RestoredOK || sess.maintOpen || scanRep.HitCount != 1 {
		t.Fatalf("AutoMaint RunDgoSingleScan failed: err=%v restored=%v maintOpen=%v hits=%d",
			err, scanRep.RestoredOK, sess.maintOpen, scanRep.HitCount)
	}

	ext.slvsErrL0 = 0
	tpRep, err := cli.RunTimingProbe(context.Background(), TimingProbeOptions{
		Target:      "xhs",
		DeltasSpec:  "-5%,-20%",
		TTLVDs:      8,
		Frames:      4,
		CaptureMode: "l1-bayer",
		RawSlot:     3,
		AbortOnErr:  true,
	})
	if err != nil || !tpRep.RestoredOK || !tpRep.AbortedOnError || sess.maintOpen || ext.tgHMAX != 896 {
		t.Fatalf("AutoMaint RunTimingProbe failed: err=%v restored=%v aborted=%v maintOpen=%v tgHMAX=%d",
			err, tpRep.RestoredOK, tpRep.AbortedOnError, sess.maintOpen, ext.tgHMAX)
	}
}

// TestRealSiliconTimingAuditAndDGOPrintFormatting verifies CTMG/CDGO decoding
// and human-readable printing against exact real-silicon Nikon Z 8 Mode 0 values
// (ram_vd=11->7, 0x15083000=0x02490249, 0x15083004=0x000003ff, vd_periods_us median).
func TestRealSiliconTimingAuditAndDGOPrintFormatting(t *testing.T) {
	// Real-silicon Mode 0 CTMG capture fixture.
	ctmgRaw := EncodeTimingReport(&TimingReport{
		CntFrqHz:         24_000_000,
		SamplesCollected: 8,
		SOFSamples:       0,
		ElapsedUs:        435580,
		VDSeqStart:       10962,
		VDSeqEnd:         10972,
		VDPeriodMinUs:    7549,
		VDPeriodAvgUs:    15176,
		VDPeriodMaxUs:    44363,
		Flags:            NKNPrbTimingFVDRAMLive,
		RAMVDStart:       11,
		RAMVDEnd:         7,
		RAMVDPhase:       1,
		CtxMode:          0,
		CtxHMAX:          586,
		CtxVMAX:          1024,
		TGRegs: []CMOSSnapReg{
			{Addr: SC2007TGCh1HMAXAddr, Val: 0x02490249},
			{Addr: SC2007TGCh1VMAXAddr, Val: 0x000003ff},
			{Addr: SC2007TGCh1AltHAddr, Val: 0x02490000},
		},
		LinkErrRegs: []CMOSSnapReg{
			{Addr: SC2007SLVSECL0GlobalErr, Val: 0},
			{Addr: SC2007SLVSECL0ChanStat, Val: 0x000000f0},
		},
		IMXTimingRegs: []IMX609RegRead{
			{Reg: 0x0021, Val: 0xcc, OK: true},
			{Reg: 0x0022, Val: 0x01, OK: true},
			{Reg: 0x0043, Val: 0x01, OK: true},
			{Reg: 0x0084, Val: 0x03, OK: true},
			{Reg: 0x015b, Val: 0x40, OK: true},
			{Reg: 0x015c, Val: 0x0b, OK: true},
			{Reg: 0x0163, Val: 0x00, OK: true},
			{Reg: 0x0164, Val: 0x21, OK: true},
			{Reg: 0x061e, Val: 0xc1, OK: true},
			{Reg: 0x061f, Val: 0x03, OK: true},
			{Reg: 0x0b39, Val: 0x00, OK: true},
			{Reg: 0x0b3a, Val: 0x04, OK: true},
		},
		VDPeriodsUs: []uint32{44363, 16090, 19807, 7549, 7995, 8004, 8539, 9066},
	})

	decTR, err := DecodeTimingReport(ctmgRaw)
	if err != nil {
		t.Fatalf("DecodeTimingReport(real silicon): %v", err)
	}
	// Median of sorted [7549, 7995, 8004, 8539, 9066, 16090, 19807, 44363] = (8539+9066)/2 = 8802
	if decTR.VDPeriodMedUs != 8802 {
		t.Fatalf("VDPeriodMedUs = %d, want 8802", decTR.VDPeriodMedUs)
	}
	audit := BuildTimingAuditReport(decTR)
	if audit.LiveTGHMAX != 586 || audit.LiveTGHMAXRaw != 0x02490249 ||
		audit.LiveTGVMAX != 1024 || audit.LiveTGVMAXRaw != 0x000003ff ||
		audit.LiveIMXVMAX != 1024 || audit.LinkErrTotal != 0 {
		t.Fatalf("real silicon TimingAuditReport mismatch: %+v", audit)
	}

	var tb bytes.Buffer
	PrintTimingAudit(&tb, audit)
	auditOut := tb.String()
	for _, want := range []string{
		"ram_vd=11->7 (phase=1)",
		"med=8802 us",
		"0x15083000=0x02490249",
		"0x15083004=0x000003ff",
		"TG_HMAX=586",
		"TG_VMAX=1024",
		"IMX_VMAX=0x0400 (1024)",
		"YH=460",
		"SLVS_L0_W=2880",
		"SLVS_L1_W=8448",
		"DRAIN_PACE=961",
		"44363, 16090, 19807, 7549",
	} {
		if !strings.Contains(auditOut, want) {
			t.Fatalf("PrintTimingAudit missing %q:\n%s", want, auditOut)
		}
	}

	// Real-silicon CDGO capture with legacy all-zero page0 fallback + valid IMXExtra words.
	cdgoRaw := EncodeDGOStateReport(&DGOStateReport{
		VDSeq:        2983,
		TSUs:         291147651,
		Reg0084Stage: 0x03,
		Spi8Hz:       20_000_000,
		IMXPage0OK:   true,
		SZInfoPtr:    0x0000000a155d78c0,
		RAMVDCnt:     12,
		CTX:          DGOStreamCtx{ModeID: 0, HMAX: 586, VMAX: 1024},
		SH:           DGOStreamCtx{ModeID: 0, HMAX: 586, VMAX: 1024},
		IMXPage0:     make([]byte, 256), // all-zero from legacy multi-byte read
		IMXExtra: []IMX609RegRead{
			{Reg: 0x015b, Val: 0x40, OK: true},
			{Reg: 0x015c, Val: 0x0b, OK: true},
			{Reg: 0x0163, Val: 0x00, OK: true},
			{Reg: 0x0164, Val: 0x21, OK: true},
			{Reg: 0x061e, Val: 0xc1, OK: true},
			{Reg: 0x061f, Val: 0x03, OK: true},
			{Reg: 0x0b39, Val: 0x00, OK: true},
			{Reg: 0x0b3a, Val: 0x04, OK: true},
		},
	})
	decDGO, err := DecodeDGOStateReport(cdgoRaw)
	if err != nil {
		t.Fatalf("DecodeDGOStateReport: %v", err)
	}
	if !decDGO.IMXPage0AllZero || decDGO.Reg0084Live != 0x03 {
		t.Fatalf("expected all-zero page0 fallback to Reg0084Stage=0x03, got allZero=%v live=0x%02x",
			decDGO.IMXPage0AllZero, decDGO.Reg0084Live)
	}
	var db bytes.Buffer
	PrintDGOState(&db, decDGO)
	dgoOut := db.String()
	for _, want := range []string{
		"ram_vd=12",
		"sz_info=0x0000000a155d78c0",
		"SLVS_L0_W=2880",
		"SLVS_L1_W=8448",
		"DRAIN_PACE=961",
		"IMX_VMAX=0x0400(1024)",
		"page0 all-zero",
	} {
		if !strings.Contains(dgoOut, want) {
			t.Fatalf("PrintDGOState missing %q:\n%s", want, dgoOut)
		}
	}
}
