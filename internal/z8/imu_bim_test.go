// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"math"
	"strings"
	"testing"
)

func buildTestCBIMPacket(compact bool) *CBIMPacket {
	flags := CBIMFlagHasAccel | CBIMFlagRawPre
	if compact {
		flags |= CBIMFlagCompact16B
	} else {
		flags |= CBIMFlagHasIBISRaw
	}
	frames := []CBIMFrameMeta{
		{FID: 0x1001, TStartUs: 20000, ExposureUs: 4000, Flags: CBIMFrameFlagValid | CBIMFrameFlagPrerelease},
		{FID: 0x1002, TStartUs: 70000, ExposureUs: 4000, Flags: CBIMFrameFlagValid},
	}
	// Real Z 8 IIM-42351 PCB landscape resting vector (~1.018g, small roll/pitch).
	samples := []CBIMSample{
		{TRelUs: 0, DYaw: 0, DPitch: 0, DRoll: 0, IBISX: 100, IBISY: -50, IBISRoll: 10, AxQ14: -16126, AyQ14: 1446, AzQ14: 4052},
		{TRelUs: 10000, DYaw: 120, DPitch: -80, DRoll: 40, IBISX: 108, IBISY: -44, IBISRoll: 12, AxQ14: -16120, AyQ14: 1450, AzQ14: 4048},
		{TRelUs: 20000, DYaw: 150, DPitch: -60, DRoll: 30, IBISX: 112, IBISY: -40, IBISRoll: 15, AxQ14: -16130, AyQ14: 1440, AzQ14: 4055},
		{TRelUs: 30000, DYaw: 90, DPitch: -40, DRoll: 20, IBISX: 110, IBISY: -42, IBISRoll: 14, AxQ14: -16126, AyQ14: 1446, AzQ14: 4052},
		{TRelUs: 70000, DYaw: -40, DPitch: 50, DRoll: -10, IBISX: 106, IBISY: -48, IBISRoll: 11, AxQ14: -16128, AyQ14: 1444, AzQ14: 4050},
		{TRelUs: 80000, DYaw: -20, DPitch: 25, DRoll: -5, IBISX: 104, IBISY: -50, IBISRoll: 10, AxQ14: -16124, AyQ14: 1448, AzQ14: 4054},
	}
	if compact {
		for i := range samples {
			samples[i].IBISX = 0
			samples[i].IBISY = 0
			samples[i].IBISRoll = 0
			samples[i].Flags = 0
		}
	}
	return &CBIMPacket{
		Header: CBIMHeader{
			Flags:         flags,
			FirstFID:      0x1001,
			Focal10x:      500, // 50.0 mm
			SensorPitchNm: CBIMDefaultPitchNm,
			ReadoutUs:     3700,
			ImgW:          8256,
			ImgH:          5504,
			AxisCfg:       CBIMAccelMapZ8PCB,
			TBaseUs:       1234567890,
		},
		Frames:  frames,
		Samples: samples,
	}
}

func TestCBIMFullAndCompactRoundTripAndSummary(t *testing.T) {
	// 1. 24 B Full layout (HAS_IBIS_RAW | HAS_ACCEL | RAWPRE).
	fullIn := buildTestCBIMPacket(false)
	fullRaw, err := EncodeCBIM(fullIn)
	if err != nil {
		t.Fatalf("EncodeCBIM(full): %v", err)
	}
	wantFullLen := CBIMHdrBytes + 2*CBIMFrameMetaSize + 6*CBIMSample24Size
	if len(fullRaw) != wantFullLen {
		t.Fatalf("full CBIM len=%d want %d", len(fullRaw), wantFullLen)
	}
	if !IsCBIM(fullRaw) {
		t.Fatal("IsCBIM(fullRaw) = false")
	}
	fullOut, err := ParseCBIM(fullRaw)
	if err != nil {
		t.Fatalf("ParseCBIM(full): %v", err)
	}
	if fullOut.IsCompact16B() || !fullOut.HasIBISRaw() || fullOut.SampleStride != CBIMSample24Size {
		t.Fatalf("full layout flags/stride mismatch: %+v", fullOut)
	}
	if len(fullOut.Frames) != 2 || len(fullOut.Samples) != 6 || fullOut.Samples[1].IBISX != 108 || fullOut.Samples[1].AxQ14 != -16120 {
		t.Fatalf("full round-trip payload mismatch: %+v", fullOut.Samples[1])
	}

	sum := SummarizeCBIM(fullOut)
	if sum.Format != "cbim_v1" || sum.Compact16B || !sum.HasIBISRaw || !sum.HasAccel || !sum.RawPre ||
		sum.FrameCount != 2 || sum.PrereleaseFrames != 1 || sum.SampleCount != 6 ||
		sum.AxisMapName != "Z8_PCB" || sum.Horizon == nil || !sum.Horizon.Valid {
		t.Fatalf("SummarizeCBIM(full) unexpected: %+v", sum)
	}
	// Z 8 PCB resting vector (-16126, 1446, 4052) -> gx=+1446, gy=+16126, gz=+4052:
	// |g| ~= 1.018g, roll = atan2(1446, 16126) ~= +5.12 deg, pitch = atan2(4052, hypot(1446,16126)) ~= +14.06 deg.
	if math.Abs(sum.Horizon.GravityMagG-1.018) > 0.01 ||
		math.Abs(sum.Horizon.RollDeg-5.12) > 0.15 ||
		math.Abs(sum.Horizon.PitchDeg-14.06) > 0.15 {
		t.Fatalf("unexpected Z8_PCB horizon estimate: %+v", sum.Horizon)
	}
	var fmtBuf bytes.Buffer
	FormatCBIMSummary(&fmtBuf, sum, "BURST01.BIM")
	for _, want := range []string{"24 B/sample (Full)", "HAS_IBIS_RAW", "Z8_PCB", "VERIFIED", "50.0 mm"} {
		if !strings.Contains(fmtBuf.String(), want) {
			t.Fatalf("FormatCBIMSummary missing %q:\n%s", want, fmtBuf.String())
		}
	}

	// 2. 16 B Compact layout (COMPACT_16B | HAS_ACCEL | RAWPRE).
	cmpIn := buildTestCBIMPacket(true)
	cmpRaw, err := EncodeCBIM(cmpIn)
	if err != nil {
		t.Fatalf("EncodeCBIM(compact): %v", err)
	}
	wantCmpLen := CBIMHdrBytes + 2*CBIMFrameMetaSize + 6*CBIMSample16Size
	if len(cmpRaw) != wantCmpLen {
		t.Fatalf("compact CBIM len=%d want %d", len(cmpRaw), wantCmpLen)
	}
	cmpOut, err := ParseCBIM(cmpRaw)
	if err != nil {
		t.Fatalf("ParseCBIM(compact): %v", err)
	}
	if !cmpOut.IsCompact16B() || cmpOut.HasIBISRaw() || cmpOut.SampleStride != CBIMSample16Size {
		t.Fatalf("compact layout flags/stride mismatch: %+v", cmpOut)
	}
	if cmpOut.Samples[2].DYaw != 150 || cmpOut.Samples[2].AxQ14 != -16130 {
		t.Fatalf("compact sample[2] mismatch: %+v", cmpOut.Samples[2])
	}
	cmpSum := SummarizeCBIM(cmpOut)
	var cmpBuf bytes.Buffer
	FormatCBIMSummary(&cmpBuf, cmpSum, "COMPACT.BIM")
	if !strings.Contains(cmpBuf.String(), "16 B/sample (Compact)") {
		t.Fatalf("FormatCBIMSummary(compact) missing compact label:\n%s", cmpBuf.String())
	}
}

func TestCBIMRejectsCorruptContradictoryAndNonMonotonic(t *testing.T) {
	goodRaw, err := EncodeCBIM(buildTestCBIMPacket(false))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Corrupt header CRC (checked BEFORE payload CRC!).
	badHdr := append([]byte(nil), goodRaw...)
	badHdr[0x14] ^= 0x01 // focal_10x byte
	if _, err := ParseCBIM(badHdr); err == nil || !strings.Contains(err.Error(), "header IEEE CRC-32 mismatch") {
		t.Fatalf("expected header IEEE CRC-32 rejection, got %v", err)
	}

	// 2. Corrupt payload CRC (header valid, payload tampered).
	badPay := append([]byte(nil), goodRaw...)
	badPay[len(badPay)-1] ^= 0xFF
	if _, err := ParseCBIM(badPay); err == nil || !strings.Contains(err.Error(), "payload IEEE CRC-32 mismatch") {
		t.Fatalf("expected payload IEEE CRC-32 rejection, got %v", err)
	}

	// 3. Contradictory flags: COMPACT_16B | HAS_IBIS_RAW rejected by BOTH EncodeCBIM & ParseCBIM!
	contraPkt := buildTestCBIMPacket(true)
	contraPkt.Header.Flags |= CBIMFlagHasIBISRaw
	if _, err := EncodeCBIM(contraPkt); err == nil || !strings.Contains(err.Error(), "contradicting flags") {
		t.Fatalf("EncodeCBIM must reject COMPACT_16B|HAS_IBIS_RAW, got %v", err)
	}
	// Wire-level contradictory flags with recomputed header_crc32 must also fail ParseCBIM.
	wireContra := append([]byte(nil), goodRaw...)
	le := binary.LittleEndian
	le.PutUint32(wireContra[0x08:0x0C], CBIMFlagCompact16B|CBIMFlagHasIBISRaw|CBIMFlagHasAccel)
	le.PutUint32(wireContra[0x3C:0x40], crc32.ChecksumIEEE(wireContra[:0x3C]))
	if _, err := ParseCBIM(wireContra); err == nil || !strings.Contains(err.Error(), "contradicting flags") {
		t.Fatalf("ParseCBIM must reject COMPACT_16B|HAS_IBIS_RAW, got %v", err)
	}

	// 4. Non-monotonic sample timestamps rejected by EncodeCBIM & ParseCBIM.
	nonMono := buildTestCBIMPacket(true)
	nonMono.Samples[3].TRelUs = nonMono.Samples[2].TRelUs // equal -> non-monotonic
	if _, err := EncodeCBIM(nonMono); err == nil || !strings.Contains(err.Error(), "non-monotonic") {
		t.Fatalf("EncodeCBIM must reject non-monotonic t_rel_us, got %v", err)
	}

	// 5. Truncated payload rejected.
	if _, err := ParseCBIM(goodRaw[:len(goodRaw)-4]); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("ParseCBIM must reject truncated packet, got %v", err)
	}
}

func TestCBIMHorizonAxisPresets(t *testing.T) {
	// Level gravity (0, +1g, 0) in CAM_YUP -> roll=0, pitch=0.
	h1, err := EstimateCBIMHorizonFromVec(0, 16384, 0, CBIMAccelMapCamYUp)
	if err != nil || !h1.Valid || math.Abs(h1.RollDeg) > 1e-6 || math.Abs(h1.PitchDeg) > 1e-6 {
		t.Fatalf("CAM_YUP level mismatch: %+v err=%v", h1, err)
	}
	// Level gravity (0, 0, +1g) in ZUP -> right=ay=0, up=az=+1g, fwd=ax=0 -> roll=0, pitch=0.
	h2, err := EstimateCBIMHorizonFromVec(0, 0, 16384, CBIMAccelMapZUp)
	if err != nil || !h2.Valid || math.Abs(h2.RollDeg) > 1e-6 || math.Abs(h2.PitchDeg) > 1e-6 {
		t.Fatalf("ZUP level mismatch: %+v err=%v", h2, err)
	}
	// Level gravity (-1g, 0, 0) in Z8_PCB -> right=ay=0, up=-ax=+1g, fwd=az=0 -> roll=0, pitch=0.
	h3, err := EstimateCBIMHorizonFromVec(-16384, 0, 0, CBIMAccelMapZ8PCB)
	if err != nil || !h3.Valid || math.Abs(h3.RollDeg) > 1e-6 || math.Abs(h3.PitchDeg) > 1e-6 {
		t.Fatalf("Z8_PCB level mismatch: %+v err=%v", h3, err)
	}
	// Near-zero free-fall vector -> Valid=false.
	h0, err := EstimateCBIMHorizonFromVec(100, 100, 100, CBIMAccelMapZ8PCB)
	if err != nil || h0.Valid {
		t.Fatalf("expected invalid horizon on ~0g vector, got %+v err=%v", h0, err)
	}
}

func TestCBIMRateParityAndBIM2GCSV(t *testing.T) {
	// Verify exact 0-LSB integer math parity with mod_gyro.c:mod_gyro_compute_rate():
	// prev -> cur over dt=10000 us, focal_10x=500 (50.0 mm):
	// dpitch=-80, dyaw=120, droll=40, dIbisX=+8, dIbisY=+6, dIbisRoll=+2.
	prev := CBIMSample{TRelUs: 0, IBISX: 100, IBISY: -50, IBISRoll: 10}
	cur := CBIMSample{TRelUs: 10000, DYaw: 120, DPitch: -80, DRoll: 40, IBISX: 108, IBISY: -44, IBISRoll: 12}

	gxRaw, gyRaw, gzRaw, ok := ComputeCBIMGyroRate(prev, cur, false, 500)
	if !ok {
		t.Fatal("ComputeCBIMGyroRate(raw) returned ok=false")
	}
	// Expected:
	// gx = round(-80 * 213052887 / 10000000) = round(-1704.423096) = -1704
	// gy = round(120 * 213052887 / 10000000) = round(2556.634644) = 2557
	// gz = round(40 * 213052887 / 10000000)  = round(852.211548)  = 852
	if gxRaw != -1704 || gyRaw != 2557 || gzRaw != 852 {
		t.Fatalf("ComputeCBIMGyroRate(raw) = (%d,%d,%d), want (-1704,2557,852)", gxRaw, gyRaw, gzRaw)
	}

	gxComp, gyComp, gzComp, ok := ComputeCBIMGyroRate(prev, cur, true, 500)
	if !ok {
		t.Fatal("ComputeCBIMGyroRate(ibis) returned ok=false")
	}
	// Expected IBIS delta terms (focal_10x=500, dt=10000 -> denIbis=5000000):
	// dIbisX=+8 -> round(8 * 62500000 / 5000000) = 100 -> gy = 2557 - 100 = 2457
	// dIbisY=+6 -> round(6 * 62500000 / 5000000) = 75  -> gx = -1704 + 75 = -1629
	// dRollEff = 40 + (12 - 10) = 42 -> round(42 * 213052887 / 10000000) = round(894.8221254) = 895
	if gxComp != -1629 || gyComp != 2457 || gzComp != 895 {
		t.Fatalf("ComputeCBIMGyroRate(ibis) = (%d,%d,%d), want (-1629,2457,895)", gxComp, gyComp, gzComp)
	}

	// Full BIM -> GCSV conversion & Gyroflow v1.3 self-validation (both IBIS-comp and body-raw).
	pkt := buildTestCBIMPacket(false)
	var gcsvBuf bytes.Buffer
	rows, err := ConvertCBIMToGCSV(pkt, BIM2GCSVOptions{}, &gcsvBuf)
	if err != nil {
		t.Fatalf("ConvertCBIMToGCSV(default ibis): %v", err)
	}
	if rows != 5 {
		t.Fatalf("rows=%d want 5", rows)
	}
	txt := gcsvBuf.String()
	for _, want := range []string{
		"GYROFLOW IMU LOG\n",
		"version,1.3\n",
		"frame_readout_time,3.700\n",
		"note,mode=rawpre;lens_mm=50.0;ibis_comp=1;src=CBIM_v1\n",
		"5000,-1629,2457,895,-16120,1450,4048\n",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("bim2gcsv output missing %q:\n%s", want, txt)
		}
	}
	gSum, err := ValidateGyroflowGCSV(gcsvBuf.Bytes())
	if err != nil {
		t.Fatalf("ValidateGyroflowGCSV(bim2gcsv output): %v", err)
	}
	if !gSum.HasAccel || gSum.SampleCount != 5 || math.Abs(gSum.FrameReadoutMs-3.7) > 1e-6 ||
		gSum.NoteFields["ibis_comp"] != "1" || gSum.NoteFields["src"] != "CBIM_v1" || !gSum.HorizonValid {
		t.Fatalf("validated bim2gcsv summary unexpected: %+v", gSum)
	}

	// Body-raw override + AlignFrame0.
	noIBIS := false
	var rawBuf bytes.Buffer
	rows2, err := ConvertCBIMToGCSV(pkt, BIM2GCSVOptions{IBISComp: &noIBIS, AlignFrame0: true}, &rawBuf)
	if err != nil || rows2 != 5 {
		t.Fatalf("ConvertCBIMToGCSV(raw+align0): rows=%d err=%v", rows2, err)
	}
	if !strings.Contains(rawBuf.String(), "ibis_comp=0") || !strings.Contains(rawBuf.String(), "-15000,-1704,2557,852,") {
		t.Fatalf("bim2gcsv raw+align0 output unexpected:\n%s", rawBuf.String())
	}
}
