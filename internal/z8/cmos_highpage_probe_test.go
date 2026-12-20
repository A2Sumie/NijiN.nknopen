// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

func TestHighPageCatalogAndAllSixPresetsBuildAndEncode(t *testing.T) {
	cat := HighPagePresetCatalog()
	if len(cat) != 6 {
		t.Fatalf("expected 6 high-page presets, got %d", len(cat))
	}

	// Verify all 6 presets build, validate, and encode into valid CRC-32 NKNJ packets.
	wantRanks := map[string]int{
		HighPagePresetRO:          1,
		HighPagePresetOBPedestal:  2,
		HighPagePresetOp09ISO6400: 3,
		HighPagePresetDRAMDrain:   4,
		HighPagePresetHROICrop:    6,
		HighPagePresetModeToggles: 7,
	}
	le := binary.LittleEndian

	for _, info := range cat {
		if wantRanks[info.Name] != info.Rank {
			t.Fatalf("preset %q rank=%d want %d", info.Name, info.Rank, wantRanks[info.Name])
		}
		byID, ok := LookupHighPagePresetByJobID(info.JobID)
		if !ok || byID.Name != info.Name {
			t.Fatalf("LookupHighPagePresetByJobID(0x%08x) failed for %q", info.JobID, info.Name)
		}

		spec, err := BuildHighPageProbeJobSpec(info.Name, 8)
		if err != nil {
			t.Fatalf("BuildHighPageProbeJobSpec(%q): %v", info.Name, err)
		}
		if err := ValidateHighPageProbeSpec(spec); err != nil {
			t.Fatalf("ValidateHighPageProbeSpec(%q): %v", info.Name, err)
		}
		if info.Mutating != JobSpecHasMutatingOps(spec) {
			t.Fatalf("preset %q Mutating=%v != JobSpecHasMutatingOps=%v", info.Name, info.Mutating, JobSpecHasMutatingOps(spec))
		}
		pkt, err := EncodeJobPacket(spec)
		if err != nil {
			t.Fatalf("EncodeJobPacket(%q): %v", info.Name, err)
		}
		if string(pkt[0:4]) != "NKNJ" || le.Uint32(pkt[0x08:0x0C]) != uint32(len(pkt)) {
			t.Fatalf("preset %q invalid NKNJ header", info.Name)
		}
		wantCRC := crc32.ChecksumIEEE(pkt[NKNJHdrSize:])
		if gotCRC := le.Uint32(pkt[0x0C:0x10]); gotCRC != wantCRC {
			t.Fatalf("preset %q NKNJ CRC mismatch: got 0x%08x want 0x%08x", info.Name, gotCRC, wantCRC)
		}

		if info.Mutating {
			// Every mutating preset must have VD-synced TTL spi8_write, CHK_SLVSEC_ERR(AbortOnErr), and spi8_restore.
			var writes, chkAbort, restores int
			for _, st := range spec.Steps {
				switch st.Op {
				case "spi8_write":
					writes++
					if !st.VDSync {
						t.Fatalf("preset %q spi8_write to 0x%04x missing VDSync", info.Name, st.A0)
					}
					if ttl := uint32(st.A2 >> 8); ttl != 8 {
						t.Fatalf("preset %q spi8_write to 0x%04x ttl=%d want 8", info.Name, st.A0, ttl)
					}
				case "chk_slvsec_err":
					if st.AbortOnErr {
						chkAbort++
					}
				case "spi8_restore":
					restores++
				}
			}
			if writes == 0 || chkAbort == 0 || restores == 0 {
				t.Fatalf("preset %q missing safety triad: writes=%d chkAbort=%d restores=%d", info.Name, writes, chkAbort, restores)
			}
		}
	}

	// Verify ro-highpage is wired into BuildJobPreset and BuildPresetJobSpec as 100% RO.
	roSpec1, err := BuildJobPreset("ro-highpage")
	if err != nil || JobSpecHasMutatingOps(roSpec1) {
		t.Fatalf("BuildJobPreset(ro-highpage) failed or mutating: err=%v", err)
	}
	roSpec2, err := BuildPresetJobSpec("ro-highpage")
	if err != nil || len(roSpec2.Steps) != len(roSpec1.Steps) {
		t.Fatalf("BuildPresetJobSpec(ro-highpage) mismatch: err=%v len=%d vs %d", err, len(roSpec2.Steps), len(roSpec1.Steps))
	}

	// Verify ro-highpage covers every required >0x3fff, status, OB/H-ROI/DRAM/ramp/op09/mode target.
	covered := make(map[uint16]bool)
	for _, st := range roSpec1.Steps {
		if st.Op == "spi8_dump" || st.Op == "spi8_read" {
			for i := uint64(0); i < st.A1; i++ {
				covered[uint16(st.A0+i)] = true
			}
		}
	}
	requiredRegs := []uint16{
		0x4DC8, 0x4DC9, 0x6300, 0x69AE, 0x69AF, 0x6B40, 0x79D2,
		0x8B01, 0x8B02, 0x8B0D, 0x8B0E, 0x8B19, 0x8B1A, 0x8DBE, 0x8DBF,
		0x015D, 0x0165, 0x0741, 0x0A04, 0x0A15, 0x0A26,
		0x010C, 0x0124, 0x012B, 0x012C, 0x012D, 0x012E, 0x0132, 0x013E, 0x014D, 0x014E,
		0x021E, 0x0223, 0x0601, 0x0604, 0x060B, 0x061E, 0x061F,
		0x0C39, 0x0314, 0x0824, 0x0883, 0x0DB8, 0x184A, 0x184B, 0x18A3, 0x18A4,
		0x19B2, 0x1E10, 0x3E0B, 0x3E0C, 0x3E19,
	}
	for _, r := range requiredRegs {
		if !covered[r] {
			t.Fatalf("ro-highpage missing required register 0x%04x", r)
		}
	}

	// Unknown preset & out-of-range TTL must fail cleanly.
	if _, err := BuildHighPageProbeJobSpec("bogus", 8); err == nil {
		t.Fatal("expected unknown preset to fail")
	}
	if _, err := BuildHighPageProbeJobSpec(HighPagePresetOBPedestal, 61); err == nil {
		t.Fatal("expected ttl_vds=61 to fail")
	}
}

func TestHighPageBlacklistAndNeverBlindSweepEnforcement(t *testing.T) {
	// 1. Hard blacklist: 0x0000..0x0003, 0x008e, 0x0090..0x0098
	hardBlocked := []uint16{
		0x0000, 0x0001, 0x0002, 0x0003,
		0x008E,
		0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097, 0x0098,
	}
	for _, reg := range hardBlocked {
		if err := ValidateHighPageProbeWrite(reg); err == nil {
			t.Fatalf("ValidateHighPageProbeWrite(0x%04x) must refuse hard-blacklisted reg", reg)
		}
		if !IsSPI8Blacklisted(reg) {
			t.Fatalf("IsSPI8Blacklisted(0x%04x) must be true", reg)
		}
		if _, err := BuildGuardedHighPageWriteSteps([]HighPageRegWrite{{Reg: reg, Val: 0x01}}, 8); err == nil {
			t.Fatalf("BuildGuardedHighPageWriteSteps(0x%04x) must refuse hard-blacklisted reg", reg)
		}
		if _, err := EncodeJobPacket(JobSpec{
			Steps: []JobStepSpec{{Op: "spi8_write", A0: uint64(reg), A1: 0x01, A2: 0xFF | (8 << 8)}},
		}); err == nil {
			t.Fatalf("EncodeJobPacket(0x%04x) must refuse hard-blacklisted reg", reg)
		}
	}

	// 2. Never-blind-sweep write guards: 0x0a00..0x0aff, 0x0b40..0x0baa, 0x0200, 0x0206, 0x060b
	neverSweep := []uint16{
		0x0A00, 0x0A26, 0x0A55, 0x0AFF,
		0x0B40, 0x0B6E, 0x0BAA,
		0x0200, 0x0206, 0x060B,
	}
	for _, reg := range neverSweep {
		if bad, _ := IsNeverBlindSweepIMX609Reg(reg); !bad {
			t.Fatalf("IsNeverBlindSweepIMX609Reg(0x%04x) must be true", reg)
		}
		if err := ValidateHighPageProbeWrite(reg); err == nil {
			t.Fatalf("ValidateHighPageProbeWrite(0x%04x) must refuse never-blind-sweep reg", reg)
		}
		if _, err := BuildGuardedHighPageWriteSteps([]HighPageRegWrite{{Reg: reg, Val: 0x01}}, 8); err == nil {
			t.Fatalf("BuildGuardedHighPageWriteSteps(0x%04x) must refuse never-blind-sweep reg", reg)
		}
	}

	// 3. Verified safe targets (including Nikon op09 0x3e0b/0x3e0c and mode toggles 0x0c39/0x3e19) must pass!
	allowed := []uint16{0x012B, 0x014D, 0x061E, 0x010C, 0x0C39, 0x184B, 0x18A3, 0x1E10, 0x0314, 0x3E0B, 0x3E0C, 0x3E19}
	for _, reg := range allowed {
		if err := ValidateHighPageProbeWrite(reg); err != nil {
			t.Fatalf("ValidateHighPageProbeWrite(0x%04x) unexpectedly failed: %v", reg, err)
		}
	}

	// 4. Zero TTL and >60 TTL must be rejected by BuildGuardedHighPageWriteSteps & ValidateHighPageProbeSpec.
	if _, err := BuildGuardedHighPageWriteSteps([]HighPageRegWrite{{Reg: 0x012B, Val: 0x80}}, 0); err == nil {
		t.Fatal("expected ttl=0 refusal")
	}
	if _, err := BuildGuardedHighPageWriteSteps([]HighPageRegWrite{{Reg: 0x012B, Val: 0x80}}, 61); err == nil {
		t.Fatal("expected ttl=61 refusal")
	}
	if err := ValidateHighPageProbeSpec(JobSpec{
		Steps: []JobStepSpec{{Op: "spi8_write", A0: 0x012B, A1: 0x80, A2: 0xFF}}, // ttl=0!
	}); err == nil {
		t.Fatal("ValidateHighPageProbeSpec must reject spi8_write with ttl=0")
	}
}

// buildSyntheticHighPageNKNR simulates executing an encoded NKNJ packet against a register map.
func buildSyntheticHighPageNKNR(t *testing.T, pkt []byte, regs map[uint16]uint8, modeID uint32, hmax, vmax uint16, errAtReg uint16, errAtVal uint8) []byte {
	t.Helper()
	le := binary.LittleEndian
	jobID := le.Uint32(pkt[0x10:0x14])
	stepCnt := le.Uint32(pkt[0x14:0x18])

	work := make(map[uint16]uint8, len(regs))
	for k, v := range regs {
		work[k] = v
	}
	orig := make(map[uint16]uint8)

	var body []byte
	appendRec := func(idx, op uint16, rc int32, tms uint32, data []byte) {
		var rh [16]byte
		le.PutUint16(rh[0:2], idx)
		le.PutUint16(rh[2:4], op)
		le.PutUint32(rh[4:8], uint32(rc))
		le.PutUint32(rh[8:12], uint32(len(data)))
		le.PutUint32(rh[12:16], tms)
		body = append(body, rh[:]...)
		body = append(body, data...)
		for len(body)%8 != 0 {
			body = append(body, 0)
		}
	}

	finalState := NKNRStateDone
	finalStatus := NKNPrbOK
	failStep := uint32(0xFFFFFFFF)
	var stepsDone, restored, slvMask uint32
	var curErr uint32

	restoreAll := func() uint32 {
		n := uint32(len(orig))
		for k, v := range orig {
			work[k] = v
		}
		orig = make(map[uint16]uint8)
		restored += n
		return n
	}

	for i := uint32(0); i < stepCnt; i++ {
		off := int(NKNJHdrSize) + int(i)*int(NKNJStepSize)
		op := le.Uint16(pkt[off : off+2])
		sf := le.Uint16(pkt[off+2 : off+4])
		a0 := le.Uint64(pkt[off+8 : off+16])
		a1 := le.Uint64(pkt[off+16 : off+24])
		a2 := le.Uint64(pkt[off+24 : off+32])
		stepsDone++

		switch op {
		case JobOpSpi8Dump, JobOpSpi8Read:
			start := uint16(a0)
			ln := uint32(a1)
			buf := make([]byte, ln)
			for k := uint32(0); k < ln; k++ {
				buf[k] = work[uint16(uint32(start)+k)]
			}
			appendRec(uint16(i), op, NKNPrbOK, i*2, buf)
		case JobOpSpi8Write:
			reg := uint16(a0)
			val := uint8(a1)
			mask := uint8(a2 & 0xFF)
			if mask == 0 {
				mask = 0xFF
			}
			prev := work[reg]
			if _, ok := orig[reg]; !ok {
				orig[reg] = prev
			}
			applied := (prev &^ mask) | (val & mask)
			work[reg] = applied
			if errAtReg != 0 && reg == errAtReg && applied == errAtVal {
				curErr |= 0x00000005
			}
			appendRec(uint16(i), op, NKNPrbOK, i*2, []byte{prev, applied, uint8(len(orig) - 1), 0})
		case JobOpSpi8Restore:
			n := restoreAll()
			curErr = 0
			var rb [4]byte
			le.PutUint32(rb[:], n)
			appendRec(uint16(i), op, NKNPrbOK, i*2, rb[:])
		case JobOpDGOState:
			dgo := EncodeDGOStateReport(&DGOStateReport{
				Reg0084Stage:   0x03,
				DualStreamFlag: modeID == 0,
				RAMVDCnt:       120,
				CTX:            DGOStreamCtx{ModeID: modeID, HMAX: hmax, VMAX: vmax},
				SH:             DGOStreamCtx{ModeID: modeID, HMAX: hmax, VMAX: vmax},
			})
			appendRec(uint16(i), op, NKNPrbOK, i*2, dgo)
		case JobOpChkSLVSECErr:
			var sd [36]byte
			le.PutUint32(sd[0:4], curErr)
			le.PutUint32(sd[4:8], curErr)
			if curErr != 0 && (sf&NKNJStepAbortOnErr) != 0 {
				slvMask = curErr
				restoreAll()
				appendRec(uint16(i), op, NKNPrbErrSLVSEC, i*2, sd[:])
				finalState = NKNRStateAborted
				finalStatus = NKNPrbErrSLVSEC
				failStep = i
				goto done
			}
			appendRec(uint16(i), op, NKNPrbOK, i*2, sd[:])
		default:
			appendRec(uint16(i), op, NKNPrbOK, i*2, nil)
		}
	}

done:
	restoreAll()
	out := make([]byte, int(NKNRHdrSize)+len(body))
	copy(out[NKNRHdrSize:], body)
	copy(out[:NKNRHdrSize], EncodeNKNRHeader(NKNRHeader{
		TotalLen:   uint32(len(out)),
		CRC32:      crc32.ChecksumIEEE(body),
		JobID:      jobID,
		State:      finalState,
		Status:     finalStatus,
		StepsDone:  stepsDone,
		StepCount:  stepCnt,
		FailStep:   failStep,
		ElapsedMs:  42,
		Restored:   restored,
		SLVSECMask: slvMask,
	}))
	return out
}

func seedColdMode0HighPageRegs() map[uint16]uint8 {
	m := map[uint16]uint8{
		// High-page (>0x3fff) targets
		0x4DC8: 0x10, 0x4DC9: 0x02,
		0x6300: 0x41,
		0x69AE: 0xAA, 0x69AF: 0x55,
		0x6B40: 0x3A, // cold prime RO temp/status candidate!
		0x79D2: 0x07,
		0x8B01: 0x11, 0x8B02: 0x22,
		0x8B0D: 0x33, 0x8B0E: 0x44,
		0x8B19: 0x55, 0x8B1A: 0x66,
		0x8DBE: 0x23, 0x8DBF: 0x01,

		// Live status
		0x015D: 0x04,
		0x0165: 0x02,
		0x0741: 0x21,

		// OB pedestal 12b (252=0x00fc), sec=252, ceil=1008 (0x03f0 dual-stream)
		0x010C: 0x00, // FX H-ROI off
		0x012B: 0xFC, 0x012C: 0x00,
		0x012D: 0xFC, 0x012E: 0x00,
		0x014D: 0xF0, 0x014E: 0x03,

		// Latched shadow [300, 558, 892]
		0x021E: 0x2C, 0x021F: 0x01,
		0x0220: 0x2E, 0x0221: 0x02,
		0x0222: 0x7C, 0x0223: 0x03,

		// Ramp Q0=292 (0x0124), Q1=823 (0x0337), DRAM dual-stream (0x01), drain=961 (0x03c1)
		0x0601: 0x24, 0x0602: 0x01,
		0x0603: 0x37, 0x0604: 0x03,
		0x060B: 0x01,
		0x061E: 0xC1, 0x061F: 0x03,

		// op09 Band 0..10 (<= ISO 3200)
		0x068B: 0x01, 0x1501: 0x01, 0x1581: 0x01,
		0x184A: 0x00, 0x184B: 0x22, 0x19B2: 0x00,
		0x3E0B: 0x41, 0x3E0C: 0x21, 0x3EC0: 0x01,

		// Mode toggles (M0 Dual-Stream still)
		0x0C39: 0x00, 0x0314: 0x00,
		0x0824: 0x06, 0x0825: 0x10,
		0x0883: 0x30, 0x0884: 0x01,
		0x0DB8: 0x04,
		0x18A3: 0x0F, 0x18A4: 0x0F,
		0x1E10: 0x00, 0x3E19: 0x00,
	}
	for r := uint16(0x0A04); r <= 0x0A26; r++ {
		m[r] = uint8(r & 0xFF)
	}
	return m
}

func TestHighPageOfflineRoundTripSummaryAndColdWarmDiff(t *testing.T) {
	spec, err := BuildHighPageProbeJobSpec(HighPagePresetRO, 0)
	if err != nil {
		t.Fatalf("BuildHighPageProbeJobSpec(ro-highpage): %v", err)
	}
	pkt, err := EncodeJobPacket(spec)
	if err != nil {
		t.Fatalf("EncodeJobPacket: %v", err)
	}

	// 1. Cold Mode 0 capture & offline decode with auto-detected preset ("" -> ro-highpage!)
	coldRegs := seedColdMode0HighPageRegs()
	coldNKNR := buildSyntheticHighPageNKNR(t, pkt, coldRegs, 0, 586, 1024, 0, 0)
	coldRep, err := DecodeHighPageProbeBytes("", coldNKNR)
	if err != nil {
		t.Fatalf("DecodeHighPageProbeBytes(cold): %v", err)
	}
	if coldRep.Preset != HighPagePresetRO || coldRep.Rank != 1 || coldRep.Mutating || !coldRep.CRCValid {
		t.Fatalf("cold report header mismatch: %+v", coldRep)
	}
	s := coldRep.Summary
	if s == nil || s.OBPedestal == nil || s.OBPedestal.TargetRaw != 252 || !strings.Contains(s.OBPedestal.TargetScaleHint, "12-bit") ||
		s.HROI == nil || s.HROI.Enabled ||
		s.DRAM == nil || s.DRAM.ModeByte != 0x01 || s.DRAM.DrainPacing != 961 ||
		s.Ramp == nil || s.Ramp.Q0Period != 292 || s.Ramp.Q1Period != 823 || s.Ramp.Symmetric ||
		s.Op09 == nil || s.Op09.BandClass != "BAND_0_10_LOW_ISO" ||
		s.LatchedShadow == nil || s.LatchedShadow.Words != [3]uint16{300, 558, 892} ||
		s.LiveStatus == nil || s.LiveStatus.Reg0741 != 0x21 || s.LiveStatus.PHYDeskewLen != 35 ||
		len(s.HighPageRegs) != 9 {
		t.Fatalf("cold decoded summary mismatch: %+v", s)
	}
	// Verify prime RO candidate 0x6b40 is flagged.
	found6B40 := false
	for _, hp := range s.HighPageRegs {
		if hp.RegHex == "0x6b40" && hp.ValueLE == 0x3A && hp.PrimeROTemp {
			found6B40 = true
		}
	}
	if !found6B40 {
		t.Fatalf("missing prime RO candidate 0x6b40 in summary: %+v", s.HighPageRegs)
	}

	// Save cold baseline JSON to disk and reload via LoadHighPageReportFile!
	basePath := filepath.Join(t.TempDir(), "cold_baseline.json")
	rawBase, _ := json.MarshalIndent(coldRep, "", "  ")
	if err := os.WriteFile(basePath, rawBase, 0o644); err != nil {
		t.Fatal(err)
	}
	loadedBase, err := LoadHighPageReportFile(basePath)
	if err != nil {
		t.Fatalf("LoadHighPageReportFile: %v", err)
	}

	// 2. Warm / Video M15 + ISO 6400 capture -> diff highlights both >0x3fff drifts and mode shifts!
	warmRegs := seedColdMode0HighPageRegs()
	warmRegs[0x6B40] = 0x44 // +10 thermal drift on prime RO candidate!
	warmRegs[0x4DC8] = 0x18 // +8 high-page drift
	warmRegs[0x0741] = 0x25 // live status drift
	warmRegs[0x060B] = 0x11 // Direct-Stream video bypass
	warmRegs[0x061E] = 0x01
	warmRegs[0x061F] = 0x00 // drain pacing = 1
	warmRegs[0x184B] = 0x00
	warmRegs[0x3E0B] = 0x40
	warmRegs[0x3E0C] = 0x01 // op09 Band 11..13 (ISO 6400+)
	warmRegs[0x012B] = 0xF0
	warmRegs[0x012C] = 0x03 // 14-bit OB pedestal 1008
	warmRegs[0x010C] = 0x07 // H-ROI enabled

	warmNKNR := buildSyntheticHighPageNKNR(t, pkt, warmRegs, 15, 606, 1982, 0, 0)
	warmRep, err := DecodeHighPageProbeBytes(HighPagePresetRO, warmNKNR)
	if err != nil {
		t.Fatalf("DecodeHighPageProbeBytes(warm): %v", err)
	}
	if warmRep.Summary.OBPedestal.TargetRaw != 1008 || !strings.Contains(warmRep.Summary.OBPedestal.TargetScaleHint, "14-bit") ||
		!warmRep.Summary.HROI.Enabled || warmRep.Summary.DRAM.ModeByte != 0x11 ||
		warmRep.Summary.Op09.BandClass != "BAND_11_13_ISO6400+" {
		t.Fatalf("warm summary decode mismatch: %+v", warmRep.Summary)
	}

	diff := DiffHighPageReport(loadedBase, warmRep)
	warmRep.Diff = diff
	if diff.HighPageChanged != 2 || diff.ChangedCount != 12 || diff.ComparedCount != len(coldRep.Registers) {
		t.Fatalf("DiffHighPageReport counts mismatch: compared=%d changed=%d hpChanged=%d",
			diff.ComparedCount, diff.ChangedCount, diff.HighPageChanged)
	}
	foundDrift6B40 := false
	for _, ch := range diff.Changes {
		if ch.Reg == 0x6B40 {
			if !ch.HighPage || ch.OldVal != 0x3A || ch.NewVal != 0x44 || ch.Delta != 10 {
				t.Fatalf("0x6b40 drift mismatch: %+v", ch)
			}
			foundDrift6B40 = true
		}
	}
	if !foundDrift6B40 {
		t.Fatal("expected 0x6b40 thermal drift in diff output")
	}

	var out bytes.Buffer
	PrintHighPageProbeReport(&out, warmRep)
	txt := out.String()
	for _, want := range []string{"Rank 1: ro-highpage", "14-bit (1008)", "BAND_11_13_ISO6400+", "0x6b40", "Drift Diff", "high_page=2"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("PrintHighPageProbeReport missing %q:\n%s", want, txt)
		}
	}
}

// highPageNativeJobSession extends nativePTPSession to execute full NKNJ jobs via zero-0xF001 0x94F0/0x94F1.
type highPageNativeJobSession struct {
	*nativePTPSession
	t         *testing.T
	hpRegs    map[uint16]uint8
	errAtReg  uint16
	errAtVal  uint8
	jobStarts int
}

func (s *highPageNativeJobSession) Exec(c cmds.Command) (transport.Result, error) {
	if c.Wire.Code == NKNPTPOpOut && s.enabled && len(c.Wire.Params) >= 1 && c.Wire.Params[0] == NKNPTPOutWriteJobIn {
		s.op94F1Calls++
		payload := c.Data
		if len(payload) == 0 {
			payload = c.Wire.Payload
		}
		s.writeMem(NKNProbeJobInVA, payload)
		if len(c.Wire.Params) >= 2 && c.Wire.Params[1] != 0 {
			s.jobStarts++
			nknr := buildSyntheticHighPageNKNR(s.t, payload, s.hpRegs, 0, 586, 1024, s.errAtReg, s.errAtVal)
			s.writeMem(NKNProbeJobOutVA, nknr)
		}
		params := []uint32{uint32(len(payload)), 0}
		eff, ok := ptp.CheckResponse(NKNPTPOpOut, ptp.RCOK, params, false)
		return transport.Result{OK: ok, Code: eff, Params: params}, nil
	}
	return s.nativePTPSession.Exec(c)
}

func TestLiveZeroF001RunHighPageProbeROAndMutatingAbort(t *testing.T) {
	sess := &highPageNativeJobSession{
		nativePTPSession: newNativePTPSession(true),
		t:                t,
		hpRegs:           seedColdMode0HighPageRegs(),
	}
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.DisableInitialWait = true

	// 1. ro-highpage runs without AllowMutating and with ZERO 0xF001/0xF002 calls!
	roRep, err := cli.RunHighPageProbe(context.Background(), HighPageProbeOptions{
		Preset: HighPagePresetRO,
	})
	if err != nil {
		t.Fatalf("RunHighPageProbe(ro-highpage): %v", err)
	}
	if roRep.Preset != HighPagePresetRO || roRep.Summary == nil || roRep.Summary.DRAM.DrainPacing != 961 {
		t.Fatalf("live ro-highpage mismatch: %+v", roRep)
	}

	// 2. Mutating preset MUST be refused if AllowMutating == false!
	if _, err := cli.RunHighPageProbe(context.Background(), HighPageProbeOptions{
		Preset: HighPagePresetDRAMDrain,
		TTLVDs: 8,
	}); err == nil {
		t.Fatal("expected RunHighPageProbe(dram-drain) without AllowMutating to fail")
	}

	// 3. Mutating dram-drain with simulated SLVS-EC error at drain=512 (0x061e=0x00) aborts cleanly on trial 3!
	sess.errAtReg = 0x061E
	sess.errAtVal = 0x00 // 512 = 0x0200 -> lo byte 0x00
	drRep, err := cli.RunHighPageProbe(context.Background(), HighPageProbeOptions{
		Preset:        HighPagePresetDRAMDrain,
		TTLVDs:        8,
		AllowMutating: true,
	})
	if err != nil {
		t.Fatalf("RunHighPageProbe(dram-drain): %v", err)
	}
	if len(drRep.Trials) != 3 || !drRep.Trials[0].Clean || !drRep.Trials[1].Clean ||
		drRep.Trials[2].Clean || !drRep.Trials[2].AbortedOnErr || drRep.SLVSECErrors == 0 || drRep.Restored == 0 {
		t.Fatalf("dram-drain trial verdicts mismatch: %+v", drRep.Trials)
	}

	// 4. op09-iso6400 & mode-toggles succeed cleanly end-to-end!
	sess.errAtReg = 0
	for _, p := range []string{HighPagePresetOp09ISO6400, HighPagePresetOBPedestal, HighPagePresetHROICrop, HighPagePresetModeToggles} {
		rep, rerr := cli.RunHighPageProbe(context.Background(), HighPageProbeOptions{
			Preset:        p,
			TTLVDs:        8,
			AllowMutating: true,
		})
		if rerr != nil {
			t.Fatalf("RunHighPageProbe(%q): %v", p, rerr)
		}
		if rep.SLVSECErrors != 0 || len(rep.Trials) == 0 || rep.Restored == 0 {
			t.Fatalf("preset %q unexpected result: slvsec=0x%x trials=%d restored=%d", p, rep.SLVSECErrors, len(rep.Trials), rep.Restored)
		}
		for _, tr := range rep.Trials {
			if !tr.Clean {
				t.Fatalf("preset %q trial %q not clean: %+v", p, tr.Name, tr)
			}
		}
	}

	// Zero 0xF001 / 0xF002 calls across all 6 live high-page runs!
	if sess.f001Calls != 0 || sess.f002Calls != 0 {
		t.Fatalf("expected ZERO 0xF001/0xF002 calls, got f001=%d f002=%d", sess.f001Calls, sess.f002Calls)
	}
}
