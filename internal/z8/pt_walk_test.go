// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestPTWalkEncodeDecodeAndFormatting(t *testing.T) {
	in := &PTWalkReport{
		Source: "unit_test",
		Header: PTWalkHeader{
			TTBR0EL1:   0x0000000a04b8c000,
			TTBR1EL1:   0x0000000000000000,
			TCREL1:     0x0000000280803518, // T0SZ=24 (40b VA), TG0=0 (4K), IPS=2 (40b)
			MAIREL1:    0x000000ffbb440400,
			SCTLREL1:   0x0000000030c5183d, // M=1, C=1, I=1
			PTPages:    22,
			LeafCount:  1500,
			BadPACount: 0,
			Flags:      PTWalkHdrFlagTruncated,
		},
		Regions: []PTWalkRegion{
			{
				VAStart:  0x0008000000,
				Size:     0x00010000,
				PAStart:  0x0008000000,
				MAIRAttr: 0xFF, // Norm-WB
				AttrIdx:  3,
				AP:       2,
				SH:       3,
				MinLvl:   3,
				MaxLvl:   3,
				Flags:    PTWFlagExec | PTWFlagNS,
			},
			{
				VAStart:  0x0015000000,
				Size:     0x00800000,
				PAStart:  0x0015000000,
				MAIRAttr: 0x00, // Dev-nGnRnE
				AttrIdx:  0,
				AP:       0,
				SH:       0,
				MinLvl:   2,
				MaxLvl:   2,
				Flags:    PTWFlagDevice | PTWFlagWritable | PTWFlagNS,
			},
			{
				VAStart:  0x0015800000,
				Size:     0x00100000,
				PAStart:  0x0015800000,
				MAIRAttr: 0x04, // Dev-nGnRE
				AttrIdx:  1,
				AP:       0,
				SH:       0,
				MinLvl:   3,
				MaxLvl:   3,
				Flags:    PTWFlagDevice | PTWFlagWritable,
			},
			{
				VAStart:  0x0040000000,
				Size:     0x08000000,
				PAStart:  0x0040000000,
				MAIRAttr: 0xBB, // Norm-WT
				AttrIdx:  2,
				AP:       2,
				SH:       3,
				MinLvl:   2,
				MaxLvl:   3,
				Flags:    PTWFlagExec | PTWFlagNS | PTWFlagPTPDeny,
			},
			// Two RTOS stacks inside [0x0A06C00000..0x0A07000000) to verify stack folding!
			{
				VAStart:  0x0A06C01000,
				Size:     0x00002000,
				PAStart:  0x0A06C01000,
				MAIRAttr: 0xFF, // Norm-WB
				AttrIdx:  3,
				AP:       0,
				SH:       3,
				MinLvl:   3,
				MaxLvl:   3,
				Flags:    PTWFlagWritable | PTWFlagNS,
			},
			{
				VAStart:  0x0A06C04000,
				Size:     0x00004000,
				PAStart:  0x0A06C04000,
				MAIRAttr: 0xFF, // Norm-WB
				AttrIdx:  3,
				AP:       0,
				SH:       3,
				MinLvl:   3,
				MaxLvl:   3,
				Flags:    PTWFlagWritable | PTWFlagNS,
			},
			{
				VAStart:  0x0A0F800000,
				Size:     0x0142C000,
				PAStart:  0x0A0F800000,
				MAIRAttr: 0x44, // Norm-NC
				AttrIdx:  4,
				AP:       0,
				SH:       2,
				MinLvl:   2,
				MaxLvl:   2,
				Flags:    PTWFlagWritable | PTWFlagPTPDeny,
			},
		},
	}

	raw := EncodePTWalk(in)
	wantSize := int(PTWalkHdrSize) + len(in.Regions)*int(PTWalkRegSize)
	if len(raw) != wantSize {
		t.Fatalf("encoded NPTW len=%d want %d", len(raw), wantSize)
	}
	if binary.LittleEndian.Uint32(raw[0:4]) != PTWalkMagic {
		t.Fatalf("magic mismatch: 0x%08x", binary.LittleEndian.Uint32(raw[0:4]))
	}

	dec, err := DecodePTWalk(raw)
	if err != nil {
		t.Fatalf("DecodePTWalk: %v", err)
	}
	if dec.Header.TTBR0EL1 != in.Header.TTBR0EL1 || dec.Header.PTPages != 22 ||
		dec.Header.LeafCount != 1500 || !dec.Header.Truncated || dec.Header.MMUOff {
		t.Fatalf("decoded header mismatch: %+v", dec.Header)
	}
	if len(dec.Regions) != len(in.Regions) {
		t.Fatalf("decoded region count=%d want %d", len(dec.Regions), len(in.Regions))
	}

	// Verify MAIR attribute names and PTP-0xF032 status tags.
	wantAttrs := []string{"Norm-WB", "Dev-nGnRnE", "Dev-nGnRE", "Norm-WT", "Norm-WB", "Norm-WB", "Norm-NC"}
	for i, want := range wantAttrs {
		if dec.Regions[i].AttrName != want {
			t.Errorf("region[%d].AttrName = %q want %q", i, dec.Regions[i].AttrName, want)
		}
	}
	if dec.Regions[3].PTPStatus != "DENY(R3)" || dec.Regions[6].PTPStatus != "DENY(R2)" || dec.Regions[0].PTPStatus != "ALLOW" {
		t.Fatalf("PTPStatus mismatch: r0=%s r3=%s r6=%s",
			dec.Regions[0].PTPStatus, dec.Regions[3].PTPStatus, dec.Regions[6].PTPStatus)
	}
	if dec.Regions[3].Levels != "L2-L3" || dec.Regions[0].Perm != "RO" || !dec.Regions[0].Exec || dec.Regions[1].Perm != "RW" {
		t.Fatalf("region metadata mismatch: r0=%+v r1=%+v r3=%+v", dec.Regions[0], dec.Regions[1], dec.Regions[3])
	}

	// 1. Default print collapses RTOS stacks inside [0x0A06C00000..0x0A07000000).
	var bufFolded bytes.Buffer
	PrintPTWalk(&bufFolded, dec, PTWalkPrintOpts{})
	outFolded := bufFolded.String()
	for _, want := range []string{
		"NPTW v1", "TRUNCATED", "Dev-nGnRnE", "Dev-nGnRE", "Norm-WT", "Norm-NC", "Norm-WB",
		"DENY(R3)", "DENY(R2)", "folded 2 RTOS stack regions", "24 KiB",
	} {
		if !strings.Contains(outFolded, want) {
			t.Fatalf("folded PTWalk missing %q:\n%s", want, outFolded)
		}
	}
	if strings.Contains(outFolded, "0x0a06c04000") {
		t.Fatalf("folded PTWalk should not list individual stack 0x0a06c04000:\n%s", outFolded)
	}

	// 2. --show-stacks expands both stacks individually.
	var bufStacks bytes.Buffer
	PrintPTWalk(&bufStacks, dec, PTWalkPrintOpts{ShowStacks: true})
	outStacks := bufStacks.String()
	if strings.Contains(outStacks, "folded ") || !strings.Contains(outStacks, "0x0a06c01000") || !strings.Contains(outStacks, "0x0a06c04000") {
		t.Fatalf("--show-stacks did not expand stacks:\n%s", outStacks)
	}

	// 3. --ptp-blocked-only shows ONLY DENY regions.
	var bufDeny bytes.Buffer
	PrintPTWalk(&bufDeny, dec, PTWalkPrintOpts{PTPBlockedOnly: true})
	outDeny := bufDeny.String()
	if !strings.Contains(outDeny, "DENY(R3)") || !strings.Contains(outDeny, "DENY(R2)") || strings.Contains(outDeny, "ALLOW") {
		t.Fatalf("--ptp-blocked-only output unexpected:\n%s", outDeny)
	}

	// 4. Reject bad magic & truncated buffer cleanly.
	badMagic := append([]byte(nil), raw...)
	badMagic[0] ^= 0xFF
	if _, err := DecodePTWalk(badMagic); err == nil {
		t.Fatal("expected bad magic error")
	}
	if _, err := DecodePTWalk(raw[:len(raw)-4]); err == nil {
		t.Fatal("expected truncated buffer error")
	}
}

func TestVAProbeAndMemDumpWireCodecs(t *testing.T) {
	in := &VAProbeResult{
		VA:            0x0000000015487640,
		Len:           8192,
		MappedPages:   1,
		UnmappedPages: 1,
		MAIRAttr:      0x00,
		IsDevice:      true,
		IsWritable:    true,
		FST:           0x07,
		FirstPAREL1:   0x0000000015487000,
		PA:            0x0000000015487640,
		FirstHoleVA:   0x0000000015488000,
	}
	enc := EncodeVAProbe(in)
	if len(enc) != int(NKNProbeVAProbeSize) {
		t.Fatalf("EncodeVAProbe len=%d want %d", len(enc), NKNProbeVAProbeSize)
	}
	dec, err := DecodeVAProbe(enc)
	if err != nil {
		t.Fatalf("DecodeVAProbe: %v", err)
	}
	if dec.VA != in.VA || !dec.IsDevice || !dec.IsWritable || dec.AttrName != "Dev-nGnRnE" ||
		dec.FSTDesc != "TranslationFault_L3" || dec.FirstHoleVA != in.FirstHoleVA {
		t.Fatalf("DecodeVAProbe mismatch: %+v", dec)
	}
	var vpBuf bytes.Buffer
	PrintVAProbe(&vpBuf, dec)
	if !strings.Contains(vpBuf.String(), "PARTIAL") || !strings.Contains(vpBuf.String(), "Dev-nGnRnE") {
		t.Fatalf("PrintVAProbe unexpected:\n%s", vpBuf.String())
	}

	// MemDumpFileReq validation & round-trip (32 B)
	for _, bad := range []MemDumpFileReq{
		{Fname: ""},
		{Fname: "123456789012345678901234"}, // 24 > 23
		{Fname: "../EVIL.BIN"},
		{Fname: "A:\\DUMP.BIN"},
	} {
		if _, err := EncodeMemDumpReq(bad); err == nil {
			t.Fatalf("EncodeMemDumpReq(%q) unexpectedly succeeded", bad.Fname)
		}
	}
	reqBytes, err := EncodeMemDumpReq(MemDumpFileReq{
		Flags: NKNMemFlagSkipUnmapped | NKNMemFlagMMIO32, SlotChar: 'A', Fname: "DISP1.BIN",
	})
	if err != nil || len(reqBytes) != int(NKNProbeDumpReqSize) {
		t.Fatalf("EncodeMemDumpReq failed: len=%d err=%v", len(reqBytes), err)
	}
	decReq, err := DecodeMemDumpReq(reqBytes)
	if err != nil || decReq.Fname != "DISP1.BIN" || decReq.SlotChar != 'A' || decReq.Flags != (NKNMemFlagSkipUnmapped|NKNMemFlagMMIO32) {
		t.Fatalf("DecodeMemDumpReq mismatch: %+v err=%v", decReq, err)
	}

	// MemDumpFileStatus round-trip (64 B) & state labels
	stBytes := EncodeMemDumpStatus(&MemDumpFileStatus{
		State: NKNDumpStateAborted, LastRC: -14, VA: 0x0E10100000, TotalLen: 65536,
		DoneLen: 32768, FaultPages: 1, UnmappedPages: 2, CRC32: 0xAABBCCDD, ElapsedMs: 42, Path: "DISP1.BIN",
	})
	if len(stBytes) != int(NKNProbeDumpStatusSize) {
		t.Fatalf("EncodeMemDumpStatus len=%d want %d", len(stBytes), NKNProbeDumpStatusSize)
	}
	decSt, err := DecodeMemDumpStatus(stBytes)
	if err != nil || decSt.StateName != "ABORTED" || decSt.LastRC != -14 || decSt.CRC32 != 0xAABBCCDD || decSt.Path != "DISP1.BIN" {
		t.Fatalf("DecodeMemDumpStatus mismatch: %+v err=%v", decSt, err)
	}
	if DumpStateName(NKNDumpStateFailed) != "FAILED" || DumpStateName(NKNDumpStateRunning) != "RUNNING" {
		t.Fatal("DumpStateName mismatch")
	}
	var stBuf bytes.Buffer
	PrintMemDumpStatus(&stBuf, decSt)
	if !strings.Contains(stBuf.String(), "[ABORTED]") || !strings.Contains(stBuf.String(), "0xaabbccdd") {
		t.Fatalf("PrintMemDumpStatus unexpected:\n%s", stBuf.String())
	}
}
