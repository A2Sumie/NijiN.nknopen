// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Unit tests for Nikon Z 8 v3.12 AF Model Replacement Descriptor Package
// (.ZMD v1 / "ZMD1"), community Z8M1 ingest, raw XM6NeuPro QDATA ingest,
// JSON manifest packing, Slot-5 AE/AWB/ADL lockout, and CRC/bounds validation.
package z8

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeSyntheticPCNNPCmd(size int) []byte {
	buf := make([]byte, size)
	binary.LittleEndian.PutUint16(buf[0:2], PCNNPCmdStartOp)
	for i := 2; i < size-2; i += 2 {
		binary.LittleEndian.PutUint16(buf[i:i+2], uint16(0x7000|(i&0xFF)))
	}
	binary.LittleEndian.PutUint16(buf[size-2:], PCNNPCmdHaltOp)
	return buf
}

func makeSyntheticXM6NeuPro(totalSize int, clusterRTBases [3]uint32) []byte {
	s1Sz := 0x200
	s2Sz := totalSize - 0x40 - s1Sz
	if s2Sz < 0x300 {
		panic("totalSize too small for 3 synthetic clusters")
	}
	buf := make([]byte, totalSize)
	le := binary.LittleEndian

	// 64B header + Section 1 header
	le.PutUint32(buf[0x00:0x04], uint32(len(XM6NeuProTargetName)))
	copy(buf[0x04:], XM6NeuProTargetName)
	le.PutUint32(buf[0x40:0x44], uint32(s1Sz))
	le.PutUint32(buf[0x44:0x48], uint32(s2Sz))
	le.PutUint32(buf[0x48:0x4C], 2)
	le.PutUint32(buf[0x4C:0x50], 2022)
	netName := "Darkent2Caffe"
	le.PutUint32(buf[0x50:0x54], uint32(len(netName)))
	copy(buf[0x54:], netName)

	// 3 back-to-back Section 2 clusters with 0x5AA5A55A at cluster+0x3C
	s2Base := 0x40 + s1Sz
	c0Sz := (s2Sz / 3) &^ 0x1F
	c1Sz := (s2Sz / 3) &^ 0x1F
	c2Sz := s2Sz - c0Sz - c1Sz
	clusterSpecs := []struct {
		off    int
		sz     int
		layers uint32
		rtBase uint32
	}{
		{0, c0Sz, 8, clusterRTBases[0]},
		{c0Sz, c1Sz, 4, clusterRTBases[1]},
		{c0Sz + c1Sz, c2Sz, 3, clusterRTBases[2]},
	}
	for _, cs := range clusterSpecs {
		base := s2Base + cs.off
		le.PutUint32(buf[base+0x00:base+0x04], 0x01010000)
		le.PutUint32(buf[base+0x08:base+0x0C], cs.layers)
		le.PutUint32(buf[base+0x34:base+0x38], uint32(cs.sz))
		le.PutUint32(buf[base+0x38:base+0x3C], cs.rtBase)
		le.PutUint32(buf[base+0x3C:base+0x40], XM6NeuProClusterMagic)
		le.PutUint32(buf[base+0x44:base+0x48], 16)
	}
	return buf
}

func makeSyntheticPCNNPFull(w, h, outW, outH, outC uint32, workBuf uint32) []byte {
	cmd := makeSyntheticPCNNPCmd(0x100)
	cmdOff := uint64(0x90)
	blobSz := (cmdOff + uint64(len(cmd)) + 15) &^ 15
	buf := make([]byte, blobSz)
	le := binary.LittleEndian
	copy(buf[0:8], []byte{'P', 'C', 'N', 'N', 'P', 0, 0, 0})
	le.PutUint32(buf[0x08:0x0C], 0x48) // hdr_sz
	le.PutUint32(buf[0x0C:0x10], 1)    // hdr_flags
	buf[0x10] = 1                      // ver_min
	buf[0x11] = 2                      // ver_maj
	le.PutUint32(buf[0x14:0x18], workBuf)
	le.PutUint64(buf[0x18:0x20], cmdOff)
	le.PutUint64(buf[0x20:0x28], uint64(len(cmd)))
	le.PutUint64(buf[0x28:0x30], blobSz)
	le.PutUint64(buf[0x30:0x38], 0)
	le.PutUint32(buf[0x38:0x3C], 0x80)
	le.PutUint32(buf[0x3C:0x40], 0x40)
	le.PutUint32(buf[0x40:0x44], 1) // n_in
	le.PutUint32(buf[0x44:0x48], 1) // n_out
	// Input tensor @ 0x48
	le.PutUint32(buf[0x48:0x4C], 0x20)
	le.PutUint32(buf[0x4C:0x50], 0)
	le.PutUint32(buf[0x50:0x54], w)
	le.PutUint32(buf[0x54:0x58], h)
	le.PutUint32(buf[0x58:0x5C], 3)
	le.PutUint32(buf[0x5C:0x60], w)
	le.PutUint32(buf[0x60:0x64], w*h)
	le.PutUint32(buf[0x64:0x68], uint32(ZMDDtypeU8))
	// Output tensor @ 0x68
	le.PutUint32(buf[0x68:0x6C], 0x20)
	le.PutUint32(buf[0x6C:0x70], 0)
	le.PutUint32(buf[0x70:0x74], outW)
	le.PutUint32(buf[0x74:0x78], outH)
	le.PutUint32(buf[0x78:0x7C], outC)
	le.PutUint32(buf[0x7C:0x80], outW*2)
	le.PutUint32(buf[0x80:0x84], outW*outH*2)
	le.PutUint32(buf[0x84:0x88], uint32(ZMDDtypeFP16))
	copy(buf[cmdOff:], cmd)
	return buf
}

func TestAFModelSlotTableInvariantsAndHeaderOffsets(t *testing.T) {
	slots := ListAFModelSlots()
	if len(slots) != 12 {
		t.Fatalf("expected 12 frozen slots (9 IPU + 3 NP2K), got %d", len(slots))
	}

	// Verify contiguous IPU 0..8 boundaries and Slot-5 lockout.
	var prevEnd uint64
	for i := 0; i < 9; i++ {
		s, ok := LookupIPUSlot(uint8(i))
		if !ok {
			t.Fatalf("missing IPU slot %d", i)
		}
		if i > 0 && s.SUBPPA != prevEnd {
			t.Fatalf("IPU slot %d SUBP PA 0x%x != prev end 0x%x", i, s.SUBPPA, prevEnd)
		}
		prevEnd = s.SUBPPA + uint64(s.MaxSlotCap)
		if i == 5 {
			if !s.Blocked || s.RPCOrMsgID != 0x02F8 {
				t.Fatalf("IPU slot 5 must be hard-blocked 0x02F8, got %+v", s)
			}
		} else if s.Blocked {
			t.Fatalf("unexpected blocked IPU slot %d", i)
		}
	}
	if prevEnd-0x0A00CEC000 != 0x009D0000 {
		t.Fatalf("IPU 9-slot total span 0x%x != 0x9D0000", prevEnd-0x0A00CEC000)
	}

	// Verify NP2K M0..M2 boundaries and M2 strictly capped before 0x0A02700000 tail.
	m0, _ := LookupNP2KSlot(0)
	m1, _ := LookupNP2KSlot(1)
	m2, _ := LookupNP2KSlot(2)
	if m0.SUBPPA+uint64(m0.MaxSlotCap) != m1.SUBPPA ||
		m1.SUBPPA+uint64(m1.MaxSlotCap) != m2.SUBPPA ||
		m2.SUBPPA+uint64(m2.MaxSlotCap) != 0x0A02700000 {
		t.Fatalf("NP2K slot boundaries mismatch: M0=%x+%x M1=%x+%x M2=%x+%x",
			m0.SUBPPA, m0.MaxSlotCap, m1.SUBPPA, m1.MaxSlotCap, m2.SUBPPA, m2.MaxSlotCap)
	}

	// Verify 256B binary header byte offsets match firmware/nknmod/mod_af_model.h.
	hdr := ZMDHeader{
		Magic:         ZMDMagic,
		FormatVer:     ZMDVersion,
		HdrSize:       ZMDHeaderSize,
		TargetCamID:   ZMDCamZ8,
		TargetFWVer:   ZMDFwZ8312,
		CoprocKind:    ZMDCoprocIPUPCNNPCmd,
		TargetSlot:    6,
		SubjectCat:    ZMDSubjBird,
		RPCOrMsgID:    0x02E8,
		PayloadOffset: ZMDHeaderSize,
		PayloadSize:   0x178E2E,
		PayloadCRC32:  0xCAFEBABE,
		NumInputs:     1,
		InTensor:      ZMDTensor{Width: 384, Height: 256, Channels: 3, DType: ZMDDtypeU8},
		OutTensors:    [4]ZMDTensor{{Width: 24, Height: 16, Channels: 22, DType: ZMDDtypeFP16, BufOff: 0x4200}},
		DisplayName:   "Bird E7.5 Preview",
		NP2KEffTh:     [10]uint16{941},
		RollbackPolicy: ZMDRollbackQuarantine,
	}
	raw := EncodeZMDHeader(hdr)
	if len(raw) != ZMDHeaderSize {
		t.Fatalf("encoded header size %d != %d", len(raw), ZMDHeaderSize)
	}
	le := binary.LittleEndian
	if le.Uint16(raw[0x10:0x12]) != ZMDCoprocIPUPCNNPCmd || raw[0x12] != 6 || le.Uint32(raw[0x14:0x18]) != 0x02E8 {
		t.Fatalf("header [0x10..0x17] offset mismatch")
	}
	if le.Uint32(raw[0x20:0x24]) != 256 || le.Uint32(raw[0x34:0x38]) != 0xCAFEBABE {
		t.Fatalf("header payload_offset/payload_crc32 offset mismatch")
	}
	if raw[0x40] != 1 || le.Uint16(raw[0x54:0x56]) != 384 || le.Uint32(raw[0x68:0x6C]) != 0x4200 {
		t.Fatalf("header tensor offset mismatch")
	}
	if !bytes.HasPrefix(raw[0x90:0xAC], []byte("Bird E7.5 Preview\x00")) {
		t.Fatalf("display_name offset 0x90 mismatch")
	}
	if le.Uint16(raw[0xD8:0xDA]) != 941 || raw[0xEC] != ZMDRollbackQuarantine {
		t.Fatalf("np2k_eff_th / rollback_policy offset mismatch")
	}
	if got := le.Uint32(raw[0xFC:0x100]); got != crc32.ChecksumIEEE(raw[0x00:0xFC]) {
		t.Fatalf("header_crc32 @ 0xFC mismatch: 0x%08x", got)
	}
}

func TestZ8M1ToZMDRoundtripAll5DropInSlots(t *testing.T) {
	cases := []struct {
		name     string
		targetID uint32
		wantSlot uint8
		wantMsg  uint32
		cmdOff   uint32
		cmdSz    int
		jobOrRev uint32
	}{
		{"Bird744_E75", 0, 6, 0x02E8, 0xB0, 0x178E2E, 8},
		{"Airplane754", 4, 7, 0x02F2, 0xB0, 0x1781C6, 0x02F2},
		{"People700", 5, 0, 0x02BC, 0xF0, 0x13D9EC, 0x02BC},
		{"Animal740", 6, 3, 0x02E4, 0xB0, 0x11C944, 0x02E4},
		{"Vehicle750", 7, 4, 0x02EE, 0xB0, 0x113E7E, 0x02EE},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := makeSyntheticPCNNPCmd(tc.cmdSz)
			z8m1 := BuildZ8M1(tc.targetID, tc.cmdOff, tc.jobOrRev, cmd)

			// Inspect detects Z8M1 cleanly.
			ins := InspectModelBytes(z8m1)
			if !ins.Valid || ins.Format != "Z8M1" || ins.Z8M1 == nil || ins.Z8M1.TargetSlot != tc.wantSlot {
				t.Fatalf("InspectModelBytes(Z8M1) failed: %+v", ins)
			}

			zmd, info, err := PackZMD(z8m1, ZMDPackOptions{
				DisplayName: tc.name,
				ShortTag:    "TST",
				Author:      "Test",
				License:     "CC-BY-NC-SA-4.0",
			})
			if err != nil {
				t.Fatalf("PackZMD(%s) failed: %v", tc.name, err)
			}
			if !info.Valid {
				t.Fatalf("packed ZMD invalid: %v", info.Errors)
			}
			// 64B Z8M1 header stripped cleanly -> ZMD total size == 256 + cmdSz.
			if len(zmd) != ZMDHeaderSize+tc.cmdSz {
				t.Fatalf("len(zmd)=%d, want %d", len(zmd), ZMDHeaderSize+tc.cmdSz)
			}
			if !bytes.Equal(zmd[ZMDHeaderSize:], cmd) {
				t.Fatalf("stripped ZMD payload does not match raw cmd stream byte-for-byte")
			}
			if info.Header.CoprocKind != ZMDCoprocIPUPCNNPCmd {
				t.Fatalf("coproc=%d, want IPU_PCNNP_CMD", info.Header.CoprocKind)
			}
			if info.Header.TargetSlot != tc.wantSlot || info.Header.RPCOrMsgID != tc.wantMsg {
				t.Fatalf("slot=%d msg=0x%x, want slot=%d msg=0x%x", info.Header.TargetSlot, info.Header.RPCOrMsgID, tc.wantSlot, tc.wantMsg)
			}
			if info.Header.DstSubOffset != tc.cmdOff {
				t.Fatalf("dst_sub_offset=0x%x, want 0x%x", info.Header.DstSubOffset, tc.cmdOff)
			}
			if (info.Header.Flags & ZMDFlagNonCommercial) == 0 {
				t.Fatalf("expected ZMDFlagNonCommercial for CC-BY-NC-SA-4.0")
			}
			if info.Header.SrcZ8M1CRC32 != crc32.ChecksumIEEE(z8m1) {
				t.Fatalf("src_z8m1_crc32 mismatch")
			}

			// Re-parse roundtrip via InspectModelBytes.
			rep := InspectModelBytes(zmd)
			if !rep.Valid || rep.Format != "ZMD1" || !rep.ZMD.HeaderCRCMatch || !rep.ZMD.PayloadCRCMatch {
				t.Fatalf("InspectModelBytes(ZMD1) roundtrip failed: %+v", rep)
			}
		})
	}
}

func TestXM6NeuProToZMDRoundtripAndRelocationReject(t *testing.T) {
	// M1 Auto Vehicle (0x0FE9B0 = 1,042,864 B) auto-detected without --slot.
	m1Raw := makeSyntheticXM6NeuPro(0x0FE9B0, [3]uint32{0, 0, 0})
	zmd1, info1, err := PackZMD(m1Raw, ZMDPackOptions{
		DisplayName: "QData Veh V2",
		ShortTag:    "V:V2",
		Author:      "YCX81",
		NP2KEffTh:   []uint16{981, 981, 981, 981, 981, 981, 981, 981},
	})
	if err != nil {
		t.Fatalf("PackZMD(M1) failed: %v", err)
	}
	if !info1.Valid || info1.Engine != "NP2K" || info1.Header.TargetSlot != 1 || info1.Header.RPCOrMsgID != 0x0020 {
		t.Fatalf("unexpected M1 ZMD info: %+v", info1)
	}
	if info1.Header.CoprocKind != ZMDCoprocNP2KCDNNFull || (info1.Header.Flags&ZMDFlagRequiresReinit) == 0 || (info1.Header.Flags&ZMDFlagHasNP2KTh) == 0 {
		t.Fatalf("unexpected M1 flags/coproc: coproc=%d flags=0x%x", info1.Header.CoprocKind, info1.Header.Flags)
	}
	if info1.Header.LeakySlopeQ412 != XM6NeuProLeakyQ412 || info1.Header.MaxSlotCap != 0x180000 {
		t.Fatalf("unexpected M1 NP2K metadata: leaky=0x%x cap=0x%x", info1.Header.LeakySlopeQ412, info1.Header.MaxSlotCap)
	}
	if len(zmd1) != ZMDHeaderSize+0x0FE9B0 {
		t.Fatalf("len(zmd1)=%d, want %d", len(zmd1), ZMDHeaderSize+0x0FE9B0)
	}

	// M2 Auto Animal (0x108770 = 1,083,248 B) auto-detected without --slot, cap=0x110000.
	m2Raw := makeSyntheticXM6NeuPro(0x108770, [3]uint32{0, 0, 0})
	_, info2, err := PackZMD(m2Raw, ZMDPackOptions{DisplayName: "QData Ani V2", ShortTag: "A:V2"})
	if err != nil {
		t.Fatalf("PackZMD(M2) failed: %v", err)
	}
	if !info2.Valid || info2.Header.TargetSlot != 2 || info2.Header.RPCOrMsgID != 0x001F || info2.Header.MaxSlotCap != 0x110000 {
		t.Fatalf("unexpected M2 ZMD info: %+v", info2)
	}

	// Already-relocated live-dumped XM6NeuPro (non-zero runtime_base_va) MUST be rejected!
	reloc := makeSyntheticXM6NeuPro(0x0FE9B0, [3]uint32{0x42473100, 0, 0})
	if _, _, err := PackZMD(reloc, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "relocated") {
		t.Fatalf("expected relocated XM6NeuPro rejection, got err=%v", err)
	}

	// Bad s1+s2 size mismatch MUST be rejected!
	badSz := append([]byte(nil), m1Raw...)
	binary.LittleEndian.PutUint32(badSz[0x44:0x48], 0x100)
	if _, _, err := PackZMD(badSz, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("expected XM6NeuPro size mismatch rejection, got err=%v", err)
	}
}

func TestSlot5HardRejectionEveryPath(t *testing.T) {
	cmd760 := makeSyntheticPCNNPCmd(0x0C5E3A) // Exact Slot 5 stock cmd_sz!

	// 1. Explicit --slot targeting Slot 5 via every alias.
	for _, tok := range []string{"5", "760", "0x02F8", "0x2f8", "scene", "ipu:5", "ae", "awb", "adl"} {
		_, _, err := PackZMD(cmd760, ZMDPackOptions{SlotToken: tok})
		if err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") || !strings.Contains(err.Error(), "AE") {
			t.Fatalf("PackZMD(--slot %q) must hard-block Slot 5 with AE/AWB safety error, got: %v", tok, err)
		}
	}

	// 2. Auto-inferred Slot 5 raw cmd stream (no --slot flag) MUST also hard-block!
	if _, _, err := PackZMD(cmd760, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") {
		t.Fatalf("PackZMD(inferred 760 cmd) must hard-block Slot 5, got: %v", err)
	}

	// 3. Hand-crafted ZMD1 binary with valid CRCs targeting Slot 5 MUST fail ParseZMD!
	hdr := ZMDHeader{
		Magic:         ZMDMagic,
		FormatVer:     ZMDVersion,
		HdrSize:       ZMDHeaderSize,
		TargetCamID:   ZMDCamZ8,
		TargetFWVer:   ZMDFwZ8312,
		CoprocKind:    ZMDCoprocIPUPCNNPCmd,
		TargetSlot:    5,
		SubjectCat:    0,
		RPCOrMsgID:    0x02F8,
		PayloadOffset: ZMDHeaderSize,
		PayloadSize:   uint32(len(cmd760)),
		DstSubOffset:  0x90,
		MaxSlotCap:    0x100000,
		PayloadCRC32:  crc32.ChecksumIEEE(cmd760),
	}
	crafted := append(EncodeZMDHeader(hdr), cmd760...)
	info, err := ParseZMD(crafted)
	if err != nil {
		t.Fatalf("ParseZMD returned unexpected error: %v", err)
	}
	if info.Valid {
		t.Fatalf("crafted Slot-5 ZMD1 MUST NOT validate!")
	}
	joined := strings.Join(info.Errors, "; ")
	if !strings.Contains(joined, "HARD-BLOCKED") || !strings.Contains(joined, "AE") {
		t.Fatalf("expected explicit AE/AWB/ADL Slot-5 lockout error, got: %s", joined)
	}

	// 4. JSON manifest targeting Slot 5 / 0x02F8 MUST be refused!
	dir := t.TempDir()
	srcFile := filepath.Join(dir, "scene760.bin")
	if err := os.WriteFile(srcFile, cmd760, 0o644); err != nil {
		t.Fatal(err)
	}
	manFile := filepath.Join(dir, "slot5.json")
	manJSON := `{
  "schema": "nknopen.zmd.v1",
  "target": {"camera": "Z8", "firmware": "3.12.00", "coprocessor": "IPU_PCNNP_CMD", "slot": 5, "rpc_id": "0x02F8"},
  "model": {"display_name": "Bad Scene", "short_tag": "BAD", "source_file": "scene760.bin"}
}`
	if err := os.WriteFile(manFile, []byte(manJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PackZMDFromManifest(manFile); err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") {
		t.Fatalf("PackZMDFromManifest(slot 5) must hard-block, got: %v", err)
	}
}

func TestCapacityOverflowRejection(t *testing.T) {
	// 1. IPU Slot 6 (cap 0x180000, cmd_off 0xB0): cmd of 0x180000 overflows by 0xB0!
	overIPU := makeSyntheticPCNNPCmd(0x180000)
	z8m1Over := BuildZ8M1(0, 0xB0, 9, overIPU)
	if _, _, err := PackZMD(z8m1Over, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "capacity overflow") {
		t.Fatalf("expected IPU Slot 6 capacity overflow error, got: %v", err)
	}

	// 2. NP2K M2 Animal (cap 0x110000 before 0x0A02700000 tail): 0x110020 MUST overflow!
	overM2 := makeSyntheticXM6NeuPro(0x110020, [3]uint32{0, 0, 0})
	if _, _, err := PackZMD(overM2, ZMDPackOptions{SlotToken: "m2"}); err == nil || !strings.Contains(err.Error(), "capacity overflow") {
		t.Fatalf("expected NP2K M2 capacity overflow error, got: %v", err)
	}

	// 3. NP2K M1 Vehicle (cap 0x180000): 0x180020 MUST overflow!
	overM1 := makeSyntheticXM6NeuPro(0x180020, [3]uint32{0, 0, 0})
	if _, _, err := PackZMD(overM1, ZMDPackOptions{SlotToken: "m1"}); err == nil || !strings.Contains(err.Error(), "capacity overflow") {
		t.Fatalf("expected NP2K M1 capacity overflow error, got: %v", err)
	}
}

func TestCRCCorruptionAndBadHeaderRejection(t *testing.T) {
	cmd := makeSyntheticPCNNPCmd(0x178E2E)
	z8m1 := BuildZ8M1(0, 0xB0, 4, cmd)

	// 1. Corrupt Z8M1 header_crc32.
	badZ8M1Hdr := append([]byte(nil), z8m1...)
	badZ8M1Hdr[0x0C] ^= 0x01
	if _, _, err := PackZMD(badZ8M1Hdr, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "header_crc32 mismatch") {
		t.Fatalf("expected Z8M1 header_crc32 mismatch, got: %v", err)
	}

	// 2. Corrupt Z8M1 payload_crc32.
	badZ8M1Pay := append([]byte(nil), z8m1...)
	badZ8M1Pay[Z8M1HeaderSize+100] ^= 0xFF
	if _, _, err := PackZMD(badZ8M1Pay, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "payload_crc32 mismatch") {
		t.Fatalf("expected Z8M1 payload_crc32 mismatch, got: %v", err)
	}

	// 3. Non-drop-in Z8BN / Z8NP inside Z8M1 rejected cleanly.
	z8bn := make([]byte, Z8M1HeaderSize+64)
	le := binary.LittleEndian
	le.PutUint32(z8bn[0x00:0x04], Z8M1Magic)
	le.PutUint32(z8bn[0x04:0x08], Z8M1Version)
	le.PutUint32(z8bn[0x08:0x0C], 8)
	le.PutUint32(z8bn[0x10:0x14], 64)
	le.PutUint32(z8bn[0x14:0x18], crc32.ChecksumIEEE(z8bn[64:]))
	le.PutUint32(z8bn[0x18:0x1C], Z8BNMagic)
	le.PutUint32(z8bn[0x3C:0x40], crc32.ChecksumIEEE(z8bn[0:0x3C]))
	if _, _, err := PackZMD(z8bn, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "non-drop-in") {
		t.Fatalf("expected non-drop-in Z8BN rejection, got: %v", err)
	}

	// Pack valid ZMD1 for corruption tests below.
	good, _, err := PackZMD(z8m1, ZMDPackOptions{DisplayName: "Bird V4", ShortTag: "B:V4"})
	if err != nil {
		t.Fatalf("PackZMD: %v", err)
	}

	// 4. Corrupt ZMD1 header byte -> header_crc32 fails.
	badHdr := append([]byte(nil), good...)
	badHdr[0x90] ^= 0x01
	info, err := ParseZMD(badHdr)
	if err != nil || info.Valid || info.HeaderCRCMatch {
		t.Fatalf("expected ZMD1 header CRC rejection, got valid=%v err=%v", info.Valid, err)
	}

	// 5. Corrupt ZMD1 payload byte -> payload_crc32 fails.
	badPay := append([]byte(nil), good...)
	badPay[ZMDHeaderSize+512] ^= 0xAA
	info, err = ParseZMD(badPay)
	if err != nil || info.Valid || info.PayloadCRCMatch {
		t.Fatalf("expected ZMD1 payload CRC rejection, got valid=%v err=%v", info.Valid, err)
	}

	// 6. Bad magic (with recomputed header CRC).
	badMagic := append([]byte(nil), good...)
	le.PutUint32(badMagic[0x00:0x04], 0x30444D5A) // "ZMD0"
	le.PutUint32(badMagic[0xFC:0x100], crc32.ChecksumIEEE(badMagic[0x00:0xFC]))
	info, _ = ParseZMD(badMagic)
	if info.Valid || !strings.Contains(strings.Join(info.Errors, ";"), "bad magic") {
		t.Fatalf("expected bad magic rejection, got: %+v", info.Errors)
	}

	// 7. Bad firmware version (Z 8 v3.11 instead of v3.12) & wrong camera ID (Z 9 0x2060).
	badFW := append([]byte(nil), good...)
	le.PutUint32(badFW[0x08:0x0C], 0x00002060)
	le.PutUint32(badFW[0x0C:0x10], 0x00031100)
	le.PutUint32(badFW[0xFC:0x100], crc32.ChecksumIEEE(badFW[0x00:0xFC]))
	info, _ = ParseZMD(badFW)
	joined := strings.Join(info.Errors, "; ")
	if info.Valid || !strings.Contains(joined, "target_cam_id") || !strings.Contains(joined, "target_fw_ver") {
		t.Fatalf("expected bad cam/fw rejection, got: %s", joined)
	}
}

func TestJSONManifestPackAndSandboxPCNNPFull(t *testing.T) {
	dir := t.TempDir()
	cmd744 := makeSyntheticPCNNPCmd(0x178E2E)
	z8m1Path := filepath.Join(dir, "PCNNP744_E75_PREVIEW.BIN")
	if err := os.WriteFile(z8m1Path, BuildZ8M1(0, 0xB0, 8, cmd744), 0o644); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "bird_e75.json")
	manifestJSON := `{
  "schema": "nknopen.zmd.v1",
  "target": {
    "camera": "Z8",
    "firmware": "3.12.00",
    "coprocessor": "IPU_PCNNP_CMD",
    "slot": 6,
    "rpc_id": "0x02E8",
    "subject": "BIRD"
  },
  "model": {
    "display_name": "Bird E7.5 Preview",
    "short_tag": "B:E7.5",
    "author": "Hayes",
    "version": "e7.5-preview",
    "license": "CC-BY-NC-SA-4.0",
    "source_format": "Z8M1",
    "source_file": "PCNNP744_E75_PREVIEW.BIN"
  },
  "tensors": {
    "input":  {"w": 384, "h": 256, "c": 3, "dtype": "U8", "color": "RGB_DIV256", "scale": 0.00390625, "zp": 0},
    "outputs": [
      {"w": 24, "h": 16, "c": 22, "dtype": "FP16", "buf_off": "0x0"},
      {"w": 12, "h": 8,  "c": 33, "dtype": "FP16", "buf_off": "0x4200"}
    ],
    "num_classes": 6,
    "num_anchors": 5
  },
  "policy": {
    "allow_bootload": true,
    "allow_hotswap": true,
    "smoke_verify": true,
    "strict_tensors": true,
    "max_infer_us": 25000,
    "rollback": "AUTO_STOCK_ON_FAIL"
  }
}`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	zmd, info, err := PackZMDFromManifest(manifestPath)
	if err != nil {
		t.Fatalf("PackZMDFromManifest failed: %v", err)
	}
	if !info.Valid || info.Header.DisplayName != "Bird E7.5 Preview" || info.Header.ShortTag != "B:E7.5" || info.Header.Author != "Hayes" {
		t.Fatalf("unexpected manifest ZMD metadata: %+v", info.Header)
	}
	if info.Header.NumOutputs != 2 || info.Header.OutTensors[1].BufOff != 0x4200 || info.Header.NumClasses != 6 || info.Header.NumAnchors != 5 {
		t.Fatalf("unexpected manifest tensor metadata: %+v", info.Header)
	}
	if len(zmd) != ZMDHeaderSize+0x178E2E {
		t.Fatalf("unexpected ZMD length: %d", len(zmd))
	}

	// Custom PCNNP v2.1 full container on Sandbox Slot 8 (770) succeeds with expert flag.
	sandboxBlob := makeSyntheticPCNNPFull(32, 32, 32, 32, 3, 0)
	_, sInfo, err := PackZMD(sandboxBlob, ZMDPackOptions{
		SlotToken:   "sandbox",
		DisplayName: "Custom 3x3 FP16",
		ShortTag:    "SBX8",
	})
	if err != nil {
		t.Fatalf("PackZMD(Sandbox Slot 8 PCNNP full) failed: %v", err)
	}
	if !sInfo.Valid || sInfo.Header.CoprocKind != ZMDCoprocIPUPCNNPFull || (sInfo.Header.Flags&ZMDFlagExpertSlot) == 0 {
		t.Fatalf("unexpected Sandbox Slot 8 info: %+v", sInfo)
	}
}

func TestRealSiliconS4ROStockSmokeIfPresent(t *testing.T) {
	s4roPath := os.Getenv("NKNOPEN_Z8_S4RO")
	if s4roPath == "" {
		t.Skip("NKNOPEN_Z8_S4RO not set; skipping real-silicon S4RO.BIN smoke test")
	}
	fi, err := os.Stat(s4roPath)
	if err != nil || fi.Size() < 0x1000000 {
		t.Skip("local Z 8 v3.12 S4RO.BIN dump not present; skipping real-silicon smoke test")
	}
	f, err := os.Open(s4roPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	const s4roBase = 0x41600000
	readSpan := func(va, sz int64) []byte {
		buf := make([]byte, sz)
		if _, err := f.ReadAt(buf, va-s4roBase); err != nil {
			t.Fatalf("ReadAt(0x%x, 0x%x): %v", va, sz, err)
		}
		return buf
	}

	// 1. Real Z 8 v3.12 XM6NeuPro M1 (Vehicle) & M2 (Animal) direct pack -> inspect roundtrip.
	m1 := readSpan(0x41D10E30, 0x0FE9B0)
	if _, info, err := PackZMD(m1, ZMDPackOptions{DisplayName: "Stock Veh M1", ShortTag: "S:M1"}); err != nil || !info.Valid || info.Header.TargetSlot != 1 {
		t.Fatalf("real silicon M1 failed: info=%+v err=%v", info, err)
	}
	m2 := readSpan(0x41E0F7E0, 0x108770)
	if _, info, err := PackZMD(m2, ZMDPackOptions{DisplayName: "Stock Ani M2", ShortTag: "S:M2"}); err != nil || !info.Valid || info.Header.TargetSlot != 2 {
		t.Fatalf("real silicon M2 failed: info=%+v err=%v", info, err)
	}

	// 2. Real Z 8 v3.12 PCNNP 744 (Bird): both full PCNNP v2.1 AND Z8M1-wrapped cmd stream!
	p744Full := readSpan(0x42310000, 0x178EE0)
	if _, info, err := PackZMD(p744Full, ZMDPackOptions{DisplayName: "Stock Bird Full", ShortTag: "S:744"}); err != nil || !info.Valid || info.Header.TargetSlot != 6 {
		t.Fatalf("real silicon PCNNP 744 full failed: info=%+v err=%v", info, err)
	}
	p744Z8M1 := BuildZ8M1(0, 0xB0, 1, p744Full[0xB0:0xB0+0x178E2E])
	if _, info, err := PackZMD(p744Z8M1, ZMDPackOptions{DisplayName: "Stock Bird Z8M1", ShortTag: "S:744"}); err != nil || !info.Valid || info.Header.TargetSlot != 6 {
		t.Fatalf("real silicon PCNNP 744 Z8M1 failed: info=%+v err=%v", info, err)
	}
}

func makeSyntheticPCNNPFullOfSize(totalSize int, workBuf uint32) []byte {
	const cmdOff = uint64(0x90)
	if totalSize < int(cmdOff)+4 || (totalSize&1) != 0 {
		panic("invalid totalSize for synthetic PCNNP v2.1")
	}
	cmdSz := totalSize - int(cmdOff)
	cmd := makeSyntheticPCNNPCmd(cmdSz)
	buf := make([]byte, totalSize)
	le := binary.LittleEndian
	copy(buf[0:8], []byte{'P', 'C', 'N', 'N', 'P', 0, 0, 0})
	le.PutUint32(buf[0x08:0x0C], 0x48)
	le.PutUint32(buf[0x0C:0x10], 1)
	buf[0x10] = 1
	buf[0x11] = 2
	le.PutUint32(buf[0x14:0x18], workBuf)
	le.PutUint64(buf[0x18:0x20], cmdOff)
	le.PutUint64(buf[0x20:0x28], uint64(len(cmd)))
	le.PutUint64(buf[0x28:0x30], uint64(totalSize))
	le.PutUint64(buf[0x30:0x38], 0)
	le.PutUint32(buf[0x38:0x3C], 0x80)
	le.PutUint32(buf[0x3C:0x40], 0x40)
	le.PutUint32(buf[0x40:0x44], 1)
	le.PutUint32(buf[0x44:0x48], 1)
	le.PutUint32(buf[0x48:0x4C], 0x20)
	le.PutUint32(buf[0x50:0x54], 384)
	le.PutUint32(buf[0x54:0x58], 256)
	le.PutUint32(buf[0x58:0x5C], 3)
	le.PutUint32(buf[0x64:0x68], uint32(ZMDDtypeU8))
	le.PutUint32(buf[0x68:0x6C], 0x20)
	le.PutUint32(buf[0x70:0x74], 24)
	le.PutUint32(buf[0x74:0x78], 16)
	le.PutUint32(buf[0x78:0x7C], 22)
	le.PutUint32(buf[0x84:0x88], uint32(ZMDDtypeFP16))
	copy(buf[cmdOff:], cmd)
	return buf
}

func TestCompatHash32CParityWithModAFModelC(t *testing.T) {
	// Exact g_z8_ipu_compat[0..8] and g_z8_np2k_compat[0..2] from firmware/nknmod/mod_af_model.c.
	wantIPU := [9]uint32{
		0xFF166B73, // S0 700 People
		0x0FC4FB13, // S1 710 Eye32
		0x5557A7DA, // S2 720 Roll32
		0x92C1A638, // S3 740 Animal
		0x6B65ABE9, // S4 750 Vehicle
		0x4DF6CED7, // S5 760 Scene (HARD-BLOCKED)
		0x25216940, // S6 744 Bird
		0x8668A060, // S7 754 Airplane
		0x5B664AAF, // S8 770 Sandbox
	}
	for i, want := range wantIPU {
		s, ok := LookupIPUSlot(uint8(i))
		if !ok {
			t.Fatalf("missing IPU slot %d", i)
		}
		if got := s.CompatHash32(); got != want {
			t.Fatalf("IPU slot %d CompatHash32=0x%08x, want 0x%08x (mod_af_model.c parity)", i, got, want)
		}
	}
	wantNP2K := [3]uint32{
		0xC9FA4E35, // M0 0x0017 Reserved Custom
		0x464965A8, // M1 0x0020 Auto Vehicle
		0x80DED86E, // M2 0x001F Auto Animal
	}
	for i, want := range wantNP2K {
		s, ok := LookupNP2KSlot(uint8(i))
		if !ok {
			t.Fatalf("missing NP2K slot %d", i)
		}
		if got := s.CompatHash32(); got != want {
			t.Fatalf("NP2K slot %d CompatHash32=0x%08x, want 0x%08x (mod_af_model.c parity)", i, got, want)
		}
	}
}

func TestInspectAFModelFileZMDRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	cmd := makeSyntheticPCNNPCmd(0x178E2E)
	zmd, _, err := PackZMD(BuildZ8M1(0, 0xB0, 8, cmd), ZMDPackOptions{
		DisplayName: "Bird E7.5 Custom",
		ShortTag:    "B:E75",
		Author:      "Test",
	})
	if err != nil {
		t.Fatalf("PackZMD: %v", err)
	}

	zmdPath := filepath.Join(dir, "BIRD_E75.ZMD")
	if err := os.WriteFile(zmdPath, zmd, 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectAFModelFile(zmdPath)
	if err != nil {
		t.Fatalf("InspectAFModelFile(valid ZMD) err=%v", err)
	}
	if !rep.Valid || rep.Format != "ZMD1" || rep.SafetyVerdict != AFModelSafetySafe ||
		rep.DetectedEngine != "IPU" || rep.DetectedSlot == nil || *rep.DetectedSlot != 6 ||
		rep.DetectedRPCOrMsg != 0x02E8 || rep.PayloadCRC32 != crc32.ChecksumIEEE(cmd) {
		t.Fatalf("unexpected ZMD inspect report: %+v", rep)
	}

	// Tampered header byte -> hard error & REJECTED.
	badHdr := append([]byte(nil), zmd...)
	badHdr[0x92] ^= 0x01
	badHdrPath := filepath.Join(dir, "BAD_HDR.ZMD")
	if err := os.WriteFile(badHdrPath, badHdr, 0o644); err != nil {
		t.Fatal(err)
	}
	repBadHdr, err := InspectAFModelFile(badHdrPath)
	if err == nil || repBadHdr == nil || repBadHdr.Valid || repBadHdr.SafetyVerdict != AFModelSafetyRejected || repBadHdr.ZMD.HeaderCRCMatch {
		t.Fatalf("expected header CRC failure, got rep=%+v err=%v", repBadHdr, err)
	}

	// Tampered payload byte -> hard error & REJECTED.
	badPay := append([]byte(nil), zmd...)
	badPay[ZMDHeaderSize+64] ^= 0x5A
	badPayPath := filepath.Join(dir, "BAD_PAY.ZMD")
	if err := os.WriteFile(badPayPath, badPay, 0o644); err != nil {
		t.Fatal(err)
	}
	repBadPay, err := InspectAFModelFile(badPayPath)
	if err == nil || repBadPay == nil || repBadPay.Valid || repBadPay.SafetyVerdict != AFModelSafetyRejected || repBadPay.ZMD.PayloadCRCMatch {
		t.Fatalf("expected payload CRC failure, got rep=%+v err=%v", repBadPay, err)
	}

	// Non-ZMD1 bytes with .ZMD extension MUST be rejected (matching mod_af_model.c).
	wrongExtPath := filepath.Join(dir, "RAW_AS_ZMD.ZMD")
	if err := os.WriteFile(wrongExtPath, BuildZ8M1(0, 0xB0, 8, cmd), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAFModelFile(wrongExtPath); err == nil || !strings.Contains(err.Error(), "missing \"ZMD1\" magic") {
		t.Fatalf("expected .ZMD non-ZMD1 rejection, got err=%v", err)
	}
}

func TestInspectAFModelFileRawFormatsABC(t *testing.T) {
	dir := t.TempDir()

	// Format A: Community Z8M1 wrapper (e7.5-preview Bird 744).
	cmd744 := makeSyntheticPCNNPCmd(0x178E2E)
	z8m1Path := filepath.Join(dir, "PCNNP744_E75_PREVIEW.BIN")
	if err := os.WriteFile(z8m1Path, BuildZ8M1(0, 0xB0, 8, cmd744), 0o644); err != nil {
		t.Fatal(err)
	}
	repA, err := InspectAFModelFile(z8m1Path)
	if err != nil {
		t.Fatalf("Format A Z8M1 inspect failed: %v", err)
	}
	if !repA.Valid || repA.Format != "Z8M1" || repA.FormatClass != "Format A (Z8M1)" ||
		repA.DetectedEngine != "IPU" || repA.DetectedSlot == nil || *repA.DetectedSlot != 6 ||
		repA.SafetyVerdict != AFModelSafetySafe || repA.SlotInferredBy != "target_id" {
		t.Fatalf("Format A report mismatch: %+v", repA)
	}

	// Format A negative: Z8M1 with invalid CvAcc start marker rejected.
	badCmd := make([]byte, 64)
	badZ8M1Path := filepath.Join(dir, "BAD_OP_Z8M1.BIN")
	if err := os.WriteFile(badZ8M1Path, BuildZ8M1(0, 0xB0, 1, badCmd), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAFModelFile(badZ8M1Path); err == nil || !strings.Contains(err.Error(), "markers invalid") {
		t.Fatalf("expected Z8M1 bad opcode rejection, got err=%v", err)
	}

	// Format B: Raw XM6NeuPro QDATA (stock M1 via size, stock M2 via size, custom M1/M2/M0 via filename).
	m1StockPath := filepath.Join(dir, "NEUPRO_AUTO_A.BIN")
	if err := os.WriteFile(m1StockPath, makeSyntheticXM6NeuPro(0x0FE9B0, [3]uint32{0, 0, 0}), 0o644); err != nil {
		t.Fatal(err)
	}
	repB1, err := InspectAFModelFile(m1StockPath)
	if err != nil || !repB1.Valid || repB1.Format != "XM6NeuPro" || repB1.DetectedEngine != "NP2K" ||
		repB1.DetectedSlot == nil || *repB1.DetectedSlot != 1 || repB1.SlotInferredBy != "stock_size" ||
		repB1.SafetyVerdict != AFModelSafetySafe {
		t.Fatalf("Format B stock M1 failed: rep=%+v err=%v", repB1, err)
	}

	m2CustomPath := filepath.Join(dir, "EXPEED7_ANI_CUSTOM.BIN")
	if err := os.WriteFile(m2CustomPath, makeSyntheticXM6NeuPro(0x080000, [3]uint32{0, 0, 0}), 0o644); err != nil {
		t.Fatal(err)
	}
	repB2, err := InspectAFModelFile(m2CustomPath)
	if err != nil || !repB2.Valid || repB2.DetectedSlot == nil || *repB2.DetectedSlot != 2 ||
		repB2.SlotInferredBy != "filename" || repB2.SafetyVerdict != AFModelSafetySafe {
		t.Fatalf("Format B filename M2 failed: rep=%+v err=%v", repB2, err)
	}

	m0CustomPath := filepath.Join(dir, "CUSTOM_M0.BIN")
	if err := os.WriteFile(m0CustomPath, makeSyntheticXM6NeuPro(0x040000, [3]uint32{0, 0, 0}), 0o644); err != nil {
		t.Fatal(err)
	}
	repB0, err := InspectAFModelFile(m0CustomPath)
	if err != nil || !repB0.Valid || repB0.DetectedSlot == nil || *repB0.DetectedSlot != 0 ||
		repB0.SafetyVerdict != AFModelSafetySafeExpert {
		t.Fatalf("Format B filename M0 expert failed: rep=%+v err=%v", repB0, err)
	}

	// Format B negative: relocated XM6NeuPro and unhinted custom size rejected.
	relocPath := filepath.Join(dir, "RELOC_M1.BIN")
	if err := os.WriteFile(relocPath, makeSyntheticXM6NeuPro(0x0FE9B0, [3]uint32{0x42473100, 0, 0}), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAFModelFile(relocPath); err == nil || !strings.Contains(err.Error(), "relocated") {
		t.Fatalf("expected relocated XM6NeuPro rejection, got err=%v", err)
	}
	unhintedNP := filepath.Join(dir, "MYSTERY_NP.BIN")
	if err := os.WriteFile(unhintedNP, makeSyntheticXM6NeuPro(0x040000, [3]uint32{0, 0, 0}), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAFModelFile(unhintedNP); err == nil || !strings.Contains(err.Error(), "cannot infer NP2K slot") {
		t.Fatalf("expected unhinted XM6NeuPro rejection, got err=%v", err)
	}

	// Format C1: Raw full PCNNP v2.1 container with filename hints (744, slot8, bird_eye -> Bird S6!).
	pcnnpSmall := makeSyntheticPCNNPFull(384, 256, 24, 16, 22, 0x40000)
	c1Cases := []struct {
		fname       string
		wantSlot    uint8
		wantVerdict string
	}{
		{"PCNNP744_CUSTOM.BIN", 6, AFModelSafetySafe},
		{"BIRD_EYE_V2.BIN", 6, AFModelSafetySafe}, // BIRD takes priority over EYE (mod_af_model.c line 550)
		{"slot8_sandbox.bin", 8, AFModelSafetySafeExpert},
		{"MY_S8_DEMO.BIN", 8, AFModelSafetySafeExpert},
		{"PLANE_754.BIN", 7, AFModelSafetySafe},
		{"PEOPLE_V2.BIN", 0, AFModelSafetySafe},
	}
	for _, tc := range c1Cases {
		p := filepath.Join(dir, tc.fname)
		if err := os.WriteFile(p, pcnnpSmall, 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := InspectAFModelFile(p)
		if err != nil {
			t.Fatalf("Format C1 %s failed: %v", tc.fname, err)
		}
		if !rep.Valid || rep.Format != "PCNNP_v2.1" || rep.DetectedSlot == nil ||
			*rep.DetectedSlot != tc.wantSlot || rep.SafetyVerdict != tc.wantVerdict {
			t.Fatalf("Format C1 %s mismatch: rep=%+v", tc.fname, rep)
		}
	}

	// Format C1 negative: workbuf > slot.WorkBufReq (Eye32 Slot 1 has WorkBufReq == 0) rejected!
	eyeWorkOver := filepath.Join(dir, "EYE32_OVERWORK.BIN")
	if err := os.WriteFile(eyeWorkOver, pcnnpSmall, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAFModelFile(eyeWorkOver); err == nil || !strings.Contains(err.Error(), "work_buf_size") {
		t.Fatalf("expected Format C1 work_buf_size overflow on Eye32 Slot 1, got err=%v", err)
	}

	// Format C2: Raw CvAcc 0x4080..0x0000 command stream (filename hint + stock size fallback).
	cmdSmall := makeSyntheticPCNNPCmd(0x4000)
	c2Slot8 := filepath.Join(dir, "slot8_raw_cmd.bin")
	if err := os.WriteFile(c2Slot8, cmdSmall, 0o644); err != nil {
		t.Fatal(err)
	}
	repC2, err := InspectAFModelFile(c2Slot8)
	if err != nil || !repC2.Valid || repC2.Format != "PCNNP_CMD" || repC2.DetectedSlot == nil ||
		*repC2.DetectedSlot != 8 || repC2.SafetyVerdict != AFModelSafetySafeExpert {
		t.Fatalf("Format C2 slot8 failed: rep=%+v err=%v", repC2, err)
	}

	c2Stock744 := filepath.Join(dir, "UNNAMED_STOCK_CMD.BIN")
	if err := os.WriteFile(c2Stock744, cmd744, 0o644); err != nil {
		t.Fatal(err)
	}
	repC2Stock, err := InspectAFModelFile(c2Stock744)
	if err != nil || !repC2Stock.Valid || repC2Stock.Format != "PCNNP_CMD" || repC2Stock.DetectedSlot == nil ||
		*repC2Stock.DetectedSlot != 6 || repC2Stock.SlotInferredBy != "stock_size" {
		t.Fatalf("Format C2 stock size fallback failed: rep=%+v err=%v", repC2Stock, err)
	}
}

func TestInspectAFModelFileAndPackZMDHardRejectSlot5(t *testing.T) {
	dir := t.TempDir()
	cmd760 := makeSyntheticPCNNPCmd(0x0C5E3A) // Exact Slot 5 stock cmd_sz
	pcnnp760Blob := makeSyntheticPCNNPFullOfSize(0x0F632E, 0x60000) // Exact Slot 5 stock blob_sz
	pcnnpSmall := makeSyntheticPCNNPFull(384, 256, 7, 1, 1, 0x40000)
	cmdSmall := makeSyntheticPCNNPCmd(0x2000)

	// 1. PackZMD MUST hard-refuse raw PCNNP v2.1 matching Slot 5 stock blob_sz without --slot!
	if _, _, err := PackZMD(pcnnp760Blob, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") {
		t.Fatalf("PackZMD(inferred Slot 5 PCNNP full) must hard-block, got err=%v", err)
	}

	// 2. Crafted .ZMD targeting Slot 5 (valid CRCs) -> InspectAFModelFile returns HARD-BLOCKED error!
	hdr5 := ZMDHeader{
		Magic:         ZMDMagic,
		FormatVer:     ZMDVersion,
		HdrSize:       ZMDHeaderSize,
		TargetCamID:   ZMDCamZ8,
		TargetFWVer:   ZMDFwZ8312,
		CoprocKind:    ZMDCoprocIPUPCNNPCmd,
		TargetSlot:    5,
		SubjectCat:    0,
		RPCOrMsgID:    0x02F8,
		PayloadOffset: ZMDHeaderSize,
		PayloadSize:   uint32(len(cmd760)),
		DstSubOffset:  0x90,
		MaxSlotCap:    0x100000,
		PayloadCRC32:  crc32.ChecksumIEEE(cmd760),
	}
	zmd5Path := filepath.Join(dir, "SAFE_LOOKING_NAME.ZMD")
	if err := os.WriteFile(zmd5Path, append(EncodeZMDHeader(hdr5), cmd760...), 0o644); err != nil {
		t.Fatal(err)
	}
	repZMD5, err := InspectAFModelFile(zmd5Path)
	if err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") || repZMD5 == nil ||
		repZMD5.Valid || !repZMD5.BlockedSlot5 || repZMD5.SafetyVerdict != AFModelSafetyBlockedSlot5 {
		t.Fatalf("InspectAFModelFile(Slot 5 ZMD) must hard-reject: rep=%+v err=%v", repZMD5, err)
	}

	// 3. Format A Z8M1 with JobIDOrRev == 0x02F8 -> BOTH PackZMD & InspectAFModelFile hard-reject!
	z8m1Slot5 := BuildZ8M1(0, 0x90, 0x02F8, cmdSmall)
	if _, _, err := PackZMD(z8m1Slot5, ZMDPackOptions{}); err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") {
		t.Fatalf("PackZMD(Z8M1 job_id=0x02F8) must hard-reject, got err=%v", err)
	}
	z8m1Slot5Path := filepath.Join(dir, "Z8M1_DISGUISED.BIN")
	if err := os.WriteFile(z8m1Slot5Path, z8m1Slot5, 0o644); err != nil {
		t.Fatal(err)
	}
	repZ8M15, err := InspectAFModelFile(z8m1Slot5Path)
	if err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") || repZ8M15 == nil ||
		!repZ8M15.BlockedSlot5 || repZ8M15.SafetyVerdict != AFModelSafetyBlockedSlot5 {
		t.Fatalf("InspectAFModelFile(Z8M1 0x02F8) must hard-reject: rep=%+v err=%v", repZ8M15, err)
	}

	// 4. Format C1 raw PCNNP v2.1: filename tokens AND neutral filename with exact Slot 5 stock blob_sz.
	c1BlockedFiles := []struct {
		name string
		data []byte
	}{
		{"PCNNP760.BIN", pcnnpSmall},
		{"model_02f8.bin", pcnnpSmall},
		{"scene_light.bin", pcnnpSmall},
		{"scn_test.bin", pcnnpSmall},
		{"slot5_custom.bin", pcnnpSmall},
		{"my_s5_net.bin", pcnnpSmall},
		{"NEUTRAL_NAME.BIN", pcnnp760Blob},
	}
	for _, tc := range c1BlockedFiles {
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, tc.data, 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := InspectAFModelFile(p)
		if err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") || rep == nil ||
			rep.Valid || !rep.BlockedSlot5 || rep.SafetyVerdict != AFModelSafetyBlockedSlot5 {
			t.Fatalf("InspectAFModelFile(Format C1 %s) must hard-reject Slot 5: rep=%+v err=%v", tc.name, rep, err)
		}
	}

	// 5. Format C2 raw CvAcc cmd stream: filename tokens AND neutral filename with exact Slot 5 cmd_sz.
	c2BlockedFiles := []struct {
		name string
		data []byte
	}{
		{"760_cmd.bin", cmdSmall},
		{"slot5_cmd.bin", cmdSmall},
		{"scene_cmd.bin", cmdSmall},
		{"NEUTRAL_CMD.BIN", cmd760},
	}
	for _, tc := range c2BlockedFiles {
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, tc.data, 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := InspectAFModelFile(p)
		if err == nil || !strings.Contains(err.Error(), "HARD-BLOCKED") || rep == nil ||
			rep.Valid || !rep.BlockedSlot5 || rep.SafetyVerdict != AFModelSafetyBlockedSlot5 {
			t.Fatalf("InspectAFModelFile(Format C2 %s) must hard-reject Slot 5: rep=%+v err=%v", tc.name, rep, err)
		}
	}
}

func TestScanAFModelDirMixedCardFolder(t *testing.T) {
	dir := t.TempDir()

	cmd744 := makeSyntheticPCNNPCmd(0x178E2E)
	zmdGood, _, err := PackZMD(BuildZ8M1(0, 0xB0, 8, cmd744), ZMDPackOptions{DisplayName: "Bird E7.5", ShortTag: "B:E75"})
	if err != nil {
		t.Fatal(err)
	}
	zmdCorrupt := append([]byte(nil), zmdGood...)
	zmdCorrupt[ZMDHeaderSize+10] ^= 0xFF

	cmd760 := makeSyntheticPCNNPCmd(0x0C5E3A)
	hdr5 := ZMDHeader{
		Magic: ZMDMagic, FormatVer: ZMDVersion, HdrSize: ZMDHeaderSize,
		TargetCamID: ZMDCamZ8, TargetFWVer: ZMDFwZ8312, CoprocKind: ZMDCoprocIPUPCNNPCmd,
		TargetSlot: 5, RPCOrMsgID: 0x02F8, PayloadOffset: ZMDHeaderSize,
		PayloadSize: uint32(len(cmd760)), DstSubOffset: 0x90, MaxSlotCap: 0x100000,
		PayloadCRC32: crc32.ChecksumIEEE(cmd760),
	}
	zmdSlot5 := append(EncodeZMDHeader(hdr5), cmd760...)

	files := map[string][]byte{
		"BIRD_E75.ZMD":     zmdGood,
		"PCNNP744_RAW.BIN": BuildZ8M1(0, 0xB0, 8, cmd744),
		"QDATA_M1.BIN":     makeSyntheticXM6NeuPro(0x0FE9B0, [3]uint32{0, 0, 0}),
		"SLOT8_CUSTOM.BIN": makeSyntheticPCNNPFull(32, 32, 32, 32, 3, 0),
		"754_CMD.BIN":      makeSyntheticPCNNPCmd(0x2000),
		"PCNNP760.BIN":     makeSyntheticPCNNPFull(384, 256, 7, 1, 1, 0x40000),
		"BAD_SLOT5.ZMD":    zmdSlot5,
		"CORRUPT.ZMD":      zmdCorrupt,
		"README.TXT":       []byte("ignored non-model file"),
		".hidden.bin":      cmd744,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	scanRep, err := ScanAFModelDir(dir)
	if err != nil {
		t.Fatalf("ScanAFModelDir: %v", err)
	}
	if scanRep.TotalScanned != 8 || scanRep.ValidCount != 5 || scanRep.ExpertCount != 1 ||
		scanRep.BlockedCount != 2 || scanRep.InvalidCount != 1 {
		t.Fatalf("unexpected scan counts: %+v", scanRep)
	}

	var out bytes.Buffer
	FormatAFModelScan(&out, scanRep)
	txt := out.String()
	for _, want := range []string{"BIRD_E75.ZMD", "PCNNP744_RAW.BIN", "QDATA_M1.BIN", "SLOT8_CUSTOM.BIN", "PCNNP760.BIN", "BLOCKED_SLOT5", "SAFE_EXPERT", "REJECTED"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("FormatAFModelScan missing %q:\n%s", want, txt)
		}
	}

	var insOut bytes.Buffer
	FormatAFModelInspect(&insOut, scanRep.Entries[0].Report)
	if !strings.Contains(insOut.String(), "Safety") {
		t.Fatalf("FormatAFModelInspect missing Safety line:\n%s", insOut.String())
	}
}

func TestVerifyNKNExtV10V11AndLiveDistIfPresent(t *testing.T) {
	dir := t.TempDir()
	payload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 64) // 256 B AArch64 NOPs

	// 1. CevaBurst v1.0 ("CBRS").
	cbrsRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaBurst,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        NKNExtFlagPlaybackOnly | NKNExtFlagNeedsCEVA | NKNExtFlagNeedsCapDRAM | NKNExtFlagSupportsCancel,
		MinHostCaps:  NKNHostCapCore | NKNHostCapArena | NKNHostCapPlaybackDB | NKNHostCapCevaDSP | NKNHostCapTDECRaw | NKNHostCapCapDRAM,
		EntryOff:     0,
		MinScratchKB: 64,
		DisplayName:  "CevaBurst 1x/2x",
		ShortTag:     "CBRS",
		VersionStr:   "1.0.0",
		Desc:         "Burst Super-Res",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(CBRS): %v", err)
	}
	cbrsPath := filepath.Join(dir, "CEVABRST.NKX")
	if err := os.WriteFile(cbrsPath, cbrsRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	repCBRS, err := VerifyNKNExtFile(cbrsPath)
	if err != nil || !repCBRS.Valid || repCBRS.RequiresV11 || repCBRS.KnownExtName != "CevaBurst" ||
		repCBRS.EntryVA != NKNExtExecVA || repCBRS.ExecHeadroomBytes != NKNExtCodeMaxSize-uint32(len(payload)) {
		t.Fatalf("VerifyNKNExtFile(CBRS) unexpected: rep=%+v err=%v", repCBRS, err)
	}

	// 2. CevaHDR v1.0 ("CHDR").
	chdrRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaHDR,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        NKNExtFlagPlaybackOnly | NKNExtFlagNeedsCEVA | NKNExtFlagNeedsCapDRAM,
		MinHostCaps:  NKNHostCapCore | NKNHostCapArena | NKNHostCapPlaybackDB | NKNHostCapCevaDSP | NKNHostCapTDECRaw | NKNHostCapCapDRAM,
		EntryOff:     4,
		MinScratchKB: 48,
		DisplayName:  "CevaHDR Fusion",
		ShortTag:     "CHDR",
		VersionStr:   "1.0.0",
		Desc:         "14b HDR Merge",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(CHDR): %v", err)
	}
	repCHDR, err := VerifyNKNExt(chdrRaw)
	if err != nil || !repCHDR.Valid || repCHDR.KnownExtName != "CevaHDR" || repCHDR.EntryVA != NKNExtExecVA+4 {
		t.Fatalf("VerifyNKNExt(CHDR) unexpected: rep=%+v err=%v", repCHDR, err)
	}

	// 3. NPU Custom v1.1 ("NPUP" with NPU_CTRL + UI_INTERVENE bits 12..13).
	npuRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDNPUP,
		ExtKind:      NKNExtKindNPUPipeline,
		Flags:        NKNExtFlagNeedsIPU | NKNExtFlagPersistentHook,
		MinHostCaps:  NKNHostCapCore | NKNHostCapIPUNPU | NKNHostCapNPUCtrl | NKNHostCapUIIntervene,
		EntryOff:     0,
		MinScratchKB: 32,
		DisplayName:  "NPU Custom Pipeline",
		ShortTag:     "NPUP",
		VersionStr:   "1.1.0",
		Desc:         "NPU+UI v1.1",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(NPUP): %v", err)
	}
	repNPU, err := VerifyNKNExt(npuRaw)
	if err != nil || !repNPU.Valid || !repNPU.RequiresV11 || repNPU.KnownExtName != "NPU Custom Pipeline" {
		t.Fatalf("VerifyNKNExt(NPUP) unexpected: rep=%+v err=%v", repNPU, err)
	}
	var fmtBuf bytes.Buffer
	FormatNKNExtVerifyReport(&fmtBuf, repNPU, "NPUCSTM.NKX")
	for _, want := range []string{"VERIFIED", "v1.1", "NPU_CTRL", "UI_INTERVENE", "0x0000000040990000"} {
		if !strings.Contains(fmtBuf.String(), want) {
			t.Fatalf("FormatNKNExtVerifyReport missing %q:\n%s", want, fmtBuf.String())
		}
	}

	// 3b. Unified 8-mode CevaBurst v1.1.0 ("CBRS", mode_mask=0x1FE, PERSISTENT_HOOK).
	cbrsUniRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaBurst,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        CBRSUnifiedExtFlags,
		MinHostCaps:  CBRSMinHostCaps,
		EntryOff:     0,
		MinScratchKB: 64,
		DisplayName:  "CevaBurst Unified",
		ShortTag:     "CBRS",
		VersionStr:   "1.1.0",
		Desc:         "1x/2x/HDR/Live",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(CBRS unified v1.1.0): %v", err)
	}
	repUni, err := VerifyNKNExt(cbrsUniRaw)
	if err != nil || !repUni.Valid || repUni.RequiresV11 || !repUni.OptionalV11UI || !repUni.PersistentHook ||
		repUni.KnownExtName != "CevaBurst Unified" || repUni.ExpectedModeCount != 8 ||
		repUni.ExpectedModeMask != CBRSV11ModeMask || len(repUni.SupportedModes) != 8 {
		t.Fatalf("VerifyNKNExt(CBRS unified v1.1.0) unexpected: rep=%+v err=%v", repUni, err)
	}
	wantCBRSModes := []string{"1x", "2x", "HDR", "Live ND", "Live Composite", "Lighten", "Darken", "Crowd Trim"}
	for i, wantMode := range wantCBRSModes {
		if repUni.SupportedModes[i] != wantMode {
			t.Fatalf("CBRS unified mode[%d]=%q, want %q", i, repUni.SupportedModes[i], wantMode)
		}
	}
	var uniBuf bytes.Buffer
	FormatNKNExtVerifyReport(&uniBuf, repUni, "CEVABRST.NKX")
	for _, want := range []string{"VERIFIED", "CevaBurst Unified", "PERSISTENT_HOOK", "0x000001fe", "Live ND", "Live Composite", "Crowd Trim"} {
		if !strings.Contains(uniBuf.String(), want) {
			t.Fatalf("FormatNKNExtVerifyReport(CBRS unified) missing %q:\n%s", want, uniBuf.String())
		}
	}

	// 3c. NKNExtProbeInfo 96-byte wire codec round-trip for unified CBRS v2.0.0 (10 modes) & NPUP (3 modes).
	cbrsProbeWire := EncodeNKNExtProbeInfo(NKNExtProbeInfo{
		ABIVer:          uint32(NKNExtABIVer),
		ExtID:           NKNExtIDCevaBurst,
		ExtKind:         NKNExtKindPBProcessor,
		ExtFlags:        CBRSUnifiedExtFlags,
		ReqHostCaps:     CBRSMinHostCaps,
		MinScratchBytes: 65536,
		MaxModes:        CBRSModeMax,
		ModeMask:        CBRSUnifiedModeMask,
		DisplayName:     "CevaBurst Unified",
		ShortTag:        "CBRS",
		VersionStr:      "2.0.0",
		CapsSummary:     "IMU+FS+Opt",
	})
	decCBRSProbe, err := DecodeNKNExtProbeInfo(cbrsProbeWire)
	if err != nil || decCBRSProbe.MaxModes != 10 || decCBRSProbe.ModeMask != 0x7FE ||
		len(decCBRSProbe.Modes) != 10 || decCBRSProbe.DisplayName != "CevaBurst Unified" ||
		decCBRSProbe.VersionStr != "2.0.0" || decCBRSProbe.CapsSummary != "IMU+FS+Opt" {
		t.Fatalf("DecodeNKNExtProbeInfo(CBRS) mismatch: dec=%+v err=%v", decCBRSProbe, err)
	}
	npupProbeWire := EncodeNKNExtProbeInfo(NKNExtProbeInfo{
		ABIVer:          uint32(NKNExtABIVer),
		ExtID:           NKNExtIDNPUP,
		ExtKind:         NKNExtKindNPUPipeline,
		ExtFlags:        NPUPExtFlags,
		ReqHostCaps:     NPUPMinHostCaps,
		MinScratchBytes: 126976,
		MaxModes:        NPUPModeCount,
		ModeMask:        NPUPModeMask,
		DisplayName:     "Custom NPU Pipeline",
		ShortTag:        "NPUP",
		VersionStr:      "1.0.0",
		CapsSummary:     "S8+AF+UI",
	})
	decNPUPProbe, err := DecodeNKNExtProbeInfo(npupProbeWire)
	if err != nil || decNPUPProbe.MaxModes != 3 || decNPUPProbe.ModeMask != 0x07 ||
		strings.Join(decNPUPProbe.Modes, ",") != "OSD,APPEND,REPLACE" {
		t.Fatalf("DecodeNKNExtProbeInfo(NPUP) mismatch: dec=%+v err=%v", decNPUPProbe, err)
	}
	badProbe := append([]byte(nil), cbrsProbeWire...)
	binary.LittleEndian.PutUint32(badProbe[0x18:0x1C], 2) // max_modes=2 vs 8 bits in 0x1FE
	if _, err := DecodeNKNExtProbeInfo(badProbe); err == nil {
		t.Fatal("DecodeNKNExtProbeInfo must reject max_modes != popcount(mode_mask)")
	}

	// 4. Negative cases: unknown cap bit 14, unknown flag bit 6, missing v1.1 caps on NPUP,
	// wrong ext_kind on CBRS/NPUP, >256 KiB exec budget, tampered payload CRC.
	unkCapRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:       NKNExtIDNPUP,
		ExtKind:     NKNExtKindNPUPipeline,
		MinHostCaps: NKNHostCapCore | (1 << 14),
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(unkCap): %v", err)
	}
	if _, err := VerifyNKNExt(unkCapRaw); err == nil || !strings.Contains(err.Error(), "unsupported capability bits") {
		t.Fatalf("expected unknown host cap bit 14 rejection, got err=%v", err)
	}

	unkFlagRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:       NKNExtIDCevaBurst,
		ExtKind:     NKNExtKindPBProcessor,
		Flags:       CBRSUnifiedExtFlags | (1 << 6),
		MinHostCaps: CBRSMinHostCaps,
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(unkFlag): %v", err)
	}
	if badRep, err := VerifyNKNExt(unkFlagRaw); err == nil || badRep == nil || badRep.UnknownFlags != (1<<6) {
		t.Fatalf("expected unknown flag bit 6 rejection, got rep=%+v err=%v", badRep, err)
	}

	npupNoV11, err := PackNKNExt(&NKNExtHeader{
		ExtID:       NKNExtIDNPUP,
		ExtKind:     NKNExtKindNPUPipeline,
		Flags:       NPUPExtFlags,
		MinHostCaps: NKNHostCapCore | NKNHostCapIPUNPU,
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(npupNoV11): %v", err)
	}
	if _, err := VerifyNKNExt(npupNoV11); err == nil || !strings.Contains(err.Error(), "v1.1 host capabilities") {
		t.Fatalf("expected NPUP missing v1.1 caps rejection, got err=%v", err)
	}

	cbrsBadKind, err := PackNKNExt(&NKNExtHeader{
		ExtID:       NKNExtIDCevaBurst,
		ExtKind:     NKNExtKindNPUPipeline,
		Flags:       CBRSUnifiedExtFlags,
		MinHostCaps: CBRSMinHostCaps,
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(cbrsBadKind): %v", err)
	}
	if _, err := VerifyNKNExt(cbrsBadKind); err == nil || !strings.Contains(err.Error(), "pb_processor") {
		t.Fatalf("expected CBRS wrong ext_kind rejection, got err=%v", err)
	}

	oversized := make([]byte, NKNExtCodeMaxSize+4)
	if _, err := PackNKNExt(&NKNExtHeader{ExtID: NKNExtIDCevaBurst, ExtKind: NKNExtKindPBProcessor}, oversized); err == nil {
		t.Fatal("expected PackNKNExt to reject payload > 256 KiB")
	}

	badPay := append([]byte(nil), cbrsRaw...)
	badPay[NKNExtHdrSize+8] ^= 0xFF
	if _, err := VerifyNKNExt(badPay); err == nil || !strings.Contains(err.Error(), "payload IEEE CRC-32 mismatch") {
		t.Fatalf("expected payload CRC rejection, got err=%v", err)
	}

	// 5. Live verification against real built dist/nknmod/NKNEXT/*.NKX (and dist/nknext/*.NKX) if present on disk.
	checked := 0
	for _, extDir := range []string{
		filepath.Join("..", "..", "dist", "nknmod", "NKNEXT"),
		filepath.Join("..", "..", "dist", "nknext"),
	} {
		if _, statErr := os.Stat(extDir); os.IsNotExist(statErr) {
			continue
		}
		for _, tc := range []struct {
			file   string
			wantID uint32
		}{
			{"CEVABRST.NKX", NKNExtIDCevaBurst},
			{"CEVAHDR.NKX", NKNExtIDCevaHDR},
			{"NPUCSTM.NKX", NKNExtIDNPUP},
		} {
			p := filepath.Join(extDir, tc.file)
			if _, err := os.Stat(p); os.IsNotExist(err) {
				continue
			}
			rep, err := VerifyNKNExtFile(p)
			if err != nil {
				t.Fatalf("live VerifyNKNExtFile(%s) failed: %v", p, err)
			}
			if !rep.Valid || rep.Info.Header.ExtID != tc.wantID || rep.Info.Header.PayloadSize > NKNExtCodeMaxSize {
				t.Fatalf("live %s unexpected verification result: %+v", tc.file, rep)
			}
			if tc.wantID == NKNExtIDCevaBurst && strings.HasPrefix(rep.Info.Header.VersionStr, "1.1") {
				if rep.ExpectedModeCount != CBRSV11ModeMax || rep.ExpectedModeMask != CBRSV11ModeMask || !rep.PersistentHook {
					t.Fatalf("live unified v1.1 %s missing 8-mode / PERSISTENT_HOOK metadata: %+v", p, rep)
				}
			}
			if tc.wantID == NKNExtIDCevaBurst && strings.HasPrefix(rep.Info.Header.VersionStr, "2.") {
				if rep.ExpectedModeCount != CBRSModeMax || rep.ExpectedModeMask != CBRSUnifiedModeMask || !rep.PersistentHook {
					t.Fatalf("live unified v2 %s missing 10-mode / PERSISTENT_HOOK metadata: %+v", p, rep)
				}
			}
			if tc.wantID == NKNExtIDNPUP {
				if !rep.RequiresV11 || !rep.PersistentHook || rep.ExpectedModeMask != NPUPModeMask {
					t.Fatalf("live %s missing v1.1 / PERSISTENT_HOOK / mode_mask metadata: %+v", p, rep)
				}
			}
			checked++
		}
	}
	if checked == 0 {
		t.Logf("no built .NKX binaries present under dist/nknmod/NKNEXT or dist/nknext yet")
	}
}

func TestVerifyNKNExtWave4RegistryAndCBRSv2FocusStack(t *testing.T) {
	payload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 64)

	// 1. CBRS v2.0.0 exposes 10 unified modes incl. Mode 9 Focus Stack & Mode 10 Optics 1x (mask=0x7FE).
	cbrsV2Raw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaBurst,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        CBRSUnifiedExtFlags,
		MinHostCaps:  CBRSMinHostCaps,
		MinScratchKB: 64,
		DisplayName:  "CevaBurst Unified",
		ShortTag:     "CBRS",
		VersionStr:   "2.0.0",
		Desc:         "IMU/FS/Optics",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(CBRS v2): %v", err)
	}
	repV2, err := VerifyNKNExt(cbrsV2Raw)
	if err != nil || !repV2.Valid || repV2.KnownExtName != "CevaBurst Unified" ||
		repV2.ExpectedModeCount != 10 || repV2.ExpectedModeMask != CBRSUnifiedModeMask ||
		len(repV2.SupportedModes) != 10 || repV2.SupportedModes[8] != "Focus Stack" || repV2.SupportedModes[9] != "Optics 1x" {
		t.Fatalf("VerifyNKNExt(CBRS v2.0.0) unexpected: rep=%+v err=%v", repV2, err)
	}
	if CBRSModeName(CBRSModeFocusStack) != "Focus Stack" || CBRSModeName(CBRSModeOptics1x) != "Optics 1x" || CBRSModeName(CBRSModeOpticsSingle) != "Optics 1x" {
		t.Fatalf("CBRSModeName(0/9/10) mismatch: %q / %q / %q",
			CBRSModeName(CBRSModeOpticsSingle), CBRSModeName(CBRSModeFocusStack), CBRSModeName(CBRSModeOptics1x))
	}

	// 2. POSE ("0x45534F50" — Pose Skeleton AF, v1.1 NPU_CTRL|UI_INTERVENE, Slot-5 locked).
	poseRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDPoseSkel,
		ExtKind:      NKNExtKindNPUPipeline,
		Flags:        NKNExtFlagNeedsIPU | NKNExtFlagPersistentHook,
		MinHostCaps:  NPUPMinHostCaps,
		MinScratchKB: 64,
		DisplayName:  "Pose Skeleton AF",
		ShortTag:     "POSE",
		VersionStr:   "1.0.0",
		Desc:         "7-KP Pose AF",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(POSE): %v", err)
	}
	repPose, err := VerifyNKNExt(poseRaw)
	if err != nil || !repPose.Valid || !repPose.RequiresV11 ||
		repPose.KnownExtName != "Pose Skeleton AF" ||
		repPose.ExpectedModeCount != PoseModeCount || repPose.ExpectedModeMask != PoseModeMask ||
		repPose.SlotPolicy != NPUPSlotPolicyDesc {
		t.Fatalf("VerifyNKNExt(POSE) unexpected: rep=%+v err=%v", repPose, err)
	}

	// 3. SCOP ("0x504F4353" — Real-Time Video Scopes, LV_TOOL: v1.0 6 modes 0x3F, v1.1 7 modes 0x7F, v1.2 8 modes 0xFF).
	scopRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDScopes,
		ExtKind:      NKNExtKindLVTool,
		Flags:        NKNExtFlagPersistentHook,
		MinHostCaps:  NKNHostCapCore | NKNHostCapUIIntervene,
		MinScratchKB: 32,
		DisplayName:  "Real-Time Video Scopes",
		ShortTag:     "SCOP",
		VersionStr:   "1.0.0",
		Desc:         "Video Scopes",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(SCOP v1.0): %v", err)
	}
	repScop, err := VerifyNKNExt(scopRaw)
	if err != nil || !repScop.Valid || repScop.KnownExtName != "Real-Time Video Scopes" ||
		repScop.ExpectedModeCount != ScopV10ModeCount || repScop.ExpectedModeMask != ScopV10ModeMask ||
		strings.Join(repScop.SupportedModes, ",") != "Off,Waveform,RGB Parade,Vectorscope,False Color,Wave+Vector" {
		t.Fatalf("VerifyNKNExt(SCOP v1.0) unexpected: rep=%+v err=%v", repScop, err)
	}
	scopV12Raw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDScopes,
		ExtKind:      NKNExtKindLVTool,
		Flags:        NKNExtFlagPersistentHook,
		MinHostCaps:  NKNHostCapCore | NKNHostCapNPUCtrl | NKNHostCapUIIntervene,
		MinScratchKB: 56,
		DisplayName:  "Real-Time Video Scopes",
		ShortTag:     "SCOP",
		VersionStr:   "1.2.0",
		Desc:         "WF+PR+VC+FC+RH",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(SCOP v1.2): %v", err)
	}
	repScop12, err := VerifyNKNExt(scopV12Raw)
	if err != nil || !repScop12.Valid || repScop12.ExpectedModeCount != ScopModeCount ||
		repScop12.ExpectedModeMask != ScopModeMask ||
		strings.Join(repScop12.SupportedModes, ",") != "Off,Waveform,RGB Parade,Vectorscope,False Color,Wave+Vector,Full False Color,RAW Headroom" {
		t.Fatalf("VerifyNKNExt(SCOP v1.2) unexpected: rep=%+v err=%v", repScop12, err)
	}
	fldtRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDFullDet,
		ExtKind:      NKNExtKindNPUPipeline,
		Flags:        NKNExtFlagNeedsIPU | NKNExtFlagPersistentHook,
		MinHostCaps:  NPUPMinHostCaps,
		MinScratchKB: 48,
		DisplayName:  "Full-Frame Subject Detector",
		ShortTag:     "FDET",
		VersionStr:   "1.0.0",
		Desc:         "S8+ISPA0+D1",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(FLDT): %v", err)
	}
	repFldt, err := VerifyNKNExt(fldtRaw)
	if err != nil || !repFldt.Valid || repFldt.KnownExtName != "Full-Frame Subject Detector" ||
		repFldt.ExpectedModeCount != FullDetModeCount || repFldt.ExpectedModeMask != FullDetModeMask ||
		repFldt.SlotPolicy != NPUPSlotPolicyDesc {
		t.Fatalf("VerifyNKNExt(FLDT) unexpected: rep=%+v err=%v", repFldt, err)
	}

	// 4. FPRI ("0x49525046" — Face Priority AF, v1.1 NPU_CTRL|UI_INTERVENE, Slot-5 locked).
	fpriRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDFacePrio,
		ExtKind:      NKNExtKindNPUPipeline,
		Flags:        NKNExtFlagPersistentHook,
		MinHostCaps:  NKNHostCapCore | NKNHostCapFS | NKNHostCapNPUCtrl | NKNHostCapUIIntervene,
		MinScratchKB: 48,
		DisplayName:  "Face Priority AF",
		ShortTag:     "FPRI",
		VersionStr:   "1.0.0",
		Desc:         "Face Priority",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(FPRI): %v", err)
	}
	repFpri, err := VerifyNKNExt(fpriRaw)
	if err != nil || !repFpri.Valid || !repFpri.RequiresV11 ||
		repFpri.KnownExtName != "Face Priority AF" ||
		repFpri.ExpectedModeCount != FpriModeCount || repFpri.ExpectedModeMask != FpriModeMask ||
		strings.Join(repFpri.SupportedModes, ",") != "Off,Active,OSD Only" ||
		repFpri.SlotPolicy != NPUPSlotPolicyDesc {
		t.Fatalf("VerifyNKNExt(FPRI) unexpected: rep=%+v err=%v", repFpri, err)
	}

	// 5. Negative checks: POSE/FPRI missing v1.1 caps or wrong ext_kind; SCOP wrong ext_kind.
	poseNoV11, _ := PackNKNExt(&NKNExtHeader{
		ExtID: NKNExtIDPoseSkel, ExtKind: NKNExtKindNPUPipeline, MinHostCaps: NKNHostCapCore,
	}, payload)
	if _, err := VerifyNKNExt(poseNoV11); err == nil || !strings.Contains(err.Error(), "v1.1 host capabilities") {
		t.Fatalf("expected POSE missing v1.1 caps rejection, got %v", err)
	}
	fpriBadKind, _ := PackNKNExt(&NKNExtHeader{
		ExtID: NKNExtIDFacePrio, ExtKind: NKNExtKindLVTool, MinHostCaps: NPUPMinHostCaps,
	}, payload)
	if _, err := VerifyNKNExt(fpriBadKind); err == nil || !strings.Contains(err.Error(), "npu_pipeline") {
		t.Fatalf("expected FPRI wrong ext_kind rejection, got %v", err)
	}
	scopBadKind, _ := PackNKNExt(&NKNExtHeader{
		ExtID: NKNExtIDScopes, ExtKind: NKNExtKindPBProcessor, MinHostCaps: NKNHostCapCore | NKNHostCapUIIntervene,
	}, payload)
	if _, err := VerifyNKNExt(scopBadKind); err == nil || !strings.Contains(err.Error(), "lv_tool") {
		t.Fatalf("expected SCOP wrong ext_kind rejection, got %v", err)
	}

	// 6. ProbeInfo decode parity for POSE, SCOP, FPRI, and CBRS v2.
	for _, tc := range []struct {
		id       uint32
		kind     uint32
		maxModes uint32
		mask     uint32
		wantJoin string
	}{
		{NKNExtIDCevaBurst, NKNExtKindPBProcessor, CBRSModeMax, CBRSUnifiedModeMask, "1x,2x,HDR,Live ND,Live Composite,Lighten,Darken,Crowd Trim,Focus Stack,Optics 1x"},
		{NKNExtIDPoseSkel, NKNExtKindNPUPipeline, PoseModeCount, PoseModeMask, "OSD,APPEND,REPLACE"},
		{NKNExtIDScopes, NKNExtKindLVTool, ScopModeCount, ScopModeMask, "Off,Waveform,RGB Parade,Vectorscope,False Color,Wave+Vector,Full False Color,RAW Headroom"},
		{NKNExtIDFacePrio, NKNExtKindNPUPipeline, FpriModeCount, FpriModeMask, "Off,Active,OSD Only"},
		{NKNExtIDFullDet, NKNExtKindNPUPipeline, FullDetModeCount, FullDetModeMask, "Off,Auto,People,Animal,Vehicle,Bird,Airplane"},
	} {
		wire := EncodeNKNExtProbeInfo(NKNExtProbeInfo{
			ExtID: tc.id, ExtKind: tc.kind, MaxModes: tc.maxModes, ModeMask: tc.mask,
		})
		dec, err := DecodeNKNExtProbeInfo(wire)
		if err != nil || strings.Join(dec.Modes, ",") != tc.wantJoin {
			t.Fatalf("DecodeNKNExtProbeInfo(0x%08x): modes=%v err=%v want=%s", tc.id, dec.Modes, err, tc.wantJoin)
		}
	}
}
