// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
package z8

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ============================================================================
// 1. NKNBOOT.CFG ("NKNB" 64 B) Tests
// ============================================================================

func TestNKNBootCfgByteExactRoundTripAndCRC(t *testing.T) {
	in := &NKNBootCfg{
		BootOrder:  NKNBootCFEFirst,
		Flags:      0x03,
		Seq:        42,
		CustomPath: `B:\NKNMOD\DEV.BIN`,
	}
	raw, err := EncodeNKNBootCfg(in)
	if err != nil {
		t.Fatalf("EncodeNKNBootCfg: %v", err)
	}
	if len(raw) != NKNBootSize {
		t.Fatalf("encoded NKNBOOT.CFG len=%d want %d", len(raw), NKNBootSize)
	}

	// Verify exact C struct offsets matching firmware/nknmod/nknmod_abi.h (nknboot_cfg_t).
	le := binary.LittleEndian
	if string(raw[0x00:0x04]) != "NKNB" || le.Uint32(raw[0x00:0x04]) != 0x424E4B4E {
		t.Fatalf("magic bytes mismatch: %x", raw[0x00:0x04])
	}
	if le.Uint16(raw[0x04:0x06]) != 1 {
		t.Fatalf("version mismatch: %d", le.Uint16(raw[0x04:0x06]))
	}
	if raw[0x06] != 1 || raw[0x07] != 0x03 {
		t.Fatalf("order/flags mismatch: %d / 0x%02x", raw[0x06], raw[0x07])
	}
	if le.Uint32(raw[0x08:0x0C]) != 42 {
		t.Fatalf("seq mismatch: %d", le.Uint32(raw[0x08:0x0C]))
	}
	if string(raw[0x0C:0x0C+len(in.CustomPath)]) != in.CustomPath || raw[0x0C+len(in.CustomPath)] != 0 {
		t.Fatalf("custom_path mismatch: %q", raw[0x0C:0x2C])
	}
	for i := 0x0C + len(in.CustomPath); i < 0x3C; i++ {
		if raw[i] != 0 {
			t.Fatalf("expected zero padding at offset 0x%02x, got 0x%02x", i, raw[i])
		}
	}
	wantCRC := crc32.ChecksumIEEE(raw[:60])
	if got := le.Uint32(raw[0x3C:0x40]); got != wantCRC {
		t.Fatalf("CRC-32 at +0x3C = 0x%08x, want 0x%08x", got, wantCRC)
	}

	parsed, err := ParseNKNBootCfg(raw)
	if err != nil {
		t.Fatalf("ParseNKNBootCfg: %v", err)
	}
	if parsed.BootOrder != NKNBootCFEFirst || parsed.BootOrderName != "cfe-first" ||
		parsed.Flags != 0x03 || parsed.Seq != 42 || parsed.CustomPath != in.CustomPath ||
		parsed.CRC32 != wantCRC {
		t.Fatalf("parsed NKNBOOT.CFG mismatch: %+v", parsed)
	}

	// Empty custom_path round-trip across all 4 orders.
	for ord := NKNBootSDFirst; ord < NKNBootOrderCount; ord++ {
		if gotOrd, perr := ParseNKNBootOrder(ord.String()); perr != nil || gotOrd != ord {
			t.Fatalf("ParseNKNBootOrder(%q) = %v, %v", ord.String(), gotOrd, perr)
		}
		b, eerr := EncodeNKNBootCfg(&NKNBootCfg{BootOrder: ord, Seq: uint32(ord) + 1})
		if eerr != nil {
			t.Fatalf("encode order %v: %v", ord, eerr)
		}
		p, perr := ParseNKNBootCfg(b)
		if perr != nil || p.BootOrder != ord || p.CustomPath != "" {
			t.Fatalf("round-trip order %v failed: p=%+v err=%v", ord, p, perr)
		}
	}

	var txt bytes.Buffer
	FormatNKNBootCfg(&txt, parsed, "NKNBOOT.CFG")
	for _, want := range []string{"cfe-first (1)", "42", `B:\NKNMOD\DEV.BIN`, parsed.CRC32Hex} {
		if !strings.Contains(txt.String(), want) {
			t.Fatalf("FormatNKNBootCfg missing %q:\n%s", want, txt.String())
		}
	}
}

func TestNKNBootCfgRejectsInvalidInputs(t *testing.T) {
	good, err := EncodeNKNBootCfg(&NKNBootCfg{BootOrder: NKNBootSDFirst, Seq: 1, CustomPath: `A:\TEST.BIN`})
	if err != nil {
		t.Fatalf("EncodeNKNBootCfg: %v", err)
	}

	mutate := func(fn func([]byte)) []byte {
		cp := append([]byte(nil), good...)
		fn(cp)
		return cp
	}
	reCRC := func(b []byte) []byte {
		binary.LittleEndian.PutUint32(b[0x3C:0x40], crc32.ChecksumIEEE(b[:60]))
		return b
	}

	cases := []struct {
		name    string
		raw     []byte
		wantSub string
	}{
		{"short", good[:63], "invalid size"},
		{"long", append(append([]byte(nil), good...), 0), "invalid size"},
		{"bad_magic", reCRC(mutate(func(b []byte) { copy(b[0:4], "BAD!") })), "bad magic"},
		{"bad_ver", reCRC(mutate(func(b []byte) { binary.LittleEndian.PutUint16(b[4:6], 2) })), "unsupported version"},
		{"bad_order", reCRC(mutate(func(b []byte) { b[6] = 4 })), "invalid boot_order"},
		{"no_nul_path", reCRC(mutate(func(b []byte) {
			for i := 0x0C; i < 0x2C; i++ {
				b[i] = 'A'
			}
		})), "not NUL-terminated"},
		{"bad_path_slash", reCRC(mutate(func(b []byte) {
			copy(b[0x0C:0x2C], make([]byte, 32))
			copy(b[0x0C:], "B:/NKNMOD.BIN")
		})), "must start with"},
		{"bad_path_dotdot", reCRC(mutate(func(b []byte) {
			copy(b[0x0C:0x2C], make([]byte, 32))
			copy(b[0x0C:], `B:\..\NKN.BIN`)
		})), "disallowed sequence"},
		{"bad_crc", mutate(func(b []byte) { b[0x08] ^= 0x01 }), "CRC-32 mismatch"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseNKNBootCfg(tc.raw); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%s: got err=%v, want substring %q", tc.name, err, tc.wantSub)
			}
		})
	}

	// Encoder rejects invalid custom paths and orders.
	for _, badPath := range []string{`C:\NKNMOD.BIN`, `B:\A`, `B:\DIR\`, `B:\A/B.BIN`, `B:\` + strings.Repeat("X", 29)} {
		if _, err := EncodeNKNBootCfg(&NKNBootCfg{BootOrder: NKNBootSDFirst, CustomPath: badPath}); err == nil {
			t.Fatalf("expected EncodeNKNBootCfg to reject custom_path %q", badPath)
		}
	}
	if _, err := EncodeNKNBootCfg(&NKNBootCfg{BootOrder: NKNBootOrderCount}); err == nil {
		t.Fatal("expected EncodeNKNBootCfg to reject order=4")
	}
}

// ============================================================================
// 2. NKNC 64 B + "NKX2" TLV Trailer Tests
// ============================================================================

func TestNKNCV2Legacy64BCompatAndByteExactModCfgLayout(t *testing.T) {
	// Default Ext + empty UnknownTLVs MUST emit exact 64 bytes (zero NKX2 trailer).
	f := &NKNCV2File{}
	f.Body[0] = 2     // RAW-PRE 8fr
	f.Body[7] = 4     // OG 3:2
	f.Body[27] = 0xFC // int8(-4)
	f.Body[32] = 3    // LUT slot 3
	f.Body[NKNCKeyNEFEnumV2] = 1
	f.Body[NKNCKeyLensHUDFields] = 0x0D

	raw64, err := EncodeNKNCFile(f)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(default ext): %v", err)
	}
	if len(raw64) != 64 {
		t.Fatalf("default ext encoded len=%d, want exact 64 B", len(raw64))
	}
	le := binary.LittleEndian
	if le.Uint32(raw64[0:4]) != 0x434E4B4E || le.Uint16(raw64[4:6]) != 1 || le.Uint16(raw64[6:8]) != 48 {
		t.Fatalf("NKNC v1 header mismatch: %x", raw64[:16])
	}
	if le.Uint32(raw64[8:12]) != crc32.ChecksumIEEE(raw64[16:64]) || le.Uint32(raw64[12:16]) != 0 {
		t.Fatalf("NKNC v1 CRC/reserved mismatch: %x", raw64[:16])
	}

	// Legacy DecodeNKNC() in cmos_diag_cfg.go must also accept the 64 B file cleanly.
	if legacyCfg, lerr := DecodeNKNC(raw64); lerr != nil || legacyCfg.BodyLen != 48 {
		t.Fatalf("legacy DecodeNKNC rejected 64B NKNC: err=%v cfg=%+v", lerr, legacyCfg)
	}

	dec64, err := ParseNKNCFile(raw64)
	if err != nil {
		t.Fatalf("ParseNKNCFile(64B): %v", err)
	}
	if dec64.HasNKX2 || dec64.NKX2Valid || dec64.Body != f.Body || dec64.Ext.UILang != NKX2UILangEN {
		t.Fatalf("unexpected 64B parse result: %+v", dec64)
	}
	if !strings.Contains(dec64.Summary, "OG 3:2") || !strings.Contains(dec64.Summary, "PRE 8fr") || !strings.Contains(dec64.Summary, "LUT") {
		t.Fatalf("unexpected profile summary %q", dec64.Summary)
	}

	// Legacy 33-byte body NKNC file must decode cleanly and zero-pad bytes 33..47.
	legacy33Body := make([]byte, 33)
	legacy33Body[31] = 1
	legacy33Body[32] = 5
	dec33, err := ParseNKNCFile(EncodeNKNC(legacy33Body))
	if err != nil {
		t.Fatalf("ParseNKNCFile(33B legacy): %v", err)
	}
	if dec33.BodyLen != 33 || dec33.Body[31] != 1 || dec33.Body[32] != 5 || dec33.Body[47] != 0 || dec33.HasNKX2 {
		t.Fatalf("legacy 33B decode mismatch: %+v", dec33)
	}
}

func TestNKNCV2FullNKX2RoundTripAndUnknownTLVPreservation(t *testing.T) {
	f := &NKNCV2File{}
	f.Body[7] = 1  // OG 8K
	f.Body[20] = 1 // ETTR
	f.Body[NKNCKeyDisarmed] = 1
	f.Ext = NKNCExt{
		ProfileName:    "SPORT_8K",
		ActiveProfID:   2,
		HUDProfPill:    true,
		UILang:         NKX2UILangZH,
		ActiveProfFile: "P2.CFG",
		ActiveProfCRC:  0x12345678,
		LUTNameHash:    0xAABBCCDD,
		VLogNameHash:   0x11223344,
		WAVNameHash:    0x55667788,
		AFModels:       [8]uint32{1, 0x10101010, 0, 0x30303030, 0, 0, 0, 0x70707070},
		GyroMode:       NKX2GyroModeAll,
		GyroIBISComp:   1,
		GyroFlags:      0,
		UnknownTLVs: []NKX2TLV{
			{Tag: 0x00F1, Value: []byte{0xDE, 0xAD, 0xBE, 0xEF}},
			{Tag: 0x9902, Value: []byte("FUTURE_V3_META")},
		},
	}

	raw, err := EncodeNKNCFile(f)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(NKX2): %v", err)
	}

	// Verify exact byte layout against mod_cfg.c:cfg_encode_to_bounce() emission order!
	// Expected TLV payload length:
	//   0x0001 PROFILE_NAME    : 4 + 16 = 20
	//   0x0002 ACTIVE_PROF     : 4 +  4 =  8
	//   0x0003 ACTIVE_PROF_FILE: 4 + 16 = 20
	//   0x0004 ACTIVE_PROF_CRC : 4 +  4 =  8
	//   0x0005 LUT_NAME_HASH   : 4 +  4 =  8
	//   0x0006 VLOG_NAME_HASH  : 4 +  4 =  8
	//   0x0007 WAV_NAME_HASH   : 4 +  4 =  8
	//   0x0010 UI_LANG         : 4 +  1 =  5
	//   0x0011 AF_MODELS       : 4 + 32 = 36
	//   0x0012 GYRO_CFG        : 4 +  4 =  8
	//   0x00F1 unk0            : 4 +  4 =  8
	//   0x9902 unk1            : 4 + 14 = 18
	// Total TLV bytes = 155, total file = 64 + 16 + 155 = 235 B.
	const wantTLVLen = 20 + 8 + 20 + 8 + 8 + 8 + 8 + 5 + 36 + 8 + 8 + 18
	if len(raw) != 64+16+wantTLVLen {
		t.Fatalf("encoded NKNC+NKX2 len=%d, want %d", len(raw), 64+16+wantTLVLen)
	}

	le := binary.LittleEndian
	xh := raw[64:80]
	if string(xh[0:4]) != "NKX2" || le.Uint32(xh[0:4]) != 0x32584B4E ||
		le.Uint16(xh[4:6]) != 1 || le.Uint16(xh[6:8]) != wantTLVLen ||
		le.Uint32(xh[8:12]) != crc32.ChecksumIEEE(raw[80:]) || le.Uint32(xh[12:16]) != 0 {
		t.Fatalf("NKX2 header mismatch: %x", xh)
	}

	// Verify legacy DecodeNKNC() STILL reads the 64 B v1 prefix cleanly without breaking!
	if legacyCfg, lerr := DecodeNKNC(raw); lerr != nil || legacyCfg.Body[7] != 1 {
		t.Fatalf("legacy DecodeNKNC must remain forward-compatible with NKX2 trailer: err=%v", lerr)
	}

	// Parse back and verify every field + unknown TLVs verbatim + byte-exact re-encode.
	parsed, err := ParseNKNCFile(raw)
	if err != nil {
		t.Fatalf("ParseNKNCFile(NKX2): %v", err)
	}
	if !parsed.HasNKX2 || !parsed.NKX2Valid || parsed.NKX2Error != "" {
		t.Fatalf("NKX2 state mismatch: %+v", parsed)
	}
	if parsed.Ext.ProfileName != "SPORT_8K" || parsed.Ext.ActiveProfID != 2 || !parsed.Ext.HUDProfPill ||
		parsed.Ext.UILang != NKX2UILangZH || parsed.Ext.UILangName != "zh" ||
		parsed.Ext.ActiveProfFile != "P2.CFG" || parsed.Ext.ActiveProfCRC != 0x12345678 ||
		parsed.Ext.LUTNameHash != 0xAABBCCDD || parsed.Ext.VLogNameHash != 0x11223344 ||
		parsed.Ext.WAVNameHash != 0x55667788 || parsed.Ext.AFModels != f.Ext.AFModels ||
		parsed.Ext.GyroMode != NKX2GyroModeAll || parsed.Ext.GyroIBISComp != 1 || parsed.Ext.GyroFlags != 0 {
		t.Fatalf("decoded NKX2 fields mismatch: %+v", parsed.Ext)
	}
	if !strings.Contains(parsed.Summary, "GYRO") {
		t.Fatalf("expected GYRO in profile summary, got %q", parsed.Summary)
	}
	if len(parsed.Ext.UnknownTLVs) != 2 ||
		parsed.Ext.UnknownTLVs[0].Tag != 0x00F1 || !bytes.Equal(parsed.Ext.UnknownTLVs[0].Value, []byte{0xDE, 0xAD, 0xBE, 0xEF}) ||
		parsed.Ext.UnknownTLVs[1].Tag != 0x9902 || string(parsed.Ext.UnknownTLVs[1].Value) != "FUTURE_V3_META" {
		t.Fatalf("unknown TLVs not preserved verbatim: %+v", parsed.Ext.UnknownTLVs)
	}

	reencoded, err := EncodeNKNCFile(parsed)
	if err != nil {
		t.Fatalf("re-encode NKNCFile: %v", err)
	}
	if !bytes.Equal(reencoded, raw) {
		t.Fatalf("round-trip encode is not byte-exact (%d vs %d B)", len(reencoded), len(raw))
	}

	// Verify NKNCSnapshotCRC32 excludes DISARMED byte (index 44) and PROFILE_NAME/ACTIVE_PROF_*.
	bodyArmed := parsed.Body
	bodyArmed[NKNCKeyDisarmed] = 0
	extRenamed := parsed.Ext
	extRenamed.ProfileName = "OTHER"
	extRenamed.ActiveProfID = 6
	if NKNCSnapshotCRC32(bodyArmed, &extRenamed) != parsed.SnapshotCRC32 {
		t.Fatalf("NKNCSnapshotCRC32 must ignore DISARMED/ProfileName/ActiveProfID")
	}
	extGyroDiff := parsed.Ext
	extGyroDiff.GyroMode = NKX2GyroModeVideo
	if NKNCSnapshotCRC32(bodyArmed, &extGyroDiff) == parsed.SnapshotCRC32 {
		t.Fatalf("NKNCSnapshotCRC32 must reflect GyroMode changes")
	}

	var buf bytes.Buffer
	FormatNKNCFile(&buf, parsed, "P2.CFG")
	for _, want := range []string{"SPORT_8K", "zh (2)", "Gyro Logger", "All (3), IBIS Comp (1)", "0x00f1(4B)", "0x9902(14B)"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("FormatNKNCFile missing %q:\n%s", want, buf.String())
		}
	}
}

func TestNKNCV2CorruptNKX2IsolationAndBadV1Rejection(t *testing.T) {
	f := &NKNCV2File{}
	f.Body[7] = 2  // OG 4K
	f.Body[32] = 4 // LUT slot 4
	f.Ext.ProfileName = "CINEMA"
	f.Ext.UILang = NKX2UILangJA
	f.Ext.UnknownTLVs = []NKX2TLV{{Tag: 0x1234, Value: []byte{1, 2, 3}}}

	raw, err := EncodeNKNCFile(f)
	if err != nil {
		t.Fatalf("EncodeNKNCFile: %v", err)
	}

	// 1. Corrupt v1 body CRC MUST fail hard.
	badV1 := append([]byte(nil), raw...)
	badV1[0x10+7] ^= 0x01
	if _, err := ParseNKNCFile(badV1); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected v1 CRC-32 error, got %v", err)
	}

	// 2. Corrupt NKX2 trailer cases MUST isolate NKX2 while preserving valid v1 Body!
	corruptCases := []struct {
		name    string
		data    []byte
		wantSub string
	}{
		{
			name:    "nkx2_bad_crc",
			data:    func() []byte { cp := append([]byte(nil), raw...); cp[len(cp)-1] ^= 0xFF; return cp }(),
			wantSub: "CRC-32 mismatch",
		},
		{
			name:    "nkx2_bad_magic",
			data:    func() []byte { cp := append([]byte(nil), raw...); copy(cp[64:68], "BADX"); return cp }(),
			wantSub: "bad magic",
		},
		{
			name:    "nkx2_truncated_hdr",
			data:    raw[:64+8],
			wantSub: "trailer truncated",
		},
		{
			name:    "nkx2_truncated_tlv",
			data:    raw[:len(raw)-2],
			wantSub: "TLV payload truncated",
		},
		{
			name: "nkx2_malformed_tlv_framing",
			data: func() []byte {
				// Valid NKX2 CRC over a broken TLV whose length overflows the TLV stream!
				badTLV := []byte{0x01, 0x00, 0x50, 0x00, 'A', 'B'} // claims 80 B, only 2 B present
				cp := make([]byte, 64+16+len(badTLV))
				copy(cp[:64], raw[:64])
				le := binary.LittleEndian
				le.PutUint32(cp[64:68], NKX2Magic)
				le.PutUint16(cp[68:70], NKX2Version)
				le.PutUint16(cp[70:72], uint16(len(badTLV)))
				le.PutUint32(cp[72:76], crc32.ChecksumIEEE(badTLV))
				copy(cp[80:], badTLV)
				return cp
			}(),
			wantSub: "malformed TLV framing",
		},
	}

	for _, tc := range corruptCases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := ParseNKNCFile(tc.data)
			if err != nil {
				t.Fatalf("%s: expected corrupt NKX2 isolation (err=nil), got err=%v", tc.name, err)
			}
			if dec.Body != f.Body {
				t.Fatalf("%s: v1 Body was not preserved during NKX2 isolation", tc.name)
			}
			if !dec.HasNKX2 || dec.NKX2Valid || !strings.Contains(dec.NKX2Error, tc.wantSub) {
				t.Fatalf("%s: unexpected NKX2 isolation status: has=%v valid=%v err=%q",
					tc.name, dec.HasNKX2, dec.NKX2Valid, dec.NKX2Error)
			}
			if dec.Ext.ProfileName != "" || dec.Ext.UILang != NKX2UILangEN || len(dec.Ext.UnknownTLVs) != 0 {
				t.Fatalf("%s: corrupt NKX2 leaked ext fields: %+v", tc.name, dec.Ext)
			}
			// Re-encoding isolated file emits clean 64 B legacy file without propagating corruption.
			clean, cerr := EncodeNKNCFile(dec)
			if cerr != nil || len(clean) != 64 {
				t.Fatalf("%s: re-encode after isolation len=%d err=%v", tc.name, len(clean), cerr)
			}
		})
	}
}

// ============================================================================
// 3. Multi-Copy NKNMOD.BIN Inspector Tests
// ============================================================================

func TestInspectNKNModBinValidAndInvalid(t *testing.T) {
	payload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 32) // 128 B
	cave2Raw, err := BuildNKNContainerWithTag(payload, NKNModLoadVA, NKNModCodeWindowMax, 4, 0, "z8-3-12 build 261218A")
	if err != nil {
		t.Fatalf("BuildNKNContainerWithTag: %v", err)
	}
	info, err := InspectNKNModBin(cave2Raw)
	if err != nil {
		t.Fatalf("InspectNKNModBin(Cave #2): %v", err)
	}
	if info.LoadVA != NKNModLoadVA || info.PayloadSize != 128 || info.EntryOff != 4 ||
		info.EntryVA != NKNModLoadVA+4 || info.BuildTag != "z8-3-12 build 261218A" ||
		info.TargetKind != "NKNMOD_CAVE2" || info.PayloadCRC32 != crc32.ChecksumIEEE(payload) {
		t.Fatalf("unexpected Cave #2 NKNModBinInfo: %+v", info)
	}

	// Legacy Cave #1 & NKNPROBE overlay also validate cleanly.
	cave1Raw, err := BuildNKNContainerWithTag(payload, NKNModLegacyLoadVA, 0x60000, 0, 0, "261218B")
	if err != nil {
		t.Fatalf("build Cave #1: %v", err)
	}
	c1Info, err := InspectNKNModBin(cave1Raw)
	if err != nil || c1Info.TargetKind != "NKNMOD_CAVE1" || c1Info.BuildTag != "261218B" {
		t.Fatalf("InspectNKNModBin(Cave #1) mismatch: info=%+v err=%v", c1Info, err)
	}
	probeRaw, err := BuildNKNContainer(payload, NKNProbeLoadVA, NKNProbeMaxSize, 0, 0)
	if err != nil {
		t.Fatalf("build probe: %v", err)
	}
	pInfo, err := InspectNKNModBin(probeRaw)
	if err != nil || pInfo.TargetKind != "NKNPROBE" {
		t.Fatalf("InspectNKNModBin(NKNPROBE) mismatch: info=%+v err=%v", pInfo, err)
	}

	// Reject colliding Cave #1 STATE_RW VA (0x40970000), corrupt CRC, bad magic, truncated.
	badVA := append([]byte(nil), cave2Raw...)
	binary.LittleEndian.PutUint64(badVA[24:32], 0x40970000)
	if _, err := InspectNKNModBin(badVA); err == nil {
		t.Fatal("expected InspectNKNModBin to reject STATE_RW VA 0x40970000")
	}
	badCRC := append([]byte(nil), cave2Raw...)
	badCRC[NKNModHeaderSize+10] ^= 0x55
	if _, err := InspectNKNModBin(badCRC); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected CRC-32 mismatch, got %v", err)
	}
	if _, err := InspectNKNModBin(cave2Raw[:60]); err == nil {
		t.Fatal("expected short image rejection")
	}
}

// ============================================================================
// 4. "NKNX" v1 External Extension Container Tests
// ============================================================================

func TestNKNExtPackAndInspectRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 64) // 256 B
	hdr := &NKNExtHeader{
		ExtID:        NKNExtIDCevaBurst,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        0x03,
		MinHostCaps:  0x0FFF,
		EntryOff:     8,
		MinScratchKB: 64,
		DisplayName:  "CevaBurst 1x/2x",
		ShortTag:     "CBRS",
		VersionStr:   "1.0.0",
		Desc:         "Burst Super-Res",
	}
	raw, err := PackNKNExt(hdr, payload)
	if err != nil {
		t.Fatalf("PackNKNExt: %v", err)
	}
	if len(raw) != NKNExtHdrSize+len(payload) {
		t.Fatalf("NKNX len=%d want %d", len(raw), NKNExtHdrSize+len(payload))
	}

	// Verify exact nkn_ext_abi.h offsets (+0x00, +0x08, +0x20, +0x38, +0x54, +0x5C, +0x6C, +0x7C).
	le := binary.LittleEndian
	if string(raw[0x00:0x04]) != "NKNX" || le.Uint32(raw[0x08:0x0C]) != NKNExtIDCevaBurst ||
		le.Uint64(raw[0x20:0x28]) != NKNExtExecVA || le.Uint32(raw[0x30:0x34]) != crc32.ChecksumIEEE(payload) ||
		le.Uint32(raw[0x7C:0x80]) != crc32.ChecksumIEEE(raw[:124]) {
		t.Fatalf("NKNX wire header mismatch")
	}

	info, err := InspectNKNExt(raw)
	if err != nil {
		t.Fatalf("InspectNKNExt: %v", err)
	}
	if info.Header.ExtIDASCII != "CBRS" || info.Header.ExtKindName != "pb_processor" ||
		info.Header.DisplayName != "CevaBurst 1x/2x" || info.Header.ShortTag != "CBRS" ||
		info.Header.VersionStr != "1.0.0" || info.Header.Desc != "Burst Super-Res" ||
		info.Header.TargetCamID != NKNExtCamZ8 || info.Header.TargetFWVer != NKNExtFWZ8312 {
		t.Fatalf("unexpected NKNExtInfo: %+v", info.Header)
	}

	// Corrupt header CRC, payload CRC, incompatible cam/fw, and bad load_exec_va must fail.
	badHdr := append([]byte(nil), raw...)
	badHdr[0x10] ^= 0x01
	if _, err := InspectNKNExt(badHdr); err == nil || !strings.Contains(err.Error(), "header IEEE CRC-32 mismatch") {
		t.Fatalf("expected header CRC mismatch, got %v", err)
	}
	badPay := append([]byte(nil), raw...)
	badPay[NKNExtHdrSize+4] ^= 0x80
	if _, err := InspectNKNExt(badPay); err == nil || !strings.Contains(err.Error(), "payload IEEE CRC-32 mismatch") {
		t.Fatalf("expected payload CRC mismatch, got %v", err)
	}
	badCam := append([]byte(nil), raw...)
	le.PutUint32(badCam[0x14:0x18], 0x00009999)
	le.PutUint32(badCam[0x7C:0x80], crc32.ChecksumIEEE(badCam[:124]))
	if _, err := InspectNKNExt(badCam); err == nil || !strings.Contains(err.Error(), "incompatible target") {
		t.Fatalf("expected incompatible target error, got %v", err)
	}
	badVA := append([]byte(nil), raw...)
	le.PutUint64(badVA[0x20:0x28], 0x412A4000)
	le.PutUint32(badVA[0x7C:0x80], crc32.ChecksumIEEE(badVA[:124]))
	if _, err := InspectNKNExt(badVA); err == nil || !strings.Contains(err.Error(), "load_exec_va") {
		t.Fatalf("expected bad load_exec_va error, got %v", err)
	}

	var buf bytes.Buffer
	FormatNKNExtInfo(&buf, info, "CEVABRST.NKX")
	for _, want := range []string{"CBRS", "CevaBurst 1x/2x", "PLAYBACK_ONLY|NEEDS_CEVA", "CORE|ARENA|FS", "CEVA_DSP", "VERIFIED"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("FormatNKNExtInfo missing %q:\n%s", want, buf.String())
		}
	}
}

// ============================================================================
// 5. Gyroflow .gcsv Validator Tests
// ============================================================================

func TestValidateGyroflowGCSVValidAndMetrics(t *testing.T) {
	sample := strings.Join([]string{
		"GYROFLOW IMU LOG",
		"version,1.3",
		"id,Nikon_Z8_NKNMOD",
		"orientation,YxZ",
		"vendor,Nikon",
		"tscale,0.001",
		"gscale,0.01",
		"ascale,0.000244140625",
		"t,gx,gy,gz,ax,ay,az",
		"0,10,-20,0,0,0,4096",
		"2,30,-10,40,1,2,4095",
		"4,-50,25,15,-1,0,4097",
		"6,0,0,0,0,1,4096",
		"8,10,0,-10,0,0,4096",
		"",
	}, "\r\n")

	sum, err := ValidateGyroflowGCSV([]byte(sample))
	if err != nil {
		t.Fatalf("ValidateGyroflowGCSV valid: %v", err)
	}
	if sum.Version != "1.3" || sum.ID != "Nikon_Z8_NKNMOD" || sum.Orientation != "YxZ" ||
		!sum.HasAccel || sum.SampleCount != 5 || sum.FirstTimestamp != 0 || sum.LastTimestamp != 8 {
		t.Fatalf("unexpected GCSV header/count: %+v", sum)
	}
	if math.Abs(sum.DurationSec-0.008) > 1e-9 {
		t.Fatalf("DurationSec=%v want 0.008", sum.DurationSec)
	}
	if math.Abs(sum.SampleRateHz-500.0) > 1e-6 {
		t.Fatalf("SampleRateHz=%v want 500.0", sum.SampleRateHz)
	}
	if !sum.SyncOK || sum.MinDtTicks != 2 || sum.MaxDtTicks != 2 || math.Abs(sum.MaxGapRatio-1.0) > 1e-9 {
		t.Fatalf("unexpected sync metrics: %+v", sum)
	}
	// min=-50*0.01=-0.50, max=40*0.01=0.40, peak mag at row 2 = sqrt(0.5^2+0.25^2+0.15^2) = sqrt(0.335)
	if math.Abs(sum.MinAngVelRadS-(-0.50)) > 1e-9 || math.Abs(sum.MaxAngVelRadS-0.40) > 1e-9 {
		t.Fatalf("ang vel min/max mismatch: min=%v max=%v", sum.MinAngVelRadS, sum.MaxAngVelRadS)
	}
	wantMag := math.Sqrt(0.50*0.50 + 0.25*0.25 + 0.15*0.15)
	if math.Abs(sum.MaxAngVelMagRadS-wantMag) > 1e-9 {
		t.Fatalf("MaxAngVelMagRadS=%v want %v", sum.MaxAngVelMagRadS, wantMag)
	}

	var buf bytes.Buffer
	FormatGCSVSummary(&buf, sum, "clip01.gcsv")
	for _, want := range []string{"Nikon_Z8_NKNMOD", "YxZ", "500.00 Hz", "OK (monotonic"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("FormatGCSVSummary missing %q:\n%s", want, buf.String())
		}
	}

	// Gap detection sets SyncOK=false while still returning valid parsed summary.
	gapped := "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n0,0,0,0\n2,1,1,1\n4,2,2,2\n6,3,3,3\n100,4,4,4\n"
	gSum, err := ValidateGyroflowGCSV([]byte(gapped))
	if err != nil {
		t.Fatalf("ValidateGyroflowGCSV(gapped): %v", err)
	}
	if gSum.SyncOK || !strings.Contains(gSum.SyncStatus, "WARN") {
		t.Fatalf("expected SyncOK=false WARN on large timestamp gap, got %+v", gSum)
	}
}

func TestValidateGyroflowGCSVRejectsInvalidFiles(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantSub string
	}{
		{
			name:    "empty",
			body:    "",
			wantSub: "empty",
		},
		{
			name:    "bad_magic",
			body:    "NOT A GYRO LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n0,0,0,0\n",
			wantSub: "GYROFLOW IMU LOG",
		},
		{
			name:    "missing_version",
			body:    "GYROFLOW IMU LOG\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n0,0,0,0\n",
			wantSub: `"version"`,
		},
		{
			name:    "missing_id",
			body:    "GYROFLOW IMU LOG\nversion,1.1\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n0,0,0,0\n",
			wantSub: `"id"`,
		},
		{
			name:    "bad_orientation_dup",
			body:    "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XXY\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n0,0,0,0\n",
			wantSub: "invalid orientation",
		},
		{
			name:    "bad_tscale",
			body:    "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0\ngscale,0.001\nt,gx,gy,gz\n0,0,0,0\n",
			wantSub: "invalid tscale",
		},
		{
			name:    "bad_gscale",
			body:    "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,-1\nt,gx,gy,gz\n0,0,0,0\n",
			wantSub: "invalid gscale",
		},
		{
			name:    "non_integer_timestamp",
			body:    "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n0.5,1,2,3\n",
			wantSub: "invalid integer timestamp",
		},
		{
			name:    "non_monotonic_equal",
			body:    "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n10,1,2,3\n10,1,2,3\n",
			wantSub: "non-monotonic",
		},
		{
			name:    "non_monotonic_decreasing",
			body:    "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n10,1,2,3\n5,1,2,3\n",
			wantSub: "non-monotonic",
		},
		{
			name:    "zero_samples",
			body:    "GYROFLOW IMU LOG\nversion,1.1\nid,Z8\norientation,XYZ\ntscale,0.001\ngscale,0.001\nt,gx,gy,gz\n",
			wantSub: "zero IMU samples",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateGyroflowGCSV([]byte(tc.body)); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%s: got err=%v, want substring %q", tc.name, err, tc.wantSub)
			}
		})
	}
}

// ============================================================================
// 6. C-Header Byte-Parity Golden Vectors & Real dist/nknmod Smoke Tests
// ============================================================================

func TestCABIGoldenParityAndRevertTo64B(t *testing.T) {
	// Golden vector 1: exact C nknboot_cfg_t compiled against firmware/nknmod/nknmod_abi.h.
	bootRaw, err := EncodeNKNBootCfg(&NKNBootCfg{
		BootOrder:  NKNBootCFEFirst,
		Flags:      0x05,
		Seq:        123,
		CustomPath: `B:\NKNMOD\TEST.BIN`,
	})
	if err != nil {
		t.Fatalf("EncodeNKNBootCfg(C golden): %v", err)
	}
	if got := crc32.ChecksumIEEE(bootRaw); got != 0x2144df1c {
		t.Fatalf("NKNBOOT.CFG C-ABI parity CRC=0x%08x, want 0x2144df1c", got)
	}

	// Golden vector 2: exact C nkn_ext_hdr_t + 64B payload compiled against firmware/nknmod/nkn_ext_abi.h.
	pay := make([]byte, 64)
	for i := range pay {
		pay[i] = byte(i*3 + 7)
	}
	extRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaBurst,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        NKNExtFlagPlaybackOnly | NKNExtFlagNeedsCEVA,
		MinHostCaps:  NKNHostCapCore | NKNHostCapCevaDSP,
		EntryOff:     4,
		MinScratchKB: 64,
		DisplayName:  "CevaBurst 1x/2x",
		ShortTag:     "CBRS",
		VersionStr:   "1.0.0",
		Desc:         "Burst SuperRes",
	}, pay)
	if err != nil {
		t.Fatalf("PackNKNExt(C golden): %v", err)
	}
	if got := crc32.ChecksumIEEE(extRaw); got != 0x7849a854 {
		t.Fatalf("NKNX C-ABI parity CRC=0x%08x, want 0x7849a854", got)
	}

	// Reverting UILang back to EN (0) and clearing ProfileName collapses cleanly back to 64 B.
	langJA, err := ParseNKX2UILang("ja")
	if err != nil || langJA != NKX2UILangJA {
		t.Fatalf("ParseNKX2UILang(ja): %d, %v", langJA, err)
	}
	if err := ValidateNKX2ProfileName("NIGHT_ASTRO"); err != nil {
		t.Fatalf("ValidateNKX2ProfileName: %v", err)
	}
	f := &NKNCV2File{}
	f.Body[7] = 1
	f.Ext.UILang = langJA
	f.Ext.ProfileName = "NIGHT_ASTRO"
	withExt, err := EncodeNKNCFile(f)
	if err != nil || len(withExt) <= 64 {
		t.Fatalf("expected >64 B with NKX2, got len=%d err=%v", len(withExt), err)
	}
	dec, err := ParseNKNCFile(withExt)
	if err != nil {
		t.Fatalf("ParseNKNCFile: %v", err)
	}
	dec.Ext.UILang = NKX2UILangEN
	dec.Ext.ProfileName = ""
	collapsed, err := EncodeNKNCFile(dec)
	if err != nil || len(collapsed) != 64 {
		t.Fatalf("expected collapse back to 64 B, got len=%d err=%v", len(collapsed), err)
	}

	// Real dist/nknmod binary inspection when built artifacts are present locally.
	for _, tc := range []struct {
		file string
		kind string
	}{
		{"NKNMOD.BIN", "NKNMOD_CAVE2"},
		{"NKNPROBE.BIN", "NKNPROBE"},
		{"NKNACM.BIN", "NKNACM"},
	} {
		p := filepath.Join("..", "..", "dist", "nknmod", tc.file)
		raw, rerr := os.ReadFile(p)
		if os.IsNotExist(rerr) {
			continue
		}
		if rerr != nil {
			t.Fatalf("read %s: %v", p, rerr)
		}
		info, ierr := InspectNKNModBin(raw)
		if ierr != nil {
			t.Fatalf("InspectNKNModBin(%s): %v", tc.file, ierr)
		}
		if info.TargetKind != tc.kind || info.PayloadSize == 0 {
			t.Fatalf("InspectNKNModBin(%s) unexpected: %+v", tc.file, info)
		}
	}
}

func TestNKX2GyroCfgCGoGoldenParityAndNKNExtV11Caps(t *testing.T) {
	// Golden vector A: full NKNC+NKX2 with NKX2_TAG_GYRO_CFG compiled & executed directly
	// against firmware/nknmod/mod_cfg.c (cfg_encode_to_bounce + mod_cfg_snapshot_crc32 + prof_format_summary).
	full := &NKNCV2File{}
	full.Body[0] = 2 // PRE 8fr
	full.Body[7] = 1 // OG 8K
	full.Body[20] = 1
	full.Body[NKNCKeyDisarmed] = 1
	full.Body[NKNCKeyNEFEnumV2] = 1
	full.Ext = NKNCExt{
		ProfileName:    "GYRO_8K",
		ActiveProfID:   3,
		HUDProfPill:    true,
		UILang:         NKX2UILangZH,
		ActiveProfFile: "P3.CFG",
		ActiveProfCRC:  0xCAFEBABE,
		LUTNameHash:    0x11223344,
		VLogNameHash:   0x55667788,
		WAVNameHash:    0x99AABBCC,
		AFModels:       [8]uint32{1, 0xDEADBEEF, 0, 0, 0, 0, 0, 0},
		GyroMode:       NKX2GyroModeAll,
		GyroIBISComp:   1,
		GyroFlags:      0,
	}
	fullRaw, err := EncodeNKNCFile(full)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(full gyro golden): %v", err)
	}
	if len(fullRaw) != 209 {
		t.Fatalf("full gyro NKNC+NKX2 len=%d, want 209 (C parity)", len(fullRaw))
	}
	if got := crc32.ChecksumIEEE(fullRaw); got != 0xe187c129 {
		t.Fatalf("NKNC+NKX2(GYRO_CFG) full file C-ABI parity CRC=0x%08x, want 0xe187c129", got)
	}
	fullParsed, err := ParseNKNCFile(fullRaw)
	if err != nil {
		t.Fatalf("ParseNKNCFile(full gyro golden): %v", err)
	}
	if fullParsed.SnapshotCRC32 != 0x6bb94c66 {
		t.Fatalf("SnapshotCRC32 C-ABI parity=0x%08x, want 0x6bb94c66", fullParsed.SnapshotCRC32)
	}
	if fullParsed.Summary != "OG 8K, PRE 8fr, ETTR, GYRO" {
		t.Fatalf("Summary=%q, want %q", fullParsed.Summary, "OG 8K, PRE 8fr, ETTR, GYRO")
	}

	// Golden vector B: Gyro-only NKX2 (Video + IBIS Comp) -> exact 88 B, C-parity CRCs.
	gyroOnly := &NKNCV2File{}
	gyroOnly.Body[NKNCKeyNEFEnumV2] = 1
	gyroOnly.Ext.GyroMode = NKX2GyroModeVideo
	gyroOnly.Ext.GyroIBISComp = 1
	gRaw, err := EncodeNKNCFile(gyroOnly)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(gyro-only): %v", err)
	}
	if len(gRaw) != 88 {
		t.Fatalf("gyro-only len=%d, want 88", len(gRaw))
	}
	if got := crc32.ChecksumIEEE(gRaw); got != 0x016508cc {
		t.Fatalf("gyro-only file C-ABI parity CRC=0x%08x, want 0x016508cc", got)
	}
	gParsed, err := ParseNKNCFile(gRaw)
	if err != nil {
		t.Fatalf("ParseNKNCFile(gyro-only): %v", err)
	}
	if gParsed.SnapshotCRC32 != 0x02f57888 || gParsed.Summary != "GYRO" {
		t.Fatalf("gyro-only parse mismatch: snap=0x%08x summary=%q", gParsed.SnapshotCRC32, gParsed.Summary)
	}

	// Clearing GyroMode+GyroIBISComp back to 0 collapses cleanly back to exact 64 B!
	gParsed.Ext.GyroMode = NKX2GyroModeOff
	gParsed.Ext.GyroIBISComp = 0
	collapsed64, err := EncodeNKNCFile(gParsed)
	if err != nil || len(collapsed64) != 64 {
		t.Fatalf("expected 64 B collapse when gyro reset to default, got len=%d err=%v", len(collapsed64), err)
	}

	// Golden vector C: IBIS-only (gyro_mode=0, gyro_ibis_comp=1) emits 88 B NKX2, Summary stays "Stock".
	ibisOnly := &NKNCV2File{}
	ibisOnly.Body[NKNCKeyNEFEnumV2] = 1
	ibisOnly.Ext.GyroIBISComp = 1
	ibisRaw, err := EncodeNKNCFile(ibisOnly)
	if err != nil || len(ibisRaw) != 88 {
		t.Fatalf("EncodeNKNCFile(ibis-only): len=%d err=%v", len(ibisRaw), err)
	}
	if got := crc32.ChecksumIEEE(ibisRaw); got != 0xdcbe54ef {
		t.Fatalf("ibis-only file C-ABI parity CRC=0x%08x, want 0xdcbe54ef", got)
	}
	ibisParsed, err := ParseNKNCFile(ibisRaw)
	if err != nil || ibisParsed.Summary != "Stock" || ibisParsed.Ext.GyroMode != 0 || ibisParsed.Ext.GyroIBISComp != 1 {
		t.Fatalf("ibis-only parse mismatch: err=%v parsed=%+v", err, ibisParsed)
	}

	// Wire clamping parity with mod_cfg.c:cfg_parse_bounce(): [9, 5, 0x2A, 0] -> mode=0, ibis=1, flags=0x2A.
	tampered := append([]byte(nil), gRaw...)
	tampered[64+16+4+0] = 9
	tampered[64+16+4+1] = 5
	tampered[64+16+4+2] = 0x2A
	binary.LittleEndian.PutUint32(tampered[64+8:64+12], crc32.ChecksumIEEE(tampered[80:]))
	clamped, err := ParseNKNCFile(tampered)
	if err != nil {
		t.Fatalf("ParseNKNCFile(clamped gyro): %v", err)
	}
	if clamped.Ext.GyroMode != 0 || clamped.Ext.GyroIBISComp != 1 || clamped.Ext.GyroFlags != 0x2A {
		t.Fatalf("wire clamp mismatch: got (%d,%d,0x%02x), want (0,1,0x2a)",
			clamped.Ext.GyroMode, clamped.Ext.GyroIBISComp, clamped.Ext.GyroFlags)
	}

	// Encoder rejects out-of-range gyro_mode / gyro_ibis_comp.
	badMode := &NKNCV2File{}
	badMode.Ext.GyroMode = 4
	if _, err := EncodeNKNCFile(badMode); err == nil {
		t.Fatal("expected EncodeNKNCFile to reject gyro_mode=4")
	}
	badIBIS := &NKNCV2File{}
	badIBIS.Ext.GyroIBISComp = 2
	if _, err := EncodeNKNCFile(badIBIS); err == nil {
		t.Fatal("expected EncodeNKNCFile to reject gyro_ibis_comp=2")
	}

	// NKNEXT v1.1 host service table size & NPU_CTRL / UI_INTERVENE capability flags parity.
	if NKNExtHostV1BaseSize != 272 || NKNExtHostV1FullSize != 368 {
		t.Fatalf("NKNEXT host table sizes mismatch: base=%d full=%d", NKNExtHostV1BaseSize, NKNExtHostV1FullSize)
	}
	if NKNHostCapNPUCtrl != (1<<12) || NKNHostCapUIIntervene != (1<<13) {
		t.Fatalf("NKNEXT v1.1 cap bits mismatch: npu=0x%x ui=0x%x", NKNHostCapNPUCtrl, NKNHostCapUIIntervene)
	}
	payload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 16)
	v11Raw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDNPUP,
		ExtKind:      NKNExtKindNPUPipeline,
		Flags:        NKNExtFlagNeedsIPU | NKNExtFlagPersistentHook,
		MinHostCaps:  NKNHostCapCore | NKNHostCapNPUCtrl | NKNHostCapUIIntervene,
		EntryOff:     0,
		MinScratchKB: 16,
		DisplayName:  "NPU Custom AF",
		ShortTag:     "NPUP",
		VersionStr:   "1.1.0",
		Desc:         "NPU+UI v1.1",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(v1.1 NPU+UI): %v", err)
	}
	v11Info, err := InspectNKNExt(v11Raw)
	if err != nil {
		t.Fatalf("InspectNKNExt(v1.1 NPU+UI): %v", err)
	}
	var extBuf bytes.Buffer
	FormatNKNExtInfo(&extBuf, v11Info, "NPUP.NKX")
	for _, want := range []string{"NPUP", "npu_pipeline", "CORE|NPU_CTRL|UI_INTERVENE", "0x00003001"} {
		if !strings.Contains(extBuf.String(), want) {
			t.Fatalf("FormatNKNExtInfo v1.1 missing %q:\n%s", want, extBuf.String())
		}
	}
}

func TestNKX2MyMenuCatalogCodecAndFocusShiftRoundTrip(t *testing.T) {
	// 1. Verify 82-item My Menu catalog is strictly ascending, bijective, and resolvable by slug / tab:row / hex ID.
	if len(MyMenuCatalog) != 82 {
		t.Fatalf("MyMenuCatalog len=%d, want 82", len(MyMenuCatalog))
	}
	seenID := map[uint16]bool{}
	seenSlug := map[string]bool{}
	seenTR := map[uint16]bool{}
	var prevID uint16
	for i, it := range MyMenuCatalog {
		if i > 0 && it.ID <= prevID {
			t.Fatalf("MyMenuCatalog not strictly ascending at %d: 0x%04x <= 0x%04x", i, it.ID, prevID)
		}
		prevID = it.ID
		if seenID[it.ID] || seenSlug[it.Slug] {
			t.Fatalf("duplicate MyMenuCatalog entry: %+v", it)
		}
		trKey := (uint16(it.Tab) << 8) | uint16(it.Row)
		if seenTR[trKey] {
			t.Fatalf("duplicate tab:row in MyMenuCatalog: %+v", it)
		}
		seenID[it.ID] = true
		seenSlug[it.Slug] = true
		seenTR[trKey] = true

		if got, err := ParseMyMenuItemToken(it.Slug); err != nil || got != it.ID {
			t.Fatalf("ParseMyMenuItemToken(%q) = (0x%04x,%v), want 0x%04x", it.Slug, got, err, it.ID)
		}
		if got, err := ParseMyMenuItemToken(fmt.Sprintf("%d:%d", it.Tab, it.Row)); err != nil || got != it.ID {
			t.Fatalf("ParseMyMenuItemToken(%d:%d) = (0x%04x,%v), want 0x%04x", it.Tab, it.Row, got, err, it.ID)
		}
		if got, err := ParseMyMenuItemToken(fmt.Sprintf("0x%04x", it.ID)); err != nil || got != it.ID {
			t.Fatalf("ParseMyMenuItemToken(0x%04x) = (0x%04x,%v)", it.ID, got, err)
		}
	}

	// 2. Encode/Decode NKX2_TAG_MY_MENU (0x0013) + NKX2_TAG_FOCUS_SHIFT (0x0014) inside NKNCV2File.
	idOG, err := ParseMyMenuItemToken("video.opengate")
	if err != nil {
		t.Fatal(err)
	}
	idRawPre, err := ParseMyMenuItemToken("still.raw_pre")
	if err != nil {
		t.Fatal(err)
	}
	idFG, err := ParseMyMenuItemToken("focus.guide")
	if err != nil {
		t.Fatal(err)
	}
	idGyro, err := ParseMyMenuItemToken("video.gyro_log")
	if err != nil {
		t.Fatal(err)
	}

	f := &NKNCV2File{}
	f.Body[0] = 2
	f.Body[7] = 1
	f.Ext.MyMenu = &NKX2MyMenu{
		TabMode:       MyMenuModeRecent,
		DefaultOSDTab: MyMenuStartMyMenu,
		Pins:          []uint16{idOG, idRawPre, idFG},
		Recent:        []uint16{idGyro, idOG},
	}
	f.Ext.FocusShift = &NKX2FocusShift{
		Enabled:        true,
		SavedCfgValid:  true,
		StickyArmed:    true,
		StartDelayMode: 2,
		StepLUTMode:    2,
		PersistMode:    2,
		SavedCfg: NKX2FocusShiftSavedCfg{
			Shots:     60,
			StepWidth: 4,
			IntervalS: 0,
			ExpLock:   true,
			NewFolder: true,
			Options:   1,
		},
	}

	raw, err := EncodeNKNCFile(f)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(MyMenu+FocusShift): %v", err)
	}
	dec, err := ParseNKNCFile(raw)
	if err != nil {
		t.Fatalf("ParseNKNCFile(MyMenu+FocusShift): %v", err)
	}
	if !dec.HasNKX2 || !dec.NKX2Valid || dec.Ext.MyMenu == nil || dec.Ext.FocusShift == nil {
		t.Fatalf("missing MyMenu/FocusShift after round-trip: %+v", dec)
	}
	if dec.Ext.MyMenu.TabMode != MyMenuModeRecent || dec.Ext.MyMenu.DefaultOSDTab != MyMenuStartMyMenu ||
		len(dec.Ext.MyMenu.Pins) != 3 || dec.Ext.MyMenu.PinNames[0] != "video.opengate" ||
		len(dec.Ext.MyMenu.Recent) != 2 || dec.Ext.MyMenu.RecentNames[0] != "video.gyro_log" {
		t.Fatalf("MyMenu round-trip mismatch: %+v", dec.Ext.MyMenu)
	}
	if !dec.Ext.FocusShift.Enabled || dec.Ext.FocusShift.StartDelayMode != 2 || dec.Ext.FocusShift.StepLUTMode != 2 ||
		dec.Ext.FocusShift.PersistMode != 2 || !dec.Ext.FocusShift.SavedCfgValid ||
		dec.Ext.FocusShift.SavedCfg.Shots != 60 || dec.Ext.FocusShift.SavedCfg.StepWidth != 4 {
		t.Fatalf("FocusShift round-trip mismatch: %+v", dec.Ext.FocusShift)
	}
	var fmtOut bytes.Buffer
	FormatNKNCFile(&fmtOut, dec, "MYMENU.CFG")
	for _, want := range []string{"My Menu", "video.opengate", "Focus Shift", "shots=60"} {
		if !strings.Contains(fmtOut.String(), want) {
			t.Fatalf("FormatNKNCFile missing %q:\n%s", want, fmtOut.String())
		}
	}

	// 2b. Verify M-6 NKNCSnapshotCRC32 tracks MyMenu & FocusShift TLVs while remaining
	// backwards-compatible (100-byte CRC) when both are absent.
	crcBoth := NKNCSnapshotCRC32(dec.Body, &dec.Ext)
	extNoMM := dec.Ext
	extNoMM.MyMenu = nil
	if NKNCSnapshotCRC32(dec.Body, &extNoMM) == crcBoth {
		t.Fatalf("NKNCSnapshotCRC32 did not change when MyMenu TLV was removed")
	}
	extNoFS := dec.Ext
	extNoFS.FocusShift = nil
	if NKNCSnapshotCRC32(dec.Body, &extNoFS) == crcBoth {
		t.Fatalf("NKNCSnapshotCRC32 did not change when FocusShift TLV was removed")
	}
	for _, wantWave4 := range []string{
		"focus.focus_shift", "focus.focus_limiter", "focus.trap_focus",
		"focus.focus_pull", "debug.meta_rec", "system.native_fnh", "system.imenu_badges",
	} {
		if _, err := ParseMyMenuItemToken(wantWave4); err != nil {
			t.Fatalf("missing Wave-4 MyMenu item %q: %v", wantWave4, err)
		}
	}

	// 2c. Verify NKX2_TAG_META_DISABLE (0x0015) round-trip + snapshot CRC tracking + masking.
	extMeta := dec.Ext
	extMeta.MetaDisableMask = NKX2MetaDisVideoMdtaNCTG | NKX2MetaDisGyroSidecar | NKX2MetaDisDiagCardLogs
	if NKNCSnapshotCRC32(dec.Body, &extMeta) == crcBoth {
		t.Fatalf("NKNCSnapshotCRC32 did not change when MetaDisableMask was set")
	}
	fMeta := &NKNCV2File{Body: dec.Body, Ext: NKNCExt{MetaDisableMask: 0xFF}}
	rawMeta, err := EncodeNKNCFile(fMeta)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(MetaDisableMask): %v", err)
	}
	decMeta, err := ParseNKNCFile(rawMeta)
	if err != nil || !decMeta.HasNKX2 || !decMeta.NKX2Valid || decMeta.Ext.MetaDisableMask != NKX2MetaDisAll {
		t.Fatalf("ParseNKNCFile(MetaDisableMask) mismatch: err=%v mask=0x%02x", err, decMeta.Ext.MetaDisableMask)
	}
	var fmtMeta bytes.Buffer
	FormatNKNCFile(&fmtMeta, decMeta, "META.CFG")
	if !strings.Contains(fmtMeta.String(), "Meta Disable  : 0x3f") {
		t.Fatalf("FormatNKNCFile missing Meta Disable line:\n%s", fmtMeta.String())
	}

	// 3. Clearing MyMenu & FocusShift back to defaults collapses cleanly to exact 64 B.
	dec.Ext.MyMenu = nil
	dec.Ext.FocusShift = nil
	collapsed, err := EncodeNKNCFile(dec)
	if err != nil || len(collapsed) != 64 {
		t.Fatalf("expected 64 B collapse after clearing MyMenu+FocusShift, got len=%d err=%v", len(collapsed), err)
	}

	// 4. DecodeNKX2MyMenu prunes unknown/duplicate IDs matching mod_my_menu.c.
	mmBlob, err := EncodeNKX2MyMenu(&NKX2MyMenu{Pins: []uint16{idOG, idRawPre}})
	if err != nil || len(mmBlob) != 8 {
		t.Fatalf("EncodeNKX2MyMenu len=%d err=%v", len(mmBlob), err)
	}
	// Inject 1 unknown ID (0x7FFF) + 1 duplicate (idOG) -> pin_cnt=3, rec_cnt=0.
	pruneBlob := []byte{1, 0, 3, 0, byte(idOG), byte(idOG >> 8), 0xFF, 0x7F, byte(idOG), byte(idOG >> 8)}
	pruned, err := DecodeNKX2MyMenu(pruneBlob)
	if err != nil || len(pruned.Pins) != 1 || pruned.Pins[0] != idOG || pruned.PrunedCount != 2 {
		t.Fatalf("DecodeNKX2MyMenu prune mismatch: got %+v err=%v", pruned, err)
	}

	// 5. DecodeNKX2FocusShift rejects corrupted FNV-16 checksum.
	fsBlob, err := EncodeNKX2FocusShift(f.Ext.FocusShift)
	if err != nil || len(fsBlob) != FocusShiftNKX2Size {
		t.Fatalf("EncodeNKX2FocusShift len=%d err=%v", len(fsBlob), err)
	}
	fsBad := append([]byte(nil), fsBlob...)
	fsBad[10] ^= 0x01
	if _, err := DecodeNKX2FocusShift(fsBad); err == nil || !strings.Contains(err.Error(), "FNV-16") {
		t.Fatalf("DecodeNKX2FocusShift must reject FNV-16 corruption, got %v", err)
	}
}

func TestValidateGyroflowGCSV6AxisAccelHorizonAndMetadata(t *testing.T) {
	// 6-axis Gyroflow v1.3 log with frame_readout_time, note kv pairs, and level ~1g accel.
	raw := strings.Join([]string{
		"GYROFLOW IMU LOG",
		"version,1.3",
		"id,Nikon_Z8_v312",
		"orientation,XYZ",
		"frame_readout_time,3.700",
		"note,mode=video;lens_mm=50.0;fps=29.97;ibis_comp=1;src=BVR_D0+IIM42351",
		"tscale,0.000001",
		"gscale,0.00001",
		"ascale,0.00006103515625",
		"t,gx,gy,gz,ax,ay,az",
		"0,10,-5,2,-16384,0,0",
		"10000,12,-4,1,-16380,16,8",
		"20000,11,-6,3,-16388,-16,-8",
		"30000,9,-5,2,-16384,0,0",
		"",
	}, "\n")

	sum, err := ValidateGyroflowGCSV([]byte(raw))
	if err != nil {
		t.Fatalf("ValidateGyroflowGCSV(6-axis): %v", err)
	}
	if !sum.HasAccel || math.Abs(sum.FrameReadoutMs-3.7) > 1e-6 ||
		sum.NoteFields["mode"] != "video" || sum.NoteFields["ibis_comp"] != "1" ||
		!sum.HorizonValid || !sum.TripodStill ||
		math.Abs(sum.GravityNormMeanG-1.0) > 0.005 || math.Abs(sum.EstRollDeg) > 0.1 || math.Abs(sum.EstPitchDeg) > 0.1 {
		t.Fatalf("6-axis GCSV summary unexpected: %+v", sum)
	}
	var out bytes.Buffer
	FormatGCSVSummary(&out, sum, "Z8_6AXIS.GCSV")
	for _, want := range []string{"Readout", "3.700 ms", "Accel", "tripod_still=true"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("FormatGCSVSummary(6-axis) missing %q:\n%s", want, out.String())
		}
	}
}

func TestNKX2ExtAFCfgRoundTripClampingAndSnapshotCRC(t *testing.T) {
	// 1. Default ExtAF fields MUST omit TLV 0x0016 and preserve 64 B legacy NKNC + legacy SnapshotCRC32.
	base := &NKNCV2File{}
	base.Body[7] = 1 // OG 8K
	baseRaw, err := EncodeNKNCFile(base)
	if err != nil || len(baseRaw) != 64 {
		t.Fatalf("EncodeNKNCFile(default ExtAF) len=%d err=%v, want 64 B", len(baseRaw), err)
	}
	baseCRC := NKNCSnapshotCRC32(base.Body, &base.Ext)
	baseParsed, err := ParseNKNCFile(baseRaw)
	if err != nil || baseParsed.HasNKX2 || baseParsed.SnapshotCRC32 != baseCRC {
		t.Fatalf("ParseNKNCFile(default ExtAF) mismatch: err=%v parsed=%+v", err, baseParsed)
	}

	// 2. Full 8-byte NKX2_TAG_EXT_AF_CFG (0x0016) round-trip with mode + all 4 KP prefs + +/-40% shift + heading align.
	f := &NKNCV2File{Body: base.Body}
	f.Ext.ExtAFMode = NKX2ExtAFFull
	f.Ext.ExtAFKPPpl = 3   // Right Eye
	f.Ext.ExtAFKPAni = 2   // Head/Beak
	f.Ext.ExtAFKPVeh = 1   // Helmet
	f.Ext.ExtAFKPAero = 2  // Nose Tip
	f.Ext.ExtAFKPBiasX = -25
	f.Ext.ExtAFKPBiasY = 40
	f.Ext.ExtAFKPFlags = NKX2ExtAFHeadingAlign

	raw, err := EncodeNKNCFile(f)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(ExtAFCfg): %v", err)
	}
	// 64 B NKNC v1 + 16 B NKX2 hdr + 4 B TLV hdr + 8 B payload = 92 B exact.
	if len(raw) != 92 {
		t.Fatalf("EncodeNKNCFile(ExtAFCfg) len=%d, want 92", len(raw))
	}
	le := binary.LittleEndian
	if gotTag := le.Uint16(raw[80:82]); gotTag != NKX2TagExtAFCfg {
		t.Fatalf("TLV tag=0x%04x, want 0x%04x", gotTag, NKX2TagExtAFCfg)
	}
	if gotLen := le.Uint16(raw[82:84]); gotLen != 8 {
		t.Fatalf("TLV len=%d, want 8", gotLen)
	}
	if raw[84] != 2 || raw[85] != 3 || raw[86] != 2 || raw[87] != 1 || raw[88] != 2 ||
		int8(raw[89]) != -25 || int8(raw[90]) != 40 || raw[91] != NKX2ExtAFHeadingAlign {
		t.Fatalf("unexpected raw 0x0016 payload bytes: %x", raw[84:92])
	}

	parsed, err := ParseNKNCFile(raw)
	if err != nil {
		t.Fatalf("ParseNKNCFile(ExtAFCfg): %v", err)
	}
	if !parsed.HasNKX2 || !parsed.NKX2Valid ||
		parsed.Ext.ExtAFMode != NKX2ExtAFFull ||
		parsed.Ext.ExtAFKPPpl != 3 || parsed.Ext.ExtAFKPAni != 2 ||
		parsed.Ext.ExtAFKPVeh != 1 || parsed.Ext.ExtAFKPAero != 2 ||
		parsed.Ext.ExtAFKPBiasX != -25 || parsed.Ext.ExtAFKPBiasY != 40 ||
		parsed.Ext.ExtAFKPFlags != NKX2ExtAFHeadingAlign {
		t.Fatalf("parsed ExtAFCfg mismatch: %+v", parsed.Ext)
	}
	if !strings.Contains(parsed.Summary, "EXTAF") {
		t.Fatalf("expected EXTAF in Summary, got %q", parsed.Summary)
	}
	if parsed.SnapshotCRC32 == baseCRC {
		t.Fatalf("SnapshotCRC32 did not change when ExtAFCfg was set")
	}
	// Exact C-ABI Cortex-A53 Unicorn parity golden vector (mod_cfg.c:mod_cfg_snapshot_crc32).
	if parsed.SnapshotCRC32 != 0xAE2C8805 {
		t.Fatalf("SnapshotCRC32 C-ABI parity=0x%08x, want 0xae2c8805", parsed.SnapshotCRC32)
	}

	// Verify individual KP pref / shift mutations change SnapshotCRC32 cleanly.
	extMut := parsed.Ext
	extMut.ExtAFKPBiasX = -20
	if NKNCSnapshotCRC32(parsed.Body, &extMut) == parsed.SnapshotCRC32 {
		t.Fatalf("SnapshotCRC32 did not change on ExtAFKPBiasX mutation")
	}
	extMut = parsed.Ext
	extMut.ExtAFKPAero = 1
	if NKNCSnapshotCRC32(parsed.Body, &extMut) == parsed.SnapshotCRC32 {
		t.Fatalf("SnapshotCRC32 did not change on ExtAFKPAero mutation")
	}

	// Verify FormatNKNCFile reports External AF mode, prefs, shift, and heading flag.
	var fmtBuf bytes.Buffer
	FormatNKNCFile(&fmtBuf, parsed, "EXTAF.CFG")
	for _, want := range []string{"External AF", "full (2)", "ppl=3", "aero=2", "shift=(-25%,+40%)", "flags=0x01"} {
		if !strings.Contains(fmtBuf.String(), want) {
			t.Fatalf("FormatNKNCFile missing %q:\n%s", want, fmtBuf.String())
		}
	}

	// 3. Wire clamping parity with mod_cfg.c: out-of-range enums reset to 0, bias clamps to [-40, +40], flags masked to 0x01.
	tampered := append([]byte(nil), raw...)
	tampered[84] = 9           // mode > 2 -> 0
	tampered[85] = 7           // ppl > 5 -> 0
	tampered[86] = 4           // ani > 3 -> 0
	tampered[87] = 5           // veh > 3 -> 0
	tampered[88] = 6           // aero > 3 -> 0
	neg99 := int8(-99)
	tampered[89] = byte(neg99) // bias_x -> -40
	tampered[90] = byte(77)    // bias_y -> +40
	tampered[91] = 0xFF        // flags -> 0x01
	le.PutUint32(tampered[72:76], crc32.ChecksumIEEE(tampered[80:]))
	clamped, err := ParseNKNCFile(tampered)
	if err != nil {
		t.Fatalf("ParseNKNCFile(clamped ExtAFCfg): %v", err)
	}
	if clamped.Ext.ExtAFMode != 0 || clamped.Ext.ExtAFKPPpl != 0 || clamped.Ext.ExtAFKPAni != 0 ||
		clamped.Ext.ExtAFKPVeh != 0 || clamped.Ext.ExtAFKPAero != 0 ||
		clamped.Ext.ExtAFKPBiasX != -40 || clamped.Ext.ExtAFKPBiasY != 40 ||
		clamped.Ext.ExtAFKPFlags != NKX2ExtAFHeadingAlign {
		t.Fatalf("wire clamp mismatch: %+v", clamped.Ext)
	}

	// 5. Verify NKX2_TAG_PUS_CFG (0x0017, 12 B) C-ABI parity, clamping, golden CRC preservation & reset collapse.
	TestNKX2PUSCfgSub := func() {
		// Default PUSCfg omits 0x0017 completely and preserves exact 0xAE2C8805 golden CRC!
		fGold := &NKNCV2File{Body: base.Body}
		fGold.Ext.ExtAFMode = NKX2ExtAFFull
		fGold.Ext.ExtAFKPPpl = 3
		fGold.Ext.ExtAFKPAni = 2
		fGold.Ext.ExtAFKPVeh = 1
		fGold.Ext.ExtAFKPAero = 2
		fGold.Ext.ExtAFKPBiasX = -25
		fGold.Ext.ExtAFKPBiasY = 40
		fGold.Ext.ExtAFKPFlags = NKX2ExtAFHeadingAlign
		fGold.Ext.PUSCfg = DefaultNKX2PUSCfg()
		if !fGold.Ext.PUSCfg.IsDefault() {
			t.Fatalf("DefaultNKX2PUSCfg().IsDefault() must be true")
		}
		rawGold, err := EncodeNKNCFile(fGold)
		if err != nil {
			t.Fatalf("EncodeNKNCFile(default PUSCfg): %v", err)
		}
		if len(rawGold) != 92 {
			t.Fatalf("default PUSCfg must be omitted (len=%d, want 92)", len(rawGold))
		}
		if crcGold := NKNCSnapshotCRC32(fGold.Body, &fGold.Ext); crcGold != 0xAE2C8805 {
			t.Fatalf("default PUSCfg altered golden CRC: got 0x%08x, want 0xae2c8805", crcGold)
		}

		// Non-default 12-byte NKX2_TAG_PUS_CFG round-trip + byte-exact wire layout check.
		fPUS := &NKNCV2File{Body: base.Body}
		fPUS.Ext.PUSCfg = &NKX2PUSCfg{
			Version:      NKX2PUSCfgVersion,
			TriggerMode:  PUSTrigDblAFON,
			MarginMode:   PUSMargin0p5m,
			SurfaceClass: PUSSurfMeshFence,
			DblTapMs:     350,
			Flags:        PUSCfgFlagDefault | PUSCfgFlagCevaDePUSHint,
			RetireYawDeg: 75,
		}
		rawPUS, err := EncodeNKNCFile(fPUS)
		if err != nil {
			t.Fatalf("EncodeNKNCFile(non-default PUSCfg): %v", err)
		}
		// 64 B NKNC v1 + 16 B NKX2 hdr + 4 B TLV hdr + 12 B payload = 96 B exact.
		if len(rawPUS) != 96 {
			t.Fatalf("EncodeNKNCFile(PUSCfg) len=%d, want 96", len(rawPUS))
		}
		if gotTag := le.Uint16(rawPUS[80:82]); gotTag != NKX2TagPUSCfg {
			t.Fatalf("PUS TLV tag=0x%04x, want 0x%04x", gotTag, NKX2TagPUSCfg)
		}
		if gotLen := le.Uint16(rawPUS[82:84]); gotLen != NKX2PUSCfgSize {
			t.Fatalf("PUS TLV len=%d, want %d", gotLen, NKX2PUSCfgSize)
		}
		wantPayload := []byte{1, 2, 2, 1, 0x5E, 0x01, 0x3F, 0x00, 75, 0, 0, 0}
		if !bytes.Equal(rawPUS[84:96], wantPayload) {
			t.Fatalf("PUS TLV payload=%x, want %x", rawPUS[84:96], wantPayload)
		}

		parsedPUS, err := ParseNKNCFile(rawPUS)
		if err != nil {
			t.Fatalf("ParseNKNCFile(PUSCfg): %v", err)
		}
		if !parsedPUS.HasNKX2 || !parsedPUS.NKX2Valid || parsedPUS.Ext.PUSCfg == nil {
			t.Fatalf("missing PUSCfg after parse: %+v", parsedPUS)
		}
		pc := parsedPUS.Ext.PUSCfg
		if pc.Version != 1 || pc.TriggerMode != PUSTrigDblAFON || pc.TriggerModeName != "dbl_afon" ||
			pc.MarginMode != PUSMargin0p5m || pc.MarginModeName != "0.5m" ||
			pc.SurfaceClass != PUSSurfMeshFence || pc.SurfaceClassName != "mesh_fence" ||
			pc.DblTapMs != 350 || pc.Flags != 0x003F || pc.RetireYawDeg != 75 {
			t.Fatalf("parsed PUSCfg mismatch: %+v", pc)
		}
		if len(parsedPUS.Ext.UnknownTLVs) != 0 {
			t.Fatalf("0x0017 should be decoded into Ext.PUSCfg, not UnknownTLVs: %+v", parsedPUS.Ext.UnknownTLVs)
		}
		// Exact C-ABI mod_cfg_snapshot_crc32 parity: base 100 B + 12 B PUS payload.
		var crcBuf [112]byte
		copy(crcBuf[:48], parsedPUS.Body[:])
		crcBuf[NKNCKeyDisarmed] = 0
		copy(crcBuf[100:112], wantPayload)
		wantPUSCRC := crc32.ChecksumIEEE(crcBuf[:])
		if parsedPUS.SnapshotCRC32 != wantPUSCRC {
			t.Fatalf("SnapshotCRC32(PUSCfg)=0x%08x, want C-ABI 0x%08x", parsedPUS.SnapshotCRC32, wantPUSCRC)
		}
		if parsedPUS.SnapshotCRC32 == baseCRC {
			t.Fatalf("SnapshotCRC32 must change when non-default PUSCfg is present")
		}

		// FormatNKNCFile includes PUS summary line.
		var pusFmt bytes.Buffer
		FormatNKNCFile(&pusFmt, parsedPUS, "PUS.CFG")
		for _, want := range []string{"PUS Counter", "dbl_afon (2)", "0.5m (2)", "mesh_fence (1)", "dbl_tap=350ms", "retire_yaw=75deg", "0x003f", "ceva_depus_hint"} {
			if !strings.Contains(pusFmt.String(), want) {
				t.Fatalf("FormatNKNCFile missing %q:\n%s", want, pusFmt.String())
			}
		}

		// Sanitization / wire clamping parity with mod_pus.c:mod_pus_cfg_sanitize().
		clampRaw := []byte{1, 99, 99, 99, 0x64, 0x00, 0xFF, 0xFF, 10, 0xAA, 0xBB, 0xCC}
		clamped, err := DecodeNKX2PUSCfg(clampRaw)
		if err != nil {
			t.Fatalf("DecodeNKX2PUSCfg(clamp): %v", err)
		}
		if clamped.TriggerMode != PUSTrigDblS1 || clamped.MarginMode != PUSMarginAutoDoF ||
			clamped.SurfaceClass != PUSSurfAuto || clamped.DblTapMs != NKX2PUSDblTapMinMs ||
			clamped.Flags != PUSCfgFlagValidMask || clamped.RetireYawDeg != NKX2PUSRetireYawMin {
			t.Fatalf("DecodeNKX2PUSCfg low-clamp mismatch: %+v", clamped)
		}
		hiRaw := []byte{1, 0, 6, 3, 0xE7, 0x03, 0x00, 0x00, 250, 0, 0, 0}
		hiDec, err := DecodeNKX2PUSCfg(hiRaw)
		if err != nil {
			t.Fatalf("DecodeNKX2PUSCfg(hi-clamp): %v", err)
		}
		if hiDec.DblTapMs != NKX2PUSDblTapMaxMs || hiDec.RetireYawDeg != NKX2PUSRetireYawMax {
			t.Fatalf("DecodeNKX2PUSCfg hi-clamp mismatch: %+v", hiDec)
		}
		// Reject bad length / bad version.
		if _, err := DecodeNKX2PUSCfg(wantPayload[:11]); err == nil {
			t.Fatalf("expected error on 11-byte PUS TLV")
		}
		badVer := append([]byte(nil), wantPayload...)
		badVer[0] = 2
		if _, err := DecodeNKX2PUSCfg(badVer); err == nil {
			t.Fatalf("expected error on PUS TLV version 2")
		}

		// Resetting PUSCfg back to defaults collapses back to exact 64 B legacy NKNC.
		parsedPUS.Ext.PUSCfg = DefaultNKX2PUSCfg()
		collapsed, err := EncodeNKNCFile(parsedPUS)
		if err != nil || len(collapsed) != NKNCV2BaseSize {
			t.Fatalf("resetting PUSCfg to default must collapse to 64 B: len=%d err=%v", len(collapsed), err)
		}
	}
	TestNKX2PUSCfgSub()

	// 4. Resetting all ExtAF fields back to 0 collapses cleanly back to 64 B and restores exact legacy SnapshotCRC32.
	parsed.Ext.ExtAFMode = 0
	parsed.Ext.ExtAFKPPpl = 0
	parsed.Ext.ExtAFKPAni = 0
	parsed.Ext.ExtAFKPVeh = 0
	parsed.Ext.ExtAFKPAero = 0
	parsed.Ext.ExtAFKPBiasX = 0
	parsed.Ext.ExtAFKPBiasY = 0
	parsed.Ext.ExtAFKPFlags = 0
	collapsed, err := EncodeNKNCFile(parsed)
	if err != nil || len(collapsed) != 64 {
		t.Fatalf("expected 64 B collapse after clearing ExtAFCfg, got len=%d err=%v", len(collapsed), err)
	}
	if got := NKNCSnapshotCRC32(parsed.Body, &parsed.Ext); got != baseCRC {
		t.Fatalf("SnapshotCRC32 after clearing ExtAFCfg=0x%08x, want legacy 0x%08x", got, baseCRC)
	}

	// 5. Verify MyMenuCatalog includes 0x0211 "focus.ext_af" at Tab 2 Row 16.
	if id, err := ParseMyMenuItemToken("focus.ext_af"); err != nil || id != 0x0211 {
		t.Fatalf("ParseMyMenuItemToken(focus.ext_af) = (0x%04x, %v), want 0x0211", id, err)
	}
	if e, ok := LookupMyMenuItemByID(0x0211); !ok || e.Tab != 2 || e.Row != 16 {
		t.Fatalf("LookupMyMenuItemByID(0x0211) unexpected: %+v ok=%v", e, ok)
	}

	// 6. Verify #662 3-state POSESKEL policy zero-is-default persistence & CRC mutation.
	if base.Ext.ExtAFSkelPolicy() != NKX2ExtAFSkelFallbackOnly {
		t.Fatalf("zero-value ExtAFSkelPolicy=%d, want FallbackOnly(1)", base.Ext.ExtAFSkelPolicy())
	}
	for _, tc := range []struct {
		pol      uint8
		wantWire uint8
		wantName string
	}{
		{NKX2ExtAFSkelOff, 0x02, "off"},
		{NKX2ExtAFSkelFullAcquire, 0x04, "full_acquire"},
	} {
		sf := &NKNCV2File{Body: base.Body}
		sf.Ext.SetExtAFSkelPolicy(tc.pol)
		if sf.Ext.ExtAFSkelPolicy() != tc.pol || sf.Ext.ExtAFKPFlags != tc.wantWire {
			t.Fatalf("SetExtAFSkelPolicy(%d): pol=%d flags=0x%02x want wire=0x%02x",
				tc.pol, sf.Ext.ExtAFSkelPolicy(), sf.Ext.ExtAFKPFlags, tc.wantWire)
		}
		sraw, serr := EncodeNKNCFile(sf)
		if serr != nil || len(sraw) != 92 {
			t.Fatalf("EncodeNKNCFile(skel=%d): len=%d err=%v, want 92", tc.pol, len(sraw), serr)
		}
		if sraw[91] != tc.wantWire {
			t.Fatalf("wire byte[7]=0x%02x, want 0x%02x", sraw[91], tc.wantWire)
		}
		sp, perr := ParseNKNCFile(sraw)
		if perr != nil || sp.Ext.ExtAFSkelPolicy() != tc.pol || sp.Ext.ExtAFKPFlags != tc.wantWire {
			t.Fatalf("ParseNKNCFile(skel=%d): err=%v pol=%d flags=0x%02x",
				tc.pol, perr, sp.Ext.ExtAFSkelPolicy(), sp.Ext.ExtAFKPFlags)
		}
		if sp.SnapshotCRC32 == baseCRC {
			t.Fatalf("SnapshotCRC32 did not change for skel_policy=%d", tc.pol)
		}
		var sb bytes.Buffer
		FormatNKNCFile(&sb, sp, "SKEL.CFG")
		if !strings.Contains(sb.String(), "skel="+tc.wantName) {
			t.Fatalf("FormatNKNCFile missing skel=%s:\n%s", tc.wantName, sb.String())
		}
		// Preserves heading-align bit 0 when setting skel policy, and collapses to 64 B on FallbackOnly.
		sp.Ext.ExtAFKPFlags |= NKX2ExtAFHeadingAlign
		sp.Ext.SetExtAFSkelPolicy(NKX2ExtAFSkelFallbackOnly)
		if sp.Ext.ExtAFKPFlags != NKX2ExtAFHeadingAlign || sp.Ext.ExtAFSkelPolicy() != NKX2ExtAFSkelFallbackOnly {
			t.Fatalf("heading-align preservation failed: flags=0x%02x pol=%d",
				sp.Ext.ExtAFKPFlags, sp.Ext.ExtAFSkelPolicy())
		}
	}
}

func TestNKX2ModMaskRoundTripAndCatalog(t *testing.T) {
	le := binary.LittleEndian

	// 1. Catalog invariants: exact 22 granular bits 0..21, unique slugs, exact defined mask.
	if len(ModuleMaskCatalog) != 22 {
		t.Fatalf("ModuleMaskCatalog len=%d, want 22", len(ModuleMaskCatalog))
	}
	seenSlug := map[string]bool{}
	var defined uint64
	for i, e := range ModuleMaskCatalog {
		if int(e.Bit) != i {
			t.Fatalf("ModuleMaskCatalog[%d].Bit=%d, want %d", i, e.Bit, i)
		}
		if e.Slug == "" || seenSlug[e.Slug] {
			t.Fatalf("invalid/duplicate module slug %q", e.Slug)
		}
		seenSlug[e.Slug] = true
		defined |= uint64(1) << e.Bit
	}
	if defined != ModMaskDefined || ModMaskDefined != 0x003FFFFF {
		t.Fatalf("defined mask=0x%x ModMaskDefined=0x%x, want 0x003fffff", defined, ModMaskDefined)
	}

	// 2. Lookup by slug, alias, bit index, hex index, and C macro name; reject presets/unknowns.
	lookupCases := []struct {
		tok     string
		wantBit uint8
	}{
		{"still-raw-pre", 0},
		{"ext-ai", 9},
		{"9", 9},
		{"0x15", 21},
		{"debug", 21},
		{"NKN_MOD_BIT_USB_IO", 19},
		{"lut", 15},
		{"ettr", 13},
		{"pus", 11},
		{"opengate", 4},
	}
	for _, tc := range lookupCases {
		e, err := LookupModuleMaskEntry(tc.tok)
		if err != nil || e.Bit != tc.wantBit {
			t.Fatalf("LookupModuleMaskEntry(%q) = (%+v, %v), want bit %d", tc.tok, e, err, tc.wantBit)
		}
	}
	for _, bad := range []string{"", "preset-minimal", "minimal", "22", "99", "core", "slot5", "bogus"} {
		if _, err := LookupModuleMaskEntry(bad); err == nil {
			t.Fatalf("LookupModuleMaskEntry(%q) unexpectedly matched", bad)
		}
	}

	bits, slugs, err := ParseModuleMaskTokens([]string{"debug-tools,usb-io", "debug", "9"})
	if err != nil {
		t.Fatalf("ParseModuleMaskTokens: %v", err)
	}
	wantBits := ModBitDebugTools | ModBitUSBIO | ModBitFocusExtAI
	if bits != wantBits || len(slugs) != 3 {
		t.Fatalf("ParseModuleMaskTokens=(0x%x, %v), want 0x%x (3 slugs)", bits, slugs, wantBits)
	}
	if _, _, err := ParseModuleMaskTokens([]string{"usb-io,unknown-mod"}); err == nil {
		t.Fatal("expected ParseModuleMaskTokens to reject unknown token")
	}

	// 3. Default all-enabled ModMask (nil OR explicit all-1s) MUST omit TLV 0x001C -> exact 64 B legacy NKNC
	//    and preserve exact legacy SnapshotCRC32.
	base := &NKNCV2File{}
	base.Body[7] = 1 // OG 8K
	baseRaw, err := EncodeNKNCFile(base)
	if err != nil || len(baseRaw) != NKNCV2BaseSize {
		t.Fatalf("EncodeNKNCFile(base): len=%d err=%v, want 64", len(baseRaw), err)
	}
	baseCRC := NKNCSnapshotCRC32(base.Body, &base.Ext)

	explicitDef := &NKNCV2File{Body: base.Body}
	explicitDef.Ext.ModMask = DefaultNKX2ModMask()
	explicitDefRaw, err := EncodeNKNCFile(explicitDef)
	if err != nil || len(explicitDefRaw) != NKNCV2BaseSize {
		t.Fatalf("EncodeNKNCFile(explicit all-1s ModMask): len=%d err=%v, want 64", len(explicitDefRaw), err)
	}
	if crc := NKNCSnapshotCRC32(explicitDef.Body, &explicitDef.Ext); crc != baseCRC {
		t.Fatalf("all-1s ModMask changed SnapshotCRC32: 0x%08x != 0x%08x", crc, baseCRC)
	}

	// 4. Non-default ModMask round-trip: exact 92 B wire layout (64 + 16 + 4 + 8), SnapshotCRC32 parity, FormatNKNCFile.
	maskVal := ModMaskDefault &^ (ModBitDebugTools | ModBitUSBIO)
	fMask := &NKNCV2File{Body: base.Body}
	fMask.Ext.ModMask = NewNKX2ModMask(maskVal)
	rawMask, err := EncodeNKNCFile(fMask)
	if err != nil {
		t.Fatalf("EncodeNKNCFile(ModMask): %v", err)
	}
	if len(rawMask) != 92 {
		t.Fatalf("EncodeNKNCFile(ModMask) len=%d, want 92", len(rawMask))
	}
	if gotTag := le.Uint16(rawMask[80:82]); gotTag != NKX2TagModMask {
		t.Fatalf("TLV tag=0x%04x, want 0x%04x", gotTag, NKX2TagModMask)
	}
	if gotLen := le.Uint16(rawMask[82:84]); gotLen != NKX2ModMaskSize {
		t.Fatalf("TLV len=%d, want %d", gotLen, NKX2ModMaskSize)
	}
	if gotWire := le.Uint64(rawMask[84:92]); gotWire != maskVal {
		t.Fatalf("TLV payload=0x%016x, want 0x%016x", gotWire, maskVal)
	}

	parsed, err := ParseNKNCFile(rawMask)
	if err != nil {
		t.Fatalf("ParseNKNCFile(ModMask): %v", err)
	}
	if !parsed.HasNKX2 || !parsed.NKX2Valid || parsed.Ext.ModMask == nil {
		t.Fatalf("parsed ModMask missing: %+v", parsed)
	}
	if parsed.Ext.ModMask.Mask != maskVal || parsed.Ext.ModMask.EnabledCount != 20 || parsed.Ext.ModMask.DisabledCount != 2 {
		t.Fatalf("parsed ModMask mismatch: %+v", parsed.Ext.ModMask)
	}
	if len(parsed.Ext.UnknownTLVs) != 0 {
		t.Fatalf("0x001C must not leak into UnknownTLVs: %+v", parsed.Ext.UnknownTLVs)
	}
	// Exact C-ABI SnapshotCRC32: base 100 B + 8 B little-endian mask.
	var crcBuf [108]byte
	copy(crcBuf[:48], parsed.Body[:])
	crcBuf[NKNCKeyDisarmed] = 0
	le.PutUint64(crcBuf[100:108], maskVal)
	wantCRC := crc32.ChecksumIEEE(crcBuf[:])
	if parsed.SnapshotCRC32 != wantCRC || parsed.SnapshotCRC32 == baseCRC {
		t.Fatalf("SnapshotCRC32(ModMask)=0x%08x, want 0x%08x (base 0x%08x)", parsed.SnapshotCRC32, wantCRC, baseCRC)
	}
	reenc, err := EncodeNKNCFile(parsed)
	if err != nil || !bytes.Equal(reenc, rawMask) {
		t.Fatalf("ModMask re-encode not byte-exact: err=%v len=%d vs %d", err, len(reenc), len(rawMask))
	}
	var fmtBuf bytes.Buffer
	FormatNKNCFile(&fmtBuf, parsed, "NKNMOD.CFG")
	for _, want := range []string{"Module Mask", "enabled=20/22", "usb-io", "debug-tools"} {
		if !strings.Contains(fmtBuf.String(), want) {
			t.Fatalf("FormatNKNCFile missing %q:\n%s", want, fmtBuf.String())
		}
	}

	// 5. All-disabled (0x0) round-trip + malformed length check + collapse back to 64 B.
	fZero := NewDefaultNKNCV2File()
	fZero.Ext.ModMask = NewNKX2ModMask(0)
	rawZero, err := EncodeNKNCFile(fZero)
	if err != nil || len(rawZero) != 92 {
		t.Fatalf("EncodeNKNCFile(ModMask=0): len=%d err=%v, want 92", len(rawZero), err)
	}
	decZero, err := ParseNKNCFile(rawZero)
	if err != nil || decZero.Ext.ModMask == nil || decZero.Ext.ModMask.Mask != 0 ||
		decZero.Ext.ModMask.EnabledCount != 0 || decZero.Ext.ModMask.DisabledCount != 22 {
		t.Fatalf("ParseNKNCFile(ModMask=0) mismatch: err=%v mm=%+v", err, decZero.Ext.ModMask)
	}
	if _, err := DecodeNKX2ModMask([]byte{1, 2, 3, 4}); err == nil {
		t.Fatal("expected DecodeNKX2ModMask to reject 4-byte payload")
	}
	parsed.Ext.ModMask = DefaultNKX2ModMask()
	collapsed, err := EncodeNKNCFile(parsed)
	if err != nil || len(collapsed) != NKNCV2BaseSize {
		t.Fatalf("resetting ModMask to all-1s did not collapse to 64 B: len=%d err=%v", len(collapsed), err)
	}
}
