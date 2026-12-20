// SPDX-License-Identifier: Apache-2.0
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

func TestNKNModBuildParseVerifyValid(t *testing.T) {
	// 160-byte synthetic AArch64 payload (e.g. NOPs + RET)
	payload := make([]byte, 160)
	for i := 0; i < len(payload); i += 4 {
		binary.LittleEndian.PutUint32(payload[i:i+4], 0xD503201F) // NOP
	}
	binary.LittleEndian.PutUint32(payload[len(payload)-4:], 0xD65F03C0) // RET

	raw, err := BuildNKNMod(payload, 4, 0)
	if err != nil {
		t.Fatalf("BuildNKNMod failed: %v", err)
	}
	if len(raw) != NKNModHeaderSize+len(payload) {
		t.Fatalf("built len = %d, want %d", len(raw), NKNModHeaderSize+len(payload))
	}

	info, err := VerifyNKNMod(raw)
	if err != nil {
		t.Fatalf("VerifyNKNMod valid failed: %v", err)
	}
	wantCRC := crc32.ChecksumIEEE(payload)
	if !info.Valid || !info.CRCMatch || info.Header.Magic != NKNModMagic ||
		info.Header.MagicASCII != "NKNM" || info.Header.Version != 1 ||
		info.Header.LoadVA != NKNModLoadVA || info.Header.EntryOff != 4 ||
		info.Header.EntryVA != NKNModLoadVA+4 || info.Header.PayloadSize != 160 ||
		info.ComputedCRC32 != wantCRC || info.Header.PayloadCRC32 != wantCRC {
		t.Fatalf("unexpected verified NKNModInfo: %+v", info)
	}

	// Verify build-tag round-trip + legacy Cave #1 (0x40990000) compatibility.
	tagged, err := BuildNKNContainerWithTag(payload, NKNModLegacyLoadVA, 0x60000, 0, 0, "z8 build 261213A")
	if err != nil {
		t.Fatalf("BuildNKNContainerWithTag: %v", err)
	}
	tInfo, err := VerifyNKNMod(tagged)
	if err != nil {
		t.Fatalf("VerifyNKNMod(legacy Cave #1 + tag): %v", err)
	}
	if tInfo.Header.LoadVA != NKNModLegacyLoadVA || tInfo.Header.BuildTag != "z8 build 261213A" {
		t.Fatalf("unexpected legacy tagged NKNModInfo: %+v", tInfo.Header)
	}
}

func TestNKNModRejectsAllInvalidCases(t *testing.T) {
	if _, err := ParseNKNMod(make([]byte, 63)); err == nil {
		t.Fatal("expected ParseNKNMod to fail on <64B input")
	}

	basePayload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 16) // 64 B
	good, err := BuildNKNMod(basePayload, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNMod: %v", err)
	}

	mutate := func(fn func(b []byte)) []byte {
		cp := append([]byte(nil), good...)
		fn(cp)
		return cp
	}

	cases := []struct {
		name    string
		data    []byte
		wantSub string
	}{
		{
			name:    "bad_magic",
			data:    mutate(func(b []byte) { copy(b[0:4], "BAD!") }),
			wantSub: "bad magic",
		},
		{
			name:    "bad_version",
			data:    mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[4:8], 2) }),
			wantSub: "unsupported version",
		},
		{
			name:    "wrong_load_va",
			data:    mutate(func(b []byte) { binary.LittleEndian.PutUint64(b[24:32], 0x40196000) }),
			wantSub: "invalid load_va",
		},
		{
			name:    "zero_payload_size",
			data:    mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[12:16], 0) }),
			wantSub: "payload_size is 0",
		},
		{
			name:    "oversized_payload",
			data:    mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[12:16], NKNModMaxPayload+4) }),
			wantSub: "exceeds max",
		},
		{
			name:    "unaligned_entry_off",
			data:    mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[20:24], 3) }),
			wantSub: "not 4-byte aligned",
		},
		{
			name:    "entry_off_oob",
			data:    mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[20:24], 64) }),
			wantSub: "entry_off",
		},
		{
			name:    "truncated_payload",
			data:    good[:len(good)-4],
			wantSub: "file truncated",
		},
		{
			name:    "corrupt_crc",
			data:    mutate(func(b []byte) { b[NKNModHeaderSize+8] ^= 0xFF }),
			wantSub: "IEEE CRC-32 mismatch",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := VerifyNKNMod(tc.data)
			if err == nil {
				t.Fatalf("%s: expected error containing %q, got nil (info=%+v)", tc.name, tc.wantSub, info)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%s: error %q missing substring %q", tc.name, err.Error(), tc.wantSub)
			}
			if info != nil && info.Valid {
				t.Fatalf("%s: expected info.Valid=false", tc.name)
			}
		})
	}
}

func TestStageNKNModToDirAtomicAndReadback(t *testing.T) {
	payload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 32)
	good, err := BuildNKNMod(payload, 0, 0)
	if err != nil {
		t.Fatalf("BuildNKNMod: %v", err)
	}

	srcDir := t.TempDir()
	cardDir := t.TempDir()
	goodPath := filepath.Join(srcDir, "test_mod.bin")
	if err := os.WriteFile(goodPath, good, 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}

	// Stage valid module and verify readback + no leftover temp files.
	res, err := StageNKNModToDir(goodPath, cardDir)
	if err != nil {
		t.Fatalf("StageNKNModToDir failed: %v", err)
	}
	wantDest := filepath.Join(cardDir, CardParentDir, NKNModFileName)
	if res.DestPath != wantDest || !res.ReadbackVerified || res.BytesWritten != int64(len(good)) || !res.Info.Valid {
		t.Fatalf("unexpected stage result: %+v", res)
	}
	stagedBytes, err := os.ReadFile(wantDest)
	if err != nil || !bytes.Equal(stagedBytes, good) {
		t.Fatalf("staged file content mismatch: err=%v len=%d", err, len(stagedBytes))
	}
	entries, err := os.ReadDir(cardDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != CardParentDir || !entries[0].IsDir() {
		t.Fatalf("expected only %s/ in cardDir, got %v (err=%v)", CardParentDir, entries, err)
	}
	subEntries, err := os.ReadDir(filepath.Join(cardDir, CardParentDir))
	if err != nil || len(subEntries) != 1 || subEntries[0].Name() != NKNModFileName {
		t.Fatalf("expected only %s inside %s/, got %v (err=%v)", NKNModFileName, CardParentDir, subEntries, err)
	}

	// Refuse corrupt module BEFORE writing anything to a fresh card directory.
	bad := append([]byte(nil), good...)
	bad[NKNModHeaderSize] ^= 0x01
	badPath := filepath.Join(srcDir, "corrupt_mod.bin")
	if err := os.WriteFile(badPath, bad, 0o644); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	cleanCard := t.TempDir()
	if _, err := StageNKNModToDir(badPath, cleanCard); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected corrupt module rejection, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(cleanCard, CardParentDir, NKNModFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt module must never be written to card (statErr=%v)", statErr)
	}

	// Non-existent card dir fails cleanly.
	if _, err := StageNKNModToDir(goodPath, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing card directory")
	}
}
