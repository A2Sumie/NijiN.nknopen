// SPDX-License-Identifier: Apache-2.0
package fwunpack

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nknopen/internal/sappimg"
)

// makeSyntheticZ8Fixture builds a compact, strictly synthetic 5-module Z 8
// container + layout with valid module CRCs, outer body CRC-16, outer
// SHA1(body || K8), an embedded FIPS 180-4 SHA-1 IV + seed for BYOK K8
// derivation, valid v3.12-style EG version fields, stock hook, and zero Cave #0.
// Zero Nikon firmware bytes and zero real keys are used.
func makeSyntheticZ8Fixture(t *testing.T) (Z8PackageLayout, KeyTables, [8]byte, []byte, []byte) {
	t.Helper()
	key := makeSyntheticKey()

	// Synthetic seed + parameters (a=0x53, b=0x29, m=0x260) -> synthetic K8.
	seed := [8]byte{0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1}
	var k8 [8]byte
	const (
		synA = uint32(0x53)
		synB = uint32(0x29)
		synM = uint32(0x260)
	)
	for i := uint32(0); i < 8; i++ {
		ks := byte(synB + synA*((i+1)*synM+i*(i+1)/2))
		k8[i] = seed[i] ^ ks
	}

	// Build 5 synthetic modules matching Z 8 v3.12 module names.
	exPay := bytes.Repeat([]byte{0xA5}, 512)
	tpjPay := bytes.Repeat([]byte{0x5A}, 256)
	vrPay := bytes.Repeat([]byte{0x3C}, 384)
	liPay := append([]byte("NISI"), bytes.Repeat([]byte{0x11}, 508)...)

	// Compact EG payload (16 KiB) with disjoint Cave #0, hook, pubver, runtime ID, SHA-1 IV+seed, trailer ID.
	const (
		egRawLen   = 16384
		egCRCLen   = egRawLen + 2
		cave0Off   = 0x0400
		cave0Lim   = 0x1000
		hookOff    = 0x1800
		pubVerOff  = 0x1A00
		rtIDOff    = 0x1C00
		ivOff      = 0x2000
	)
	egPay := make([]byte, egRawLen)
	for i := range egPay {
		egPay[i] = byte((i*31 + 7) & 0xFF)
	}
	// Clear Cave #0 completely.
	clear(egPay[cave0Off : cave0Off+cave0Lim])
	// Install stock hook opcode.
	binary.LittleEndian.PutUint32(egPay[hookOff:hookOff+4], Z8V312HookStockOp)
	// Install stock public version triplet for "03.12".
	pubWords, err := EncodePublicVersionWords("03.12")
	if err != nil {
		t.Fatalf("EncodePublicVersionWords: %v", err)
	}
	copy(egPay[pubVerOff:pubVerOff+12], pubWords[:])
	// Install runtime identity and trailer identity (trailer is at egCRCLen-11 = egRawLen-9).
	copy(egPay[rtIDOff:rtIDOff+8], "03.12.00")
	copy(egPay[egCRCLen-Z8V312TrailerBackOff:egCRCLen-3], "03.12.00")
	// Embed synthetic seed 24 bytes before FIPS 180-4 SHA-1 IV needle.
	iv := sha1IVNeedleLE()
	copy(egPay[ivOff-z8AuthSeedBack:ivOff-z8AuthSeedBack+8], seed[:])
	copy(egPay[ivOff:ivOff+8], iv[:])

	modOrder := []string{
		"ex2070_030000.bi",
		"_tpj01_0210.bin",
		"eg2070_031200.bi",
		"vr2070_010100.bi",
		"li2070_031200.bi",
	}
	modData := map[string][]byte{
		"ex2070_030000.bi": exPay,
		"_tpj01_0210.bin":  tpjPay,
		"eg2070_031200.bi": egPay,
		"vr2070_010100.bi": vrPay,
		"li2070_031200.bi": liPay,
	}

	// Build plaintext container using buildSyntheticLegacyPackage helper, then stamp outer header.
	encNoAuth := buildSyntheticLegacyPackage(t, key, modData, modOrder)
	plain, err := DecryptLegacy(encNoAuth, key)
	if err != nil {
		t.Fatalf("decrypt synthetic: %v", err)
	}
	// Put deterministic synthetic outer context bytes in [20:32].
	copy(plain[20:32], []byte("SYNTH_CTX_12"))
	digest := ComputeOuterSHA1(plain[headerSize:], k8)
	copy(plain[0:sha1.Size], digest[:])

	enc, err := EncryptLegacy(plain, key)
	if err != nil {
		t.Fatalf("EncryptLegacy: %v", err)
	}

	mods, err := ParseAndValidateBody(plain[headerSize:])
	if err != nil {
		t.Fatalf("ParseAndValidateBody: %v", err)
	}
	specs := make([]Z8ModuleSpec, len(mods))
	for i, m := range mods {
		name := m.Name
		modSHA := ""
		if i == 2 {
			name = ""
		} else {
			sum := sha256.Sum256(m.Data)
			modSHA = hex.EncodeToString(sum[:])
		}
		specs[i] = Z8ModuleSpec{Name: name, Offset: m.Offset, Length: m.Length, SHA256: modSHA}
	}
	layout := Z8PackageLayout{
		PackageBytes:    len(enc),
		OuterContextHex: hex.EncodeToString(plain[20:32]),
		EGIndex:         2,
		Modules:         specs,
		Cave0Off:        cave0Off,
		Cave0Limit:      cave0Lim,
		HookOff:         hookOff,
		PubVerOff:       pubVerOff,
		RuntimeIDOff:    rtIDOff,
	}
	canonSHA, err := ComputeCanonicalEGSHA256(layout, mods[2].Data)
	if err != nil {
		t.Fatalf("ComputeCanonicalEGSHA256: %v", err)
	}
	layout.CanonicalEGSHA256 = canonSHA

	// Synthetic 4-byte-aligned stub payload (128 bytes).
	stub := make([]byte, 128)
	for i := 0; i < len(stub); i += 4 {
		binary.LittleEndian.PutUint32(stub[i:i+4], 0xD503201F^uint32(i))
	}
	return layout, key, k8, enc, stub
}

func TestCRC16XMODEMFastParity(t *testing.T) {
	samples := [][]byte{
		{},
		{0x00},
		[]byte("123456789"),
		bytes.Repeat([]byte{0xFF, 0x00, 0xA5, 0x5A}, 1024),
	}
	for i, s := range samples {
		got := crc16XMODEMFast(s)
		want := sappimg.CRC16XMODEM(s)
		if got != want {
			t.Fatalf("sample[%d]: crc16XMODEMFast=0x%04x != sappimg.CRC16XMODEM=0x%04x", i, got, want)
		}
	}
}

func TestPublicVersionWordsRoundTrip(t *testing.T) {
	// Verify verified AArch64 encoding for stock "03.12".
	w, err := EncodePublicVersionWords("03.12")
	if err != nil {
		t.Fatalf("EncodePublicVersionWords(03.12): %v", err)
	}
	w0 := binary.LittleEndian.Uint32(w[0:4])
	w1 := binary.LittleEndian.Uint32(w[4:8])
	w2 := binary.LittleEndian.Uint32(w[8:12])
	if w0 != 0x52866608 || w1 != 0x72A625C8 || w2 != 0x52800649 {
		t.Fatalf("03.12 words = (0x%08x, 0x%08x, 0x%08x), want (0x52866608, 0x72a625c8, 0x52800649)", w0, w1, w2)
	}

	for _, ver := range []string{"03.12", "03.13", "03.14", "04.00", "99.99"} {
		enc, err := EncodePublicVersionWords(ver)
		if err != nil {
			t.Fatalf("EncodePublicVersionWords(%s): %v", ver, err)
		}
		got, err := DecodePublicVersionWords(enc[:])
		if err != nil || got != ver {
			t.Fatalf("DecodePublicVersionWords(%s) = (%q, %v)", ver, got, err)
		}
	}

	// Corrupted opcode must fail.
	bad := w
	bad[3] ^= 0xFF
	if _, err := DecodePublicVersionWords(bad[:]); err == nil {
		t.Fatalf("expected DecodePublicVersionWords to reject bad opcode")
	}
}

func TestValidateZ8VersionAndTag(t *testing.T) {
	for _, okVer := range []string{"03.12", "03.13", "03.99", "04.00", "10.00"} {
		if err := ValidateZ8Version(okVer); err != nil {
			t.Fatalf("ValidateZ8Version(%q) unexpected error: %v", okVer, err)
		}
	}
	for _, badVer := range []string{"03.11", "02.99", "00.00", "3.13", "03.13.0", "ab.cd", "0313", ""} {
		if err := ValidateZ8Version(badVer); !errors.Is(err, ErrPatchRejected) {
			t.Fatalf("ValidateZ8Version(%q) = %v, want ErrPatchRejected", badVer, err)
		}
	}
	for _, okTag := range []string{"m0", "s0", "a9", "z0"} {
		if err := ValidateZ8Tag(okTag); err != nil {
			t.Fatalf("ValidateZ8Tag(%q) unexpected error: %v", okTag, err)
		}
	}
	for _, badTag := range []string{"00", "M0", "m", "m00", "1a", "aa", ""} {
		if err := ValidateZ8Tag(badTag); !errors.Is(err, ErrPatchRejected) {
			t.Fatalf("ValidateZ8Tag(%q) = %v, want ErrPatchRejected", badTag, err)
		}
	}
}

func TestRecoverZ8TablesSynthetic(t *testing.T) {
	key := makeSyntheticKey()
	// Allocate synthetic body just past Z8EmbeddedCOff + 256 (~64 MiB),
	// with all-zero 64 KiB plane at Z8ZeroWindowOff and embedded T3 at Z8EmbeddedCOff.
	bodyLen := Z8EmbeddedCOff + 512
	plain := make([]byte, headerSize+bodyLen)
	body := plain[headerSize:]
	copy(body[:32], spaceLabel32)
	// Fill non-zero synthetic noise outside the zero window.
	for i := 32; i < Z8ZeroWindowOff; i += 257 {
		body[i] = byte(i ^ 0x5A)
	}
	// Zero window at Z8ZeroWindowOff..+0x10000 is already zero.
	// Place real T3 table at Z8EmbeddedCOff.
	copy(body[Z8EmbeddedCOff:Z8EmbeddedCOff+256], key.T3[:])

	enc, err := EncryptLegacy(plain, key)
	if err != nil {
		t.Fatalf("EncryptLegacy: %v", err)
	}
	rec, err := RecoverZ8Tables(enc)
	if err != nil {
		t.Fatalf("RecoverZ8Tables: %v", err)
	}
	dec, err := DecryptLegacy(enc, rec)
	if err != nil {
		t.Fatalf("DecryptLegacy with recovered tables: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("recovered tables did not reproduce exact plaintext across full 64 MiB body")
	}
}

func TestDeriveAndCacheAuthAppend(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(EnvZ8AuthAppend, "")
	t.Setenv(EnvZ8AuthConfig, "")

	layout, key, wantK8, enc, _ := makeSyntheticZ8Fixture(t)
	_ = layout
	plain, err := DecryptLegacy(enc, key)
	if err != nil {
		t.Fatalf("DecryptLegacy: %v", err)
	}
	body := plain[headerSize:]

	// 1. On-demand BYOK derivation.
	gotK8, err := DeriveZ8AuthAppend(enc, body)
	if err != nil {
		t.Fatalf("DeriveZ8AuthAppend: %v", err)
	}
	if gotK8 != wantK8 {
		t.Fatalf("derived K8 mismatch")
	}

	// 2. Save to local cache with mode 0600, then resolve from cache.
	cachePath := filepath.Join(t.TempDir(), "nknopen", "z8_auth.json")
	k1, src1, saved1, err := ResolveZ8AuthAppend(enc, body, AuthOptions{
		SaveAuth:  true,
		CachePath: cachePath,
	})
	if err != nil || k1 != wantK8 || src1 != "derived:byok-in-memory" || saved1 != cachePath {
		t.Fatalf("ResolveZ8AuthAppend(derive+save): src=%q saved=%q err=%v", src1, saved1, err)
	}
	st, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat cache: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode = %o, want 0600", st.Mode().Perm())
	}

	k2, src2, _, err := ResolveZ8AuthAppend(enc, body, AuthOptions{CachePath: cachePath})
	if err != nil || k2 != wantK8 || !strings.HasPrefix(src2, "cache:") {
		t.Fatalf("ResolveZ8AuthAppend(cache): src=%q err=%v", src2, err)
	}

	// 3. Explicit --auth-hex mismatch must fail without leaking secret bytes.
	wrongHex := "0011223344556677"
	if hex.EncodeToString(wantK8[:]) == wrongHex {
		wrongHex = "7766554433221100"
	}
	_, _, _, err = ResolveZ8AuthAppend(enc, body, AuthOptions{AuthHex: wrongHex})
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on wrong --auth-hex, got %v", err)
	}
	if strings.Contains(err.Error(), wrongHex) {
		t.Fatalf("error string leaked auth hex: %v", err)
	}

	// 4. Env var lookup.
	t.Setenv(EnvZ8AuthAppend, hex.EncodeToString(wantK8[:]))
	k3, src3, _, err := ResolveZ8AuthAppend(enc, body, AuthOptions{})
	if err != nil || k3 != wantK8 || src3 != "env:"+EnvZ8AuthAppend {
		t.Fatalf("ResolveZ8AuthAppend(env): src=%q err=%v", src3, err)
	}
}

func TestPatchUpgradeRevertAndVerifySynthetic(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(EnvZ8AuthAppend, "")
	t.Setenv(EnvZ8AuthConfig, "")

	layout, key, wantK8, stockRaw, stub := makeSyntheticZ8Fixture(t)
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "key.json")
	if err := SaveKeyFile(keyPath, key, nil, "2026-12-18T00:00:00Z"); err != nil {
		t.Fatalf("SaveKeyFile: %v", err)
	}

	// 1. Check stock package (in-memory BYOK derivation).
	chk, err := checkZ8WithLayout(layout, stockRaw, stub, "", keyPath, AuthOptions{})
	if err != nil {
		t.Fatalf("checkZ8WithLayout(stock): %v", err)
	}
	if chk.EG.State != "stock-ready" || chk.EG.RuntimeIdentity != "03.12.00" || chk.AuthSource != "derived:byok-in-memory" {
		t.Fatalf("unexpected stock check: %+v", chk)
	}

	// 2. Patch with --version 03.13 (default tag m0).
	patchedRaw, pRep, err := patchOrRevertZ8WithLayout(layout, stockRaw, Z8PatchOptions{
		Version: "03.13",
		Stub:    stub,
		KeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("patch 03.13 failed: %v", err)
	}
	if pRep.Mode != "patch" || pRep.OutputIdentity != "03.13.m0" || pRep.OutputModuleName != "eg2070_0313m0.bi" {
		t.Fatalf("unexpected patch report: %+v", pRep)
	}
	if !pRep.Verify.UntouchedModulesOK || len(pRep.Verify.UntouchedModules) != 4 || pRep.Verify.UnexpectedEGDiffs != 0 {
		t.Fatalf("unexpected verify summary: %+v", pRep.Verify)
	}

	// 3. Independent verify against stock baseline.
	vRep, err := verifyZ8WithLayout(layout, patchedRaw, stockRaw, stub, "", keyPath, AuthOptions{})
	if err != nil {
		t.Fatalf("verifyZ8WithLayout(patched vs stock): %v", err)
	}
	if vRep.EG.State != "already-patched" || vRep.EG.PublicVersion != "03.13" || vRep.UnexpectedEGDiffs != 0 {
		t.Fatalf("unexpected verify report: %+v", vRep)
	}

	// 4. Patch keeping version (--keep-version without --tag keeps 03.12.00 / eg2070_031200.bi).
	keepRaw, kRep, err := patchOrRevertZ8WithLayout(layout, stockRaw, Z8PatchOptions{
		KeepVersion: true,
		Stub:        stub,
		KeyPath:     keyPath,
	})
	if err != nil {
		t.Fatalf("patch --keep-version failed: %v", err)
	}
	if kRep.OutputIdentity != "03.12.00" || kRep.OutputModuleName != "eg2070_031200.bi" {
		t.Fatalf("unexpected keep-version report: %+v", kRep)
	}
	// Version windows must have 0 changed bytes under --keep-version.
	for _, w := range kRep.Verify.EGWindows {
		if (w.Name == "public_version_words" || w.Name == "runtime_identity" || w.Name == "trailer_identity") && w.ChangedBytes != 0 {
			t.Fatalf("--keep-version modified %s (%d B)", w.Name, w.ChangedBytes)
		}
	}
	_ = keepRaw

	// 5. Patch --keep-version --tag m0 -> 03.12.m0 / eg2070_0312m0.bi.
	_, ktRep, err := patchOrRevertZ8WithLayout(layout, stockRaw, Z8PatchOptions{
		KeepVersion: true,
		Tag:         "m0",
		Stub:        stub,
		KeyPath:     keyPath,
	})
	if err != nil || ktRep.OutputIdentity != "03.12.m0" || ktRep.OutputModuleName != "eg2070_0312m0.bi" {
		t.Fatalf("patch --keep-version --tag m0: rep=%+v err=%v", ktRep, err)
	}

	// 6. Patching already-patched without --upgrade must fail; with --upgrade succeeds.
	stub2 := append([]byte(nil), stub...)
	stub2[0] ^= 0x01
	if _, _, err := patchOrRevertZ8WithLayout(layout, patchedRaw, Z8PatchOptions{
		Version: "03.14",
		Stub:    stub2,
		KeyPath: keyPath,
	}); !errors.Is(err, ErrPatchRejected) {
		t.Fatalf("expected ErrPatchRejected without --upgrade, got %v", err)
	}
	upgradedRaw, uRep, err := patchOrRevertZ8WithLayout(layout, patchedRaw, Z8PatchOptions{
		Version: "03.14",
		Stub:    stub2,
		Upgrade: true,
		KeyPath: keyPath,
	})
	if err != nil || uRep.Mode != "upgrade" || uRep.OutputIdentity != "03.14.m0" {
		t.Fatalf("upgrade failed: rep=%+v err=%v", uRep, err)
	}

	// 7. Revert from patched back to stock (no --version) -> BYTE-FOR-BYTE IDENTICAL to original stockRaw!
	restoredRaw, rRep, err := patchOrRevertZ8WithLayout(layout, upgradedRaw, Z8PatchOptions{
		Revert:  true,
		KeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("revert to stock failed: %v", err)
	}
	if rRep.OutputIdentity != "03.12.00" || rRep.OutputModuleName != "eg2070_031200.bi" {
		t.Fatalf("unexpected revert report: %+v", rRep)
	}
	if !bytes.Equal(restoredRaw, stockRaw) {
		t.Fatalf("revert(patch(stock)) did not reproduce stockRaw byte-for-byte!")
	}

	// 8. Revert with --version 03.14 --tag s0 (standard camera menu stock flash).
	revBumpRaw, rbRep, err := patchOrRevertZ8WithLayout(layout, stockRaw, Z8PatchOptions{
		Revert:  true,
		Version: "03.14",
		Tag:     "s0",
		KeyPath: keyPath,
	})
	if err != nil || rbRep.OutputIdentity != "03.14.s0" || rbRep.OutputModuleName != "eg2070_0314s0.bi" {
		t.Fatalf("revert --version 03.14 --tag s0 failed: rep=%+v err=%v", rbRep, err)
	}
	if rbRep.Verify.EG.State != "stock-ready" || rbRep.Verify.EG.Cave0NonZero != 0 {
		t.Fatalf("expected stock-ready after revert bump, got %+v", rbRep.Verify.EG)
	}

	// 9. Negative verification tests: tamper untouched module & tamper outside allowed EG windows.
	tamperAndReSign := func(mutate func(body []byte, mods []ModuleEntry)) []byte {
		pl, err := DecryptLegacy(patchedRaw, key)
		if err != nil {
			t.Fatalf("decrypt for tamper: %v", err)
		}
		b := append([]byte(nil), pl[headerSize:]...)
		ms, err := ParseAndValidateBody(b)
		if err != nil {
			t.Fatalf("parse for tamper: %v", err)
		}
		mutate(b, ms)
		// Recompute module CRCs, body CRC, and outer SHA-1 so ONLY diff accounting catches it!
		for _, m := range ms {
			sl := b[m.Offset : m.Offset+m.Length]
			crc := sappimg.CRC16XMODEM(sl[:len(sl)-2])
			binary.BigEndian.PutUint16(sl[len(sl)-2:], crc)
		}
		bcrc := sappimg.CRC16XMODEM(b[:len(b)-trailerSize])
		binary.BigEndian.PutUint16(b[len(b)-trailerSize:len(b)-trailerSize+2], bcrc)
		outP := make([]byte, len(pl))
		dg := ComputeOuterSHA1(b, wantK8)
		copy(outP[0:sha1.Size], dg[:])
		copy(outP[sha1.Size:headerSize], pl[sha1.Size:headerSize])
		copy(outP[headerSize:], b)
		encT, err := EncryptLegacy(outP, key)
		if err != nil {
			t.Fatalf("encrypt tamper: %v", err)
		}
		return encT
	}

	// 9a. 1-byte tamper in untouched module 0 (ex2070) must be hard-rejected by BOTH
	// strict input whitelist (before patching) AND independent verification!
	badModRaw := tamperAndReSign(func(b []byte, ms []ModuleEntry) {
		b[ms[0].Offset+16] ^= 0x01
	})
	if _, _, err := patchOrRevertZ8WithLayout(layout, badModRaw, Z8PatchOptions{
		Version: "03.15",
		Stub:    stub,
		Upgrade: true,
		KeyPath: keyPath,
	}); !errors.Is(err, ErrPatchRejected) || !strings.Contains(err.Error(), "SHA-256 whitelist mismatch") {
		t.Fatalf("expected whitelist ErrPatchRejected on tampered untouched module input, got %v", err)
	}
	if _, err := verifyZ8WithLayout(layout, badModRaw, stockRaw, stub, "", keyPath, AuthOptions{}); !errors.Is(err, ErrPatchRejected) {
		t.Fatalf("expected ErrPatchRejected on untouched module tamper, got %v", err)
	}

	// 9b. 1-byte tamper in EG outside allowed 6 windows (simulating third-party patched firmware
	// or Cave #0 overflow at Cave0Off+Cave0Limit) must be hard-rejected by canonical EG SHA-256 whitelist!
	badEGRaw := tamperAndReSign(func(b []byte, ms []ModuleEntry) {
		b[ms[layout.EGIndex].Offset+0x10] ^= 0x80
	})
	if _, _, err := patchOrRevertZ8WithLayout(layout, badEGRaw, Z8PatchOptions{
		Version: "03.15",
		Stub:    stub,
		Upgrade: true,
		KeyPath: keyPath,
	}); !errors.Is(err, ErrPatchRejected) || !strings.Contains(err.Error(), "canonical normalized EG SHA-256 whitelist mismatch") {
		t.Fatalf("expected canonical EG whitelist rejection on third-party patched input, got %v", err)
	}
	if _, err := verifyZ8WithLayout(layout, badEGRaw, nil, stub, "", keyPath, AuthOptions{}); !errors.Is(err, ErrPatchRejected) {
		t.Fatalf("expected standalone verify to reject tampered EG via canonical SHA-256 whitelist, got %v", err)
	}

	// 9b2. 1-byte Cave #0 overflow immediately past [Cave0Off..Cave0Off+Cave0Limit) must be rejected!
	overflowRaw := tamperAndReSign(func(b []byte, ms []ModuleEntry) {
		b[ms[layout.EGIndex].Offset+uint32(layout.Cave0Off+layout.Cave0Limit)] ^= 0x01
	})
	if _, _, err := patchOrRevertZ8WithLayout(layout, overflowRaw, Z8PatchOptions{
		Version: "03.15",
		Stub:    stub,
		Upgrade: true,
		KeyPath: keyPath,
	}); !errors.Is(err, ErrPatchRejected) || !strings.Contains(err.Error(), "canonical normalized EG SHA-256 whitelist mismatch") {
		t.Fatalf("expected canonical EG whitelist rejection on Cave #0 overflow, got %v", err)
	}

	// 9b3. Wrong outer header context raw[20:32] must be rejected by whitelist!
	badCtxRaw := append([]byte(nil), stockRaw...)
	badCtxRaw[25] ^= 0x01
	if _, _, err := patchOrRevertZ8WithLayout(layout, badCtxRaw, Z8PatchOptions{
		Version: "03.13",
		Stub:    stub,
		KeyPath: keyPath,
	}); !errors.Is(err, ErrPatchRejected) || !strings.Contains(err.Error(), "outer header context raw[20:32] whitelist mismatch") {
		t.Fatalf("expected outer context whitelist rejection, got %v", err)
	}

	// 9c. Outer SHA-1 tamper must return ErrAuthFailed.
	badSHARaw := append([]byte(nil), revBumpRaw...)
	badSHARaw[0] ^= 0xFF
	if _, err := verifyZ8WithLayout(layout, badSHARaw, stockRaw, nil, "", keyPath, AuthOptions{}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on outer SHA-1 tamper, got %v", err)
	}

	// 9d. Bad stub alignment or oversized stub rejected.
	if _, _, err := patchOrRevertZ8WithLayout(layout, stockRaw, Z8PatchOptions{
		Version: "03.13",
		Stub:    make([]byte, 3),
		KeyPath: keyPath,
	}); !errors.Is(err, ErrPatchRejected) {
		t.Fatalf("expected ErrPatchRejected on unaligned stub, got %v", err)
	}
	if _, _, err := patchOrRevertZ8WithLayout(layout, stockRaw, Z8PatchOptions{
		Version: "03.13",
		Stub:    make([]byte, layout.Cave0Limit+4),
		KeyPath: keyPath,
	}); !errors.Is(err, ErrPatchRejected) {
		t.Fatalf("expected ErrPatchRejected on oversized stub, got %v", err)
	}
}
