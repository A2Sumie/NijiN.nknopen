// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nknopen/internal/fwunpack"
	"nknopen/internal/sappimg"
)

func makeSyntheticPatchBinKey() fwunpack.KeyTables {
	var k fwunpack.KeyTables
	for i := 0; i < 256; i++ {
		k.T1[i] = byte((i*17 + 0x31) & 0xFF)
		k.T2[i] = byte((i*29 + 0x67) & 0xFF)
		k.T3[i] = byte((i*43 + 0x9B) & 0xFF)
	}
	k.Source = "synthetic-test"
	return k
}

func makeSyntheticPatchBinFixture(t *testing.T) (fwunpack.Z8PackageLayout, int, int, fwunpack.KeyTables, [8]byte, []byte, []byte, *StubManifest) {
	t.Helper()
	key := makeSyntheticPatchBinKey()

	seed := [8]byte{0x21, 0x43, 0x65, 0x87, 0xA9, 0xCB, 0xED, 0x0F}
	var k8 [8]byte
	const (
		synA = uint32(0x37)
		synB = uint32(0x41)
		synM = uint32(0x260)
	)
	for i := uint32(0); i < 8; i++ {
		ks := byte(synB + synA*((i+1)*synM+i*(i+1)/2))
		k8[i] = seed[i] ^ ks
	}

	const (
		egRawLen   = 32768
		egCRCLen   = egRawLen + 2
		cave0Off   = 0x0400
		cave0Lim   = 0x1000
		canaryOff  = 0x2000
		canarySize = 0x1000
		hookOff    = 0x3800
		pubVerOff  = 0x3A00
		rtIDOff    = 0x3C00
		ivOff      = 0x4000
	)

	egPay := make([]byte, egRawLen)
	for i := range egPay {
		egPay[i] = byte((i*37 + 13) & 0xFF)
	}
	clear(egPay[cave0Off : cave0Off+cave0Lim])
	clear(egPay[canaryOff : canaryOff+canarySize])
	binary.LittleEndian.PutUint32(egPay[hookOff-4:hookOff], Z8V312GuardPrevOp)
	binary.LittleEndian.PutUint32(egPay[hookOff:hookOff+4], Z8V312HookStockOp)
	binary.LittleEndian.PutUint32(egPay[hookOff+4:hookOff+8], Z8V312GuardNextOp)

	pubWords, err := fwunpack.EncodePublicVersionWords("03.12")
	if err != nil {
		t.Fatalf("EncodePublicVersionWords: %v", err)
	}
	copy(egPay[pubVerOff:pubVerOff+12], pubWords[:])
	copy(egPay[rtIDOff:rtIDOff+8], "03.12.00")
	copy(egPay[egCRCLen-fwunpack.Z8V312TrailerBackOff:egCRCLen-3], "03.12.00")

	var iv [8]byte
	binary.LittleEndian.PutUint32(iv[0:4], 0x67452301)
	binary.LittleEndian.PutUint32(iv[4:8], 0xEFCDAB89)
	copy(egPay[ivOff-24:ivOff-24+8], seed[:])
	copy(egPay[ivOff:ivOff+8], iv[:])

	modOrder := []string{
		"ex2070_030000.bi",
		"_tpj01_0210.bin",
		"eg2070_031200.bi",
		"vr2070_010100.bi",
		"li2070_031200.bi",
	}
	modPay := [][]byte{
		bytes.Repeat([]byte{0xA5}, 512),
		bytes.Repeat([]byte{0x5A}, 256),
		egPay,
		bytes.Repeat([]byte{0x3C}, 384),
		append([]byte("NISI"), bytes.Repeat([]byte{0x11}, 508)...),
	}

	dirSz := 32 + 16 + len(modOrder)*32
	totalBody := dirSz
	for _, p := range modPay {
		totalBody += len(p) + 2
	}
	totalBody += z8BinTrailerSize

	body := make([]byte, totalBody)
	copy(body[:32], bytes.Repeat([]byte{' '}, 32))
	binary.BigEndian.PutUint32(body[32:36], uint32(len(modOrder)))
	binary.BigEndian.PutUint32(body[36:40], uint32(dirSz))

	curOff := uint32(dirSz)
	specs := make([]fwunpack.Z8ModuleSpec, len(modOrder))
	for i, name := range modOrder {
		entOff := 48 + i*32
		copy(body[entOff:entOff+16], name)
		modLen := uint32(len(modPay[i]) + 2)
		binary.BigEndian.PutUint32(body[entOff+16:entOff+20], curOff)
		binary.BigEndian.PutUint32(body[entOff+20:entOff+24], modLen)

		copy(body[curOff:curOff+uint32(len(modPay[i]))], modPay[i])
		crc := sappimg.CRC16XMODEM(modPay[i])
		binary.BigEndian.PutUint16(body[curOff+uint32(len(modPay[i])):curOff+modLen], crc)

		modSlice := body[curOff : curOff+modLen]
		specName := name
		specSHA := ""
		if i == 2 {
			specName = ""
		} else {
			sum := sha256.Sum256(modSlice)
			specSHA = hex.EncodeToString(sum[:])
		}
		specs[i] = fwunpack.Z8ModuleSpec{Name: specName, Offset: curOff, Length: modLen, SHA256: specSHA}
		curOff += modLen
	}

	bodyCRC := sappimg.CRC16XMODEM(body[:len(body)-z8BinTrailerSize])
	binary.BigEndian.PutUint16(body[len(body)-z8BinTrailerSize:len(body)-z8BinTrailerSize+2], bodyCRC)

	plain := make([]byte, z8BinHeaderSize+len(body))
	copy(plain[20:32], []byte("Z8_SYNTH_CTX"))
	digest := fwunpack.ComputeOuterSHA1(body, k8)
	copy(plain[0:sha1.Size], digest[:])
	copy(plain[z8BinHeaderSize:], body)

	enc, err := fwunpack.EncryptLegacy(plain, key)
	if err != nil {
		t.Fatalf("EncryptLegacy: %v", err)
	}

	layout := fwunpack.Z8PackageLayout{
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
	egWithCRC := body[specs[2].Offset : specs[2].Offset+specs[2].Length]
	canonSHA, err := fwunpack.ComputeCanonicalEGSHA256(layout, egWithCRC)
	if err != nil {
		t.Fatalf("ComputeCanonicalEGSHA256: %v", err)
	}
	layout.CanonicalEGSHA256 = canonSHA

	// Synthetic 128 B stub containing ARMv8 FEAT_CRC32 opcodes (crc32b, crc32h, crc32w, crc32x).
	stub := make([]byte, 128)
	binary.LittleEndian.PutUint32(stub[0:4], 0x1AC14000)  // crc32b w0, w0, w1
	binary.LittleEndian.PutUint32(stub[4:8], 0x1AC14400)  // crc32h w0, w0, w1
	binary.LittleEndian.PutUint32(stub[8:12], 0x1AC14800) // crc32w w0, w0, w1
	binary.LittleEndian.PutUint32(stub[12:16], 0x9AC14C00) // crc32x w0, w0, x1
	for i := 16; i < len(stub); i += 4 {
		binary.LittleEndian.PutUint32(stub[i:i+4], 0xD503201F) // NOP
	}

	manifestText := fmt.Sprintf(
		"NKNSTUB=1\nMODEL=Z8\nFW_VER=Ver.03.12.00\nSTUB_FILE=ML_STUB.BIN\nSTUB_SIZE=%d\nSTUB_CRC32=0x%08x\n"+
			"CAVE_OFF=0x00196000\nCANARY_OFF=0x001C0000\nHOOK_OFF=0x00D6AFB8\nHOOK_STOCK=0x97D06B72\n"+
			"HOOK_PATCH=0x97D0AC12\nGUARD_PREV=0x941066CC\nGUARD_NEXT=0xA9417BF3\n",
		len(stub), crc32.ChecksumIEEE(stub),
	)
	manifest, err := ParseStubManifest([]byte(manifestText))
	if err != nil {
		t.Fatalf("ParseStubManifest: %v", err)
	}

	return layout, canaryOff, canarySize, key, k8, enc, stub, manifest
}

func TestStubManifestParseValidateAndResolve(t *testing.T) {
	stub := make([]byte, 64)
	binary.LittleEndian.PutUint32(stub[0:4], 0x1AC14800) // crc32w
	binary.LittleEndian.PutUint32(stub[4:8], 0xD65F03C0) // ret
	crc := crc32.ChecksumIEEE(stub)

	raw := fmt.Sprintf(
		"# comment line\nNKNSTUB=1\nMODEL=Z8\nFW_VER=Ver.03.12.00\nSTUB_FILE=ML_STUB.BIN\n"+
			"STUB_SIZE=%d\nSTUB_CRC32=0x%08x\nCAVE_OFF=0x00196000\nCANARY_OFF=0x001C0000\n"+
			"HOOK_OFF=0x00D6AFB8\nHOOK_STOCK=0x97D06B72\nHOOK_PATCH=0x97D0AC12\n"+
			"GUARD_PREV=0x941066CC\nGUARD_NEXT=0xA9417BF3\n",
		len(stub), crc,
	)
	m, err := ParseStubManifest([]byte(raw))
	if err != nil {
		t.Fatalf("ParseStubManifest valid: %v", err)
	}
	if err := ValidateStubManifest(m, stub); err != nil {
		t.Fatalf("ValidateStubManifest valid stub: %v", err)
	}

	// CRC mismatch rejected
	badStub := append([]byte(nil), stub...)
	badStub[0] ^= 0xFF
	if err := ValidateStubManifest(m, badStub); !errors.Is(err, ErrStubManifest) {
		t.Fatalf("expected ErrStubManifest on CRC mismatch, got %v", err)
	}

	// Size mismatch rejected
	if err := ValidateStubManifest(m, stub[:60]); !errors.Is(err, ErrStubManifest) {
		t.Fatalf("expected ErrStubManifest on size mismatch, got %v", err)
	}

	// Wrong model / FW / hook / guard rejected
	for _, repl := range [][2]string{
		{"MODEL=Z8", "MODEL=Z9"},
		{"FW_VER=Ver.03.12.00", "FW_VER=Ver.03.11.00"},
		{"HOOK_PATCH=0x97D0AC12", "HOOK_PATCH=0x97D0AC13"},
		{"GUARD_PREV=0x941066CC", "GUARD_PREV=0xD503201F"},
		{"STUB_SIZE=64", "STUB_SIZE=63"},
		{"STUB_SIZE=64", "STUB_SIZE=4100"},
	} {
		mut := strings.Replace(raw, repl[0], repl[1], 1)
		if _, err := ParseStubManifest([]byte(mut)); !errors.Is(err, ErrStubManifest) {
			t.Fatalf("expected ErrStubManifest for %s -> %s, got %v", repl[0], repl[1], err)
		}
	}

	// ResolveStubFromManifest finds lowercase ml_stub.bin beside ml_stub.txt
	dir := t.TempDir()
	mPath := filepath.Join(dir, "ml_stub.txt")
	sPath := filepath.Join(dir, "ml_stub.bin")
	if err := os.WriteFile(mPath, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sPath, stub, 0o644); err != nil {
		t.Fatal(err)
	}
	loadedM, err := LoadStubManifest(mPath)
	if err != nil {
		t.Fatalf("LoadStubManifest: %v", err)
	}
	resolvedPath, resolvedBytes, err := ResolveStubFromManifest(mPath, loadedM)
	if err != nil || !bytes.Equal(resolvedBytes, stub) || filepath.Base(resolvedPath) == "" {
		t.Fatalf("ResolveStubFromManifest: path=%q err=%v", resolvedPath, err)
	}
}

func TestCountARM64CRC32Insns(t *testing.T) {
	blob := make([]byte, 20)
	binary.LittleEndian.PutUint32(blob[0:4], 0x1AC24001)   // crc32b
	binary.LittleEndian.PutUint32(blob[4:8], 0x1AC24401)   // crc32h
	binary.LittleEndian.PutUint32(blob[8:12], 0x1AC24801)  // crc32w
	binary.LittleEndian.PutUint32(blob[12:16], 0x9AC24C01) // crc32x
	binary.LittleEndian.PutUint32(blob[16:20], 0xD503201F) // nop
	got := CountARM64CRC32Insns(blob)
	if got["crc32b"] != 1 || got["crc32h"] != 1 || got["crc32w"] != 1 || got["crc32x"] != 1 || len(got) != 4 {
		t.Fatalf("CountARM64CRC32Insns = %v, want 1 each of b/h/w/x", got)
	}
}

func TestInspectPatchUpgradeRevertAndNegativeRejections(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(fwunpack.EnvZ8AuthAppend, "")
	t.Setenv(fwunpack.EnvZ8AuthConfig, "")

	layout, canaryOff, canarySize, key, k8, stockRaw, stub, manifest := makeSyntheticPatchBinFixture(t)
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "key.json")
	if err := fwunpack.SaveKeyFile(keyPath, key, nil, "2026-12-19T00:00:00Z"); err != nil {
		t.Fatalf("SaveKeyFile: %v", err)
	}

	// 1. Deep inspect stock package.
	rep, err := InspectZ8BinWithLayout(layout, stockRaw, Z8InspectBinOptions{
		FirmwarePath: "Z_8_0312.bin",
		KeyPath:      keyPath,
		Stub:         stub,
		Manifest:     manifest,
		CanaryOff:    canaryOff,
		CanarySize:   canarySize,
	})
	if err != nil {
		t.Fatalf("InspectZ8BinWithLayout(stock): %v", err)
	}
	if !rep.OuterSHA1OK || !rep.BodyCRC16OK || !rep.AllModuleCRCsOK || !rep.WhitelistOK || rep.ModuleCount != 5 {
		t.Fatalf("unexpected stock inspect flags: %+v", rep)
	}
	if rep.EG.State != "stock-ready" || !rep.EG.GuardPrevOK || !rep.EG.GuardNextOK || !rep.EG.CanaryOK || rep.EG.Cave0NonZero != 0 {
		t.Fatalf("unexpected stock EG inspect: %+v", rep.EG)
	}
	var outBuf bytes.Buffer
	PrintZ8BinInspectReport(&outBuf, rep)
	if !strings.Contains(outBuf.String(), "INSPECT OK") || !strings.Contains(outBuf.String(), "EG Guards") {
		t.Fatalf("PrintZ8BinInspectReport missing expected lines:\n%s", outBuf.String())
	}

	// 2. Patch with manifest + stub -> verify FEAT_CRC32 count, guards, canary, identity.
	patchedRaw, pRep, err := PatchZ8BinWithLayout(layout, stockRaw, Z8PatchBinOptions{
		Z8PatchOptions: fwunpack.Z8PatchOptions{
			Version: "03.13",
			Stub:    stub,
			KeyPath: keyPath,
		},
		Manifest:     manifest,
		ManifestPath: "ml_stub.txt",
		CanaryOff:    canaryOff,
		CanarySize:   canarySize,
	})
	if err != nil {
		t.Fatalf("PatchZ8BinWithLayout: %v", err)
	}
	if pRep.Mode != "patch" || pRep.OutputIdentity != "03.13.m0" || !pRep.ManifestVerified || !pRep.GuardsOK || !pRep.CanaryOK {
		t.Fatalf("unexpected patch report: %+v", pRep)
	}
	if pRep.StubCRC32Insns["crc32w"] != 1 || pRep.StubCRC32Insns["crc32x"] != 1 {
		t.Fatalf("expected FEAT_CRC32 op counts in patch report, got %v", pRep.StubCRC32Insns)
	}

	// 3. Inspect patched package WITHOUT --stub, using only --manifest -> detects already-patched!
	patchedInsp, err := InspectZ8BinWithLayout(layout, patchedRaw, Z8InspectBinOptions{
		KeyPath:    keyPath,
		Manifest:   manifest,
		CanaryOff:  canaryOff,
		CanarySize: canarySize,
	})
	if err != nil {
		t.Fatalf("InspectZ8BinWithLayout(patched): %v", err)
	}
	if patchedInsp.EG.State != "already-patched" || patchedInsp.EG.Cave0UsedBytes != len(stub) || patchedInsp.EG.Cave0CRC32Insns["crc32b"] != 1 {
		t.Fatalf("unexpected patched inspect: %+v", patchedInsp.EG)
	}

	// 4. Revert back to 100% byte-identical stockRaw!
	revRaw, rRep, err := PatchZ8BinWithLayout(layout, patchedRaw, Z8PatchBinOptions{
		Z8PatchOptions: fwunpack.Z8PatchOptions{
			Revert:  true,
			KeyPath: keyPath,
		},
		CanaryOff:  canaryOff,
		CanarySize: canarySize,
	})
	if err != nil {
		t.Fatalf("PatchZ8BinWithLayout(revert): %v", err)
	}
	if rRep.Mode != "revert" || rRep.OutputIdentity != "03.12.00" || !bytes.Equal(revRaw, stockRaw) {
		t.Fatalf("revert failed to restore byte-identical stock image")
	}

	// 5. Negative rejections: helper that tampers inside body and re-CRCs + re-SHA1s so ONLY whitelist/guards catch it.
	tamperReSign := func(base []byte, mutate func(body []byte, mods []fwunpack.ModuleEntry)) []byte {
		pl, err := fwunpack.DecryptLegacy(base, key)
		if err != nil {
			t.Fatal(err)
		}
		b := append([]byte(nil), pl[z8BinHeaderSize:]...)
		ms, err := fwunpack.ParseAndValidateBody(b)
		if err != nil {
			t.Fatal(err)
		}
		mutate(b, ms)
		for _, m := range ms {
			sl := b[m.Offset : m.Offset+m.Length]
			c := sappimg.CRC16XMODEM(sl[:len(sl)-2])
			binary.BigEndian.PutUint16(sl[len(sl)-2:], c)
		}
		bc := sappimg.CRC16XMODEM(b[:len(b)-z8BinTrailerSize])
		binary.BigEndian.PutUint16(b[len(b)-z8BinTrailerSize:len(b)-z8BinTrailerSize+2], bc)
		outP := make([]byte, len(pl))
		dg := fwunpack.ComputeOuterSHA1(b, k8)
		copy(outP[0:sha1.Size], dg[:])
		copy(outP[sha1.Size:z8BinHeaderSize], pl[sha1.Size:z8BinHeaderSize])
		copy(outP[z8BinHeaderSize:], b)
		encT, err := fwunpack.EncryptLegacy(outP, key)
		if err != nil {
			t.Fatal(err)
		}
		return encT
	}

	// 5a. Untouched module 0 flip -> rejected by SHA-256 whitelist.
	badMod := tamperReSign(stockRaw, func(b []byte, ms []fwunpack.ModuleEntry) {
		b[ms[0].Offset+32] ^= 0x01
	})
	if _, err := InspectZ8BinWithLayout(layout, badMod, Z8InspectBinOptions{KeyPath: keyPath, CanaryOff: canaryOff, CanarySize: canarySize}); !errors.Is(err, fwunpack.ErrPatchRejected) {
		t.Fatalf("expected ErrPatchRejected on tampered module 0, got %v", err)
	}

	// 5b. Non-zero canary byte (even with canonical SHA disabled) -> rejected by ErrBinGuard!
	noCanonLayout := layout
	noCanonLayout.CanonicalEGSHA256 = ""
	badCanary := tamperReSign(stockRaw, func(b []byte, ms []fwunpack.ModuleEntry) {
		b[ms[layout.EGIndex].Offset+uint32(canaryOff)+16] = 0x42
	})
	if _, err := InspectZ8BinWithLayout(noCanonLayout, badCanary, Z8InspectBinOptions{KeyPath: keyPath, CanaryOff: canaryOff, CanarySize: canarySize}); !errors.Is(err, ErrBinGuard) {
		t.Fatalf("expected ErrBinGuard on non-zero canary page, got %v", err)
	}

	// 5c. Corrupted GUARD_PREV (even with canonical SHA disabled) -> rejected by ErrBinGuard!
	badGuard := tamperReSign(stockRaw, func(b []byte, ms []fwunpack.ModuleEntry) {
		b[ms[layout.EGIndex].Offset+uint32(layout.HookOff-4)] ^= 0x01
	})
	if _, err := InspectZ8BinWithLayout(noCanonLayout, badGuard, Z8InspectBinOptions{KeyPath: keyPath, CanaryOff: canaryOff, CanarySize: canarySize}); !errors.Is(err, ErrBinGuard) {
		t.Fatalf("expected ErrBinGuard on bad GUARD_PREV, got %v", err)
	}

	// 5d. Truncated package -> rejected loudly.
	if _, err := InspectZ8BinWithLayout(layout, stockRaw[:len(stockRaw)-128], Z8InspectBinOptions{KeyPath: keyPath}); !errors.Is(err, fwunpack.ErrPatchRejected) {
		t.Fatalf("expected ErrPatchRejected on truncated package, got %v", err)
	}
}

func TestRealDistStubManifestParityIfPresent(t *testing.T) {
	mPath := filepath.Join("..", "..", "dist", "nknmod", "ml_stub.txt")
	if _, err := os.Stat(mPath); err != nil {
		t.Skipf("dist/nknmod/ml_stub.txt not present: %v", err)
	}
	m, err := LoadStubManifest(mPath)
	if err != nil {
		t.Fatalf("LoadStubManifest(%s): %v", mPath, err)
	}
	sPath, stub, err := ResolveStubFromManifest(mPath, m)
	if err != nil {
		t.Fatalf("ResolveStubFromManifest(%s): %v", mPath, err)
	}
	ops := CountARM64CRC32Insns(stub)
	totalOps := 0
	for _, n := range ops {
		totalOps += n
	}
	if totalOps < 4 {
		t.Fatalf("%s missing expected ARMv8 FEAT_CRC32 instructions: %v", sPath, ops)
	}
}
