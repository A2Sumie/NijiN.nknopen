// SPDX-License-Identifier: Apache-2.0
package fwunpack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"nknopen/internal/sappimg"
)

// buildSyntheticLegacyPackage builds a valid legacy Nikon container encrypted
// with key, using strictly synthetic data (zero real firmware bytes).
func buildSyntheticLegacyPackage(t *testing.T, key KeyTables, mods map[string][]byte, modOrder []string) []byte {
	t.Helper()
	count := uint32(len(modOrder))
	dirSize := uint32(48 + 32*count)

	var body bytes.Buffer
	body.Write(bytes.Repeat([]byte{' '}, 32))

	var dirHdr [16]byte
	binary.BigEndian.PutUint32(dirHdr[0:4], count)
	binary.BigEndian.PutUint32(dirHdr[4:8], dirSize)
	body.Write(dirHdr[:])

	curOff := dirSize
	type packedMod struct {
		name  string
		start uint32
		raw   []byte
	}
	packed := make([]packedMod, 0, len(modOrder))
	for _, name := range modOrder {
		payload := mods[name]
		crc := sappimg.CRC16XMODEM(payload)
		buf := make([]byte, len(payload)+2)
		copy(buf, payload)
		binary.BigEndian.PutUint16(buf[len(payload):], crc)

		var ent [32]byte
		copy(ent[0:16], name)
		binary.BigEndian.PutUint32(ent[16:20], curOff)
		binary.BigEndian.PutUint32(ent[20:24], uint32(len(buf)))
		body.Write(ent[:])

		packed = append(packed, packedMod{name: name, start: curOff, raw: buf})
		curOff += uint32(len(buf))
	}
	for _, pm := range packed {
		body.Write(pm.raw)
	}

	pkgCRC := sappimg.CRC16XMODEM(body.Bytes())
	var trailer [16]byte
	binary.BigEndian.PutUint16(trailer[0:2], pkgCRC)
	body.Write(trailer[:])

	plain := make([]byte, 32+body.Len())
	copy(plain[32:], body.Bytes())

	// XOR encrypt body[0x20:] with key (involution).
	enc, err := DecryptLegacy(plain, key)
	if err != nil {
		t.Fatalf("encrypt synthetic package: %v", err)
	}
	return enc
}

func makeSyntheticKey() KeyTables {
	var k KeyTables
	for i := 0; i < 256; i++ {
		k.T1[i] = byte((i*37 + 19) & 0xFF)
		k.T2[i] = byte((i*73 + 11) & 0xFF)
		k.T3[i] = byte((i*131 + 5) & 0xFF)
	}
	// Normalize gauge T2[0]=0, T3[0]=0 so recovered tables compare canonically.
	g := k.T2[0] ^ k.T3[0]
	for i := 0; i < 256; i++ {
		k.T1[i] ^= g
		k.T2[i] ^= k.T2[0]
		k.T3[i] ^= k.T3[0]
	}
	k.T2[0] = 0
	k.T3[0] = 0
	return k
}

func TestDecryptAndResolveEGLI(t *testing.T) {
	tmp := t.TempDir()
	key := makeSyntheticKey()
	keyPath := filepath.Join(tmp, "key.json")
	if err := SaveKeyFile(keyPath, key, nil, "2026-12-10T00:00:00Z"); err != nil {
		t.Fatalf("SaveKeyFile: %v", err)
	}
	loaded, err := LoadKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	if loaded.T1 != key.T1 || loaded.T2 != key.T2 || loaded.T3 != key.T3 {
		t.Fatalf("loaded key mismatch")
	}

	// Build valid synthetic EG (valid AArch64 first word 0x14000010) and LI (NISI + 2048B page).
	egPayload := make([]byte, 4096)
	binary.LittleEndian.PutUint32(egPayload[0:4], 0x14000010) // b +0x40
	liPayload := make([]byte, 2048)
	copy(liPayload[0:4], "NISI")

	enc := buildSyntheticLegacyPackage(t, key, map[string][]byte{
		"ex2070_030000.bi": bytes.Repeat([]byte{0x00}, 1024),
		"eg2070_031200.bi": egPayload,
		"li2070_031200.bi": liPayload,
	}, []string{"ex2070_030000.bi", "eg2070_031200.bi", "li2070_031200.bi"})

	pkgPath := filepath.Join(tmp, "Z_8_0312.bin")
	if err := os.WriteFile(pkgPath, enc, 0o644); err != nil {
		t.Fatalf("write pkg: %v", err)
	}
	if !IsLegacyNikonPackage(enc) {
		t.Fatalf("expected IsLegacyNikonPackage == true")
	}

	// Resolve EG transparently using sibling key.json (no explicit key path).
	egRes, err := ResolveModuleFile(pkgPath, "eg", "")
	if err != nil {
		t.Fatalf("ResolveModuleFile(eg): %v", err)
	}
	if !egRes.Unpacked || egRes.ModuleName != "eg2070_031200.bi" {
		t.Fatalf("unexpected egRes: unpacked=%v mod=%q", egRes.Unpacked, egRes.ModuleName)
	}
	if egRes.CompanionLI == nil || egRes.CompanionLI.Name != "li2070_031200.bi" {
		t.Fatalf("expected CompanionLI to be populated")
	}
	egInfo, err := sappimg.ValidateEG("Z8", egRes.Data)
	if err != nil {
		t.Fatalf("ValidateEG on unpacked EG failed: %v", err)
	}
	if !egInfo.HasCRC16 || egInfo.PayloadSize != len(egPayload) {
		t.Fatalf("unexpected EG info: %+v", egInfo)
	}

	// Resolve LI transparently.
	liRes, err := ResolveModuleFile(pkgPath, "li", keyPath)
	if err != nil {
		t.Fatalf("ResolveModuleFile(li): %v", err)
	}
	liInfo, err := sappimg.ValidateLI(liRes.Data)
	if err != nil {
		t.Fatalf("ValidateLI on unpacked LI failed: %v", err)
	}
	if liInfo.Magic != "NISI" || !liInfo.HasCRC16 || liInfo.LogicalPages != 1 {
		t.Fatalf("unexpected LI info: %+v", liInfo)
	}

	// Tampered CRC must fail cleanly.
	bad := append([]byte(nil), enc...)
	bad[len(bad)-20] ^= 0x01
	badPath := filepath.Join(tmp, "Z_8_bad.bin")
	_ = os.WriteFile(badPath, bad, 0o644)
	if _, err := ResolveModuleFile(badPath, "eg", keyPath); !errors.Is(err, ErrBadContainer) {
		t.Fatalf("expected ErrBadContainer on tampered package, got %v", err)
	}

	// Newer scheme (spaces at 0x260) must return ErrNewerScheme.
	newer := make([]byte, 0x300)
	copy(newer[0x260:0x280], bytes.Repeat([]byte{' '}, 32))
	if DetectPackageKind(newer) != KindNewerNikonPackage {
		t.Fatalf("expected KindNewerNikonPackage")
	}
}

func TestKeySelfCheckRejectsTamper(t *testing.T) {
	tmp := t.TempDir()
	key := makeSyntheticKey()
	p := filepath.Join(tmp, "key.json")
	if err := SaveKeyFile(p, key, nil, "2026-12-10T00:00:00Z"); err != nil {
		t.Fatalf("SaveKeyFile: %v", err)
	}
	raw, _ := os.ReadFile(p)
	// Flip one hex nibble in T1.
	tampered := bytes.Replace(raw, []byte(`"T1": "`), []byte(`"T1": "ff`), 1)
	tampered = bytes.Replace(tampered, []byte(`"T1": "ff`+string(raw[bytes.Index(raw, []byte(`"T1": "`))+7:bytes.Index(raw, []byte(`"T1": "`))+9])), []byte(`"T1": "ff`), 1)
	_ = os.WriteFile(p, tampered, 0o600)
	if _, err := LoadKeyFile(p); !errors.Is(err, ErrBadKeyFile) {
		t.Fatalf("expected ErrBadKeyFile on tampered key.json, got %v", err)
	}
}

func TestExtractKeySyntheticFullCoverage(t *testing.T) {
	tmp := t.TempDir()
	key := makeSyntheticKey()

	// Create one synthetic legacy image > 16 MiB (256 T3 blocks x 256 T2 sectors x 256B = 16 MiB)
	// with zero-filled padding covering all 256 T3 blocks so the 5-stage solver recovers
	// exact (T1, T2, T3) cleanly without any real Nikon firmware!
	bigEG := make([]byte, 16*1024*1024+4096)
	binary.LittleEndian.PutUint32(bigEG[0:4], 0x14000010)
	// Sprinkle non-zero code in first 4 KiB and keep rest mostly 0x00 with some 0xFF padding blocks.
	for i := 4; i < 4096; i++ {
		bigEG[i] = byte((i * 29) & 0xFF)
	}
	for b := 10; b < 20; b++ {
		off := b*65536 + 1024
		for k := 0; k < 2048; k++ {
			bigEG[off+k] = 0xFF
		}
	}

	enc := buildSyntheticLegacyPackage(t, key, map[string][]byte{
		"eg2070_031200.bi": bigEG,
		"li2070_031200.bi": append([]byte("NISI"), make([]byte, 2044)...),
	}, []string{"eg2070_031200.bi", "li2070_031200.bi"})

	pkgPath := filepath.Join(tmp, "Z_8_synth.bin")
	if err := os.WriteFile(pkgPath, enc, 0o644); err != nil {
		t.Fatalf("write synth pkg: %v", err)
	}

	res, err := ExtractKeyFromDir(tmp)
	if err != nil {
		t.Fatalf("ExtractKeyFromDir failed: %v", err)
	}
	if res.ImageCount != 1 || res.ModuleCount != 2 {
		t.Fatalf("unexpected counts: imgs=%d mods=%d", res.ImageCount, res.ModuleCount)
	}
	// Verify recovered key decrypts package identically.
	plain, err := DecryptLegacy(enc, res.Key)
	if err != nil {
		t.Fatalf("DecryptLegacy with recovered key: %v", err)
	}
	mods, err := ParseAndValidateBody(plain[headerSize:])
	if err != nil || len(mods) != 2 {
		t.Fatalf("ParseAndValidateBody with recovered key: err=%v mods=%d", err, len(mods))
	}
	if !bytes.Equal(mods[0].Data[:len(bigEG)], bigEG) {
		t.Fatalf("decrypted EG does not match original synthetic payload")
	}
}
