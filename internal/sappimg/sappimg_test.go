// Package sappimg tests cover the EXPEED 7 model table, SAPP packing/verification,
// CRC-16-XMODEM, and EG/LI image validation rules.
package sappimg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestModelsTableConsistency(t *testing.T) {
	if len(Models) != 7 {
		t.Fatalf("Models count = %d, want 7", len(Models))
	}
	seenDisc := map[uint8]string{}
	for _, m := range Models {
		if prev, dup := seenDisc[m.Disc]; dup {
			t.Fatalf("duplicate discriminator 0x%02x on %s and %s", m.Disc, prev, m.Name)
		}
		seenDisc[m.Disc] = m.Name

		if m.TotalUnits*m.NORUnitSize != m.NORSize {
			t.Errorf("%s: TotalUnits*NORUnitSize = 0x%x, want 0x%x", m.Name, m.TotalUnits*m.NORUnitSize, m.NORSize)
		}
		if m.BootEndOffset() != BootRegionBytes {
			t.Errorf("%s: BootEndOffset = 0x%x, want 0x%x", m.Name, m.BootEndOffset(), BootRegionBytes)
		}
		if m.EGUnitStart != m.BootDangerEnd+1 {
			t.Errorf("%s: EGUnitStart %d != BootDangerEnd+1 %d", m.Name, m.EGUnitStart, m.BootDangerEnd+1)
		}
		if m.TailDangerStart != m.EGUnitEnd+1 {
			t.Errorf("%s: TailDangerStart %d != EGUnitEnd+1 %d", m.Name, m.TailDangerStart, m.EGUnitEnd+1)
		}
		if m.TailDangerEnd != m.TotalUnits-1 {
			t.Errorf("%s: TailDangerEnd %d != TotalUnits-1 %d", m.Name, m.TailDangerEnd, m.TotalUnits-1)
		}
		for u := uint32(0); u < m.TotalUnits; u++ {
			b := m.IsBootDangerUnit(u)
			e := m.IsWritableEGUnit(u)
			tl := m.IsTailDangerUnit(u)
			cnt := 0
			if b {
				cnt++
			}
			if e {
				cnt++
			}
			if tl {
				cnt++
			}
			if cnt != 1 {
				t.Fatalf("%s unit %d matched %d zones (boot=%v eg=%v tail=%v)", m.Name, u, cnt, b, e, tl)
			}
		}
		if got, ok := ModelByName(m.Name); !ok || got.Disc != m.Disc {
			t.Errorf("ModelByName(%q) failed", m.Name)
		}
		if got, ok := ModelByDisc(m.Disc); !ok || got.Name != m.Name {
			t.Errorf("ModelByDisc(0x%02x) failed", m.Disc)
		}
	}

	// Spot-check ZR load addr and Z6III alias normalization.
	if zr, ok := ModelByName("zr"); !ok || zr.LoadAddr != LoadAddrZR || zr.EGEndOffset() != 0x6400000 {
		t.Fatalf("ZR spec unexpected: %+v ok=%v", zr, ok)
	}
	if z6, ok := ModelByName("Z6 III"); !ok || z6.Name != "Z6III" {
		t.Fatalf("Z6 III alias failed: %+v ok=%v", z6, ok)
	}
	if !IsBootDangerUnit("Z8", 0) || !IsBootDangerUnit("Z8", 21) || IsBootDangerUnit("Z8", 22) {
		t.Fatal("Z8 boot danger boundary mismatch")
	}
	if !IsWritableEGUnit("Z8", 22) || !IsWritableEGUnit("Z8", 1431) || IsWritableEGUnit("Z8", 1432) {
		t.Fatal("Z8 writable EG boundary mismatch")
	}
	if !IsTailDangerUnit("Z8", 1432) || !IsTailDangerUnit("Z8", 2047) || IsTailDangerUnit("Z8", 1431) {
		t.Fatal("Z8 tail danger boundary mismatch")
	}
}

func TestPackAndVerifySAPP(t *testing.T) {
	// AArch64 NOP (0xD503201F) repeated.
	body := make([]byte, 256)
	for i := 0; i < len(body); i += 4 {
		binary.LittleEndian.PutUint32(body[i:], 0xD503201F)
	}

	for _, m := range Models {
		img, err := PackSAPP(m.Name, body)
		if err != nil {
			t.Fatalf("PackSAPP(%s): %v", m.Name, err)
		}
		info, err := VerifySAPP(img)
		if err != nil {
			t.Fatalf("VerifySAPP(%s): %v", m.Name, err)
		}
		if info.ModelName != m.Name || info.ModelDisc != m.Disc || info.LoadAddr != m.LoadAddr {
			t.Errorf("%s header mismatch: %+v", m.Name, info)
		}
		if info.BranchInsn != SAPPBranchInsn || info.BodyOffset != SAPPBodyOffset {
			t.Errorf("%s branch mismatch: %+v", m.Name, info)
		}
		if m.Pad4096 {
			if len(img)%4096 != 0 {
				t.Errorf("%s should be 4096-byte aligned, got %d", m.Name, len(img))
			}
			if !info.Aligned4K {
				t.Errorf("%s Aligned4K=false", m.Name)
			}
		} else if len(img) != SAPPBodyOffset+len(body) {
			t.Errorf("%s size=%d want %d", m.Name, len(img), SAPPBodyOffset+len(body))
		}
		if !bytes.Equal(img[SAPPBodyOffset:SAPPBodyOffset+len(body)], body) {
			t.Errorf("%s body bytes corrupted", m.Name)
		}
	}

	// Z9 unaligned image must be rejected.
	z9, err := PackSAPP("Z9", body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySAPP(z9[:SAPPBodyOffset+len(body)]); !errors.Is(err, ErrBadSAPP) {
		t.Errorf("unaligned Z9 should fail with ErrBadSAPP, got %v", err)
	}

	// Corrupt magic, version, branch, load_addr.
	z8, err := PackSAPP("Z8", body)
	if err != nil {
		t.Fatal(err)
	}
	badMagic := append([]byte(nil), z8...)
	badMagic[0x1510] = 'X'
	if _, err := VerifySAPP(badMagic); !errors.Is(err, ErrBadSAPP) {
		t.Errorf("bad magic got %v", err)
	}
	badBranch := append([]byte(nil), z8...)
	binary.LittleEndian.PutUint32(badBranch[0:4], 0xD503201F)
	if _, err := VerifySAPP(badBranch); !errors.Is(err, ErrBadSAPP) {
		t.Errorf("bad branch got %v", err)
	}
	badLoad := append([]byte(nil), z8...)
	binary.LittleEndian.PutUint64(badLoad[0x1500:0x1508], LoadAddrZR)
	if _, err := VerifySAPP(badLoad); !errors.Is(err, ErrBadSAPP) {
		t.Errorf("mismatched load_addr got %v", err)
	}
	if _, err := PackSAPP("UNKNOWN", body); !errors.Is(err, ErrUnknownModel) {
		t.Errorf("unknown model got %v", err)
	}
	if _, err := PackSAPP("Z8", nil); !errors.Is(err, ErrEmptyBody) {
		t.Errorf("empty body got %v", err)
	}
}

func TestCRC16XMODEM(t *testing.T) {
	if got := CRC16XMODEM([]byte("123456789")); got != 0x31C3 {
		t.Fatalf("CRC16XMODEM(123456789) = 0x%04x, want 0x31C3", got)
	}
}

func makeSyntheticEG(size int) []byte {
	buf := make([]byte, size)
	// First word: AArch64 B +0x40 (0x14000010), op0 = (0x14000010>>25)&0xF = 0xA (valid).
	binary.LittleEndian.PutUint32(buf[0:4], 0x14000010)
	for i := 4; i+4 <= len(buf); i += 4 {
		binary.LittleEndian.PutUint32(buf[i:i+4], 0xD503201F)
	}
	return buf
}

func TestValidateEG(t *testing.T) {
	raw := makeSyntheticEG(4096)
	info, err := ValidateEG("Z8", raw)
	if err != nil {
		t.Fatalf("ValidateEG raw: %v", err)
	}
	if info.Kind != "EG" || info.HasCRC16 || info.PayloadSize != 4096 || info.Model != "Z8" {
		t.Fatalf("unexpected raw info: %+v", info)
	}

	// With valid big-endian CRC-16-XMODEM trailer.
	crc := CRC16XMODEM(raw)
	withTrailer := append(append([]byte(nil), raw...), byte(crc>>8), byte(crc))
	info2, err := ValidateEG("Z8", withTrailer)
	if err != nil {
		t.Fatalf("ValidateEG trailer: %v", err)
	}
	if !info2.HasCRC16 || info2.CRC16 != crc || info2.PayloadSize != len(raw) || info2.RawSize != len(raw)+2 {
		t.Fatalf("unexpected trailer info: %+v", info2)
	}
	if info2.PayloadSHA256 != info.RawSHA256 {
		t.Fatal("payload SHA-256 mismatch after trailer strip")
	}

	// Corrupt CRC-16 trailer must fail.
	badTrailer := append([]byte(nil), withTrailer...)
	badTrailer[len(badTrailer)-1] ^= 0xFF
	if _, err := ValidateEG("Z8", badTrailer); !errors.Is(err, ErrCRC16Mismatch) {
		t.Errorf("corrupt trailer got %v, want ErrCRC16Mismatch", err)
	}

	// Real Nikon Z8 sec2 (v3.12 = 81,807,709B with 13B metadata tail + 2B CRC16 = 4N+3).
	oddPayload := append(append([]byte(nil), raw...), make([]byte, 13)...)
	oddCRC := CRC16XMODEM(oddPayload)
	oddFramed := append(append([]byte(nil), oddPayload...), byte(oddCRC>>8), byte(oddCRC))
	infoOdd, err := ValidateEG("Z8", oddFramed)
	if err != nil {
		t.Fatalf("ValidateEG odd Nikon metadata tail + CRC16: %v", err)
	}
	if !infoOdd.HasCRC16 || infoOdd.CRC16 != oddCRC || infoOdd.PayloadSize != len(oddPayload) {
		t.Fatalf("unexpected odd-framed EG info: %+v", infoOdd)
	}
	badOdd := append([]byte(nil), oddFramed...)
	badOdd[len(badOdd)-1] ^= 0x55
	if _, err := ValidateEG("Z8", badOdd); !errors.Is(err, ErrCRC16Mismatch) {
		t.Errorf("corrupt odd-framed EG got %v, want ErrCRC16Mismatch", err)
	}

	// Reject NISI as EG.
	nisi := make([]byte, 4096)
	copy(nisi[:4], "NISI")
	if _, err := ValidateEG("Z8", nisi); !errors.Is(err, ErrBadImage) {
		t.Errorf("NISI as EG got %v", err)
	}

	// Reject encrypted outer container (32B space padding at 0x260).
	enc := makeSyntheticEG(4096)
	copy(enc[0x260:0x280], bytes.Repeat([]byte{' '}, 32))
	if _, err := ValidateEG("Z8", enc); !errors.Is(err, ErrEncryptedImage) {
		t.Errorf("encrypted space-padded container got %v, want ErrEncryptedImage", err)
	}

	// Reject invalid AArch64 first word (zero, 0xFFFFFFFF, op0 in {0, 1, 3}).
	for _, badWord := range []uint32{0x00000000, 0xFFFFFFFF, 0x00000001, 0x02000001, 0x06000001} {
		b := makeSyntheticEG(64)
		binary.LittleEndian.PutUint32(b[0:4], badWord)
		if _, err := ValidateEG("Z8", b); !errors.Is(err, ErrEncryptedImage) {
			t.Errorf("badWord 0x%08x got %v, want ErrEncryptedImage", badWord, err)
		}
	}

	// Reject SAPP boot image accidentally passed as EG.
	sappImg, err := PackSAPP("Z8", makeSyntheticEG(128))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateEG("Z8", sappImg); !errors.Is(err, ErrBadImage) {
		t.Errorf("SAPP passed as EG got %v", err)
	}
}

func TestValidateLI(t *testing.T) {
	raw := make([]byte, 4*NANDPageSize)
	copy(raw[:4], "NISI")
	info, err := ValidateLI(raw)
	if err != nil {
		t.Fatalf("ValidateLI raw: %v", err)
	}
	if info.Kind != "LI" || info.HasCRC16 || info.LogicalPages != 4 || info.Magic != "NISI" {
		t.Fatalf("unexpected LI info: %+v", info)
	}

	crc := CRC16XMODEM(raw)
	withCRC := append(append([]byte(nil), raw...), byte(crc>>8), byte(crc))
	info2, err := ValidateLI(withCRC)
	if err != nil {
		t.Fatalf("ValidateLI trailer: %v", err)
	}
	if !info2.HasCRC16 || info2.CRC16 != crc || info2.LogicalPages != 4 {
		t.Fatalf("unexpected LI trailer info: %+v", info2)
	}

	badCRC := append([]byte(nil), withCRC...)
	badCRC[len(badCRC)-1] ^= 1
	if _, err := ValidateLI(badCRC); !errors.Is(err, ErrCRC16Mismatch) {
		t.Errorf("bad LI CRC got %v", err)
	}

	badAlign := make([]byte, NANDPageSize+4)
	copy(badAlign[:4], "NISI")
	if _, err := ValidateLI(badAlign); !errors.Is(err, ErrBadImage) {
		t.Errorf("bad LI alignment got %v", err)
	}

	notNisi := make([]byte, NANDPageSize)
	if _, err := ValidateLI(notNisi); !errors.Is(err, ErrEncryptedImage) {
		t.Errorf("non-NISI LI got %v", err)
	}
}

func TestPatchAndVerifyCustomSAPP(t *testing.T) {
	body := make([]byte, 256)
	for i := 0; i < len(body); i += 4 {
		binary.LittleEndian.PutUint32(body[i:], 0xD503201F)
	}
	base, err := PackSAPP("Z9", body) // 4096B aligned, 0x840200000
	if err != nil {
		t.Fatal(err)
	}
	patched, info, err := PatchCustomSAPP(base, 0x09)
	if err != nil {
		t.Fatalf("PatchCustomSAPP: %v", err)
	}
	if info.ModelDisc != 0x09 || info.ModelName != "CUSTOM(0x09)" || info.LoadAddr != LoadAddrDefault || !info.Aligned4K {
		t.Fatalf("unexpected patched HeaderInfo: %+v", info)
	}
	if patched[0x1525] != 0x09 || base[0x1525] != 0x01 {
		t.Fatalf("patch mutated base or missed disc: base=0x%02x patched=0x%02x", base[0x1525], patched[0x1525])
	}
	// Strict VerifySAPP rejects unknown disc 0x09; VerifySAPPAllowCustom accepts it.
	if _, err := VerifySAPP(patched); !errors.Is(err, ErrBadSAPP) {
		t.Errorf("strict VerifySAPP on custom disc got %v, want ErrBadSAPP", err)
	}
	info2, err := VerifySAPPAllowCustom(patched)
	if err != nil || info2.ModelDisc != 0x09 {
		t.Fatalf("VerifySAPPAllowCustom failed: info=%+v err=%v", info2, err)
	}
	// Arbitrary disc 0x00 and 0xFF must also be accepted by PatchCustomSAPP & VerifySAPPAllowCustom.
	for _, d := range []uint8{0x00, 0xFF} {
		p, pi, perr := PatchCustomSAPP(base, d)
		if perr != nil || pi.ModelDisc != d || p[0x1525] != d || !pi.Aligned4K {
			t.Fatalf("PatchCustomSAPP(0x%02x) failed: info=%+v err=%v", d, pi, perr)
		}
	}
}
