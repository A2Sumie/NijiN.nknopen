// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// Unit tests & automated C-to-Go ABI parity tests for FACES.DB ("NFDB" v1,
// 6,464 B) against firmware/nknmod/ext_face_prio.h.
package z8

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"math"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func makeSyntheticFaceDesc(seed int) FaceDBDesc {
	var d FaceDBDesc
	// Populate orthogonal-ish non-zero vectors scaled near firmware nominal L2 norm ~480.
	for i := 0; i < FaceDBDescDim; i++ {
		if (i+seed)%8 == 0 {
			d[i] = 100
		} else if (i+seed)%8 == 4 {
			d[i] = -60
		} else if (i/16)%2 == (seed % 2) {
			d[i] = 15
		} else {
			d[i] = -15
		}
	}
	return d
}

// TestFaceDBCABIParity verifies every FACES.DB constant, struct size, and byte
// offset directly against canonical firmware/nknmod/ext_face_prio.h.
func TestFaceDBCABIParity(t *testing.T) {
	modH := wave3ReadFirmwareFile(t, "nknmod_abi.h")
	fpriH := wave3ReadFirmwareFile(t, "ext_face_prio.h")
	extH := wave3ReadFirmwareFile(t, "nkn_ext_abi.h")
	defs := wave3MergeDefs(modH, extH, fpriH)

	checks := []struct {
		name  string
		goVal uint64
	}{
		{"NKN_FPRI_DB_MAGIC", uint64(FaceDBMagic)},
		{"NKN_FPRI_DB_VERSION", uint64(FaceDBVersion)},
		{"NKN_FPRI_DB_HDR_SIZE", uint64(FaceDBHdrSize)},
		{"NKN_FPRI_DB_HDR_CRC_LEN", uint64(FaceDBHdrCRCLen)},
		{"NKN_FPRI_MAX_PERSONS", uint64(FaceDBMaxPersons)},
		{"NKN_FPRI_MAX_TEMPLATES", uint64(FaceDBMaxTemplates)},
		{"NKN_FPRI_DESC_DIM", uint64(FaceDBDescDim)},
		{"NKN_FPRI_NAME_CAP", uint64(FaceDBNameCap)},
		{"NKN_FPRI_DB_F_HAS_TIER2", uint64(FaceDBFlagHasTier2)},
		{"NKN_FPRI_TPL_FRONT", uint64(FaceDBTplFront)},
		{"NKN_FPRI_TPL_LEFT_34", uint64(FaceDBTplLeft34)},
		{"NKN_FPRI_TPL_RIGHT_34", uint64(FaceDBTplRight34)},
		{"NKN_FPRI_Q14_ONE", uint64(FaceDBQ14One)},
		{"NKN_EXT_CAM_Z8", uint64(FaceDBCamZ8)},
		{"NKN_EXT_FW_Z8_312", uint64(FaceDBFWZ8312)},
	}
	for _, c := range checks {
		got := wave3RequireDefineU64(t, defs, c.name)
		if got != c.goVal {
			t.Fatalf("%s C=0x%x (%d) != Go=0x%x (%d)", c.name, got, got, c.goVal, c.goVal)
		}
	}

	// Verify C _Static_assert sizeof & offsetof contracts in ext_face_prio.h.
	if sz := wave3ParseStaticAssertSizeof(t, fpriH, "fpri_desc_t", defs); sz != FaceDBDescDim {
		t.Fatalf("sizeof(fpri_desc_t) C=%d != Go=%d", sz, FaceDBDescDim)
	}
	if sz := wave3ParseStaticAssertSizeof(t, fpriH, "fpri_person_t", defs); sz != FaceDBPersonSize {
		t.Fatalf("sizeof(fpri_person_t) C=%d != Go=%d", sz, FaceDBPersonSize)
	}
	if sz := wave3ParseStaticAssertSizeof(t, fpriH, "fpri_db_hdr_t", defs); sz != FaceDBHdrSize {
		t.Fatalf("sizeof(fpri_db_hdr_t) C=%d != Go=%d", sz, FaceDBHdrSize)
	}
	hdrOffs := wave3ParseStaticAssertOffsets(t, fpriH, "fpri_db_hdr_t", defs)
	if hdrOffs["payload_crc32"] != faceDBHdrOffPayloadCRC {
		t.Fatalf("fpri_db_hdr_t.payload_crc32 C=0x%x != Go=0x%x", hdrOffs["payload_crc32"], faceDBHdrOffPayloadCRC)
	}
	if hdrOffs["header_crc32"] != faceDBHdrOffHeaderCRC {
		t.Fatalf("fpri_db_hdr_t.header_crc32 C=0x%x != Go=0x%x", hdrOffs["header_crc32"], faceDBHdrOffHeaderCRC)
	}

	// Verify NKN_FPRI_DB_TOTAL_SIZE == 6464 static assert in header.
	reTotal := regexp.MustCompile(`_Static_assert\s*\(\s*NKN_FPRI_DB_TOTAL_SIZE\s*==\s*([0-9]+)[uU]?\s*,`)
	m := reTotal.FindStringSubmatch(wave3StripCComments(fpriH))
	if m == nil || m[1] != "6464" {
		t.Fatalf("missing or mismatched NKN_FPRI_DB_TOTAL_SIZE == 6464 static assert in ext_face_prio.h")
	}

	// Verify wire offsets of fpri_person_t fields against ext_face_prio.h layout annotations.
	if faceDBPerOffActive != 0x00 ||
		faceDBPerOffEnabled != 0x01 ||
		faceDBPerOffPriorityRank != 0x02 ||
		faceDBPerOffTplCount != 0x03 ||
		faceDBPerOffTier2Mask != 0x04 ||
		faceDBPerOffPersonID != 0x08 ||
		faceDBPerOffEnrollTS != 0x0C ||
		faceDBPerOffName != 0x10 ||
		faceDBPerOffTplT1 != 0x20 ||
		faceDBPerOffTplT2 != 0x1A0 ||
		faceDBPerOffTplT2+FaceDBMaxTemplates*FaceDBDescDim != FaceDBPersonSize {
		t.Fatal("fpri_person_t Go wire offsets do not match ext_face_prio.h")
	}

	// Verify exact serialized byte positions by encoding a populated gallery and reading raw offsets.
	db := NewEmptyFaceDB()
	d1 := makeSyntheticFaceDesc(0)
	d2 := makeSyntheticFaceDesc(3)
	if err := db.EnrollPerson(2, 1, FaceDBTplFront, "BRIDE", 0x12345678, &d1, &d2); err != nil {
		t.Fatalf("EnrollPerson: %v", err)
	}
	raw, err := EncodeFaceDB(db)
	if err != nil {
		t.Fatalf("EncodeFaceDB: %v", err)
	}
	if len(raw) != FaceDBTotalSize {
		t.Fatalf("encoded len=%d, want %d", len(raw), FaceDBTotalSize)
	}

	le := binary.LittleEndian
	if le.Uint32(raw[0x00:0x04]) != FaceDBMagic ||
		le.Uint16(raw[0x04:0x06]) != FaceDBVersion ||
		le.Uint16(raw[0x06:0x08]) != FaceDBHdrSize ||
		le.Uint32(raw[0x08:0x0C]) != FaceDBCamZ8 ||
		le.Uint32(raw[0x0C:0x10]) != FaceDBFWZ8312 ||
		raw[0x10] != FaceDBMaxPersons ||
		raw[0x11] != FaceDBMaxTemplates ||
		raw[0x12] != FaceDBDescDim ||
		raw[0x13] != FaceDBFlagHasTier2 ||
		le.Uint32(raw[0x14:0x18]) != 1 ||
		le.Uint32(raw[0x18:0x1C]) != FaceDBPayloadSize ||
		le.Uint32(raw[0x1C:0x20]) != crc32.ChecksumIEEE(raw[64:]) ||
		le.Uint32(raw[0x3C:0x40]) != crc32.ChecksumIEEE(raw[:60]) {
		t.Fatal("serialized FACES.DB header bytes diverge from fpri_db_hdr_t layout")
	}

	base := FaceDBHdrSize + 2*FaceDBPersonSize
	if raw[base+0x00] != 1 || raw[base+0x01] != 1 || raw[base+0x02] != 1 ||
		raw[base+0x03] != 1 || raw[base+0x04] != 0x01 ||
		le.Uint32(raw[base+0x08:base+0x0C]) != 3 ||
		le.Uint32(raw[base+0x0C:base+0x10]) != 0x12345678 ||
		!bytes.Equal(raw[base+0x10:base+0x16], []byte("BRIDE\x00")) ||
		int8(raw[base+0x20]) != d1[0] || int8(raw[base+0x1A0]) != d2[0] {
		t.Fatal("serialized slot 2 bytes diverge from fpri_person_t layout")
	}

	// Verify UI marker parity: strictly ○ / -, zero checkmarks.
	if !strings.Contains(fpriH, `\xE2\x97\x8B`) || FaceDBMarkerOnUTF8 != "○" || FaceDBMarkerOffUTF8 != "-" {
		t.Fatal("UI enabled state markers diverge from ext_face_prio.h")
	}
}

func TestFaceDBEmptyInitRoundTripAndVerify(t *testing.T) {
	db := NewEmptyFaceDB()
	raw, err := EncodeFaceDB(db)
	if err != nil {
		t.Fatalf("EncodeFaceDB(empty): %v", err)
	}
	if len(raw) != FaceDBTotalSize {
		t.Fatalf("empty FACES.DB len=%d, want %d", len(raw), FaceDBTotalSize)
	}
	dec, err := ParseFaceDB(raw)
	if err != nil {
		t.Fatalf("ParseFaceDB(empty): %v", err)
	}
	if dec.CountActivePersons() != 0 || dec.Header.PersonCount != 0 || dec.Header.HasTier2 {
		t.Fatalf("empty FACES.DB decoded unexpected state: %+v", dec.Header)
	}
	rep := VerifyFaceDB(raw)
	if !rep.Valid || !rep.HeaderCRCMatch || !rep.PayloadCRCMatch || len(rep.Errors) != 0 {
		t.Fatalf("VerifyFaceDB(empty) failed: %+v", rep)
	}

	// Atomic write + readback verification on disk.
	dst := filepath.Join(t.TempDir(), "NKNMDL", "FACES.DB")
	written, err := WriteFaceDBAtomic(dst, db)
	if err != nil {
		t.Fatalf("WriteFaceDBAtomic: %v", err)
	}
	if !bytes.Equal(written, raw) {
		t.Fatal("WriteFaceDBAtomic bytes differ from EncodeFaceDB")
	}
	diskRep, err := VerifyFaceDBFile(dst)
	if err != nil || !diskRep.Valid {
		t.Fatalf("VerifyFaceDBFile failed: %v (%+v)", err, diskRep)
	}
}

func TestFaceDBMutationsAndFormatting(t *testing.T) {
	db := NewEmptyFaceDB()
	d0 := makeSyntheticFaceDesc(0)
	d1 := makeSyntheticFaceDesc(2)
	d2 := makeSyntheticFaceDesc(5)
	if err := db.EnrollPerson(0, 2, FaceDBTplFront, "Alice", 100, &d0, nil); err != nil {
		t.Fatalf("enroll 0: %v", err)
	}
	if err := db.EnrollPerson(0, 2, FaceDBTplLeft34, "Alice", 101, &d1, nil); err != nil {
		t.Fatalf("enroll 0 angle 1: %v", err)
	}
	if err := db.EnrollPerson(3, 1, FaceDBTplFront, "Bob", 200, &d2, nil); err != nil {
		t.Fatalf("enroll 3: %v", err)
	}

	// Priority ordering: slot 3 (rank 1) before slot 0 (rank 2).
	sorted := db.ActivePersonsSorted()
	if len(sorted) != 2 || sorted[0].Slot != 3 || sorted[1].Slot != 0 {
		t.Fatalf("ActivePersonsSorted unexpected: %+v", sorted)
	}

	// Set priority, rename (including UTF-8 <= 15 B), toggle, delete.
	if err := db.SetPersonPriority(0, 1); err != nil {
		t.Fatalf("SetPersonPriority: %v", err)
	}
	if err := db.SetPersonPriority(3, 2); err != nil {
		t.Fatalf("SetPersonPriority(3): %v", err)
	}
	if err := db.RenamePerson(0, "花子"); err != nil {
		t.Fatalf("RenamePerson UTF-8: %v", err)
	}
	if err := db.SetPersonEnabled(3, false); err != nil {
		t.Fatalf("SetPersonEnabled(false): %v", err)
	}

	// Reject overlong label (> 15 bytes) and empty slot edits.
	if err := db.RenamePerson(0, "1234567890123456"); err == nil {
		t.Fatal("expected error for 16-byte label")
	}
	if err := db.SetPersonPriority(5, 1); err == nil {
		t.Fatal("expected error mutating empty slot 5")
	}
	if err := db.SetPersonEnabled(5, true); err == nil {
		t.Fatal("expected error toggling empty slot 5")
	}

	raw, err := EncodeFaceDB(db)
	if err != nil {
		t.Fatalf("EncodeFaceDB: %v", err)
	}
	dec, err := ParseFaceDB(raw)
	if err != nil {
		t.Fatalf("ParseFaceDB: %v", err)
	}
	if dec.Persons[0].Name != "花子" || dec.Persons[0].PriorityRank != 1 || dec.Persons[0].TplCount != 2 ||
		!dec.Persons[0].Enabled || dec.Persons[0].StateMarker != "○" ||
		dec.Persons[3].Enabled || dec.Persons[3].StateMarker != "-" || dec.Persons[3].PriorityRank != 2 {
		t.Fatalf("mutated gallery round-trip mismatch: p0=%+v p3=%+v", dec.Persons[0], dec.Persons[3])
	}

	var listBuf, verBuf bytes.Buffer
	FormatFaceDBList(&listBuf, dec, "FACES.DB")
	if !strings.Contains(listBuf.String(), "○") || !strings.Contains(listBuf.String(), "F/L") ||
		strings.ContainsAny(listBuf.String(), "✓✔☑") {
		t.Fatalf("FormatFaceDBList output unexpected:\n%s", listBuf.String())
	}
	rep := VerifyFaceDB(raw)
	if !rep.Valid {
		t.Fatalf("VerifyFaceDB failed: %+v", rep.Errors)
	}
	FormatFaceDBVerifyReport(&verBuf, rep)
	if !strings.Contains(verBuf.String(), "[VALID]") || !strings.Contains(verBuf.String(), "Pairwise Tier-1") {
		t.Fatalf("FormatFaceDBVerifyReport output unexpected:\n%s", verBuf.String())
	}

	// Delete slot 3 -> active count drops to 1.
	if err := dec.DeletePerson(3); err != nil {
		t.Fatalf("DeletePerson: %v", err)
	}
	raw2, err := EncodeFaceDB(dec)
	if err != nil {
		t.Fatalf("EncodeFaceDB after delete: %v", err)
	}
	dec2, err := ParseFaceDB(raw2)
	if err != nil || dec2.Header.PersonCount != 1 || dec2.Persons[3].Active {
		t.Fatalf("post-delete round-trip mismatch: err=%v cnt=%d", err, dec2.Header.PersonCount)
	}
}

func TestFaceDBRejectsTamperAndIntegrityViolations(t *testing.T) {
	db := NewEmptyFaceDB()
	d0 := makeSyntheticFaceDesc(1)
	if err := db.EnrollPerson(0, 1, FaceDBTplFront, "Subject1", 42, &d0, nil); err != nil {
		t.Fatal(err)
	}
	good, err := EncodeFaceDB(db)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Truncated / wrong size.
	if _, err := ParseFaceDB(good[:len(good)-1]); err == nil {
		t.Fatal("expected error on truncated FACES.DB")
	}
	if rep := VerifyFaceDB(good[:64]); rep.Valid {
		t.Fatal("VerifyFaceDB must reject 64 B truncated file")
	}

	// 2. Bad magic.
	badMagic := append([]byte(nil), good...)
	badMagic[0] = 'X'
	if _, err := ParseFaceDB(badMagic); err == nil || !strings.Contains(err.Error(), "bad magic") {
		t.Fatalf("expected bad magic error, got %v", err)
	}

	// 3. Corrupt header CRC (flip flags byte without updating header_crc32).
	badHdrCRC := append([]byte(nil), good...)
	badHdrCRC[faceDBHdrOffFlags] ^= 0x01
	if _, err := ParseFaceDB(badHdrCRC); err == nil || !strings.Contains(err.Error(), "header IEEE CRC-32 mismatch") {
		t.Fatalf("expected header CRC mismatch, got %v", err)
	}

	// 4. Corrupt payload CRC (flip 1 byte inside descriptor).
	badPayCRC := append([]byte(nil), good...)
	badPayCRC[FaceDBHdrSize+faceDBPerOffTplT1+10] ^= 0x01
	if _, err := ParseFaceDB(badPayCRC); err == nil || !strings.Contains(err.Error(), "payload IEEE CRC-32 mismatch") {
		t.Fatalf("expected payload CRC mismatch, got %v", err)
	}

	// 5. Re-sealed zero-norm descriptor fails VerifyFaceDB L2-norm sanity check.
	zeroDesc := append([]byte(nil), good...)
	for k := 0; k < FaceDBDescDim; k++ {
		zeroDesc[FaceDBHdrSize+faceDBPerOffTplT1+k] = 0
	}
	le := binary.LittleEndian
	le.PutUint32(zeroDesc[faceDBHdrOffPayloadCRC:], crc32.ChecksumIEEE(zeroDesc[FaceDBHdrSize:]))
	le.PutUint32(zeroDesc[faceDBHdrOffHeaderCRC:], crc32.ChecksumIEEE(zeroDesc[:FaceDBHdrCRCLen]))
	rep := VerifyFaceDB(zeroDesc)
	if rep.Valid || !strings.Contains(strings.Join(rep.Errors, ";"), "zero L2 norm") {
		t.Fatalf("VerifyFaceDB must flag zero L2 norm descriptor, got valid=%v errs=%v", rep.Valid, rep.Errors)
	}

	// 6. Cosine Q14 identity and orthogonality checks.
	if sim := FaceDescCosineQ14(d0, d0); sim != FaceDBQ14One {
		t.Fatalf("self cosine Q14 = %d, want %d", sim, FaceDBQ14One)
	}
	var neg FaceDBDesc
	for i := range d0 {
		neg[i] = -d0[i]
	}
	if sim := FaceDescCosineQ14(d0, neg); sim != -FaceDBQ14One {
		t.Fatalf("negated cosine Q14 = %d, want %d", sim, -FaceDBQ14One)
	}
	if math.Abs(d0.L2Norm()-485.0) > 60.0 {
		t.Fatalf("unexpected synthetic L2 norm %.1f", d0.L2Norm())
	}
}
