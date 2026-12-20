// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// End-to-end unit tests for pure-Go Nikon Z 8 card staging & CRC-32 verification:
//   - Full Wave-4 card staging (root NKNM, ML_STUB, NKNBOOT.CFG, all 5 NKNEXT
//     extensions, NKNLOG, NKNLUT, NKNMDL + FACES.DB) + readback verification
//   - Dry-run non-mutation and corrupt-source never-overwrite atomicity
//   - Strict preservation of existing DCIM/, NIKON/, and user .NEF/.JPG/.MOV files
//   - 1-byte tamper detection across every staged container format
//   - Duplicate display_name & duplicate ext_id rejection
//   - Unconditional IPU Slot-5 (760 / 0x02F8 AE/AWB/ADL) hard lockout
package z8

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestZLG(label, mdta string) []byte {
	buf := make([]byte, ZLGFileSize)
	le := binary.LittleEndian
	copy(buf[0x10:0x27], label)
	copy(buf[0x28:0x3F], mdta)
	// Identity 3x3 Q10 matrix.
	mat := [9]int16{1024, 0, 0, 0, 1024, 0, 0, 0, 1024}
	for i, v := range mat {
		le.PutUint16(buf[0x40+i*2:0x42+i*2], uint16(v))
	}
	for i := 0; i < 229; i++ {
		v15 := i * 140
		if v15 > 32736 {
			v15 = 32736
		}
		v12 := i * 17
		if v12 > 4092 {
			v12 = 4092
		}
		le.PutUint16(buf[0x60+i*2:0x62+i*2], uint16(v15))
		le.PutUint16(buf[0x22C+i*2:0x22E+i*2], uint16(v12))
	}
	crc := crc32.ChecksumIEEE(buf[0x10:])
	le.PutUint32(buf[0x00:0x04], ZLGMagic)
	le.PutUint32(buf[0x04:0x08], ZLGVersion)
	le.PutUint32(buf[0x08:0x0C], 0)
	le.PutUint32(buf[0x0C:0x10], crc)
	return buf
}

func buildTestZLT(name string) []byte {
	z := &ZLTFile{
		Name:    name,
		Version: ZLTVersion,
	}
	for s := 0; s < ZLTSectorCount; s++ {
		z.Cpxs[s*6+0] = 256
		z.Cpxs[s*6+3] = 256
	}
	for ch := 0; ch < 3; ch++ {
		for i := 0; i < 65; i++ {
			v := i * 64
			if v > 4095 {
				v = 4095
			}
			z.Lut3[ch*65+i] = uint16(v)
		}
	}
	for i := 0; i < 65; i++ {
		z.CpxsYy[i] = 1024
	}
	return z.Marshal()
}

func buildTestPCNNPFull(workBufSz uint32) []byte {
	hdrSz := uint32(0x48)
	cmdOff := uint64(hdrSz + 2*0x20)
	cmdBytes := []byte{0x80, 0x40, 0x80, 0x44, 0x00, 0x00}
	total := int(cmdOff) + len(cmdBytes)
	buf := make([]byte, total)
	le := binary.LittleEndian
	copy(buf[0:8], []byte("PCNNP\x00\x00\x00"))
	le.PutUint32(buf[0x08:0x0C], hdrSz)
	buf[0x10] = 1
	buf[0x11] = 2
	le.PutUint32(buf[0x14:0x18], workBufSz)
	le.PutUint64(buf[0x18:0x20], cmdOff)
	le.PutUint64(buf[0x20:0x28], uint64(len(cmdBytes)))
	le.PutUint64(buf[0x28:0x30], uint64(total))
	le.PutUint64(buf[0x30:0x38], 0)
	le.PutUint32(buf[0x38:0x3C], 128)
	le.PutUint32(buf[0x3C:0x40], 64)
	le.PutUint32(buf[0x40:0x44], 1)
	le.PutUint32(buf[0x44:0x48], 1)
	// Input tensor descriptor (384x256x3 u8) + Output tensor descriptor (24x16x8 FP16).
	inDesc := [8]uint32{0x20, 0, 384, 256, 3, 384, 384 * 256, 2}
	outDesc := [8]uint32{0x20, 0, 24, 16, 8, 48, 24 * 16 * 2, 1}
	for i, v := range inDesc {
		le.PutUint32(buf[int(hdrSz)+i*4:], v)
	}
	for i, v := range outDesc {
		le.PutUint32(buf[int(hdrSz)+0x20+i*4:], v)
	}
	copy(buf[int(cmdOff):], cmdBytes)
	return buf
}

func populateSyntheticWave4Dist(t *testing.T, distDir string) {
	t.Helper()
	mustWrite := func(rel string, data []byte) {
		p := filepath.Join(distDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	nop := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 64)
	modBin, err := BuildNKNContainerWithTag(nop, NKNModLoadVA, NKNModCodeWindowMax, 0, 0, "z8-wave4-test")
	if err != nil {
		t.Fatal(err)
	}
	probeBin, err := BuildNKNContainerWithTag(nop[:64], NKNProbeLoadVA, NKNProbeMaxSize, 0, 0, "probe-test")
	if err != nil {
		t.Fatal(err)
	}
	acmBin, err := BuildNKNContainerWithTag(nop[:64], NKNAcmLoadVA, NKNAcmMaxSize, 0, 0, "acm-test")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite("NKNMOD.BIN", modBin)
	mustWrite("NKNPROBE.BIN", probeBin)
	mustWrite("NKNACM.BIN", acmBin)

	// ML_STUB.BIN + ML_STUB.TXT
	stubBin := bytes.Repeat([]byte{0xC0, 0x03, 0x5F, 0xD6}, 16)
	stubTxt := fmt.Sprintf("NKNSTUB=1\nMODEL=Z8\nFW_VER=Ver.03.12.00\nSTUB_FILE=ML_STUB.BIN\nSTUB_SIZE=%d\nSTUB_CRC32=0x%08x\n",
		len(stubBin), crc32.ChecksumIEEE(stubBin))
	mustWrite("ml_stub.bin", stubBin)
	mustWrite("ml_stub.txt", []byte(stubTxt))

	// All 5 Wave-4 extensions inside dist/NKNEXT/
	exts := []struct {
		file string
		hdr  NKNExtHeader
	}{
		{
			file: "CEVABRST.NKX",
			hdr: NKNExtHeader{
				ExtID: NKNExtIDCevaBurst, ExtKind: NKNExtKindPBProcessor,
				Flags: CBRSUnifiedExtFlags, MinHostCaps: CBRSMinHostCaps,
				DisplayName: "CevaBurst v2", ShortTag: "CBRS", VersionStr: "2.0.0", Desc: "9-Mode Stack", MinScratchKB: 64,
			},
		},
		{
			file: "NPUCSTM.NKX",
			hdr: NKNExtHeader{
				ExtID: NKNExtIDNPUP, ExtKind: NKNExtKindNPUPipeline,
				Flags: NPUPExtFlags, MinHostCaps: NPUPMinHostCaps,
				DisplayName: "Custom AI", ShortTag: "NPUP", VersionStr: "1.0.0", Desc: "Slot8 AI", MinScratchKB: 64,
			},
		},
		{
			file: "SCOPES.NKX",
			hdr: NKNExtHeader{
				ExtID: NKNExtIDScopes, ExtKind: NKNExtKindLVTool,
				Flags: NKNExtFlagPersistentHook, MinHostCaps: NKNHostCapCore | NKNHostCapNPUCtrl | NKNHostCapUIIntervene,
				DisplayName: "Video Scopes", ShortTag: "SCOP", VersionStr: "1.0.0", Desc: "Wave+Vec", MinScratchKB: 32,
			},
		},
		{
			file: "POSESKEL.NKX",
			hdr: NKNExtHeader{
				ExtID: NKNExtIDPoseSkel, ExtKind: NKNExtKindNPUPipeline,
				Flags: NPUPExtFlags, MinHostCaps: NPUPMinHostCaps,
				DisplayName: "Pose AF", ShortTag: "POSE", VersionStr: "1.0.0", Desc: "7KP Pose", MinScratchKB: 64,
			},
		},
		{
			file: "FACEPRIO.NKX",
			hdr: NKNExtHeader{
				ExtID: NKNExtIDFacePrio, ExtKind: NKNExtKindNPUPipeline,
				Flags: NKNExtFlagPersistentHook, MinHostCaps: NKNHostCapCore | NKNHostCapFS | NKNHostCapNPUCtrl | NKNHostCapUIIntervene,
				DisplayName: "Face Priority", ShortTag: "FPRI", VersionStr: "1.0.0", Desc: "8-Face AF", MinScratchKB: 64,
			},
		},
	}
	for _, ex := range exts {
		h := ex.hdr
		blob, perr := PackNKNExt(&h, nop[:64])
		if perr != nil {
			t.Fatalf("PackNKNExt(%s): %v", ex.file, perr)
		}
		mustWrite(filepath.Join("NKNEXT", ex.file), blob)
	}

	// Presets (.ZLG) and Film LUTs (.ZLT)
	mustWrite(filepath.Join("presets", "LOG3G10.ZLG"), buildTestZLG("RED Log3G10", "com.red.log3g10"))
	mustWrite(filepath.Join("presets", "CLOG2.ZLG"), buildTestZLG("Canon Log 2", "com.canon.clog2"))
	mustWrite(filepath.Join("luts", "VELVIA50.ZLT"), buildTestZLT("Fuji Velvia 50"))
	mustWrite(filepath.Join("luts", "PORTRA4.ZLT"), buildTestZLT("Kodak Portra 400"))

	// Clean Slot-8 PCNNP model in NKNMDL
	mustWrite(filepath.Join("NKNMDL", "SLOT8_CSTM.BIN"), buildTestPCNNPFull(0x10000))
}

func TestCardStageFullWave4AndPreservesUserMedia(t *testing.T) {
	tmp := t.TempDir()
	distDir := filepath.Join(tmp, "dist")
	cardDir := filepath.Join(tmp, "card")
	populateSyntheticWave4Dist(t, distDir)

	// Prepare a FACES.DB file to stage alongside models.
	facesPath := filepath.Join(tmp, "FACES.DB")
	fdb := NewEmptyFaceDB()
	d0 := makeSyntheticFaceDesc(0)
	if err := fdb.EnrollPerson(0, 1, FaceDBTplFront, "Lead", 10, &d0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFaceDBAtomic(facesPath, fdb); err != nil {
		t.Fatal(err)
	}

	// Pre-populate protected user media on card BEFORE staging!
	userFiles := map[string][]byte{
		"DCIM/100NCZ_8/DSC_0001.NEF": []byte("FAKE_USER_RAW_NEF_BYTES_KEEP_INTACT"),
		"DCIM/100NCZ_8/DSC_0001.JPG": []byte("FAKE_USER_JPEG_KEEP_INTACT"),
		"DCIM/100NCZ_8/DSC_0002.MOV": []byte("FAKE_USER_MOVIE_KEEP_INTACT"),
		"NIKON/NCSETUP.BIN":          []byte("NIKON_CAMERA_SETTINGS_KEEP_INTACT"),
		"USER_KEEP.NEF":              []byte("ROOT_USER_NEF_KEEP_INTACT"),
	}
	for rel, content := range userFiles {
		p := filepath.Join(cardDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var prog bytes.Buffer
	srep := StageCard(cardDir, CardStageOptions{
		DistDir:          distDir,
		BootOrder:        "cfe-first",
		BootSeq:          4,
		IncludeStub:      true,
		IncludeExt:       true,
		IncludePresets:   true,
		IncludeModels:    true,
		IncludeFacesPath: facesPath,
		Progress:         &prog,
	})
	if !srep.OK {
		t.Fatalf("StageCard failed: errors=%v slot5=%v", srep.Errors, srep.Slot5Violations)
	}
	if srep.Layout != "unified" {
		t.Fatalf("expected unified layout, got %q", srep.Layout)
	}
	if srep.Summary.CategoryCounts["NKNEXT"] != 5 {
		t.Fatalf("expected all 5 NKNEXT extensions staged, got %d", srep.Summary.CategoryCounts["NKNEXT"])
	}
	if srep.Summary.CategoryCounts["NKNLOG"] != 2 || srep.Summary.CategoryCounts["NKNLUT"] != 2 ||
		srep.Summary.CategoryCounts["NKNMDL"] != 1 || srep.Summary.CategoryCounts["FACE"] != 1 {
		t.Fatalf("unexpected category counts: %+v", srep.Summary.CategoryCounts)
	}
	for _, f := range srep.Files {
		if !f.ReadbackVerified {
			t.Fatalf("staged file %s missing ReadbackVerified=true", f.RelPath)
		}
	}

	// Verify card root stays completely clean (no stray NKNMOD/NKNEXT/NKNMDL/NKNLOG/NKNLUT/NKNCFG at root!).
	rootEnts, err := os.ReadDir(cardDir)
	if err != nil {
		t.Fatal(err)
	}
	allowedRoot := map[string]bool{
		"DCIM": true, "NIKON": true, "USER_KEEP.NEF": true,
		"NKNMOD": true, "ML_STUB.BIN": true, "ML_STUB.TXT": true,
	}
	for _, e := range rootEnts {
		if !allowedRoot[e.Name()] {
			t.Fatalf("unexpected NKNMOD clutter at card root: %s", e.Name())
		}
	}

	// Verify EVERY protected user file is 100% untouched byte-for-byte!
	for rel, want := range userFiles {
		p := filepath.Join(cardDir, filepath.FromSlash(rel))
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("protected user file %s missing after staging: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("protected user file %s modified during staging!", rel)
		}
	}

	// Add a valid NKNC+NKX2 profile under NKNMOD/PROF/ and CBIM .bim under NKNMOD/GYRO/, then run VerifyCard.
	cfgRaw, err := EncodeNKNCFile(&NKNCV2File{Ext: NKNCExt{ProfileName: "Street", UILang: NKX2UILangEN}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cardDir, CardParentDir, "PROF", "P1.CFG"), cfgRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	bimRaw, err := EncodeCBIM(buildTestCBIMPacket(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cardDir, CardParentDir, "GYRO", "BURST01.BIM"), bimRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	vrep := VerifyCard(cardDir)
	if !vrep.OK || vrep.Layout != "unified" {
		t.Fatalf("VerifyCard failed: ok=%v layout=%q errors=%v", vrep.OK, vrep.Layout, vrep.Errors)
	}
	if vrep.Summary.TotalFiles != 19 { // 6 root + 5 ext + 2 log + 2 lut + 1 mdl + 1 face + 1 prof + 1 bim
		t.Fatalf("VerifyCard total_files=%d, want 19", vrep.Summary.TotalFiles)
	}
	var fmtBuf bytes.Buffer
	FormatCardStageReport(&fmtBuf, vrep)
	if !strings.Contains(fmtBuf.String(), "Card Verify: PASS") {
		t.Fatalf("unexpected formatted verify report:\n%s", fmtBuf.String())
	}
}

func TestCardStageDryRunAndCorruptSourceNeverOverwrites(t *testing.T) {
	tmp := t.TempDir()
	distDir := filepath.Join(tmp, "dist")
	cardDir := filepath.Join(tmp, "card")
	populateSyntheticWave4Dist(t, distDir)

	// 1. Dry-run must validate cleanly and NEVER create cardDir.
	drep := StageCard(cardDir, CardStageOptions{
		DistDir:        distDir,
		BootOrder:      "sd-first",
		IncludeExt:     true,
		IncludePresets: true,
		IncludeModels:  true,
		DryRun:         true,
	})
	if !drep.OK || !drep.DryRun {
		t.Fatalf("dry-run failed: ok=%v dry=%v errs=%v", drep.OK, drep.DryRun, drep.Errors)
	}
	if _, err := os.Stat(cardDir); !os.IsNotExist(err) {
		t.Fatalf("--dry-run must not create destination card directory %s", cardDir)
	}

	// 2. Stage valid card first.
	okRep := StageCard(cardDir, CardStageOptions{
		DistDir:        distDir,
		BootOrder:      "sd-first",
		IncludeExt:     true,
		IncludePresets: true,
		IncludeModels:  true,
	})
	if !okRep.OK {
		t.Fatalf("initial stage failed: %v", okRep.Errors)
	}
	origMod, err := os.ReadFile(filepath.Join(cardDir, CardParentDir, "NKNMOD.BIN"))
	if err != nil {
		t.Fatal(err)
	}

	// 3. Corrupt source NKNMOD.BIN by 1 byte -> StageCard must fail and preserve card!
	corruptMod := append([]byte(nil), origMod...)
	corruptMod[80] ^= 0x01
	if err := os.WriteFile(filepath.Join(distDir, "NKNMOD.BIN"), corruptMod, 0o644); err != nil {
		t.Fatal(err)
	}
	badRep := StageCard(cardDir, CardStageOptions{
		DistDir:        distDir,
		BootOrder:      "cfe-first",
		IncludeExt:     true,
		IncludePresets: true,
		IncludeModels:  true,
	})
	if badRep.OK {
		t.Fatal("StageCard must fail on corrupt source NKNMOD.BIN")
	}
	afterMod, _ := os.ReadFile(filepath.Join(cardDir, CardParentDir, "NKNMOD.BIN"))
	if !bytes.Equal(afterMod, origMod) {
		t.Fatal("corrupt source overwrote valid NKNMOD/NKNMOD.BIN on card!")
	}
	bootAfter, _ := os.ReadFile(filepath.Join(cardDir, CardParentDir, "NKNBOOT.CFG"))
	parsedBoot, perr := ParseNKNBootCfg(bootAfter)
	if perr != nil || parsedBoot.BootOrder != NKNBootSDFirst {
		t.Fatalf("corrupt stage overwrote NKNMOD/NKNBOOT.CFG! boot=%+v err=%v", parsedBoot, perr)
	}
}

func TestCardVerifyDetectsTamperDuplicatesAndSlot5(t *testing.T) {
	tmp := t.TempDir()
	distDir := filepath.Join(tmp, "dist")
	cardDir := filepath.Join(tmp, "card")
	populateSyntheticWave4Dist(t, distDir)

	facesPath := filepath.Join(tmp, "FACES.DB")
	if _, err := WriteFaceDBAtomic(facesPath, NewEmptyFaceDB()); err != nil {
		t.Fatal(err)
	}
	srep := StageCard(cardDir, CardStageOptions{
		DistDir:          distDir,
		BootOrder:        "sd-only",
		IncludeStub:      true,
		IncludeExt:       true,
		IncludePresets:   true,
		IncludeModels:    true,
		IncludeFacesPath: facesPath,
	})
	if !srep.OK {
		t.Fatalf("StageCard failed: %v", srep.Errors)
	}

	// 1-byte tamper checks across formats (unified NKNMOD/ tree + root ML_STUB).
	tamperTargets := []struct {
		rel    string
		offset int
	}{
		{"NKNMOD/NKNMOD.BIN", 72},
		{"NKNMOD/NKNBOOT.CFG", 6},
		{"ML_STUB.BIN", 8},
		{"NKNMOD/NKNEXT/FACEPRIO.NKX", 0x90},
		{"NKNMOD/LOG/LOG3G10.ZLG", 0x20},
		{"NKNMOD/LUT/VELVIA50.ZLT", 0x60},
		{"NKNMOD/FACE/FACES.DB", 0x10},
	}
	for _, tc := range tamperTargets {
		p := filepath.Join(cardDir, filepath.FromSlash(tc.rel))
		orig, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		bad := append([]byte(nil), orig...)
		bad[tc.offset] ^= 0x01
		if err := os.WriteFile(p, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		vrep := VerifyCard(cardDir)
		if vrep.OK {
			t.Fatalf("VerifyCard failed to detect 1-byte tamper in %s @ 0x%x", tc.rel, tc.offset)
		}
		if err := os.WriteFile(p, orig, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Duplicate display_name rejection in NKNMOD/LUT (starred vs unstarred).
	dupLut := filepath.Join(cardDir, CardParentDir, "LUT", "DUP_VELV.ZLT")
	if err := os.WriteFile(dupLut, buildTestZLT("* fuji velvia 50"), 0o644); err != nil {
		t.Fatal(err)
	}
	if vrep := VerifyCard(cardDir); vrep.OK || !strings.Contains(strings.Join(vrep.Errors, ";"), "Duplicate NKNLUT") {
		t.Fatalf("expected duplicate NKNLUT error, got ok=%v errs=%v", vrep.OK, vrep.Errors)
	}
	_ = os.Remove(dupLut)

	// Unconditional Slot-5 lockout in BOTH unified NKNMOD/NKNMDL and legacy root NKNMDL!
	slot5Blob := buildTestPCNNPFull(0x10000)
	slot5Path := filepath.Join(cardDir, CardParentDir, "NKNMDL", "PCNNP760.BIN")
	if err := os.WriteFile(slot5Path, slot5Blob, 0o644); err != nil {
		t.Fatal(err)
	}
	vrep5 := VerifyCard(cardDir)
	if vrep5.OK || len(vrep5.Slot5Violations) == 0 {
		t.Fatalf("VerifyCard failed to hard-block Slot 5 model in NKNMOD/NKNMDL: ok=%v s5=%v", vrep5.OK, vrep5.Slot5Violations)
	}
	_ = os.Remove(slot5Path)

	// Defense-in-depth: legacy root NKNMDL/PCNNP760.BIN MUST ALSO be blocked on a unified card!
	legMdlDir := filepath.Join(cardDir, "NKNMDL")
	if err := os.MkdirAll(legMdlDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legMdlDir, "PCNNP760.BIN"), slot5Blob, 0o644); err != nil {
		t.Fatal(err)
	}
	vrep5Leg := VerifyCard(cardDir)
	if vrep5Leg.OK || len(vrep5Leg.Slot5Violations) == 0 {
		t.Fatalf("VerifyCard failed to hard-block Slot 5 model in legacy NKNMDL: ok=%v s5=%v", vrep5Leg.OK, vrep5Leg.Slot5Violations)
	}
	_ = os.RemoveAll(legMdlDir)

	// Legacy-root backward-compatible VerifyCard check (distDir is flat legacy layout).
	vrepLegacy := VerifyCard(distDir)
	if !vrepLegacy.OK || vrepLegacy.Layout != "legacy" {
		t.Fatalf("VerifyCard failed on legacy root layout: ok=%v layout=%q errs=%v", vrepLegacy.OK, vrepLegacy.Layout, vrepLegacy.Errors)
	}

	// StageCard must also refuse Slot-5 source and write nothing.
	if err := os.WriteFile(filepath.Join(distDir, "NKNMDL", "SCENE_02F8.BIN"), slot5Blob, 0o644); err != nil {
		t.Fatal(err)
	}
	blockedCard := filepath.Join(tmp, "blocked_card")
	srep5 := StageCard(blockedCard, CardStageOptions{
		DistDir:       distDir,
		IncludeModels: true,
	})
	if srep5.OK || len(srep5.Slot5Violations) == 0 {
		t.Fatalf("StageCard failed to hard-block Slot 5 source: ok=%v s5=%v", srep5.OK, srep5.Slot5Violations)
	}
	if _, err := os.Stat(blockedCard); !os.IsNotExist(err) {
		t.Fatal("StageCard must not create destination directory when Slot-5 violation is present")
	}

	// Protected path safety guard unit check.
	for _, bad := range []string{"DCIM/100NCZ_8/DSC_0001.NEF", "NIKON/FOO.BIN", "PHOTO.JPG", "../ESCAPE.BIN", "CLIP.MOV"} {
		if !isProtectedCardRelPath(bad) {
			t.Fatalf("isProtectedCardRelPath(%q) = false, want true", bad)
		}
	}
	for _, good := range []string{"NKNMOD.BIN", "NKNBOOT.CFG", "NKNEXT/FACEPRIO.NKX", "NKNMDL/FACES.DB", "NKNLUT/VELVIA50.ZLT"} {
		if isProtectedCardRelPath(good) {
			t.Fatalf("isProtectedCardRelPath(%q) = true, want false", good)
		}
	}
}

func TestCardStageRealDistIfBuilt(t *testing.T) {
	realDist := filepath.Join("..", "..", "dist", "nknmod")
	if _, err := os.Stat(filepath.Join(realDist, "NKNMOD.BIN")); err != nil {
		t.Skip("dist/nknmod/NKNMOD.BIN not present")
	}
	card := filepath.Join(t.TempDir(), "real_card")
	dryRep := StageCard(card, CardStageOptions{
		DistDir:        realDist,
		BootOrder:      "sd-first",
		IncludeStub:    true,
		IncludeExt:     true,
		IncludePresets: true,
		IncludeModels:  true,
		DryRun:         true,
	})
	if !dryRep.OK || !dryRep.DryRun {
		t.Fatalf("real dist dry-run failed: errs=%v", dryRep.Errors)
	}
	if _, err := os.Stat(card); !os.IsNotExist(err) {
		t.Fatal("real dist dry-run created target directory")
	}

	srep := StageCard(card, CardStageOptions{
		DistDir:        realDist,
		BootOrder:      "sd-first",
		IncludeStub:    true,
		IncludeExt:     true,
		IncludePresets: true,
		IncludeModels:  true,
	})
	if !srep.OK {
		t.Fatalf("real dist stage failed: errs=%v", srep.Errors)
	}
	vrep := VerifyCard(card)
	if !vrep.OK || vrep.Summary.TotalFiles != srep.Summary.TotalFiles {
		t.Fatalf("real dist verify failed: ok=%v verify_cnt=%d stage_cnt=%d errs=%v",
			vrep.OK, vrep.Summary.TotalFiles, srep.Summary.TotalFiles, vrep.Errors)
	}

	// Verify all 6 custom Signature LUTs (01DAILY..06ACTN.ZLT) stage alongside full 51 Film LUTs (57 <= 64).
	sigDir := filepath.Join("..", "..", "dist", "signature-luts", "zlt")
	filmDir := filepath.Join("..", "..", "dist", "film-luts", "zlt")
	if _, err := os.Stat(sigDir); err == nil {
		if _, err := os.Stat(filmDir); err == nil {
			if got := vrep.Summary.CategoryCounts["NKNLUT"]; got != 57 {
				t.Fatalf("expected 57 NKNLUT files (6 Signature + 51 Film), got %d", got)
			}
		}
		for _, sigName := range SignatureLUTNames {
			p := filepath.Join(card, CardParentDir, "LUT", sigName)
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("expected Signature LUT %s in NKNMOD/LUT/: %v", sigName, err)
			}
		}
	}

	// Verify Top-16 Film LUTs + 6 Signature LUTs = 22 total, and NoSignatureLuts opt-out = 16.
	top16Dir := filepath.Join("..", "..", "dist", "film-luts", "z8_nknlut_top16", "NKNLUT")
	if _, err := os.Stat(top16Dir); err == nil {
		if _, err := os.Stat(sigDir); err == nil {
			top16Card := filepath.Join(t.TempDir(), "top16_card")
			tRep := StageCard(top16Card, CardStageOptions{
				DistDir:        realDist,
				IncludePresets: true,
				LutDir:         top16Dir,
			})
			if !tRep.OK {
				t.Fatalf("top-16 + Signature stage failed: errs=%v", tRep.Errors)
			}
			if got := tRep.Summary.CategoryCounts["NKNLUT"]; got != 22 {
				t.Fatalf("expected 22 NKNLUT files (16 top-16 + 6 Signature), got %d", got)
			}
			for _, sigName := range SignatureLUTNames {
				if _, err := os.Stat(filepath.Join(top16Card, CardParentDir, "LUT", sigName)); err != nil {
					t.Fatalf("missing Signature LUT %s alongside top-16: %v", sigName, err)
				}
			}
			if tv := VerifyCard(top16Card); !tv.OK || tv.Summary.CategoryCounts["NKNLUT"] != 22 {
				t.Fatalf("top-16 + Signature verify failed: ok=%v cnt=%d errs=%v",
					tv.OK, tv.Summary.CategoryCounts["NKNLUT"], tv.Errors)
			}

			optOutCard := filepath.Join(t.TempDir(), "top16_nosig_card")
			oRep := StageCard(optOutCard, CardStageOptions{
				DistDir:         realDist,
				IncludePresets:  true,
				LutDir:          top16Dir,
				NoSignatureLuts: true,
			})
			if !oRep.OK || oRep.Summary.CategoryCounts["NKNLUT"] != 16 {
				t.Fatalf("top-16 NoSignatureLuts failed: ok=%v cnt=%d errs=%v",
					oRep.OK, oRep.Summary.CategoryCounts["NKNLUT"], oRep.Errors)
			}
			for _, sigName := range SignatureLUTNames {
				if _, err := os.Stat(filepath.Join(optOutCard, CardParentDir, "LUT", sigName)); !os.IsNotExist(err) {
					t.Fatalf("NoSignatureLuts unexpectedly staged %s", sigName)
				}
			}
		}
	}
}

func TestCardStageSignatureLUTValidationAndCollisions(t *testing.T) {
	tmp := t.TempDir()
	distRoot := filepath.Join(tmp, "dist")
	distDir := filepath.Join(distRoot, "nknmod")
	sigDir := filepath.Join(distRoot, "signature-luts", "zlt")
	populateSyntheticWave4Dist(t, distDir)
	if err := os.MkdirAll(sigDir, 0o755); err != nil {
		t.Fatal(err)
	}

	sigMeta := []struct {
		file    string
		name    string
		useM2Y  bool
	}{
		{"01DAILY.ZLT", "Daily Neutral", false},
		{"02SILK.ZLT", "Silk Portrait", true},
		{"03URBAN.ZLT", "Urban Slate", true},
		{"04ALPIN.ZLT", "Alpine Nature", true},
		{"05INDR.ZLT", "Ambient Calm", false},
		{"06ACTN.ZLT", "Crisp Action", true},
	}
	for _, sm := range sigMeta {
		raw := buildTestZLT(sm.name)
		if sm.useM2Y {
			z, err := ParseZLT(raw)
			if err != nil {
				t.Fatal(err)
			}
			z.HasM2Luma = true
			z.Flags |= ZLTFlagM2Luma
			z.M2Y = [3]int16{150, 300, 62}
			raw = z.Marshal()
		}
		if err := os.WriteFile(filepath.Join(sigDir, sm.file), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Auto-discovery merges all 6 Signature LUTs + 2 synthetic Film LUTs = 8 deterministically.
	card := filepath.Join(tmp, "card_sig")
	srep := StageCard(card, CardStageOptions{
		DistDir:        distDir,
		IncludePresets: true,
	})
	if !srep.OK {
		t.Fatalf("StageCard with synthetic Signature LUTs failed: %v", srep.Errors)
	}
	if got := srep.Summary.CategoryCounts["NKNLUT"]; got != 8 {
		t.Fatalf("expected 8 NKNLUT files (6 Signature + 2 Film), got %d", got)
	}
	var lutOrder []string
	for _, f := range srep.Files {
		if f.Category == "NKNLUT" {
			lutOrder = append(lutOrder, f.RelPath)
		}
	}
	if len(lutOrder) != 8 || lutOrder[0] != "NKNMOD/LUT/01DAILY.ZLT" || lutOrder[5] != "NKNMOD/LUT/06ACTN.ZLT" {
		t.Fatalf("unexpected deterministic NKNLUT order: %v", lutOrder)
	}
	if vrep := VerifyCard(card); !vrep.OK || vrep.Summary.CategoryCounts["NKNLUT"] != 8 {
		t.Fatalf("VerifyCard failed: ok=%v cnt=%d errs=%v", vrep.OK, vrep.Summary.CategoryCounts["NKNLUT"], vrep.Errors)
	}

	// 2. NoSignatureLuts excludes all 6 Signature LUTs cleanly.
	cardNoSig := filepath.Join(tmp, "card_nosig")
	nrep := StageCard(cardNoSig, CardStageOptions{
		DistDir:         distDir,
		IncludePresets:  true,
		NoSignatureLuts: true,
	})
	if !nrep.OK || nrep.Summary.CategoryCounts["NKNLUT"] != 2 {
		t.Fatalf("NoSignatureLuts expected 2 NKNLUT files, got ok=%v cnt=%d errs=%v",
			nrep.OK, nrep.Summary.CategoryCounts["NKNLUT"], nrep.Errors)
	}

	// 3. Same-file self-overlap (LutDir == sigDir) deduplicates cleanly to 6.
	cardSelf := filepath.Join(tmp, "card_self")
	selfRep := StageCard(cardSelf, CardStageOptions{
		DistDir: distDir,
		LutDir:  sigDir,
	})
	if !selfRep.OK || selfRep.Summary.CategoryCounts["NKNLUT"] != 6 {
		t.Fatalf("same-dir LutDir==sigDir expected 6 files, got ok=%v cnt=%d errs=%v",
			selfRep.OK, selfRep.Summary.CategoryCounts["NKNLUT"], selfRep.Errors)
	}

	// 4. Conflicting SignatureLutDir + NoSignatureLuts must fail pre-flight without touching card.
	cardConflict := filepath.Join(tmp, "card_conflict")
	cRep := StageCard(cardConflict, CardStageOptions{
		DistDir:         distDir,
		SignatureLutDir: sigDir,
		NoSignatureLuts: true,
	})
	if cRep.OK {
		t.Fatal("expected conflicting SignatureLutDir + NoSignatureLuts to fail")
	}
	if _, err := os.Stat(cardConflict); !os.IsNotExist(err) {
		t.Fatal("conflicting options created destination card")
	}

	// 5. Duplicate filename collision between LutDir and SignatureLutDir fails loudly without writing card.
	collideLutDir := filepath.Join(tmp, "collide_luts")
	if err := os.MkdirAll(collideLutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(collideLutDir, "01DAILY.ZLT"), buildTestZLT("Other Daily"), 0o644); err != nil {
		t.Fatal(err)
	}
	cardCollide := filepath.Join(tmp, "card_collide")
	colRep := StageCard(cardCollide, CardStageOptions{
		DistDir:         distDir,
		LutDir:          collideLutDir,
		SignatureLutDir: sigDir,
	})
	if colRep.OK || !strings.Contains(strings.Join(colRep.Errors, ";"), "Duplicate .ZLT filename collision") {
		t.Fatalf("expected filename collision error, got ok=%v errs=%v", colRep.OK, colRep.Errors)
	}
	if _, err := os.Stat(cardCollide); !os.IsNotExist(err) {
		t.Fatal("filename collision wrote to destination card")
	}

	// 6. Corrupt Signature LUT (1-byte bitflip) fails pre-flight without writing card.
	silkPath := filepath.Join(sigDir, "02SILK.ZLT")
	origSilk, err := os.ReadFile(silkPath)
	if err != nil {
		t.Fatal(err)
	}
	badSilk := append([]byte(nil), origSilk...)
	badSilk[0x60] ^= 0x01
	if err := os.WriteFile(silkPath, badSilk, 0o644); err != nil {
		t.Fatal(err)
	}
	cardBadSig := filepath.Join(tmp, "card_badsig")
	badRep := StageCard(cardBadSig, CardStageOptions{
		DistDir:        distDir,
		IncludePresets: true,
	})
	if badRep.OK {
		t.Fatal("expected corrupt Signature LUT to fail StageCard")
	}
	if _, err := os.Stat(cardBadSig); !os.IsNotExist(err) {
		t.Fatal("corrupt Signature LUT created destination card")
	}
}

func buildTestDropInManifest(coproc uint16, slot uint8, rpcOrMsg uint32, flags uint32, weights []byte, remap []byte, dispName string) []byte {
	le := binary.LittleEndian
	mf := make([]byte, NKDRManifestSize)
	le.PutUint32(mf[0x00:0x04], NKDRManifestMagic)
	le.PutUint16(mf[0x04:0x06], NKDRABIVer)
	le.PutUint16(mf[0x06:0x08], NKDRManifestSize)
	le.PutUint32(mf[0x08:0x0C], NKNExtCamZ8)
	le.PutUint32(mf[0x0C:0x10], NKNExtFWZ8312)
	le.PutUint16(mf[0x10:0x12], coproc)
	mf[0x12] = slot
	le.PutUint32(mf[0x14:0x18], rpcOrMsg)
	le.PutUint32(mf[0x18:0x1C], flags)
	le.PutUint32(mf[0x24:0x28], uint32(len(weights)))
	le.PutUint32(mf[0x28:0x2C], crc32.ChecksumIEEE(weights))
	if len(remap) > 0 {
		le.PutUint32(mf[0x38:0x3C], uint32(len(remap)))
		le.PutUint32(mf[0x3C:0x40], crc32.ChecksumIEEE(remap))
		copy(mf[0x94:0xA4], "REMAP.BIN")
	}
	copy(mf[0x84:0x94], "WEIGHTS.BIN")
	copy(mf[0xA4:0xC0], dispName)
	le.PutUint32(mf[NKDRCRCOff:NKDRCRCOff+4], crc32.ChecksumIEEE(mf[:NKDRCRCOff]))
	return mf
}

func buildTestDropInRemap(slot uint8, weightsCRC uint32) []byte {
	le := binary.LittleEndian
	rm := make([]byte, NKRMRemapSize)
	le.PutUint32(rm[0x00:0x04], NKRMRemapMagic)
	le.PutUint16(rm[0x04:0x06], NKDRABIVer)
	le.PutUint16(rm[0x06:0x08], NKRMRemapSize)
	rm[0x08] = slot
	le.PutUint32(rm[0xEC:0xF0], weightsCRC)
	le.PutUint32(rm[NKDRCRCOff:NKDRCRCOff+4], crc32.ChecksumIEEE(rm[:NKDRCRCOff]))
	return rm
}

func TestCardStageModMaskAndRoute1DropInDirs(t *testing.T) {
	tmp := t.TempDir()
	distDir := filepath.Join(tmp, "dist")
	cardDir := filepath.Join(tmp, "card")
	populateSyntheticWave4Dist(t, distDir)

	// Add 2 valid Route-1 drop-in model folders (one with REMAP.BIN, one without).
	weights := buildTestPCNNPFull(0x10000)
	remap := buildTestDropInRemap(8, crc32.ChecksumIEEE(weights))
	dirWithRemap := filepath.Join(distDir, "NKNMDL", "SUBJEYE_R1")
	dirNoRemap := filepath.Join(distDir, "NKNMDL", "DROPIN_SLOT0")
	if err := os.MkdirAll(dirWithRemap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirNoRemap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirWithRemap, "MANIFEST.BIN"),
		buildTestDropInManifest(2, 8, 0x0302, NKDRFlagHasRemap, weights, remap, "SubjEye R1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirWithRemap, "WEIGHTS.BIN"), weights, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirWithRemap, "REMAP.BIN"), remap, 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-binary manifest.json alongside must be cleanly ignored during staging.
	if err := os.WriteFile(filepath.Join(dirWithRemap, "manifest.json"), []byte(`{"info":"ok"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirNoRemap, "MANIFEST.BIN"),
		buildTestDropInManifest(1, 0, 0x02BC, 0, weights, nil, "People Slot0 R1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirNoRemap, "WEIGHTS.BIN"), weights, 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-populate an existing NKNMOD/NKNMOD.CFG on the card to verify DisableModules preserves existing settings!
	if err := os.MkdirAll(filepath.Join(cardDir, CardParentDir), 0o755); err != nil {
		t.Fatal(err)
	}
	preCfg := NewDefaultNKNCV2File()
	preCfg.Body[7] = 1 // OG 8K
	preCfg.Ext.ProfileName = "KEEP_ME"
	preCfg.Ext.UILang = NKX2UILangJA
	preRaw, err := EncodeNKNCFile(preCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cardDir, CardParentDir, "NKNMOD.CFG"), preRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Stage card with --disable debug-tools,usb-io + Route-1 drop-in folders.
	srep := StageCard(cardDir, CardStageOptions{
		DistDir:        distDir,
		IncludeExt:     true,
		IncludeModels:  true,
		DisableModules: []string{"debug-tools", "usb-io"},
	})
	if !srep.OK {
		t.Fatalf("StageCard failed: errors=%v slot5=%v", srep.Errors, srep.Slot5Violations)
	}
	// NKNMDL count: 1 flat SLOT8_CSTM.BIN + 2 (DROPIN_SLOT0) + 3 (SUBJEYE_R1) = 6 files.
	if got := srep.Summary.CategoryCounts["NKNMDL"]; got != 6 {
		t.Fatalf("expected 6 NKNMDL files (1 flat + 5 drop-in), got %d", got)
	}
	// Verify NKNMOD.CFG preserved Body[7], ProfileName, UILang and applied 0x001C mask.
	cfgBytes, err := os.ReadFile(filepath.Join(cardDir, CardParentDir, "NKNMOD.CFG"))
	if err != nil {
		t.Fatalf("read staged NKNMOD.CFG: %v", err)
	}
	decCfg, err := ParseNKNCFile(cfgBytes)
	if err != nil {
		t.Fatalf("ParseNKNCFile staged NKNMOD.CFG: %v", err)
	}
	wantMask := ModMaskDefault &^ (ModBitDebugTools | ModBitUSBIO)
	if decCfg.Body[7] != 1 || decCfg.Ext.ProfileName != "KEEP_ME" || decCfg.Ext.UILang != NKX2UILangJA ||
		decCfg.Ext.ModMask == nil || decCfg.Ext.ModMask.Mask != wantMask {
		t.Fatalf("staged NKNMOD.CFG did not preserve settings or apply mask: body7=%d ext=%+v", decCfg.Body[7], decCfg.Ext)
	}
	// Verify manifest.json was not copied to the card.
	if _, err := os.Stat(filepath.Join(cardDir, CardParentDir, "NKNMDL", "SUBJEYE_R1", "manifest.json")); !os.IsNotExist(err) {
		t.Fatal("manifest.json should not be staged onto card")
	}

	// 2. VerifyCard passes cleanly on staged card with drop-in subdirs + NKNMOD.CFG 0x001C.
	vrep := VerifyCard(cardDir)
	if !vrep.OK || vrep.Summary.CategoryCounts["NKNMDL"] != 6 {
		t.Fatalf("VerifyCard failed: ok=%v cnt=%d errs=%v", vrep.OK, vrep.Summary.CategoryCounts["NKNMDL"], vrep.Errors)
	}

	// 3. 1-byte tamper in staged MANIFEST.BIN, WEIGHTS.BIN, and REMAP.BIN MUST fail VerifyCard!
	for _, rel := range []string{
		"NKNMOD/NKNMDL/SUBJEYE_R1/MANIFEST.BIN",
		"NKNMOD/NKNMDL/SUBJEYE_R1/WEIGHTS.BIN",
		"NKNMOD/NKNMDL/SUBJEYE_R1/REMAP.BIN",
	} {
		p := filepath.Join(cardDir, filepath.FromSlash(rel))
		orig, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		bad := append([]byte(nil), orig...)
		bad[len(bad)-1] ^= 0x01
		if err := os.WriteFile(p, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		if vr := VerifyCard(cardDir); vr.OK {
			t.Fatalf("VerifyCard failed to catch 1-byte tamper in %s", rel)
		}
		if err := os.WriteFile(p, orig, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 4. DisableAllModules + EnableModules sets exact bitmask.
	cardMinimal := filepath.Join(tmp, "card_minimal")
	mrep := StageCard(cardMinimal, CardStageOptions{
		DistDir:           distDir,
		DisableAllModules: true,
		EnableModules:     []string{"ext-ai", "film-lut"},
	})
	if !mrep.OK {
		t.Fatalf("StageCard(DisableAllModules): %v", mrep.Errors)
	}
	minRaw, err := os.ReadFile(filepath.Join(cardMinimal, CardParentDir, "NKNMOD.CFG"))
	if err != nil {
		t.Fatal(err)
	}
	minCfg, err := ParseNKNCFile(minRaw)
	if err != nil || minCfg.Ext.ModMask == nil ||
		minCfg.Ext.ModMask.Mask != (ModBitFocusExtAI|ModBitFilmLUT) {
		t.Fatalf("DisableAllModules+EnableModules mask mismatch: err=%v mm=%+v", err, minCfg.Ext.ModMask)
	}

	// 5. Unconditional Slot-5 lockout across all 4 Route-1 drop-in attack vectors!
	slot5Cases := []struct {
		name    string
		dirName string
		mf      []byte
		rm      []byte
	}{
		{
			name:    "manifest_target_slot_5",
			dirName: "SAFE_NAME_1",
			mf:      buildTestDropInManifest(1, 5, 0x0302, 0, weights, nil, "Bad Slot 5"),
		},
		{
			name:    "manifest_rpc_02f8",
			dirName: "SAFE_NAME_2",
			mf:      buildTestDropInManifest(2, 8, 0x02F8, 0, weights, nil, "Bad Msg 02F8"),
		},
		{
			name:    "dirname_slot5",
			dirName: "DROPIN_SLOT5",
			mf:      buildTestDropInManifest(1, 0, 0x02BC, 0, weights, nil, "Sneaky Dirname"),
		},
		{
			name:    "remap_slot_5",
			dirName: "SAFE_NAME_4",
			mf:      buildTestDropInManifest(1, 0, 0x02BC, NKDRFlagHasRemap, weights, buildTestDropInRemap(5, crc32.ChecksumIEEE(weights)), "Bad Remap 5"),
			rm:      buildTestDropInRemap(5, crc32.ChecksumIEEE(weights)),
		},
	}
	for _, tc := range slot5Cases {
		t.Run(tc.name, func(t *testing.T) {
			badModels := filepath.Join(tmp, "bad_models_"+tc.name)
			sub := filepath.Join(badModels, tc.dirName)
			if err := os.MkdirAll(sub, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sub, "MANIFEST.BIN"), tc.mf, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sub, "WEIGHTS.BIN"), weights, 0o644); err != nil {
				t.Fatal(err)
			}
			if len(tc.rm) > 0 {
				if err := os.WriteFile(filepath.Join(sub, "REMAP.BIN"), tc.rm, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			blockedDest := filepath.Join(tmp, "blocked_"+tc.name)
			brep := StageCard(blockedDest, CardStageOptions{
				DistDir:   distDir,
				ModelsDir: badModels,
			})
			if brep.OK || len(brep.Slot5Violations) == 0 {
				t.Fatalf("%s: StageCard failed to block Slot 5: ok=%v s5=%v errs=%v", tc.name, brep.OK, brep.Slot5Violations, brep.Errors)
			}
			if _, err := os.Stat(blockedDest); !os.IsNotExist(err) {
				t.Fatalf("%s: StageCard wrote to destination despite Slot-5 violation", tc.name)
			}
		})
	}
}

