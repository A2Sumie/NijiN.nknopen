// Package cardprep tests exercise synthetic GPT/MBR disk images, lossless
// GPT-to-MBR conversion, >2 TiB and 4K sector rejection, SAPPLED*.BIN parking,
// and NKNREC.TXT offline recovery staging.
package cardprep

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"

	"nknopen/internal/sappimg"
	"nknopen/internal/z8"
)

// buildSyntheticGPTDisk creates an in-memory 512B-sector GPT disk image with
// protective MBR, valid primary & backup GPT headers + entry arrays, and a
// FAT32 or exFAT partition carrying deterministic sentinel payload data.
func buildSyntheticGPTDisk(t *testing.T, totalSectors uint64, partStart, partSectors uint64, fs FilesystemKind) ([]byte, []byte) {
	t.Helper()
	disk := make([]byte, totalSectors*512)

	// Protective MBR (LBA 0).
	mbr := disk[0:512]
	mbr[MBRTableOffset+4] = MBRTypeGPTProt
	binary.LittleEndian.PutUint32(mbr[MBRTableOffset+8:MBRTableOffset+12], 1)
	binary.LittleEndian.PutUint32(mbr[MBRTableOffset+12:MBRTableOffset+16], uint32(totalSectors-1))
	mbr[510], mbr[511] = 0x55, 0xAA

	// Build GPT partition entry array (128 entries * 128B = 16384B = 32 sectors).
	const numEntries = 128
	const entrySize = 128
	entries := make([]byte, numEntries*entrySize)
	copy(entries[0:16], guidBasicData[:])
	entries[16] = 0x42 // non-zero unique GUID
	partEnd := partStart + partSectors - 1
	binary.LittleEndian.PutUint64(entries[32:40], partStart)
	binary.LittleEndian.PutUint64(entries[40:48], partEnd)
	entriesCRC := crc32.ChecksumIEEE(entries)

	backupHeaderLBA := totalSectors - 1
	backupEntriesLBA := backupHeaderLBA - 32

	writeGPTHeader := func(myLBA, altLBA, entryLBA uint64) {
		hdr := disk[myLBA*512 : (myLBA+1)*512]
		copy(hdr[0:8], GPTSignature)
		binary.LittleEndian.PutUint32(hdr[8:12], GPTRevision1)
		binary.LittleEndian.PutUint32(hdr[12:16], GPTMinHeaderSize)
		binary.LittleEndian.PutUint64(hdr[24:32], myLBA)
		binary.LittleEndian.PutUint64(hdr[32:40], altLBA)
		binary.LittleEndian.PutUint64(hdr[40:48], 34)
		binary.LittleEndian.PutUint64(hdr[48:56], backupEntriesLBA-1)
		hdr[56] = 0x99
		binary.LittleEndian.PutUint64(hdr[72:80], entryLBA)
		binary.LittleEndian.PutUint32(hdr[80:84], numEntries)
		binary.LittleEndian.PutUint32(hdr[84:88], entrySize)
		binary.LittleEndian.PutUint32(hdr[88:92], entriesCRC)
		hdrCRC := crc32.ChecksumIEEE(hdr[:GPTMinHeaderSize])
		binary.LittleEndian.PutUint32(hdr[16:20], hdrCRC)
	}

	copy(disk[2*512:2*512+len(entries)], entries)
	writeGPTHeader(1, backupHeaderLBA, 2)

	copy(disk[backupEntriesLBA*512:backupEntriesLBA*512+uint64(len(entries))], entries)
	writeGPTHeader(backupHeaderLBA, 1, backupEntriesLBA)

	// Populate partition VBR + deterministic payload bytes.
	partSlice := disk[partStart*512 : (partEnd+1)*512]
	switch fs {
	case FSFAT32:
		partSlice[0], partSlice[1], partSlice[2] = 0xEB, 0x58, 0x90
		copy(partSlice[3:11], "MSDOS5.0")
		binary.LittleEndian.PutUint16(partSlice[11:13], 512)
		partSlice[13] = 8
		partSlice[16] = 2
		binary.LittleEndian.PutUint32(partSlice[36:40], 128)
		copy(partSlice[82:90], "FAT32   ")
		partSlice[510], partSlice[511] = 0x55, 0xAA
	case FSExFAT:
		partSlice[0], partSlice[1], partSlice[2] = 0xEB, 0x76, 0x90
		copy(partSlice[3:11], "EXFAT   ")
		partSlice[510], partSlice[511] = 0x55, 0xAA
	}
	for i := 512; i < len(partSlice); i++ {
		partSlice[i] = byte((i*37 + 13) & 0xFF)
	}
	payloadCopy := append([]byte(nil), partSlice...)
	return disk, payloadCopy
}

func TestInspectAndConvertGPTToMBR_FAT32AndExFAT(t *testing.T) {
	cases := []struct {
		fs       FilesystemKind
		wantType byte
	}{
		{FSFAT32, MBRTypeFAT32LBA},
		{FSExFAT, MBRTypeExFAT},
	}

	for _, tc := range cases {
		t.Run(string(tc.fs), func(t *testing.T) {
			const totalSectors = 256
			const partStart = 64
			const partSectors = 128
			disk, origPayload := buildSyntheticGPTDisk(t, totalSectors, partStart, partSectors, tc.fs)

			imgPath := filepath.Join(t.TempDir(), "card.raw")
			if err := os.WriteFile(imgPath, disk, 0o644); err != nil {
				t.Fatal(err)
			}

			before, err := Inspect(imgPath)
			if err != nil {
				t.Fatalf("Inspect before: %v", err)
			}
			if before.TableType != TableGPT || !before.HasPrimaryGPT || !before.HasBackupGPT {
				t.Fatalf("before inspect unexpected: %+v", before)
			}
			if before.FSType != tc.fs || before.BootFWReady {
				t.Fatalf("before FS=%s ready=%v", before.FSType, before.BootFWReady)
			}

			res, err := ConvertGPTToMBR(imgPath)
			if err != nil {
				t.Fatalf("ConvertGPTToMBR: %v", err)
			}
			if res.MBRPartType != tc.wantType || res.StartLBA != partStart || res.NumSectors != partSectors {
				t.Fatalf("convert result mismatch: %+v", res)
			}
			if !res.PrimaryGPTZeroed || !res.BackupGPTZeroed {
				t.Fatalf("GPT not zeroed: %+v", res)
			}
			if !res.After.BootFWReady || res.After.TableType != TableMBR || res.After.FSType != tc.fs {
				t.Fatalf("post-convert not BootFWReady: %+v", res.After)
			}
			if res.After.MBREntries[0].BootFlag != MBRFlagBootable || res.After.MBREntries[0].PartType != tc.wantType {
				t.Fatalf("MBR entry 0 wrong: %+v", res.After.MBREntries[0])
			}

			// Verify raw file bytes: primary & backup GPT headers + entry arrays are zeroed,
			// and partition payload bytes are bit-for-bit untouched.
			afterBytes, err := os.ReadFile(imgPath)
			if err != nil {
				t.Fatal(err)
			}
			allZero := func(b []byte) bool {
				for _, x := range b {
					if x != 0 {
						return false
					}
				}
				return true
			}
			if !allZero(afterBytes[1*512 : 34*512]) {
				t.Error("primary GPT header or entry array (LBAs 1..33) not completely zeroed")
			}
			if !allZero(afterBytes[(totalSectors-33)*512 : totalSectors*512]) {
				t.Error("backup GPT entry array or header not completely zeroed")
			}
			gotPayload := afterBytes[partStart*512 : (partStart+partSectors)*512]
			if !bytes.Equal(gotPayload, origPayload) {
				t.Fatal("partition payload bytes were modified during GPT->MBR conversion!")
			}
		})
	}
}

func TestInspectRejectionsAndRawDetection(t *testing.T) {
	empty := bytes.NewReader(make([]byte, 4096))

	// 4K sector rejection.
	if _, err := InspectReaderAt(empty, 4096, 4096); !errors.Is(err, ErrUnsupportedSectorSize) {
		t.Errorf("4K sector got %v, want ErrUnsupportedSectorSize", err)
	}

	// > 2 TiB rejection (4 TB disk).
	fourTB := int64(4) << 40
	if _, err := InspectReaderAt(empty, fourTB, 512); !errors.Is(err, ErrCapacityExceeds2TiB) {
		t.Errorf("4 TiB disk got %v, want ErrCapacityExceeds2TiB", err)
	}

	// Raw/None superfloppy detection.
	raw, err := InspectReaderAt(empty, 4096, 512)
	if err != nil {
		t.Fatalf("raw inspect: %v", err)
	}
	if raw.TableType != TableRaw || raw.BootFWReady {
		t.Errorf("unexpected raw inspect: %+v", raw)
	}

	// Hybrid MBR+GPT detection.
	disk, _ := buildSyntheticGPTDisk(t, 256, 64, 128, FSFAT32)
	disk[MBRTableOffset] = MBRFlagBootable
	disk[MBRTableOffset+4] = MBRTypeFAT32LBA
	binary.LittleEndian.PutUint32(disk[MBRTableOffset+8:MBRTableOffset+12], 64)
	binary.LittleEndian.PutUint32(disk[MBRTableOffset+12:MBRTableOffset+16], 128)
	hyb, err := InspectReaderAt(bytes.NewReader(disk), int64(len(disk)), 512)
	if err != nil {
		t.Fatalf("hybrid inspect: %v", err)
	}
	if hyb.TableType != TableHybrid || hyb.BootFWReady {
		t.Errorf("expected Hybrid (not BootFWReady), got %+v", hyb)
	}
}

func TestStageBootFileParking(t *testing.T) {
	mount := t.TempDir()
	srcDir := t.TempDir()

	// Seed existing conflicting boot files + an existing PARK.BIN + user file.
	mustWrite := func(p string, b []byte) {
		t.Helper()
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(mount, "SAPPLED.BIN"), []byte("old-default"))
	mustWrite(filepath.Join(mount, "SAPPLED_OLD.BIN"), []byte("old-named"))
	mustWrite(filepath.Join(mount, "PARK.BIN"), []byte("existing-park"))
	mustWrite(filepath.Join(mount, "DSC_0001.NEF"), []byte("user-photo"))

	payload := []byte("new-sapp-payload-bytes")
	srcPayload := filepath.Join(srcDir, "my_payload.bin")
	mustWrite(srcPayload, payload)

	res, err := StageBootFile(mount, srcPayload)
	if err != nil {
		t.Fatalf("StageBootFile: %v", err)
	}
	if res.DestName != "SAPPLED.BIN" || res.BytesWritten != int64(len(payload)) {
		t.Fatalf("unexpected StageResult: %+v", res)
	}
	if len(res.Parked) != 2 {
		t.Fatalf("expected 2 parked files, got %+v", res.Parked)
	}

	// Verify new SAPPLED.BIN contents.
	got, err := os.ReadFile(filepath.Join(mount, "SAPPLED.BIN"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("staged SAPPLED.BIN mismatch: got=%q err=%v", got, err)
	}
	// Existing PARK.BIN and user photo must never be overwritten or deleted.
	if b, err := os.ReadFile(filepath.Join(mount, "PARK.BIN")); err != nil || string(b) != "existing-park" {
		t.Fatalf("existing PARK.BIN clobbered: %q err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(mount, "DSC_0001.NEF")); err != nil || string(b) != "user-photo" {
		t.Fatalf("user file clobbered: %q err=%v", b, err)
	}
	// Parked files should be PARK1.BIN and PARK2.BIN.
	for _, pf := range res.Parked {
		if _, err := os.Stat(filepath.Join(mount, pf.To)); err != nil {
			t.Errorf("parked target %s missing: %v", pf.To, err)
		}
	}

	// Preserving valid SAPPLED*.BIN <= 60 ASCII chars.
	namedSrc := filepath.Join(srcDir, "SAPPLED_Z8.BIN")
	mustWrite(namedSrc, []byte("named-z8-payload"))
	res2, err := StageBootFile(mount, namedSrc)
	if err != nil {
		t.Fatalf("StageBootFile named: %v", err)
	}
	if res2.DestName != "SAPPLED_Z8.BIN" || len(res2.Parked) != 1 || res2.Parked[0].From != "SAPPLED.BIN" {
		t.Fatalf("named stage unexpected: %+v", res2)
	}
}

func TestStageOfflineRecovery(t *testing.T) {
	mount := t.TempDir()
	srcDir := t.TempDir()

	// Valid synthetic EG payload.
	eg := make([]byte, 2048)
	binary.LittleEndian.PutUint32(eg[0:4], 0x14000010)
	for i := 4; i < len(eg); i += 4 {
		binary.LittleEndian.PutUint32(eg[i:i+4], 0xD503201F)
	}
	egPath := filepath.Join(srcDir, "z8_eg.raw")
	if err := os.WriteFile(egPath, eg, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := StageOfflineRecovery(mount, "Z8", egPath)
	if err != nil {
		t.Fatalf("StageOfflineRecovery: %v", err)
	}
	wantSum := sha256.Sum256(eg)
	wantHex := hex.EncodeToString(wantSum[:])
	if res.SHA256Hex != wantHex || res.Model != "Z8" || res.PayloadSize != len(eg) {
		t.Fatalf("unexpected OfflineRecoveryResult: %+v", res)
	}

	rawManifest, err := os.ReadFile(filepath.Join(mount, OfflineManifestName))
	if err != nil {
		t.Fatal(err)
	}
	man, err := ParseRecoveryManifest(rawManifest)
	if err != nil {
		t.Fatalf("ParseRecoveryManifest: %v", err)
	}
	if man.Version != 1 || man.Model != "Z8" || man.Action != "FLASH_EG" || man.Image != OfflineEGImageName || man.SHA256 != wantHex {
		t.Fatalf("parsed manifest mismatch: %+v", man)
	}

	copiedEG, err := os.ReadFile(filepath.Join(mount, OfflineEGImageName))
	if err != nil || !bytes.Equal(copiedEG, eg) {
		t.Fatalf("EG_STOCK.BIN mismatch err=%v", err)
	}

	// Invalid EG (starts with NISI) must fail without modifying mount.
	badMount := t.TempDir()
	badEG := filepath.Join(srcDir, "bad_li.raw")
	nisi := make([]byte, 2048)
	copy(nisi[:4], "NISI")
	if err := os.WriteFile(badEG, nisi, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := StageOfflineRecovery(badMount, "Z8", badEG); err == nil {
		t.Fatal("expected StageOfflineRecovery to reject NISI image")
	}
	if ents, _ := os.ReadDir(badMount); len(ents) != 0 {
		t.Fatalf("rejected StageOfflineRecovery left files behind: %v", ents)
	}
}

func TestStageBootAndOfflineTrailingSpaceVolume(t *testing.T) {
	parent := t.TempDir()
	actualMount := filepath.Join(parent, "NIKON Z 8  ")
	if err := os.Mkdir(actualMount, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Exact path with internal + trailing spaces works verbatim.
	p1 := []byte("sapp-exact-trailing-space")
	res1, err := StageBootBytes(actualMount, DefaultBootFilename, p1)
	if err != nil {
		t.Fatalf("StageBootBytes exact trailing space: %v", err)
	}
	if res1.DestPath != filepath.Join(actualMount, "SAPPLED.BIN") {
		t.Fatalf("unexpected DestPath: %q", res1.DestPath)
	}

	// 2. Trimmed path without trailing spaces auto-resolves to "NIKON Z 8  ".
	trimmedMount := filepath.Join(parent, "NIKON Z 8")
	p2 := []byte("sapp-resolved-trailing-space")
	res2, err := StageBootBytes(trimmedMount, DefaultBootFilename, p2)
	if err != nil {
		t.Fatalf("StageBootBytes trimmed lookup: %v", err)
	}
	if res2.DestPath != filepath.Join(actualMount, "SAPPLED.BIN") {
		t.Fatalf("expected resolved DestPath inside %q, got %q", actualMount, res2.DestPath)
	}
	if len(res2.Parked) != 1 || res2.Parked[0].To != "PARK.BIN" {
		t.Fatalf("expected prior SAPPLED.BIN parked, got %+v", res2.Parked)
	}
	got, err := os.ReadFile(filepath.Join(actualMount, "SAPPLED.BIN"))
	if err != nil || !bytes.Equal(got, p2) {
		t.Fatalf("staged file mismatch: got=%q err=%v", got, err)
	}

	// 3. StageOfflineRecovery also resolves trimmed path to "NIKON Z 8  ".
	eg := make([]byte, 2048)
	binary.LittleEndian.PutUint32(eg[0:4], 0x14000010)
	for i := 4; i < len(eg); i += 4 {
		binary.LittleEndian.PutUint32(eg[i:i+4], 0xD503201F)
	}
	egPath := filepath.Join(t.TempDir(), "z8_eg.bin")
	if err := os.WriteFile(egPath, eg, 0o644); err != nil {
		t.Fatal(err)
	}
	offRes, err := StageOfflineRecovery(trimmedMount, "Z8", egPath)
	if err != nil {
		t.Fatalf("StageOfflineRecovery trimmed lookup: %v", err)
	}
	if offRes.ManifestPath != filepath.Join(actualMount, OfflineManifestName) {
		t.Fatalf("unexpected manifest path: %q", offRes.ManifestPath)
	}
}

func TestStageOfflineBackupTrigger(t *testing.T) {
	mount := t.TempDir()
	res, err := StageOfflineBackupTrigger(mount, BackupTriggerOptions{
		Model:      "Z8",
		Scope:      "nand",
		NORBytes:   0,
		NANDPages:  16,
		AutoRename: true,
	})
	if err != nil {
		t.Fatalf("StageOfflineBackupTrigger: %v", err)
	}
	if res.Scope != "NAND" || res.ManifestPath != filepath.Join(mount, BackupTriggerName) {
		t.Fatalf("unexpected BackupTriggerResult: %+v", res)
	}
	raw, err := os.ReadFile(res.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NKNBKP=1", "MODEL=Z8", "SCOPE=NAND", "NAND_PAGES=16", "AUTO_RENAME=1"} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("NKNBKP.TXT missing %q:\n%s", want, raw)
		}
	}
	if _, err := NormalizeBackupScope("invalid-scope"); err == nil {
		t.Error("expected error on invalid backup scope")
	}
}

func TestRepairPureMBRBootFlagAndVerifyCardMount(t *testing.T) {
	// 1. Format a synthetic 40 MiB MBR+FAT32 image, clear MBR boot flag 0x80 -> 0x00,
	//    confirm Inspect flags it as NOT ready, then confirm ConvertGPTToMBR repairs
	//    it losslessly back to BootFWReady == true!
	imgPath := filepath.Join(t.TempDir(), "nonboot_mbr.img")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(40 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	if _, err := FormatMBRFAT32(imgPath, "TESTCARD"); err != nil {
		t.Fatalf("FormatMBRFAT32: %v", err)
	}
	// Clear bootable flag on MBR entry 0 (offset 446).
	rw, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.WriteAt([]byte{0x00}, MBRTableOffset); err != nil {
		rw.Close()
		t.Fatal(err)
	}
	rw.Close()

	before, err := Inspect(imgPath)
	if err != nil {
		t.Fatalf("Inspect before repair: %v", err)
	}
	if before.BootFWReady {
		t.Fatalf("expected BootFWReady == false when boot flag is 0x00")
	}

	repaired, err := ConvertGPTToMBR(imgPath)
	if err != nil {
		t.Fatalf("ConvertGPTToMBR pure-MBR repair failed: %v", err)
	}
	if !repaired.After.BootFWReady || repaired.After.MBREntries[0].BootFlag != MBRFlagBootable {
		t.Fatalf("expected repaired MBR BootFWReady=true bootflag=0x80, got %+v", repaired.After)
	}

	// 2. VerifyCardMount: stage valid SAPP + NKNREC.TXT + NKNBKP.TXT + NKNMOD.BIN.
	mount := t.TempDir()
	sappBin, err := sappimg.PackSAPP("Z8", make([]byte, 4096))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StageBootBytes(mount, DefaultBootFilename, sappBin); err != nil {
		t.Fatal(err)
	}
	eg := make([]byte, 2048)
	binary.LittleEndian.PutUint32(eg[0:4], 0x14000010)
	if _, err := StageOfflineRecoveryBytes(mount, "Z8", eg); err != nil {
		t.Fatal(err)
	}
	if _, err := StageOfflineBackupTrigger(mount, BackupTriggerOptions{Model: "Z8", Scope: "ALL", AutoRename: true}); err != nil {
		t.Fatal(err)
	}
	modBytes, err := z8.BuildNKNMod([]byte{0xC0, 0x03, 0x5F, 0xD6, 0x1F, 0x20, 0x03, 0xD5}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	modPath := filepath.Join(mount, z8.NKNModFileName)
	if err := os.WriteFile(modPath, modBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	probeBytes, err := z8.BuildNKNContainer([]byte{0xC0, 0x03, 0x5F, 0xD6, 0x1F, 0x20, 0x03, 0xD5}, z8.NKNProbeLoadVA, z8.NKNProbeMaxSize, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	acmBytes, err := z8.BuildNKNContainer([]byte{0xC0, 0x03, 0x5F, 0xD6, 0x1F, 0x20, 0x03, 0xD5}, z8.NKNAcmLoadVA, z8.NKNAcmMaxSize, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mount, z8.NKNProbeFileName), probeBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mount, z8.NKNAcmFileName), acmBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := VerifyCardMount(mount)
	if err != nil {
		t.Fatalf("VerifyCardMount: %v", err)
	}
	if !rep.SAPPValid || !rep.OfflineRecOK || !rep.HasAutoBackup ||
		!rep.HasNKNMod || !rep.NKNModOK ||
		!rep.HasNKNProbe || !rep.NKNProbeOK ||
		!rep.HasNKNAcm || !rep.NKNAcmOK ||
		len(rep.OfficialPkgs) != 0 || len(rep.Issues) != 0 {
		t.Fatalf("unexpected VerifyCardMount report: %+v", rep)
	}

	// Corrupt 1 payload byte in NKNMOD.BIN -> VerifyCardMount must flag an issue.
	badMod := append([]byte(nil), modBytes...)
	badMod[len(badMod)-1] ^= 0xFF
	if err := os.WriteFile(modPath, badMod, 0o644); err != nil {
		t.Fatal(err)
	}
	badRep, err := VerifyCardMount(mount)
	if err != nil {
		t.Fatalf("VerifyCardMount (corrupt mod): %v", err)
	}
	if !badRep.HasNKNMod || badRep.NKNModOK || len(badRep.Issues) == 0 {
		t.Fatalf("expected VerifyCardMount to reject corrupted NKNMOD.BIN, got %+v", badRep)
	}
}

func TestVerifyCardMount_Z6IIIAndCrossModelMismatch(t *testing.T) {
	mount := t.TempDir()
	z6iiiSAPP, err := sappimg.PackSAPP("Z6III", make([]byte, 4096))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StageBootBytes(mount, DefaultBootFilename, z6iiiSAPP); err != nil {
		t.Fatal(err)
	}
	if _, err := StageOfflineBackupTrigger(mount, BackupTriggerOptions{Model: "Z6III", Scope: "ALL", AutoRename: true}); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyCardMount(mount)
	if err != nil {
		t.Fatalf("VerifyCardMount(Z6III): %v", err)
	}
	if !rep.SAPPValid || rep.SAPPModel != "Z6III" || !rep.HasAutoBackup || len(rep.Issues) != 0 {
		t.Fatalf("expected clean Z6III VerifyCardMount, got %+v", rep)
	}

	// Read-only NKNBKP.TXT with a different MODEL hint emits a non-blocking warning (never blocks dumping).
	if _, err := StageOfflineBackupTrigger(mount, BackupTriggerOptions{Model: "Z8", Scope: "ALL", NANDCopies: 2}); err != nil {
		t.Fatal(err)
	}
	warnRep, err := VerifyCardMount(mount)
	if err != nil {
		t.Fatalf("VerifyCardMount(mismatch): %v", err)
	}
	if len(warnRep.Issues) != 0 || len(warnRep.Warnings) == 0 {
		t.Fatalf("expected non-blocking warning (0 issues) for read-only NKNBKP.TXT MODEL hint mismatch, got %+v", warnRep)
	}
	// Multi-copy + MULTI=1 default check.
	bkpRaw, err := os.ReadFile(filepath.Join(mount, BackupTriggerName))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MULTI=1", "AUTO_RENAME=0", "NAND_COPIES=2"} {
		if !bytes.Contains(bkpRaw, []byte(want)) {
			t.Fatalf("NKNBKP.TXT missing %q:\n%s", want, bkpRaw)
		}
	}
}
