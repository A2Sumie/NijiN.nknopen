// Package cardprep tests exercise pure-Go MBR + FAT32 card formatting, GPT
// wipe-and-reformat, capacity/sector rejections, FAT32 geometry scaling from
// compact 34-40 MiB test images up to 2 TiB, and removable disk listing.
package cardprep

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func createSparseImage(t *testing.T, sizeBytes int64) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "card.img")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(sizeBytes); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestFormatMBRFAT32_Fresh40MiBImage(t *testing.T) {
	const sizeBytes int64 = 40 * 1024 * 1024
	totalSectors := uint64(sizeBytes) / uint64(RequiredSectorSize)
	imgPath := createSparseImage(t, sizeBytes)

	res, err := FormatMBRFAT32(imgPath, "")
	if err != nil {
		t.Fatalf("FormatMBRFAT32(40MiB): %v", err)
	}
	if res.Label != DefaultVolumeLabel {
		t.Fatalf("Label = %q, want %q", res.Label, DefaultVolumeLabel)
	}
	if res.StartLBA != FormatStartLBA {
		t.Fatalf("StartLBA = %d, want %d", res.StartLBA, FormatStartLBA)
	}
	wantPartSectors := uint32(totalSectors - uint64(FormatStartLBA))
	if res.PartSectors != wantPartSectors {
		t.Fatalf("PartSectors = %d, want %d", res.PartSectors, wantPartSectors)
	}
	if res.DataClusters < FAT32MinClusters {
		t.Fatalf("DataClusters = %d < %d", res.DataClusters, FAT32MinClusters)
	}
	if !res.PrimaryGPTZeroed || !res.BackupGPTZeroed {
		t.Fatalf("GPT zero flags not set: %+v", res)
	}
	if !res.After.BootFWReady || res.After.TableType != TableMBR || res.After.FSType != FSFAT32 {
		t.Fatalf("After Inspect unexpected: %+v", res.After)
	}
	if res.After.HasPrimaryGPT || res.After.HasBackupGPT {
		t.Fatalf("After Inspect still sees GPT: %+v", res.After)
	}

	// Re-run standalone Inspect(imgPath) to verify clean disk state.
	info, err := Inspect(imgPath)
	if err != nil {
		t.Fatalf("Inspect after format: %v", err)
	}
	if !info.BootFWReady || info.TableType != TableMBR || info.FSType != FSFAT32 {
		t.Fatalf("standalone Inspect mismatch: %+v", info)
	}

	raw, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify MBR at LBA 0.
	mbr := raw[0:512]
	if mbr[510] != 0x55 || mbr[511] != 0xAA {
		t.Fatalf("MBR signature = %02x %02x, want 55 AA", mbr[510], mbr[511])
	}
	if binary.LittleEndian.Uint32(mbr[440:444]) == 0 {
		t.Error("MBR disk signature should be non-zero")
	}
	e0 := mbr[MBRTableOffset : MBRTableOffset+MBREntrySize]
	if e0[0] != MBRFlagBootable || e0[4] != MBRTypeFAT32LBA {
		t.Fatalf("MBR[0] boot=0x%02x type=0x%02x, want 0x80/0x0C", e0[0], e0[4])
	}
	if gotStart := binary.LittleEndian.Uint32(e0[8:12]); gotStart != FormatStartLBA {
		t.Fatalf("MBR[0] StartLBA = %d, want %d", gotStart, FormatStartLBA)
	}
	if gotSecs := binary.LittleEndian.Uint32(e0[12:16]); gotSecs != wantPartSectors {
		t.Fatalf("MBR[0] NumSectors = %d, want %d", gotSecs, wantPartSectors)
	}
	if !isAllZero(mbr[MBRTableOffset+MBREntrySize : MBRSignatureOffset]) {
		t.Error("MBR entries 1..3 must be zeroed")
	}

	// 2. Verify zero primary GPT (LBAs 1..33) and backup GPT (last 33 LBAs).
	if !isAllZero(raw[1*512 : 34*512]) {
		t.Error("primary GPT area (LBAs 1..33) not zeroed")
	}
	if !isAllZero(raw[(totalSectors-33)*512 : totalSectors*512]) {
		t.Error("backup GPT area (last 33 LBAs) not zeroed")
	}

	// 3. Verify VBR (+0) and Backup VBR (+6).
	partOff := uint64(FormatStartLBA) * 512
	vbr := raw[partOff : partOff+512]
	bkVBR := raw[partOff+6*512 : partOff+7*512]
	if !bytes.Equal(vbr, bkVBR) {
		t.Error("backup VBR at +6 does not match primary VBR at +0")
	}
	if vbr[0] != 0xEB || vbr[1] != 0x58 || vbr[2] != 0x90 {
		t.Errorf("VBR jump = %x, want eb5890", vbr[0:3])
	}
	if string(vbr[3:11]) != "MSDOS5.0" {
		t.Errorf("VBR OEMName = %q", string(vbr[3:11]))
	}
	if binary.LittleEndian.Uint16(vbr[11:13]) != 512 {
		t.Errorf("BPB_BytsPerSec = %d, want 512", binary.LittleEndian.Uint16(vbr[11:13]))
	}
	if vbr[13] != res.SectorsPerCluster {
		t.Errorf("BPB_SecPerClus = %d, want %d", vbr[13], res.SectorsPerCluster)
	}
	if binary.LittleEndian.Uint16(vbr[14:16]) != FAT32ReservedSectors {
		t.Errorf("BPB_RsvdSecCnt = %d, want %d", binary.LittleEndian.Uint16(vbr[14:16]), FAT32ReservedSectors)
	}
	if vbr[16] != FAT32NumFATs {
		t.Errorf("BPB_NumFATs = %d, want 2", vbr[16])
	}
	if binary.LittleEndian.Uint16(vbr[17:19]) != 0 || binary.LittleEndian.Uint16(vbr[19:21]) != 0 || binary.LittleEndian.Uint16(vbr[22:24]) != 0 {
		t.Error("FAT16-only BPB fields must be 0 in FAT32")
	}
	if vbr[21] != FAT32MediaDescriptor {
		t.Errorf("BPB_Media = 0x%02x, want 0xF8", vbr[21])
	}
	if binary.LittleEndian.Uint32(vbr[28:32]) != FormatStartLBA {
		t.Errorf("BPB_HiddSec = %d, want %d", binary.LittleEndian.Uint32(vbr[28:32]), FormatStartLBA)
	}
	if binary.LittleEndian.Uint32(vbr[32:36]) != wantPartSectors {
		t.Errorf("BPB_TotSec32 = %d, want %d", binary.LittleEndian.Uint32(vbr[32:36]), wantPartSectors)
	}
	if binary.LittleEndian.Uint32(vbr[36:40]) != res.FATSectors {
		t.Errorf("BPB_FATSz32 = %d, want %d", binary.LittleEndian.Uint32(vbr[36:40]), res.FATSectors)
	}
	if binary.LittleEndian.Uint32(vbr[44:48]) != FAT32RootCluster {
		t.Errorf("BPB_RootClus = %d, want 2", binary.LittleEndian.Uint32(vbr[44:48]))
	}
	if binary.LittleEndian.Uint16(vbr[48:50]) != FAT32FSInfoSector || binary.LittleEndian.Uint16(vbr[50:52]) != FAT32BackupBootSec {
		t.Error("BPB_FSInfo / BPB_BkBootSec mismatch")
	}
	if vbr[66] != 0x29 || string(vbr[71:82]) != "NKNREC     " || string(vbr[82:90]) != "FAT32   " {
		t.Errorf("extended boot fields invalid: sig=0x%02x label=%q fs=%q", vbr[66], string(vbr[71:82]), string(vbr[82:90]))
	}
	if vbr[510] != 0x55 || vbr[511] != 0xAA {
		t.Error("VBR signature missing")
	}

	// 4. Verify FSInfo (+1) and Backup FSInfo (+7).
	fsi := raw[partOff+1*512 : partOff+2*512]
	bkFSI := raw[partOff+7*512 : partOff+8*512]
	if !bytes.Equal(fsi, bkFSI) {
		t.Error("backup FSInfo at +7 does not match primary FSInfo at +1")
	}
	if binary.LittleEndian.Uint32(fsi[0:4]) != fsInfoLeadSig ||
		binary.LittleEndian.Uint32(fsi[484:488]) != fsInfoStrucSig ||
		binary.LittleEndian.Uint32(fsi[508:512]) != fsInfoTrailSig {
		t.Error("FSInfo signatures invalid")
	}
	if gotFree := binary.LittleEndian.Uint32(fsi[488:492]); gotFree != res.DataClusters-1 {
		t.Errorf("FSInfo FreeCount = %d, want %d", gotFree, res.DataClusters-1)
	}
	if gotNext := binary.LittleEndian.Uint32(fsi[492:496]); gotNext != 3 {
		t.Errorf("FSInfo NextFree = %d, want 3", gotNext)
	}

	// 5. Verify FAT1 == FAT2, entries 0/1/2, and clean zero tail.
	fatBytes := uint64(res.FATSectors) * 512
	fat1Off := partOff + uint64(FAT32ReservedSectors)*512
	fat2Off := fat1Off + fatBytes
	fat1 := raw[fat1Off : fat1Off+fatBytes]
	fat2 := raw[fat2Off : fat2Off+fatBytes]
	if !bytes.Equal(fat1, fat2) {
		t.Error("FAT1 and FAT2 are not identical")
	}
	if got0 := binary.LittleEndian.Uint32(fat1[0:4]); got0 != 0x0FFFFFF8 {
		t.Errorf("FAT[0] = 0x%08x, want 0x0FFFFFF8", got0)
	}
	if got1 := binary.LittleEndian.Uint32(fat1[4:8]); got1 != 0x0FFFFFFF {
		t.Errorf("FAT[1] = 0x%08x, want 0x0FFFFFFF", got1)
	}
	if got2 := binary.LittleEndian.Uint32(fat1[8:12]); got2 != 0x0FFFFFFF {
		t.Errorf("FAT[2] = 0x%08x, want 0x0FFFFFFF", got2)
	}
	if !isAllZero(fat1[12:]) {
		t.Error("FAT1 contains non-zero entries beyond cluster 2")
	}

	// 6. Verify clean root directory cluster with volume label entry 0.
	rootOff := fat2Off + fatBytes
	rootLen := uint64(res.SectorsPerCluster) * 512
	rootDir := raw[rootOff : rootOff+rootLen]
	if string(rootDir[0:11]) != "NKNREC     " || rootDir[11] != 0x08 {
		t.Errorf("root volume label entry invalid: name=%q attr=0x%02x", string(rootDir[0:11]), rootDir[11])
	}
	if !isAllZero(rootDir[32:]) {
		t.Error("root directory has non-zero entries beyond entry 0")
	}
}

func TestFormatMBRFAT32_WipesExistingGPT(t *testing.T) {
	const totalSectors uint64 = 40 * 1024 * 1024 / 512 // 40 MiB = 81920 sectors
	const partStart uint64 = 2048
	partSectors := totalSectors - partStart - 64

	disk, _ := buildSyntheticGPTDisk(t, totalSectors, partStart, partSectors, FSExFAT)
	imgPath := filepath.Join(t.TempDir(), "gpt_card.img")
	if err := os.WriteFile(imgPath, disk, 0o644); err != nil {
		t.Fatal(err)
	}

	before, err := Inspect(imgPath)
	if err != nil {
		t.Fatalf("Inspect before: %v", err)
	}
	if before.TableType != TableGPT || !before.HasPrimaryGPT || !before.HasBackupGPT || before.BootFWReady {
		t.Fatalf("expected GPT before format, got %+v", before)
	}

	res, err := FormatMBRFAT32(imgPath, "z8_boot/card!!")
	if err != nil {
		t.Fatalf("FormatMBRFAT32 on GPT image: %v", err)
	}
	if res.Label != "Z8_BOOTCARD" {
		t.Fatalf("sanitized label = %q, want %q", res.Label, "Z8_BOOTCARD")
	}
	if !res.After.BootFWReady || res.After.TableType != TableMBR || res.After.FSType != FSFAT32 {
		t.Fatalf("post-format GPT wipe not BootFWReady: %+v", res.After)
	}
	if res.After.HasPrimaryGPT || res.After.HasBackupGPT {
		t.Fatalf("GPT signatures survived FormatMBRFAT32: %+v", res.After)
	}

	afterBytes, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !isAllZero(afterBytes[1*512 : 34*512]) {
		t.Error("primary GPT sectors 1..33 were not completely wiped")
	}
	if !isAllZero(afterBytes[(totalSectors-33)*512 : totalSectors*512]) {
		t.Error("backup GPT sectors (last 33 LBAs) were not completely wiped")
	}
	// Verify stale non-zero FAT data from the previous exFAT partition was wiped.
	fatBytes := uint64(res.FATSectors) * 512
	fat1Off := (uint64(FormatStartLBA) + uint64(FAT32ReservedSectors)) * 512
	fat2Off := fat1Off + fatBytes
	if !bytes.Equal(afterBytes[fat1Off:fat1Off+fatBytes], afterBytes[fat2Off:fat2Off+fatBytes]) {
		t.Error("FAT1 != FAT2 after reformatting dirty GPT image")
	}
	if !isAllZero(afterBytes[fat1Off+12 : fat1Off+fatBytes]) {
		t.Error("dirty bytes remained in FAT1 after reformatting")
	}
}

func TestFormatMBRFAT32_Rejections(t *testing.T) {
	// 1. Too-small images (1 MiB and 32 MiB) must be rejected without modifying LBA 0.
	for _, sz := range []int64{1 * 1024 * 1024, 32 * 1024 * 1024} {
		p := createSparseImage(t, sz)
		if _, err := FormatMBRFAT32(p, "SMALL"); !errors.Is(err, ErrDiskTooSmall) {
			t.Errorf("size %d: got err=%v, want ErrDiskTooSmall", sz, err)
		}
		head := make([]byte, 512)
		f, _ := os.Open(p)
		_, _ = f.ReadAt(head, 0)
		_ = f.Close()
		if !isAllZero(head) {
			t.Errorf("rejected too-small image (%d) modified LBA 0", sz)
		}
	}

	// 2. > 2 TiB sparse image must be rejected with ErrCapacityExceeds2TiB.
	over2TiB := createSparseImage(t, MaxMBRBytes+512)
	if _, err := FormatMBRFAT32(over2TiB, "HUGE"); !errors.Is(err, ErrCapacityExceeds2TiB) {
		t.Errorf(">2TiB sparse file: got err=%v, want ErrCapacityExceeds2TiB", err)
	}

	// 3. Non-512B sector size rejected cleanly.
	if err := ValidateFormatGeometry(64*1024*1024, 4096); !errors.Is(err, ErrUnsupportedSectorSize) {
		t.Errorf("4K sector: got err=%v, want ErrUnsupportedSectorSize", err)
	}
	if err := ValidateFormatGeometry(int64(4)<<40, 512); !errors.Is(err, ErrCapacityExceeds2TiB) {
		t.Errorf("4 TiB validate: got err=%v, want ErrCapacityExceeds2TiB", err)
	}
}

func TestComputeFAT32Layout_AllCapacities(t *testing.T) {
	const MiB = int64(1) << 20
	const GiB = int64(1) << 30
	cases := []struct {
		name    string
		bytes   int64
		wantSPC uint8
	}{
		{"34MiB", 34 * MiB, 1},
		{"40MiB", 40 * MiB, 1},
		{"64MiB", 64 * MiB, 1},
		{"128MiB", 128 * MiB, 2},
		{"256MiB", 256 * MiB, 4},
		{"512MiB", 512 * MiB, 8},
		{"4GiB", 4 * GiB, 8},
		{"8GiB", 8 * GiB, 8},
		{"16GiB", 16 * GiB, 16},
		{"32GiB", 32 * GiB, 32},
		{"64GiB", 64 * GiB, 64},
		{"256GiB", 256 * GiB, 64},
		{"1TiB", 1024 * GiB, 64},
		{"Exact2TiB", MaxMBRBytes, 64},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateFormatGeometry(tc.bytes, 512); err != nil {
				t.Fatalf("ValidateFormatGeometry(%s): %v", tc.name, err)
			}
			totalSectors := uint64(tc.bytes) / 512
			lay, err := computeFAT32Layout(totalSectors)
			if err != nil {
				t.Fatalf("computeFAT32Layout(%s): %v", tc.name, err)
			}
			if lay.secPerClus != tc.wantSPC {
				t.Errorf("%s: secPerClus=%d, want %d", tc.name, lay.secPerClus, tc.wantSPC)
			}
			if lay.dataClusters < FAT32MinClusters || lay.dataClusters > FAT32MaxClusters {
				t.Errorf("%s: dataClusters=%d out of FAT32 range", tc.name, lay.dataClusters)
			}
			if uint64(lay.fatSectors)*128 < uint64(lay.dataClusters)+2 {
				t.Errorf("%s: FAT too small (%d sectors for %d clusters)", tc.name, lay.fatSectors, lay.dataClusters)
			}
			used := uint64(lay.rsvdSectors) + uint64(lay.numFATs)*uint64(lay.fatSectors) + uint64(lay.dataClusters)*uint64(lay.secPerClus)
			if used > uint64(lay.partSectors) {
				t.Errorf("%s: layout overflow used=%d > partSectors=%d", tc.name, used, lay.partSectors)
			}
		})
	}
}

func TestSanitizeVolumeLabelAndFormatSize(t *testing.T) {
	clean, padded := SanitizeVolumeLabel("")
	if clean != "NKNREC" || string(padded[:]) != "NKNREC     " {
		t.Fatalf("default label mismatch: %q %q", clean, string(padded[:]))
	}
	clean2, padded2 := SanitizeVolumeLabel("  nkn:z8*rec_0123  ")
	if clean2 != "NKNZ8REC_01" || string(padded2[:]) != "NKNZ8REC_01" {
		t.Fatalf("sanitized label mismatch: %q %q", clean2, string(padded2[:]))
	}
	if got := FormatSizeBytes(64 * 1024 * 1024 * 1024); got != "64.0 GiB" {
		t.Errorf("FormatSizeBytes(64GiB) = %q", got)
	}
	if got := FormatSizeBytes(MaxMBRBytes); got != "2.00 TiB" {
		t.Errorf("FormatSizeBytes(2TiB) = %q", got)
	}
}

func TestListRemovableDisksSmoke(t *testing.T) {
	disks, err := ListRemovableDisks()
	if err != nil {
		t.Fatalf("ListRemovableDisks: %v", err)
	}
	for _, d := range disks {
		if d.DevicePath == "" {
			t.Errorf("empty DevicePath in %+v", d)
		}
		if d.Advice == "" {
			t.Errorf("empty Advice in %+v", d)
		}
		if !d.Removable {
			t.Errorf("non-removable disk returned: %+v", d)
		}
		if runtime.GOOS == "darwin" && (d.BlockPath == "/dev/disk0" || d.DevicePath == "/dev/rdisk0") {
			t.Fatalf("internal macOS system disk0 must never be listed: %+v", d)
		}
	}
}
