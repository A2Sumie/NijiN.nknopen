// Package cardprep provides pure-Go removable disk metadata helpers and a
// one-click MBR + FAT32 boot-card formatter compliant with Microsoft FAT32
// (fatgen103) and Nikon EXPEED 7 BootFW requirements.
package cardprep

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
)

// FAT32 and MBR formatting constants.
const (
	// FormatStartLBA places partition 0 at 1 MiB (LBA 2048), cleanly past LBA 0
	// MBR and LBAs 1..33 primary GPT metadata.
	FormatStartLBA uint32 = 2048

	FAT32ReservedSectors uint16 = 32
	FAT32NumFATs         uint8  = 2
	FAT32RootCluster     uint32 = 2
	FAT32FSInfoSector    uint16 = 1
	FAT32BackupBootSec   uint16 = 6
	FAT32BackupFSInfoSec uint16 = 7
	FAT32MediaDescriptor uint8  = 0xF8

	// FAT32MinClusters is the Microsoft FAT32 specification minimum cluster
	// count (volumes with fewer than 65525 clusters are FAT16/FAT12).
	FAT32MinClusters uint32 = 65525
	// FAT32MaxClusters is the maximum valid 28-bit FAT32 cluster count.
	FAT32MaxClusters uint32 = 0x0FFFFFF4

	// MinFormatSectors is the minimum total 512B disk sectors required for
	// StartLBA(2048) + Rsvd(32) + 2*FAT(512) + 65525 clusters at 1 sector/cluster.
	MinFormatSectors uint64 = uint64(FormatStartLBA) + uint64(FAT32ReservedSectors) + 2*512 + uint64(FAT32MinClusters)
	// MinFormatBytes is the minimum byte capacity (~33.51 MiB) for FormatMBRFAT32.
	MinFormatBytes int64 = int64(MinFormatSectors) * int64(RequiredSectorSize)

	DefaultVolumeLabel = "NKNREC"

	fsInfoLeadSig  uint32 = 0x41615252 // "RRaA"
	fsInfoStrucSig uint32 = 0x61417272 // "rrAa"
	fsInfoTrailSig uint32 = 0xAA550000 // 00 00 55 AA
	gptClearLBAs   uint64 = 33         // header (1) + standard 128-entry array (32)
)

// ErrFormatVerifyFailed is returned if post-format Inspect verification does
// not confirm pure MBR + FAT32 + BootFWReady.
var ErrFormatVerifyFailed = errors.New("cardprep: post-format self-verification failed")

// RemovableDisk describes a removable or external physical storage device
// suitable for inspection or card preparation.
type RemovableDisk struct {
	DevicePath  string   // Raw/block device path for inspect/convert/format (e.g. /dev/rdisk4, \\.\PhysicalDrive2, /dev/sdb)
	BlockPath   string   // OS block device path (e.g. /dev/disk4 on macOS; same as DevicePath elsewhere)
	Name        string   // Human-readable model or media name
	SizeBytes   int64    // Total capacity in bytes
	SectorSize  int      // Logical sector size in bytes (0 if unavailable)
	Bus         string   // Transport/bus (e.g. USB, Secure Digital, Thunderbolt, SD/MMC)
	TableHint   string   // OS-reported partition scheme hint ("MBR", "GPT", "Raw", or "")
	MountPoints []string // Mounted volume roots (e.g. /Volumes/NKNREC, E:\)
	Labels      []string // Mounted volume labels if known
	Removable   bool     // True for removable or external physical storage
	Advice      string   // Actionable preparation or safety note
}

// FormatResult reports the exact geometry written and self-verified by
// FormatMBRFAT32.
type FormatResult struct {
	Path              string
	Label             string
	SizeBytes         int64
	SectorSize        int
	TotalSectors      uint64
	StartLBA          uint32
	PartSectors       uint32
	SectorsPerCluster uint8
	ReservedSectors   uint16
	FATSectors        uint32
	DataClusters      uint32
	VolumeID          uint32
	PrimaryGPTZeroed  bool
	BackupGPTZeroed   bool
	After             DiskInfo
}

type fat32Layout struct {
	startLBA     uint32
	partSectors  uint32
	secPerClus   uint8
	rsvdSectors  uint16
	numFATs      uint8
	fatSectors   uint32
	dataClusters uint32
}

// FormatSizeBytes formats a byte size as a concise IEC human-readable string.
func FormatSizeBytes(n int64) string {
	if n < 0 {
		return "0 B"
	}
	const (
		kib = 1024.0
		mib = kib * 1024.0
		gib = mib * 1024.0
		tib = gib * 1024.0
	)
	f := float64(n)
	switch {
	case f >= tib:
		return fmt.Sprintf("%.2f TiB", f/tib)
	case f >= gib:
		return fmt.Sprintf("%.1f GiB", f/gib)
	case f >= mib:
		return fmt.Sprintf("%.1f MiB", f/mib)
	case f >= kib:
		return fmt.Sprintf("%.1f KiB", f/kib)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func computeDiskAdvice(d *RemovableDisk) string {
	if d.SectorSize > 0 && d.SectorSize != RequiredSectorSize {
		return fmt.Sprintf("Unsupported %dB sector size (Nikon BootFW requires 512B sectors)", d.SectorSize)
	}
	if d.SizeBytes > MaxMBRBytes {
		return "Exceeds 2 TiB MBR LBA32 ceiling; cannot be used as a BootFW boot card"
	}
	if d.SizeBytes > 0 && d.SizeBytes < MinFormatBytes {
		return fmt.Sprintf("Capacity too small (%s < 33.5 MiB) for minimum FAT32 cluster count", FormatSizeBytes(d.SizeBytes))
	}

	var base string
	switch runtime.GOOS {
	case "darwin":
		if len(d.MountPoints) > 0 {
			blk := d.BlockPath
			if blk == "" {
				blk = d.DevicePath
			}
			base = fmt.Sprintf("Mounted (run `diskutil unmountDisk %s` first, then target %s for card-inspect/card-mbr/card-format)", blk, d.DevicePath)
		} else {
			base = fmt.Sprintf("Unmounted; ready to run card-inspect / card-mbr / card-format on %s", d.DevicePath)
		}
	case "windows":
		if len(d.MountPoints) > 0 {
			base = fmt.Sprintf("Mounted at %s (stage files to volume root; raw card-mbr/card-format on %s requires Administrator)", strings.Join(d.MountPoints, ","), d.DevicePath)
		} else {
			base = fmt.Sprintf("Unmounted; run card-inspect / card-format on %s as Administrator", d.DevicePath)
		}
	default:
		if len(d.MountPoints) > 0 {
			base = fmt.Sprintf("Mounted (unmount partitions first, then target %s for card-inspect/card-mbr/card-format)", d.DevicePath)
		} else {
			base = fmt.Sprintf("Unmounted; ready to run card-inspect / card-mbr / card-format on %s", d.DevicePath)
		}
	}

	switch strings.ToUpper(d.TableHint) {
	case "GPT":
		base += "; currently GPT, recommend card-mbr (lossless) or card-format (fresh)"
	case "MBR":
		base += "; currently MBR, run card-inspect to verify BootFWReady"
	}
	return base
}

// ValidateFormatGeometry checks whether a disk of size bytes and sectorSize
// bytes/sector can be formatted as MBR + FAT32 for Nikon BootFW.
func ValidateFormatGeometry(size int64, sectorSize int) error {
	if sectorSize != RequiredSectorSize {
		return fmt.Errorf("%w: got %d", ErrUnsupportedSectorSize, sectorSize)
	}
	if size > MaxMBRBytes {
		return fmt.Errorf("%w: %d bytes", ErrCapacityExceeds2TiB, size)
	}
	if size < MinFormatBytes {
		return fmt.Errorf("%w: %d bytes (need >= %d bytes for MBR + FAT32)", ErrDiskTooSmall, size, MinFormatBytes)
	}
	totalSectors := uint64(size) / uint64(RequiredSectorSize)
	_, err := computeFAT32Layout(totalSectors)
	return err
}

// SanitizeVolumeLabel normalizes a FAT32 volume label to 1..11 uppercase ASCII
// characters, falling back to DefaultVolumeLabel ("NKNREC") if empty.
func SanitizeVolumeLabel(label string) (string, [11]byte) {
	raw := strings.ToUpper(strings.TrimSpace(label))
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < 11; i++ {
		c := raw[i]
		if isValidFATLabelChar(c) {
			b.WriteByte(c)
		}
	}
	clean := strings.TrimSpace(b.String())
	if clean == "" {
		clean = DefaultVolumeLabel
	}
	var padded [11]byte
	for i := range padded {
		padded[i] = ' '
	}
	copy(padded[:], clean)
	return clean, padded
}

func isValidFATLabelChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case ' ', '_', '-', '!', '#', '$', '%', '&', '\'', '(', ')', '@', '^', '{', '}', '~':
		return true
	}
	return false
}

// FormatMBRFAT32 destructively wipes existing partition tables (including
// primary and backup GPT headers/arrays), writes a bootable MBR Entry 0
// (boot=0x80, type=0x0C FAT32 LBA, StartLBA=2048), formats a spec-compliant
// FAT32 filesystem (VBR + backup VBR, FSInfo + backup FSInfo, FAT1 + FAT2, and
// clean root directory with volume label), and self-verifies via Inspect(path).
func FormatMBRFAT32(path string, label string) (FormatResult, error) {
	cleanLabel, paddedLabel := SanitizeVolumeLabel(label)

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return FormatResult{}, err
	}

	var closeErr error
	closed := false
	closeOnce := func() error {
		if closed {
			return closeErr
		}
		closed = true
		closeErr = f.Close()
		return closeErr
	}
	defer func() {
		if !closed {
			_ = closeOnce()
		}
	}()

	size, sectorSize, err := queryDiskGeometry(f)
	if err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: geometry query %s: %w", path, err)
	}
	if err := ValidateFormatGeometry(size, sectorSize); err != nil {
		return FormatResult{}, err
	}

	totalSectors := uint64(size) / uint64(RequiredSectorSize)
	layout, err := computeFAT32Layout(totalSectors)
	if err != nil {
		return FormatResult{}, err
	}

	// Best-effort probe of any pre-existing GPT so custom AlternateLBA or entry
	// arrays are also cleared before writing the fresh filesystem.
	var extraZeroLBAs []uint64
	if prev, perr := InspectReaderAt(f, size, sectorSize); perr == nil {
		if prev.PrimaryGPT != nil && prev.PrimaryGPT.AlternateLBA > 1 && prev.PrimaryGPT.AlternateLBA < totalSectors {
			extraZeroLBAs = append(extraZeroLBAs, prev.PrimaryGPT.AlternateLBA)
		}
		if prev.BackupGPT != nil && prev.BackupGPT.MyLBA > 1 && prev.BackupGPT.MyLBA < totalSectors {
			extraZeroLBAs = append(extraZeroLBAs, prev.BackupGPT.MyLBA)
		}
	}

	// 1. Zero primary GPT (LBAs 1..33) and backup GPT (last 33 LBAs).
	if err := zeroSectorRange(f, 1, gptClearLBAs); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: zero primary GPT: %w", err)
	}
	if totalSectors > gptClearLBAs {
		if err := zeroSectorRange(f, totalSectors-gptClearLBAs, gptClearLBAs); err != nil {
			return FormatResult{}, fmt.Errorf("cardprep: zero backup GPT: %w", err)
		}
	}
	zeroSec := make([]byte, RequiredSectorSize)
	for _, lba := range extraZeroLBAs {
		if lba >= 1 && lba < totalSectors {
			if err := writeSector(f, lba, zeroSec); err != nil {
				return FormatResult{}, fmt.Errorf("cardprep: zero extra GPT LBA %d: %w", lba, err)
			}
		}
	}

	// 2. Zero reserved sectors [StartLBA .. StartLBA+31], then write VBR + FSInfo
	// and their backups at +6 and +7.
	startLBA := uint64(layout.startLBA)
	if err := zeroSectorRange(f, startLBA, uint64(layout.rsvdSectors)); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: zero FAT32 reserved area: %w", err)
	}

	now := time.Now()
	volID := uint32(now.UnixNano() ^ (now.Unix() << 16))
	if volID == 0 {
		volID = 0x4E4B4E37
	}

	vbr := buildFAT32VBR(layout, paddedLabel, volID)
	fsInfo := buildFAT32FSInfo(layout)

	if err := writeSector(f, startLBA, vbr); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: write VBR: %w", err)
	}
	if err := writeSector(f, startLBA+uint64(FAT32FSInfoSector), fsInfo); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: write FSInfo: %w", err)
	}
	if err := writeSector(f, startLBA+uint64(FAT32BackupBootSec), vbr); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: write backup VBR: %w", err)
	}
	if err := writeSector(f, startLBA+uint64(FAT32BackupFSInfoSec), fsInfo); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: write backup FSInfo: %w", err)
	}

	// 3. Write FAT1 and FAT2 (media descriptor 0xF8 + EOC for entries 0, 1, 2;
	// remaining FAT sectors zeroed in large aligned chunks).
	fatSec0 := buildFAT32FirstSector()
	fat1LBA := startLBA + uint64(layout.rsvdSectors)
	fat2LBA := fat1LBA + uint64(layout.fatSectors)
	for idx, fatBase := range []uint64{fat1LBA, fat2LBA} {
		if err := writeSector(f, fatBase, fatSec0); err != nil {
			return FormatResult{}, fmt.Errorf("cardprep: write FAT%d sector 0: %w", idx+1, err)
		}
		if layout.fatSectors > 1 {
			if err := zeroSectorRange(f, fatBase+1, uint64(layout.fatSectors-1)); err != nil {
				return FormatResult{}, fmt.Errorf("cardprep: zero FAT%d tail: %w", idx+1, err)
			}
		}
	}

	// 4. Write clean root directory cluster (cluster 2) with volume label entry.
	dataStartLBA := fat1LBA + uint64(layout.numFATs)*uint64(layout.fatSectors)
	rootCluster := buildFAT32RootCluster(layout.secPerClus, paddedLabel, now)
	if err := writeSectorsAt(f, dataStartLBA, rootCluster); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: write root directory: %w", err)
	}

	// 5. Commit bootable MBR at LBA 0 last.
	diskSig := volID ^ 0x4E4B4E37
	if diskSig == 0 {
		diskSig = 0x4E4B4E01
	}
	mbr := buildBootableMBR(layout.startLBA, layout.partSectors, MBRTypeFAT32LBA, diskSig)
	if err := writeSector(f, 0, mbr); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: write MBR: %w", err)
	}

	if err := f.Sync(); err != nil {
		// On regular files Sync must succeed; on unbuffered character devices
		// some kernels may return ENOTTY/EINVAL for fsync.
		if fi, serr := f.Stat(); serr != nil || fi.Mode().IsRegular() {
			return FormatResult{}, fmt.Errorf("cardprep: sync disk: %w", err)
		}
	}
	if err := closeOnce(); err != nil {
		return FormatResult{}, fmt.Errorf("cardprep: close disk: %w", err)
	}

	// 6. Self-verify by reopening read-only and running cardprep.Inspect(path).
	after, err := Inspect(path)
	if err != nil {
		return FormatResult{}, fmt.Errorf("%w: inspect failed: %v", ErrFormatVerifyFailed, err)
	}
	if after.TableType != TableMBR || after.FSType != FSFAT32 || after.HasPrimaryGPT || after.HasBackupGPT || !after.BootFWReady {
		return FormatResult{}, fmt.Errorf("%w: table=%s fs=%s primaryGPT=%v backupGPT=%v ready=%v issues=%v",
			ErrFormatVerifyFailed, after.TableType, after.FSType, after.HasPrimaryGPT, after.HasBackupGPT, after.BootFWReady, after.Issues)
	}

	return FormatResult{
		Path:              path,
		Label:             cleanLabel,
		SizeBytes:         size,
		SectorSize:        sectorSize,
		TotalSectors:      totalSectors,
		StartLBA:          layout.startLBA,
		PartSectors:       layout.partSectors,
		SectorsPerCluster: layout.secPerClus,
		ReservedSectors:   layout.rsvdSectors,
		FATSectors:        layout.fatSectors,
		DataClusters:      layout.dataClusters,
		VolumeID:          volID,
		PrimaryGPTZeroed:  !after.HasPrimaryGPT,
		BackupGPTZeroed:   !after.HasBackupGPT,
		After:             after,
	}, nil
}

func computeFAT32Layout(totalSectors uint64) (fat32Layout, error) {
	if totalSectors <= uint64(FormatStartLBA) {
		return fat32Layout{}, fmt.Errorf("%w: %d sectors", ErrDiskTooSmall, totalSectors)
	}
	partSectors := totalSectors - uint64(FormatStartLBA)
	if partSectors > MaxMBRLBA || uint64(FormatStartLBA)+partSectors-1 > MaxMBRLBA {
		return fat32Layout{}, fmt.Errorf("%w: partition sectors %d exceeds LBA32", ErrCapacityExceeds2TiB, partSectors)
	}

	candidates := candidateSectorsPerCluster(partSectors)
	for _, spc := range candidates {
		fatSz, clusters, ok := calcFAT32Geometry(partSectors, uint64(FAT32ReservedSectors), uint64(FAT32NumFATs), uint64(spc))
		if !ok {
			continue
		}
		if clusters >= uint64(FAT32MinClusters) && clusters <= uint64(FAT32MaxClusters) {
			return fat32Layout{
				startLBA:     FormatStartLBA,
				partSectors:  uint32(partSectors),
				secPerClus:   spc,
				rsvdSectors:  FAT32ReservedSectors,
				numFATs:      FAT32NumFATs,
				fatSectors:   uint32(fatSz),
				dataClusters: uint32(clusters),
			}, nil
		}
	}
	return fat32Layout{}, fmt.Errorf("%w: %d partition sectors cannot hold >= %d FAT32 clusters", ErrDiskTooSmall, partSectors, FAT32MinClusters)
}

// candidateSectorsPerCluster returns standard Microsoft fatgen103 cluster sizes
// (4 KiB .. 32 KiB for real SD/CFexpress cards, and 512 B .. 2 KiB for compact
// test images down to ~33.5 MiB).
func candidateSectorsPerCluster(partSectors uint64) []uint8 {
	switch {
	case partSectors > 67108864: // > 32 GiB .. 2 TiB -> 32 KiB clusters
		return []uint8{64}
	case partSectors > 33554432: // > 16 GiB .. 32 GiB -> 16 KiB clusters
		return []uint8{32, 64}
	case partSectors > 16777216: // > 8 GiB .. 16 GiB -> 8 KiB clusters
		return []uint8{16, 32}
	case partSectors > 532480: // > 260 MiB .. 8 GiB -> 4 KiB clusters
		return []uint8{8, 16}
	default: // compact images (33.5 MiB .. 260 MiB)
		return []uint8{8, 4, 2, 1}
	}
}

func calcFAT32Geometry(partSectors, rsvd, numFATs, spc uint64) (fatSectors, clusters uint64, ok bool) {
	if partSectors <= rsvd || spc == 0 || numFATs == 0 {
		return 0, 0, false
	}
	tmpVal1 := partSectors - rsvd
	tmpVal2 := (256*spc + numFATs) / 2
	if tmpVal2 == 0 {
		return 0, 0, false
	}
	fatSz := (tmpVal1 + tmpVal2 - 1) / tmpVal2

	// Ensure fatSz is large enough to map every data cluster + 2 reserved slots,
	// then tighten down to the exact minimal valid FATSz32.
	for i := 0; i < 8; i++ {
		if numFATs*fatSz >= tmpVal1 {
			return 0, 0, false
		}
		dataSec := tmpVal1 - numFATs*fatSz
		clus := dataSec / spc
		needed := (clus + 2 + 127) / 128
		if fatSz < needed {
			fatSz = needed
			continue
		}
		if fatSz > needed && fatSz > 1 {
			tryF := fatSz - 1
			if numFATs*tryF < tmpVal1 {
				tryClus := (tmpVal1 - numFATs*tryF) / spc
				tryNeeded := (tryClus + 2 + 127) / 128
				if tryF >= tryNeeded {
					fatSz = tryF
					continue
				}
			}
		}
		return fatSz, clus, true
	}

	if numFATs*fatSz >= tmpVal1 {
		return 0, 0, false
	}
	dataSec := tmpVal1 - numFATs*fatSz
	clus := dataSec / spc
	needed := (clus + 2 + 127) / 128
	if fatSz < needed {
		return 0, 0, false
	}
	return fatSz, clus, true
}

func buildBootableMBR(startLBA, numSectors uint32, partType byte, diskSig uint32) []byte {
	mbr := make([]byte, RequiredSectorSize)
	binary.LittleEndian.PutUint32(mbr[440:444], diskSig)

	e0 := mbr[MBRTableOffset : MBRTableOffset+MBREntrySize]
	e0[0] = MBRFlagBootable
	sh, ss, sc := lbaToCHS(uint64(startLBA))
	e0[1], e0[2], e0[3] = sh, ss, sc
	e0[4] = partType
	eh, es, ec := lbaToCHS(uint64(startLBA) + uint64(numSectors) - 1)
	e0[5], e0[6], e0[7] = eh, es, ec
	binary.LittleEndian.PutUint32(e0[8:12], startLBA)
	binary.LittleEndian.PutUint32(e0[12:16], numSectors)

	mbr[MBRSignatureOffset] = 0x55
	mbr[MBRSignatureOffset+1] = 0xAA
	return mbr
}

func lbaToCHS(lba uint64) (head, secCylHi, cylLo byte) {
	const (
		hpc = 255
		spt = 63
	)
	cyl := lba / (hpc * spt)
	if cyl >= 1024 {
		return 0xFE, 0xFF, 0xFF
	}
	rem := lba % (hpc * spt)
	h := rem / spt
	s := (rem % spt) + 1
	return byte(h), byte((s & 0x3F) | ((cyl >> 2) & 0xC0)), byte(cyl & 0xFF)
}

func buildFAT32VBR(layout fat32Layout, paddedLabel [11]byte, volID uint32) []byte {
	vbr := make([]byte, RequiredSectorSize)
	vbr[0], vbr[1], vbr[2] = 0xEB, 0x58, 0x90
	copy(vbr[3:11], "MSDOS5.0")
	binary.LittleEndian.PutUint16(vbr[11:13], uint16(RequiredSectorSize)) // BPB_BytsPerSec
	vbr[13] = layout.secPerClus                                           // BPB_SecPerClus
	binary.LittleEndian.PutUint16(vbr[14:16], layout.rsvdSectors)         // BPB_RsvdSecCnt
	vbr[16] = layout.numFATs                                              // BPB_NumFATs
	binary.LittleEndian.PutUint16(vbr[17:19], 0)                          // BPB_RootEntCnt (0 for FAT32)
	binary.LittleEndian.PutUint16(vbr[19:21], 0)                          // BPB_TotSec16 (0 for FAT32)
	vbr[21] = FAT32MediaDescriptor                                        // BPB_Media (0xF8)
	binary.LittleEndian.PutUint16(vbr[22:24], 0)                          // BPB_FATSz16 (0 for FAT32)
	binary.LittleEndian.PutUint16(vbr[24:26], 63)                         // BPB_SecPerTrk
	binary.LittleEndian.PutUint16(vbr[26:28], 255)                        // BPB_NumHeads
	binary.LittleEndian.PutUint32(vbr[28:32], layout.startLBA)            // BPB_HiddSec
	binary.LittleEndian.PutUint32(vbr[32:36], layout.partSectors)         // BPB_TotSec32
	binary.LittleEndian.PutUint32(vbr[36:40], layout.fatSectors)          // BPB_FATSz32
	binary.LittleEndian.PutUint16(vbr[40:42], 0)                          // BPB_ExtFlags
	binary.LittleEndian.PutUint16(vbr[42:44], 0)                          // BPB_FSVer
	binary.LittleEndian.PutUint32(vbr[44:48], FAT32RootCluster)           // BPB_RootClus (2)
	binary.LittleEndian.PutUint16(vbr[48:50], FAT32FSInfoSector)          // BPB_FSInfo (1)
	binary.LittleEndian.PutUint16(vbr[50:52], FAT32BackupBootSec)         // BPB_BkBootSec (6)
	vbr[64] = 0x80                                                        // BS_DrvNum
	vbr[65] = 0x00                                                        // BS_Reserved1
	vbr[66] = 0x29                                                        // BS_BootSig
	binary.LittleEndian.PutUint32(vbr[67:71], volID)                      // BS_VolID
	copy(vbr[71:82], paddedLabel[:])                                      // BS_VolLab
	copy(vbr[82:90], "FAT32   ")                                          // BS_FilSysType
	vbr[510] = 0x55
	vbr[511] = 0xAA
	return vbr
}

func buildFAT32FSInfo(layout fat32Layout) []byte {
	fsi := make([]byte, RequiredSectorSize)
	binary.LittleEndian.PutUint32(fsi[0:4], fsInfoLeadSig)
	binary.LittleEndian.PutUint32(fsi[484:488], fsInfoStrucSig)
	freeCount := uint32(0)
	if layout.dataClusters > 1 {
		freeCount = layout.dataClusters - 1 // cluster 2 is used by root directory
	}
	binary.LittleEndian.PutUint32(fsi[488:492], freeCount)
	binary.LittleEndian.PutUint32(fsi[492:496], 3) // next free cluster
	binary.LittleEndian.PutUint32(fsi[508:512], fsInfoTrailSig)
	return fsi
}

func buildFAT32FirstSector() []byte {
	sec := make([]byte, RequiredSectorSize)
	binary.LittleEndian.PutUint32(sec[0:4], 0x0FFFFFF0|uint32(FAT32MediaDescriptor)) // FAT[0] = 0x0FFFFFF8
	binary.LittleEndian.PutUint32(sec[4:8], 0x0FFFFFFF)                              // FAT[1] = clean EOC
	binary.LittleEndian.PutUint32(sec[8:12], 0x0FFFFFFF)                             // FAT[2] = root dir EOC
	return sec
}

func buildFAT32RootCluster(secPerClus uint8, paddedLabel [11]byte, ts time.Time) []byte {
	buf := make([]byte, int(secPerClus)*RequiredSectorSize)
	// Directory entry 0: ATTR_VOLUME_ID (0x08).
	copy(buf[0:11], paddedLabel[:])
	buf[11] = 0x08
	dosTime, dosDate := encodeDOSTimeDate(ts)
	binary.LittleEndian.PutUint16(buf[22:24], dosTime)
	binary.LittleEndian.PutUint16(buf[24:26], dosDate)
	return buf
}

func encodeDOSTimeDate(t time.Time) (dosTime, dosDate uint16) {
	y := t.Year()
	if y < 1980 {
		y = 1980
	} else if y > 2107 {
		y = 2107
	}
	dosTime = uint16((t.Hour()&0x1F)<<11 | (t.Minute()&0x3F)<<5 | ((t.Second() / 2) & 0x1F))
	dosDate = uint16(((y-1980)&0x7F)<<9 | (int(t.Month())&0x0F)<<5 | (t.Day() & 0x1F))
	return dosTime, dosDate
}

func zeroSectorRange(w io.WriterAt, startLBA, count uint64) error {
	if count == 0 {
		return nil
	}
	const maxChunkSectors uint64 = 2048 // 1 MiB per aligned WriteAt
	bufSectors := count
	if bufSectors > maxChunkSectors {
		bufSectors = maxChunkSectors
	}
	zeros := make([]byte, bufSectors*uint64(RequiredSectorSize))
	cur := startLBA
	rem := count
	for rem > 0 {
		nSec := rem
		if nSec > bufSectors {
			nSec = bufSectors
		}
		if err := writeSectorsAt(w, cur, zeros[:nSec*uint64(RequiredSectorSize)]); err != nil {
			return err
		}
		cur += nSec
		rem -= nSec
	}
	return nil
}

func writeSectorsAt(w io.WriterAt, lba uint64, data []byte) error {
	if len(data)%RequiredSectorSize != 0 {
		return fmt.Errorf("sector write length %d is not a multiple of %d", len(data), RequiredSectorSize)
	}
	off := int64(lba) * int64(RequiredSectorSize)
	n, err := w.WriteAt(data, off)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}
