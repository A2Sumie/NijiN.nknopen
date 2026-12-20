// Package cardprep implements lossless MBR-to-GPT conversion and MBR partition 0
// bootable flag (0x80 <-> 0x00) toggling for Nikon EXPEED 7 memory cards.
package cardprep

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

// Additional sentinel errors for MBR-to-GPT conversion and boot-flag toggling.
var (
	ErrNotPureMBR             = errors.New("cardprep: disk is not a pure MBR partition table (convert GPT->MBR first)")
	ErrInsufficientTailForGPT = errors.New("cardprep: fewer than 33 free sectors after partition end for backup GPT")
)

const (
	gptStandardEntries    = 128
	gptStandardEntrySize  = 128
	gptStandardArrayLBAs  = 32 // 128 * 128 / 512
	gptStandardMetaSectors = 33 // 1 header + 32 entry array sectors
	gptFirstUsableLBA     = 34 // LBA 0 (PMBR) + LBA 1 (hdr) + LBAs 2..33 (entries)
)

// BootFlagResult reports what SetMBRBootFlag changed and verified.
type BootFlagResult struct {
	OldFlag byte
	NewFlag byte
	After   DiskInfo
}

// ConvertToGPTResult reports what ConvertMBRToGPT wrote and verified.
type ConvertToGPTResult struct {
	FSType          FilesystemKind
	FirstLBA        uint64
	LastLBA         uint64
	NumSectors      uint64
	PrimaryHeaderLBA uint64
	BackupHeaderLBA uint64
	After           DiskInfo
}

// TailFreeSectors returns the number of free sectors after the target partition
// (needed >= 33 to write a backup GPT entry array + header losslessly).
func (d DiskInfo) TailFreeSectors() uint64 {
	if d.TargetSectors == 0 || d.TargetStartLBA+d.TargetSectors > d.TotalSectors {
		return 0
	}
	return d.TotalSectors - (d.TargetStartLBA + d.TargetSectors)
}

// CanConvertMBRToGPT reports whether this disk can be losslessly converted
// from MBR to GPT without touching any filesystem or partition data sectors.
func (d DiskInfo) CanConvertMBRToGPT() (bool, string) {
	if d.TableType == TableGPT {
		return false, "already GPT"
	}
	if d.TableType != TableMBR && d.TableType != TableHybrid {
		return false, fmt.Sprintf("unsupported table type %s", d.TableType)
	}
	e0 := d.MBREntries[0]
	if e0.Empty() || e0.PartType == MBRTypeGPTProt {
		return false, "MBR entry 0 is empty"
	}
	if d.FSType != FSFAT32 && d.FSType != FSExFAT {
		return false, fmt.Sprintf("unsupported filesystem %s (need FAT32 or exFAT)", d.FSType)
	}
	if d.TotalSectors < 68 {
		return false, "disk too small for GPT metadata"
	}
	if uint64(e0.StartLBA) < gptFirstUsableLBA {
		return false, fmt.Sprintf("partition start LBA %d < 34 overlaps primary GPT", e0.StartLBA)
	}
	tail := d.TailFreeSectors()
	if tail < gptStandardMetaSectors {
		return false, fmt.Sprintf("only %d free tail sectors (< 33 needed for backup GPT)", tail)
	}
	return true, ""
}

// SetMBRBootFlag toggles MBR entry 0's bootable flag (offset 0x1BE) between
// 0x80 (active, Nikon BootFW SAPP boot enabled) and 0x00 (inactive, normal boot)
// without altering any partition bounds or filesystem sectors.
func SetMBRBootFlag(diskPath string, active bool) (BootFlagResult, error) {
	h, err := openRawDiskRW(diskPath)
	if err != nil {
		return BootFlagResult{}, err
	}
	defer h.Close()

	size, sectorSize, err := queryDiskGeometry(h.file)
	if err != nil {
		return BootFlagResult{}, fmt.Errorf("cardprep: geometry query %s: %w", diskPath, err)
	}
	info, err := InspectReaderAt(h.file, size, sectorSize)
	if err != nil {
		return BootFlagResult{}, err
	}
	if info.TableType != TableMBR || info.HasPrimaryGPT || info.HasBackupGPT {
		return BootFlagResult{}, fmt.Errorf("%w: detected %s", ErrNotPureMBR, info.TableType)
	}
	e0 := info.MBREntries[0]
	if e0.Empty() || (info.FSType != FSFAT32 && info.FSType != FSExFAT) {
		return BootFlagResult{}, ErrNoSupportedPartition
	}

	wantFlag := byte(0x00)
	if active {
		wantFlag = MBRFlagBootable
	}
	oldFlag := e0.BootFlag
	if oldFlag == wantFlag {
		info.Path = diskPath
		return BootFlagResult{
			OldFlag: oldFlag,
			NewFlag: wantFlag,
			After:   info,
		}, nil
	}

	mbr, err := readSector(h.file, 0)
	if err != nil {
		return BootFlagResult{}, fmt.Errorf("cardprep: read MBR: %w", err)
	}
	mbr[MBRTableOffset] = wantFlag
	mbr[MBRSignatureOffset] = 0x55
	mbr[MBRSignatureOffset+1] = 0xAA

	if err := writeSector(h.file, 0, mbr); err != nil {
		return BootFlagResult{}, fmt.Errorf("cardprep: write MBR: %w", err)
	}
	if err := h.SyncAndRefresh(); err != nil {
		return BootFlagResult{}, fmt.Errorf("cardprep: sync disk: %w", err)
	}

	after, err := InspectReaderAt(h.file, size, sectorSize)
	if err != nil {
		return BootFlagResult{}, fmt.Errorf("cardprep: post-flag inspect: %w", err)
	}
	after.Path = diskPath
	if after.MBREntries[0].BootFlag != wantFlag {
		return BootFlagResult{}, fmt.Errorf("cardprep: boot flag verification failed: got 0x%02x want 0x%02x", after.MBREntries[0].BootFlag, wantFlag)
	}
	return BootFlagResult{
		OldFlag: oldFlag,
		NewFlag: wantFlag,
		After:   after,
	}, nil
}

// ConvertMBRToGPT losslessly converts a pure MBR (or Hybrid MBR) disk carrying
// a FAT32 or exFAT partition 0 into a standards-compliant UEFI GPT disk
// (protective MBR 0xEE + primary GPT LBA 1..33 + backup GPT last 33 LBAs)
// without touching any partition data sectors. Refuses cleanly if the partition
// overlaps primary GPT (StartLBA < 34) or leaves fewer than 33 free tail sectors.
func ConvertMBRToGPT(diskPath string) (ConvertToGPTResult, error) {
	h, err := openRawDiskRW(diskPath)
	if err != nil {
		return ConvertToGPTResult{}, err
	}
	defer h.Close()

	size, sectorSize, err := queryDiskGeometry(h.file)
	if err != nil {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: geometry query %s: %w", diskPath, err)
	}
	info, err := InspectReaderAt(h.file, size, sectorSize)
	if err != nil {
		return ConvertToGPTResult{}, err
	}

	// Idempotent fast-path: already pure valid GPT.
	if info.TableType == TableGPT && info.HasPrimaryGPT && info.HasBackupGPT &&
		info.TargetSectors > 0 && (info.FSType == FSFAT32 || info.FSType == FSExFAT) {
		info.Path = diskPath
		return ConvertToGPTResult{
			FSType:           info.FSType,
			FirstLBA:         info.TargetStartLBA,
			LastLBA:          info.TargetStartLBA + info.TargetSectors - 1,
			NumSectors:       info.TargetSectors,
			PrimaryHeaderLBA: 1,
			BackupHeaderLBA:  info.TotalSectors - 1,
			After:            info,
		}, nil
	}

	if info.TableType != TableMBR && info.TableType != TableHybrid {
		return ConvertToGPTResult{}, fmt.Errorf("%w: detected %s", ErrNotPureMBR, info.TableType)
	}
	e0 := info.MBREntries[0]
	if e0.Empty() || e0.PartType == MBRTypeGPTProt || (info.FSType != FSFAT32 && info.FSType != FSExFAT) {
		return ConvertToGPTResult{}, ErrNoSupportedPartition
	}

	totalSectors := info.TotalSectors
	if totalSectors < 68 {
		return ConvertToGPTResult{}, fmt.Errorf("%w: total sectors %d < 68", ErrDiskTooSmall, totalSectors)
	}

	firstLBA := uint64(e0.StartLBA)
	numSectors := uint64(e0.NumSectors)
	if numSectors == 0 || firstLBA+numSectors > totalSectors {
		return ConvertToGPTResult{}, fmt.Errorf("%w: start=%d count=%d total=%d", ErrNoSupportedPartition, firstLBA, numSectors, totalSectors)
	}
	lastLBA := firstLBA + numSectors - 1

	backupHeaderLBA := totalSectors - 1
	backupEntriesLBA := backupHeaderLBA - gptStandardArrayLBAs
	lastUsableLBA := backupEntriesLBA - 1

	if firstLBA < gptFirstUsableLBA {
		return ConvertToGPTResult{}, fmt.Errorf("%w: partition StartLBA %d overlaps primary GPT [1..33]", ErrPartitionOverlapGPT, firstLBA)
	}
	if lastLBA > lastUsableLBA {
		return ConvertToGPTResult{}, fmt.Errorf("%w: partition LastLBA %d > LastUsableLBA %d (only %d free tail sectors, need >= 33)",
			ErrInsufficientTailForGPT, lastLBA, lastUsableLBA, totalSectors-(lastLBA+1))
	}

	diskGUID := newRandomGUID()
	partGUID := newRandomGUID()

	// Build 128-entry GPT partition array (16,384 bytes = 32 sectors).
	entries := make([]byte, gptStandardEntries*gptStandardEntrySize)
	copy(entries[0:16], guidBasicData[:])
	copy(entries[16:32], partGUID[:])
	binary.LittleEndian.PutUint64(entries[32:40], firstLBA)
	binary.LittleEndian.PutUint64(entries[40:48], lastLBA)
	binary.LittleEndian.PutUint64(entries[48:56], 0)
	// UTF-16LE partition name: "Basic data partition"
	partName := "Basic data partition"
	for i := 0; i < len(partName) && 56+i*2+1 < 128; i++ {
		entries[56+i*2] = partName[i]
		entries[56+i*2+1] = 0
	}
	entriesCRC := crc32.ChecksumIEEE(entries)

	buildHeader := func(myLBA, altLBA, entryLBA uint64) []byte {
		hdr := make([]byte, RequiredSectorSize)
		copy(hdr[0:8], GPTSignature)
		binary.LittleEndian.PutUint32(hdr[8:12], GPTRevision1)
		binary.LittleEndian.PutUint32(hdr[12:16], GPTMinHeaderSize)
		binary.LittleEndian.PutUint64(hdr[24:32], myLBA)
		binary.LittleEndian.PutUint64(hdr[32:40], altLBA)
		binary.LittleEndian.PutUint64(hdr[40:48], gptFirstUsableLBA)
		binary.LittleEndian.PutUint64(hdr[48:56], lastUsableLBA)
		copy(hdr[56:72], diskGUID[:])
		binary.LittleEndian.PutUint64(hdr[72:80], entryLBA)
		binary.LittleEndian.PutUint32(hdr[80:84], gptStandardEntries)
		binary.LittleEndian.PutUint32(hdr[84:88], gptStandardEntrySize)
		binary.LittleEndian.PutUint32(hdr[88:92], entriesCRC)
		hdrCRC := crc32.ChecksumIEEE(hdr[:GPTMinHeaderSize])
		binary.LittleEndian.PutUint32(hdr[16:20], hdrCRC)
		return hdr
	}

	priHdr := buildHeader(1, backupHeaderLBA, 2)
	bakHdr := buildHeader(backupHeaderLBA, 1, backupEntriesLBA)

	// Build Protective MBR (LBA 0) preserving bootstrap bytes [0..445].
	pmbr, err := readSector(h.file, 0)
	if err != nil {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: read LBA 0: %w", err)
	}
	for i := MBRTableOffset; i < RequiredSectorSize; i++ {
		pmbr[i] = 0
	}
	pe0 := pmbr[MBRTableOffset : MBRTableOffset+MBREntrySize]
	pe0[0] = 0x00 // Protective MBR MUST NOT be marked bootable (UEFI spec)
	pe0[1], pe0[2], pe0[3] = 0x00, 0x02, 0x00
	pe0[4] = MBRTypeGPTProt
	pe0[5], pe0[6], pe0[7] = 0xFF, 0xFF, 0xFF
	binary.LittleEndian.PutUint32(pe0[8:12], 1)
	protSectors := totalSectors - 1
	if protSectors > MaxMBRLBA {
		protSectors = MaxMBRLBA
	}
	binary.LittleEndian.PutUint32(pe0[12:16], uint32(protSectors))
	pmbr[MBRSignatureOffset] = 0x55
	pmbr[MBRSignatureOffset+1] = 0xAA

	// Crash-safe write sequence: backup GPT -> primary GPT -> protective MBR last.
	for i := uint64(0); i < gptStandardArrayLBAs; i++ {
		lba := backupEntriesLBA + i
		if lba >= firstLBA && lba <= lastLBA {
			return ConvertToGPTResult{}, fmt.Errorf("%w: refused backup entry write at LBA %d", ErrPartitionOverlapGPT, lba)
		}
		sec := entries[i*uint64(RequiredSectorSize) : (i+1)*uint64(RequiredSectorSize)]
		if err := writeSector(h.file, lba, sec); err != nil {
			return ConvertToGPTResult{}, fmt.Errorf("cardprep: write backup GPT entry LBA %d: %w", lba, err)
		}
	}
	if err := writeSector(h.file, backupHeaderLBA, bakHdr); err != nil {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: write backup GPT header: %w", err)
	}

	for i := uint64(0); i < gptStandardArrayLBAs; i++ {
		lba := 2 + i
		if lba >= firstLBA && lba <= lastLBA {
			return ConvertToGPTResult{}, fmt.Errorf("%w: refused primary entry write at LBA %d", ErrPartitionOverlapGPT, lba)
		}
		sec := entries[i*uint64(RequiredSectorSize) : (i+1)*uint64(RequiredSectorSize)]
		if err := writeSector(h.file, lba, sec); err != nil {
			return ConvertToGPTResult{}, fmt.Errorf("cardprep: write primary GPT entry LBA %d: %w", lba, err)
		}
	}
	if err := writeSector(h.file, 1, priHdr); err != nil {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: write primary GPT header: %w", err)
	}
	if err := writeSector(h.file, 0, pmbr); err != nil {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: write protective MBR: %w", err)
	}

	if err := h.SyncAndRefresh(); err != nil {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: sync disk: %w", err)
	}

	after, err := InspectReaderAt(h.file, size, sectorSize)
	if err != nil {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: post-GPT inspect: %w", err)
	}
	after.Path = diskPath
	if after.TableType != TableGPT || !after.HasPrimaryGPT || !after.HasBackupGPT ||
		after.FSType != info.FSType || after.TargetStartLBA != firstLBA || after.TargetSectors != numSectors {
		return ConvertToGPTResult{}, fmt.Errorf("cardprep: post-GPT verification failed: table=%s pri=%v bak=%v fs=%s lba=%d+%d",
			after.TableType, after.HasPrimaryGPT, after.HasBackupGPT, after.FSType, after.TargetStartLBA, after.TargetSectors)
	}

	return ConvertToGPTResult{
		FSType:           info.FSType,
		FirstLBA:         firstLBA,
		LastLBA:          lastLBA,
		NumSectors:       numSectors,
		PrimaryHeaderLBA: 1,
		BackupHeaderLBA:  backupHeaderLBA,
		After:            after,
	}, nil
}

func newRandomGUID() [16]byte {
	var g [16]byte
	if _, err := rand.Read(g[:]); err != nil {
		// Deterministic non-zero fallback if entropy source fails.
		copy(g[:], []byte{0x4E, 0x4B, 0x4E, 0x38, 0x26, 0x12, 0x4F, 0x4E, 0x8A, 0x01, 0x5A, 0x38, 0x47, 0x50, 0x54, 0x01})
	}
	// RFC 4122 version 4 UUID bits (mixed-endian GPT GUID byte positions 7 & 8).
	g[7] = (g[7] & 0x0F) | 0x40
	g[8] = (g[8] & 0x3F) | 0x80
	return g
}
