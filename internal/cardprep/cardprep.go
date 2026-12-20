// Package cardprep implements clean-room EXPEED 7 SAPP boot-card inspection,
// lossless GPT-to-MBR conversion, SAPPLED*.BIN staging/parking, and offline
// card-only recovery (NKNREC.TXT + EG_STOCK.BIN) preparation.
package cardprep

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
)

// Card and partition table constants required by Nikon BootFW.
const (
	RequiredSectorSize int    = 512
	MaxMBRBytes        int64  = int64(1) << 41 // 2 TiB (32-bit LBA ceiling at 512B sectors)
	MaxMBRLBA          uint64 = 0xFFFFFFFF

	MBRSignatureOffset = 510
	MBRTableOffset     = 446
	MBREntrySize       = 16
	MBREntryCount      = 4

	MBRFlagBootable byte = 0x80
	MBRTypeExFAT    byte = 0x07
	MBRTypeFAT32CHS byte = 0x0B
	MBRTypeFAT32LBA byte = 0x0C
	MBRTypeGPTProt  byte = 0xEE

	GPTSignature       = "EFI PART"
	GPTRevision1       = uint32(0x00010000)
	GPTMinHeaderSize   = 92
	GPTMinEntrySize    = 128
	GPTMaxEntrySize    = 4096
	GPTMaxEntryCount   = 16384
	defaultPrimaryLBAs = 32 // standard 128 entries * 128B / 512B
)

// PartitionTableKind classifies the disk's detected partitioning scheme.
type PartitionTableKind string

const (
	TableMBR    PartitionTableKind = "MBR"
	TableGPT    PartitionTableKind = "GPT"
	TableHybrid PartitionTableKind = "Hybrid"
	TableRaw    PartitionTableKind = "Raw/None"
)

// FilesystemKind classifies the detected filesystem in the target partition.
type FilesystemKind string

const (
	FSNone  FilesystemKind = "None"
	FSFAT32 FilesystemKind = "FAT32"
	FSExFAT FilesystemKind = "exFAT"
	FSFAT16 FilesystemKind = "FAT16"
	FSFAT12 FilesystemKind = "FAT12"
)

// Sentinel errors for disk validation and conversion.
var (
	ErrUnsupportedSectorSize = errors.New("cardprep: unsupported sector size (must be 512 bytes)")
	ErrCapacityExceeds2TiB   = errors.New("cardprep: disk capacity exceeds 2 TiB MBR LBA32 ceiling")
	ErrDiskTooSmall          = errors.New("cardprep: disk image too small")
	ErrNoValidGPT            = errors.New("cardprep: no valid primary or backup GPT found")
	ErrNoSupportedPartition  = errors.New("cardprep: no FAT32 or exFAT GPT partition found")
	ErrPartitionExceedsLBA32 = errors.New("cardprep: partition extends past 32-bit MBR LBA limit")
	ErrPartitionOverlapGPT   = errors.New("cardprep: partition overlaps GPT metadata sectors")
)

// Microsoft Basic Data Partition Type GUID (EBD0A0A2-B9E5-4433-87C0-68B6B72699C7).
var guidBasicData = [16]byte{
	0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
	0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
}

// MBREntry is one 16-byte MBR partition record.
type MBREntry struct {
	Index      int
	BootFlag   byte
	PartType   byte
	StartLBA   uint32
	NumSectors uint32
}

// Empty reports whether this MBR slot is unused.
func (e MBREntry) Empty() bool {
	return e.PartType == 0 && e.StartLBA == 0 && e.NumSectors == 0
}

// GPTHeader holds parsed UEFI GPT header metadata.
type GPTHeader struct {
	MyLBA          uint64
	AlternateLBA   uint64
	FirstUsableLBA uint64
	LastUsableLBA  uint64
	PartEntryLBA   uint64
	NumEntries     uint32
	EntrySize      uint32
	EntriesCRC32   uint32
	HeaderSize     uint32
	Valid          bool
}

// GPTEntry holds one active GPT partition entry.
type GPTEntry struct {
	Index      int
	TypeGUID   [16]byte
	UniqueGUID [16]byte
	FirstLBA   uint64
	LastLBA    uint64
	Attributes uint64
	FS         FilesystemKind
}

// NumSectors returns the inclusive sector count of the GPT partition.
func (e GPTEntry) NumSectors() uint64 {
	if e.LastLBA < e.FirstLBA {
		return 0
	}
	return e.LastLBA - e.FirstLBA + 1
}

// DiskInfo summarizes the partition table and filesystem state of a card/image.
type DiskInfo struct {
	Path            string
	SizeBytes       int64
	SectorSize      int
	TotalSectors    uint64
	TableType       PartitionTableKind
	HasMBRSignature bool
	MBREntries      [4]MBREntry
	HasPrimaryGPT   bool
	HasBackupGPT    bool
	PrimaryGPT      *GPTHeader
	BackupGPT       *GPTHeader
	GPTEntries      []GPTEntry
	TargetStartLBA  uint64
	TargetSectors   uint64
	FSType          FilesystemKind
	BootFWReady     bool
	Issues          []string
}

// ConvertResult reports what ConvertGPTToMBR wrote and verified.
type ConvertResult struct {
	FSType           FilesystemKind
	MBRPartType      byte
	StartLBA         uint32
	NumSectors       uint32
	PrimaryGPTZeroed bool
	BackupGPTZeroed  bool
	After            DiskInfo
}

// Inspect opens diskPath read-only, queries its geometry, and inspects MBR/GPT
// headers and partition filesystems.
func Inspect(diskPath string) (DiskInfo, error) {
	f, err := os.Open(diskPath)
	if err != nil {
		return DiskInfo{}, err
	}
	defer f.Close()

	size, sectorSize, err := queryDiskGeometry(f)
	if err != nil {
		return DiskInfo{}, fmt.Errorf("cardprep: geometry query %s: %w", diskPath, err)
	}
	info, err := InspectReaderAt(f, size, sectorSize)
	info.Path = diskPath
	return info, err
}

// InspectReaderAt inspects a disk or image accessible via r with the given byte
// size and logical sector size. It rejects sectorSize != 512 and size > 2 TiB.
func InspectReaderAt(r io.ReaderAt, size int64, sectorSize int) (DiskInfo, error) {
	info := DiskInfo{
		SizeBytes:  size,
		SectorSize: sectorSize,
		TableType:  TableRaw,
		FSType:     FSNone,
	}
	if sectorSize != RequiredSectorSize {
		info.Issues = append(info.Issues, fmt.Sprintf("sector size %d != 512", sectorSize))
		return info, fmt.Errorf("%w: got %d", ErrUnsupportedSectorSize, sectorSize)
	}
	if size < int64(RequiredSectorSize) {
		info.Issues = append(info.Issues, fmt.Sprintf("size %d < 512", size))
		return info, fmt.Errorf("%w: %d bytes", ErrDiskTooSmall, size)
	}
	if size > MaxMBRBytes {
		info.Issues = append(info.Issues, fmt.Sprintf("capacity %d bytes exceeds 2 TiB MBR ceiling", size))
		return info, fmt.Errorf("%w: %d bytes", ErrCapacityExceeds2TiB, size)
	}

	totalSectors := uint64(size) / uint64(RequiredSectorSize)
	info.TotalSectors = totalSectors

	mbrSec, err := readSector(r, 0)
	if err != nil {
		return info, fmt.Errorf("cardprep: read LBA 0: %w", err)
	}
	hasMBRSig := mbrSec[MBRSignatureOffset] == 0x55 && mbrSec[MBRSignatureOffset+1] == 0xAA
	info.HasMBRSignature = hasMBRSig

	hasProtGPT := false
	hasNonProtMBR := false
	if hasMBRSig {
		for i := 0; i < MBREntryCount; i++ {
			off := MBRTableOffset + i*MBREntrySize
			ent := MBREntry{
				Index:      i,
				BootFlag:   mbrSec[off],
				PartType:   mbrSec[off+4],
				StartLBA:   binary.LittleEndian.Uint32(mbrSec[off+8 : off+12]),
				NumSectors: binary.LittleEndian.Uint32(mbrSec[off+12 : off+16]),
			}
			info.MBREntries[i] = ent
			if ent.Empty() {
				continue
			}
			if ent.PartType == MBRTypeGPTProt {
				hasProtGPT = true
			} else {
				hasNonProtMBR = true
			}
		}
	}

	// Probe primary GPT (LBA 1) and backup GPT (last LBA).
	if totalSectors >= 2 {
		if h, ok := parseGPTHeaderAt(r, 1); ok {
			info.HasPrimaryGPT = true
			info.PrimaryGPT = &h
		}
	}
	if totalSectors >= 3 {
		lastLBA := totalSectors - 1
		if h, ok := parseGPTHeaderAt(r, lastLBA); ok {
			info.HasBackupGPT = true
			info.BackupGPT = &h
		} else if info.PrimaryGPT != nil && info.PrimaryGPT.AlternateLBA > 1 && info.PrimaryGPT.AlternateLBA < totalSectors && info.PrimaryGPT.AlternateLBA != lastLBA {
			if h2, ok2 := parseGPTHeaderAt(r, info.PrimaryGPT.AlternateLBA); ok2 {
				info.HasBackupGPT = true
				info.BackupGPT = &h2
			}
		}
	}

	hasAnyGPT := info.HasPrimaryGPT || info.HasBackupGPT
	switch {
	case hasNonProtMBR && (hasAnyGPT || hasProtGPT):
		info.TableType = TableHybrid
	case hasAnyGPT || (hasProtGPT && !hasNonProtMBR):
		info.TableType = TableGPT
	case hasNonProtMBR:
		info.TableType = TableMBR
	default:
		info.TableType = TableRaw
	}

	// Parse GPT partition entries if a valid GPT header is present.
	activeGPT := info.PrimaryGPT
	if activeGPT == nil {
		activeGPT = info.BackupGPT
	}
	if activeGPT != nil {
		if entries, err := readGPTEntries(r, *activeGPT, totalSectors); err == nil {
			for i := range entries {
				if entries[i].FirstLBA < totalSectors {
					if vbr, err := readSector(r, entries[i].FirstLBA); err == nil {
						entries[i].FS = detectFilesystem(vbr)
					}
				}
			}
			info.GPTEntries = entries
		}
	}

	// Detect target partition & filesystem.
	switch info.TableType {
	case TableMBR, TableHybrid:
		e0 := info.MBREntries[0]
		if !e0.Empty() && e0.PartType != MBRTypeGPTProt && uint64(e0.StartLBA) < totalSectors {
			info.TargetStartLBA = uint64(e0.StartLBA)
			info.TargetSectors = uint64(e0.NumSectors)
			if vbr, err := readSector(r, uint64(e0.StartLBA)); err == nil {
				info.FSType = detectFilesystem(vbr)
			}
		}
	case TableGPT:
		if chosen, ok := selectGPTDataPartition(info.GPTEntries); ok {
			info.TargetStartLBA = chosen.FirstLBA
			info.TargetSectors = chosen.NumSectors()
			info.FSType = chosen.FS
		}
	case TableRaw:
		info.TargetStartLBA = 0
		info.TargetSectors = totalSectors
		info.FSType = detectFilesystem(mbrSec)
	}

	// Evaluate BootFW readiness and human-readable issues.
	if info.TableType != TableMBR {
		info.Issues = append(info.Issues, fmt.Sprintf("partition table is %s (Nikon BootFW requires pure MBR)", info.TableType))
	}
	if info.HasPrimaryGPT || info.HasBackupGPT {
		info.Issues = append(info.Issues, "GPT metadata present (must be zeroed so camera normal boot does not warn 'damaged card')")
	}
	e0 := info.MBREntries[0]
	if info.TableType == TableMBR {
		if e0.Empty() {
			info.Issues = append(info.Issues, "MBR entry 0 is empty")
		} else {
			if e0.BootFlag != MBRFlagBootable {
				info.Issues = append(info.Issues, fmt.Sprintf("MBR entry 0 boot flag is 0x%02x (need 0x80)", e0.BootFlag))
			}
			if e0.PartType != MBRTypeFAT32CHS && e0.PartType != MBRTypeFAT32LBA && e0.PartType != MBRTypeExFAT {
				info.Issues = append(info.Issues, fmt.Sprintf("MBR entry 0 type 0x%02x is not FAT32 (0x0B/0x0C) or exFAT (0x07)", e0.PartType))
			}
		}
	}
	if info.FSType != FSFAT32 && info.FSType != FSExFAT {
		info.Issues = append(info.Issues, fmt.Sprintf("detected filesystem %s (need FAT32 or exFAT)", info.FSType))
	}

	info.BootFWReady = len(info.Issues) == 0
	return info, nil
}

// ConvertGPTToMBR losslessly converts a GPT, Hybrid-MBR, or non-bootable MBR
// disk/image to a pure bootable MBR card suitable for Nikon EXPEED 7 BootFW
// without touching any partition data sectors. It ensures MBR entry 0 has
// boot flag 0x80 and type 0x0C (FAT32) / 0x07 (exFAT), and zeroes any primary
// and backup GPT headers and entry arrays.
func ConvertGPTToMBR(diskPath string) (ConvertResult, error) {
	h, err := openRawDiskRW(diskPath)
	if err != nil {
		return ConvertResult{}, err
	}
	defer h.Close()
	f := h.file

	size, sectorSize, err := queryDiskGeometry(f)
	if err != nil {
		return ConvertResult{}, fmt.Errorf("cardprep: geometry query %s: %w", diskPath, err)
	}
	info, err := InspectReaderAt(f, size, sectorSize)
	if err != nil {
		return ConvertResult{}, err
	}

	// Fast-path 1: Pure MBR already ready -> idempotent no-op.
	if info.BootFWReady && info.TableType == TableMBR && !info.HasPrimaryGPT && !info.HasBackupGPT {
		e0 := info.MBREntries[0]
		info.Path = diskPath
		return ConvertResult{
			FSType:           info.FSType,
			MBRPartType:      e0.PartType,
			StartLBA:         e0.StartLBA,
			NumSectors:       e0.NumSectors,
			PrimaryGPTZeroed: true,
			BackupGPTZeroed:  true,
			After:            info,
		}, nil
	}

	// Fast-path 2: Pure MBR with valid FAT32/exFAT partition 0 that only lacks
	// bootable flag 0x80 (common on camera-formatted or macOS Disk Utility MBR cards).
	if info.TableType == TableMBR && !info.HasPrimaryGPT && !info.HasBackupGPT {
		e0 := info.MBREntries[0]
		if e0.Empty() || (info.FSType != FSFAT32 && info.FSType != FSExFAT) {
			return ConvertResult{}, ErrNoSupportedPartition
		}
		mbr, rerr := readSector(f, 0)
		if rerr != nil {
			return ConvertResult{}, fmt.Errorf("cardprep: read MBR: %w", rerr)
		}
		partType := e0.PartType
		if info.FSType == FSExFAT {
			partType = MBRTypeExFAT
		} else if partType != MBRTypeFAT32CHS && partType != MBRTypeFAT32LBA {
			partType = MBRTypeFAT32LBA
		}
		mbr[MBRTableOffset] = MBRFlagBootable
		mbr[MBRTableOffset+4] = partType
		mbr[MBRSignatureOffset] = 0x55
		mbr[MBRSignatureOffset+1] = 0xAA
		if werr := writeSector(f, 0, mbr); werr != nil {
			return ConvertResult{}, fmt.Errorf("cardprep: write MBR: %w", werr)
		}
		if serr := h.SyncAndRefresh(); serr != nil {
			return ConvertResult{}, fmt.Errorf("cardprep: sync disk: %w", serr)
		}
		after, ierr := InspectReaderAt(f, size, sectorSize)
		if ierr != nil {
			return ConvertResult{}, fmt.Errorf("cardprep: post-repair inspect: %w", ierr)
		}
		after.Path = diskPath
		return ConvertResult{
			FSType:           info.FSType,
			MBRPartType:      partType,
			StartLBA:         e0.StartLBA,
			NumSectors:       e0.NumSectors,
			PrimaryGPTZeroed: true,
			BackupGPTZeroed:  true,
			After:            after,
		}, nil
	}

	var target GPTEntry
	gpt := info.PrimaryGPT
	if gpt == nil {
		gpt = info.BackupGPT
	}
	if gpt != nil {
		entries, err := readGPTEntries(f, *gpt, info.TotalSectors)
		if err != nil {
			// If primary GPT's entry array was damaged, try backup GPT.
			if info.BackupGPT != nil && gpt != info.BackupGPT {
				gpt = info.BackupGPT
				entries, err = readGPTEntries(f, *gpt, info.TotalSectors)
			}
		}
		if err == nil {
			for i := range entries {
				if entries[i].FirstLBA < info.TotalSectors {
					if vbr, rerr := readSector(f, entries[i].FirstLBA); rerr == nil {
						entries[i].FS = detectFilesystem(vbr)
					}
				}
			}
			if chosen, ok := selectGPTDataPartition(entries); ok && (chosen.FS == FSFAT32 || chosen.FS == FSExFAT) {
				target = chosen
			}
		}
	}

	// Fallback for Hybrid MBR with stale/unreadable GPT: salvage valid MBR entry 0!
	if target.FS != FSFAT32 && target.FS != FSExFAT {
		e0 := info.MBREntries[0]
		if info.TableType == TableHybrid && !e0.Empty() && e0.PartType != MBRTypeGPTProt && (info.FSType == FSFAT32 || info.FSType == FSExFAT) {
			target = GPTEntry{
				FirstLBA: uint64(e0.StartLBA),
				LastLBA:  uint64(e0.StartLBA) + uint64(e0.NumSectors) - 1,
				FS:       info.FSType,
			}
		} else if gpt == nil {
			return ConvertResult{}, ErrNoValidGPT
		} else {
			return ConvertResult{}, ErrNoSupportedPartition
		}
	}

	numSectors := target.NumSectors()
	if target.FirstLBA == 0 || numSectors == 0 || target.FirstLBA > MaxMBRLBA || target.LastLBA > MaxMBRLBA || numSectors > MaxMBRLBA {
		return ConvertResult{}, fmt.Errorf("%w: first=%d last=%d count=%d",
			ErrPartitionExceedsLBA32, target.FirstLBA, target.LastLBA, numSectors)
	}

	// Determine exact primary and backup GPT sector ranges to zero, verifying
	// none of them overlap [target.FirstLBA .. target.LastLBA].
	var zeroRanges [][2]uint64

	// Primary GPT header (LBA 1) + primary entry array.
	priEntriesStart := uint64(2)
	priEntriesCount := uint64(defaultPrimaryLBAs)
	if info.PrimaryGPT != nil {
		priEntriesStart = info.PrimaryGPT.PartEntryLBA
		priEntriesCount = gptEntrySectorCount(*info.PrimaryGPT)
	}
	if target.FirstLBA <= 1 {
		return ConvertResult{}, fmt.Errorf("%w: partition starts at LBA %d", ErrPartitionOverlapGPT, target.FirstLBA)
	}
	zeroRanges = append(zeroRanges, [2]uint64{1, 1})
	if priEntriesStart >= 2 && priEntriesStart < target.FirstLBA {
		end := priEntriesStart + priEntriesCount - 1
		if end >= target.FirstLBA {
			return ConvertResult{}, fmt.Errorf("%w: primary GPT entries [%d..%d] overlap partition start %d",
				ErrPartitionOverlapGPT, priEntriesStart, end, target.FirstLBA)
		}
		zeroRanges = append(zeroRanges, [2]uint64{priEntriesStart, end})
	}

	// Backup GPT header + backup entry array.
	backupHeaderLBA := info.TotalSectors - 1
	var bakEntriesStart, bakEntriesCount uint64
	if info.BackupGPT != nil {
		backupHeaderLBA = info.BackupGPT.MyLBA
		bakEntriesStart = info.BackupGPT.PartEntryLBA
		bakEntriesCount = gptEntrySectorCount(*info.BackupGPT)
	} else if info.PrimaryGPT != nil {
		if info.PrimaryGPT.AlternateLBA > target.LastLBA && info.PrimaryGPT.AlternateLBA < info.TotalSectors {
			backupHeaderLBA = info.PrimaryGPT.AlternateLBA
		}
		bakEntriesCount = gptEntrySectorCount(*info.PrimaryGPT)
		if backupHeaderLBA > bakEntriesCount {
			bakEntriesStart = backupHeaderLBA - bakEntriesCount
		}
	}
	if backupHeaderLBA <= target.LastLBA {
		return ConvertResult{}, fmt.Errorf("%w: backup GPT header LBA %d overlaps partition end %d",
			ErrPartitionOverlapGPT, backupHeaderLBA, target.LastLBA)
	}
	zeroRanges = append(zeroRanges, [2]uint64{backupHeaderLBA, backupHeaderLBA})
	if bakEntriesCount > 0 && bakEntriesStart > target.LastLBA && bakEntriesStart < backupHeaderLBA {
		end := bakEntriesStart + bakEntriesCount - 1
		if end >= backupHeaderLBA {
			end = backupHeaderLBA - 1
		}
		zeroRanges = append(zeroRanges, [2]uint64{bakEntriesStart, end})
	}

	// Preserve non-table MBR bootstrap bytes [0..445], rewrite partition table cleanly.
	mbr, err := readSector(f, 0)
	if err != nil {
		return ConvertResult{}, fmt.Errorf("cardprep: read MBR: %w", err)
	}
	for i := MBRTableOffset; i < RequiredSectorSize; i++ {
		mbr[i] = 0
	}
	partType := MBRTypeFAT32LBA
	if target.FS == FSExFAT {
		partType = MBRTypeExFAT
	}
	e0 := mbr[MBRTableOffset : MBRTableOffset+MBREntrySize]
	e0[0] = MBRFlagBootable
	e0[1], e0[2], e0[3] = 0xFE, 0xFF, 0xFF
	e0[4] = partType
	e0[5], e0[6], e0[7] = 0xFE, 0xFF, 0xFF
	binary.LittleEndian.PutUint32(e0[8:12], uint32(target.FirstLBA))
	binary.LittleEndian.PutUint32(e0[12:16], uint32(numSectors))
	mbr[MBRSignatureOffset] = 0x55
	mbr[MBRSignatureOffset+1] = 0xAA

	// Write MBR LBA 0 first.
	if err := writeSector(f, 0, mbr); err != nil {
		return ConvertResult{}, fmt.Errorf("cardprep: write MBR: %w", err)
	}

	// Zero all primary and backup GPT metadata sectors.
	zeroSec := make([]byte, RequiredSectorSize)
	for _, rng := range zeroRanges {
		for lba := rng[0]; lba <= rng[1]; lba++ {
			if lba >= target.FirstLBA && lba <= target.LastLBA {
				return ConvertResult{}, fmt.Errorf("%w: refused to zero LBA %d inside partition", ErrPartitionOverlapGPT, lba)
			}
			if err := writeSector(f, lba, zeroSec); err != nil {
				return ConvertResult{}, fmt.Errorf("cardprep: zero GPT LBA %d: %w", lba, err)
			}
		}
	}

	if err := h.SyncAndRefresh(); err != nil {
		return ConvertResult{}, fmt.Errorf("cardprep: sync disk: %w", err)
	}

	after, err := InspectReaderAt(f, size, sectorSize)
	if err != nil {
		return ConvertResult{}, fmt.Errorf("cardprep: post-convert inspect: %w", err)
	}
	after.Path = diskPath

	return ConvertResult{
		FSType:           target.FS,
		MBRPartType:      partType,
		StartLBA:         uint32(target.FirstLBA),
		NumSectors:       uint32(numSectors),
		PrimaryGPTZeroed: !after.HasPrimaryGPT,
		BackupGPTZeroed:  !after.HasBackupGPT,
		After:            after,
	}, nil
}

func readSector(r io.ReaderAt, lba uint64) ([]byte, error) {
	buf := make([]byte, RequiredSectorSize)
	off := int64(lba) * int64(RequiredSectorSize)
	n, err := r.ReadAt(buf, off)
	if err != nil && !(errors.Is(err, io.EOF) && n == RequiredSectorSize) {
		return nil, err
	}
	if n != RequiredSectorSize {
		return nil, io.ErrUnexpectedEOF
	}
	return buf, nil
}

func writeSector(w io.WriterAt, lba uint64, data []byte) error {
	if len(data) != RequiredSectorSize {
		return fmt.Errorf("sector write length %d != %d", len(data), RequiredSectorSize)
	}
	off := int64(lba) * int64(RequiredSectorSize)
	n, err := w.WriteAt(data, off)
	if err != nil {
		return err
	}
	if n != RequiredSectorSize {
		return io.ErrShortWrite
	}
	return nil
}

func parseGPTHeaderAt(r io.ReaderAt, lba uint64) (GPTHeader, bool) {
	sec, err := readSector(r, lba)
	if err != nil {
		return GPTHeader{}, false
	}
	if string(sec[0:8]) != GPTSignature {
		return GPTHeader{}, false
	}
	rev := binary.LittleEndian.Uint32(sec[8:12])
	if rev != GPTRevision1 {
		return GPTHeader{}, false
	}
	hdrSize := binary.LittleEndian.Uint32(sec[12:16])
	if hdrSize < GPTMinHeaderSize || hdrSize > uint32(RequiredSectorSize) {
		return GPTHeader{}, false
	}
	wantCRC := binary.LittleEndian.Uint32(sec[16:20])
	tmp := make([]byte, hdrSize)
	copy(tmp, sec[:hdrSize])
	tmp[16], tmp[17], tmp[18], tmp[19] = 0, 0, 0, 0
	if crc32.ChecksumIEEE(tmp) != wantCRC {
		return GPTHeader{}, false
	}

	myLBA := binary.LittleEndian.Uint64(sec[24:32])
	if myLBA != lba {
		return GPTHeader{}, false
	}
	numEntries := binary.LittleEndian.Uint32(sec[80:84])
	entrySize := binary.LittleEndian.Uint32(sec[84:88])
	if numEntries == 0 || numEntries > GPTMaxEntryCount || entrySize < GPTMinEntrySize || entrySize > GPTMaxEntrySize {
		return GPTHeader{}, false
	}

	return GPTHeader{
		MyLBA:          myLBA,
		AlternateLBA:   binary.LittleEndian.Uint64(sec[32:40]),
		FirstUsableLBA: binary.LittleEndian.Uint64(sec[40:48]),
		LastUsableLBA:  binary.LittleEndian.Uint64(sec[48:56]),
		PartEntryLBA:   binary.LittleEndian.Uint64(sec[72:80]),
		NumEntries:     numEntries,
		EntrySize:      entrySize,
		EntriesCRC32:   binary.LittleEndian.Uint32(sec[88:92]),
		HeaderSize:     hdrSize,
		Valid:          true,
	}, true
}

func gptEntrySectorCount(h GPTHeader) uint64 {
	totalBytes := uint64(h.NumEntries) * uint64(h.EntrySize)
	return (totalBytes + uint64(RequiredSectorSize) - 1) / uint64(RequiredSectorSize)
}

func readGPTEntries(r io.ReaderAt, h GPTHeader, totalSectors uint64) ([]GPTEntry, error) {
	arrayBytes := uint64(h.NumEntries) * uint64(h.EntrySize)
	sectors := gptEntrySectorCount(h)
	if h.PartEntryLBA >= totalSectors || h.PartEntryLBA+sectors > totalSectors {
		return nil, fmt.Errorf("GPT partition array out of disk bounds (lba=%d sectors=%d total=%d)", h.PartEntryLBA, sectors, totalSectors)
	}
	buf := make([]byte, arrayBytes)
	off := int64(h.PartEntryLBA) * int64(RequiredSectorSize)
	n, err := r.ReadAt(buf, off)
	if err != nil && !(errors.Is(err, io.EOF) && uint64(n) == arrayBytes) {
		return nil, err
	}
	if uint64(n) != arrayBytes {
		return nil, io.ErrUnexpectedEOF
	}
	if gotCRC := crc32.ChecksumIEEE(buf); gotCRC != h.EntriesCRC32 {
		return nil, fmt.Errorf("GPT entries CRC32 mismatch: got 0x%08x want 0x%08x", gotCRC, h.EntriesCRC32)
	}

	var out []GPTEntry
	var zeroGUID [16]byte
	for i := uint32(0); i < h.NumEntries; i++ {
		e := buf[uint64(i)*uint64(h.EntrySize):]
		var typeGUID, uniqueGUID [16]byte
		copy(typeGUID[:], e[0:16])
		if typeGUID == zeroGUID {
			continue
		}
		copy(uniqueGUID[:], e[16:32])
		out = append(out, GPTEntry{
			Index:      int(i),
			TypeGUID:   typeGUID,
			UniqueGUID: uniqueGUID,
			FirstLBA:   binary.LittleEndian.Uint64(e[32:40]),
			LastLBA:    binary.LittleEndian.Uint64(e[40:48]),
			Attributes: binary.LittleEndian.Uint64(e[48:56]),
		})
	}
	return out, nil
}

func selectGPTDataPartition(entries []GPTEntry) (GPTEntry, bool) {
	// Prefer Microsoft Basic Data partition with FAT32 or exFAT.
	for _, e := range entries {
		if e.TypeGUID == guidBasicData && (e.FS == FSFAT32 || e.FS == FSExFAT) {
			return e, true
		}
	}
	// Fallback: any active partition whose VBR is FAT32 or exFAT.
	for _, e := range entries {
		if e.FS == FSFAT32 || e.FS == FSExFAT {
			return e, true
		}
	}
	// Fallback for inspection reporting: first Basic Data or first entry.
	for _, e := range entries {
		if e.TypeGUID == guidBasicData {
			return e, true
		}
	}
	if len(entries) > 0 {
		return entries[0], true
	}
	return GPTEntry{}, false
}

func detectFilesystem(vbr []byte) FilesystemKind {
	if len(vbr) < RequiredSectorSize {
		return FSNone
	}
	if vbr[510] != 0x55 || vbr[511] != 0xAA {
		return FSNone
	}
	// exFAT: OEMName == "EXFAT   " and bytes [11..63] MustBeZero.
	if string(vbr[3:11]) == "EXFAT   " && bytes.Equal(vbr[11:64], make([]byte, 53)) {
		return FSExFAT
	}
	// FAT32: explicit FS type string at +82 or standard FAT32 BPB fields.
	if string(vbr[82:90]) == "FAT32   " {
		return FSFAT32
	}
	bytesPerSec := binary.LittleEndian.Uint16(vbr[11:13])
	secPerClus := vbr[13]
	numFATs := vbr[16]
	rootEntCnt := binary.LittleEndian.Uint16(vbr[17:19])
	fatSz16 := binary.LittleEndian.Uint16(vbr[22:24])
	fatSz32 := binary.LittleEndian.Uint32(vbr[36:40])
	if bytesPerSec == 512 && secPerClus != 0 && (secPerClus&(secPerClus-1)) == 0 && numFATs >= 1 && rootEntCnt == 0 && fatSz16 == 0 && fatSz32 != 0 {
		return FSFAT32
	}
	if string(vbr[54:62]) == "FAT16   " {
		return FSFAT16
	}
	if string(vbr[54:62]) == "FAT12   " {
		return FSFAT12
	}
	return FSNone
}
