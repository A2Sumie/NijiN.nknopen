// Package cardprep tests lossless MBR<->GPT round-trips, 0x80 bootable flag
// toggling, and safety refusals against overlapping primary/backup GPT metadata.
package cardprep

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLosslessRoundTrip_GPT_MBR_BootFlag_GPT(t *testing.T) {
	for _, fs := range []FilesystemKind{FSFAT32, FSExFAT} {
		t.Run(string(fs), func(t *testing.T) {
			const totalSectors = 512
			const partStart = 64
			const partSectors = 384 // ends at LBA 447 -> 64 free tail sectors (>= 33)
			disk, origPayload := buildSyntheticGPTDisk(t, totalSectors, partStart, partSectors, fs)

			imgPath := filepath.Join(t.TempDir(), "roundtrip.img")
			if err := os.WriteFile(imgPath, disk, 0o644); err != nil {
				t.Fatal(err)
			}

			// 1. GPT -> MBR + 0x80
			toMBR, err := ConvertGPTToMBR(imgPath)
			if err != nil {
				t.Fatalf("ConvertGPTToMBR: %v", err)
			}
			if !toMBR.After.BootFWReady || toMBR.After.TableType != TableMBR || toMBR.After.MBREntries[0].BootFlag != 0x80 {
				t.Fatalf("after GPT->MBR unexpected: %+v", toMBR.After)
			}

			// 2. Clear 0x80 -> 0x00 (Normal boot, keep MBR)
			flagOff, err := SetMBRBootFlag(imgPath, false)
			if err != nil {
				t.Fatalf("SetMBRBootFlag(false): %v", err)
			}
			if flagOff.OldFlag != 0x80 || flagOff.NewFlag != 0x00 || flagOff.After.BootFWReady || flagOff.After.MBREntries[0].BootFlag != 0x00 {
				t.Fatalf("after SetMBRBootFlag(false): %+v", flagOff)
			}

			// 3. Re-enable 0x00 -> 0x80
			flagOn, err := SetMBRBootFlag(imgPath, true)
			if err != nil {
				t.Fatalf("SetMBRBootFlag(true): %v", err)
			}
			if flagOn.OldFlag != 0x00 || flagOn.NewFlag != 0x80 || !flagOn.After.BootFWReady {
				t.Fatalf("after SetMBRBootFlag(true): %+v", flagOn)
			}

			// 4. MBR -> GPT (lossless restore)
			okGPT, reason := flagOn.After.CanConvertMBRToGPT()
			if !okGPT {
				t.Fatalf("expected CanConvertMBRToGPT=true, got false (%s)", reason)
			}
			toGPT, err := ConvertMBRToGPT(imgPath)
			if err != nil {
				t.Fatalf("ConvertMBRToGPT: %v", err)
			}
			if toGPT.After.TableType != TableGPT || !toGPT.After.HasPrimaryGPT || !toGPT.After.HasBackupGPT {
				t.Fatalf("after MBR->GPT unexpected: %+v", toGPT.After)
			}
			if toGPT.After.FSType != fs || toGPT.FirstLBA != partStart || toGPT.NumSectors != partSectors {
				t.Fatalf("after MBR->GPT geometry/fs mismatch: %+v", toGPT)
			}
			// Protective MBR entry 0 MUST have boot flag 0x00 and type 0xEE.
			if toGPT.After.MBREntries[0].BootFlag != 0x00 || toGPT.After.MBREntries[0].PartType != MBRTypeGPTProt {
				t.Fatalf("protective MBR invalid: %+v", toGPT.After.MBREntries[0])
			}

			// 5. Idempotent MBR->GPT on already-GPT disk succeeds as no-op.
			toGPT2, err := ConvertMBRToGPT(imgPath)
			if err != nil || toGPT2.After.TableType != TableGPT {
				t.Fatalf("idempotent ConvertMBRToGPT failed: %v %+v", err, toGPT2)
			}

			// 6. SetMBRBootFlag MUST refuse on GPT disk.
			if _, err := SetMBRBootFlag(imgPath, true); !errors.Is(err, ErrNotPureMBR) {
				t.Fatalf("expected ErrNotPureMBR on GPT disk, got %v", err)
			}

			// 7. Convert back GPT -> MBR + 0x80 one more time and verify bit-exact payload survival.
			toMBR2, err := ConvertGPTToMBR(imgPath)
			if err != nil || !toMBR2.After.BootFWReady || toMBR2.After.FSType != fs {
				t.Fatalf("second GPT->MBR failed: %v %+v", err, toMBR2)
			}

			rawAfter, err := os.ReadFile(imgPath)
			if err != nil {
				t.Fatal(err)
			}
			gotPayload := rawAfter[partStart*512 : (partStart+partSectors)*512]
			if !bytes.Equal(gotPayload, origPayload) {
				t.Fatal("partition payload bytes were mutated across GPT<->MBR/0x80 round-trip!")
			}
		})
	}
}

func TestConvertMBRToGPT_SafetyRefusals(t *testing.T) {
	makeMBRDisk := func(totalSectors, partStart, partSectors uint64) string {
		t.Helper()
		disk := make([]byte, totalSectors*512)
		e0 := disk[MBRTableOffset : MBRTableOffset+MBREntrySize]
		e0[0] = 0x00
		e0[4] = MBRTypeExFAT
		binary.LittleEndian.PutUint32(e0[8:12], uint32(partStart))
		binary.LittleEndian.PutUint32(e0[12:16], uint32(partSectors))
		disk[510], disk[511] = 0x55, 0xAA

		vbr := disk[partStart*512 : (partStart+1)*512]
		copy(vbr[3:11], "EXFAT   ")
		vbr[510], vbr[511] = 0x55, 0xAA
		for i := (partStart + 1) * 512; i < (partStart+partSectors)*512; i++ {
			disk[i] = 0xA5
		}
		p := filepath.Join(t.TempDir(), "edge_mbr.img")
		if err := os.WriteFile(p, disk, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Case 1: Tail leaves only 10 free sectors (< 33 needed for backup GPT) -> MUST refuse without mutation.
	tightTail := makeMBRDisk(256, 64, 182) // ends at LBA 245, only 10 sectors left
	beforeBytes, _ := os.ReadFile(tightTail)
	if _, err := ConvertMBRToGPT(tightTail); !errors.Is(err, ErrInsufficientTailForGPT) {
		t.Fatalf("expected ErrInsufficientTailForGPT, got %v", err)
	}
	afterBytes, _ := os.ReadFile(tightTail)
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("refused ConvertMBRToGPT modified disk bytes!")
	}

	// Case 2: StartLBA=16 overlaps primary GPT [1..33] -> MUST refuse without mutation.
	earlyStart := makeMBRDisk(256, 16, 128)
	beforeBytes2, _ := os.ReadFile(earlyStart)
	if _, err := ConvertMBRToGPT(earlyStart); !errors.Is(err, ErrPartitionOverlapGPT) {
		t.Fatalf("expected ErrPartitionOverlapGPT, got %v", err)
	}
	afterBytes2, _ := os.ReadFile(earlyStart)
	if !bytes.Equal(beforeBytes2, afterBytes2) {
		t.Fatal("refused ConvertMBRToGPT (early start) modified disk bytes!")
	}
}
