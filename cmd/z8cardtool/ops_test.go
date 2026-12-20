// Package main tests z8-card-tool CLI and UI summary logic end-to-end on
// synthetic GPT/MBR disk images.
package main

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nknopen/internal/cardprep"
)

func makeTestGPTImage(t *testing.T, totalSectors, partStart, partSectors uint64) string {
	t.Helper()
	disk := make([]byte, totalSectors*512)
	// Protective MBR
	disk[446+4] = 0xEE
	binary.LittleEndian.PutUint32(disk[446+8:446+12], 1)
	binary.LittleEndian.PutUint32(disk[446+12:446+16], uint32(totalSectors-1))
	disk[510], disk[511] = 0x55, 0xAA

	entries := make([]byte, 128*128)
	basicData := [16]byte{0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7}
	copy(entries[0:16], basicData[:])
	entries[16] = 0x11
	binary.LittleEndian.PutUint64(entries[32:40], partStart)
	binary.LittleEndian.PutUint64(entries[40:48], partStart+partSectors-1)
	ecrc := crc32.ChecksumIEEE(entries)

	bakHdrLBA := totalSectors - 1
	bakEntLBA := bakHdrLBA - 32
	writeHdr := func(my, alt, ent uint64) {
		h := disk[my*512 : (my+1)*512]
		copy(h[0:8], "EFI PART")
		binary.LittleEndian.PutUint32(h[8:12], 0x00010000)
		binary.LittleEndian.PutUint32(h[12:16], 92)
		binary.LittleEndian.PutUint64(h[24:32], my)
		binary.LittleEndian.PutUint64(h[32:40], alt)
		binary.LittleEndian.PutUint64(h[40:48], 34)
		binary.LittleEndian.PutUint64(h[48:56], bakEntLBA-1)
		h[56] = 0x55
		binary.LittleEndian.PutUint64(h[72:80], ent)
		binary.LittleEndian.PutUint32(h[80:84], 128)
		binary.LittleEndian.PutUint32(h[84:88], 128)
		binary.LittleEndian.PutUint32(h[88:92], ecrc)
		binary.LittleEndian.PutUint32(h[16:20], crc32.ChecksumIEEE(h[:92]))
	}
	copy(disk[2*512:2*512+len(entries)], entries)
	writeHdr(1, bakHdrLBA, 2)
	copy(disk[bakEntLBA*512:bakEntLBA*512+uint64(len(entries))], entries)
	writeHdr(bakHdrLBA, 1, bakEntLBA)

	vbr := disk[partStart*512 : (partStart+1)*512]
	copy(vbr[3:11], "EXFAT   ")
	vbr[510], vbr[511] = 0x55, 0xAA

	p := filepath.Join(t.TempDir(), "z8_card.img")
	if err := os.WriteFile(p, disk, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunCLI_FullWorkflowAndSummaryFlags(t *testing.T) {
	img := makeTestGPTImage(t, 512, 64, 384)

	run := func(args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		if rc := RunCLI(args, &buf); rc != 0 {
			t.Fatalf("RunCLI(%v) rc=%d out=%s", args, rc, buf.String())
		}
		return buf.String()
	}

	// Initially GPT: CanGPTToMBR=true, others false.
	info0, err := cardprep.Inspect(img)
	if err != nil {
		t.Fatal(err)
	}
	s0 := BuildInspectSummary(cardprep.RemovableDisk{DevicePath: img, MountPoints: []string{`E:\`}}, info0)
	if !s0.CanGPTToMBR || s0.CanFlagOn || s0.CanFlagOff || s0.CanMBRToGPT {
		t.Fatalf("unexpected GPT summary flags: %+v", s0)
	}

	// 1. GPT -> MBR + 0x80
	out := run("--to-mbr", img)
	if !strings.Contains(out, "BootFlag=0x80") || !strings.Contains(out, "BootFWReady=true") {
		t.Fatalf("unexpected --to-mbr output: %s", out)
	}
	info1, _ := cardprep.Inspect(img)
	s1 := BuildInspectSummary(cardprep.RemovableDisk{DevicePath: img}, info1)
	if s1.CanGPTToMBR || s1.CanFlagOn || !s1.CanFlagOff || !s1.CanMBRToGPT {
		t.Fatalf("unexpected MBR(0x80) summary flags: %+v", s1)
	}

	// 2. Clear 0x80 -> 0x00
	out = run("--flag-off", img)
	if !strings.Contains(out, "0x80 -> 0x00") {
		t.Fatalf("unexpected --flag-off output: %s", out)
	}
	info2, _ := cardprep.Inspect(img)
	s2 := BuildInspectSummary(cardprep.RemovableDisk{DevicePath: img}, info2)
	if s2.CanGPTToMBR || !s2.CanFlagOn || s2.CanFlagOff || !s2.CanMBRToGPT {
		t.Fatalf("unexpected MBR(0x00) summary flags: %+v", s2)
	}

	// 3. Re-enable 0x80
	out = run("--flag-on", img)
	if !strings.Contains(out, "0x00 -> 0x80") {
		t.Fatalf("unexpected --flag-on output: %s", out)
	}

	// 4. MBR -> GPT
	out = run("--to-gpt", img)
	if !strings.Contains(out, "OK: MBR -> GPT") {
		t.Fatalf("unexpected --to-gpt output: %s", out)
	}
	info4, _ := cardprep.Inspect(img)
	if info4.TableType != cardprep.TableGPT || !info4.HasPrimaryGPT || !info4.HasBackupGPT {
		t.Fatalf("expected GPT after --to-gpt, got %+v", info4)
	}

	// 5. Inspect CLI output
	out = run("--inspect", img)
	if !strings.Contains(out, "GPT (UEFI)") || !strings.Contains(out, "exFAT") {
		t.Fatalf("unexpected --inspect output: %s", out)
	}
}
