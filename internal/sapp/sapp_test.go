// Package sapp tests exercise NKNS v1 binary framing, corruption rejection,
// NOR danger-unit gates, FlashEG roundtrip, NorPull, NandPullPhys/Logical,
// BackupAll manifest verification, MemRead fault traps, CardRunRecovery, and
// usbfd:// URI parsing.
package sapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"

	"nknopen/internal/cardprep"
	"nknopen/internal/sappimg"
)

func TestFrameEncodeDecodeAndCorruption(t *testing.T) {
	orig := Frame{
		Version: ProtoVersion,
		Flags:   FlagResp,
		Opcode:  OpHello,
		Seq:     42,
		Payload: []byte("NKNS-TEST-PAYLOAD"),
	}
	raw, err := EncodeFrame(orig)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	got, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	if got.Opcode != orig.Opcode || got.Seq != orig.Seq || got.Flags != orig.Flags || !bytes.Equal(got.Payload, orig.Payload) {
		t.Fatalf("frame round-trip mismatch: got=%+v want=%+v", got, orig)
	}

	// Stream ReadFrame / WriteFrame.
	var buf bytes.Buffer
	if err := WriteFrame(&buf, orig); err != nil {
		t.Fatal(err)
	}
	got2, err := ReadFrame(&buf)
	if err != nil || !bytes.Equal(got2.Payload, orig.Payload) {
		t.Fatalf("ReadFrame mismatch: got=%+v err=%v", got2, err)
	}

	// Corrupt CRC32.
	badCRC := append([]byte(nil), raw...)
	badCRC[len(badCRC)-1] ^= 0x01
	if _, err := DecodeFrame(badCRC); !errors.Is(err, ErrFrameCRC) {
		t.Errorf("corrupt CRC got %v, want ErrFrameCRC", err)
	}

	// Corrupt payload byte (caught by CRC32).
	badPay := append([]byte(nil), raw...)
	badPay[16] ^= 0x80
	if _, err := DecodeFrame(badPay); !errors.Is(err, ErrFrameCRC) {
		t.Errorf("corrupt payload got %v, want ErrFrameCRC", err)
	}

	// Corrupt magic.
	badMagic := append([]byte(nil), raw...)
	badMagic[0] = 'X'
	if _, err := DecodeFrame(badMagic); !errors.Is(err, ErrBadMagic) {
		t.Errorf("corrupt magic got %v, want ErrBadMagic", err)
	}

	// Corrupt version.
	badVer := append([]byte(nil), raw...)
	badVer[4] = 0x99
	if _, err := DecodeFrame(badVer); !errors.Is(err, ErrBadVersion) {
		t.Errorf("corrupt version got %v, want ErrBadVersion", err)
	}

	// Oversized payload rejected on encode.
	if _, err := EncodeFrame(Frame{Opcode: OpNorRead, Payload: make([]byte, MaxPayloadLen+1)}); !errors.Is(err, ErrPayloadTooLong) {
		t.Errorf("oversized payload got %v, want ErrPayloadTooLong", err)
	}
}

func newTestClient(t *testing.T, model string) (*SimDevice, *Client) {
	t.Helper()
	sim, err := NewSimDevice(model)
	if err != nil {
		t.Fatal(err)
	}
	conn := sim.StartPipe()
	c := NewClient(conn)
	t.Cleanup(func() { _ = c.Close() })
	return sim, c
}

func makeTestEG(size int, withCRC16 bool) []byte {
	raw := make([]byte, size)
	binary.LittleEndian.PutUint32(raw[0:4], 0x14000010)
	for i := 4; i < len(raw); i += 4 {
		binary.LittleEndian.PutUint32(raw[i:i+4], uint32(0xD503201F))
	}
	// Put distinctive valid AArch64-ish data in later words.
	if len(raw) >= 1024 {
		copy(raw[256:272], "NKNOPEN-EG-TEST!")
	}
	if !withCRC16 {
		return raw
	}
	crc := sappimg.CRC16XMODEM(raw)
	return append(raw, byte(crc>>8), byte(crc))
}

func TestSimDeviceDangerGatesAndNORPhysics(t *testing.T) {
	_, c := newTestClient(t, "Z8")

	h, err := c.Hello()
	if err != nil {
		t.Fatalf("Hello: %v", err)
	}
	if h.ModelName != "Z8" || h.QualLevel != 0 || h.NORUnit != 0x10000 || h.NORBootEnd != 0x160000 || h.NOREGEnd != 0x5980000 {
		t.Fatalf("unexpected Hello: %+v", h)
	}

	// Boot danger units (0..21) MUST ALWAYS be blocked, even with FlagAllowTailDanger.
	u0Hash, err := c.NorHash(0, h.NORUnit)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.NorEraseUnit(0, u0Hash.CRC32, FlagAllowTailDanger); !IsProtoStatus(err, StatusDangerBlocked) {
		t.Errorf("boot unit 0 erase got %v, want DANGER_BLOCKED", err)
	}
	if _, err := c.NorProgramPage(0, FlagAllowTailDanger, []byte{0, 0, 0, 0}); !IsProtoStatus(err, StatusDangerBlocked) {
		t.Errorf("boot unit 0 program got %v, want DANGER_BLOCKED", err)
	}

	// Tail danger unit (1432) MUST be blocked without FlagAllowTailDanger.
	tailOff := uint32(1432) * h.NORUnit
	tailHash, err := c.NorHash(tailOff, h.NORUnit)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.NorEraseUnit(1432, tailHash.CRC32, 0); !IsProtoStatus(err, StatusDangerBlocked) {
		t.Errorf("tail unit 1432 erase without flag got %v, want DANGER_BLOCKED", err)
	}
	if _, err := c.NorProgramPage(tailOff, 0, []byte{0, 0, 0, 0}); !IsProtoStatus(err, StatusDangerBlocked) {
		t.Errorf("tail unit 1432 program without flag got %v, want DANGER_BLOCKED", err)
	}

	// Ordinary EG unit erase with wrong live_unit_crc32 must fail with CRC_MISMATCH.
	egOff := uint32(22) * h.NORUnit
	egHash, err := c.NorHash(egOff, h.NORUnit)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.NorEraseUnit(22, egHash.CRC32^0x12345678, 0); !IsProtoStatus(err, StatusCRCMismatch) {
		t.Errorf("wrong live CRC got %v, want CRC_MISMATCH", err)
	}

	// Attempting to program 0->1 bits onto non-erased EG unit 22 must fail with VERIFY_FAILED.
	if _, err := c.NorProgramPage(egOff, 0, []byte{0xFF, 0xFF, 0xFF, 0xFF}); !IsProtoStatus(err, StatusVerifyFailed) {
		t.Errorf("0->1 program without erase got %v, want VERIFY_FAILED", err)
	}
}

func TestSimDeviceFlashEGAndNorPull(t *testing.T) {
	_, c := newTestClient(t, "Z8")

	baseline, err := c.NorVerifyBoot()
	if err != nil {
		t.Fatal(err)
	}

	// Flash a 96 KiB EG image (spans 2 x 64 KiB NOR units) with CRC-16-XMODEM trailer.
	egWithCRC := makeTestEG(96*1024, true)
	payload := egWithCRC[:96*1024]

	var progressCalls int
	res, err := c.FlashEG("Z8", egWithCRC, func(done, total int) {
		progressCalls++
	})
	if err != nil {
		t.Fatalf("FlashEG: %v", err)
	}
	if res.UnitsWritten != 2 || res.BytesWritten != uint32(len(payload)) || progressCalls != 2 {
		t.Fatalf("unexpected FlashEGResult: %+v progress=%d", res, progressCalls)
	}
	if res.BootCRCBefore != baseline.BootCRC32 || res.BootCRCAfter != baseline.BootCRC32 {
		t.Fatalf("boot CRC drifted: before=0x%08x after=0x%08x baseline=0x%08x",
			res.BootCRCBefore, res.BootCRCAfter, baseline.BootCRC32)
	}
	if res.TailCRCBefore != baseline.TailCRC32 || res.TailCRCAfter != baseline.TailCRC32 {
		t.Fatalf("tail CRC drifted: before=0x%08x after=0x%08x baseline=0x%08x",
			res.TailCRCBefore, res.TailCRCAfter, baseline.TailCRC32)
	}

	// NorPull the written EG range to disk and confirm byte-for-byte + hash match.
	outPath := filepath.Join(t.TempDir(), "eg_readback.raw")
	pullHash, err := c.NorPull(0x160000, uint32(len(payload)), outPath, nil)
	if err != nil {
		t.Fatalf("NorPull: %v", err)
	}
	gotBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("NorPull bytes do not match flashed EG payload")
	}
	if pullHash.SHA256 != sha256.Sum256(payload) || pullHash.CRC32 != crc32.ChecksumIEEE(payload) {
		t.Fatalf("NorPull hash mismatch: %+v", pullHash)
	}

	st, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.NORErases != 2 || st.NORPrograms == 0 {
		t.Errorf("unexpected status counters: %+v", st)
	}
}

func TestSimDeviceNANDMemReadAndFullBackup(t *testing.T) {
	_, c := newTestClient(t, "Z8")

	ni, err := c.NandInfo()
	if err != nil {
		t.Fatalf("NandInfo: %v", err)
	}
	if !ni.Mounted || ni.TotalBlocks != 1024 || ni.NISIMagic != "NISI" || ni.LogicalPages != sappimg.NANDMaxLogicalPages {
		t.Fatalf("unexpected NandInfo: %+v", ni)
	}

	// Physical page 0 carries ANAND superblock signature.
	physMain, physOOB, err := c.NandReadPhys(0)
	if err != nil {
		t.Fatalf("NandReadPhys(0): %v", err)
	}
	if string(physMain[:32]) != simAnandSig || physOOB[0] != 0xFF || physOOB[1] != 8 {
		t.Fatalf("ANAND superblock mismatch: sig=%q oob=%x", physMain[:32], physOOB[:4])
	}

	// Logical page 0 starts with "NISI".
	lpn0, err := c.NandReadLogical(0)
	if err != nil {
		t.Fatalf("NandReadLogical(0): %v", err)
	}
	if string(lpn0[:4]) != "NISI" {
		t.Fatalf("LPN 0 magic = %q want NISI", lpn0[:4])
	}

	// MemRead: valid SNOR XIP read matches NorRead; unmapped addr triggers FAULT_TRAPPED.
	xip, err := c.MemRead(simSnorXIPBase, 64)
	if err != nil {
		t.Fatalf("MemRead XIP: %v", err)
	}
	nor0, err := c.NorRead(0, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(xip, nor0) {
		t.Fatal("MemRead SNOR XIP does not match NorRead")
	}

	_, err = c.MemRead(0x0000DEAD0000, 16)
	var pe *ProtoError
	if !errors.As(err, &pe) || pe.Code != StatusFaultTrapped || !pe.HasFault || pe.FAR != 0x0000DEAD0000 {
		t.Fatalf("unmapped MemRead expected FAULT_TRAPPED with FAR=0xdead0000, got %v", err)
	}

	// NandPullPhys & NandPullLogical atomic dumps.
	tmp := t.TempDir()
	physOut := filepath.Join(tmp, "phys4.raw")
	physRes, err := c.NandPullPhys(context.Background(), 0, 4, physOut, nil)
	if err != nil {
		t.Fatalf("NandPullPhys: %v", err)
	}
	if physRes.Pages != 4 || physRes.Bytes != 4*2112 {
		t.Fatalf("NandPullPhys stats unexpected: %+v", physRes)
	}
	physDisk, err := os.ReadFile(physOut)
	if err != nil || sha256.Sum256(physDisk) != physRes.SHA256 {
		t.Fatalf("NandPullPhys file SHA-256 mismatch err=%v", err)
	}

	logOut := filepath.Join(tmp, "log4.raw")
	logRes, err := c.NandPullLogical(context.Background(), 0, 4, logOut, nil)
	if err != nil {
		t.Fatalf("NandPullLogical: %v", err)
	}
	if logRes.Pages != 4 || logRes.Bytes != 4*2048 {
		t.Fatalf("NandPullLogical stats unexpected: %+v", logRes)
	}
	logDisk, err := os.ReadFile(logOut)
	if err != nil || sha256.Sum256(logDisk) != logRes.SHA256 || string(logDisk[:4]) != "NISI" {
		t.Fatalf("NandPullLogical file mismatch err=%v", err)
	}

	// Full BackupAll with bounded sim lengths -> verify backup_manifest.json + all 3 files.
	backupDir := filepath.Join(tmp, "full_backup")
	man, err := c.BackupAll(context.Background(), backupDir, BackupOptions{
		NORBytes:         256 * 1024,
		NANDPhysPages:    8,
		NANDLogicalPages: 8,
	})
	if err != nil {
		t.Fatalf("BackupAll: %v", err)
	}
	if man.Model != "Z8" || man.QualLabel != "sim" || len(man.Files) != 3 {
		t.Fatalf("unexpected BackupManifest: %+v", man)
	}

	manRaw, err := os.ReadFile(filepath.Join(backupDir, "backup_manifest.json"))
	if err != nil {
		t.Fatalf("read backup_manifest.json: %v", err)
	}
	var parsed BackupManifest
	if err := json.Unmarshal(manRaw, &parsed); err != nil {
		t.Fatalf("unmarshal backup_manifest.json: %v", err)
	}
	if len(parsed.Files) != 3 {
		t.Fatalf("manifest files = %d want 3", len(parsed.Files))
	}
	for _, fe := range parsed.Files {
		b, err := os.ReadFile(filepath.Join(backupDir, fe.Name))
		if err != nil {
			t.Fatalf("missing backup file %s: %v", fe.Name, err)
		}
		if uint64(len(b)) != fe.Bytes {
			t.Errorf("%s len=%d want %d", fe.Name, len(b), fe.Bytes)
		}
		gotSHA := sha256.Sum256(b)
		if hex.EncodeToString(gotSHA[:]) != fe.SHA256 {
			t.Errorf("%s SHA256 mismatch", fe.Name)
		}
		if fmt.Sprintf("0x%08x", crc32.ChecksumIEEE(b)) != fe.CRC32 {
			t.Errorf("%s CRC32 mismatch", fe.Name)
		}
	}
}

func TestSimDeviceCardOfflineRecovery(t *testing.T) {
	sim, c := newTestClient(t, "Z8")

	ci, err := c.CardInfo()
	if err != nil {
		t.Fatalf("CardInfo: %v", err)
	}
	if !ci.Ready || ci.FSType != 1 {
		t.Fatalf("unexpected CardInfo: %+v", ci)
	}

	// Without NKNREC.TXT -> zero flash writes and MEDIA_NOT_READY.
	if _, err := c.CardRunRecovery(); !IsProtoStatus(err, StatusMediaNotReady) {
		t.Fatalf("missing NKNREC.TXT got %v, want MEDIA_NOT_READY", err)
	}

	// Stage valid offline recovery onto a temp card directory and attach it.
	cardDir := t.TempDir()
	srcDir := t.TempDir()
	egBytes := makeTestEG(64*1024, false)
	egSrc := filepath.Join(srcDir, "z8_stock_eg.raw")
	if err := os.WriteFile(egSrc, egBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	staged, err := cardprep.StageOfflineRecovery(cardDir, "Z8", egSrc)
	if err != nil {
		t.Fatalf("StageOfflineRecovery: %v", err)
	}
	sim.AttachCardDir(cardDir)

	// Corrupt EG_STOCK.BIN by 1 bit -> must abort with BAD_IMAGE and ZERO NOR erases!
	corrupt := append([]byte(nil), egBytes...)
	corrupt[100] ^= 0x01
	if err := os.WriteFile(staged.ImagePath, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CardRunRecovery(); !IsProtoStatus(err, StatusBadImage) {
		t.Fatalf("corrupt EG_STOCK.BIN got %v, want BAD_IMAGE", err)
	}
	st0, _ := c.Status()
	if st0.NORErases != 0 {
		t.Fatalf("aborted offline recovery performed %d erases, want 0", st0.NORErases)
	}

	// Restore valid EG_STOCK.BIN -> offline recovery succeeds and preserves boot CRC.
	if err := os.WriteFile(staged.ImagePath, egBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	rec, err := c.CardRunRecovery()
	if err != nil {
		t.Fatalf("CardRunRecovery: %v", err)
	}
	if rec.Status != 0 || rec.UnitsWritten != 1 || rec.BootCRCBefore != rec.BootCRCAfter {
		t.Fatalf("unexpected CardRecoveryResult: %+v", rec)
	}
	if hex.EncodeToString(rec.EGSHA256[:]) != staged.SHA256Hex {
		t.Fatalf("recovery SHA256 mismatch")
	}
	readback, err := c.NorRead(0x160000, uint32(len(egBytes)))
	if err != nil || !bytes.Equal(readback, egBytes) {
		t.Fatalf("NOR readback after offline recovery mismatch err=%v", err)
	}
}

func TestParseUSBFSURIAndDialSim(t *testing.T) {
	cfg, err := ParseUSBFSURI("usbfd://7")
	if err != nil {
		t.Fatalf("ParseUSBFSURI default: %v", err)
	}
	if cfg.FD != 7 || cfg.EPIn != 0x81 || cfg.EPOut != 0x02 || cfg.CtrlIface != 0 || cfg.DataIface != 1 || cfg.Baud != 115200 {
		t.Fatalf("unexpected default USBFSConfig: %+v", cfg)
	}

	cfg2, err := ParseUSBFSURI("usbfd://15?in=0x82&out=0x03&ctrl=2&data=3&baud=230400&timeout=8000")
	if err != nil {
		t.Fatalf("ParseUSBFSURI custom: %v", err)
	}
	if cfg2.FD != 15 || cfg2.EPIn != 0x82 || cfg2.EPOut != 0x03 || cfg2.CtrlIface != 2 || cfg2.DataIface != 3 || cfg2.Baud != 230400 || cfg2.TimeoutMs != 8000 {
		t.Fatalf("unexpected custom USBFSConfig: %+v", cfg2)
	}

	for _, bad := range []string{
		"serial://7",
		"usbfd://",
		"usbfd://-1",
		"usbfd://abc",
		"usbfd://7?in=0x01",  // missing IN direction bit 0x80
		"usbfd://7?out=0x82", // OUT must not have bit 0x80
	} {
		if _, err := ParseUSBFSURI(bad); !errors.Is(err, ErrBadUSBFSURI) {
			t.Errorf("ParseUSBFSURI(%q) got %v, want ErrBadUSBFSURI", bad, err)
		}
	}

	// Dial("sim:ZR") should connect to a ZR simulator.
	conn, err := Dial("sim:ZR")
	if err != nil {
		t.Fatalf("Dial(sim:ZR): %v", err)
	}
	defer conn.Close()
	c := NewClient(conn)
	h, err := c.Hello()
	if err != nil {
		t.Fatalf("Hello(ZR): %v", err)
	}
	if h.ModelName != "ZR" || h.NOREGEnd != 0x6400000 {
		t.Fatalf("unexpected ZR Hello: %+v", h)
	}
}

func TestSimDeviceCardBackup(t *testing.T) {
	sim, c := newTestClient(t, "Z8")
	cardDir := t.TempDir()
	sim.AttachCardDir(cardDir)

	res, err := c.CardBackup(CardBackupAll, 65536, 8)
	if err != nil {
		t.Fatalf("CardBackup: %v", err)
	}
	if res.Status != 0 || res.ScopeDone != CardBackupAll {
		t.Fatalf("unexpected CardBackupResult: %+v", res)
	}
	if res.NORBytes != 65536 || res.NANDPhysPages != 8 || res.NANDLogPages != 8 {
		t.Fatalf("unexpected CardBackup counts: %+v", res)
	}
	for _, fn := range []string{"NAND_PHY.BIN", "NAND_LOG.BIN", "NOR_FULL.BIN", "NKNBKP.LOG"} {
		data, err := os.ReadFile(filepath.Join(cardDir, fn))
		if err != nil || len(data) == 0 {
			t.Fatalf("missing or empty card backup file %s: err=%v len=%d", fn, err, len(data))
		}
	}
	phys, _ := os.ReadFile(filepath.Join(cardDir, "NAND_PHY.BIN"))
	if len(phys) != 8*2112 || string(phys[:32]) != simAnandSig || crc32.ChecksumIEEE(phys) != res.NANDPhysCRC32 {
		t.Fatalf("NAND_PHY.BIN mismatch len=%d crc=0x%08x want=0x%08x", len(phys), crc32.ChecksumIEEE(phys), res.NANDPhysCRC32)
	}
	logRaw, _ := os.ReadFile(filepath.Join(cardDir, "NAND_LOG.BIN"))
	if len(logRaw) != 8*2048 || string(logRaw[:4]) != "NISI" || crc32.ChecksumIEEE(logRaw) != res.NANDLogCRC32 {
		t.Fatalf("NAND_LOG.BIN mismatch len=%d", len(logRaw))
	}
	norRaw, _ := os.ReadFile(filepath.Join(cardDir, "NOR_FULL.BIN"))
	if len(norRaw) != 65536 || crc32.ChecksumIEEE(norRaw) != res.NORCRC32 {
		t.Fatalf("NOR_FULL.BIN mismatch len=%d", len(norRaw))
	}
	logTxt, _ := os.ReadFile(filepath.Join(cardDir, "NKNBKP.LOG"))
	if !bytes.Contains(logTxt, []byte("STATUS=OK")) {
		t.Fatalf("NKNBKP.LOG missing STATUS=OK: %s", logTxt)
	}
}
