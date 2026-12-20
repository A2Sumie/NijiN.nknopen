// Package ui adds the EXPEED 7 SAPP Card Prep, Firmware Validation, NKNS v1
// Service, and Full NOR+NAND Backup interactive console page.
package ui

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"

	"nknopen/internal/cardprep"
	"nknopen/internal/i18n"
	"nknopen/internal/sapp"
	"nknopen/internal/sappimg"
)

func (u *UI) pageSAPP() {
	port := "sim"
	for {
		u.say("\n--- EXPEED 7 SAPP Recovery / Card Prep / Full Backup ---  port=%s", port)
		u.say("  [Power Notice] SAPP cannot read battery voltage/%% or charge via USB-C PD (EX2070 parked) — use >=50%% battery; never pull battery/card while flashing")
		u.say("  [Z8 Touch UI]  Rear LCD supports: 1) Backup+Patch (Z8 3.12)  2) Uninstall Patch  3) Backup Only  4) Firmware .BIN Restore  5) Advanced Restore (NOR/NAND)")
		u.say("  [Card Limits]  MBR+FAT32/exFAT <=2TB (SAPP will NOT boot on >3TB cards; avoid CFe-2230 adapters if BootFW fast-blinks)")
		u.say(" 1) View EXPEED 7 model table (card slots / entry chords / NOR danger zones)")
		u.say(" 2) List removable storage cards (device path / size / mounts / advice)")
		u.say(" 3) Inspect card or image (512B sectors / <=2TiB / MBR vs GPT / FAT32/exFAT)")
		u.say(" 4) Lossless GPT -> MBR conversion and zero primary/backup GPT [DANGEROUS]")
		u.say(" 5) Format fresh bootable MBR + FAT32 card (wipes GPT) [DANGEROUS]")
		u.say(" 6) Stage SAPPLED*.BIN to card root (safely parks existing files as PARK*.BIN)")
		u.say(" 7) Prepare zero-USB offline recovery card (validate EG + write EG_STOCK.BIN & NKNREC.TXT)")
		u.say(" 8) Pack / verify firmware images (pack / verify-sapp / verify-eg / verify-li)")
		u.say(" 9) Select NKNS v1 port (sim / serial / unix://... / usbfd://<fd> Android Termux)")
		u.say("10) Handshake & status probe (HELLO / STATUS / NOR_VERIFY_BOOT / NAND_INFO / CARD_INFO)")
		u.say("11) Full atomic backup NOR + phys/logical NAND (writes backup_manifest.json)")
		u.say("12) Flash EG main firmware (pre-validate + BootFW/Tail CRC verify) [DANGEROUS]")
		u.say("13) Trigger card-root NKNREC.TXT offline recovery (CARD_RUN_RECOVERY) [DANGEROUS]")
		u.say(i18n.T("tui.common.back"))
		switch u.ask("SAPP") {
		case "1":
			for _, m := range sappimg.Models {
				u.say(" %-6s disc=0x%02x load=0x%09x unit=%3dKiB boot=%d..%d eg=%d..%d tail=%d..%d | %s | %s",
					m.Name, m.Disc, m.LoadAddr, m.NORUnitSize/1024,
					m.BootDangerStart, m.BootDangerEnd, m.EGUnitStart, m.EGUnitEnd,
					m.TailDangerStart, m.TailDangerEnd, m.CardSlot, m.EntryChord)
			}
		case "2":
			disks, err := cardprep.ListRemovableDisks()
			if err != nil {
				u.say("Failed to list removable disks: %v", err)
				continue
			}
			if len(disks) == 0 {
				u.say(i18n.T("cli.sapp.disks_none"))
				continue
			}
			u.say(i18n.Tf("cli.sapp.disks_header", len(disks)))
			for i, d := range disks {
				mounts := "(none)"
				if len(d.MountPoints) > 0 {
					mounts = strings.Join(d.MountPoints, ",")
				}
				u.say(" %d) %s [%s, %dB/sec, %s, %s] %s", i, d.DevicePath, cardprep.FormatSizeBytes(d.SizeBytes), d.SectorSize, d.Bus, d.TableHint, d.Name)
				u.say("    mounts=%s  advice=%s", mounts, d.Advice)
			}
		case "3":
			p := u.ask("Disk device or image path")
			if p == "" {
				continue
			}
			info, err := cardprep.Inspect(p)
			if err != nil {
				u.say("Inspect failed: %v", err)
				continue
			}
			u.say("Table=%s Sector=%dB Size=%dB FS=%s PrimaryGPT=%v BackupGPT=%v BootFWReady=%v",
				info.TableType, info.SectorSize, info.SizeBytes, info.FSType, info.HasPrimaryGPT, info.HasBackupGPT, info.BootFWReady)
			for _, iss := range info.Issues {
				u.say("  - %s", iss)
			}
		case "4":
			p := u.ask("Disk or image path for lossless GPT->MBR conversion")
			if p == "" {
				continue
			}
			if !u.a.ConfirmDangerous("Lossless GPT->MBR conversion and zero primary/backup GPT: " + p) {
				u.say(i18n.T("app.cancelled"))
				continue
			}
			res, err := cardprep.ConvertGPTToMBR(p)
			if err != nil {
				u.say("Conversion failed: %v", err)
				if runtime.GOOS == "darwin" && strings.Contains(strings.ToLower(err.Error()), "busy") {
					u.say(i18n.T("cli.sapp.format_macos_hint"))
				}
				continue
			}
			u.say("=> OK FS=%s MBRType=0x%02x StartLBA=%d Sectors=%d BootFWReady=%v",
				res.FSType, res.MBRPartType, res.StartLBA, res.NumSectors, res.After.BootFWReady)
		case "5":
			p := u.ask("Disk or image path to wipe and format as MBR+FAT32")
			if p == "" {
				continue
			}
			label := u.ask(fmt.Sprintf("Volume label [%s]", cardprep.DefaultVolumeLabel))
			cleanLabel, _ := cardprep.SanitizeVolumeLabel(label)
			if !u.a.ConfirmDangerous(i18n.Tf("cli.sapp.format_desc", p, cleanLabel)) {
				u.say(i18n.T("app.cancelled"))
				continue
			}
			res, err := cardprep.FormatMBRFAT32(p, cleanLabel)
			if err != nil {
				u.say("Format failed: %v", err)
				if runtime.GOOS == "darwin" && strings.Contains(strings.ToLower(err.Error()), "busy") {
					u.say(i18n.T("cli.sapp.format_macos_hint"))
				}
				continue
			}
			u.say("=> OK MBR+FAT32 Label=%s Size=%s StartLBA=%d Sectors=%d Cluster=%dB Clusters=%d BootFWReady=%v",
				res.Label, cardprep.FormatSizeBytes(res.SizeBytes), res.StartLBA, res.PartSectors,
				int(res.SectorsPerCluster)*res.SectorSize, res.DataClusters, res.After.BootFWReady)
		case "6":
			mount := u.ask("Mounted card root directory")
			src := u.ask("SAPP payload source file path")
			if mount == "" || src == "" {
				continue
			}
			res, err := cardprep.StageBootFile(mount, src)
			if err != nil {
				u.say("Stage failed: %v", err)
				continue
			}
			u.say("=> OK staged %s (%dB), parked %d existing boot file(s)", res.DestPath, res.BytesWritten, len(res.Parked))
		case "7":
			mount := u.ask("Mounted card root directory")
			model := u.ask("Model [Z8]")
			if model == "" {
				model = "Z8"
			}
			egPath := u.ask("Unpacked EG firmware file path")
			if mount == "" || egPath == "" {
				continue
			}
			res, err := cardprep.StageOfflineRecovery(mount, model, egPath)
			if err != nil {
				u.say("Prep failed: %v", err)
				continue
			}
			u.say("=> OK wrote %s & %s (SHA256=%s)", res.ImagePath, res.ManifestPath, res.SHA256Hex)
		case "8":
			u.pageSAPPImages()
		case "9":
			ports := sapp.DetectSerialPorts()
			if len(ports) > 0 {
				u.say("Detected serial ports: %v", ports)
			}
			u.say("Examples: sim | sim:Z8 | /dev/cu.usbmodem... | COM3 | unix:///tmp/z8.sock | usbfd://7 (Android Termux)")
			np := u.ask(fmt.Sprintf("Port [%s]", port))
			if np != "" {
				port = np
			}
		case "10":
			c, err := dialSAPPUI(port)
			if err != nil {
				u.say("Connect failed: %v", err)
				continue
			}
			if h, err := c.Hello(); err == nil {
				u.say("HELLO: model=%s qual=%d(%s) tag=%s nor=0x%x(unit=0x%x) nand=%dx%d",
					h.ModelName, h.QualLevel, h.QualLabel(), h.BuildTag, h.NORSize, h.NORUnit, h.NANDBlocks, h.NANDPPB)
			} else {
				u.say("HELLO failed: %v", err)
			}
			if st, err := c.Status(); err == nil {
				u.say("STATUS: last_err=%d boot_crc=0x%08x erases=%d programs=%d card=%v nand=%v",
					st.LastErr, st.BootCRC32, st.NORErases, st.NORPrograms, st.CardReady, st.NANDReady)
			}
			if bv, err := c.NorVerifyBoot(); err == nil {
				u.say("BOOT:   crc=0x%08x tail_crc=0x%08x sha256=%s", bv.BootCRC32, bv.TailCRC32, bv.BootSHA256Hex())
			}
			if ni, err := c.NandInfo(); err == nil {
				u.say("NAND:   mounted=%v blocks=%d logical=%d mapped=%d sb_seq=%d magic=%q",
					ni.Mounted, ni.TotalBlocks, ni.LogicalPages, ni.MappedPages, ni.SBSeq, ni.NISIMagic)
			}
			if ci, err := c.CardInfo(); err == nil {
				u.say("CARD:   ready=%v lba=%d sectors=%d fs=%s", ci.Ready, ci.PartLBA, ci.PartSectors, ci.FSTypeName())
			}
			_ = c.Close()
		case "11":
			outDir := u.ask("Backup output directory [./sapp_backup]")
			if outDir == "" {
				outDir = "./sapp_backup"
			}
			norBytes := u.askHex("NOR backup bytes (0 = full 128MiB)", 0)
			nandPages := uint32(u.askInt("Physical NAND page count (0 = full 65536 pages)", 0))
			nandLog := uint32(u.askInt("Logical NAND page count (0 = all mapped pages)", 0))
			c, err := dialSAPPUI(port)
			if err != nil {
				u.say("Connect failed: %v", err)
				continue
			}
			man, err := c.BackupAll(context.Background(), outDir, sapp.BackupOptions{
				NORBytes:         norBytes,
				NANDPhysPages:    nandPages,
				NANDLogicalPages: nandLog,
			})
			_ = c.Close()
			if err != nil {
				u.say("Full backup failed: %v", err)
				continue
			}
			u.say("=> OK backup complete: model=%s qual=%s files=%d manifest=%s/backup_manifest.json",
				man.Model, man.QualLabel, len(man.Files), outDir)
			for _, f := range man.Files {
				u.say("   - %-18s %10dB crc=%s sha256=%s", f.Name, f.Bytes, f.CRC32, f.SHA256)
			}
		case "12":
			egPath := u.ask("Unpacked EG firmware file path")
			if egPath == "" {
				continue
			}
			raw, err := os.ReadFile(egPath)
			if err != nil {
				u.say("Read failed: %v", err)
				continue
			}
			if !u.a.ConfirmDangerous("Flash EG main firmware over NKNS v1: " + egPath) {
				u.say(i18n.T("app.cancelled"))
				continue
			}
			c, err := dialSAPPUI(port)
			if err != nil {
				u.say("Connect failed: %v", err)
				continue
			}
			res, err := c.FlashEG("", raw, nil)
			_ = c.Close()
			if err != nil {
				u.say("Flash EG failed: %v", err)
				continue
			}
			u.say("=> OK model=%s units=%d bytes=%d boot_crc=0x%08x(unchanged) tail_crc=0x%08x(unchanged)",
				res.Model, res.UnitsWritten, res.BytesWritten, res.BootCRCAfter, res.TailCRCAfter)
		case "13":
			if !u.a.ConfirmDangerous("Trigger card-root NKNREC.TXT offline recovery (port=" + port + ")") {
				u.say(i18n.T("app.cancelled"))
				continue
			}
			c, err := dialSAPPUI(port)
			if err != nil {
				u.say("Connect failed: %v", err)
				continue
			}
			res, err := c.CardRunRecovery()
			_ = c.Close()
			if err != nil {
				u.say("Offline recovery failed: %v", err)
				continue
			}
			u.say("=> OK status=%d units=%d boot_crc=0x%08x->0x%08x sha256=%s",
				res.Status, res.UnitsWritten, res.BootCRCBefore, res.BootCRCAfter, hex.EncodeToString(res.EGSHA256[:]))
		case "0", "":
			return
		}
	}
}

func (u *UI) pageSAPPImages() {
	u.say(" a) Verify SAPP boot file  b) Verify EG firmware  c) Verify LI volume  d) Pack SAPP header")
	switch u.ask("Image") {
	case "a":
		p := u.ask("SAPP file path")
		raw, err := os.ReadFile(p)
		if err != nil {
			u.say("Read failed: %v", err)
			return
		}
		info, err := sappimg.VerifySAPP(raw)
		if err != nil {
			u.say("FAIL: %v", err)
			return
		}
		u.say("=> OK SAPP model=%s disc=0x%02x load=0x%x total=%dB aligned4K=%v",
			info.ModelName, info.ModelDisc, info.LoadAddr, info.TotalSize, info.Aligned4K)
	case "b":
		model := u.ask("Model [Z8]")
		if model == "" {
			model = "Z8"
		}
		p := u.ask("EG file path")
		raw, err := os.ReadFile(p)
		if err != nil {
			u.say("Read failed: %v", err)
			return
		}
		info, err := sappimg.ValidateEG(model, raw)
		if err != nil {
			u.say("FAIL: %v", err)
			return
		}
		u.say("=> OK EG model=%s payload=%dB crc16=%v sha256=%s", info.Model, info.PayloadSize, info.HasCRC16, info.PayloadSHA256Hex())
	case "c":
		p := u.ask("LI file path")
		raw, err := os.ReadFile(p)
		if err != nil {
			u.say("Read failed: %v", err)
			return
		}
		info, err := sappimg.ValidateLI(raw)
		if err != nil {
			u.say("FAIL: %v", err)
			return
		}
		u.say("=> OK LI magic=%q pages=%d crc16=%v sha256=%s", info.Magic, info.LogicalPages, info.HasCRC16, info.PayloadSHA256Hex())
	case "d":
		model := u.ask("Model [Z8]")
		if model == "" {
			model = "Z8"
		}
		inPath := u.ask("Raw payload file path")
		outPath := u.ask("Output SAPP file path")
		body, err := os.ReadFile(inPath)
		if err != nil {
			u.say("Read failed: %v", err)
			return
		}
		packed, err := sappimg.PackSAPP(model, body)
		if err != nil {
			u.say("Pack failed: %v", err)
			return
		}
		if err := os.WriteFile(outPath, packed, 0o644); err != nil {
			u.say("Write failed: %v", err)
			return
		}
		u.say("=> OK packed %dB -> %s", len(packed), outPath)
	}
}

func dialSAPPUI(port string) (*sapp.Client, error) {
	rwc, err := sapp.Dial(port)
	if err != nil {
		return nil, err
	}
	return sapp.NewClient(rwc), nil
}
