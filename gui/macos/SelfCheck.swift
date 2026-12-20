// SPDX-License-Identifier: Apache-2.0
// SelfCheck.swift — Headless CLI self-check and unit test harness (--self-check).
// Runs without WindowServer or AppKit initialization for CI and automated verification.

import Foundation

enum SelfCheckRunner {
    private final class Suite {
        var passed = 0
        var failed = 0
        var failures: [String] = []

        func check(_ name: String, _ condition: @autoclosure () -> Bool, _ detail: String = "") {
            if condition() {
                passed += 1
            } else {
                failed += 1
                let msg = detail.isEmpty ? name : "\(name): \(detail)"
                failures.append(msg)
                fputs("  FAIL: \(msg)\n", stderr)
            }
        }
    }

    static func run(executablePath: String, explicitBin: String? = nil) -> Int32 {
        let s = Suite()
        let testBin = "/app/nknopen-macos"

        // 1. Plain technical typography (zero color emojis across built-in defaults & loaded locales)
        for label in AppStrings.allDefaultEnglishStringsForAudit {
            s.check("no_emoji_default(\(label))", !OutputParsers.containsColorEmoji(label), "color emoji in '\(label)'")
        }
        s.check("emoji_detector_positive", OutputParsers.containsColorEmoji("\u{1F525} test"))
        s.check("emoji_detector_clean_ascii", !OutputParsers.containsColorEmoji("PTP Direct [QUAL:1 QEMU] -> OK"))

        // 2. I18n flat JSON loader, default English, and external override precedence
        let tmpRoot = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("nknopen-i18n-test-\(UUID().uuidString)")
        let bundledLoc = tmpRoot.appendingPathComponent("bundled/locales")
        let overrideLoc = tmpRoot.appendingPathComponent("override/locales")
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        do {
            try FileManager.default.createDirectory(at: bundledLoc, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: overrideLoc, withIntermediateDirectories: true)
            let enJSON = #"{"meta.native_name":"English","gui.tab.ptp":"PTP","gui.ptp.btn_detect":"Detect"}"#
            let altJSON = #"{"meta.native_name":"TestLang","gui.tab.ptp":"PTP-Alt","gui.ptp.btn_detect":"Detect-Alt"}"#
            let overrideAlt = #"{"gui.ptp.btn_detect":"Detect-Override"}"#
            try enJSON.write(to: bundledLoc.appendingPathComponent("en.json"), atomically: true, encoding: .utf8)
            try altJSON.write(to: bundledLoc.appendingPathComponent("xx-TEST.json"), atomically: true, encoding: .utf8)
            try overrideAlt.write(to: overrideLoc.appendingPathComponent("xx-TEST.json"), atomically: true, encoding: .utf8)

            // Verify override priority: NKNOPEN_LOCALES_DIR overrides bundled dir while preserving non-overridden keys
            I18nManager.shared.configure(
                initialLang: nil,
                env: ["NKNOPEN_LOCALES_DIR": overrideLoc.path],
                bundleResourceDir: tmpRoot.appendingPathComponent("bundled").path,
                executablePath: "/nonexistent/app",
                currentDirectory: "/nonexistent"
            )
            s.check("i18n_default_en", I18nManager.shared.currentLocale == "en")
            s.check("i18n_en_value", L("gui.tab.ptp", "fallback") == "PTP")
            I18nManager.shared.setLocale("xx-TEST")
            s.check("i18n_alt_base_preserved", L("gui.tab.ptp", "fallback") == "PTP-Alt")
            s.check("i18n_alt_override_wins", L("gui.ptp.btn_detect", "fallback") == "Detect-Override")
            s.check("i18n_missing_falls_back_english", L("gui.nonexistent.key", "Native Fallback") == "Native Fallback")
        } catch {
            s.check("i18n_temp_setup", false, error.localizedDescription)
        }

        // Re-configure real app locales (default "en") and verify bundled en.json + zh-CN.json key schema & zero emojis
        I18nManager.shared.configure(initialLang: "en", executablePath: executablePath)
        s.check("i18n_restored_en", I18nManager.shared.currentLocale == "en")
        s.check("i18n_real_en_tabs", L("gui.tab.ptp", "") == "PTP" && L("gui.tab.card", "") == "Card Prep" && L("gui.tab.backup", "") == "SAPP Backup" && L("gui.tab.rescue", "") == "EG Rescue" && L("gui.tab.z8", "") == "Z8 Service" && L("gui.tab.cam", "") == "Live Camera" && L("gui.tab.patchbin", "") == "FW Patcher" && L("gui.tab.lens", "") == "Lens Debug")
        if let zhOpt = I18nManager.shared.availableLocales.first(where: { $0.code == "zh-CN" }),
           let zhPath = zhOpt.filePath,
           let zhDict = I18nManager.loadLocaleFile(at: zhPath) {
            I18nManager.shared.setLocale("zh-CN")
            s.check("i18n_real_zh_tabs_loaded", L("gui.tab.ptp", "") == zhDict["gui.tab.ptp"] && L("gui.tab.ptp", "") != "PTP")
            s.check("i18n_real_zh_card_loaded", L("gui.tab.card", "") == zhDict["gui.tab.card"] && L("gui.tab.backup", "") == zhDict["gui.tab.backup"] && L("gui.tab.cam", "") == zhDict["gui.tab.cam"])
            let warn = LT("gui.dialog.warn_card_format", "", ["target": "/dev/rdisk4", "label": "NKNREC"])
            s.check("i18n_real_zh_template", warn.contains("/dev/rdisk4") && warn.contains("NKNREC"))
            I18nManager.shared.setLocale("en")
        }
        for opt in I18nManager.shared.availableLocales {
            if let path = opt.filePath, let dict = I18nManager.loadLocaleFile(at: path) {
                for (k, v) in dict {
                    s.check("locale_no_emoji(\(opt.code):\(k))", !OutputParsers.containsColorEmoji(v), "emoji in \(opt.code) \(k)")
                }
            }
        }

        // 3. Typed-YES confirmation gate
        s.check("confirm_YES_exact", ConfirmationPolicy.isConfirmed("YES"))
        s.check("confirm_reject_lower", !ConfirmationPolicy.isConfirmed("yes"))
        s.check("confirm_reject_short", !ConfirmationPolicy.isConfirmed("Y"))
        s.check("confirm_reject_empty", !ConfirmationPolicy.isConfirmed(""))
        s.check("confirm_reject_ws", !ConfirmationPolicy.isConfirmed("YES "))

        // 4. PTP DateTime 33-byte UTF-16LE encoding & 3-step Time Sync builder
        let utc = TimeZone(secondsFromGMT: 0)!
        var comps = DateComponents()
        comps.calendar = Calendar(identifier: .gregorian)
        comps.timeZone = utc
        comps.year = 2026; comps.month = 12; comps.day = 9
        comps.hour = 18; comps.minute = 30; comps.second = 45
        let fixedDate = comps.date!
        let dt = PTPStringCodec.encodeDateTimeHex(fixedDate, timeZone: utc)
        s.check("ptp_datetime_stamp", dt.stamp == "20261209T183045", "got \(dt.stamp)")
        s.check("ptp_datetime_len_33B", dt.hex.count == 66, "hex len=\(dt.hex.count)")
        s.check("ptp_datetime_count_prefix", dt.hex.hasPrefix("103200300032003600"), "got \(dt.hex.prefix(20))")
        s.check("ptp_datetime_nul_suffix", dt.hex.hasSuffix("35000000"), "got \(dt.hex.suffix(12))")

        let syncRes = CLICommandBuilder.syncDateTimeSteps(bin: testBin, transport: .usb, date: fixedDate, timeZone: utc, lang: "en")
        s.check("timesync_3_steps", syncRes.steps.count == 3)
        s.check("timesync_step1", syncRes.steps[0].arguments == ["--lang", "en", "--transport", "usb", "--yes", "raw", "--opcode", "0x90c2", "--params", "1"])
        s.check("timesync_step2", syncRes.steps[1].arguments == ["--lang", "en", "--transport", "usb", "--yes", "raw", "--opcode", "0x1016", "--params", "0x5011", "--data", dt.hex])
        s.check("timesync_step3", syncRes.steps[2].arguments == ["--lang", "en", "--transport", "usb", "--yes", "raw", "--opcode", "0x90c2", "--params", "0"])

        // 5. Tab 1 command builders
        let probeDev = CLICommandBuilder.probeDevices(bin: testBin, transport: .ptpip, ptpipAddr: "192.168.1.1:15740", lang: "zh-CN")
        s.check("probe_devices_ptpip_lang", probeDev.arguments == ["--lang", "zh-CN", "--transport", "ptpip", "--ptpip-addr", "192.168.1.1:15740", "probe", "devices"])
        let probeSum = CLICommandBuilder.probeSummary(bin: testBin, transport: .usb, lang: "en")
        s.check("probe_summary_usb", probeSum.arguments == ["--lang", "en", "--transport", "usb", "probe", "summary"])

        let calSteps = CLICommandBuilder.backupClosedCalibrationAreas(bin: testBin, transport: .usb, outputDir: "/tmp/cal_out", lang: "en")
        s.check("cal_backup_count_5", calSteps.count == 5)
        s.check("cal_backup_adjust", calSteps[0].arguments == ["--lang", "en", "--transport", "usb", "mem", "read", "--area", "ICU_ADJUST_INFO", "--addr", "0x0", "--size", "0x5ed80", "--out", "/tmp/cal_out/Adjust_Info.bin"])
        s.check("cal_backup_sz", calSteps[1].arguments.contains("ICU_SZ_INFO") && calSteps[1].arguments.contains("0x3cc000"))
        let fullPtpBkp = CLICommandBuilder.ptpFullBackup(bin: testBin, transport: .usb, scope: "full-ram", outputDir: "/tmp/ptp_full", lang: "en")
        s.check("ptp_full_backup_args", fullPtpBkp.arguments == ["--lang", "en", "--transport", "usb", "mem", "backup-all", "--scope", "full-ram", "--out-dir", "/tmp/ptp_full"])

        let errLogCmd = CLICommandBuilder.readErrorLog(bin: testBin, transport: .usb, lang: "en")
        s.check("errlog_readonly_0xf04c", errLogCmd.arguments == ["--lang", "en", "--transport", "usb", "--yes", "raw", "--opcode", "0x94ff", "--params", "0xf04c,0,0x3c,0,0"])

        let resetShooting = CLICommandBuilder.menuReset(bin: testBin, transport: .usb, option: MenuResetOption.all[0], lang: "en")
        s.check("reset_shooting_menu", resetShooting?.arguments == ["--lang", "en", "--transport", "usb", "--yes", "raw", "--opcode", "0x1016", "--params", "0xd045", "--data", "01"])
        let resetZ8 = CLICommandBuilder.menuReset(bin: testBin, transport: .usb, option: MenuResetOption.all[5], z8MaskHex: "0x0005", lang: "en")
        s.check("reset_z8_mask_ok", resetZ8?.arguments == ["--lang", "en", "--transport", "usb", "--yes", "raw", "--opcode", "0x94fd", "--params", "0xf031,0x0005,0,0,0"])
        let resetZ8Bad = CLICommandBuilder.menuReset(bin: testBin, transport: .usb, option: MenuResetOption.all[5], z8MaskHex: "0x4000", lang: "en")
        s.check("reset_z8_mask_reject_overflow", resetZ8Bad == nil)

        // 6. Tab 2 command builders (Card Prep)
        s.check("sapp_disks", CLICommandBuilder.sappDisks(bin: testBin, lang: "en").arguments == ["--lang", "en", "sapp", "disks"])
        s.check("card_inspect", CLICommandBuilder.cardInspect(bin: testBin, diskOrImage: "/dev/rdisk4", lang: "en").arguments == ["--lang", "en", "sapp", "card-inspect", "/dev/rdisk4"])
        s.check("card_mbr_yes", CLICommandBuilder.cardMBR(bin: testBin, diskOrImage: "/dev/rdisk4", lang: "en").arguments == ["--lang", "en", "--yes", "sapp", "card-mbr", "/dev/rdisk4"])
        s.check("card_format_yes", CLICommandBuilder.cardFormat(bin: testBin, diskOrImage: "/dev/rdisk4", label: "nkn rec!", lang: "en").arguments == ["--lang", "en", "--yes", "sapp", "card-format", "--label", "NKNREC", "/dev/rdisk4"])
        s.check("shell_quote_safe", CLICommandBuilder.shellSingleQuote("a'b c  ") == "'a'\\''b c  '")
        let mbrElev = CLICommandBuilder.cardMBRElevated(bin: testBin, blockDisk: "/dev/disk4", rawDisk: "/dev/rdisk4", lang: "en")
        s.check("card_mbr_elevated_exec", mbrElev.executable == "/usr/bin/osascript" && mbrElev.arguments.contains("do shell script (item 1 of argv) with administrator privileges without altering line endings"))
        s.check("card_mbr_elevated_chain", (mbrElev.arguments.last ?? "").contains("'/usr/sbin/diskutil' 'unmountDisk' '/dev/disk4'") && (mbrElev.arguments.last ?? "").contains("'card-mbr' '/dev/rdisk4'") && (mbrElev.arguments.last ?? "").contains("'/usr/sbin/diskutil' 'mountDisk' '/dev/disk4'"))
        let fmtElev = CLICommandBuilder.cardFormatElevated(bin: testBin, blockDisk: "/dev/disk4", rawDisk: "/dev/rdisk4", label: "NKNREC", lang: "en")
        s.check("card_fmt_elevated_chain", fmtElev.executable == "/usr/bin/osascript" && (fmtElev.arguments.last ?? "").contains("'card-format' '--label' 'NKNREC' '/dev/rdisk4'"))
        let inspElev = CLICommandBuilder.cardInspectElevated(bin: testBin, diskOrImage: "/dev/rdisk4", lang: "en")
        s.check("card_inspect_elevated", inspElev.executable == "/usr/bin/osascript" && (inspElev.arguments.last ?? "").contains("'card-inspect' '/dev/rdisk4'"))
        s.check("card_stage", CLICommandBuilder.cardStage(bin: testBin, mountPath: "/Volumes/NKNREC", payloadPath: "/tmp/SAPPLED.BIN", lang: "en").arguments == ["--lang", "en", "sapp", "card-stage", "/Volumes/NKNREC", "/tmp/SAPPLED.BIN"])
        s.check("card_verify", CLICommandBuilder.cardVerify(bin: testBin, mountPath: "/Volumes/NKNREC", lang: "en").arguments == ["--lang", "en", "sapp", "card-verify", "/Volumes/NKNREC"])
        s.check("card_stage_nknmod", CLICommandBuilder.cardStageNKNMod(bin: testBin, mountPath: "/Volumes/NKNREC", modPath: "/tmp/NKNMOD.BIN", lang: "en").arguments == ["--lang", "en", "z8", "mod", "stage", "--card", "/Volumes/NKNREC", "/tmp/NKNMOD.BIN"])
        let oneClickBkp = CLICommandBuilder.cardOneClickRescueSteps(bin: testBin, mountPath: "/Volumes/NKNREC", model: "Z8", payloadPath: "builtin:Z8", egPath: "", backupScope: "all", lang: "en")
        s.check("card_oneclick_backup_3steps", oneClickBkp.count == 3 && oneClickBkp[0].arguments.contains("card-stage") && oneClickBkp[1].arguments.contains("card-prep-backup") && oneClickBkp[2].arguments.contains("card-verify"))
        let oneClickEG = CLICommandBuilder.cardOneClickRescueSteps(bin: testBin, mountPath: "/Volumes/NKNREC", model: "Z8", payloadPath: "builtin:Z8", egPath: "/tmp/Z_8_0312.bin", backupScope: "nand", lang: "en")
        s.check("card_oneclick_eg_3steps", oneClickEG.count == 3 && oneClickEG[1].arguments.contains("card-prep-offline") && oneClickEG[1].arguments.contains("/tmp/Z_8_0312.bin"))
        s.check("card_prep_offline", CLICommandBuilder.cardPrepOffline(bin: testBin, mountPath: "/Volumes/NKNREC", model: "Z8", egPath: "/tmp/eg.bin", lang: "en").arguments == ["--lang", "en", "sapp", "card-prep-offline", "/Volumes/NKNREC", "Z8", "/tmp/eg.bin"])
        s.check("card_prep_backup", CLICommandBuilder.cardPrepBackup(bin: testBin, mountPath: "/Volumes/NKNREC", scope: "nand", model: "Z8", lang: "en").arguments == ["--lang", "en", "sapp", "card-prep-backup", "--scope", "nand", "--model", "Z8", "/Volumes/NKNREC"])
        s.check("card_stage_custom", CLICommandBuilder.cardStageCustom(bin: testBin, mountPath: "/Volumes/NKNREC", profile: "generic-cfb", discHex: "0x08", lang: "en").arguments == ["--lang", "en", "sapp", "card-stage", "--profile", "generic-cfb", "--disc", "0x08", "/Volumes/NKNREC"])
        s.check("gen_custom_sapp", CLICommandBuilder.sappGenCustom(bin: testBin, profile: "generic-sd", discHex: "0x09", outPath: "/tmp/SAPPLED.BIN", lang: "en").arguments == ["--lang", "en", "sapp", "gen-custom", "--profile", "generic-sd", "--disc", "0x09", "/tmp/SAPPLED.BIN"])
        s.check("parse_custom_disc_ok", CLICommandBuilder.parseCustomDiscHex("0x0a") == "0x0a" && CLICommandBuilder.parseCustomDiscHex("08") == "0x08")
        s.check("parse_custom_disc_reject", CLICommandBuilder.parseCustomDiscHex("0x00") == nil && CLICommandBuilder.parseCustomDiscHex("0x100") == nil)
        s.check("generic_profiles_3", GenericSAPPProfile.all.count == 3)
        s.check("unmount_rdisk4", OutputParsers.diskutilUnmountTarget(for: "/dev/rdisk4") == "/dev/disk4")
        s.check("unmount_disk4s1", OutputParsers.diskutilUnmountTarget(for: "/dev/disk4s1") == "/dev/disk4")
        s.check("unmount_refuse_disk0", OutputParsers.diskutilUnmountTarget(for: "/dev/disk0") == nil)
        s.check("unmount_refuse_img", OutputParsers.diskutilUnmountTarget(for: "/tmp/card.img") == nil)

        // 7. Tab 3 command builders (SAPP Full Backup)
        s.check("sapp_ports", CLICommandBuilder.sappPorts(bin: testBin, lang: "en").arguments == ["--lang", "en", "sapp", "ports"])
        s.check("sapp_hello", CLICommandBuilder.sappHello(bin: testBin, port: "sim:Z8", lang: "en").arguments == ["--lang", "en", "sapp", "--port", "sim:Z8", "hello"])
        var bOpts = SAPPBackupOptions()
        bOpts.skipNANDPhys = true
        bOpts.norBytes = "0x10000"
        let backupCmd = CLICommandBuilder.sappBackup(bin: testBin, port: "/dev/cu.usbmodem101", model: "Z8", outputDir: "/tmp/bak", options: bOpts, lang: "en")
        s.check("sapp_backup_args", backupCmd.arguments == ["--lang", "en", "sapp", "--port", "/dev/cu.usbmodem101", "--model", "Z8", "backup", "--skip-nand-phys", "--nor-bytes", "0x10000", "/tmp/bak"])
        let cardBkpCmd = CLICommandBuilder.sappCardBackup(bin: testBin, port: "/dev/cu.usbmodem101", model: "Z8", scope: "nand", nandPages: "64", lang: "en")
        s.check("sapp_card_backup_args", cardBkpCmd.arguments == ["--lang", "en", "sapp", "--port", "/dev/cu.usbmodem101", "--model", "Z8", "card-backup", "--scope", "nand", "--nand-pages", "64"])

        // 8. Tab 4 command builders (EG Recovery & Verify)
        s.check("verify_sapp", CLICommandBuilder.verifySAPP(bin: testBin, filePath: "/tmp/SAPPLED.BIN", lang: "en").arguments == ["--lang", "en", "sapp", "verify-sapp", "/tmp/SAPPLED.BIN"])
        s.check("verify_eg", CLICommandBuilder.verifyEG(bin: testBin, model: "Z9", filePath: "/tmp/eg.bin", lang: "en").arguments == ["--lang", "en", "sapp", "verify-eg", "Z9", "/tmp/eg.bin"])
        s.check("verify_li", CLICommandBuilder.verifyLI(bin: testBin, filePath: "/tmp/li.bin", lang: "en").arguments == ["--lang", "en", "sapp", "verify-li", "/tmp/li.bin"])
        s.check("fw_unpack_basic", CLICommandBuilder.fwUnpack(bin: testBin, filePath: "/tmp/MLZ400.bin", outDir: "/tmp/out", grid: false, lang: "en").arguments == ["--lang", "en", "sapp", "fw-unpack", "--out-dir", "/tmp/out", "/tmp/MLZ400.bin"])
        s.check("fw_unpack_grid", CLICommandBuilder.fwUnpack(bin: testBin, filePath: "/tmp/MLZ400.bin", outDir: "/tmp/out", grid: true, lang: "zh-CN").arguments == ["--lang", "zh-CN", "sapp", "fw-unpack", "--out-dir", "/tmp/out", "--grid", "/tmp/MLZ400.bin"])
        s.check("flash_eg_yes", CLICommandBuilder.flashEG(bin: testBin, port: "sim", model: "Z8", egPath: "/tmp/eg.bin", lang: "en").arguments == ["--lang", "en", "--yes", "sapp", "--port", "sim", "--model", "Z8", "flash-eg", "/tmp/eg.bin"])
        s.check("card_recover_yes", CLICommandBuilder.cardRecover(bin: testBin, port: "sim", lang: "en").arguments == ["--lang", "en", "--yes", "sapp", "--port", "sim", "card-recover"])

        // 8b. Tab 5 command builders (Z8 Service, Safe Dump & DGO)
        s.check("z8_versions", CLICommandBuilder.z8Command(bin: testBin, transport: .usb, subArgs: ["versions"], title: "v", lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "versions"])
        s.check("z8_addr_read", CLICommandBuilder.memAddrRead(bin: testBin, transport: .usb, addr: "0x0a02984660", size: "0x20", lang: "en").arguments == ["--lang", "en", "--transport", "usb", "mem", "addr-read", "--addr", "0x0a02984660", "--size", "0x20"])
        s.check("z8_addr_read_force", CLICommandBuilder.memAddrRead(bin: testBin, transport: .usb, addr: "0x0008010000", size: "0x40", forceAddr: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "mem", "addr-read", "--addr", "0x0008010000", "--size", "0x40", "--force-addr"])
        s.check("z8_addr_write_yes", CLICommandBuilder.memAddrWrite(bin: testBin, transport: .usb, addr: "0x0a02984664", dataHex: "4e4b3031", lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "mem", "addr-write", "--addr", "0x0a02984664", "--data-hex", "4e4b3031"])
        s.check("z8_dump_safe", CLICommandBuilder.memDumpSafe(bin: testBin, transport: .usb, scope: "core", outDir: "/tmp/z8dump", lang: "en").arguments == ["--lang", "en", "--transport", "usb", "mem", "dump-safe", "--scope", "core", "--out-dir", "/tmp/z8dump"])
        s.check("z8_wireless_read", CLICommandBuilder.z8Command(bin: testBin, transport: .usb, subArgs: ["wireless-read"], title: "wr", lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "wireless-read"])
        s.check("z8_wireless_set", CLICommandBuilder.z8Command(bin: testBin, transport: .usb, subArgs: ["wireless-set", "--code", "0x06"], title: "ws", assumeYes: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "wireless-set", "--code", "0x06"])
        s.check("z8_wireless_catalog_47", Z8WirelessCatalog.wirelessProfiles.count == 47)
        s.check("z8_wireless_0x03_jp_eu", Z8WirelessCatalog.wireless(for: 0x03)?.band5G == "36-140" && Z8WirelessCatalog.wireless(for: 0x03)?.maxBW5G == 80)
        s.check("z8_wireless_0x06_full", Z8WirelessCatalog.wireless(for: 0x06)?.band5G == "36-140,149-165")
        s.check("z8_wireless_0x19_cn", Z8WirelessCatalog.wireless(for: 0x19)?.band5G == "36-64,149-165")
        s.check("z8_wireless_reject_0x00_0x0b_0x1a", Z8WirelessCatalog.wireless(for: 0x00) == nil && Z8WirelessCatalog.wireless(for: 0x0b) == nil && Z8WirelessCatalog.wireless(for: 0x1a) == nil)
        let wireDiff = Z8WirelessCatalog.previewWirelessChange(
            current: 0x03,
            target: Z8WirelessCatalog.wireless(for: 0x06),
            isZH: true
        )
        s.check("z8_wireless_preview_diff", wireDiff.contains("0x03") && wireDiff.contains("0x06") && wireDiff.contains("149-165") && wireDiff.contains("0xF005"))

        // 8b2. Public Z8 Destination Region Switch (Strictly JP 0x00 <-> CN 0x09)
        s.check("z8_region_catalog_2", Z8PublicRegionCatalog.options.count == 2 && Z8PublicRegionCatalog.options[0].code == 0x00 && Z8PublicRegionCatalog.options[1].code == 0x09)
        s.check("z8_region_read_args", CLICommandBuilder.z8RegionRead(bin: testBin, transport: .usb, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "region-read", "--json"])
        s.check("z8_region_set_cn", CLICommandBuilder.z8RegionSet(bin: testBin, transport: .usb, dest: "CN", matchWireless: false, lang: "en")?.arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "region-set", "--dest", "CN"])
        s.check("z8_region_set_jp_match", CLICommandBuilder.z8RegionSet(bin: testBin, transport: .usb, dest: "JP", matchWireless: true, lang: "en")?.arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "region-set", "--dest", "JP", "--match-wireless"])
        s.check("z8_region_reject_non_jp_cn", CLICommandBuilder.z8RegionSet(bin: testBin, transport: .usb, dest: "EU", lang: "en") == nil && CLICommandBuilder.z8RegionSet(bin: testBin, transport: .usb, dest: "US", lang: "en") == nil)
        s.check("z8_region_reject_mutually_excl", CLICommandBuilder.z8RegionSet(bin: testBin, transport: .usb, dest: "CN", matchWireless: true, wirelessHex: "0x19", lang: "en") == nil)
        let regSample = #"{"destination_code":"0x09","destination_short":"CN","destination_name":"China","public_switchable":true,"wireless_code":"0x19","wireless_valid":true,"wireless_profile":"XT/87 CN/SRRC","raw_hex":"0919"}"#
        let parsedReg = OutputParsers.parseZ8RegionStatusJSON(regSample)
        s.check("parse_z8_region_json", parsedReg?.destinationCode == 0x09 && parsedReg?.destinationShort == "CN" && parsedReg?.wirelessCode == 0x19 && parsedReg?.publicSwitchable == true)
        let regPrev = Z8PublicRegionCatalog.previewRegionChange(currentDest: 0x00, currentWire: 0x03, target: Z8PublicRegionCatalog.options[1], matchWireless: true, isZH: true)
        s.check("z8_region_preview_cn", regPrev.contains("0x00") && regPrev.contains("0x09") && regPrev.contains("0x19") && regPrev.contains("0xF004") && !OutputParsers.containsColorEmoji(regPrev))

        // 8c. Tab 6 command builders & JSON parsers (Live Camera z8 cam)
        s.check("z8_cam_status_json", CLICommandBuilder.z8CamStatus(bin: testBin, transport: .usb, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "status", "--json"])
        s.check("z8_cam_status_host_mode", CLICommandBuilder.z8CamStatus(bin: testBin, transport: .usb, hostMode: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "status", "--host-mode", "--json"])
        s.check("z8_cam_set_empty_nil", CLICommandBuilder.z8CamSet(bin: testBin, transport: .usb, options: Z8CamSetOptions(), lang: "en") == nil)
        var camOpts = Z8CamSetOptions()
        camOpts.mode = "M"
        camOpts.iso = "400"
        camOpts.shutter = "1/250"
        camOpts.aperture = "2.8"
        camOpts.drive = "C30"
        camOpts.afMode = "af-c"
        camOpts.afArea = "3d"
        camOpts.subject = "birds"
        camOpts.vr = "sport"
        let camSetSpec = CLICommandBuilder.z8CamSet(bin: testBin, transport: .usb, options: camOpts, lang: "en")
        s.check("z8_cam_set_all_flags", camSetSpec?.arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "set", "--mode", "M", "--iso", "400", "--shutter", "1/250", "--aperture", "2.8", "--drive", "C30", "--af-mode", "af-c", "--af-area", "3d", "--subject", "birds", "--vr", "sport"])
        s.check("z8_cam_af_drive", CLICommandBuilder.z8CamAFDrive(bin: testBin, transport: .usb, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "af", "--drive"])
        s.check("z8_cam_shoot_card", CLICommandBuilder.z8CamShoot(bin: testBin, transport: .usb, media: "card", withAF: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "cam", "shoot", "--media", "card", "--af"])
        s.check("z8_cam_shoot_sdram", CLICommandBuilder.z8CamShoot(bin: testBin, transport: .usb, media: "sdram", withAF: false, outPath: "/tmp/shot.nef", lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "cam", "shoot", "--media", "sdram", "--out", "/tmp/shot.nef"])
        s.check("z8_cam_burst_grip", CLICommandBuilder.z8CamBurst(bin: testBin, transport: .usb, drive: "C60", durationMs: 1200, media: "card", useGrip: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "cam", "burst", "--drive", "C60", "--duration-ms", "1200", "--media", "card", "--grip"])
        s.check("z8_cam_lv_start", CLICommandBuilder.z8CamLiveViewStart(bin: testBin, transport: .usb, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "liveview", "--start"])
        s.check("z8_cam_lv_stop", CLICommandBuilder.z8CamLiveViewStop(bin: testBin, transport: .usb, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "liveview", "--stop"])
        s.check("z8_cam_lv_grab_auto", CLICommandBuilder.z8CamLiveViewGrab(bin: testBin, transport: .usb, framePath: "/tmp/f.jpg", metaJSONPath: "/tmp/m.json", noAutoStart: false, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "liveview", "--frame", "/tmp/f.jpg", "--meta-json", "/tmp/m.json"])
        s.check("z8_cam_lv_grab_no_auto", CLICommandBuilder.z8CamLiveViewGrab(bin: testBin, transport: .usb, framePath: "/tmp/f.jpg", metaJSONPath: "/tmp/m.json", noAutoStart: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "z8", "cam", "liveview", "--frame", "/tmp/f.jpg", "--meta-json", "/tmp/m.json", "--no-auto-start"])

        let camStatusSample = """
        {
          "captured_at": "2026-12-10T01:45:00Z",
          "exposure_mode": "M",
          "iso": 400,
          "shutter": "1/250",
          "aperture": "f/2.8",
          "exp_comp": "-0.33 EV (-333)",
          "release_mode": "CH",
          "ch_fps": 20,
          "focus_mode": "AF-C",
          "af_area": "3D-Tracking",
          "subject_detect": "Birds",
          "still_vr": "Sport",
          "lens_vr": "On",
          "synchro_vr": "SportSynchro"
        }
        """
        let parsedCamSt = OutputParsers.parseZ8CameraStatusJSON(camStatusSample)
        s.check("parse_z8_cam_status_core", parsedCamSt?.exposureMode == "M" && parsedCamSt?.shutter == "1/250" && parsedCamSt?.aperture == "f/2.8" && parsedCamSt?.isoDisplay == "400" && parsedCamSt?.evShortDisplay == "-0.33 EV")
        s.check("parse_z8_cam_status_vr_af", parsedCamSt?.driveDisplay == "CH (20fps)" && parsedCamSt?.afSummaryDisplay == "AF-C / 3D-Tracking / Birds" && parsedCamSt?.stillVR == "Sport" && parsedCamSt?.lensVR == "On" && parsedCamSt?.synchroVR == "SportSynchro")

        let lvMetaSample = """
        {"captured_at":"2026-12-10T01:45:00Z","header":{"major_version":2,"minor_version":1,"whole_display_width":640,"whole_display_height":424,"jpeg_width":640,"jpeg_height":424,"jpeg_payload_bytes":41234,"af_enabled":1,"focus_judgement":1,"box_count":2,"subject_start_idx":1,"active_pdaf_points":14,"boxes":[{"index":0,"width":64,"height":64,"center_x":320,"center_y":212},{"index":1,"width":80,"height":80,"center_x":200,"center_y":150}]}}
        """
        let parsedLVMeta = OutputParsers.parseZ8LiveViewMetaJSON(Data(lvMetaSample.utf8))
        s.check("parse_z8_lv_meta_boxes", parsedLVMeta?.wholeDisplayWidth == 640 && parsedLVMeta?.boxes.count == 2 && parsedLVMeta?.activePDAFPoints == 14 && parsedLVMeta?.subjectStartIdx == 1)
        s.check("parse_z8_lv_meta_empty_safe", OutputParsers.parseZ8LiveViewMetaJSON(Data()) == nil)

        // 8d. Wave-4 Card Staging/Verify (SUBJEYE.NKX), Tab 7 ml_stub Patcher, and Tab 8 Lens Debug
        let w4Stage = CLICommandBuilder.z8CardStage(bin: testBin, cardPath: "/Volumes/NKNREC", distDir: "/app/nknmod", bootOrder: "sd-first", includeStub: true, dryRun: false, asJSON: true, lang: "en")
        s.check("z8_card_stage_wave4", w4Stage.arguments == ["--lang", "en", "z8", "card-stage", "--card", "/Volumes/NKNREC", "--dist", "/app/nknmod", "--boot-order", "sd-first", "--include-stub", "--json"])
        let w4Verify = CLICommandBuilder.z8CardVerify(bin: testBin, cardPath: "/Volumes/NKNREC", asJSON: true, lang: "en")
        s.check("z8_card_verify_wave4", w4Verify.arguments == ["--lang", "en", "z8", "card-verify", "--json", "/Volumes/NKNREC"])
        let w4JSON = #"{"mode":"verify","dest":"/Volumes/NKNREC","ok":true,"dry_run":false,"summary":{"total_files":14,"total_bytes":1048576,"warnings_count":0,"errors_count":0,"slot5_violations_count":0,"category_counts":{"root":5,"NKNEXT":6,"NKNMDL":3}},"files":[{"rel_path":"NKNEXT/SUBJEYE.NKX","category":"NKNEXT","kind":"NKNX","size":17601,"valid":true,"crc32_hex":"0x9be2842f","display_name":"Universal Subject Eye AF","meta":{"ext_id_ascii":"SEYE","version_str":"1.0.0"}}]}"#
        let parsedW4 = OutputParsers.parseZ8CardStageJSON(w4JSON)
        s.check("parse_z8_card_stage_subje", parsedW4?.ok == true && parsedW4?.hasSubjEyeNKX == true && parsedW4?.slot5ViolationsCount == 0 && (parsedW4?.compactSummaryLine(isZH: false).contains("SEYE v1.0.0") ?? false))

        let inspBin = CLICommandBuilder.z8InspectBin(bin: testBin, inPath: "/tmp/Z_8_0312.bin", stubPath: "/tmp/ml_stub.bin", manifestPath: "/tmp/ml_stub.txt", asJSON: true, lang: "en")
        s.check("z8_inspect_bin_args", inspBin.arguments == ["--lang", "en", "z8", "inspect-bin", "--in", "/tmp/Z_8_0312.bin", "--stub", "/tmp/ml_stub.bin", "--manifest", "/tmp/ml_stub.txt", "--json"])
        let patchBin = CLICommandBuilder.z8PatchBin(bin: testBin, inPath: "/tmp/Z_8_0312.bin", stubPath: "/tmp/ml_stub.bin", manifestPath: "/tmp/ml_stub.txt", outPath: "/tmp/Z_8_0313.bin", version: "03.13", tag: "m0", keepVersion: false, upgrade: false, revert: false, asJSON: true, lang: "en")
        s.check("z8_patch_bin_args", patchBin?.arguments == ["--lang", "en", "z8", "patch-bin", "--in", "/tmp/Z_8_0312.bin", "--stub", "/tmp/ml_stub.bin", "--manifest", "/tmp/ml_stub.txt", "--out", "/tmp/Z_8_0313.bin", "--version", "03.13", "--tag", "m0", "--json"])
        s.check("z8_patch_bin_reject_missing_stub", CLICommandBuilder.z8PatchBin(bin: testBin, inPath: "/tmp/Z_8_0312.bin", outPath: "/tmp/out.bin", version: "03.13", lang: "en") == nil)
        let revertBin = CLICommandBuilder.z8PatchBin(bin: testBin, inPath: "/tmp/Z_8_0313.bin", outPath: "/tmp/Z_8_0314.bin", version: "03.14", tag: "s0", keepVersion: false, upgrade: false, revert: true, asJSON: true, lang: "en")
        s.check("z8_patch_bin_revert_args", revertBin?.arguments == ["--lang", "en", "z8", "patch-bin", "--in", "/tmp/Z_8_0313.bin", "--revert", "--out", "/tmp/Z_8_0314.bin", "--version", "03.14", "--tag", "s0", "--json"])
        let verBin = CLICommandBuilder.z8VerifyBin(bin: testBin, verifyPath: "/tmp/Z_8_0313.bin", baselineInPath: "/tmp/Z_8_0312.bin", manifestPath: "/tmp/ml_stub.txt", asJSON: true, lang: "en")
        s.check("z8_verify_bin_args", verBin?.arguments == ["--lang", "en", "z8", "patch-bin", "--in", "/tmp/Z_8_0312.bin", "--verify", "/tmp/Z_8_0313.bin", "--manifest", "/tmp/ml_stub.txt", "--json"])

        let inspBinJSON = #"{"schema":"nknopen.z8.inspect_bin.v1","package_bytes":96000000,"outer_sha1_ok":true,"body_crc16_hex":"0x1234","body_crc16_ok":true,"all_module_crcs_ok":true,"whitelist_ok":true,"module_count":5,"modules":[{"index":4,"name":"NK0312","length":50000000,"crc16_hex":"0xabcd","crc16_ok":true,"sha256":"deadbeef","whitelist_ok":true,"is_eg":true}],"eg":{"module_name":"NK0312","runtime_identity":"Ver.03.12.00","public_version":"03.12","state":"stock","hook_word_hex":"0x97d06b72","guard_prev_ok":true,"guard_next_ok":true,"canary_checked":true,"canary_ok":true,"cave0_used_bytes":0,"cave0_crc32_hex":"0x00000000","manifest_checked":true,"manifest_ok":true}}"#
        let parsedInspBin = OutputParsers.parseZ8BinInspectJSON(inspBinJSON)
        s.check("parse_z8_inspect_bin", parsedInspBin?.whitelistOK == true && parsedInspBin?.guardsAndCanaryOK == true && parsedInspBin?.egState == "stock")

        let lensInfoCmd = CLICommandBuilder.z8LensReadOnly(bin: testBin, transport: .usb, subcmd: "info", lang: "en")
        s.check("z8_lens_info_usb", lensInfoCmd.arguments == ["--lang", "en", "--transport", "usb", "z8", "lens", "info", "--json"])
        let lensDumpCmd = CLICommandBuilder.z8LensReadOnly(bin: testBin, transport: .usb, subcmd: "telemetry", dumpDir: "/tmp/z8dump", extraArgs: ["--no-heatmap"], lang: "en")
        s.check("z8_lens_telemetry_dump", lensDumpCmd.arguments == ["--lang", "en", "z8", "lens", "telemetry", "--dump-dir", "/tmp/z8dump", "--no-heatmap", "--json"])
        // Gate 6G-3: live servo actuation MUST be refused without devOptIn
        s.check("z8_lens_servo_step_refuse_locked", CLICommandBuilder.z8LensServoStep(bin: testBin, transport: .usb, dir: "near", step: 50, dryRun: false, devOptIn: false, lang: "en") == nil)
        s.check("z8_lens_servo_sweep_refuse_locked", CLICommandBuilder.z8LensServoSweep(bin: testBin, transport: .usb, dir: "far", step: 50, stepsCount: 5, dryRun: false, devOptIn: false, lang: "en") == nil)
        let stepDry = CLICommandBuilder.z8LensServoStep(bin: testBin, transport: .usb, dir: "near", step: 50, dumpDir: "/tmp/d", dryRun: true, devOptIn: false, lang: "en")
        s.check("z8_lens_servo_step_dryrun", stepDry?.arguments == ["--lang", "en", "z8", "lens", "servo-step", "--dir", "near", "--step", "50", "--settle-ms", "300", "--dump-dir", "/tmp/d", "--dry-run", "--json"])
        let stepLive = CLICommandBuilder.z8LensServoStep(bin: testBin, transport: .usb, dir: "near", step: 50, dryRun: false, devOptIn: true, lang: "en")
        s.check("z8_lens_servo_step_live_optin", stepLive?.arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "lens", "servo-step", "--dir", "near", "--step", "50", "--settle-ms", "300", "--i-know-what-im-doing", "--json"])
        let sweepLive = CLICommandBuilder.z8LensServoSweep(bin: testBin, transport: .usb, dir: "far", step: 40, stepsCount: 4, bidirectional: true, dryRun: false, devOptIn: true, lang: "en")
        s.check("z8_lens_servo_sweep_live_optin", sweepLive?.arguments == ["--lang", "en", "--transport", "usb", "--yes", "z8", "lens", "servo-sweep", "--dir", "far", "--step", "40", "--steps-count", "4", "--dwell-ms", "250", "--bidirectional", "--i-know-what-im-doing", "--json"])

        let lensSnapJSON = #"{"schema":"nknopen.z8.lens_af_snapshot.v1","lens":{"mount_classification":"Z-Mount Electronic Adapter / 3rd-Party (BORYOZA, sub_id=0xFE03)","lens_name":"FE 50mm F1.4 GM","lens_id":"0x0123","sub_id":"0xFE03","fw_ver":"01.02","f_nom_mm":50.0,"cur_f":1.4,"dist_mm":1500,"lens_fsm_state":10,"vr_active":true},"motor_cmd":{"live_enc_pos":4120},"af_servo":{"focus_mode_name":"AF-C","cur_drive_target":4125,"cur_drive_vel":12,"synth_state_name":"ContVelTrack","ols_r2":0.98,"um_per_step":1.25},"pdaf":{"valid_total":312,"border_reject_ratio":0.05,"center_reject_ratio":0.01,"counts":{"valid_high":220,"valid_good":92,"low_conf":20,"measured_rejected":10},"winning_cell":{"valid":true,"col":14,"row":8,"defocus_um":-12.5}},"bus":{"queue_pending":0,"queue_stall_flag":false,"ipc_last_err":0,"err_ring_depth":0},"hotline":{"enabled":true,"seq_contiguous":true,"align_err_mask":0},"alerts":[]}"#
        let parsedLens = OutputParsers.parseZ8LensTelemetryJSON(lensSnapJSON)
        s.check("parse_z8_lens_snapshot", parsedLens?.lensName == "FE 50mm F1.4 GM" && parsedLens?.liveEncPos == 4120 && parsedLens?.pdafValidTotal == 312 && parsedLens?.hotlineOK == true && (parsedLens?.mountClassification.contains("BORYOZA") ?? false))

        // 8e. Z8 Cool-Idle USB Transfer-Priority & 4-Zone Thermal Readout
        let usbPrioStatusCmd = CLICommandBuilder.z8USBPrioStatus(bin: testBin, transport: .usb, lang: "en")
        s.check("z8_usb_prio_status_args", usbPrioStatusCmd.arguments == ["--lang", "en", "--transport", "usb", "z8", "usb-prio", "status", "--json"])
        let usbPrioStatusNoMaint = CLICommandBuilder.z8USBPrioStatus(bin: testBin, transport: .ptpip, ptpipAddr: "192.168.1.1:15740", noMaintFallback: true, lang: "zh-CN")
        s.check("z8_usb_prio_status_ptpip_nomaint", usbPrioStatusNoMaint.arguments == ["--lang", "zh-CN", "--transport", "ptpip", "--ptpip-addr", "192.168.1.1:15740", "z8", "usb-prio", "status", "--no-maint-fallback", "--json"])
        let usbPrioTransferCmd = CLICommandBuilder.z8USBPrioTransfer(bin: testBin, transport: .usb, lang: "en")
        s.check("z8_usb_prio_transfer_args", usbPrioTransferCmd.arguments == ["--lang", "en", "--transport", "usb", "z8", "usb-prio", "transfer", "--json"])
        let usbPrioShootCmd = CLICommandBuilder.z8USBPrioShooting(bin: testBin, transport: .usb, lang: "en")
        s.check("z8_usb_prio_shooting_args", usbPrioShootCmd.arguments == ["--lang", "en", "--transport", "usb", "z8", "usb-prio", "shooting", "--json"])
        let usbPrioShootLimitCmd = CLICommandBuilder.z8USBPrioShooting(bin: testBin, transport: .usb, maxTempC: 55.0, forceThermal: false, lang: "en")
        s.check("z8_usb_prio_shooting_limit_args", usbPrioShootLimitCmd.arguments == ["--lang", "en", "--transport", "usb", "z8", "usb-prio", "shooting", "--max-temp-c", "55.0", "--json"])

        let usbPrioStatusJSON = #"{"captured_at":"2026-12-19T15:30:00Z","mode":"transfer","sensor_active":false,"native_ptp":true,"host_liveview":0,"sys_mode":1,"app_id":2097177,"app_substate":5,"usb_connected":true,"upload_gate":0,"thermal":{"valid":true,"source":"nknprobe-ram","main_c":38.5,"cmos_c":39.69,"wifi_c":36.2,"cfx_c":37.4,"max_c":39.69,"body_still_warn":0,"body_video_warn":0,"cfx_std_warn":0,"cfx_vid_warn":0,"hot_card_icon":false,"battery_valid":true,"battery_pct":73,"battery_mv":7980,"battery_temp_c":27,"pd_active":true,"pd_mv":9000,"pd_ma":1200}}"#
        let parsedPrioSt = OutputParsers.parseZ8USBPrioJSON(usbPrioStatusJSON)
        s.check("parse_usb_prio_status_cool", parsedPrioSt?.mode == "transfer" && parsedPrioSt?.thermalValid == true && parsedPrioSt?.cmosDisplay == "39.69 C" && parsedPrioSt?.cfxDisplay == "37.40 C" && parsedPrioSt?.thermalSeverity == "normal" && parsedPrioSt?.headerBadgeText == "COOL 39.7C")

        let usbPrioTransferResJSON = #"{"target_mode":"transfer","already_in_mode":false,"method":"native-app-0x00200019","stopped_host_lv":true,"elapsed_ms":420,"before":{"mode":"shooting","sensor_active":true,"thermal":{"valid":true,"source":"nknprobe-ram","main_c":49.0,"cmos_c":51.5,"wifi_c":44.0,"cfx_c":46.0,"max_c":51.5}},"after":{"mode":"transfer","sensor_active":false,"native_ptp":true,"sys_mode":1,"app_substate":5,"thermal":{"valid":true,"source":"nknprobe-ram","main_c":47.2,"cmos_c":48.1,"wifi_c":43.0,"cfx_c":45.0,"max_c":48.1,"body_still_warn":0,"body_video_warn":0,"cfx_std_warn":0,"cfx_vid_warn":0,"hot_card_icon":false}}}"#
        let parsedPrioTx = OutputParsers.parseZ8USBPrioJSON(usbPrioTransferResJSON)
        s.check("parse_usb_prio_transfer_after", parsedPrioTx?.mode == "transfer" && parsedPrioTx?.transitionMethod == "native-app-0x00200019" && parsedPrioTx?.elapsedMs == 420 && parsedPrioTx?.maxDisplay == "48.10 C")

        let usbPrioRefusedJSON = #"{"target_mode":"shooting","already_in_mode":false,"method":"","elapsed_ms":12,"before":{"mode":"transfer","sensor_active":false,"native_ptp":true,"sys_mode":1,"app_substate":5,"thermal":{"valid":true,"source":"nknprobe-ram","main_c":56.0,"cmos_c":63.2,"wifi_c":49.0,"cfx_c":59.1,"max_c":63.2,"body_still_warn":1,"body_video_warn":0,"cfx_std_warn":0,"cfx_vid_warn":0,"hot_card_icon":true}},"after":null}"#
        let parsedPrioWarn = OutputParsers.parseZ8USBPrioJSON(usbPrioRefusedJSON)
        s.check("parse_usb_prio_shooting_refused_before", parsedPrioWarn?.mode == "transfer" && parsedPrioWarn?.maxWarnLevel == 1 && parsedPrioWarn?.hotCardIcon == true && parsedPrioWarn?.thermalSeverity == "warn" && parsedPrioWarn?.headerBadgeText == "WARN L1 63.2C")
        s.check("parse_usb_prio_invalid_nil", OutputParsers.parseZ8USBPrioJSON("not json") == nil)
        s.check("i18n_usb_prio_keys_loaded", !L("gui.usbprio.btn_status", "").isEmpty && !L("gui.usbprio.btn_transfer", "").isEmpty && !L("gui.usbprio.btn_shooting", "").isEmpty)
#if FULL_EDITION
        s.check("svc_lang_unlock", CLICommandBuilder.svcCommand(bin: testBin, transport: .usb, subArgs: ["lang-unlock"], title: "u", assumeYes: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "svc", "lang-unlock"])
        s.check("svc_set_region", CLICommandBuilder.svcCommand(bin: testBin, transport: .usb, subArgs: ["set-region", "--dest", "EU"], title: "r", assumeYes: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "svc", "set-region", "--dest", "EU"])
        s.check("svc_set_region_wire", CLICommandBuilder.svcCommand(bin: testBin, transport: .usb, subArgs: ["set-region", "--dest", "EU", "--wireless", "0x06"], title: "rw", assumeYes: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "svc", "set-region", "--dest", "EU", "--wireless", "0x06"])
        s.check("svc_set_wireless", CLICommandBuilder.svcCommand(bin: testBin, transport: .usb, subArgs: ["set-wireless", "--wireless", "0x06"], title: "w", assumeYes: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "svc", "set-wireless", "--wireless", "0x06"])
        s.check("svc_set_shutter", CLICommandBuilder.svcCommand(bin: testBin, transport: .usb, subArgs: ["set-shutter", "--slot", "total", "--value", "100"], title: "s", assumeYes: true, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "--yes", "svc", "set-shutter", "--slot", "total", "--value", "100"])
        s.check("svc_logs_read", CLICommandBuilder.svcCommand(bin: testBin, transport: .usb, subArgs: ["logs-read"], title: "l", assumeYes: false, lang: "en").arguments == ["--lang", "en", "--transport", "usb", "svc", "logs-read"])
        let prevDiff = Z8InternalCatalog.previewRegionChange(
            currentDest: 0x00,
            currentWire: 0x03,
            currentLangUnlocked: true,
            targetDest: Z8InternalCatalog.destinations[4],
            targetWire: Z8WirelessCatalog.wireless(for: 0x06),
            isZH: true
        )
        s.check("z8_region_preview_diff", prevDiff.contains("0x00") && prevDiff.contains("0x04") && prevDiff.contains("0x03") && prevDiff.contains("0x06") && prevDiff.contains("149-165") && prevDiff.contains("RID 0x08[0x10]"))
#endif

        // 9. Output Parsers (incl. cardprep-models 3-line `sapp disks` contract)
        let devSample = """
        0) NIKON DSC Z 8 (VID:04B0 PID:0451, owner: pid 412, ptpcamerad)
           usb#vid_04b0&pid_0451#loc_0x01100000
        1) NIKON DSC Z 9 (VID:04B0 PID:0450, free)
           usb#vid_04b0&pid_0450#loc_0x01200000
        """
        let devs = OutputParsers.parseProbeDevices(devSample)
        s.check("parse_devices_count", devs.count == 2)
        s.check("parse_dev0_vid_pid", devs.first?.vid == "04B0" && devs.first?.pid == "0451")
        s.check("parse_dev0_ptpcamerad", devs.first?.isOccupiedByPTPCamerad == true)
        s.check("parse_dev1_free", devs.count == 2 && devs[1].ownerStatus == "free" && !devs[1].isOccupiedByPTPCamerad)

        let sumSample = """
        WPD DEVICE: model="Z 8" fw="Ver.3.12" sn="6000001" mfr="Nikon Corporation" battery=100%
        USB Speed (0xd10c): 2 (1=USB2.0, 2=USB3.0)
        ICU Version (0xf003#4): 031200
        Shutter Total (0xf046@8): 42877
        Temperatures °C (0xf271@1): [46.09 44.19 40.70 44.20]
        """
        let parsedSum = OutputParsers.parseProbeSummary(sumSample)
        s.check("parse_summary_model", parsedSum.model == "Z 8")
        s.check("parse_summary_fw", parsedSum.firmware == "Ver.3.12")
        s.check("parse_summary_sn", parsedSum.serial == "6000001")
        s.check("parse_summary_shutter", parsedSum.shutterTotal == "42877")
        s.check("parse_summary_usb", parsedSum.usbSpeed.contains("USB 3.0"))

        let errLogSample = """
        => OK data=60B params=[0x2001 0x0 0x0 0x0 0x0] sim 0x94ff sub=0xf04c 60B
          0000000000  01001234000000000000000000000000
          0000000010  00000000000000000000000000000000
          0000000020  00000000000000000000000000000000
          0000000030  000000000000000000000000
        """
        let errSlots = OutputParsers.parseErrorLogHexDump(errLogSample)
        s.check("parse_errlog_5_slots", errSlots.count == 5)
        s.check("parse_errlog_slot1_active", errSlots.first?.isEmpty == false && errSlots.first?.codeHex == "0x0001")
        s.check("parse_errlog_slot2_empty", errSlots.count >= 2 && errSlots[1].isEmpty == true)

        let sappDisksSample = """
        Found 2 removable disk(s):
          0) /dev/rdisk4  [64.0 GiB (68719476736B), 512B/sec, USB, MBR]  SanDisk Extreme PRO
             block=/dev/disk4  mounts=/Volumes/NKNREC  labels=NKNREC
             advice: Mounted (run `diskutil unmountDisk /dev/disk4` first)
          1) /dev/rdisk5  [128.0 GiB (137438953472B), 512B/sec, PCIe, GPT]  ProGrade CFexpress
             block=/dev/disk5  mounts=(unmounted)  labels=(none)
             advice: Currently GPT
        """
        let sappDisks = OutputParsers.parseSappDisks(sappDisksSample)
        s.check("parse_sapp_disks_count", sappDisks.count == 2)
        s.check("parse_sapp_disk0_fields", sappDisks.first?.devicePath == "/dev/rdisk4" && sappDisks.first?.blockPath == "/dev/disk4" && sappDisks.first?.mountPath == "/Volumes/NKNREC" && sappDisks.first?.modelName == "SanDisk Extreme PRO")
        s.check("parse_sapp_disk1_unmounted", sappDisks.count == 2 && sappDisks[1].devicePath == "/dev/rdisk5" && sappDisks[1].mountPath.isEmpty && sappDisks[1].fsSummary == "GPT")

        // Quoted and unquoted mount paths with internal + trailing spaces (camera-formatted "NIKON Z 8  ")
        let spacedDisksSample = """
        Found 2 removable disk(s):
          0) /dev/rdisk23  [1.86 TiB (2048408248320B), 512B/sec, USB, MBR]  RTL9210-VB
             block=/dev/disk23  mounts="/Volumes/NIKON Z 8  "  labels="NIKON Z 8  "
             advice: Mounted
          1) /dev/rdisk24  [64.0 GiB (68719476736B), 512B/sec, USB, MBR]  SD Reader
             block=/dev/disk24  mounts=/Volumes/NO NAME  labels=NO NAME
             advice: Mounted
        """
        let spacedDisks = OutputParsers.parseSappDisks(spacedDisksSample)
        s.check("parse_sapp_disks_spaced_count", spacedDisks.count == 2)
        s.check("parse_sapp_disks_trailing_spaces", spacedDisks.first?.mountPath == "/Volumes/NIKON Z 8  ", "got '\(spacedDisks.first?.mountPath ?? "")'")
        s.check("parse_sapp_disks_unquoted_space", spacedDisks.count == 2 && spacedDisks[1].mountPath == "/Volumes/NO NAME", "got '\(spacedDisks.count == 2 ? spacedDisks[1].mountPath : "")'")

        // EXPEED 7 boot guide & entry chords coverage (zero emojis)
        s.check("expeed7_models_7", Expeed7Model.all.count == 7)
        for m in Expeed7Model.all {
            let gEN = m.bootGuideText(isZH: false)
            let gZH = m.bootGuideText(isZH: true)
            s.check("boot_guide_nonempty(\(m.code))", gEN.contains(m.entryChord) && gZH.contains(m.entryChordZH))
            s.check("boot_guide_no_emoji(\(m.code))", !OutputParsers.containsColorEmoji(gEN) && !OutputParsers.containsColorEmoji(gZH))
        }

        let diskutilSample = """
        /dev/disk4 (external, physical):
           #:                       TYPE NAME                    SIZE       IDENTIFIER
           0:     FDisk_partition_scheme                        *128.0 GB   disk4
           1:                 DOS_FAT_32 NKNREC                  128.0 GB   disk4s1
        /dev/disk23 (external, physical):
           #:                       TYPE NAME                    SIZE       IDENTIFIER
           0:     FDisk_partition_scheme                        *2.0 TB     disk23
           1:               Windows_NTFS NIKON Z 8               2.0 TB     disk23s1
        """
        let extDisks = OutputParsers.parseDiskutilExternal(diskutilSample)
        s.check("parse_diskutil_count", extDisks.count == 2)
        s.check("parse_diskutil_rdisk", extDisks.first?.devicePath == "/dev/rdisk4" && extDisks.first?.blockPath == "/dev/disk4")
        s.check("parse_diskutil_mount", extDisks.first?.mountPath == "/Volumes/NKNREC")
        s.check("parse_diskutil_exfat_spaced", extDisks.count == 2 && extDisks[1].devicePath == "/dev/rdisk23" && extDisks[1].mountPath.hasPrefix("/Volumes/NIKON Z 8"))

        let inspectSample = """
        Disk:       /dev/rdisk4
        Size:       41943040 bytes (81920 sectors x 512B)
        TableType:  MBR  (MBRSig=true PrimaryGPT=false BackupGPT=false)
        Filesystem: FAT32  (TargetLBA=2048 Sectors=79872)
        BootFWReady:true
        """
        let insp = OutputParsers.parseCardInspect(inspectSample)
        s.check("parse_card_inspect_ready", insp.bootFWReady == true && insp.tableType.hasPrefix("MBR") && insp.filesystem.hasPrefix("FAT32"))

        let portsSample = """
        Found 2 SAPP serial port(s):
          0) /dev/cu.usbmodem4E4B01
          1) /dev/cu.usbmodem4E4B02
        """
        let ports = OutputParsers.parseSappPorts(portsSample)
        s.check("parse_sapp_ports", ports == ["/dev/cu.usbmodem4E4B01", "/dev/cu.usbmodem4E4B02"])

        let helloSample = """
        Model:      Z8 (disc=0x02)
        QualLevel:  1 (qemu)
        BuildTag:   nknboot-z8-v1
        Caps:       lo=0x001f hi=0x00000000
        NOR:        size=0x8000000 unit=0x10000 boot_end=0x160000 eg_end=0x5980000
        NAND:       blocks=1024 ppb=64 (65536 phys pages)
        """
        let hello = OutputParsers.parseSappHello(helloSample)
        s.check("parse_hello_qual_qemu", hello.qualLevel == .qemu && hello.model.hasPrefix("Z8"))
        s.check("qual_badges", QualLevel.sim.badgeText == "QUAL:0 SIM" && QualLevel.qemu.badgeText == "QUAL:1 QEMU" && QualLevel.hw.badgeText == "QUAL:2 HW")

        // 10. Embedded binary discovery check
        let located = BinaryLocator.resolve(explicitBin: explicitBin, executablePath: executablePath)
        s.check("binary_locator_found", located != nil, "could not locate nknopen-macos from \(executablePath)")
        if let loc = located {
            let fm = FileManager.default
            s.check("binary_locator_executable", fm.isExecutableFile(atPath: loc.path), loc.path)
            if executablePath.contains(".app/Contents/MacOS/") && explicitBin == nil && ProcessInfo.processInfo.environment["NKNOPEN_BIN"] == nil {
                s.check("binary_locator_prefers_embedded", loc.source == "App Bundle Resources", "got source=\(loc.source) path=\(loc.path)")
            }
            print("self-check: binary=\(loc.path) source=\(loc.source) full=\(loc.isFullEdition)")
        }

        let localeCodes = I18nManager.shared.availableLocales.map(\.code).joined(separator: ",")
        print("self-check: locales=\(localeCodes) active=\(I18nManager.shared.currentLocale)")
        if let payload = PayloadLocator.resolveDefaultSAPP(executablePath: executablePath) {
            print("self-check: default_sapp_payload=\(payload)")
        }

        print("self-check: \(s.passed)/\(s.passed + s.failed) passed")
        return s.failed == 0 ? 0 : 1
    }
}
