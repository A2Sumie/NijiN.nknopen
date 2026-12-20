// SPDX-License-Identifier: Apache-2.0
// Models.swift — Pure Foundation models, CLI command builders, PTP codecs,
// confirmation policy, and binary/payload locators for nknopen macOS GUI.
// Native English by default; all user-visible labels resolve through I18nManager.

import Foundation

// MARK: - Default Native English UI String Audit List (Zero Color Emojis)

enum AppStrings {
    static let appTitle = "nknopen"
    static let appSubtitle = "EXPEED 7 / PTP Service & SAPP Recovery Desktop (Apple Silicon arm64)"
    static let disclaimer = "Independent open-source project (Apache-2.0), not affiliated with Nikon. Zero camera firmware included."

    static let allDefaultEnglishStringsForAudit: [String] = [
        appTitle, appSubtitle, disclaimer,
        "PTP Direct (Zero-Scan)", "Card Prep", "SAPP Full Backup", "EG Recovery & Verify", "Z8 Service", "Live Camera",
        "Detect Devices", "Read Device Summary", "Copy pkill Command", "Run pkill -9 ptpcamerad",
        "Backup 5 Closed Calibration Areas", "Read Error Log (Read-Only)", "Sync Camera Clock",
        "Run Menu Reset", "Refresh Removable Cards", "Unmount Volume", "Inspect Card",
        "Lossless GPT->MBR", "New MBR+FAT32 Format", "Stage SAPP Payload",
        "Prepare Offline Recovery Card", "Scan Serial Ports", "Connect & Probe",
        "One-Click Full Backup NOR+NAND", "Reveal in Finder", "Verify SAPP", "Verify EG",
        "Verify LI", "Online Flash EG", "Trigger Card Offline Recovery",
        "Refresh Status", "Host Mode", "Start LV", "Stop LV", "Grab Frame", "Auto Refresh",
        "Apply", "AF Drive", "Single Shot", "Continuous Burst", "IBIS / VR",
        "Read Region", "Set Region (0xF004)", "Match Radio",
        "FW Patcher", "Inspect .bin", "Patch & Verify", "Verify Patched", "Revert Stock",
        "Keep Version", "Upgrade Stub", "Stage Wave-4 Suite", "Audit Z8 Card", "Include ML_STUB",
        "Lens Debug", "Lens Info", "Telemetry", "PDAF Map", "Optical", "Adapter", "Mount Log",
        "Live Watch", "Export JSON", "Unlock Developer AF-Servo Bench", "Servo Read", "Servo Step", "Servo Sweep",
        "USB Cooling", "Refresh Temp/Status", "Enter Cool Transfer", "Wake Shooting Mode",
        "TRANSFER (COOL)", "SHOOTING", "OVERHEAT WARN",
        "Stop Process", "Copy Log", "Clear Log", "Run Self-Test", "Language:"
    ]
}

// MARK: - Transport & Model Enumerations

enum PTPTransport: String, CaseIterable, Sendable {
    case usb = "usb"
    case ptpip = "ptpip"
    case icusb = "icusb"
    case sim = "sim"

    var displayLabel: String {
        switch self {
        case .usb:
            return L("gui.ptp.trans_usb", "usb (IOKit)")
        case .ptpip:
            return L("gui.ptp.trans_ptpip", "ptpip")
        case .icusb:
            return L("gui.ptp.trans_icusb", "icusb")
        case .sim:
            return L("gui.ptp.trans_sim", "sim")
        }
    }
}

struct Expeed7Model: Sendable, Equatable {
    let code: String
    let cardSlot: String
    let cardSlotZH: String
    let entryChord: String
    let entryChordZH: String
    let payloadFileName: String
    let bootEndHex: String
    let notes: String

    static let all: [Expeed7Model] = [
        Expeed7Model(
            code: "Z8",
            cardSlot: "CFexpress (slot 1/B)",
            cardSlotZH: "CFexpress（卡槽 1/B）",
            entryChord: "ISO + AF-ON + Shutter full",
            entryChordZH: "ISO + AF-ON + 快门全按",
            payloadFileName: "nknboot-z8-SAPPLED.BIN",
            bootEndHex: "0x160000",
            notes: "CFexpress 2.0 (<=2TB), BootFW 0..0x15FFFF protected"
        ),
        Expeed7Model(
            code: "Z9",
            cardSlot: "CFexpress slot 1",
            cardSlotZH: "CFexpress 卡槽 1",
            entryChord: "AF-ON + Vertical AF-ON + Shutter full (unlock vertical lock)",
            entryChordZH: "AF-ON + 竖拍 AF-ON + 快门全按（先解锁竖拍锁）",
            payloadFileName: "nknboot-z9-SAPPLED.BIN",
            bootEndHex: "0x160000",
            notes: "SAPP header auto 4096B aligned"
        ),
        Expeed7Model(
            code: "Z6III",
            cardSlot: "CFexpress (slot 1)",
            cardSlotZH: "CFexpress（卡槽 1）",
            entryChord: "ISO + AF-ON + Shutter full",
            entryChordZH: "ISO + AF-ON + 快门全按",
            payloadFileName: "nknboot-z6iii-SAPPLED.BIN",
            bootEndHex: "0x160000",
            notes: "CFexpress 2.0 (<=2TB)"
        ),
        Expeed7Model(
            code: "Zf",
            cardSlot: "SD (slot 1)",
            cardSlotZH: "SD（卡槽 1）",
            entryChord: "i + Delete + OK",
            entryChordZH: "i + 删除 + OK",
            payloadFileName: "nknboot-zf-SAPPLED.BIN",
            bootEndHex: "0x160000",
            notes: "SDHC/SDXC MBR+FAT32/exFAT"
        ),
        Expeed7Model(
            code: "Z5II",
            cardSlot: "SD slot 2",
            cardSlotZH: "SD 卡槽 2",
            entryChord: "Monitor-mode (M) + AF-ON + Shutter full",
            entryChordZH: "显示屏模式 (M) + AF-ON + 快门全按",
            payloadFileName: "nknboot-z5ii-SAPPLED.BIN",
            bootEndHex: "0x160000",
            notes: "SDHC/SDXC MBR+FAT32/exFAT"
        ),
        Expeed7Model(
            code: "Z50II",
            cardSlot: "SD (single)",
            cardSlotZH: "SD（单卡槽）",
            entryChord: "Picture Control + AE-AF lock + Shutter full",
            entryChordZH: "优化校准 + AE-AF 锁 + 快门全按",
            payloadFileName: "nknboot-z50ii-SAPPLED.BIN",
            bootEndHex: "0x160000",
            notes: "SDHC/SDXC MBR+FAT32/exFAT"
        ),
        Expeed7Model(
            code: "ZR",
            cardSlot: "CFexpress only",
            cardSlotZH: "仅 CFexpress",
            entryChord: "Fn1 (top) + Front REC + Playback",
            entryChordZH: "顶部 Fn1 + 前置 REC + 回放",
            payloadFileName: "nknboot-zr-SAPPLED.BIN",
            bootEndHex: "0x160000",
            notes: "Load address 0x800200000"
        )
    ]

    static func byCode(_ code: String) -> Expeed7Model {
        let upper = code.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return all.first { $0.code.uppercased() == upper } ?? all[0]
    }

    func bootGuideText(isZH: Bool, includeOfflineNote: Bool = true) -> String {
        let isZ8 = (code.uppercased() == "Z8")
        let line1: String
        if isZH {
            if isZ8 {
                line1 = "启动 Z8：1) 将根目录含 SAPPLED.BIN 的纯 MBR+FAT32/exFAT 卡（<=2TB，>3TB 不可引导）插入 \(cardSlotZH)  2) 相机先关机，按住 [\(entryChordZH)] 不放并开机约 2 秒  3) 机身背屏点亮进入全屏触屏界面（备份+Patch / 仅升级 ml_stub / 卸载Patch / 仅备份 / 固件.BIN还原 / 高级还原），且连上方 USB-C 数据口（1209:4E4B）时触屏仍保持可用。"
            } else {
                line1 = "启动 \(code)：1) 将根目录含 SAPPLED.BIN 的纯 MBR+FAT32/exFAT 卡（<=2TB，>3TB 不可引导）插入 \(cardSlotZH)  2) 相机先关机，按住 [\(entryChordZH)] 不放并开机约 2 秒  3) 接上方 USB-C 数据口到「全量备份」页点击「扫描端口」(USB CDC 1209:4E4B)。"
            }
        } else {
            if isZ8 {
                line1 = "Boot Z8: 1) Insert pure MBR+FAT32/exFAT card (<=2TB; >3TB cannot boot) with SAPPLED.BIN at root into \(cardSlot)  2) Camera OFF -> hold [\(entryChord)] while powering ON (~2s)  3) Rear LCD opens full-screen Touch Recovery UI (Backup+Patch / Upgrade ml_stub Only / Uninstall Patch / Backup Only / Firmware .BIN / Advanced Restore), staying live even with upper USB-C data port (1209:4E4B) connected."
            } else {
                line1 = "Boot \(code): 1) Insert pure MBR+FAT32/exFAT card (<=2TB; >3TB cannot boot) with SAPPLED.BIN at root into \(cardSlot)  2) Camera OFF -> hold [\(entryChord)] while powering ON (~2s)  3) Connect upper USB-C data port and click Scan Ports in SAPP Backup (USB CDC 1209:4E4B)."
            }
        }
        guard includeOfflineNote else { return line1 }
        let line2 = isZH
            ? "重要提示：无完整备份时仅写补丁/卸载项默认灰显锁定（可点底部红色「允许不备份作业」条解锁）；SAPP 下电源开关本身无反应，需点 Exit/Reboot（开关在 ON=重启，先拨到 OFF 再点=关机）；SAPP 无法读电量且不支持 USB-C PD 充电，请保证电量 >=50% 且切勿断电拔卡；补丁仅限 Z8 v3.12。"
            : "IMPORTANT: Without a full NOR backup, patch-only tiles stay locked until you tap the RED No-Backup override bar. Flipping the power switch alone does nothing in SAPP — tap Exit/Reboot (switch ON = Reboot, flip switch OFF first = Power Off). No battery telemetry or USB-C PD charging in SAPP: keep battery >=50% and never pull card/battery. Patch is Z8 v3.12 only."
        return "\(line1)\n\(line2)"
    }

    static func allEntryChordsText(isZH: Bool) -> String {
        let header = isZH
            ? "所有 EXPEED 7 机型 SAPP 启动方法与必要提示：\n1. 准备纯 MBR + FAT32/exFAT 存储卡（512B 扇区，<=2TB；>3TB 卡无法引导 SAPP），根目录放对应机型的 SAPPLED.BIN。\n2. 相机先关机，将卡插入下表指定卡槽，按住对应组合键不放并开机约 2 秒。\n3. Z8 背屏将进入全屏触屏界面（备份+Patch / 仅升级 ml_stub / 卸载Patch / 仅备份 / 固件.BIN还原 / 高级还原，连 USB 时触屏仍可用）；无完整备份时仅写补丁项默认锁定，可点底部红色条允许不备份作业。\n4. 电源与退出提示：SAPP 下直接拨动电源开关无响应，退出请点 Exit/Reboot（开关 ON=重启，先拨 OFF 再点=关机）；SAPP 无法读电量/电压且不支持 USB-C PD 充电，操作前务必保证电量 >=50%，全程切勿断电或拔卡；补丁仅限 Z8 v3.12。\n"
            : "EXPEED 7 SAPP Boot Procedure & Safety Notes:\n1. Prepare a pure MBR + FAT32/exFAT card (512B/sec, <=2TB; >3TB cards cannot boot SAPP) with SAPPLED.BIN at the root.\n2. Power camera OFF, insert card into the slot below, hold the entry chord, and power ON (~2 seconds).\n3. Z8 Rear LCD opens full-screen Touch Recovery UI (Backup+Patch / Upgrade ml_stub Only / Uninstall Patch / Backup Only / Firmware .BIN / Advanced Restore), staying responsive alongside USB CDC (1209:4E4B). Patch-only ops lock when no full backup is on card unless you tap the RED override bar.\n4. POWER & EXIT WARNING: Flipping the power switch alone does nothing in SAPP — tap Exit/Reboot (switch ON = Reboot; flip switch OFF first = Power Off). SAPP cannot read battery level/voltage or charge via USB-C PD. Ensure >=50% battery before flashing and never pull battery/card. Patch is Z8 v3.12 ONLY.\n"
        let rows = all.map { m in
            let slot = isZH ? m.cardSlotZH : m.cardSlot
            let chord = isZH ? m.entryChordZH : m.entryChord
            return "\(m.code)  |  \(slot)  |  \(chord)"
        }.joined(separator: "\n")
        return header + "\n" + rows
    }
}

struct GenericSAPPProfile: Sendable, Equatable {
    let id: String
    let displayTitle: String
    let loadAddrHex: String
    let defaultDiscHex: String

    static let all: [GenericSAPPProfile] = [
        GenericSAPPProfile(id: "generic-cfb", displayTitle: "Generic CFB (0x840200000, RO)", loadAddrHex: "0x840200000", defaultDiscHex: "0x08"),
        GenericSAPPProfile(id: "generic-cfb-lo", displayTitle: "Generic CFB-Lo (0x800200000, RO)", loadAddrHex: "0x800200000", defaultDiscHex: "0x08"),
        GenericSAPPProfile(id: "generic-sd", displayTitle: "Generic SD-Only (0x840200000, RO)", loadAddrHex: "0x840200000", defaultDiscHex: "0x08")
    ]
}

struct CardBackupScopeOption: Sendable, Equatable {
    let cliValue: String
    let labelKey: String
    let defaultTitle: String

    var displayTitle: String {
        L(labelKey, defaultTitle)
    }

    static let all: [CardBackupScopeOption] = [
        CardBackupScopeOption(cliValue: "nand", labelKey: "gui.card.scope_nand", defaultTitle: "NAND (Phys+Log)"),
        CardBackupScopeOption(cliValue: "nand_phys", labelKey: "gui.card.scope_nand_phys", defaultTitle: "NAND Phys Only"),
        CardBackupScopeOption(cliValue: "nand_logical", labelKey: "gui.card.scope_nand_log", defaultTitle: "NAND Log Only"),
        CardBackupScopeOption(cliValue: "nor", labelKey: "gui.card.scope_nor", defaultTitle: "NOR Only"),
        CardBackupScopeOption(cliValue: "all", labelKey: "gui.card.scope_all", defaultTitle: "ALL (NAND+NOR)")
    ]
}

struct CalibrationArea: Sendable, Equatable {
    let name: String
    let fileName: String
    let subcodeHex: String
    let sizeHex: String
    let sizeBytes: Int
    let description: String

    /// The 5 wire-closed calibration readout areas (grade A in internal/opcode/wirefacts.go).
    static let closedFive: [CalibrationArea] = [
        CalibrationArea(name: "ICU_ADJUST_INFO", fileName: "Adjust_Info.bin", subcodeHex: "0xf025", sizeHex: "0x5ed80", sizeBytes: 0x5ed80, description: "Primary calibration adjust area (388,480 B)"),
        CalibrationArea(name: "ICU_SZ_INFO", fileName: "SZ_Info.bin", subcodeHex: "0xf029", sizeHex: "0x3cc000", sizeBytes: 0x3cc000, description: "Shutter/sensor calibration area (3,981,312 B, flags=3)"),
        CalibrationArea(name: "ICU_MODEL_INFO", fileName: "Model_Information.bin", subcodeHex: "0xf021", sizeHex: "0x13400", sizeBytes: 0x13400, description: "Model calibration information (78,848 B)"),
        CalibrationArea(name: "ICU_PROCESS_INFO", fileName: "Process_Information.bin", subcodeHex: "0xf03d", sizeHex: "0x20000", sizeBytes: 0x20000, description: "Manufacturing process info (131,072 B)"),
        CalibrationArea(name: "ICU_MAKER_OPTION", fileName: "Maker_Option.bin", subcodeHex: "0xf02d", sizeHex: "0x45a", sizeBytes: 0x45a, description: "Maker option block (1,114 B)")
    ]
}

struct MenuResetOption: Sendable, Equatable {
    let key: String
    let labelKey: String
    let defaultDisplayName: String
    let opcodeHex: String
    let propCodeHex: String
    let isZ8Mask: Bool

    var displayName: String {
        L(labelKey, defaultDisplayName)
    }

    static let all: [MenuResetOption] = [
        MenuResetOption(key: "ShootingMenu", labelKey: "gui.ptp.reset_shooting", defaultDisplayName: "Shooting Menu (0xd045)", opcodeHex: "0x1016", propCodeHex: "0xd045", isZ8Mask: false),
        MenuResetOption(key: "CustomSettings", labelKey: "gui.ptp.reset_custom", defaultDisplayName: "Custom Settings (0xd20e)", opcodeHex: "0x1016", propCodeHex: "0xd20e", isZ8Mask: false),
        MenuResetOption(key: "WhiteBalance", labelKey: "gui.ptp.reset_wb", defaultDisplayName: "White Balance (0xd15d)", opcodeHex: "0x1016", propCodeHex: "0xd15d", isZ8Mask: false),
        MenuResetOption(key: "MovieShootingMenu", labelKey: "gui.ptp.reset_movie_shooting", defaultDisplayName: "Movie Menu (0xd015)", opcodeHex: "0x1016", propCodeHex: "0xd015", isZ8Mask: false),
        MenuResetOption(key: "MovieWhiteBalance", labelKey: "gui.ptp.reset_movie_wb", defaultDisplayName: "Movie WB (0xd235)", opcodeHex: "0x1016", propCodeHex: "0xd235", isZ8Mask: false),
        MenuResetOption(key: "Z8NvramMask", labelKey: "gui.ptp.reset_z8_nvram", defaultDisplayName: "Z8 NVRAM Mask (0xf031)", opcodeHex: "0x94fd", propCodeHex: "0xf031", isZ8Mask: true)
    ]
}

// MARK: - Live Camera Control Catalog (Public z8 cam CLI)

struct Z8CamOption: Sendable, Equatable {
    let cliValue: String
    let labelKey: String?
    let defaultTitle: String

    init(_ cliValue: String, title: String? = nil, labelKey: String? = nil) {
        self.cliValue = cliValue
        self.labelKey = labelKey
        self.defaultTitle = title ?? cliValue
    }

    var displayTitle: String {
        if let key = labelKey {
            return L(key, defaultTitle)
        }
        return defaultTitle
    }
}

struct Z8CamSetOptions: Sendable, Equatable {
    var hostMode: Bool = false
    var mode: String = ""
    var iso: String = ""
    var shutter: String = ""
    var aperture: String = ""
    var drive: String = ""
    var afMode: String = ""
    var afArea: String = ""
    var subject: String = ""
    var vr: String = ""

    var hasAnySetting: Bool {
        ![mode, iso, shutter, aperture, drive, afMode, afArea, subject, vr]
            .allSatisfy { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }
}

enum Z8CamCatalog {
    static let modes: [Z8CamOption] = [
        Z8CamOption("M"),
        Z8CamOption("P"),
        Z8CamOption("A"),
        Z8CamOption("S")
    ]

    static let isos: [Z8CamOption] = [
        Z8CamOption("64"),
        Z8CamOption("100"),
        Z8CamOption("200"),
        Z8CamOption("400"),
        Z8CamOption("800"),
        Z8CamOption("1600"),
        Z8CamOption("3200"),
        Z8CamOption("6400"),
        Z8CamOption("12800"),
        Z8CamOption("25600")
    ]

    static let shutters: [Z8CamOption] = [
        Z8CamOption("1/32000"),
        Z8CamOption("1/16000"),
        Z8CamOption("1/8000"),
        Z8CamOption("1/4000"),
        Z8CamOption("1/2000"),
        Z8CamOption("1/1000"),
        Z8CamOption("1/500"),
        Z8CamOption("1/250"),
        Z8CamOption("1/125"),
        Z8CamOption("1/60"),
        Z8CamOption("1/30"),
        Z8CamOption("1/15"),
        Z8CamOption("1/8"),
        Z8CamOption("1/4"),
        Z8CamOption("0.5", title: "0.5s"),
        Z8CamOption("1", title: "1s"),
        Z8CamOption("2", title: "2s"),
        Z8CamOption("4", title: "4s"),
        Z8CamOption("bulb", title: "Bulb"),
        Z8CamOption("time", title: "Time")
    ]

    static let apertures: [Z8CamOption] = [
        Z8CamOption("1.2", title: "f/1.2"),
        Z8CamOption("1.4", title: "f/1.4"),
        Z8CamOption("1.8", title: "f/1.8"),
        Z8CamOption("2.0", title: "f/2.0"),
        Z8CamOption("2.8", title: "f/2.8"),
        Z8CamOption("4.0", title: "f/4.0"),
        Z8CamOption("5.6", title: "f/5.6"),
        Z8CamOption("8.0", title: "f/8.0"),
        Z8CamOption("11", title: "f/11"),
        Z8CamOption("16", title: "f/16"),
        Z8CamOption("22", title: "f/22")
    ]

    static let drives: [Z8CamOption] = [
        Z8CamOption("S"),
        Z8CamOption("CL"),
        Z8CamOption("CH"),
        Z8CamOption("C15"),
        Z8CamOption("C30"),
        Z8CamOption("C60"),
        Z8CamOption("C120")
    ]

    static let burstDrives: [Z8CamOption] = [
        Z8CamOption("CL"),
        Z8CamOption("CH"),
        Z8CamOption("C15"),
        Z8CamOption("C30"),
        Z8CamOption("C60"),
        Z8CamOption("C120")
    ]

    static let afModes: [Z8CamOption] = [
        Z8CamOption("af-s", title: "AF-S"),
        Z8CamOption("af-c", title: "AF-C"),
        Z8CamOption("mf", title: "MF")
    ]

    static let afAreas: [Z8CamOption] = [
        Z8CamOption("pinpoint", title: "Pinpoint"),
        Z8CamOption("single", title: "Single"),
        Z8CamOption("dyn-s", title: "Dynamic-S"),
        Z8CamOption("dyn-m", title: "Dynamic-M"),
        Z8CamOption("dyn-l", title: "Dynamic-L"),
        Z8CamOption("wide-s", title: "Wide-S"),
        Z8CamOption("wide-l", title: "Wide-L"),
        Z8CamOption("wide-c1", title: "Wide-C1"),
        Z8CamOption("wide-c2", title: "Wide-C2"),
        Z8CamOption("3d", title: "3D-Tracking"),
        Z8CamOption("auto", title: "Auto-Area")
    ]

    static let subjects: [Z8CamOption] = [
        Z8CamOption("off", title: "Off"),
        Z8CamOption("auto", title: "Auto"),
        Z8CamOption("people", title: "People"),
        Z8CamOption("animal", title: "Animal"),
        Z8CamOption("vehicle", title: "Vehicle"),
        Z8CamOption("birds", title: "Birds"),
        Z8CamOption("airplanes", title: "Airplanes")
    ]

    static let vrModes: [Z8CamOption] = [
        Z8CamOption("off", title: "Off"),
        Z8CamOption("normal", title: "Normal"),
        Z8CamOption("sport", title: "Sport")
    ]

    static let captureMedia: [Z8CamOption] = [
        Z8CamOption("card", title: "Card", labelKey: "gui.cam.media_card"),
        Z8CamOption("sdram", title: "SDRAM", labelKey: "gui.cam.media_sdram")
    ]
}

// MARK: - Z8 Wireless Regulatory Code Catalog (Public, RID 0x4C[1] / 0xF005)

struct Z8WirelessProfileEntry: Sendable, Equatable {
    let code: UInt8
    let clmRev: UInt8
    let band2G: String
    let band5G: String
    let maxBW5G: UInt8
    let hint: String

    var hexCode: String { String(format: "0x%02x", code) }

    var shortSpec: String {
        let b5 = band5G == "NONE" ? "5G Off" : "5G \(band5G)"
        return "XT/\(clmRev) 2.4G \(band2G) | \(b5) | \(maxBW5G)MHz"
    }

    var menuTitle: String {
        if hint.isEmpty {
            return "\(hexCode)  \(shortSpec)"
        }
        return "\(hexCode)  [\(hint)] \(shortSpec)"
    }
}

enum Z8WirelessCatalog {
    // Complete 47 valid Z8 v3.12 RID 0x4C word1 wireless codes verified from sec2 0x43f96100,
    // sec4 usr/bin/LaIfCtrl (0x425738), and lib/firmware/cypress/cyfmac43455-sdio.clm_blob.
    static let wirelessProfiles: [Z8WirelessProfileEntry] = [
        Z8WirelessProfileEntry(code: 0x01, clmRev: 80, band2G: "1-13", band5G: "36-140", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x02, clmRev: 80, band2G: "1-13", band5G: "36-140", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x03, clmRev: 80, band2G: "1-13", band5G: "36-140", maxBW5G: 80, hint: "JP/EU"),
        Z8WirelessProfileEntry(code: 0x04, clmRev: 80, band2G: "1-13", band5G: "36-140", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x05, clmRev: 81, band2G: "1-13", band5G: "36-140,149-165", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x06, clmRev: 81, band2G: "1-13", band5G: "36-140,149-165", maxBW5G: 80, hint: "Full 5G"),
        Z8WirelessProfileEntry(code: 0x07, clmRev: 82, band2G: "1-11", band5G: "NONE", maxBW5G: 20, hint: "2.4G Only"),
        Z8WirelessProfileEntry(code: 0x08, clmRev: 83, band2G: "1-11", band5G: "36-64", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x09, clmRev: 83, band2G: "1-11", band5G: "36-64", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x0a, clmRev: 83, band2G: "1-11", band5G: "36-64", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x0e, clmRev: 84, band2G: "1-11", band5G: "149-161", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x0f, clmRev: 84, band2G: "1-11", band5G: "149-161", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x10, clmRev: 84, band2G: "1-11", band5G: "149-161", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x11, clmRev: 85, band2G: "1-11", band5G: "36-132,149-161", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x12, clmRev: 85, band2G: "1-11", band5G: "36-132,149-161", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x13, clmRev: 85, band2G: "1-11", band5G: "36-132,149-161", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x14, clmRev: 86, band2G: "1-11", band5G: "36-116,132-140,149-165", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x15, clmRev: 86, band2G: "1-11", band5G: "36-116,132-140,149-165", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x16, clmRev: 86, band2G: "1-11", band5G: "36-116,132-140,149-165", maxBW5G: 80, hint: "US/FCC"),
        Z8WirelessProfileEntry(code: 0x17, clmRev: 89, band2G: "1-11", band5G: "36-64,149-161", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x18, clmRev: 89, band2G: "1-11", band5G: "36-64,149-161", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x19, clmRev: 87, band2G: "1-13", band5G: "36-64,149-165", maxBW5G: 80, hint: "CN/SRRC"),
        Z8WirelessProfileEntry(code: 0x1d, clmRev: 90, band2G: "1-11", band5G: "36-48,100-116,132-140,149-165", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x1e, clmRev: 90, band2G: "1-11", band5G: "36-48,100-116,132-140,149-165", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x1f, clmRev: 90, band2G: "1-11", band5G: "36-48,100-116,132-140,149-165", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x20, clmRev: 91, band2G: "1-11", band5G: "52-116,132-140,149-165", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x21, clmRev: 91, band2G: "1-11", band5G: "52-116,132-140,149-165", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x22, clmRev: 91, band2G: "1-11", band5G: "52-116,132-140,149-165", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x23, clmRev: 92, band2G: "1-11", band5G: "100-116,132-140,149-165", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x24, clmRev: 92, band2G: "1-11", band5G: "100-116,132-140,149-165", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x25, clmRev: 92, band2G: "1-11", band5G: "100-116,132-140,149-165", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x26, clmRev: 93, band2G: "1-11", band5G: "36-48,149-161", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x27, clmRev: 93, band2G: "1-11", band5G: "36-48,149-161", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x28, clmRev: 94, band2G: "1-11", band5G: "52-64,149-161", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x29, clmRev: 94, band2G: "1-11", band5G: "52-64,149-161", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x2a, clmRev: 95, band2G: "1-11", band5G: "52-64", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x2b, clmRev: 95, band2G: "1-11", band5G: "52-64", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x2c, clmRev: 95, band2G: "1-11", band5G: "52-64", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x2d, clmRev: 96, band2G: "1-11", band5G: "36-48", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x2e, clmRev: 96, band2G: "1-11", band5G: "36-48", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x2f, clmRev: 96, band2G: "1-11", band5G: "36-48", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x30, clmRev: 97, band2G: "1-13", band5G: "52-140,149-165", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x31, clmRev: 97, band2G: "1-13", band5G: "52-140,149-165", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x32, clmRev: 97, band2G: "1-13", band5G: "52-140,149-165", maxBW5G: 80, hint: ""),
        Z8WirelessProfileEntry(code: 0x33, clmRev: 98, band2G: "1-13", band5G: "100-140,149-165", maxBW5G: 20, hint: ""),
        Z8WirelessProfileEntry(code: 0x34, clmRev: 98, band2G: "1-13", band5G: "100-140,149-165", maxBW5G: 40, hint: ""),
        Z8WirelessProfileEntry(code: 0x35, clmRev: 98, band2G: "1-13", band5G: "100-140,149-165", maxBW5G: 80, hint: "")
    ]

    static func wireless(for code: UInt8) -> Z8WirelessProfileEntry? {
        wirelessProfiles.first { $0.code == code }
    }

    static func previewWirelessChange(
        current: UInt8?,
        target: Z8WirelessProfileEntry?,
        isZH: Bool
    ) -> String {
        let curStr: String
        if let cw = current, let cp = wireless(for: cw) {
            curStr = "\(cp.hexCode) [\(cp.shortSpec)]"
        } else if let cw = current {
            curStr = String(format: "0x%02x", cw)
        } else {
            curStr = isZH ? "(未读取)" : "(unread)"
        }

        guard let tw = target else {
            if current != nil {
                return isZH
                    ? "当前电波码: \(curStr) — 请从下拉菜单选择目标电波码以预览变更。"
                    : "Current radio: \(curStr) — select a target code to preview changes."
            }
            return isZH
                ? "点击「读取电波码」(0xF006) 或从下拉菜单选择目标电波码（0xF005 无损写入，47 组有效配置）。"
                : "Click Read Radio (0xF006) or pick a target code (0xF005 lossless, 47 valid profiles)."
        }

        let line1: String
        if current == tw.code {
            line1 = isZH
                ? "电波码: \(tw.hexCode) [\(tw.shortSpec)] [不变]"
                : "Radio: \(tw.hexCode) [\(tw.shortSpec)] [unchanged]"
        } else {
            var diffs: [String] = []
            if let cw = current, let cp = wireless(for: cw) {
                if cp.band2G != tw.band2G { diffs.append("2.4G \(cp.band2G)->\(tw.band2G)") }
                if cp.band5G != tw.band5G { diffs.append("5G \(cp.band5G)->\(tw.band5G)") }
                if cp.maxBW5G != tw.maxBW5G { diffs.append("BW \(cp.maxBW5G)->\(tw.maxBW5G)MHz") }
            }
            let diffSuffix = diffs.isEmpty ? "" : " | Δ: " + diffs.joined(separator: ", ")
            line1 = isZH
                ? "电波码: \(curStr) -> \(tw.hexCode) [\(tw.shortSpec)]\(diffSuffix)"
                : "Radio: \(curStr) -> \(tw.hexCode) [\(tw.shortSpec)]\(diffSuffix)"
        }

        let line2 = isZH
            ? "说明: 0xF005 无损仅写入 RID 0x4C[1] 并落盘 SNOR，不清空机身设置；18 组 CLM 硬件发射功率上限一致。"
            : "Note: 0xF005 losslessly writes RID 0x4C[1] to SNOR without wiping camera settings; TX power caps are identical across all 18 CLM profiles."
        return "\(line1)\n\(line2)"
    }
}

// MARK: - Z8 Public Destination Region Catalog (Strictly JP 0x00 <-> CN 0x09)

struct Z8PublicRegionOption: Sendable, Equatable {
    let code: UInt8
    let shortCode: String
    let defaultWireless: UInt8
    let titleEN: String
    let titleZH: String

    var hexCode: String { String(format: "0x%02x", code) }
    var defaultWirelessHex: String { String(format: "0x%02x", defaultWireless) }

    func menuTitle(isZH: Bool) -> String {
        isZH ? titleZH : titleEN
    }
}

enum Z8PublicRegionCatalog {
    static let options: [Z8PublicRegionOption] = [
        Z8PublicRegionOption(
            code: 0x00,
            shortCode: "JP",
            defaultWireless: 0x03,
            titleEN: "JP (0x00) — Japan [default radio 0x03]",
            titleZH: "JP (0x00) — 日本 [默认电波码 0x03]"
        ),
        Z8PublicRegionOption(
            code: 0x09,
            shortCode: "CN",
            defaultWireless: 0x19,
            titleEN: "CN (0x09) — China [default radio 0x19]",
            titleZH: "CN (0x09) — 中国 [默认电波码 0x19]"
        )
    ]

    static func option(for code: UInt8) -> Z8PublicRegionOption? {
        options.first { $0.code == code }
    }

    static func shortName(for code: UInt8) -> String {
        switch code {
        case 0x00: return "JP"
        case 0x09: return "CN"
        default: return String(format: "0x%02x", code)
        }
    }

    static func previewRegionChange(
        currentDest: UInt8?,
        currentWire: UInt8?,
        target: Z8PublicRegionOption,
        matchWireless: Bool,
        isZH: Bool
    ) -> String {
        let curDestStr: String
        if let cd = currentDest {
            curDestStr = String(format: "%@ (0x%02x)", shortName(for: cd), cd)
        } else {
            curDestStr = isZH ? "(未读取)" : "(unread)"
        }
        let targetDestStr = "\(target.shortCode) (\(target.hexCode))"
        let wireNote: String
        if matchWireless {
            let curW = currentWire.map { String(format: "0x%02x", $0) } ?? (isZH ? "当前" : "current")
            wireNote = isZH
                ? "电波码: \(curW) -> \(target.defaultWirelessHex) (目标默认)"
                : "Radio: \(curW) -> \(target.defaultWirelessHex) (target default)"
        } else {
            let curW = currentWire.map { String(format: "0x%02x", $0) } ?? (isZH ? "保持当前 0xF006 值" : "preserve current 0xF006")
            wireNote = isZH ? "电波码: \(curW) (保持不变)" : "Radio: \(curW) (preserved)"
        }
        let line1 = isZH
            ? "地区: \(curDestStr) -> \(targetDestStr) | \(wireNote)"
            : "Region: \(curDestStr) -> \(targetDestStr) | \(wireNote)"
        let line2 = isZH
            ? "说明: 公开版仅允许 JP(0x00) <-> CN(0x09) 切换。0xF004 写入 RID 0x4C 并自动落盘 SNOR，同时复位 RID 0x08 用户菜单设置。"
            : "Note: Public build permits JP (0x00) <-> CN (0x09) only. 0xF004 commits RID 0x4C to SNOR and resets RID 0x08 user settings."
        return "\(line1)\n\(line2)"
    }
}

enum QualLevel: Int, Sendable, Equatable {
    case unknown = -1
    case sim = 0
    case qemu = 1
    case hw = 2

    var badgeText: String {
        switch self {
        case .unknown:
            return L("gui.qual.unknown", "OFFLINE")
        case .sim:
            return L("gui.qual.sim", "QUAL:0 SIM")
        case .qemu:
            return L("gui.qual.qemu", "QUAL:1 QEMU")
        case .hw:
            return L("gui.qual.hw", "QUAL:2 HW")
        }
    }

    var honestExplanation: String {
        switch self {
        case .unknown:
            return "SAPP HELLO handshake not yet performed."
        case .sim:
            return "Software simulator (sim) -- protocol rehearsal only, not real hardware."
        case .qemu:
            return "QEMU virtual verification (qemu) -- not physical silicon; real bodies require staged M1->M2->M3 bring-up."
        case .hw:
            return "Physical hardware channel (hw) -- complete full NOR+NAND backup before any write."
        }
    }
}

// MARK: - Confirmation Policy

enum ConfirmationPolicy {
    static let requiredToken = "YES"

    /// Requires exact, case-sensitive "YES" input (no surrounding whitespace).
    static func isConfirmed(_ input: String) -> Bool {
        return input == requiredToken
    }
}

// MARK: - PTP String Codec (33-byte UTF-16LE DateTime)

enum PTPStringCodec {
    /// Formats a Date into standard PTP DateTime "YYYYMMDDThhmmss" in the supplied TimeZone.
    static func formatDateTime(_ date: Date, timeZone: TimeZone = .current) -> String {
        let cal = Calendar(identifier: .gregorian)
        let comps = cal.dateComponents(in: timeZone, from: date)
        let y = comps.year ?? 2000
        let m = comps.month ?? 1
        let d = comps.day ?? 1
        let hh = comps.hour ?? 0
        let mm = comps.minute ?? 0
        let ss = comps.second ?? 0
        return String(format: "%04d%02d%02dT%02d%02d%02d", y, m, d, hh, mm, ss)
    }

    /// Encodes a string into standard PTP String wire format: u8 unitCount (incl. NUL) + UTF-16LE + 0x0000.
    /// Matches internal/ptp/ptp.go EncodePTPString exactly (33 bytes for 15-char DateTime).
    static func encode(_ s: String) -> Data {
        if s.isEmpty {
            return Data([0])
        }
        var units = Array(s.utf16)
        if units.count >= 254 {
            units = Array(units.prefix(254))
        }
        units.append(0)
        var out = Data(capacity: 1 + units.count * 2)
        out.append(UInt8(units.count))
        for u in units {
            out.append(UInt8(u & 0xff))
            out.append(UInt8((u >> 8) & 0xff))
        }
        return out
    }

    static func encodeHex(_ s: String) -> String {
        encode(s).map { String(format: "%02x", $0) }.joined()
    }

    static func encodeDateTimeHex(_ date: Date, timeZone: TimeZone = .current) -> (stamp: String, hex: String) {
        let stamp = formatDateTime(date, timeZone: timeZone)
        return (stamp, encodeHex(stamp))
    }
}

// MARK: - Command Specification & Builders

struct CommandSpec: Sendable, Equatable {
    let title: String
    let executable: String
    let arguments: [String]
    let workingDirectory: String?

    init(title: String, executable: String, arguments: [String], workingDirectory: String? = nil) {
        self.title = title
        self.executable = executable
        self.arguments = arguments
        self.workingDirectory = workingDirectory
    }

    var displayCommandLine: String {
        let parts = [executable] + arguments
        return parts.map { arg in
            if arg.isEmpty {
                return "\"\""
            }
            let needsQuote = arg.contains { ch in
                ch == " " || ch == "\t" || ch == "\"" || ch == "'" || ch == "(" || ch == ")" || ch == "$"
            }
            if needsQuote {
                let escaped = arg.replacingOccurrences(of: "\"", with: "\\\"")
                return "\"\(escaped)\""
            }
            return arg
        }.joined(separator: " ")
    }
}

struct SAPPBackupOptions: Sendable, Equatable {
    var skipNOR: Bool = false
    var skipNANDPhys: Bool = false
    var skipNANDLogical: Bool = false
    var norBytes: String = ""
    var nandPages: String = ""
    var nandLogicalPages: String = ""
}

enum CLICommandBuilder {
    static func langPrefix(_ lang: String?) -> [String] {
        guard let raw = lang?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return []
        }
        return ["--lang", raw]
    }

    static func globalPTPFlags(
        transport: PTPTransport,
        ptpipAddr: String = "",
        assumeYes: Bool = false,
        lang: String? = nil
    ) -> [String] {
        var args = langPrefix(lang)
        args.append(contentsOf: ["--transport", transport.rawValue])
        let trimmedAddr = ptpipAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        if transport == .ptpip && !trimmedAddr.isEmpty {
            args.append(contentsOf: ["--ptpip-addr", trimmedAddr])
        }
        if assumeYes {
            args.append("--yes")
        }
        return args
    }

    // MARK: Self-Test / Info

    static func selftest(bin: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "CLI Protocol & SAPP Self-Test", executable: bin, arguments: langPrefix(lang) + ["selftest"])
    }

    static func info(bin: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "CLI Build Info", executable: bin, arguments: langPrefix(lang) + ["info"])
    }

    // MARK: Tab 1 — PTP Direct (Zero-Scan)

    static func probeDevices(bin: String, transport: PTPTransport, ptpipAddr: String = "", lang: String? = nil) -> CommandSpec {
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, lang: lang) + ["probe", "devices"]
        return CommandSpec(title: "Probe PTP Devices (\(transport.rawValue))", executable: bin, arguments: args)
    }

    static func probeSummary(bin: String, transport: PTPTransport, ptpipAddr: String = "", lang: String? = nil) -> CommandSpec {
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, lang: lang) + ["probe", "summary"]
        return CommandSpec(title: "Read Device Summary (\(transport.rawValue))", executable: bin, arguments: args)
    }

    static func pkillPTPCamerad() -> CommandSpec {
        CommandSpec(title: "Release ptpcamerad USB Lock", executable: "/usr/bin/pkill", arguments: ["-9", "ptpcamerad"])
    }

    static func backupClosedCalibrationAreas(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        outputDir: String,
        lang: String? = nil
    ) -> [CommandSpec] {
        let base = URL(fileURLWithPath: outputDir, isDirectory: true)
        return CalibrationArea.closedFive.map { area in
            let outPath = base.appendingPathComponent(area.fileName).path
            let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, lang: lang) + [
                "mem", "read",
                "--area", area.name,
                "--addr", "0x0",
                "--size", area.sizeHex,
                "--out", outPath
            ]
            return CommandSpec(
                title: "Backup Area \(area.name) -> \(area.fileName)",
                executable: bin,
                arguments: args
            )
        }
    }

    static func ptpFullBackup(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        scope: String = "full-ram",
        outputDir: String,
        lang: String? = nil
    ) -> CommandSpec {
        let cleanScope = ["areas", "core", "bss", "full-ram"].contains(scope) ? scope : "full-ram"
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, lang: lang) + [
            "mem", "backup-all",
            "--scope", cleanScope,
            "--out-dir", outputDir
        ]
        return CommandSpec(
            title: "One-Click PTP Full Backup (\(cleanScope)) -> \(outputDir)",
            executable: bin,
            arguments: args
        )
    }

    /// Read-only 60B error log fetch: 0x94ff [0xf04c, 0, 0x3c, 0, 0].
    static func readErrorLog(bin: String, transport: PTPTransport, ptpipAddr: String = "", lang: String? = nil) -> CommandSpec {
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: true, lang: lang) + [
            "raw", "--opcode", "0x94ff", "--params", "0xf04c,0,0x3c,0,0"
        ]
        return CommandSpec(title: "Read Error Log 0x94ff/0xf04c (60B Read-Only)", executable: bin, arguments: args)
    }

    /// 3-step Time Sync matching internal/ui/ui.go syncDateTime():
    /// 0x90c2(1) -> 0x1016/0x5011 (33B UTF-16LE PTP String) -> 0x90c2(0).
    /// Must ONLY be dispatched after explicit typed-YES user confirmation.
    static func syncDateTimeSteps(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        date: Date = Date(),
        timeZone: TimeZone = .current,
        lang: String? = nil
    ) -> (stamp: String, steps: [CommandSpec]) {
        let encoded = PTPStringCodec.encodeDateTimeHex(date, timeZone: timeZone)
        let prefix = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: true, lang: lang)
        let steps = [
            CommandSpec(
                title: "Time Sync [1/3] Enter Host Control Mode 0x90c2(1)",
                executable: bin,
                arguments: prefix + ["raw", "--opcode", "0x90c2", "--params", "1"]
            ),
            CommandSpec(
                title: "Time Sync [2/3] Write DateTime \(encoded.stamp) (0x1016/0x5011)",
                executable: bin,
                arguments: prefix + ["raw", "--opcode", "0x1016", "--params", "0x5011", "--data", encoded.hex]
            ),
            CommandSpec(
                title: "Time Sync [3/3] Exit Host Control Mode 0x90c2(0)",
                executable: bin,
                arguments: prefix + ["raw", "--opcode", "0x90c2", "--params", "0"]
            )
        ]
        return (encoded.stamp, steps)
    }

    /// Validates a Z8 0xf031 14-bit selective NVRAM reset mask (0x0001..0x3fff).
    static func parseZ8ResetMask(_ rawText: String) -> UInt32? {
        var s = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        if s.lowercased().hasPrefix("0x") {
            s = String(s.dropFirst(2))
        }
        guard let value = UInt32(s, radix: 16), value >= 0x0001, value <= 0x3fff else {
            return nil
        }
        return value
    }

    /// Menu Reset command (standard 0x1016/0xd0xx or Z8 0x94fd/0xf031).
    /// Must ONLY be dispatched after explicit typed-YES user confirmation.
    static func menuReset(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        option: MenuResetOption,
        z8MaskHex: String = "0x0001",
        lang: String? = nil
    ) -> CommandSpec? {
        let prefix = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: true, lang: lang)
        if option.isZ8Mask {
            guard let mask = parseZ8ResetMask(z8MaskHex) else { return nil }
            let maskStr = String(format: "0x%04x", mask)
            return CommandSpec(
                title: "Z8 NVRAM Mask Reset 0x94fd/0xf031 mask=\(maskStr)",
                executable: bin,
                arguments: prefix + ["raw", "--opcode", "0x94fd", "--params", "0xf031,\(maskStr),0,0,0"]
            )
        }
        return CommandSpec(
            title: "Menu Reset \(option.key) (0x1016/\(option.propCodeHex))",
            executable: bin,
            arguments: prefix + ["raw", "--opcode", "0x1016", "--params", option.propCodeHex, "--data", "01"]
        )
    }

    // MARK: Tab 2 — Card Prep

    static func sappDisks(bin: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Scan Removable Disks (sapp disks)", executable: bin, arguments: langPrefix(lang) + ["sapp", "disks"])
    }

    static func diskutilListExternal() -> CommandSpec {
        CommandSpec(title: "Scan External Disks (diskutil list external)", executable: "/usr/sbin/diskutil", arguments: ["list", "external"])
    }

    static func diskutilUnmount(diskNode: String) -> CommandSpec {
        CommandSpec(title: "Unmount Disk \(diskNode)", executable: "/usr/sbin/diskutil", arguments: ["unmountDisk", diskNode])
    }

    static func cardInspect(bin: String, diskOrImage: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Inspect Card (\(diskOrImage))", executable: bin, arguments: langPrefix(lang) + ["sapp", "card-inspect", diskOrImage])
    }

    static func cardMBR(bin: String, diskOrImage: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Lossless GPT->MBR (\(diskOrImage))", executable: bin, arguments: langPrefix(lang) + ["--yes", "sapp", "card-mbr", diskOrImage])
    }

    static func cardFormat(bin: String, diskOrImage: String, label: String = "NKNREC", lang: String? = nil) -> CommandSpec {
        let cleanLabel = sanitizeFAT32Label(label)
        return CommandSpec(
            title: "New MBR+FAT32 Format (\(diskOrImage), label=\(cleanLabel))",
            executable: bin,
            arguments: langPrefix(lang) + ["--yes", "sapp", "card-format", "--label", cleanLabel, diskOrImage]
        )
    }

    /// Strict POSIX single-quoting for building injection-safe elevated shell commands.
    static func shellSingleQuote(_ arg: String) -> String {
        return "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func shellCommandString(executable: String, arguments: [String]) -> String {
        ([executable] + arguments).map(shellSingleQuote).joined(separator: " ")
    }

    /// Wraps a POSIX shell command in macOS native Authorization Services elevation
    /// (`osascript` + `with administrator privileges without altering line endings`),
    /// passing the command via argv to avoid AppleScript string-escaping issues.
    static func privilegedMacOS(title: String, shellCommand: String) -> CommandSpec {
        CommandSpec(
            title: title,
            executable: "/usr/bin/osascript",
            arguments: [
                "-e", "on run argv",
                "-e", "do shell script (item 1 of argv) with administrator privileges without altering line endings",
                "-e", "end run",
                "--", "{ \(shellCommand); } 2>&1"
            ]
        )
    }

    static func cardInspectElevated(bin: String, diskOrImage: String, lang: String? = nil) -> CommandSpec {
        let base = cardInspect(bin: bin, diskOrImage: diskOrImage, lang: lang)
        let cmd = shellCommandString(executable: base.executable, arguments: base.arguments)
        return privilegedMacOS(title: "Inspect Card [Admin] (\(diskOrImage))", shellCommand: cmd)
    }

    /// Unmounts `/dev/diskN`, runs lossless GPT->MBR on `/dev/rdiskN` as root, and remounts `/dev/diskN`.
    static func cardMBRElevated(bin: String, blockDisk: String, rawDisk: String, lang: String? = nil) -> CommandSpec {
        let unmount = shellCommandString(executable: "/usr/sbin/diskutil", arguments: ["unmountDisk", blockDisk])
        let mbrSpec = cardMBR(bin: bin, diskOrImage: rawDisk, lang: lang)
        let mbrCmd = shellCommandString(executable: mbrSpec.executable, arguments: mbrSpec.arguments)
        let mount = shellCommandString(executable: "/usr/sbin/diskutil", arguments: ["mountDisk", blockDisk])
        let chain = "\(unmount) && \(mbrCmd) && (sleep 1 && \(mount) || true)"
        return privilegedMacOS(title: "Lossless GPT->MBR [Admin] (\(rawDisk))", shellCommand: chain)
    }

    /// Unmounts `/dev/diskN`, formats `/dev/rdiskN` as MBR+FAT32 as root, and remounts `/dev/diskN`.
    static func cardFormatElevated(bin: String, blockDisk: String, rawDisk: String, label: String = "NKNREC", lang: String? = nil) -> CommandSpec {
        let cleanLabel = sanitizeFAT32Label(label)
        let unmount = shellCommandString(executable: "/usr/sbin/diskutil", arguments: ["unmountDisk", blockDisk])
        let fmtSpec = cardFormat(bin: bin, diskOrImage: rawDisk, label: cleanLabel, lang: lang)
        let fmtCmd = shellCommandString(executable: fmtSpec.executable, arguments: fmtSpec.arguments)
        let mount = shellCommandString(executable: "/usr/sbin/diskutil", arguments: ["mountDisk", blockDisk])
        let chain = "\(unmount) && \(fmtCmd) && (sleep 1 && \(mount) || true)"
        return privilegedMacOS(title: "New MBR+FAT32 Format [Admin] (\(rawDisk), label=\(cleanLabel))", shellCommand: chain)
    }

    static func sanitizeFAT32Label(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let allowed = trimmed.filter { ch in
            ("A"..."Z").contains(ch) || ("0"..."9").contains(ch) || ch == "_" || ch == "-"
        }
        let limited = String(allowed.prefix(11))
        return limited.isEmpty ? "NKNREC" : limited
    }

    static func cardStage(bin: String, mountPath: String, payloadPath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Stage SAPP Payload -> \(mountPath)", executable: bin, arguments: langPrefix(lang) + ["sapp", "card-stage", mountPath, payloadPath])
    }

    static func cardVerify(bin: String, mountPath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Verify Card Contents (\(mountPath))", executable: bin, arguments: langPrefix(lang) + ["sapp", "card-verify", mountPath])
    }

    static func cardStageNKNMod(bin: String, mountPath: String, modPath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(
            title: "Stage NKNMOD.BIN -> \(mountPath)",
            executable: bin,
            arguments: langPrefix(lang) + ["z8", "mod", "stage", "--card", mountPath, modPath]
        )
    }

    static func z8CardStage(
        bin: String,
        cardPath: String,
        distDir: String = "",
        bootOrder: String = "",
        includeStub: Bool = false,
        dryRun: Bool = false,
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec {
        var args = langPrefix(lang) + ["z8", "card-stage", "--card", cardPath]
        let cleanDist = distDir.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanDist.isEmpty {
            args.append(contentsOf: ["--dist", cleanDist])
        }
        let cleanOrder = bootOrder.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanOrder.isEmpty {
            args.append(contentsOf: ["--boot-order", cleanOrder])
        }
        if includeStub {
            args.append("--include-stub")
        }
        if dryRun {
            args.append("--dry-run")
        }
        if asJSON {
            args.append("--json")
        }
        return CommandSpec(
            title: "Stage Z8 Wave-4 Suite -> \(cardPath)",
            executable: bin,
            arguments: args
        )
    }

    static func z8CardVerify(
        bin: String,
        cardPath: String,
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec {
        var args = langPrefix(lang) + ["z8", "card-verify"]
        if asJSON {
            args.append("--json")
        }
        args.append(cardPath)
        return CommandSpec(
            title: "Audit Z8 Wave-4 Card (\(cardPath))",
            executable: bin,
            arguments: args
        )
    }

    // MARK: Tab 7 — ml_stub Official Z8 v3.12 Firmware .bin Patcher

    static func z8InspectBin(
        bin: String,
        inPath: String,
        stubPath: String = "",
        manifestPath: String = "",
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec {
        var args = langPrefix(lang) + ["z8", "inspect-bin", "--in", inPath]
        let cleanStub = stubPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanStub.isEmpty {
            args.append(contentsOf: ["--stub", cleanStub])
        }
        let cleanManifest = manifestPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanManifest.isEmpty {
            args.append(contentsOf: ["--manifest", cleanManifest])
        }
        if asJSON {
            args.append("--json")
        }
        return CommandSpec(
            title: "Inspect Z8 Firmware .bin (SHA-256 Whitelist)",
            executable: bin,
            arguments: args
        )
    }

    static func z8PatchBin(
        bin: String,
        inPath: String,
        stubPath: String = "",
        manifestPath: String = "",
        outPath: String,
        version: String = "03.13",
        tag: String = "",
        keepVersion: Bool = false,
        upgrade: Bool = false,
        revert: Bool = false,
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec? {
        let cleanIn = inPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanOut = outPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanStub = stubPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanManifest = manifestPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanVer = version.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTag = tag.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !cleanIn.isEmpty, !cleanOut.isEmpty else { return nil }
        if !revert && cleanStub.isEmpty && cleanManifest.isEmpty {
            return nil
        }
        if !revert && !keepVersion && cleanVer.isEmpty {
            return nil
        }

        var args = langPrefix(lang) + ["z8", "patch-bin", "--in", cleanIn]
        if revert {
            args.append("--revert")
        } else {
            if !cleanStub.isEmpty {
                args.append(contentsOf: ["--stub", cleanStub])
            }
            if !cleanManifest.isEmpty {
                args.append(contentsOf: ["--manifest", cleanManifest])
            }
            if upgrade {
                args.append("--upgrade")
            }
        }
        args.append(contentsOf: ["--out", cleanOut])
        if keepVersion {
            args.append("--keep-version")
        } else if !cleanVer.isEmpty {
            args.append(contentsOf: ["--version", cleanVer])
        }
        if !cleanTag.isEmpty {
            args.append(contentsOf: ["--tag", cleanTag])
        }
        if asJSON {
            args.append("--json")
        }
        let opLabel = revert ? "Revert Z8 .bin to Stock" : (upgrade ? "Upgrade Z8 .bin ml_stub" : "Patch Z8 .bin with ml_stub")
        return CommandSpec(title: opLabel, executable: bin, arguments: args)
    }

    static func z8VerifyBin(
        bin: String,
        verifyPath: String,
        baselineInPath: String = "",
        stubPath: String = "",
        manifestPath: String = "",
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec? {
        let cleanVerify = verifyPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanVerify.isEmpty else { return nil }
        var args = langPrefix(lang) + ["z8", "patch-bin"]
        let cleanBase = baselineInPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanBase.isEmpty {
            args.append(contentsOf: ["--in", cleanBase])
        }
        args.append(contentsOf: ["--verify", cleanVerify])
        let cleanStub = stubPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanStub.isEmpty {
            args.append(contentsOf: ["--stub", cleanStub])
        }
        let cleanManifest = manifestPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanManifest.isEmpty {
            args.append(contentsOf: ["--manifest", cleanManifest])
        }
        if asJSON {
            args.append("--json")
        }
        return CommandSpec(title: "Verify Patched Z8 .bin (CRC + Diff Accounting)", executable: bin, arguments: args)
    }

    static func cardOneClickRescueSteps(
        bin: String,
        mountPath: String,
        model: String,
        payloadPath: String,
        egPath: String,
        backupScope: String,
        lang: String? = nil
    ) -> [CommandSpec] {
        var steps: [CommandSpec] = []
        let cleanPayload = payloadPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let effPayload = cleanPayload.isEmpty ? "builtin:\(model)" : cleanPayload
        steps.append(cardStage(bin: bin, mountPath: mountPath, payloadPath: effPayload, lang: lang))
        let cleanEG = egPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanEG.isEmpty {
            steps.append(cardPrepOffline(bin: bin, mountPath: mountPath, model: model, egPath: cleanEG, lang: lang))
        } else {
            steps.append(cardPrepBackup(bin: bin, mountPath: mountPath, scope: backupScope, model: model, lang: lang))
        }
        steps.append(cardVerify(bin: bin, mountPath: mountPath, lang: lang))
        return steps
    }

    static func cardPrepOffline(bin: String, mountPath: String, model: String, egPath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(
            title: "Prepare Offline Recovery Card (\(model) -> \(mountPath))",
            executable: bin,
            arguments: langPrefix(lang) + ["sapp", "card-prep-offline", mountPath, model, egPath]
        )
    }

    /// Parses a custom EXPEED 7 SAPP discriminator byte (0x01..0xFF).
    static func parseCustomDiscHex(_ rawText: String) -> String? {
        var s = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        let value: UInt32?
        if s.lowercased().hasPrefix("0x") {
            s = String(s.dropFirst(2))
            value = UInt32(s, radix: 16)
        } else {
            value = UInt32(s, radix: 16)
        }
        guard let v = value, v >= 0x01, v <= 0xFF else { return nil }
        return String(format: "0x%02x", v)
    }

    static func cardPrepBackup(
        bin: String,
        mountPath: String,
        scope: String,
        model: String = "",
        norBytes: String = "",
        nandPages: String = "",
        lang: String? = nil
    ) -> CommandSpec {
        var args = langPrefix(lang) + ["sapp", "card-prep-backup", "--scope", scope]
        let cleanModel = model.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanModel.isEmpty && cleanModel.uppercased() != "AUTO" {
            args.append(contentsOf: ["--model", cleanModel])
        }
        let nb = norBytes.trimmingCharacters(in: .whitespacesAndNewlines)
        if !nb.isEmpty && nb != "0" {
            args.append(contentsOf: ["--nor-bytes", nb])
        }
        let np = nandPages.trimmingCharacters(in: .whitespacesAndNewlines)
        if !np.isEmpty && np != "0" {
            args.append(contentsOf: ["--nand-pages", np])
        }
        args.append(mountPath)
        return CommandSpec(title: "Write NKNBKP.TXT (\(scope) -> \(mountPath))", executable: bin, arguments: args)
    }

    static func cardStageCustom(
        bin: String,
        mountPath: String,
        profile: String,
        discHex: String,
        lang: String? = nil
    ) -> CommandSpec {
        CommandSpec(
            title: "Stage Custom Read-Only SAPP (\(profile) disc=\(discHex) -> \(mountPath))",
            executable: bin,
            arguments: langPrefix(lang) + ["sapp", "card-stage", "--profile", profile, "--disc", discHex, mountPath]
        )
    }

    static func sappGenCustom(
        bin: String,
        profile: String,
        discHex: String,
        outPath: String,
        lang: String? = nil
    ) -> CommandSpec {
        CommandSpec(
            title: "Export Custom Read-Only SAPP (\(profile) disc=\(discHex))",
            executable: bin,
            arguments: langPrefix(lang) + ["sapp", "gen-custom", "--profile", profile, "--disc", discHex, outPath]
        )
    }

    // MARK: Tab 3 — SAPP Full Backup

    static func sappPorts(bin: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Scan SAPP Serial Ports (sapp ports)", executable: bin, arguments: langPrefix(lang) + ["sapp", "ports"])
    }

    static func sappConnArgs(port: String, model: String = "", baud: String = "") -> [String] {
        var args: [String] = []
        let cleanPort = port.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanPort.isEmpty {
            args.append(contentsOf: ["--port", cleanPort])
        }
        let cleanModel = model.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanModel.isEmpty && cleanModel.uppercased() != "AUTO" {
            args.append(contentsOf: ["--model", cleanModel])
        }
        let cleanBaud = baud.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanBaud.isEmpty && cleanBaud != "115200" {
            args.append(contentsOf: ["--baud", cleanBaud])
        }
        return args
    }

    static func sappHello(bin: String, port: String, model: String = "", baud: String = "", lang: String? = nil) -> CommandSpec {
        CommandSpec(
            title: "SAPP HELLO Handshake (\(port))",
            executable: bin,
            arguments: langPrefix(lang) + ["sapp"] + sappConnArgs(port: port, model: model, baud: baud) + ["hello"]
        )
    }

    static func sappStatus(bin: String, port: String, model: String = "", baud: String = "", lang: String? = nil) -> CommandSpec {
        CommandSpec(
            title: "SAPP STATUS Probe (\(port))",
            executable: bin,
            arguments: langPrefix(lang) + ["sapp"] + sappConnArgs(port: port, model: model, baud: baud) + ["status"]
        )
    }

    static func sappNandInfo(bin: String, port: String, model: String = "", baud: String = "", lang: String? = nil) -> CommandSpec {
        CommandSpec(
            title: "SAPP NAND_INFO Probe (\(port))",
            executable: bin,
            arguments: langPrefix(lang) + ["sapp"] + sappConnArgs(port: port, model: model, baud: baud) + ["nand-info"]
        )
    }

    static func sappBackup(
        bin: String,
        port: String,
        model: String = "",
        baud: String = "",
        outputDir: String,
        options: SAPPBackupOptions = SAPPBackupOptions(),
        lang: String? = nil
    ) -> CommandSpec {
        var args = langPrefix(lang) + ["sapp"] + sappConnArgs(port: port, model: model, baud: baud) + ["backup"]
        if options.skipNOR {
            args.append("--skip-nor")
        }
        if options.skipNANDPhys {
            args.append("--skip-nand-phys")
        }
        if options.skipNANDLogical {
            args.append("--skip-nand-logical")
        }
        let norB = options.norBytes.trimmingCharacters(in: .whitespacesAndNewlines)
        if !norB.isEmpty && norB != "0" {
            args.append(contentsOf: ["--nor-bytes", norB])
        }
        let nandP = options.nandPages.trimmingCharacters(in: .whitespacesAndNewlines)
        if !nandP.isEmpty && nandP != "0" {
            args.append(contentsOf: ["--nand-pages", nandP])
        }
        let nandL = options.nandLogicalPages.trimmingCharacters(in: .whitespacesAndNewlines)
        if !nandL.isEmpty && nandL != "0" {
            args.append(contentsOf: ["--nand-logical-pages", nandL])
        }
        args.append(outputDir)
        return CommandSpec(title: "SAPP Full Backup -> \(outputDir)", executable: bin, arguments: args)
    }

    static func sappCardBackup(
        bin: String,
        port: String,
        model: String = "",
        baud: String = "",
        scope: String,
        norBytes: String = "",
        nandPages: String = "",
        lang: String? = nil
    ) -> CommandSpec {
        var args = langPrefix(lang) + ["sapp"] + sappConnArgs(port: port, model: model, baud: baud) + ["card-backup", "--scope", scope]
        let nb = norBytes.trimmingCharacters(in: .whitespacesAndNewlines)
        if !nb.isEmpty && nb != "0" {
            args.append(contentsOf: ["--nor-bytes", nb])
        }
        let np = nandPages.trimmingCharacters(in: .whitespacesAndNewlines)
        if !np.isEmpty && np != "0" {
            args.append(contentsOf: ["--nand-pages", np])
        }
        return CommandSpec(title: "SAPP Camera SD Backup (\(scope) via \(port))", executable: bin, arguments: args)
    }

    // MARK: Tab 4 — EG Recovery & Verification

    static func verifySAPP(bin: String, filePath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Verify SAPP Image", executable: bin, arguments: langPrefix(lang) + ["sapp", "verify-sapp", filePath])
    }

    static func verifyEG(bin: String, model: String, filePath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Verify EG Firmware (\(model))", executable: bin, arguments: langPrefix(lang) + ["sapp", "verify-eg", model, filePath])
    }

    static func verifyLI(bin: String, filePath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(title: "Verify LI NISI Volume", executable: bin, arguments: langPrefix(lang) + ["sapp", "verify-li", filePath])
    }

    static func fwUnpack(bin: String, filePath: String, outDir: String = "", grid: Bool = false, lang: String? = nil) -> CommandSpec {
        var args = langPrefix(lang) + ["sapp", "fw-unpack"]
        let trimmedOut = outDir.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedOut.isEmpty {
            args += ["--out-dir", trimmedOut]
        }
        if grid {
            args.append("--grid")
        }
        args.append(filePath)
        return CommandSpec(title: "Unpack FW / Lens MLZ", executable: bin, arguments: args)
    }

    static func flashEG(bin: String, port: String, model: String, egPath: String, lang: String? = nil) -> CommandSpec {
        CommandSpec(
            title: "Online Flash \(model) EG Firmware (\(port))",
            executable: bin,
            arguments: langPrefix(lang) + ["--yes", "sapp"] + sappConnArgs(port: port, model: model) + ["flash-eg", egPath]
        )
    }

    static func cardRecover(bin: String, port: String, model: String = "", lang: String? = nil) -> CommandSpec {
        CommandSpec(
            title: "Trigger Card NKNREC.TXT Recovery (\(port))",
            executable: bin,
            arguments: langPrefix(lang) + ["--yes", "sapp"] + sappConnArgs(port: port, model: model) + ["card-recover"]
        )
    }

    // MARK: Tab 5 — Z8 Service, Safe Dump & DGO

    static func z8Command(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        subArgs: [String],
        title: String,
        assumeYes: Bool = false,
        lang: String? = nil
    ) -> CommandSpec {
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: assumeYes, lang: lang) + ["z8"] + subArgs
        return CommandSpec(title: title, executable: bin, arguments: args)
    }

    static func z8RegionRead(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        lang: String? = nil
    ) -> CommandSpec {
        z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: ["region-read", "--json"],
            title: "Z8 Region Read (0xF006)",
            lang: lang
        )
    }

    static func z8RegionSet(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        dest: String,
        matchWireless: Bool = false,
        wirelessHex: String? = nil,
        lang: String? = nil
    ) -> CommandSpec? {
        let upper = dest.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard upper == "JP" || upper == "CN" else { return nil }
        let cleanWire = wirelessHex?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if matchWireless && !cleanWire.isEmpty {
            return nil
        }
        var sub = ["region-set", "--dest", upper]
        if matchWireless {
            sub.append("--match-wireless")
        } else if !cleanWire.isEmpty {
            sub.append(contentsOf: ["--wireless", cleanWire])
        }
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Z8 Region Set -> \(upper) (0xF004)",
            assumeYes: true,
            lang: lang
        )
    }

    static func memAddrRead(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        addr: String,
        size: String,
        forceAddr: Bool = false,
        lang: String? = nil
    ) -> CommandSpec {
        var args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, lang: lang) + [
            "mem", "addr-read", "--addr", addr, "--size", size
        ]
        if forceAddr {
            args.append("--force-addr")
        }
        return CommandSpec(title: "Z8 0xF032 Read \(addr) (\(size))\(forceAddr ? " [force]" : "")", executable: bin, arguments: args)
    }

    static func memAddrWrite(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        addr: String,
        dataHex: String,
        lang: String? = nil
    ) -> CommandSpec {
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: true, lang: lang) + [
            "mem", "addr-write", "--addr", addr, "--data-hex", dataHex
        ]
        return CommandSpec(title: "Z8 0xF033 Write \(addr)", executable: bin, arguments: args)
    }

    static func memDumpSafe(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        scope: String,
        outDir: String,
        lang: String? = nil
    ) -> CommandSpec {
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, lang: lang) + [
            "mem", "dump-safe", "--scope", scope, "--out-dir", outDir
        ]
        return CommandSpec(title: "Z8 Safe Dump (\(scope)) -> \(outDir)", executable: bin, arguments: args)
    }

    // MARK: Tab 6 — Live Camera Control (z8 cam)

    static func z8CamStatus(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        hostMode: Bool = false,
        lang: String? = nil
    ) -> CommandSpec {
        var sub = ["cam", "status"]
        if hostMode {
            sub.append("--host-mode")
        }
        sub.append("--json")
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Live Camera Status (z8 cam status --json)",
            lang: lang
        )
    }

    static func z8CamSet(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        options: Z8CamSetOptions,
        lang: String? = nil
    ) -> CommandSpec? {
        guard options.hasAnySetting else { return nil }
        var sub = ["cam", "set"]
        if options.hostMode {
            sub.append("--host-mode")
        }
        func addFlag(_ name: String, _ value: String) {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                sub.append(contentsOf: [name, trimmed])
            }
        }
        addFlag("--mode", options.mode)
        addFlag("--iso", options.iso)
        addFlag("--shutter", options.shutter)
        addFlag("--aperture", options.aperture)
        addFlag("--drive", options.drive)
        addFlag("--af-mode", options.afMode)
        addFlag("--af-area", options.afArea)
        addFlag("--subject", options.subject)
        addFlag("--vr", options.vr)
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Apply Camera Settings (z8 cam set)",
            lang: lang
        )
    }

    static func z8CamAFDrive(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        hostMode: Bool = false,
        lang: String? = nil
    ) -> CommandSpec {
        var sub = ["cam", "af"]
        if hostMode {
            sub.append("--host-mode")
        }
        sub.append("--drive")
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "AF Drive (z8 cam af --drive)",
            lang: lang
        )
    }

    static func z8CamShoot(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        media: String = "card",
        withAF: Bool = false,
        hostMode: Bool = false,
        outPath: String? = nil,
        lang: String? = nil
    ) -> CommandSpec {
        let cleanMedia = media.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "sdram" ? "sdram" : "card"
        var sub = ["cam", "shoot"]
        if hostMode {
            sub.append("--host-mode")
        }
        sub.append(contentsOf: ["--media", cleanMedia])
        if withAF {
            sub.append("--af")
        }
        if cleanMedia == "sdram", let out = outPath?.trimmingCharacters(in: .whitespacesAndNewlines), !out.isEmpty {
            sub.append(contentsOf: ["--out", out])
        }
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Single Shot (\(cleanMedia)\(withAF ? " + AF" : ""))",
            assumeYes: true,
            lang: lang
        )
    }

    static func z8CamBurst(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        drive: String = "CH",
        durationMs: Int = 1000,
        media: String = "card",
        useGrip: Bool = false,
        hostMode: Bool = false,
        outDir: String? = nil,
        lang: String? = nil
    ) -> CommandSpec {
        let cleanMedia = media.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "sdram" ? "sdram" : "card"
        let cleanDrive = drive.trimmingCharacters(in: .whitespacesAndNewlines)
        var sub = ["cam", "burst"]
        if hostMode {
            sub.append("--host-mode")
        }
        if !cleanDrive.isEmpty {
            sub.append(contentsOf: ["--drive", cleanDrive])
        }
        sub.append(contentsOf: ["--duration-ms", "\(max(0, durationMs))", "--media", cleanMedia])
        if useGrip {
            sub.append("--grip")
        }
        if cleanMedia == "sdram", let dir = outDir?.trimmingCharacters(in: .whitespacesAndNewlines), !dir.isEmpty {
            sub.append(contentsOf: ["--out-dir", dir])
        }
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Continuous Burst (\(cleanDrive.isEmpty ? "current" : cleanDrive), \(durationMs)ms\(useGrip ? ", grip" : ""))",
            assumeYes: true,
            lang: lang
        )
    }

    static func z8CamLiveViewStart(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        lang: String? = nil
    ) -> CommandSpec {
        z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: ["cam", "liveview", "--start"],
            title: "Start LiveView (z8 cam liveview --start)",
            lang: lang
        )
    }

    static func z8CamLiveViewStop(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        lang: String? = nil
    ) -> CommandSpec {
        z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: ["cam", "liveview", "--stop"],
            title: "Stop LiveView (z8 cam liveview --stop)",
            lang: lang
        )
    }

    static func z8CamLiveViewGrab(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        framePath: String,
        metaJSONPath: String,
        noAutoStart: Bool = false,
        lang: String? = nil
    ) -> CommandSpec {
        var sub = ["cam", "liveview", "--frame", framePath, "--meta-json", metaJSONPath]
        if noAutoStart {
            sub.append("--no-auto-start")
        }
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Grab LiveView Frame (z8 cam liveview --frame)",
            lang: lang
        )
    }

    // MARK: Tab 8 — Lens & E->Z Adapter Developer Debug / Telemetry / AF-Servo Bench

    static func z8LensReadOnly(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        subcmd: String,
        dumpDir: String = "",
        extraArgs: [String] = [],
        outPath: String = "",
        asJSON: Bool = true,
        title: String? = nil,
        lang: String? = nil
    ) -> CommandSpec {
        let cleanDump = dumpDir.trimmingCharacters(in: .whitespacesAndNewlines)
        var args: [String]
        if cleanDump.isEmpty {
            args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: false, lang: lang)
        } else {
            args = langPrefix(lang)
        }
        args.append(contentsOf: ["z8", "lens", subcmd])
        if !cleanDump.isEmpty {
            args.append(contentsOf: ["--dump-dir", cleanDump])
        }
        args.append(contentsOf: extraArgs)
        let cleanOut = outPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanOut.isEmpty {
            args.append(contentsOf: ["--out", cleanOut])
        }
        if asJSON {
            args.append("--json")
        }
        return CommandSpec(
            title: title ?? "Lens Debug: z8 lens \(subcmd)",
            executable: bin,
            arguments: args
        )
    }

    /// Gate 6G-3 guarded AF-Servo single-step command builder (`z8 lens servo-step`).
    /// Refuses live actuation (returns nil) unless `devOptIn` is explicitly true or `dryRun` is true.
    static func z8LensServoStep(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        dir: String,
        step: Int,
        settleMs: Int = 300,
        dumpDir: String = "",
        dryRun: Bool = false,
        devOptIn: Bool = false,
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec? {
        let cleanDir = dir.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard cleanDir == "near" || cleanDir == "far" else { return nil }
        guard step >= 1 && step <= 2000 else { return nil }
        let cleanDump = dumpDir.trimmingCharacters(in: .whitespacesAndNewlines)
        if !dryRun && (!devOptIn || !cleanDump.isEmpty) {
            return nil
        }
        var args: [String]
        if cleanDump.isEmpty {
            args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: !dryRun, lang: lang)
        } else {
            args = langPrefix(lang)
        }
        args.append(contentsOf: [
            "z8", "lens", "servo-step",
            "--dir", cleanDir,
            "--step", "\(step)",
            "--settle-ms", "\(max(50, min(5000, settleMs)))"
        ])
        if !cleanDump.isEmpty {
            args.append(contentsOf: ["--dump-dir", cleanDump])
        }
        if dryRun {
            args.append("--dry-run")
        } else {
            args.append("--i-know-what-im-doing")
        }
        if asJSON {
            args.append("--json")
        }
        return CommandSpec(
            title: "Lens Servo Step (\(cleanDir) \(step)\(dryRun ? " DRY-RUN" : " LIVE"))",
            executable: bin,
            arguments: args
        )
    }

    /// Gate 6G-3 guarded AF-Servo multi-step sweep command builder (`z8 lens servo-sweep`).
    /// Refuses live actuation (returns nil) unless `devOptIn` is explicitly true or `dryRun` is true.
    static func z8LensServoSweep(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        dir: String,
        step: Int,
        stepsCount: Int,
        bidirectional: Bool = true,
        dwellMs: Int = 250,
        dumpDir: String = "",
        dryRun: Bool = false,
        devOptIn: Bool = false,
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec? {
        let cleanDir = dir.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard cleanDir == "near" || cleanDir == "far" else { return nil }
        guard step >= 1 && step <= 2000 else { return nil }
        guard stepsCount >= 1 && stepsCount <= 50 else { return nil }
        let cleanDump = dumpDir.trimmingCharacters(in: .whitespacesAndNewlines)
        if !dryRun && (!devOptIn || !cleanDump.isEmpty) {
            return nil
        }
        var args: [String]
        if cleanDump.isEmpty {
            args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: !dryRun, lang: lang)
        } else {
            args = langPrefix(lang)
        }
        args.append(contentsOf: [
            "z8", "lens", "servo-sweep",
            "--dir", cleanDir,
            "--step", "\(step)",
            "--steps-count", "\(stepsCount)",
            "--dwell-ms", "\(max(50, min(5000, dwellMs)))"
        ])
        if bidirectional {
            args.append("--bidirectional")
        }
        if !cleanDump.isEmpty {
            args.append(contentsOf: ["--dump-dir", cleanDump])
        }
        if dryRun {
            args.append("--dry-run")
        } else {
            args.append("--i-know-what-im-doing")
        }
        if asJSON {
            args.append("--json")
        }
        return CommandSpec(
            title: "Lens Servo Sweep (\(cleanDir) \(step)x\(stepsCount)\(bidirectional ? " bidir" : "")\(dryRun ? " DRY-RUN" : " LIVE"))",
            executable: bin,
            arguments: args
        )
    }

    // MARK: Z8 Cool-Idle USB Transfer-Priority & 4-Zone Thermal Telemetry

    static func z8USBPrioStatus(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        noMaintFallback: Bool = false,
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec {
        var sub = ["usb-prio", "status"]
        if noMaintFallback {
            sub.append("--no-maint-fallback")
        }
        if asJSON {
            sub.append("--json")
        }
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Z8 USB Cooling / 4-Zone Thermal Status (z8 usb-prio status)",
            lang: lang
        )
    }

    static func z8USBPrioTransfer(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec {
        var sub = ["usb-prio", "transfer"]
        if asJSON {
            sub.append("--json")
        }
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Enter Cool Transfer Priority (z8 usb-prio transfer)",
            lang: lang
        )
    }

    static func z8USBPrioShooting(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        maxTempC: Double? = nil,
        forceThermal: Bool = false,
        asJSON: Bool = true,
        lang: String? = nil
    ) -> CommandSpec {
        var sub = ["usb-prio", "shooting"]
        if let limit = maxTempC, limit > 0 {
            sub.append(contentsOf: ["--max-temp-c", String(format: "%.1f", limit)])
        }
        if forceThermal {
            sub.append("--force-thermal")
        }
        if asJSON {
            sub.append("--json")
        }
        return z8Command(
            bin: bin,
            transport: transport,
            ptpipAddr: ptpipAddr,
            subArgs: sub,
            title: "Wake Shooting Mode (z8 usb-prio shooting)",
            lang: lang
        )
    }

#if FULL_EDITION
    static func svcCommand(
        bin: String,
        transport: PTPTransport,
        ptpipAddr: String = "",
        subArgs: [String],
        title: String,
        assumeYes: Bool = false,
        lang: String? = nil
    ) -> CommandSpec {
        let args = globalPTPFlags(transport: transport, ptpipAddr: ptpipAddr, assumeYes: assumeYes, lang: lang) + ["svc"] + subArgs
        return CommandSpec(title: title, executable: bin, arguments: args)
    }
#endif
}

// MARK: - Binary & Bundled Payload Discovery

struct LocatedBinary: Sendable, Equatable {
    let path: String
    let source: String
    let isFullEdition: Bool
}

enum BinaryLocator {
    static func resolve(
        explicitBin: String? = nil,
        env: [String: String] = ProcessInfo.processInfo.environment,
        bundleResourceDir: String? = Bundle.main.resourcePath,
        executablePath: String = CommandLine.arguments.first ?? "",
        currentDirectory: String = FileManager.default.currentDirectoryPath
    ) -> LocatedBinary? {
        let fm = FileManager.default

        func check(_ path: String, source: String) -> LocatedBinary? {
            let expanded = (path as NSString).expandingTildeInPath
            guard !expanded.isEmpty, fm.isExecutableFile(atPath: expanded) else { return nil }
            let isFull = URL(fileURLWithPath: expanded).lastPathComponent.contains("-full")
            return LocatedBinary(path: expanded, source: source, isFullEdition: isFull)
        }

        if let explicit = explicitBin?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            if let hit = check(explicit, source: "--bin") { return hit }
        }

        if let envBin = env["NKNOPEN_BIN"]?.trimmingCharacters(in: .whitespacesAndNewlines), !envBin.isEmpty {
            if let hit = check(envBin, source: "NKNOPEN_BIN") { return hit }
        }

        let execURL = URL(fileURLWithPath: executablePath).standardizedFileURL
        let prefersFull = execURL.path.contains("nknopen-macos-full.app")
        let names = prefersFull ? ["nknopen-macos-full", "nknopen-macos"] : ["nknopen-macos", "nknopen-macos-full"]

        // 1. Embedded inside .app/Contents/Resources/
        var resourceDirs: [String] = []
        if let res = bundleResourceDir, !res.isEmpty {
            resourceDirs.append(res)
        }
        let contentsDir = execURL.deletingLastPathComponent().deletingLastPathComponent()
        let derivedRes = contentsDir.appendingPathComponent("Resources").path
        if !resourceDirs.contains(derivedRes) {
            resourceDirs.append(derivedRes)
        }
        for resDir in resourceDirs {
            for name in names {
                let candidate = URL(fileURLWithPath: resDir).appendingPathComponent(name).path
                if let hit = check(candidate, source: "App Bundle Resources") { return hit }
            }
        }

        // 2. Sibling beside .app bundle (e.g. dist/nknopen-macos beside dist/nknopen-macos.app)
        let appParentDir = contentsDir.deletingLastPathComponent().deletingLastPathComponent()
        for name in names {
            let candidate = appParentDir.appendingPathComponent(name).path
            if let hit = check(candidate, source: "Sibling of .app") { return hit }
        }

        // 3. Sibling beside executable directly
        let execDir = execURL.deletingLastPathComponent()
        for name in names {
            let candidate = execDir.appendingPathComponent(name).path
            if let hit = check(candidate, source: "Sibling of executable") { return hit }
        }

        // 4. Dev fallback: ./dist/nknopen-macos
        let cwdDist = URL(fileURLWithPath: currentDirectory).appendingPathComponent("dist")
        for name in names {
            let candidate = cwdDist.appendingPathComponent(name).path
            if let hit = check(candidate, source: "Workspace dist/") { return hit }
        }

        return nil
    }
}

enum PayloadLocator {
    static func resolveDefaultSAPP(
        modelCode: String = "Z8",
        bundleResourceDir: String? = Bundle.main.resourcePath,
        executablePath: String = CommandLine.arguments.first ?? "",
        currentDirectory: String = FileManager.default.currentDirectoryPath
    ) -> String? {
        let fm = FileManager.default
        let modelFile = Expeed7Model.byCode(modelCode).payloadFileName
        let candidateNames = modelFile == "nknboot-z8-SAPPLED.BIN"
            ? [modelFile]
            : [modelFile, "nknboot-z8-SAPPLED.BIN"]

        let execURL = URL(fileURLWithPath: executablePath).standardizedFileURL
        let contentsDir = execURL.deletingLastPathComponent().deletingLastPathComponent()
        let derivedRes = contentsDir.appendingPathComponent("Resources").path
        let appParentDir = contentsDir.deletingLastPathComponent().deletingLastPathComponent().path
        let execDir = execURL.deletingLastPathComponent().path
        let cwdDist = URL(fileURLWithPath: currentDirectory).appendingPathComponent("dist").path

        var searchDirs: [String] = []
        if let res = bundleResourceDir, !res.isEmpty {
            searchDirs.append(res)
        }
        for d in [derivedRes, appParentDir, execDir, cwdDist] where !searchDirs.contains(d) {
            searchDirs.append(d)
        }

        for dir in searchDirs {
            for name in candidateNames {
                let p = URL(fileURLWithPath: dir).appendingPathComponent(name).path
                if fm.fileExists(atPath: p) {
                    return p
                }
            }
        }
        return nil
    }

    static func resolveDefaultNKNModAsset(
        relativeName: String,
        bundleResourceDir: String? = Bundle.main.resourcePath,
        executablePath: String = CommandLine.arguments.first ?? "",
        currentDirectory: String = FileManager.default.currentDirectoryPath
    ) -> String? {
        let fm = FileManager.default
        let execURL = URL(fileURLWithPath: executablePath).standardizedFileURL
        let contentsDir = execURL.deletingLastPathComponent().deletingLastPathComponent()
        let derivedRes = contentsDir.appendingPathComponent("Resources").path
        let appParentDir = contentsDir.deletingLastPathComponent().deletingLastPathComponent().path
        let execDir = execURL.deletingLastPathComponent().path
        let cwdDist = URL(fileURLWithPath: currentDirectory).appendingPathComponent("dist").path

        var baseDirs: [String] = []
        if let res = bundleResourceDir, !res.isEmpty {
            baseDirs.append(res)
        }
        for d in [derivedRes, appParentDir, execDir, cwdDist] where !baseDirs.contains(d) {
            baseDirs.append(d)
        }

        for base in baseDirs {
            let candidate = URL(fileURLWithPath: base)
                .appendingPathComponent("nknmod")
                .appendingPathComponent(relativeName).path
            if fm.fileExists(atPath: candidate) {
                return candidate
            }
        }
        return nil
    }

    static func resolveDefaultNKNModDir(
        bundleResourceDir: String? = Bundle.main.resourcePath,
        executablePath: String = CommandLine.arguments.first ?? "",
        currentDirectory: String = FileManager.default.currentDirectoryPath
    ) -> String? {
        if let modPath = resolveDefaultNKNModAsset(
            relativeName: "NKNMOD.BIN",
            bundleResourceDir: bundleResourceDir,
            executablePath: executablePath,
            currentDirectory: currentDirectory
        ) {
            return URL(fileURLWithPath: modPath).deletingLastPathComponent().path
        }
        return nil
    }
}
