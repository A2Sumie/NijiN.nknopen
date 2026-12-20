// SPDX-License-Identifier: Apache-2.0
// Parsers.swift — Pure Foundation parsers for nknopen CLI and macOS diskutil outputs.

import Foundation

// MARK: - Tab 1 Parsers (PTP Direct)

struct PTPDeviceEntry: Sendable, Equatable {
    let index: Int
    let name: String
    let id: String
    let vid: String
    let pid: String
    let ownerStatus: String
    let isOccupiedByPTPCamerad: Bool

    var summaryLine: String {
        let vp = (!vid.isEmpty && !pid.isEmpty) ? "VID:\(vid) PID:\(pid)" : "USB/PTP"
        return "#\(index) \(name) | \(vp) | \(ownerStatus)"
    }
}

struct PTPDeviceSummary: Sendable, Equatable {
    var model: String = "-"
    var firmware: String = "-"
    var serial: String = "-"
    var manufacturer: String = "-"
    var battery: String = "-"
    var usbSpeed: String = "-"
    var icuVersion: String = "-"
    var shutterTotal: String = "-"
    var temperatures: String = "-"
}

struct ErrorLogSlot: Sendable, Equatable {
    let slotIndex: Int
    let rawHex: String
    let isEmpty: Bool
    let codeHex: String
}

// MARK: - Tab 2 Parsers (Card Prep)

struct RemovableDiskEntry: Sendable, Equatable {
    let devicePath: String       // e.g. /dev/rdisk4 (raw path preferred for inspect/mbr/format)
    let blockPath: String        // e.g. /dev/disk4 (for diskutil unmountDisk)
    let sizeText: String
    let mountPath: String
    let fsSummary: String
    let modelName: String
    let advice: String

    var displayLine: String {
        var parts = [devicePath]
        if !sizeText.isEmpty { parts.append(sizeText) }
        if !fsSummary.isEmpty { parts.append(fsSummary) }
        if !modelName.isEmpty { parts.append(modelName) }
        if !mountPath.isEmpty {
            parts.append(mountPath.hasSuffix(" ") ? "\"\(mountPath)\"" : mountPath)
        }
        return parts.joined(separator: " | ")
    }
}

struct CardInspectResult: Sendable, Equatable {
    var disk: String = ""
    var sizeText: String = ""
    var tableType: String = ""
    var filesystem: String = ""
    var bootFWReady: Bool? = nil
    var issues: [String] = []
}

// MARK: - Tab 3 Parsers (SAPP Backup)

struct SAPPHelloInfo: Sendable, Equatable {
    var model: String = "-"
    var qualLevel: QualLevel = .unknown
    var qualRaw: String = ""
    var buildTag: String = "-"
    var caps: String = "-"
    var norSummary: String = "-"
    var nandSummary: String = "-"
}

struct SAPPStatusInfo: Sendable, Equatable {
    var lastErr: String = "-"
    var bootCRC32: String = "-"
    var norErases: String = "-"
    var norPrograms: String = "-"
    var cardReady: String = "-"
    var nandReady: String = "-"
}

struct SAPPNandInfo: Sendable, Equatable {
    var mounted: String = "-"
    var totalBlocks: String = "-"
    var logicalPages: String = "-"
    var mappedPages: String = "-"
    var sbSeq: String = "-"
    var nisiMagic: String = "-"
}

// MARK: - Tab 5 Parsers (Z8 Public Region Read)

struct Z8RegionStatus: Sendable, Equatable {
    var destinationCode: UInt8? = nil
    var destinationShort: String = "-"
    var destinationName: String = "-"
    var publicSwitchable: Bool = false
    var wirelessCode: UInt8? = nil
    var wirelessValid: Bool = false
    var wirelessProfile: String = "-"
    var rawHex: String = ""
}

// MARK: - Tab 6 Parsers (Live Camera Control)

struct Z8CameraStatus: Sendable, Equatable {
    var capturedAt: String = ""
    var exposureMode: String = "-"
    var shutter: String = "-"
    var aperture: String = "-"
    var iso: Int = 0
    var expComp: String = "-"
    var wb: String = "-"
    var metering: String = "-"
    var releaseMode: String = "-"
    var clFps: Int = 0
    var chFps: Int = 0
    var burstNumber: Int = 0
    var compression: String = "-"
    var rawCompression: String = "-"
    var focusMode: String = "-"
    var stillAfMode: String = "-"
    var afArea: String = "-"
    var subjectDetect: String = "-"
    var stillVR: String = "-"
    var lensVR: String = "-"
    var synchroVR: String = "-"
    var focusPosition: Int = 0
    var readErrorCount: Int = 0

    var isoDisplay: String {
        iso > 0 ? "\(iso)" : "-"
    }

    var evShortDisplay: String {
        let trimmed = expComp.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "-" else { return "-" }
        if let idx = trimmed.range(of: " (") {
            return String(trimmed[..<idx.lowerBound])
        }
        return trimmed
    }

    var driveDisplay: String {
        let mode = releaseMode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !mode.isEmpty, mode != "-" else { return "-" }
        if mode == "CH" && chFps > 0 { return "CH (\(chFps)fps)" }
        if mode == "CL" && clFps > 0 { return "CL (\(clFps)fps)" }
        return mode
    }

    var afSummaryDisplay: String {
        let primary = (focusMode != "-" && !focusMode.isEmpty) ? focusMode : stillAfMode
        var parts: [String] = []
        if !primary.isEmpty && primary != "-" { parts.append(primary) }
        if !afArea.isEmpty && afArea != "-" { parts.append(afArea) }
        if !subjectDetect.isEmpty && subjectDetect != "-" && subjectDetect.lowercased() != "off" {
            parts.append(subjectDetect)
        }
        return parts.isEmpty ? "-" : parts.joined(separator: " / ")
    }
}

struct Z8LiveViewBox: Sendable, Equatable {
    let index: Int
    let width: Int
    let height: Int
    let centerX: Int
    let centerY: Int
}

struct Z8LiveViewMeta: Sendable, Equatable {
    var majorVersion: Int = 0
    var minorVersion: Int = 0
    var wholeDisplayWidth: Int = 0
    var wholeDisplayHeight: Int = 0
    var jpegWidth: Int = 0
    var jpegHeight: Int = 0
    var jpegPayloadBytes: Int = 0
    var afEnabled: Int = 0
    var focusDriving: Int = 0
    var focusJudgement: Int = 0
    var boxCount: Int = 0
    var subjectStartIdx: Int = 0
    var activePDAFPoints: Int = 0
    var thermalWarning: Int = 0
    var boxes: [Z8LiveViewBox] = []
}

// MARK: - Tab 2 Wave-4 Card Stage/Verify & Tab 7 ml_stub Patcher Models

struct Z8CardFileEntry: Sendable, Equatable {
    var relPath: String = ""
    var category: String = ""
    var kind: String = ""
    var size: Int = 0
    var valid: Bool = false
    var crc32Hex: String = ""
    var displayName: String = ""
    var extIDASCII: String = ""
    var versionStr: String = ""
    var slot5Blocked: Bool = false
}

struct Z8CardStageSummary: Sendable, Equatable {
    var mode: String = ""
    var layout: String = ""
    var dest: String = ""
    var ok: Bool = false
    var dryRun: Bool = false
    var totalFiles: Int = 0
    var totalBytes: Int = 0
    var warningsCount: Int = 0
    var errorsCount: Int = 0
    var slot5ViolationsCount: Int = 0
    var categoryCounts: [String: Int] = [:]
    var files: [Z8CardFileEntry] = []

    var nkxEntries: [Z8CardFileEntry] {
        files.filter { $0.category == "NKNEXT" }
    }

    var hasSubjEyeNKX: Bool {
        nkxEntries.contains {
            $0.relPath.uppercased().contains("SUBJEYE") || $0.extIDASCII.uppercased() == "SEYE"
        }
    }

    func compactSummaryLine(isZH: Bool) -> String {
        let state = ok ? (dryRun ? "DRY-RUN OK" : "PASS") : "FAIL"
        let rootCnt = categoryCounts["root"] ?? 0
        let extCnt = categoryCounts["NKNEXT"] ?? 0
        let mdlCnt = categoryCounts["NKNMDL"] ?? 0
        let logCnt = categoryCounts["NKNLOG"] ?? 0
        let lutCnt = categoryCounts["NKNLUT"] ?? 0
        let nkxList = nkxEntries.map { entry -> String in
            let tag = !entry.extIDASCII.isEmpty ? entry.extIDASCII : URL(fileURLWithPath: entry.relPath).deletingPathExtension().lastPathComponent
            let ver = !entry.versionStr.isEmpty ? " v\(entry.versionStr)" : ""
            return "\(tag)\(ver)"
        }.joined(separator: ", ")
        let slot5Text = slot5ViolationsCount == 0 ? "Slot-5 Lock: OK" : "Slot-5 VIOLATIONS: \(slot5ViolationsCount)"
        let bytesMB = String(format: "%.2f MiB", Double(totalBytes) / (1024.0 * 1024.0))
        if isZH {
            let nkxPart = nkxList.isEmpty ? "" : " | 扩展: [\(nkxList)]"
            return "[\(state)] 共 \(totalFiles) 文件 (\(bytesMB)) | Root:\(rootCnt) NKNEXT:\(extCnt) NKNMDL:\(mdlCnt) LOG:\(logCnt) LUT:\(lutCnt)\(nkxPart) | \(slot5Text)"
        }
        let nkxPart = nkxList.isEmpty ? "" : " | NKNEXT: [\(nkxList)]"
        return "[\(state)] \(totalFiles) files (\(bytesMB)) | Root:\(rootCnt) NKNEXT:\(extCnt) NKNMDL:\(mdlCnt) LOG:\(logCnt) LUT:\(lutCnt)\(nkxPart) | \(slot5Text)"
    }
}

struct Z8BinModuleSummary: Sendable, Equatable {
    var index: Int = 0
    var name: String = ""
    var offset: Int = 0
    var length: Int = 0
    var crc16Hex: String = ""
    var crc16OK: Bool = false
    var sha256: String = ""
    var whitelistOK: Bool = false
    var isEG: Bool = false
}

struct Z8BinInspectSummary: Sendable, Equatable {
    var path: String = ""
    var packageBytes: Int = 0
    var packageSHA256: String = ""
    var keySource: String = ""
    var authSource: String = ""
    var outerSHA1OK: Bool = false
    var bodyCRC16Hex: String = ""
    var bodyCRC16OK: Bool = false
    var allModuleCRCsOK: Bool = false
    var whitelistOK: Bool = false
    var moduleCount: Int = 0
    var modules: [Z8BinModuleSummary] = []

    // EG fields
    var egModuleName: String = "-"
    var egRuntimeIdentity: String = "-"
    var egPublicVersion: String = "-"
    var egState: String = "-"
    var egHookWordHex: String = "-"
    var egGuardPrevOK: Bool = false
    var egGuardNextOK: Bool = false
    var egCanaryOK: Bool = false
    var egCanaryChecked: Bool = false
    var egCave0UsedBytes: Int = 0
    var egCave0NonZero: Int = 0
    var egCave0CRC32Hex: String = "-"
    var egCRC32Insns: [String: Int] = [:]
    var egManifestChecked: Bool = false
    var egManifestOK: Bool = false
    var canonicalEGSHA256: String = ""

    var guardsAndCanaryOK: Bool {
        egGuardPrevOK && egGuardNextOK && (!egCanaryChecked || egCanaryOK)
    }

    var crc32InsnsText: String {
        guard !egCRC32Insns.isEmpty else { return "-" }
        return egCRC32Insns.keys.sorted().map { "\($0)=\(egCRC32Insns[$0] ?? 0)" }.joined(separator: " ")
    }
}

struct Z8PatchBinSummary: Sendable, Equatable {
    var mode: String = ""
    var inputIdentity: String = "-"
    var outputIdentity: String = "-"
    var inputModuleName: String = "-"
    var outputModuleName: String = "-"
    var stubLength: Int = 0
    var stubCRC32Hex: String = "-"
    var egCRC16Hex: String = "-"
    var bodyCRC16Hex: String = "-"
    var keySource: String = ""
    var authSource: String = ""
    var manifestVerified: Bool = false
    var guardsOK: Bool = false
    var canaryOK: Bool = false
    var whitelistOK: Bool = false
    var untouchedModulesOK: Bool = false
    var unexpectedEGDiffs: Int = -1
    var outputEGState: String = "-"
}

struct Z8VerifyBinSummary: Sendable, Equatable {
    var packageBytes: Int = 0
    var outerSHA1OK: Bool = false
    var bodyCRC16OK: Bool = false
    var allModuleCRCsOK: Bool = false
    var whitelistOK: Bool = false
    var baselineCompared: Bool = false
    var untouchedModulesOK: Bool = false
    var untouchedModulesCount: Int = 0
    var unexpectedEGDiffs: Int = 0
    var egIdentity: String = "-"
    var egPublicVersion: String = "-"
    var egState: String = "-"
    var egHookWordHex: String = "-"
    var cave0NonZero: Int = 0
}

// MARK: - Tab 8 Lens & E->Z Adapter Telemetry Models

struct Z8LensTelemetrySummary: Sendable, Equatable {
    var schema: String = ""
    var capturedAt: String = ""
    var mountClassification: String = "-"
    var mountModeName: String = "-"
    var mountClassName: String = "-"
    var lensName: String = "-"
    var vendor: String = ""
    var lensID: String = "-"
    var subID: String = ""
    var fwVer: String = "-"
    var fNomMM: Double = 0
    var openF: Double? = nil
    var curF: Double? = nil
    var distMM: Int? = nil
    var lensFSMState: Int = 0
    var focusCmdsAllowed: Bool = false
    var lensFaultCode: Int = 0
    var encStrokeSteps: Int = 0
    var vrActive: Bool = false

    var liveEncPos: Int = 0
    var curDriveTarget: Int = 0
    var curDriveVel: Int = 0
    var synthStateName: String = "-"
    var focusModeName: String = "-"
    var afAreaName: String = "-"
    var olsTrackingActive: Bool = false
    var olsR2: Double? = nil
    var umPerStep: Double? = nil

    var pdafValidTotal: Int = 0
    var pdafHigh: Int = 0
    var pdafGood: Int = 0
    var pdafLow: Int = 0
    var pdafRej: Int = 0
    var pdafWinValid: Bool = false
    var pdafWinCol: Int = 0
    var pdafWinRow: Int = 0
    var pdafWinDefocusUM: Double? = nil
    var borderRejectRatio: Double = 0
    var centerRejectRatio: Double = 0

    var busQueuePending: Int = 0
    var busStallFlag: Bool = false
    var busIPCLastErr: Int = 0
    var busErrRingDepth: Int = 0

    var hotlineEnabled: Bool = false
    var hotlineOK: Bool = false
    var hotlineSeqContiguous: Bool = false
    var hotlineAlignErrMask: Int = 0

    var alerts: [String] = []

    var opticalDisplay: String {
        let fStr = fNomMM > 0 ? String(format: "%.1fmm", fNomMM) : "-"
        let apVal = curF ?? openF
        let apStr = apVal.map { String(format: "f/%.1f", $0) } ?? "-"
        let dStr: String
        if let mm = distMM {
            dStr = mm >= 1000 ? String(format: "%.2fm", Double(mm) / 1000.0) : "\(mm)mm"
        } else {
            dStr = "INF"
        }
        return "\(fStr) | \(apStr) | \(dStr)"
    }

    var focusEncDisplay: String {
        let tgt = curDriveTarget != 0 ? " -> \(curDriveTarget)" : ""
        let vel = curDriveVel != 0 ? " v=\(curDriveVel)" : ""
        return "enc=\(liveEncPos)\(tgt)\(vel)"
    }

    var pdafDisplay: String {
        let winStr: String
        if pdafWinValid {
            let defStr = pdafWinDefocusUM.map { String(format: "%+.1fum", $0) } ?? "-"
            winStr = "@(\(pdafWinCol),\(pdafWinRow)) \(defStr)"
        } else {
            winStr = "no-win"
        }
        return "\(pdafValidTotal)/493 valid | \(winStr)"
    }

    var afSynthDisplay: String {
        let r2Str = olsR2.map { String(format: "R2=%.2f", $0) } ?? "R2=-"
        let umStr = umPerStep.map { String(format: "%.2fum/st", $0) } ?? ""
        return [focusModeName, synthStateName, r2Str, umStr].filter { !$0.isEmpty && $0 != "-" }.joined(separator: " | ")
    }

    var busDisplay: String {
        let stall = busStallFlag ? "STALL" : "OK"
        return "FSM=\(lensFSMState) IPCerr=\(busIPCLastErr) Q=\(busQueuePending) Ring=\(busErrRingDepth) [\(stall)]"
    }

    var hotlineDisplay: String {
        let hl = hotlineOK ? "1kHz OK" : (hotlineEnabled ? "WARN mask=\(hotlineAlignErrMask)" : "OFF")
        return "\(hl) | Alerts:\(alerts.count)"
    }
}

// MARK: - Z8 Cool-Idle USB Transfer-Priority & 4-Zone Thermal Models

struct Z8USBPrioStatusSummary: Sendable, Equatable {
    var capturedAt: String = ""
    var mode: String = "unknown" // "transfer", "sensor-off", "shooting", "unknown"
    var sensorActive: Bool = false
    var nativePTP: Bool = false
    var hostLiveView: Int = 0
    var sysMode: Int = 0
    var appID: Int = 0
    var appSubState: Int = 0
    var usbConnected: Bool = false
    var uploadGate: Int = 0

    // 4-zone thermal telemetry
    var thermalValid: Bool = false
    var thermalSource: String = "none"
    var mainC: Double = 0
    var cmosC: Double = 0
    var wifiC: Double = 0
    var cfxC: Double = 0
    var maxC: Double = 0
    var bodyStillWarn: Int = 0
    var bodyVideoWarn: Int = 0
    var cfxStdWarn: Int = 0
    var cfxVidWarn: Int = 0
    var hotCardIcon: Bool = false

    // Companion power / battery telemetry
    var batteryValid: Bool = false
    var batteryPct: Int = 0
    var batteryMV: Int = 0
    var batteryTempC: Int = 0
    var pdActive: Bool = false
    var pdMV: Int = 0
    var pdMA: Int = 0

    // Optional transition metadata (when parsed from Z8USBPrioResult)
    var transitionMethod: String = ""
    var alreadyInMode: Bool = false
    var elapsedMs: Int = 0

    var maxWarnLevel: Int {
        max(max(bodyStillWarn, bodyVideoWarn), max(cfxStdWarn, cfxVidWarn))
    }

    /// Severity bucket: "unknown" | "normal" | "warm" (>=50 C) | "warn" (native warn >=1, hot card, or >=58 C)
    var thermalSeverity: String {
        guard thermalValid else { return "unknown" }
        if maxWarnLevel >= 1 || hotCardIcon || maxC >= 58.0 || cmosC >= 58.0 {
            return "warn"
        }
        if maxC >= 50.0 || cmosC >= 50.0 {
            return "warm"
        }
        return "normal"
    }

    var cmosDisplay: String {
        thermalValid ? String(format: "%.2f C", cmosC) : "--.- C"
    }

    var mainDisplay: String {
        thermalValid ? String(format: "%.2f C", mainC) : "--.- C"
    }

    var cfxDisplay: String {
        thermalValid ? String(format: "%.2f C", cfxC) : "--.- C"
    }

    var maxDisplay: String {
        thermalValid ? String(format: "%.2f C", maxC) : "--.- C"
    }

    var wifiPowerDisplay: String {
        var parts: [String] = []
        if thermalValid {
            parts.append(String(format: "%.1f C", wifiC))
        }
        if batteryValid {
            if pdActive && pdMV > 0 {
                parts.append(String(format: "%d%% PD %.1fV", batteryPct, Double(pdMV) / 1000.0))
            } else if pdActive {
                parts.append("\(batteryPct)% PD")
            } else {
                parts.append("\(batteryPct)%")
            }
        }
        return parts.isEmpty ? "-" : parts.joined(separator: " | ")
    }

    var headerBadgeText: String {
        let modeShort: String
        switch mode {
        case "transfer": modeShort = "COOL"
        case "sensor-off": modeShort = "OFF"
        case "shooting": modeShort = "SHOOT"
        default: modeShort = "TEMP"
        }
        guard thermalValid else { return modeShort }
        if maxWarnLevel >= 1 {
            return String(format: "WARN L%d %.1fC", maxWarnLevel, maxC)
        }
        if hotCardIcon {
            return String(format: "HOT CFX %.1fC", cfxC)
        }
        return String(format: "%@ %.1fC", modeShort, maxC)
    }

    var compactDetailLine: String {
        var parts: [String] = []
        parts.append("src=\(thermalSource)")
        if nativePTP {
            parts.append("sys_mode=\(sysMode) app_sub=\(appSubState)")
        }
        if thermalValid {
            parts.append("warn=\(bodyStillWarn)/\(bodyVideoWarn)/\(cfxStdWarn)/\(cfxVidWarn)\(hotCardIcon ? " HOT_CARD" : "")")
        }
        if batteryValid && batteryMV > 0 {
            var p = "batt=\(batteryPct)% (\(batteryMV)mV, \(batteryTempC)C)"
            if pdActive {
                p += " PD:\(pdMV)mV/\(pdMA)mA"
            }
            parts.append(p)
        }
        if !transitionMethod.isEmpty {
            parts.append("tx=\(transitionMethod) (\(elapsedMs)ms)")
        }
        return parts.joined(separator: " | ")
    }
}

// MARK: - Output Parsers

enum OutputParsers {

    /// Parses `nknopen probe devices` output, including VID/PID and IOKit owner (`free` vs `owner: ptpcamerad`).
    static func parseProbeDevices(_ text: String) -> [PTPDeviceEntry] {
        let lines = text.components(separatedBy: .newlines)
        var entries: [PTPDeviceEntry] = []
        var i = 0
        while i < lines.count {
            let trimmed = lines[i].trimmingCharacters(in: .whitespaces)
            if let parenRange = trimmed.range(of: ") "),
               let idx = Int(trimmed[..<parenRange.lowerBound]) {
                let name = String(trimmed[parenRange.upperBound...]).trimmingCharacters(in: .whitespaces)
                var id = ""
                if i + 1 < lines.count {
                    let nextRaw = lines[i + 1]
                    if nextRaw.hasPrefix("   ") || nextRaw.hasPrefix("\t") {
                        id = nextRaw.trimmingCharacters(in: .whitespaces)
                        i += 1
                    }
                }
                let vid = extractFirstMatch(pattern: #"VID[:_]([0-9A-Fa-f]{4})"#, in: name + " " + id)?.uppercased() ?? ""
                let pid = extractFirstMatch(pattern: #"PID[:_]([0-9A-Fa-f]{4})"#, in: name + " " + id)?.uppercased() ?? ""

                var ownerStatus = "unknown"
                var occupiedByPTP = false
                if let owner = extractFirstMatch(pattern: #"owner:\s*([^\)]+)"#, in: name) {
                    let cleanOwner = owner.trimmingCharacters(in: .whitespaces)
                    ownerStatus = "owner: \(cleanOwner)"
                    occupiedByPTP = cleanOwner.lowercased().contains("ptpcamerad")
                } else if name.lowercased().contains(", free)") || name.lowercased().contains("(free)") {
                    ownerStatus = "free"
                } else if id.lowercased().contains("vid_04b0") {
                    ownerStatus = "ready"
                }

                entries.append(PTPDeviceEntry(
                    index: idx,
                    name: name,
                    id: id,
                    vid: vid,
                    pid: pid,
                    ownerStatus: ownerStatus,
                    isOccupiedByPTPCamerad: occupiedByPTP
                ))
            }
            i += 1
        }
        return entries
    }

    /// Parses `nknopen probe summary` output into structured device fields.
    static func parseProbeSummary(_ text: String) -> PTPDeviceSummary {
        var summary = PTPDeviceSummary()
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("WPD DEVICE:") {
                if let v = extractQuotedValue(key: "model", in: line) { summary.model = v }
                if let v = extractQuotedValue(key: "fw", in: line) { summary.firmware = v }
                if let v = extractQuotedValue(key: "sn", in: line) { summary.serial = v }
                if let v = extractQuotedValue(key: "mfr", in: line) { summary.manufacturer = v }
                if let v = extractFirstMatch(pattern: #"battery=([0-9]+%)"#, in: line) { summary.battery = v }
            } else if line.hasPrefix("USB Speed") {
                let val = afterColon(line)
                if !val.isEmpty {
                    if val.hasPrefix("2") {
                        summary.usbSpeed = "USB 3.0 (2)"
                    } else if val.hasPrefix("1") {
                        summary.usbSpeed = "USB 2.0 (1)"
                    } else {
                        summary.usbSpeed = val
                    }
                }
            } else if line.hasPrefix("ICU Version") {
                let val = afterColon(line)
                if !val.isEmpty { summary.icuVersion = val }
            } else if line.hasPrefix("Shutter Total") {
                let val = afterColon(line)
                if !val.isEmpty { summary.shutterTotal = val }
            } else if line.hasPrefix("Temperatures") {
                let val = afterColon(line)
                if !val.isEmpty { summary.temperatures = val }
            }
        }
        return summary
    }

    /// Parses 60-byte hex dump returned by `raw --opcode 0x94ff --params 0xf04c,0,0x3c,0,0` into 5 x 12B read-only slots.
    static func parseErrorLogHexDump(_ text: String) -> [ErrorLogSlot] {
        var hexBytes: [UInt8] = []
        for rawLine in text.components(separatedBy: .newlines) {
            if let match = extractTwoGroups(pattern: #"^\s+([0-9a-fA-F]{8,16})\s{2,}([0-9a-fA-F]+)\s*$"#, in: rawLine) {
                let hexStr = match.1
                var idx = hexStr.startIndex
                while idx < hexStr.endIndex, let next = hexStr.index(idx, offsetBy: 2, limitedBy: hexStr.endIndex) {
                    if let byte = UInt8(hexStr[idx..<next], radix: 16) {
                        hexBytes.append(byte)
                    }
                    idx = next
                }
            }
        }
        guard hexBytes.count >= 12 else { return [] }
        let slotCount = min(5, hexBytes.count / 12)
        var slots: [ErrorLogSlot] = []
        for s in 0..<slotCount {
            let chunk = Array(hexBytes[(s * 12)..<((s + 1) * 12)])
            let rawHex = chunk.map { String(format: "%02x", $0) }.joined(separator: " ")
            let empty = chunk.allSatisfy { $0 == 0 } || chunk.allSatisfy { $0 == 0xff }
            let codeWord = UInt16(chunk[0]) | (UInt16(chunk[1]) << 8)
            let codeHex = empty ? "-" : String(format: "0x%04x", codeWord)
            slots.append(ErrorLogSlot(slotIndex: s + 1, rawHex: rawHex, isEmpty: empty, codeHex: codeHex))
        }
        return slots
    }

    /// Normalizes a macOS raw/block disk path to `/dev/diskN` suitable for `diskutil unmountDisk`.
    /// Refuses `/dev/disk0` (internal boot disk) and non-`/dev/diskN` paths for safety.
    static func diskutilUnmountTarget(for path: String) -> String? {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let numStr = extractFirstMatch(pattern: #"^/dev/r?disk([0-9]+)(?:s[0-9]+)?$"#, in: trimmed),
              let num = Int(numStr),
              num > 0 else {
            return nil
        }
        return "/dev/disk\(num)"
    }

    /// Converts `/dev/diskN` to `/dev/rdiskN` for raw sector access on macOS.
    static func rawDiskPath(for blockOrRawPath: String) -> String {
        let trimmed = blockOrRawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if let numStr = extractFirstMatch(pattern: #"^/dev/disk([0-9]+)$"#, in: trimmed) {
            return "/dev/rdisk\(numStr)"
        }
        return trimmed
    }

    /// Parses `nknopen sapp disks` 3-line structured output (cardprep-models contract):
    ///   0) /dev/rdisk4  [64.0 GiB (...), 512B/sec, USB, MBR]  SanDisk Extreme PRO
    ///      block=/dev/disk4  mounts=/Volumes/NKNREC  labels=NKNREC
    ///      advice: ...
    static func parseSappDisks(_ text: String) -> [RemovableDiskEntry] {
        var results: [RemovableDiskEntry] = []
        var seen = Set<String>()
        let lines = text.components(separatedBy: .newlines)
        var i = 0
        while i < lines.count {
            let trimmed = lines[i].trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty,
                  let parenRange = trimmed.range(of: ") "),
                  Int(trimmed[..<parenRange.lowerBound]) != nil,
                  let devMatch = extractFirstMatch(pattern: #"(/dev/r?disk[0-9]+)"#, in: trimmed) else {
                i += 1
                continue
            }

            let rawPath = rawDiskPath(for: devMatch)
            var blockPath = diskutilUnmountTarget(for: devMatch) ?? devMatch
            if seen.contains(rawPath) {
                i += 1
                continue
            }
            seen.insert(rawPath)

            let size = extractFirstMatch(pattern: #"([0-9]+(?:\.[0-9]+)?\s*(?:GiB|MiB|TiB|GB|MB|TB))"#, in: trimmed) ?? ""
            let fs = extractFirstMatch(pattern: #"\b(MBR\+FAT32|FAT32|exFAT|MBR|GPT|APFS)\b"#, in: trimmed) ?? ""
            var modelName = ""
            if let bracketEnd = trimmed.range(of: "]") {
                modelName = String(trimmed[bracketEnd.upperBound...]).trimmingCharacters(in: .whitespaces)
            }

            var mount = ""
            if let qm = extractFirstMatch(pattern: #"mounts="((?:\\.|[^"\\])+)""#, in: trimmed) {
                mount = unescapeQuotedField(qm)
            } else if let m = extractFirstMatch(pattern: #"(/Volumes/[^\s|,\)]+)"#, in: trimmed) {
                mount = m
            }
            var advice = ""

            // Consume indented continuation lines (`block=... mounts=...`, `advice: ...`)
            var j = i + 1
            while j < lines.count {
                let nextLine = lines[j].trimmingCharacters(in: .newlines)
                let nextTrim = nextLine.trimmingCharacters(in: .whitespaces)
                if nextTrim.isEmpty { break }
                if let pr = nextTrim.range(of: ") "), Int(nextTrim[..<pr.lowerBound]) != nil {
                    break
                }
                if nextTrim.hasPrefix("block=") || nextTrim.contains("mounts=") {
                    if let b = extractFirstMatch(pattern: #"block=(/dev/r?disk[0-9]+)"#, in: nextLine) {
                        blockPath = b
                    }
                    if let qm = extractFirstMatch(pattern: #"mounts="((?:\\.|[^"\\])+)""#, in: nextLine) {
                        mount = unescapeQuotedField(qm)
                    } else if let m = extractFirstMatch(pattern: #"mounts=(/Volumes/[^,\n]+?)(?=\s+labels=|$)"#, in: nextLine) {
                        mount = resolveExistingMountPath(m)
                    }
                } else if nextTrim.lowercased().hasPrefix("advice:") {
                    advice = afterColon(nextTrim)
                }
                j += 1
            }

            results.append(RemovableDiskEntry(
                devicePath: rawPath,
                blockPath: blockPath,
                sizeText: size,
                mountPath: mount,
                fsSummary: fs,
                modelName: modelName,
                advice: advice
            ))
            i = j
        }
        return results
    }

    /// Parses `/usr/sbin/diskutil list external` as a graceful fallback when `sapp disks` is unavailable.
    static func parseDiskutilExternal(_ text: String) -> [RemovableDiskEntry] {
        var entries: [RemovableDiskEntry] = []
        var currentBlock: String? = nil
        var currentSize = ""
        var currentScheme = ""
        var currentFS = ""
        var currentVolumeName = ""

        func flushCurrent() {
            guard let block = currentBlock else { return }
            let raw = rawDiskPath(for: block)
            let mount = currentVolumeName.isEmpty ? "" : resolveExistingMountPath("/Volumes/\(currentVolumeName)")
            let fsSummary = [currentScheme, currentFS].filter { !$0.isEmpty }.joined(separator: "/")
            entries.append(RemovableDiskEntry(
                devicePath: raw,
                blockPath: block,
                sizeText: currentSize,
                mountPath: mount,
                fsSummary: fsSummary,
                modelName: "",
                advice: ""
            ))
        }

        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("/dev/disk") {
                flushCurrent()
                currentBlock = extractFirstMatch(pattern: #"^(/dev/disk[0-9]+)"#, in: line)
                currentSize = ""
                currentScheme = ""
                currentFS = ""
                currentVolumeName = ""
                continue
            }
            guard currentBlock != nil else { continue }
            if line.hasPrefix("0:") {
                if line.contains("GUID_partition_scheme") {
                    currentScheme = "GPT"
                } else if line.contains("FDisk_partition_scheme") {
                    currentScheme = "MBR"
                }
                if let sz = extractFirstMatch(pattern: #"\*([0-9]+(?:\.[0-9]+)?\s*(?:GB|MB|TB|GiB|MiB))"#, in: line) {
                    currentSize = sz
                }
            } else if line.hasPrefix("1:") || line.hasPrefix("2:") {
                if let fs = extractFirstMatch(pattern: #"^[0-9]+:\s+([A-Za-z0-9_ ]+?)\s{2,}"#, in: line) {
                    let cleanFS = fs.trimmingCharacters(in: .whitespaces)
                    if cleanFS != "EFI" && currentFS.isEmpty {
                        currentFS = cleanFS
                    }
                }
                if currentVolumeName.isEmpty, !line.contains("EFI"),
                   let vol = extractFirstMatch(pattern: #"(?:DOS_FAT_32|Windows_FAT_32|Windows_NTFS|Microsoft Basic Data|ExFAT|Apple_HFS)\s+([^\*\d][^\n]*?)\s+[0-9]+(?:\.[0-9]+)?\s*(?:GB|MB|TB|KB)"#, in: line) {
                    let cleaned = vol.trimmingCharacters(in: .whitespaces)
                    if !cleaned.isEmpty {
                        currentVolumeName = cleaned
                    }
                }
            }
        }
        flushCurrent()
        return entries
    }

    /// Parses `nknopen sapp card-inspect <path>` output.
    static func parseCardInspect(_ text: String) -> CardInspectResult {
        var res = CardInspectResult()
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Disk:") {
                res.disk = afterColon(line)
            } else if line.hasPrefix("Size:") {
                res.sizeText = afterColon(line)
            } else if line.hasPrefix("TableType:") {
                res.tableType = afterColon(line)
            } else if line.hasPrefix("Filesystem:") {
                res.filesystem = afterColon(line)
            } else if line.hasPrefix("BootFWReady:") {
                let v = afterColon(line).lowercased()
                res.bootFWReady = (v == "true")
            } else if line.hasPrefix("- ") {
                res.issues.append(String(line.dropFirst(2)))
            }
        }
        return res
    }

    /// Parses `nknopen sapp ports` output into port path list.
    static func parseSappPorts(_ text: String) -> [String] {
        var ports: [String] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if let paren = line.range(of: ") "),
               Int(line[..<paren.lowerBound]) != nil {
                let candidate = String(line[paren.upperBound...]).trimmingCharacters(in: .whitespaces)
                if !candidate.isEmpty && !ports.contains(candidate) {
                    ports.append(candidate)
                }
            }
        }
        return ports
    }

    /// Parses `nknopen sapp hello` output.
    static func parseSappHello(_ text: String) -> SAPPHelloInfo {
        var info = SAPPHelloInfo()
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Model:") {
                info.model = afterColon(line)
            } else if line.hasPrefix("QualLevel:") {
                let raw = afterColon(line)
                info.qualRaw = raw
                if raw.hasPrefix("0") || raw.lowercased().contains("(sim)") {
                    info.qualLevel = .sim
                } else if raw.hasPrefix("1") || raw.lowercased().contains("(qemu)") {
                    info.qualLevel = .qemu
                } else if raw.hasPrefix("2") || raw.lowercased().contains("(hw)") {
                    info.qualLevel = .hw
                }
            } else if line.hasPrefix("BuildTag:") {
                info.buildTag = afterColon(line)
            } else if line.hasPrefix("Caps:") {
                info.caps = afterColon(line)
            } else if line.hasPrefix("NOR:") {
                info.norSummary = afterColon(line)
            } else if line.hasPrefix("NAND:") {
                info.nandSummary = afterColon(line)
            }
        }
        return info
    }

    /// Parses `nknopen sapp status` output.
    static func parseSappStatus(_ text: String) -> SAPPStatusInfo {
        var info = SAPPStatusInfo()
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("LastErr:") { info.lastErr = afterColon(line) }
            else if line.hasPrefix("BootCRC32:") { info.bootCRC32 = afterColon(line) }
            else if line.hasPrefix("NORErases:") { info.norErases = afterColon(line) }
            else if line.hasPrefix("NORPrograms:") { info.norPrograms = afterColon(line) }
            else if line.hasPrefix("CardReady:") { info.cardReady = afterColon(line) }
            else if line.hasPrefix("NANDReady:") { info.nandReady = afterColon(line) }
        }
        return info
    }

    /// Parses `nknopen sapp nand-info` output.
    static func parseSappNandInfo(_ text: String) -> SAPPNandInfo {
        var info = SAPPNandInfo()
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Mounted:") { info.mounted = afterColon(line) }
            else if line.hasPrefix("TotalBlocks:") { info.totalBlocks = afterColon(line) }
            else if line.hasPrefix("LogicalPages:") { info.logicalPages = afterColon(line) }
            else if line.hasPrefix("MappedPages:") { info.mappedPages = afterColon(line) }
            else if line.hasPrefix("SBSeq:") { info.sbSeq = afterColon(line) }
            else if line.hasPrefix("NISIMagic:") { info.nisiMagic = afterColon(line) }
        }
        return info
    }

    /// Parses `nknopen z8 region-read --json` output into `Z8RegionStatus`.
    static func parseZ8RegionStatusJSON(_ text: String) -> Z8RegionStatus? {
        guard let start = text.firstIndex(of: "{"),
              let end = text.lastIndex(of: "}"),
              start <= end else {
            return nil
        }
        let slice = String(text[start...end])
        guard let data = slice.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data, options: []),
              let dict = raw as? [String: Any] else {
            return nil
        }
        func parseHexU8(_ s: String?) -> UInt8? {
            guard var t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
            if t.lowercased().hasPrefix("0x") { t = String(t.dropFirst(2)) }
            return UInt8(t, radix: 16)
        }
        var st = Z8RegionStatus()
        st.destinationCode = parseHexU8(dict["destination_code"] as? String)
        if let s = dict["destination_short"] as? String, !s.isEmpty { st.destinationShort = s }
        if let s = dict["destination_name"] as? String, !s.isEmpty { st.destinationName = s }
        if let b = dict["public_switchable"] as? Bool { st.publicSwitchable = b }
        st.wirelessCode = parseHexU8(dict["wireless_code"] as? String)
        if let b = dict["wireless_valid"] as? Bool { st.wirelessValid = b }
        if let s = dict["wireless_profile"] as? String, !s.isEmpty { st.wirelessProfile = s }
        if let s = dict["raw_hex"] as? String { st.rawHex = s }
        return st
    }

    /// Parses `nknopen z8 cam status --json` output into `Z8CameraStatus`.
    /// Tolerates leading/trailing CLI status lines by locating the outermost JSON object.
    static func parseZ8CameraStatusJSON(_ text: String) -> Z8CameraStatus? {
        guard let start = text.firstIndex(of: "{"),
              let end = text.lastIndex(of: "}"),
              start <= end else {
            return nil
        }
        let slice = String(text[start...end])
        guard let data = slice.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data, options: []),
              let dict = raw as? [String: Any] else {
            return nil
        }

        func str(_ key: String) -> String {
            if let v = dict[key] as? String, !v.isEmpty { return v }
            return "-"
        }
        func intVal(_ key: String) -> Int {
            if let n = dict[key] as? NSNumber { return n.intValue }
            return 0
        }

        var st = Z8CameraStatus()
        st.capturedAt = (dict["captured_at"] as? String) ?? ""
        st.exposureMode = str("exposure_mode")
        st.shutter = str("shutter")
        st.aperture = str("aperture")
        st.iso = intVal("iso")
        st.expComp = str("exp_comp")
        st.wb = str("wb")
        st.metering = str("metering")
        st.releaseMode = str("release_mode")
        st.clFps = intVal("cl_fps")
        st.chFps = intVal("ch_fps")
        st.burstNumber = intVal("burst_number")
        st.compression = str("compression")
        st.rawCompression = str("raw_compression")
        st.focusMode = str("focus_mode")
        st.stillAfMode = str("still_af_mode")
        st.afArea = str("af_area")
        st.subjectDetect = str("subject_detect")
        st.stillVR = str("still_vr")
        st.lensVR = str("lens_vr")
        st.synchroVR = str("synchro_vr")
        st.focusPosition = intVal("focus_position")
        if let errs = dict["read_errors"] as? [String: Any] {
            st.readErrorCount = errs.count
        }
        return st
    }

    /// Parses JSON written by `nknopen z8 cam liveview --meta-json <file>`.
    static func parseZ8LiveViewMetaJSON(_ data: Data) -> Z8LiveViewMeta? {
        guard !data.isEmpty,
              let raw = try? JSONSerialization.jsonObject(with: data, options: []),
              let root = raw as? [String: Any] else {
            return nil
        }
        let hdr = (root["header"] as? [String: Any]) ?? root
        func intVal(_ key: String) -> Int {
            if let n = hdr[key] as? NSNumber { return n.intValue }
            return 0
        }
        var meta = Z8LiveViewMeta()
        meta.majorVersion = intVal("major_version")
        meta.minorVersion = intVal("minor_version")
        meta.wholeDisplayWidth = intVal("whole_display_width")
        meta.wholeDisplayHeight = intVal("whole_display_height")
        meta.jpegWidth = intVal("jpeg_width")
        meta.jpegHeight = intVal("jpeg_height")
        meta.jpegPayloadBytes = intVal("jpeg_payload_bytes")
        meta.afEnabled = intVal("af_enabled")
        meta.focusDriving = intVal("focus_driving")
        meta.focusJudgement = intVal("focus_judgement")
        meta.boxCount = intVal("box_count")
        meta.subjectStartIdx = intVal("subject_start_idx")
        meta.activePDAFPoints = intVal("active_pdaf_points")
        meta.thermalWarning = intVal("thermal_warning")

        if let rawBoxes = hdr["boxes"] as? [[String: Any]] {
            meta.boxes = rawBoxes.enumerated().map { idx, item in
                let bIdx = (item["index"] as? NSNumber)?.intValue ?? idx
                let w = (item["width"] as? NSNumber)?.intValue ?? 0
                let h = (item["height"] as? NSNumber)?.intValue ?? 0
                let cx = (item["center_x"] as? NSNumber)?.intValue ?? 0
                let cy = (item["center_y"] as? NSNumber)?.intValue ?? 0
                return Z8LiveViewBox(index: bIdx, width: w, height: h, centerX: cx, centerY: cy)
            }
        }
        return meta
    }

    private static func extractJSONObject(_ text: String) -> [String: Any]? {
        guard let start = text.firstIndex(of: "{"),
              let end = text.lastIndex(of: "}"),
              start <= end else {
            return nil
        }
        let slice = String(text[start...end])
        guard let data = slice.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data, options: []),
              let dict = raw as? [String: Any] else {
            return nil
        }
        return dict
    }

    /// Parses `nknopen z8 card-stage --json` or `z8 card-verify --json` output.
    static func parseZ8CardStageJSON(_ text: String) -> Z8CardStageSummary? {
        guard let dict = extractJSONObject(text),
              dict["mode"] is String,
              let summaryDict = dict["summary"] as? [String: Any] else {
            return nil
        }
        var out = Z8CardStageSummary()
        out.mode = (dict["mode"] as? String) ?? ""
        out.layout = (dict["layout"] as? String) ?? ""
        out.dest = (dict["dest"] as? String) ?? ""
        out.ok = (dict["ok"] as? Bool) ?? false
        out.dryRun = (dict["dry_run"] as? Bool) ?? false
        out.totalFiles = (summaryDict["total_files"] as? NSNumber)?.intValue ?? 0
        out.totalBytes = (summaryDict["total_bytes"] as? NSNumber)?.intValue ?? 0
        out.warningsCount = (summaryDict["warnings_count"] as? NSNumber)?.intValue ?? 0
        out.errorsCount = (summaryDict["errors_count"] as? NSNumber)?.intValue ?? 0
        out.slot5ViolationsCount = (summaryDict["slot5_violations_count"] as? NSNumber)?.intValue ?? 0
        if let catMap = summaryDict["category_counts"] as? [String: Any] {
            for (k, v) in catMap {
                if let n = v as? NSNumber {
                    out.categoryCounts[k] = n.intValue
                }
            }
        }
        if let rawFiles = dict["files"] as? [[String: Any]] {
            out.files = rawFiles.map { item in
                var entry = Z8CardFileEntry()
                entry.relPath = (item["rel_path"] as? String) ?? ""
                entry.category = (item["category"] as? String) ?? ""
                entry.kind = (item["kind"] as? String) ?? ""
                entry.size = (item["size"] as? NSNumber)?.intValue ?? 0
                entry.valid = (item["valid"] as? Bool) ?? false
                entry.crc32Hex = (item["crc32_hex"] as? String) ?? ""
                entry.displayName = (item["display_name"] as? String) ?? ""
                entry.slot5Blocked = (item["slot5_blocked"] as? Bool) ?? false
                if let meta = item["meta"] as? [String: Any] {
                    entry.extIDASCII = (meta["ext_id_ascii"] as? String) ?? ""
                    entry.versionStr = (meta["version_str"] as? String) ?? ""
                }
                return entry
            }
        }
        return out
    }

    /// Parses `nknopen z8 inspect-bin --json` output into `Z8BinInspectSummary`.
    static func parseZ8BinInspectJSON(_ text: String) -> Z8BinInspectSummary? {
        guard let dict = extractJSONObject(text),
              let eg = dict["eg"] as? [String: Any] else {
            return nil
        }
        var out = Z8BinInspectSummary()
        out.path = (dict["path"] as? String) ?? ""
        out.packageBytes = (dict["package_bytes"] as? NSNumber)?.intValue ?? 0
        out.packageSHA256 = (dict["package_sha256"] as? String) ?? ""
        out.keySource = (dict["key_source"] as? String) ?? ""
        out.authSource = (dict["auth_source"] as? String) ?? ""
        out.outerSHA1OK = (dict["outer_sha1_ok"] as? Bool) ?? false
        out.bodyCRC16Hex = (dict["body_crc16_hex"] as? String) ?? "-"
        out.bodyCRC16OK = (dict["body_crc16_ok"] as? Bool) ?? false
        out.allModuleCRCsOK = (dict["all_module_crcs_ok"] as? Bool) ?? false
        out.whitelistOK = (dict["whitelist_ok"] as? Bool) ?? false
        out.moduleCount = (dict["module_count"] as? NSNumber)?.intValue ?? 0

        if let mods = dict["modules"] as? [[String: Any]] {
            out.modules = mods.map { m in
                Z8BinModuleSummary(
                    index: (m["index"] as? NSNumber)?.intValue ?? 0,
                    name: (m["name"] as? String) ?? "",
                    offset: (m["offset"] as? NSNumber)?.intValue ?? 0,
                    length: (m["length"] as? NSNumber)?.intValue ?? 0,
                    crc16Hex: (m["crc16_hex"] as? String) ?? "",
                    crc16OK: (m["crc16_ok"] as? Bool) ?? false,
                    sha256: (m["sha256"] as? String) ?? "",
                    whitelistOK: (m["whitelist_ok"] as? Bool) ?? false,
                    isEG: (m["is_eg"] as? Bool) ?? false
                )
            }
        }

        out.egModuleName = (eg["module_name"] as? String) ?? "-"
        out.egRuntimeIdentity = (eg["runtime_identity"] as? String) ?? "-"
        out.egPublicVersion = (eg["public_version"] as? String) ?? "-"
        out.egState = (eg["state"] as? String) ?? "-"
        out.egHookWordHex = (eg["hook_word_hex"] as? String) ?? "-"
        out.egGuardPrevOK = (eg["guard_prev_ok"] as? Bool) ?? false
        out.egGuardNextOK = (eg["guard_next_ok"] as? Bool) ?? false
        out.egCanaryChecked = (eg["canary_checked"] as? Bool) ?? false
        out.egCanaryOK = (eg["canary_ok"] as? Bool) ?? false
        out.egCave0UsedBytes = (eg["cave0_used_bytes"] as? NSNumber)?.intValue ?? 0
        out.egCave0NonZero = (eg["cave0_nonzero_bytes"] as? NSNumber)?.intValue ?? 0
        out.egCave0CRC32Hex = (eg["cave0_crc32_hex"] as? String) ?? "-"
        out.egManifestChecked = (eg["manifest_checked"] as? Bool) ?? false
        out.egManifestOK = (eg["manifest_ok"] as? Bool) ?? false
        out.canonicalEGSHA256 = (eg["canonical_eg_sha256"] as? String) ?? ""
        if let insns = eg["cave0_crc32_insns"] as? [String: Any] {
            for (k, v) in insns {
                if let n = v as? NSNumber {
                    out.egCRC32Insns[k] = n.intValue
                }
            }
        }
        return out
    }

    /// Parses `nknopen z8 patch-bin --json` (patch / upgrade / revert) output.
    static func parseZ8PatchBinJSON(_ text: String) -> Z8PatchBinSummary? {
        guard let dict = extractJSONObject(text),
              let mode = dict["mode"] as? String, !mode.isEmpty else {
            return nil
        }
        var out = Z8PatchBinSummary()
        out.mode = mode
        out.inputIdentity = (dict["input_identity"] as? String) ?? "-"
        out.outputIdentity = (dict["output_identity"] as? String) ?? "-"
        out.inputModuleName = (dict["input_module_name"] as? String) ?? "-"
        out.outputModuleName = (dict["output_module_name"] as? String) ?? "-"
        out.stubLength = (dict["stub_length"] as? NSNumber)?.intValue ?? 0
        out.stubCRC32Hex = (dict["stub_crc32_hex"] as? String) ?? "-"
        out.egCRC16Hex = (dict["eg_crc16_hex"] as? String) ?? "-"
        out.bodyCRC16Hex = (dict["body_crc16_hex"] as? String) ?? "-"
        out.keySource = (dict["key_source"] as? String) ?? ""
        out.authSource = (dict["auth_source"] as? String) ?? ""
        out.manifestVerified = (dict["manifest_verified"] as? Bool) ?? false
        out.guardsOK = (dict["guards_ok"] as? Bool) ?? false
        out.canaryOK = (dict["canary_ok"] as? Bool) ?? false
        if let verify = dict["verify"] as? [String: Any] {
            out.whitelistOK = (verify["whitelist_ok"] as? Bool) ?? false
            out.untouchedModulesOK = (verify["untouched_modules_ok"] as? Bool) ?? false
            out.unexpectedEGDiffs = (verify["unexpected_eg_diffs"] as? NSNumber)?.intValue ?? -1
            if let eg = verify["eg"] as? [String: Any] {
                out.outputEGState = (eg["state"] as? String) ?? "-"
            }
        }
        return out
    }

    /// Parses `nknopen z8 patch-bin --verify <path> --json` output.
    static func parseZ8VerifyBinJSON(_ text: String) -> Z8VerifyBinSummary? {
        guard let dict = extractJSONObject(text),
              let eg = dict["eg"] as? [String: Any],
              dict["mode"] == nil else {
            return nil
        }
        var out = Z8VerifyBinSummary()
        out.packageBytes = (dict["package_bytes"] as? NSNumber)?.intValue ?? 0
        out.outerSHA1OK = (dict["outer_sha1_ok"] as? Bool) ?? false
        out.bodyCRC16OK = (dict["body_crc16_ok"] as? Bool) ?? false
        out.allModuleCRCsOK = (dict["all_module_crcs_ok"] as? Bool) ?? false
        out.whitelistOK = (dict["whitelist_ok"] as? Bool) ?? false
        out.baselineCompared = (dict["baseline_compared"] as? Bool) ?? false
        out.untouchedModulesOK = (dict["untouched_modules_ok"] as? Bool) ?? false
        if let untouched = dict["untouched_modules"] as? [String] {
            out.untouchedModulesCount = untouched.count
        }
        out.unexpectedEGDiffs = (dict["unexpected_eg_diffs"] as? NSNumber)?.intValue ?? 0
        out.egIdentity = (eg["runtime_identity"] as? String) ?? "-"
        out.egPublicVersion = (eg["public_version"] as? String) ?? "-"
        out.egState = (eg["state"] as? String) ?? "-"
        out.egHookWordHex = (eg["hook_word_hex"] as? String) ?? "-"
        out.cave0NonZero = (eg["cave0_nonzero_bytes"] as? NSNumber)?.intValue ?? 0
        return out
    }

    /// Parses `nknopen z8 lens telemetry --json`, `z8 lens info --json`, `z8 lens adapter --json`,
    /// or `z8 lens pdaf --json` into `Z8LensTelemetrySummary`.
    static func parseZ8LensTelemetryJSON(_ text: String) -> Z8LensTelemetrySummary? {
        guard let dict = extractJSONObject(text) else { return nil }
        let hasLens = dict["lens"] is [String: Any]
        let hasPDAF = dict["pdaf"] is [String: Any]
        guard hasLens || hasPDAF else { return nil }

        var out = Z8LensTelemetrySummary()
        out.schema = (dict["schema"] as? String) ?? ""
        out.capturedAt = (dict["captured_at"] as? String) ?? ""

        if let lens = dict["lens"] as? [String: Any] {
            out.mountClassification = (lens["mount_classification"] as? String) ?? "-"
            out.mountModeName = (lens["mount_mode_name"] as? String) ?? "-"
            out.mountClassName = (lens["mount_class_name"] as? String) ?? "-"
            let lname = (lens["lens_name"] as? String) ?? ""
            out.lensName = lname.isEmpty ? "-" : lname
            out.vendor = (lens["vendor"] as? String) ?? ""
            out.lensID = (lens["lens_id"] as? String) ?? "-"
            out.subID = (lens["sub_id"] as? String) ?? ""
            out.fwVer = (lens["fw_ver"] as? String) ?? "-"
            out.fNomMM = (lens["f_nom_mm"] as? NSNumber)?.doubleValue ?? 0
            out.openF = (lens["open_f"] as? NSNumber)?.doubleValue
            out.curF = (lens["cur_f"] as? NSNumber)?.doubleValue
            out.distMM = (lens["dist_mm"] as? NSNumber)?.intValue
            out.lensFSMState = (lens["lens_fsm_state"] as? NSNumber)?.intValue ?? 0
            out.focusCmdsAllowed = (lens["focus_cmds_allowed"] as? Bool) ?? false
            out.lensFaultCode = (lens["lens_fault_code"] as? NSNumber)?.intValue ?? 0
            out.encStrokeSteps = (lens["enc_stroke_steps"] as? NSNumber)?.intValue ?? 0
            out.vrActive = (lens["vr_active"] as? Bool) ?? false
        }

        if let enc = dict["live_enc_pos"] as? NSNumber {
            out.liveEncPos = enc.intValue
        }
        if let hOK = dict["hotline_ok"] as? Bool {
            out.hotlineOK = hOK
            out.hotlineEnabled = hOK
        }

        if let motor = dict["motor_cmd"] as? [String: Any] {
            out.liveEncPos = (motor["live_enc_pos"] as? NSNumber)?.intValue ?? out.liveEncPos
        }

        if let af = dict["af_servo"] as? [String: Any] {
            out.focusModeName = (af["focus_mode_name"] as? String) ?? "-"
            out.afAreaName = (af["af_area_name"] as? String) ?? "-"
            out.curDriveTarget = (af["cur_drive_target"] as? NSNumber)?.intValue ?? 0
            out.curDriveVel = (af["cur_drive_vel"] as? NSNumber)?.intValue ?? 0
            out.synthStateName = (af["synth_state_name"] as? String) ?? "-"
            out.olsTrackingActive = (af["ols_tracking_active"] as? Bool) ?? false
            out.olsR2 = (af["ols_r2"] as? NSNumber)?.doubleValue
            out.umPerStep = (af["um_per_step"] as? NSNumber)?.doubleValue
        }

        if let pdaf = dict["pdaf"] as? [String: Any] {
            out.pdafValidTotal = (pdaf["valid_total"] as? NSNumber)?.intValue ?? 0
            out.borderRejectRatio = (pdaf["border_reject_ratio"] as? NSNumber)?.doubleValue ?? 0
            out.centerRejectRatio = (pdaf["center_reject_ratio"] as? NSNumber)?.doubleValue ?? 0
            if let counts = pdaf["counts"] as? [String: Any] {
                out.pdafHigh = (counts["valid_high"] as? NSNumber)?.intValue ?? 0
                out.pdafGood = (counts["valid_good"] as? NSNumber)?.intValue ?? 0
                out.pdafLow = (counts["low_conf"] as? NSNumber)?.intValue ?? 0
                out.pdafRej = (counts["measured_rejected"] as? NSNumber)?.intValue ?? 0
            }
            if let win = pdaf["winning_cell"] as? [String: Any] {
                out.pdafWinValid = (win["valid"] as? Bool) ?? false
                out.pdafWinCol = (win["col"] as? NSNumber)?.intValue ?? 0
                out.pdafWinRow = (win["row"] as? NSNumber)?.intValue ?? 0
                out.pdafWinDefocusUM = (win["defocus_um"] as? NSNumber)?.doubleValue
            }
        }

        if let bus = dict["bus"] as? [String: Any] {
            out.busQueuePending = (bus["queue_pending"] as? NSNumber)?.intValue ?? 0
            out.busStallFlag = (bus["queue_stall_flag"] as? Bool) ?? false
            out.busIPCLastErr = (bus["ipc_last_err"] as? NSNumber)?.intValue ?? 0
            out.busErrRingDepth = (bus["err_ring_depth"] as? NSNumber)?.intValue ?? 0
        }

        if let hl = dict["hotline"] as? [String: Any] {
            out.hotlineEnabled = (hl["enabled"] as? Bool) ?? false
            out.hotlineSeqContiguous = (hl["seq_contiguous"] as? Bool) ?? false
            out.hotlineAlignErrMask = (hl["align_err_mask"] as? NSNumber)?.intValue ?? 0
            out.hotlineOK = out.hotlineEnabled && out.hotlineSeqContiguous && out.hotlineAlignErrMask == 0
        }

        if let alerts = dict["alerts"] as? [String] {
            out.alerts = alerts
        }
        return out
    }

    /// Parses JSON output from `nknopen z8 usb-prio {status|transfer|shooting} --json`.
    /// Accepts both a direct `Z8USBPrioStatus` object (`status --json`) and a `Z8USBPrioResult`
    /// wrapper (`transfer --json` / `shooting --json`, preferring `after` or falling back to `before`
    /// on thermal-ceiling refusals).
    static func parseZ8USBPrioJSON(_ text: String) -> Z8USBPrioStatusSummary? {
        guard let root = extractJSONObject(text) else { return nil }
        let statusDict: [String: Any]
        var transitionMethod = ""
        var alreadyInMode = false
        var elapsedMs = 0

        if let after = root["after"] as? [String: Any] {
            statusDict = after
            transitionMethod = (root["method"] as? String) ?? ""
            alreadyInMode = (root["already_in_mode"] as? Bool) ?? false
            elapsedMs = (root["elapsed_ms"] as? NSNumber)?.intValue ?? 0
        } else if let before = root["before"] as? [String: Any] {
            statusDict = before
            transitionMethod = (root["method"] as? String) ?? ""
            alreadyInMode = (root["already_in_mode"] as? Bool) ?? false
            elapsedMs = (root["elapsed_ms"] as? NSNumber)?.intValue ?? 0
        } else if root["mode"] is String || root["thermal"] is [String: Any] {
            statusDict = root
        } else {
            return nil
        }

        guard statusDict["mode"] is String || statusDict["thermal"] is [String: Any] else {
            return nil
        }

        var out = Z8USBPrioStatusSummary()
        out.capturedAt = (statusDict["captured_at"] as? String) ?? ""
        out.mode = (statusDict["mode"] as? String) ?? "unknown"
        out.sensorActive = (statusDict["sensor_active"] as? Bool) ?? false
        out.nativePTP = (statusDict["native_ptp"] as? Bool) ?? false
        out.hostLiveView = (statusDict["host_liveview"] as? NSNumber)?.intValue ?? 0
        out.sysMode = (statusDict["sys_mode"] as? NSNumber)?.intValue ?? 0
        out.appID = (statusDict["app_id"] as? NSNumber)?.intValue ?? 0
        out.appSubState = (statusDict["app_substate"] as? NSNumber)?.intValue ?? 0
        out.usbConnected = (statusDict["usb_connected"] as? Bool) ?? false
        out.uploadGate = (statusDict["upload_gate"] as? NSNumber)?.intValue ?? 0
        out.transitionMethod = transitionMethod
        out.alreadyInMode = alreadyInMode
        out.elapsedMs = elapsedMs

        if let th = statusDict["thermal"] as? [String: Any] {
            out.thermalValid = (th["valid"] as? Bool) ?? false
            out.thermalSource = (th["source"] as? String) ?? "none"
            out.mainC = (th["main_c"] as? NSNumber)?.doubleValue ?? 0
            out.cmosC = (th["cmos_c"] as? NSNumber)?.doubleValue ?? 0
            out.wifiC = (th["wifi_c"] as? NSNumber)?.doubleValue ?? 0
            out.cfxC = (th["cfx_c"] as? NSNumber)?.doubleValue ?? 0
            out.maxC = (th["max_c"] as? NSNumber)?.doubleValue ?? 0
            out.bodyStillWarn = (th["body_still_warn"] as? NSNumber)?.intValue ?? 0
            out.bodyVideoWarn = (th["body_video_warn"] as? NSNumber)?.intValue ?? 0
            out.cfxStdWarn = (th["cfx_std_warn"] as? NSNumber)?.intValue ?? 0
            out.cfxVidWarn = (th["cfx_vid_warn"] as? NSNumber)?.intValue ?? 0
            out.hotCardIcon = (th["hot_card_icon"] as? Bool) ?? false
            out.batteryValid = (th["battery_valid"] as? Bool) ?? false
            out.batteryPct = (th["battery_pct"] as? NSNumber)?.intValue ?? 0
            out.batteryMV = (th["battery_mv"] as? NSNumber)?.intValue ?? 0
            out.batteryTempC = (th["battery_temp_c"] as? NSNumber)?.intValue ?? 0
            out.pdActive = (th["pd_active"] as? Bool) ?? false
            out.pdMV = (th["pd_mv"] as? NSNumber)?.intValue ?? 0
            out.pdMA = (th["pd_ma"] as? NSNumber)?.intValue ?? 0
        }
        return out
    }

    /// Returns true if a string contains any color emoji / pictograph scalar (forbidden in UI).
    static func containsColorEmoji(_ text: String) -> Bool {
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if (0x1F300...0x1FAFF).contains(v)
                || (0x2600...0x27BF).contains(v)
                || v == 0xFE0F
                || v == 0x200D {
                return true
            }
        }
        return false
    }

    /// Resolves a mount directory path while preserving trailing spaces on camera-formatted
    /// volumes (e.g. "/Volumes/NIKON Z 8  " when given "/Volumes/NIKON Z 8").
    static func resolveExistingMountPath(_ candidate: String) -> String {
        let cleaned = candidate.trimmingCharacters(in: .newlines)
        guard !cleaned.isEmpty else { return "" }
        let fm = FileManager.default
        if fm.fileExists(atPath: cleaned) {
            return cleaned
        }
        var noTrailingSlash = cleaned
        while noTrailingSlash.count > 1 && noTrailingSlash.hasSuffix("/") {
            noTrailingSlash.removeLast()
        }
        let ns = noTrailingSlash as NSString
        let parent = ns.deletingLastPathComponent
        let base = ns.lastPathComponent
        let want = trimTrailingASCIIWhitespace(base)
        guard !parent.isEmpty, !want.isEmpty,
              let entries = try? fm.contentsOfDirectory(atPath: parent) else {
            return cleaned
        }
        let exact = entries.filter { trimTrailingASCIIWhitespace($0) == want }
        if exact.count == 1 {
            return (parent as NSString).appendingPathComponent(exact[0])
        }
        if exact.isEmpty {
            let folded = entries.filter { trimTrailingASCIIWhitespace($0).caseInsensitiveCompare(want) == .orderedSame }
            if folded.count == 1 {
                return (parent as NSString).appendingPathComponent(folded[0])
            }
        }
        return cleaned
    }

    private static func trimTrailingASCIIWhitespace(_ s: String) -> String {
        var out = s
        while let last = out.last, last == " " || last == "\t" {
            out.removeLast()
        }
        return out
    }

    private static func unescapeQuotedField(_ s: String) -> String {
        var out = ""
        var i = s.startIndex
        while i < s.endIndex {
            let ch = s[i]
            if ch == "\\" {
                let next = s.index(after: i)
                if next < s.endIndex {
                    let esc = s[next]
                    switch esc {
                    case "\"": out.append("\"")
                    case "\\": out.append("\\")
                    case "t": out.append("\t")
                    case "n": out.append("\n")
                    default: out.append(esc)
                    }
                    i = s.index(after: next)
                    continue
                }
            }
            out.append(ch)
            i = s.index(after: i)
        }
        return out
    }

    // MARK: - Private Helpers

    private static func afterColon(_ line: String) -> String {
        guard let idx = line.firstIndex(of: ":") else { return "" }
        return String(line[line.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
    }

    private static func extractQuotedValue(key: String, in text: String) -> String? {
        return extractFirstMatch(pattern: "\(key)=\"([^\"]*)\"", in: text)
    }

    private static func extractFirstMatch(pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
        let ns = text as NSString
        let range = NSRange(location: 0, length: ns.length)
        guard let match = regex.firstMatch(in: text, options: [], range: range), match.numberOfRanges >= 2 else {
            return nil
        }
        let r = match.range(at: 1)
        guard r.location != NSNotFound else { return nil }
        return ns.substring(with: r)
    }

    private static func extractTwoGroups(pattern: String, in text: String) -> (String, String)? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
        let ns = text as NSString
        let range = NSRange(location: 0, length: ns.length)
        guard let match = regex.firstMatch(in: text, options: [], range: range), match.numberOfRanges >= 3 else {
            return nil
        }
        let r1 = match.range(at: 1)
        let r2 = match.range(at: 2)
        guard r1.location != NSNotFound, r2.location != NSNotFound else { return nil }
        return (ns.substring(with: r1), ns.substring(with: r2))
    }
}
