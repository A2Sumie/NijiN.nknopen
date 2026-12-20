// SPDX-License-Identifier: Apache-2.0
// TabPTPViewController.swift — Tab 1: Zero-Scan Direct USB-PTP / PTP-IP / Sim.
// Flat, high-signal AppKit layout with zero redundant prose or duplicate log views.

import AppKit
import Foundation

@MainActor
private final class ThermalReadoutBar: NSView {
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.cornerRadius = 6
        layer?.borderWidth = 1
        refreshColors()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        refreshColors()
    }

    private func refreshColors() {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
            layer?.borderColor = NSColor.separatorColor.cgColor
        }
    }
}

@MainActor
final class TabPTPViewController: NSViewController, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false

    private let lblTransport = UIFactory.label("Transport", width: 82, secondary: true)
    private let transportPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let ptpipField = UIFactory.textField(placeholder: "192.168.1.1:15740", initial: "192.168.1.1:15740", width: 170)

    private var btnDetect: NSButton!
    private var btnSummary: NSButton!
    private var btnCopyPkill: NSButton!
    private var btnRunPkill: NSButton!
    private let deviceBadge = UIFactory.badgeLabel("IDLE", color: .secondaryLabelColor)
    private let deviceLine = UIFactory.monoValueLabel("-")

    // Live summary grid
    private let lblModel = UIFactory.label("Model", secondary: true)
    private let lblFirmware = UIFactory.label("Firmware", secondary: true)
    private let lblSerial = UIFactory.label("Serial", secondary: true)
    private let lblBattery = UIFactory.label("Battery", secondary: true)
    private let lblShutter = UIFactory.label("Shutter (RO)", secondary: true)
    private let lblUSBSpeed = UIFactory.label("USB Speed", secondary: true)
    private let lblICUVersion = UIFactory.label("ICU Version", secondary: true)
    private let lblTemp = UIFactory.label("Temp (C)", secondary: true)

    private let valModel = UIFactory.monoValueLabel("-")
    private let valFirmware = UIFactory.monoValueLabel("-")
    private let valSerial = UIFactory.monoValueLabel("-")
    private let valBattery = UIFactory.monoValueLabel("-")
    private let valShutter = UIFactory.monoValueLabel("-")
    private let valUSBSpeed = UIFactory.monoValueLabel("-")
    private let valICUVersion = UIFactory.monoValueLabel("-")
    private let valTemp = UIFactory.monoValueLabel("-")

    // Calibration + Memory Backup
    private let lblCalDir = UIFactory.label("Backup Folder", width: 88, secondary: true)
    private let calDirField = UIFactory.textField(placeholder: "~/Documents/nknopen-ptp-backup")
    private let fullBackupScopePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private var btnCalBrowse: NSButton!
    private var btnFullBackup: NSButton!
    private var btnCalBackup: NSButton!
    private var btnCalFinder: NSButton!
    private let fullBackupScopes: [(id: String, key: String, fallback: String)] = [
        ("full-ram", "gui.ptp.scope_full_ram", "Cal + Full RAM (~260 MiB)"),
        ("bss", "gui.ptp.scope_bss", "Cal + BSS (~47 MiB)"),
        ("core", "gui.ptp.scope_core", "Cal + Core (~15 MiB)")
    ]

    // Maintenance (Error log RO, Time Sync, Menu Reset)
    private var btnErrorLog: NSButton!
    private var btnSyncClock: NSButton!
    private let lblReset = UIFactory.label("Reset", width: 88, secondary: true)
    private let resetPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let z8MaskField = UIFactory.textField(placeholder: "0x0001", initial: "0x0001", width: 86)
    private var btnMenuReset: NSButton!

    // Z8 Cool-Idle USB Transfer-Priority & Live 4-Zone Thermal Readout
    private var lastUSBPrio: Z8USBPrioStatusSummary?
    private let lblUSBPrio = UIFactory.label("USB Cooling", width: 88, secondary: true)
    private var btnUSBPrioStatus: NSButton!
    private var btnUSBPrioTransfer: NSButton!
    private var btnUSBPrioShooting: NSButton!
    private let usbPrioModeBadge = UIFactory.badgeLabel("MODE: --", color: .secondaryLabelColor)
    private let usbPrioWarnBadge = UIFactory.badgeLabel("TEMP: --", color: .secondaryLabelColor)

    private let capCMOS = TabPTPViewController.makeThermalCaption("CMOS")
    private let capMain = TabPTPViewController.makeThermalCaption("Main")
    private let capCFX = TabPTPViewController.makeThermalCaption("CFX")
    private let capMax = TabPTPViewController.makeThermalCaption("Max")
    private let capPower = TabPTPViewController.makeThermalCaption("WiFi / Power")

    private let valCMOS = TabPTPViewController.makeThermalValue("--.- C")
    private let valMain = TabPTPViewController.makeThermalValue("--.- C")
    private let valCFX = TabPTPViewController.makeThermalValue("--.- C")
    private let valMax = TabPTPViewController.makeThermalValue("--.- C")
    private let valPower = TabPTPViewController.makeThermalValue("-")

    private let usbPrioDetailLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()

    private static func makeThermalCaption(_ text: String) -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.systemFont(ofSize: 10.5, weight: .medium)
        tf.textColor = .secondaryLabelColor
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    private static func makeThermalValue(_ text: String) -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.monospacedSystemFont(ofSize: 12.5, weight: .semibold)
        tf.textColor = .labelColor
        tf.isSelectable = true
        tf.lineBreakMode = .byTruncatingMiddle
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    private func makeThermalCell(caption: NSTextField, value: NSTextField) -> NSStackView {
        let col = NSStackView(views: [caption, value])
        col.orientation = .vertical
        col.alignment = .leading
        col.spacing = 2
        col.translatesAutoresizingMaskIntoConstraints = false
        col.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return col
    }

    init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func loadView() {
        let (scroll, root) = UIFactory.scrollableTabContent()
        self.view = scroll

        calDirField.stringValue = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Documents/nknopen-ptp-backup").path

        // Connection row
        transportPopup.target = self
        transportPopup.action = #selector(onTransportChanged)
        transportPopup.translatesAutoresizingMaskIntoConstraints = false

        btnDetect = UIFactory.button("Detect", target: self, action: #selector(onDetectDevices), primary: true)
        btnSummary = UIFactory.button("Summary", target: self, action: #selector(onReadSummary))
        btnCopyPkill = UIFactory.button("Copy pkill", target: self, action: #selector(onCopyPkill))
        btnRunPkill = UIFactory.button("Kill ptpcamerad", target: self, action: #selector(onRunPkill))

        let rowConn = UIFactory.rowStack()
        rowConn.addArrangedSubview(lblTransport)
        rowConn.addArrangedSubview(transportPopup)
        rowConn.addArrangedSubview(ptpipField)
        rowConn.addArrangedSubview(btnDetect)
        rowConn.addArrangedSubview(btnSummary)
        root.addArrangedSubview(rowConn)

        let rowDev = UIFactory.rowStack()
        rowDev.addArrangedSubview(deviceBadge)
        rowDev.addArrangedSubview(deviceLine)
        rowDev.addArrangedSubview(btnCopyPkill)
        rowDev.addArrangedSubview(btnRunPkill)
        root.addArrangedSubview(rowDev)

        // Compact 2-column summary table
        let grid = NSGridView(views: [
            [lblModel, valModel, lblFirmware, valFirmware],
            [lblSerial, valSerial, lblBattery, valBattery],
            [lblShutter, valShutter, lblUSBSpeed, valUSBSpeed],
            [lblICUVersion, valICUVersion, lblTemp, valTemp]
        ])
        grid.rowSpacing = 5
        grid.columnSpacing = 12
        grid.column(at: 0).width = 88
        grid.column(at: 1).width = 230
        grid.column(at: 2).width = 88
        grid.translatesAutoresizingMaskIntoConstraints = false
        root.addArrangedSubview(grid)

        UIFactory.addDivider(to: root)

        // Calibration + Memory Full Backup
        btnCalBrowse = UIFactory.button("Browse", target: self, action: #selector(onPickCalDir))
        btnFullBackup = UIFactory.button("One-Click Full Backup (Cal+Mem)", target: self, action: #selector(onFullPTPBackup), primary: true)
        btnCalBackup = UIFactory.button("Backup Cal", target: self, action: #selector(onBackupCalAreas))
        btnCalFinder = UIFactory.button("Reveal", target: self, action: #selector(onRevealCalDir))

        fullBackupScopePopup.translatesAutoresizingMaskIntoConstraints = false
        for sc in fullBackupScopes {
            fullBackupScopePopup.addItem(withTitle: sc.fallback)
        }
        fullBackupScopePopup.selectItem(at: 0)

        let rowCal1 = UIFactory.rowStack()
        rowCal1.addArrangedSubview(lblCalDir)
        calDirField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true
        rowCal1.addArrangedSubview(calDirField)
        rowCal1.addArrangedSubview(btnCalBrowse)
        rowCal1.addArrangedSubview(btnCalFinder)
        root.addArrangedSubview(rowCal1)

        let rowCal2 = UIFactory.rowStack()
        rowCal2.addArrangedSubview(UIFactory.label("", width: 88, secondary: true))
        rowCal2.addArrangedSubview(fullBackupScopePopup)
        rowCal2.addArrangedSubview(btnFullBackup)
        rowCal2.addArrangedSubview(btnCalBackup)
        root.addArrangedSubview(rowCal2)

        UIFactory.addDivider(to: root)

        // Error Log (RO) + Time Sync + Menu Reset
        btnErrorLog = UIFactory.button("Error Log", target: self, action: #selector(onReadErrorLog))
        btnSyncClock = UIFactory.button("Sync Time", target: self, action: #selector(onSyncTime))
        btnMenuReset = UIFactory.button("Reset Menu", target: self, action: #selector(onMenuReset), destructive: true)

        resetPopup.target = self
        resetPopup.action = #selector(onResetOptionChanged)
        resetPopup.translatesAutoresizingMaskIntoConstraints = false

        let rowMaint = UIFactory.rowStack()
        rowMaint.addArrangedSubview(lblReset)
        rowMaint.addArrangedSubview(resetPopup)
        rowMaint.addArrangedSubview(z8MaskField)
        rowMaint.addArrangedSubview(btnMenuReset)
        rowMaint.addArrangedSubview(btnErrorLog)
        rowMaint.addArrangedSubview(btnSyncClock)
        root.addArrangedSubview(rowMaint)

        UIFactory.addDivider(to: root)

        // Z8 Cool-Idle USB Transfer-Priority & Live 4-Zone Thermal Readout
        btnUSBPrioStatus = UIFactory.button("Refresh Temp/Status", target: self, action: #selector(onUSBPrioStatus), primary: true)
        btnUSBPrioTransfer = UIFactory.button("Enter Cool Transfer", target: self, action: #selector(onUSBPrioTransfer))
        btnUSBPrioShooting = UIFactory.button("Wake Shooting Mode", target: self, action: #selector(onUSBPrioShooting))

        let rowPrio = UIFactory.rowStack(spacing: 8)
        rowPrio.addArrangedSubview(lblUSBPrio)
        rowPrio.addArrangedSubview(btnUSBPrioStatus)
        rowPrio.addArrangedSubview(btnUSBPrioTransfer)
        rowPrio.addArrangedSubview(btnUSBPrioShooting)
        rowPrio.addArrangedSubview(usbPrioModeBadge)
        rowPrio.addArrangedSubview(usbPrioWarnBadge)
        root.addArrangedSubview(rowPrio)

        let thermalBar = ThermalReadoutBar()
        thermalBar.translatesAutoresizingMaskIntoConstraints = false
        let thermalRow = NSStackView(views: [
            makeThermalCell(caption: capCMOS, value: valCMOS),
            makeThermalCell(caption: capMain, value: valMain),
            makeThermalCell(caption: capCFX, value: valCFX),
            makeThermalCell(caption: capMax, value: valMax),
            makeThermalCell(caption: capPower, value: valPower)
        ])
        thermalRow.orientation = .horizontal
        thermalRow.distribution = .fillEqually
        thermalRow.alignment = .top
        thermalRow.spacing = 12
        thermalRow.translatesAutoresizingMaskIntoConstraints = false
        thermalBar.addSubview(thermalRow)
        NSLayoutConstraint.activate([
            thermalRow.topAnchor.constraint(equalTo: thermalBar.topAnchor, constant: 8),
            thermalRow.leadingAnchor.constraint(equalTo: thermalBar.leadingAnchor, constant: 12),
            thermalRow.trailingAnchor.constraint(equalTo: thermalBar.trailingAnchor, constant: -12),
            thermalRow.bottomAnchor.constraint(equalTo: thermalBar.bottomAnchor, constant: -8)
        ])
        UIFactory.addFullWidth(thermalBar, to: root)

        let rowPrioDetail = UIFactory.rowStack()
        rowPrioDetail.alignment = .top
        rowPrioDetail.addArrangedSubview(UIFactory.label("", width: 88, secondary: true))
        rowPrioDetail.addArrangedSubview(usbPrioDetailLabel)
        UIFactory.addFullWidth(rowPrioDetail, to: root)

        isUIBuilt = true
        applyLocalization()
        onTransportChanged()
        onResetOptionChanged()
    }

    func applyLocalization() {
        guard isViewLoaded, isUIBuilt else { return }
        lblTransport.stringValue = L("gui.ptp.lbl_transport", "Transport")
        let selTrans = max(0, transportPopup.indexOfSelectedItem)
        transportPopup.removeAllItems()
        for t in PTPTransport.allCases {
            transportPopup.addItem(withTitle: t.displayLabel)
        }
        transportPopup.selectItem(at: min(selTrans, PTPTransport.allCases.count - 1))

        btnDetect.title = L("gui.ptp.btn_detect", "Detect")
        btnSummary.title = L("gui.ptp.btn_summary", "Summary")
        btnCopyPkill.title = L("gui.ptp.btn_copy_pkill", "Copy pkill")
        btnRunPkill.title = L("gui.ptp.btn_run_pkill", "Release USB")

        lblCalDir.stringValue = L("gui.ptp.lbl_cal_dir", "Backup Folder")
        btnCalBrowse.title = L("gui.card.btn_browse", "Browse")
        btnFullBackup.title = L("gui.ptp.btn_backup_full", "One-Click Full Backup (Cal+Mem)")
        btnCalBackup.title = L("gui.ptp.btn_backup_cal", "Backup Cal")
        btnCalFinder.title = L("gui.backup.btn_open_finder", "Reveal")
        let selScope = max(0, fullBackupScopePopup.indexOfSelectedItem)
        fullBackupScopePopup.removeAllItems()
        for sc in fullBackupScopes {
            fullBackupScopePopup.addItem(withTitle: L(sc.key, sc.fallback))
        }
        fullBackupScopePopup.selectItem(at: min(selScope, fullBackupScopes.count - 1))

        lblReset.stringValue = L("gui.ptp.lbl_reset_kind", "Reset")
        btnErrorLog.title = L("gui.ptp.btn_error_log", "Error Log")
        btnSyncClock.title = L("gui.ptp.btn_time_sync", "Sync Time")
        btnMenuReset.title = L("gui.ptp.btn_menu_reset", "Reset Menu")

        let selReset = max(0, resetPopup.indexOfSelectedItem)
        resetPopup.removeAllItems()
        for opt in MenuResetOption.all {
            resetPopup.addItem(withTitle: opt.displayName)
        }
        resetPopup.selectItem(at: min(selReset, MenuResetOption.all.count - 1))

        lblUSBPrio.stringValue = L("gui.usbprio.lbl_section", "USB Cooling")
        btnUSBPrioStatus.title = L("gui.usbprio.btn_status", "Refresh Temp/Status")
        btnUSBPrioTransfer.title = L("gui.usbprio.btn_transfer", "Enter Cool Transfer")
        btnUSBPrioShooting.title = L("gui.usbprio.btn_shooting", "Wake Shooting Mode")
        capCMOS.stringValue = L("gui.usbprio.cap_cmos", "CMOS")
        capMain.stringValue = L("gui.usbprio.cap_main", "Main")
        capCFX.stringValue = L("gui.usbprio.cap_cfx", "CFX")
        capMax.stringValue = L("gui.usbprio.cap_max", "Max")
        capPower.stringValue = L("gui.usbprio.cap_power", "WiFi / Power")
        refreshUSBPrioDisplay()
    }

    private func refreshUSBPrioDisplay() {
        guard let st = lastUSBPrio else {
            UIFactory.updateBadge(usbPrioModeBadge, text: L("gui.usbprio.mode_unknown", "MODE: --"), color: .secondaryLabelColor)
            UIFactory.updateBadge(usbPrioWarnBadge, text: L("gui.usbprio.warn_unknown", "TEMP: --"), color: .secondaryLabelColor)
            valCMOS.stringValue = "--.- C"
            valMain.stringValue = "--.- C"
            valCFX.stringValue = "--.- C"
            valMax.stringValue = "--.- C"
            valPower.stringValue = "-"
            usbPrioDetailLabel.stringValue = L(
                "gui.usbprio.hint",
                "Zero-0xF001 NKNPROBE 4-zone temp (CMOS/Main/CFX/WiFi); Shooting wakeup enforces 58 C ceiling."
            )
            return
        }

        // Mode indicator badge
        switch st.mode {
        case "transfer":
            UIFactory.updateBadge(usbPrioModeBadge, text: L("gui.usbprio.mode_transfer", "TRANSFER (COOL)"), color: .systemGreen)
        case "sensor-off":
            UIFactory.updateBadge(usbPrioModeBadge, text: L("gui.usbprio.mode_sensor_off", "SENSOR OFF"), color: .systemBlue)
        case "shooting":
            UIFactory.updateBadge(usbPrioModeBadge, text: L("gui.usbprio.mode_shooting", "SHOOTING"), color: .systemOrange)
        default:
            UIFactory.updateBadge(usbPrioModeBadge, text: L("gui.usbprio.mode_unknown", "MODE: --"), color: .secondaryLabelColor)
        }

        // Thermal warning badge
        if !st.thermalValid {
            UIFactory.updateBadge(usbPrioWarnBadge, text: L("gui.usbprio.warn_unknown", "TEMP: --"), color: .secondaryLabelColor)
        } else if st.maxWarnLevel >= 1 {
            let base = L("gui.usbprio.warn_hot", "OVERHEAT WARN")
            UIFactory.updateBadge(usbPrioWarnBadge, text: "\(base) L\(st.maxWarnLevel)", color: .systemRed)
        } else if st.hotCardIcon {
            UIFactory.updateBadge(usbPrioWarnBadge, text: L("gui.usbprio.warn_hot_card", "HOT CARD"), color: .systemRed)
        } else if st.thermalSeverity == "warn" {
            UIFactory.updateBadge(usbPrioWarnBadge, text: String(format: "%@ %.1fC", L("gui.usbprio.warn_hot", "OVERHEAT WARN"), st.maxC), color: .systemRed)
        } else if st.thermalSeverity == "warm" {
            UIFactory.updateBadge(usbPrioWarnBadge, text: String(format: "%@ %.1fC", L("gui.usbprio.warn_warm", "WARM"), st.maxC), color: .systemOrange)
        } else {
            UIFactory.updateBadge(usbPrioWarnBadge, text: String(format: "%@ %.1fC", L("gui.usbprio.warn_ok", "NORMAL"), st.maxC), color: .systemGreen)
        }

        valCMOS.stringValue = st.cmosDisplay
        valMain.stringValue = st.mainDisplay
        valCFX.stringValue = st.cfxDisplay
        valMax.stringValue = st.maxDisplay
        valPower.stringValue = st.wifiPowerDisplay
        usbPrioDetailLabel.stringValue = st.compactDetailLine

        if st.thermalValid {
            valTemp.stringValue = String(format: "CMOS %.1f / Main %.1f / CFX %.1f (Max %.1f C)", st.cmosC, st.mainC, st.cfxC, st.maxC)
        }
        coordinator?.updateUSBPrioHeaderBadge(st)
    }

    private func runUSBPrio(_ spec: CommandSpec) {
        guard let coord = coordinator else { return }
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if let parsed = OutputParsers.parseZ8USBPrioJSON(res.output) {
                self.lastUSBPrio = parsed
                self.refreshUSBPrioDisplay()
            } else if !res.succeeded {
                UIFactory.updateBadge(self.usbPrioWarnBadge, text: "ERROR", color: .systemRed)
            }
        }
    }

    @objc private func onUSBPrioStatus() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        runUSBPrio(CLICommandBuilder.z8USBPrioStatus(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            lang: coord.currentLocale
        ))
    }

    @objc private func onUSBPrioTransfer() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        runUSBPrio(CLICommandBuilder.z8USBPrioTransfer(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            lang: coord.currentLocale
        ))
    }

    @objc private func onUSBPrioShooting() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        runUSBPrio(CLICommandBuilder.z8USBPrioShooting(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            lang: coord.currentLocale
        ))
    }

    private var selectedTransport: PTPTransport {
        let idx = transportPopup.indexOfSelectedItem
        if idx >= 0 && idx < PTPTransport.allCases.count {
            return PTPTransport.allCases[idx]
        }
        return .usb
    }

    private var selectedResetOption: MenuResetOption {
        let idx = resetPopup.indexOfSelectedItem
        if idx >= 0 && idx < MenuResetOption.all.count {
            return MenuResetOption.all[idx]
        }
        return MenuResetOption.all[0]
    }

    @objc private func onTransportChanged() {
        ptpipField.isHidden = (selectedTransport != .ptpip)
    }

    @objc private func onResetOptionChanged() {
        z8MaskField.isHidden = !selectedResetOption.isZ8Mask
    }

    @objc private func onDetectDevices() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.probeDevices(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            let devices = OutputParsers.parseProbeDevices(res.output)
            if devices.isEmpty {
                UIFactory.updateBadge(self.deviceBadge, text: "NONE", color: .secondaryLabelColor)
                self.deviceLine.stringValue = "No device (\(self.selectedTransport.rawValue))"
                return
            }
            self.deviceLine.stringValue = devices.map(\.summaryLine).joined(separator: " ; ")
            if devices.contains(where: { $0.isOccupiedByPTPCamerad }) {
                UIFactory.updateBadge(self.deviceBadge, text: L("gui.ptp.owner_ptpcamerad", "ptpcamerad"), color: .systemOrange)
            } else {
                let tag = devices.first?.ownerStatus == "free"
                    ? L("gui.ptp.owner_free", "free")
                    : (devices.first?.ownerStatus ?? "ready")
                UIFactory.updateBadge(self.deviceBadge, text: tag, color: .systemGreen)
            }
        }
    }

    @objc private func onCopyPkill() {
        let cmd = "pkill -9 ptpcamerad"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        coordinator?.appendLog("[CLIPBOARD] \(cmd)\n")
        UIFactory.updateBadge(deviceBadge, text: "COPIED", color: .systemBlue)
    }

    @objc private func onRunPkill() {
        guard let coord = coordinator else { return }
        let ok = ConfirmationDialog.confirmSimple(
            title: L("gui.ptp.btn_run_pkill", "Release USB"),
            message: "Run `/usr/bin/pkill -9 ptpcamerad`? Quit Photos/Preview first.",
            confirmTitle: "pkill -9"
        )
        guard ok else { return }
        coord.runner.runSingle(CLICommandBuilder.pkillPTPCamerad()) { _ in }
    }

    @objc private func onReadSummary() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.probeSummary(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self, res.succeeded else { return }
            let sum = OutputParsers.parseProbeSummary(res.output)
            self.valModel.stringValue = sum.model
            self.valFirmware.stringValue = sum.firmware
            self.valSerial.stringValue = sum.serial
            self.valBattery.stringValue = sum.battery
            self.valUSBSpeed.stringValue = sum.usbSpeed
            self.valICUVersion.stringValue = sum.icuVersion
            self.valShutter.stringValue = sum.shutterTotal
            self.valTemp.stringValue = sum.temperatures
        }
    }

    @objc private func onPickCalDir() {
        if let dir = UIFactory.pickDirectory(
            title: L("gui.dialog.choose_folder", "Select Folder"),
            initialPath: calDirField.stringValue,
            window: coordinator?.mainWindow
        ) {
            calDirField.stringValue = dir
        }
    }

    @objc private func onFullPTPBackup() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let outDir = (calDirField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        guard !outDir.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: L("gui.dialog.choose_folder", "Select Folder"))
            return
        }
        do {
            try FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
        } catch {
            coord.appendLog("[ERROR] \(error.localizedDescription)\n")
            return
        }
        let idx = max(0, fullBackupScopePopup.indexOfSelectedItem)
        let scope = idx < fullBackupScopes.count ? fullBackupScopes[idx].id : "full-ram"
        let spec = CLICommandBuilder.ptpFullBackup(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            scope: scope,
            outputDir: outDir,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { res in
            if res.succeeded {
                coord.appendLog("[PTP FULL BACKUP] Calibration + Memory (\(scope)) saved -> \(outDir)\n")
            }
        }
    }

    @objc private func onBackupCalAreas() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let outDir = (calDirField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        guard !outDir.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: L("gui.dialog.choose_folder", "Select Folder"))
            return
        }
        do {
            try FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
        } catch {
            coord.appendLog("[ERROR] \(error.localizedDescription)\n")
            return
        }
        let steps = CLICommandBuilder.backupClosedCalibrationAreas(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            outputDir: outDir,
            lang: coord.currentLocale
        )
        coord.runner.runSequence(steps, stopOnError: true) { results in
            let okCount = results.filter(\.succeeded).count
            coord.appendLog("[CAL BACKUP] \(okCount)/\(steps.count) saved -> \(outDir)\n")
        }
    }

    @objc private func onRevealCalDir() {
        UIFactory.revealInFinder(path: calDirField.stringValue)
    }

    @objc private func onReadErrorLog() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.readErrorLog(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { res in
            let slots = OutputParsers.parseErrorLogHexDump(res.output)
            guard !slots.isEmpty else { return }
            var summary = "[ERROR LOG 5x12B READ-ONLY]\n"
            for slot in slots {
                let tag = slot.isEmpty ? "EMPTY" : "CODE=\(slot.codeHex)"
                let paddedTag = tag.padding(toLength: 11, withPad: " ", startingAt: 0)
                summary += String(format: "  Err %02d [%@] %@\n", slot.slotIndex, paddedTag, slot.rawHex)
            }
            coord.appendLog(summary)
        }
    }

    @objc private func onSyncTime() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let plan = CLICommandBuilder.syncDateTimeSteps(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            lang: coord.currentLocale
        )
        let confirmed = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: L("gui.dialog.warn_time_sync", "Write host date/time to camera (0x90c2 + 0x1016/0x5011)."),
            details: "Timestamp: \(plan.stamp) | Transport: \(selectedTransport.rawValue)"
        )
        guard confirmed else {
            coord.appendLog("[CANCELLED] Clock sync cancelled.\n")
            return
        }
        coord.runner.runSequence(plan.steps, stopOnError: true) { _ in }
    }

    @objc private func onMenuReset() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let opt = selectedResetOption
        guard let spec = CLICommandBuilder.menuReset(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            option: opt,
            z8MaskHex: z8MaskField.stringValue,
            lang: coord.currentLocale
        ) else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.error_title", "Error"), message: "0xf031 mask must be in 0x0001..0x3fff.")
            return
        }
        let confirmed = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: LT("gui.dialog.warn_menu_reset", "Reset camera group ({reset}) over {transport}.", [
                "reset": opt.displayName,
                "transport": selectedTransport.rawValue
            ]),
            details: spec.displayCommandLine
        )
        guard confirmed else {
            coord.appendLog("[CANCELLED] Menu reset cancelled.\n")
            return
        }
        coord.runner.runSingle(spec) { _ in }
    }
}
