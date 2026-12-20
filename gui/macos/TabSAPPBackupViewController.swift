// SPDX-License-Identifier: Apache-2.0
// TabSAPPBackupViewController.swift — Tab 3: SAPP Serial Probe, Honest
// Qualification Badge (sim/qemu/hw), and One-Click Full NOR+NAND Backup.

import AppKit
import Foundation

@MainActor
final class TabSAPPBackupViewController: NSViewController, NSComboBoxDelegate, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false

    private let lblPort = UIFactory.label("Port", width: 68, secondary: true)
    private let portCombo = NSComboBox()
    private var btnScanPorts: NSButton!
    private let modelPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private var btnProbe: NSButton!
    private let qualBadge = UIFactory.badgeLabel("[DISCONNECTED]", color: .secondaryLabelColor)

    private var lastQual: QualLevel = .unknown

    // Compact live telemetry grid
    private let lblModel = UIFactory.label("Model", secondary: true)
    private let lblBuild = UIFactory.label("Build", secondary: true)
    private let lblNOR = UIFactory.label("NOR", secondary: true)
    private let lblBootCRC = UIFactory.label("BootCRC", secondary: true)
    private let lblNAND = UIFactory.label("NAND", secondary: true)
    private let lblNISI = UIFactory.label("NISI / Pages", secondary: true)

    private let valModel = UIFactory.monoValueLabel("-")
    private let valBuild = UIFactory.monoValueLabel("-")
    private let valNOR = UIFactory.monoValueLabel("-")
    private let valBootCRC = UIFactory.monoValueLabel("-")
    private let valNAND = UIFactory.monoValueLabel("-")
    private let valNISI = UIFactory.monoValueLabel("-")

    // Full backup controls
    private let lblOutDir = UIFactory.label("Output Dir", width: 74, secondary: true)
    private let outDirField = UIFactory.textField(placeholder: "~/Documents/nknopen-sapp-backup")
    private var btnBrowse: NSButton!
    private var btnBackup: NSButton!
    private var btnCardBackup: NSButton!
    private var btnFinder: NSButton!

    private let chkSkipNOR = NSButton(checkboxWithTitle: "Skip NOR", target: nil, action: nil)
    private let chkSkipPhys = NSButton(checkboxWithTitle: "Skip Phys NAND", target: nil, action: nil)
    private let chkSkipLog = NSButton(checkboxWithTitle: "Skip Logical NAND", target: nil, action: nil)
    private let norBytesField = UIFactory.textField(placeholder: "NOR bytes (0=full)", initial: "", width: 120)
    private let nandPagesField = UIFactory.textField(placeholder: "Phys pages (0=full)", initial: "", width: 124)
    private let nandLogField = UIFactory.textField(placeholder: "Log pages (0=full)", initial: "", width: 120)

    private let lblBootHint = UIFactory.label("SAPP Boot", width: 74, secondary: true)
    private let bootHintLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.systemFont(ofSize: 11.5, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()
    private var btnBootGuide: NSButton!

    private let builtinPorts = [
        "sim:Z8", "sim", "sim:Z9", "sim:Z6III", "sim:Zf", "sim:Z5II", "sim:Z50II", "sim:ZR",
        "unix:///tmp/nknboot-z8.sock"
    ]

    init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func loadView() {
        let (scroll, root) = UIFactory.scrollableTabContent()
        self.view = scroll

        outDirField.stringValue = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Documents/nknopen-sapp-backup").path

        // Row 1: Port + Scan + Model + Probe + Honest Qualification Badge
        portCombo.isEditable = true
        portCombo.completes = true
        portCombo.placeholderString = "/dev/cu.usbmodem* (Scan Ports)"
        portCombo.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        portCombo.translatesAutoresizingMaskIntoConstraints = false
        portCombo.widthAnchor.constraint(greaterThanOrEqualToConstant: 240).isActive = true
        portCombo.addItems(withObjectValues: builtinPorts)
        portCombo.stringValue = coordinator?.sharedSappPort ?? ""
        portCombo.delegate = self
        portCombo.target = self
        portCombo.action = #selector(onPortEdited)

        modelPopup.addItem(withTitle: "AUTO")
        for m in Expeed7Model.all {
            modelPopup.addItem(withTitle: m.code)
        }
        modelPopup.target = self
        modelPopup.action = #selector(onModelEdited)
        modelPopup.translatesAutoresizingMaskIntoConstraints = false

        btnScanPorts = UIFactory.button("Scan Ports", target: self, action: #selector(onScanPorts))
        btnProbe = UIFactory.button("Probe", target: self, action: #selector(onProbeAll), primary: true)

        let rowConn = UIFactory.rowStack()
        rowConn.addArrangedSubview(lblPort)
        rowConn.addArrangedSubview(portCombo)
        rowConn.addArrangedSubview(btnScanPorts)
        rowConn.addArrangedSubview(modelPopup)
        rowConn.addArrangedSubview(btnProbe)
        rowConn.addArrangedSubview(qualBadge)
        root.addArrangedSubview(rowConn)

        // Compact 2-column probe telemetry grid
        let grid = NSGridView(views: [
            [lblModel, valModel, lblBuild, valBuild],
            [lblNOR, valNOR, lblBootCRC, valBootCRC],
            [lblNAND, valNAND, lblNISI, valNISI]
        ])
        grid.rowSpacing = 5
        grid.columnSpacing = 12
        grid.column(at: 0).width = 76
        grid.column(at: 1).width = 270
        grid.column(at: 2).width = 86
        grid.translatesAutoresizingMaskIntoConstraints = false
        root.addArrangedSubview(grid)

        UIFactory.addDivider(to: root)

        btnBrowse = UIFactory.button("Browse", target: self, action: #selector(onPickOutDir))
        btnBackup = UIFactory.button("Full Backup", target: self, action: #selector(onRunBackup), primary: true)
        btnFinder = UIFactory.button("Finder", target: self, action: #selector(onRevealOutDir))

        let rowDir = UIFactory.rowStack()
        rowDir.addArrangedSubview(lblOutDir)
        outDirField.widthAnchor.constraint(greaterThanOrEqualToConstant: 340).isActive = true
        rowDir.addArrangedSubview(outDirField)
        rowDir.addArrangedSubview(btnBrowse)
        rowDir.addArrangedSubview(btnBackup)
        rowDir.addArrangedSubview(btnFinder)
        root.addArrangedSubview(rowDir)

        let rowSkips = UIFactory.rowStack(spacing: 14)
        rowSkips.addArrangedSubview(chkSkipNOR)
        rowSkips.addArrangedSubview(chkSkipPhys)
        rowSkips.addArrangedSubview(chkSkipLog)
        btnCardBackup = UIFactory.button("Backup to Camera SD", target: self, action: #selector(onRunCardBackup))
        rowSkips.addArrangedSubview(btnCardBackup)
        root.addArrangedSubview(rowSkips)

        let rowLimits = UIFactory.rowStack()
        rowLimits.addArrangedSubview(norBytesField)
        rowLimits.addArrangedSubview(nandPagesField)
        rowLimits.addArrangedSubview(nandLogField)
        root.addArrangedSubview(rowLimits)

        UIFactory.addDivider(to: root)

        btnBootGuide = UIFactory.button("All Chords", target: self, action: #selector(onShowBootGuide))
        let rowBoot = UIFactory.rowStack()
        rowBoot.alignment = .top
        rowBoot.addArrangedSubview(lblBootHint)
        rowBoot.addArrangedSubview(bootHintLabel)
        rowBoot.addArrangedSubview(btnBootGuide)
        UIFactory.addFullWidth(rowBoot, to: root)

        isUIBuilt = true
        syncFromSharedSettings()
        applyLocalization()
    }

    private var isZH: Bool {
        I18nManager.shared.currentLocale == "zh-CN"
    }

    private func updateBootHint() {
        let sel = currentModel()
        let m = sel.isEmpty ? Expeed7Model.all[0] : Expeed7Model.byCode(sel)
        bootHintLabel.stringValue = m.bootGuideText(isZH: isZH, includeOfflineNote: false)
    }

    @objc private func onShowBootGuide() {
        ConfirmationDialog.infoAlert(
            title: isZH ? "EXPEED 7 SAPP 启动方法与按键组合" : "EXPEED 7 SAPP Boot Guide & Entry Chords",
            message: Expeed7Model.allEntryChordsText(isZH: isZH)
        )
    }

    func applyLocalization() {
        guard isViewLoaded, isUIBuilt else { return }
        lblPort.stringValue = L("gui.backup.lbl_port", "Port")
        btnScanPorts.title = L("gui.backup.btn_scan_ports", "Scan Ports")
        btnProbe.title = L("gui.backup.btn_probe", "Probe")
        updateQualBadge(lastQual)

        lblModel.stringValue = L("gui.backup.lbl_model", "Model")
        lblOutDir.stringValue = L("gui.backup.lbl_outdir", "Output Dir")
        btnBrowse.title = L("gui.backup.btn_browse", "Browse")
        btnBackup.title = L("gui.backup.btn_backup_all", "Full Backup")
        btnCardBackup.title = L("gui.backup.btn_to_camera_sd", "Backup to Camera SD")
        btnFinder.title = L("gui.backup.btn_open_finder", "Reveal")

        chkSkipNOR.title = L("gui.backup.chk_skip_nor", "Skip NOR")
        chkSkipPhys.title = L("gui.backup.chk_skip_nand_phys", "Skip Phys NAND")
        chkSkipLog.title = L("gui.backup.chk_skip_nand_log", "Skip Log NAND")
        lblBootHint.stringValue = L("gui.card.lbl_boot", "SAPP Boot")
        btnBootGuide.title = L("gui.card.btn_all_chords", "All Chords")
        updateBootHint()
    }

    func syncFromSharedSettings() {
        guard isViewLoaded, isUIBuilt, let coord = coordinator else { return }
        if portCombo.stringValue != coord.sharedSappPort {
            portCombo.stringValue = coord.sharedSappPort
        }
        if let idx = modelPopup.itemTitles.firstIndex(of: coord.sharedSappModel) {
            modelPopup.selectItem(at: idx)
        }
        updateBootHint()
    }

    private func currentPort() -> String {
        return portCombo.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func requirePort() -> String? {
        let p = currentPort()
        if p.isEmpty {
            let msg = (coordinator?.currentLocale == "zh-CN")
                ? "当前未选择端口。请先点击「扫描端口」连接真机串口（/dev/cu.usbmodem*）；如仅需测试内置模拟器，请手动从下拉菜单选择 sim:Z8。"
                : "No port selected. Click Scan Ports to select a real /dev/cu.usbmodem* camera port, or explicitly choose sim:Z8 from the dropdown for simulator testing."
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: msg)
            return nil
        }
        return p
    }

    private func currentModel() -> String {
        let m = modelPopup.titleOfSelectedItem ?? "AUTO"
        return m == "AUTO" ? "" : m
    }

    func comboBoxSelectionDidChange(_ notification: Notification) {
        DispatchQueue.main.async { [weak self] in
            self?.pushSharedSettings()
        }
    }

    @objc private func onPortEdited() { pushSharedSettings() }
    @objc private func onModelEdited() {
        pushSharedSettings()
        updateBootHint()
    }

    private func pushSharedSettings() {
        guard let coord = coordinator else { return }
        coord.sharedSappPort = currentPort()
        coord.sharedSappModel = modelPopup.titleOfSelectedItem ?? "AUTO"
        coord.notifySharedSappSettingsChanged(from: self)
    }

    private func updateQualBadge(_ q: QualLevel) {
        lastQual = q
        let color: NSColor
        switch q {
        case .sim: color = .systemOrange
        case .qemu: color = .systemBlue
        case .hw: color = .systemGreen
        case .unknown: color = .secondaryLabelColor
        }
        UIFactory.updateBadge(qualBadge, text: q.badgeText, color: color)
        qualBadge.toolTip = q.honestExplanation
    }

    @objc private func onScanPorts() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        coord.runner.runSingle(CLICommandBuilder.sappPorts(bin: bin, lang: coord.currentLocale)) { [weak self] res in
            guard let self else { return }
            let found = OutputParsers.parseSappPorts(res.output)
            let prev = self.portCombo.stringValue
            self.portCombo.removeAllItems()
            self.portCombo.addItems(withObjectValues: found + self.builtinPorts)
            if let firstHW = found.first {
                self.portCombo.stringValue = firstHW
                self.pushSharedSettings()
            } else if !prev.isEmpty {
                self.portCombo.stringValue = prev
            }
        }
    }

    @objc private func onProbeAll() {
        guard let coord = coordinator, let bin = coord.requireBinary(), let port = requirePort() else { return }
        pushSharedSettings()
        let model = currentModel()
        let lang = coord.currentLocale
        let steps = [
            CLICommandBuilder.sappHello(bin: bin, port: port, model: model, lang: lang),
            CLICommandBuilder.sappStatus(bin: bin, port: port, model: model, lang: lang),
            CLICommandBuilder.sappNandInfo(bin: bin, port: port, model: model, lang: lang)
        ]
        coord.runner.runSequence(
            steps,
            stopOnError: false,
            onStepCompleted: { [weak self] idx, res in
                guard let self, res.succeeded else { return }
                if idx == 0 {
                    let h = OutputParsers.parseSappHello(res.output)
                    self.valModel.stringValue = h.model
                    self.valBuild.stringValue = h.buildTag
                    self.valNOR.stringValue = h.norSummary
                    self.valNAND.stringValue = h.nandSummary
                    self.updateQualBadge(h.qualLevel)
                } else if idx == 1 {
                    let st = OutputParsers.parseSappStatus(res.output)
                    self.valBootCRC.stringValue = "\(st.bootCRC32) (Card=\(st.cardReady))"
                } else if idx == 2 {
                    let ni = OutputParsers.parseSappNandInfo(res.output)
                    self.valNISI.stringValue = "\(ni.nisiMagic) \(ni.mappedPages)/\(ni.logicalPages)"
                }
            },
            completion: { _ in }
        )
    }

    @objc private func onPickOutDir() {
        if let dir = UIFactory.pickDirectory(
            title: L("gui.dialog.choose_folder", "Select Folder"),
            initialPath: outDirField.stringValue,
            window: coordinator?.mainWindow
        ) {
            outDirField.stringValue = dir
        }
    }

    @objc private func onRevealOutDir() {
        UIFactory.revealInFinder(path: outDirField.stringValue)
    }

    @objc private func onRunBackup() {
        guard let coord = coordinator, let bin = coord.requireBinary(), let port = requirePort() else { return }
        pushSharedSettings()
        let outDir = (outDirField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        guard !outDir.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify an output directory.")
            return
        }
        var opts = SAPPBackupOptions()
        opts.skipNOR = (chkSkipNOR.state == .on)
        opts.skipNANDPhys = (chkSkipPhys.state == .on)
        opts.skipNANDLogical = (chkSkipLog.state == .on)
        opts.norBytes = norBytesField.stringValue
        opts.nandPages = nandPagesField.stringValue
        opts.nandLogicalPages = nandLogField.stringValue

        let spec = CLICommandBuilder.sappBackup(
            bin: bin,
            port: port,
            model: currentModel(),
            outputDir: outDir,
            options: opts,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { _ in }
    }

    @objc private func onRunCardBackup() {
        guard let coord = coordinator, let bin = coord.requireBinary(), let port = requirePort() else { return }
        pushSharedSettings()
        let wantNOR = (chkSkipNOR.state != .on)
        let wantPhys = (chkSkipPhys.state != .on)
        let wantLog = (chkSkipLog.state != .on)
        let scope: String
        if !wantNOR && !wantPhys && !wantLog {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: isZH
                    ? "请至少保留一项备份目标（取消勾选「跳过 NOR / 跳过物理 NAND / 跳过逻辑 NAND」之一）。"
                    : "Uncheck at least one skip option (NOR, Phys NAND, or Log NAND)."
            )
            return
        } else if wantNOR && !wantPhys && !wantLog {
            scope = "nor"
        } else if !wantNOR && wantPhys && wantLog {
            scope = "nand"
        } else if !wantNOR && wantPhys && !wantLog {
            scope = "nand_phys"
        } else if !wantNOR && !wantPhys && wantLog {
            scope = "nand_logical"
        } else {
            scope = "all"
        }
        let spec = CLICommandBuilder.sappCardBackup(
            bin: bin,
            port: port,
            model: currentModel(),
            scope: scope,
            norBytes: norBytesField.stringValue,
            nandPages: nandPagesField.stringValue,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { _ in }
    }
}
