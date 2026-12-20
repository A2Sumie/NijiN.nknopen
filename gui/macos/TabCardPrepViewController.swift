// SPDX-License-Identifier: Apache-2.0
// TabCardPrepViewController.swift — Tab 2: Removable Card Prep (enumerate,
// unmount, inspect, lossless GPT->MBR, MBR+FAT32 format, stage SAPP, offline recovery).

import AppKit
import Foundation

@MainActor
final class TabCardPrepViewController: NSViewController, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false

    private var detectedDisks: [RemovableDiskEntry] = []

    private let lblRemovable = UIFactory.label("Card", width: 104, secondary: true)
    private let diskPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private var btnRefresh: NSButton!
    private var btnUnmount: NSButton!

    private let lblTarget = UIFactory.label("Disk / Img", width: 104, secondary: true)
    private let diskPathField = UIFactory.textField(placeholder: "/dev/rdisk4")
    private var btnPickImg: NSButton!
    private var btnInspect: NSButton!
    private let inspectBadge = UIFactory.badgeLabel("UNCHECKED", color: .secondaryLabelColor)

    private let lblLabel = UIFactory.label("Label", width: 104, secondary: true)
    private let labelField = UIFactory.textField(placeholder: "NKNREC", initial: "NKNREC", width: 110)
    private var btnMBR: NSButton!
    private var btnFormat: NSButton!

    private let lblMount = UIFactory.label("Card Root", width: 104, secondary: true)
    private let mountPathField = UIFactory.textField(placeholder: "/Volumes/NKNREC")
    private var btnPickMount: NSButton!
    private var btnVerifyCard: NSButton!
    private var btnFinder: NSButton!

    private let lblPayload = UIFactory.label("SAPP Boot", width: 104, secondary: true)
    private let modelPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let payloadField = UIFactory.textField(placeholder: "builtin:Z8")
    private var btnPickPayload: NSButton!
    private var btnStage: NSButton!
    private var btnOneClick: NSButton!

    private let lblOffline = UIFactory.label("Offline EG", width: 104, secondary: true)
    private let offlineEGField = UIFactory.textField(placeholder: "eg_stock.bin / Z_8_0312.bin")
    private var btnPickEG: NSButton!
    private var btnPrepOffline: NSButton!

    // Row 7: Zero-USB Autonomous Backup Trigger (NKNBKP.TXT)
    private let lblAutoBkp = UIFactory.label("Auto Backup", width: 104, secondary: true)
    private let autoBkpScopePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private var btnWriteNknbkp: NSButton!

    // Row 7b: Z 8 External Module (NKNMOD.BIN) Staging
    private let lblNKNMod = UIFactory.label("Z8 Mod", width: 104, secondary: true)
    private let nknmodField = UIFactory.textField(placeholder: "NKNMOD.BIN")
    private var btnPickNKNMod: NSButton!
    private var btnStageNKNMod: NSButton!

    // Row 7c: Z 8 Wave-4 Card Suite (NKNMOD + NKNEXT incl. SUBJEYE.NKX + NKNMDL + Audit)
    private let lblWave4 = UIFactory.label("Wave-4", width: 104, secondary: true)
    private let bootOrderPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let chkIncludeStub = NSButton(checkboxWithTitle: "Include ML_STUB", target: nil, action: nil)
    private var btnStageWave4: NSButton!
    private var btnAuditZ8Card: NSButton!
    private let wave4Badge = UIFactory.badgeLabel("UNCHECKED", color: .secondaryLabelColor)
    private let wave4SummaryLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()
    private var lastWave4Summary: Z8CardStageSummary?

    // Row 8: Experimental Read-Only Generic SAPP for Unknown / Future EXPEED 7 Bodies
    private let lblCustomSAPP = UIFactory.label("New Body", width: 104, secondary: true)
    private let genericProfilePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let customDiscField = UIFactory.textField(placeholder: "0x08", initial: "0x08", width: 64)
    private var btnStageCustom: NSButton!
    private var btnExportCustom: NSButton!

    // Row 9: Dynamic SAPP Boot Guide (updates with selected model)
    private let lblBootGuide = UIFactory.label("SAPP Boot", width: 104, secondary: true)
    private let bootGuideLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.systemFont(ofSize: 11.5, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()
    private var btnAllChords: NSButton!

    init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func loadView() {
        let (scroll, root) = UIFactory.scrollableTabContent()
        self.view = scroll

        // Row 1: Removable disk enumeration + Unmount
        btnRefresh = UIFactory.button("Refresh", target: self, action: #selector(onRefreshDisks))
        btnUnmount = UIFactory.button("Unmount", target: self, action: #selector(onUnmountDisk))
        diskPopup.target = self
        diskPopup.action = #selector(onDiskSelected)
        diskPopup.translatesAutoresizingMaskIntoConstraints = false
        diskPopup.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true

        let rowCard = UIFactory.rowStack()
        rowCard.addArrangedSubview(lblRemovable)
        rowCard.addArrangedSubview(diskPopup)
        rowCard.addArrangedSubview(btnRefresh)
        rowCard.addArrangedSubview(btnUnmount)
        root.addArrangedSubview(rowCard)

        // Row 2: Target disk/image + Inspect + status pill
        btnPickImg = UIFactory.button("Browse", target: self, action: #selector(onPickImage))
        btnInspect = UIFactory.button("Inspect", target: self, action: #selector(onCardInspect), primary: true)

        let rowTarget = UIFactory.rowStack()
        rowTarget.addArrangedSubview(lblTarget)
        diskPathField.widthAnchor.constraint(greaterThanOrEqualToConstant: 300).isActive = true
        rowTarget.addArrangedSubview(diskPathField)
        rowTarget.addArrangedSubview(btnPickImg)
        rowTarget.addArrangedSubview(btnInspect)
        rowTarget.addArrangedSubview(inspectBadge)
        root.addArrangedSubview(rowTarget)

        // Row 3: Partition table & format operations
        btnMBR = UIFactory.button("GPT->MBR", target: self, action: #selector(onCardMBR), destructive: true)
        btnFormat = UIFactory.button("Format MBR+FAT32", target: self, action: #selector(onCardFormat), destructive: true)

        let rowFmt = UIFactory.rowStack()
        rowFmt.addArrangedSubview(lblLabel)
        rowFmt.addArrangedSubview(labelField)
        rowFmt.addArrangedSubview(btnMBR)
        rowFmt.addArrangedSubview(btnFormat)
        root.addArrangedSubview(rowFmt)

        UIFactory.addDivider(to: root)

        // Row 4: Mounted volume + Verify Card
        btnPickMount = UIFactory.button("Browse", target: self, action: #selector(onPickMountDir))
        btnVerifyCard = UIFactory.button("Verify Card", target: self, action: #selector(onVerifyCard))
        btnFinder = UIFactory.button("Finder", target: self, action: #selector(onRevealMount))

        let rowMount = UIFactory.rowStack()
        rowMount.addArrangedSubview(lblMount)
        mountPathField.widthAnchor.constraint(greaterThanOrEqualToConstant: 320).isActive = true
        rowMount.addArrangedSubview(mountPathField)
        rowMount.addArrangedSubview(btnPickMount)
        rowMount.addArrangedSubview(btnVerifyCard)
        rowMount.addArrangedSubview(btnFinder)
        root.addArrangedSubview(rowMount)

        // Row 5: Built-in Model selector + Stage SAPP + One-Click Rescue Card
        for m in Expeed7Model.all {
            modelPopup.addItem(withTitle: m.code)
        }
        modelPopup.target = self
        modelPopup.action = #selector(onModelChanged)
        modelPopup.translatesAutoresizingMaskIntoConstraints = false

        payloadField.stringValue = "builtin:\(selectedModel.code)"
        btnPickPayload = UIFactory.button("Custom...", target: self, action: #selector(onPickPayload))
        btnStage = UIFactory.button("Stage SAPP", target: self, action: #selector(onStagePayload))
        btnOneClick = UIFactory.button("One-Click Rescue", target: self, action: #selector(onOneClickRescue), primary: true)

        let rowStage = UIFactory.rowStack()
        rowStage.addArrangedSubview(lblPayload)
        rowStage.addArrangedSubview(modelPopup)
        payloadField.widthAnchor.constraint(greaterThanOrEqualToConstant: 200).isActive = true
        rowStage.addArrangedSubview(payloadField)
        rowStage.addArrangedSubview(btnPickPayload)
        rowStage.addArrangedSubview(btnStage)
        rowStage.addArrangedSubview(btnOneClick)
        root.addArrangedSubview(rowStage)

        // Row 6: Offline recovery prep (accepts unpacked EG or official Z_8_*.bin)
        btnPickEG = UIFactory.button("Browse", target: self, action: #selector(onPickOfflineEG))
        btnPrepOffline = UIFactory.button("Prep Offline", target: self, action: #selector(onPrepOffline))

        let rowOff = UIFactory.rowStack()
        rowOff.addArrangedSubview(lblOffline)
        offlineEGField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true
        rowOff.addArrangedSubview(offlineEGField)
        rowOff.addArrangedSubview(btnPickEG)
        rowOff.addArrangedSubview(btnPrepOffline)
        root.addArrangedSubview(rowOff)

        // Row 7: Zero-USB Autonomous SD Backup Trigger (NKNBKP.TXT)
        for opt in CardBackupScopeOption.all {
            autoBkpScopePopup.addItem(withTitle: opt.displayTitle)
        }
        autoBkpScopePopup.translatesAutoresizingMaskIntoConstraints = false
        btnWriteNknbkp = UIFactory.button("Write NKNBKP.TXT", target: self, action: #selector(onWriteNknbkp))

        let rowAutoBkp = UIFactory.rowStack()
        rowAutoBkp.addArrangedSubview(lblAutoBkp)
        rowAutoBkp.addArrangedSubview(autoBkpScopePopup)
        rowAutoBkp.addArrangedSubview(btnWriteNknbkp)
        root.addArrangedSubview(rowAutoBkp)

        // Row 7b: Z 8 External Module (NKNMOD.BIN) Staging
        if let defaultMod = PayloadLocator.resolveDefaultNKNModAsset(relativeName: "NKNMOD.BIN") ?? Self.discoverDefaultNKNMod() {
            nknmodField.stringValue = defaultMod
        }
        btnPickNKNMod = UIFactory.button("Browse", target: self, action: #selector(onPickNKNMod))
        btnStageNKNMod = UIFactory.button("Stage NKNMOD", target: self, action: #selector(onStageNKNMod))

        let rowMod = UIFactory.rowStack()
        rowMod.addArrangedSubview(lblNKNMod)
        nknmodField.widthAnchor.constraint(greaterThanOrEqualToConstant: 340).isActive = true
        rowMod.addArrangedSubview(nknmodField)
        rowMod.addArrangedSubview(btnPickNKNMod)
        rowMod.addArrangedSubview(btnStageNKNMod)
        root.addArrangedSubview(rowMod)

        // Row 7c: Z 8 Wave-4 Full Suite Staging & Verification (SUBJEYE.NKX + NKNEXT + Slot-5 Lock)
        for order in ["sd-first", "cfe-first", "sd-only", "cfe-only"] {
            bootOrderPopup.addItem(withTitle: order)
        }
        bootOrderPopup.translatesAutoresizingMaskIntoConstraints = false
        chkIncludeStub.translatesAutoresizingMaskIntoConstraints = false
        btnStageWave4 = UIFactory.button("Stage Wave-4", target: self, action: #selector(onStageWave4), primary: true)
        btnAuditZ8Card = UIFactory.button("Audit Z8 Card", target: self, action: #selector(onAuditZ8Card))

        let rowWave4 = UIFactory.rowStack()
        rowWave4.addArrangedSubview(lblWave4)
        rowWave4.addArrangedSubview(bootOrderPopup)
        rowWave4.addArrangedSubview(chkIncludeStub)
        rowWave4.addArrangedSubview(btnStageWave4)
        rowWave4.addArrangedSubview(btnAuditZ8Card)
        rowWave4.addArrangedSubview(wave4Badge)
        root.addArrangedSubview(rowWave4)

        let rowWave4Sum = UIFactory.rowStack()
        rowWave4Sum.alignment = .top
        let wave4Spacer = UIFactory.label("", width: 104, secondary: true)
        rowWave4Sum.addArrangedSubview(wave4Spacer)
        rowWave4Sum.addArrangedSubview(wave4SummaryLabel)
        UIFactory.addFullWidth(rowWave4Sum, to: root)

        // Row 8: Read-Only Generic SAPP for Unknown / Future EXPEED 7 Bodies
        for prof in GenericSAPPProfile.all {
            genericProfilePopup.addItem(withTitle: prof.displayTitle)
        }
        genericProfilePopup.translatesAutoresizingMaskIntoConstraints = false
        btnStageCustom = UIFactory.button("Stage Custom", target: self, action: #selector(onStageCustom))
        btnExportCustom = UIFactory.button("Export .BIN", target: self, action: #selector(onExportCustom))

        let rowCustom = UIFactory.rowStack()
        rowCustom.addArrangedSubview(lblCustomSAPP)
        rowCustom.addArrangedSubview(genericProfilePopup)
        rowCustom.addArrangedSubview(customDiscField)
        rowCustom.addArrangedSubview(btnStageCustom)
        rowCustom.addArrangedSubview(btnExportCustom)
        root.addArrangedSubview(rowCustom)

        UIFactory.addDivider(to: root)

        // Row 7: SAPP Boot Procedure & Entry Chord
        btnAllChords = UIFactory.button("All Chords", target: self, action: #selector(onShowAllChords))
        let rowBoot = UIFactory.rowStack()
        rowBoot.alignment = .top
        rowBoot.addArrangedSubview(lblBootGuide)
        rowBoot.addArrangedSubview(bootGuideLabel)
        rowBoot.addArrangedSubview(btnAllChords)
        UIFactory.addFullWidth(rowBoot, to: root)

        isUIBuilt = true
        applyLocalization()
    }

    private var isZH: Bool {
        I18nManager.shared.currentLocale == "zh-CN"
    }

    private func updateBootGuide() {
        bootGuideLabel.stringValue = selectedModel.bootGuideText(isZH: isZH, includeOfflineNote: true)
    }

    @objc private func onShowAllChords() {
        ConfirmationDialog.infoAlert(
            title: isZH ? "EXPEED 7 SAPP 启动方法与按键组合" : "EXPEED 7 SAPP Boot Guide & Entry Chords",
            message: Expeed7Model.allEntryChordsText(isZH: isZH)
        )
    }

    func applyLocalization() {
        guard isViewLoaded, isUIBuilt else { return }
        lblRemovable.stringValue = L("gui.tab.card", "Card Prep")
        btnRefresh.title = L("gui.card.btn_refresh", "Refresh")
        btnUnmount.title = L("gui.card.btn_unmount", "Unmount")
        if detectedDisks.isEmpty {
            diskPopup.removeAllItems()
            diskPopup.addItem(withTitle: L("gui.card.btn_refresh", "Refresh"))
        }

        lblTarget.stringValue = L("gui.card.lbl_disk", "Disk / Image")
        btnPickImg.title = L("gui.card.btn_browse", "Browse")
        btnInspect.title = L("gui.card.btn_inspect", "Inspect")

        lblLabel.stringValue = L("gui.card.lbl_volume_label", "Label")
        btnMBR.title = L("gui.card.btn_fix_mbr", "Fix MBR")
        btnFormat.title = L("gui.card.btn_format", "Format MBR+FAT32")

        lblMount.stringValue = L("gui.card.lbl_mount", "Card Root")
        btnPickMount.title = L("gui.card.btn_browse", "Browse")
        btnVerifyCard.title = L("gui.card.btn_verify_card", "Verify Card")
        btnFinder.title = L("gui.backup.btn_open_finder", "Reveal")

        lblPayload.stringValue = L("gui.card.lbl_payload", "SAPP Payload")
        btnPickPayload.title = L("gui.card.btn_browse", "Browse")
        btnStage.title = L("gui.card.btn_stage", "Stage SAPP")
        btnOneClick.title = L("gui.card.btn_oneclick_card", "One-Click Rescue")

        lblOffline.stringValue = L("gui.card.lbl_eg_file", "EG Image")
        btnPickEG.title = L("gui.card.btn_browse", "Browse")
        btnPrepOffline.title = L("gui.card.btn_prep_offline", "Prep Offline Card")

        lblAutoBkp.stringValue = L("gui.card.lbl_auto_bkp", "Auto Backup")
        let prevScopeIdx = max(0, autoBkpScopePopup.indexOfSelectedItem)
        autoBkpScopePopup.removeAllItems()
        for opt in CardBackupScopeOption.all {
            autoBkpScopePopup.addItem(withTitle: opt.displayTitle)
        }
        autoBkpScopePopup.selectItem(at: min(prevScopeIdx, CardBackupScopeOption.all.count - 1))
        btnWriteNknbkp.title = L("gui.card.btn_write_nknbkp", "Write NKNBKP.TXT")

        lblNKNMod.stringValue = L("gui.card.lbl_nknmod", "Z8 Mod")
        btnPickNKNMod.title = L("gui.card.btn_browse", "Browse")
        btnStageNKNMod.title = L("gui.card.btn_stage_mod", "Stage NKNMOD")

        lblWave4.stringValue = L("gui.card.lbl_wave4", "Wave-4")
        chkIncludeStub.title = L("gui.card.chk_include_stub", "Include ML_STUB")
        btnStageWave4.title = L("gui.card.btn_stage_wave4", "Stage Wave-4")
        btnAuditZ8Card.title = L("gui.card.btn_audit_z8_card", "Audit Z8 Card")
        if let sum = lastWave4Summary {
            wave4SummaryLabel.stringValue = sum.compactSummaryLine(isZH: isZH)
        } else {
            wave4SummaryLabel.stringValue = L(
                "gui.card.wave4_hint",
                "Stages all NKNMOD files under ONE NKNMOD/ folder (NKNMOD.BIN + NKNEXT/*.NKX incl. SUBJEYE.NKX + NKNMDL + LOG + LUT) and enforces Slot-5 lockout."
            )
        }

        lblCustomSAPP.stringValue = L("gui.card.lbl_custom_sapp", "New Body")
        btnStageCustom.title = L("gui.card.btn_stage_custom", "Stage Custom")
        btnExportCustom.title = L("gui.card.btn_export_custom", "Export .BIN")

        lblBootGuide.stringValue = L("gui.card.lbl_boot", "SAPP Boot")
        btnAllChords.title = L("gui.card.btn_all_chords", "All Chords")
        updateBootGuide()
    }

    private var selectedModel: Expeed7Model {
        let idx = modelPopup.indexOfSelectedItem
        if idx >= 0 && idx < Expeed7Model.all.count {
            return Expeed7Model.all[idx]
        }
        return Expeed7Model.all[0]
    }

    @objc private func onModelChanged() {
        let cur = payloadField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if cur.isEmpty || cur.hasPrefix("builtin:") || cur.contains("SAPPLED.BIN") {
            payloadField.stringValue = "builtin:\(selectedModel.code)"
        }
        updateBootGuide()
    }

    @objc private func onRefreshDisks() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        coord.runner.runSingle(CLICommandBuilder.sappDisks(bin: bin, lang: coord.currentLocale)) { [weak self] res in
            guard let self else { return }
            let missingSubcmd = !res.succeeded && res.exitCode == 2 && res.output.lowercased().contains("unknown")
            if missingSubcmd {
                self.runDiskutilFallback()
                return
            }
            let parsed = OutputParsers.parseSappDisks(res.output)
            if !parsed.isEmpty || res.succeeded {
                self.populateDiskPopup(parsed)
            } else {
                self.runDiskutilFallback()
            }
        }
    }

    private func runDiskutilFallback() {
        guard let coord = coordinator else { return }
        coord.runner.runSingle(CLICommandBuilder.diskutilListExternal()) { [weak self] res in
            guard let self else { return }
            self.populateDiskPopup(OutputParsers.parseDiskutilExternal(res.output))
        }
    }

    private func populateDiskPopup(_ disks: [RemovableDiskEntry]) {
        detectedDisks = disks
        diskPopup.removeAllItems()
        if disks.isEmpty {
            diskPopup.addItem(withTitle: L("cli.sapp.disks_none", "No removable storage cards found."))
            return
        }
        for d in disks {
            diskPopup.addItem(withTitle: d.displayLine)
        }
        applyDiskSelection(index: 0)
    }

    @objc private func onDiskSelected() {
        applyDiskSelection(index: diskPopup.indexOfSelectedItem)
    }

    private func applyDiskSelection(index: Int) {
        guard index >= 0 && index < detectedDisks.count else { return }
        let d = detectedDisks[index]
        diskPathField.stringValue = d.devicePath
        if !d.mountPath.isEmpty {
            mountPathField.stringValue = d.mountPath
        }
    }

    @objc private func onPickImage() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            diskPathField.stringValue = p
        }
    }

    @objc private func onPickMountDir() {
        if let dir = UIFactory.pickDirectory(
            title: L("gui.dialog.choose_folder", "Select Folder"),
            canCreate: false,
            initialPath: "/Volumes",
            window: coordinator?.mainWindow
        ) {
            mountPathField.stringValue = dir
        }
    }

    @objc private func onRevealMount() {
        UIFactory.revealInFinder(path: mountPathField.stringValue)
    }

    @objc private func onUnmountDisk() {
        guard let coord = coordinator else { return }
        let rawInput = diskPathField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let blockTarget = OutputParsers.diskutilUnmountTarget(for: rawInput) else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: "Target must be an external disk node (/dev/diskN or /dev/rdiskN, N > 0)."
            )
            return
        }
        coord.runner.runSingle(CLICommandBuilder.diskutilUnmount(diskNode: blockTarget)) { _ in }
    }

    private func applyInspectResult(_ output: String) {
        let info = OutputParsers.parseCardInspect(output)
        if let ready = info.bootFWReady {
            UIFactory.updateBadge(
                inspectBadge,
                text: ready ? "BOOTFW READY" : "NOT READY",
                color: ready ? .systemGreen : .systemOrange
            )
        } else {
            UIFactory.updateBadge(inspectBadge, text: "ERROR", color: .systemRed)
        }
    }

    @objc private func onCardInspect() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let target = diskPathField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify a target disk (/dev/rdiskN) or image file.")
            return
        }
        let lang = coord.currentLocale
        coord.runner.runSingle(CLICommandBuilder.cardInspect(bin: bin, diskOrImage: target, lang: lang)) { [weak self] res in
            guard let self else { return }
            let low = res.output.lowercased()
            let needsAdmin = !res.succeeded
                && target.hasPrefix("/dev/")
                && (low.contains("permission denied") || low.contains("operation not permitted"))
            if needsAdmin, OutputParsers.diskutilUnmountTarget(for: target) != nil {
                coord.appendLog("[INFO] Raw device inspect requires macOS administrator privileges; requesting authorization...\n")
                let elev = CLICommandBuilder.cardInspectElevated(bin: bin, diskOrImage: target, lang: lang)
                coord.runner.runSingle(elev) { [weak self] res2 in
                    self?.applyInspectResult(res2.output)
                }
                return
            }
            self.applyInspectResult(res.output)
        }
    }

    @objc private func onCardMBR() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let target = diskPathField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify a target disk or image file.")
            return
        }
        let isRawDev = target.hasPrefix("/dev/")
        var blockTarget = ""
        var rawTarget = target
        if isRawDev {
            guard let blk = OutputParsers.diskutilUnmountTarget(for: target) else {
                ConfirmationDialog.infoAlert(
                    title: L("gui.dialog.error_title", "Error"),
                    message: isZH
                        ? "安全拦截：仅允许对外部磁盘节点（/dev/diskN 或 /dev/rdiskN，N > 0）提权操作，禁止操作 /dev/disk0。"
                        : "Safety refusal: raw elevation is restricted to external disk nodes (/dev/diskN or /dev/rdiskN, N > 0); /dev/disk0 is forbidden."
                )
                return
            }
            blockTarget = blk
            rawTarget = OutputParsers.rawDiskPath(for: blk)
        }
        let details = isRawDev
            ? (isZH
                ? "将请求 macOS 管理员授权（密码 / Touch ID），自动卸载 \(blockTarget)、对 \(rawTarget) 执行无损 GPT->MBR 转换并重新挂载。"
                : "Will request macOS administrator privileges (password / Touch ID), unmount \(blockTarget), convert \(rawTarget) GPT->MBR, and remount.")
            : (isZH ? "将直接对本地镜像文件执行无损 GPT->MBR 转换。" : "Will convert local disk image file GPT->MBR.")
        let confirmed = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: LT("gui.dialog.warn_card_mbr", "Convert GPT to MBR and wipe GPT headers on {target}.", ["target": rawTarget]),
            details: details
        )
        guard confirmed else {
            coord.appendLog("[CANCELLED] GPT->MBR cancelled.\n")
            return
        }
        let spec = isRawDev
            ? CLICommandBuilder.cardMBRElevated(bin: bin, blockDisk: blockTarget, rawDisk: rawTarget, lang: coord.currentLocale)
            : CLICommandBuilder.cardMBR(bin: bin, diskOrImage: target, lang: coord.currentLocale)
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self, res.succeeded, isRawDev else { return }
            self.onRefreshDisks()
        }
    }

    @objc private func onCardFormat() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let target = diskPathField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify a target disk or image file.")
            return
        }
        let isRawDev = target.hasPrefix("/dev/")
        var blockTarget = ""
        var rawTarget = target
        if isRawDev {
            guard let blk = OutputParsers.diskutilUnmountTarget(for: target) else {
                ConfirmationDialog.infoAlert(
                    title: L("gui.dialog.error_title", "Error"),
                    message: isZH
                        ? "安全拦截：仅允许对外部磁盘节点（/dev/diskN 或 /dev/rdiskN，N > 0）提权操作，禁止操作 /dev/disk0。"
                        : "Safety refusal: raw elevation is restricted to external disk nodes (/dev/diskN or /dev/rdiskN, N > 0); /dev/disk0 is forbidden."
                )
                return
            }
            blockTarget = blk
            rawTarget = OutputParsers.rawDiskPath(for: blk)
        }
        let cleanLabel = CLICommandBuilder.sanitizeFAT32Label(labelField.stringValue)
        labelField.stringValue = cleanLabel
        let details = isRawDev
            ? (isZH
                ? "将请求 macOS 管理员授权（密码 / Touch ID），自动卸载 \(blockTarget)、将 \(rawTarget) 格式化为 MBR+FAT32 并重新挂载。"
                : "Will request macOS administrator privileges (password / Touch ID), unmount \(blockTarget), format \(rawTarget) as MBR+FAT32, and remount.")
            : (isZH ? "将直接对本地镜像文件执行 MBR+FAT32 格式化。" : "Will format local disk image file as MBR+FAT32.")
        let confirmed = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: LT("gui.dialog.warn_card_format", "DESTRUCTIVE: Erase {target} and format as MBR + FAT32 (label={label}). All existing data will be lost.", [
                "target": rawTarget,
                "label": cleanLabel
            ]),
            details: details
        )
        guard confirmed else {
            coord.appendLog("[CANCELLED] MBR+FAT32 format cancelled.\n")
            return
        }
        let spec = isRawDev
            ? CLICommandBuilder.cardFormatElevated(bin: bin, blockDisk: blockTarget, rawDisk: rawTarget, label: cleanLabel, lang: coord.currentLocale)
            : CLICommandBuilder.cardFormat(bin: bin, diskOrImage: target, label: cleanLabel, lang: coord.currentLocale)
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self, res.succeeded, isRawDev else { return }
            self.onRefreshDisks()
        }
    }

    @objc private func onPickPayload() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            payloadField.stringValue = p
        }
    }

    @objc private func onStagePayload() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        var payload = payloadField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if payload.isEmpty {
            payload = "builtin:\(selectedModel.code)"
            payloadField.stringValue = payload
        }
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify mounted card root (e.g. /Volumes/NKNREC).")
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        coord.runner.runSingle(CLICommandBuilder.cardStage(bin: bin, mountPath: mount, payloadPath: payload, lang: coord.currentLocale)) { _ in }
    }

    private static func discoverDefaultNKNMod() -> String? {
        let fm = FileManager.default
        let execURL = URL(fileURLWithPath: CommandLine.arguments.first ?? "").standardizedFileURL
        let appParent = execURL.deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let candidates = [
            appParent.appendingPathComponent("nknmod/NKNMOD.BIN").path,
            URL(fileURLWithPath: fm.currentDirectoryPath).appendingPathComponent("dist/nknmod/NKNMOD.BIN").path
        ]
        for c in candidates {
            if fm.isReadableFile(atPath: c) {
                return c
            }
        }
        return nil
    }

    @objc private func onVerifyCard() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify mounted card root (e.g. /Volumes/NKNREC).")
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        coord.runner.runSingle(CLICommandBuilder.cardVerify(bin: bin, mountPath: mount, lang: coord.currentLocale)) { [weak self] res in
            guard let self else { return }
            UIFactory.updateBadge(
                self.inspectBadge,
                text: res.succeeded ? "CARD VERIFIED" : "CHECK ISSUES",
                color: res.succeeded ? .systemGreen : .systemOrange
            )
        }
    }

    @objc private func onOneClickRescue() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify mounted card root (e.g. /Volumes/NKNREC).")
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        let steps = CLICommandBuilder.cardOneClickRescueSteps(
            bin: bin,
            mountPath: mount,
            model: selectedModel.code,
            payloadPath: payloadField.stringValue,
            egPath: offlineEGField.stringValue,
            backupScope: selectedAutoBackupScope.cliValue,
            lang: coord.currentLocale
        )
        coord.runner.runSequence(steps, stopOnError: true) { [weak self] results in
            guard let self else { return }
            let allOK = results.count == steps.count && results.allSatisfy(\.succeeded)
            UIFactory.updateBadge(
                self.inspectBadge,
                text: allOK ? "CARD READY" : "CHECK LOG",
                color: allOK ? .systemGreen : .systemOrange
            )
        }
    }

    @objc private func onPickNKNMod() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            nknmodField.stringValue = p
        }
    }

    @objc private func onStageNKNMod() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        let modPath = nknmodField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !modPath.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify both mounted card root and NKNMOD.BIN file.")
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        coord.runner.runSingle(CLICommandBuilder.cardStageNKNMod(bin: bin, mountPath: mount, modPath: modPath, lang: coord.currentLocale)) { _ in }
    }

    private func applyWave4Result(_ output: String, succeeded: Bool) {
        if let summary = OutputParsers.parseZ8CardStageJSON(output) {
            lastWave4Summary = summary
            wave4SummaryLabel.stringValue = summary.compactSummaryLine(isZH: isZH)
            let ok = succeeded && summary.ok && summary.slot5ViolationsCount == 0
            let badgeText: String
            if ok {
                badgeText = summary.hasSubjEyeNKX ? "WAVE-4 + SEYE OK" : "WAVE-4 OK"
            } else if summary.slot5ViolationsCount > 0 {
                badgeText = "SLOT-5 LOCK FAIL"
            } else {
                badgeText = "CHECK ISSUES"
            }
            UIFactory.updateBadge(wave4Badge, text: badgeText, color: ok ? .systemGreen : .systemOrange)
        } else {
            UIFactory.updateBadge(wave4Badge, text: succeeded ? "DONE" : "ERROR", color: succeeded ? .systemGreen : .systemRed)
        }
    }

    @objc private func onStageWave4() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify mounted card root (e.g. /Volumes/NKNREC).")
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        var distDir = ""
        let modText = nknmodField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if !modText.isEmpty {
            let candidate = URL(fileURLWithPath: modText).deletingLastPathComponent().path
            if FileManager.default.fileExists(atPath: (candidate as NSString).appendingPathComponent("NKNMOD.BIN")) {
                distDir = candidate
            }
        }
        if distDir.isEmpty, let resolved = PayloadLocator.resolveDefaultNKNModDir() {
            distDir = resolved
        }
        let bootOrder = bootOrderPopup.selectedItem?.title ?? "sd-first"
        let includeStub = (chkIncludeStub.state == .on)
        let spec = CLICommandBuilder.z8CardStage(
            bin: bin,
            cardPath: mount,
            distDir: distDir,
            bootOrder: bootOrder,
            includeStub: includeStub,
            dryRun: false,
            asJSON: true,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            self?.applyWave4Result(res.output, succeeded: res.succeeded)
        }
    }

    @objc private func onAuditZ8Card() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify mounted card root (e.g. /Volumes/NKNREC).")
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        let spec = CLICommandBuilder.z8CardVerify(
            bin: bin,
            cardPath: mount,
            asJSON: true,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            self?.applyWave4Result(res.output, succeeded: res.succeeded)
        }
    }

    @objc private func onPickOfflineEG() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            offlineEGField.stringValue = p
        }
    }

    @objc private func onPrepOffline() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        let egPath = offlineEGField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !egPath.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Specify both mounted volume and EG firmware image.")
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        coord.runner.runSingle(CLICommandBuilder.cardPrepOffline(
            bin: bin,
            mountPath: mount,
            model: selectedModel.code,
            egPath: egPath,
            lang: coord.currentLocale
        )) { _ in }
    }

    private var selectedAutoBackupScope: CardBackupScopeOption {
        let idx = autoBkpScopePopup.indexOfSelectedItem
        if idx >= 0 && idx < CardBackupScopeOption.all.count {
            return CardBackupScopeOption.all[idx]
        }
        return CardBackupScopeOption.all[0]
    }

    private var selectedGenericProfile: GenericSAPPProfile {
        let idx = genericProfilePopup.indexOfSelectedItem
        if idx >= 0 && idx < GenericSAPPProfile.all.count {
            return GenericSAPPProfile.all[idx]
        }
        return GenericSAPPProfile.all[0]
    }

    @objc private func onWriteNknbkp() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: isZH
                    ? "请先指定已挂载的 FAT32 存储卡根目录（如 /Volumes/NKNREC）。"
                    : "Specify the mounted FAT32 SD card root (e.g. /Volumes/NKNREC)."
            )
            return
        }
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        coord.runner.runSingle(CLICommandBuilder.cardPrepBackup(
            bin: bin,
            mountPath: mount,
            scope: selectedAutoBackupScope.cliValue,
            model: selectedModel.code,
            lang: coord.currentLocale
        )) { _ in }
    }

    @objc private func onStageCustom() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawMount = mountPathField.stringValue.trimmingCharacters(in: .newlines)
        guard !rawMount.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: isZH
                    ? "请先指定已挂载的存储卡根目录（如 /Volumes/NKNREC）。"
                    : "Specify the mounted card root (e.g. /Volumes/NKNREC)."
            )
            return
        }
        guard let discHex = CLICommandBuilder.parseCustomDiscHex(customDiscField.stringValue) else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: isZH
                    ? "机型辨识码必须为十六进制 0x01..0xFF（例如 0x08）。"
                    : "Model discriminator must be hex 0x01..0xFF (e.g. 0x08)."
            )
            return
        }
        customDiscField.stringValue = discHex
        let mount = OutputParsers.resolveExistingMountPath(rawMount)
        if mount != rawMount {
            mountPathField.stringValue = mount
        }
        coord.runner.runSingle(CLICommandBuilder.cardStageCustom(
            bin: bin,
            mountPath: mount,
            profile: selectedGenericProfile.id,
            discHex: discHex,
            lang: coord.currentLocale
        )) { _ in }
    }

    @objc private func onExportCustom() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        guard let discHex = CLICommandBuilder.parseCustomDiscHex(customDiscField.stringValue) else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: isZH
                    ? "机型辨识码必须为十六进制 0x01..0xFF（例如 0x08）。"
                    : "Model discriminator must be hex 0x01..0xFF (e.g. 0x08)."
            )
            return
        }
        customDiscField.stringValue = discHex
        let panel = NSSavePanel()
        panel.title = L("gui.card.btn_export_custom", "Export .BIN")
        panel.nameFieldStringValue = "SAPPLED.BIN"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            coord.runner.runSingle(CLICommandBuilder.sappGenCustom(
                bin: bin,
                profile: selectedGenericProfile.id,
                discHex: discHex,
                outPath: url.path,
                lang: coord.currentLocale
            )) { _ in }
        }
    }
}
