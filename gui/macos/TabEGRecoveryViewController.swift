// SPDX-License-Identifier: Apache-2.0
// TabEGRecoveryViewController.swift — Tab 4: Offline Validators (verify-sapp,
// verify-eg, verify-li), Online flash-eg (typed-YES + BootFW/Tail CRC gate),
// and card-recover trigger (typed-YES).

import AppKit
import Foundation

@MainActor
final class TabEGRecoveryViewController: NSViewController, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false

    private let lblSAPP = UIFactory.label("SAPP File", width: 70, secondary: true)
    private let sappField = UIFactory.textField(placeholder: "nknboot-z8-SAPPLED.BIN")
    private var btnPickSAPP: NSButton!
    private var btnVerifySAPP: NSButton!

    private let lblLI = UIFactory.label("LI File", width: 70, secondary: true)
    private let liField = UIFactory.textField(placeholder: "li_nisi.bin / Z_8_0312.bin")
    private var btnPickLI: NSButton!
    private var btnVerifyLI: NSButton!

    private let lblPort = UIFactory.label("Port", width: 70, secondary: true)
    private let portField = UIFactory.textField(placeholder: "/dev/cu.usbmodem* (Scan Ports)", initial: "", width: 220)
    private let lblModel = UIFactory.label("Model", secondary: true)
    private let modelPopup = NSPopUpButton(frame: .zero, pullsDown: false)

    private let lblEG = UIFactory.label("EG File", width: 70, secondary: true)
    private let egField = UIFactory.textField(placeholder: "eg_stock.bin / Z_8_0312.bin")
    private var btnPickEG: NSButton!
    private var btnVerifyEG: NSButton!

    private var btnFlashEG: NSButton!
    private var btnCardRecover: NSButton!

    private let lblFWPkg = UIFactory.label("FW / MLZ", width: 70, secondary: true)
    private let fwPkgField = UIFactory.textField(placeholder: "MLZ*.bin / fw*.bin / Z_8_0312.bin")
    private var btnPickFWPkg: NSButton!
    private let chkLensGrid = NSButton(checkboxWithTitle: "262B Grid", target: nil, action: nil)
    private var btnUnpackFW: NSButton!

    private let lblUnpackOut = UIFactory.label("Out Dir", width: 70, secondary: true)
    private let unpackOutField = UIFactory.textField(placeholder: "~/nknopen-unpacked")
    private var btnPickUnpackOut: NSButton!
    private var btnRevealUnpackOut: NSButton!

    init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func loadView() {
        let (scroll, root) = UIFactory.scrollableTabContent()
        self.view = scroll

        // Offline SAPP & LI validators (defaults to built-in bundled SAPP for selected model)
        sappField.stringValue = "builtin:\(coordinator?.sharedSappModel ?? "Z8")"
        btnPickSAPP = UIFactory.button("Browse", target: self, action: #selector(onPickSAPP))
        btnVerifySAPP = UIFactory.button("Verify SAPP", target: self, action: #selector(onVerifySAPP))

        let rowSAPP = UIFactory.rowStack()
        rowSAPP.addArrangedSubview(lblSAPP)
        sappField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true
        rowSAPP.addArrangedSubview(sappField)
        rowSAPP.addArrangedSubview(btnPickSAPP)
        rowSAPP.addArrangedSubview(btnVerifySAPP)
        root.addArrangedSubview(rowSAPP)

        btnPickLI = UIFactory.button("Browse", target: self, action: #selector(onPickLI))
        btnVerifyLI = UIFactory.button("Verify LI", target: self, action: #selector(onVerifyLI))

        let rowLI = UIFactory.rowStack()
        rowLI.addArrangedSubview(lblLI)
        liField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true
        rowLI.addArrangedSubview(liField)
        rowLI.addArrangedSubview(btnPickLI)
        rowLI.addArrangedSubview(btnVerifyLI)
        root.addArrangedSubview(rowLI)

        UIFactory.addDivider(to: root)

        // Single Model + Port + EG Image picker shared by Verify EG and Online Flash EG (zero duplicate pickers)
        portField.stringValue = coordinator?.sharedSappPort ?? ""
        portField.target = self
        portField.action = #selector(onPortEdited)

        for m in Expeed7Model.all {
            modelPopup.addItem(withTitle: m.code)
        }
        modelPopup.target = self
        modelPopup.action = #selector(onModelEdited)
        modelPopup.translatesAutoresizingMaskIntoConstraints = false

        let rowTarget = UIFactory.rowStack()
        rowTarget.addArrangedSubview(lblPort)
        rowTarget.addArrangedSubview(portField)
        rowTarget.addArrangedSubview(lblModel)
        rowTarget.addArrangedSubview(modelPopup)
        root.addArrangedSubview(rowTarget)

        btnPickEG = UIFactory.button("Browse", target: self, action: #selector(onPickEG))
        btnVerifyEG = UIFactory.button("Verify EG", target: self, action: #selector(onVerifyEG))

        let rowEG = UIFactory.rowStack()
        rowEG.addArrangedSubview(lblEG)
        egField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true
        rowEG.addArrangedSubview(egField)
        rowEG.addArrangedSubview(btnPickEG)
        rowEG.addArrangedSubview(btnVerifyEG)
        root.addArrangedSubview(rowEG)

        btnFlashEG = UIFactory.button("Flash EG", target: self, action: #selector(onFlashEG), destructive: true)
        btnCardRecover = UIFactory.button("Card Recover", target: self, action: #selector(onCardRecover), destructive: true)

        let rowActions = UIFactory.rowStack(spacing: 12)
        rowActions.addArrangedSubview(btnFlashEG)
        rowActions.addArrangedSubview(btnCardRecover)
        root.addArrangedSubview(rowActions)

        UIFactory.addDivider(to: root)

        // Offline Firmware / Lens MLZ & NikonF Unpacker (auto-detects zero-key LENSFF or legacy camera .bin)
        btnPickFWPkg = UIFactory.button("Browse", target: self, action: #selector(onPickFWPkg))
        chkLensGrid.state = .off
        chkLensGrid.translatesAutoresizingMaskIntoConstraints = false
        btnUnpackFW = UIFactory.button("Unpack FW / MLZ", target: self, action: #selector(onUnpackFW), primary: true)

        let rowFW = UIFactory.rowStack()
        rowFW.addArrangedSubview(lblFWPkg)
        fwPkgField.widthAnchor.constraint(greaterThanOrEqualToConstant: 320).isActive = true
        rowFW.addArrangedSubview(fwPkgField)
        rowFW.addArrangedSubview(btnPickFWPkg)
        rowFW.addArrangedSubview(chkLensGrid)
        rowFW.addArrangedSubview(btnUnpackFW)
        root.addArrangedSubview(rowFW)

        btnPickUnpackOut = UIFactory.button("Browse", target: self, action: #selector(onPickUnpackOut))
        btnRevealUnpackOut = UIFactory.button("Reveal", target: self, action: #selector(onRevealUnpackOut))

        let rowUnpackOut = UIFactory.rowStack()
        rowUnpackOut.addArrangedSubview(lblUnpackOut)
        unpackOutField.widthAnchor.constraint(greaterThanOrEqualToConstant: 320).isActive = true
        rowUnpackOut.addArrangedSubview(unpackOutField)
        rowUnpackOut.addArrangedSubview(btnPickUnpackOut)
        rowUnpackOut.addArrangedSubview(btnRevealUnpackOut)
        root.addArrangedSubview(rowUnpackOut)

        isUIBuilt = true
        syncFromSharedSettings()
        applyLocalization()
    }

    func applyLocalization() {
        guard isViewLoaded, isUIBuilt else { return }
        lblSAPP.stringValue = L("gui.rescue.lbl_sapp_file", "SAPP File")
        btnPickSAPP.title = L("gui.rescue.btn_browse", "Browse")
        btnVerifySAPP.title = L("gui.rescue.btn_verify_sapp", "Verify SAPP")

        lblLI.stringValue = L("gui.rescue.lbl_li_file", "LI File")
        btnPickLI.title = L("gui.rescue.btn_browse", "Browse")
        btnVerifyLI.title = L("gui.rescue.btn_verify_li", "Verify LI")

        lblPort.stringValue = L("gui.rescue.lbl_port", "Port")
        lblModel.stringValue = L("gui.rescue.lbl_model", "Model")
        lblEG.stringValue = L("gui.rescue.lbl_eg_file", "EG File")
        btnPickEG.title = L("gui.rescue.btn_browse", "Browse")
        btnVerifyEG.title = L("gui.rescue.btn_verify_eg", "Verify EG")
        btnFlashEG.title = L("gui.rescue.btn_flash_eg", "Flash EG")
        btnCardRecover.title = L("gui.rescue.btn_card_recover", "Card Recover")

        lblFWPkg.stringValue = L("gui.rescue.lbl_fw_pkg", "FW / MLZ")
        btnPickFWPkg.title = L("gui.rescue.btn_browse", "Browse")
        chkLensGrid.title = L("gui.rescue.chk_lens_grid", "262B Grid")
        btnUnpackFW.title = L("gui.rescue.btn_unpack_fw", "Unpack FW / MLZ")
        lblUnpackOut.stringValue = L("gui.rescue.lbl_unpack_out", "Out Dir")
        btnPickUnpackOut.title = L("gui.rescue.btn_browse", "Browse")
        btnRevealUnpackOut.title = L("gui.backup.btn_open_finder", "Reveal")
    }

    func syncFromSharedSettings() {
        guard isViewLoaded, isUIBuilt, let coord = coordinator else { return }
        if portField.stringValue != coord.sharedSappPort {
            portField.stringValue = coord.sharedSappPort
        }
        if let idx = modelPopup.itemTitles.firstIndex(of: coord.sharedSappModel) {
            modelPopup.selectItem(at: idx)
        }
        let curSapp = sappField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if curSapp.isEmpty || curSapp.hasPrefix("builtin:") {
            sappField.stringValue = "builtin:\(currentModel())"
        }
    }

    private func currentPort() -> String {
        return portField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func requirePort() -> String? {
        let p = currentPort()
        if p.isEmpty {
            let msg = (coordinator?.currentLocale == "zh-CN")
                ? "当前未选择端口。请先在「全量备份」页点击「扫描端口」选择真机串口（/dev/cu.usbmodem*），或手动输入 sim:Z8 测试模拟器。"
                : "No port selected. Scan for a real /dev/cu.usbmodem* port in SAPP Backup, or enter sim:Z8 explicitly for simulator testing."
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: msg)
            return nil
        }
        return p
    }

    private func currentModel() -> String {
        return modelPopup.titleOfSelectedItem ?? "Z8"
    }

    @objc private func onPortEdited() {
        guard let coord = coordinator else { return }
        coord.sharedSappPort = currentPort()
        coord.notifySharedSappSettingsChanged(from: self)
    }

    @objc private func onModelEdited() {
        let m = currentModel()
        let curSapp = sappField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if curSapp.isEmpty || curSapp.hasPrefix("builtin:") {
            sappField.stringValue = "builtin:\(m)"
        }
        guard let coord = coordinator else { return }
        coord.sharedSappModel = m
        coord.notifySharedSappSettingsChanged(from: self)
    }

    @objc private func onPickSAPP() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            sappField.stringValue = p
        }
    }

    @objc private func onVerifySAPP() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        var path = sappField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if path.isEmpty {
            path = "builtin:\(currentModel())"
            sappField.stringValue = path
        }
        coord.runner.runSingle(CLICommandBuilder.verifySAPP(bin: bin, filePath: path, lang: coord.currentLocale)) { _ in }
    }

    @objc private func onPickLI() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            liField.stringValue = p
        }
    }

    @objc private func onVerifyLI() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let path = liField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !path.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Select an LI image file.")
            return
        }
        coord.runner.runSingle(CLICommandBuilder.verifyLI(bin: bin, filePath: path, lang: coord.currentLocale)) { _ in }
    }

    @objc private func onPickEG() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            egField.stringValue = p
        }
    }

    @objc private func onVerifyEG() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let path = egField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !path.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Select an unpacked EG firmware file.")
            return
        }
        coord.runner.runSingle(CLICommandBuilder.verifyEG(bin: bin, model: currentModel(), filePath: path, lang: coord.currentLocale)) { _ in }
    }

    @objc private func onFlashEG() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let path = egField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !path.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Select an unpacked EG firmware file before flashing.")
            return
        }
        onPortEdited()
        guard let port = requirePort() else { return }
        let model = currentModel()
        let confirmed = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: LT("gui.dialog.warn_flash_eg", "Flash unpacked EG to {model} writable NOR (0x160000+) via {port}. BootFW and tail remain hard-locked and CRC-verified.", [
                "model": model,
                "port": port
            ]),
            details: "Image: \(path)\nGate: Pre-validates EG CRC-16-XMODEM; verifies BootFW (0..0x15FFFF) & Tail CRC-32 unchanged."
        )
        guard confirmed else {
            coord.appendLog("[CANCELLED] flash-eg cancelled.\n")
            return
        }
        coord.runner.runSingle(CLICommandBuilder.flashEG(bin: bin, port: port, model: model, egPath: path, lang: coord.currentLocale)) { _ in }
    }

    @objc private func onCardRecover() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        onPortEdited()
        guard let port = requirePort() else { return }
        let model = currentModel()
        let confirmed = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: LT("gui.dialog.warn_card_recover", "Run target-side NKNREC.TXT recovery via {port}.", ["port": port]),
            details: "Model: \(model) | Reads EG_STOCK.BIN from FAT32 card with SHA-256 + BootFW/Tail CRC-32 safety gates."
        )
        guard confirmed else {
            coord.appendLog("[CANCELLED] card-recover cancelled.\n")
            return
        }
        coord.runner.runSingle(CLICommandBuilder.cardRecover(bin: bin, port: port, model: model, lang: coord.currentLocale)) { _ in }
    }

    @objc private func onPickFWPkg() {
        if let p = UIFactory.pickFile(title: L("gui.dialog.choose_file", "Select File"), window: coordinator?.mainWindow) {
            fwPkgField.stringValue = p
            if unpackOutField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let u = URL(fileURLWithPath: p)
                let stem = u.deletingPathExtension().lastPathComponent
                unpackOutField.stringValue = u.deletingLastPathComponent().appendingPathComponent(stem + "_unpacked").path
            }
        }
    }

    @objc private func onPickUnpackOut() {
        if let dir = UIFactory.pickDirectory(
            title: L("gui.dialog.choose_folder", "Select Folder"),
            canCreate: true,
            window: coordinator?.mainWindow
        ) {
            unpackOutField.stringValue = dir
        }
    }

    @objc private func onRevealUnpackOut() {
        UIFactory.revealInFinder(path: unpackOutField.stringValue)
    }

    @objc private func onUnpackFW() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let pkgPath = fwPkgField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pkgPath.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Select a Nikon firmware or lens MLZ/LENSFF .bin file first.")
            return
        }
        let outDir = unpackOutField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let grid = (chkLensGrid.state == .on)
        coord.runner.runSingle(CLICommandBuilder.fwUnpack(bin: bin, filePath: pkgPath, outDir: outDir, grid: grid, lang: coord.currentLocale)) { _ in }
    }
}
