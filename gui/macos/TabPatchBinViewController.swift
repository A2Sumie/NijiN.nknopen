// SPDX-License-Identifier: Apache-2.0
// TabPatchBinViewController.swift — Tab 7: ml_stub Official Z8 v3.12 Firmware .bin Patcher.
// Zero-key, zero-Nikon-bytes offline inspection, SHA-256 whitelist gating,
// Cave #0 + 1-word hook patching, independent CRC/diff verification, and stock revert.

import AppKit
import Foundation

@MainActor
private final class PatchBinReadoutBar: NSView {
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
final class TabPatchBinViewController: NSViewController, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false
    private var lastInspect: Z8BinInspectSummary?

    // Row 1: Official Firmware .bin input & Inspect
    private let lblInBin = UIFactory.label("Official .bin", width: 88, secondary: true)
    private let inBinField = UIFactory.textField(placeholder: "Z_8_0312.bin")
    private var btnPickInBin: NSButton!
    private var btnInspectBin: NSButton!
    private let whitelistBadge = UIFactory.badgeLabel("UNCHECKED", color: .secondaryLabelColor)

    // 2x4 Inspect Readout Bar
    private let capPkg = TabPatchBinViewController.makeCaption("Package / SHA-1")
    private let capWhitelist = TabPatchBinViewController.makeCaption("Whitelist (5/5)")
    private let capIdentity = TabPatchBinViewController.makeCaption("EG Identity")
    private let capState = TabPatchBinViewController.makeCaption("EG State / Hook")
    private let capGuards = TabPatchBinViewController.makeCaption("Guards + Canary")
    private let capCave = TabPatchBinViewController.makeCaption("Cave #0 / CRC-32")
    private let capFeat = TabPatchBinViewController.makeCaption("FEAT_CRC32 Ops")
    private let capManifest = TabPatchBinViewController.makeCaption("Manifest")

    private let valPkg = TabPatchBinViewController.makeValue("-")
    private let valWhitelist = TabPatchBinViewController.makeValue("-")
    private let valIdentity = TabPatchBinViewController.makeValue("-")
    private let valState = TabPatchBinViewController.makeValue("-")
    private let valGuards = TabPatchBinViewController.makeValue("-")
    private let valCave = TabPatchBinViewController.makeValue("-")
    private let valFeat = TabPatchBinViewController.makeValue("-")
    private let valManifest = TabPatchBinViewController.makeValue("-")

    // Compact 5-module table summary line
    private let lblModules = UIFactory.label("Modules", width: 88, secondary: true)
    private let modulesLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "-")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()

    // Row 2: ml_stub.bin & ml_stub.txt manifest
    private let lblStub = UIFactory.label("ml_stub.bin", width: 88, secondary: true)
    private let stubField = UIFactory.textField(placeholder: "dist/nknmod/ml_stub.bin")
    private var btnPickStub: NSButton!

    private let lblManifest = UIFactory.label("Manifest", width: 88, secondary: true)
    private let manifestField = UIFactory.textField(placeholder: "dist/nknmod/ml_stub.txt")
    private var btnPickManifest: NSButton!

    // Row 3: Output .bin path
    private let lblOutBin = UIFactory.label("Output .bin", width: 88, secondary: true)
    private let outBinField = UIFactory.textField(placeholder: "Z_8_0313.bin")
    private var btnSaveOutBin: NSButton!
    private var btnRevealOut: NSButton!

    // Row 4: Version / Tag / Mode checkboxes
    private let lblVersion = UIFactory.label("Version", width: 88, secondary: true)
    private let versionField = UIFactory.textField(placeholder: "03.13", initial: "03.13", width: 72)
    private let lblTag = UIFactory.label("Tag", width: 32, secondary: true)
    private let tagField = UIFactory.textField(placeholder: "m0", initial: "m0", width: 52)
    private let chkKeepVersion = NSButton(checkboxWithTitle: "Keep Version", target: nil, action: nil)
    private let chkUpgrade = NSButton(checkboxWithTitle: "Upgrade Existing Stub", target: nil, action: nil)

    // Row 5: Actions
    private let lblActions = UIFactory.label("Actions", width: 88, secondary: true)
    private var btnPatchVerify: NSButton!
    private var btnVerifyOnly: NSButton!
    private var btnRevertStock: NSButton!

    // Row 6: 4-step pipeline status indicators
    private let lblPipeline = UIFactory.label("Pipeline", width: 88, secondary: true)
    private let step1Badge = UIFactory.badgeLabel("1. Decrypt/SHA-1", color: .secondaryLabelColor)
    private let step2Badge = UIFactory.badgeLabel("2. Whitelist 5/5", color: .secondaryLabelColor)
    private let step3Badge = UIFactory.badgeLabel("3. Cave #0 + Hook", color: .secondaryLabelColor)
    private let step4Badge = UIFactory.badgeLabel("4. CRC/Diff Verify", color: .secondaryLabelColor)

    // Row 7: Safety Notice
    private let lblNotice = UIFactory.label("Safety", width: 88, secondary: true)
    private let noticeLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.systemFont(ofSize: 11.5, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()

    init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    private var isZH: Bool {
        I18nManager.shared.currentLocale == "zh-CN"
    }

    private static func makeCaption(_ text: String) -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.systemFont(ofSize: 10.5, weight: .medium)
        tf.textColor = .secondaryLabelColor
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    private static func makeValue(_ text: String) -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .semibold)
        tf.textColor = .labelColor
        tf.isSelectable = true
        tf.lineBreakMode = .byTruncatingMiddle
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    private func makeCell(caption: NSTextField, value: NSTextField) -> NSStackView {
        let col = NSStackView(views: [caption, value])
        col.orientation = .vertical
        col.alignment = .leading
        col.spacing = 2
        col.translatesAutoresizingMaskIntoConstraints = false
        col.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return col
    }

    override func loadView() {
        let (scroll, root) = UIFactory.scrollableTabContent()
        self.view = scroll

        // Row 1: Official Firmware .bin input
        btnPickInBin = UIFactory.button("Browse", target: self, action: #selector(onPickInBin))
        btnInspectBin = UIFactory.button("Inspect .bin", target: self, action: #selector(onInspectBin), primary: true)

        let rowIn = UIFactory.rowStack()
        rowIn.addArrangedSubview(lblInBin)
        inBinField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true
        rowIn.addArrangedSubview(inBinField)
        rowIn.addArrangedSubview(btnPickInBin)
        rowIn.addArrangedSubview(btnInspectBin)
        rowIn.addArrangedSubview(whitelistBadge)
        UIFactory.addFullWidth(rowIn, to: root)

        // Readout Bar (2 rows x 4 cells)
        let bar = PatchBinReadoutBar()
        bar.translatesAutoresizingMaskIntoConstraints = false

        let rA = NSStackView(views: [
            makeCell(caption: capPkg, value: valPkg),
            makeCell(caption: capWhitelist, value: valWhitelist),
            makeCell(caption: capIdentity, value: valIdentity),
            makeCell(caption: capState, value: valState)
        ])
        rA.orientation = .horizontal
        rA.distribution = .fillEqually
        rA.alignment = .top
        rA.spacing = 12
        rA.translatesAutoresizingMaskIntoConstraints = false

        let rB = NSStackView(views: [
            makeCell(caption: capGuards, value: valGuards),
            makeCell(caption: capCave, value: valCave),
            makeCell(caption: capFeat, value: valFeat),
            makeCell(caption: capManifest, value: valManifest)
        ])
        rB.orientation = .horizontal
        rB.distribution = .fillEqually
        rB.alignment = .top
        rB.spacing = 12
        rB.translatesAutoresizingMaskIntoConstraints = false

        let barStack = NSStackView(views: [rA, rB])
        barStack.orientation = .vertical
        barStack.alignment = .leading
        barStack.spacing = 8
        barStack.translatesAutoresizingMaskIntoConstraints = false
        bar.addSubview(barStack)
        NSLayoutConstraint.activate([
            barStack.topAnchor.constraint(equalTo: bar.topAnchor, constant: 10),
            barStack.leadingAnchor.constraint(equalTo: bar.leadingAnchor, constant: 12),
            barStack.trailingAnchor.constraint(equalTo: bar.trailingAnchor, constant: -12),
            barStack.bottomAnchor.constraint(equalTo: bar.bottomAnchor, constant: -10),
            rA.widthAnchor.constraint(equalTo: barStack.widthAnchor),
            rB.widthAnchor.constraint(equalTo: barStack.widthAnchor)
        ])
        UIFactory.addFullWidth(bar, to: root)

        // Modules strip
        let rowMods = UIFactory.rowStack()
        rowMods.alignment = .top
        rowMods.addArrangedSubview(lblModules)
        rowMods.addArrangedSubview(modulesLabel)
        UIFactory.addFullWidth(rowMods, to: root)

        UIFactory.addDivider(to: root)

        // Stub + Manifest inputs (auto-populate from bundled Resources/nknmod or dist/nknmod)
        if let defaultStub = PayloadLocator.resolveDefaultNKNModAsset(relativeName: "ml_stub.bin") {
            stubField.stringValue = defaultStub
        }
        if let defaultManifest = PayloadLocator.resolveDefaultNKNModAsset(relativeName: "ml_stub.txt") {
            manifestField.stringValue = defaultManifest
        }

        btnPickStub = UIFactory.button("Browse", target: self, action: #selector(onPickStub))
        let rowStub = UIFactory.rowStack()
        rowStub.addArrangedSubview(lblStub)
        stubField.widthAnchor.constraint(greaterThanOrEqualToConstant: 420).isActive = true
        rowStub.addArrangedSubview(stubField)
        rowStub.addArrangedSubview(btnPickStub)
        UIFactory.addFullWidth(rowStub, to: root)

        btnPickManifest = UIFactory.button("Browse", target: self, action: #selector(onPickManifest))
        let rowManifest = UIFactory.rowStack()
        rowManifest.addArrangedSubview(lblManifest)
        manifestField.widthAnchor.constraint(greaterThanOrEqualToConstant: 420).isActive = true
        rowManifest.addArrangedSubview(manifestField)
        rowManifest.addArrangedSubview(btnPickManifest)
        UIFactory.addFullWidth(rowManifest, to: root)

        // Output .bin path
        btnSaveOutBin = UIFactory.button("Save As...", target: self, action: #selector(onPickOutBin))
        btnRevealOut = UIFactory.button("Reveal", target: self, action: #selector(onRevealOutBin))
        let rowOut = UIFactory.rowStack()
        rowOut.addArrangedSubview(lblOutBin)
        outBinField.widthAnchor.constraint(greaterThanOrEqualToConstant: 360).isActive = true
        rowOut.addArrangedSubview(outBinField)
        rowOut.addArrangedSubview(btnSaveOutBin)
        rowOut.addArrangedSubview(btnRevealOut)
        UIFactory.addFullWidth(rowOut, to: root)

        // Version / Tag / Checkboxes
        chkKeepVersion.target = self
        chkKeepVersion.action = #selector(onKeepVersionToggled)
        chkKeepVersion.translatesAutoresizingMaskIntoConstraints = false
        chkUpgrade.translatesAutoresizingMaskIntoConstraints = false

        let rowOpts = UIFactory.rowStack(spacing: 10)
        rowOpts.addArrangedSubview(lblVersion)
        rowOpts.addArrangedSubview(versionField)
        rowOpts.addArrangedSubview(lblTag)
        rowOpts.addArrangedSubview(tagField)
        rowOpts.addArrangedSubview(chkKeepVersion)
        rowOpts.addArrangedSubview(chkUpgrade)
        root.addArrangedSubview(rowOpts)

        // Actions Row
        btnPatchVerify = UIFactory.button("Patch & Verify", target: self, action: #selector(onPatchAndVerify), primary: true)
        btnVerifyOnly = UIFactory.button("Verify Patched", target: self, action: #selector(onVerifyOnly))
        btnRevertStock = UIFactory.button("Revert Stock", target: self, action: #selector(onRevertStock), destructive: true)

        let rowAct = UIFactory.rowStack(spacing: 10)
        rowAct.addArrangedSubview(lblActions)
        rowAct.addArrangedSubview(btnPatchVerify)
        rowAct.addArrangedSubview(btnVerifyOnly)
        rowAct.addArrangedSubview(btnRevertStock)
        root.addArrangedSubview(rowAct)

        // Pipeline Steps
        let rowPipe = UIFactory.rowStack(spacing: 8)
        rowPipe.addArrangedSubview(lblPipeline)
        rowPipe.addArrangedSubview(step1Badge)
        rowPipe.addArrangedSubview(step2Badge)
        rowPipe.addArrangedSubview(step3Badge)
        rowPipe.addArrangedSubview(step4Badge)
        root.addArrangedSubview(rowPipe)

        UIFactory.addDivider(to: root)

        // Safety Notice
        let rowNotice = UIFactory.rowStack()
        rowNotice.alignment = .top
        rowNotice.addArrangedSubview(lblNotice)
        rowNotice.addArrangedSubview(noticeLabel)
        UIFactory.addFullWidth(rowNotice, to: root)

        isUIBuilt = true
        applyLocalization()
    }

    func applyLocalization() {
        guard isViewLoaded, isUIBuilt else { return }
        lblInBin.stringValue = L("gui.patchbin.lbl_in", "Official .bin")
        btnPickInBin.title = L("gui.card.btn_browse", "Browse")
        btnInspectBin.title = L("gui.patchbin.btn_inspect", "Inspect .bin")

        capPkg.stringValue = L("gui.patchbin.cap_pkg", "Package / SHA-1")
        capWhitelist.stringValue = L("gui.patchbin.cap_whitelist", "Whitelist (5/5)")
        capIdentity.stringValue = L("gui.patchbin.cap_identity", "EG Identity")
        capState.stringValue = L("gui.patchbin.cap_state", "EG State / Hook")
        capGuards.stringValue = L("gui.patchbin.cap_guards", "Guards + Canary")
        capCave.stringValue = L("gui.patchbin.cap_cave", "Cave #0 / CRC-32")
        capFeat.stringValue = L("gui.patchbin.cap_feat", "FEAT_CRC32 Ops")
        capManifest.stringValue = L("gui.patchbin.cap_manifest", "Manifest")

        lblModules.stringValue = L("gui.patchbin.lbl_modules", "Modules")
        lblStub.stringValue = L("gui.patchbin.lbl_stub", "ml_stub.bin")
        btnPickStub.title = L("gui.card.btn_browse", "Browse")
        lblManifest.stringValue = L("gui.patchbin.lbl_manifest", "Manifest")
        btnPickManifest.title = L("gui.card.btn_browse", "Browse")
        lblOutBin.stringValue = L("gui.patchbin.lbl_out", "Output .bin")
        btnSaveOutBin.title = L("gui.patchbin.btn_save_as", "Save As...")
        btnRevealOut.title = L("gui.backup.btn_open_finder", "Reveal")

        lblVersion.stringValue = L("gui.patchbin.lbl_version", "Version")
        lblTag.stringValue = L("gui.patchbin.lbl_tag", "Tag")
        chkKeepVersion.title = L("gui.patchbin.chk_keep_version", "Keep Version")
        chkUpgrade.title = L("gui.patchbin.chk_upgrade", "Upgrade Existing Stub")

        lblActions.stringValue = L("gui.patchbin.lbl_actions", "Actions")
        btnPatchVerify.title = L("gui.patchbin.btn_patch", "Patch & Verify")
        btnVerifyOnly.title = L("gui.patchbin.btn_verify", "Verify Patched")
        btnRevertStock.title = L("gui.patchbin.btn_revert", "Revert Stock")

        lblPipeline.stringValue = L("gui.patchbin.lbl_pipeline", "Pipeline")
        lblNotice.stringValue = L("gui.patchbin.lbl_safety", "Safety")
        noticeLabel.stringValue = L(
            "gui.patchbin.safety_notice",
            "Clean-room zero-key offline patcher: strictly whitelists official Nikon Z 8 v3.12 (5-module SHA-256 + canonical EG digest + guards + canary), rejects non-official or tampered .bin files, and applies ONLY Cave #0 ml_stub (<= 4096 B) plus a single branch hook. No Nikon bytes or keys are embedded. Use Revert Stock to restore 100% stock Z 8 v3.12 via standard camera menu."
        )
    }

    // MARK: - Helpers

    private func resetPipeline(step1: (String, NSColor), step2: (String, NSColor), step3: (String, NSColor), step4: (String, NSColor)) {
        UIFactory.updateBadge(step1Badge, text: step1.0, color: step1.1)
        UIFactory.updateBadge(step2Badge, text: step2.0, color: step2.1)
        UIFactory.updateBadge(step3Badge, text: step3.0, color: step3.1)
        UIFactory.updateBadge(step4Badge, text: step4.0, color: step4.1)
    }

    private func suggestOutputPath(for inputPath: String) {
        guard outBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        let url = URL(fileURLWithPath: inputPath)
        let verDigits = versionField.stringValue.replacingOccurrences(of: ".", with: "")
        let suffix = verDigits.count == 4 ? verDigits : "0313"
        let suggested = url.deletingLastPathComponent().appendingPathComponent("Z_8_\(suffix).bin").path
        if suggested != inputPath {
            outBinField.stringValue = suggested
        }
    }

    private func applyInspectSummary(_ s: Z8BinInspectSummary) {
        lastInspect = s
        let mb = String(format: "%.2f MiB", Double(s.packageBytes) / (1024.0 * 1024.0))
        valPkg.stringValue = "\(mb) | SHA-1 \(s.outerSHA1OK ? "OK" : "FAIL")"
        let wlCount = s.modules.filter(\.whitelistOK).count
        valWhitelist.stringValue = "\(s.whitelistOK ? "PASS" : "FAIL") (\(wlCount)/\(max(s.moduleCount, s.modules.count)))"
        valIdentity.stringValue = "\(s.egRuntimeIdentity) (\(s.egModuleName))"
        valState.stringValue = "\(s.egState) | \(s.egHookWordHex)"
        valGuards.stringValue = s.guardsAndCanaryOK ? "Guards OK | Canary OK" : "CHECK FAIL"
        valCave.stringValue = "\(s.egCave0UsedBytes) B | \(s.egCave0CRC32Hex)"
        valFeat.stringValue = s.crc32InsnsText
        if s.egManifestChecked {
            valManifest.stringValue = s.egManifestOK ? "MANIFEST PASS" : "MISMATCH"
        } else {
            valManifest.stringValue = isZH ? "未提供" : "Not provided"
        }

        if !s.modules.isEmpty {
            let lines = s.modules.map { m in
                let kind = m.isEG ? "EG(canonical)" : (m.whitelistOK ? "WL:OK" : "WL:FAIL")
                let shortSHA = String(m.sha256.prefix(12))
                return "[\(m.index)] \(m.name)  \(m.length)B  CRC16:\(m.crc16Hex)(\(m.crc16OK ? "OK" : "BAD"))  SHA256:\(shortSHA)..  \(kind)"
            }
            modulesLabel.stringValue = lines.joined(separator: "\n")
        }

        let allOK = s.outerSHA1OK && s.bodyCRC16OK && s.allModuleCRCsOK && s.whitelistOK && s.guardsAndCanaryOK
        if allOK {
            let tag = s.egState.lowercased().contains("hook") ? "PATCHED (VALID)" : "WHITELIST PASS"
            UIFactory.updateBadge(whitelistBadge, text: tag, color: .systemGreen)
            resetPipeline(
                step1: ("1. Decrypt/SHA-1 OK", .systemGreen),
                step2: ("2. Whitelist 5/5 OK", .systemGreen),
                step3: (s.egState.lowercased().contains("hook") ? "3. Cave #0 Hooked" : "3. Ready to Patch", s.egState.lowercased().contains("hook") ? .systemBlue : .secondaryLabelColor),
                step4: ("4. CRC/Diff Pending", .secondaryLabelColor)
            )
            if s.egState.lowercased().contains("hook") {
                chkUpgrade.state = .on
            }
        } else {
            UIFactory.updateBadge(whitelistBadge, text: "REJECTED", color: .systemRed)
            resetPipeline(
                step1: (s.outerSHA1OK ? "1. Decrypt/SHA-1 OK" : "1. Decrypt/SHA-1 FAIL", s.outerSHA1OK ? .systemGreen : .systemRed),
                step2: (s.whitelistOK ? "2. Whitelist OK" : "2. Whitelist REJECT", s.whitelistOK ? .systemGreen : .systemRed),
                step3: ("3. Blocked", .systemRed),
                step4: ("4. Blocked", .systemRed)
            )
        }
    }

    // MARK: - Actions

    @objc private func onKeepVersionToggled() {
        versionField.isEnabled = (chkKeepVersion.state == .off)
    }

    @objc private func onPickInBin() {
        if let p = UIFactory.pickFile(title: L("gui.patchbin.lbl_in", "Select Official Z_8_0312.bin"), window: coordinator?.mainWindow) {
            inBinField.stringValue = p
            suggestOutputPath(for: p)
        }
    }

    @objc private func onPickStub() {
        if let p = UIFactory.pickFile(title: L("gui.patchbin.lbl_stub", "Select ml_stub.bin"), window: coordinator?.mainWindow) {
            stubField.stringValue = p
        }
    }

    @objc private func onPickManifest() {
        if let p = UIFactory.pickFile(title: L("gui.patchbin.lbl_manifest", "Select ml_stub.txt"), window: coordinator?.mainWindow) {
            manifestField.stringValue = p
        }
    }

    @objc private func onPickOutBin() {
        let panel = NSSavePanel()
        panel.title = L("gui.patchbin.lbl_out", "Save Patched Firmware .bin")
        let curOut = outBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        panel.nameFieldStringValue = curOut.isEmpty ? "Z_8_0313.bin" : URL(fileURLWithPath: curOut).lastPathComponent
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            outBinField.stringValue = url.path
        }
    }

    @objc private func onRevealOutBin() {
        UIFactory.revealInFinder(path: outBinField.stringValue)
    }

    @objc private func onInspectBin() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let inPath = inBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !inPath.isEmpty else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: isZH
                    ? "请先选择官方 Nikon Z 8 v3.12 固件文件（如 Z_8_0312.bin）。"
                    : "Select an official Nikon Z 8 v3.12 firmware file (e.g. Z_8_0312.bin) first."
            )
            return
        }
        suggestOutputPath(for: inPath)
        let spec = CLICommandBuilder.z8InspectBin(
            bin: bin,
            inPath: inPath,
            stubPath: stubField.stringValue,
            manifestPath: manifestField.stringValue,
            asJSON: true,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded, let summary = OutputParsers.parseZ8BinInspectJSON(res.output) {
                self.applyInspectSummary(summary)
            } else {
                UIFactory.updateBadge(self.whitelistBadge, text: "REJECTED", color: .systemRed)
                self.valWhitelist.stringValue = self.isZH ? "校验拒绝（非官方 Z8 v3.12）" : "REJECTED (non-official/invalid)"
                self.modulesLabel.stringValue = res.output.trimmingCharacters(in: .whitespacesAndNewlines)
                self.resetPipeline(
                    step1: ("1. Inspect Failed", .systemRed),
                    step2: ("2. Whitelist REJECT", .systemRed),
                    step3: ("3. Blocked", .systemRed),
                    step4: ("4. Blocked", .systemRed)
                )
            }
        }
    }

    @objc private func onPatchAndVerify() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let inPath = inBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let outPath = outBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let stubPath = stubField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let manifestPath = manifestField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let keepVer = (chkKeepVersion.state == .on)
        let upgrade = (chkUpgrade.state == .on)
        let ver = versionField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let tag = tagField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !inPath.isEmpty, !outPath.isEmpty else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: isZH
                    ? "请同时指定官方输入 .bin 与输出 .bin 路径。"
                    : "Specify both input official .bin and output .bin paths."
            )
            return
        }
        guard inPath != outPath else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: isZH
                    ? "安全保护：输出路径不能覆盖原始官方 .bin 文件，请选择新的输出文件名。"
                    : "Safety refusal: output path must not overwrite the original official .bin file."
            )
            return
        }
        guard let spec = CLICommandBuilder.z8PatchBin(
            bin: bin,
            inPath: inPath,
            stubPath: stubPath,
            manifestPath: manifestPath,
            outPath: outPath,
            version: ver,
            tag: tag,
            keepVersion: keepVer,
            upgrade: upgrade,
            revert: false,
            asJSON: true,
            lang: coord.currentLocale
        ) else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: isZH
                    ? "请提供 ml_stub.bin 或 ml_stub.txt，并填写目标版本号（或勾选保持版本号）。"
                    : "Provide ml_stub.bin or ml_stub.txt, and specify target version (or check Keep Version)."
            )
            return
        }

        let summaryText = isZH
            ? "即将对官方 Z 8 v3.12 固件执行离线 Cave #0 ml_stub 补丁并重封 CRC/SHA-1。\n输入: \(inPath)\n输出: \(outPath)"
            : "Patch official Z 8 v3.12 firmware offline (Cave #0 ml_stub + single hook branch + CRC/SHA-1 repack).\nInput: \(inPath)\nOutput: \(outPath)"
        let ok = ConfirmationDialog.confirmSimple(
            title: L("gui.patchbin.btn_patch", "Patch & Verify"),
            message: summaryText,
            confirmTitle: L("gui.patchbin.btn_patch", "Patch & Verify")
        )
        guard ok else { return }

        resetPipeline(
            step1: ("1. Running...", .systemOrange),
            step2: ("2. Checking...", .systemOrange),
            step3: ("3. Patching...", .systemOrange),
            step4: ("4. Verifying...", .systemOrange)
        )

        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded, let rep = OutputParsers.parseZ8PatchBinJSON(res.output) {
                let verifyOK = rep.whitelistOK && rep.untouchedModulesOK && rep.guardsOK && rep.canaryOK && rep.unexpectedEGDiffs == 0
                self.valIdentity.stringValue = "\(rep.inputIdentity) -> \(rep.outputIdentity)"
                self.valState.stringValue = "\(rep.outputEGState) | EG CRC16:\(rep.egCRC16Hex)"
                self.valGuards.stringValue = (rep.guardsOK && rep.canaryOK) ? "Guards OK | Canary OK" : "CHECK FAIL"
                self.valCave.stringValue = "\(rep.stubLength) B | \(rep.stubCRC32Hex)"
                self.valManifest.stringValue = rep.manifestVerified ? "MANIFEST PASS" : "Stub Direct"
                self.valWhitelist.stringValue = verifyOK ? "PASS (4/4 untouched, 0 extra diff)" : "CHECK LOG"
                UIFactory.updateBadge(
                    self.whitelistBadge,
                    text: verifyOK ? "PATCH + VERIFY PASS" : "CHECK OUTPUT",
                    color: verifyOK ? .systemGreen : .systemOrange
                )
                self.resetPipeline(
                    step1: ("1. Decrypt/SHA-1 OK", .systemGreen),
                    step2: (rep.whitelistOK ? "2. Whitelist PASS" : "2. Whitelist FAIL", rep.whitelistOK ? .systemGreen : .systemRed),
                    step3: ("3. Cave #0 (\(rep.stubLength)B) OK", .systemGreen),
                    step4: (verifyOK ? "4. CRC/Diff 0-Extra OK" : "4. Diff Warning", verifyOK ? .systemGreen : .systemOrange)
                )
            } else {
                UIFactory.updateBadge(self.whitelistBadge, text: "PATCH FAILED", color: .systemRed)
                self.resetPipeline(
                    step1: ("1. Check Log", .systemRed),
                    step2: ("2. Rejected/Error", .systemRed),
                    step3: ("3. Aborted", .systemRed),
                    step4: ("4. Not Verified", .systemRed)
                )
            }
        }
    }

    @objc private func onVerifyOnly() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        var target = outBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if target.isEmpty || !FileManager.default.fileExists(atPath: target) {
            if let picked = UIFactory.pickFile(title: L("gui.patchbin.btn_verify", "Select Patched .bin to Verify"), window: coordinator?.mainWindow) {
                target = picked
                outBinField.stringValue = picked
            } else {
                return
            }
        }
        guard let spec = CLICommandBuilder.z8VerifyBin(
            bin: bin,
            verifyPath: target,
            baselineInPath: inBinField.stringValue,
            stubPath: stubField.stringValue,
            manifestPath: manifestField.stringValue,
            asJSON: true,
            lang: coord.currentLocale
        ) else { return }

        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded, let v = OutputParsers.parseZ8VerifyBinJSON(res.output) {
                let pass = v.outerSHA1OK && v.bodyCRC16OK && v.allModuleCRCsOK && v.whitelistOK && (!v.baselineCompared || (v.untouchedModulesOK && v.unexpectedEGDiffs == 0))
                self.valIdentity.stringValue = "\(v.egIdentity) (\(v.egPublicVersion))"
                self.valState.stringValue = "\(v.egState) | \(v.egHookWordHex)"
                self.valWhitelist.stringValue = v.baselineCompared
                    ? "WL:\(v.whitelistOK ? "OK" : "FAIL") | \(v.untouchedModulesCount)/4 untouched | Δextra=\(v.unexpectedEGDiffs)"
                    : "WL:\(v.whitelistOK ? "OK" : "FAIL") | CRCs:\(v.allModuleCRCsOK ? "OK" : "FAIL")"
                self.valCave.stringValue = "\(v.cave0NonZero) B non-zero"
                UIFactory.updateBadge(self.whitelistBadge, text: pass ? "VERIFY PASS" : "VERIFY FAIL", color: pass ? .systemGreen : .systemRed)
                self.resetPipeline(
                    step1: (v.outerSHA1OK ? "1. SHA-1 OK" : "1. SHA-1 FAIL", v.outerSHA1OK ? .systemGreen : .systemRed),
                    step2: (v.whitelistOK ? "2. Whitelist OK" : "2. Whitelist FAIL", v.whitelistOK ? .systemGreen : .systemRed),
                    step3: ("3. State: \(v.egState)", .systemBlue),
                    step4: (pass ? "4. Verify PASS" : "4. Verify FAIL", pass ? .systemGreen : .systemRed)
                )
            } else {
                UIFactory.updateBadge(self.whitelistBadge, text: "VERIFY FAIL", color: .systemRed)
            }
        }
    }

    @objc private func onRevertStock() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let inPath = inBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let outPath = outBinField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !inPath.isEmpty, !outPath.isEmpty, inPath != outPath else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: isZH
                    ? "请指定不同的输入 .bin 与输出还原 .bin 路径。"
                    : "Specify distinct input .bin and output stock-revert .bin paths."
            )
            return
        }
        let confirmed = ConfirmationDialog.requireTypedYES(
            title: L("gui.patchbin.btn_revert", "Revert Stock"),
            summary: isZH
                ? "生成 100% 原厂 Z 8 v3.12 还原固件包（恢复原厂跳转指令 0x97D06B72 并清零 Cave #0）。"
                : "Generate a 100% stock Z 8 v3.12 revert package (restores stock hook 0x97D06B72 and zeroes Cave #0).",
            details: "Input: \(inPath)\nOutput: \(outPath)"
        )
        guard confirmed else {
            coord.appendLog("[CANCELLED] Stock revert cancelled.\n")
            return
        }
        let ver = (chkKeepVersion.state == .on) ? "" : versionField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let tag = tagField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let spec = CLICommandBuilder.z8PatchBin(
            bin: bin,
            inPath: inPath,
            outPath: outPath,
            version: ver,
            tag: tag.isEmpty ? "s0" : tag,
            keepVersion: (chkKeepVersion.state == .on),
            upgrade: false,
            revert: true,
            asJSON: true,
            lang: coord.currentLocale
        ) else { return }

        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded, let rep = OutputParsers.parseZ8PatchBinJSON(res.output) {
                UIFactory.updateBadge(self.whitelistBadge, text: "STOCK REVERT PASS", color: .systemGreen)
                self.valIdentity.stringValue = "\(rep.inputIdentity) -> \(rep.outputIdentity)"
                self.valState.stringValue = rep.outputEGState
                self.resetPipeline(
                    step1: ("1. Decrypt/SHA-1 OK", .systemGreen),
                    step2: ("2. Whitelist OK", .systemGreen),
                    step3: ("3. Stock Hook Restored", .systemGreen),
                    step4: ("4. Repack Verified", .systemGreen)
                )
            } else {
                UIFactory.updateBadge(self.whitelistBadge, text: "REVERT FAILED", color: .systemRed)
            }
        }
    }
}
