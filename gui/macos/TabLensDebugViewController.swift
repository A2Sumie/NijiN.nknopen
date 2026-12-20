// SPDX-License-Identifier: Apache-2.0
// TabLensDebugViewController.swift — Tab 8: Lens & E->Z Adapter Developer Debug,
// Read-Only Telemetry Suite, Live Auto-Refresh, JSON Export, and Gate 6G-3 Guarded
// Developer AF-Servo Bench Controls (host developer tool ONLY, NEVER in NKNMOD.BIN).

import AppKit
import Foundation

@MainActor
private final class LensReadoutBar: NSView {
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
final class TabLensDebugViewController: NSViewController, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false
    private var watchTimer: Timer?
    private var lastRawJSON: String = ""

    // Row 1: Transport + optional offline --dump-dir + status badge
    private let lblTransport = UIFactory.label("Transport", width: 72, secondary: true)
    private let transportPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let ptpipField = UIFactory.textField(placeholder: "192.168.1.1:15740", initial: "192.168.1.1:15740", width: 150)
    private let lblDumpDir = UIFactory.label("Dump Dir", width: 64, secondary: true)
    private let dumpDirField = UIFactory.textField(placeholder: "(live USB) or offline Z8 dump dir")
    private var btnPickDump: NSButton!
    private var btnClearDump: NSButton!
    private let statusBadge = UIFactory.badgeLabel("IDLE", color: .secondaryLabelColor)

    // Row 2: Read-Only Telemetry Actions + Live Refresh + Export JSON
    private var btnInfo: NSButton!
    private var btnTelemetry: NSButton!
    private var btnPDAF: NSButton!
    private var btnOptical: NSButton!
    private var btnAdapter: NSButton!
    private var btnMountLog: NSButton!
    private let chkLiveWatch = NSButton(checkboxWithTitle: "Live Watch", target: nil, action: nil)
    private var btnExportJSON: NSButton!

    // 2x4 Focal Telemetry Readout Bar
    private let capMount = TabLensDebugViewController.makeCaption("Mount / Dialect")
    private let capLens = TabLensDebugViewController.makeCaption("Lens Model / ID / FW")
    private let capOptical = TabLensDebugViewController.makeCaption("Focal / Aperture / Dist")
    private let capEnc = TabLensDebugViewController.makeCaption("Focus Encoder / Target")
    private let capPDAF = TabLensDebugViewController.makeCaption("PDAF 29x17 / Winner")
    private let capAFSynth = TabLensDebugViewController.makeCaption("AF Synth / OLS R2")
    private let capBus = TabLensDebugViewController.makeCaption("Adapter / SPI3 Bus")
    private let capHotline = TabLensDebugViewController.makeCaption("Hotline 1 kHz / Alerts")

    private let valMount = TabLensDebugViewController.makeValue("-")
    private let valLens = TabLensDebugViewController.makeValue("-")
    private let valOptical = TabLensDebugViewController.makeValue("-")
    private let valEnc = TabLensDebugViewController.makeValue("-")
    private let valPDAF = TabLensDebugViewController.makeValue("-")
    private let valAFSynth = TabLensDebugViewController.makeValue("-")
    private let valBus = TabLensDebugViewController.makeValue("-")
    private let valHotline = TabLensDebugViewController.makeValue("-")

    // Compact Alerts / Details summary
    private let lblDetail = UIFactory.label("Details", width: 72, secondary: true)
    private let detailLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "-")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()

    // Developer AF-Servo Bench Section (Gate 6G-3)
    private let hdrServo = UIFactory.groupHeader("Developer AF-Servo Bench (Gate 6G-3 — Host Dev Tool ONLY)")
    private let chkDevUnlock = NSButton(checkboxWithTitle: "Unlock Developer AF-Servo Bench", target: nil, action: nil)
    private let servoWarnLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.systemFont(ofSize: 11.5, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()

    private let lblDir = UIFactory.label("Dir", width: 28, secondary: true)
    private let dirPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let lblStep = UIFactory.label("Step", width: 34, secondary: true)
    private let stepField = UIFactory.textField(placeholder: "50", initial: "50", width: 64)
    private let lblCount = UIFactory.label("Count", width: 42, secondary: true)
    private let countField = UIFactory.textField(placeholder: "5", initial: "5", width: 48)
    private let chkBidir = NSButton(checkboxWithTitle: "Bidirectional", target: nil, action: nil)
    private let chkDryRun = NSButton(checkboxWithTitle: "Dry-Run", target: nil, action: nil)

    private var btnServoRead: NSButton!
    private var btnServoStep: NSButton!
    private var btnServoSweep: NSButton!

    init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    deinit {
        watchTimer?.invalidate()
    }

    override func viewWillDisappear() {
        super.viewWillDisappear()
        stopLiveWatch()
    }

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

        // Row 1: Transport & optional offline dump directory
        for t in PTPTransport.allCases {
            transportPopup.addItem(withTitle: t.displayLabel)
            transportPopup.lastItem?.representedObject = t.rawValue
        }
        transportPopup.target = self
        transportPopup.action = #selector(onTransportChanged)
        transportPopup.translatesAutoresizingMaskIntoConstraints = false
        ptpipField.isHidden = true

        btnPickDump = UIFactory.button("Browse", target: self, action: #selector(onPickDumpDir))
        btnClearDump = UIFactory.button("Live USB", target: self, action: #selector(onClearDumpDir))

        let rowConn = UIFactory.rowStack()
        rowConn.addArrangedSubview(lblTransport)
        rowConn.addArrangedSubview(transportPopup)
        rowConn.addArrangedSubview(ptpipField)
        rowConn.addArrangedSubview(lblDumpDir)
        dumpDirField.widthAnchor.constraint(greaterThanOrEqualToConstant: 210).isActive = true
        rowConn.addArrangedSubview(dumpDirField)
        rowConn.addArrangedSubview(btnPickDump)
        rowConn.addArrangedSubview(btnClearDump)
        rowConn.addArrangedSubview(statusBadge)
        UIFactory.addFullWidth(rowConn, to: root)

        // Row 2: Read-Only Telemetry Suite Actions
        btnInfo = UIFactory.button("Lens Info", target: self, action: #selector(onLensInfo))
        btnTelemetry = UIFactory.button("Telemetry", target: self, action: #selector(onLensTelemetry), primary: true)
        btnPDAF = UIFactory.button("PDAF Map", target: self, action: #selector(onLensPDAF))
        btnOptical = UIFactory.button("Optical", target: self, action: #selector(onLensOptical))
        btnAdapter = UIFactory.button("Adapter", target: self, action: #selector(onLensAdapter))
        btnMountLog = UIFactory.button("Mount Log", target: self, action: #selector(onLensMountLog))
        chkLiveWatch.target = self
        chkLiveWatch.action = #selector(onLiveWatchToggled)
        chkLiveWatch.translatesAutoresizingMaskIntoConstraints = false
        btnExportJSON = UIFactory.button("Export JSON", target: self, action: #selector(onExportJSON))

        let rowRead = UIFactory.rowStack(spacing: 8)
        rowRead.addArrangedSubview(btnInfo)
        rowRead.addArrangedSubview(btnTelemetry)
        rowRead.addArrangedSubview(btnPDAF)
        rowRead.addArrangedSubview(btnOptical)
        rowRead.addArrangedSubview(btnAdapter)
        rowRead.addArrangedSubview(btnMountLog)
        rowRead.addArrangedSubview(chkLiveWatch)
        rowRead.addArrangedSubview(btnExportJSON)
        root.addArrangedSubview(rowRead)

        // Readout Bar (2x4 telemetry cells)
        let bar = LensReadoutBar()
        bar.translatesAutoresizingMaskIntoConstraints = false

        let rA = NSStackView(views: [
            makeCell(caption: capMount, value: valMount),
            makeCell(caption: capLens, value: valLens),
            makeCell(caption: capOptical, value: valOptical),
            makeCell(caption: capEnc, value: valEnc)
        ])
        rA.orientation = .horizontal
        rA.distribution = .fillEqually
        rA.alignment = .top
        rA.spacing = 12
        rA.translatesAutoresizingMaskIntoConstraints = false

        let rB = NSStackView(views: [
            makeCell(caption: capPDAF, value: valPDAF),
            makeCell(caption: capAFSynth, value: valAFSynth),
            makeCell(caption: capBus, value: valBus),
            makeCell(caption: capHotline, value: valHotline)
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

        let rowDetail = UIFactory.rowStack()
        rowDetail.alignment = .top
        rowDetail.addArrangedSubview(lblDetail)
        rowDetail.addArrangedSubview(detailLabel)
        UIFactory.addFullWidth(rowDetail, to: root)

        UIFactory.addDivider(to: root)

        // Developer AF-Servo Bench Section (Explicit Opt-In Gate 6G-3)
        root.addArrangedSubview(hdrServo)

        chkDevUnlock.target = self
        chkDevUnlock.action = #selector(onDevUnlockToggled)
        chkDevUnlock.state = .off
        chkDevUnlock.translatesAutoresizingMaskIntoConstraints = false
        root.addArrangedSubview(chkDevUnlock)
        UIFactory.addFullWidth(servoWarnLabel, to: root)

        dirPopup.addItem(withTitle: "near")
        dirPopup.addItem(withTitle: "far")
        dirPopup.translatesAutoresizingMaskIntoConstraints = false
        chkBidir.state = .on
        chkBidir.translatesAutoresizingMaskIntoConstraints = false
        chkDryRun.state = .off
        chkDryRun.target = self
        chkDryRun.action = #selector(onDevUnlockToggled)
        chkDryRun.translatesAutoresizingMaskIntoConstraints = false

        btnServoRead = UIFactory.button("Servo Read", target: self, action: #selector(onServoRead))
        btnServoStep = UIFactory.button("Servo Step", target: self, action: #selector(onServoStep), destructive: true)
        btnServoSweep = UIFactory.button("Servo Sweep", target: self, action: #selector(onServoSweep), destructive: true)

        let rowServo = UIFactory.rowStack(spacing: 8)
        rowServo.addArrangedSubview(btnServoRead)
        rowServo.addArrangedSubview(lblDir)
        rowServo.addArrangedSubview(dirPopup)
        rowServo.addArrangedSubview(lblStep)
        rowServo.addArrangedSubview(stepField)
        rowServo.addArrangedSubview(lblCount)
        rowServo.addArrangedSubview(countField)
        rowServo.addArrangedSubview(chkBidir)
        rowServo.addArrangedSubview(chkDryRun)
        rowServo.addArrangedSubview(btnServoStep)
        rowServo.addArrangedSubview(btnServoSweep)
        root.addArrangedSubview(rowServo)

        isUIBuilt = true
        updateServoGateControls()
        applyLocalization()
    }

    func applyLocalization() {
        guard isViewLoaded, isUIBuilt else { return }
        lblTransport.stringValue = L("gui.ptp.lbl_transport", "Transport")
        let prevTransport = selectedTransport
        transportPopup.removeAllItems()
        var selTransIdx = 0
        for (idx, t) in PTPTransport.allCases.enumerated() {
            transportPopup.addItem(withTitle: t.displayLabel)
            transportPopup.lastItem?.representedObject = t.rawValue
            if t == prevTransport {
                selTransIdx = idx
            }
        }
        transportPopup.selectItem(at: selTransIdx)
        lblDumpDir.stringValue = L("gui.lens.lbl_dump_dir", "Dump Dir")
        btnPickDump.title = L("gui.card.btn_browse", "Browse")
        btnClearDump.title = L("gui.lens.btn_live_usb", "Live USB")

        btnInfo.title = L("gui.lens.btn_info", "Lens Info")
        btnTelemetry.title = L("gui.lens.btn_telemetry", "Telemetry")
        btnPDAF.title = L("gui.lens.btn_pdaf", "PDAF Map")
        btnOptical.title = L("gui.lens.btn_optical", "Optical")
        btnAdapter.title = L("gui.lens.btn_adapter", "Adapter")
        btnMountLog.title = L("gui.lens.btn_mount_log", "Mount Log")
        chkLiveWatch.title = L("gui.lens.chk_live_watch", "Live Watch")
        btnExportJSON.title = L("gui.lens.btn_export_json", "Export JSON")

        capMount.stringValue = L("gui.lens.cap_mount", "Mount / Dialect")
        capLens.stringValue = L("gui.lens.cap_lens", "Lens Model / ID / FW")
        capOptical.stringValue = L("gui.lens.cap_optical", "Focal / Aperture / Dist")
        capEnc.stringValue = L("gui.lens.cap_enc", "Focus Encoder / Target")
        capPDAF.stringValue = L("gui.lens.cap_pdaf", "PDAF 29x17 / Winner")
        capAFSynth.stringValue = L("gui.lens.cap_af_synth", "AF Synth / OLS R2")
        capBus.stringValue = L("gui.lens.cap_bus", "Adapter / SPI3 Bus")
        capHotline.stringValue = L("gui.lens.cap_hotline", "Hotline 1 kHz / Alerts")
        lblDetail.stringValue = L("gui.lens.lbl_details", "Details")

        hdrServo.stringValue = L("gui.lens.sec_servo", "Developer AF-Servo Bench (Gate 6G-3 — Host Dev Tool ONLY)")
        chkDevUnlock.title = L("gui.lens.chk_dev_unlock", "Unlock Developer AF-Servo Bench (--i-know-what-im-doing)")
        servoWarnLabel.stringValue = L(
            "gui.lens.servo_warning",
            "Gate 6G-3 Safety Policy: AF-Servo bench controls exist strictly in this host developer tool and are NEVER shipped inside camera NKNMOD.BIN. Servo Read and Dry-Run are 100% read-only. Live Servo Step / Servo Sweep actuate the focus motor via stock PTP 0x9204 MfDrive (zero SNOR/flash writes) and require both the developer unlock checkbox and typed YES confirmation."
        )
        lblDir.stringValue = L("gui.lens.lbl_dir", "Dir")
        lblStep.stringValue = L("gui.lens.lbl_step", "Step")
        lblCount.stringValue = L("gui.lens.lbl_count", "Count")
        chkBidir.title = L("gui.lens.chk_bidir", "Bidirectional")
        chkDryRun.title = L("gui.lens.chk_dry_run", "Dry-Run")
        btnServoRead.title = L("gui.lens.btn_servo_read", "Servo Read")
        btnServoStep.title = L("gui.lens.btn_servo_step", "Servo Step")
        btnServoSweep.title = L("gui.lens.btn_servo_sweep", "Servo Sweep")
    }

    var selectedTransportDisplayTitle: String {
        transportPopup.selectedItem?.title ?? ""
    }

    private var selectedTransport: PTPTransport {
        if let raw = transportPopup.selectedItem?.representedObject as? String,
           let t = PTPTransport(rawValue: raw) {
            return t
        }
        return .usb
    }

    private var activeDumpDir: String {
        dumpDirField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func updateServoGateControls() {
        let unlocked = (chkDevUnlock.state == .on)
        let dryRun = (chkDryRun.state == .on)
        let allowAction = unlocked || dryRun
        dirPopup.isEnabled = allowAction
        stepField.isEnabled = allowAction
        countField.isEnabled = allowAction
        chkBidir.isEnabled = allowAction
        btnServoStep.isEnabled = allowAction
        btnServoSweep.isEnabled = allowAction
    }

    private func stopLiveWatch() {
        watchTimer?.invalidate()
        watchTimer = nil
        if isUIBuilt && chkLiveWatch.state == .on {
            chkLiveWatch.state = .off
        }
    }

    private func applyTelemetry(_ s: Z8LensTelemetrySummary, rawOutput: String) {
        if let start = rawOutput.firstIndex(of: "{"), let end = rawOutput.lastIndex(of: "}"), start <= end {
            lastRawJSON = String(rawOutput[start...end])
        }
        valMount.stringValue = s.mountClassification
        let idPart = s.subID.isEmpty ? s.lensID : "\(s.lensID)/\(s.subID)"
        valLens.stringValue = "\(s.lensName) [\(idPart) FW:\(s.fwVer)]"
        valOptical.stringValue = s.opticalDisplay
        valEnc.stringValue = s.focusEncDisplay
        valPDAF.stringValue = s.pdafDisplay
        valAFSynth.stringValue = s.afSynthDisplay.isEmpty ? "-" : s.afSynthDisplay
        valBus.stringValue = s.busDisplay
        valHotline.stringValue = s.hotlineDisplay

        if !s.alerts.isEmpty {
            detailLabel.stringValue = "ALERTS (\(s.alerts.count)): " + s.alerts.joined(separator: " | ")
            UIFactory.updateBadge(statusBadge, text: "ALERTS (\(s.alerts.count))", color: .systemOrange)
        } else {
            let srcTag = activeDumpDir.isEmpty ? selectedTransport.rawValue.uppercased() : "OFFLINE DUMP"
            detailLabel.stringValue = "[\(srcTag)] \(s.schema) | VR:\(s.vrActive ? "ON" : "OFF") | BorderRej:\(String(format: "%.1f%%", s.borderRejectRatio * 100)) CenterRej:\(String(format: "%.1f%%", s.centerRejectRatio * 100))"
            let watching = (watchTimer != nil)
            UIFactory.updateBadge(
                statusBadge,
                text: watching ? "LIVE WATCH" : (activeDumpDir.isEmpty ? "OK" : "DUMP OK"),
                color: watching ? .systemBlue : .systemGreen
            )
        }
    }

    private func runReadOnlySubcmd(_ subcmd: String, extraArgs: [String] = [], asJSON: Bool = true) {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.z8LensReadOnly(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            subcmd: subcmd,
            dumpDir: activeDumpDir,
            extraArgs: extraArgs,
            asJSON: asJSON,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded {
                if asJSON, let parsed = OutputParsers.parseZ8LensTelemetryJSON(res.output) {
                    self.applyTelemetry(parsed, rawOutput: res.output)
                } else {
                    if let start = res.output.firstIndex(of: "{"), let end = res.output.lastIndex(of: "}"), start <= end {
                        self.lastRawJSON = String(res.output[start...end])
                    }
                    let preview = res.output.split(separator: "\n").prefix(4).joined(separator: " | ")
                    self.detailLabel.stringValue = preview.isEmpty ? "OK (\(subcmd))" : preview
                    UIFactory.updateBadge(self.statusBadge, text: "OK", color: .systemGreen)
                }
            } else {
                UIFactory.updateBadge(self.statusBadge, text: "ERROR", color: .systemRed)
            }
        }
    }

    // MARK: - Actions

    @objc private func onTransportChanged() {
        ptpipField.isHidden = (selectedTransport != .ptpip)
    }

    @objc private func onPickDumpDir() {
        if let dir = UIFactory.pickDirectory(title: L("gui.lens.lbl_dump_dir", "Select Offline Z8 Dump Directory"), canCreate: false, window: coordinator?.mainWindow) {
            dumpDirField.stringValue = dir
            UIFactory.updateBadge(statusBadge, text: "OFFLINE DUMP", color: .systemBlue)
        }
    }

    @objc private func onClearDumpDir() {
        dumpDirField.stringValue = ""
        UIFactory.updateBadge(statusBadge, text: "IDLE", color: .secondaryLabelColor)
    }

    @objc private func onLensInfo() { runReadOnlySubcmd("info", asJSON: true) }
    @objc private func onLensTelemetry() { runReadOnlySubcmd("telemetry", extraArgs: ["--no-heatmap"], asJSON: true) }
    @objc private func onLensPDAF() { runReadOnlySubcmd("pdaf", asJSON: false) }
    @objc private func onLensOptical() { runReadOnlySubcmd("optical", extraArgs: ["--bayer"], asJSON: false) }
    @objc private func onLensAdapter() { runReadOnlySubcmd("adapter", extraArgs: ["--check-s4"], asJSON: true) }
    @objc private func onLensMountLog() { runReadOnlySubcmd("mount-log", asJSON: false) }
    @objc private func onServoRead() { runReadOnlySubcmd("servo-read", extraArgs: ["--all"], asJSON: false) }

    @objc private func onLiveWatchToggled() {
        if chkLiveWatch.state == .on {
            UIFactory.updateBadge(statusBadge, text: "LIVE WATCH", color: .systemBlue)
            onLensTelemetry()
            watchTimer?.invalidate()
            watchTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self, let coord = self.coordinator, !coord.runner.isBusy else { return }
                    self.runReadOnlySubcmd("telemetry", extraArgs: ["--no-heatmap"], asJSON: true)
                }
            }
        } else {
            stopLiveWatch()
            UIFactory.updateBadge(statusBadge, text: "IDLE", color: .secondaryLabelColor)
        }
    }

    @objc private func onExportJSON() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let panel = NSSavePanel()
        panel.title = L("gui.lens.btn_export_json", "Export Lens Telemetry JSON")
        panel.nameFieldStringValue = "z8_lens_telemetry.json"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }

        if !lastRawJSON.isEmpty {
            do {
                try (lastRawJSON + "\n").write(to: url, atomically: true, encoding: .utf8)
                coord.appendLog("[OK] Exported cached Lens JSON -> \(url.path)\n")
                return
            } catch {
                coord.appendLog("[WARN] Direct JSON write failed (\(error.localizedDescription)); re-capturing via CLI...\n")
            }
        }
        let spec = CLICommandBuilder.z8LensReadOnly(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            subcmd: "telemetry",
            dumpDir: activeDumpDir,
            extraArgs: ["--no-heatmap"],
            outPath: url.path,
            asJSON: false,
            title: "Export Lens Telemetry JSON -> \(url.lastPathComponent)",
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { _ in }
    }

    @objc private func onDevUnlockToggled() {
        updateServoGateControls()
    }

    @objc private func onServoStep() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let dir = dirPopup.selectedItem?.title ?? "near"
        let step = Int(stepField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let dryRun = (chkDryRun.state == .on)
        let unlocked = (chkDevUnlock.state == .on)

        guard step >= 1 && step <= 2000 else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: isZH ? "步进值必须为 1..2000 之间的整数。" : "Step count must be an integer between 1 and 2000."
            )
            return
        }
        if !dryRun {
            guard unlocked else {
                ConfirmationDialog.infoAlert(
                    title: L("gui.dialog.error_title", "Error"),
                    message: isZH ? "请先勾选「解锁开发者 AF 伺服测试台」开关。" : "Enable the Developer AF-Servo Bench unlock checkbox first."
                )
                return
            }
            if !activeDumpDir.isEmpty {
                ConfirmationDialog.infoAlert(
                    title: L("gui.dialog.error_title", "Error"),
                    message: isZH ? "离线 Dump 目录仅支持 Dry-Run 预检；请点击 Live USB 切换实机连接。" : "Offline dump directory supports Dry-Run only; clear Dump Dir for live USB actuation."
                )
                return
            }
            let confirmed = ConfirmationDialog.requireTypedYES(
                title: L("gui.lens.btn_servo_step", "Servo Step"),
                summary: isZH
                    ? "开发者测试台操作（Gate 6G-3）：通过原厂 PTP 0x9204 驱动镜头对焦马达（方向=\(dir)，步数=\(step)）。不写入任何 SNOR/Flash。"
                    : "Developer Bench Actuation (Gate 6G-3): Drive focus motor via stock PTP 0x9204 MfDrive (dir=\(dir), step=\(step)). Zero SNOR/flash writes.",
                details: "CLI flag: --i-know-what-im-doing (host developer tool ONLY)"
            )
            guard confirmed else {
                coord.appendLog("[CANCELLED] Lens servo-step cancelled.\n")
                return
            }
        }

        guard let spec = CLICommandBuilder.z8LensServoStep(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            dir: dir,
            step: step,
            dumpDir: activeDumpDir,
            dryRun: dryRun,
            devOptIn: unlocked,
            asJSON: false,
            lang: coord.currentLocale
        ) else { return }

        stopLiveWatch()
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            UIFactory.updateBadge(self.statusBadge, text: res.succeeded ? (dryRun ? "DRY-RUN OK" : "STEP OK") : "STEP FAIL", color: res.succeeded ? .systemGreen : .systemRed)
        }
    }

    @objc private func onServoSweep() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let dir = dirPopup.selectedItem?.title ?? "near"
        let step = Int(stepField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let count = Int(countField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let bidir = (chkBidir.state == .on)
        let dryRun = (chkDryRun.state == .on)
        let unlocked = (chkDevUnlock.state == .on)

        guard step >= 1 && step <= 2000 && count >= 1 && count <= 50 else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: isZH ? "步进需在 1..2000 且次数需在 1..50 之间。" : "Step must be 1..2000 and Count must be 1..50."
            )
            return
        }
        if !dryRun {
            guard unlocked else {
                ConfirmationDialog.infoAlert(
                    title: L("gui.dialog.error_title", "Error"),
                    message: isZH ? "请先勾选「解锁开发者 AF 伺服测试台」开关。" : "Enable the Developer AF-Servo Bench unlock checkbox first."
                )
                return
            }
            if !activeDumpDir.isEmpty {
                ConfirmationDialog.infoAlert(
                    title: L("gui.dialog.error_title", "Error"),
                    message: isZH ? "离线 Dump 目录仅支持 Dry-Run 预检；请点击 Live USB 切换实机连接。" : "Offline dump directory supports Dry-Run only; clear Dump Dir for live USB actuation."
                )
                return
            }
            let confirmed = ConfirmationDialog.requireTypedYES(
                title: L("gui.lens.btn_servo_sweep", "Servo Sweep"),
                summary: isZH
                    ? "开发者测试台操作（Gate 6G-3）：通过原厂 PTP 0x9204 执行多步对焦扫描（方向=\(dir)，步长=\(step) x \(count)，双向=\(bidir)）。不写入任何 SNOR/Flash。"
                    : "Developer Bench Actuation (Gate 6G-3): Run multi-step PTP 0x9204 focus sweep (dir=\(dir), step=\(step) x \(count), bidirectional=\(bidir)). Zero SNOR/flash writes.",
                details: "CLI flag: --i-know-what-im-doing (host developer tool ONLY)"
            )
            guard confirmed else {
                coord.appendLog("[CANCELLED] Lens servo-sweep cancelled.\n")
                return
            }
        }

        guard let spec = CLICommandBuilder.z8LensServoSweep(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: ptpipField.stringValue,
            dir: dir,
            step: step,
            stepsCount: count,
            bidirectional: bidir,
            dumpDir: activeDumpDir,
            dryRun: dryRun,
            devOptIn: unlocked,
            asJSON: false,
            lang: coord.currentLocale
        ) else { return }

        stopLiveWatch()
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            UIFactory.updateBadge(self.statusBadge, text: res.succeeded ? (dryRun ? "DRY-RUN OK" : "SWEEP OK") : "SWEEP FAIL", color: res.succeeded ? .systemGreen : .systemRed)
        }
    }
}
