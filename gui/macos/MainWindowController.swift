// SPDX-License-Identifier: Apache-2.0
// MainWindowController.swift — Primary macOS window with compact toolbar
// (CLI status pill, live Language dropdown, Self-Test), 4-tab NSTabView,
// and persistent resizable bottom live-streaming monospace log pane.

import AppKit
import Foundation

@MainActor
final class MainWindowController: NSWindowController, AppCoordinator {
    let runner = ProcessRunner()
    var sharedSappPort: String = ""
    var sharedSappModel: String = "Z8"

    private let explicitBin: String?
    private var locatedBinary: LocatedBinary?

    // Header bar
    private let brandIconView: NSImageView = {
        let iv = NSImageView()
        iv.imageScaling = .scaleProportionallyUpOrDown
        iv.translatesAutoresizingMaskIntoConstraints = false
        iv.widthAnchor.constraint(equalToConstant: 24).isActive = true
        iv.heightAnchor.constraint(equalToConstant: 24).isActive = true
        return iv
    }()
    private let titleLabel = NSTextField(labelWithString: AppStrings.appTitle)
    private let nijinBadge = UIFactory.badgeLabel("NijiN", color: .systemOrange)
    private let cliBadge = UIFactory.badgeLabel("CLI", color: .secondaryLabelColor)
    private let thermalHeaderBadge = UIFactory.badgeLabel("TEMP --", color: .secondaryLabelColor)
    private var lastUSBPrioStatus: Z8USBPrioStatusSummary?
    private let lblLanguage = UIFactory.label("Language", secondary: true)
    private let langPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private var btnSelftest: NSButton!
    private let spinner = NSProgressIndicator()
    private let statusLabel = UIFactory.label("Idle", secondary: true)

    // Tabs & SplitView
    private let splitView = NSSplitView()
    private let tabView = NSTabView()
    private var tabItemPTP: NSTabViewItem!
    private var tabItemCard: NSTabViewItem!
    private var tabItemBackup: NSTabViewItem!
    private var tabItemRescue: NSTabViewItem!
    private var tabItemZ8: NSTabViewItem!
    private var tabItemCam: NSTabViewItem!
    private var tabItemPatchBin: NSTabViewItem!
    private var tabItemLens: NSTabViewItem!
#if FULL_EDITION
    private var tabItemInternal: NSTabViewItem!
#endif

    private var tabPTP: TabPTPViewController!
    private var tabCard: TabCardPrepViewController!
    private var tabBackup: TabSAPPBackupViewController!
    private var tabRescue: TabEGRecoveryViewController!
    private var tabZ8: TabZ8ServiceViewController!
    private var tabCam: TabCameraControlViewController!
    private var tabPatchBin: TabPatchBinViewController!
    private var tabLens: TabLensDebugViewController!
#if FULL_EDITION
    private var tabInternal: TabInternalServiceViewController!
#endif

    // Bottom live log pane
    private let logCmdLabel = UIFactory.monoValueLabel("Idle")
    private var btnStop: NSButton!
    private var btnCopyLog: NSButton!
    private var btnClearLog: NSButton!
    private let logTextView = NSTextView()
    private let logScroll = NSScrollView()

    var mainWindow: NSWindow? { self.window }
    var currentLocale: String { I18nManager.shared.currentLocale }

    init(explicitBin: String?) {
        self.explicitBin = explicitBin
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1120, height: 760),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = AppStrings.appTitle
        win.minSize = NSSize(width: 980, height: 640)
        win.center()
        super.init(window: win)

        self.locatedBinary = BinaryLocator.resolve(explicitBin: explicitBin)
        buildUI(in: win)
        wireRunner()
        applyLocalization()
        logInitialBanner()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    // MARK: - AppCoordinator

    func requireBinary() -> String? {
        if let loc = locatedBinary, FileManager.default.isExecutableFile(atPath: loc.path) {
            return loc.path
        }
        locatedBinary = BinaryLocator.resolve(explicitBin: explicitBin)
        refreshCLIBadge()
        refreshThermalHeaderBadge()
        if let loc = locatedBinary {
            return loc.path
        }
        let msg = "\(L("gui.toolbar.binary_missing", "CLI Missing")): set NKNOPEN_BIN or run scripts/build_macos_app.sh."
        appendLog("[ERROR] \(msg)\n")
        ConfirmationDialog.infoAlert(title: L("gui.dialog.error_title", "Error"), message: msg)
        return nil
    }

    func appendLog(_ text: String) {
        let storage = logTextView.textStorage
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular),
            .foregroundColor: NSColor.labelColor
        ]
        storage?.append(NSAttributedString(string: text, attributes: attrs))
        logTextView.scrollToEndOfDocument(nil)
    }

    func notifySharedSappSettingsChanged(from sender: AnyObject) {
        if sender !== tabBackup {
            tabBackup?.syncFromSharedSettings()
        }
        if sender !== tabRescue {
            tabRescue?.syncFromSharedSettings()
        }
    }

    func updateUSBPrioHeaderBadge(_ status: Z8USBPrioStatusSummary?) {
        lastUSBPrioStatus = status
        refreshThermalHeaderBadge()
    }

    private func refreshThermalHeaderBadge() {
        guard let st = lastUSBPrioStatus else {
            UIFactory.updateBadge(thermalHeaderBadge, text: L("gui.usbprio.warn_unknown", "TEMP: --"), color: .secondaryLabelColor)
            thermalHeaderBadge.toolTip = L("gui.usbprio.hint", "Zero-0xF001 NKNPROBE 4-zone temp (CMOS/Main/CFX/WiFi); Shooting wakeup enforces 58 C ceiling.")
            return
        }
        let color: NSColor
        switch st.thermalSeverity {
        case "warn":
            color = .systemRed
        case "warm":
            color = .systemOrange
        case "normal":
            color = (st.mode == "transfer" || st.mode == "sensor-off") ? .systemGreen : .systemBlue
        default:
            color = (st.mode == "transfer") ? .systemGreen : .secondaryLabelColor
        }
        UIFactory.updateBadge(thermalHeaderBadge, text: st.headerBadgeText, color: color)
        thermalHeaderBadge.toolTip = "CMOS \(st.cmosDisplay) | Main \(st.mainDisplay) | CFX \(st.cfxDisplay) | Max \(st.maxDisplay) | \(st.compactDetailLine)"
    }

    // MARK: - UI Construction

    private func buildUI(in win: NSWindow) {
        let root = NSView(frame: win.contentLayoutRect)
        root.autoresizingMask = [.width, .height]
        win.contentView = root

        // Top compact 42px toolbar
        let header = NSView()
        header.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(header)

        titleLabel.font = NSFont.systemFont(ofSize: 15, weight: .semibold)
        titleLabel.textColor = NSColor.labelColor
        titleLabel.translatesAutoresizingMaskIntoConstraints = false

        loadBrandIcon()
        refreshCLIBadge()
        refreshThermalHeaderBadge()

        langPopup.target = self
        langPopup.action = #selector(onLanguageChanged)
        langPopup.translatesAutoresizingMaskIntoConstraints = false
        populateLanguageMenu()

        btnSelftest = UIFactory.button("Self-Test", target: self, action: #selector(onRunSelftest))

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        spinner.translatesAutoresizingMaskIntoConstraints = false

        let headerRow = UIFactory.rowStack(spacing: 8)
        headerRow.addArrangedSubview(brandIconView)
        headerRow.addArrangedSubview(titleLabel)
        headerRow.addArrangedSubview(nijinBadge)
        headerRow.addArrangedSubview(cliBadge)
        headerRow.addArrangedSubview(thermalHeaderBadge)

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        spacer.translatesAutoresizingMaskIntoConstraints = false
        headerRow.addArrangedSubview(spacer)

        headerRow.addArrangedSubview(spinner)
        headerRow.addArrangedSubview(statusLabel)
        headerRow.addArrangedSubview(lblLanguage)
        headerRow.addArrangedSubview(langPopup)
        headerRow.addArrangedSubview(btnSelftest)

        header.addSubview(headerRow)
        NSLayoutConstraint.activate([
            headerRow.leadingAnchor.constraint(equalTo: header.leadingAnchor, constant: 14),
            headerRow.trailingAnchor.constraint(equalTo: header.trailingAnchor, constant: -14),
            headerRow.centerYAnchor.constraint(equalTo: header.centerYAnchor)
        ])

        let headerDivider = NSBox()
        headerDivider.boxType = .separator
        headerDivider.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(headerDivider)

        // Vertical NSSplitView: Top = 6-tab NSTabView, Bottom = live log pane
        splitView.isVertical = false
        splitView.dividerStyle = .thin
        splitView.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(splitView)

        // Build 8 tabs (9 in FULL_EDITION)
        tabPTP = TabPTPViewController(coordinator: self)
        tabCard = TabCardPrepViewController(coordinator: self)
        tabBackup = TabSAPPBackupViewController(coordinator: self)
        tabRescue = TabEGRecoveryViewController(coordinator: self)
        tabZ8 = TabZ8ServiceViewController(coordinator: self)
        tabCam = TabCameraControlViewController(coordinator: self)
        tabPatchBin = TabPatchBinViewController(coordinator: self)
        tabLens = TabLensDebugViewController(coordinator: self)
#if FULL_EDITION
        tabInternal = TabInternalServiceViewController(coordinator: self)
#endif

        tabItemPTP = NSTabViewItem(viewController: tabPTP)
        tabItemCard = NSTabViewItem(viewController: tabCard)
        tabItemBackup = NSTabViewItem(viewController: tabBackup)
        tabItemRescue = NSTabViewItem(viewController: tabRescue)
        tabItemZ8 = NSTabViewItem(viewController: tabZ8)
        tabItemCam = NSTabViewItem(viewController: tabCam)
        tabItemPatchBin = NSTabViewItem(viewController: tabPatchBin)
        tabItemLens = NSTabViewItem(viewController: tabLens)
#if FULL_EDITION
        tabItemInternal = NSTabViewItem(viewController: tabInternal)
#endif

        tabView.tabViewType = .topTabsBezelBorder
        tabView.translatesAutoresizingMaskIntoConstraints = false
        tabView.addTabViewItem(tabItemPTP)
        tabView.addTabViewItem(tabItemCard)
        tabView.addTabViewItem(tabItemBackup)
        tabView.addTabViewItem(tabItemRescue)
        tabView.addTabViewItem(tabItemZ8)
        tabView.addTabViewItem(tabItemCam)
        tabView.addTabViewItem(tabItemPatchBin)
        tabView.addTabViewItem(tabItemLens)
#if FULL_EDITION
        tabView.addTabViewItem(tabItemInternal)
#endif

        let topPane = NSView()
        topPane.translatesAutoresizingMaskIntoConstraints = false
        topPane.addSubview(tabView)
        NSLayoutConstraint.activate([
            tabView.topAnchor.constraint(equalTo: topPane.topAnchor, constant: 8),
            tabView.leadingAnchor.constraint(equalTo: topPane.leadingAnchor, constant: 10),
            tabView.trailingAnchor.constraint(equalTo: topPane.trailingAnchor, constant: -10),
            tabView.bottomAnchor.constraint(equalTo: topPane.bottomAnchor, constant: -4),
            topPane.heightAnchor.constraint(greaterThanOrEqualToConstant: 290)
        ])

        // Bottom persistent monospace log pane
        let bottomPane = NSView()
        bottomPane.translatesAutoresizingMaskIntoConstraints = false

        btnStop = UIFactory.button("Stop", target: self, action: #selector(onStopProcess), destructive: true)
        btnStop.isEnabled = false
        btnCopyLog = UIFactory.button("Copy", target: self, action: #selector(onCopyLog))
        btnClearLog = UIFactory.button("Clear", target: self, action: #selector(onClearLog))

        logCmdLabel.textColor = NSColor.secondaryLabelColor
        logCmdLabel.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)

        let logSpacer = NSView()
        logSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        logSpacer.translatesAutoresizingMaskIntoConstraints = false

        let logBar = UIFactory.rowStack(spacing: 8)
        logBar.addArrangedSubview(logCmdLabel)
        logBar.addArrangedSubview(logSpacer)
        logBar.addArrangedSubview(btnStop)
        logBar.addArrangedSubview(btnCopyLog)
        logBar.addArrangedSubview(btnClearLog)

        logScroll.hasVerticalScroller = true
        logScroll.hasHorizontalScroller = false
        logScroll.autohidesScrollers = true
        logScroll.borderType = .bezelBorder
        logScroll.translatesAutoresizingMaskIntoConstraints = false

        logTextView.isEditable = false
        logTextView.isSelectable = true
        logTextView.isRichText = false
        logTextView.importsGraphics = false
        logTextView.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        logTextView.textColor = NSColor.labelColor
        logTextView.backgroundColor = NSColor.textBackgroundColor
        logTextView.autoresizingMask = [.width]
        logTextView.textContainer?.widthTracksTextView = true
        logScroll.documentView = logTextView

        bottomPane.addSubview(logBar)
        bottomPane.addSubview(logScroll)
        NSLayoutConstraint.activate([
            logBar.topAnchor.constraint(equalTo: bottomPane.topAnchor, constant: 6),
            logBar.leadingAnchor.constraint(equalTo: bottomPane.leadingAnchor, constant: 12),
            logBar.trailingAnchor.constraint(equalTo: bottomPane.trailingAnchor, constant: -12),
            logScroll.topAnchor.constraint(equalTo: logBar.bottomAnchor, constant: 6),
            logScroll.leadingAnchor.constraint(equalTo: bottomPane.leadingAnchor, constant: 12),
            logScroll.trailingAnchor.constraint(equalTo: bottomPane.trailingAnchor, constant: -12),
            logScroll.bottomAnchor.constraint(equalTo: bottomPane.bottomAnchor, constant: -10),
            bottomPane.heightAnchor.constraint(greaterThanOrEqualToConstant: 170)
        ])

        splitView.addArrangedSubview(topPane)
        splitView.addArrangedSubview(bottomPane)
        splitView.setHoldingPriority(.defaultLow, forSubviewAt: 0)
        splitView.setHoldingPriority(.defaultLow, forSubviewAt: 1)

        NSLayoutConstraint.activate([
            header.topAnchor.constraint(equalTo: root.topAnchor),
            header.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            header.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            header.heightAnchor.constraint(equalToConstant: 42),

            headerDivider.topAnchor.constraint(equalTo: header.bottomAnchor),
            headerDivider.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            headerDivider.trailingAnchor.constraint(equalTo: root.trailingAnchor),

            splitView.topAnchor.constraint(equalTo: headerDivider.bottomAnchor),
            splitView.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            splitView.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            splitView.bottomAnchor.constraint(equalTo: root.bottomAnchor)
        ])

        DispatchQueue.main.async { [weak self] in
            self?.splitView.setPosition(455, ofDividerAt: 0)
        }
    }

    private func populateLanguageMenu() {
        let locales = I18nManager.shared.availableLocales
        let active = I18nManager.shared.currentLocale
        langPopup.removeAllItems()
        var selectedIndex = 0
        for (idx, opt) in locales.enumerated() {
            langPopup.addItem(withTitle: opt.displayName)
            langPopup.lastItem?.representedObject = opt.code
            if opt.code == active {
                selectedIndex = idx
            }
        }
        if langPopup.numberOfItems > 0 {
            langPopup.selectItem(at: selectedIndex)
        }
    }

    private func loadBrandIcon() {
        var candidates: [String] = []
        if let resDir = Bundle.main.resourcePath {
            candidates.append(URL(fileURLWithPath: resDir).appendingPathComponent("nijin-icon.png").path)
        }
        let execURL = URL(fileURLWithPath: CommandLine.arguments.first ?? "").standardizedFileURL
        let contentsRes = execURL.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources/nijin-icon.png").path
        candidates.append(contentsRes)
        candidates.append(
            URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                .appendingPathComponent("assets/icon/nijin-icon-transparent.png").path
        )
        for p in candidates {
            if let img = NSImage(contentsOfFile: p) {
                brandIconView.image = img
                return
            }
        }
        if let appIcon = NSApp.applicationIconImage {
            brandIconView.image = appIcon
        }
    }

    private func refreshCLIBadge() {
        if let loc = locatedBinary {
            let tag = loc.isFullEdition ? "CLI: FULL" : L("gui.toolbar.binary_found", "CLI Ready")
            UIFactory.updateBadge(cliBadge, text: tag, color: loc.isFullEdition ? .systemOrange : .systemGreen)
            cliBadge.toolTip = "\(loc.path) (\(loc.source))"
        } else {
            UIFactory.updateBadge(cliBadge, text: L("gui.toolbar.binary_missing", "CLI Missing"), color: .systemRed)
            cliBadge.toolTip = "Set NKNOPEN_BIN or build via scripts/build_macos_app.sh"
        }
    }

    private func wireRunner() {
        runner.onLogOutput = { [weak self] chunk in
            self?.appendLog(chunk)
        }
        runner.onBusyChanged = { [weak self] busy, status in
            guard let self else { return }
            self.btnStop.isEnabled = busy
            self.statusLabel.stringValue = status
            self.logCmdLabel.stringValue = status
            if busy {
                self.spinner.startAnimation(nil)
            } else {
                self.spinner.stopAnimation(nil)
            }
        }
    }

    private func applyLocalization() {
        window?.title = L("gui.app.title", AppStrings.appTitle)
        lblLanguage.stringValue = L("gui.toolbar.language", "Language")
        btnSelftest.title = L("gui.toolbar.selftest", "Self-Test")
        refreshCLIBadge()
        refreshThermalHeaderBadge()
        if !runner.isBusy {
            let idle = L("gui.toolbar.status_idle", "Idle")
            statusLabel.stringValue = idle
            logCmdLabel.stringValue = idle
        }

        tabItemPTP.label = L("gui.tab.ptp", "PTP")
        tabItemCard.label = L("gui.tab.card", "Card Prep")
        tabItemBackup.label = L("gui.tab.backup", "SAPP Backup")
        tabItemRescue.label = L("gui.tab.rescue", "EG Rescue")
        tabItemZ8.label = L("gui.tab.z8", "Z8 Service")
        tabItemCam.label = L("gui.tab.cam", "Live Camera")
        tabItemPatchBin.label = L("gui.tab.patchbin", "FW Patcher")
        tabItemLens.label = L("gui.tab.lens", "Lens Debug")
#if FULL_EDITION
        tabItemInternal.label = (I18nManager.shared.currentLocale == "zh-CN") ? "内部维护" : "Internal"
#endif

        btnStop.title = L("gui.log.stop", "Stop")
        btnCopyLog.title = L("gui.log.copy", "Copy")
        btnClearLog.title = L("gui.log.clear", "Clear")

        tabPTP.applyLocalization()
        tabCard.applyLocalization()
        tabBackup.applyLocalization()
        tabRescue.applyLocalization()
        tabZ8.applyLocalization()
        tabCam.applyLocalization()
        tabPatchBin.applyLocalization()
        tabLens.applyLocalization()
#if FULL_EDITION
        tabInternal.applyLocalization()
#endif
    }

    private func logInitialBanner() {
        let cliLine = locatedBinary.map { "\($0.path) [\($0.source)]" } ?? "(not found)"
        appendLog("nknopen macOS arm64 | lang=\(currentLocale) | cli=\(cliLine)\n")
    }

    // MARK: - Actions

    @objc private func onLanguageChanged() {
        guard let code = langPopup.selectedItem?.representedObject as? String else { return }
        I18nManager.shared.setLocale(code)
        applyLocalization()
        appendLog("[LANG] Switched UI & CLI locale -> \(code)\n")
    }

    @objc private func onRunSelftest() {
        guard let bin = requireBinary() else { return }
        runner.runSingle(CLICommandBuilder.selftest(bin: bin, lang: currentLocale)) { _ in }
    }

    @objc private func onStopProcess() {
        runner.stop()
    }

    @objc private func onCopyLog() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(logTextView.string, forType: .string)
    }

    @objc private func onClearLog() {
        logTextView.string = ""
    }

    // MARK: - Live AppKit UI Smoke Harness (--ui-smoke)

    func runUISmokeChecks(screenshotCamTabTo screenshotPath: String? = nil, screenshotTabIndex: Int = 5) -> [String] {
        var failures: [String] = []
        func expect(_ name: String, _ ok: Bool, _ detail: String = "") {
            if !ok {
                failures.append(detail.isEmpty ? name : "\(name): \(detail)")
            }
        }

        // 1. Re-run localization while secondary tabs are still unloaded, including locale switch en -> zh-CN
        let hasZh = I18nManager.shared.availableLocales.contains(where: { $0.code == "zh-CN" })
        if hasZh {
            I18nManager.shared.setLocale("zh-CN")
            applyLocalization()
            expect("pre_load_zh_tab_label", tabItemCard.label == L("gui.tab.card", "") && tabItemZ8.label == L("gui.tab.z8", "") && tabItemCam.label == L("gui.tab.cam", "") && tabItemPatchBin.label == L("gui.tab.patchbin", "") && tabItemLens.label == L("gui.tab.lens", ""))
        }

        // 2. Push shared SAPP settings before Tabs 3 & 4 are loaded
        sharedSappPort = "sim:ZR"
        sharedSappModel = "ZR"
        notifySharedSappSettingsChanged(from: self)

        // 3. Visit every tab, trigger lazy loadView(), force layout, and verify non-zero frames
        var tabs: [(Int, String, NSViewController)] = [
            (0, "ptp", tabPTP),
            (1, "card", tabCard),
            (2, "backup", tabBackup),
            (3, "rescue", tabRescue),
            (4, "z8", tabZ8),
            (5, "cam", tabCam),
            (6, "patchbin", tabPatchBin),
            (7, "lens", tabLens)
        ]
#if FULL_EDITION
        tabs.append((8, "internal", tabInternal))
#endif
        window?.layoutIfNeeded()
        for (idx, name, vc) in tabs {
            tabView.selectTabViewItem(at: idx)
            window?.layoutIfNeeded()
            expect("tab_\(name)_loaded", vc.isViewLoaded)
            let f = vc.view.frame
            expect("tab_\(name)_nonempty_frame", f.width > 800 && f.height > 200, "frame=\(f)")
            if let sv = vc.view as? NSScrollView, let doc = sv.documentView {
                doc.layoutSubtreeIfNeeded()
                expect("tab_\(name)_doc_nonempty", doc.frame.width > 500 && doc.frame.height > 100, "docFrame=\(doc.frame)")
            }
        }

        // 4. Switch locale back zh-CN -> en with all tabs loaded
        I18nManager.shared.setLocale("en")
        applyLocalization()
        expect("post_load_en_tab_label", tabItemPTP.label == "PTP" && tabItemCard.label == "Card Prep" && tabItemZ8.label == "Z8 Service" && tabItemCam.label == "Live Camera" && tabItemPatchBin.label == "FW Patcher" && tabItemLens.label == "Lens Debug")
        expect("post_load_en_lens_transport", tabLens.selectedTransportDisplayTitle == PTPTransport.usb.displayLabel, "got=\(tabLens.selectedTransportDisplayTitle)")
#if FULL_EDITION
        expect("post_load_en_internal_tab", tabItemInternal.label == "Internal")
#endif

        // Optional clean bitmap snapshot of requested tab (default: tab 5 Live Camera; non-fatal)
        if let outPath = screenshotPath, !outPath.isEmpty, let win = window, let content = win.contentView {
            let safeIdx = max(0, min(tabView.numberOfTabViewItems - 1, screenshotTabIndex))
            tabView.selectTabViewItem(at: safeIdx)
            splitView.setPosition(495, ofDividerAt: 0)
            win.layoutIfNeeded()
            content.layoutSubtreeIfNeeded()
            let bounds = content.bounds
            if bounds.width > 10, bounds.height > 10,
               let rep = content.bitmapImageRepForCachingDisplay(in: bounds) {
                win.effectiveAppearance.performAsCurrentDrawingAppearance {
                    if let ctx = NSGraphicsContext(bitmapImageRep: rep) {
                        NSGraphicsContext.saveGraphicsState()
                        NSGraphicsContext.current = ctx
                        NSColor.windowBackgroundColor.setFill()
                        bounds.fill()
                        NSGraphicsContext.restoreGraphicsState()
                    }
                    content.cacheDisplay(in: bounds, to: rep)
                }
                if let png = rep.representation(using: .png, properties: [:]) {
                    let url = URL(fileURLWithPath: outPath)
                    try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try? png.write(to: url)
                }
            }
        }

        // 5. Re-select tab 0 and confirm CLI locator resolved
        tabView.selectTabViewItem(at: 0)
        expect("window_exists", window != nil)
        expect("cli_located", locatedBinary != nil, "CLI binary missing")
        return failures
    }
}
