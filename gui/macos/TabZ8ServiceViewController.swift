// SPDX-License-Identifier: Apache-2.0
// TabZ8ServiceViewController.swift — Tab 5: Z8 Service Mode, Guarded 64-bit
// Memory R/W (with optional --force-addr), Safe Accessible-Region Dump, and
// Discovered Z8 PTP Diagnostics.

import AppKit
import Foundation

@MainActor
final class TabZ8ServiceViewController: NSViewController, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false

    // Row 1: Service Mode & Discovered Read-Only Diagnostics
    private let lblService = UIFactory.label("Service", width: 88, secondary: true)
    private var btnMaintOpen: NSButton!
    private var btnMaintClose: NSButton!
    private var btnVersions: NSButton!
    private var btnBatteryHist: NSButton!
    private var btnThermal: NSButton!
    private var btnEvents: NSButton!
    private var btnPropsEx: NSButton!
    private var btnLVFrame: NSButton!
    private var btnSubcodes: NSButton!

    // Row 2: Guarded 64-bit Memory R/W (0xF032 / 0xF033)
    private let lblAddr = UIFactory.label("64-bit VA", width: 88, secondary: true)
    private let addrField = UIFactory.textField(placeholder: "0x0a02984660", initial: "0x0a02984660", width: 145)
    private let sizeField = UIFactory.textField(placeholder: "0x20", initial: "0x20", width: 72)
    private let chkForceAddr = NSButton(checkboxWithTitle: "Force", target: nil, action: nil)
    private let writeHexField = UIFactory.textField(placeholder: "write hex (e.g. 4e4b3031)", initial: "", width: 165)
    private var btnAddrRead: NSButton!
    private var btnAddrWrite: NSButton!

    // Row 3: Safe Accessible-Region Dump (skipping 0x40800918 blackholes)
    private let lblDump = UIFactory.label("Safe Dump", width: 88, secondary: true)
    private let dumpScopePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let dumpDirField = UIFactory.textField(placeholder: "~/Documents/z8-safe-dump")
    private var btnDumpBrowse: NSButton!
    private var btnDumpRun: NSButton!
    private var btnDumpReveal: NSButton!

    // Row 4: Wireless Regulatory Code (0xF006 Read / 0xF005 Lossless Write)
    private var currentWireless: UInt8?
    private let lblRadio = UIFactory.label("Radio Code", width: 88, secondary: true)
    private var btnRadioRead: NSButton!
    private let radioPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private var btnRadioSet: NSButton!
    private let radioPreviewLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()

    // Row 5: Public Destination Region Switch (Strictly JP 0x00 <-> CN 0x09 via 0xF006 / 0xF004)
    private var currentDest: UInt8?
    private let lblRegion = UIFactory.label("Region", width: 88, secondary: true)
    private var btnRegionRead: NSButton?
    private let regionPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let chkRegionMatchWireless = NSButton(checkboxWithTitle: "Match Radio", target: nil, action: nil)
    private var btnRegionSet: NSButton?
    private let regionPreviewLabel: NSTextField = {
        let tf = NSTextField(wrappingLabelWithString: "")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        tf.textColor = .secondaryLabelColor
        tf.isSelectable = true
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return tf
    }()

    private let dumpScopes: [(id: String, en: String, zh: String)] = [
        ("areas", "areas (11.5 MiB — NVRAM/Cal)", "areas (11.5 MiB 校准与记录)"),
        ("core", "core (14.6 MiB — +ROM/SRAM/.data)", "core (14.6 MiB +ROM/SRAM/.data)"),
        ("bss", "bss (47 MiB — +.bss)", "bss (47 MiB +.bss)"),
        ("full-ram", "full-ram (260 MiB — all non-buffer RAM + Linux + stacks)", "full-ram (260 MiB 全部非缓冲系统内存+Linux+栈)")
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

        dumpDirField.stringValue = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Documents/z8-safe-dump").path

        // Service & Discovered Readouts
        btnMaintOpen = UIFactory.button("0xF001 Open", target: self, action: #selector(onMaintOpen))
        btnMaintClose = UIFactory.button("0xF002 Close", target: self, action: #selector(onMaintClose))
        btnVersions = UIFactory.button("9-Slot Versions", target: self, action: #selector(onVersions), primary: true)
        btnBatteryHist = UIFactory.button("Battery Hist", target: self, action: #selector(onBatteryHist))
        btnThermal = UIFactory.button("Thermal", target: self, action: #selector(onThermal))
        btnEvents = UIFactory.button("Events Ex", target: self, action: #selector(onEvents))
        btnPropsEx = UIFactory.button("Props Ex", target: self, action: #selector(onPropsEx))
        btnLVFrame = UIFactory.button("LV 0x9428", target: self, action: #selector(onLVFrame))
        btnSubcodes = UIFactory.button("Subcodes", target: self, action: #selector(onSubcodes))

        let rowSvc1 = UIFactory.rowStack()
        rowSvc1.addArrangedSubview(lblService)
        rowSvc1.addArrangedSubview(btnMaintOpen)
        rowSvc1.addArrangedSubview(btnMaintClose)
        rowSvc1.addArrangedSubview(btnVersions)
        rowSvc1.addArrangedSubview(btnBatteryHist)
        rowSvc1.addArrangedSubview(btnThermal)
        root.addArrangedSubview(rowSvc1)

        let rowSvc2 = UIFactory.rowStack()
        rowSvc2.addArrangedSubview(UIFactory.label("", width: 88, secondary: true))
        rowSvc2.addArrangedSubview(btnEvents)
        rowSvc2.addArrangedSubview(btnPropsEx)
        rowSvc2.addArrangedSubview(btnLVFrame)
        rowSvc2.addArrangedSubview(btnSubcodes)
        root.addArrangedSubview(rowSvc2)

        UIFactory.addDivider(to: root)

        // Guarded 64-bit Memory R/W
        btnAddrRead = UIFactory.button("0xF032 Read", target: self, action: #selector(onAddrRead), primary: true)
        btnAddrWrite = UIFactory.button("0xF033 Write", target: self, action: #selector(onAddrWrite), destructive: true)
        chkForceAddr.translatesAutoresizingMaskIntoConstraints = false
        chkForceAddr.toolTip = "Pass --force-addr to bypass client bounds (unmapped/OOB reads may return 0x201d or cause camera abort/reboot)"
        let rowMem = UIFactory.rowStack()
        rowMem.addArrangedSubview(lblAddr)
        rowMem.addArrangedSubview(addrField)
        rowMem.addArrangedSubview(sizeField)
        rowMem.addArrangedSubview(chkForceAddr)
        rowMem.addArrangedSubview(btnAddrRead)
        rowMem.addArrangedSubview(writeHexField)
        rowMem.addArrangedSubview(btnAddrWrite)
        root.addArrangedSubview(rowMem)

        UIFactory.addDivider(to: root)

        // Safe Accessible-Region Dump
        dumpScopePopup.removeAllItems()
        for sc in dumpScopes {
            dumpScopePopup.addItem(withTitle: sc.en)
        }
        dumpScopePopup.selectItem(at: 1) // default "core"
        dumpScopePopup.translatesAutoresizingMaskIntoConstraints = false

        btnDumpBrowse = UIFactory.button("Browse", target: self, action: #selector(onPickDumpDir))
        btnDumpRun = UIFactory.button("Dump Safe", target: self, action: #selector(onDumpSafe), primary: true)
        btnDumpReveal = UIFactory.button("Reveal", target: self, action: #selector(onRevealDumpDir))

        let rowDump = UIFactory.rowStack()
        rowDump.addArrangedSubview(lblDump)
        rowDump.addArrangedSubview(dumpScopePopup)
        dumpDirField.widthAnchor.constraint(greaterThanOrEqualToConstant: 280).isActive = true
        rowDump.addArrangedSubview(dumpDirField)
        rowDump.addArrangedSubview(btnDumpBrowse)
        rowDump.addArrangedSubview(btnDumpRun)
        rowDump.addArrangedSubview(btnDumpReveal)
        root.addArrangedSubview(rowDump)

        UIFactory.addDivider(to: root)

        // Row 4: Wireless Regulatory Code (0xF006 / 0xF005 Lossless)
        btnRadioRead = UIFactory.button("Read Radio", target: self, action: #selector(onRadioRead), primary: true)
        radioPopup.target = self
        radioPopup.action = #selector(onRadioSelectionChanged)
        radioPopup.translatesAutoresizingMaskIntoConstraints = false
        radioPopup.widthAnchor.constraint(greaterThanOrEqualToConstant: 340).isActive = true
        populateRadioPopup(preservingSelection: false)
        btnRadioSet = UIFactory.button("Set Radio (0xF005)", target: self, action: #selector(onRadioSet))

        let rowRadio1 = UIFactory.rowStack()
        rowRadio1.addArrangedSubview(lblRadio)
        rowRadio1.addArrangedSubview(btnRadioRead)
        rowRadio1.addArrangedSubview(radioPopup)
        rowRadio1.addArrangedSubview(btnRadioSet)
        root.addArrangedSubview(rowRadio1)

        let rowRadio2 = UIFactory.rowStack()
        rowRadio2.alignment = .top
        rowRadio2.addArrangedSubview(UIFactory.label("", width: 88, secondary: true))
        rowRadio2.addArrangedSubview(radioPreviewLabel)
        UIFactory.addFullWidth(rowRadio2, to: root)

        UIFactory.addDivider(to: root)

        // Row 5: Public Destination Region Switch (Strictly JP 0x00 <-> CN 0x09)
        let regReadBtn = UIFactory.button("Read Region", target: self, action: #selector(onRegionRead), primary: true)
        self.btnRegionRead = regReadBtn
        regionPopup.target = self
        regionPopup.action = #selector(onRegionSelectionChanged)
        regionPopup.translatesAutoresizingMaskIntoConstraints = false
        regionPopup.widthAnchor.constraint(greaterThanOrEqualToConstant: 260).isActive = true
        chkRegionMatchWireless.target = self
        chkRegionMatchWireless.action = #selector(onRegionSelectionChanged)
        chkRegionMatchWireless.translatesAutoresizingMaskIntoConstraints = false
        let regSetBtn = UIFactory.button("Set Region (0xF004)", target: self, action: #selector(onRegionSet), destructive: true)
        self.btnRegionSet = regSetBtn

        let rowRegion1 = UIFactory.rowStack()
        rowRegion1.addArrangedSubview(lblRegion)
        rowRegion1.addArrangedSubview(regReadBtn)
        rowRegion1.addArrangedSubview(regionPopup)
        rowRegion1.addArrangedSubview(chkRegionMatchWireless)
        rowRegion1.addArrangedSubview(regSetBtn)
        root.addArrangedSubview(rowRegion1)

        let rowRegion2 = UIFactory.rowStack()
        rowRegion2.alignment = .top
        rowRegion2.addArrangedSubview(UIFactory.label("", width: 88, secondary: true))
        rowRegion2.addArrangedSubview(regionPreviewLabel)
        UIFactory.addFullWidth(rowRegion2, to: root)

        isUIBuilt = true
        applyLocalization()
    }

    private var isZH: Bool {
        I18nManager.shared.currentLocale == "zh-CN"
    }

    private func populateRadioPopup(preservingSelection: Bool) {
        let prevIdx = preservingSelection ? max(0, radioPopup.indexOfSelectedItem) : 0
        radioPopup.removeAllItems()
        let placeholder: String
        if let cw = currentWireless, let cp = Z8WirelessCatalog.wireless(for: cw) {
            placeholder = isZH
                ? "当前: \(cp.hexCode) (\(cp.shortSpec))"
                : "Current: \(cp.hexCode) (\(cp.shortSpec))"
        } else {
            placeholder = isZH ? "选择目标电波码..." : "Select target wireless code..."
        }
        radioPopup.addItem(withTitle: placeholder)
        for prof in Z8WirelessCatalog.wirelessProfiles {
            radioPopup.addItem(withTitle: prof.menuTitle)
        }
        radioPopup.selectItem(at: min(prevIdx, max(0, radioPopup.numberOfItems - 1)))
    }

    private var selectedRadioProfile: Z8WirelessProfileEntry? {
        let idx = radioPopup.indexOfSelectedItem
        if idx <= 0 { return nil }
        let pIdx = idx - 1
        return pIdx < Z8WirelessCatalog.wirelessProfiles.count ? Z8WirelessCatalog.wirelessProfiles[pIdx] : nil
    }

    private func updateRadioPreview() {
        radioPreviewLabel.stringValue = Z8WirelessCatalog.previewWirelessChange(
            current: currentWireless,
            target: selectedRadioProfile,
            isZH: isZH
        )
    }

    private func populateRegionPopup(preservingSelection: Bool) {
        let prevIdx = preservingSelection ? max(0, regionPopup.indexOfSelectedItem) : 0
        regionPopup.removeAllItems()
        for opt in Z8PublicRegionCatalog.options {
            regionPopup.addItem(withTitle: opt.menuTitle(isZH: isZH))
        }
        regionPopup.selectItem(at: min(prevIdx, max(0, regionPopup.numberOfItems - 1)))
    }

    private var selectedRegionOption: Z8PublicRegionOption {
        let idx = regionPopup.indexOfSelectedItem
        if idx >= 0 && idx < Z8PublicRegionCatalog.options.count {
            return Z8PublicRegionCatalog.options[idx]
        }
        return Z8PublicRegionCatalog.options[0]
    }

    private func updateRegionPreview() {
        regionPreviewLabel.stringValue = Z8PublicRegionCatalog.previewRegionChange(
            currentDest: currentDest,
            currentWire: currentWireless,
            target: selectedRegionOption,
            matchWireless: chkRegionMatchWireless.state == .on,
            isZH: isZH
        )
    }

    func applyLocalization() {
        guard isViewLoaded, isUIBuilt else { return }
        lblService.stringValue = L("gui.z8.lbl_service", "Service")
        lblAddr.stringValue = L("gui.z8.lbl_addr", "64-bit VA")
        lblDump.stringValue = L("gui.z8.lbl_dump", "Safe Dump")
        lblRadio.stringValue = L("gui.z8.lbl_radio", "Radio Code")
        lblRegion.stringValue = L("gui.z8.lbl_region", "Region")
        btnMaintOpen.title = L("gui.z8.btn_maint_open", "0xF001 Open")
        btnMaintClose.title = L("gui.z8.btn_maint_close", "0xF002 Close")
        btnVersions.title = L("gui.z8.btn_versions", "9-Slot Versions")
        btnBatteryHist.title = L("gui.z8.btn_battery_hist", "Battery Hist")
        btnThermal.title = L("gui.z8.btn_thermal", "Thermal")
        btnEvents.title = L("gui.z8.btn_events", "Events Ex")
        btnPropsEx.title = L("gui.z8.btn_props_ex", "Props Ex")
        btnLVFrame.title = L("gui.z8.btn_lv_frame", "LV 0x9428")
        btnSubcodes.title = L("gui.z8.btn_subcodes", "Subcodes")
        chkForceAddr.title = L("gui.z8.chk_force_addr", "Force")
        btnAddrRead.title = L("gui.z8.btn_addr_read", "0xF032 Read")
        btnAddrWrite.title = L("gui.z8.btn_addr_write", "0xF033 Write")
        btnDumpBrowse.title = L("gui.card.btn_browse", "Browse")
        btnDumpRun.title = L("gui.z8.btn_dump_safe", "Dump Safe")
        btnDumpReveal.title = L("gui.backup.btn_open_finder", "Reveal")
        btnRadioRead.title = L("gui.z8.btn_radio_read", "Read Radio")
        btnRadioSet.title = L("gui.z8.btn_radio_set", "Set Radio (0xF005)")
        btnRegionRead?.title = L("gui.z8.btn_region_read", "Read Region")
        chkRegionMatchWireless.title = L("gui.z8.chk_match_wireless", "Match Radio")
        btnRegionSet?.title = L("gui.z8.btn_region_set", "Set Region (0xF004)")
        let selScope = max(0, dumpScopePopup.indexOfSelectedItem)
        dumpScopePopup.removeAllItems()
        for sc in dumpScopes {
            dumpScopePopup.addItem(withTitle: isZH ? sc.zh : sc.en)
        }
        dumpScopePopup.selectItem(at: min(selScope, dumpScopes.count - 1))
        populateRadioPopup(preservingSelection: true)
        updateRadioPreview()
        populateRegionPopup(preservingSelection: true)
        updateRegionPreview()
    }

    private func runZ8(
        _ subArgs: [String],
        title: String,
        assumeYes: Bool = false,
        completion: (@MainActor (ProcessStepResult) -> Void)? = nil
    ) {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.z8Command(bin: bin, transport: .usb, subArgs: subArgs, title: title, assumeYes: assumeYes, lang: coord.currentLocale)
        coord.runner.runSingle(spec) { res in
            completion?(res)
        }
    }

    private static func regexFirst(_ pattern: String, in text: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return nil }
        let ns = text as NSString
        guard let m = re.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)), m.numberOfRanges > 1 else {
            return nil
        }
        return ns.substring(with: m.range(at: 1))
    }

    @objc private func onRadioSelectionChanged() {
        updateRadioPreview()
    }

    @objc private func onRadioRead() {
        runZ8(["wireless-read"], title: "Z8 Wireless Code Read (0xF006)") { [weak self] res in
            guard let self, res.succeeded else { return }
            if let wHex = Self.regexFirst(#"wireless=0x([0-9a-fA-F]{2})"#, in: res.output),
               let wVal = UInt8(wHex, radix: 16) {
                self.currentWireless = wVal
                self.populateRadioPopup(preservingSelection: true)
                self.updateRadioPreview()
                self.updateRegionPreview()
            }
        }
    }

    @objc private func onRadioSet() {
        guard let wire = selectedRadioProfile else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: isZH
                    ? "请先从下拉菜单选择目标电波码（例如 0x06 [Full 5G] 全频段 80MHz）。"
                    : "Select a target wireless code from the dropdown first (e.g. 0x06 [Full 5G])."
            )
            return
        }
        let preview = Z8WirelessCatalog.previewWirelessChange(current: currentWireless, target: wire, isZH: isZH)
        let ok = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: isZH
                ? "通过 0xF005 无损写入电波码 \(wire.hexCode)。"
                : "Set wireless regulatory code to \(wire.hexCode) via 0xF005 (lossless).",
            details: preview
        )
        guard ok else { return }
        runZ8(["wireless-set", "--code", wire.hexCode], title: "Z8 Wireless Code Set (\(wire.hexCode))", assumeYes: true) { [weak self] res in
            guard let self, res.succeeded else { return }
            self.currentWireless = wire.code
            self.populateRadioPopup(preservingSelection: true)
            self.updateRadioPreview()
            self.updateRegionPreview()
        }
    }

    @objc private func onRegionSelectionChanged() {
        updateRegionPreview()
    }

    @objc private func onRegionRead() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.z8RegionRead(bin: bin, transport: .usb, lang: coord.currentLocale)
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self, res.succeeded,
                  let st = OutputParsers.parseZ8RegionStatusJSON(res.output) else { return }
            if let d = st.destinationCode {
                self.currentDest = d
                if let idx = Z8PublicRegionCatalog.options.firstIndex(where: { $0.code == d }) {
                    self.regionPopup.selectItem(at: idx)
                }
            }
            if let w = st.wirelessCode {
                self.currentWireless = w
                self.populateRadioPopup(preservingSelection: true)
                self.updateRadioPreview()
            }
            self.updateRegionPreview()
        }
    }

    @objc private func onRegionSet() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let target = selectedRegionOption
        let matchWire = (chkRegionMatchWireless.state == .on)
        guard let spec = CLICommandBuilder.z8RegionSet(
            bin: bin,
            transport: .usb,
            dest: target.shortCode,
            matchWireless: matchWire,
            lang: coord.currentLocale
        ) else { return }

        let preview = Z8PublicRegionCatalog.previewRegionChange(
            currentDest: currentDest,
            currentWire: currentWireless,
            target: target,
            matchWireless: matchWire,
            isZH: isZH
        )
        let ok = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: isZH
                ? "通过 0xF004 将机身地区切换为 \(target.shortCode) (\(target.hexCode))（自动落盘 SNOR 并复位 RID 0x08 用户设置）。"
                : "Switch camera destination region to \(target.shortCode) (\(target.hexCode)) via 0xF004 (commits SNOR and resets RID 0x08 user settings).",
            details: preview
        )
        guard ok else { return }
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self, res.succeeded else { return }
            self.currentDest = target.code
            if matchWire {
                self.currentWireless = target.defaultWireless
                self.populateRadioPopup(preservingSelection: true)
                self.updateRadioPreview()
            }
            self.updateRegionPreview()
        }
    }

    @objc private func onMaintOpen() { runZ8(["maint", "open"], title: "Z8 Maintenance Open (0xF001)") }
    @objc private func onMaintClose() { runZ8(["maint", "close"], title: "Z8 Maintenance Close (0xF002)") }
    @objc private func onVersions() { runZ8(["versions"], title: "Z8 0xF003 Versions (9 Slots)") }
    @objc private func onBatteryHist() { runZ8(["battery-history"], title: "Z8 Battery History (0xF050..52)") }
    @objc private func onThermal() { runZ8(["thermal"], title: "Z8 Thermal Sensors (0xF271)") }
    @objc private func onEvents() { runZ8(["events", "--peek"], title: "Z8 Events Ex (0x941C)") }
    @objc private func onPropsEx() { runZ8(["props-ex", "--kind", "props"], title: "Z8 Extended Props (0x9439)") }
    @objc private func onLVFrame() { runZ8(["liveview", "frame"], title: "Z8 LiveView Ex Frame (0x9428)") }
    @objc private func onSubcodes() { runZ8(["subcodes"], title: "Z8 Service Subcode Catalog") }

    @objc private func onAddrRead() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let addr = addrField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let size = sizeField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let force = (chkForceAddr.state == .on)
        if force {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = L("gui.dialog.confirm_title", "Confirm Action")
            alert.informativeText = LT(
                "gui.z8.warn_force_read",
                "Force-read {addr} ({size}) bypassing client safe bounds? Unmapped or out-of-bounds reads on EXPEED 7 may return 0x201d or trigger an AXI/EL1 abort and camera reboot.",
                ["addr": addr, "size": size]
            )
            alert.addButton(withTitle: L("gui.dialog.ok", "Confirm"))
            alert.addButton(withTitle: L("gui.dialog.cancel", "Cancel"))
            if alert.runModal() != .alertFirstButtonReturn {
                return
            }
        }
        let spec = CLICommandBuilder.memAddrRead(bin: bin, transport: .usb, addr: addr, size: size, forceAddr: force, lang: coord.currentLocale)
        coord.runner.runSingle(spec) { _ in }
    }

    @objc private func onAddrWrite() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let addr = addrField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let hexData = writeHexField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !addr.isEmpty, !hexData.isEmpty else {
            ConfirmationDialog.infoAlert(title: L("gui.dialog.info_title", "Notice"), message: "Enter both 64-bit VA and write hex payload.")
            return
        }
        let ok = ConfirmationDialog.requireTypedYES(
            title: L("gui.dialog.confirm_title", "Confirm Action"),
            summary: "Write volatile DRAM via 0xF033 at \(addr) (\(hexData.count / 2) B).",
            details: "Guarded by Z8 0x40800918 + EL1 MMU rules. Data: \(hexData)"
        )
        guard ok else { return }
        let spec = CLICommandBuilder.memAddrWrite(bin: bin, transport: .usb, addr: addr, dataHex: hexData, lang: coord.currentLocale)
        coord.runner.runSingle(spec) { _ in }
    }

    @objc private func onPickDumpDir() {
        if let dir = UIFactory.pickDirectory(
            title: L("gui.dialog.choose_folder", "Select Folder"),
            initialPath: dumpDirField.stringValue,
            window: coordinator?.mainWindow
        ) {
            dumpDirField.stringValue = dir
        }
    }

    @objc private func onDumpSafe() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let outDir = (dumpDirField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        let idx = max(0, dumpScopePopup.indexOfSelectedItem)
        let scope = idx < dumpScopes.count ? dumpScopes[idx].id : "core"
        let spec = CLICommandBuilder.memDumpSafe(bin: bin, transport: .usb, scope: scope, outDir: outDir, lang: coord.currentLocale)
        coord.runner.runSingle(spec) { _ in }
    }

    @objc private func onRevealDumpDir() {
        UIFactory.revealInFinder(path: dumpDirField.stringValue)
    }
}
