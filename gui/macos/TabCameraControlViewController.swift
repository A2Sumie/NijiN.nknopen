// SPDX-License-Identifier: Apache-2.0
// TabCameraControlViewController.swift — Tab 6: Live Camera Control & Preview.
// Public-safe Nikon Z8 live camera control via `nknopen z8 cam` CLI:
// shoulder-LCD telemetry bar, LiveView JPEG + AF/Subject box canvas with clean
// temp-file lifecycle, AF/single/burst shooting, and compact exposure/AF/VR strip.

import AppKit
import Foundation

// MARK: - Shoulder-LCD Surface Container (Light & Dark Adaptive)

@MainActor
private final class TelemetryBarView: NSView {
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

// MARK: - LiveView Canvas NSImageView with 0x9428 AF / Subject Box Overlay

@MainActor
final class LiveViewImageView: NSImageView {
    var overlayMeta: Z8LiveViewMeta? {
        didSet { needsDisplay = true }
    }

    var placeholderText: String = "LiveView — click Grab Frame or Start LV" {
        didSet {
            if image == nil { needsDisplay = true }
        }
    }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        imageScaling = .scaleProportionallyUpOrDown
        imageAlignment = .alignCenter
        wantsLayer = true
        layer?.cornerRadius = 6
        layer?.borderWidth = 1
        layer?.backgroundColor = NSColor(calibratedWhite: 0.11, alpha: 1.0).cgColor
        layer?.borderColor = NSColor.separatorColor.cgColor
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        effectiveAppearance.performAsCurrentDrawingAppearance {
            layer?.borderColor = NSColor.separatorColor.cgColor
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)

        guard let img = image, img.size.width > 0, img.size.height > 0 else {
            drawPlaceholder()
            return
        }
        guard let meta = overlayMeta, !meta.boxes.isEmpty else {
            return
        }
        drawAFBoxes(meta: meta, imageSize: img.size)
    }

    private func drawPlaceholder() {
        let style = NSMutableParagraphStyle()
        style.alignment = .center
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular),
            .foregroundColor: NSColor(calibratedWhite: 0.68, alpha: 1.0),
            .paragraphStyle: style
        ]
        let text = placeholderText as NSString
        let measured = text.size(withAttributes: attrs)
        let rect = NSRect(
            x: bounds.minX + 12,
            y: bounds.midY - measured.height / 2,
            width: max(0, bounds.width - 24),
            height: measured.height + 4
        )
        text.draw(in: rect, withAttributes: attrs)
    }

    private func aspectFitRect(for imageSize: NSSize, in container: NSRect) -> NSRect {
        guard imageSize.width > 0, imageSize.height > 0, container.width > 0, container.height > 0 else {
            return .zero
        }
        let scale = min(container.width / imageSize.width, container.height / imageSize.height)
        let w = imageSize.width * scale
        let h = imageSize.height * scale
        return NSRect(
            x: container.midX - w / 2,
            y: container.midY - h / 2,
            width: w,
            height: h
        )
    }

    private func drawAFBoxes(meta: Z8LiveViewMeta, imageSize: NSSize) {
        let imgRect = aspectFitRect(for: imageSize, in: bounds)
        guard imgRect.width > 1, imgRect.height > 1 else { return }

        let srcW = CGFloat(meta.wholeDisplayWidth > 0 ? meta.wholeDisplayWidth : (meta.jpegWidth > 0 ? meta.jpegWidth : Int(imageSize.width)))
        let srcH = CGFloat(meta.wholeDisplayHeight > 0 ? meta.wholeDisplayHeight : (meta.jpegHeight > 0 ? meta.jpegHeight : Int(imageSize.height)))
        guard srcW > 0, srcH > 0 else { return }

        let sx = imgRect.width / srcW
        let sy = imgRect.height / srcH
        let locked = (meta.focusJudgement == 1)

        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }

        for box in meta.boxes {
            guard box.width > 0, box.height > 0 else { continue }
            let bw = CGFloat(box.width) * sx
            let bh = CGFloat(box.height) * sy
            let cx = imgRect.minX + CGFloat(box.centerX) * sx
            // LiveView box Y increases downward; AppKit default view Y increases upward.
            let cy = imgRect.maxY - CGFloat(box.centerY) * sy
            let rect = NSRect(x: cx - bw / 2, y: cy - bh / 2, width: bw, height: bh)
            guard rect.intersects(imgRect) else { continue }

            let isSubject = meta.subjectStartIdx > 0 && box.index >= meta.subjectStartIdx
            let strokeColor: NSColor
            if locked && !isSubject {
                strokeColor = NSColor.systemGreen
            } else if isSubject {
                strokeColor = NSColor.systemYellow
            } else {
                strokeColor = NSColor.white.withAlphaComponent(0.9)
            }
            strokeColor.setStroke()
            let path = NSBezierPath(rect: rect)
            path.lineWidth = isSubject ? 1.5 : 1.75
            path.stroke()
        }
    }
}

// MARK: - Tab 6: Live Camera Control & Preview

@MainActor
final class TabCameraControlViewController: NSViewController, LocalizableViewController {
    private weak var coordinator: AppCoordinator?
    private var isUIBuilt = false
    private var liveViewStarted = false
    private var autoRefreshTimer: Timer?
    private var pendingTempFiles: Set<String> = []
    private var lastFrameMetaText: String = "LiveView: --"

    // Connection / refresh strip
    private let lblTransport = UIFactory.label("Transport", secondary: true)
    private let transportPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let ptpipField = UIFactory.textField(placeholder: "192.168.1.1:15740", initial: "192.168.1.1:15740", width: 155)
    private let chkHostMode = NSButton(checkboxWithTitle: "Host Mode", target: nil, action: nil)
    private var btnRefreshStatus: NSButton?
    private let camStatusBadge = UIFactory.badgeLabel("IDLE", color: .secondaryLabelColor)

    // Shoulder-LCD telemetry bar (10 readouts)
    private let lcdTitleMode = TabCameraControlViewController.makeLCDCaption("Mode")
    private let lcdTitleShutter = TabCameraControlViewController.makeLCDCaption("Shutter")
    private let lcdTitleAperture = TabCameraControlViewController.makeLCDCaption("Aperture")
    private let lcdTitleISO = TabCameraControlViewController.makeLCDCaption("ISO")
    private let lcdTitleEV = TabCameraControlViewController.makeLCDCaption("EV")
    private let lcdTitleDrive = TabCameraControlViewController.makeLCDCaption("Drive")
    private let lcdTitleAF = TabCameraControlViewController.makeLCDCaption("AF")
    private let lcdTitleVR = TabCameraControlViewController.makeLCDCaption("VR")
    private let lcdTitleLensVR = TabCameraControlViewController.makeLCDCaption("Lens VR")
    private let lcdTitleSynchroVR = TabCameraControlViewController.makeLCDCaption("Synchro VR")

    private let lcdValMode = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValShutter = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValAperture = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValISO = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValEV = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValDrive = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValAF = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValVR = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValLensVR = TabCameraControlViewController.makeLCDValue("-")
    private let lcdValSynchroVR = TabCameraControlViewController.makeLCDValue("-")

    // LiveView canvas & controls
    private let hdrLiveView = UIFactory.groupHeader("LiveView")
    private let lvImageView = LiveViewImageView(frame: .zero)
    private let lvMetaLabel: NSTextField = {
        let tf = UIFactory.monoValueLabel("LiveView: --")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        tf.textColor = .secondaryLabelColor
        return tf
    }()
    private var btnLVStart: NSButton?
    private var btnLVStop: NSButton?
    private var btnLVGrab: NSButton?
    private let chkLVAuto = NSButton(checkboxWithTitle: "Auto Refresh", target: nil, action: nil)

    // Exposure / AF / VR control strip
    private let hdrControls = UIFactory.groupHeader("Exposure / AF / VR")
    private let lblMode = UIFactory.label("Mode", width: 64, secondary: true)
    private let lblShutter = UIFactory.label("Shutter", width: 64, secondary: true)
    private let lblAperture = UIFactory.label("Aperture", width: 64, secondary: true)
    private let lblISO = UIFactory.label("ISO", width: 64, secondary: true)
    private let lblVR = UIFactory.label("IBIS / VR", width: 64, secondary: true)
    private let lblDrive = UIFactory.label("Drive", width: 62, secondary: true)
    private let lblAFMode = UIFactory.label("AF Mode", width: 62, secondary: true)
    private let lblAFArea = UIFactory.label("AF Area", width: 62, secondary: true)
    private let lblSubject = UIFactory.label("Subject", width: 62, secondary: true)

    private let modePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let shutterPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let aperturePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let isoPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let vrPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let drivePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let afModePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let afAreaPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let subjectPopup = NSPopUpButton(frame: .zero, pullsDown: false)

    private var btnApplySettings: NSButton?
    private var btnResetSelections: NSButton?

    // Shoot & Burst controls
    private let hdrShoot = UIFactory.groupHeader("Shoot & Burst")
    private let lblMedia = UIFactory.label("Media", width: 52, secondary: true)
    private let mediaPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let chkAFBeforeShot = NSButton(checkboxWithTitle: "AF", target: nil, action: nil)
    private var btnAFDrive: NSButton?
    private var btnShoot: NSButton?

    private let lblBurst = UIFactory.label("Burst", width: 52, secondary: true)
    private let burstDrivePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let burstDurationField = UIFactory.textField(placeholder: "1000", initial: "1000", width: 64)
    private let lblBurstMs = UIFactory.label("ms", secondary: true)
    private let chkBurstGrip = NSButton(checkboxWithTitle: "MC-N10 Grip", target: nil, action: nil)
    private var btnBurst: NSButton?

    init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    deinit {
        autoRefreshTimer?.invalidate()
        let fm = FileManager.default
        for p in pendingTempFiles {
            try? fm.removeItem(atPath: p)
        }
    }

    override func viewWillDisappear() {
        super.viewWillDisappear()
        stopAutoRefresh()
    }

    // MARK: - View Construction

    override func loadView() {
        let (scroll, root) = UIFactory.scrollableTabContent()
        self.view = scroll

        // 1. Slim top bar: Transport + Host Mode + Refresh Status + Status badge
        transportPopup.target = self
        transportPopup.action = #selector(onTransportChanged)
        transportPopup.translatesAutoresizingMaskIntoConstraints = false

        chkHostMode.translatesAutoresizingMaskIntoConstraints = false
        chkHostMode.toolTip = "Send 0x90C2(1) Host Tether Mode before command"

        let refreshBtn = UIFactory.button("Refresh Status", target: self, action: #selector(onRefreshStatus), primary: true)
        self.btnRefreshStatus = refreshBtn

        let topSpacer = NSView()
        topSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        topSpacer.translatesAutoresizingMaskIntoConstraints = false

        let rowTop = UIFactory.rowStack(spacing: 8)
        rowTop.addArrangedSubview(lblTransport)
        rowTop.addArrangedSubview(transportPopup)
        rowTop.addArrangedSubview(ptpipField)
        rowTop.addArrangedSubview(chkHostMode)
        rowTop.addArrangedSubview(refreshBtn)
        rowTop.addArrangedSubview(topSpacer)
        rowTop.addArrangedSubview(camStatusBadge)
        UIFactory.addFullWidth(rowTop, to: root)

        // 2. Top Telemetry Bar (Shoulder-LCD style: 2 evenly distributed rows x 5 monospace readouts)
        let lcdBar = TelemetryBarView()
        lcdBar.translatesAutoresizingMaskIntoConstraints = false

        let lcdRow1 = NSStackView(views: [
            makeLCDCell(title: lcdTitleMode, value: lcdValMode),
            makeLCDCell(title: lcdTitleShutter, value: lcdValShutter),
            makeLCDCell(title: lcdTitleAperture, value: lcdValAperture),
            makeLCDCell(title: lcdTitleISO, value: lcdValISO),
            makeLCDCell(title: lcdTitleEV, value: lcdValEV)
        ])
        lcdRow1.orientation = .horizontal
        lcdRow1.alignment = .top
        lcdRow1.distribution = .fillEqually
        lcdRow1.spacing = 10
        lcdRow1.translatesAutoresizingMaskIntoConstraints = false

        let lcdRow2 = NSStackView(views: [
            makeLCDCell(title: lcdTitleDrive, value: lcdValDrive),
            makeLCDCell(title: lcdTitleAF, value: lcdValAF),
            makeLCDCell(title: lcdTitleVR, value: lcdValVR),
            makeLCDCell(title: lcdTitleLensVR, value: lcdValLensVR),
            makeLCDCell(title: lcdTitleSynchroVR, value: lcdValSynchroVR)
        ])
        lcdRow2.orientation = .horizontal
        lcdRow2.alignment = .top
        lcdRow2.distribution = .fillEqually
        lcdRow2.spacing = 10
        lcdRow2.translatesAutoresizingMaskIntoConstraints = false

        let lcdStack = NSStackView(views: [lcdRow1, lcdRow2])
        lcdStack.orientation = .vertical
        lcdStack.alignment = .leading
        lcdStack.spacing = 6
        lcdStack.translatesAutoresizingMaskIntoConstraints = false
        lcdBar.addSubview(lcdStack)

        NSLayoutConstraint.activate([
            lcdStack.topAnchor.constraint(equalTo: lcdBar.topAnchor, constant: 7),
            lcdStack.bottomAnchor.constraint(equalTo: lcdBar.bottomAnchor, constant: -7),
            lcdStack.leadingAnchor.constraint(equalTo: lcdBar.leadingAnchor, constant: 12),
            lcdStack.trailingAnchor.constraint(equalTo: lcdBar.trailingAnchor, constant: -12),
            lcdRow1.widthAnchor.constraint(equalTo: lcdStack.widthAnchor),
            lcdRow2.widthAnchor.constraint(equalTo: lcdStack.widthAnchor)
        ])
        UIFactory.addFullWidth(lcdBar, to: root)

        // 3. Main Workspace: Left = LiveView Preview Canvas, Right = Controls + Shoot/Burst
        let leftCol = NSStackView()
        leftCol.orientation = .vertical
        leftCol.alignment = .leading
        leftCol.spacing = 6
        leftCol.translatesAutoresizingMaskIntoConstraints = false

        lvImageView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            lvImageView.widthAnchor.constraint(equalToConstant: 368),
            lvImageView.heightAnchor.constraint(equalToConstant: 196)
        ])

        let lvStartBtn = UIFactory.button("Start LV", target: self, action: #selector(onStartLiveView))
        let lvStopBtn = UIFactory.button("Stop LV", target: self, action: #selector(onStopLiveView))
        let lvGrabBtn = UIFactory.button("Grab Frame", target: self, action: #selector(onGrabLiveViewFrame), primary: true)
        self.btnLVStart = lvStartBtn
        self.btnLVStop = lvStopBtn
        self.btnLVGrab = lvGrabBtn

        chkLVAuto.target = self
        chkLVAuto.action = #selector(onAutoRefreshToggled)
        chkLVAuto.translatesAutoresizingMaskIntoConstraints = false

        let lvBtnRow = UIFactory.rowStack(spacing: 6)
        lvBtnRow.addArrangedSubview(lvStartBtn)
        lvBtnRow.addArrangedSubview(lvStopBtn)
        lvBtnRow.addArrangedSubview(lvGrabBtn)
        lvBtnRow.addArrangedSubview(chkLVAuto)

        leftCol.addArrangedSubview(hdrLiveView)
        leftCol.addArrangedSubview(lvImageView)
        leftCol.addArrangedSubview(lvMetaLabel)
        leftCol.addArrangedSubview(lvBtnRow)

        // Right Column: Compact Exposure / AF / VR Strip + Shoot & Burst
        let rightCol = NSStackView()
        rightCol.orientation = .vertical
        rightCol.alignment = .leading
        rightCol.spacing = 8
        rightCol.translatesAutoresizingMaskIntoConstraints = false

        for popup in [modePopup, shutterPopup, aperturePopup, isoPopup, vrPopup, drivePopup, afModePopup, afAreaPopup, subjectPopup] {
            popup.translatesAutoresizingMaskIntoConstraints = false
            popup.widthAnchor.constraint(equalToConstant: 132).isActive = true
        }

        let applyBtn = UIFactory.button("Apply", target: self, action: #selector(onApplySettings), primary: true)
        let resetBtn = UIFactory.button("Reset", target: self, action: #selector(onResetSelections))
        self.btnApplySettings = applyBtn
        self.btnResetSelections = resetBtn

        let applyRow = UIFactory.rowStack(spacing: 6)
        applyRow.addArrangedSubview(applyBtn)
        applyRow.addArrangedSubview(resetBtn)

        let ctrlGrid = NSGridView(views: [
            [lblMode, modePopup, lblDrive, drivePopup],
            [lblShutter, shutterPopup, lblAFMode, afModePopup],
            [lblAperture, aperturePopup, lblAFArea, afAreaPopup],
            [lblISO, isoPopup, lblSubject, subjectPopup],
            [lblVR, vrPopup, NSGridCell.emptyContentView, applyRow]
        ])
        ctrlGrid.rowSpacing = 5
        ctrlGrid.columnSpacing = 8
        ctrlGrid.translatesAutoresizingMaskIntoConstraints = false

        let rightDivider = NSBox()
        rightDivider.boxType = .separator
        rightDivider.translatesAutoresizingMaskIntoConstraints = false

        // Shoot & Burst controls
        mediaPopup.translatesAutoresizingMaskIntoConstraints = false
        mediaPopup.widthAnchor.constraint(equalToConstant: 88).isActive = true
        chkAFBeforeShot.translatesAutoresizingMaskIntoConstraints = false

        let afBtn = UIFactory.button("AF Drive", target: self, action: #selector(onAFDrive))
        let shootBtn = UIFactory.button("Single Shot", target: self, action: #selector(onSingleShot), primary: true)
        self.btnAFDrive = afBtn
        self.btnShoot = shootBtn

        let rowShoot = UIFactory.rowStack(spacing: 8)
        rowShoot.addArrangedSubview(lblMedia)
        rowShoot.addArrangedSubview(mediaPopup)
        rowShoot.addArrangedSubview(chkAFBeforeShot)
        rowShoot.addArrangedSubview(afBtn)
        rowShoot.addArrangedSubview(shootBtn)

        burstDrivePopup.translatesAutoresizingMaskIntoConstraints = false
        burstDrivePopup.widthAnchor.constraint(equalToConstant: 74).isActive = true
        chkBurstGrip.translatesAutoresizingMaskIntoConstraints = false
        let burstBtn = UIFactory.button("Continuous Burst", target: self, action: #selector(onBurst))
        self.btnBurst = burstBtn

        let rowBurst = UIFactory.rowStack(spacing: 6)
        rowBurst.addArrangedSubview(lblBurst)
        rowBurst.addArrangedSubview(burstDrivePopup)
        rowBurst.addArrangedSubview(burstDurationField)
        rowBurst.addArrangedSubview(lblBurstMs)
        rowBurst.addArrangedSubview(chkBurstGrip)
        rowBurst.addArrangedSubview(burstBtn)

        rightCol.addArrangedSubview(hdrControls)
        rightCol.addArrangedSubview(ctrlGrid)
        rightCol.addArrangedSubview(rightDivider)
        rightDivider.widthAnchor.constraint(equalTo: rightCol.widthAnchor).isActive = true
        rightCol.addArrangedSubview(hdrShoot)
        rightCol.addArrangedSubview(rowShoot)
        rightCol.addArrangedSubview(rowBurst)

        let bodyRow = UIFactory.rowStack(spacing: 16)
        bodyRow.alignment = .top
        bodyRow.addArrangedSubview(leftCol)
        bodyRow.addArrangedSubview(rightCol)
        UIFactory.addFullWidth(bodyRow, to: root)

        isUIBuilt = true
        populateStaticPopups()
        applyLocalization()
        onTransportChanged()
    }

    // MARK: - Telemetry Cell Builders

    private static func makeLCDCaption(_ text: String) -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.systemFont(ofSize: 9.5, weight: .semibold)
        tf.textColor = .secondaryLabelColor
        tf.lineBreakMode = .byTruncatingTail
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    private static func makeLCDValue(_ text: String) -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.monospacedSystemFont(ofSize: 12.5, weight: .semibold)
        tf.textColor = .labelColor
        tf.isSelectable = true
        tf.lineBreakMode = .byTruncatingTail
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    private func makeLCDCell(title: NSTextField, value: NSTextField) -> NSStackView {
        let cell = NSStackView()
        cell.orientation = .vertical
        cell.alignment = .leading
        cell.spacing = 1
        cell.translatesAutoresizingMaskIntoConstraints = false
        cell.addArrangedSubview(title)
        cell.addArrangedSubview(value)
        return cell
    }

    // MARK: - Popup Population & Localization (Safe before loadView!)

    private func populateKeepPopup(_ popup: NSPopUpButton, options: [Z8CamOption], preservingSelection: Bool) {
        let prevIdx = preservingSelection ? max(0, popup.indexOfSelectedItem) : 0
        popup.removeAllItems()
        popup.addItem(withTitle: L("gui.cam.keep_option", "(Keep)"))
        popup.lastItem?.representedObject = ""
        for opt in options {
            popup.addItem(withTitle: opt.displayTitle)
            popup.lastItem?.representedObject = opt.cliValue
        }
        popup.selectItem(at: min(prevIdx, max(0, popup.numberOfItems - 1)))
    }

    private func populateStaticPopups() {
        burstDrivePopup.removeAllItems()
        for opt in Z8CamCatalog.burstDrives {
            burstDrivePopup.addItem(withTitle: opt.displayTitle)
            burstDrivePopup.lastItem?.representedObject = opt.cliValue
        }
        if burstDrivePopup.numberOfItems > 1 {
            burstDrivePopup.selectItem(at: 1) // default CH
        }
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

        chkHostMode.title = L("gui.cam.chk_host_mode", "Host Mode")
        btnRefreshStatus?.title = L("gui.cam.btn_refresh", "Refresh Status")

        // Shoulder-LCD captions
        lcdTitleMode.stringValue = L("gui.cam.lcd_mode", "Mode")
        lcdTitleShutter.stringValue = L("gui.cam.lcd_shutter", "Shutter")
        lcdTitleAperture.stringValue = L("gui.cam.lcd_aperture", "Aperture")
        lcdTitleISO.stringValue = L("gui.cam.lcd_iso", "ISO")
        lcdTitleEV.stringValue = L("gui.cam.lcd_ev", "EV")
        lcdTitleDrive.stringValue = L("gui.cam.lcd_drive", "Drive")
        lcdTitleAF.stringValue = L("gui.cam.lcd_af", "AF")
        lcdTitleVR.stringValue = L("gui.cam.lcd_vr", "VR")
        lcdTitleLensVR.stringValue = L("gui.cam.lcd_lens_vr", "Lens VR")
        lcdTitleSynchroVR.stringValue = L("gui.cam.lcd_synchro_vr", "Synchro VR")

        // LiveView section
        hdrLiveView.stringValue = L("gui.cam.sec_liveview", "LiveView")
        lvImageView.placeholderText = L("gui.cam.lv_placeholder", "LiveView — click Grab Frame or Start LV")
        btnLVStart?.title = L("gui.cam.btn_lv_start", "Start LV")
        btnLVStop?.title = L("gui.cam.btn_lv_stop", "Stop LV")
        btnLVGrab?.title = L("gui.cam.btn_lv_grab", "Grab Frame")
        chkLVAuto.title = L("gui.cam.chk_lv_auto", "Auto Refresh")

        // Controls section
        hdrControls.stringValue = L("gui.cam.sec_controls", "Exposure / AF / VR")
        lblMode.stringValue = L("gui.cam.lbl_mode", "Mode")
        lblShutter.stringValue = L("gui.cam.lbl_shutter", "Shutter")
        lblAperture.stringValue = L("gui.cam.lbl_aperture", "Aperture")
        lblISO.stringValue = L("gui.cam.lbl_iso", "ISO")
        lblVR.stringValue = L("gui.cam.lbl_vr", "IBIS / VR")
        lblDrive.stringValue = L("gui.cam.lbl_drive", "Drive")
        lblAFMode.stringValue = L("gui.cam.lbl_af_mode", "AF Mode")
        lblAFArea.stringValue = L("gui.cam.lbl_af_area", "AF Area")
        lblSubject.stringValue = L("gui.cam.lbl_subject", "Subject")

        populateKeepPopup(modePopup, options: Z8CamCatalog.modes, preservingSelection: true)
        populateKeepPopup(shutterPopup, options: Z8CamCatalog.shutters, preservingSelection: true)
        populateKeepPopup(aperturePopup, options: Z8CamCatalog.apertures, preservingSelection: true)
        populateKeepPopup(isoPopup, options: Z8CamCatalog.isos, preservingSelection: true)
        populateKeepPopup(vrPopup, options: Z8CamCatalog.vrModes, preservingSelection: true)
        populateKeepPopup(drivePopup, options: Z8CamCatalog.drives, preservingSelection: true)
        populateKeepPopup(afModePopup, options: Z8CamCatalog.afModes, preservingSelection: true)
        populateKeepPopup(afAreaPopup, options: Z8CamCatalog.afAreas, preservingSelection: true)
        populateKeepPopup(subjectPopup, options: Z8CamCatalog.subjects, preservingSelection: true)

        btnApplySettings?.title = L("gui.cam.btn_apply", "Apply")
        btnResetSelections?.title = L("gui.cam.btn_clear", "Reset")

        // Shoot & Burst section
        hdrShoot.stringValue = L("gui.cam.sec_shoot", "Shoot & Burst")
        lblMedia.stringValue = L("gui.cam.lbl_media", "Media")
        let selMedia = max(0, mediaPopup.indexOfSelectedItem)
        mediaPopup.removeAllItems()
        for opt in Z8CamCatalog.captureMedia {
            mediaPopup.addItem(withTitle: opt.displayTitle)
            mediaPopup.lastItem?.representedObject = opt.cliValue
        }
        mediaPopup.selectItem(at: min(selMedia, max(0, mediaPopup.numberOfItems - 1)))

        chkAFBeforeShot.title = L("gui.cam.chk_af_before_shot", "AF")
        btnAFDrive?.title = L("gui.cam.btn_af_drive", "AF Drive")
        btnShoot?.title = L("gui.cam.btn_shoot", "Single Shot")
        lblBurst.stringValue = L("gui.cam.lbl_burst", "Burst")
        chkBurstGrip.title = L("gui.cam.chk_grip", "MC-N10 Grip")
        btnBurst?.title = L("gui.cam.btn_burst", "Continuous Burst")
    }

    // MARK: - Selection Helpers

    private var selectedTransport: PTPTransport {
        let idx = transportPopup.indexOfSelectedItem
        if idx >= 0 && idx < PTPTransport.allCases.count {
            return PTPTransport.allCases[idx]
        }
        return .usb
    }

    private var currentPTPIPAddr: String {
        ptpipField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var useHostMode: Bool {
        chkHostMode.state == .on
    }

    private func selectedCLIValue(_ popup: NSPopUpButton) -> String {
        (popup.selectedItem?.representedObject as? String) ?? ""
    }

    private var selectedCaptureMedia: String {
        let val = selectedCLIValue(mediaPopup)
        return val == "sdram" ? "sdram" : "card"
    }

    private var selectedBurstDrive: String {
        let val = selectedCLIValue(burstDrivePopup)
        return val.isEmpty ? "CH" : val
    }

    private func updateTelemetryBar(_ st: Z8CameraStatus) {
        lcdValMode.stringValue = st.exposureMode
        lcdValShutter.stringValue = st.shutter
        lcdValAperture.stringValue = st.aperture
        lcdValISO.stringValue = st.isoDisplay
        lcdValEV.stringValue = st.evShortDisplay
        lcdValDrive.stringValue = st.driveDisplay
        lcdValAF.stringValue = st.afSummaryDisplay
        lcdValVR.stringValue = st.stillVR
        lcdValLensVR.stringValue = st.lensVR
        lcdValSynchroVR.stringValue = st.synchroVR
    }

    private func cleanupTempFiles(_ paths: [String]) {
        let fm = FileManager.default
        for p in paths {
            pendingTempFiles.remove(p)
            if fm.fileExists(atPath: p) {
                try? fm.removeItem(atPath: p)
            }
        }
    }

    private func stopAutoRefresh() {
        autoRefreshTimer?.invalidate()
        autoRefreshTimer = nil
        if isViewLoaded && isUIBuilt && chkLVAuto.state != .off {
            chkLVAuto.state = .off
        }
    }

    // MARK: - Actions

    @objc private func onTransportChanged() {
        ptpipField.isHidden = (selectedTransport != .ptpip)
    }

    @objc private func onRefreshStatus() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.z8CamStatus(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            hostMode: useHostMode,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded, let st = OutputParsers.parseZ8CameraStatusJSON(res.output) {
                self.updateTelemetryBar(st)
                let badgeText = st.readErrorCount > 0 ? "PARTIAL" : "LIVE"
                let color: NSColor = st.readErrorCount > 0 ? .systemOrange : .systemGreen
                UIFactory.updateBadge(self.camStatusBadge, text: badgeText, color: color)
            } else {
                UIFactory.updateBadge(self.camStatusBadge, text: "ERR", color: .systemRed)
            }
        }
    }

    @objc private func onStartLiveView() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.z8CamLiveViewStart(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded {
                self.liveViewStarted = true
                UIFactory.updateBadge(self.camStatusBadge, text: "LV ON", color: .systemGreen)
            } else {
                UIFactory.updateBadge(self.camStatusBadge, text: "ERR", color: .systemRed)
            }
        }
    }

    @objc private func onStopLiveView() {
        stopAutoRefresh()
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.z8CamLiveViewStop(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded {
                self.liveViewStarted = false
                UIFactory.updateBadge(self.camStatusBadge, text: "IDLE", color: .secondaryLabelColor)
            }
        }
    }

    @objc private func onGrabLiveViewFrame() {
        triggerLiveViewGrab(fromAutoTimer: false)
    }

    @objc private func onAutoRefreshToggled() {
        if chkLVAuto.state == .on {
            autoRefreshTimer?.invalidate()
            autoRefreshTimer = Timer.scheduledTimer(withTimeInterval: 0.9, repeats: true) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.triggerLiveViewGrab(fromAutoTimer: true)
                }
            }
            triggerLiveViewGrab(fromAutoTimer: true)
        } else {
            autoRefreshTimer?.invalidate()
            autoRefreshTimer = nil
        }
    }

    private func triggerLiveViewGrab(fromAutoTimer: Bool) {
        guard let coord = coordinator else { return }
        if fromAutoTimer && coord.runner.isBusy {
            return
        }
        guard let bin = coord.requireBinary() else {
            if fromAutoTimer { stopAutoRefresh() }
            return
        }

        let token = UUID().uuidString
        let tmpDir = FileManager.default.temporaryDirectory
        let jpgPath = tmpDir.appendingPathComponent("nknopen-lv-\(token).jpg").path
        let jsonPath = tmpDir.appendingPathComponent("nknopen-lv-\(token).json").path
        pendingTempFiles.insert(jpgPath)
        pendingTempFiles.insert(jsonPath)

        let spec = CLICommandBuilder.z8CamLiveViewGrab(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            framePath: jpgPath,
            metaJSONPath: jsonPath,
            noAutoStart: liveViewStarted,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else {
                try? FileManager.default.removeItem(atPath: jpgPath)
                try? FileManager.default.removeItem(atPath: jsonPath)
                return
            }
            defer { self.cleanupTempFiles([jpgPath, jsonPath]) }

            guard res.succeeded else {
                if fromAutoTimer {
                    self.stopAutoRefresh()
                }
                UIFactory.updateBadge(self.camStatusBadge, text: "ERR", color: .systemRed)
                return
            }

            let jpgData = try? Data(contentsOf: URL(fileURLWithPath: jpgPath))
            let metaData = try? Data(contentsOf: URL(fileURLWithPath: jsonPath))
            let parsedMeta = metaData.flatMap { OutputParsers.parseZ8LiveViewMetaJSON($0) }

            if let data = jpgData, let img = NSImage(data: data) {
                self.lvImageView.overlayMeta = parsedMeta
                self.lvImageView.image = img
                let kb = String(format: "%.1f KB", Double(data.count) / 1024.0)
                if let m = parsedMeta {
                    let w = m.jpegWidth > 0 ? m.jpegWidth : Int(img.size.width)
                    let h = m.jpegHeight > 0 ? m.jpegHeight : Int(img.size.height)
                    self.lastFrameMetaText = "\(w)x\(h) | \(kb) | AF boxes: \(m.boxes.count) | PDAF: \(m.activePDAFPoints)"
                } else {
                    self.lastFrameMetaText = "\(Int(img.size.width))x\(Int(img.size.height)) | \(kb)"
                }
                self.lvMetaLabel.stringValue = self.lastFrameMetaText
                UIFactory.updateBadge(self.camStatusBadge, text: self.liveViewStarted ? "LV ON" : "LIVE", color: .systemGreen)
            }
        }
    }

    @objc private func onApplySettings() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let opts = Z8CamSetOptions(
            hostMode: useHostMode,
            mode: selectedCLIValue(modePopup),
            iso: selectedCLIValue(isoPopup),
            shutter: selectedCLIValue(shutterPopup),
            aperture: selectedCLIValue(aperturePopup),
            drive: selectedCLIValue(drivePopup),
            afMode: selectedCLIValue(afModePopup),
            afArea: selectedCLIValue(afAreaPopup),
            subject: selectedCLIValue(subjectPopup),
            vr: selectedCLIValue(vrPopup)
        )
        guard let spec = CLICommandBuilder.z8CamSet(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            options: opts,
            lang: coord.currentLocale
        ) else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.info_title", "Notice"),
                message: L("gui.cam.msg_no_settings", "Select at least one setting to apply.")
            )
            return
        }
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            if res.succeeded {
                UIFactory.updateBadge(self.camStatusBadge, text: "APPLIED", color: .systemGreen)
            } else {
                UIFactory.updateBadge(self.camStatusBadge, text: "ERR", color: .systemRed)
            }
        }
    }

    @objc private func onResetSelections() {
        for popup in [modePopup, shutterPopup, aperturePopup, isoPopup, vrPopup, drivePopup, afModePopup, afAreaPopup, subjectPopup] {
            if popup.numberOfItems > 0 {
                popup.selectItem(at: 0)
            }
        }
    }

    @objc private func onAFDrive() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let spec = CLICommandBuilder.z8CamAFDrive(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            hostMode: useHostMode,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            UIFactory.updateBadge(
                self.camStatusBadge,
                text: res.succeeded ? "AF OK" : "ERR",
                color: res.succeeded ? .systemGreen : .systemRed
            )
        }
    }

    @objc private func onSingleShot() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let media = selectedCaptureMedia
        var outPath: String? = nil
        if media == "sdram" {
            let stamp = PTPStringCodec.formatDateTime(Date())
            outPath = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Documents/nknopen-captures/shot_\(stamp).nef").path
        }
        let spec = CLICommandBuilder.z8CamShoot(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            media: media,
            withAF: chkAFBeforeShot.state == .on,
            hostMode: useHostMode,
            outPath: outPath,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            UIFactory.updateBadge(
                self.camStatusBadge,
                text: res.succeeded ? "SHOT OK" : "ERR",
                color: res.succeeded ? .systemGreen : .systemRed
            )
        }
    }

    @objc private func onBurst() {
        guard let coord = coordinator, let bin = coord.requireBinary() else { return }
        let rawDur = burstDurationField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let durationMs = Int(rawDur), durationMs >= 100, durationMs <= 30000 else {
            ConfirmationDialog.infoAlert(
                title: L("gui.dialog.error_title", "Error"),
                message: L("gui.cam.msg_bad_duration", "Burst duration must be between 100 and 30000 ms.")
            )
            return
        }
        let media = selectedCaptureMedia
        var outDir: String? = nil
        if media == "sdram" {
            let stamp = PTPStringCodec.formatDateTime(Date())
            outDir = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Documents/nknopen-captures/burst_\(stamp)").path
        }
        let spec = CLICommandBuilder.z8CamBurst(
            bin: bin,
            transport: selectedTransport,
            ptpipAddr: currentPTPIPAddr,
            drive: selectedBurstDrive,
            durationMs: durationMs,
            media: media,
            useGrip: chkBurstGrip.state == .on,
            hostMode: useHostMode,
            outDir: outDir,
            lang: coord.currentLocale
        )
        coord.runner.runSingle(spec) { [weak self] res in
            guard let self else { return }
            UIFactory.updateBadge(
                self.camStatusBadge,
                text: res.succeeded ? "BURST OK" : "ERR",
                color: res.succeeded ? .systemGreen : .systemRed
            )
        }
    }
}
