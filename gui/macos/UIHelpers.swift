// SPDX-License-Identifier: Apache-2.0
// UIHelpers.swift — Clean, flat, dark-compatible native AppKit layout helpers
// (hairline section dividers, tabular mono values, compact status pills,
// typed-YES confirmation modals, and shared coordinator protocol).

import AppKit
import Foundation

@MainActor
protocol AppCoordinator: AnyObject {
    var mainWindow: NSWindow? { get }
    var runner: ProcessRunner { get }
    var currentLocale: String { get }
    var sharedSappPort: String { get set }
    var sharedSappModel: String { get set }

    func requireBinary() -> String?
    func appendLog(_ text: String)
    func notifySharedSappSettingsChanged(from sender: AnyObject)
    func updateUSBPrioHeaderBadge(_ status: Z8USBPrioStatusSummary?)
}

@MainActor
protocol LocalizableViewController: AnyObject {
    func applyLocalization()
}

@MainActor
enum UIFactory {
    /// Clean flat scrollable stack directly on the window surface (zero concentric card nesting).
    static func scrollableTabContent() -> (scrollView: NSScrollView, stack: NSStackView) {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = true
        scroll.autoresizingMask = [.width, .height]

        let clip = FlippedClipView()
        clip.drawsBackground = false
        scroll.contentView = clip

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 16, bottom: 14, right: 16)
        stack.translatesAutoresizingMaskIntoConstraints = false

        scroll.documentView = stack
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: clip.topAnchor),
            stack.leadingAnchor.constraint(equalTo: clip.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: clip.trailingAnchor),
            stack.widthAnchor.constraint(equalTo: clip.widthAnchor)
        ])
        return (scroll, stack)
    }

    static func groupHeader(_ title: String) -> NSTextField {
        let tf = NSTextField(labelWithString: title)
        tf.font = NSFont.systemFont(ofSize: 11.5, weight: .semibold)
        tf.textColor = NSColor.secondaryLabelColor
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    static func addDivider(to stack: NSStackView) {
        let div = NSBox()
        div.boxType = .separator
        div.translatesAutoresizingMaskIntoConstraints = false
        stack.addArrangedSubview(div)
        div.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -(stack.edgeInsets.left + stack.edgeInsets.right)).isActive = true
    }

    static func addFullWidth(_ view: NSView, to stack: NSStackView) {
        stack.addArrangedSubview(view)
        view.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -(stack.edgeInsets.left + stack.edgeInsets.right)).isActive = true
    }

    static func rowStack(spacing: CGFloat = 8) -> NSStackView {
        let row = NSStackView()
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = spacing
        row.translatesAutoresizingMaskIntoConstraints = false
        return row
    }

    static func label(_ text: String, width: CGFloat? = nil, secondary: Bool = false) -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.systemFont(ofSize: 12, weight: .regular)
        tf.textColor = secondary ? NSColor.secondaryLabelColor : NSColor.labelColor
        tf.lineBreakMode = .byTruncatingTail
        tf.translatesAutoresizingMaskIntoConstraints = false
        if let w = width {
            tf.widthAnchor.constraint(equalToConstant: w).isActive = true
        }
        return tf
    }

    static func monoValueLabel(_ text: String = "-") -> NSTextField {
        let tf = NSTextField(labelWithString: text)
        tf.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .medium)
        tf.textColor = NSColor.labelColor
        tf.isSelectable = true
        tf.lineBreakMode = .byTruncatingMiddle
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    static func textField(placeholder: String, initial: String = "", width: CGFloat? = nil, monospace: Bool = true) -> NSTextField {
        let tf = NSTextField(string: initial)
        tf.placeholderString = placeholder
        tf.font = monospace ? NSFont.monospacedSystemFont(ofSize: 12, weight: .regular) : NSFont.systemFont(ofSize: 12)
        tf.lineBreakMode = .byTruncatingMiddle
        tf.translatesAutoresizingMaskIntoConstraints = false
        if let w = width {
            tf.widthAnchor.constraint(equalToConstant: w).isActive = true
        }
        return tf
    }

    static func button(_ title: String, target: AnyObject?, action: Selector?, primary: Bool = false, destructive: Bool = false) -> NSButton {
        let btn = NSButton(title: title, target: target, action: action)
        btn.bezelStyle = .rounded
        btn.font = NSFont.systemFont(ofSize: 12, weight: primary ? .semibold : .regular)
        if primary {
            btn.bezelColor = NSColor.controlAccentColor
        } else if destructive {
            btn.contentTintColor = NSColor.systemRed
        }
        btn.translatesAutoresizingMaskIntoConstraints = false
        return btn
    }

    static func badgeLabel(_ text: String, color: NSColor = NSColor.secondaryLabelColor) -> NSTextField {
        let tf = NSTextField(labelWithString: " \(text) ")
        tf.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .semibold)
        tf.textColor = color
        tf.wantsLayer = true
        tf.layer?.cornerRadius = 4
        tf.layer?.borderWidth = 1
        tf.layer?.borderColor = color.withAlphaComponent(0.55).cgColor
        tf.layer?.backgroundColor = color.withAlphaComponent(0.10).cgColor
        tf.translatesAutoresizingMaskIntoConstraints = false
        return tf
    }

    static func updateBadge(_ badge: NSTextField, text: String, color: NSColor) {
        badge.stringValue = " \(text) "
        badge.textColor = color
        badge.wantsLayer = true
        badge.layer?.borderColor = color.withAlphaComponent(0.55).cgColor
        badge.layer?.backgroundColor = color.withAlphaComponent(0.10).cgColor
    }

    static func pickFile(title: String, window: NSWindow?) -> String? {
        let panel = NSOpenPanel()
        panel.title = title
        panel.prompt = L("gui.dialog.ok", "Confirm")
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return url.path
    }

    static func pickDirectory(title: String, canCreate: Bool = true, initialPath: String? = nil, window: NSWindow?) -> String? {
        let panel = NSOpenPanel()
        panel.title = title
        panel.prompt = L("gui.dialog.ok", "Confirm")
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = canCreate
        panel.allowsMultipleSelection = false
        if let initP = initialPath, !initP.isEmpty {
            let expanded = (initP as NSString).expandingTildeInPath
            if FileManager.default.fileExists(atPath: expanded) {
                panel.directoryURL = URL(fileURLWithPath: expanded, isDirectory: true)
            }
        }
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return url.path
    }

    static func revealInFinder(path: String) {
        let expanded = (path as NSString).expandingTildeInPath
        guard !expanded.isEmpty else { return }
        let url = URL(fileURLWithPath: expanded)
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: expanded, isDirectory: &isDir) {
            if isDir.boolValue {
                NSWorkspace.shared.open(url)
            } else {
                NSWorkspace.shared.activateFileViewerSelecting([url])
            }
        }
    }
}

final class FlippedClipView: NSClipView {
    override var isFlipped: Bool { true }
}

// MARK: - Typed-YES Confirmation Modal

@MainActor
enum ConfirmationDialog {
    static func requireTypedYES(
        title: String,
        summary: String,
        details: String
    ) -> Bool {
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = title
        let promptLine = L("gui.dialog.confirm_prompt", "Type YES to authorize:")
        alert.informativeText = "\(summary)\n\n\(details)\n\n\(promptLine)"
        alert.addButton(withTitle: L("gui.dialog.ok", "Confirm"))
        alert.addButton(withTitle: L("gui.dialog.cancel", "Cancel"))

        let input = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        input.placeholderString = L("gui.dialog.confirm_placeholder", "YES")
        input.font = NSFont.monospacedSystemFont(ofSize: 13, weight: .semibold)
        alert.accessoryView = input
        alert.window.initialFirstResponder = input

        guard alert.runModal() == .alertFirstButtonReturn else {
            return false
        }
        if ConfirmationPolicy.isConfirmed(input.stringValue) {
            return true
        }

        let rejected = NSAlert()
        rejected.alertStyle = .informational
        rejected.messageText = L("gui.dialog.info_title", "Notice")
        rejected.informativeText = L("gui.dialog.confirm_mismatch", "Aborted: exact uppercase YES required.")
        rejected.addButton(withTitle: L("gui.dialog.ok", "Confirm"))
        rejected.runModal()
        return false
    }

    static func confirmSimple(title: String, message: String, confirmTitle: String? = nil) -> Bool {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: confirmTitle ?? L("gui.dialog.ok", "Confirm"))
        alert.addButton(withTitle: L("gui.dialog.cancel", "Cancel"))
        return alert.runModal() == .alertFirstButtonReturn
    }

    static func infoAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: L("gui.dialog.ok", "Confirm"))
        alert.runModal()
    }
}
