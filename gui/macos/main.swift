// SPDX-License-Identifier: Apache-2.0
// main.swift — Entry point for nknopen-gui (Apple Silicon arm64 AppKit desktop app).
// Handles `--self-check` headlessly before initializing NSApplication.

import AppKit
import Foundation

private struct LaunchArgs {
    var selfCheck = false
    var uiSmoke = false
    var uiSmokeScreenshot: String? = nil
    var uiSmokeScreenshotTab: Int = 5
    var explicitBin: String? = nil
    var lang: String? = nil

    static func parse(_ argv: [String]) -> LaunchArgs {
        var out = LaunchArgs()
        var i = 1
        while i < argv.count {
            let arg = argv[i]
            if arg == "--self-check" {
                out.selfCheck = true
            } else if arg == "--ui-smoke" {
                out.uiSmoke = true
            } else if arg == "--screenshot", i + 1 < argv.count {
                out.uiSmokeScreenshot = argv[i + 1]
                i += 1
            } else if arg.hasPrefix("--screenshot=") {
                out.uiSmokeScreenshot = String(arg.dropFirst("--screenshot=".count))
            } else if arg == "--screenshot-tab", i + 1 < argv.count {
                if let idx = Int(argv[i + 1]) { out.uiSmokeScreenshotTab = idx }
                i += 1
            } else if arg.hasPrefix("--screenshot-tab=") {
                if let idx = Int(String(arg.dropFirst("--screenshot-tab=".count))) { out.uiSmokeScreenshotTab = idx }
            } else if arg == "--bin", i + 1 < argv.count {
                out.explicitBin = argv[i + 1]
                i += 1
            } else if arg.hasPrefix("--bin=") {
                out.explicitBin = String(arg.dropFirst("--bin=".count))
            } else if arg == "--lang", i + 1 < argv.count {
                out.lang = argv[i + 1]
                i += 1
            } else if arg.hasPrefix("--lang=") {
                out.lang = String(arg.dropFirst("--lang=".count))
            }
            i += 1
        }
        return out
    }
}

private let launch = LaunchArgs.parse(CommandLine.arguments)
private let execPath = CommandLine.arguments.first ?? ""

I18nManager.shared.configure(initialLang: launch.lang, executablePath: execPath)

if launch.selfCheck {
    let rc = SelfCheckRunner.run(executablePath: execPath, explicitBin: launch.explicitBin)
    exit(rc)
}

if launch.uiSmoke {
    let rc: Int32 = MainActor.assumeIsolated {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let controller = MainWindowController(explicitBin: launch.explicitBin)
        let failures = controller.runUISmokeChecks(screenshotCamTabTo: launch.uiSmokeScreenshot, screenshotTabIndex: launch.uiSmokeScreenshotTab)
        controller.close()
        if failures.isEmpty {
#if FULL_EDITION
            print("ui-smoke: PASS (9 tabs loaded, pre/post-load localization & layout verified)")
#else
            print("ui-smoke: PASS (8 tabs loaded, pre/post-load localization & layout verified)")
#endif
            return 0
        }
        for f in failures {
            fputs("ui-smoke FAIL: \(f)\n", stderr)
        }
        return 1
    }
    exit(rc)
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private let explicitBin: String?
    private var mainController: MainWindowController?

    init(explicitBin: String?) {
        self.explicitBin = explicitBin
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMainMenu()
        let controller = MainWindowController(explicitBin: explicitBin)
        self.mainController = controller
        controller.showWindow(nil)
        controller.window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }

    @objc private func showAbout() {
        ConfirmationDialog.infoAlert(
            title: L("gui.app.title", AppStrings.appTitle),
            message: "\(AppStrings.appSubtitle)\n\n\(L("gui.app.disclaimer", AppStrings.disclaimer))"
        )
    }

    private func buildMainMenu() {
        let mainMenu = NSMenu()

        // App Menu
        let appItem = NSMenuItem()
        let appMenu = NSMenu(title: AppStrings.appTitle)
        appMenu.addItem(NSMenuItem(title: "About \(AppStrings.appTitle)", action: #selector(showAbout), keyEquivalent: ""))
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(NSMenuItem(title: "Hide \(AppStrings.appTitle)", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"))
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(NSMenuItem(title: "Quit \(AppStrings.appTitle)", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        appItem.submenu = appMenu
        mainMenu.addItem(appItem)

        // Edit Menu (enables Cmd+C/V/X/A in text fields and log pane)
        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x"))
        editMenu.addItem(NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
        editMenu.addItem(NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
        editMenu.addItem(NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)

        // Window Menu
        let winItem = NSMenuItem()
        let winMenu = NSMenu(title: "Window")
        winMenu.addItem(NSMenuItem(title: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"))
        winMenu.addItem(NSMenuItem(title: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"))
        winItem.submenu = winMenu
        mainMenu.addItem(winItem)

        NSApp.mainMenu = mainMenu
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let delegate = AppDelegate(explicitBin: launch.explicitBin)
    app.delegate = delegate
    app.run()
}
