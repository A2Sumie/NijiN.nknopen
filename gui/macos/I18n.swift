// SPDX-License-Identifier: Apache-2.0
// I18n.swift — Flat UTF-8 JSON localization manager for nknopen macOS GUI.
// Defaults to native English ("en") and loads external/bundled locales/<lang>.json
// with override priority: NKNOPEN_LOCALES_DIR > sibling locales/ beside .app >
// App Bundle Contents/Resources/locales/ > workspace ./locales/.

import Foundation

struct LocaleOption: Sendable, Equatable {
    let code: String
    let displayName: String
    let filePath: String?
}

final class I18nManager: @unchecked Sendable {
    static let shared = I18nManager()

    private let lock = NSLock()
    private var currentCode: String = "en"
    private var englishStrings: [String: String] = [:]
    private var activeStrings: [String: String] = [:]
    private var searchDirs: [String] = []
    private var cachedOptions: [LocaleOption] = [LocaleOption(code: "en", displayName: "English (en)", filePath: nil)]

    private init() {}

    /// Discovers locale directories in precedence order (highest priority first).
    static func resolveLocaleDirectories(
        env: [String: String] = ProcessInfo.processInfo.environment,
        bundleResourceDir: String? = Bundle.main.resourcePath,
        executablePath: String = CommandLine.arguments.first ?? "",
        currentDirectory: String = FileManager.default.currentDirectoryPath
    ) -> [String] {
        var dirs: [String] = []
        func addIfNew(_ path: String) {
            let clean = URL(fileURLWithPath: (path as NSString).expandingTildeInPath).standardizedFileURL.path
            if !clean.isEmpty && !dirs.contains(clean) {
                dirs.append(clean)
            }
        }

        // 1. Explicit environment override
        if let envDir = env["NKNOPEN_LOCALES_DIR"]?.trimmingCharacters(in: .whitespacesAndNewlines), !envDir.isEmpty {
            addIfNew(envDir)
        }

        let execURL = URL(fileURLWithPath: executablePath).standardizedFileURL
        let contentsDir = execURL.deletingLastPathComponent().deletingLastPathComponent()
        let appParentDir = contentsDir.deletingLastPathComponent().deletingLastPathComponent()

        // 2. External drop-in override beside .app bundle (e.g. dist/locales/)
        addIfNew(appParentDir.appendingPathComponent("locales").path)

        // 3. External drop-in beside executable directly
        addIfNew(execURL.deletingLastPathComponent().appendingPathComponent("locales").path)

        // 4. Embedded inside .app/Contents/Resources/locales/
        if let res = bundleResourceDir, !res.isEmpty {
            addIfNew(URL(fileURLWithPath: res).appendingPathComponent("locales").path)
        }
        addIfNew(contentsDir.appendingPathComponent("Resources/locales").path)

        // 5. Workspace development fallback ./locales/
        addIfNew(URL(fileURLWithPath: currentDirectory).appendingPathComponent("locales").path)

        return dirs
    }

    /// Parses a flat UTF-8 JSON object `{"key": "value"}` cleanly using Foundation.
    static func parseFlatJSON(data: Data) -> [String: String]? {
        guard let obj = try? JSONSerialization.jsonObject(with: data, options: []),
              let dict = obj as? [String: Any] else {
            return nil
        }
        var out: [String: String] = [:]
        out.reserveCapacity(dict.count)
        for (k, v) in dict {
            if let s = v as? String {
                out[k] = s
            }
        }
        return out
    }

    static func loadLocaleFile(at path: String) -> [String: String]? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else { return nil }
        return parseFlatJSON(data: data)
    }

    /// Configures search directories, scans all available `locales/*.json`, and activates initial locale.
    func configure(
        initialLang: String? = nil,
        env: [String: String] = ProcessInfo.processInfo.environment,
        bundleResourceDir: String? = Bundle.main.resourcePath,
        executablePath: String = CommandLine.arguments.first ?? "",
        currentDirectory: String = FileManager.default.currentDirectoryPath
    ) {
        let dirs = Self.resolveLocaleDirectories(
            env: env,
            bundleResourceDir: bundleResourceDir,
            executablePath: executablePath,
            currentDirectory: currentDirectory
        )
        let preferred = initialLang?.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? env["NKNOPEN_LANG"]?.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? "en"
        let chosen = preferred.isEmpty ? "en" : preferred

        lock.lock()
        self.searchDirs = dirs
        self.cachedOptions = Self.scanLocales(in: dirs)
        self.englishStrings = Self.loadMergedLocale(code: "en", dirs: dirs)
        self.currentCode = chosen
        self.activeStrings = chosen == "en"
            ? self.englishStrings
            : Self.loadMergedLocale(code: chosen, dirs: dirs)
        lock.unlock()
    }

    var currentLocale: String {
        lock.lock()
        defer { lock.unlock() }
        return currentCode
    }

    var availableLocales: [LocaleOption] {
        lock.lock()
        defer { lock.unlock() }
        return cachedOptions
    }

    func setLocale(_ code: String) {
        let clean = code.trimmingCharacters(in: .whitespacesAndNewlines)
        let target = clean.isEmpty ? "en" : clean
        lock.lock()
        self.cachedOptions = Self.scanLocales(in: self.searchDirs)
        self.englishStrings = Self.loadMergedLocale(code: "en", dirs: self.searchDirs)
        self.currentCode = target
        self.activeStrings = target == "en"
            ? self.englishStrings
            : Self.loadMergedLocale(code: target, dirs: self.searchDirs)
        lock.unlock()
    }

    /// Looks up a key in the active locale -> English locale JSON -> built-in native English fallback.
    func t(_ key: String, _ fallback: String) -> String {
        lock.lock()
        let hit = activeStrings[key] ?? englishStrings[key]
        lock.unlock()
        if let hit, !hit.isEmpty {
            return hit
        }
        return fallback
    }

    /// Looks up a format string key and substitutes positional `{0}`, `{1}`, ... placeholders safely.
    func tf(_ key: String, _ fallback: String, _ args: String...) -> String {
        var text = t(key, fallback)
        for (i, arg) in args.enumerated() {
            text = text.replacingOccurrences(of: "{\(i)}", with: arg)
        }
        return text
    }

    /// Looks up a template string key and substitutes named `{name}` placeholders.
    func template(_ key: String, _ fallback: String, _ vars: [String: String]) -> String {
        var text = t(key, fallback)
        for (name, val) in vars {
            text = text.replacingOccurrences(of: "{\(name)}", with: val)
        }
        return text
    }

    /// Returns all currently loaded values (useful for self-check audits).
    func loadedValuesSnapshot() -> [String: String] {
        lock.lock()
        defer { lock.unlock() }
        return activeStrings
    }

    // MARK: - Private Scanning & Layered Merging

    /// Merges locale files from lowest priority (bundled/workspace) to highest priority (override dir),
    /// so partial external override JSON files cleanly override individual keys without dropping others.
    private static func loadMergedLocale(code: String, dirs: [String]) -> [String: String] {
        var merged: [String: String] = [:]
        let fileName = "\(code).json"
        for dir in dirs.reversed() {
            let path = URL(fileURLWithPath: dir).appendingPathComponent(fileName).path
            if let loaded = loadLocaleFile(at: path) {
                for (k, v) in loaded {
                    merged[k] = v
                }
            }
        }
        return merged
    }

    private static func scanLocales(in dirs: [String]) -> [LocaleOption] {
        let fm = FileManager.default
        var byCode: [String: (name: String, path: String?)] = [:]
        byCode["en"] = ("English (en)", nil)

        // Iterate lowest -> highest priority so override directories supply winning path and display name.
        for dir in dirs.reversed() {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for item in items.sorted() where item.hasSuffix(".json") {
                let code = String(item.dropLast(5))
                if code.isEmpty || code.hasPrefix(".") { continue }
                let fullPath = URL(fileURLWithPath: dir).appendingPathComponent(item).path
                guard let dict = loadLocaleFile(at: fullPath) else { continue }
                let display = dict["meta.native_name"]
                    ?? dict["meta.name"]
                    ?? dict["meta.language"]
                    ?? defaultDisplayName(for: code)
                byCode[code] = (display, fullPath)
            }
        }

        var list: [LocaleOption] = []
        if let en = byCode.removeValue(forKey: "en") {
            list.append(LocaleOption(code: "en", displayName: en.name, filePath: en.path))
        }
        if let zh = byCode.removeValue(forKey: "zh-CN") {
            list.append(LocaleOption(code: "zh-CN", displayName: zh.name, filePath: zh.path))
        }
        for code in byCode.keys.sorted() {
            if let entry = byCode[code] {
                list.append(LocaleOption(code: code, displayName: entry.name, filePath: entry.path))
            }
        }
        return list
    }

    private static func defaultDisplayName(for code: String) -> String {
        switch code {
        case "en": return "English"
        default: return code
        }
    }
}

/// Concise global lookup helpers.
func L(_ key: String, _ fallback: String) -> String {
    I18nManager.shared.t(key, fallback)
}

func LT(_ key: String, _ fallback: String, _ vars: [String: String]) -> String {
    I18nManager.shared.template(key, fallback, vars)
}
