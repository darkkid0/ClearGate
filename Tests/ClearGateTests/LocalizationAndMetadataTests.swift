import Foundation
import XCTest
@testable import ClearGate

final class LocalizationAndMetadataTests: ClearGateTestCase {

    // MARK: - Localization Parity, Dead-Key Check, Pluralization & MITNC-1.1 License

    func testAllLocalePacksHaveCompleteKeysExactPlaceholderCountsAndZeroDeadKeys() throws {
        let packs = LocalizationManager.shared.allPacks
        let expectedCodes: Set<String> = ["zh-Hans", "zh-Hant", "en", "ja", "ko", "de", "fr", "es"]
        XCTAssertEqual(Set(packs.keys), expectedCodes, "All 8 locale packs must be bundled and loaded")

        let baseline = try XCTUnwrap(packs["zh-Hans"])
        let baselineKeys = Set(baseline.strings.keys)
        XCTAssertGreaterThan(baselineKeys.count, 300)

        let placeholderRegex = try NSRegularExpression(pattern: #"\{\d+\}"#)
        func placeholderCounts(in text: String) -> [String: Int] {
            let ns = text as NSString
            let matches = placeholderRegex.matches(in: text, range: NSRange(location: 0, length: ns.length))
            var counts: [String: Int] = [:]
            for m in matches {
                let token = ns.substring(with: m.range)
                counts[token, default: 0] += 1
            }
            return counts
        }

        for (code, pack) in packs {
            let keys = Set(pack.strings.keys)
            let missing = baselineKeys.subtracting(keys)
            let extra = keys.subtracting(baselineKeys)
            XCTAssertTrue(missing.isEmpty, "Locale \(code) is missing keys: \(missing.sorted())")
            XCTAssertTrue(extra.isEmpty, "Locale \(code) has extra keys: \(extra.sorted())")

            for (key, value) in pack.strings {
                XCTAssertFalse(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty value for \(code).\(key)")
                if let baseValue = baseline.strings[key] {
                    XCTAssertEqual(
                        placeholderCounts(in: value),
                        placeholderCounts(in: baseValue),
                        "Placeholder count mismatch in \(code).\(key)"
                    )
                }
            }
        }

        // Verify zero dead/missing keys against actual Swift source files in the repo
        let sourcesRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // ClearGateTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("Sources/ClearGate")
        let enumerator = try XCTUnwrap(
            FileManager.default.enumerator(at: sourcesRoot, includingPropertiesForKeys: nil),
            "Failed to enumerate Sources/ClearGate for dead-key check"
        )
        let lRegex = try NSRegularExpression(pattern: #"\bL\(\s*"([^"]+)""#)
        let lpRegex = try NSRegularExpression(pattern: #"\bLPlural\(\s*"([^"]+)"\s*,\s*"([^"]+)""#)
        var usedKeys = Set<String>()
        for case let url as URL in enumerator where url.pathExtension == "swift" {
            let content = try String(contentsOf: url, encoding: .utf8)
            let ns = content as NSString
            let full = NSRange(location: 0, length: ns.length)
            for m in lRegex.matches(in: content, range: full) {
                usedKeys.insert(ns.substring(with: m.range(at: 1)))
            }
            for m in lpRegex.matches(in: content, range: full) {
                usedKeys.insert(ns.substring(with: m.range(at: 1)))
                usedKeys.insert(ns.substring(with: m.range(at: 2)))
            }
        }
        XCTAssertGreaterThan(usedKeys.count, 300, "Dead-key scanner must discover all L(...) keys in Sources/ClearGate")
        XCTAssertTrue(usedKeys.subtracting(baselineKeys).isEmpty, "Swift uses missing locale keys: \(usedKeys.subtracting(baselineKeys).sorted())")
        XCTAssertTrue(baselineKeys.subtracting(usedKeys).isEmpty, "Locale packs contain dead unused keys: \(baselineKeys.subtracting(usedKeys).sorted())")

        // Verify call-site argument counts for every literal `L("key", ...)` match max placeholder index in baseline
        let enumerator2 = try XCTUnwrap(FileManager.default.enumerator(at: sourcesRoot, includingPropertiesForKeys: nil))
        let callPrefixRegex = try NSRegularExpression(pattern: #"\bL\(\s*"([^"]+)""#)
        for case let url as URL in enumerator2 where url.pathExtension == "swift" {
            let content = try String(contentsOf: url, encoding: .utf8)
            let ns = content as NSString
            for m in callPrefixRegex.matches(in: content, range: NSRange(location: 0, length: ns.length)) {
                let key = ns.substring(with: m.range(at: 1))
                guard let template = baseline.strings[key] else { continue }
                let expectedArgs = placeholderCounts(in: template).keys
                    .compactMap { Int($0.dropFirst().dropLast()) }
                    .max()
                    .map { $0 + 1 } ?? 0

                // Walk balanced parentheses from the opening `(` of `L(` to count top-level comma-separated arguments
                let openParenOffset = m.range.location + 1
                var depth = 0
                var inString = false
                var escaped = false
                var commasAtDepth1 = 0
                var idx = openParenOffset
                let len = ns.length
                while idx < len {
                    let ch = ns.character(at: idx)
                    if inString {
                        if escaped {
                            escaped = false
                        } else if ch == 0x5C { // '\'
                            escaped = true
                        } else if ch == 0x22 { // '"'
                            inString = false
                        }
                    } else {
                        if ch == 0x22 {
                            inString = true
                        } else if ch == 0x28 { // '('
                            depth += 1
                        } else if ch == 0x29 { // ')'
                            depth -= 1
                            if depth == 0 { break }
                        } else if ch == 0x2C && depth == 1 { // ','
                            commasAtDepth1 += 1
                        }
                    }
                    idx += 1
                }
                if depth == 0 {
                    XCTAssertEqual(
                        commasAtDepth1,
                        expectedArgs,
                        "L(\"\(key)\") in \(url.lastPathComponent) passed \(commasAtDepth1) args, expected \(expectedArgs)"
                    )
                }
            }
        }
    }

    func testLocalizationResolutionInMemorySwitchingAndEdgeCaseFormatting() {
        let available: Set<String> = ["zh-Hans", "zh-Hant", "en", "ja", "ko", "de", "fr", "es"]
        XCTAssertEqual(LocalizationManager.resolveSystemLanguage(preferredLanguages: ["zh-TW"], availableCodes: available), "zh-Hant")
        XCTAssertEqual(LocalizationManager.resolveSystemLanguage(preferredLanguages: ["zh-HK"], availableCodes: available), "zh-Hant")
        XCTAssertEqual(LocalizationManager.resolveSystemLanguage(preferredLanguages: ["zh-MO"], availableCodes: available), "zh-Hant")
        XCTAssertEqual(LocalizationManager.resolveSystemLanguage(preferredLanguages: ["zh-Hans-CN"], availableCodes: available), "zh-Hans")
        XCTAssertEqual(LocalizationManager.resolveSystemLanguage(preferredLanguages: ["sv-SE", "de-DE"], availableCodes: available), "de")
        XCTAssertEqual(LocalizationManager.resolveSystemLanguage(preferredLanguages: ["sv-SE"], availableCodes: available), "en")

        // Single-pass positional formatting & malformed/out-of-bounds edge cases
        XCTAssertEqual(LocalizationManager.format("A={0}, B={1}", args: ["{1}", "real"]), "A={1}, B=real")
        XCTAssertEqual(LocalizationManager.format("Out={9}, Unclosed={0", args: ["ok"]), "Out={9}, Unclosed={0")

        // Isolated non-singleton in-memory language switch + pluralization + missing-key fallback
        // (never mutates LocalizationManager.shared or UserDefaults.standard even with default persistToDefaults: true)
        let beforeDefaultsLang = UserDefaults.standard.string(forKey: LocalizationManager.userDefaultsKey)
        let isolatedMgr = LocalizationManager(isolatedSelectedCode: "system")
        isolatedMgr.setLanguage("EN")
        XCTAssertEqual(
            UserDefaults.standard.string(forKey: LocalizationManager.userDefaultsKey),
            beforeDefaultsLang,
            "Isolated LocalizationManager must never write UserDefaults.standard"
        )
        XCTAssertEqual(isolatedMgr.activeLanguageCode, "en")
        XCTAssertEqual(isolatedMgr.plural("trace.step_count_one", "trace.step_count", count: 1), "1 step")
        XCTAssertEqual(isolatedMgr.plural("trace.step_count_one", "trace.step_count", count: 3), "3 steps")
        XCTAssertEqual(
            isolatedMgr.plural("history.clear_alert_body_one", "history.clear_alert_body", count: 1),
            "This will permanently delete the saved history record. This action cannot be undone."
        )
        XCTAssertEqual(
            isolatedMgr.plural("history.clear_alert_body_one", "history.clear_alert_body", count: 4),
            "This will permanently delete all 4 saved history records. This action cannot be undone."
        )
        XCTAssertEqual(isolatedMgr.string("nonexistent.key", fallback: "Fallback"), "Fallback")
        XCTAssertEqual(isolatedMgr.string("nonexistent.key"), "nonexistent.key")
    }

    func testMITNC11LicenseMetadata() {
        XCTAssertEqual(AppInfo.licenseURL.absoluteString, "https://mitnc.net/")
        XCTAssertEqual(AppInfo.licenseShortName, "MITNC-1.1")
        XCTAssertEqual(AppInfo.licenseSPDX, "LicenseRef-MITNC-1.1")
        XCTAssertTrue(AppInfo.mitncFullText.contains("MIT + No Capture License (MITNC-1.1)"))
        XCTAssertTrue(AppInfo.mitncFullText.contains("LicenseRef-MITNC-1.1"))
    }

    func testFinderSyncLocalizedStringsParityAcrossAll8Locales() throws {
        let expectedLocales = ["zh-Hans", "zh-Hant", "en", "ja", "ko", "de", "fr", "es"]
        let requiredKeys: Set<String> = ["menu.parent", "menu.repair", "menu.unquarantine", "menu.resign", "menu.inspect"]
        let base = repoRootURL.appendingPathComponent("Resources/FinderSync-lproj")

        for locale in expectedLocales {
            let stringsURL = base
                .appendingPathComponent("\(locale).lproj")
                .appendingPathComponent("Localizable.strings")
            XCTAssertTrue(FileManager.default.fileExists(atPath: stringsURL.path), "Missing FinderSync Localizable.strings for \(locale)")
            let data = try Data(contentsOf: stringsURL)
            let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: String]
            let dict = try XCTUnwrap(plist, "Invalid strings file for \(locale)")
            XCTAssertEqual(Set(dict.keys), requiredKeys, "Key mismatch in FinderSync Localizable.strings for \(locale)")
            for (k, v) in dict {
                XCTAssertFalse(v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty value for \(locale).\(k)")
            }

            let infoPlistStringsURL = base
                .appendingPathComponent("\(locale).lproj")
                .appendingPathComponent("InfoPlist.strings")
            XCTAssertTrue(FileManager.default.fileExists(atPath: infoPlistStringsURL.path), "Missing FinderSync InfoPlist.strings for \(locale)")
            let infoData = try Data(contentsOf: infoPlistStringsURL)
            let infoDict = try XCTUnwrap(
                PropertyListSerialization.propertyList(from: infoData, format: nil) as? [String: String],
                "Invalid FinderSync InfoPlist.strings for \(locale)"
            )
            let displayName = try XCTUnwrap(infoDict["CFBundleDisplayName"], "Missing CFBundleDisplayName in FinderSync InfoPlist.strings for \(locale)")
            XCTAssertFalse(displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    func testMainAppLprojAndServicesMenuParityAcrossAll8Locales() throws {
        let expectedLocales = ["zh-Hans", "zh-Hant", "en", "ja", "ko", "de", "fr", "es"]
        let infoPlistURL = repoRootURL.appendingPathComponent("Resources/Info.plist")
        let infoPlistData = try Data(contentsOf: infoPlistURL)
        let infoPlist = try XCTUnwrap(
            PropertyListSerialization.propertyList(from: infoPlistData, format: nil) as? [String: Any]
        )
        let services = try XCTUnwrap(infoPlist["NSServices"] as? [[String: Any]])
        var expectedServiceKeys = Set<String>()
        for svc in services {
            if let menuItem = svc["NSMenuItem"] as? [String: String], let defTitle = menuItem["default"] {
                expectedServiceKeys.insert(defTitle)
            }
        }
        XCTAssertEqual(expectedServiceKeys.count, 4, "Resources/Info.plist must define 4 NSServices menu items")

        let lprojBase = repoRootURL.appendingPathComponent("Resources/lproj")
        for locale in expectedLocales {
            let localeDir = lprojBase.appendingPathComponent("\(locale).lproj")

            let appInfoStringsURL = localeDir.appendingPathComponent("InfoPlist.strings")
            XCTAssertTrue(FileManager.default.fileExists(atPath: appInfoStringsURL.path), "Missing app InfoPlist.strings for \(locale)")
            let appInfoData = try Data(contentsOf: appInfoStringsURL)
            let appInfoDict = try XCTUnwrap(
                PropertyListSerialization.propertyList(from: appInfoData, format: nil) as? [String: String],
                "Invalid app InfoPlist.strings for \(locale)"
            )
            let aeDesc = try XCTUnwrap(appInfoDict["NSAppleEventsUsageDescription"], "Missing NSAppleEventsUsageDescription for \(locale)")
            XCTAssertFalse(aeDesc.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

            let svcStringsURL = localeDir.appendingPathComponent("ServicesMenu.strings")
            XCTAssertTrue(FileManager.default.fileExists(atPath: svcStringsURL.path), "Missing ServicesMenu.strings for \(locale)")
            let svcData = try Data(contentsOf: svcStringsURL)
            let svcDict = try XCTUnwrap(
                PropertyListSerialization.propertyList(from: svcData, format: nil) as? [String: String],
                "Invalid ServicesMenu.strings for \(locale)"
            )
            XCTAssertEqual(Set(svcDict.keys), expectedServiceKeys, "ServicesMenu.strings key mismatch against Info.plist for \(locale)")
            for (k, v) in svcDict {
                XCTAssertFalse(v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty ServicesMenu translation for \(locale).\(k)")
            }
        }
    }

    func testAboutLicenseTextMatchesRepoLICENSEFileExactly() throws {
        let licenseURL = repoRootURL.appendingPathComponent("LICENSE")
        let repoLicense = try String(contentsOf: licenseURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertEqual(
            AppInfo.mitncFullText.trimmingCharacters(in: .whitespacesAndNewlines),
            repoLicense,
            "AppInfo.mitncFullText must remain identical to the repository root LICENSE file"
        )
    }

    func testCachedTimestampFormatterIsStableAndThreadSafe() {
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        let rec = HistoryRecord(
            timestamp: date,
            targetName: "Test.app",
            targetPath: "/Applications/Test.app",
            action: .smartRepair,
            succeeded: true,
            summary: "OK",
            steps: []
        )
        let expected = rec.formattedTimestamp
        XCTAssertEqual(expected.count, 19)
        DispatchQueue.concurrentPerform(iterations: 32) { _ in
            XCTAssertEqual(rec.formattedTimestamp, expected)
        }
    }
}
