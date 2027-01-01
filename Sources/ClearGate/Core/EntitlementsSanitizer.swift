import Foundation

/// Extracts, sanitizes, and stages entitlements plists for bottom-up code signing.
/// Skips redundant `codesign -d` queries on standalone `.dylib`/`.so` dynamic libraries
/// and supports bounded concurrent extraction for nested bundles.
enum EntitlementsSanitizer {
    struct PreparedEntitlements: Sendable {
        let filePath: String
        let base64: String
        let note: String
    }

    enum PrepOutcome: Sendable {
        case prepared(PreparedEntitlements)
        case none
        case driftDetected
    }

    static let restrictedAdHocEntitlements: Set<String> = [
        "application-identifier",
        "com.apple.application-identifier",
        "keychain-access-groups",
        "com.apple.security.application-groups",
        "aps-environment",
        "beta-reports-active",
        "com.apple.security.system-extension.install",
        "com.apple.security.system-extension.redistributable",
        "com.apple.security.network.extension",
        "com.apple.security.endpoint-security.client",
        "com.apple.security.smartcard",
        "com.apple.security.iokit-user-client-class",
        "com.apple.security.cs.debugger",
        "com.apple.security.get-task-allow",
        "get-task-allow",
        "task_for_pid-allow",
        "com.apple.security.ubiquity-kvstore-identifier",
        "com.apple.security.ubiquity-container-identifiers",
        "inter-app-audio"
    ]

    static let restrictedAdHocPrefixes: [String] = [
        "com.apple.developer.",
        "com.apple.private.",
        "com.apple.rootless.",
        "com.apple.tcc.",
        "com.apple.vm.",
        "com.apple.security.endpoint-security.",
        "com.apple.security.system-extension.",
        "com.apple.security.ubiquity-"
    ]

    /// High-risk / Apple-private entitlements stripped even when signing with a Developer ID certificate
    /// so untrusted/tampered bundles cannot gain injection or private entitlements under the user's trusted cert.
    static let dangerousDeveloperIDEntitlements: Set<String> = [
        "com.apple.security.get-task-allow",
        "get-task-allow",
        "task_for_pid-allow",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.debugger"
    ]

    static let dangerousDeveloperIDPrefixes: [String] = [
        "com.apple.private.",
        "com.apple.rootless.",
        "com.apple.tcc.",
        "com.apple.security.temporary-exception."
    ]

    /// Sanitizes an entitlements dictionary according to Ad-Hoc or Developer ID security policy.
    static func sanitizeEntitlementsDictionary(
        _ input: [String: Any],
        options: SigningOptions
    ) -> (sanitized: [String: Any], strippedKeys: [String]) {
        var dict = input
        var strippedKeys: [String] = []

        if options.identity.isAdHoc && options.stripRestrictedForAdHoc {
            for key in Array(dict.keys) {
                if restrictedAdHocEntitlements.contains(key)
                    || restrictedAdHocPrefixes.contains(where: { key.hasPrefix($0) }) {
                    dict.removeValue(forKey: key)
                    strippedKeys.append(key)
                }
            }
        } else if !options.identity.isAdHoc {
            for key in Array(dict.keys) {
                if dangerousDeveloperIDEntitlements.contains(key)
                    || dangerousDeveloperIDPrefixes.contains(where: { key.hasPrefix($0) }) {
                    dict.removeValue(forKey: key)
                    strippedKeys.append(key)
                }
            }
        }

        return (dict, strippedKeys.sorted())
    }

    /// Returns `true` for standalone `.dylib` / `.so` regular files which cannot carry independent runtime
    /// entitlements on macOS (entitlements apply only to main executables and bundles).
    static func isDynamicLibraryFile(_ item: URL) -> Bool {
        let ext = item.pathExtension.lowercased()
        guard ext == "dylib" || ext == "so" else { return false }
        return ShellHelper.isRegularFile(at: item, followSymlinks: false)
    }

    /// Verifies `item` stays strictly anchored to `immutableCanonicalRoot` with zero ancestor symlinks
    /// both immediately before AND immediately after extracting entitlements via `codesign -d`.
    static func isAnchoredTargetUnchanged(_ item: URL, immutableCanonicalRoot: String) -> Bool {
        let rootURL = URL(fileURLWithPath: immutableCanonicalRoot)
        guard !BundleSafetyValidator.hasAnySymlinkComponent(atPath: immutableCanonicalRoot),
              ShellHelper.realPath(ofPath: immutableCanonicalRoot) == immutableCanonicalRoot,
              !BundleSafetyValidator.hasAnySymlinkComponent(atPath: item.path),
              BundleSafetyValidator.isSafeSubpath(item.path, inside: rootURL, allowEqual: true, requireCanonicalRoot: true),
              let itemReal = ShellHelper.realPath(ofPath: item.path),
              ShellHelper.pathIsInside(itemReal, root: immutableCanonicalRoot, allowEqual: true),
              !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: itemReal)) else {
            return false
        }
        return true
    }

    /// Extracts existing entitlements from `item`, strips restricted/high-risk keys, and writes a private `0600` XML plist.
    static func prepareEntitlementsFile(
        for item: URL,
        tempDir: URL,
        index: Int,
        options: SigningOptions,
        immutableCanonicalRoot: String
    ) async -> PrepOutcome {
        guard isAnchoredTargetUnchanged(item, immutableCanonicalRoot: immutableCanonicalRoot) else {
            return .driftDetected
        }
        if isDynamicLibraryFile(item) {
            return .none
        }
        let out = await ShellHelper.run(
            executable: "/usr/bin/codesign",
            arguments: ["-d", "--entitlements", "-", "--xml", "--", item.path],
            timeoutSeconds: 20.0
        )
        // Re-verify immediately after `codesign -d` so an ancestor-symlink swap during extraction cannot poison entitlements
        guard isAnchoredTargetUnchanged(item, immutableCanonicalRoot: immutableCanonicalRoot) else {
            return .driftDetected
        }
        guard out.succeeded,
              let xml = SecurityInspector.extractPlistXML(from: out.stdout),
              let data = xml.data(using: .utf8),
              let rawDict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              !rawDict.isEmpty else {
            return .none
        }

        let (dict, strippedKeys) = sanitizeEntitlementsDictionary(rawDict, options: options)
        guard !dict.isEmpty else { return .none }

        guard let sanitizedData = try? PropertyListSerialization.data(
            fromPropertyList: dict,
            format: .xml,
            options: 0
        ) else {
            return .none
        }

        // Short ASCII filename immune to NAME_MAX (255 bytes) and special characters like `\r`
        let plistFile = tempDir.appendingPathComponent("ent_\(index).plist")
        do {
            try sanitizedData.write(to: plistFile, options: .atomic)
            _ = chmod(plistFile.path, 0o600)
            let note: String
            if strippedKeys.isEmpty {
                note = L("engine.note_entitlements_kept", dict.count)
            } else {
                note = L("engine.note_entitlements_stripped", dict.count, strippedKeys.count, strippedKeys.joined(separator: ", "))
            }
            return .prepared(PreparedEntitlements(
                filePath: plistFile.path,
                base64: sanitizedData.base64EncodedString(),
                note: note
            ))
        } catch {
            return .none
        }
    }

    /// Prepares entitlements for a list of signable items with bounded concurrency while preserving exact ordering.
    /// Returns `nil` if any item triggers `.driftDetected` or the task is cancelled.
    static func prepareEntitlementsBatch(
        for items: [URL],
        tempDir: URL,
        options: SigningOptions,
        immutableCanonicalRoot: String,
        maxConcurrency: Int = 4
    ) async -> [PreparedEntitlements?]? {
        if Task.isCancelled { return nil }
        guard !items.isEmpty else { return [] }
        guard options.preserveEntitlements else {
            return Array(repeating: nil, count: items.count)
        }

        var results = Array<PreparedEntitlements?>(repeating: nil, count: items.count)
        let concurrencyLimit = max(1, min(maxConcurrency, items.count))

        return await withTaskGroup(of: (Int, PrepOutcome).self) { group in
            var nextIndex = 0
            for _ in 0..<concurrencyLimit {
                let idx = nextIndex
                let item = items[idx]
                nextIndex += 1
                group.addTask {
                    let outcome = await prepareEntitlementsFile(
                        for: item,
                        tempDir: tempDir,
                        index: idx,
                        options: options,
                        immutableCanonicalRoot: immutableCanonicalRoot
                    )
                    return (idx, outcome)
                }
            }

            while let (idx, outcome) = await group.next() {
                switch outcome {
                case .prepared(let p):
                    results[idx] = p
                case .none:
                    results[idx] = nil
                case .driftDetected:
                    group.cancelAll()
                    return nil
                }
                if Task.isCancelled {
                    group.cancelAll()
                    return nil
                }
                if nextIndex < items.count {
                    let spawnIdx = nextIndex
                    let item = items[spawnIdx]
                    nextIndex += 1
                    group.addTask {
                        let out = await prepareEntitlementsFile(
                            for: item,
                            tempDir: tempDir,
                            index: spawnIdx,
                            options: options,
                            immutableCanonicalRoot: immutableCanonicalRoot
                        )
                        return (spawnIdx, out)
                    }
                }
            }
            return results
        }
    }
}
