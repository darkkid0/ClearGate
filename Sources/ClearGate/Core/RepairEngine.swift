import Foundation

struct RepairExecutionResult {
    let succeeded: Bool
    let summary: String
    let steps: [CommandExecutionStep]
    let canonicalTargetURL: URL?

    init(
        succeeded: Bool,
        summary: String,
        steps: [CommandExecutionStep],
        canonicalTargetURL: URL? = nil
    ) {
        self.succeeded = succeeded
        self.summary = summary
        self.steps = steps
        self.canonicalTargetURL = canonicalTargetURL
    }
}

enum RepairEngine {
    typealias BundleSafetyViolation = BundleSafetyValidator.Violation
    typealias PreparedEntitlements = EntitlementsSanitizer.PreparedEntitlements
    typealias PrivilegedBatchOp = PrivilegedScriptBuilder.PrivilegedBatchOp

    // MARK: - Facade Forwarding (Preserves Stable API Across Core Modules)

    static var restrictedAdHocEntitlements: Set<String> { EntitlementsSanitizer.restrictedAdHocEntitlements }
    static var restrictedAdHocPrefixes: [String] { EntitlementsSanitizer.restrictedAdHocPrefixes }
    static var dangerousDeveloperIDEntitlements: Set<String> { EntitlementsSanitizer.dangerousDeveloperIDEntitlements }
    static var dangerousDeveloperIDPrefixes: [String] { EntitlementsSanitizer.dangerousDeveloperIDPrefixes }

    static func isSafeSubpath(
        _ candidatePath: String,
        inside rootURL: URL,
        allowEqual: Bool = false,
        requireCanonicalRoot: Bool = false
    ) -> Bool {
        BundleSafetyValidator.isSafeSubpath(
            candidatePath,
            inside: rootURL,
            allowEqual: allowEqual,
            requireCanonicalRoot: requireCanonicalRoot
        )
    }

    static func hasAnySymlinkComponent(atPath rawPath: String) -> Bool {
        BundleSafetyValidator.hasAnySymlinkComponent(atPath: rawPath)
    }

    static func isBundleInfoPlistFilename(_ name: String) -> Bool {
        BundleSafetyValidator.isBundleInfoPlistFilename(name)
    }

    static func isExecutableKeyName(_ key: String) -> Bool {
        BundleSafetyValidator.isExecutableKeyName(key)
    }

    static func extractAllExecutableValues(from dict: [String: Any]) -> (values: [String], hasInvalidType: Bool) {
        BundleSafetyValidator.extractAllExecutableValues(from: dict)
    }

    static func preferredDeclaredExecutableName(from dict: [String: Any]) -> String? {
        BundleSafetyValidator.preferredDeclaredExecutableName(from: dict)
    }

    static func firstBundleSafetyViolation(
        in rootURL: URL,
        containmentRoot: String? = nil,
        checkSymlinks: Bool = true,
        checkPlists: Bool = true
    ) -> BundleSafetyViolation? {
        BundleSafetyValidator.firstBundleSafetyViolation(
            in: rootURL,
            containmentRoot: containmentRoot,
            checkSymlinks: checkSymlinks,
            checkPlists: checkPlists
        )
    }

    static func firstSpecialFile(in rootURL: URL) -> String? {
        BundleSafetyValidator.firstSpecialFile(in: rootURL)
    }

    static func firstSetuidOrSetgidFile(in rootURL: URL) -> String? {
        BundleSafetyValidator.firstSetuidOrSetgidFile(in: rootURL)
    }

    static func discoverNestedSignableItems(in rootURL: URL, immutableCanonicalRoot: String? = nil) -> [URL] {
        BundleScanner.discoverNestedSignableItems(in: rootURL, immutableCanonicalRoot: immutableCanonicalRoot)
    }

    static func mainExecutablePath(forBundle bundleURL: URL, immutableCanonicalRoot: String? = nil) -> String? {
        BundleScanner.mainExecutablePath(forBundle: bundleURL, immutableCanonicalRoot: immutableCanonicalRoot)
    }

    static func discoverExecutablesToChmod(in rootURL: URL, immutableCanonicalRoot: String? = nil) -> [URL] {
        BundleScanner.discoverExecutablesToChmod(in: rootURL, immutableCanonicalRoot: immutableCanonicalRoot)
    }

    static func isShebangScript(at url: URL) -> Bool {
        BundleScanner.isShebangScript(at: url)
    }

    static func sanitizeEntitlementsDictionary(
        _ input: [String: Any],
        options: SigningOptions
    ) -> (sanitized: [String: Any], strippedKeys: [String]) {
        EntitlementsSanitizer.sanitizeEntitlementsDictionary(input, options: options)
    }

    static func generateMarkerNonce() -> String {
        PrivilegedScriptBuilder.generateMarkerNonce()
    }

    static func buildPrivilegedBatchScript(
        ops: [PrivilegedBatchOp],
        markerNonce: String = generateMarkerNonce()
    ) -> String {
        PrivilegedScriptBuilder.buildPrivilegedBatchScript(ops: ops, markerNonce: markerNonce)
    }

    static func parsePrivilegedBatchOutput(
        output: ProcessOutput,
        ops: [PrivilegedBatchOp],
        pendingSteps: [CommandExecutionStep],
        totalMs: Int,
        markerNonce: String = ""
    ) -> (succeeded: Bool, error: String, steps: [CommandExecutionStep]) {
        PrivilegedScriptBuilder.parsePrivilegedBatchOutput(
            output: output,
            ops: ops,
            pendingSteps: pendingSteps,
            totalMs: totalMs,
            markerNonce: markerNonce
        )
    }

    static func buildPrivilegedCopyScript(
        userStageAppPath: String,
        destDirPath: String,
        destPath: String,
        allowReplaceExisting: Bool,
        ownerUID: uid_t,
        ownerGID: gid_t
    ) -> String {
        PrivilegedScriptBuilder.buildPrivilegedCopyScript(
            userStageAppPath: userStageAppPath,
            destDirPath: destDirPath,
            destPath: destPath,
            allowReplaceExisting: allowReplaceExisting,
            ownerUID: ownerUID,
            ownerGID: ownerGID
        )
    }

    static func isMissingXattrText(_ text: String) -> Bool {
        PrivilegedScriptBuilder.isMissingXattrText(text)
    }

    static func isMissingXattrMessage(_ out: ProcessOutput) -> Bool {
        PrivilegedScriptBuilder.isMissingXattrMessage(out)
    }

    static func isAlreadyUnsignedText(_ text: String) -> Bool {
        PrivilegedScriptBuilder.isAlreadyUnsignedText(text)
    }

    static func copyReadOnlyAppToApplications(
        from sourceURL: URL,
        allowReplaceExisting: Bool,
        destinationDirectory: String = "/Applications",
        requireReadOnlySource: Bool = true
    ) async -> (url: URL?, error: String?) {
        await ReadOnlyAppInstaller.copyReadOnlyAppToApplications(
            from: sourceURL,
            allowReplaceExisting: allowReplaceExisting,
            destinationDirectory: destinationDirectory,
            requireReadOnlySource: requireReadOnlySource
        )
    }

    // MARK: - Keychain Identities

    static func loadSigningIdentities() async -> (identities: [SigningIdentity], succeeded: Bool) {
        var result: [SigningIdentity] = [.adHoc]
        let out = await ShellHelper.run(
            executable: "/usr/bin/security",
            arguments: ["find-identity", "-v", "-p", "codesigning"]
        )
        guard out.succeeded else { return (result, false) }

        let pattern = #"^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.+)"\s*$"#
        let regex = try? NSRegularExpression(pattern: pattern)
        var seen = Set<String>()

        for line in out.stdout.components(separatedBy: .newlines) {
            let nsLine = line as NSString
            let range = NSRange(location: 0, length: nsLine.length)
            if let match = regex?.firstMatch(in: line, range: range), match.numberOfRanges == 3 {
                let hash = nsLine.substring(with: match.range(at: 1))
                let name = nsLine.substring(with: match.range(at: 2))
                if seen.insert(hash).inserted {
                    result.append(SigningIdentity(hash: hash, name: name, isAdHoc: false))
                }
            }
        }
        return (result, true)
    }

    // MARK: - Gatekeeper Management

    static func checkGatekeeperStatus() async -> (enabled: Bool?, rawOutput: String) {
        let out = await ShellHelper.run(executable: "/usr/sbin/spctl", arguments: ["--status"])
        let combined = out.combined
        if combined.lowercased().contains("assessments enabled") {
            return (true, combined)
        } else if combined.lowercased().contains("assessments disabled") {
            return (false, combined)
        }
        return (nil, combined)
    }

    static func setGatekeeper(enabled: Bool) async -> RepairExecutionResult {
        let flag = enabled ? "--global-enable" : "--global-disable"
        let cmd = "/usr/sbin/spctl \(flag)"
        let title = enabled ? L("engine.step_gk_enable") : L("engine.step_gk_disable")
        let out = await ShellHelper.runPrivilegedShell(
            cmd,
            prompt: enabled ? L("engine.gk_enable_prompt") : L("engine.gk_disable_prompt")
        )
        let step = CommandExecutionStep(
            title: title,
            command: cmd,
            stdout: out.stdout.trimmingCharacters(in: .whitespacesAndNewlines),
            stderr: out.stderr.trimmingCharacters(in: .whitespacesAndNewlines),
            exitCode: out.exitCode,
            durationMs: out.durationMs,
            usedAdminPrivileges: true
        )
        if out.succeeded {
            let note = enabled ? L("engine.gk_enabled") : L("engine.gk_disabled_hint")
            return RepairExecutionResult(succeeded: true, summary: note, steps: [step])
        } else if !enabled && isSequoiaSystemSettingsGatekeeperMessage(out.combined) {
            return RepairExecutionResult(succeeded: true, summary: L("engine.gk_sequoia_hint"), steps: [step])
        } else {
            let errText = out.combined.isEmpty ? L("common.cancel") : out.combined
            return RepairExecutionResult(succeeded: false, summary: L("engine.gk_failed", errText), steps: [step])
        }
    }

    static func isSequoiaSystemSettingsGatekeeperMessage(_ output: String) -> Bool {
        let lower = output.lowercased()
        return lower.contains("confirmed in system settings") || lower.contains("globally disabling")
    }

    // MARK: - Minimal-Destruction Signature Preservation Helper

    /// Returns `true` when `.smartRepair` can safely preserve an already-valid signature
    /// (avoiding unnecessary `chmod`/`codesign --force` that would invalidate Developer ID / Notarization / TCC / Keychain trust).
    static func shouldPreserveValidSignature(inspection: TargetInspection?, options: SigningOptions) -> Bool {
        guard let inspection,
              inspection.fileKind.supportsCodeSigning,
              inspection.isExecutableBitSet != false else {
            return false
        }
        switch inspection.signatureHealth {
        case .validDeveloper:
            return true
        case .validAdHoc:
            return options.identity.isAdHoc
        case .unsigned, .invalid, .notApplicable:
            return false
        }
    }

    /// Live-verifies right before `.smartRepair` execution whether the canonical target's signature is genuinely
    /// intact and executable, preventing stale `inspection` data from skipping a needed re-sign while also
    /// preserving valid signatures when `inspection == nil`.
    private static func verifySignaturePreservableLive(
        at canonicalURL: URL,
        kind: TargetFileKind,
        inspection: TargetInspection?,
        options: SigningOptions,
        hasUnreadableSubtree: Bool
    ) async -> Bool {
        guard kind.supportsCodeSigning, !hasUnreadableSubtree else { return false }

        if let inspection,
           ShellHelper.realPath(of: inspection.url) == canonicalURL.path,
           !shouldPreserveValidSignature(inspection: inspection, options: options) {
            return false
        }

        let execPath = SecurityInspector.resolveMainExecutablePath(
            at: canonicalURL,
            fileKind: kind,
            infoExecutable: SecurityInspector.readDeclaredExecutableName(at: canonicalURL)
        )
        if let execPath, !ShellHelper.hasExecutableBit(at: URL(fileURLWithPath: execPath)) {
            return false
        }

        let verifyOut = await ShellHelper.run(
            executable: "/usr/bin/codesign",
            arguments: ["--verify", "--deep", "--strict", "--verbose=2", "--", canonicalURL.path],
            timeoutSeconds: 20.0
        )
        guard verifyOut.succeeded else { return false }

        if options.identity.isAdHoc {
            return true
        }

        let detailOut = await ShellHelper.run(
            executable: "/usr/bin/codesign",
            arguments: ["-dvvv", "--", canonicalURL.path],
            timeoutSeconds: 15.0
        )
        guard detailOut.succeeded else { return false }
        let detailText = detailOut.stderr + "\n" + detailOut.stdout
        let hasAuthority = detailText
            .components(separatedBy: .newlines)
            .contains { $0.trimmingCharacters(in: .whitespaces).hasPrefix("Authority=") }
        let isAdHoc = detailText
            .components(separatedBy: .newlines)
            .contains { $0.trimmingCharacters(in: .whitespaces).hasPrefix("Signature=adhoc") }
        return hasAuthority && !isAdHoc
    }

    // MARK: - Command Preview Planner (Dry-Run, Main-Thread Safe / Zero Disk Walk)

    static func previewSteps(
        for url: URL,
        inspection: TargetInspection?,
        action: RepairAction,
        options: SigningOptions
    ) -> [CommandExecutionStep] {
        let path = url.standardizedFileURL.path
        let escapedPath = ShellHelper.escape(path)
        let kind = inspection?.fileKind ?? SecurityInspector.classify(url: url)
        var steps: [CommandExecutionStep] = []

        func add(_ title: String, _ command: String) {
            steps.append(CommandExecutionStep(title: title, command: command, isPreview: true))
        }

        switch action {
        case .unquarantine:
            if options.unlockImmutable {
                add(L("engine.step_unlock_immutable"), "/usr/bin/chflags -RP -- nouchg \(escapedPath)")
            }
            add(L("engine.step_remove_quarantine"), "/usr/bin/xattr -rds com.apple.quarantine -- \(escapedPath)")
            if options.removeProvenance {
                add(L("engine.step_remove_provenance"), "/usr/bin/xattr -rds com.apple.provenance -- \(escapedPath)")
            }
            if options.autoLaunchAfterRepair && kind == .appBundle {
                add(L("engine.step_auto_launch"), "/usr/bin/open -- \(escapedPath)")
            }

        case .fixPermissions:
            add(L("engine.step_unlock_immutable"), "/usr/bin/chflags -RP -- nouchg \(escapedPath)")
            if let execs = inspection?.executableTargets {
                if !execs.isEmpty {
                    let pathsStr = execs.map { ShellHelper.escape($0.path) }.joined(separator: " ")
                    add(L("engine.step_chmod_count", execs.count), "/bin/chmod -h -- +x \(pathsStr)")
                } else {
                    add(L("engine.step_chmod_pending"), "/bin/chmod -h -- +x \(L("engine.step_chmod_placeholder"))")
                }
            } else {
                add(L("engine.step_chmod_pending"), "/bin/chmod -h -- +x \(L("engine.step_chmod_placeholder"))")
            }

        case .smartResign:
            if options.unlockImmutable {
                add(L("engine.step_unlock_immutable"), "/usr/bin/chflags -RP -- nouchg \(escapedPath)")
            }
            addSigningPreviewSteps(into: &steps, url: url, inspection: inspection, options: options)
            add(L("engine.step_verify_sig"), "/usr/bin/codesign --verify --deep --strict --verbose=2 -- \(escapedPath)")

        case .smartRepair:
            if options.unlockImmutable {
                add(L("engine.step_unlock_immutable"), "/usr/bin/chflags -RP -- nouchg \(escapedPath)")
            }
            add(L("engine.step_remove_quarantine"), "/usr/bin/xattr -rds com.apple.quarantine -- \(escapedPath)")
            if options.removeProvenance {
                add(L("engine.step_remove_provenance"), "/usr/bin/xattr -rds com.apple.provenance -- \(escapedPath)")
            }
            if kind.supportsCodeSigning {
                if shouldPreserveValidSignature(inspection: inspection, options: options) {
                    add(L("engine.step_sig_preserved"), "/usr/bin/codesign --verify --deep --strict --verbose=2 -- \(escapedPath)")
                } else {
                    if let execs = inspection?.executableTargets {
                        if !execs.isEmpty {
                            let pathsStr = execs.map { ShellHelper.escape($0.path) }.joined(separator: " ")
                            add(L("engine.step_chmod_count", execs.count), "/bin/chmod -h -- +x \(pathsStr)")
                        }
                    } else {
                        add(L("engine.step_chmod_pending"), "/bin/chmod -h -- +x \(L("engine.step_chmod_placeholder"))")
                    }
                    addSigningPreviewSteps(into: &steps, url: url, inspection: inspection, options: options)
                    add(L("engine.step_verify_sig"), "/usr/bin/codesign --verify --deep --strict --verbose=2 -- \(escapedPath)")
                }
            }
            if options.autoLaunchAfterRepair && kind == .appBundle {
                add(L("engine.step_auto_launch"), "/usr/bin/open -- \(escapedPath)")
            }

        case .removeSignature:
            if options.useBottomUpSigning, let nestedCount = inspection?.nestedSignableCount, nestedCount > 0 {
                add(
                    LPlural("engine.step_remove_nested_sig_preview_one", "engine.step_remove_nested_sig_preview", count: nestedCount),
                    "/usr/bin/codesign --remove-signature -- \(LPlural("engine.step_remove_nested_sig_placeholder_one", "engine.step_remove_nested_sig_placeholder", count: nestedCount))"
                )
            }
            add(L("engine.step_remove_sig_preview"), "/usr/bin/codesign --remove-signature -- \(escapedPath)")

        case .gatekeeperEnable:
            add(L("engine.step_gk_enable"), "/usr/sbin/spctl --global-enable")

        case .gatekeeperDisable:
            add(L("engine.step_gk_disable"), "/usr/sbin/spctl --global-disable")
        }

        return steps
    }

    private static func addSigningPreviewSteps(
        into steps: inout [CommandExecutionStep],
        url: URL,
        inspection: TargetInspection?,
        options: SigningOptions
    ) {
        let escapedPath = ShellHelper.escape(url.standardizedFileURL.path)
        let idArg = ShellHelper.escape(options.identity.hash)
        var extraFlags: [String] = []
        if !options.identity.isAdHoc && options.hardenedRuntime {
            extraFlags.append("--options runtime --timestamp")
        }
        let entNote = options.preserveEntitlements ? " --entitlements \(L("engine.step_entitlements_placeholder"))" : ""
        let flagsStr = extraFlags.isEmpty ? "" : " " + extraFlags.joined(separator: " ")

        if options.useBottomUpSigning {
            if let nestedCount = inspection?.nestedSignableCount {
                if nestedCount > 0 {
                    steps.append(CommandExecutionStep(
                        title: LPlural("engine.step_sign_nested_preview_one", "engine.step_sign_nested_preview", count: nestedCount),
                        command: "/usr/bin/codesign --force --sign \(idArg)\(flagsStr)\(entNote) -- \(LPlural("engine.step_sign_nested_placeholder_one", "engine.step_sign_nested_placeholder", count: nestedCount))",
                        isPreview: true
                    ))
                }
            } else {
                steps.append(CommandExecutionStep(
                    title: L("engine.step_sign_nested_detecting"),
                    command: "/usr/bin/codesign --force --sign \(idArg)\(flagsStr)\(entNote) -- \(L("engine.step_sign_nested_detecting_placeholder"))",
                    isPreview: true
                ))
            }
            steps.append(CommandExecutionStep(
                title: options.preserveEntitlements ? L("engine.step_sign_top_preserve") : L("engine.step_sign_top_plain"),
                command: "/usr/bin/codesign --force --sign \(idArg)\(flagsStr)\(entNote) -- \(escapedPath)",
                isPreview: true
            ))
        } else {
            steps.append(CommandExecutionStep(
                title: L("engine.step_sign_deep"),
                command: "/usr/bin/codesign --force --sign \(idArg) --deep\(flagsStr)\(entNote) -- \(escapedPath)",
                isPreview: true
            ))
        }
    }

    // MARK: - Full Execution Pipeline

    static func execute(
        action: RepairAction,
        on url: URL,
        inspection: TargetInspection?,
        options: SigningOptions,
        onStepUpdate: @escaping @Sendable ([CommandExecutionStep]) async -> Void
    ) async -> RepairExecutionResult {
        if action == .gatekeeperEnable { return await setGatekeeper(enabled: true) }
        if action == .gatekeeperDisable { return await setGatekeeper(enabled: false) }

        let inputStandardized = url.standardizedFileURL
        let fm = FileManager.default

        // 1. Validate target exists before doing anything (never pop admin auth for deleted/missing files)
        guard fm.fileExists(atPath: inputStandardized.path) else {
            let err = L("engine.err_missing_target", inputStandardized.path)
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }

        // 2. Security guard: reject top-level symlinks
        if ShellHelper.isSymbolicLink(at: inputStandardized) {
            let err = L("engine.err_symlink_rejected", inputStandardized.lastPathComponent)
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }

        // 2b. Security guard: reject top-level FIFOs, character/block devices, and sockets
        if !ShellHelper.isRegularOrDirectory(at: inputStandardized) {
            let err = L("engine.err_special_file", inputStandardized.lastPathComponent)
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }

        // 3. Canonicalize via POSIX realpath so ZERO ancestor directories are symlinks
        guard let canonicalPath = ShellHelper.realPath(of: inputStandardized) else {
            let err = L("engine.err_missing_target", inputStandardized.path)
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }
        let standardized = URL(fileURLWithPath: canonicalPath)
        let path = canonicalPath

        // 4. Security guard: reject broad/system root directories
        if ShellHelper.isProtectedSystemPath(inputStandardized) || ShellHelper.isProtectedSystemPath(standardized) {
            let err = L("engine.err_protected_path", inputStandardized.path)
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }

        let kind = SecurityInspector.classify(url: standardized)
        let performsCodeSignMutation = (action == .smartResign || action == .removeSignature || (action == .smartRepair && kind.supportsCodeSigning))
        let wantsNestedDiscovery = performsCodeSignMutation && options.useBottomUpSigning
        let wantsExecDiscovery = (action == .fixPermissions) || (action == .smartRepair && kind.supportsCodeSigning)

        // 4b. Single-pass safety validation + nested signables/executables discovery
        let scan = BundleScanner.scan(
            rootURL: standardized,
            immutableCanonicalRoot: path,
            checkSafety: true,
            checkSymlinks: performsCodeSignMutation,
            checkPlists: performsCodeSignMutation,
            discoverNestedSignables: wantsNestedDiscovery,
            discoverExecutables: wantsExecDiscovery
        )

        var hasUnreadableSubtree = false
        if let violation = scan.safetyViolation {
            switch violation {
            case .specialFile(let specialPath):
                let err = L("engine.err_special_file", URL(fileURLWithPath: specialPath).lastPathComponent)
                return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
            case .unsafeSymlink(let badLink):
                let err = L("engine.err_symlink_rejected", URL(fileURLWithPath: badLink).lastPathComponent)
                return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
            case .unsafePlist(let badPlist):
                let err = L("engine.err_unsafe_plist", URL(fileURLWithPath: badPlist).lastPathComponent)
                return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
            case .unreadableDirectory:
                hasUnreadableSubtree = true
            }
        }
        if Task.isCancelled {
            return RepairExecutionResult(succeeded: false, summary: L("banner.operation_cancelled"), steps: [])
        }

        if performsCodeSignMutation,
           (kind == .appBundle || kind == .framework || kind == .plugin),
           SecurityInspector.hasUnsafeDeclaredExecutable(
               at: standardized,
               fileKind: kind,
               infoExecutable: SecurityInspector.readDeclaredExecutableName(at: standardized)
           ) {
            let err = L("engine.err_unsafe_plist", standardized.lastPathComponent)
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }

        // 4c. Reject code-signing actions on non-signable targets
        if (action == .smartResign || action == .removeSignature) && !kind.supportsCodeSigning {
            let err = L("engine.err_not_signable", standardized.lastPathComponent)
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }

        // 5. Reject targets on read-only volumes upfront with actionable guidance
        if ShellHelper.isOnReadOnlyVolume(at: standardized) {
            let err = L("engine.err_readonly_volume")
            return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
        }

        let isImmutable = inspection?.isImmutableLocked ?? ShellHelper.isImmutableLocked(at: standardized)
        let needsUpfrontAdmin = (!fm.isWritableFile(atPath: path) && !isImmutable) || hasUnreadableSubtree

        var recordedSteps: [CommandExecutionStep] = []

        func pushStep(_ step: CommandExecutionStep) async {
            if let idx = recordedSteps.firstIndex(where: { $0.id == step.id }) {
                recordedSteps[idx] = step
            } else {
                recordedSteps.append(step)
            }
            await onStepUpdate(recordedSteps)
        }

        // Private 0700 temp directory for non-privileged extracted entitlement plists
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ClearGate-ent-\(UUID().uuidString)")
        try? fm.createDirectory(at: tempDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: tempDir) }

        struct ConcreteOp {
            let title: String
            let command: String
            let displayCommand: String
            let ignoreMissingAttr: Bool
            let ignoreAlreadyUnsigned: Bool
            let infoNote: String
            let isNonFatal: Bool
            let requiresNoAdmin: Bool
            let isSigningOp: Bool
            let checkSpecialFiles: Bool
            let nestedSymlinkContainmentRoot: String?
            let guardedPaths: [String]
            let entitlementsBase64: String?
            let localEntitlementsPath: String?
        }

        var ops: [ConcreteOp] = []
        let escapedPath = ShellHelper.escape(path)

        func makeStandardOp(
            title: String,
            command: String,
            ignoreMissingAttr: Bool = false,
            ignoreAlreadyUnsigned: Bool = false,
            infoNote: String = "",
            isNonFatal: Bool = false,
            requiresNoAdmin: Bool = false,
            isSigningOp: Bool = false,
            checkSpecialFiles: Bool = false,
            nestedSymlinkContainmentRoot: String? = nil,
            guardedPaths: [String] = []
        ) -> ConcreteOp {
            ConcreteOp(
                title: title,
                command: command,
                displayCommand: command,
                ignoreMissingAttr: ignoreMissingAttr,
                ignoreAlreadyUnsigned: ignoreAlreadyUnsigned,
                infoNote: infoNote,
                isNonFatal: isNonFatal,
                requiresNoAdmin: requiresNoAdmin,
                isSigningOp: isSigningOp,
                checkSpecialFiles: checkSpecialFiles,
                nestedSymlinkContainmentRoot: nestedSymlinkContainmentRoot,
                guardedPaths: guardedPaths,
                entitlementsBase64: nil,
                localEntitlementsPath: nil
            )
        }

        switch action {
        case .unquarantine:
            if options.unlockImmutable {
                ops.append(makeStandardOp(
                    title: L("engine.step_unlock_immutable"),
                    command: "/usr/bin/chflags -RP -- nouchg \(escapedPath)",
                    isNonFatal: true,
                    guardedPaths: [path]
                ))
            }
            ops.append(makeStandardOp(
                title: L("engine.step_remove_quarantine"),
                command: "/usr/bin/xattr -rds com.apple.quarantine -- \(escapedPath)",
                ignoreMissingAttr: true,
                checkSpecialFiles: true,
                guardedPaths: [path]
            ))
            if options.removeProvenance {
                ops.append(makeStandardOp(
                    title: L("engine.step_remove_provenance"),
                    command: "/usr/bin/xattr -rds com.apple.provenance -- \(escapedPath)",
                    ignoreMissingAttr: true,
                    isNonFatal: true,
                    checkSpecialFiles: true,
                    guardedPaths: [path]
                ))
            }

        case .fixPermissions:
            let execs = scan.executableTargets
            guard !hasAnySymlinkComponent(atPath: path), ShellHelper.realPath(ofPath: path) == path else {
                let err = L("engine.err_symlink_rejected", standardized.lastPathComponent)
                return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
            }
            guard !execs.isEmpty else {
                let err = L("engine.err_no_executables", standardized.lastPathComponent)
                return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
            }
            ops.append(makeStandardOp(
                title: L("engine.step_unlock_immutable"),
                command: "/usr/bin/chflags -RP -- nouchg \(escapedPath)",
                isNonFatal: true,
                guardedPaths: [path]
            ))
            let escapedTargets = execs.map { ShellHelper.escape($0.path) }.joined(separator: " ")
            ops.append(makeStandardOp(
                title: L("engine.step_chmod_count", execs.count),
                command: "/bin/chmod -h -- +x \(escapedTargets)",
                infoNote: execs.map(\.lastPathComponent).joined(separator: ", "),
                guardedPaths: execs.map(\.path)
            ))

        case .smartResign:
            if options.unlockImmutable {
                ops.append(makeStandardOp(
                    title: L("engine.step_unlock_immutable"),
                    command: "/usr/bin/chflags -RP -- nouchg \(escapedPath)",
                    isNonFatal: true,
                    guardedPaths: [path]
                ))
            }
            guard let signingOps = await buildConcreteSigningOps(
                for: standardized,
                preScannedNested: scan.nestedSignableItems,
                options: options,
                tempDir: tempDir,
                immutableCanonicalRoot: path
            ) else {
                if Task.isCancelled {
                    return RepairExecutionResult(succeeded: false, summary: L("banner.operation_cancelled"), steps: [])
                }
                let err = L("engine.err_symlink_rejected", standardized.lastPathComponent)
                return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
            }
            for s in signingOps {
                ops.append(ConcreteOp(
                    title: s.title,
                    command: s.command,
                    displayCommand: s.displayCommand,
                    ignoreMissingAttr: false,
                    ignoreAlreadyUnsigned: false,
                    infoNote: s.infoNote,
                    isNonFatal: s.isNonFatal,
                    requiresNoAdmin: false,
                    isSigningOp: true,
                    checkSpecialFiles: true,
                    nestedSymlinkContainmentRoot: path,
                    guardedPaths: [s.targetPath],
                    entitlementsBase64: s.entitlementsBase64,
                    localEntitlementsPath: s.localEntitlementsPath
                ))
            }
            ops.append(makeStandardOp(
                title: L("engine.step_verify_sig"),
                command: "/usr/bin/codesign --verify --deep --strict --verbose=2 -- \(escapedPath)",
                requiresNoAdmin: true
            ))

        case .smartRepair:
            if options.unlockImmutable {
                ops.append(makeStandardOp(
                    title: L("engine.step_unlock_immutable"),
                    command: "/usr/bin/chflags -RP -- nouchg \(escapedPath)",
                    isNonFatal: true,
                    guardedPaths: [path]
                ))
            }
            ops.append(makeStandardOp(
                title: L("engine.step_remove_quarantine"),
                command: "/usr/bin/xattr -rds com.apple.quarantine -- \(escapedPath)",
                ignoreMissingAttr: true,
                checkSpecialFiles: true,
                guardedPaths: [path]
            ))
            if options.removeProvenance {
                ops.append(makeStandardOp(
                    title: L("engine.step_remove_provenance"),
                    command: "/usr/bin/xattr -rds com.apple.provenance -- \(escapedPath)",
                    ignoreMissingAttr: true,
                    isNonFatal: true,
                    checkSpecialFiles: true,
                    guardedPaths: [path]
                ))
            }
            if kind.supportsCodeSigning {
                let preserveSignature = await verifySignaturePreservableLive(
                    at: standardized,
                    kind: kind,
                    inspection: inspection,
                    options: options,
                    hasUnreadableSubtree: hasUnreadableSubtree
                )
                if Task.isCancelled {
                    return RepairExecutionResult(succeeded: false, summary: L("banner.operation_cancelled"), steps: [])
                }
                if preserveSignature {
                    ops.append(makeStandardOp(
                        title: L("engine.step_sig_preserved"),
                        command: "/usr/bin/codesign --verify --deep --strict --verbose=2 -- \(escapedPath)",
                        infoNote: L("engine.note_sig_preserved"),
                        requiresNoAdmin: true
                    ))
                } else {
                    let execs = scan.executableTargets
                    guard !hasAnySymlinkComponent(atPath: path), ShellHelper.realPath(ofPath: path) == path else {
                        let err = L("engine.err_symlink_rejected", standardized.lastPathComponent)
                        return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
                    }
                    if !execs.isEmpty {
                        let escapedTargets = execs.map { ShellHelper.escape($0.path) }.joined(separator: " ")
                        ops.append(makeStandardOp(
                            title: L("engine.step_chmod_count", execs.count),
                            command: "/bin/chmod -h -- +x \(escapedTargets)",
                            infoNote: execs.map(\.lastPathComponent).joined(separator: ", "),
                            isNonFatal: true,
                            guardedPaths: execs.map(\.path)
                        ))
                    }
                    guard let signingOps = await buildConcreteSigningOps(
                        for: standardized,
                        preScannedNested: scan.nestedSignableItems,
                        options: options,
                        tempDir: tempDir,
                        immutableCanonicalRoot: path
                    ) else {
                        if Task.isCancelled {
                            return RepairExecutionResult(succeeded: false, summary: L("banner.operation_cancelled"), steps: [])
                        }
                        let err = L("engine.err_symlink_rejected", standardized.lastPathComponent)
                        return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
                    }
                    for s in signingOps {
                        ops.append(ConcreteOp(
                            title: s.title,
                            command: s.command,
                            displayCommand: s.displayCommand,
                            ignoreMissingAttr: false,
                            ignoreAlreadyUnsigned: false,
                            infoNote: s.infoNote,
                            isNonFatal: s.isNonFatal,
                            requiresNoAdmin: false,
                            isSigningOp: true,
                            checkSpecialFiles: true,
                            nestedSymlinkContainmentRoot: path,
                            guardedPaths: [s.targetPath],
                            entitlementsBase64: s.entitlementsBase64,
                            localEntitlementsPath: s.localEntitlementsPath
                        ))
                    }
                    ops.append(makeStandardOp(
                        title: L("engine.step_verify_sig"),
                        command: "/usr/bin/codesign --verify --deep --strict --verbose=2 -- \(escapedPath)",
                        requiresNoAdmin: true
                    ))
                }
            }

        case .removeSignature:
            let targets: [URL]
            if options.useBottomUpSigning {
                guard !hasAnySymlinkComponent(atPath: path), ShellHelper.realPath(ofPath: path) == path else {
                    let err = L("engine.err_symlink_rejected", standardized.lastPathComponent)
                    return RepairExecutionResult(succeeded: false, summary: L("engine.summary_failed", action.title, err), steps: [])
                }
                targets = scan.nestedSignableItems + [standardized]
            } else {
                targets = [standardized]
            }
            for (idx, item) in targets.enumerated() {
                let isRoot = (idx == targets.count - 1)
                let label = isRoot
                    ? L("engine.step_remove_top_sig", item.lastPathComponent)
                    : L("engine.step_remove_nested_sig", idx + 1, targets.count - 1, item.lastPathComponent)
                ops.append(makeStandardOp(
                    title: label,
                    command: "/usr/bin/codesign --remove-signature -- \(ShellHelper.escape(item.path))",
                    ignoreAlreadyUnsigned: true,
                    isNonFatal: false,
                    checkSpecialFiles: true,
                    nestedSymlinkContainmentRoot: path,
                    guardedPaths: [item.path]
                ))
            }

        case .gatekeeperEnable, .gatekeeperDisable:
            break
        }

        func toPrivilegedOps(_ slice: [ConcreteOp]) -> [PrivilegedBatchOp] {
            slice.map { op in
                PrivilegedBatchOp(
                    title: op.title,
                    command: op.command,
                    displayCommand: op.displayCommand,
                    ignoreMissingAttr: op.ignoreMissingAttr,
                    ignoreAlreadyUnsigned: op.ignoreAlreadyUnsigned,
                    infoNote: op.infoNote,
                    isNonFatal: op.isNonFatal,
                    checkSpecialFiles: op.checkSpecialFiles,
                    targetRoot: path,
                    nestedSymlinkContainmentRoot: op.nestedSymlinkContainmentRoot,
                    guardedPaths: op.guardedPaths,
                    entitlementsBase64: op.entitlementsBase64,
                    localEntitlementsPath: op.localEntitlementsPath
                )
            }
        }

        func executePrivilegedWriteOps(_ initialOps: [ConcreteOp], prompt: String) async -> (succeeded: Bool, error: String) {
            var currentOps = initialOps
            var healedSubcomponents = Set<String>()
            var healCounter = max(20_000, ops.count + 2_000)
            var batchAttempt = 0

            while true {
                if Task.isCancelled {
                    return (false, L("banner.operation_cancelled"))
                }
                let batchResult = await runPrivilegedBatch(
                    ops: toPrivilegedOps(currentOps),
                    prompt: prompt,
                    onStepUpdate: { step in await pushStep(step) }
                )
                if Task.isCancelled {
                    return (false, L("banner.operation_cancelled"))
                }
                if batchResult.succeeded {
                    return (true, "")
                }

                if batchAttempt < 4,
                   !hasAnySymlinkComponent(atPath: path),
                   ShellHelper.realPath(ofPath: path) == path,
                   !ShellHelper.isProtectedSystemPath(standardized),
                   let failedIdx = currentOps.indices.first(where: { idx in
                       idx < batchResult.steps.count && !currentOps[idx].isNonFatal && batchResult.steps[idx].exitCode != 0
                   }),
                   currentOps[failedIdx].isSigningOp,
                   let subPath = extractUnsignedSubcomponentPath(from: batchResult.error, bundleRoot: standardized, immutableCanonicalRoot: path),
                   !hasAnySymlinkComponent(atPath: subPath),
                   ShellHelper.pathIsInside(subPath, root: path, allowEqual: false),
                   !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: subPath)),
                   fm.fileExists(atPath: subPath),
                   subPath != path,
                   ShellHelper.isRegularOrDirectory(at: URL(fileURLWithPath: subPath)),
                   healedSubcomponents.insert(subPath).inserted {
                    let subURL = URL(fileURLWithPath: subPath)
                    if let subViolation = firstBundleSafetyViolation(in: subURL, containmentRoot: path, checkSymlinks: true, checkPlists: true) {
                        if case .unreadableDirectory = subViolation {
                            // Root batch script audits unreadable subtrees via `find -P` before signing
                        } else {
                            return (false, batchResult.error)
                        }
                    }
                    batchAttempt += 1
                    healCounter += 1
                    let idArg = ShellHelper.escape(options.identity.hash)
                    var healParts = ["/usr/bin/codesign", "--force", "--sign", idArg]
                    if !options.identity.isAdHoc && options.hardenedRuntime {
                        healParts.append("--options runtime")
                        healParts.append("--timestamp")
                    }
                    let entPrepared: PreparedEntitlements?
                    if options.preserveEntitlements {
                        switch await EntitlementsSanitizer.prepareEntitlementsFile(
                            for: subURL,
                            tempDir: tempDir,
                            index: healCounter,
                            options: options,
                            immutableCanonicalRoot: path
                        ) {
                        case .prepared(let p):
                            entPrepared = p
                        case .none:
                            entPrepared = nil
                        case .driftDetected:
                            return (false, L("engine.err_symlink_rejected", subURL.lastPathComponent))
                        }
                    } else {
                        entPrepared = nil
                    }
                    if let entPath = entPrepared?.filePath {
                        healParts.append("--entitlements")
                        healParts.append(ShellHelper.escape(entPath))
                    }
                    healParts.append("--")
                    healParts.append(ShellHelper.escape(subPath))
                    let healCmd = healParts.joined(separator: " ")

                    let healOp = ConcreteOp(
                        title: L("engine.step_heal_subcomponent", subURL.lastPathComponent),
                        command: healCmd,
                        displayCommand: healCmd,
                        ignoreMissingAttr: false,
                        ignoreAlreadyUnsigned: false,
                        infoNote: entPrepared?.note ?? "",
                        isNonFatal: false,
                        requiresNoAdmin: false,
                        isSigningOp: true,
                        checkSpecialFiles: true,
                        nestedSymlinkContainmentRoot: path,
                        guardedPaths: [subPath],
                        entitlementsBase64: entPrepared?.base64,
                        localEntitlementsPath: entPrepared?.filePath
                    )

                    let failedIDs = Set(batchResult.steps[failedIdx...].map(\.id))
                    recordedSteps.removeAll { failedIDs.contains($0.id) }
                    await onStepUpdate(recordedSteps)
                    currentOps = [healOp] + Array(currentOps[failedIdx...])
                    continue
                }

                return (false, batchResult.error)
            }
        }

        // Execute operations
        var overallSuccess = true
        var failureReason = ""

        if needsUpfrontAdmin {
            let writeOps = ops.filter { !$0.requiresNoAdmin }
            let verifyOps = ops.filter { $0.requiresNoAdmin }

            if !writeOps.isEmpty {
                let batchResult = await executePrivilegedWriteOps(
                    writeOps,
                    prompt: L("engine.batch_protected_prompt", action.title)
                )
                if !batchResult.succeeded {
                    overallSuccess = false
                    failureReason = batchResult.error
                }
            }

            if overallSuccess {
                for op in verifyOps {
                    if Task.isCancelled {
                        overallSuccess = false
                        failureReason = L("banner.operation_cancelled")
                        break
                    }
                    let runningStep = CommandExecutionStep(title: op.title, command: op.displayCommand, isRunning: true)
                    await pushStep(runningStep)
                    let out = await ShellHelper.runShell(op.command, timeoutSeconds: 60.0)
                    let wasCancelled = Task.isCancelled
                    let finalStep = CommandExecutionStep(
                        id: runningStep.id,
                        title: op.title,
                        command: op.displayCommand,
                        stdout: PrivilegedScriptBuilder.joinNotes(op.infoNote, out.stdout),
                        stderr: wasCancelled ? L("banner.operation_cancelled") : out.stderr.trimmingCharacters(in: .whitespacesAndNewlines),
                        exitCode: wasCancelled ? (out.exitCode == 0 ? -2 : out.exitCode) : out.exitCode,
                        durationMs: out.durationMs,
                        usedAdminPrivileges: false
                    )
                    await pushStep(finalStep)
                    if wasCancelled {
                        overallSuccess = false
                        failureReason = L("banner.operation_cancelled")
                        break
                    }
                    if !out.succeeded && !op.isNonFatal {
                        overallSuccess = false
                        failureReason = out.combined.isEmpty ? L("engine.err_exit_code", out.exitCode) : out.combined
                        break
                    }
                }
            }
        } else {
            var index = 0
            var healedSubcomponents = Set<String>()
            var healCounter = max(10_000, ops.count + 1_000)

            enum UnprivilegedPreflight {
                case ok
                case fail(String)
                case needsAdminAudit
            }

            func preflightUnprivilegedOp(_ op: ConcreteOp) -> UnprivilegedPreflight {
                guard !hasAnySymlinkComponent(atPath: path),
                      let currentRootReal = ShellHelper.realPath(ofPath: path),
                      currentRootReal == path,
                      !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: currentRootReal)) else {
                    return .fail(L("engine.err_symlink_rejected", standardized.lastPathComponent))
                }
                for gp in op.guardedPaths {
                    guard !hasAnySymlinkComponent(atPath: gp),
                          let gpReal = ShellHelper.realPath(ofPath: gp),
                          ShellHelper.pathIsInside(gpReal, root: path, allowEqual: true),
                          !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: gpReal)),
                          isSafeSubpath(gp, inside: standardized, allowEqual: true) else {
                        return .fail(L("engine.err_symlink_rejected", URL(fileURLWithPath: gp).lastPathComponent))
                    }
                    let gpURL = URL(fileURLWithPath: gpReal)
                    guard ShellHelper.isRegularOrDirectory(at: gpURL) else {
                        return .fail(L("engine.err_special_file", gpURL.lastPathComponent))
                    }
                    if op.checkSpecialFiles || op.nestedSymlinkContainmentRoot != nil {
                        let checkNested = (op.nestedSymlinkContainmentRoot != nil)
                        if let violation = firstBundleSafetyViolation(
                            in: gpURL,
                            containmentRoot: op.nestedSymlinkContainmentRoot ?? path,
                            checkSymlinks: checkNested,
                            checkPlists: checkNested
                        ) {
                            switch violation {
                            case .specialFile(let p):
                                return .fail(L("engine.err_special_file", URL(fileURLWithPath: p).lastPathComponent))
                            case .unsafeSymlink(let p):
                                return .fail(L("engine.err_symlink_rejected", URL(fileURLWithPath: p).lastPathComponent))
                            case .unsafePlist(let p):
                                return .fail(L("engine.err_unsafe_plist", URL(fileURLWithPath: p).lastPathComponent))
                            case .unreadableDirectory:
                                return .needsAdminAudit
                            }
                        }
                    }
                }
                return .ok
            }

            while index < ops.count {
                if Task.isCancelled {
                    overallSuccess = false
                    failureReason = L("banner.operation_cancelled")
                    break
                }
                let op = ops[index]
                let runningStep = CommandExecutionStep(title: op.title, command: op.displayCommand, isRunning: true)
                await pushStep(runningStep)

                switch preflightUnprivilegedOp(op) {
                case .ok:
                    break
                case .fail(let errMsg):
                    await pushStep(CommandExecutionStep(
                        id: runningStep.id,
                        title: op.title,
                        command: op.displayCommand,
                        stdout: op.infoNote,
                        stderr: errMsg,
                        exitCode: 1,
                        durationMs: 1
                    ))
                    overallSuccess = false
                    failureReason = errMsg
                    index = ops.count
                    continue
                case .needsAdminAudit:
                    if !op.requiresNoAdmin {
                        recordedSteps.removeAll { $0.id == runningStep.id }
                        await onStepUpdate(recordedSteps)
                        let remainingWrite = ops[index...].filter { !$0.requiresNoAdmin }
                        let remainingVerify = ops[index...].filter { $0.requiresNoAdmin }
                        let batchResult = await executePrivilegedWriteOps(
                            Array(remainingWrite),
                            prompt: L("engine.batch_retry_prompt")
                        )
                        if !batchResult.succeeded {
                            overallSuccess = false
                            failureReason = batchResult.error
                            index = ops.count
                            continue
                        }
                        for vOp in remainingVerify {
                            if Task.isCancelled {
                                overallSuccess = false
                                failureReason = L("banner.operation_cancelled")
                                break
                            }
                            let vRunning = CommandExecutionStep(title: vOp.title, command: vOp.displayCommand, isRunning: true)
                            await pushStep(vRunning)
                            let vOut = await ShellHelper.runShell(vOp.command, timeoutSeconds: 60.0)
                            let vCancelled = Task.isCancelled
                            await pushStep(CommandExecutionStep(
                                id: vRunning.id,
                                title: vOp.title,
                                command: vOp.displayCommand,
                                stdout: PrivilegedScriptBuilder.joinNotes(vOp.infoNote, vOut.stdout),
                                stderr: vCancelled ? L("banner.operation_cancelled") : vOut.stderr.trimmingCharacters(in: .whitespacesAndNewlines),
                                exitCode: vCancelled ? (vOut.exitCode == 0 ? -2 : vOut.exitCode) : vOut.exitCode,
                                durationMs: vOut.durationMs
                            ))
                            if vCancelled {
                                overallSuccess = false
                                failureReason = L("banner.operation_cancelled")
                                break
                            }
                            if !vOut.succeeded && !vOp.isNonFatal {
                                overallSuccess = false
                                failureReason = vOut.combined.isEmpty ? L("engine.err_exit_code", vOut.exitCode) : vOut.combined
                                break
                            }
                        }
                        index = ops.count
                        continue
                    }
                }

                let opTimeout: Double = op.requiresNoAdmin ? 60.0 : 180.0
                let out = await ShellHelper.runShell(op.command, timeoutSeconds: opTimeout)
                if Task.isCancelled {
                    await pushStep(CommandExecutionStep(
                        id: runningStep.id,
                        title: op.title,
                        command: op.displayCommand,
                        stdout: PrivilegedScriptBuilder.joinNotes(op.infoNote, out.stdout),
                        stderr: L("banner.operation_cancelled"),
                        exitCode: out.exitCode == 0 ? -2 : out.exitCode,
                        durationMs: out.durationMs,
                        usedAdminPrivileges: false
                    ))
                    overallSuccess = false
                    failureReason = L("banner.operation_cancelled")
                    break
                }
                let missingAttrOK = !out.succeeded && op.ignoreMissingAttr && isMissingXattrMessage(out)
                let alreadyUnsignedOK = !out.succeeded && op.ignoreAlreadyUnsigned && isAlreadyUnsignedText(out.combined)

                if out.succeeded || missingAttrOK || alreadyUnsignedOK {
                    let note: String
                    if missingAttrOK {
                        note = L("engine.note_attr_skipped")
                    } else if alreadyUnsignedOK {
                        note = L("engine.note_unsigned_skipped")
                    } else {
                        note = op.infoNote
                    }
                    let finalStep = CommandExecutionStep(
                        id: runningStep.id,
                        title: op.title,
                        command: op.displayCommand,
                        stdout: PrivilegedScriptBuilder.joinNotes(note, out.succeeded ? out.stdout : ""),
                        stderr: out.succeeded ? out.stderr.trimmingCharacters(in: .whitespacesAndNewlines) : "",
                        exitCode: 0,
                        durationMs: out.durationMs,
                        usedAdminPrivileges: false
                    )
                    await pushStep(finalStep)
                    index += 1
                    continue
                }

                if ShellHelper.isReadOnlyFileSystemError(out) {
                    let errMsg = L("engine.err_readonly_volume")
                    await pushStep(CommandExecutionStep(
                        id: runningStep.id,
                        title: op.title,
                        command: op.displayCommand,
                        stdout: op.infoNote,
                        stderr: errMsg,
                        exitCode: out.exitCode,
                        durationMs: out.durationMs
                    ))
                    overallSuccess = false
                    failureReason = errMsg
                    break
                }

                if ShellHelper.isPermissionError(out) && !op.requiresNoAdmin {
                    recordedSteps.removeAll { $0.id == runningStep.id }
                    await onStepUpdate(recordedSteps)

                    let remainingWrite = ops[index...].filter { !$0.requiresNoAdmin }
                    let remainingVerify = ops[index...].filter { $0.requiresNoAdmin }

                    let batchResult = await executePrivilegedWriteOps(
                        Array(remainingWrite),
                        prompt: L("engine.batch_retry_prompt")
                    )

                    if !batchResult.succeeded {
                        overallSuccess = false
                        failureReason = batchResult.error
                        break
                    }

                    for vOp in remainingVerify {
                        if Task.isCancelled {
                            overallSuccess = false
                            failureReason = L("banner.operation_cancelled")
                            break
                        }
                        let vRunning = CommandExecutionStep(title: vOp.title, command: vOp.displayCommand, isRunning: true)
                        await pushStep(vRunning)
                        let vOut = await ShellHelper.runShell(vOp.command, timeoutSeconds: 60.0)
                        let vCancelled = Task.isCancelled
                        await pushStep(CommandExecutionStep(
                            id: vRunning.id,
                            title: vOp.title,
                            command: vOp.displayCommand,
                            stdout: PrivilegedScriptBuilder.joinNotes(vOp.infoNote, vOut.stdout),
                            stderr: vCancelled ? L("banner.operation_cancelled") : vOut.stderr.trimmingCharacters(in: .whitespacesAndNewlines),
                            exitCode: vCancelled ? (vOut.exitCode == 0 ? -2 : vOut.exitCode) : vOut.exitCode,
                            durationMs: vOut.durationMs
                        ))
                        if vCancelled {
                            overallSuccess = false
                            failureReason = L("banner.operation_cancelled")
                            break
                        }
                        if !vOut.succeeded && !vOp.isNonFatal {
                            overallSuccess = false
                            failureReason = vOut.combined.isEmpty ? L("engine.err_exit_code", vOut.exitCode) : vOut.combined
                            break
                        }
                    }
                    break
                }

                // Smart auto-healing for missed unsigned subcomponents
                if op.isSigningOp,
                   let subPath = extractUnsignedSubcomponentPath(from: out.combined, bundleRoot: standardized, immutableCanonicalRoot: path),
                   fm.fileExists(atPath: subPath),
                   subPath != path,
                   healedSubcomponents.insert(subPath).inserted,
                   healedSubcomponents.count <= 8 {
                    let subURL = URL(fileURLWithPath: subPath)
                    let subName = subURL.lastPathComponent
                    let subReal = ShellHelper.realPath(ofPath: subPath)
                    if hasAnySymlinkComponent(atPath: path) ||
                       hasAnySymlinkComponent(atPath: subPath) ||
                       subReal == nil ||
                       !ShellHelper.pathIsInside(subReal!, root: path, allowEqual: false) ||
                       ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: subReal!)) ||
                       !isSafeSubpath(subPath, inside: standardized, allowEqual: false, requireCanonicalRoot: true) ||
                       !ShellHelper.isRegularOrDirectory(at: URL(fileURLWithPath: subReal!)) ||
                       firstBundleSafetyViolation(in: URL(fileURLWithPath: subReal!), containmentRoot: path, checkSymlinks: true, checkPlists: true) != nil {
                        let errMsg = L("engine.err_symlink_rejected", subName)
                        await pushStep(CommandExecutionStep(
                            id: runningStep.id,
                            title: op.title,
                            command: op.displayCommand,
                            stdout: op.infoNote,
                            stderr: errMsg,
                            exitCode: 1,
                            durationMs: out.durationMs
                        ))
                        overallSuccess = false
                        failureReason = errMsg
                        break
                    }
                    let idArg = ShellHelper.escape(options.identity.hash)
                    var healParts = ["/usr/bin/codesign", "--force", "--sign", idArg]
                    if !options.identity.isAdHoc && options.hardenedRuntime {
                        healParts.append("--options runtime")
                        healParts.append("--timestamp")
                    }
                    healCounter += 1
                    let entPrepared: PreparedEntitlements?
                    if options.preserveEntitlements {
                        switch await EntitlementsSanitizer.prepareEntitlementsFile(
                            for: subURL,
                            tempDir: tempDir,
                            index: healCounter,
                            options: options,
                            immutableCanonicalRoot: path
                        ) {
                        case .prepared(let p):
                            entPrepared = p
                        case .none:
                            entPrepared = nil
                        case .driftDetected:
                            let errMsg = L("engine.err_symlink_rejected", subName)
                            await pushStep(CommandExecutionStep(
                                id: runningStep.id,
                                title: op.title,
                                command: op.displayCommand,
                                stdout: op.infoNote,
                                stderr: errMsg,
                                exitCode: 1,
                                durationMs: out.durationMs
                            ))
                            overallSuccess = false
                            failureReason = errMsg
                            index = ops.count
                            continue
                        }
                    } else {
                        entPrepared = nil
                    }
                    if Task.isCancelled {
                        await pushStep(CommandExecutionStep(
                            id: runningStep.id,
                            title: op.title,
                            command: op.displayCommand,
                            stdout: op.infoNote,
                            stderr: L("banner.operation_cancelled"),
                            exitCode: -2,
                            durationMs: out.durationMs
                        ))
                        overallSuccess = false
                        failureReason = L("banner.operation_cancelled")
                        break
                    }
                    // Re-verify bundle safety immediately after async entitlements extraction before signing
                    let postEntReal = ShellHelper.realPath(ofPath: subPath)
                    if hasAnySymlinkComponent(atPath: path) ||
                       hasAnySymlinkComponent(atPath: subPath) ||
                       postEntReal == nil ||
                       !ShellHelper.pathIsInside(postEntReal!, root: path, allowEqual: false) ||
                       !isSafeSubpath(subPath, inside: standardized, allowEqual: false, requireCanonicalRoot: true) ||
                       firstBundleSafetyViolation(in: URL(fileURLWithPath: postEntReal!), containmentRoot: path, checkSymlinks: true, checkPlists: true) != nil {
                        let errMsg = L("engine.err_symlink_rejected", subName)
                        await pushStep(CommandExecutionStep(
                            id: runningStep.id,
                            title: op.title,
                            command: op.displayCommand,
                            stdout: op.infoNote,
                            stderr: errMsg,
                            exitCode: 1,
                            durationMs: out.durationMs
                        ))
                        overallSuccess = false
                        failureReason = errMsg
                        break
                    }
                    if let entPath = entPrepared?.filePath {
                        healParts.append("--entitlements")
                        healParts.append(ShellHelper.escape(entPath))
                    }
                    healParts.append("--")
                    healParts.append(ShellHelper.escape(subPath))

                    let healCmd = healParts.joined(separator: " ")
                    let healStep = CommandExecutionStep(
                        title: L("engine.step_heal_subcomponent", subName),
                        command: healCmd,
                        isRunning: true
                    )
                    recordedSteps.removeAll { $0.id == runningStep.id }
                    await pushStep(healStep)
                    let healOut = await ShellHelper.runShell(healCmd, timeoutSeconds: 180.0)
                    let healCancelled = Task.isCancelled
                    await pushStep(CommandExecutionStep(
                        id: healStep.id,
                        title: healStep.title,
                        command: healCmd,
                        stdout: PrivilegedScriptBuilder.joinNotes(entPrepared?.note ?? "", healOut.stdout),
                        stderr: healCancelled ? L("banner.operation_cancelled") : healOut.stderr.trimmingCharacters(in: .whitespacesAndNewlines),
                        exitCode: healCancelled ? (healOut.exitCode == 0 ? -2 : healOut.exitCode) : healOut.exitCode,
                        durationMs: healOut.durationMs
                    ))
                    if healCancelled {
                        overallSuccess = false
                        failureReason = L("banner.operation_cancelled")
                        break
                    }
                    if healOut.succeeded {
                        continue
                    }
                    overallSuccess = false
                    failureReason = healOut.combined.isEmpty ? L("engine.err_exit_code", healOut.exitCode) : healOut.combined
                    break
                }

                let finalStep = CommandExecutionStep(
                    id: runningStep.id,
                    title: op.title,
                    command: op.displayCommand,
                    stdout: PrivilegedScriptBuilder.joinNotes(op.infoNote, out.stdout),
                    stderr: out.stderr.trimmingCharacters(in: .whitespacesAndNewlines),
                    exitCode: out.exitCode,
                    durationMs: out.durationMs
                )
                await pushStep(finalStep)
                if !op.isNonFatal {
                    overallSuccess = false
                    failureReason = out.combined.isEmpty ? L("engine.err_exit_code", out.exitCode) : out.combined
                    break
                }
                index += 1
            }
        }

        // Optional Auto-Launch after successful repair/unquarantine
        if overallSuccess && !Task.isCancelled && options.autoLaunchAfterRepair && kind == .appBundle && (action == .smartRepair || action == .unquarantine) {
            let launchCmd = "/usr/bin/open -- \(escapedPath)"
            let launchStep = CommandExecutionStep(title: L("engine.step_auto_launch"), command: launchCmd, isRunning: true)
            await pushStep(launchStep)
            let safeToLaunch = !hasAnySymlinkComponent(atPath: path)
                && ShellHelper.realPath(ofPath: path) == path
                && !ShellHelper.isProtectedSystemPath(standardized)
                && SecurityInspector.classify(url: standardized) == .appBundle
                && firstBundleSafetyViolation(in: standardized, containmentRoot: path, checkSymlinks: true, checkPlists: true) == nil
                && !SecurityInspector.hasUnsafeDeclaredExecutable(
                    at: standardized,
                    fileKind: .appBundle,
                    infoExecutable: SecurityInspector.readDeclaredExecutableName(at: standardized)
                )
            if !safeToLaunch {
                let errMsg = L("engine.err_symlink_rejected", standardized.lastPathComponent)
                await pushStep(CommandExecutionStep(
                    id: launchStep.id,
                    title: L("engine.step_auto_launch"),
                    command: launchCmd,
                    stdout: "",
                    stderr: errMsg,
                    exitCode: 1,
                    durationMs: 1
                ))
                overallSuccess = false
                failureReason = errMsg
            } else {
                let out = await ShellHelper.run(executable: "/usr/bin/open", arguments: ["--", path], timeoutSeconds: 15.0)
                let launchCancelled = Task.isCancelled
                await pushStep(CommandExecutionStep(
                    id: launchStep.id,
                    title: L("engine.step_auto_launch"),
                    command: launchCmd,
                    stdout: out.stdout.trimmingCharacters(in: .whitespacesAndNewlines),
                    stderr: launchCancelled ? L("banner.operation_cancelled") : out.stderr.trimmingCharacters(in: .whitespacesAndNewlines),
                    exitCode: launchCancelled ? (out.exitCode == 0 ? -2 : out.exitCode) : out.exitCode,
                    durationMs: out.durationMs
                ))
                if launchCancelled {
                    overallSuccess = false
                    failureReason = L("banner.operation_cancelled")
                } else if !out.succeeded {
                    overallSuccess = false
                    failureReason = out.combined.isEmpty ? L("engine.err_exit_code", out.exitCode) : out.combined
                }
            }
        }

        // Normalize any step still marked `isRunning == true` (e.g. abrupt cancellation) so UI never shows an infinite spinner
        for i in recordedSteps.indices where recordedSteps[i].isRunning {
            recordedSteps[i].isRunning = false
            if recordedSteps[i].exitCode == 0 {
                recordedSteps[i].exitCode = -2
            }
            if recordedSteps[i].stderr.isEmpty {
                recordedSteps[i].stderr = failureReason.isEmpty ? L("banner.operation_cancelled") : failureReason
            }
        }

        let summary: String
        if overallSuccess {
            if recordedSteps.count == 1 {
                summary = L("engine.summary_success_one", action.title)
            } else {
                summary = L("engine.summary_success", action.title, recordedSteps.count)
            }
        } else {
            summary = L("engine.summary_failed", action.title, failureReason)
        }

        return RepairExecutionResult(
            succeeded: overallSuccess,
            summary: summary,
            steps: recordedSteps,
            canonicalTargetURL: overallSuccess ? standardized : nil
        )
    }

    // MARK: - Bottom-Up Signing Ops Builder

    private struct SigningOpSpec {
        let title: String
        let command: String
        let displayCommand: String
        let infoNote: String
        let isNonFatal: Bool
        let targetPath: String
        let entitlementsBase64: String?
        let localEntitlementsPath: String?
    }

    private static func buildConcreteSigningOps(
        for rootURL: URL,
        preScannedNested: [URL],
        options: SigningOptions,
        tempDir: URL,
        immutableCanonicalRoot: String
    ) async -> [SigningOpSpec]? {
        guard !hasAnySymlinkComponent(atPath: immutableCanonicalRoot),
              ShellHelper.realPath(ofPath: immutableCanonicalRoot) == immutableCanonicalRoot,
              !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: immutableCanonicalRoot)) else {
            return nil
        }

        let identityArg = ShellHelper.escape(options.identity.hash)
        var extraFlags: [String] = []
        if !options.identity.isAdHoc && options.hardenedRuntime {
            extraFlags.append("--options runtime")
            extraFlags.append("--timestamp")
        }

        if !options.useBottomUpSigning {
            let entPrepared: PreparedEntitlements?
            if options.preserveEntitlements {
                switch await EntitlementsSanitizer.prepareEntitlementsFile(
                    for: rootURL,
                    tempDir: tempDir,
                    index: 0,
                    options: options,
                    immutableCanonicalRoot: immutableCanonicalRoot
                ) {
                case .prepared(let p): entPrepared = p
                case .none: entPrepared = nil
                case .driftDetected: return nil
                }
            } else {
                entPrepared = nil
            }
            var parts = ["/usr/bin/codesign", "--force", "--sign", identityArg, "--deep"]
            parts.append(contentsOf: extraFlags)
            if let entPath = entPrepared?.filePath {
                parts.append("--entitlements")
                parts.append(ShellHelper.escape(entPath))
            }
            parts.append("--")
            parts.append(ShellHelper.escape(rootURL.path))
            let cmd = parts.joined(separator: " ")
            return [SigningOpSpec(
                title: L("engine.step_sign_deep"),
                command: cmd,
                displayCommand: cmd,
                infoNote: entPrepared?.note ?? "",
                isNonFatal: false,
                targetPath: rootURL.path,
                entitlementsBase64: entPrepared?.base64,
                localEntitlementsPath: entPrepared?.filePath
            )]
        }

        let nested = preScannedNested
        guard !hasAnySymlinkComponent(atPath: immutableCanonicalRoot),
              ShellHelper.realPath(ofPath: immutableCanonicalRoot) == immutableCanonicalRoot else {
            return nil
        }
        let allItems = nested + [rootURL]

        // Bounded concurrent read-only entitlements extraction (skips standalone .dylib/.so files)
        guard let preparedList = await EntitlementsSanitizer.prepareEntitlementsBatch(
            for: allItems,
            tempDir: tempDir,
            options: options,
            immutableCanonicalRoot: immutableCanonicalRoot
        ) else {
            return nil
        }

        var specs: [SigningOpSpec] = []
        specs.reserveCapacity(allItems.count)
        for (idx, item) in allItems.enumerated() {
            let isRoot = (idx == allItems.count - 1)
            let entPrepared = preparedList[idx]

            var parts = ["/usr/bin/codesign", "--force", "--sign", identityArg]
            parts.append(contentsOf: extraFlags)
            if let entPath = entPrepared?.filePath {
                parts.append("--entitlements")
                parts.append(ShellHelper.escape(entPath))
            }
            parts.append("--")
            parts.append(ShellHelper.escape(item.path))
            let cmd = parts.joined(separator: " ")

            let title: String
            if isRoot {
                title = L("engine.step_sign_top_item", item.lastPathComponent)
            } else {
                title = L("engine.step_sign_nested_item", idx + 1, nested.count, item.lastPathComponent)
            }

            specs.append(SigningOpSpec(
                title: title,
                command: cmd,
                displayCommand: cmd,
                infoNote: entPrepared?.note ?? "",
                isNonFatal: false,
                targetPath: item.path,
                entitlementsBase64: entPrepared?.base64,
                localEntitlementsPath: entPrepared?.filePath
            ))
        }

        return specs
    }

    private static func runPrivilegedBatch(
        ops: [PrivilegedBatchOp],
        prompt: String,
        onStepUpdate: @escaping (CommandExecutionStep) async -> Void
    ) async -> (succeeded: Bool, error: String, steps: [CommandExecutionStep]) {
        let nonce = generateMarkerNonce()
        let script = buildPrivilegedBatchScript(ops: ops, markerNonce: nonce)

        let pendingSteps = ops.map {
            CommandExecutionStep(title: $0.title, command: $0.displayCommand, usedAdminPrivileges: true, isRunning: true)
        }
        for step in pendingSteps {
            await onStepUpdate(step)
        }

        let batchStart = Date()
        let out = await ShellHelper.runPrivilegedShell(script, prompt: prompt)
        let totalMs = Int(Date().timeIntervalSince(batchStart) * 1000)

        if Task.isCancelled {
            let cancelledSteps = pendingSteps.map { step -> CommandExecutionStep in
                var cancelled = step
                cancelled.isRunning = false
                cancelled.exitCode = -2
                cancelled.stderr = L("banner.operation_cancelled")
                cancelled.durationMs = totalMs
                return cancelled
            }
            for step in cancelledSteps {
                await onStepUpdate(step)
            }
            return (false, L("banner.operation_cancelled"), cancelledSteps)
        }

        let parsed = parsePrivilegedBatchOutput(
            output: out,
            ops: ops,
            pendingSteps: pendingSteps,
            totalMs: totalMs,
            markerNonce: nonce
        )
        for step in parsed.steps {
            await onStepUpdate(step)
        }
        return parsed
    }

    // MARK: - Subcomponent Auto-Heal Parser

    /// Extracts an unsigned subcomponent path reported by `codesign`.
    /// Scans from the LAST `In subcomponent:` line and enforces absolute path + strict bundle containment + zero symlinks.
    static func extractUnsignedSubcomponentPath(
        from output: String,
        bundleRoot: URL? = nil,
        immutableCanonicalRoot: String? = nil
    ) -> String? {
        let lower = output.lowercased()
        guard lower.contains("in subcomponent:") &&
              (lower.contains("not signed at all") || lower.contains("invalid") || lower.contains("unsealed")) else {
            return nil
        }
        for line in output.components(separatedBy: "\n").reversed() {
            let trimmed = line.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            if trimmed.hasPrefix("In subcomponent:") {
                let rawPath = String(trimmed.dropFirst("In subcomponent:".count)).trimmingCharacters(in: .whitespaces)
                guard !rawPath.isEmpty, ShellHelper.isAbsolutePOSIXPath(rawPath) else { continue }
                if let immutableCanonicalRoot {
                    guard !hasAnySymlinkComponent(atPath: immutableCanonicalRoot),
                          ShellHelper.realPath(ofPath: immutableCanonicalRoot) == immutableCanonicalRoot,
                          !hasAnySymlinkComponent(atPath: rawPath),
                          isSafeSubpath(rawPath, inside: URL(fileURLWithPath: immutableCanonicalRoot), allowEqual: false, requireCanonicalRoot: true),
                          let canonical = ShellHelper.realPath(ofPath: rawPath),
                          ShellHelper.pathIsInside(canonical, root: immutableCanonicalRoot, allowEqual: false),
                          !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonical)) else {
                        return nil
                    }
                    return canonical
                }
                if let bundleRoot {
                    guard isSafeSubpath(rawPath, inside: bundleRoot, allowEqual: false),
                          let canonical = ShellHelper.realPath(ofPath: rawPath),
                          !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonical)) else {
                        return nil
                    }
                    return canonical
                }
                return rawPath
            }
        }
        return nil
    }

    // MARK: - Rosetta 2 Installation (Apple Silicon)

    /// Installs Apple Rosetta 2 via `/usr/sbin/softwareupdate --install-rosetta --agree-to-license`.
    /// Callers MUST obtain explicit user confirmation of the Rosetta 2 SLA before invoking.
    static func installRosetta2() async -> ProcessOutput {
        await ShellHelper.run(
            executable: "/usr/sbin/softwareupdate",
            arguments: ["--install-rosetta", "--agree-to-license"],
            timeoutSeconds: 300.0
        )
    }
}
