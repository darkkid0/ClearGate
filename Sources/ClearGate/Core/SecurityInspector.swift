import Foundation

enum SecurityInspector {
    /// Performs a comprehensive, non-destructive security & signature inspection of any local file/bundle.
    static func inspect(url: URL) async -> TargetInspection {
        let standardized = url.standardizedFileURL
        let path = standardized.path
        let fm = FileManager.default

        guard fm.fileExists(atPath: path) else {
            let missingIssue = DiagnosisIssue(
                severity: .critical,
                title: L("inspect.issue_missing_title"),
                detail: L("inspect.issue_missing_detail"),
                recommendedAction: nil
            )
            return TargetInspection(
                url: standardized,
                name: standardized.lastPathComponent,
                path: path,
                fileKind: .other,
                bundleIdentifier: nil,
                version: nil,
                architectures: [],
                quarantine: nil,
                hasProvenance: false,
                extendedAttributes: [],
                signatureHealth: .notApplicable,
                signingAuthorities: [],
                teamID: nil,
                codeIdentifier: nil,
                isHardenedRuntime: false,
                gatekeeperSummary: L("inspect.gk_not_evaluated"),
                gatekeeperAccepted: nil,
                entitlementsXML: nil,
                entitlementKeys: [],
                executablePath: nil,
                executableTargets: [],
                isExecutableBitSet: nil,
                isImmutableLocked: false,
                nestedSignableCount: 0,
                isWritable: true,
                issues: [missingIssue],
                inspectedAt: Date()
            )
        }

        let fileKind = classify(url: standardized)
        let bundleInfo = readBundleMetadata(at: standardized)
        let name = bundleInfo.displayName ?? standardized.lastPathComponent
        let executablePath = resolveMainExecutablePath(at: standardized, fileKind: fileKind, infoExecutable: bundleInfo.executableName)
        let isExecBitSet: Bool? = executablePath.map { ShellHelper.hasExecutableBit(at: URL(fileURLWithPath: $0)) }
        let isImmutable = ShellHelper.isImmutableLocked(at: standardized)
        let isWritable = fm.isWritableFile(atPath: path)
        let isReadOnlyVolume = ShellHelper.isOnReadOnlyVolume(at: standardized)

        let supportsSigning = fileKind.supportsCodeSigning
        let isBundle = (fileKind == .appBundle || fileKind == .framework || fileKind == .plugin)
        let isProtectedRoot = ShellHelper.isProtectedSystemPath(standardized)

        // Check declared executable hazards BEFORE walking the tree so crafted bundles fail fast.
        let declaredExecHazard = supportsSigning && isBundle && !isProtectedRoot
            && !Task.isCancelled
            && hasUnsafeDeclaredExecutable(at: standardized, fileKind: fileKind, infoExecutable: bundleInfo.executableName)

        // Single-pass bundle scan replaces 3 separate full directory traversals (safety + nested signables + chmod targets).
        let singlePassScan: BundleScanner.ScanResult = {
            guard !Task.isCancelled, !isProtectedRoot, fileKind != .directory, !declaredExecHazard else {
                return BundleScanner.ScanResult(safetyViolation: nil, nestedSignableItems: [], executableTargets: [])
            }
            let checkSafety = supportsSigning && isBundle
            return BundleScanner.scan(
                rootURL: standardized,
                checkSafety: checkSafety,
                checkSymlinks: checkSafety,
                checkPlists: checkSafety,
                discoverNestedSignables: supportsSigning,
                discoverExecutables: true
            )
        }()

        // Skip codesign/spctl/lipo probes ONLY when a bundle has a real safety hazard (unsafe/FIFO/symlink/traversal
        // CFBundleExecutable, nested FIFO/device/socket, or escaping/structural symlink). Legitimate resource-only
        // bundles whose declared CFBundleExecutable simply does not exist on disk (ENOENT) remain inspectable.
        let hasBundleHazard: Bool = {
            guard supportsSigning && isBundle && !isProtectedRoot else { return false }
            if Task.isCancelled || declaredExecHazard { return true }
            if singlePassScan.safetyViolation != nil { return true }
            return Task.isCancelled
        }()
        let safeToProbeCodeSign = supportsSigning && !hasBundleHazard
        let inspectionTimeout: Double = 20.0

        // Read extended attributes natively via Darwin listxattr/getxattr (XATTR_NOFOLLOW, never calls open(2),
        // immune to FIFO / blocking `/dev/tty.*` hangs).
        var xattrs = ShellHelper.listExtendedAttributes(at: standardized)
        let rootQuarantineRaw = ShellHelper.getExtendedAttribute(named: "com.apple.quarantine", at: standardized)
        let execQuarantineRaw: String? = {
            guard let execPath = executablePath, execPath != path else { return nil }
            return ShellHelper.getExtendedAttribute(named: "com.apple.quarantine", at: URL(fileURLWithPath: execPath))
        }()

        // Run CLI inspection probes concurrently with bounded timeout so crafted targets can never wedge inspection slots.
        async let codesignDetailTask: ProcessOutput = safeToProbeCodeSign
            ? ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["-dvvv", "--", path], timeoutSeconds: inspectionTimeout)
            : ProcessOutput(stdout: "", stderr: "", exitCode: 0, durationMs: 0)
        async let codesignVerifyTask: ProcessOutput = safeToProbeCodeSign
            ? ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["--verify", "--deep", "--strict", "--verbose=2", "--", path], timeoutSeconds: inspectionTimeout)
            : ProcessOutput(stdout: "", stderr: "", exitCode: 0, durationMs: 0)
        async let entitlementsTask: ProcessOutput = safeToProbeCodeSign
            ? ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["-d", "--entitlements", "-", "--xml", "--", path], timeoutSeconds: inspectionTimeout)
            : ProcessOutput(stdout: "", stderr: "", exitCode: 0, durationMs: 0)
        async let gatekeeperTask: ProcessOutput = (safeToProbeCodeSign || fileKind == .diskImage || fileKind == .installerPackage)
            ? assessGatekeeper(path: path, kind: fileKind, timeoutSeconds: inspectionTimeout)
            : ProcessOutput(stdout: "", stderr: "", exitCode: 0, durationMs: 0)
        async let archTask: [String] = safeToProbeCodeSign
            ? detectArchitectures(executablePath: executablePath ?? path, kind: fileKind, timeoutSeconds: inspectionTimeout)
            : []

        let codesignDetailOut = await codesignDetailTask
        let codesignVerifyOut = await codesignVerifyTask
        let entitlementsOut = await entitlementsTask
        let gatekeeperOut = await gatekeeperTask
        let architectures = await archTask
        let nestedCount = singlePassScan.nestedSignableItems.count
        let executableTargets = singlePassScan.executableTargets

        let rootQuarantine: QuarantineInfo? = {
            guard let raw = rootQuarantineRaw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
                return nil
            }
            return QuarantineInfo.parse(raw: raw)
        }()
        let execQuarantine: QuarantineInfo? = {
            guard let raw = execQuarantineRaw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
                return nil
            }
            return QuarantineInfo.parse(raw: raw)
        }()
        let quarantineInfo = rootQuarantine ?? execQuarantine
        if quarantineInfo != nil && !xattrs.contains("com.apple.quarantine") {
            xattrs.append("com.apple.quarantine")
        }

        let hasProvenance = xattrs.contains("com.apple.provenance")

        // Parse codesign details (codesign prints details to stderr)
        let detailText = codesignDetailOut.stderr + "\n" + codesignDetailOut.stdout
        let parsedSig = safeToProbeCodeSign
            ? parseCodesignDetails(
                detailOutput: codesignDetailOut,
                detailText: detailText,
                verifyOutput: codesignVerifyOut,
                kind: fileKind
            )
            : ParsedSignature(health: .notApplicable, authorities: [], teamID: nil, identifier: nil, isHardenedRuntime: false)

        // Parse entitlements XML
        let rawEnt = safeToProbeCodeSign ? extractPlistXML(from: entitlementsOut.stdout) : nil
        let entKeys = parseEntitlementKeys(xml: rawEnt)

        // Parse Gatekeeper
        let gkText = gatekeeperOut.combined
        let gkAccepted: Bool? = (safeToProbeCodeSign || fileKind == .diskImage || fileKind == .installerPackage)
            ? gatekeeperOut.succeeded
            : nil

        // Detect Apple Silicon missing Rosetta 2 for x86_64-only targets
        let requiresRosetta2Missing = supportsSigning && ShellHelper.needsRosetta2(architectures: architectures)

        // Build actionable diagnosis
        let issues = diagnose(
            fileKind: fileKind,
            quarantine: quarantineInfo,
            hasProvenance: hasProvenance,
            signatureHealth: parsedSig.health,
            isExecutableBitSet: isExecBitSet,
            isImmutableLocked: isImmutable,
            isOnReadOnlyVolume: isReadOnlyVolume,
            requiresRosetta2Missing: requiresRosetta2Missing,
            gatekeeperAccepted: gkAccepted,
            gatekeeperSummary: gkText
        )

        return TargetInspection(
            url: standardized,
            name: name,
            path: path,
            fileKind: fileKind,
            bundleIdentifier: bundleInfo.bundleID ?? parsedSig.identifier,
            version: bundleInfo.version,
            architectures: architectures,
            quarantine: quarantineInfo,
            hasProvenance: hasProvenance,
            extendedAttributes: xattrs,
            signatureHealth: parsedSig.health,
            signingAuthorities: parsedSig.authorities,
            teamID: parsedSig.teamID,
            codeIdentifier: parsedSig.identifier,
            isHardenedRuntime: parsedSig.isHardenedRuntime,
            gatekeeperSummary: gkText.isEmpty ? (gkAccepted == true ? L("inspect.gk_passed") : L("inspect.gk_not_evaluated")) : gkText,
            gatekeeperAccepted: gkAccepted,
            entitlementsXML: rawEnt,
            entitlementKeys: entKeys,
            executablePath: executablePath,
            executableTargets: executableTargets,
            isExecutableBitSet: isExecBitSet,
            isImmutableLocked: isImmutable,
            nestedSignableCount: nestedCount,
            isWritable: isWritable,
            isOnReadOnlyVolume: isReadOnlyVolume,
            requiresRosetta2Missing: requiresRosetta2Missing,
            issues: issues,
            inspectedAt: Date()
        )
    }

    static func classify(url: URL) -> TargetFileKind {
        let fm = FileManager.default
        let isSymlink = ShellHelper.isSymbolicLink(at: url)
        var isDir: ObjCBool = false
        let exists = fm.fileExists(atPath: url.path, isDirectory: &isDir)
        guard exists else { return .other }

        let ext = url.pathExtension.lowercased()

        if isDir.boolValue {
            // Never classify a symlink masquerading as `.app`/`.framework`/plugin bundle as an executable bundle
            guard !isSymlink else { return .other }
            if ext == "app" {
                let contentsDir = url.appendingPathComponent("Contents")
                guard !ShellHelper.isSymbolicLink(at: contentsDir),
                      hasOnlySafeBundleInfoPlists(at: url, isFramework: false) else {
                    return .directory
                }
                let hasValidAppPlist = BundleSafetyValidator.canonicalInfoPlistNames.contains { name in
                    let p = contentsDir.appendingPathComponent(name)
                    var stPlist = stat()
                    return RepairEngine.isSafeSubpath(p.path, inside: url, allowEqual: false)
                        && ShellHelper.isRegularFile(at: p, followSymlinks: false)
                        && lstat(p.path, &stPlist) == 0
                        && stPlist.st_size <= Int64(4 * 1024 * 1024)
                }
                return hasValidAppPlist ? .appBundle : .directory
            }
            if ext == "framework" {
                return hasOnlySafeBundleInfoPlists(at: url, isFramework: true) ? .framework : .directory
            }
            if TargetFileKind.pluginExtensions.contains(ext) {
                return hasOnlySafeBundleInfoPlists(at: url, isFramework: false) ? .plugin : .directory
            }
            return .directory
        }

        // Must be a regular file (rejects FIFOs, infinite/blocking devices like `/dev/zero` or `/dev/urandom`, sockets,
        // and symlinks to them). Do NOT rely on subprocess timeouts alone: once a character device reaches `spctl`,
        // `syspolicyd` keeps hashing it forever in `scanFileData` even after the `spctl` client times out and exits.
        guard ShellHelper.isRegularFile(at: url, followSymlinks: true) else {
            return .other
        }

        switch ext {
        case "dmg":
            return .diskImage
        case "pkg", "mpkg":
            return .installerPackage
        case "dylib", "so":
            return .machOBinary
        default:
            if ShellHelper.isMachOFile(at: url, followSymlinks: true) {
                return .machOBinary
            }
            return .other
        }
    }

    /// Collects all `Info*.plist` candidates inside `dir` in CoreFoundation lookup precedence.
    /// Returns `false` if `dir` exists as a directory but is non-readable or non-searchable (`0111` / `0400` / `0000`).
    @discardableResult
    private static func collectInfoPlistCandidates(in dir: URL, into out: inout [URL]) -> Bool {
        var stDir = stat()
        if lstat(dir.path, &stDir) == 0 {
            if (stDir.st_mode & S_IFMT) == S_IFDIR {
                guard Darwin.access(dir.path, R_OK | X_OK) == 0 else {
                    return false
                }
            }
        } else if errno == EACCES || errno == EPERM {
            return false
        }
        for canonName in BundleSafetyValidator.canonicalInfoPlistNames {
            out.append(dir.appendingPathComponent(canonName))
        }
        if let items = try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: nil,
            options: []
        ) {
            for item in items where RepairEngine.isBundleInfoPlistFilename(item.lastPathComponent) {
                out.append(item)
            }
        }
        return true
    }

    /// Ensures no Info.plist / Info-macos.plist / Info-*.plist / Info~*.plist candidate inside a bundle is a FIFO, device, symlink, >4 MB, or escape
    /// that could hang CoreFoundation `CFBundle` inside `codesign`/`spctl`, while preserving legitimate macOS versioned
    /// `.framework` symlinks (`Resources -> Versions/Current/Resources`, `Versions/Current -> A`) strictly inside the bundle.
    private static func hasOnlySafeBundleInfoPlists(at url: URL, isFramework: Bool) -> Bool {
        var directCandidates: [URL] = []

        let contentsDir = url.appendingPathComponent("Contents")
        if ShellHelper.isSymbolicLink(at: contentsDir) ||
           ShellHelper.isSymbolicLink(at: contentsDir.appendingPathComponent("MacOS")) {
            return false
        }
        guard collectInfoPlistCandidates(in: contentsDir, into: &directCandidates),
              collectInfoPlistCandidates(in: url, into: &directCandidates) else {
            return false
        }

        let resourcesDir = url.appendingPathComponent("Resources")
        var stRes = stat()
        if lstat(resourcesDir.path, &stRes) == 0 {
            if (stRes.st_mode & S_IFMT) == S_IFLNK {
                guard isFramework,
                      let resolvedRes = ShellHelper.realPath(of: resourcesDir),
                      RepairEngine.isSafeSubpath(resolvedRes, inside: url, allowEqual: false) else {
                    return false
                }
                guard collectInfoPlistCandidates(in: URL(fileURLWithPath: resolvedRes), into: &directCandidates) else {
                    return false
                }
            } else {
                guard collectInfoPlistCandidates(in: resourcesDir, into: &directCandidates) else {
                    return false
                }
            }
        } else if errno == EACCES || errno == EPERM {
            return false
        }

        if isFramework {
            let versionsDir = url.appendingPathComponent("Versions")
            var stVer = stat()
            if lstat(versionsDir.path, &stVer) == 0 {
                if (stVer.st_mode & S_IFMT) == S_IFLNK {
                    return false
                }
                // Fail closed on execute-only (`0111`) or readable/non-searchable (`0400`) `Versions/` directories
                guard Darwin.access(versionsDir.path, R_OK | X_OK) == 0 else {
                    return false
                }
                let fm = FileManager.default
                guard let entries = try? fm.contentsOfDirectory(
                    at: versionsDir,
                    includingPropertiesForKeys: nil,
                    options: []
                ) else {
                    return false
                }
                for entry in entries {
                    var stEntry = stat()
                    if lstat(entry.path, &stEntry) != 0 {
                        if errno == EACCES || errno == EPERM {
                            return false
                        }
                        continue
                    }
                    let entryKind = stEntry.st_mode & S_IFMT
                    if entryKind == S_IFLNK {
                        guard let resolved = ShellHelper.realPath(of: entry),
                              RepairEngine.isSafeSubpath(resolved, inside: versionsDir, allowEqual: false) else {
                            return false
                        }
                        let verResources = URL(fileURLWithPath: resolved).appendingPathComponent("Resources")
                        if ShellHelper.isSymbolicLink(at: verResources) { return false }
                        guard collectInfoPlistCandidates(in: verResources, into: &directCandidates) else {
                            return false
                        }
                    } else if entryKind == S_IFDIR {
                        let verResources = entry.appendingPathComponent("Resources")
                        if ShellHelper.isSymbolicLink(at: verResources) { return false }
                        guard collectInfoPlistCandidates(in: verResources, into: &directCandidates) else {
                            return false
                        }
                    }
                }
            } else if errno == EACCES || errno == EPERM {
                return false
            }
        }

        let maxPlistBytes: Int64 = 4 * 1024 * 1024
        for plistURL in directCandidates {
            var st = stat()
            if lstat(plistURL.path, &st) == 0 {
                guard RepairEngine.isSafeSubpath(plistURL.path, inside: url, allowEqual: false),
                      ShellHelper.isRegularFile(at: plistURL, followSymlinks: false),
                      st.st_size <= maxPlistBytes else {
                    return false
                }
            }
        }
        return true
    }

    static func readDeclaredExecutableName(at url: URL) -> String? {
        readBundleMetadata(at: url).executableName
    }

    /// Returns `true` ONLY when a bundle has a concrete structural/executable/plist hazard:
    /// - Symlink at structural bundle paths (`Contents`, `Contents/MacOS`, `_CodeSignature`, `CodeResources`, `Info.plist`, `Info-macos.plist`, `Versions/<ver>/_CodeSignature{,/CodeResources}`)
    /// - Execute-only/unreadable `Versions/` directory or >4 MB / unreadable `Info*.plist`
    /// - Non-string or traversal (`/` / `.` / `..`) value on `CFBundleExecutable`, `NSExecutable`, or any `-platform`/`~device` qualified variant
    /// - An existing (`lstat == 0`) executable candidate matching any declared executable that is NOT a safe contained regular file.
    /// Returns `false` when executable keys are empty/absent or simply `ENOENT` (legitimate resource-only `.bundle`s).
    static func hasUnsafeDeclaredExecutable(at url: URL, fileKind: TargetFileKind, infoExecutable: String?) -> Bool {
        let structuralRelPaths = [
            "Contents",
            "Contents/MacOS",
            "Contents/_CodeSignature",
            "Contents/_CodeSignature/CodeResources",
            "Contents/Info.plist",
            "Contents/Info-macos.plist",
            "Contents/Info-macos~mac.plist",
            "Contents/Info~mac.plist",
            "_CodeSignature",
            "_CodeSignature/CodeResources",
            "Info.plist",
            "Info-macos.plist",
            "Info-macos~mac.plist",
            "Info~mac.plist"
        ]
        for rel in structuralRelPaths {
            if ShellHelper.isSymbolicLink(at: url.appendingPathComponent(rel)) {
                return true
            }
        }

        // Validate every candidate Info*.plist exists safely within the 4 MB cap (and fail closed on 0111/0400 dirs)
        let maxPlistBytes = 4 * 1024 * 1024
        var plistCandidates: [URL] = []
        guard collectInfoPlistCandidates(in: url.appendingPathComponent("Contents"), into: &plistCandidates),
              collectInfoPlistCandidates(in: url, into: &plistCandidates) else {
            return true
        }
        let resourcesDir = url.appendingPathComponent("Resources")
        var stRes = stat()
        if lstat(resourcesDir.path, &stRes) == 0 {
            if (stRes.st_mode & S_IFMT) == S_IFLNK {
                guard fileKind == .framework,
                      let resolvedRes = ShellHelper.realPath(of: resourcesDir),
                      RepairEngine.isSafeSubpath(resolvedRes, inside: url, allowEqual: false) else {
                    return true
                }
                guard collectInfoPlistCandidates(in: URL(fileURLWithPath: resolvedRes), into: &plistCandidates) else {
                    return true
                }
            } else {
                guard collectInfoPlistCandidates(in: resourcesDir, into: &plistCandidates) else {
                    return true
                }
            }
        } else if errno == EACCES || errno == EPERM {
            return true
        }
        var versionRoots: [URL] = []

        if fileKind == .framework {
            let versionsDir = url.appendingPathComponent("Versions")
            var stVer = stat()
            if lstat(versionsDir.path, &stVer) == 0 {
                if (stVer.st_mode & S_IFMT) == S_IFLNK {
                    return true
                }
                // Fail closed on execute-only (`0111`) or readable/non-searchable (`0400`) `Versions/` directories
                guard Darwin.access(versionsDir.path, R_OK | X_OK) == 0 else {
                    return true
                }
                guard let entries = try? FileManager.default.contentsOfDirectory(
                    at: versionsDir,
                    includingPropertiesForKeys: nil,
                    options: []
                ) else {
                    return true
                }
                for entry in entries {
                    var stEntry = stat()
                    if lstat(entry.path, &stEntry) != 0 {
                        if errno == EACCES || errno == EPERM {
                            return true
                        }
                        continue
                    }
                    let kind = stEntry.st_mode & S_IFMT
                    let verRoot: URL
                    if kind == S_IFLNK {
                        guard let resolved = ShellHelper.realPath(of: entry),
                              RepairEngine.isSafeSubpath(resolved, inside: versionsDir, allowEqual: false) else {
                            return true
                        }
                        verRoot = URL(fileURLWithPath: resolved)
                    } else if kind == S_IFDIR {
                        verRoot = entry
                    } else {
                        continue
                    }
                    if ShellHelper.isSymbolicLink(at: verRoot.appendingPathComponent("_CodeSignature")) ||
                       ShellHelper.isSymbolicLink(at: verRoot.appendingPathComponent("_CodeSignature/CodeResources")) {
                        return true
                    }
                    versionRoots.append(verRoot)
                    guard collectInfoPlistCandidates(in: verRoot.appendingPathComponent("Resources"), into: &plistCandidates) else {
                        return true
                    }
                }
            } else if errno == EACCES || errno == EPERM {
                return true
            }
        }

        var declaredNames: [String] = []
        if let raw = infoExecutable, !raw.isEmpty {
            declaredNames.append(raw)
        }

        var seenPlistPaths = Set<String>()
        for plistURL in plistCandidates {
            let pPath = plistURL.standardizedFileURL.path
            guard seenPlistPaths.insert(pPath).inserted else { continue }
            var st = stat()
            guard lstat(plistURL.path, &st) == 0 else { continue }
            if (st.st_mode & S_IFMT) != S_IFREG || st.st_size > Int64(maxPlistBytes) {
                return true
            }
            guard RepairEngine.isSafeSubpath(plistURL.path, inside: url, allowEqual: false),
                  let data = ShellHelper.readRegularFileData(
                    at: plistURL,
                    maxBytes: maxPlistBytes,
                    enforceMaxFileSize: true,
                    followSymlinks: false
                  ) else {
                return true
            }
            if let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
                let extracted = RepairEngine.extractAllExecutableValues(from: dict)
                if extracted.hasInvalidType {
                    return true
                }
                for rawExec in extracted.values where !rawExec.isEmpty {
                    declaredNames.append(rawExec)
                }
            }
        }

        for raw in Set(declaredNames) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || ShellHelper.containsPOSIXSlashOrNul(raw) || trimmed == "." || trimmed == ".." {
                return true
            }

            let strictCandidates: [URL] = [
                url.appendingPathComponent("Contents/MacOS").appendingPathComponent(raw)
            ]
            for candidate in strictCandidates {
                var st = stat()
                if lstat(candidate.path, &st) == 0 {
                    if !ShellHelper.isRegularFile(at: candidate, followSymlinks: false) ||
                       !RepairEngine.isSafeSubpath(candidate.path, inside: url, allowEqual: false) {
                        return true
                    }
                }
            }

            // Top-level `<bundle>/<exec>`: for .framework, an internal symlink to a regular file inside the framework is standard;
            // for .app/.plugin, a symlink/FIFO/device at `<bundle>/<exec>` is unsafe.
            let topCandidate = url.appendingPathComponent(raw)
            var stTop = stat()
            if lstat(topCandidate.path, &stTop) == 0 {
                if fileKind == .framework && (stTop.st_mode & S_IFMT) == S_IFLNK {
                    guard let resolved = ShellHelper.realPath(of: topCandidate),
                          RepairEngine.isSafeSubpath(resolved, inside: url, allowEqual: false),
                          ShellHelper.isRegularFile(at: URL(fileURLWithPath: resolved), followSymlinks: false) else {
                        return true
                    }
                } else if !ShellHelper.isRegularFile(at: topCandidate, followSymlinks: false) ||
                          !RepairEngine.isSafeSubpath(topCandidate.path, inside: url, allowEqual: false) {
                    return true
                }
            }

            for verRoot in versionRoots {
                let verExec = verRoot.appendingPathComponent(raw)
                var stExec = stat()
                if lstat(verExec.path, &stExec) == 0 {
                    if !ShellHelper.isRegularFile(at: verExec, followSymlinks: false) ||
                       !RepairEngine.isSafeSubpath(verExec.path, inside: url, allowEqual: false) {
                        return true
                    }
                }
            }
        }

        return false
    }

    private struct BundleMeta {
        let displayName: String?
        let bundleID: String?
        let version: String?
        let executableName: String?
    }

    private static func readBundleMetadata(at url: URL) -> BundleMeta {
        guard !ShellHelper.isSymbolicLink(at: url) else {
            return BundleMeta(displayName: nil, bundleID: nil, version: nil, executableName: nil)
        }

        let contentsDir = url.appendingPathComponent("Contents")
        let resourcesDir = url.appendingPathComponent("Resources")
        var infoCandidates: [URL] = []
        for plistName in BundleSafetyValidator.canonicalInfoPlistNames {
            infoCandidates.append(contentsDir.appendingPathComponent(plistName))
        }
        for plistName in BundleSafetyValidator.canonicalInfoPlistNames {
            infoCandidates.append(resourcesDir.appendingPathComponent(plistName))
        }
        for plistName in BundleSafetyValidator.canonicalInfoPlistNames {
            infoCandidates.append(url.appendingPathComponent(plistName))
        }

        // Safely resolve versioned `.framework/Versions/Current` FIRST (ahead of `Contents/Info*.plist`)
        // so a decoy `Contents/Info.plist` cannot shadow `Versions/Current/Resources/Info*.plist`.
        let versionsDir = url.appendingPathComponent("Versions")
        if !ShellHelper.isSymbolicLink(at: versionsDir),
           RepairEngine.isSafeSubpath(versionsDir.path, inside: url, allowEqual: false) {
            let currentLink = versionsDir.appendingPathComponent("Current")
            if let resolvedCurrent = ShellHelper.realPath(of: currentLink),
               RepairEngine.isSafeSubpath(resolvedCurrent, inside: versionsDir, allowEqual: false) {
                let verRes = URL(fileURLWithPath: resolvedCurrent).appendingPathComponent("Resources")
                let verPlists = BundleSafetyValidator.canonicalInfoPlistNames.map { verRes.appendingPathComponent($0) }
                infoCandidates.insert(contentsOf: verPlists, at: 0)
            }
        }

        let maxPlistBytes = 4 * 1024 * 1024 // 4 MB cap prevents OOM / sparse-file DoS
        for plistURL in infoCandidates {
            guard RepairEngine.isSafeSubpath(plistURL.path, inside: url, allowEqual: false),
                  let data = ShellHelper.readRegularFileData(
                    at: plistURL,
                    maxBytes: maxPlistBytes,
                    enforceMaxFileSize: true,
                    followSymlinks: false
                  ),
                  let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
                continue
            }
            let displayName = (dict["CFBundleDisplayName"] as? String) ?? (dict["CFBundleName"] as? String)
            let bundleID = dict["CFBundleIdentifier"] as? String
            let shortVer = dict["CFBundleShortVersionString"] as? String
            let buildVer = dict["CFBundleVersion"] as? String
            let version: String?
            if let shortVer, let buildVer, shortVer != buildVer {
                version = "\(shortVer) (\(buildVer))"
            } else {
                version = shortVer ?? buildVer
            }
            let execName = RepairEngine.preferredDeclaredExecutableName(from: dict)
            return BundleMeta(displayName: displayName, bundleID: bundleID, version: version, executableName: execName)
        }
        return BundleMeta(displayName: nil, bundleID: nil, version: nil, executableName: nil)
    }

    static func resolveMainExecutablePath(at url: URL, fileKind: TargetFileKind, infoExecutable: String?) -> String? {
        let fm = FileManager.default
        let safeExecName: String? = {
            guard let raw = infoExecutable, !raw.isEmpty else {
                return nil
            }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  !ShellHelper.containsPOSIXSlashOrNul(raw),
                  trimmed != ".",
                  trimmed != ".." else {
                return nil
            }
            return raw
        }()

        let contentsDir = url.appendingPathComponent("Contents")
        var isContentsDir: ObjCBool = false
        let hasContentsLayout = !ShellHelper.isSymbolicLink(at: contentsDir)
            && fm.fileExists(atPath: contentsDir.path, isDirectory: &isContentsDir)
            && isContentsDir.boolValue

        switch fileKind {
        case .appBundle, .plugin:
            if infoExecutable != nil {
                guard let execName = safeExecName else {
                    return nil
                }
                // Match exact bundle layout with zero cross-layout fallback (prevents root decoy bypassing Contents/MacOS FIFO)
                let candidate = hasContentsLayout
                    ? url.appendingPathComponent("Contents/MacOS").appendingPathComponent(execName)
                    : url.appendingPathComponent(execName)
                if ShellHelper.isRegularFile(at: candidate, followSymlinks: false),
                   RepairEngine.isSafeSubpath(candidate.path, inside: url, allowEqual: false) {
                    return candidate.standardizedFileURL.path
                }
                return nil
            }
            let macOSDir = url.appendingPathComponent("Contents/MacOS")
            if !ShellHelper.isSymbolicLink(at: macOSDir),
               RepairEngine.isSafeSubpath(macOSDir.path, inside: url, allowEqual: false),
               let items = try? fm.contentsOfDirectory(
                at: macOSDir,
                includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            ) {
                let regularFiles = items.filter { item in
                    guard let vals = try? item.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else {
                        return false
                    }
                    return vals.isRegularFile == true
                        && vals.isSymbolicLink != true
                        && RepairEngine.isSafeSubpath(item.path, inside: url, allowEqual: false)
                }.sorted { $0.lastPathComponent < $1.lastPathComponent }

                if let macho = regularFiles.first(where: { ShellHelper.isMachOFile(at: $0) }) {
                    return macho.path
                }
                if let script = regularFiles.first(where: { RepairEngine.isShebangScript(at: $0) }) {
                    return script.path
                }
                return regularFiles.first?.path
            }
            return nil

        case .framework:
            let baseName = url.deletingPathExtension().lastPathComponent
            // When Info.plist explicitly declares CFBundleExecutable, never fall back to baseName
            let candidateNames: [String] = infoExecutable != nil
                ? (safeExecName.map { [$0] } ?? [])
                : [baseName]
            let versionsDir = url.appendingPathComponent("Versions")
            var isVersionsDir: ObjCBool = false
            let hasVersionsDir = !ShellHelper.isSymbolicLink(at: versionsDir)
                && fm.fileExists(atPath: versionsDir.path, isDirectory: &isVersionsDir)
                && isVersionsDir.boolValue
            let currentVersionReal: URL? = {
                guard hasVersionsDir,
                      RepairEngine.isSafeSubpath(versionsDir.path, inside: url, allowEqual: false) else {
                    return nil
                }
                let currentLink = versionsDir.appendingPathComponent("Current")
                guard let resolved = ShellHelper.realPath(of: currentLink),
                      RepairEngine.isSafeSubpath(resolved, inside: versionsDir, allowEqual: false) else {
                    return nil
                }
                return URL(fileURLWithPath: resolved)
            }()

            for name in candidateNames {
                if let verRoot = currentVersionReal {
                    // Versioned framework: strictly check Versions/Current/<name> (no top-level decoy fallback)
                    let versioned = verRoot.appendingPathComponent(name)
                    if ShellHelper.isRegularFile(at: versioned, followSymlinks: false),
                       RepairEngine.isSafeSubpath(versioned.path, inside: url, allowEqual: false) {
                        return versioned.path
                    }
                    continue
                }
                if hasContentsLayout {
                    // Non-versioned Contents/-layout framework (e.g. GPUToolsPlatformSupport.framework)
                    let contentsExec = url.appendingPathComponent("Contents/MacOS").appendingPathComponent(name)
                    if ShellHelper.isRegularFile(at: contentsExec, followSymlinks: false),
                       RepairEngine.isSafeSubpath(contentsExec.path, inside: url, allowEqual: false) {
                        return contentsExec.standardizedFileURL.path
                    }
                    continue
                }
                let direct = url.appendingPathComponent(name)
                if fm.fileExists(atPath: direct.path),
                   let resolved = ShellHelper.realPath(of: direct),
                   ShellHelper.isRegularFile(at: URL(fileURLWithPath: resolved), followSymlinks: false),
                   RepairEngine.isSafeSubpath(resolved, inside: url, allowEqual: false) {
                    return resolved
                }
            }
            return nil

        case .machOBinary:
            return url.resolvingSymlinksInPath().standardizedFileURL.path

        default:
            return nil
        }
    }

    /// Evaluates Gatekeeper policy via `spctl`.
    /// - Important: Callers MUST pre-validate that `path` is a safe regular file or verified bundle before calling this.
    ///   `timeoutSeconds` only terminates the client `spctl` process; if an infinite device (e.g. `/dev/zero`) reaches
    ///   `spctl`, `syspolicyd` does not cancel its background `scanFileData` SHA-1 thread on XPC disconnect and will
    ///   leak a permanent 100% CPU worker until `syspolicyd` is restarted (`sudo killall -9 syspolicyd`).
    private static func assessGatekeeper(path: String, kind: TargetFileKind, timeoutSeconds: Double = 20.0) async -> ProcessOutput {
        switch kind {
        case .appBundle, .machOBinary, .plugin, .framework:
            return await ShellHelper.run(executable: "/usr/sbin/spctl", arguments: ["--assess", "--type", "execute", "--verbose=4", path], timeoutSeconds: timeoutSeconds)
        case .diskImage:
            return await ShellHelper.run(executable: "/usr/sbin/spctl", arguments: ["--assess", "--type", "open", "--context", "context:primary-signature", "--verbose=4", path], timeoutSeconds: timeoutSeconds)
        case .installerPackage:
            return await ShellHelper.run(executable: "/usr/sbin/spctl", arguments: ["--assess", "--type", "install", "--verbose=4", path], timeoutSeconds: timeoutSeconds)
        default:
            return ProcessOutput(stdout: "", stderr: "", exitCode: 0, durationMs: 0)
        }
    }

    private static func detectArchitectures(executablePath: String, kind: TargetFileKind, timeoutSeconds: Double = 20.0) async -> [String] {
        guard kind.supportsCodeSigning else { return [] }
        let lipo = await ShellHelper.run(executable: "/usr/bin/lipo", arguments: ["-archs", executablePath], timeoutSeconds: timeoutSeconds)
        if lipo.succeeded {
            return lipo.stdout
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .split(separator: " ")
                .map(String.init)
        }
        return []
    }

    private struct ParsedSignature {
        let health: SignatureHealth
        let authorities: [String]
        let teamID: String?
        let identifier: String?
        let isHardenedRuntime: Bool
    }

    private static func parseCodesignDetails(
        detailOutput: ProcessOutput,
        detailText: String,
        verifyOutput: ProcessOutput,
        kind: TargetFileKind
    ) -> ParsedSignature {
        guard kind.supportsCodeSigning else {
            return ParsedSignature(health: .notApplicable, authorities: [], teamID: nil, identifier: nil, isHardenedRuntime: false)
        }

        if detailText.contains("code object is not signed at all") {
            return ParsedSignature(health: .unsigned, authorities: [], teamID: nil, identifier: nil, isHardenedRuntime: false)
        }

        var authorities: [String] = []
        var teamID: String?
        var identifier: String?
        var isAdHoc = false
        var isHardenedRuntime = false

        for line in detailText.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("Authority=") {
                authorities.append(String(trimmed.dropFirst("Authority=".count)))
            } else if trimmed.hasPrefix("TeamIdentifier=") {
                let val = String(trimmed.dropFirst("TeamIdentifier=".count))
                if val != "not set" && !val.isEmpty { teamID = val }
            } else if trimmed.hasPrefix("Identifier=") {
                identifier = String(trimmed.dropFirst("Identifier=".count))
            } else if trimmed.hasPrefix("Signature=adhoc") {
                isAdHoc = true
            } else if trimmed.hasPrefix("CodeDirectory") && trimmed.contains("runtime") {
                isHardenedRuntime = true
            }
        }

        if !verifyOutput.succeeded {
            let reason = verifyOutput.combined.isEmpty ? L("inspect.verify_failed_fallback") : verifyOutput.combined
            return ParsedSignature(
                health: .invalid(reason: reason),
                authorities: authorities,
                teamID: teamID,
                identifier: identifier,
                isHardenedRuntime: isHardenedRuntime
            )
        }

        if isAdHoc || authorities.isEmpty {
            return ParsedSignature(
                health: .validAdHoc,
                authorities: authorities,
                teamID: teamID,
                identifier: identifier,
                isHardenedRuntime: isHardenedRuntime
            )
        }

        return ParsedSignature(
            health: .validDeveloper(authority: authorities.first ?? L("inspect.signed_fallback")),
            authorities: authorities,
            teamID: teamID,
            identifier: identifier,
            isHardenedRuntime: isHardenedRuntime
        )
    }

    static func extractPlistXML(from raw: String) -> String? {
        guard let start = raw.range(of: "<?xml") ?? raw.range(of: "<plist") else {
            return nil
        }
        let xml = String(raw[start.lowerBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
        return xml.isEmpty ? nil : xml
    }

    static func parseEntitlementKeys(xml: String?) -> [String] {
        guard let xml,
              let data = xml.data(using: .utf8),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return []
        }
        return dict.keys.sorted()
    }

    private static func diagnose(
        fileKind: TargetFileKind,
        quarantine: QuarantineInfo?,
        hasProvenance: Bool,
        signatureHealth: SignatureHealth,
        isExecutableBitSet: Bool?,
        isImmutableLocked: Bool,
        isOnReadOnlyVolume: Bool,
        requiresRosetta2Missing: Bool,
        gatekeeperAccepted: Bool?,
        gatekeeperSummary: String
    ) -> [DiagnosisIssue] {
        var issues: [DiagnosisIssue] = []

        if isOnReadOnlyVolume {
            issues.append(DiagnosisIssue(
                severity: .warning,
                title: L("inspect.issue_readonly_title"),
                detail: L("inspect.issue_readonly_detail"),
                recommendedAction: nil
            ))
        }

        if isImmutableLocked {
            issues.append(DiagnosisIssue(
                severity: .warning,
                title: L("inspect.issue_locked_title"),
                detail: L("inspect.issue_locked_detail"),
                recommendedAction: .smartRepair
            ))
        }

        if let q = quarantine {
            var source = L("inspect.issue_quarantine_base")
            if let agent = q.agentName {
                if let date = q.formattedDate {
                    source += L("inspect.issue_quarantine_source_date", agent, date)
                } else {
                    source += L("inspect.issue_quarantine_source", agent)
                }
            }
            issues.append(DiagnosisIssue(
                severity: .warning,
                title: L("inspect.issue_quarantine_title"),
                detail: L("inspect.issue_quarantine_detail", source),
                recommendedAction: (signatureHealth == .unsigned || isInvalid(signatureHealth) || isExecutableBitSet == false)
                    ? .smartRepair
                    : .unquarantine
            ))
        }

        if isExecutableBitSet == false {
            issues.append(DiagnosisIssue(
                severity: .critical,
                title: L("inspect.issue_no_exec_title"),
                detail: L("inspect.issue_no_exec_detail"),
                recommendedAction: .smartRepair
            ))
        }

        switch signatureHealth {
        case .invalid(let reason):
            issues.append(DiagnosisIssue(
                severity: .critical,
                title: L("inspect.issue_sig_invalid_title"),
                detail: L("inspect.issue_sig_invalid_detail", reason),
                recommendedAction: .smartRepair
            ))
        case .unsigned:
            issues.append(DiagnosisIssue(
                severity: .warning,
                title: L("inspect.issue_sig_unsigned_title"),
                detail: L("inspect.issue_sig_unsigned_detail"),
                recommendedAction: .smartRepair
            ))
        case .validAdHoc, .validDeveloper, .notApplicable:
            break
        }

        if gatekeeperAccepted == false && quarantine != nil && issues.allSatisfy({ $0.severity != .critical }) {
            issues.append(DiagnosisIssue(
                severity: .warning,
                title: L("inspect.issue_gk_rejected_title"),
                detail: gatekeeperSummary,
                recommendedAction: .smartRepair
            ))
        }

        if requiresRosetta2Missing {
            issues.append(DiagnosisIssue(
                severity: .warning,
                title: L("inspect.issue_rosetta_title"),
                detail: L("inspect.issue_rosetta_detail"),
                recommendedAction: nil
            ))
        }

        if hasProvenance {
            issues.append(DiagnosisIssue(
                severity: .ok,
                title: L("inspect.issue_provenance_title"),
                detail: L("inspect.issue_provenance_detail"),
                recommendedAction: nil
            ))
        }

        if issues.isEmpty {
            issues.append(DiagnosisIssue(
                severity: .ok,
                title: L("inspect.issue_ok_title"),
                detail: fileKind.supportsCodeSigning
                    ? L("inspect.issue_ok_detail_app")
                    : L("inspect.issue_ok_detail_file"),
                recommendedAction: nil
            ))
        }

        return issues
    }

    private static func isInvalid(_ health: SignatureHealth) -> Bool {
        if case .invalid = health { return true }
        return false
    }
}
