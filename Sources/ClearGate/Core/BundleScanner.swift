import Foundation

/// Single-pass bundle/directory scanner performing inline safety validation, nested bottom-up Mach-O & sub-bundle
/// discovery, and executable (`chmod +x`) target discovery without redundant directory traversals or needless
/// `open(2)` calls on static non-binary assets.
enum BundleScanner {
    struct ScanResult {
        let safetyViolation: BundleSafetyValidator.Violation?
        let nestedSignableItems: [URL]
        let executableTargets: [URL]
    }

    private static let skippedSigningDirNames: Set<String> = ["_CodeSignature", ".git", ".svn", ".hg"]

    /// Directories that commonly house Mach-O executables or libraries (stored lowercase for case-insensitive APFS).
    private static let codeDirectoryNamesLower: Set<String> = [
        "macos", "helpers", "frameworks", "libraries", "plugins", "xpcservices",
        "bin", "sbin", "lib", "libexec", ".dylibs", "sharedsupport"
    ]

    /// Conservative static asset extensions that are never probed with `open(2)` for Mach-O magic
    /// when non-executable (`(st_mode & 0o111) == 0`) and outside known code directories.
    private static let nonBinaryAssetExtensions: Set<String> = [
        // Images & vector graphics
        "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "ico", "icns", "svg", "heic", "avif",
        // Apple UI / resource archives & localization
        "car", "nib", "storyboardc", "mom", "momd", "strings", "stringsdict", "xcstrings", "lproj", "plist",
        // Web & text data
        "html", "htm", "css", "scss", "sass", "less", "js", "mjs", "cjs", "ts", "tsx", "jsx", "map",
        "json", "xml", "yaml", "yml", "toml", "ini", "cfg", "conf", "txt", "md", "rst", "csv", "tsv", "rtf",
        // Fonts
        "ttf", "otf", "woff", "woff2", "eot",
        // Media
        "mp3", "mp4", "m4a", "m4v", "wav", "aac", "ogg", "flac", "webm", "mov", "avi", "mkv", "pdf",
        // Archives & databases
        "zip", "gz", "tgz", "tar", "bz2", "xz", "7z", "asar", "pak", "db", "sqlite", "sqlite3",
        // Source & bytecode / compiler metadata
        "h", "hpp", "hh", "c", "cc", "cpp", "cxx", "m", "mm", "swift", "py", "pyc", "pyo", "rb",
        "java", "class", "jar", "go", "rs", "php", "sh", "zsh", "bash", "fish", "lua", "pl", "pm", "sql",
        "modulemap", "swiftmodule", "swiftdoc", "swiftinterface", "swiftsourceinfo", "tbd", "podspec",
        // Documents
        "doc", "docx", "xls", "xlsx", "ppt", "pptx"
    ]

    /// Fast predicate deciding whether a regular file should be opened to read its 4/8-byte Mach-O header.
    /// Always returns `true` for executable files, extensionless files, files inside code directories,
    /// and unknown extensions — skipping `open(2)` only for tiny (<4B) or clearly non-executable static assets.
    static func shouldProbeMachOMagic(url: URL, fileMode: mode_t, fileSize: off_t) -> Bool {
        guard fileSize >= 4 else { return false }
        if (fileMode & 0o111) != 0 {
            return true
        }
        let ext = url.pathExtension.lowercased()
        if ext.isEmpty {
            return true
        }
        if ext == "class" {
            return false
        }
        let parentNameLower = url.deletingLastPathComponent().lastPathComponent.lowercased()
        if codeDirectoryNamesLower.contains(parentNameLower) {
            return true
        }
        return !nonBinaryAssetExtensions.contains(ext)
    }

    static func isShebangScript(at url: URL) -> Bool {
        guard let data = ShellHelper.readRegularFileData(
            at: url,
            maxBytes: 2,
            enforceMaxFileSize: false,
            followSymlinks: false
        ), data.count == 2 else {
            return false
        }
        return data[0] == 0x23 && data[1] == 0x21 // "#!"
    }

    /// Performs a single `lstat(2)` traversal over `rootURL` combining:
    /// - Optional bundle safety checks (special files, unsafe/structural symlinks, unsafe `Info*.plist`, unreadable dirs)
    /// - Optional bottom-up nested signable Mach-O & sub-bundle discovery
    /// - Optional executable (`chmod +x`) target discovery
    static func scan(
        rootURL: URL,
        immutableCanonicalRoot: String? = nil,
        checkSafety: Bool = true,
        checkSymlinks: Bool = true,
        checkPlists: Bool = true,
        discoverNestedSignables: Bool = true,
        discoverExecutables: Bool = true
    ) -> ScanResult {
        let fm = FileManager.default

        if checkSafety {
            var rootStat = stat()
            if lstat(rootURL.path, &rootStat) != 0 {
                let err = errno
                let violation: BundleSafetyValidator.Violation = (err == EACCES || err == EPERM)
                    ? .unreadableDirectory(rootURL.path)
                    : .unsafeSymlink(rootURL.path)
                return ScanResult(safetyViolation: violation, nestedSignableItems: [], executableTargets: [])
            } else {
                let rootKind = rootStat.st_mode & S_IFMT
                if rootKind == S_IFLNK {
                    return ScanResult(safetyViolation: .unsafeSymlink(rootURL.path), nestedSignableItems: [], executableTargets: [])
                }
                if rootKind != S_IFREG && rootKind != S_IFDIR {
                    return ScanResult(safetyViolation: .specialFile(rootURL.path), nestedSignableItems: [], executableTargets: [])
                }
            }
        }

        if ShellHelper.isSymbolicLink(at: rootURL) {
            return ScanResult(safetyViolation: checkSafety ? .unsafeSymlink(rootURL.path) : nil, nestedSignableItems: [], executableTargets: [])
        }
        if ShellHelper.isProtectedSystemPath(rootURL) {
            return ScanResult(safetyViolation: checkSafety ? .unsafeSymlink(rootURL.path) : nil, nestedSignableItems: [], executableTargets: [])
        }
        guard let canonicalRoot = ShellHelper.realPath(of: rootURL) else {
            let err = errno
            let violation: BundleSafetyValidator.Violation? = checkSafety
                ? ((err == EACCES || err == EPERM) ? .unreadableDirectory(rootURL.path) : .unsafeSymlink(rootURL.path))
                : nil
            return ScanResult(safetyViolation: violation, nestedSignableItems: [], executableTargets: [])
        }
        if ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonicalRoot)) {
            return ScanResult(safetyViolation: checkSafety ? .unsafeSymlink(rootURL.path) : nil, nestedSignableItems: [], executableTargets: [])
        }

        let effectiveContainment: String
        if let immutableCanonicalRoot {
            guard !BundleSafetyValidator.hasAnySymlinkComponent(atPath: immutableCanonicalRoot),
                  ShellHelper.realPath(ofPath: immutableCanonicalRoot) == immutableCanonicalRoot,
                  !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: immutableCanonicalRoot)),
                  ShellHelper.pathIsInside(canonicalRoot, root: immutableCanonicalRoot, allowEqual: true) else {
                return ScanResult(safetyViolation: checkSafety ? .unsafeSymlink(rootURL.path) : nil, nestedSignableItems: [], executableTargets: [])
            }
            effectiveContainment = immutableCanonicalRoot
        } else {
            effectiveContainment = canonicalRoot
        }

        let anchorRoot = canonicalRoot
        let anchorURL = URL(fileURLWithPath: anchorRoot)
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: anchorRoot, isDirectory: &isDir) else {
            return ScanResult(
                safetyViolation: checkSafety ? .unsafeSymlink(anchorRoot) : nil,
                nestedSignableItems: [],
                executableTargets: []
            )
        }

        // Single regular file target (e.g. Mach-O binary or script)
        if !isDir.boolValue {
            var execs: [URL] = []
            if discoverExecutables,
               (ShellHelper.isMachOFile(at: anchorURL, followSymlinks: false) || isShebangScript(at: anchorURL)),
               BundleSafetyValidator.isSafeSubpath(anchorRoot, inside: anchorURL, allowEqual: true, requireCanonicalRoot: true),
               !BundleSafetyValidator.hasAnySymlinkComponent(atPath: anchorRoot) {
                execs.append(anchorURL)
            }
            return ScanResult(safetyViolation: nil, nestedSignableItems: [], executableTargets: execs)
        }

        if checkSafety && Darwin.access(anchorRoot, R_OK | X_OK) != 0 {
            return ScanResult(safetyViolation: .unreadableDirectory(anchorRoot), nestedSignableItems: [], executableTargets: [])
        }

        var firstUnreadablePath: String?
        guard let enumerator = fm.enumerator(
            at: anchorURL,
            includingPropertiesForKeys: nil,
            options: [],
            errorHandler: { url, _ in
                if firstUnreadablePath == nil {
                    firstUnreadablePath = url.path
                }
                return true
            }
        ) else {
            return ScanResult(
                safetyViolation: checkSafety ? .unreadableDirectory(anchorRoot) : nil,
                nestedSignableItems: [],
                executableTargets: []
            )
        }

        var bundleMainExecutables = Set<String>()
        var nestedBundles: [URL] = []
        var nestedBinaries: [URL] = []
        var execTargets: [URL] = []
        var seenExecPaths = Set<String>()

        func appendExecIfSafe(_ url: URL, allowEqual: Bool = false) {
            let candidatePath = ShellHelper.normalizeTrailingSlash(url.path)
            let candidateURL = URL(fileURLWithPath: candidatePath)
            guard fm.fileExists(atPath: candidatePath),
                  !ShellHelper.isSymbolicLink(at: candidateURL),
                  BundleSafetyValidator.isSafeSubpath(candidatePath, inside: anchorURL, allowEqual: allowEqual, requireCanonicalRoot: true),
                  let canonical = ShellHelper.realPath(ofPath: candidatePath),
                  ShellHelper.pathIsInside(canonical, root: anchorRoot, allowEqual: allowEqual),
                  !BundleSafetyValidator.hasAnySymlinkComponent(atPath: canonical),
                  !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonical)),
                  seenExecPaths.insert(canonical).inserted else {
                return
            }
            execTargets.append(URL(fileURLWithPath: canonical))
        }

        func recordBundleExec(_ path: String) {
            let url = URL(fileURLWithPath: path)
            bundleMainExecutables.insert(url.standardizedFileURL.path)
            bundleMainExecutables.insert(url.resolvingSymlinksInPath().standardizedFileURL.path)
        }

        func recordFrameworkVersions(for frameworkURL: URL) {
            let fwName = frameworkURL.deletingPathExtension().lastPathComponent
            recordBundleExec(frameworkURL.appendingPathComponent(fwName).path)
            if let topExec = mainExecutablePath(forBundle: frameworkURL, immutableCanonicalRoot: anchorRoot) {
                recordBundleExec(topExec)
            }

            let versionsDir = frameworkURL.appendingPathComponent("Versions")
            guard !ShellHelper.isSymbolicLink(at: versionsDir),
                  BundleSafetyValidator.isSafeSubpath(versionsDir.path, inside: anchorURL, allowEqual: false, requireCanonicalRoot: true) else {
                return
            }

            let currentLink = versionsDir.appendingPathComponent("Current")
            let currentResolvedPath: String? = {
                guard let resolved = ShellHelper.realPath(of: currentLink),
                      BundleSafetyValidator.isSafeSubpath(resolved, inside: versionsDir, allowEqual: false, requireCanonicalRoot: true) else {
                    return nil
                }
                return resolved
            }()

            guard let versions = try? fm.contentsOfDirectory(
                at: versionsDir,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            ) else {
                return
            }

            for ver in versions {
                guard let vals = try? ver.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
                      vals.isDirectory == true,
                      vals.isSymbolicLink != true,
                      BundleSafetyValidator.isSafeSubpath(ver.path, inside: anchorURL, allowEqual: false, requireCanonicalRoot: true) else {
                    continue
                }
                let verPath = ShellHelper.realPath(of: ver) ?? ver.path
                if let verExec = mainExecutablePath(forBundle: ver, immutableCanonicalRoot: anchorRoot) {
                    recordBundleExec(verExec)
                }
                recordBundleExec(ver.appendingPathComponent(fwName).path)

                if let currentResolvedPath, verPath != currentResolvedPath {
                    nestedBundles.append(ver)
                }
            }
        }

        if discoverNestedSignables || discoverExecutables {
            if let rootExec = mainExecutablePath(forBundle: anchorURL, immutableCanonicalRoot: anchorRoot) {
                if discoverNestedSignables { recordBundleExec(rootExec) }
                if discoverExecutables { appendExecIfSafe(URL(fileURLWithPath: rootExec)) }
            }
            if discoverNestedSignables && anchorURL.pathExtension.lowercased() == "framework" {
                recordFrameworkVersions(for: anchorURL)
            }
        }

        // Track skipped-for-signing directory prefixes (e.g. `_CodeSignature`, `.git`) so safety checks
        // STILL walk every node inside them while Mach-O/exec discovery ignores them.
        var skippedSigningPrefixes: [String] = []

        func isInsideSkippedSigningDir(_ path: String) -> Bool {
            if skippedSigningPrefixes.isEmpty { return false }
            for prefix in skippedSigningPrefixes {
                if ShellHelper.pathIsInside(path, root: prefix, allowEqual: true) {
                    return true
                }
            }
            return false
        }

        for case let itemURL as URL in enumerator {
            if Task.isCancelled {
                return ScanResult(
                    safetyViolation: checkSafety ? .unreadableDirectory(anchorRoot) : nil,
                    nestedSignableItems: [],
                    executableTargets: []
                )
            }

            let name = itemURL.lastPathComponent
            if name == ".DS_Store" && !checkSafety { continue }

            var st = stat()
            if lstat(itemURL.path, &st) != 0 {
                let err = errno
                if checkSafety && err == ELOOP {
                    return ScanResult(safetyViolation: .unsafeSymlink(itemURL.path), nestedSignableItems: [], executableTargets: [])
                }
                if checkSafety && (err == EACCES || err == EPERM || err == ENAMETOOLONG) && firstUnreadablePath == nil {
                    firstUnreadablePath = itemURL.path
                }
                continue
            }
            let kind = st.st_mode & S_IFMT

            if kind == S_IFLNK {
                enumerator.skipDescendants()
                if checkSafety && checkSymlinks && !BundleSafetyValidator.isBundleSymlinkSafe(itemURL, inside: effectiveContainment) {
                    return ScanResult(safetyViolation: .unsafeSymlink(itemURL.path), nestedSignableItems: [], executableTargets: [])
                }
                continue
            }

            if kind == S_IFDIR {
                if checkSafety && Darwin.access(itemURL.path, R_OK | X_OK) != 0 && firstUnreadablePath == nil {
                    firstUnreadablePath = itemURL.path
                }
                if skippedSigningDirNames.contains(name) {
                    if checkSafety {
                        skippedSigningPrefixes.append(ShellHelper.normalizeTrailingSlash(itemURL.path))
                    } else {
                        enumerator.skipDescendants()
                    }
                    continue
                }
                if discoverNestedSignables && !isInsideSkippedSigningDir(itemURL.path) {
                    let ext = itemURL.pathExtension.lowercased()
                    if TargetFileKind.nestedBundleExtensions.contains(ext) {
                        nestedBundles.append(itemURL)
                        if let execPath = mainExecutablePath(forBundle: itemURL, immutableCanonicalRoot: anchorRoot) {
                            recordBundleExec(execPath)
                        }
                        if ext == "framework" {
                            recordFrameworkVersions(for: itemURL)
                        }
                    }
                }
                continue
            }

            if kind != S_IFREG {
                if checkSafety {
                    return ScanResult(safetyViolation: .specialFile(itemURL.path), nestedSignableItems: [], executableTargets: [])
                }
                continue
            }

            // Regular file (`S_IFREG`)
            if checkSafety && checkPlists {
                if let plistViolation = BundleSafetyValidator.validateRegularFilePlistIfNeeded(
                    at: itemURL,
                    statInfo: st,
                    effectiveContainment: effectiveContainment,
                    firstUnreadablePath: &firstUnreadablePath
                ) {
                    return ScanResult(safetyViolation: plistViolation, nestedSignableItems: [], executableTargets: [])
                }
            }

            if name == ".DS_Store" || isInsideSkippedSigningDir(itemURL.path) {
                continue
            }

            let ext = itemURL.pathExtension.lowercased()
            let parentNameLower = itemURL.deletingLastPathComponent().lastPathComponent.lowercased()
            let wantsExecCheck = discoverExecutables && (parentNameLower == "macos" || parentNameLower == "helpers")
            let isExplicitLibExt = (ext == "dylib" || ext == "so")

            var probedMachO: Bool?
            func checkMachO() -> Bool {
                if let cached = probedMachO { return cached }
                let result = ShellHelper.isMachOFile(at: itemURL, followSymlinks: false)
                probedMachO = result
                return result
            }

            if discoverNestedSignables {
                if isExplicitLibExt {
                    nestedBinaries.append(itemURL)
                } else if shouldProbeMachOMagic(url: itemURL, fileMode: st.st_mode, fileSize: st.st_size) && checkMachO() {
                    nestedBinaries.append(itemURL)
                }
            }

            if wantsExecCheck {
                if checkMachO() || isShebangScript(at: itemURL) {
                    appendExecIfSafe(itemURL)
                }
            }
        }

        let finalViolation: BundleSafetyValidator.Violation? = (checkSafety && firstUnreadablePath != nil)
            ? .unreadableDirectory(firstUnreadablePath!)
            : nil

        guard discoverNestedSignables else {
            return ScanResult(safetyViolation: finalViolation, nestedSignableItems: [], executableTargets: execTargets)
        }

        let filteredBinaries = nestedBinaries.filter { item in
            let stdPath = item.standardizedFileURL.path
            let realPath = item.resolvingSymlinksInPath().standardizedFileURL.path
            return !bundleMainExecutables.contains(stdPath) && !bundleMainExecutables.contains(realPath)
        }

        struct SortEntry {
            let url: URL
            let depth: Int
            let isBundle: Bool
        }

        var seenPaths = Set<String>()
        var entries: [SortEntry] = []
        for b in filteredBinaries {
            guard BundleSafetyValidator.isSafeSubpath(b.path, inside: anchorURL, allowEqual: false, requireCanonicalRoot: true),
                  let canonical = ShellHelper.realPath(of: b),
                  ShellHelper.pathIsInside(canonical, root: anchorRoot, allowEqual: false),
                  !BundleSafetyValidator.hasAnySymlinkComponent(atPath: canonical),
                  !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonical)) else { continue }
            if seenPaths.insert(canonical).inserted {
                let cURL = URL(fileURLWithPath: canonical)
                entries.append(SortEntry(url: cURL, depth: cURL.pathComponents.count, isBundle: false))
            }
        }
        for d in nestedBundles {
            guard BundleSafetyValidator.isSafeSubpath(d.path, inside: anchorURL, allowEqual: false, requireCanonicalRoot: true),
                  let canonical = ShellHelper.realPath(of: d),
                  ShellHelper.pathIsInside(canonical, root: anchorRoot, allowEqual: false),
                  !BundleSafetyValidator.hasAnySymlinkComponent(atPath: canonical),
                  !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonical)) else { continue }
            if seenPaths.insert(canonical).inserted {
                let cURL = URL(fileURLWithPath: canonical)
                entries.append(SortEntry(url: cURL, depth: cURL.pathComponents.count, isBundle: true))
            }
        }

        // Deepest paths first; at equal depth, standalone Mach-O binaries before bundles
        entries.sort { lhs, rhs in
            if lhs.depth != rhs.depth {
                return lhs.depth > rhs.depth
            }
            if lhs.isBundle != rhs.isBundle {
                return !lhs.isBundle
            }
            return lhs.url.path < rhs.url.path
        }

        return ScanResult(
            safetyViolation: finalViolation,
            nestedSignableItems: entries.map(\.url),
            executableTargets: execTargets
        )
    }

    /// Discovers nested signable Mach-O files and sub-bundles inside `rootURL`, sorted deepest-first.
    static func discoverNestedSignableItems(in rootURL: URL, immutableCanonicalRoot: String? = nil) -> [URL] {
        scan(
            rootURL: rootURL,
            immutableCanonicalRoot: immutableCanonicalRoot,
            checkSafety: false,
            checkSymlinks: false,
            checkPlists: false,
            discoverNestedSignables: true,
            discoverExecutables: false
        ).nestedSignableItems
    }

    /// Discovers verified, non-symlink Mach-O binaries and shebang scripts strictly contained in `rootURL`
    /// that should have `+x` permission.
    static func discoverExecutablesToChmod(in rootURL: URL, immutableCanonicalRoot: String? = nil) -> [URL] {
        scan(
            rootURL: rootURL,
            immutableCanonicalRoot: immutableCanonicalRoot,
            checkSafety: false,
            checkSymlinks: false,
            checkPlists: false,
            discoverNestedSignables: false,
            discoverExecutables: true
        ).executableTargets
    }

    /// Resolves the main executable inside `bundleURL`, treating `immutableCanonicalRoot` (when supplied) as the
    /// immutable outer containment boundary rather than replacing `bundleURL` itself.
    static func mainExecutablePath(forBundle bundleURL: URL, immutableCanonicalRoot: String? = nil) -> String? {
        guard let bundleReal = ShellHelper.realPath(of: bundleURL),
              !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: bundleReal)) else {
            return nil
        }
        let containmentRoot = immutableCanonicalRoot ?? bundleReal
        let containmentURL = URL(fileURLWithPath: containmentRoot)
        let enforceCanonical = (immutableCanonicalRoot != nil)
        guard !ShellHelper.isProtectedSystemPath(containmentURL) else {
            return nil
        }
        if enforceCanonical {
            guard !BundleSafetyValidator.hasAnySymlinkComponent(atPath: containmentRoot),
                  ShellHelper.realPath(ofPath: containmentRoot) == containmentRoot,
                  !BundleSafetyValidator.hasAnySymlinkComponent(atPath: bundleURL.path),
                  BundleSafetyValidator.isSafeSubpath(bundleURL.path, inside: containmentURL, allowEqual: true, requireCanonicalRoot: true) else {
                return nil
            }
        }
        guard ShellHelper.pathIsInside(bundleReal, root: containmentRoot, allowEqual: true) else {
            return nil
        }

        let bundleAnchorURL = URL(fileURLWithPath: bundleReal)
        let contentsDir = bundleAnchorURL.appendingPathComponent("Contents")
        let macOSDir = contentsDir.appendingPathComponent("MacOS")
        let resourcesDir = bundleAnchorURL.appendingPathComponent("Resources")
        var candidates: [(plist: URL, execBase: URL)] = []
        for plistName in BundleSafetyValidator.canonicalInfoPlistNames {
            candidates.append((contentsDir.appendingPathComponent(plistName), macOSDir))
        }
        for plistName in BundleSafetyValidator.canonicalInfoPlistNames {
            candidates.append((resourcesDir.appendingPathComponent(plistName), bundleAnchorURL))
        }
        for plistName in BundleSafetyValidator.canonicalInfoPlistNames {
            candidates.append((bundleAnchorURL.appendingPathComponent(plistName), bundleAnchorURL))
        }

        // Safely resolve versioned `.framework/Versions/Current` FIRST (ahead of `Contents/Info*.plist`)
        let versionsDir = bundleAnchorURL.appendingPathComponent("Versions")
        if !ShellHelper.isSymbolicLink(at: versionsDir),
           BundleSafetyValidator.isSafeSubpath(versionsDir.path, inside: bundleAnchorURL, allowEqual: false, requireCanonicalRoot: true) {
            let currentLink = versionsDir.appendingPathComponent("Current")
            if let resolvedCurrent = ShellHelper.realPath(of: currentLink),
               BundleSafetyValidator.isSafeSubpath(resolvedCurrent, inside: versionsDir, allowEqual: false, requireCanonicalRoot: true) {
                let verURL = URL(fileURLWithPath: resolvedCurrent)
                let verRes = verURL.appendingPathComponent("Resources")
                let verCandidates = BundleSafetyValidator.canonicalInfoPlistNames.map {
                    (plist: verRes.appendingPathComponent($0), execBase: verURL)
                }
                candidates.insert(contentsOf: verCandidates, at: 0)
            }
        }

        for candidate in candidates {
            guard BundleSafetyValidator.isSafeSubpath(candidate.plist.path, inside: bundleAnchorURL, allowEqual: false, requireCanonicalRoot: true),
                  BundleSafetyValidator.isSafeSubpath(candidate.plist.path, inside: containmentURL, allowEqual: false, requireCanonicalRoot: enforceCanonical),
                  let data = ShellHelper.readRegularFileData(
                    at: candidate.plist,
                    maxBytes: BundleSafetyValidator.maxPlistBytes,
                    enforceMaxFileSize: true,
                    followSymlinks: false
                  ),
                  let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let rawName = BundleSafetyValidator.preferredDeclaredExecutableName(from: dict) else {
                continue
            }
            let trimmedName = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedName.isEmpty,
                  !ShellHelper.containsPOSIXSlashOrNul(rawName),
                  trimmedName != ".",
                  trimmedName != ".." else {
                continue
            }
            let execURL = candidate.execBase.appendingPathComponent(rawName)
            guard ShellHelper.isRegularFile(at: execURL, followSymlinks: false),
                  BundleSafetyValidator.isSafeSubpath(execURL.path, inside: bundleAnchorURL, allowEqual: false, requireCanonicalRoot: true),
                  BundleSafetyValidator.isSafeSubpath(execURL.path, inside: containmentURL, allowEqual: false, requireCanonicalRoot: enforceCanonical),
                  let canonical = ShellHelper.realPath(of: execURL),
                  ShellHelper.pathIsInside(canonical, root: bundleReal, allowEqual: false),
                  ShellHelper.pathIsInside(canonical, root: containmentRoot, allowEqual: false),
                  !BundleSafetyValidator.hasAnySymlinkComponent(atPath: canonical),
                  !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonical)) else {
                continue
            }
            return canonical
        }
        return nil
    }
}
