import Foundation

/// Path containment, symbolic-link, special-file, SUID/SGID, and `Info*.plist` safety validation
/// for macOS bundles and repair targets.
enum BundleSafetyValidator {
    enum Violation: Equatable {
        case specialFile(String)
        case unsafeSymlink(String)
        case unsafePlist(String)
        case unreadableDirectory(String)
    }

    // Stored Unicode case-folded to defeat case-insensitive APFS ASCII & Unicode-folding bypasses (U+017F `ſ`, U+FB05 `ﬅ`, U+FB06 `ﬆ`, etc.)
    static let structuralBundleSymlinkNamesFolded: Set<String> = [
        "contents", "macos", "_codesignature", "coderesources",
        "info.plist", "info-macos.plist", "info-macos~mac.plist", "info~mac.plist", "versions"
    ]

    static let structuralBundleCanonicalNames: [String] = [
        "Contents", "MacOS", "_CodeSignature", "CodeResources",
        "Info.plist", "Info-macos.plist", "Info-macos~mac.plist", "Info~mac.plist", "Versions"
    ]

    /// Canonical macOS Info.plist variants ordered in CoreFoundation lookup precedence.
    static let canonicalInfoPlistNames: [String] = [
        "Info-macos~mac.plist", "Info-macos.plist", "Info~mac.plist", "Info.plist"
    ]

    static let maxPlistBytes: Int = 4 * 1024 * 1024

    // MARK: - Path Containment & Symlink Checks

    /// Verifies `candidatePath` is an absolute path strictly contained inside `rootURL`
    /// with zero `.`/`..` traversal segments and zero symlinks at `candidatePath` or any intermediate component below `rootURL`.
    /// When `requireCanonicalRoot` is `true`, also enforces zero ancestor symlinks on `rootURL` and `candidatePath` up to `/`.
    /// Uses raw UTF-8 byte `0x2F` (`/`) helpers so combining marks (`/\u{0301}`) can never fuse with `/` to bypass validation.
    static func isSafeSubpath(
        _ candidatePath: String,
        inside rootURL: URL,
        allowEqual: Bool = false,
        requireCanonicalRoot: Bool = false
    ) -> Bool {
        guard ShellHelper.isAbsolutePOSIXPath(candidatePath) else { return false }

        // Reject lexical traversal segments upfront using raw UTF-8 byte `0x2F` splitting (prevents `../\u{0301}evil` bypass)
        let rawSegments = ShellHelper.splitPOSIXPath(candidatePath)
        if rawSegments.contains(".") || rawSegments.contains("..") {
            return false
        }

        // Check leaf directly on raw unresolved path
        if ShellHelper.isSymbolicLink(at: URL(fileURLWithPath: candidatePath)) {
            return false
        }

        guard let rootReal = ShellHelper.realPath(of: rootURL) else { return false }
        let rawRoot = ShellHelper.normalizeTrailingSlash(rootURL.path)
        let rootStd = ShellHelper.normalizeTrailingSlash(rootURL.standardizedFileURL.path)
        let normRootReal = ShellHelper.normalizeTrailingSlash(rootReal)
        let normCandidate = ShellHelper.normalizeTrailingSlash(candidatePath)

        if requireCanonicalRoot {
            guard !hasAnySymlinkComponent(atPath: rawRoot),
                  normRootReal == rawRoot,
                  !hasAnySymlinkComponent(atPath: normCandidate) else {
                return false
            }
        }

        // Determine unresolved relative path below either canonical `rootReal` or raw/standardized `rootURL`
        let relativeUnresolved: String?
        if normCandidate == normRootReal || normCandidate == rawRoot || normCandidate == rootStd {
            guard allowEqual else { return false }
            relativeUnresolved = ""
        } else if let rel = ShellHelper.relativePOSIXSubpath(of: normCandidate, inside: normRootReal) {
            relativeUnresolved = rel
        } else if let rel = ShellHelper.relativePOSIXSubpath(of: normCandidate, inside: rawRoot) {
            relativeUnresolved = rel
        } else if let rel = ShellHelper.relativePOSIXSubpath(of: normCandidate, inside: rootStd) {
            relativeUnresolved = rel
        } else {
            return false
        }

        guard let relativeUnresolved else { return false }

        // Walk EVERY UNRESOLVED relative component from `rootReal` down to leaf, rejecting any intermediate symlink
        var cursorPath = normRootReal
        for comp in ShellHelper.splitPOSIXPath(relativeUnresolved) {
            cursorPath = (cursorPath == "/" ? "" : cursorPath) + "/" + comp
            var st = stat()
            if lstat(cursorPath, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK {
                return false
            }
        }

        // Final canonical POSIX realpath containment check at raw UTF-8 byte level
        guard let candidateReal = ShellHelper.realPath(ofPath: candidatePath) else { return false }
        return ShellHelper.pathIsInside(candidateReal, root: normRootReal, allowEqual: allowEqual)
    }

    /// Walks every path component from leaf up to `/` using `lstat(2)` without following symlinks,
    /// returning `true` if the target OR ANY ancestor directory is a symbolic link (mirrors root `__cg_has_symlink`).
    /// Scans raw UTF-8 `0x2F` (`/`) separators so combining marks (`/\u{0301}`) can never skip an ancestor symlink.
    static func hasAnySymlinkComponent(atPath rawPath: String) -> Bool {
        guard !rawPath.isEmpty else { return true }
        var current = ShellHelper.normalizeTrailingSlash(rawPath)
        while !current.isEmpty && current != "/" {
            var st = stat()
            if lstat(current, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK {
                return true
            }
            guard let parent = ShellHelper.parentPOSIXPath(of: current), parent != current else { break }
            current = parent
        }
        return false
    }

    // MARK: - Info.plist Name & Executable Key Helpers

    /// Returns `true` for `Info.plist`, `Info-macos.plist`, and any platform/device-qualified `Info-*.plist` / `Info~*.plist`
    /// using Unicode case folding (catches `Info.pliſt`, `Info.pliﬅ`, `Info.pliﬆ`, `Info-macoſ.pliﬆ`, etc.).
    static func isBundleInfoPlistFilename(_ name: String) -> Bool {
        let folded = name.folding(options: .caseInsensitive, locale: nil)
        if folded == "info.plist" { return true }
        return (folded.hasPrefix("info-") || folded.hasPrefix("info~")) && folded.hasSuffix(".plist")
    }

    static func isExecutableKeyName(_ key: String) -> Bool {
        key == "CFBundleExecutable"
            || key == "NSExecutable"
            || key.hasPrefix("CFBundleExecutable-")
            || key.hasPrefix("CFBundleExecutable~")
            || key.hasPrefix("NSExecutable-")
            || key.hasPrefix("NSExecutable~")
    }

    /// Extracts ALL CoreFoundation executable key values (`CFBundleExecutable`, `NSExecutable`, and any `-platform`/`~device`
    /// qualified variants) verbatim without trimming whitespace (matching CoreFoundation `CFBundle`),
    /// flagging `hasInvalidType = true` if any such key has a non-string value.
    static func extractAllExecutableValues(from dict: [String: Any]) -> (values: [String], hasInvalidType: Bool) {
        var values: [String] = []
        var hasInvalidType = false
        for (key, val) in dict where isExecutableKeyName(key) {
            if let s = val as? String {
                values.append(s)
            } else {
                hasInvalidType = true
            }
        }
        return (values, hasInvalidType)
    }

    /// Selects the highest-precedence macOS executable key matching CoreFoundation (`CFBundleExecutable-macos~mac` ->
    /// `CFBundleExecutable-macos` -> `CFBundleExecutable~mac` -> `CFBundleExecutable` -> `NSExecutable*`).
    static func preferredDeclaredExecutableName(from dict: [String: Any]) -> String? {
        let priorityKeys = [
            "CFBundleExecutable-macos~mac",
            "CFBundleExecutable-macos",
            "CFBundleExecutable~mac",
            "CFBundleExecutable",
            "NSExecutable-macos~mac",
            "NSExecutable-macos",
            "NSExecutable~mac",
            "NSExecutable"
        ]
        for key in priorityKeys {
            if let raw = dict[key] as? String {
                return raw
            }
        }
        for key in dict.keys.sorted() where isExecutableKeyName(key) {
            if let raw = dict[key] as? String {
                return raw
            }
        }
        return nil
    }

    // MARK: - Bundle Entry & Tree Safety Validation

    private static func readLinkDestination(atPath path: String) -> String? {
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        let len = Darwin.readlink(path, &buf, buf.count - 1)
        guard len > 0, len < buf.count - 1 else { return nil }
        buf[len] = 0
        return String(cString: buf)
    }

    /// Verifies that a symlink inside a bundle is not at a structural path (`Contents`, `MacOS`, `_CodeSignature`,
    /// `CodeResources`, `Info.plist`, `Versions` — matched via both Unicode `.folding(options: .caseInsensitive, locale: nil)`
    /// AND the OS kernel `lstat(2)` oracle on the target volume) and stays strictly inside `canonicalRoot`
    /// (both for existing targets via POSIX `realpath` and for dangling symlinks via kernel-order intermediate-symlink resolution).
    static func isBundleSymlinkSafe(_ linkURL: URL, inside canonicalRoot: String) -> Bool {
        let foldedName = linkURL.lastPathComponent.folding(options: .caseInsensitive, locale: nil)
        if structuralBundleSymlinkNamesFolded.contains(foldedName) || isBundleInfoPlistFilename(linkURL.lastPathComponent) {
            return false
        }
        let parentDir = linkURL.deletingLastPathComponent()
        for canonName in structuralBundleCanonicalNames {
            var stCanon = stat()
            if lstat(parentDir.appendingPathComponent(canonName).path, &stCanon) == 0,
               (stCanon.st_mode & S_IFMT) == S_IFLNK {
                return false
            }
        }
        if let resolved = ShellHelper.realPath(of: linkURL) {
            return ShellHelper.pathIsInside(resolved, root: canonicalRoot, allowEqual: true)
        }
        // Dangling symlink: enforce MONOTONIC containment inside `canonicalRoot` at EVERY step
        // (rejects external excursions such as `/private/tmp/hop/../../../<bundle>/x` or `../../../../tmp/hop/...`).
        guard let rawTarget = readLinkDestination(atPath: linkURL.path),
              !rawTarget.isEmpty,
              !rawTarget.utf8.contains(0x00) else {
            return false
        }
        let normRoot = ShellHelper.normalizeTrailingSlash(canonicalRoot)
        var acc: String
        let walkSegments: [String]

        if ShellHelper.isAbsolutePOSIXPath(rawTarget) {
            guard let relSuffix = ShellHelper.relativePOSIXSubpath(of: rawTarget, inside: normRoot) else {
                return false
            }
            acc = normRoot
            walkSegments = ShellHelper.splitPOSIXPath(relSuffix)
        } else {
            let parentPath = ShellHelper.normalizeTrailingSlash(parentDir.path)
            guard ShellHelper.pathIsInside(parentPath, root: normRoot, allowEqual: true) else {
                return false
            }
            acc = parentPath
            walkSegments = ShellHelper.splitPOSIXPath(rawTarget)
        }

        for seg in walkSegments {
            if seg == "." { continue }
            if seg == ".." {
                guard let parent = ShellHelper.parentPOSIXPath(of: acc) else {
                    return false
                }
                acc = parent
                guard ShellHelper.pathIsInside(acc, root: normRoot, allowEqual: true) else {
                    return false
                }
                continue
            }
            acc = (acc == "/" ? "" : acc) + "/" + seg
            var st = stat()
            if lstat(acc, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK {
                guard let resolvedMid = ShellHelper.realPath(ofPath: acc) else {
                    return false
                }
                acc = ShellHelper.normalizeTrailingSlash(resolvedMid)
                guard ShellHelper.pathIsInside(acc, root: normRoot, allowEqual: true) else {
                    return false
                }
            }
        }
        return ShellHelper.pathIsInside(acc, root: normRoot, allowEqual: true)
    }

    /// Validates a single regular file entry if it matches `Info*.plist` (via Unicode folding OR kernel inode match).
    /// Returns a violation (`.unsafePlist`, `.unsafeSymlink`, `.specialFile`) immediately on hazard,
    /// or sets `firstUnreadablePath` if the plist cannot be read due to permissions.
    static func validateRegularFilePlistIfNeeded(
        at itemURL: URL,
        statInfo st: stat,
        effectiveContainment: String,
        firstUnreadablePath: inout String?
    ) -> Violation? {
        let parentDir = itemURL.deletingLastPathComponent()
        let isInfoPlist: Bool = {
            if isBundleInfoPlistFilename(itemURL.lastPathComponent) {
                return true
            }
            for canonPlist in canonicalInfoPlistNames {
                var stCanon = stat()
                if lstat(parentDir.appendingPathComponent(canonPlist).path, &stCanon) == 0,
                   stCanon.st_dev == st.st_dev,
                   stCanon.st_ino == st.st_ino {
                    return true
                }
            }
            return false
        }()

        guard isInfoPlist else { return nil }
        if st.st_size > Int64(maxPlistBytes) {
            return .unsafePlist(itemURL.path)
        }
        guard let data = ShellHelper.readRegularFileData(
            at: itemURL,
            maxBytes: maxPlistBytes,
            enforceMaxFileSize: true,
            followSymlinks: false
        ) else {
            if Darwin.access(itemURL.path, R_OK) != 0 {
                if firstUnreadablePath == nil {
                    firstUnreadablePath = itemURL.path
                }
                return nil
            }
            return .unsafePlist(itemURL.path)
        }
        if let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
            let extracted = extractAllExecutableValues(from: dict)
            if extracted.hasInvalidType {
                return .unsafePlist(itemURL.path)
            }
            for rawExec in extracted.values where !rawExec.isEmpty {
                let trimmedExec = rawExec.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmedExec.isEmpty || ShellHelper.containsPOSIXSlashOrNul(rawExec) || trimmedExec == "." || trimmedExec == ".." {
                    return .unsafePlist(itemURL.path)
                }
                // Verify sibling declared executable verbatim (untrimmed) is not a symlink/FIFO/device/directory
                let parentFolded = parentDir.lastPathComponent.folding(options: .caseInsensitive, locale: nil)
                let siblingExec: URL
                let allowTopFrameworkSymlink: Bool
                if parentFolded == "contents" {
                    siblingExec = parentDir.appendingPathComponent("MacOS").appendingPathComponent(rawExec)
                    allowTopFrameworkSymlink = false
                } else if parentFolded == "resources" {
                    siblingExec = parentDir.deletingLastPathComponent().appendingPathComponent(rawExec)
                    allowTopFrameworkSymlink = false
                } else {
                    siblingExec = parentDir.appendingPathComponent(rawExec)
                    allowTopFrameworkSymlink = parentDir.pathExtension.folding(options: .caseInsensitive, locale: nil) == "framework"
                }
                var stExec = stat()
                if lstat(siblingExec.path, &stExec) == 0 {
                    let execKind = stExec.st_mode & S_IFMT
                    if execKind == S_IFLNK {
                        if !allowTopFrameworkSymlink || !isBundleSymlinkSafe(siblingExec, inside: effectiveContainment) {
                            return .unsafeSymlink(siblingExec.path)
                        }
                    } else if execKind != S_IFREG {
                        return .specialFile(siblingExec.path)
                    }
                }
            }
        }
        return nil
    }

    /// Single non-opening `lstat(2)` walk checking a bundle/directory for:
    /// - Special files (FIFO/device/socket)
    /// - Unsafe nested symlinks (Unicode/APFS-folded structural names or escaping/dangling-escape targets)
    /// - Unsafe `Info.plist` files across the entire tree (Unicode/kernel-folded, >4 MB cap, unreadable, traversal `CFBundleExecutable`, or non-regular sibling executable)
    /// - Execute-only (`0111`) or unreadable (`0000`) directories that could conceal hazards from unprivileged scans.
    static func firstBundleSafetyViolation(
        in rootURL: URL,
        containmentRoot: String? = nil,
        checkSymlinks: Bool = true,
        checkPlists: Bool = true
    ) -> Violation? {
        var rootStat = stat()
        if lstat(rootURL.path, &rootStat) != 0 {
            let err = errno
            if err == EACCES || err == EPERM {
                return .unreadableDirectory(rootURL.path)
            }
            return .unsafeSymlink(rootURL.path)
        }
        let rootKind = rootStat.st_mode & S_IFMT
        if rootKind == S_IFLNK {
            return .unsafeSymlink(rootURL.path)
        }
        if rootKind != S_IFREG && rootKind != S_IFDIR {
            return .specialFile(rootURL.path)
        }
        guard rootKind == S_IFDIR else { return nil }

        guard let canonicalRoot = ShellHelper.realPath(of: rootURL) else {
            let err = errno
            return (err == EACCES || err == EPERM)
                ? .unreadableDirectory(rootURL.path)
                : .unsafeSymlink(rootURL.path)
        }
        if let containmentRoot {
            guard ShellHelper.pathIsInside(canonicalRoot, root: containmentRoot, allowEqual: true) else {
                return .unsafeSymlink(rootURL.path)
            }
        }
        if ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonicalRoot)) {
            return .unsafeSymlink(rootURL.path)
        }
        if Darwin.access(canonicalRoot, R_OK | X_OK) != 0 {
            return .unreadableDirectory(canonicalRoot)
        }
        let effectiveContainment = containmentRoot ?? canonicalRoot
        let canonicalRootURL = URL(fileURLWithPath: canonicalRoot)
        let fm = FileManager.default
        var firstUnreadablePath: String?
        guard let enumerator = fm.enumerator(
            at: canonicalRootURL,
            includingPropertiesForKeys: nil,
            options: [],
            errorHandler: { url, _ in
                if firstUnreadablePath == nil {
                    firstUnreadablePath = url.path
                }
                return true
            }
        ) else {
            return .unreadableDirectory(canonicalRoot)
        }

        for case let itemURL as URL in enumerator {
            if Task.isCancelled { return .unreadableDirectory(canonicalRoot) }
            var st = stat()
            if lstat(itemURL.path, &st) != 0 {
                let err = errno
                if err == ELOOP {
                    return .unsafeSymlink(itemURL.path)
                }
                if (err == EACCES || err == EPERM || err == ENAMETOOLONG) && firstUnreadablePath == nil {
                    firstUnreadablePath = itemURL.path
                }
                continue
            }
            let kind = st.st_mode & S_IFMT
            if kind == S_IFLNK {
                enumerator.skipDescendants()
                if checkSymlinks && !isBundleSymlinkSafe(itemURL, inside: effectiveContainment) {
                    return .unsafeSymlink(itemURL.path)
                }
                continue
            }
            if kind == S_IFDIR {
                if Darwin.access(itemURL.path, R_OK | X_OK) != 0 && firstUnreadablePath == nil {
                    firstUnreadablePath = itemURL.path
                }
                continue
            }
            if kind != S_IFREG {
                return .specialFile(itemURL.path)
            }
            if checkPlists,
               let plistViolation = validateRegularFilePlistIfNeeded(
                at: itemURL,
                statInfo: st,
                effectiveContainment: effectiveContainment,
                firstUnreadablePath: &firstUnreadablePath
               ) {
                return plistViolation
            }
        }
        if let unreadable = firstUnreadablePath {
            return .unreadableDirectory(unreadable)
        }
        return nil
    }

    /// Walks `rootURL` via non-opening `lstat(2)` without following symlinks and returns the first special file
    /// (FIFO, character/block device, socket) encountered, or `nil` if every non-symlink node is a regular file or directory.
    static func firstSpecialFile(in rootURL: URL) -> String? {
        if case .specialFile(let path) = firstBundleSafetyViolation(in: rootURL, checkSymlinks: false, checkPlists: false) {
            return path
        }
        return nil
    }

    /// Walks `rootURL` via non-opening `lstat(2)` without following symlinks and returns the first file/directory
    /// bearing `S_ISUID` (`04000`) or `S_ISGID` (`02000`) mode bits, or `nil` if none exist.
    /// Fails closed if `lstat` or `opendir` fails (e.g. `0400` non-searchable subdirectories).
    static func firstSetuidOrSetgidFile(in rootURL: URL) -> String? {
        let rootPath = ShellHelper.normalizeTrailingSlash(rootURL.path)
        var stRoot = stat()
        guard lstat(rootPath, &stRoot) == 0 else { return rootPath }
        let rootType = stRoot.st_mode & S_IFMT
        if rootType != S_IFLNK && (stRoot.st_mode & (S_ISUID | S_ISGID)) != 0 {
            return rootPath
        }
        guard rootType == S_IFDIR else { return nil }

        var stack: [String] = [rootPath]
        while let dirPath = stack.popLast() {
            guard let dir = opendir(dirPath) else { return dirPath }
            defer { closedir(dir) }
            while let entryPtr = readdir(dir) {
                let name = withUnsafePointer(to: &entryPtr.pointee.d_name) {
                    $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) {
                        String(cString: $0)
                    }
                }
                if name == "." || name == ".." { continue }
                let childPath = dirPath == "/" ? "/\(name)" : "\(dirPath)/\(name)"
                var st = stat()
                guard lstat(childPath, &st) == 0 else { return childPath }
                let childType = st.st_mode & S_IFMT
                if childType == S_IFLNK { continue }
                if (st.st_mode & (S_ISUID | S_ISGID)) != 0 {
                    return childPath
                }
                if childType == S_IFDIR {
                    stack.append(childPath)
                }
            }
        }
        return nil
    }
}
