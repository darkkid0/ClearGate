import AppKit
import FinderSync
import Foundation
import Security

enum FinderBridge {
    static let extensionBundleID = "com.cleargate.app.FinderSync"
    static let finderPrefsChangedNotification = Notification.Name("com.cleargate.app.finderPrefsDidChange")

    private static var defaultAppSupportFolder: URL? {
        guard let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        let folder = appSupport.appendingPathComponent("ClearGate", isDirectory: true)
        guard ensurePrivateDirectory(at: folder) else { return nil }
        return folder
    }

    @discardableResult
    private static func ensurePrivateDirectory(at folder: URL) -> Bool {
        let fm = FileManager.default
        var st = stat()
        if lstat(folder.path, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFDIR else { return false }
            _ = chmod(folder.path, 0o700)
            return true
        }
        try? fm.createDirectory(
            at: folder,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        guard lstat(folder.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
            return false
        }
        _ = chmod(folder.path, 0o700)
        return true
    }

    private static func isRealDirectory(_ folder: URL) -> Bool {
        var st = stat()
        return lstat(folder.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR
    }

    static func bridgeTokenURL(in supportDirectory: URL? = nil) -> URL? {
        if let supportDirectory {
            guard ensurePrivateDirectory(at: supportDirectory) else { return nil }
            return supportDirectory.appendingPathComponent("bridge_token")
        }
        return defaultAppSupportFolder?.appendingPathComponent("bridge_token")
    }

    private static func isValidHexToken(_ token: String) -> Bool {
        guard token.count == 64 else { return false }
        return token.utf8.allSatisfy { b in
            (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
        }
    }

    /// Descriptor-anchored (`O_NOFOLLOW | O_NONBLOCK` + `fstat`) token read — zero `lstat`-to-`open` TOCTOU window.
    private static func readValidatedToken(at url: URL) -> String? {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == getuid(),
              (st.st_mode & 0o777) == 0o600,
              st.st_size >= 64,
              st.st_size <= 128 else {
            return nil
        }

        var buf = [UInt8](repeating: 0, count: Int(st.st_size))
        let capacity = buf.count
        var total = 0
        while total < capacity {
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: total), raw.count - total)
            }
            if n > 0 {
                total += n
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        let raw = String(decoding: buf.prefix(total), as: UTF8.self)
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return isValidHexToken(trimmed) ? trimmed : nil
    }

    /// Atomically writes `data` with POSIX `0o600` permissions from creation (zero default-umask race window)
    /// using `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` + `rename()`.
    private static func writePrivateFileAtomically(_ data: Data, to url: URL, tempPrefix: String) -> Bool {
        let dir = url.deletingLastPathComponent()
        guard ensurePrivateDirectory(at: dir) else { return false }

        var existingStat = stat()
        if lstat(url.path, &existingStat) == 0 && (existingStat.st_mode & S_IFMT) == S_IFLNK {
            unlink(url.path)
        }

        let tmpURL = dir.appendingPathComponent(".\(tempPrefix).\(UUID().uuidString)")
        let fd = open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else { return false }

        var writeOK = false
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var totalWritten = 0
            while totalWritten < data.count {
                let n = write(fd, base.advanced(by: totalWritten), data.count - totalWritten)
                if n > 0 {
                    totalWritten += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
            writeOK = (totalWritten == data.count)
        }
        _ = fchmod(fd, 0o600)
        close(fd)

        guard writeOK else {
            unlink(tmpURL.path)
            return false
        }

        if rename(tmpURL.path, url.path) != 0 {
            unlink(tmpURL.path)
            return false
        }
        return true
    }

    private static func writeTokenAtomically(_ token: String, to url: URL) -> Bool {
        writePrivateFileAtomically(Data(token.utf8), to: url, tempPrefix: "bridge_token")
    }

    /// Ensures a per-user 256-bit local bridge token exists (`0600` in a `0700` directory) so FinderSync extension
    /// requests can be authenticated while untrusted external `cleargate://` links cannot silently auto-execute.
    @discardableResult
    static func ensureBridgeToken(in supportDirectory: URL? = nil) -> String {
        guard let url = bridgeTokenURL(in: supportDirectory) else {
            return ""
        }
        if let existing = readValidatedToken(at: url) {
            return existing
        }

        // Remove any invalid/tampered/wrong-mode token file before replacing
        unlink(url.path)

        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        let token: String
        if status == errSecSuccess {
            token = bytes.map { String(format: "%02x", $0) }.joined()
        } else {
            token = (UUID().uuidString + UUID().uuidString).replacingOccurrences(of: "-", with: "").lowercased()
        }

        _ = writeTokenAtomically(token, to: url)
        return token
    }

    /// Constant-time, strictly read-only validation of a caller-supplied URL scheme token
    /// against the existing local bridge token (never creates directories or files on disk).
    static func validateBridgeToken(_ candidate: String?, in supportDirectory: URL? = nil) -> Bool {
        guard let candidate, isValidHexToken(candidate) else { return false }
        let folder: URL?
        if let supportDirectory {
            folder = supportDirectory
        } else if let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            folder = appSupport.appendingPathComponent("ClearGate", isDirectory: true)
        } else {
            folder = nil
        }
        guard let folder, isRealDirectory(folder) else { return false }
        let tokenURL = folder.appendingPathComponent("bridge_token")
        guard let expected = readValidatedToken(at: tokenURL), !expected.isEmpty else {
            return false
        }
        let a = Array(candidate.utf8)
        let b = Array(expected.utf8)
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    /// Fetches currently selected items in the frontmost Finder window using NUL (`\0`) delimiters
    /// so filenames containing newlines (`\n`) can never split into forged extra target paths.
    static func fetchSelectedFinderURLs() async -> [URL] {
        let script = """
        tell application "Finder"
            set sel to selection
            if (count of sel) is 0 then
                return ""
            end if
            set outPaths to ""
            repeat with itemRef in sel
                set p to POSIX path of (itemRef as alias)
                set outPaths to outPaths & p & (character id 0)
            end repeat
            return outPaths
        end tell
        """
        let out = await ShellHelper.run(
            executable: "/usr/bin/osascript",
            arguments: ["-"],
            stdinData: Data(script.utf8),
            timeoutSeconds: 15.0
        )
        guard out.succeeded else { return [] }
        return parseNullDelimitedFinderPaths(out.stdout)
    }

    static func parseNullDelimitedFinderPaths(_ rawOutput: String) -> [URL] {
        var bytes = Array(rawOutput.utf8)
        if bytes.last == 0x0A {
            bytes.removeLast()
        }
        return bytes
            .split(separator: 0x00, omittingEmptySubsequences: true)
            .map { String(decoding: $0, as: UTF8.self) }
            .filter { ShellHelper.isAbsolutePOSIXPath($0) }
            .map { URL(fileURLWithPath: $0).standardizedFileURL }
    }

    static func isFinderSyncExtensionEnabled() -> Bool {
        FIFinderSyncController.isExtensionEnabled
    }

    static func parsePluginkitEnabled(_ output: String) -> Bool? {
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.contains(extensionBundleID) else { continue }
            if line.hasPrefix("+") { return true }
            if line.hasPrefix("-") { return false }
            return false
        }
        return nil
    }

    /// Queries real-time extension enabled state via `pluginkit` (falling back to `FIFinderSyncController.isExtensionEnabled`).
    static func queryFinderSyncExtensionEnabled() async -> Bool {
        let out = await ShellHelper.run(
            executable: "/usr/bin/pluginkit",
            arguments: ["-m", "-i", extensionBundleID]
        )
        if out.succeeded, let parsed = parsePluginkitEnabled(out.stdout) {
            return parsed
        }
        return FIFinderSyncController.isExtensionEnabled
    }

    static func openExtensionSettings() {
        FIFinderSyncController.showExtensionManagementInterface()
    }

    /// Registers and enables the bundled FinderSync extension with pluginkit.
    static func registerBundledFinderExtension() async -> ProcessOutput {
        let appexPath = Bundle.main.builtInPlugInsURL?
            .appendingPathComponent("ClearGateFinderSync.appex").path ?? ""
        guard FileManager.default.fileExists(atPath: appexPath) else {
            return ProcessOutput(stdout: "", stderr: L("banner.finder_ext_missing"), exitCode: 1, durationMs: 0)
        }
        _ = await ShellHelper.run(executable: "/usr/bin/pluginkit", arguments: ["-a", appexPath])
        return await ShellHelper.run(executable: "/usr/bin/pluginkit", arguments: ["-e", "use", "-i", extensionBundleID])
    }

    /// Disables the bundled FinderSync extension via pluginkit.
    static func disableBundledFinderExtension() async -> ProcessOutput {
        await ShellHelper.run(
            executable: "/usr/bin/pluginkit",
            arguments: ["-e", "ignore", "-i", extensionBundleID]
        )
    }

    /// Disables AND unregisters the bundled FinderSync extension path via `pluginkit -r`
    /// so pre-uninstall cleanup leaves zero LaunchServices / PlugInKit registration residue.
    static func unregisterBundledFinderExtension() async -> ProcessOutput {
        let disableOut = await disableBundledFinderExtension()
        if let appexPath = Bundle.main.builtInPlugInsURL?
            .appendingPathComponent("ClearGateFinderSync.appex").path,
           FileManager.default.fileExists(atPath: appexPath) {
            _ = await ShellHelper.run(
                executable: "/usr/bin/pluginkit",
                arguments: ["-r", appexPath]
            )
        }
        return disableOut
    }

    /// Refreshes macOS dynamic Services cache so Finder's right-click Services menu picks up ClearGate actions immediately.
    static func refreshServicesRegistry() async {
        _ = await ShellHelper.run(executable: "/System/Library/CoreServices/pbs", arguments: ["-flush"])
    }

    /// Persists FinderSync preferences to a lightweight JSON file readable by the FinderSync extension
    /// and notifies running extension instances immediately via DistributedNotificationCenter.
    static func saveFinderExtensionPrefs(
        watchMountedVolumes: Bool,
        activeLanguage: String = LocalizationManager.shared.activeLanguageCode,
        in supportDirectory: URL? = nil,
        postNotification: Bool = true
    ) {
        let folder: URL?
        if let supportDirectory {
            guard ensurePrivateDirectory(at: supportDirectory) else { return }
            folder = supportDirectory
        } else {
            folder = defaultAppSupportFolder
        }
        guard let folder else { return }

        let file = folder.appendingPathComponent("finder_prefs.json")
        let payload: [String: Any] = [
            "watchMountedVolumes": watchMountedVolumes,
            "activeLanguage": activeLanguage
        ]
        if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted]) {
            _ = writePrivateFileAtomically(data, to: file, tempPrefix: "finder_prefs")
        }
        if postNotification {
            DistributedNotificationCenter.default().post(
                name: finderPrefsChangedNotification,
                object: nil
            )
        }
    }
}

// MARK: - NSServices Provider (Interactive Finder Right-Click Fallback)

@MainActor
final class ClearGateServicesProvider: NSObject {
    weak var appState: AppState?

    init(appState: AppState) {
        self.appState = appState
        super.init()
    }

    /// Security boundary: Any local (even sandboxed) app can programmatically invoke `NSPerformService`.
    /// Therefore NSServices handlers ALWAYS load targets in inspect/preview mode with the requested action
    /// pre-selected so the user explicitly confirms in ClearGate UI before modifying/re-signing/launching anything.
    @objc func serviceSmartRepair(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        handleService(pboard: pboard, preselectedAction: .smartRepair)
    }

    @objc func serviceUnquarantine(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        handleService(pboard: pboard, preselectedAction: .unquarantine)
    }

    @objc func serviceSmartResign(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        handleService(pboard: pboard, preselectedAction: .smartResign)
    }

    @objc func serviceInspect(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        handleService(pboard: pboard, preselectedAction: nil)
    }

    func handleServiceURLs(_ urls: [URL], preselectedAction: RepairAction?) {
        let validURLs = urls.filter { url in
            url.isFileURL
                && ShellHelper.isAbsolutePOSIXPath(url.path)
                && FileManager.default.fileExists(atPath: url.standardizedFileURL.path)
        }.map(\.standardizedFileURL)
        guard !validURLs.isEmpty, let appState else { return }
        if let preselectedAction, !appState.hasActiveOperations {
            appState.selectedAction = preselectedAction
        }
        appState.handleExternalInvocation(urls: validURLs, action: nil, inspectOnly: true)
        appState.showBanner(L("banner.service_loaded", validURLs.count))
    }

    private func handleService(pboard: NSPasteboard, preselectedAction: RepairAction?) {
        let urls = extractURLs(from: pboard)
        handleServiceURLs(urls, preselectedAction: preselectedAction)
    }

    private func extractURLs(from pboard: NSPasteboard) -> [URL] {
        if let objects = pboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
           !objects.isEmpty {
            return objects.map(\.standardizedFileURL)
        }
        if let paths = pboard.propertyList(forType: NSPasteboard.PasteboardType("NSFilenamesPboardType")) as? [String] {
            return paths
                .filter { ShellHelper.isAbsolutePOSIXPath($0) }
                .map { URL(fileURLWithPath: $0).standardizedFileURL }
        }
        return []
    }
}
