import Cocoa
import FinderSync
import Security

final class FinderSyncExtension: FIFinderSync {
    private static let prefsChangedNotification = Notification.Name("com.cleargate.app.finderPrefsDidChange")
    private static let hostAppBundleID = "com.cleargate.app"

    private var workspaceObservers: [NSObjectProtocol] = []
    private var distributedObserver: NSObjectProtocol?

    override init() {
        super.init()
        configureWatchedDirectories()
        observeNotifications()
    }

    deinit {
        let wsCenter = NSWorkspace.shared.notificationCenter
        for obs in workspaceObservers {
            wsCenter.removeObserver(obs)
        }
        if let distributedObserver {
            DistributedNotificationCenter.default().removeObserver(distributedObserver)
        }
    }

    private func realHomeDirectory() -> URL {
        if let pw = getpwuid(getuid()), let homeCStr = pw.pointee.pw_dir {
            return URL(fileURLWithPath: String(cString: homeCStr))
        }
        return FileManager.default.homeDirectoryForCurrentUser
    }

    /// Descriptor-anchored (`O_NOFOLLOW | O_NONBLOCK` + `fstat`) bounded regular-file read (zero `lstat`-to-`open` TOCTOU).
    private func readOwnedRegularFile(at url: URL, maxBytes: Int, requireMode0600: Bool) -> Data? {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == getuid(),
              st.st_size > 0,
              st.st_size <= Int64(maxBytes) else {
            return nil
        }
        if requireMode0600 && (st.st_mode & 0o777) != 0o600 {
            return nil
        }

        let targetSize = Int(st.st_size)
        var buf = [UInt8](repeating: 0, count: targetSize)
        var total = 0
        while total < targetSize {
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: total), targetSize - total)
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
        return Data(buf.prefix(total))
    }

    private func verifiedSupportDirectory() -> URL? {
        let dir = realHomeDirectory()
            .appendingPathComponent("Library/Application Support/ClearGate", isDirectory: true)
        var st = stat()
        guard lstat(dir.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == getuid() else {
            return nil
        }
        return dir
    }

    private func loadPrefs() -> [String: Any] {
        guard let supportDir = verifiedSupportDirectory() else { return [:] }
        let prefFile = supportDir.appendingPathComponent("finder_prefs.json")
        guard let data = readOwnedRegularFile(at: prefFile, maxBytes: 65_536, requireMode0600: false),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        return json
    }

    private func loadBridgeToken() -> String? {
        guard let supportDir = verifiedSupportDirectory() else { return nil }
        let tokenFile = supportDir.appendingPathComponent("bridge_token")
        guard let data = readOwnedRegularFile(at: tokenFile, maxBytes: 128, requireMode0600: true) else {
            return nil
        }
        let trimmed = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 64,
              trimmed.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }) else {
            return nil
        }
        return trimmed
    }

    private func shouldWatchMountedVolumes() -> Bool {
        (loadPrefs()["watchMountedVolumes"] as? Bool) ?? false
    }

    private func resolvedLanguageCode() -> String {
        let bundle = Bundle(for: FinderSyncExtension.self)
        let available = Set(bundle.localizations.filter { $0 != "Base" })
        let lowerMap = Dictionary(available.map { ($0.lowercased(), $0) }, uniquingKeysWith: { first, _ in first })

        if let lang = (loadPrefs()["activeLanguage"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !lang.isEmpty {
            if let exact = lowerMap[lang.lowercased()] {
                return exact
            }
        }

        for raw in Locale.preferredLanguages {
            let pref = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                .replacingOccurrences(of: "_", with: "-")
                .lowercased()
            if let exact = lowerMap[pref] {
                return exact
            }
            if pref.hasPrefix("zh-hant") || pref.hasPrefix("zh-tw") || pref.hasPrefix("zh-hk") || pref.hasPrefix("zh-mo") {
                if let hant = lowerMap["zh-hant"] { return hant }
            }
            if pref.hasPrefix("zh") {
                if let hans = lowerMap["zh-hans"] { return hans }
            }
            let primary = pref.split(separator: "-").first.map(String.init) ?? pref
            if let match = lowerMap[primary] {
                return match
            }
        }
        return lowerMap["en"] ?? "en"
    }

    private struct MenuCopy {
        let parent: String
        let repair: String
        let unquarantine: String
        let resign: String
        let inspect: String
    }

    /// Loads Finder context menu labels dynamically from the extension's `.lproj/Localizable.strings`
    /// matching ClearGate's active language setting (falling back to English if unavailable).
    private func localizedCopy() -> MenuCopy {
        let extBundle = Bundle(for: FinderSyncExtension.self)
        let lang = resolvedLanguageCode()
        let langBundle: Bundle? = {
            if let path = extBundle.path(forResource: lang, ofType: "lproj") {
                return Bundle(path: path)
            }
            if let enPath = extBundle.path(forResource: "en", ofType: "lproj") {
                return Bundle(path: enPath)
            }
            return extBundle
        }()

        func str(_ key: String, fallback: String) -> String {
            let value = langBundle?.localizedString(forKey: key, value: fallback, table: "Localizable") ?? fallback
            return value.isEmpty ? fallback : value
        }

        return MenuCopy(
            parent: str("menu.parent", fallback: "ClearGate Security Repair"),
            repair: str("menu.repair", fallback: "Unlock & Repair “Damaged” App"),
            unquarantine: str("menu.unquarantine", fallback: "Remove Quarantine"),
            resign: str("menu.resign", fallback: "Bottom-Up Smart Re-sign"),
            inspect: str("menu.inspect", fallback: "Inspect Signature & Status")
        )
    }

    private func configureWatchedDirectories() {
        var dirs: Set<URL> = [URL(fileURLWithPath: "/")]
        if shouldWatchMountedVolumes(),
           let volumes = FileManager.default.mountedVolumeURLs(
            includingResourceValuesForKeys: nil,
            options: [.skipHiddenVolumes]
           ) {
            for vol in volumes {
                dirs.insert(vol)
            }
        }
        FIFinderSyncController.default().directoryURLs = dirs
    }

    private func observeNotifications() {
        let center = NSWorkspace.shared.notificationCenter
        let mountObs = center.addObserver(forName: NSWorkspace.didMountNotification, object: nil, queue: .main) { [weak self] _ in
            self?.configureWatchedDirectories()
        }
        let unmountObs = center.addObserver(forName: NSWorkspace.didUnmountNotification, object: nil, queue: .main) { [weak self] _ in
            self?.configureWatchedDirectories()
        }
        workspaceObservers = [mountObs, unmountObs]

        distributedObserver = DistributedNotificationCenter.default().addObserver(
            forName: Self.prefsChangedNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.configureWatchedDirectories()
        }
    }

    private func parentMenuSymbolImage() -> NSImage? {
        if #available(macOS 14, *),
           let modern = NSImage(systemSymbolName: "shield.lefthalf.filled.badge.checkmark", accessibilityDescription: nil) {
            return modern
        }
        return NSImage(systemSymbolName: "checkmark.shield", accessibilityDescription: nil)
    }

    override func menu(for menuKind: FIMenuKind) -> NSMenu? {
        // Restrict context menu strictly to explicitly selected items (never container background
        // like empty space inside `/Applications` or `$HOME`).
        guard menuKind == .contextualMenuForItems else {
            return nil
        }

        let copy = localizedCopy()
        let rootMenu = NSMenu(title: "ClearGate")
        let parentItem = NSMenuItem(title: copy.parent, action: nil, keyEquivalent: "")
        let submenu = NSMenu(title: copy.parent)

        let repairItem = NSMenuItem(title: copy.repair, action: #selector(actionSmartRepair(_:)), keyEquivalent: "")
        repairItem.target = self
        repairItem.image = NSImage(systemSymbolName: "wand.and.stars", accessibilityDescription: nil)
        submenu.addItem(repairItem)

        let unqItem = NSMenuItem(title: copy.unquarantine, action: #selector(actionUnquarantine(_:)), keyEquivalent: "")
        unqItem.target = self
        unqItem.image = NSImage(systemSymbolName: "lock.open.fill", accessibilityDescription: nil)
        submenu.addItem(unqItem)

        let resignItem = NSMenuItem(title: copy.resign, action: #selector(actionResign(_:)), keyEquivalent: "")
        resignItem.target = self
        resignItem.image = NSImage(systemSymbolName: "signature", accessibilityDescription: nil)
        submenu.addItem(resignItem)

        submenu.addItem(.separator())

        let inspectItem = NSMenuItem(title: copy.inspect, action: #selector(actionInspect(_:)), keyEquivalent: "")
        inspectItem.target = self
        inspectItem.image = NSImage(systemSymbolName: "checkmark.shield", accessibilityDescription: nil)
        submenu.addItem(inspectItem)

        parentItem.submenu = submenu
        parentItem.image = parentMenuSymbolImage()
        rootMenu.addItem(parentItem)
        return rootMenu
    }

    @objc private func actionSmartRepair(_ sender: AnyObject?) {
        dispatchToMainApp(host: "repair")
    }

    @objc private func actionUnquarantine(_ sender: AnyObject?) {
        dispatchToMainApp(host: "unquarantine")
    }

    @objc private func actionResign(_ sender: AnyObject?) {
        dispatchToMainApp(host: "resign")
    }

    @objc private func actionInspect(_ sender: AnyObject?) {
        dispatchToMainApp(host: "inspect")
    }

    private func isRealDirectory(_ url: URL) -> Bool {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFDIR
    }

    private func realPath(of url: URL) -> URL? {
        guard let resolved = Darwin.realpath(url.path, nil) else { return nil }
        defer { free(resolved) }
        return URL(fileURLWithPath: String(cString: resolved))
    }

    private func selfSigningTeamIdentifier() -> String? {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any],
              let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String,
              !teamID.isEmpty else {
            return nil
        }
        return teamID
    }

    private func verifyHostBundleSigning(at appURL: URL, expectedTeamID: String) -> Bool {
        guard expectedTeamID.count == 10,
              expectedTeamID.allSatisfy({ $0.isASCII && (($0 >= "A" && $0 <= "Z") || ($0 >= "0" && $0 <= "9")) }) else {
            return false
        }
        var hostStaticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(appURL as CFURL, [], &hostStaticCode) == errSecSuccess,
              let hostStaticCode else {
            return false
        }
        let reqString = "anchor apple generic and identifier \"\(Self.hostAppBundleID)\" and certificate leaf[subject.OU] = \"\(expectedTeamID)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(reqString as CFString, [], &requirement) == errSecSuccess,
              let requirement else {
            return false
        }
        let validityFlags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)
        guard SecStaticCodeCheckValidity(hostStaticCode, validityFlags, requirement) == errSecSuccess else {
            return false
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(hostStaticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any],
              let hostTeamID = info[kSecCodeInfoTeamIdentifier as String] as? String,
              hostTeamID == expectedTeamID,
              let hostIdentifier = info[kSecCodeInfoIdentifier as String] as? String,
              hostIdentifier == Self.hostAppBundleID else {
            return false
        }
        return true
    }

    /// Resolves the enclosing `ClearGate.app` bundle (`.../ClearGate.app/Contents/PlugIns/ClearGateFinderSync.appex`)
    /// directly by canonical non-symlink structural path, failing closed on missing/mismatched `CFBundleIdentifier`
    /// and enforcing matching Apple Developer Team ID + valid signature on Developer-ID-signed release builds.
    private func resolveHostAppBundleURL() -> URL? {
        let rawExtURL = Bundle.main.bundleURL.standardizedFileURL
        guard isRealDirectory(rawExtURL),
              let extURL = realPath(of: rawExtURL) else {
            return nil
        }

        let pluginsDir = extURL.deletingLastPathComponent()
        let contentsDir = pluginsDir.deletingLastPathComponent()
        let rawAppURL = contentsDir.deletingLastPathComponent()

        guard isRealDirectory(pluginsDir),
              isRealDirectory(contentsDir),
              isRealDirectory(rawAppURL),
              pluginsDir.lastPathComponent == "PlugIns",
              contentsDir.lastPathComponent == "Contents",
              rawAppURL.pathExtension.lowercased() == "app",
              let appURL = realPath(of: rawAppURL) else {
            return nil
        }

        // Fail closed: enclosing bundle must load and explicitly declare `com.cleargate.app`
        guard let bundle = Bundle(url: appURL),
              let bid = bundle.bundleIdentifier,
              bid == Self.hostAppBundleID else {
            return nil
        }

        // When the extension itself is Developer-ID-signed with a Team ID, cryptographically verify the enclosing host app
        // shares the exact same Team ID and valid signature (defeats third-party Trojan apps embedding our signed .appex).
        if let expectedTeamID = selfSigningTeamIdentifier() {
            guard verifyHostBundleSigning(at: appURL, expectedTeamID: expectedTeamID) else {
                return nil
            }
        }

        return appURL
    }

    private func dispatchToMainApp(host: String) {
        let controller = FIFinderSyncController.default()
        let urls = controller.selectedItemURLs() ?? []
        guard !urls.isEmpty else { return }

        var components = URLComponents()
        components.scheme = "cleargate"
        components.host = host
        var queryItems = urls.map { URLQueryItem(name: "path", value: $0.path) }
        if let token = loadBridgeToken() {
            queryItems.append(URLQueryItem(name: "token", value: token))
        }
        components.queryItems = queryItems

        guard let url = components.url else { return }
        if let hostAppURL = resolveHostAppBundleURL() {
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            NSWorkspace.shared.open([url], withApplicationAt: hostAppURL, configuration: config)
        }
    }
}
