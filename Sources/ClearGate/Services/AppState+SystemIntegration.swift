import AppKit
import Foundation
import ServiceManagement

extension AppState {
    // MARK: - Startup & System Refresh

    func bootstrap() {
        setupHotKeys()
        Task {
            await refreshSystemStatus()
            await reloadSigningIdentities()
        }
    }

    func setupHotKeys() {
        GlobalHotkeyManager.shared.onToggleWindow = { [weak self] in
            self?.onRequestToggleMainWindow?()
        }
        GlobalHotkeyManager.shared.onRepairFinderSelection = { [weak self] in
            Task { @MainActor in
                await self?.triggerRepairFinderSelection()
            }
        }
        applyHotKeys(notifyConflicts: false)
    }

    func applyHotKeys(notifyConflicts: Bool = false) {
        if toggleWindowHotKey.enabled
            && repairFinderHotKey.enabled
            && toggleWindowHotKey.keyCode == repairFinderHotKey.keyCode
            && toggleWindowHotKey.modifiers == repairFinderHotKey.modifiers {
            _ = GlobalHotkeyManager.shared.update(
                toggleWindow: toggleWindowHotKey,
                repairFinder: HotKeyCombo(keyCode: repairFinderHotKey.keyCode, modifiers: repairFinderHotKey.modifiers, enabled: false)
            )
            if notifyConflicts {
                showBanner(L("banner.hotkey_duplicate"), isError: true)
            }
            return
        }

        let result = GlobalHotkeyManager.shared.update(
            toggleWindow: toggleWindowHotKey,
            repairFinder: repairFinderHotKey
        )
        if notifyConflicts, let firstFailed = result.failedCombos.first {
            showBanner(L("banner.hotkey_conflict", firstFailed.displayString), isError: true)
        }
    }

    /// Coalesced system status refresh that skips racing while `toggleGatekeeper` or purge is active
    /// and only mutates `@Published` properties when values actually change.
    func refreshSystemStatus() async {
        guard !isUpdatingGatekeeper, !isPurgingLocalData else { return }
        if let existing = systemStatusRefreshTask {
            await existing.value
            return
        }

        let token = UUID()
        systemStatusRefreshToken = token
        let task = Task { @MainActor [weak self] in
            defer {
                if let self, self.systemStatusRefreshToken == token {
                    self.systemStatusRefreshTask = nil
                    self.systemStatusRefreshToken = nil
                }
            }
            guard let self else { return }
            let gk = await ShellHelper.$currentOperationID.withValue(nil) {
                await RepairEngine.checkGatekeeperStatus()
            }
            guard !Task.isCancelled, !self.isPurgingLocalData, !self.isUpdatingGatekeeper else { return }

            let nextText = gk.rawOutput.isEmpty ? L("common.unknown") : gk.rawOutput
            if self.gatekeeperEnabled != gk.enabled {
                self.gatekeeperEnabled = gk.enabled
            }
            if !self.hasCheckedGatekeeper {
                self.hasCheckedGatekeeper = true
            }
            if self.gatekeeperStatusText != nextText {
                self.gatekeeperStatusText = nextText
            }
            await ShellHelper.$currentOperationID.withValue(nil) {
                await self.refreshFinderExtensionStatusAsync()
            }
            guard !Task.isCancelled, !self.isPurgingLocalData else { return }
            self.refreshLaunchAtLoginStatus()
        }
        systemStatusRefreshTask = task
        await task.value
    }

    func reloadSigningIdentities() async {
        let result = await RepairEngine.loadSigningIdentities()
        guard result.succeeded else { return }
        self.signingIdentities = result.identities
        if !result.identities.contains(where: { $0.hash == signingOptions.identity.hash }) {
            signingOptions.identity = .adHoc
        }
    }

    func refreshFinderExtensionStatus() {
        let next = FinderBridge.isFinderSyncExtensionEnabled()
        if finderExtensionEnabled != next {
            finderExtensionEnabled = next
        }
    }

    func refreshFinderExtensionStatusAsync() async {
        let next = await FinderBridge.queryFinderSyncExtensionEnabled()
        guard !Task.isCancelled, !isPurgingLocalData else { return }
        if finderExtensionEnabled != next {
            finderExtensionEnabled = next
        }
    }

    func toggleFinderExtension(enable: Bool) async {
        guard !hasActiveOperations else { return }
        isUpdatingFinderExtension = true
        defer { isUpdatingFinderExtension = false }

        if enable {
            _ = await FinderBridge.registerBundledFinderExtension()
            try? await Task.sleep(nanoseconds: 150_000_000)
            guard !isPurgingLocalData else { return }
            await refreshFinderExtensionStatusAsync()
            guard !isPurgingLocalData else { return }
            if finderExtensionEnabled {
                showBanner(L("banner.finder_ext_enabled"))
            } else {
                showBanner(L("banner.finder_ext_enable_guide"))
                FinderBridge.openExtensionSettings()
            }
        } else {
            _ = await FinderBridge.disableBundledFinderExtension()
            try? await Task.sleep(nanoseconds: 150_000_000)
            guard !isPurgingLocalData else { return }
            await refreshFinderExtensionStatusAsync()
            guard !isPurgingLocalData else { return }
            if !finderExtensionEnabled {
                showBanner(L("banner.finder_ext_disabled"))
            } else {
                showBanner(L("banner.finder_ext_disable_guide"))
                FinderBridge.openExtensionSettings()
            }
        }
    }

    func refreshLaunchAtLoginStatus() {
        let next = (SMAppService.mainApp.status == .enabled)
        if launchAtLoginEnabled != next {
            launchAtLoginEnabled = next
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        guard !hasActiveOperations else { return }
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            refreshLaunchAtLoginStatus()
            showBanner(enabled ? L("banner.login_enabled") : L("banner.login_disabled"))
        } catch {
            refreshLaunchAtLoginStatus()
            showBanner(L("banner.login_failed", error.localizedDescription), isError: true)
        }
    }

    func toggleGatekeeper(enable: Bool) async {
        guard !hasActiveOperations else { return }
        isUpdatingGatekeeper = true
        let action: RepairAction = enable ? .gatekeeperEnable : .gatekeeperDisable
        let result = await RepairEngine.setGatekeeper(enabled: enable)
        isUpdatingGatekeeper = false

        if !incognitoMode {
            historyStore.append(HistoryRecord(
                targetName: "macOS Gatekeeper",
                targetPath: "/usr/sbin/spctl",
                action: action,
                succeeded: result.succeeded,
                summary: result.summary,
                steps: result.steps
            ))
        }
        showBanner(result.summary, isError: !result.succeeded)
        await refreshSystemStatus()

        if !enable && result.succeeded {
            openSecuritySettings()
        }
    }

    func openSecuritySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Security") {
            NSWorkspace.shared.open(url)
        }
    }

    // MARK: - Complete Local Data Self-Cleanup

    /// Clears all local ClearGate data (history, bridge token, Finder prefs, UserDefaults, Launch at Login, FinderSync)
    /// cleanly before uninstalling, then terminates the app cleanly.
    @discardableResult
    func purgeAllLocalDataAndQuit(skipConfirmation: Bool = false, terminateApp: Bool = true) async -> Bool {
        guard !hasActiveOperations else {
            showBanner(L("banner.busy_running"), isError: true)
            return false
        }

        if !skipConfirmation {
            isPresentingConfirmationAlert = true
            NSApp?.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = L("purge.alert_title")
            alert.informativeText = L("purge.alert_body")
            let purgeBtn = alert.addButton(withTitle: L("purge.confirm_btn"))
            purgeBtn.hasDestructiveAction = true
            alert.addButton(withTitle: L("common.cancel"))
            let modalResponse = alert.runModal()
            isPresentingConfirmationAlert = false
            guard modalResponse == .alertFirstButtonReturn else {
                return false
            }
            guard !hasActiveOperations else {
                showBanner(L("banner.busy_running"), isError: true)
                return false
            }
        }

        isPurgingLocalData = true

        // 1. Suspend HistoryStore disk writes & drain pending async I/O BEFORE lstat()
        historyStore.suspendWritesAndDrain()

        // 2. Pre-validate support directory BEFORE tearing down any live subsystem
        let targetSupportDir: URL? = supportDirectoryURL
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
                .appendingPathComponent("ClearGate", isDirectory: true)

        var validatedCanonicalDirToRemove: String?
        if let dir = targetSupportDir {
            let normPath = ShellHelper.normalizeTrailingSlash(dir.path)
            var st = stat()
            if lstat(normPath, &st) == 0 {
                let modeType = st.st_mode & S_IFMT
                if modeType == S_IFLNK {
                    historyStore.resumeWrites()
                    isPurgingLocalData = false
                    showBanner(L("engine.err_symlink_rejected", dir.lastPathComponent), isError: true)
                    return false
                }
                let dirName = URL(fileURLWithPath: normPath).lastPathComponent
                guard modeType == S_IFDIR,
                      !dirName.isEmpty,
                      dirName != "/",
                      dirName != ".",
                      dirName != "..",
                      !ShellHelper.containsPOSIXSlashOrNul(dirName),
                      let parentPath = ShellHelper.parentPOSIXPath(of: normPath),
                      let parentReal = ShellHelper.realPath(ofPath: parentPath) else {
                    historyStore.resumeWrites()
                    isPurgingLocalData = false
                    showBanner(L("engine.err_symlink_rejected", dir.lastPathComponent), isError: true)
                    return false
                }
                let canonicalDir = ShellHelper.normalizeTrailingSlash(parentReal) + "/" + dirName
                var stCanon = stat()
                guard lstat(canonicalDir, &stCanon) == 0,
                      (stCanon.st_mode & S_IFMT) == S_IFDIR,
                      !RepairEngine.hasAnySymlinkComponent(atPath: canonicalDir),
                      !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonicalDir)),
                      canonicalDir != "/" else {
                    historyStore.resumeWrites()
                    isPurgingLocalData = false
                    showBanner(L("engine.err_protected_path", canonicalDir), isError: true)
                    return false
                }
                validatedCanonicalDirToRemove = canonicalDir
            }
        }

        if let canonicalDir = validatedCanonicalDirToRemove {
            do {
                try FileManager.default.removeItem(atPath: canonicalDir)
            } catch {
                historyStore.resumeWrites()
                isPurgingLocalData = false
                showBanner(L("purge.failed_banner", error.localizedDescription), isError: true)
                return false
            }
        }

        // 3. Point of no return: execute ALL synchronous local-state erasure BEFORE any async await
        historyStore.suppressWritesAndClear()
        localeCancellable?.cancel()
        localeCancellable = nil
        bannerDismissTask?.cancel()
        bannerDismissTask = nil
        systemStatusRefreshTask?.cancel()
        systemStatusRefreshTask = nil
        systemStatusRefreshToken = nil
        for task in inspectionTasks.values { task.cancel() }
        inspectionTasks.removeAll()
        inspectionTaskTokens.removeAll()

        onBeforePurgeQuit?()
        for key in Keys.allKeys {
            userDefaults.removeObject(forKey: key)
        }
        if userDefaults === UserDefaults.standard,
           let bundleID = Bundle.main.bundleIdentifier,
           !bundleID.isEmpty {
            userDefaults.removePersistentDomain(forName: bundleID)
        }
        userDefaults.synchronize()

        queue.removeAll()
        selectedItemID = nil
        showCommandDrawer = false

        // 4. Async system integration teardown (disable + unregister FinderSync via `pluginkit -r`) & clean exit
        if terminateApp {
            GlobalHotkeyManager.shared.unregisterAll()
            if SMAppService.mainApp.status == .enabled {
                try? await SMAppService.mainApp.unregister()
            }
            _ = await FinderBridge.unregisterBundledFinderExtension()
            if supportDirectoryURL == nil {
                removeAdditionalMacOSResidueSafely()
            }
            // Mark quitting-after-purge ONLY after async teardown & residue removal complete
            isQuittingAfterPurge = true
            quitCleanly()
        } else {
            isPurgingLocalData = false
        }
        return true
    }

    /// Removes known macOS-managed residue (sandboxed FinderSync container, Application Scripts,
    /// Saved Application State, and Caches) after unregistering the extension, strictly verifying
    /// non-symlink canonical containment inside the user's real `~/Library` directory before deleting.
    private func removeAdditionalMacOSResidueSafely() {
        let homePath = ShellHelper.realPath(ofPath: NSHomeDirectory()) ?? NSHomeDirectory()
        let realLibrary = ShellHelper.normalizeTrailingSlash(homePath) + "/Library"
        guard !RepairEngine.hasAnySymlinkComponent(atPath: realLibrary) else { return }

        let relativeResiduePaths = [
            "Containers/\(FinderBridge.extensionBundleID)",
            "Application Scripts/\(FinderBridge.extensionBundleID)",
            "Saved Application State/com.cleargate.app.savedState",
            "Caches/com.cleargate.app"
        ]

        let fm = FileManager.default
        for rel in relativeResiduePaths {
            let fullPath = realLibrary + "/" + rel
            var st = stat()
            guard lstat(fullPath, &st) == 0,
                  (st.st_mode & S_IFMT) != S_IFLNK,
                  !RepairEngine.hasAnySymlinkComponent(atPath: fullPath),
                  let canonical = ShellHelper.realPath(ofPath: fullPath),
                  canonical == fullPath,
                  ShellHelper.pathIsInside(canonical, root: realLibrary, allowEqual: false),
                  !ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: canonical)) else {
                continue
            }
            try? fm.removeItem(atPath: canonical)
        }
    }

    // MARK: - External Triggers (URL Scheme, FinderSync, Services, Hotkey, Dock)

    @discardableResult
    func handleURL(_ url: URL) -> Bool {
        guard !isPurgingLocalData else { return false }
        guard url.scheme?.lowercased() == "cleargate" else { return false }
        let host = (url.host ?? "").lowercased()
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        var targetURLs: [URL] = []
        var callerToken: String?

        if let items = components?.queryItems {
            for q in items {
                if q.name == "path", let val = q.value, ShellHelper.isAbsolutePOSIXPath(val) {
                    targetURLs.append(URL(fileURLWithPath: val).standardizedFileURL)
                } else if q.name == "token", let val = q.value, !val.isEmpty {
                    callerToken = val
                }
            }
        }

        let existingTargets = targetURLs.filter { FileManager.default.fileExists(atPath: $0.path) }
        guard !existingTargets.isEmpty else {
            activateMainWindow()
            return false
        }

        let requestedAction: RepairAction?
        switch host {
        case "repair": requestedAction = .smartRepair
        case "unquarantine": requestedAction = .unquarantine
        case "resign": requestedAction = .smartResign
        case "fix-permissions": requestedAction = .fixPermissions
        case "inspect": requestedAction = nil
        default: requestedAction = nil
        }

        // Security boundary: untrusted external URL callers must NEVER silently execute or launch apps
        let isTrustedBridgeCaller = tokenValidator(callerToken)
        if let action = requestedAction {
            if isTrustedBridgeCaller {
                return handleExternalInvocation(urls: existingTargets, action: action, inspectOnly: false)
            } else {
                if !hasActiveOperations {
                    selectedAction = action
                }
                let warning = L("banner.external_url_blocked", action.shortTitle)
                handleExternalInvocation(urls: existingTargets, action: nil, inspectOnly: true, externalWarning: warning)
                showBanner(warning, isError: true)
                return false
            }
        } else {
            handleExternalInvocation(urls: existingTargets, action: nil, inspectOnly: true)
            return false
        }
    }

    @discardableResult
    func handleExternalInvocation(
        urls: [URL],
        action: RepairAction?,
        inspectOnly: Bool,
        externalWarning: String? = nil
    ) -> Bool {
        guard !isPurgingLocalData else { return false }
        activateMainWindow()
        let matchedIDs = addTargets(urls, selectFirst: true, externalWarning: externalWarning)

        guard !inspectOnly, let action, !matchedIDs.isEmpty else { return false }

        guard !hasActiveOperations else {
            showBanner(L("banner.busy_running"), isError: true)
            return false
        }

        launchTrackedOperation { [weak self] opID in
            await self?.executePinnedTargets(
                action: action,
                targetIDs: matchedIDs,
                confirmDestructiveResign: true,
                excludingOperationID: opID
            )
        }
        return true
    }

    func triggerRepairFinderSelection(autoRunOverride: Bool? = nil) async {
        guard !isPurgingLocalData else { return }
        let selectedURLs = await FinderBridge.fetchSelectedFinderURLs()
        guard !isPurgingLocalData else { return }
        guard !selectedURLs.isEmpty else {
            activateMainWindow()
            showBanner(L("banner.finder_no_selection"), isError: true)
            return
        }

        let shouldAutoRun = autoRunOverride ?? finderHotkeyAutoRun
        handleExternalInvocation(
            urls: selectedURLs,
            action: shouldAutoRun ? .smartRepair : nil,
            inspectOnly: !shouldAutoRun
        )
        if !shouldAutoRun {
            showBanner(L("banner.finder_loaded", selectedURLs.count))
        }
    }

    func activateMainWindow() {
        onRequestOpenMainWindow?()
        guard let app = NSApp else { return }
        if app.activationPolicy() != .regular {
            app.setActivationPolicy(.regular)
        }
        app.activate(ignoringOtherApps: true)
    }

    func updateActivationPolicyIfNeeded() {
        guard let app = NSApp else { return }
        let mainVisible: Bool
        if let isMainWindowVisible {
            mainVisible = isMainWindowVisible()
        } else {
            mainVisible = app.windows.contains {
                $0.isVisible && !($0 is NSPanel) && $0.className != "NSStatusBarWindow" && $0.className != "_NSPopoverWindow"
            }
        }

        if hideDockWhenClosed && showMenuBarIcon && !mainVisible {
            app.setActivationPolicy(.accessory)
        } else {
            app.setActivationPolicy(.regular)
        }
    }
}
