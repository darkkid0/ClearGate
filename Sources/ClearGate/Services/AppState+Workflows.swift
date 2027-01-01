import AppKit
import Foundation
import SwiftUI
import UniformTypeIdentifiers

extension AppState {
    // MARK: - Read-Only DMG Copy to /Applications & Unlock

    func startCopyReadOnlyTargetToApplicationsAndUnlock(id: UUID) {
        launchTrackedOperation { [weak self] opID in
            await self?.performCopyReadOnlyTargetToApplicationsAndUnlock(id: id, excludingOperationID: opID)
        }
    }

    /// Copies a read-only DMG `.app` bundle into `/Applications` (with explicit confirmation before replacing any existing app),
    /// swaps the queue item to the installed `/Applications/<App>.app` copy, re-inspects it, and runs `.smartRepair`.
    func copyReadOnlyTargetToApplicationsAndUnlock(id: UUID) async {
        await runTrackedOperationAsync { [weak self] opID in
            await self?.performCopyReadOnlyTargetToApplicationsAndUnlock(id: id, excludingOperationID: opID)
        }
    }

    func performCopyReadOnlyTargetToApplicationsAndUnlock(id: UUID, excludingOperationID opID: UUID?) async {
        guard !hasOtherActiveOperations(excluding: opID),
              let idx = queue.firstIndex(where: { $0.id == id }) else {
            return
        }

        let sourceURL = queue[idx].url
        guard let canonicalSrc = ShellHelper.realPath(of: sourceURL) else {
            showBanner(L("engine.err_missing_target", sourceURL.path), isError: true)
            return
        }
        let appName = URL(fileURLWithPath: canonicalSrc).lastPathComponent
        let destPath = "/Applications/\(appName)"

        var stDest = stat()
        let destExists = (lstat(destPath, &stDest) == 0)
        if destExists {
            if (stDest.st_mode & S_IFMT) == S_IFLNK {
                showBanner(L("engine.err_symlink_rejected", appName), isError: true)
                return
            }
            isPresentingConfirmationAlert = true
            NSApp?.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = L("copy.replace_alert_title", appName)
            alert.informativeText = L("copy.replace_alert_body", destPath)
            let replaceBtn = alert.addButton(withTitle: L("copy.replace_btn"))
            replaceBtn.hasDestructiveAction = true
            alert.addButton(withTitle: L("common.cancel"))
            let modalResponse = alert.runModal()
            isPresentingConfirmationAlert = false
            guard modalResponse == .alertFirstButtonReturn else {
                return
            }
            guard !hasOtherActiveOperations(excluding: opID), queue.contains(where: { $0.id == id }) else {
                return
            }
        }

        if Task.isCancelled || isOperationCancelled {
            notifyCancelledOnce()
            return
        }

        copyingItemID = id
        let copyResult = await RepairEngine.copyReadOnlyAppToApplications(
            from: sourceURL,
            allowReplaceExisting: destExists
        )
        copyingItemID = nil

        if Task.isCancelled || isOperationCancelled {
            notifyCancelledOnce()
            return
        }

        guard let installedURL = copyResult.url else {
            showBanner(copyResult.error ?? L("engine.err_copy_only_app"), isError: true)
            return
        }

        // Replace the read-only queue item in place (or reuse an already queued /Applications item).
        inspectionTasks[id]?.cancel()
        inspectionTasks.removeValue(forKey: id)
        inspectionTaskTokens.removeValue(forKey: id)

        let targetID: UUID
        let installedStdPath = installedURL.standardizedFileURL.path
        if let existingItem = queue.first(where: { $0.id != id && $0.url.standardizedFileURL.path == installedStdPath }) {
            let existingID = existingItem.id
            queue.removeAll { $0.id == id }
            if let existingIdx = queue.firstIndex(where: { $0.id == existingID }),
               !queue[existingIdx].status.isRunning {
                queue[existingIdx].status = .idle
            }
            targetID = existingID
        } else if let currentIdx = queue.firstIndex(where: { $0.id == id }) {
            queue[currentIdx] = TargetQueueItem(id: id, url: installedURL)
            targetID = id
        } else {
            let newItem = TargetQueueItem(url: installedURL)
            queue.insert(newItem, at: 0)
            targetID = newItem.id
        }

        selectedItemID = targetID
        inspectItem(id: targetID)
        showBanner(L("banner.copied_to_apps", installedURL.lastPathComponent))
        await performAction(.smartRepair, on: targetID)
    }

    // MARK: - Rosetta 2 Installation

    func startInstallRosetta2() {
        launchTrackedOperation { [weak self] opID in
            await self?.performInstallRosetta2Interactive(excludingOperationID: opID)
        }
    }

    /// Prompts for Apple Rosetta 2 SLA acceptance, installs Rosetta 2 via `softwareupdate`, and refreshes queue inspection.
    func installRosetta2Interactive() async {
        await runTrackedOperationAsync { [weak self] opID in
            await self?.performInstallRosetta2Interactive(excludingOperationID: opID)
        }
    }

    func performInstallRosetta2Interactive(excludingOperationID opID: UUID?) async {
        guard !hasOtherActiveOperations(excluding: opID) else { return }

        isPresentingConfirmationAlert = true
        NSApp?.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = L("rosetta.alert_title")
        alert.informativeText = L("rosetta.alert_body")
        alert.addButton(withTitle: L("rosetta.install_btn"))
        alert.addButton(withTitle: L("common.cancel"))
        let modalResponse = alert.runModal()
        isPresentingConfirmationAlert = false
        guard modalResponse == .alertFirstButtonReturn,
              !hasOtherActiveOperations(excluding: opID),
              !Task.isCancelled,
              !isOperationCancelled else { return }

        isInstallingRosetta = true
        let out = await RepairEngine.installRosetta2()
        isInstallingRosetta = false

        if Task.isCancelled || isOperationCancelled {
            notifyCancelledOnce()
            return
        }

        if out.succeeded || ShellHelper.isRosetta2Installed() {
            showBanner(L("banner.rosetta_installed"))
            for item in queue where !item.status.isRunning {
                inspectItem(id: item.id)
            }
        } else {
            let detail = out.combined.isEmpty ? L("engine.err_exit_code", out.exitCode) : out.combined
            showBanner(L("banner.rosetta_failed", detail), isError: true)
        }
    }

    // MARK: - Safe Post-Unlock Open (App Bundle / DMG / PKG)

    /// Launches ONLY a re-verified canonical `.appBundle` via `NSWorkspace.openApplication`,
    /// enforcing the exact same anti-symlink/bundle-safety gate as `RepairEngine` auto-launch.
    func openTargetInFinderOrLaunch(_ url: URL, quitOnSuccess: Bool = false) {
        guard url.isFileURL else { return }
        let rawPath = ShellHelper.normalizeTrailingSlash(url.path)
        let targetURL = URL(fileURLWithPath: rawPath)
        guard FileManager.default.fileExists(atPath: rawPath) else {
            showBanner(L("banner.launch_failed", L("engine.err_missing_target", rawPath)), isError: true)
            return
        }

        guard !RepairEngine.hasAnySymlinkComponent(atPath: rawPath),
              let canonicalPath = ShellHelper.realPath(ofPath: rawPath),
              canonicalPath == rawPath,
              !ShellHelper.isProtectedSystemPath(targetURL) else {
            showBanner(L("banner.launch_failed", L("engine.err_symlink_rejected", targetURL.lastPathComponent)), isError: true)
            return
        }

        let canonicalURL = URL(fileURLWithPath: canonicalPath)
        guard SecurityInspector.classify(url: canonicalURL) == .appBundle else {
            showBanner(L("banner.launch_failed", L("engine.err_symlink_rejected", canonicalURL.lastPathComponent)), isError: true)
            return
        }

        if let violation = RepairEngine.firstBundleSafetyViolation(
            in: canonicalURL,
            containmentRoot: canonicalPath,
            checkSymlinks: true,
            checkPlists: true
        ) {
            let errDetail: String
            switch violation {
            case .specialFile(let p):
                errDetail = L("engine.err_special_file", URL(fileURLWithPath: p).lastPathComponent)
            case .unsafeSymlink(let p):
                errDetail = L("engine.err_symlink_rejected", URL(fileURLWithPath: p).lastPathComponent)
            case .unsafePlist(let p):
                errDetail = L("engine.err_unsafe_plist", URL(fileURLWithPath: p).lastPathComponent)
            case .unreadableDirectory(let p):
                errDetail = L("engine.err_symlink_rejected", URL(fileURLWithPath: p).lastPathComponent)
            }
            showBanner(L("banner.launch_failed", errDetail), isError: true)
            return
        }

        if SecurityInspector.hasUnsafeDeclaredExecutable(
            at: canonicalURL,
            fileKind: .appBundle,
            infoExecutable: SecurityInspector.readDeclaredExecutableName(at: canonicalURL)
        ) {
            showBanner(L("banner.launch_failed", L("engine.err_unsafe_plist", canonicalURL.lastPathComponent)), isError: true)
            return
        }

        let config = NSWorkspace.OpenConfiguration()
        config.activates = true

        let completion: @Sendable (NSRunningApplication?, Error?) -> Void = { [weak self] _, error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    self.showBanner(L("banner.launch_failed", error.localizedDescription), isError: true)
                } else if quitOnSuccess && !self.hasActiveOperations {
                    self.quitCleanly()
                }
            }
        }

        NSWorkspace.shared.openApplication(at: canonicalURL, configuration: config, completionHandler: completion)
    }

    /// Safely opens a re-verified canonical `.dmg` or `.pkg` regular file explicitly through Apple's built-in
    /// `DiskImageMounter.app` or `Installer.app` (defeating symlink swaps and LaunchServices handler hijacking).
    func openUnlockedPackageOrImage(_ url: URL, quitOnSuccess: Bool = false) {
        guard url.isFileURL else { return }
        let rawPath = ShellHelper.normalizeTrailingSlash(url.path)
        let targetURL = URL(fileURLWithPath: rawPath)
        guard FileManager.default.fileExists(atPath: rawPath) else {
            showBanner(L("banner.open_failed", L("engine.err_missing_target", rawPath)), isError: true)
            return
        }

        guard !RepairEngine.hasAnySymlinkComponent(atPath: rawPath),
              let canonicalPath = ShellHelper.realPath(ofPath: rawPath),
              canonicalPath == rawPath,
              !ShellHelper.isProtectedSystemPath(targetURL),
              ShellHelper.isRegularFile(at: targetURL, followSymlinks: false) else {
            showBanner(L("banner.open_failed", L("engine.err_symlink_rejected", targetURL.lastPathComponent)), isError: true)
            return
        }

        let canonicalURL = URL(fileURLWithPath: canonicalPath)
        let liveKind = SecurityInspector.classify(url: canonicalURL)
        let systemHandlerPath: String
        switch liveKind {
        case .diskImage:
            systemHandlerPath = "/System/Library/CoreServices/DiskImageMounter.app"
        case .installerPackage:
            systemHandlerPath = "/System/Library/CoreServices/Installer.app"
        default:
            showBanner(L("banner.open_failed", L("engine.err_symlink_rejected", canonicalURL.lastPathComponent)), isError: true)
            return
        }

        guard FileManager.default.fileExists(atPath: systemHandlerPath) else {
            showBanner(L("banner.open_failed", L("engine.err_missing_target", systemHandlerPath)), isError: true)
            return
        }

        let config = NSWorkspace.OpenConfiguration()
        config.activates = true
        let handlerURL = URL(fileURLWithPath: systemHandlerPath)

        NSWorkspace.shared.open([canonicalURL], withApplicationAt: handlerURL, configuration: config) { [weak self] _, error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    self.showBanner(L("banner.open_failed", error.localizedDescription), isError: true)
                } else if quitOnSuccess && !self.hasActiveOperations {
                    self.quitCleanly()
                }
            }
        }
    }

    // MARK: - History Rerun, Confirmation, Export, File Picker, Quit & Banner

    /// Safely reruns a past history record through the full tracked, inspection-verified, destructive-signature-guarded flow.
    func rerunHistoryRecord(_ record: HistoryRecord) {
        guard !hasActiveOperations, !isPurgingLocalData else { return }
        let url = URL(fileURLWithPath: record.targetPath)
        let matchedIDs = addTargets([url], selectFirst: true)
        guard let targetID = matchedIDs.first else {
            showBanner(L("engine.err_missing_target", record.targetPath), isError: true)
            return
        }
        activateMainWindow()
        launchTrackedOperation { [weak self] opID in
            await self?.executePinnedTargets(
                action: record.action,
                targetIDs: [targetID],
                confirmDestructiveResign: true,
                excludingOperationID: opID
            )
        }
    }

    /// Prompts for explicit confirmation before wiping all saved history records.
    func confirmClearAllHistory() {
        let count = historyStore.records.count
        guard count > 0, !hasActiveOperations else { return }

        isPresentingConfirmationAlert = true
        NSApp?.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = L("history.clear_alert_title")
        alert.informativeText = LPlural("history.clear_alert_body_one", "history.clear_alert_body", count: count)
        let clearBtn = alert.addButton(withTitle: L("history.clear_confirm_btn"))
        clearBtn.hasDestructiveAction = true
        alert.addButton(withTitle: L("common.cancel"))
        let response = alert.runModal()
        isPresentingConfirmationAlert = false

        guard response == .alertFirstButtonReturn else { return }
        historyStore.clearAll()
        showBanner(L("history.cleared_banner"))
    }

    func quitCleanly() {
        NSApp?.terminate(nil)
    }

    func exportHistoryMarkdown() {
        guard !historyStore.records.isEmpty, !hasActiveOperations else { return }
        isPresentingConfirmationAlert = true
        defer { isPresentingConfirmationAlert = false }
        let panel = NSSavePanel()
        panel.title = L("history.export_title")
        panel.nameFieldStringValue = "ClearGate-History.md"
        panel.allowedContentTypes = [UTType(filenameExtension: "md") ?? .plainText]
        if panel.runModal() == .OK, let url = panel.url {
            let md = historyStore.exportMarkdown()
            do {
                try md.write(to: url, atomically: true, encoding: .utf8)
                showBanner(L("history.exported_banner", url.lastPathComponent))
            } catch {
                showBanner(L("history.export_failed_banner", error.localizedDescription), isError: true)
            }
        }
    }

    func showBanner(_ message: String, isError: Bool = false) {
        let notice = BannerNotice(message: message, isError: isError)
        banner = notice
        bannerDismissTask?.cancel()
        bannerDismissTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 4_500_000_000)
            guard !Task.isCancelled, let self else { return }
            if self.banner?.id == notice.id {
                withAnimation { self.banner = nil }
            }
        }
    }

    func openFilePicker() {
        guard !hasActiveOperations else { return }
        isPresentingConfirmationAlert = true
        let panel = NSOpenPanel()
        panel.title = L("banner.file_picker_title")
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        let response = panel.runModal()
        isPresentingConfirmationAlert = false
        if response == .OK {
            addTargets(panel.urls)
        }
    }
}
