import Foundation
import XCTest
@testable import ClearGate

final class AppStateAndIntegrationTests: ClearGateTestCase {

    // MARK: - FinderBridge Security (Isolated Support Dir, Atomic 0600 Token, NUL Delimiter, NSServices Guard)

    func testBridgeTokenAtomic0600AndSymlinkTamperRecovery() throws {
        let dir = try makeTempDir("ClearGateTokenTest")
        defer { try? FileManager.default.removeItem(at: dir) }

        let token = FinderBridge.ensureBridgeToken(in: dir)
        XCTAssertEqual(token.count, 64)
        XCTAssertTrue(FinderBridge.validateBridgeToken(token, in: dir))
        XCTAssertFalse(FinderBridge.validateBridgeToken(nil, in: dir))
        XCTAssertFalse(FinderBridge.validateBridgeToken("", in: dir))
        XCTAssertFalse(FinderBridge.validateBridgeToken("deadbeef", in: dir))

        // Verify directory is 0700 and token file is 0600
        var dirStat = stat()
        XCTAssertEqual(stat(dir.path, &dirStat), 0)
        XCTAssertEqual(dirStat.st_mode & 0o777, 0o700)

        let tokenURL = try XCTUnwrap(FinderBridge.bridgeTokenURL(in: dir))
        var fileStat = stat()
        XCTAssertEqual(lstat(tokenURL.path, &fileStat), 0)
        XCTAssertEqual(fileStat.st_mode & 0o777, 0o600)

        // Tamper permissions to 0644 -> ensureBridgeToken must reject & regenerate securely
        XCTAssertEqual(chmod(tokenURL.path, 0o644), 0)
        let regenerated = FinderBridge.ensureBridgeToken(in: dir)
        XCTAssertNotEqual(regenerated, token)
        XCTAssertEqual(lstat(tokenURL.path, &fileStat), 0)
        XCTAssertEqual(fileStat.st_mode & 0o777, 0o600)

        // Symlink tamper recovery: replacing bridge_token with a symlink to a decoy file must NOT overwrite decoy
        let decoyURL = dir.appendingPathComponent("decoy_file")
        try "untouched-decoy".write(to: decoyURL, atomically: true, encoding: .utf8)
        try FileManager.default.removeItem(at: tokenURL)
        try FileManager.default.createSymbolicLink(at: tokenURL, withDestinationURL: decoyURL)
        let afterSymRegen = FinderBridge.ensureBridgeToken(in: dir)
        XCTAssertEqual(afterSymRegen.count, 64)
        XCTAssertEqual(lstat(tokenURL.path, &fileStat), 0)
        XCTAssertEqual(fileStat.st_mode & S_IFMT, S_IFREG, "Symlink bridge_token must be replaced with regular file")
        XCTAssertEqual(fileStat.st_mode & 0o777, 0o600)
        XCTAssertEqual(try String(contentsOf: decoyURL, encoding: .utf8), "untouched-decoy", "Decoy target must remain untouched")
    }

    func testFinderSelectionNullDelimiterPreventsNewlinePathInjection() {
        let injectedOutput = "/Users/test/Downloads/Weird\n/Applications/Victim.app\0/Users/test/Downloads/Normal.app\0\n"
        let urls = FinderBridge.parseNullDelimitedFinderPaths(injectedOutput)
        XCTAssertEqual(urls.count, 2, "Newline inside a filename must NOT split into a 3rd injected target path")
        XCTAssertEqual(urls[0].path, "/Users/test/Downloads/Weird\n/Applications/Victim.app")
        XCTAssertEqual(urls[1].path, "/Users/test/Downloads/Normal.app")
    }

    @MainActor
    func testURLSchemeSecurityAndNSServicesInspectOnlyBoundary() throws {
        let dir = try makeTempDir("ClearGateURLSec")
        let supportDir = try makeTempDir("ClearGateSupportIso")
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer {
            defaults.removePersistentDomain(forName: suiteName)
            try? FileManager.default.removeItem(at: dir)
            try? FileManager.default.removeItem(at: supportDir)
        }

        let dummyFile = dir.appendingPathComponent("UntrustedDownload.dmg")
        try Data("dummy".utf8).write(to: dummyFile)

        let appState = AppState(
            userDefaults: defaults,
            supportDirectoryURL: supportDir,
            postDistributedNotifications: false,
            persistLanguageToDefaults: false,
            tokenValidator: { $0 == "expected-secret-token" }
        )
        defer { appState.clearQueue() }

        // 1. Missing token -> blocked from auto-exec, warning attached to item
        var comps = URLComponents()
        comps.scheme = "cleargate"
        comps.host = "repair"
        comps.queryItems = [URLQueryItem(name: "path", value: dummyFile.path)]
        let untrustedURL = try XCTUnwrap(comps.url)
        XCTAssertFalse(appState.handleURL(untrustedURL))
        XCTAssertNotNil(appState.selectedExternalURLWarning)
        XCTAssertEqual(appState.queue.count, 1)
        XCTAssertFalse(appState.queue[0].status.isRunning)

        // 2. Relative path rejected
        var relComps = URLComponents()
        relComps.scheme = "cleargate"
        relComps.host = "repair"
        relComps.queryItems = [
            URLQueryItem(name: "path", value: "relative/path.dmg"),
            URLQueryItem(name: "token", value: "expected-secret-token")
        ]
        XCTAssertFalse(appState.handleURL(try XCTUnwrap(relComps.url)))

        // 3. Removing untrusted item clears warning and does not leak to subsequent trusted items
        appState.removeTarget(id: appState.queue[0].id)
        XCTAssertNil(appState.selectedExternalURLWarning)

        // 4. NSServices provider MUST load in inspect-only preview mode (never bypass bridge_token)
        let services = ClearGateServicesProvider(appState: appState)
        services.handleServiceURLs([dummyFile], preselectedAction: .smartRepair)
        XCTAssertEqual(appState.queue.count, 1)
        XCTAssertEqual(appState.selectedAction, .smartRepair)
        XCTAssertFalse(appState.queue[0].status.isRunning, "NSServices must never silently auto-execute without user confirmation")

        // 5. Re-adding an already-succeeded item or switching selectedAction resets status back to .idle
        appState.queue[0].status = .succeeded("Done")
        appState.selectedAction = .smartResign
        XCTAssertEqual(appState.queue[0].status, .idle, "Switching Mode after success must restore primary Run CTA")

        appState.queue[0].status = .succeeded("Done")
        appState.addTargets([dummyFile])
        XCTAssertEqual(appState.queue[0].status, .idle, "Re-adding an already-succeeded item must reset status to .idle")

        // 5b. Untrusted URL & NSServices arriving while an operation is active must NOT mutate selectedAction mid-run
        appState.selectedAction = .smartRepair
        appState.queue[0].status = .running(.smartRepair)
        var midBatchComps = URLComponents()
        midBatchComps.scheme = "cleargate"
        midBatchComps.host = "unquarantine"
        midBatchComps.queryItems = [URLQueryItem(name: "path", value: dummyFile.path)]
        XCTAssertFalse(appState.handleURL(try XCTUnwrap(midBatchComps.url)))
        XCTAssertEqual(appState.selectedAction, .smartRepair, "Untrusted URL must not mutate selectedAction while active operations are running")
        services.handleServiceURLs([dummyFile], preselectedAction: .unquarantine)
        XCTAssertEqual(appState.selectedAction, .smartRepair, "NSServices must not mutate selectedAction while active operations are running")
        appState.queue[0].status = .idle

        // 6. Post-repair manual launch (`openTargetInFinderOrLaunch`) rejects top-level symlinks, non-app scripts, and tampered bundles
        let evilScript = dir.appendingPathComponent("evil_payload.command")
        try "#!/bin/sh\nexit 0\n".write(to: evilScript, atomically: true, encoding: .utf8)
        let swappedAppLink = dir.appendingPathComponent("SwappedLaunch.app")
        try FileManager.default.createSymbolicLink(at: swappedAppLink, withDestinationURL: evilScript)
        appState.openTargetInFinderOrLaunch(swappedAppLink, quitOnSuccess: true)
        XCTAssertEqual(appState.banner?.isError, true, "openTargetInFinderOrLaunch must reject swapped symlink instead of calling NSWorkspace.open")

        // 7. TargetInspection.recommendedAction prioritizes .critical over .warning
        let insp = TargetInspection(
            url: dummyFile,
            name: "Dummy.app",
            path: dummyFile.path,
            fileKind: .appBundle,
            bundleIdentifier: nil,
            version: nil,
            architectures: [],
            quarantine: QuarantineInfo.parse(raw: "0081;65f00000;Safari;"),
            hasProvenance: false,
            extendedAttributes: ["com.apple.quarantine"],
            signatureHealth: .validAdHoc,
            signingAuthorities: [],
            teamID: nil,
            codeIdentifier: nil,
            isHardenedRuntime: false,
            gatekeeperSummary: "",
            gatekeeperAccepted: true,
            entitlementsXML: nil,
            entitlementKeys: [],
            executablePath: nil,
            executableTargets: [],
            isExecutableBitSet: false,
            isImmutableLocked: false,
            nestedSignableCount: 0,
            isWritable: true,
            issues: [
                DiagnosisIssue(severity: .warning, title: "Q", detail: "Q", recommendedAction: .unquarantine),
                DiagnosisIssue(severity: .critical, title: "NoX", detail: "NoX", recommendedAction: .smartRepair)
            ],
            inspectedAt: Date()
        )
        XCTAssertEqual(insp.recommendedAction, .smartRepair, "Critical missing +x issue must outrank warning quarantine action")
    }

    // MARK: - HistoryStore Persistence, Corruption Backup & Export

    @MainActor
    func testHistoryStorePersistenceTrimmingCorruptionBackupAndExport() throws {
        let dir = try makeTempDir("ClearGateHistoryTest")
        defer { try? FileManager.default.removeItem(at: dir) }

        let fileURL = dir.appendingPathComponent("history.json")
        let store = HistoryStore(storageURL: fileURL, maxRecords: 3)

        for i in 1...5 {
            store.append(HistoryRecord(
                targetName: "App\(i).app",
                targetPath: "/Applications/App\(i).app",
                action: .smartRepair,
                succeeded: i % 2 == 1,
                summary: "Summary \(i)",
                steps: [CommandExecutionStep(title: "Step \(i)", command: "/usr/bin/xattr -rds com.apple.quarantine -- /Applications/App\(i).app")]
            ))
        }
        store.flushPendingWrites()

        XCTAssertEqual(store.records.count, 3)
        XCTAssertEqual(store.records.map(\.targetName), ["App5.app", "App4.app", "App3.app"])

        let reloaded = HistoryStore(storageURL: fileURL, maxRecords: 3)
        XCTAssertEqual(reloaded.records.count, 3)
        XCTAssertEqual(reloaded.records.first?.targetName, "App5.app")

        let md = reloaded.exportMarkdown()
        XCTAssertTrue(md.contains("App5.app"))
        XCTAssertTrue(md.contains("com.apple.quarantine"))

        // Corrupt JSON backup preservation: loading corrupt history.json creates history.corrupt.*.json
        try Data("{corrupt json".utf8).write(to: fileURL)
        let recovered = HistoryStore(storageURL: fileURL, maxRecords: 3)
        XCTAssertTrue(recovered.records.isEmpty)
        let dirFiles = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        XCTAssertTrue(dirFiles.contains(where: { $0.hasPrefix("history.corrupt.") }), "Corrupted history.json must be backed up instead of silently overwritten")
    }

    func testPluginkitEnabledStateParsing() {
        let enabledOut = "+    com.cleargate.app.FinderSync(1.0.0)\tUUID\t/Applications/ClearGate.app/Contents/PlugIns/ClearGateFinderSync.appex\n (1 plug-in)"
        let disabledOut = "-    com.cleargate.app.FinderSync(1.0.0)\tUUID\t/Applications/ClearGate.app/Contents/PlugIns/ClearGateFinderSync.appex\n (1 plug-in)"
        let undecidedOut = "     com.cleargate.app.FinderSync(1.0.0)\tUUID\t/Applications/ClearGate.app/Contents/PlugIns/ClearGateFinderSync.appex\n (1 plug-in)"
        let emptyOut = " (0 plug-ins)"

        XCTAssertEqual(FinderBridge.parsePluginkitEnabled(enabledOut), true)
        XCTAssertEqual(FinderBridge.parsePluginkitEnabled(disabledOut), false)
        XCTAssertEqual(FinderBridge.parsePluginkitEnabled(undecidedOut), false)
        XCTAssertNil(FinderBridge.parsePluginkitEnabled(emptyOut))
    }

    // MARK: - Feature 3 & 5: Batch Flow, Incognito Mode & Complete Local Data Self-Cleanup

    @MainActor
    func testIncognitoModeBatchFlowAndSelfCleanupPurgeAllLocalData() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGatePrivacyBatch")
        defer { try? fm.removeItem(at: workDir) }

        let supportDir = workDir.appendingPathComponent("Support", isDirectory: true)
        let (ud, suiteName) = makeIsolatedDefaults()
        defer { ud.removePersistentDomain(forName: suiteName) }

        let appState = AppState(
            userDefaults: ud,
            supportDirectoryURL: supportDir,
            postDistributedNotifications: false,
            persistLanguageToDefaults: false
        )

        let fileA = workDir.appendingPathComponent("BatchA.txt")
        let fileB = workDir.appendingPathComponent("BatchB.txt")
        try "A".write(to: fileA, atomically: true, encoding: .utf8)
        try "B".write(to: fileB, atomically: true, encoding: .utf8)
        _ = await ShellHelper.run(executable: "/usr/bin/xattr", arguments: ["-w", "com.apple.quarantine", "0083;65f00000;Safari;", fileA.path])
        _ = await ShellHelper.run(executable: "/usr/bin/xattr", arguments: ["-w", "com.apple.quarantine", "0083;65f00000;Safari;", fileB.path])

        // 1. Incognito Mode skips history logging across batch execution
        appState.incognitoMode = true
        XCTAssertTrue(ud.bool(forKey: "cleargate.incognitoMode"))

        appState.addTargets([fileA, fileB])
        XCTAssertEqual(appState.queue.count, 2)
        await appState.runActionOnAll(.unquarantine)

        XCTAssertTrue(appState.isBatchAllSettled)
        XCTAssertTrue(appState.isBatchAllSucceeded)
        XCTAssertEqual(appState.batchSucceededCount, 2)
        XCTAssertEqual(appState.batchFailedCount, 0)
        XCTAssertNil(appState.batchProgress)
        XCTAssertTrue(appState.historyStore.records.isEmpty, "Incognito Mode must record zero history items")
        appState.historyStore.flushPendingWrites()
        XCTAssertFalse(fm.fileExists(atPath: supportDir.appendingPathComponent("history.json").path))

        // 1b. Self-assigning selectedAction AND calling runActionOnFailed must NOT wipe a settled .succeeded sibling back to .idle
        let idxA = try XCTUnwrap(appState.queue.firstIndex(where: { $0.url.standardizedFileURL.path == fileA.standardizedFileURL.path }))
        let idxB = try XCTUnwrap(appState.queue.firstIndex(where: { $0.url.standardizedFileURL.path == fileB.standardizedFileURL.path }))
        appState.queue[idxA].status = .failed("Simulated failure")
        appState.queue[idxB].status = .succeeded("OK")
        appState.selectedItemID = appState.queue[idxB].id
        appState.selectedAction = .unquarantine // self-assignment must be a no-op
        if case .succeeded = appState.queue[idxB].status {} else {
            XCTFail("Self-assigning selectedAction must not wipe .succeeded status")
        }
        await appState.runActionOnFailed(.unquarantine)
        XCTAssertTrue(appState.isBatchAllSettled, "Retrying failed item must preserve sibling .succeeded state")
        XCTAssertTrue(appState.isBatchAllSucceeded, "All items should now be succeeded after retrying failed item")

        // 2. Disabling Incognito Mode resumes history recording
        appState.incognitoMode = false
        await appState.runActionOnSelected(.unquarantine)
        appState.historyStore.flushPendingWrites()
        XCTAssertEqual(appState.historyStore.records.count, 1)
        XCTAssertTrue(fm.fileExists(atPath: supportDir.appendingPathComponent("history.json").path))
        XCTAssertTrue(fm.fileExists(atPath: supportDir.appendingPathComponent("bridge_token").path))
        XCTAssertTrue(fm.fileExists(atPath: supportDir.appendingPathComponent("finder_prefs.json").path))

        // 3. Complete local data self-cleanup removes support directory, suppresses future HistoryStore writes, and clears UserDefaults
        appState.showMenuBarIcon = true
        XCTAssertTrue(ud.bool(forKey: "cleargate.showMenuBarIcon"))

        let purged = await appState.purgeAllLocalDataAndQuit(skipConfirmation: true, terminateApp: false)
        XCTAssertTrue(purged)
        XCTAssertFalse(fm.fileExists(atPath: supportDir.path), "Support directory must be completely removed after self-cleanup")
        XCTAssertNil(ud.object(forKey: "cleargate.showMenuBarIcon"))
        XCTAssertNil(ud.object(forKey: "cleargate.incognitoMode"))
        XCTAssertTrue(appState.historyStore.records.isEmpty)
        XCTAssertTrue(appState.queue.isEmpty)

        // Post-purge HistoryStore append & validateBridgeToken must NEVER recreate support folder on disk
        appState.historyStore.append(HistoryRecord(
            targetName: "LateWrite.app",
            targetPath: "/Applications/LateWrite.app",
            action: .smartRepair,
            succeeded: true,
            summary: "Should be suppressed",
            steps: []
        ))
        appState.historyStore.flushPendingWrites()
        XCTAssertFalse(
            FinderBridge.validateBridgeToken(String(repeating: "a", count: 64), in: supportDir),
            "validateBridgeToken must return false after purge"
        )
        XCTAssertFalse(fm.fileExists(atPath: supportDir.path), "Suppressed HistoryStore & read-only validateBridgeToken must never recreate support folder after purge")

        // 4. Symlink safety guard: purgeAllLocalDataAndQuit must REFUSE to delete a symlinked support directory
        // AND leave the running app's HistoryStore healthy (no permanent zombie state on aborted purge!)
        let victimDir = workDir.appendingPathComponent("VictimSupport", isDirectory: true)
        try fm.createDirectory(at: victimDir, withIntermediateDirectories: true)
        let victimFile = victimDir.appendingPathComponent("keep.txt")
        try "important".write(to: victimFile, atomically: true, encoding: .utf8)
        let symSupportDir = workDir.appendingPathComponent("SymSupport")
        try fm.createSymbolicLink(at: symSupportDir, withDestinationURL: victimDir)

        let (ud2, suiteName2) = makeIsolatedDefaults()
        defer { ud2.removePersistentDomain(forName: suiteName2) }
        let safeStore = HistoryStore(storageURL: workDir.appendingPathComponent("safe_hist.json"))
        let symAppState = AppState(
            historyStore: safeStore,
            userDefaults: ud2,
            supportDirectoryURL: symSupportDir,
            postDistributedNotifications: false,
            persistLanguageToDefaults: false
        )
        let symPurged = await symAppState.purgeAllLocalDataAndQuit(skipConfirmation: true, terminateApp: false)
        XCTAssertFalse(symPurged, "Purge must refuse to follow or delete a symlinked support directory")
        XCTAssertTrue(fm.fileExists(atPath: victimFile.path), "Victim folder must remain untouched")
        safeStore.append(HistoryRecord(
            targetName: "StillWorks.app",
            targetPath: "/Applications/StillWorks.app",
            action: .unquarantine,
            succeeded: true,
            summary: "Healthy after failed purge",
            steps: []
        ))
        XCTAssertEqual(safeStore.records.count, 1, "Aborted purge must not leave HistoryStore permanently disabled")
    }

    @MainActor
    func testHistoryStoreEnforcesPrivate0700FolderAnd0600FilePermissions() throws {
        let dir = try makeTempDir("ClearGateHistoryPerms")
        defer { try? FileManager.default.removeItem(at: dir) }

        let subDir = dir.appendingPathComponent("PrivateSupport", isDirectory: true)
        let histFile = subDir.appendingPathComponent("history.json")
        let store = HistoryStore(storageURL: histFile)
        store.append(HistoryRecord(
            targetName: "PermCheck.app",
            targetPath: "/Applications/PermCheck.app",
            action: .unquarantine,
            succeeded: true,
            summary: "OK",
            steps: []
        ))
        store.flushPendingWrites()

        var dirStat = stat()
        XCTAssertEqual(stat(subDir.path, &dirStat), 0)
        XCTAssertEqual(dirStat.st_mode & 0o777, 0o700, "HistoryStore support folder must be 0700")

        var fileStat = stat()
        XCTAssertEqual(lstat(histFile.path, &fileStat), 0)
        XCTAssertEqual(fileStat.st_mode & S_IFMT, S_IFREG)
        XCTAssertEqual(fileStat.st_mode & 0o777, 0o600, "history.json must be written atomically with 0600 permissions")
    }

    @MainActor
    func testDestructiveDeveloperSignatureGuardAndOpenPackageSecurity() async throws {
        let fm = FileManager.default
        let dir = try makeTempDir("ClearGateResignGuard")
        let supportDir = try makeTempDir("ClearGateResignSupport")
        let (defaults, suite) = makeIsolatedDefaults()
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? fm.removeItem(at: dir)
            try? fm.removeItem(at: supportDir)
        }

        let dummy = dir.appendingPathComponent("Signed.app")
        try fm.createDirectory(at: dummy, withIntermediateDirectories: true)
        let devInspection = TargetInspection(
            url: dummy,
            name: "Signed.app",
            path: dummy.path,
            fileKind: .appBundle,
            bundleIdentifier: "com.example.signed",
            version: "1.0",
            architectures: ["arm64"],
            quarantine: nil,
            hasProvenance: false,
            extendedAttributes: [],
            signatureHealth: .validDeveloper(authority: "Developer ID Application: Example Corp"),
            signingAuthorities: ["Developer ID Application: Example Corp"],
            teamID: "TEAM123",
            codeIdentifier: "com.example.signed",
            isHardenedRuntime: true,
            gatekeeperSummary: "",
            gatekeeperAccepted: true,
            entitlementsXML: nil,
            entitlementKeys: [],
            executablePath: nil,
            executableTargets: [],
            isExecutableBitSet: true,
            isImmutableLocked: false,
            nestedSignableCount: 0,
            isWritable: true,
            issues: [],
            inspectedAt: Date()
        )
        var item = TargetQueueItem(url: dummy)
        item.inspection = devInspection

        XCTAssertNotNil(AppState.destructiveDeveloperSignatureTarget(action: .smartResign, items: [item]))
        XCTAssertNotNil(AppState.destructiveDeveloperSignatureTarget(action: .removeSignature, items: [item]))
        XCTAssertNil(AppState.destructiveDeveloperSignatureTarget(action: .smartRepair, items: [item]))
        XCTAssertNil(AppState.destructiveDeveloperSignatureTarget(action: .unquarantine, items: [item]))

        // Verify confirmation handler returning `false` blocks destructive actions across ALL entry points:
        // 1. startActionOnSelected (even while inspection is still in-flight!)
        // 2. rerunHistoryRecord
        // 3. handleExternalInvocation (FinderSync / URL scheme `resign`)
        let appState = AppState(
            userDefaults: defaults,
            supportDirectoryURL: supportDir,
            postDistributedNotifications: false,
            persistLanguageToDefaults: false
        )
        defer { appState.clearQueue() }

        var confirmLog: [(RepairAction, String)] = []
        appState.destructiveResignConfirmHandler = { action, _, authority in
            confirmLog.append((action, authority))
            return false
        }

        let ids = appState.addTargets([dummy])
        let targetID = try XCTUnwrap(ids.first)
        // Simulate an in-flight inspection that finishes 120ms later with `.validDeveloper`
        appState.inspectionTasks[targetID]?.cancel()
        appState.inspectionTaskTokens.removeValue(forKey: targetID)
        appState.queue[0].inspection = nil
        appState.queue[0].isInspecting = true
        let mockInspectToken = UUID()
        appState.inspectionTaskTokens[targetID] = mockInspectToken
        appState.inspectionTasks[targetID] = Task { @MainActor in
            defer {
                if appState.inspectionTaskTokens[targetID] == mockInspectToken {
                    appState.inspectionTasks.removeValue(forKey: targetID)
                    appState.inspectionTaskTokens.removeValue(forKey: targetID)
                }
            }
            try? await Task.sleep(nanoseconds: 120_000_000)
            if let idx = appState.queue.firstIndex(where: { $0.id == targetID }) {
                appState.queue[idx].inspection = devInspection
                appState.queue[idx].isInspecting = false
            }
        }

        // Entry point 1: startActionOnSelected(.smartResign) while inspection is still in-flight
        appState.startActionOnSelected(.smartResign)
        await appState.activeOperationTask?.value
        XCTAssertEqual(confirmLog.count, 1, "startActionOnSelected must await in-flight inspection and invoke confirmation")
        XCTAssertEqual(confirmLog.last?.0, .smartResign)
        XCTAssertEqual(confirmLog.last?.1, "Developer ID Application: Example Corp")
        XCTAssertEqual(appState.queue[0].status, .idle, "Declining confirmation must keep item .idle")
        XCTAssertTrue(appState.historyStore.records.isEmpty)

        // Entry point 1b: startActionOnSelected(.removeSignature)
        appState.startActionOnSelected(.removeSignature)
        await appState.activeOperationTask?.value
        XCTAssertEqual(confirmLog.count, 2)
        XCTAssertEqual(confirmLog.last?.0, .removeSignature)
        XCTAssertEqual(appState.queue[0].status, .idle)

        // Entry point 2: rerunHistoryRecord(.smartResign)
        let dummyRecord = HistoryRecord(
            targetName: "Signed.app",
            targetPath: dummy.path,
            action: .smartResign,
            succeeded: true,
            summary: "Prev",
            steps: []
        )
        // Re-inject `.validDeveloper` via in-flight inspection task right after rerunHistoryRecord starts
        appState.rerunHistoryRecord(dummyRecord)
        if let idx = appState.queue.firstIndex(where: { $0.id == targetID }) {
            appState.inspectionTasks[targetID]?.cancel()
            appState.inspectionTaskTokens.removeValue(forKey: targetID)
            appState.queue[idx].inspection = devInspection
            appState.queue[idx].isInspecting = false
            appState.inspectionTasks.removeValue(forKey: targetID)
        }
        await appState.activeOperationTask?.value
        XCTAssertEqual(confirmLog.count, 3, "rerunHistoryRecord must pass through destructive developer-signature guard")
        XCTAssertTrue(appState.historyStore.records.isEmpty)

        // Entry point 3: handleExternalInvocation(resign)
        let started = appState.handleExternalInvocation(urls: [dummy], action: .smartResign, inspectOnly: false)
        XCTAssertTrue(started)
        if let idx = appState.queue.firstIndex(where: { $0.id == targetID }) {
            appState.inspectionTasks[targetID]?.cancel()
            appState.inspectionTaskTokens.removeValue(forKey: targetID)
            appState.queue[idx].inspection = devInspection
            appState.queue[idx].isInspecting = false
            appState.inspectionTasks.removeValue(forKey: targetID)
        }
        await appState.activeOperationTask?.value
        XCTAssertEqual(confirmLog.count, 4, "FinderSync/URL external resign must pass through destructive developer-signature guard")
        XCTAssertTrue(appState.historyStore.records.isEmpty)

        // Entry point 4: accepting confirmation (`true`) MUST proceed into execution (not get blocked by own pendingRepairItemIDs!)
        appState.destructiveResignConfirmHandler = { action, _, authority in
            confirmLog.append((action, authority))
            return true
        }
        appState.startActionOnSelected(.smartResign)
        await appState.activeOperationTask?.value
        XCTAssertEqual(confirmLog.count, 5)
        XCTAssertEqual(appState.historyStore.records.count, 1, "Confirming destructive resign must actually execute the operation")

        // openUnlockedPackageOrImage must reject symlinks, non-DMG/PKG files, directories named .dmg, and missing files
        // AND report errors via `banner.open_failed` (not app-launch copy)
        let evilScript = dir.appendingPathComponent("evil.command")
        try "#!/bin/sh\nexit 0\n".write(to: evilScript, atomically: true, encoding: .utf8)
        let fakeDmgLink = dir.appendingPathComponent("Fake.dmg")
        try fm.createSymbolicLink(at: fakeDmgLink, withDestinationURL: evilScript)

        appState.openUnlockedPackageOrImage(fakeDmgLink, quitOnSuccess: false)
        XCTAssertEqual(appState.banner?.isError, true, "Symlinked .dmg must be rejected")
        XCTAssertEqual(appState.banner?.message, L("banner.open_failed", L("engine.err_symlink_rejected", "Fake.dmg")))

        appState.openUnlockedPackageOrImage(evilScript, quitOnSuccess: false)
        XCTAssertEqual(appState.banner?.isError, true, "Non-DMG/PKG script must be rejected")
        XCTAssertEqual(appState.banner?.message, L("banner.open_failed", L("engine.err_symlink_rejected", "evil.command")))

        let dirNamedDmg = dir.appendingPathComponent("DirFake.dmg")
        try fm.createDirectory(at: dirNamedDmg, withIntermediateDirectories: true)
        appState.openUnlockedPackageOrImage(dirNamedDmg, quitOnSuccess: false)
        XCTAssertEqual(appState.banner?.isError, true, "Directory named .dmg must be rejected")
        XCTAssertEqual(appState.banner?.message, L("banner.open_failed", L("engine.err_symlink_rejected", "DirFake.dmg")))

        let missingDmg = dir.appendingPathComponent("Missing.dmg")
        appState.openUnlockedPackageOrImage(missingDmg, quitOnSuccess: false)
        XCTAssertEqual(appState.banner?.isError, true, "Missing .dmg must be rejected")
        XCTAssertEqual(appState.banner?.message, L("banner.open_failed", L("engine.err_missing_target", missingDmg.path)))
    }

    @MainActor
    func testCooperativeCancellationAbortsInProgressBatchCleanly() async throws {
        let fm = FileManager.default
        let dir = try makeTempDir("ClearGateCancelBatch")
        let supportDir = try makeTempDir("ClearGateCancelSupport")
        let (defaults, suite) = makeIsolatedDefaults()
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? fm.removeItem(at: dir)
            try? fm.removeItem(at: supportDir)
        }

        let appState = AppState(
            userDefaults: defaults,
            supportDirectoryURL: supportDir,
            postDistributedNotifications: false,
            persistLanguageToDefaults: false
        )
        defer { appState.clearQueue() }

        let f1 = dir.appendingPathComponent("Item1.txt")
        let f2 = dir.appendingPathComponent("Item2.txt")
        try "1".write(to: f1, atomically: true, encoding: .utf8)
        try "2".write(to: f2, atomically: true, encoding: .utf8)

        // 1. Pre-start cancellation: launchTrackedOperation synchronously claims activeOperationID & canCancelActiveOperation
        appState.addTargets([f1, f2])
        appState.launchTrackedOperation { opID in
            await appState.executePinnedTargets(
                action: .unquarantine,
                targetIDs: appState.queue.map(\.id),
                confirmDestructiveResign: false,
                excludingOperationID: opID
            )
        }
        XCTAssertNotNil(appState.activeOperationID, "launchTrackedOperation must claim activeOperationID synchronously")
        XCTAssertTrue(appState.canCancelActiveOperation, "canCancelActiveOperation must be true immediately after launch")
        appState.cancelActiveOperation()
        await appState.activeOperationTask?.value

        XCTAssertFalse(appState.isBatchRunning)
        XCTAssertNil(appState.batchProgress)
        XCTAssertNil(appState.activeOperationID)
        XCTAssertFalse(appState.canCancelActiveOperation)
        XCTAssertFalse(appState.hasActiveWorkOperations)
        XCTAssertTrue(appState.historyStore.records.isEmpty, "Pre-start cancelled batch must NOT append history records")
        XCTAssertEqual(appState.banner?.message, L("banner.operation_cancelled"))
        for item in appState.queue {
            if case .succeeded = item.status {
                XCTFail("Pre-start cancelled batch must not mark items as .succeeded")
            }
        }

        // 2. Mid-flight targeted cancellation: cancelling activeOperationID terminates ONLY its own subprocess
        //    while leaving concurrent unrelated subprocesses (e.g. SecurityInspector / status checks) completely intact!
        var trackedOutput: ProcessOutput?
        let startTime = Date()
        appState.launchTrackedOperation { _ in
            trackedOutput = await ShellHelper.run(executable: "/bin/sleep", arguments: ["30"], timeoutSeconds: 30)
        }

        let unrelatedTask = Task.detached { () -> ProcessOutput in
            await ShellHelper.run(executable: "/bin/sh", arguments: ["-c", "sleep 0.25 && echo UNRELATED_OK"], timeoutSeconds: 10)
        }

        // Give both subprocesses time to spawn, then cancel ONLY the tracked operation
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertTrue(appState.canCancelActiveOperation)
        appState.cancelActiveOperation()
        await appState.activeOperationTask?.value
        let elapsed = Date().timeIntervalSince(startTime)
        let unrelatedOut = await unrelatedTask.value

        XCTAssertLessThan(elapsed, 5.0, "Targeted cancel must terminate active /bin/sleep immediately instead of waiting 30s")
        XCTAssertNotEqual(trackedOutput?.exitCode, 0, "Cancelled operation subprocess must exit non-zero")
        XCTAssertEqual(unrelatedOut.exitCode, 0, "Cancelling activeOperationID must NOT kill unrelated concurrent subprocesses")
        XCTAssertEqual(unrelatedOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "UNRELATED_OK")

        // 3. Cancelled RepairEngine.execute must NEVER leave lingering `isRunning == true` steps
        let cancelExecTask = Task { () -> RepairExecutionResult in
            withUnsafeCurrentTask { $0?.cancel() }
            return await RepairEngine.execute(
                action: .unquarantine,
                on: f1,
                inspection: nil,
                options: SigningOptions(),
                onStepUpdate: { _ in }
            )
        }
        let cancelledRepair = await cancelExecTask.value
        XCTAssertFalse(cancelledRepair.succeeded)
        XCTAssertTrue(cancelledRepair.steps.allSatisfy { !$0.isRunning }, "Cancelled repair must finalize every step with isRunning == false")
    }

    @MainActor
    func testTaskLocalInspectIsolationDirectAsyncCancelAndSymlinkedSupportDirRejection() async throws {
        let fm = FileManager.default
        let dir = try makeTempDir("ClearGateR3Iso")
        let supportDir = try makeTempDir("ClearGateR3Support")
        let (defaults, suite) = makeIsolatedDefaults()
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? fm.removeItem(at: dir)
            try? fm.removeItem(at: supportDir)
        }

        // Build a real ad-hoc signed app so SecurityInspector invokes real codesign/spctl/lipo subprocesses
        let signedApp = dir.appendingPathComponent("HealthySigned.app")
        try fm.createDirectory(at: signedApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.healthysigned</string>
            <key>CFBundleExecutable</key><string>HealthySigned</string>
            <key>CFBundlePackageType</key><string>APPL</string>
        </dict></plist>
        """.write(to: signedApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        let mainC = dir.appendingPathComponent("main.c")
        try "int main(void) { return 0; }\n".write(to: mainC, atomically: true, encoding: .utf8)
        let mainBin = signedApp.appendingPathComponent("Contents/MacOS/HealthySigned")
        let cc = await ShellHelper.run(executable: "/usr/bin/clang", arguments: [mainC.path, "-o", mainBin.path])
        XCTAssertEqual(cc.exitCode, 0)
        let cs = await ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", "--", signedApp.path])
        XCTAssertEqual(cs.exitCode, 0)

        let appState = AppState(
            userDefaults: defaults,
            supportDirectoryURL: supportDir,
            postDistributedNotifications: false,
            persistLanguageToDefaults: false
        )
        defer { appState.clearQueue() }

        // 1. P1-1 regression: inspectItem spawned INSIDE a tracked operation (`withValue(opID)`) must clear @TaskLocal
        //    so cancelling activeOperationID does NOT kill SecurityInspector subprocesses or poison signatureHealth!
        let ids = appState.addTargets([signedApp])
        let appID = try XCTUnwrap(ids.first)
        if let initialInspect = appState.inspectionTasks[appID] {
            await initialInspect.value
        }

        appState.launchTrackedOperation { _ in
            // Spawn inspectItem from INSIDE active operation context (same as post-copy / post-repair)
            appState.inspectItem(id: appID)
            _ = await ShellHelper.run(executable: "/bin/sleep", arguments: ["30"], timeoutSeconds: 30)
        }
        try await Task.sleep(nanoseconds: 50_000_000)
        appState.cancelActiveOperation()
        await appState.activeOperationTask?.value
        if let inspectTask = appState.inspectionTasks[appID] {
            await inspectTask.value
        }
        XCTAssertEqual(
            appState.queue[0].inspection?.signatureHealth,
            .validAdHoc,
            "Cancelling active operation must NOT kill inspectItem's codesign subprocesses or poison validAdHoc as .invalid"
        )

        // 2. P2-6 regression: direct async API (`runTrackedOperationAsync`) populates `activeOperationTask` so
        //    `cancelActiveOperation()` flips `Task.isCancelled == true` inside the running operation!
        var observedTaskCancelled = false
        let directAsyncHandle = Task { @MainActor in
            await appState.runTrackedOperationAsync { _ in
                _ = await ShellHelper.run(executable: "/bin/sleep", arguments: ["30"], timeoutSeconds: 30)
                observedTaskCancelled = Task.isCancelled
            }
        }
        try await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertNotNil(appState.activeOperationTask, "Direct async API must populate activeOperationTask")
        appState.cancelActiveOperation()
        await directAsyncHandle.value
        XCTAssertTrue(observedTaskCancelled, "cancelActiveOperation() must propagate Task.isCancelled == true into direct async APIs")

        // 3. P3-6 regression: symlinked support directory must be rejected by both HistoryStore and FinderBridge
        let decoyDir = dir.appendingPathComponent("DecoyTargetDir")
        try fm.createDirectory(at: decoyDir, withIntermediateDirectories: true)
        let symSupport = dir.appendingPathComponent("SymSupportDir")
        try fm.createSymbolicLink(at: symSupport, withDestinationURL: decoyDir)

        let symHistory = HistoryStore(storageURL: symSupport.appendingPathComponent("history.json"))
        symHistory.append(HistoryRecord(
            targetName: "NoWrite.app",
            targetPath: "/Applications/NoWrite.app",
            action: .unquarantine,
            succeeded: true,
            summary: "Should not write through symlink dir",
            steps: []
        ))
        symHistory.flushPendingWrites()
        XCTAssertFalse(
            fm.fileExists(atPath: decoyDir.appendingPathComponent("history.json").path),
            "HistoryStore must refuse to write into a symlinked support directory"
        )

        XCTAssertNil(FinderBridge.bridgeTokenURL(in: symSupport), "FinderBridge must reject symlinked support directory")
        FinderBridge.saveFinderExtensionPrefs(
            watchMountedVolumes: true,
            activeLanguage: "en",
            in: symSupport,
            postNotification: false
        )
        XCTAssertFalse(
            fm.fileExists(atPath: decoyDir.appendingPathComponent("finder_prefs.json").path),
            "FinderBridge must refuse to write finder_prefs.json through a symlinked support directory"
        )
    }
}
