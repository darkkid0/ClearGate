import AppKit
import Combine
import Foundation
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

enum InspectorTab: String, Hashable {
    case details
    case commands
}

struct BannerNotice: Identifiable, Equatable {
    let id = UUID()
    let message: String
    let isError: Bool
}

/// Lock-protected single-shot continuation gate used for cancellable inspection waits
/// without cancelling the underlying shared `inspectionTasks[id]`.
private final class CancellableWaitGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    private var completedValue = false
    private var continuation: CheckedContinuation<Bool, Never>?

    func install(_ continuation: CheckedContinuation<Bool, Never>) {
        lock.lock()
        if resumed {
            let value = completedValue
            lock.unlock()
            continuation.resume(returning: value)
            return
        }
        self.continuation = continuation
        lock.unlock()
    }

    func resume(_ completed: Bool) {
        lock.lock()
        guard !resumed else {
            lock.unlock()
            return
        }
        resumed = true
        completedValue = completed
        let cont = continuation
        continuation = nil
        lock.unlock()
        cont?.resume(returning: completed)
    }
}

@MainActor
final class AppState: ObservableObject {
    // Navigation & Workbench state
    @Published var selectedTab: MainTab = .workbench {
        didSet {
            if selectedTab != .workbench && showCommandDrawer {
                showCommandDrawer = false
            }
        }
    }
    @Published var previousTab: MainTab = .workbench
    @Published var selectedLanguageCode: String {
        didSet {
            guard !isSyncingLanguage, !isPurgingLocalData else { return }
            let canonical = LocalizationManager.shared.canonicalLanguageChoice(selectedLanguageCode)
            if canonical != selectedLanguageCode {
                isSyncingLanguage = true
                selectedLanguageCode = canonical
                isSyncingLanguage = false
            }
            LocalizationManager.shared.setLanguage(canonical, persistToDefaults: persistLanguageToDefaults)
            saveFinderPrefs()
            refreshLocalizedCachedState()
        }
    }
    @Published var queue: [TargetQueueItem] = []
    @Published var selectedItemID: UUID?
    @Published var selectedAction: RepairAction = .smartRepair {
        didSet {
            guard selectedAction != oldValue else { return }
            if let idx = selectedItemIndex, !queue[idx].status.isRunning, queue[idx].status != .idle {
                queue[idx].status = .idle
            }
            refreshSelectedPreview()
        }
    }
    @Published var signingOptions: SigningOptions = SigningOptions() {
        didSet {
            saveSigningOptions()
            refreshSelectedPreview()
        }
    }
    @Published var signingIdentities: [SigningIdentity] = [.adHoc]
    @Published var showCommandDrawer: Bool = false
    @Published var inspectorTab: InspectorTab = .details
    @Published var isBatchRunning: Bool = false
    @Published var batchProgress: (current: Int, total: Int)? = nil
    @Published var copyingItemID: UUID? = nil
    @Published var isInstallingRosetta: Bool = false
    @Published var isRecordingHotKey: Bool = false

    var isCopyingFromReadOnly: Bool {
        copyingItemID != nil
    }

    var copyingItemDisplayName: String? {
        guard let copyingItemID else { return nil }
        return queue.first(where: { $0.id == copyingItemID })?.displayName
    }

    // System state
    @Published var gatekeeperEnabled: Bool? = nil
    @Published var hasCheckedGatekeeper: Bool = false
    @Published var gatekeeperStatusText: String = L("common.checking")
    @Published var isUpdatingGatekeeper: Bool = false
    @Published var finderExtensionEnabled: Bool = false
    @Published var isUpdatingFinderExtension: Bool = false
    @Published var launchAtLoginEnabled: Bool = false

    // Privacy settings
    @Published var incognitoMode: Bool {
        didSet {
            guard !isPurgingLocalData else { return }
            userDefaults.set(incognitoMode, forKey: Keys.incognitoMode)
        }
    }

    // Integration settings
    @Published var showMenuBarIcon: Bool {
        didSet {
            guard !isPurgingLocalData else { return }
            userDefaults.set(showMenuBarIcon, forKey: Keys.showMenuBarIcon)
            menuBarController?.setVisible(showMenuBarIcon)
            if !showMenuBarIcon && hideDockWhenClosed {
                hideDockWhenClosed = false
            }
        }
    }
    @Published var hideDockWhenClosed: Bool {
        didSet {
            guard !isPurgingLocalData else { return }
            userDefaults.set(hideDockWhenClosed, forKey: Keys.hideDockWhenClosed)
            updateActivationPolicyIfNeeded()
        }
    }
    @Published var watchMountedVolumesInFinder: Bool {
        didSet {
            guard !isPurgingLocalData else { return }
            userDefaults.set(watchMountedVolumesInFinder, forKey: Keys.watchMountedVolumes)
            saveFinderPrefs()
        }
    }
    @Published var finderHotkeyAutoRun: Bool {
        didSet {
            guard !isPurgingLocalData else { return }
            userDefaults.set(finderHotkeyAutoRun, forKey: Keys.finderHotkeyAutoRun)
        }
    }
    @Published var toggleWindowHotKey: HotKeyCombo {
        didSet {
            guard !isPurgingLocalData else { return }
            saveHotKey(toggleWindowHotKey, key: Keys.hotKeyToggleWindow)
            applyHotKeys(notifyConflicts: true)
        }
    }
    @Published var repairFinderHotKey: HotKeyCombo {
        didSet {
            guard !isPurgingLocalData else { return }
            saveHotKey(repairFinderHotKey, key: Keys.hotKeyRepairFinder)
            applyHotKeys(notifyConflicts: true)
        }
    }

    @Published var banner: BannerNotice?

    let historyStore: HistoryStore
    weak var menuBarController: MenuBarController?
    var onRequestOpenMainWindow: (() -> Void)?
    var onRequestToggleMainWindow: (() -> Void)?
    var onBeforePurgeQuit: (() -> Void)?
    var isMainWindowVisible: (() -> Bool)?

    /// Optional hook for unit tests to intercept destructive developer-signature confirmations without blocking on `NSAlert`.
    var destructiveResignConfirmHandler: ((RepairAction, TargetQueueItem, String) -> Bool)?

    let userDefaults: UserDefaults
    let supportDirectoryURL: URL?
    let postDistributedNotifications: Bool
    let persistLanguageToDefaults: Bool
    let tokenValidator: (String?) -> Bool

    @Published var pendingRepairItemIDs: Set<UUID> = []
    @Published var isPresentingConfirmationAlert: Bool = false
    @Published var isPurgingLocalData: Bool = false
    var isQuittingAfterPurge: Bool = false

    // Synchronously owned active tracked operation state (prevents launch-before-run double-click & cancel races)
    @Published var activeOperationID: UUID? = nil
    var activeOperationTask: Task<Void, Never>?
    var isOperationCancelled: Bool = false
    var didNotifyCancellationForCurrentOp: Bool = false

    var inspectionTasks: [UUID: Task<Void, Never>] = [:]
    var inspectionTaskTokens: [UUID: UUID] = [:]
    private var activeInspectionCount = 0
    private let maxConcurrentInspections = 3
    private var pendingInspectionWaiters: [(id: UUID, continuation: CheckedContinuation<Bool, Never>)] = []
    private var activeRepairPaths: Set<String> = []
    var systemStatusRefreshTask: Task<Void, Never>?
    var systemStatusRefreshToken: UUID?
    var bannerDismissTask: Task<Void, Never>?
    private var isSyncingLanguage = false
    var localeCancellable: AnyCancellable?

    enum Keys {
        static let incognitoMode = "cleargate.incognitoMode"
        static let showMenuBarIcon = "cleargate.showMenuBarIcon"
        static let hideDockWhenClosed = "cleargate.hideDockWhenClosed"
        static let watchMountedVolumes = "cleargate.watchMountedVolumes"
        static let finderHotkeyAutoRun = "cleargate.finderHotkeyAutoRun"
        static let signingOptions = "cleargate.signingOptions"
        static let hotKeyToggleWindow = "cleargate.hotKey.toggleWindow"
        static let hotKeyRepairFinder = "cleargate.hotKey.repairFinder"

        static let allKeys: [String] = [
            incognitoMode,
            showMenuBarIcon,
            hideDockWhenClosed,
            watchMountedVolumes,
            finderHotkeyAutoRun,
            signingOptions,
            hotKeyToggleWindow,
            hotKeyRepairFinder,
            LocalizationManager.userDefaultsKey
        ]
    }

    init(
        historyStore: HistoryStore? = nil,
        userDefaults: UserDefaults = .standard,
        supportDirectoryURL: URL? = nil,
        postDistributedNotifications: Bool = true,
        persistLanguageToDefaults: Bool = true,
        tokenValidator: ((String?) -> Bool)? = nil
    ) {
        self.userDefaults = userDefaults
        self.supportDirectoryURL = supportDirectoryURL
        self.postDistributedNotifications = postDistributedNotifications
        self.persistLanguageToDefaults = persistLanguageToDefaults

        if let historyStore {
            self.historyStore = historyStore
        } else if let supportDirectoryURL {
            self.historyStore = HistoryStore(storageURL: supportDirectoryURL.appendingPathComponent("history.json"))
        } else {
            self.historyStore = HistoryStore()
        }

        if let tokenValidator {
            self.tokenValidator = tokenValidator
        } else {
            let dir = supportDirectoryURL
            self.tokenValidator = { candidate in
                FinderBridge.validateBridgeToken(candidate, in: dir)
            }
        }

        self.selectedLanguageCode = LocalizationManager.shared.selectedLanguageCode
        self.incognitoMode = userDefaults.bool(forKey: Keys.incognitoMode)
        self.showMenuBarIcon = userDefaults.object(forKey: Keys.showMenuBarIcon) == nil
            ? false
            : userDefaults.bool(forKey: Keys.showMenuBarIcon)
        self.hideDockWhenClosed = userDefaults.bool(forKey: Keys.hideDockWhenClosed)
        self.watchMountedVolumesInFinder = userDefaults.bool(forKey: Keys.watchMountedVolumes)
        self.finderHotkeyAutoRun = userDefaults.object(forKey: Keys.finderHotkeyAutoRun) == nil
            ? false
            : userDefaults.bool(forKey: Keys.finderHotkeyAutoRun)

        if let data = userDefaults.data(forKey: Keys.hotKeyToggleWindow),
           let combo = try? JSONDecoder().decode(HotKeyCombo.self, from: data) {
            self.toggleWindowHotKey = combo
        } else {
            self.toggleWindowHotKey = .defaultToggleWindow
        }

        if let data = userDefaults.data(forKey: Keys.hotKeyRepairFinder),
           let combo = try? JSONDecoder().decode(HotKeyCombo.self, from: data) {
            self.repairFinderHotKey = combo
        } else {
            self.repairFinderHotKey = .defaultRepairFinder
        }

        if let data = userDefaults.data(forKey: Keys.signingOptions),
           let opts = try? JSONDecoder().decode(SigningOptions.self, from: data) {
            self.signingOptions = opts
            if !opts.identity.isAdHoc {
                self.signingIdentities = [.adHoc, opts.identity]
            }
        }

        FinderBridge.ensureBridgeToken(in: supportDirectoryURL)
        saveFinderPrefs()
        refreshLaunchAtLoginStatus()
        refreshFinderExtensionStatus()

        localeCancellable = AppLocaleState.shared.$selectedCode
            .dropFirst()
            .sink { [weak self] nextSelected in
                guard let self, self.selectedLanguageCode != nextSelected else { return }
                self.isSyncingLanguage = true
                self.selectedLanguageCode = nextSelected
                self.isSyncingLanguage = false
                self.saveFinderPrefs()
                self.refreshLocalizedCachedState()
            }
    }

    // MARK: - Derived State

    func hasOtherActiveWorkOperations(excluding opID: UUID?, ignoringPendingIDs: Set<UUID> = []) -> Bool {
        let otherTracked = (activeOperationID != nil && activeOperationID != opID)
        let otherPending = ignoringPendingIDs.isEmpty
            ? !pendingRepairItemIDs.isEmpty
            : !pendingRepairItemIDs.subtracting(ignoringPendingIDs).isEmpty
        return otherTracked
            || isBatchRunning
            || isUpdatingGatekeeper
            || isUpdatingFinderExtension
            || isCopyingFromReadOnly
            || isInstallingRosetta
            || isPurgingLocalData
            || otherPending
            || queue.contains { $0.status.isRunning }
    }

    func hasOtherActiveOperations(excluding opID: UUID?, ignoringPendingIDs: Set<UUID> = []) -> Bool {
        hasOtherActiveWorkOperations(excluding: opID, ignoringPendingIDs: ignoringPendingIDs) || isPresentingConfirmationAlert
    }

    var hasActiveWorkOperations: Bool {
        hasOtherActiveWorkOperations(excluding: nil)
    }

    var hasActiveOperations: Bool {
        hasActiveWorkOperations || isPresentingConfirmationAlert
    }

    /// Whether an in-progress repair, batch, DMG copy, or Rosetta installation can be cancelled by the user.
    var canCancelActiveOperation: Bool {
        !isPurgingLocalData && !isPresentingConfirmationAlert && (
            activeOperationID != nil
                || isBatchRunning
                || isCopyingFromReadOnly
                || isInstallingRosetta
                || !pendingRepairItemIDs.isEmpty
                || queue.contains { $0.status.isRunning }
        )
    }

    var batchSucceededCount: Int {
        queue.filter {
            if case .succeeded = $0.status { return true }
            return false
        }.count
    }

    var batchFailedCount: Int {
        queue.filter {
            if case .failed = $0.status { return true }
            return false
        }.count
    }

    var isBatchAllSettled: Bool {
        queue.count > 1 && !hasActiveOperations && queue.allSatisfy {
            switch $0.status {
            case .succeeded, .failed: return true
            case .idle, .running: return false
            }
        }
    }

    var isBatchAllSucceeded: Bool {
        queue.count > 1 && !hasActiveOperations && batchSucceededCount == queue.count
    }

    func isItemBusy(_ item: TargetQueueItem) -> Bool {
        item.status.isRunning || pendingRepairItemIDs.contains(item.id) || copyingItemID == item.id
    }

    var selectedItem: TargetQueueItem? {
        if let selectedItemID, let found = queue.first(where: { $0.id == selectedItemID }) {
            return found
        }
        return queue.first
    }

    var selectedItemIndex: Int? {
        guard let id = selectedItem?.id else { return nil }
        return queue.firstIndex(where: { $0.id == id })
    }

    var selectedExternalURLWarning: String? {
        selectedItem?.externalWarning
    }

    // MARK: - Navigation Helpers

    func openInspector(tab: InspectorTab) {
        guard selectedItem != nil else { return }
        inspectorTab = tab
        showCommandDrawer = true
    }

    func toggleCommandInspector() {
        if showCommandDrawer && inspectorTab == .commands {
            showCommandDrawer = false
        } else if selectedItem != nil {
            inspectorTab = .commands
            showCommandDrawer = true
        }
    }

    func openAbout() {
        if selectedTab != .about {
            previousTab = selectedTab
        }
        selectedTab = .about
    }

    func navigateBack() {
        if selectedTab == .about {
            selectedTab = previousTab
        } else {
            selectedTab = .workbench
        }
    }

    // MARK: - Queue & Inspection Management

    @discardableResult
    func addTargets(_ urls: [URL], selectFirst: Bool = true, externalWarning: String? = nil) -> [UUID] {
        guard !isPurgingLocalData else { return [] }
        var matchedIDs: [UUID] = []
        var seenPaths: Set<String> = []

        for rawURL in urls {
            guard rawURL.isFileURL else { continue }
            let std = rawURL.standardizedFileURL
            guard ShellHelper.isAbsolutePOSIXPath(std.path),
                  FileManager.default.fileExists(atPath: std.path),
                  seenPaths.insert(std.path).inserted else {
                continue
            }

            if let existingIdx = queue.firstIndex(where: { $0.url.standardizedFileURL.path == std.path }) {
                let existing = queue[existingIdx]
                matchedIDs.append(existing.id)
                if let externalWarning {
                    queue[existingIdx].externalWarning = externalWarning
                }
                if !isItemBusy(existing) {
                    if existing.status != .idle {
                        queue[existingIdx].status = .idle
                    }
                    inspectItem(id: existing.id)
                }
                continue
            }

            let item = TargetQueueItem(url: std, externalWarning: externalWarning)
            queue.insert(item, at: 0)
            matchedIDs.append(item.id)
            inspectItem(id: item.id)
        }

        if selectFirst, let firstID = matchedIDs.first {
            selectedItemID = firstID
        }
        if !matchedIDs.isEmpty {
            selectedTab = .workbench
        }
        return matchedIDs
    }

    func removeTarget(id: UUID) {
        guard !pendingRepairItemIDs.contains(id),
              copyingItemID != id,
              let item = queue.first(where: { $0.id == id }),
              !item.status.isRunning else {
            return
        }
        inspectionTasks[id]?.cancel()
        inspectionTasks.removeValue(forKey: id)
        inspectionTaskTokens.removeValue(forKey: id)
        queue.removeAll { $0.id == id }
        if selectedItemID == id || !queue.contains(where: { $0.id == selectedItemID }) {
            selectedItemID = queue.first?.id
        }
        if queue.isEmpty {
            showCommandDrawer = false
        }
    }

    func clearQueue() {
        guard !hasActiveOperations else { return }
        for task in inspectionTasks.values { task.cancel() }
        inspectionTasks.removeAll()
        inspectionTaskTokens.removeAll()
        queue.removeAll()
        selectedItemID = nil
        showCommandDrawer = false
    }

    private func acquireInspectionSlot() async -> Bool {
        if Task.isCancelled { return false }
        if activeInspectionCount < maxConcurrentInspections {
            activeInspectionCount += 1
            return true
        }
        let waiterID = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled {
                    continuation.resume(returning: false)
                    return
                }
                pendingInspectionWaiters.append((id: waiterID, continuation: continuation))
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.cancelInspectionWaiter(id: waiterID)
            }
        }
    }

    private func cancelInspectionWaiter(id: UUID) {
        if let idx = pendingInspectionWaiters.firstIndex(where: { $0.id == id }) {
            let entry = pendingInspectionWaiters.remove(at: idx)
            entry.continuation.resume(returning: false)
        }
    }

    private func releaseInspectionSlot() {
        if !pendingInspectionWaiters.isEmpty {
            let next = pendingInspectionWaiters.removeFirst()
            next.continuation.resume(returning: true)
        } else {
            activeInspectionCount = max(0, activeInspectionCount - 1)
        }
    }

    func inspectItem(id: UUID) {
        guard let idx = queue.firstIndex(where: { $0.id == id }) else { return }
        guard !queue[idx].status.isRunning else { return }

        let url = queue[idx].url
        queue[idx].isInspecting = true
        queue[idx].previewSteps = RepairEngine.previewSteps(
            for: url,
            inspection: queue[idx].inspection,
            action: selectedAction,
            options: signingOptions
        )

        inspectionTasks[id]?.cancel()
        let token = UUID()
        inspectionTaskTokens[id] = token
        let task = Task { @MainActor [weak self] in
            defer {
                if let self, self.inspectionTaskTokens[id] == token {
                    self.inspectionTasks.removeValue(forKey: id)
                    self.inspectionTaskTokens.removeValue(forKey: id)
                    if let currentIdx = self.queue.firstIndex(where: { $0.id == id }),
                       !self.queue[currentIdx].status.isRunning {
                        self.queue[currentIdx].isInspecting = false
                    }
                }
            }
            guard let self else { return }
            guard await self.acquireInspectionSlot() else { return }
            defer { self.releaseInspectionSlot() }
            guard !Task.isCancelled else { return }

            // Explicitly clear @TaskLocal currentOperationID so unstructured inspection tasks spawned
            // from inside a tracked repair/copy/batch never inherit opID and get killed on Cancel.
            let result = await ShellHelper.$currentOperationID.withValue(nil) {
                await SecurityInspector.inspect(url: url)
            }
            guard !Task.isCancelled else { return }
            if let currentIdx = self.queue.firstIndex(where: { $0.id == id }),
               !self.queue[currentIdx].status.isRunning {
                self.queue[currentIdx].inspection = result
                self.queue[currentIdx].isInspecting = false
                self.queue[currentIdx].previewSteps = RepairEngine.previewSteps(
                    for: url,
                    inspection: result,
                    action: self.selectedAction,
                    options: self.signingOptions
                )
            }
        }
        inspectionTasks[id] = task
    }

    /// Awaits any in-flight `inspectionTasks[itemID]` WITHOUT cancelling that shared inspection task,
    /// returning immediately (`false`) if the calling repair task is cancelled.
    @discardableResult
    func awaitInspectionCancellably(for itemID: UUID) async -> Bool {
        while let pendingInspect = inspectionTasks[itemID] {
            if Task.isCancelled || isOperationCancelled {
                return false
            }
            let gate = CancellableWaitGate()
            let observer = Task {
                await pendingInspect.value
                gate.resume(true)
            }
            let completed = await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    if Task.isCancelled {
                        gate.resume(false)
                    }
                    gate.install(continuation)
                }
            } onCancel: {
                gate.resume(false)
            }
            observer.cancel()
            if !completed || Task.isCancelled || isOperationCancelled {
                return false
            }
        }
        return !Task.isCancelled && !isOperationCancelled
    }

    func refreshSelectedPreview() {
        for idx in queue.indices {
            let item = queue[idx]
            queue[idx].previewSteps = RepairEngine.previewSteps(
                for: item.url,
                inspection: item.inspection,
                action: selectedAction,
                options: signingOptions
            )
        }
    }

    func refreshLocalizedCachedState() {
        if !hasCheckedGatekeeper {
            gatekeeperStatusText = L("common.checking")
        } else if gatekeeperEnabled == nil {
            gatekeeperStatusText = L("common.unknown")
        }
        refreshSelectedPreview()
        for item in queue where !item.status.isRunning {
            inspectItem(id: item.id)
        }
    }

    // MARK: - Execution & Targeted Cooperative Cancellation

    func notifyCancelledOnce() {
        guard !didNotifyCancellationForCurrentOp else { return }
        didNotifyCancellationForCurrentOp = true
        showBanner(L("banner.operation_cancelled"), isError: true)
    }

    /// Cancels ONLY the active user operation (repair, batch, DMG copy, or Rosetta install)
    /// without terminating unrelated concurrent `SecurityInspector` or `refreshSystemStatus` subprocesses.
    func cancelActiveOperation() {
        guard canCancelActiveOperation else { return }
        isOperationCancelled = true
        let targetOpID = activeOperationID
        activeOperationTask?.cancel()
        if let targetOpID {
            ShellHelper.terminateProcesses(forOperationID: targetOpID)
        }
        notifyCancelledOnce()
    }

    /// Synchronously claims `activeOperationID` BEFORE spawning the async `Task`, eliminating
    /// double-click overlap races and pre-start cancel no-ops, and binds `ShellHelper.$currentOperationID`.
    func launchTrackedOperation(_ work: @escaping @MainActor (UUID) async -> Void) {
        guard !hasActiveOperations else { return }
        let opID = UUID()
        activeOperationID = opID
        isOperationCancelled = false
        didNotifyCancellationForCurrentOp = false

        let task = Task { @MainActor [weak self] in
            defer {
                if let self, self.activeOperationID == opID {
                    self.activeOperationTask = nil
                    self.activeOperationID = nil
                    self.isOperationCancelled = false
                    self.didNotifyCancellationForCurrentOp = false
                }
            }
            guard let self else { return }
            if Task.isCancelled || self.isOperationCancelled {
                self.notifyCancelledOnce()
                return
            }
            await ShellHelper.$currentOperationID.withValue(opID) {
                await work(opID)
            }
        }
        activeOperationTask = task
    }

    /// Async counterpart to `launchTrackedOperation` used by programmatic/test async entry points.
    /// Stores the child `Task` in `activeOperationTask` so `cancelActiveOperation()` flips `Task.isCancelled == true`
    /// across all multi-step work, while forwarding caller task cancellation too.
    func runTrackedOperationAsync(_ work: @escaping @MainActor (UUID) async -> Void) async {
        guard !hasActiveOperations else { return }
        let opID = UUID()
        activeOperationID = opID
        isOperationCancelled = false
        didNotifyCancellationForCurrentOp = false

        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            if Task.isCancelled || self.isOperationCancelled {
                self.notifyCancelledOnce()
                return
            }
            await ShellHelper.$currentOperationID.withValue(opID) {
                await work(opID)
            }
        }
        activeOperationTask = task
        defer {
            if activeOperationID == opID {
                activeOperationTask = nil
                activeOperationID = nil
                isOperationCancelled = false
                didNotifyCancellationForCurrentOp = false
            }
        }

        await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
            ShellHelper.terminateProcesses(forOperationID: opID)
        }
    }

    /// Checks whether manually running a destructive signing action (`.smartResign` or `.removeSignature`)
    /// will overwrite/strip an existing valid Developer signature (resetting TCC & Keychain trust).
    static func destructiveDeveloperSignatureTarget(
        action: RepairAction,
        items: [TargetQueueItem]
    ) -> (item: TargetQueueItem, authority: String)? {
        guard action == .smartResign || action == .removeSignature else { return nil }
        for item in items {
            if case .validDeveloper(let authority) = item.inspection?.signatureHealth {
                return (item, authority)
            }
        }
        return nil
    }

    func confirmDestructiveResignIfNeeded(action: RepairAction, items: [TargetQueueItem]) -> Bool {
        guard let target = Self.destructiveDeveloperSignatureTarget(action: action, items: items) else {
            return true
        }
        if let handler = destructiveResignConfirmHandler {
            return handler(action, target.item, target.authority)
        }
        isPresentingConfirmationAlert = true
        NSApp?.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = action == .removeSignature
            ? L("resign.confirm_title_remove")
            : L("resign.confirm_title")
        alert.informativeText = L("resign.confirm_body", target.item.displayName, target.authority, action.title)
        let proceedBtn = alert.addButton(withTitle: L("resign.confirm_btn"))
        proceedBtn.hasDestructiveAction = true
        alert.addButton(withTitle: L("common.cancel"))
        let response = alert.runModal()
        isPresentingConfirmationAlert = false
        return response == .alertFirstButtonReturn
    }

    /// Unified pinned-ID execution orchestrator used by interactive UI triggers, History Rerun, and FinderSync/URL invocations.
    /// Awaits pending inspections for every pinned target BEFORE evaluating destructive-signature confirmation so
    /// uninspected items can never slip past the Developer ID warning, and target IDs can never drift during modals.
    func executePinnedTargets(
        action: RepairAction,
        targetIDs: [UUID],
        confirmDestructiveResign: Bool,
        excludingOperationID opID: UUID?
    ) async {
        guard !targetIDs.isEmpty, !hasOtherActiveOperations(excluding: opID) else { return }
        if Task.isCancelled || isOperationCancelled {
            notifyCancelledOnce()
            return
        }

        if selectedAction != action {
            selectedAction = action
        }

        // For destructive signing actions, ensure every pinned target has finished inspection BEFORE prompting
        // and keep them marked busy in `pendingRepairItemIDs` throughout the confirmation modal.
        if confirmDestructiveResign && (action == .smartResign || action == .removeSignature) {
            for id in targetIDs {
                pendingRepairItemIDs.insert(id)
            }
            defer {
                for id in targetIDs {
                    pendingRepairItemIDs.remove(id)
                }
            }
            var inspectionsCompleted = true
            for id in targetIDs {
                let completed = await awaitInspectionCancellably(for: id)
                if !completed {
                    inspectionsCompleted = false
                    break
                }
            }
            if !inspectionsCompleted || Task.isCancelled || isOperationCancelled {
                notifyCancelledOnce()
                return
            }

            let pinnedItems = targetIDs.compactMap { id in queue.first(where: { $0.id == id }) }
            guard !pinnedItems.isEmpty else { return }
            guard confirmDestructiveResignIfNeeded(action: action, items: pinnedItems) else {
                return
            }
            if Task.isCancelled || isOperationCancelled || hasOtherActiveOperations(excluding: opID, ignoringPendingIDs: Set(targetIDs)) {
                return
            }
        }

        let isMulti = targetIDs.count > 1
        if isMulti {
            isBatchRunning = true
        }
        defer {
            if isMulti {
                batchProgress = nil
                isBatchRunning = false
            }
        }

        for (idx, id) in targetIDs.enumerated() {
            if Task.isCancelled || isOperationCancelled {
                notifyCancelledOnce()
                break
            }
            guard queue.contains(where: { $0.id == id }) else { continue }
            selectedItemID = id
            if isMulti {
                batchProgress = (current: idx + 1, total: targetIDs.count)
            }
            let isLast = (idx == targetIDs.count - 1)
            await performAction(action, on: id, suppressAutoLaunch: !isLast)
        }
    }

    // MARK: - Interactive UI Entry Points (Pinned Targets + Confirmation + Cancellation)

    func startAction(_ action: RepairAction, on itemID: UUID) {
        guard !hasActiveOperations,
              queue.contains(where: { $0.id == itemID }) else { return }
        launchTrackedOperation { [weak self] opID in
            await self?.executePinnedTargets(
                action: action,
                targetIDs: [itemID],
                confirmDestructiveResign: true,
                excludingOperationID: opID
            )
        }
    }

    func startActionOnSelected(_ action: RepairAction) {
        guard !hasActiveOperations, let id = selectedItem?.id else { return }
        launchTrackedOperation { [weak self] opID in
            await self?.executePinnedTargets(
                action: action,
                targetIDs: [id],
                confirmDestructiveResign: true,
                excludingOperationID: opID
            )
        }
    }

    func startActionOnAll(_ action: RepairAction) {
        let targetIDs = queue.map(\.id)
        guard !targetIDs.isEmpty, !hasActiveOperations else { return }
        launchTrackedOperation { [weak self] opID in
            await self?.executePinnedTargets(
                action: action,
                targetIDs: targetIDs,
                confirmDestructiveResign: true,
                excludingOperationID: opID
            )
        }
    }

    func startActionOnFailed(_ action: RepairAction, skipReadOnlyApps: Bool = false) {
        let failedIDs = queue.compactMap { item -> UUID? in
            guard case .failed = item.status else { return nil }
            if skipReadOnlyApps {
                let isRO = item.inspection?.isOnReadOnlyVolume ?? ShellHelper.isOnReadOnlyVolume(at: item.url)
                let isApp = (item.inspection?.fileKind ?? SecurityInspector.classify(url: item.url)) == .appBundle
                if isRO && isApp { return nil }
            }
            return item.id
        }
        guard !failedIDs.isEmpty, !hasActiveOperations else { return }
        launchTrackedOperation { [weak self] opID in
            await self?.executePinnedTargets(
                action: action,
                targetIDs: failedIDs,
                confirmDestructiveResign: true,
                excludingOperationID: opID
            )
        }
    }

    // MARK: - Direct Async Execution API (Used by Programmatic Callers & Unit Tests)

    func runAction(_ action: RepairAction, on itemID: UUID, suppressAutoLaunch: Bool = false) async {
        await runTrackedOperationAsync { [weak self] _ in
            await self?.performAction(action, on: itemID, suppressAutoLaunch: suppressAutoLaunch)
        }
    }

    func performAction(_ action: RepairAction, on itemID: UUID, suppressAutoLaunch: Bool = false) async {
        guard !Task.isCancelled, !isOperationCancelled else {
            notifyCancelledOnce()
            return
        }
        guard !pendingRepairItemIDs.contains(itemID),
              !queue.contains(where: { $0.status.isRunning }) else {
            return
        }
        pendingRepairItemIDs.insert(itemID)
        defer { pendingRepairItemIDs.remove(itemID) }

        guard await awaitInspectionCancellably(for: itemID) else {
            notifyCancelledOnce()
            return
        }

        guard let idx = queue.firstIndex(where: { $0.id == itemID }) else { return }
        guard !queue[idx].status.isRunning else { return }

        let url = queue[idx].url
        let canonicalPath = url.resolvingSymlinksInPath().standardizedFileURL.path
        guard !activeRepairPaths.contains(canonicalPath) else { return }
        activeRepairPaths.insert(canonicalPath)
        defer { activeRepairPaths.remove(canonicalPath) }

        let inspection = queue[idx].inspection
        var options = signingOptions
        if suppressAutoLaunch {
            options.autoLaunchAfterRepair = false
        }

        queue[idx].status = .running(action)
        queue[idx].lastAction = action
        queue[idx].verifiedLaunchURL = nil
        queue[idx].steps = []
        queue[idx].externalWarning = nil

        let result = await RepairEngine.execute(
            action: action,
            on: url,
            inspection: inspection,
            options: options,
            onStepUpdate: { @MainActor [weak self] steps in
                guard let self, let i = self.queue.firstIndex(where: { $0.id == itemID }) else { return }
                self.queue[i].steps = steps
            }
        )

        let wasCancelled = Task.isCancelled || isOperationCancelled

        if let currentIdx = queue.firstIndex(where: { $0.id == itemID }) {
            queue[currentIdx].steps = result.steps
            if wasCancelled {
                queue[currentIdx].verifiedLaunchURL = nil
                queue[currentIdx].status = .idle
            } else {
                queue[currentIdx].verifiedLaunchURL = result.succeeded ? result.canonicalTargetURL : nil
                queue[currentIdx].status = result.succeeded
                    ? .succeeded(result.summary)
                    : .failed(result.summary)
            }
        }

        if wasCancelled {
            notifyCancelledOnce()
            inspectItem(id: itemID)
            return
        }

        if !incognitoMode {
            let record = HistoryRecord(
                targetName: inspection?.name ?? url.lastPathComponent,
                targetPath: url.path,
                action: action,
                succeeded: result.succeeded,
                summary: result.summary,
                steps: result.steps
            )
            historyStore.append(record)
        }
        showBanner(result.summary, isError: !result.succeeded)

        inspectItem(id: itemID)
    }

    func runActionOnSelected(_ action: RepairAction) async {
        guard !hasActiveOperations, let id = selectedItem?.id else { return }
        selectedAction = action
        await runAction(action, on: id)
    }

    func runActionOnAll(_ action: RepairAction) async {
        guard !queue.isEmpty, !hasActiveOperations else { return }
        let ids = queue.map(\.id)
        await runTrackedOperationAsync { [weak self] _ in
            guard let self else { return }
            self.isBatchRunning = true
            defer {
                self.batchProgress = nil
                self.isBatchRunning = false
            }
            self.selectedAction = action

            for (idx, id) in ids.enumerated() {
                if Task.isCancelled || self.isOperationCancelled {
                    self.notifyCancelledOnce()
                    break
                }
                guard self.queue.contains(where: { $0.id == id }) else { continue }
                self.selectedItemID = id
                self.batchProgress = (current: idx + 1, total: ids.count)
                let isLast = (idx == ids.count - 1)
                await self.performAction(action, on: id, suppressAutoLaunch: !isLast)
            }
        }
    }

    func runActionOnFailed(_ action: RepairAction, skipReadOnlyApps: Bool = false) async {
        let failedIDs = queue.compactMap { item -> UUID? in
            guard case .failed = item.status else { return nil }
            if skipReadOnlyApps {
                let isRO = item.inspection?.isOnReadOnlyVolume ?? ShellHelper.isOnReadOnlyVolume(at: item.url)
                let isApp = (item.inspection?.fileKind ?? SecurityInspector.classify(url: item.url)) == .appBundle
                if isRO && isApp { return nil }
            }
            return item.id
        }
        guard !failedIDs.isEmpty, !hasActiveOperations else { return }
        await runTrackedOperationAsync { [weak self] _ in
            guard let self else { return }
            self.isBatchRunning = true
            defer {
                self.batchProgress = nil
                self.isBatchRunning = false
            }
            if let firstFailed = failedIDs.first {
                self.selectedItemID = firstFailed
            }
            if self.selectedAction != action {
                self.selectedAction = action
            }

            for (idx, id) in failedIDs.enumerated() {
                if Task.isCancelled || self.isOperationCancelled {
                    self.notifyCancelledOnce()
                    break
                }
                guard self.queue.contains(where: { $0.id == id }) else { continue }
                self.selectedItemID = id
                self.batchProgress = (current: idx + 1, total: failedIDs.count)
                let isLast = (idx == failedIDs.count - 1)
                await self.performAction(action, on: id, suppressAutoLaunch: !isLast)
            }
        }
    }

    // MARK: - Persistence Helpers

    func saveFinderPrefs() {
        guard !isPurgingLocalData else { return }
        FinderBridge.saveFinderExtensionPrefs(
            watchMountedVolumes: watchMountedVolumesInFinder,
            activeLanguage: LocalizationManager.shared.activeLanguageCode,
            in: supportDirectoryURL,
            postNotification: postDistributedNotifications
        )
    }

    func saveSigningOptions() {
        guard !isPurgingLocalData else { return }
        if let data = try? JSONEncoder().encode(signingOptions) {
            userDefaults.set(data, forKey: Keys.signingOptions)
        }
    }

    func saveHotKey(_ combo: HotKeyCombo, key: String) {
        guard !isPurgingLocalData else { return }
        if let data = try? JSONEncoder().encode(combo) {
            userDefaults.set(data, forKey: key)
        }
    }
}
