import AppKit
import Combine
import SwiftUI

@main
enum ClearGateMain {
    static func main() {
        // Ignore SIGPIPE process-wide so writing to a closed subprocess stdin pipe never terminates the app
        signal(SIGPIPE, SIG_IGN)
        let app = NSApplication.shared
        let delegate = ClearGateAppDelegate()
        app.delegate = delegate
        app.run()
    }
}

@MainActor
final class ClearGateAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSToolbarDelegate, NSToolbarItemValidation, NSMenuItemValidation {
    let appState = AppState()
    private var mainWindow: NSWindow?
    private var menuBarController: MenuBarController?
    private var servicesProvider: ClearGateServicesProvider?
    private var cancellables: Set<AnyCancellable> = []
    private var escKeyMonitor: Any?
    private var confirmedForceQuit = false
    private var isShowingAbortAlert = false

    // Native macOS unified toolbar item identifiers
    private enum ToolbarID {
        static let toolbar = NSToolbar.Identifier("com.cleargate.mainToolbar")
        static let back = NSToolbarItem.Identifier("com.cleargate.toolbar.back")
        static let history = NSToolbarItem.Identifier("com.cleargate.toolbar.history")
        static let settings = NSToolbarItem.Identifier("com.cleargate.toolbar.settings")
        static let exportHistory = NSToolbarItem.Identifier("com.cleargate.toolbar.exportHistory")
        static let clearHistory = NSToolbarItem.Identifier("com.cleargate.toolbar.clearHistory")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        setupMainMenu()
        installEscNavigationMonitor()

        // Rebuild AppKit menus, unified toolbar & menu bar strings live on language change
        AppLocaleState.shared.onLanguageChange = { [weak self] in
            guard let self else { return }
            self.setupMainMenu()
            self.syncToolbar(for: self.appState.selectedTab, forceRebuild: true)
            self.menuBarController?.refreshLocalization()
        }

        // Services provider for Finder right-click -> Services
        let provider = ClearGateServicesProvider(appState: appState)
        self.servicesProvider = provider
        NSApp.servicesProvider = provider
        NSUpdateDynamicServices()

        // Menu bar controller (opt-in; off by default for clean zero-process exit)
        let mb = MenuBarController(appState: appState)
        self.menuBarController = mb
        appState.menuBarController = mb
        mb.setVisible(appState.showMenuBarIcon)

        appState.onRequestOpenMainWindow = { [weak self] in
            self?.showMainWindow()
        }
        appState.onRequestToggleMainWindow = { [weak self] in
            self?.toggleMainWindow()
        }
        appState.onBeforePurgeQuit = { [weak self] in
            self?.mainWindow?.setFrameAutosaveName("")
            NSWindow.removeFrame(usingName: "ClearGateUnifiedWindow")
        }
        appState.isMainWindowVisible = { [weak self] in
            self?.mainWindow?.isVisible == true
        }

        appState.$selectedTab
            .receive(on: RunLoop.main)
            .sink { [weak self] tab in
                self?.syncToolbar(for: tab)
            }
            .store(in: &cancellables)

        appState.historyStore.$records
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.updateHistoryToolbarAvailability()
            }
            .store(in: &cancellables)

        appState.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.updateHistoryToolbarAvailability()
            }
            .store(in: &cancellables)

        showMainWindow()
        appState.bootstrap()

        // Handle any file paths passed on command line
        let args = CommandLine.arguments.dropFirst()
        let fileURLs = args.compactMap { arg -> URL? in
            if arg.hasPrefix("-") { return nil }
            let url = URL(fileURLWithPath: arg).standardizedFileURL
            return FileManager.default.fileExists(atPath: url.path) ? url : nil
        }
        if !fileURLs.isEmpty {
            appState.addTargets(fileURLs)
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        var fileURLs: [URL] = []
        for url in urls {
            if url.scheme?.lowercased() == "cleargate" {
                appState.handleURL(url)
            } else if url.isFileURL {
                fileURLs.append(url)
            }
        }
        if !fileURLs.isEmpty {
            showMainWindow()
            appState.addTargets(fileURLs)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return !appState.showMenuBarIcon
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard sender == mainWindow else { return true }
        // In default clean-exit mode, closing the window quits the app — guard against interrupting an active work operation.
        if !appState.showMenuBarIcon && !appState.isQuittingAfterPurge && appState.hasActiveWorkOperations {
            guard confirmAbortActiveRepair() else {
                return false
            }
            confirmedForceQuit = true
            appState.isOperationCancelled = true
            appState.activeOperationTask?.cancel()
            ShellHelper.terminateAllActiveProcesses()
        }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if appState.isQuittingAfterPurge {
            confirmedForceQuit = false
            return .terminateNow
        }
        if appState.hasActiveWorkOperations && !confirmedForceQuit {
            guard confirmAbortActiveRepair() else {
                return .terminateCancel
            }
            appState.isOperationCancelled = true
            appState.activeOperationTask?.cancel()
            ShellHelper.terminateAllActiveProcesses()
        }
        confirmedForceQuit = false
        appState.historyStore.flushPendingWrites()
        return .terminateNow
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let escKeyMonitor {
            NSEvent.removeMonitor(escKeyMonitor)
            self.escKeyMonitor = nil
        }
        GlobalHotkeyManager.shared.unregisterAll()
        appState.historyStore.flushPendingWrites()
    }

    func windowWillClose(_ notification: Notification) {
        DispatchQueue.main.async { [weak self] in
            self?.appState.updateActivationPolicyIfNeeded()
        }
    }

    private func confirmAbortActiveRepair() -> Bool {
        guard !isShowingAbortAlert, !appState.isPresentingConfirmationAlert else { return false }
        isShowingAbortAlert = true
        appState.isPresentingConfirmationAlert = true
        defer {
            isShowingAbortAlert = false
            appState.isPresentingConfirmationAlert = false
        }
        // Bring ClearGate to front even if inactive or running as accessory so the modal alert is never hidden behind other apps
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = L("alert.active_repair_title")
        alert.informativeText = L("alert.active_repair_message")
        alert.addButton(withTitle: L("alert.keep_running"))
        alert.addButton(withTitle: L("alert.force_quit"))
        let response = alert.runModal()
        return response == .alertSecondButtonReturn
    }

    // MARK: - Safe Esc Back-Navigation Monitor

    private func installEscNavigationMonitor() {
        escKeyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self,
                  event.keyCode == 53, // Esc
                  // Only check active chord modifiers (NOT `.deviceIndependentFlagsMask`, which includes `.capsLock`!)
                  event.modifierFlags.intersection([.command, .option, .control, .shift]).isEmpty,
                  let window = self.mainWindow,
                  window.isKeyWindow,
                  window.attachedSheet == nil,
                  self.appState.selectedTab != .workbench,
                  !self.appState.isRecordingHotKey,
                  !(window.firstResponder is NSText) else {
                return event
            }
            withAnimation(.easeInOut(duration: 0.16)) {
                self.appState.navigateBack()
            }
            return nil
        }
    }

    // MARK: - Main Window Lifecycle

    func showMainWindow() {
        if NSApp.activationPolicy() != .regular {
            NSApp.setActivationPolicy(.regular)
        }

        if let window = mainWindow {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }

        let contentView = MainView(appState: appState)
        let hostingController = NSHostingController(rootView: contentView)
        hostingController.sizingOptions = [.minSize]

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 500, height: 490),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "ClearGate"
        window.titleVisibility = .visible
        window.toolbarStyle = .unified
        window.titlebarSeparatorStyle = .automatic
        window.isMovableByWindowBackground = true
        window.isReleasedWhenClosed = false
        window.contentViewController = hostingController
        window.delegate = self

        let toolbar = NSToolbar(identifier: ToolbarID.toolbar)
        toolbar.delegate = self
        toolbar.displayMode = .iconOnly
        toolbar.allowsUserCustomization = false
        toolbar.autosavesConfiguration = false
        window.toolbar = toolbar

        // Apply initial content size & minSize AFTER attaching contentViewController & toolbar so NSHostingController doesn't reset frame
        window.minSize = NSSize(width: 460, height: 440)
        window.setContentSize(NSSize(width: 500, height: 490))
        window.center()
        window.setFrameAutosaveName("ClearGateUnifiedWindow")
        window.makeKeyAndOrderFront(nil)

        self.mainWindow = window
        syncToolbar(for: appState.selectedTab)
        NSApp.activate(ignoringOtherApps: true)
    }

    func toggleMainWindow() {
        if let window = mainWindow, window.isVisible && NSApp.isActive {
            window.orderOut(nil)
            appState.updateActivationPolicyIfNeeded()
        } else {
            showMainWindow()
        }
    }

    // MARK: - Native Unified NSToolbarDelegate & Validation

    func validateToolbarItem(_ item: NSToolbarItem) -> Bool {
        if item.itemIdentifier == ToolbarID.exportHistory || item.itemIdentifier == ToolbarID.clearHistory {
            return !appState.historyStore.records.isEmpty && !appState.hasActiveOperations
        }
        return true
    }

    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        if menuItem.action == #selector(menuToggleCommandDrawer) {
            return appState.showCommandDrawer || appState.selectedItem != nil
        }
        if menuItem.action == #selector(menuOpenFile) {
            return !appState.hasActiveOperations
        }
        return true
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [
            ToolbarID.back,
            .flexibleSpace,
            ToolbarID.history,
            ToolbarID.settings,
            ToolbarID.exportHistory,
            ToolbarID.clearHistory
        ]
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        itemIdentifiers(for: appState.selectedTab)
    }

    func toolbar(
        _ toolbar: NSToolbar,
        itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        switch itemIdentifier {
        case ToolbarID.back:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = L("common.back")
            item.paletteLabel = L("common.back")
            item.toolTip = L("toolbar.back_tooltip")
            item.isBordered = true
            item.isNavigational = true
            item.image = NSImage(systemSymbolName: "chevron.backward", accessibilityDescription: L("common.back"))
            item.target = self
            item.action = #selector(toolbarBack)
            return item

        case ToolbarID.history:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = L("tab.history")
            item.paletteLabel = L("tab.history")
            item.toolTip = L("toolbar.history_tooltip")
            item.isBordered = true
            item.image = NSImage(systemSymbolName: "clock.arrow.circlepath", accessibilityDescription: L("tab.history"))
            item.target = self
            item.action = #selector(menuTabHistory)
            return item

        case ToolbarID.settings:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = L("tab.settings")
            item.paletteLabel = L("tab.settings")
            item.toolTip = L("toolbar.settings_tooltip")
            item.isBordered = true
            item.image = NSImage(systemSymbolName: "gearshape", accessibilityDescription: L("tab.settings"))
            item.target = self
            item.action = #selector(menuOpenSettings)
            return item

        case ToolbarID.exportHistory:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = L("common.export")
            item.paletteLabel = L("common.export")
            item.toolTip = L("toolbar.export_tooltip")
            item.isBordered = true
            item.image = NSImage(systemSymbolName: "square.and.arrow.up", accessibilityDescription: L("common.export"))
            item.target = self
            item.action = #selector(toolbarExportHistory)
            return item

        case ToolbarID.clearHistory:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = L("common.clear")
            item.paletteLabel = L("common.clear")
            item.toolTip = L("toolbar.clear_tooltip")
            item.isBordered = true
            item.image = NSImage(systemSymbolName: "trash", accessibilityDescription: L("common.clear"))
            item.target = self
            item.action = #selector(toolbarClearHistory)
            return item

        default:
            return nil
        }
    }

    private func itemIdentifiers(for tab: MainTab) -> [NSToolbarItem.Identifier] {
        switch tab {
        case .workbench:
            return [.flexibleSpace, ToolbarID.history, ToolbarID.settings]
        case .history:
            return [ToolbarID.back, .flexibleSpace, ToolbarID.exportHistory, ToolbarID.clearHistory]
        case .system, .about:
            return [ToolbarID.back, .flexibleSpace]
        }
    }

    private func syncToolbar(for tab: MainTab, forceRebuild: Bool = false) {
        guard let window = mainWindow, let toolbar = window.toolbar else { return }

        switch tab {
        case .workbench:
            window.title = "ClearGate"
        case .history:
            window.title = L("tab.history")
        case .system:
            window.title = L("tab.settings")
        case .about:
            window.title = L("tab.about")
        }

        let desired = itemIdentifiers(for: tab)
        let current = toolbar.items.map(\.itemIdentifier)
        if forceRebuild || current != desired {
            while !toolbar.items.isEmpty {
                toolbar.removeItem(at: toolbar.items.count - 1)
            }
            for (index, id) in desired.enumerated() {
                toolbar.insertItem(withItemIdentifier: id, at: index)
            }
        }
        updateHistoryToolbarAvailability()
    }

    private func updateHistoryToolbarAvailability() {
        mainWindow?.toolbar?.validateVisibleItems()
    }

    @objc private func toolbarBack() {
        withAnimation(.easeInOut(duration: 0.16)) {
            appState.navigateBack()
        }
    }

    @objc private func toolbarExportHistory() {
        appState.exportHistoryMarkdown()
    }

    @objc private func toolbarClearHistory() {
        appState.confirmClearAllHistory()
    }

    // MARK: - Standard macOS Application Menu

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        // App menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        let aboutItem = NSMenuItem(title: L("menu.about"), action: #selector(menuOpenAbout), keyEquivalent: "")
        aboutItem.target = self
        appMenu.addItem(aboutItem)
        appMenu.addItem(.separator())
        let settingsItem = NSMenuItem(title: L("menu.settings"), action: #selector(menuOpenSettings), keyEquivalent: ",")
        settingsItem.target = self
        appMenu.addItem(settingsItem)
        appMenu.addItem(.separator())
        let servicesMenuItem = NSMenuItem(title: L("menu.services"), action: nil, keyEquivalent: "")
        let servicesMenu = NSMenu(title: L("menu.services"))
        servicesMenuItem.submenu = servicesMenu
        NSApp.servicesMenu = servicesMenu
        appMenu.addItem(servicesMenuItem)
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: L("menu.hide"), action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthers = NSMenuItem(title: L("menu.hide_others"), action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(hideOthers)
        appMenu.addItem(withTitle: L("menu.show_all"), action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: L("menu.quit"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // File menu
        let fileMenuItem = NSMenuItem()
        let fileMenu = NSMenu(title: L("menu.file"))
        let openItem = NSMenuItem(title: L("menu.add_files"), action: #selector(menuOpenFile), keyEquivalent: "o")
        openItem.target = self
        fileMenu.addItem(openItem)
        let finderSelItem = NSMenuItem(title: L("menu.load_finder_selection"), action: #selector(menuLoadFinderSelection), keyEquivalent: "f")
        finderSelItem.keyEquivalentModifierMask = [.command, .shift]
        finderSelItem.target = self
        fileMenu.addItem(finderSelItem)
        fileMenu.addItem(.separator())
        fileMenu.addItem(withTitle: L("menu.close_window"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        fileMenuItem.submenu = fileMenu
        mainMenu.addItem(fileMenuItem)

        // Edit menu
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: L("menu.edit"))
        editMenu.addItem(withTitle: L("menu.undo"), action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: L("menu.redo"), action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: L("menu.cut"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: L("menu.copy"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: L("menu.paste"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: L("menu.select_all"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // View menu
        let viewMenuItem = NSMenuItem()
        let viewMenu = NSMenu(title: L("menu.view"))
        let toggleConsole = NSMenuItem(title: L("menu.toggle_commands"), action: #selector(menuToggleCommandDrawer), keyEquivalent: "l")
        toggleConsole.target = self
        viewMenu.addItem(toggleConsole)
        viewMenu.addItem(.separator())
        let tab1 = NSMenuItem(title: L("tab.workbench"), action: #selector(menuTabWorkbench), keyEquivalent: "1")
        tab1.target = self
        viewMenu.addItem(tab1)
        let tab2 = NSMenuItem(title: L("tab.history"), action: #selector(menuTabHistory), keyEquivalent: "2")
        tab2.target = self
        viewMenu.addItem(tab2)
        let tab3 = NSMenuItem(title: L("tab.settings"), action: #selector(menuTabSystem), keyEquivalent: "3")
        tab3.target = self
        viewMenu.addItem(tab3)
        viewMenuItem.submenu = viewMenu
        mainMenu.addItem(viewMenuItem)

        // Window menu
        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: L("menu.window"))
        windowMenu.addItem(withTitle: L("menu.minimize"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: L("menu.zoom"), action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)

        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = windowMenu
    }

    @objc private func menuOpenAbout() {
        appState.openAbout()
        showMainWindow()
    }

    @objc private func menuOpenSettings() {
        appState.selectedTab = .system
        showMainWindow()
    }

    @objc private func menuOpenFile() {
        showMainWindow()
        appState.openFilePicker()
    }

    @objc private func menuLoadFinderSelection() {
        Task { await appState.triggerRepairFinderSelection(autoRunOverride: false) }
    }

    @objc private func menuToggleCommandDrawer() {
        if appState.showCommandDrawer {
            appState.showCommandDrawer = false
            return
        }
        guard appState.selectedItem != nil else { return }
        showMainWindow()
        appState.selectedTab = .workbench
        appState.toggleCommandInspector()
    }

    @objc private func menuTabWorkbench() {
        showMainWindow()
        appState.selectedTab = .workbench
    }

    @objc private func menuTabHistory() {
        showMainWindow()
        appState.selectedTab = .history
    }

    @objc private func menuTabSystem() {
        showMainWindow()
        appState.selectedTab = .system
    }
}
