import AppKit
import SwiftUI

/// Custom drag-and-drop overlay view placed inside the NSStatusBarButton so users can drop `.app` / files directly onto the menu bar icon.
final class StatusItemDropOverlayView: NSView {
    var onFilesDropped: (([URL]) -> Void)?
    var onClick: ((NSEvent) -> Void)?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        registerForDraggedTypes([.fileURL])
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func mouseDown(with event: NSEvent) {
        onClick?(event)
    }

    override func rightMouseDown(with event: NSEvent) {
        onClick?(event)
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        return extractFileURLs(from: sender).isEmpty ? [] : .copy
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        let urls = extractFileURLs(from: sender)
        guard !urls.isEmpty else { return false }
        onFilesDropped?(urls)
        return true
    }

    private func extractFileURLs(from info: NSDraggingInfo) -> [URL] {
        guard let items = info.draggingPasteboard.readObjects(
            forClasses: [NSURL.self],
            options: [.urlReadingFileURLsOnly: true]
        ) as? [URL] else {
            return []
        }
        return items.map(\.standardizedFileURL)
    }
}

@MainActor
final class MenuBarController: NSObject, NSPopoverDelegate {
    private var statusItem: NSStatusItem?
    private let popover = NSPopover()
    private weak var appState: AppState?
    private var lastTransientCloseTime: TimeInterval = 0

    init(appState: AppState) {
        self.appState = appState
        super.init()
        popover.behavior = .transient
        popover.animates = true
        popover.delegate = self
    }

    func setVisible(_ visible: Bool) {
        if visible {
            if statusItem == nil {
                setupStatusItem()
            }
        } else {
            closePopover()
            popover.contentViewController = nil
            if let item = statusItem {
                NSStatusBar.system.removeStatusItem(item)
                statusItem = nil
            }
        }
    }

    func refreshLocalization() {
        statusItem?.button?.toolTip = L("popover.status_tooltip")
    }

    // MARK: - NSPopoverDelegate

    func popoverWillClose(_ notification: Notification) {
        lastTransientCloseTime = ProcessInfo.processInfo.systemUptime
    }

    func popoverDidClose(_ notification: Notification) {
        // Release hosting controller when closed so SwiftUI view unsubscribes cleanly
        popover.contentViewController = nil
    }

    private func setupStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = item.button {
            let image = NSImage(
                systemSymbolName: AppSymbols.shieldCheckmark,
                accessibilityDescription: "ClearGate"
            ) ?? NSImage(
                systemSymbolName: "checkmark.shield",
                accessibilityDescription: "ClearGate"
            )
            image?.isTemplate = true
            button.image = image
            button.toolTip = L("popover.status_tooltip")
            // Support keyboard (Ctrl+F8) and VoiceOver (VO+Space) activation in addition to mouse overlay
            button.target = self
            button.action = #selector(statusItemButtonAction)

            let overlay = StatusItemDropOverlayView(frame: button.bounds)
            overlay.autoresizingMask = [.width, .height]
            overlay.onClick = { [weak self] event in
                self?.handleStatusItemClick(event: event)
            }
            overlay.onFilesDropped = { [weak self] urls in
                guard let self, let appState = self.appState else { return }
                appState.addTargets(urls)
                self.showPopover()
            }
            button.addSubview(overlay)
        }
        self.statusItem = item
    }

    @objc private func statusItemButtonAction() {
        togglePopover()
    }

    private func handleStatusItemClick(event: NSEvent) {
        let isRightClick = event.type == .rightMouseDown || event.modifierFlags.contains(.control)
        if isRightClick {
            showContextMenu()
        } else {
            togglePopover()
        }
    }

    func togglePopover() {
        if popover.isShown {
            closePopover()
            return
        }
        // `.transient` closes the popover on the same mouseDown event just before `StatusItemDropOverlayView.mouseDown`
        // runs; suppress immediate re-opening so clicking the status icon toggles cleanly closed.
        let elapsedSinceClose = ProcessInfo.processInfo.systemUptime - lastTransientCloseTime
        if elapsedSinceClose < 0.22 {
            return
        }
        showPopover()
    }

    func showPopover() {
        guard let button = statusItem?.button, let appState else { return }
        if popover.contentViewController == nil {
            let host = NSHostingController(
                rootView: MenuBarPopoverView(
                    appState: appState,
                    onOpenMainWindow: { [weak self, weak appState] in
                        self?.closePopover()
                        appState?.activateMainWindow()
                    },
                    onDismissPopover: { [weak self] in
                        self?.closePopover()
                    }
                )
            )
            host.sizingOptions = .preferredContentSize
            popover.contentViewController = host
        }
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        NSApp.activate(ignoringOtherApps: true)
    }

    func closePopover() {
        if popover.isShown {
            popover.performClose(nil)
        }
    }

    private func showContextMenu() {
        guard let statusItem, let appState else { return }
        closePopover()
        let menu = NSMenu()

        let openItem = NSMenuItem(title: L("popover.menu_open_main"), action: #selector(menuOpenMain), keyEquivalent: "")
        openItem.target = self
        menu.addItem(openItem)

        let repairFinder = NSMenuItem(title: L("popover.menu_repair_finder"), action: #selector(menuRepairFinder), keyEquivalent: "")
        repairFinder.target = self
        menu.addItem(repairFinder)

        menu.addItem(.separator())

        let gkLabel = appState.gatekeeperEnabled == true
            ? L("popover.menu_gk_on")
            : (appState.gatekeeperEnabled == false ? L("popover.menu_gk_off") : L("popover.menu_gk_unknown"))
        let gkStatus = NSMenuItem(title: gkLabel, action: nil, keyEquivalent: "")
        gkStatus.isEnabled = false
        menu.addItem(gkStatus)

        let historyItem = NSMenuItem(title: L("popover.menu_history"), action: #selector(menuOpenHistory), keyEquivalent: "")
        historyItem.target = self
        menu.addItem(historyItem)

        let aboutItem = NSMenuItem(title: L("popover.menu_about"), action: #selector(menuOpenAbout), keyEquivalent: "")
        aboutItem.target = self
        menu.addItem(aboutItem)

        menu.addItem(.separator())

        let quitItem = NSMenuItem(title: L("popover.menu_quit"), action: #selector(menuQuit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    @objc private func menuOpenMain() {
        appState?.activateMainWindow()
    }

    @objc private func menuRepairFinder() {
        Task { @MainActor in
            await appState?.triggerRepairFinderSelection(autoRunOverride: true)
        }
    }

    @objc private func menuOpenHistory() {
        appState?.selectedTab = .history
        appState?.activateMainWindow()
    }

    @objc private func menuOpenAbout() {
        appState?.openAbout()
        appState?.activateMainWindow()
    }

    @objc private func menuQuit() {
        NSApp.terminate(nil)
    }
}
