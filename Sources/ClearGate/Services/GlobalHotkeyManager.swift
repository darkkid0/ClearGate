import Carbon
import Foundation

struct HotKeyRegistrationResult: Equatable {
    let toggleWindowStatus: OSStatus
    let repairFinderStatus: OSStatus
    let failedCombos: [HotKeyCombo]

    var allSucceeded: Bool { failedCombos.isEmpty }
}

/// Manages system-wide global hotkeys using Carbon `RegisterEventHotKey` (works without Accessibility permission).
/// Strictly `@MainActor`-isolated because Carbon Event Manager APIs must run on the main thread.
@MainActor
final class GlobalHotkeyManager {
    static let shared = GlobalHotkeyManager()

    private var eventHandlerRef: EventHandlerRef?
    private var toggleWindowHotKeyRef: EventHotKeyRef?
    private var repairFinderHotKeyRef: EventHotKeyRef?

    private var lastToggleWindow: HotKeyCombo = .defaultToggleWindow
    private var lastRepairFinder: HotKeyCombo = .defaultRepairFinder
    private var isSuspended: Bool = false

    var onToggleWindow: (() -> Void)?
    var onRepairFinderSelection: (() -> Void)?

    private let signature: OSType = 0x434C4754 // 'CLGT'
    private let toggleWindowID: UInt32 = 1
    private let repairFinderID: UInt32 = 2

    private init() {
        installHandler()
    }

    private func installHandler() {
        var eventType = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, event, userData -> OSStatus in
                guard let userData, let event else { return OSStatus(eventNotHandledErr) }
                let manager = Unmanaged<GlobalHotkeyManager>.fromOpaque(userData).takeUnretainedValue()
                var hotKeyID = EventHotKeyID()
                let paramStatus = GetEventParameter(
                    event,
                    EventParamName(kEventParamDirectObject),
                    EventParamType(typeEventHotKeyID),
                    nil,
                    MemoryLayout<EventHotKeyID>.size,
                    nil,
                    &hotKeyID
                )
                guard paramStatus == noErr else {
                    return OSStatus(eventNotHandledErr)
                }
                return MainActor.assumeIsolated {
                    guard hotKeyID.signature == manager.signature else {
                        return OSStatus(eventNotHandledErr)
                    }
                    manager.handleHotKey(id: hotKeyID.id)
                    return noErr
                }
            },
            1,
            &eventType,
            selfPtr,
            &eventHandlerRef
        )
        if status != noErr {
            fputs("ClearGate GlobalHotkeyManager: InstallEventHandler failed with OSStatus \(status)\n", stderr)
        }
    }

    @discardableResult
    func update(toggleWindow: HotKeyCombo, repairFinder: HotKeyCombo) -> HotKeyRegistrationResult {
        lastToggleWindow = toggleWindow
        lastRepairFinder = repairFinder

        guard !isSuspended else {
            unregisterAll()
            return HotKeyRegistrationResult(toggleWindowStatus: noErr, repairFinderStatus: noErr, failedCombos: [])
        }

        unregisterAll()

        var toggleStatus: OSStatus = noErr
        var repairStatus: OSStatus = noErr
        var failed: [HotKeyCombo] = []

        if toggleWindow.enabled {
            let id = EventHotKeyID(signature: signature, id: toggleWindowID)
            toggleStatus = RegisterEventHotKey(
                toggleWindow.keyCode,
                toggleWindow.modifiers,
                id,
                GetApplicationEventTarget(),
                0,
                &toggleWindowHotKeyRef
            )
            if toggleStatus != noErr {
                toggleWindowHotKeyRef = nil
                failed.append(toggleWindow)
            }
        }

        if repairFinder.enabled {
            let id = EventHotKeyID(signature: signature, id: repairFinderID)
            repairStatus = RegisterEventHotKey(
                repairFinder.keyCode,
                repairFinder.modifiers,
                id,
                GetApplicationEventTarget(),
                0,
                &repairFinderHotKeyRef
            )
            if repairStatus != noErr {
                repairFinderHotKeyRef = nil
                failed.append(repairFinder)
            }
        }

        return HotKeyRegistrationResult(
            toggleWindowStatus: toggleStatus,
            repairFinderStatus: repairStatus,
            failedCombos: failed
        )
    }

    /// Temporarily unregisters global hotkeys while the user is recording a new shortcut in Settings.
    func suspend() {
        isSuspended = true
        unregisterAll()
    }

    /// Resumes previously configured global hotkeys after shortcut recording ends.
    @discardableResult
    func resume() -> HotKeyRegistrationResult {
        isSuspended = false
        return update(toggleWindow: lastToggleWindow, repairFinder: lastRepairFinder)
    }

    func unregisterAll() {
        if let ref = toggleWindowHotKeyRef {
            UnregisterEventHotKey(ref)
            toggleWindowHotKeyRef = nil
        }
        if let ref = repairFinderHotKeyRef {
            UnregisterEventHotKey(ref)
            repairFinderHotKeyRef = nil
        }
    }

    private func handleHotKey(id: UInt32) {
        if id == toggleWindowID {
            onToggleWindow?()
        } else if id == repairFinderID {
            onRepairFinderSelection?()
        }
    }
}
