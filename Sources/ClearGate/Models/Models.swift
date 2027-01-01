import Foundation
import SwiftUI

// MARK: - Thread-Safe Cached Date Formatter

private final class CachedTimestampFormatter: @unchecked Sendable {
    static let shared = CachedTimestampFormatter()

    private let lock = NSLock()
    private let formatter: DateFormatter

    private init() {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.timeZone = .autoupdatingCurrent
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        self.formatter = df
    }

    func string(from date: Date) -> String {
        lock.lock()
        defer { lock.unlock() }
        return formatter.string(from: date)
    }
}

// MARK: - Repair Actions

enum RepairAction: String, Codable, CaseIterable, Identifiable, Hashable {
    case smartRepair
    case unquarantine
    case smartResign
    case fixPermissions
    case removeSignature
    case gatekeeperEnable
    case gatekeeperDisable

    var id: String { rawValue }

    var title: String {
        switch self {
        case .smartRepair: return L("action.smart_repair.title")
        case .unquarantine: return L("action.unquarantine.title")
        case .smartResign: return L("action.smart_resign.title")
        case .fixPermissions: return L("action.fix_permissions.title")
        case .removeSignature: return L("action.remove_signature.title")
        case .gatekeeperEnable: return L("action.gk_enable.title")
        case .gatekeeperDisable: return L("action.gk_disable.title")
        }
    }

    var shortTitle: String {
        switch self {
        case .smartRepair: return L("action.smart_repair.short")
        case .unquarantine: return L("action.unquarantine.short")
        case .smartResign: return L("action.smart_resign.short")
        case .fixPermissions: return L("action.fix_permissions.short")
        case .removeSignature: return L("action.remove_signature.short")
        case .gatekeeperEnable: return L("action.gk_enable.short")
        case .gatekeeperDisable: return L("action.gk_disable.short")
        }
    }

    var subtitle: String {
        switch self {
        case .smartRepair: return L("action.smart_repair.subtitle")
        case .unquarantine: return L("action.unquarantine.subtitle")
        case .smartResign: return L("action.smart_resign.subtitle")
        case .fixPermissions: return L("action.fix_permissions.subtitle")
        case .removeSignature: return L("action.remove_signature.subtitle")
        case .gatekeeperEnable: return L("action.gk_enable.subtitle")
        case .gatekeeperDisable: return L("action.gk_disable.subtitle")
        }
    }

    var systemImage: String {
        switch self {
        case .smartRepair: return "wand.and.stars"
        case .unquarantine: return "lock.open.fill"
        case .smartResign: return "signature"
        case .fixPermissions: return "terminal.fill"
        case .removeSignature: return "eraser.fill"
        case .gatekeeperEnable: return "checkmark.shield.fill"
        case .gatekeeperDisable: return "shield.slash.fill"
        }
    }

    var accentColor: Color {
        switch self {
        case .smartRepair: return .blue
        case .unquarantine: return .green
        case .smartResign: return .purple
        case .fixPermissions: return .orange
        case .removeSignature: return .red
        case .gatekeeperEnable: return .green
        case .gatekeeperDisable: return .orange
        }
    }

    static var targetActions: [RepairAction] {
        [.smartRepair, .unquarantine, .smartResign, .fixPermissions, .removeSignature]
    }
}

// MARK: - Signing Identity & Options

struct SigningIdentity: Identifiable, Hashable, Codable {
    let hash: String      // "-" for ad-hoc, or 40-char SHA-1 hash
    let name: String
    let isAdHoc: Bool

    var id: String { hash }

    var isDeveloperID: Bool {
        name.contains("Developer ID Application")
    }

    var isAppleDevelopment: Bool {
        name.contains("Apple Development")
    }

    var displayName: String {
        if isAdHoc {
            return L("sig.adhoc_display")
        }
        return name
    }

    static let adHoc = SigningIdentity(hash: "-", name: "Ad-Hoc", isAdHoc: true)
}

struct SigningOptions: Equatable, Codable {
    var identity: SigningIdentity = .adHoc
    var preserveEntitlements: Bool = true
    var stripRestrictedForAdHoc: Bool = true
    var useBottomUpSigning: Bool = true
    var hardenedRuntime: Bool = false
    var removeProvenance: Bool = false
    var unlockImmutable: Bool = true
    var autoLaunchAfterRepair: Bool = false
}

// MARK: - Target File Inspection

enum TargetFileKind: String, Codable {
    case appBundle = "应用程序 (.app)"
    case framework = "动态框架 (.framework)"
    case plugin = "系统/应用插件"
    case diskImage = "磁盘镜像 (.dmg)"
    case installerPackage = "安装包 (.pkg)"
    case machOBinary = "可执行文件 / 动态库"
    case directory = "文件夹"
    case other = "普通文件"

    var localizedName: String {
        switch self {
        case .appBundle: return L("file_kind.app")
        case .framework: return L("file_kind.framework")
        case .plugin: return L("file_kind.plugin")
        case .diskImage: return L("file_kind.dmg")
        case .installerPackage: return L("file_kind.pkg")
        case .machOBinary: return L("file_kind.macho")
        case .directory: return L("file_kind.directory")
        case .other: return L("file_kind.other")
        }
    }

    static let pluginExtensions: Set<String> = [
        "appex", "xpc", "plugin", "bundle", "vst", "vst3",
        "component", "au", "kext", "qlgenerator", "mdimporter",
        "saver", "prefpane", "systemextension", "dext"
    ]

    static let nestedBundleExtensions: Set<String> = pluginExtensions.union(["app", "framework"])

    var supportsCodeSigning: Bool {
        switch self {
        case .appBundle, .framework, .plugin, .machOBinary:
            return true
        case .diskImage, .installerPackage, .directory, .other:
            return false
        }
    }

    var systemImage: String {
        switch self {
        case .appBundle: return "app.dashed"
        case .framework: return "shippingbox.fill"
        case .plugin: return "puzzlepiece.extension.fill"
        case .diskImage: return "externaldrive.fill"
        case .installerPackage: return "archivebox.fill"
        case .machOBinary: return "cpu.fill"
        case .directory: return "folder.fill"
        case .other: return "doc.fill"
        }
    }
}

struct QuarantineInfo: Equatable, Codable {
    let rawValue: String
    let flagsHex: String
    let timestamp: Date?
    let agentName: String?
    let uuid: String?

    var formattedDate: String? {
        guard let timestamp else { return nil }
        return CachedTimestampFormatter.shared.string(from: timestamp)
    }

    static func parse(raw: String) -> QuarantineInfo {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: ";", omittingEmptySubsequences: false).map(String.init)
        let flagsHex = parts.indices.contains(0) ? parts[0] : ""
        var parsedDate: Date?
        if parts.indices.contains(1), let epoch = UInt64(parts[1], radix: 16), epoch > 0 {
            parsedDate = Date(timeIntervalSince1970: TimeInterval(epoch))
        }
        let agent = parts.indices.contains(2) && !parts[2].isEmpty ? parts[2] : nil
        let uuid = parts.indices.contains(3) && !parts[3].isEmpty ? parts[3] : nil
        return QuarantineInfo(
            rawValue: trimmed,
            flagsHex: flagsHex,
            timestamp: parsedDate,
            agentName: agent,
            uuid: uuid
        )
    }
}

enum SignatureHealth: Equatable, Codable {
    case validDeveloper(authority: String)
    case validAdHoc
    case invalid(reason: String)
    case unsigned
    case notApplicable

    var label: String {
        switch self {
        case .validDeveloper: return L("sig.valid_developer")
        case .validAdHoc: return L("sig.valid_adhoc")
        case .invalid: return L("sig.invalid")
        case .unsigned: return L("sig.unsigned")
        case .notApplicable: return L("sig.not_applicable")
        }
    }

    var color: Color {
        switch self {
        case .validDeveloper: return .green
        case .validAdHoc: return .blue
        case .invalid: return .red
        case .unsigned: return .orange
        case .notApplicable: return .secondary
        }
    }

    var systemImage: String {
        switch self {
        case .validDeveloper: return "checkmark.seal.fill"
        case .validAdHoc: return "signature"
        case .invalid: return "xmark.seal.fill"
        case .unsigned: return "exclamationmark.triangle.fill"
        case .notApplicable: return "minus.circle"
        }
    }
}

enum DiagnosisSeverity: String, Codable {
    case critical
    case warning
    case ok

    var color: Color {
        switch self {
        case .critical: return .red
        case .warning: return .orange
        case .ok: return .green
        }
    }

    var icon: String {
        switch self {
        case .critical: return "exclamationmark.octagon.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .ok: return "checkmark.circle.fill"
        }
    }
}

struct DiagnosisIssue: Identifiable, Equatable, Codable {
    let id: UUID
    let severity: DiagnosisSeverity
    let title: String
    let detail: String
    let recommendedAction: RepairAction?

    init(
        id: UUID = UUID(),
        severity: DiagnosisSeverity,
        title: String,
        detail: String,
        recommendedAction: RepairAction? = nil
    ) {
        self.id = id
        self.severity = severity
        self.title = title
        self.detail = detail
        self.recommendedAction = recommendedAction
    }
}

struct TargetInspection: Equatable {
    let url: URL
    let name: String
    let path: String
    let fileKind: TargetFileKind
    let bundleIdentifier: String?
    let version: String?
    let architectures: [String]
    let quarantine: QuarantineInfo?
    let hasProvenance: Bool
    let extendedAttributes: [String]
    let signatureHealth: SignatureHealth
    let signingAuthorities: [String]
    let teamID: String?
    let codeIdentifier: String?
    let isHardenedRuntime: Bool
    let gatekeeperSummary: String
    let gatekeeperAccepted: Bool?
    let entitlementsXML: String?
    let entitlementKeys: [String]
    let executablePath: String?
    let executableTargets: [URL]
    let isExecutableBitSet: Bool?
    let isImmutableLocked: Bool
    let nestedSignableCount: Int
    let isWritable: Bool
    let isOnReadOnlyVolume: Bool
    let requiresRosetta2Missing: Bool
    let issues: [DiagnosisIssue]
    let inspectedAt: Date

    init(
        url: URL,
        name: String,
        path: String,
        fileKind: TargetFileKind,
        bundleIdentifier: String?,
        version: String?,
        architectures: [String],
        quarantine: QuarantineInfo?,
        hasProvenance: Bool,
        extendedAttributes: [String],
        signatureHealth: SignatureHealth,
        signingAuthorities: [String],
        teamID: String?,
        codeIdentifier: String?,
        isHardenedRuntime: Bool,
        gatekeeperSummary: String,
        gatekeeperAccepted: Bool?,
        entitlementsXML: String?,
        entitlementKeys: [String],
        executablePath: String?,
        executableTargets: [URL],
        isExecutableBitSet: Bool?,
        isImmutableLocked: Bool,
        nestedSignableCount: Int,
        isWritable: Bool,
        isOnReadOnlyVolume: Bool = false,
        requiresRosetta2Missing: Bool = false,
        issues: [DiagnosisIssue],
        inspectedAt: Date
    ) {
        self.url = url
        self.name = name
        self.path = path
        self.fileKind = fileKind
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.architectures = architectures
        self.quarantine = quarantine
        self.hasProvenance = hasProvenance
        self.extendedAttributes = extendedAttributes
        self.signatureHealth = signatureHealth
        self.signingAuthorities = signingAuthorities
        self.teamID = teamID
        self.codeIdentifier = codeIdentifier
        self.isHardenedRuntime = isHardenedRuntime
        self.gatekeeperSummary = gatekeeperSummary
        self.gatekeeperAccepted = gatekeeperAccepted
        self.entitlementsXML = entitlementsXML
        self.entitlementKeys = entitlementKeys
        self.executablePath = executablePath
        self.executableTargets = executableTargets
        self.isExecutableBitSet = isExecutableBitSet
        self.isImmutableLocked = isImmutableLocked
        self.nestedSignableCount = nestedSignableCount
        self.isWritable = isWritable
        self.isOnReadOnlyVolume = isOnReadOnlyVolume
        self.requiresRosetta2Missing = requiresRosetta2Missing
        self.issues = issues
        self.inspectedAt = inspectedAt
    }

    var hasProblems: Bool {
        issues.contains { $0.severity == .critical || $0.severity == .warning }
    }

    var conciseSummary: String {
        var tags: [String] = []
        if isOnReadOnlyVolume {
            tags.append(L("diag.readonly_volume"))
        }
        if quarantine != nil {
            tags.append(L("diag.quarantined"))
        }
        switch signatureHealth {
        case .invalid:
            tags.append(L("diag.sig_invalid"))
        case .unsigned:
            tags.append(L("diag.sig_unsigned"))
        case .validDeveloper, .validAdHoc, .notApplicable:
            break
        }
        if isExecutableBitSet == false {
            tags.append(L("diag.missing_exec"))
        }
        if isImmutableLocked {
            tags.append(L("diag.locked"))
        }
        if requiresRosetta2Missing {
            tags.append(L("diag.rosetta_missing"))
        }
        if issues.contains(where: { $0.title == L("inspect.issue_missing_title") }) {
            return L("diag.missing_target")
        }
        if tags.isEmpty {
            return fileKind.supportsCodeSigning ? L("diag.healthy_app") : L("diag.healthy_file")
        }
        return tags.joined(separator: " · ")
    }

    var recommendedAction: RepairAction {
        if let critical = issues.first(where: { $0.severity == .critical && $0.recommendedAction != nil })?.recommendedAction {
            return critical
        }
        if let first = issues.first(where: { $0.recommendedAction != nil })?.recommendedAction {
            return first
        }
        return fileKind.supportsCodeSigning ? .smartRepair : .unquarantine
    }
}

// MARK: - Command Execution Trace & History

struct CommandExecutionStep: Identifiable, Equatable, Codable {
    let id: UUID
    let title: String
    let command: String
    var stdout: String
    var stderr: String
    var exitCode: Int32
    var durationMs: Int
    var usedAdminPrivileges: Bool
    var isPreview: Bool
    var isRunning: Bool
    let timestamp: Date

    init(
        id: UUID = UUID(),
        title: String,
        command: String,
        stdout: String = "",
        stderr: String = "",
        exitCode: Int32 = 0,
        durationMs: Int = 0,
        usedAdminPrivileges: Bool = false,
        isPreview: Bool = false,
        isRunning: Bool = false,
        timestamp: Date = Date()
    ) {
        self.id = id
        self.title = title
        self.command = command
        self.stdout = stdout
        self.stderr = stderr
        self.exitCode = exitCode
        self.durationMs = durationMs
        self.usedAdminPrivileges = usedAdminPrivileges
        self.isPreview = isPreview
        self.isRunning = isRunning
        self.timestamp = timestamp
    }

    var succeeded: Bool {
        !isRunning && !isPreview && exitCode == 0
    }
}

enum QueueItemStatus: Equatable {
    case idle
    case running(RepairAction)
    case succeeded(String)
    case failed(String)

    var isRunning: Bool {
        if case .running = self { return true }
        return false
    }
}

struct TargetQueueItem: Identifiable {
    let id: UUID
    let url: URL
    var verifiedLaunchURL: URL?
    var inspection: TargetInspection?
    var isInspecting: Bool
    var status: QueueItemStatus
    var lastAction: RepairAction?
    var steps: [CommandExecutionStep]
    var previewSteps: [CommandExecutionStep]
    var externalWarning: String?

    init(id: UUID = UUID(), url: URL, externalWarning: String? = nil) {
        self.id = id
        self.url = url
        self.verifiedLaunchURL = nil
        self.inspection = nil
        self.isInspecting = true
        self.status = .idle
        self.lastAction = nil
        self.steps = []
        self.previewSteps = []
        self.externalWarning = externalWarning
    }

    var displayName: String {
        inspection?.name ?? url.lastPathComponent
    }
}

struct HistoryRecord: Identifiable, Codable, Equatable {
    let id: UUID
    let timestamp: Date
    let targetName: String
    let targetPath: String
    let action: RepairAction
    let succeeded: Bool
    let summary: String
    let steps: [CommandExecutionStep]

    init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        targetName: String,
        targetPath: String,
        action: RepairAction,
        succeeded: Bool,
        summary: String,
        steps: [CommandExecutionStep]
    ) {
        self.id = id
        self.timestamp = timestamp
        self.targetName = targetName
        self.targetPath = targetPath
        self.action = action
        self.succeeded = succeeded
        self.summary = summary
        self.steps = steps
    }

    var formattedTimestamp: String {
        CachedTimestampFormatter.shared.string(from: timestamp)
    }

    var allCommandsScript: String {
        steps
            .filter { !$0.command.isEmpty }
            .map { "# \($0.title)\n\($0.command)" }
            .joined(separator: "\n\n")
    }
}

// MARK: - Hotkey Configuration

struct HotKeyCombo: Codable, Equatable {
    var keyCode: UInt32
    var modifiers: UInt32 // Carbon modifier flags (cmdKey, optionKey, controlKey, shiftKey)
    var enabled: Bool

    // Default: Option + Command + S (kVK_ANSI_S = 1)
    static let defaultToggleWindow = HotKeyCombo(keyCode: 1, modifiers: 256 | 2048, enabled: true)
    // Default: Control + Option + Command + R (kVK_ANSI_R = 15)
    static let defaultRepairFinder = HotKeyCombo(keyCode: 15, modifiers: 256 | 2048 | 4096, enabled: true)

    var displayString: String {
        var parts = ""
        if modifiers & 4096 != 0 { parts += "⌃" } // controlKey
        if modifiers & 2048 != 0 { parts += "⌥" } // optionKey
        if modifiers & 512 != 0 { parts += "⇧" }  // shiftKey
        if modifiers & 256 != 0 { parts += "⌘" }  // cmdKey
        parts += HotKeyCombo.keyName(for: keyCode)
        return parts
    }

    static let supportedKeyNames: [UInt32: String] = [
        0: "A", 1: "S", 2: "D", 3: "F", 4: "H", 5: "G", 6: "Z", 7: "X",
        8: "C", 9: "V", 11: "B", 12: "Q", 13: "W", 14: "E", 15: "R",
        16: "Y", 17: "T", 18: "1", 19: "2", 20: "3", 21: "4", 22: "6",
        23: "5", 24: "=", 25: "9", 26: "7", 27: "-", 28: "8", 29: "0",
        30: "]", 31: "O", 32: "U", 33: "[", 34: "I", 35: "P", 37: "L",
        38: "J", 39: "'", 40: "K", 41: ";", 42: "\\", 43: ",", 44: "/",
        45: "N", 46: "M", 47: ".", 49: "Space", 50: "`",
        122: "F1", 120: "F2", 99: "F3", 118: "F4", 96: "F5", 97: "F6",
        98: "F7", 100: "F8", 101: "F9", 109: "F10", 103: "F11", 111: "F12"
    ]

    static func isSupportedKeyCode(_ keyCode: UInt32) -> Bool {
        supportedKeyNames[keyCode] != nil
    }

    /// Rejects bare macOS system-critical shortcuts (`⌘Q`, `⌘W`, `⌘H`, `⌘M`, `⌘,`, `⌘Tab`, `⌘Space`, `⌥⌘H`).
    static func isReservedSystemShortcut(keyCode: UInt32, modifiers: UInt32) -> Bool {
        let cmdOnly: UInt32 = 256 // cmdKey
        let cmdOption: UInt32 = 256 | 2048
        if modifiers == cmdOnly {
            // Q(12), W(13), H(4), M(46), ,(43), Tab(48), Space(49), C(8), V(9), X(7), A(0), Z(6)
            let reservedCmdKeys: Set<UInt32> = [12, 13, 4, 46, 43, 48, 49, 8, 9, 7, 0, 6]
            return reservedCmdKeys.contains(keyCode)
        }
        if modifiers == cmdOption && keyCode == 4 { // ⌥⌘H Hide Others
            return true
        }
        return false
    }

    static func keyName(for keyCode: UInt32) -> String {
        supportedKeyNames[keyCode] ?? "Key(\(keyCode))"
    }
}

// MARK: - Navigation Tabs

enum MainTab: String, CaseIterable, Identifiable {
    case workbench = "workbench"
    case history = "history"
    case system = "settings"
    case about = "about"

    var id: String { rawValue }

    var localizedTitle: String {
        switch self {
        case .workbench: return L("tab.workbench")
        case .history: return L("tab.history")
        case .system: return L("tab.settings")
        case .about: return L("tab.about")
        }
    }

    var systemImage: String {
        switch self {
        case .workbench: return "wrench.and.screwdriver.fill"
        case .history: return "clock.arrow.circlepath"
        case .system: return "gearshape.2.fill"
        case .about: return "info.circle.fill"
        }
    }
}
