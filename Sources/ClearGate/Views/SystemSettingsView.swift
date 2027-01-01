import AppKit
import Carbon
import SwiftUI

struct SystemSettingsView: View {
    @ObservedObject var appState: AppState
    @ObservedObject private var localeState = AppLocaleState.shared
    @State private var showAdvancedSigning = false
    @State private var showURLSchemeHelp = false
    @State private var activeRecorderID: String?

    private var languageOptions: [AppMenuPicker<String>.Option] {
        let systemOpt = AppMenuPicker<String>.Option(
            value: LocalizationManager.systemLanguageCode,
            label: L("settings.language_system")
        )
        let builtIn = LocalizationManager.shared.availableLocales.map {
            AppMenuPicker<String>.Option(value: $0.code, label: $0.nativeName)
        }
        return [systemOpt] + builtIn
    }

    private var gatekeeperBadgeText: String {
        if !appState.hasCheckedGatekeeper {
            return L("common.checking")
        }
        if appState.gatekeeperEnabled == true {
            return L("settings.gk_enabled")
        }
        if appState.gatekeeperEnabled == false {
            return L("settings.gk_disabled")
        }
        return L("common.unknown")
    }

    private var gatekeeperBadgeColor: Color {
        if !appState.hasCheckedGatekeeper { return .secondary }
        if appState.gatekeeperEnabled == true { return .green }
        if appState.gatekeeperEnabled == false { return .orange }
        return .secondary
    }

    var body: some View {
        let _ = localeState.revision
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                // 1. Language
                SettingsSectionCard(L("settings.section_general")) {
                    SettingsRow(
                        L("settings.language"),
                        subtitle: L("settings.language_sub", LocalizationManager.shared.availableLocales.count)
                    ) {
                        AppMenuPicker(
                            selection: $appState.selectedLanguageCode,
                            options: languageOptions,
                            icon: "globe",
                            width: 176,
                            height: 28,
                            fallbackLabel: { _ in L("settings.language_system") }
                        )
                    }
                }

                // 2. Clean Exit & Resident Behavior
                SettingsSectionCard(
                    L("settings.section_lifecycle"),
                    footer: appState.showMenuBarIcon
                        ? L("settings.lifecycle_footer_resident")
                        : L("settings.lifecycle_footer_clean")
                ) {
                    SettingsRow(
                        L("settings.menubar_icon"),
                        subtitle: L("settings.menubar_icon_sub")
                    ) {
                        Toggle(L("settings.menubar_icon"), isOn: $appState.showMenuBarIcon)
                            .toggleStyle(AppSwitchStyle(expand: false, hideLabel: true))
                            .accessibilityLabel(L("settings.menubar_icon"))
                    }

                    if appState.showMenuBarIcon {
                        SettingsDivider()

                        Toggle(L("settings.hide_dock"), isOn: $appState.hideDockWhenClosed)
                            .toggleStyle(AppSwitchStyle())
                            .padding(.horizontal, 14)
                            .frame(height: 44)
                    }

                    SettingsDivider()

                    Toggle(L("settings.launch_at_login"), isOn: Binding(
                        get: { appState.launchAtLoginEnabled },
                        set: { appState.setLaunchAtLogin($0) }
                    ))
                    .toggleStyle(AppSwitchStyle())
                    .disabled(appState.hasActiveOperations)
                    .padding(.horizontal, 14)
                    .frame(height: 44)
                }

                // 3. Repair & Signing Options
                SettingsSectionCard(L("settings.section_repair")) {
                    SettingsRow(
                        L("workbench.opt_auto_launch"),
                        subtitle: L("settings.auto_launch_sub")
                    ) {
                        Toggle(L("workbench.opt_auto_launch"), isOn: $appState.signingOptions.autoLaunchAfterRepair)
                            .toggleStyle(AppSwitchStyle(expand: false, hideLabel: true))
                            .accessibilityLabel(L("workbench.opt_auto_launch"))
                    }

                    SettingsDivider()

                    SettingsRow(L("workbench.signing_cert_section")) {
                        HStack(spacing: 6) {
                            AppMenuPicker(
                                selection: $appState.signingOptions.identity,
                                options: appState.signingIdentities.map { .init(value: $0, label: $0.displayName) },
                                icon: "signature",
                                width: 216,
                                height: 28,
                                fallbackLabel: { $0.displayName }
                            )

                            ToolbarIconButton(systemName: "arrow.clockwise", help: L("workbench.rescan_certs"), size: 28) {
                                Task { await appState.reloadSigningIdentities() }
                            }
                        }
                    }

                    SettingsDivider()

                    Button {
                        withAnimation(.easeInOut(duration: 0.16)) {
                            showAdvancedSigning.toggle()
                        }
                    } label: {
                        HStack(spacing: 10) {
                            Text(L("settings.signing_advanced_toggle"))
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundColor(.primary)
                            Spacer()
                            Image(systemName: showAdvancedSigning ? "chevron.up" : "chevron.down")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundColor(.secondary)
                        }
                        .padding(.horizontal, 14)
                        .frame(height: 44)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    if showAdvancedSigning {
                        SettingsDivider()

                        Toggle(L("workbench.opt_preserve_ent"), isOn: $appState.signingOptions.preserveEntitlements)
                            .toggleStyle(AppSwitchStyle())
                            .padding(.horizontal, 14)
                            .frame(height: 42)

                        SettingsDivider()

                        Toggle(L("workbench.opt_strip_restricted"), isOn: $appState.signingOptions.stripRestrictedForAdHoc)
                            .toggleStyle(AppSwitchStyle())
                            .disabled(!appState.signingOptions.preserveEntitlements || !appState.signingOptions.identity.isAdHoc)
                            .padding(.horizontal, 14)
                            .frame(height: 42)

                        SettingsDivider()

                        Toggle(L("workbench.opt_bottom_up"), isOn: $appState.signingOptions.useBottomUpSigning)
                            .toggleStyle(AppSwitchStyle())
                            .padding(.horizontal, 14)
                            .frame(height: 42)

                        SettingsDivider()

                        Toggle(L("workbench.opt_unlock_immutable"), isOn: $appState.signingOptions.unlockImmutable)
                            .toggleStyle(AppSwitchStyle())
                            .padding(.horizontal, 14)
                            .frame(height: 42)

                        SettingsDivider()

                        Toggle(L("workbench.opt_remove_provenance"), isOn: $appState.signingOptions.removeProvenance)
                            .toggleStyle(AppSwitchStyle())
                            .padding(.horizontal, 14)
                            .frame(height: 42)

                        if !appState.signingOptions.identity.isAdHoc {
                            SettingsDivider()

                            Toggle(L("workbench.opt_hardened_runtime"), isOn: $appState.signingOptions.hardenedRuntime)
                                .toggleStyle(AppSwitchStyle())
                                .padding(.horizontal, 14)
                                .frame(height: 42)
                        }
                    }
                }

                // 4. System Gatekeeper
                SettingsSectionCard(
                    L("settings.section_security"),
                    footer: L("settings.security_footer")
                ) {
                    SettingsRow(
                        "Gatekeeper",
                        badgeText: gatekeeperBadgeText,
                        badgeColor: gatekeeperBadgeColor,
                        subtitle: L("settings.gk_sub")
                    ) {
                        HStack(spacing: 8) {
                            Button(L("settings.privacy_settings")) {
                                appState.openSecuritySettings()
                            }
                            .buttonStyle(AppButtonStyle(.secondary, size: .compact))

                            if appState.gatekeeperEnabled == true {
                                Button(L("settings.gk_disable_btn")) {
                                    Task { await appState.toggleGatekeeper(enable: false) }
                                }
                                .buttonStyle(AppButtonStyle(.destructive, size: .compact))
                                .disabled(appState.hasActiveOperations || !appState.hasCheckedGatekeeper)
                            } else {
                                Button(L("settings.gk_enable_btn")) {
                                    Task { await appState.toggleGatekeeper(enable: true) }
                                }
                                .buttonStyle(AppButtonStyle(.primary, size: .compact, accent: .green))
                                .disabled(appState.hasActiveOperations || !appState.hasCheckedGatekeeper)
                            }
                        }
                    }
                }

                // 5. Finder Integration
                SettingsSectionCard(
                    L("settings.section_finder"),
                    footer: L("settings.finder_footer")
                ) {
                    SettingsRow(
                        L("settings.finder_ext"),
                        badgeText: appState.finderExtensionEnabled
                            ? L("settings.finder_ext_enabled")
                            : L("settings.finder_ext_disabled"),
                        badgeColor: appState.finderExtensionEnabled ? .green : .orange,
                        subtitle: L("settings.finder_ext_sub")
                    ) {
                        if appState.finderExtensionEnabled {
                            Button(appState.isUpdatingFinderExtension ? L("common.processing") : L("common.disable")) {
                                Task { await appState.toggleFinderExtension(enable: false) }
                            }
                            .buttonStyle(AppButtonStyle(.destructive, size: .compact))
                            .disabled(appState.isUpdatingFinderExtension || appState.hasActiveOperations)
                        } else {
                            Button(appState.isUpdatingFinderExtension ? L("common.enabling") : L("common.enable")) {
                                Task { await appState.toggleFinderExtension(enable: true) }
                            }
                            .buttonStyle(AppButtonStyle(.primary, size: .compact))
                            .disabled(appState.isUpdatingFinderExtension || appState.hasActiveOperations)
                        }
                    }

                    SettingsDivider()

                    Toggle(L("settings.finder_watch_dmg"), isOn: $appState.watchMountedVolumesInFinder)
                        .toggleStyle(AppSwitchStyle())
                        .disabled(!appState.finderExtensionEnabled)
                        .padding(.horizontal, 14)
                        .frame(height: 44)

                    SettingsDivider()

                    SettingsRow(
                        L("settings.finder_services"),
                        subtitle: L("settings.finder_services_sub")
                    ) {
                        Button(L("settings.finder_refresh_services")) {
                            Task {
                                await FinderBridge.refreshServicesRegistry()
                                appState.showBanner(L("settings.finder_services_refreshed"))
                            }
                        }
                        .buttonStyle(AppButtonStyle(.secondary, size: .compact))
                    }
                }

                // 6. Global Hotkeys
                SettingsSectionCard(L("settings.section_hotkeys")) {
                    SettingsRow(L("settings.hotkey_toggle_window")) {
                        HotKeyRecorderControl(
                            recorderID: "toggleWindow",
                            accessibilityTitle: L("settings.hotkey_toggle_window"),
                            activeRecorderID: $activeRecorderID,
                            combo: $appState.toggleWindowHotKey,
                            otherCombo: { appState.repairFinderHotKey },
                            onRecordingChange: { recording in
                                appState.isRecordingHotKey = recording
                            },
                            onValidationError: { msg in
                                appState.showBanner(msg, isError: true)
                            }
                        )
                    }

                    SettingsDivider()

                    SettingsRow(L("settings.hotkey_finder")) {
                        HotKeyRecorderControl(
                            recorderID: "repairFinder",
                            accessibilityTitle: L("settings.hotkey_finder"),
                            activeRecorderID: $activeRecorderID,
                            combo: $appState.repairFinderHotKey,
                            otherCombo: { appState.toggleWindowHotKey },
                            onRecordingChange: { recording in
                                appState.isRecordingHotKey = recording
                            },
                            onValidationError: { msg in
                                appState.showBanner(msg, isError: true)
                            }
                        )
                    }

                    SettingsDivider()

                    Toggle(L("settings.hotkey_autorun"), isOn: $appState.finderHotkeyAutoRun)
                        .toggleStyle(AppSwitchStyle())
                        .padding(.horizontal, 14)
                        .frame(height: 44)
                }

                // 7. Automation
                SettingsSectionCard(L("settings.section_automation")) {
                    VStack(alignment: .leading, spacing: 0) {
                        Button {
                            withAnimation(.easeInOut(duration: 0.16)) {
                                showURLSchemeHelp.toggle()
                            }
                        } label: {
                            HStack(spacing: 10) {
                                Text(L("settings.url_scheme_title"))
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundColor(.primary)
                                Spacer()
                                Image(systemName: showURLSchemeHelp ? "chevron.up" : "chevron.down")
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .foregroundColor(.secondary)
                            }
                            .padding(.horizontal, 14)
                            .frame(height: 44)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        if showURLSchemeHelp {
                            SettingsDivider()
                            VStack(alignment: .leading, spacing: 6) {
                                Text(L("settings.url_scheme_desc"))
                                    .font(.system(size: 11))
                                    .foregroundColor(.secondary)

                                ForEach([
                                    "cleargate://inspect?path=/Applications/Target.app",
                                    "cleargate://repair?path=/Applications/Target.app"
                                ], id: \.self) { example in
                                    Text(example)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundColor(.primary.opacity(0.86))
                                        .textSelection(.enabled)
                                        .padding(.horizontal, 9)
                                        .padding(.vertical, 6)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(
                                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                                .fill(Color.primary.opacity(0.045))
                                        )
                                }
                            }
                            .padding(14)
                        }
                    }
                }

                // 8. Privacy & Local Data Self-Cleanup
                SettingsSectionCard(
                    L("settings.section_privacy"),
                    footer: L("settings.privacy_footer")
                ) {
                    SettingsRow(
                        L("settings.incognito_mode"),
                        subtitle: L("settings.incognito_mode_sub")
                    ) {
                        Toggle(L("settings.incognito_mode"), isOn: $appState.incognitoMode)
                            .toggleStyle(AppSwitchStyle(expand: false, hideLabel: true))
                            .accessibilityLabel(L("settings.incognito_mode"))
                    }

                    SettingsDivider()

                    SettingsRow(
                        L("settings.purge_data_title"),
                        subtitle: L("settings.purge_data_sub")
                    ) {
                        Button(L("settings.purge_data_btn")) {
                            Task { await appState.purgeAllLocalDataAndQuit() }
                        }
                        .buttonStyle(AppButtonStyle(.destructive, size: .compact))
                        .disabled(appState.hasActiveOperations)
                    }
                }

                // 9. About & License
                SettingsSectionCard(L("settings.section_about")) {
                    Button {
                        withAnimation(.easeInOut(duration: 0.16)) {
                            appState.openAbout()
                        }
                    } label: {
                        SettingsRow(
                            L("settings.about_row_title"),
                            badgeText: AppInfo.licenseShortName,
                            badgeColor: .red,
                            subtitle: L("settings.about_row_sub")
                        ) {
                            HStack(spacing: 6) {
                                Text("v\(AppInfo.shortVersion)")
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .foregroundColor(.secondary)
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .foregroundColor(.secondary.opacity(0.75))
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(20)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            Task { await appState.refreshSystemStatus() }
        }
        .onDisappear {
            if activeRecorderID != nil {
                activeRecorderID = nil
                appState.isRecordingHotKey = false
                _ = GlobalHotkeyManager.shared.resume()
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await appState.refreshSystemStatus() }
        }
    }
}

// MARK: - Aligned Keycap HotKey Recorder (Exact 28pt height matching AppButtonStyle .compact)

struct HotKeyRecorderControl: View {
    let recorderID: String
    let accessibilityTitle: String
    @Binding var activeRecorderID: String?
    @Binding var combo: HotKeyCombo
    let otherCombo: () -> HotKeyCombo
    let onRecordingChange: (Bool) -> Void
    let onValidationError: (String) -> Void

    @ObservedObject private var localeState = AppLocaleState.shared
    @State private var isHovered = false
    @State private var monitor: Any?

    private var isRecording: Bool {
        activeRecorderID == recorderID
    }

    var body: some View {
        let _ = localeState.revision
        HStack(alignment: .center, spacing: 10) {
            Toggle(accessibilityTitle, isOn: $combo.enabled)
                .toggleStyle(AppSwitchStyle(expand: false, hideLabel: true))
                .accessibilityLabel(accessibilityTitle)

            Button {
                if isRecording {
                    stopRecording()
                } else {
                    startRecording()
                }
            } label: {
                Text(isRecording ? L("settings.hotkey_press_prompt") : combo.displayString)
                    .font(.system(size: 12, weight: .medium))
                    .tracking(isRecording ? 0 : 1.4)
                    .lineLimit(1)
                    .foregroundColor(isRecording ? .accentColor : (combo.enabled ? .primary : .secondary))
                    .padding(.horizontal, 8)
                    .frame(minWidth: 112)
                    .frame(height: 28)
                    .background(
                        RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                            .fill(
                                isRecording
                                    ? Color.accentColor.opacity(0.11)
                                    : Color(nsColor: .controlBackgroundColor)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                    .fill(!isRecording && isHovered && combo.enabled ? Color.primary.opacity(0.045) : Color.clear)
                            )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                            .strokeBorder(
                                isRecording
                                    ? Color.accentColor.opacity(0.85)
                                    : Color.primary.opacity(isHovered && combo.enabled ? 0.22 : 0.14),
                                lineWidth: isRecording ? 1.25 : 0.75
                            )
                    )
                    .shadow(color: Color.black.opacity(0.045), radius: 1, x: 0, y: 0.5)
                    .contentShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
            }
            .buttonStyle(.plain)
            .opacity(combo.enabled ? 1.0 : 0.45)
            .disabled(!combo.enabled)
            .onHover { isHovered = $0 }
        }
        .onChange(of: combo.enabled) { enabled in
            if !enabled && isRecording {
                stopRecording()
            }
        }
        .onChange(of: activeRecorderID) { currentActive in
            if currentActive != recorderID && monitor != nil {
                tearDownMonitorOnly()
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            if isRecording { stopRecording() }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didResignKeyNotification)) { _ in
            if isRecording { stopRecording() }
        }
        .onDisappear {
            if isRecording {
                stopRecording()
            } else {
                tearDownMonitorOnly()
            }
        }
    }

    private func startRecording() {
        activeRecorderID = recorderID
        onRecordingChange(true)
        GlobalHotkeyManager.shared.suspend()

        tearDownMonitorOnly()
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            if event.keyCode == 53 { // Esc cancels recording cleanly
                stopRecording()
                return nil
            }
            let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            var carbonMods: UInt32 = 0
            if flags.contains(.command) { carbonMods |= UInt32(cmdKey) }
            if flags.contains(.option) { carbonMods |= UInt32(optionKey) }
            if flags.contains(.control) { carbonMods |= UInt32(controlKey) }
            if flags.contains(.shift) { carbonMods |= UInt32(shiftKey) }

            guard carbonMods & UInt32(cmdKey | optionKey | controlKey) != 0 else {
                return nil
            }

            let keyCode = UInt32(event.keyCode)
            guard HotKeyCombo.isSupportedKeyCode(keyCode),
                  !HotKeyCombo.isReservedSystemShortcut(keyCode: keyCode, modifiers: carbonMods) else {
                onValidationError(L("banner.hotkey_reserved"))
                return nil
            }

            let liveOther = otherCombo()
            if liveOther.keyCode == keyCode && liveOther.modifiers == carbonMods {
                onValidationError(L("banner.hotkey_duplicate"))
                return nil
            }

            combo = HotKeyCombo(keyCode: keyCode, modifiers: carbonMods, enabled: true)
            stopRecording(notifyConflicts: true)
            return nil
        }
    }

    private func tearDownMonitorOnly() {
        if let monitor {
            NSEvent.removeMonitor(monitor)
            self.monitor = nil
        }
    }

    private func stopRecording(notifyConflicts: Bool = false) {
        tearDownMonitorOnly()
        if activeRecorderID == recorderID {
            activeRecorderID = nil
            onRecordingChange(false)
            let result = GlobalHotkeyManager.shared.resume()
            if notifyConflicts, let firstFailed = result.failedCombos.first {
                onValidationError(L("banner.hotkey_conflict", firstFailed.displayString))
            }
        }
    }
}
