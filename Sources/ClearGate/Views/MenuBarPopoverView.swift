import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct MenuBarPopoverView: View {
    @ObservedObject var appState: AppState
    @ObservedObject private var localeState = AppLocaleState.shared
    let onOpenMainWindow: () -> Void
    let onDismissPopover: () -> Void

    @State private var isDropTargeted = false

    private func isReadOnlyApp(_ item: TargetQueueItem) -> Bool {
        let isReadOnly = item.inspection?.isOnReadOnlyVolume ?? ShellHelper.isOnReadOnlyVolume(at: item.url)
        guard isReadOnly else { return false }
        return (item.inspection?.fileKind ?? SecurityInspector.classify(url: item.url)) == .appBundle
    }

    var body: some View {
        let _ = localeState.revision
        VStack(spacing: 12) {
            HStack(spacing: 8) {
                IconWell(systemName: AppSymbols.shieldCheckmark, color: .accentColor, size: 24, iconScale: 0.58)
                Text("ClearGate")
                    .font(.system(size: 13.5, weight: .semibold))
                if appState.queue.count > 1 {
                    PillTag(text: L("popover.queue_more", appState.queue.count - 1), color: .secondary)
                }
                Spacer()
                Button(L("popover.main_window"), action: onOpenMainWindow)
                    .buttonStyle(AppButtonStyle(.secondary, size: .mini))
            }

            VStack(spacing: 10) {
                if let item = appState.selectedItem {
                    let kind = item.inspection?.fileKind ?? SecurityInspector.classify(url: item.url)
                    let isUnsignedAction = (item.lastAction == .removeSignature)
                    HStack(alignment: .center, spacing: 9) {
                        Image(nsImage: FileIconHelper.icon(for: item.url))
                            .resizable()
                            .frame(width: 32, height: 32)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.displayName)
                                .font(.system(size: 12.5, weight: .semibold))
                                .lineLimit(1)
                            Text(statusSummary(for: item))
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                        Spacer()
                        ToolbarIconButton(
                            systemName: "xmark",
                            help: L("workbench.remove_target"),
                            size: 22,
                            isDisabled: appState.isItemBusy(item)
                        ) {
                            appState.removeTarget(id: item.id)
                        }
                    }

                    if appState.isItemBusy(item) || appState.canCancelActiveOperation {
                        HStack(spacing: 8) {
                            let busyLabel: String = {
                                if appState.copyingItemID != nil { return L("popover.copying") }
                                if appState.isInstallingRosetta { return L("workbench.installing_rosetta") }
                                return L("popover.repairing")
                            }()
                            let busySymbol: String = {
                                if appState.copyingItemID != nil { return "square.and.arrow.down.on.square.fill" }
                                if appState.isInstallingRosetta { return "cpu" }
                                return "wand.and.stars"
                            }()
                            Button {
                                // Disabled progress indicator button
                            } label: {
                                Label(busyLabel, systemImage: busySymbol)
                            }
                            .buttonStyle(AppButtonStyle(.primary, size: .regular, fullWidth: true))
                            .disabled(true)

                            if appState.canCancelActiveOperation {
                                Button(L("common.cancel")) {
                                    appState.cancelActiveOperation()
                                }
                                .buttonStyle(AppButtonStyle(.secondary, size: .regular))
                            }
                        }
                    } else if case .succeeded = item.status {
                        if !isUnsignedAction && kind == .appBundle {
                            Button {
                                onDismissPopover()
                                appState.openTargetInFinderOrLaunch(item.verifiedLaunchURL ?? item.url)
                            } label: {
                                Label(L("workbench.open_app"), systemImage: "arrow.up.forward.app.fill")
                            }
                            .buttonStyle(AppButtonStyle(.primary, size: .regular, fullWidth: true, accent: .green))
                        } else if !isUnsignedAction && kind == .diskImage {
                            Button {
                                onDismissPopover()
                                appState.openUnlockedPackageOrImage(item.verifiedLaunchURL ?? item.url)
                            } label: {
                                Label(L("workbench.open_dmg"), systemImage: "externaldrive.fill")
                            }
                            .buttonStyle(AppButtonStyle(.primary, size: .regular, fullWidth: true, accent: .green))
                        } else if !isUnsignedAction && kind == .installerPackage {
                            Button {
                                onDismissPopover()
                                appState.openUnlockedPackageOrImage(item.verifiedLaunchURL ?? item.url)
                            } label: {
                                Label(L("workbench.open_pkg"), systemImage: "archivebox.fill")
                            }
                            .buttonStyle(AppButtonStyle(.primary, size: .regular, fullWidth: true, accent: .green))
                        } else {
                            Button {
                                onDismissPopover()
                                NSWorkspace.shared.activateFileViewerSelecting([item.url])
                            } label: {
                                Label(L("workbench.reveal_finder"), systemImage: "folder")
                            }
                            .buttonStyle(AppButtonStyle(.primary, size: .regular, fullWidth: true, accent: .green))
                        }
                    } else if isReadOnlyApp(item) {
                        Button {
                            onOpenMainWindow()
                            appState.startCopyReadOnlyTargetToApplicationsAndUnlock(id: item.id)
                        } label: {
                            Label(L("workbench.copy_to_apps_and_unlock"), systemImage: "square.and.arrow.down.on.square.fill")
                        }
                        .buttonStyle(AppButtonStyle(.primary, size: .regular, fullWidth: true))
                        .disabled(appState.hasActiveOperations)
                    } else {
                        let action = appState.selectedAction
                        Button {
                            appState.startAction(action, on: item.id)
                        } label: {
                            Label(
                                action == .smartRepair ? L("workbench.primary_cta_unlock") : action.title,
                                systemImage: action.systemImage
                            )
                        }
                        .buttonStyle(AppButtonStyle(.primary, size: .regular, fullWidth: true, accent: action.accentColor))
                        .disabled(appState.hasActiveOperations)
                    }
                } else {
                    Image(systemName: isDropTargeted ? "arrow.down.circle.fill" : "square.and.arrow.down")
                        .font(.system(size: 22, weight: .medium))
                        .foregroundColor(isDropTargeted ? .accentColor : .secondary)
                    Text(L("popover.drop_title"))
                        .font(.system(size: 12, weight: .medium))
                        .multilineTextAlignment(.center)
                    Text(L("popover.drop_subtitle"))
                        .font(.system(size: 10.5))
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity)
            .frame(minHeight: 110)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(isDropTargeted ? Color.accentColor.opacity(0.09) : Color(nsColor: .controlBackgroundColor).opacity(0.75))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(
                        isDropTargeted ? Color.accentColor : Color.primary.opacity(0.11),
                        style: StrokeStyle(lineWidth: 1.1, dash: [6, 4])
                    )
            )
            .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                DropHelper.handleDrop(providers: providers) { urls in
                    appState.addTargets(urls)
                }
            }

            Button {
                onOpenMainWindow()
                Task { await appState.triggerRepairFinderSelection(autoRunOverride: false) }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "macwindow.on.rectangle")
                    Text(L("workbench.load_finder"))
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .layoutPriority(1)
                    Spacer(minLength: 4)
                    if appState.repairFinderHotKey.enabled {
                        Text(appState.repairFinderHotKey.displayString)
                            .font(.system(size: 11, weight: .medium))
                            .tracking(1)
                            .foregroundColor(.secondary)
                            .fixedSize()
                    }
                }
            }
            .buttonStyle(AppButtonStyle(.secondary, size: .regular, fullWidth: true))

            Divider().opacity(0.6)

            // Compact icon-with-tooltip navigation actions guarantee zero horizontal overflow across all 8 locales
            HStack(spacing: 6) {
                ToolbarIconButton(systemName: "clock.arrow.circlepath", help: L("popover.history_btn"), size: 26) {
                    appState.selectedTab = .history
                    onOpenMainWindow()
                }

                ToolbarIconButton(systemName: "gearshape", help: L("popover.settings_btn"), size: 26) {
                    appState.selectedTab = .system
                    onOpenMainWindow()
                }

                ToolbarIconButton(systemName: "info.circle", help: L("popover.about_btn"), size: 26) {
                    appState.openAbout()
                    onOpenMainWindow()
                }

                Spacer()

                Button(L("popover.quit_completely")) {
                    appState.quitCleanly()
                }
                .buttonStyle(AppButtonStyle(.subtle, size: .mini))
            }
        }
        .padding(14)
        .frame(width: 348)
    }

    private func statusSummary(for item: TargetQueueItem) -> String {
        if appState.copyingItemID == item.id {
            return L("workbench.copying_to_apps", item.displayName)
        }
        switch item.status {
        case .running(let action): return L("popover.status_running", action.shortTitle)
        case .succeeded:
            return item.lastAction == .removeSignature
                ? L("workbench.success_unsigned_title")
                : L("popover.status_repaired")
        case .failed(let msg): return msg
        case .idle:
            if item.isInspecting || appState.pendingRepairItemIDs.contains(item.id) {
                return L("workbench.inspecting")
            }
            if let insp = item.inspection {
                return insp.conciseSummary
            }
            return item.url.path
        }
    }
}
