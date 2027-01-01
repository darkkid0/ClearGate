import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct WorkbenchView: View {
    @ObservedObject var appState: AppState
    @ObservedObject private var localeState = AppLocaleState.shared
    @State private var isDropTargeted = false

    // Smooth unlock completion transition animation states
    @State private var successRingScale: CGFloat = 0.78
    @State private var successRingOpacity: Double = 0.0
    @State private var successBadgeScale: CGFloat = 0.25
    @State private var successContentShown: Bool = false
    @State private var animatedSuccessItemIDs: Set<UUID> = []
    @State private var runningItemIDs: Set<UUID> = []

    var body: some View {
        let _ = localeState.revision
        VStack(spacing: 0) {
            if appState.queue.isEmpty {
                emptyDropCanvas
            } else {
                activeWorkbench
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            DropHelper.handleDrop(providers: providers) { urls in
                appState.addTargets(urls)
            }
        }
        .overlay {
            if isDropTargeted && !appState.queue.isEmpty {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [7, 5]))
                    .background(Color.accentColor.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay {
                        PillTag(text: L("workbench.drop_release_add"), color: .accentColor, icon: "plus.circle.fill", filled: true)
                    }
                    .padding(16)
            }
        }
        .onChange(of: appState.selectedItem?.id) { newID in
            if newID == nil && appState.showCommandDrawer {
                appState.showCommandDrawer = false
            }
            syncAnimationForSelectedItem()
        }
    }

    // MARK: - 1. Empty Drop Canvas

    private var emptyDropCanvas: some View {
        VStack(spacing: 18) {
            IconWell(
                systemName: isDropTargeted ? "arrow.down.doc.fill" : AppSymbols.shieldCheckmark,
                color: .accentColor,
                size: 56,
                iconScale: 0.48
            )
            .scaleEffect(isDropTargeted ? 1.07 : 1.0)
            .animation(.spring(response: 0.25), value: isDropTargeted)

            VStack(spacing: 6) {
                Text(L("workbench.drop_title"))
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(.primary)

                Text(L("workbench.drop_subtitle"))
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }

            VStack(spacing: 8) {
                Button {
                    appState.openFilePicker()
                } label: {
                    Label(L("workbench.choose_files"), systemImage: "folder.badge.plus")
                }
                .buttonStyle(AppButtonStyle(.primary, size: .large))

                Button(L("workbench.load_finder")) {
                    Task { await appState.triggerRepairFinderSelection(autoRunOverride: false) }
                }
                .buttonStyle(AppButtonStyle(.subtle, size: .compact))
            }
        }
        .padding(.horizontal, 28)
        .padding(.vertical, 32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor).opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(
                    isDropTargeted ? Color.accentColor : Color.primary.opacity(0.12),
                    style: StrokeStyle(lineWidth: isDropTargeted ? 1.8 : 1.1, dash: [6, 5])
                )
        )
        .padding(20)
    }

    // MARK: - 2. Active Workbench (Clean Single-Screen Composition, Zero Nested Scroll)

    private var activeWorkbench: some View {
        VStack(spacing: 0) {
            if appState.queue.count > 1 {
                compactQueueStrip
                Divider().opacity(0.5)
            }

            if let item = appState.selectedItem {
                VStack(spacing: 0) {
                    ViewThatFits(in: .vertical) {
                        VStack(spacing: 0) {
                            Spacer(minLength: 0)
                            workbenchCoreStack(item: item)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 22)
                        .padding(.top, 14)
                        .padding(.bottom, 10)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)

                        ScrollView {
                            workbenchCoreStack(item: item)
                                .padding(.horizontal, 22)
                                .padding(.vertical, 14)
                        }
                    }

                    footerUtilityBar(item: item)
                        .padding(.horizontal, 22)
                        .padding(.top, 4)
                        .padding(.bottom, 14)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .onChange(of: item.status) { newStatus in
                    handleStatusChange(itemID: item.id, newStatus: newStatus)
                }
                .onAppear {
                    syncAnimationForSelectedItem()
                }
            }
        }
    }

    private func workbenchCoreStack(item: TargetQueueItem) -> some View {
        VStack(spacing: 14) {
            targetHeroCard(item: item)

            if let warning = item.externalWarning {
                BannerCard(style: .warning, message: warning, selectable: false, lineLimit: 2)
            }

            if item.inspection?.requiresRosetta2Missing == true {
                BannerCard(
                    style: .warning,
                    title: L("workbench.rosetta_title"),
                    message: L("workbench.rosetta_subtitle"),
                    selectable: false,
                    lineLimit: 2
                ) {
                    Button {
                        appState.startInstallRosetta2()
                    } label: {
                        ZStack {
                            Text(L("rosetta.install_btn"))
                                .opacity(appState.isInstallingRosetta ? 0 : 1)
                            if appState.isInstallingRosetta {
                                ProgressView().controlSize(.mini)
                            }
                        }
                    }
                    .buttonStyle(AppButtonStyle(.secondary, size: .mini))
                    .disabled(appState.hasActiveOperations)
                    .accessibilityLabel(L("rosetta.install_btn"))
                }
            }

            primaryStateContent(item: item)
                .animation(.spring(response: 0.36, dampingFraction: 0.84), value: item.status)
        }
    }

    private func handleStatusChange(itemID: UUID, newStatus: QueueItemStatus) {
        switch newStatus {
        case .running:
            runningItemIDs.insert(itemID)
            animatedSuccessItemIDs.remove(itemID)
            resetUnlockSuccessAnimation()
        case .succeeded:
            let transitionedFromRunning = runningItemIDs.remove(itemID) != nil
            if transitionedFromRunning && !animatedSuccessItemIDs.contains(itemID) {
                animatedSuccessItemIDs.insert(itemID)
                playUnlockSuccessAnimation()
            } else {
                snapUnlockSuccessSettled()
            }
        case .idle, .failed:
            runningItemIDs.remove(itemID)
            resetUnlockSuccessAnimation()
        }
    }

    private func syncAnimationForSelectedItem() {
        guard let item = appState.selectedItem else {
            resetUnlockSuccessAnimation()
            return
        }
        if case .succeeded = item.status {
            snapUnlockSuccessSettled()
        } else {
            if case .running = item.status {
                runningItemIDs.insert(item.id)
            }
            resetUnlockSuccessAnimation()
        }
    }

    private func playUnlockSuccessAnimation() {
        successRingScale = 0.78
        successRingOpacity = 0.55
        successBadgeScale = 0.25
        successContentShown = false

        // Dispatch ring expansion & fade-out to next frame so SwiftUI renders the initial 0.55 ring first
        DispatchQueue.main.async {
            withAnimation(.easeOut(duration: 0.72)) {
                successRingScale = 1.52
                successRingOpacity = 0.0
            }
            withAnimation(.spring(response: 0.44, dampingFraction: 0.62)) {
                successBadgeScale = 1.0
            }
            withAnimation(.easeOut(duration: 0.30).delay(0.06)) {
                successContentShown = true
            }
        }
    }

    private func snapUnlockSuccessSettled() {
        successRingScale = 1.52
        successRingOpacity = 0.0
        successBadgeScale = 1.0
        successContentShown = true
    }

    private func resetUnlockSuccessAnimation() {
        successRingScale = 0.78
        successRingOpacity = 0.0
        successBadgeScale = 0.25
        successContentShown = false
    }

    // MARK: - Multi-Target Strip

    private var compactQueueStrip: some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(appState.queue) { item in
                        let isSelected = item.id == appState.selectedItem?.id
                        let isBusy = appState.isItemBusy(item)
                        HStack(spacing: 5) {
                            Button {
                                appState.selectedItemID = item.id
                            } label: {
                                HStack(spacing: 5) {
                                    Image(nsImage: FileIconHelper.icon(for: item.url))
                                        .resizable()
                                        .frame(width: 15, height: 15)
                                    Text(item.displayName)
                                        .font(.system(size: 11.5, weight: isSelected ? .semibold : .regular))
                                        .lineLimit(1)
                                    statusMiniIndicator(for: item)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(isSelected ? .isSelected : [])

                            Button {
                                appState.removeTarget(id: item.id)
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.system(size: 8.5, weight: .bold))
                                    .foregroundColor(.secondary)
                            }
                            .buttonStyle(.plain)
                            .disabled(isBusy)
                            .opacity(isBusy ? 0.35 : 1.0)
                            .help(L("workbench.remove_target"))
                            .accessibilityLabel(L("workbench.remove_target"))
                        }
                        .padding(.horizontal, 9)
                        .frame(height: 26)
                        .background(
                            Capsule(style: .continuous)
                                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color(nsColor: .controlBackgroundColor))
                        )
                        .overlay(
                            Capsule(style: .continuous)
                                .strokeBorder(isSelected ? Color.accentColor.opacity(0.45) : Color.primary.opacity(0.09), lineWidth: 0.75)
                        )
                    }
                }
            }

            if let bp = appState.batchProgress {
                PillTag(text: "\(bp.current) / \(bp.total)", color: .accentColor)
            } else {
                PillTag(text: L("workbench.queue_count", appState.queue.count), color: .secondary)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 9)
    }

    @ViewBuilder
    private func statusMiniIndicator(for item: TargetQueueItem) -> some View {
        if appState.copyingItemID == item.id {
            ProgressView().controlSize(.mini).scaleEffect(0.65)
        } else {
            switch item.status {
            case .running:
                ProgressView().controlSize(.mini).scaleEffect(0.65)
            case .succeeded:
                Image(systemName: "checkmark.circle.fill").font(.system(size: 10)).foregroundColor(.green)
            case .failed:
                Image(systemName: "xmark.circle.fill").font(.system(size: 10)).foregroundColor(.red)
            case .idle:
                EmptyView()
            }
        }
    }

    // MARK: - Target Hero Card (with Soft Unlock Ring Transition)

    private func targetHeroCard(item: TargetQueueItem) -> some View {
        let isCopyingThisItem = (appState.copyingItemID == item.id)
        let isSucceeded: Bool = {
            guard !isCopyingThisItem else { return false }
            if case .succeeded = item.status { return true }
            return false
        }()

        return VStack(spacing: 12) {
            ZStack {
                if isSucceeded {
                    Circle()
                        .stroke(Color.green.opacity(successRingOpacity), lineWidth: 2.5)
                        .frame(width: 68, height: 68)
                        .scaleEffect(successRingScale)
                }

                ZStack(alignment: .bottomTrailing) {
                    Image(nsImage: FileIconHelper.icon(for: item.url))
                        .resizable()
                        .interpolation(.high)
                        .frame(width: 64, height: 64)
                        .scaleEffect(isSucceeded ? (successContentShown ? 1.0 : 0.94) : 1.0)
                        .animation(.spring(response: 0.42, dampingFraction: 0.72), value: successContentShown)

                    if isSucceeded {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 22))
                            .foregroundStyle(.white, .green)
                            .shadow(color: Color.green.opacity(0.28), radius: 4, y: 1)
                            .scaleEffect(successBadgeScale)
                            .offset(x: 5, y: 5)
                    } else if !isCopyingThisItem, case .failed = item.status {
                        Image(systemName: "exclamationmark.circle.fill")
                            .font(.system(size: 22))
                            .foregroundStyle(.white, .red)
                            .offset(x: 5, y: 5)
                            .transition(.scale.combined(with: .opacity))
                    }
                }
            }
            .frame(width: 76, height: 76)

            VStack(spacing: 4) {
                Text(item.displayName)
                    .font(.system(size: 16.5, weight: .semibold))
                    .lineLimit(1)

                HStack(spacing: 6) {
                    if let ver = item.inspection?.version {
                        Text("v\(ver)")
                    }
                    if let archs = item.inspection?.architectures, !archs.isEmpty {
                        Text(archs.joined(separator: " / "))
                    } else if let kind = item.inspection?.fileKind {
                        Text(kind.localizedName)
                    }
                    if item.inspection?.isWritable == false
                        && item.inspection?.isImmutableLocked == false
                        && item.inspection?.isOnReadOnlyVolume == false {
                        Text("· \(L("workbench.needs_admin_password"))")
                            .foregroundColor(.orange)
                    }
                }
                .font(.system(size: 11.5))
                .foregroundColor(.secondary)

                Text(item.url.path)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.secondary.opacity(0.68))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .padding(.horizontal, 12)
            }

            if case .idle = item.status {
                statusCapsule(for: item)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 18)
        .padding(.horizontal, 16)
        .surfaceCard(
            cornerRadius: 12,
            fillOpacity: 0.90,
            tint: isSucceeded ? Color.green.opacity(0.04) : nil,
            borderColor: isSucceeded ? Color.green.opacity(0.28) : Color.primary.opacity(0.08)
        )
        .animation(.easeInOut(duration: 0.30), value: isSucceeded)
        .overlay(alignment: .topTrailing) {
            HStack(spacing: 2) {
                ToolbarIconButton(systemName: "folder", help: L("workbench.reveal_finder")) {
                    NSWorkspace.shared.activateFileViewerSelecting([item.url])
                }
                ToolbarIconButton(systemName: "xmark", help: L("workbench.remove_target"), isDisabled: appState.isItemBusy(item)) {
                    appState.removeTarget(id: item.id)
                }
            }
            .padding(8)
        }
    }

    @ViewBuilder
    private func statusCapsule(for item: TargetQueueItem) -> some View {
        if item.isInspecting && item.inspection == nil {
            HStack(spacing: 6) {
                ProgressView().controlSize(.mini)
                Text(L("workbench.inspecting"))
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
            }
            .padding(.top, 2)
        } else if let inspection = item.inspection {
            PillTag(
                text: inspection.conciseSummary,
                color: inspection.hasProblems ? .orange : .green,
                icon: inspection.hasProblems ? "exclamationmark.triangle.fill" : "checkmark.circle.fill",
                allowTruncation: true
            )
            .padding(.top, 2)
        }
    }

    // MARK: - Primary State Content

    private func isReadOnlyApp(_ item: TargetQueueItem) -> Bool {
        let isReadOnly = item.inspection?.isOnReadOnlyVolume ?? ShellHelper.isOnReadOnlyVolume(at: item.url)
        guard isReadOnly else { return false }
        return (item.inspection?.fileKind ?? SecurityInspector.classify(url: item.url)) == .appBundle
    }

    @ViewBuilder
    private func primaryStateContent(item: TargetQueueItem) -> some View {
        if appState.isCopyingFromReadOnly {
            VStack(spacing: 8) {
                ProgressView()
                    .controlSize(.regular)
                Text(L("workbench.copying_to_apps", appState.copyingItemDisplayName ?? item.displayName))
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                Text(L("workbench.admin_prompt_hint"))
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                if appState.canCancelActiveOperation {
                    Button(L("workbench.cancel_operation")) {
                        appState.cancelActiveOperation()
                    }
                    .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                    .padding(.top, 2)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .transition(.opacity)
        } else if appState.isInstallingRosetta {
            VStack(spacing: 8) {
                ProgressView()
                    .controlSize(.regular)
                Text(L("workbench.installing_rosetta"))
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                if appState.canCancelActiveOperation {
                    Button(L("workbench.cancel_operation")) {
                        appState.cancelActiveOperation()
                    }
                    .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                    .padding(.top, 2)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .transition(.opacity)
        } else if appState.pendingRepairItemIDs.contains(item.id) && !item.status.isRunning {
            VStack(spacing: 8) {
                ProgressView()
                    .controlSize(.regular)
                if let bp = appState.batchProgress {
                    Text(L("workbench.batch_progress", bp.current, bp.total))
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(.accentColor)
                }
                Text(L("workbench.inspecting"))
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                if appState.canCancelActiveOperation {
                    Button(L("workbench.cancel_operation")) {
                        appState.cancelActiveOperation()
                    }
                    .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                    .padding(.top, 2)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .transition(.opacity)
        } else if appState.isBatchAllSettled {
            batchSettledArea(selectedItem: item)
                .transition(.asymmetric(
                    insertion: .move(edge: .bottom).combined(with: .opacity),
                    removal: .opacity
                ))
        } else {
            switch item.status {
            case .idle:
                idleActionArea(item: item)
                    .transition(.opacity)

            case .running(let action):
                let currentTitle = item.steps.last(where: { $0.isRunning })?.title ?? L("workbench.running_fallback", action.shortTitle)
                VStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.regular)
                    if let bp = appState.batchProgress {
                        Text(L("workbench.batch_progress", bp.current, bp.total))
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundColor(.accentColor)
                    }
                    Text(currentTitle)
                        .font(.system(size: 13, weight: .medium))
                        .lineLimit(1)
                    Text(L("workbench.admin_prompt_hint"))
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                    if appState.canCancelActiveOperation {
                        Button(L("workbench.cancel_operation")) {
                            appState.cancelActiveOperation()
                        }
                        .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                        .padding(.top, 2)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .transition(.opacity)

            case .succeeded:
                successResultArea(item: item)
                    .transition(.asymmetric(
                        insertion: .move(edge: .bottom).combined(with: .opacity),
                        removal: .opacity
                    ))

            case .failed(let message):
                failureResultArea(item: item, message: message)
                    .transition(.opacity)
            }
        }
    }

    @ViewBuilder
    private func idleActionArea(item: TargetQueueItem) -> some View {
        if isReadOnlyApp(item) {
            VStack(spacing: 8) {
                Button {
                    appState.startCopyReadOnlyTargetToApplicationsAndUnlock(id: item.id)
                } label: {
                    Label(L("workbench.copy_to_apps_and_unlock"), systemImage: "square.and.arrow.down.on.square.fill")
                }
                .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: .accentColor))
                .disabled(appState.hasActiveOperations)

                Text(L("workbench.readonly_copy_hint"))
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }
        } else if appState.queue.count > 1 {
            VStack(spacing: 8) {
                Button {
                    appState.startActionOnAll(appState.selectedAction)
                } label: {
                    Label(
                        appState.selectedAction == .smartRepair
                            ? L("workbench.primary_cta_unlock_all", appState.queue.count)
                            : L("workbench.primary_cta_action_all", appState.selectedAction.title, appState.queue.count),
                        systemImage: appState.selectedAction.systemImage
                    )
                }
                .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: appState.selectedAction.accentColor))
                .disabled(appState.hasActiveOperations)

                Button(L("workbench.run_selected_only")) {
                    appState.startActionOnSelected(appState.selectedAction)
                }
                .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                .disabled(appState.hasActiveOperations)
            }
        } else {
            Button {
                appState.startActionOnSelected(appState.selectedAction)
            } label: {
                Label(
                    appState.selectedAction == .smartRepair ? L("workbench.primary_cta_unlock") : appState.selectedAction.title,
                    systemImage: appState.selectedAction.systemImage
                )
            }
            .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: appState.selectedAction.accentColor))
            .disabled(appState.hasActiveOperations)
        }

        if appState.canCancelActiveOperation {
            Button(L("workbench.cancel_operation")) {
                appState.cancelActiveOperation()
            }
            .buttonStyle(AppButtonStyle(.subtle, size: .mini))
            .padding(.top, 4)
        }
    }

    private func batchSettledArea(selectedItem: TargetQueueItem) -> some View {
        let kind = selectedItem.inspection?.fileKind ?? SecurityInspector.classify(url: selectedItem.url)
        let isAllUnsignedBatch = appState.isBatchAllSucceeded
            && appState.queue.allSatisfy { $0.lastAction == .removeSignature }
        let selectedFailure: String? = {
            if case .failed(let msg) = selectedItem.status { return msg }
            return nil
        }()

        return VStack(spacing: 12) {
            if appState.isBatchAllSucceeded {
                VStack(spacing: 4) {
                    Text(
                        isAllUnsignedBatch
                            ? L("workbench.batch_all_unsigned_title", appState.queue.count)
                            : L("workbench.batch_all_succeeded_title", appState.queue.count)
                    )
                        .font(.system(size: 15.5, weight: .semibold))
                        .foregroundColor(.green)
                    Text(
                        isAllUnsignedBatch
                            ? L("workbench.batch_all_unsigned_sub")
                            : (appState.showMenuBarIcon
                                ? L("workbench.batch_all_succeeded_sub_resident")
                                : L("workbench.batch_all_succeeded_sub"))
                    )
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                }

                HStack(spacing: 10) {
                    if appState.showMenuBarIcon {
                        Button(L("common.done")) {
                            appState.clearQueue()
                        }
                        .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: .green))
                    } else {
                        Button(L("workbench.done_and_quit")) {
                            appState.quitCleanly()
                        }
                        .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: .green))
                    }

                    if selectedItem.lastAction == .removeSignature {
                        Button {
                            NSWorkspace.shared.activateFileViewerSelecting([selectedItem.url])
                        } label: {
                            Label(L("workbench.reveal_finder"), systemImage: "folder")
                        }
                        .buttonStyle(AppButtonStyle(.secondary, size: .large))
                    } else if kind == .appBundle {
                        Button {
                            appState.openTargetInFinderOrLaunch(selectedItem.verifiedLaunchURL ?? selectedItem.url, quitOnSuccess: false)
                        } label: {
                            Label(L("workbench.open_app"), systemImage: "arrow.up.forward.app.fill")
                        }
                        .buttonStyle(AppButtonStyle(.secondary, size: .large))
                    } else if kind == .diskImage {
                        Button {
                            appState.openUnlockedPackageOrImage(selectedItem.verifiedLaunchURL ?? selectedItem.url, quitOnSuccess: false)
                        } label: {
                            Label(L("workbench.open_dmg"), systemImage: "externaldrive.fill")
                        }
                        .buttonStyle(AppButtonStyle(.secondary, size: .large))
                    } else if kind == .installerPackage {
                        Button {
                            appState.openUnlockedPackageOrImage(selectedItem.verifiedLaunchURL ?? selectedItem.url, quitOnSuccess: false)
                        } label: {
                            Label(L("workbench.open_pkg"), systemImage: "archivebox.fill")
                        }
                        .buttonStyle(AppButtonStyle(.secondary, size: .large))
                    }
                }
            } else {
                let retryableFailedCount = appState.queue.filter {
                    if case .failed = $0.status { return !isReadOnlyApp($0) }
                    return false
                }.count
                let failedReadOnlyTarget: TargetQueueItem? = {
                    if selectedFailure != nil && isReadOnlyApp(selectedItem) {
                        return selectedItem
                    }
                    if retryableFailedCount == 0 {
                        return appState.queue.first {
                            if case .failed = $0.status { return isReadOnlyApp($0) }
                            return false
                        }
                    }
                    return nil
                }()

                BannerCard(
                    style: appState.batchSucceededCount > 0 ? .warning : .error,
                    title: L("workbench.batch_partial_title", appState.batchSucceededCount, appState.batchFailedCount),
                    message: selectedFailure ?? L("workbench.batch_partial_hint"),
                    lineLimit: 2
                )

                if let roTarget = failedReadOnlyTarget {
                    VStack(spacing: 8) {
                        Button {
                            appState.selectedItemID = roTarget.id
                            appState.startCopyReadOnlyTargetToApplicationsAndUnlock(id: roTarget.id)
                        } label: {
                            Label(L("workbench.copy_to_apps_and_unlock"), systemImage: "square.and.arrow.down.on.square.fill")
                        }
                        .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true))
                        .disabled(appState.hasActiveOperations)

                        HStack(spacing: 10) {
                            if retryableFailedCount > 0 {
                                Button {
                                    appState.startActionOnFailed(appState.selectedAction, skipReadOnlyApps: true)
                                } label: {
                                    Label(L("workbench.retry_failed_count", retryableFailedCount), systemImage: "arrow.clockwise")
                                }
                                .buttonStyle(AppButtonStyle(.secondary, size: .compact))
                                .disabled(appState.hasActiveOperations)
                            }

                            Button(L("workbench.view_details")) {
                                appState.openInspector(tab: .commands)
                            }
                            .buttonStyle(AppButtonStyle(.secondary, size: .compact))
                        }
                    }
                } else {
                    HStack(spacing: 10) {
                        Button {
                            appState.startActionOnFailed(appState.selectedAction, skipReadOnlyApps: retryableFailedCount > 0)
                        } label: {
                            Label(
                                L("workbench.retry_failed_count", retryableFailedCount > 0 ? retryableFailedCount : appState.batchFailedCount),
                                systemImage: "arrow.clockwise"
                            )
                        }
                        .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true))
                        .disabled(appState.hasActiveOperations)

                        Button(L("workbench.view_details")) {
                            appState.openInspector(tab: .commands)
                        }
                        .buttonStyle(AppButtonStyle(.secondary, size: .large))
                    }
                }
            }

            if !(appState.showMenuBarIcon && appState.isBatchAllSucceeded) {
                HStack(spacing: 12) {
                    Button(L("workbench.repair_another")) {
                        appState.clearQueue()
                    }
                    .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                    .disabled(appState.hasActiveOperations)

                    if !appState.isBatchAllSucceeded {
                        Button(L("common.quit")) {
                            appState.quitCleanly()
                        }
                        .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                    }
                }
            }
        }
    }

    private func successResultArea(item: TargetQueueItem) -> some View {
        let kind = item.inspection?.fileKind ?? SecurityInspector.classify(url: item.url)
        let isUnsignedAction = (item.lastAction == .removeSignature)
        let isOpenable = !isUnsignedAction && (kind == .appBundle || kind == .diskImage || kind == .installerPackage)
        let willQuitCleanly = !appState.showMenuBarIcon && appState.queue.count <= 1 && !appState.hasActiveOperations

        return VStack(spacing: 12) {
            VStack(spacing: 4) {
                Text(isUnsignedAction ? L("workbench.success_unsigned_title") : L("workbench.success_title"))
                    .font(.system(size: 15.5, weight: .semibold))
                    .foregroundColor(.green)

                Text(
                    isUnsignedAction
                        ? L("workbench.success_unsigned_subtitle", item.displayName)
                        : (isOpenable ? L("workbench.success_app_subtitle", item.displayName) : L("workbench.success_file_subtitle"))
                )
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }
            .opacity(successContentShown ? 1.0 : 0.0)
            .offset(y: successContentShown ? 0 : 8)

            HStack(spacing: 10) {
                if isUnsignedAction {
                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([item.url])
                    } label: {
                        Label(L("workbench.reveal_finder"), systemImage: "folder")
                    }
                    .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: .green))
                } else if kind == .appBundle {
                    Button {
                        appState.openTargetInFinderOrLaunch(item.verifiedLaunchURL ?? item.url, quitOnSuccess: willQuitCleanly)
                    } label: {
                        Label(
                            willQuitCleanly ? L("workbench.open_and_quit") : L("workbench.open_app"),
                            systemImage: "arrow.up.forward.app.fill"
                        )
                    }
                    .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: .green))
                } else if kind == .diskImage {
                    Button {
                        appState.openUnlockedPackageOrImage(item.verifiedLaunchURL ?? item.url, quitOnSuccess: willQuitCleanly)
                    } label: {
                        Label(
                            willQuitCleanly ? L("workbench.open_dmg_and_quit") : L("workbench.open_dmg"),
                            systemImage: "externaldrive.fill"
                        )
                    }
                    .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: .green))
                } else if kind == .installerPackage {
                    Button {
                        appState.openUnlockedPackageOrImage(item.verifiedLaunchURL ?? item.url, quitOnSuccess: willQuitCleanly)
                    } label: {
                        Label(
                            willQuitCleanly ? L("workbench.open_pkg_and_quit") : L("workbench.open_pkg"),
                            systemImage: "archivebox.fill"
                        )
                    }
                    .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true, accent: .green))
                }

                if willQuitCleanly {
                    Button((isOpenable || isUnsignedAction) ? L("common.quit") : L("workbench.done_and_quit")) {
                        appState.quitCleanly()
                    }
                    .buttonStyle(AppButtonStyle(.secondary, size: .large, fullWidth: !(isOpenable || isUnsignedAction)))
                    .disabled(appState.hasActiveOperations)
                } else {
                    Button(L("common.done")) {
                        if appState.queue.count > 1 {
                            appState.removeTarget(id: item.id)
                        } else {
                            appState.clearQueue()
                        }
                    }
                    .buttonStyle(AppButtonStyle(
                        (isOpenable || isUnsignedAction) ? .secondary : .primary,
                        size: .large,
                        fullWidth: !(isOpenable || isUnsignedAction),
                        accent: .green
                    ))
                    .disabled(appState.hasActiveOperations)
                }
            }
            .opacity(successContentShown ? 1.0 : 0.0)
            .offset(y: successContentShown ? 0 : 10)

            if appState.canCancelActiveOperation {
                Button(L("workbench.cancel_operation")) {
                    appState.cancelActiveOperation()
                }
                .buttonStyle(AppButtonStyle(.subtle, size: .mini))
            } else if willQuitCleanly || isOpenable || isUnsignedAction {
                Button(L("workbench.repair_another")) {
                    if appState.queue.count > 1 {
                        appState.removeTarget(id: item.id)
                    } else {
                        appState.clearQueue()
                    }
                }
                .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                .disabled(appState.hasActiveOperations)
                .opacity(successContentShown ? 1.0 : 0.0)
            }
        }
    }

    private func failureResultArea(item: TargetQueueItem, message: String) -> some View {
        VStack(spacing: 12) {
            BannerCard(style: .error, title: L("workbench.failed_title"), message: message, lineLimit: 3)

            if isReadOnlyApp(item) {
                VStack(spacing: 8) {
                    Button {
                        appState.startCopyReadOnlyTargetToApplicationsAndUnlock(id: item.id)
                    } label: {
                        Label(L("workbench.copy_to_apps_and_unlock"), systemImage: "square.and.arrow.down.on.square.fill")
                    }
                    .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true))
                    .disabled(appState.hasActiveOperations)

                    Button(L("workbench.view_details")) {
                        appState.openInspector(tab: .commands)
                    }
                    .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                }
            } else {
                HStack(spacing: 10) {
                    Button {
                        appState.startActionOnSelected(appState.selectedAction)
                    } label: {
                        Label(L("common.retry"), systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(AppButtonStyle(.primary, size: .large, fullWidth: true))
                    .disabled(appState.hasActiveOperations)

                    Button(L("workbench.view_details")) {
                        appState.openInspector(tab: .commands)
                    }
                    .buttonStyle(AppButtonStyle(.secondary, size: .large))
                }
            }

            if appState.canCancelActiveOperation {
                Button(L("workbench.cancel_operation")) {
                    appState.cancelActiveOperation()
                }
                .buttonStyle(AppButtonStyle(.subtle, size: .mini))
            }
        }
    }

    // MARK: - Minimal Footer Bar (Only 2 Clean Controls)

    private func footerUtilityBar(item: TargetQueueItem) -> some View {
        HStack(spacing: 10) {
            AppMenuPicker(
                selection: $appState.selectedAction,
                options: RepairAction.targetActions.map { .init(value: $0, label: $0.title) },
                prefix: L("workbench.mode_prefix"),
                height: 24,
                subtle: true,
                fallbackLabel: { $0.title }
            )
            .disabled(appState.hasActiveOperations)

            Button {
                appState.openInspector(tab: item.steps.isEmpty ? .details : .commands)
            } label: {
                Label(L("workbench.inspector_btn"), systemImage: "doc.text.magnifyingglass")
            }
            .buttonStyle(AppButtonStyle(.subtle, size: .mini))
            .help(L("workbench.commands_tooltip"))
        }
    }
}
