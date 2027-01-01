import AppKit
import SwiftUI

/// Single-level inspector sheet combining technical inspection details and transparent command trace
/// with a top segmented switcher — zero nested scrolling or multi-layer disclosures.
struct InspectorSheetView: View {
    @ObservedObject var appState: AppState
    let item: TargetQueueItem
    @ObservedObject private var localeState = AppLocaleState.shared
    @Environment(\.dismiss) private var dismiss

    @State private var sheetToast: (message: String, isError: Bool)?
    @State private var toastTask: Task<Void, Never>?

    var body: some View {
        let _ = localeState.revision
        VStack(spacing: 0) {
            // Sheet Header with Segmented Switcher
            HStack(spacing: 12) {
                Image(nsImage: FileIconHelper.icon(for: item.url))
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 28, height: 28)

                VStack(alignment: .leading, spacing: 1) {
                    Text(item.displayName)
                        .font(.system(size: 13.5, weight: .semibold))
                        .lineLimit(1)
                    Text(L("inspector.title"))
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                }

                Spacer(minLength: 8)

                AppSegmentedControl(
                    selection: $appState.inspectorTab,
                    options: [
                        .init(value: .details, label: L("inspector.tab_details"), icon: "checkmark.shield"),
                        .init(value: .commands, label: L("inspector.tab_commands"), icon: "terminal")
                    ],
                    height: 28,
                    compact: true
                )
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
            .background(.ultraThinMaterial)

            Divider()

            // Single-Level Content Area
            Group {
                switch appState.inspectorTab {
                case .details:
                    detailsContent
                case .commands:
                    commandsContent
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            // Clean Footer
            HStack {
                Text(item.url.path)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 10)

                Button(L("common.done")) {
                    dismiss()
                }
                .buttonStyle(AppButtonStyle(.primary, size: .regular))
                .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 11)
            .background(.ultraThinMaterial)
        }
        .frame(minWidth: 440, idealWidth: 476, maxWidth: 560, minHeight: 400, idealHeight: 430, maxHeight: 540)
        .background(Color(nsColor: .windowBackgroundColor))
        .overlay(alignment: .bottom) {
            if let toast = sheetToast {
                HStack(spacing: 6) {
                    Image(systemName: toast.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(toast.isError ? .orange : .green)
                    Text(toast.message)
                        .font(.system(size: 11.5, weight: .medium))
                        .lineLimit(2)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(.regularMaterial, in: Capsule())
                .overlay(Capsule().stroke(Color.primary.opacity(0.08), lineWidth: 1))
                .shadow(color: .black.opacity(0.12), radius: 6, y: 2)
                .padding(.horizontal, 18)
                .padding(.bottom, 58)
                .allowsHitTesting(false)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.22, dampingFraction: 0.88), value: sheetToast?.message)
        .onChange(of: appState.banner) { notice in
            if let notice {
                showSheetToast(notice.message, isError: notice.isError)
            }
        }
        .onDisappear {
            toastTask?.cancel()
            toastTask = nil
        }
    }

    private func showSheetToast(_ message: String, isError: Bool = false) {
        sheetToast = (message: message, isError: isError)
        toastTask?.cancel()
        toastTask = Task {
            let durationNs: UInt64 = isError ? 4_000_000_000 : 2_200_000_000
            try? await Task.sleep(nanoseconds: durationNs)
            guard !Task.isCancelled else { return }
            sheetToast = nil
        }
    }

    // MARK: - Details Tab (Single ScrollView, Flat & Clear)

    @ViewBuilder
    private var detailsContent: some View {
        if let inspection = item.inspection {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    // 2x2 Status Overview
                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                        statusCell(
                            label: L("workbench.tech_quarantine"),
                            value: inspection.quarantine == nil ? L("common.none") : (inspection.quarantine?.agentName ?? L("workbench.tech_quarantine_yes")),
                            color: inspection.quarantine == nil ? .green : .orange
                        )
                        statusCell(
                            label: L("workbench.tech_signature"),
                            value: inspection.signatureHealth.label,
                            color: inspection.signatureHealth.color
                        )
                        statusCell(
                            label: L("workbench.tech_exec_perm"),
                            value: inspection.isExecutableBitSet == nil
                                ? L("common.not_applicable")
                                : (inspection.isExecutableBitSet == true ? L("workbench.tech_exec_ok") : L("workbench.tech_exec_missing")),
                            color: inspection.isExecutableBitSet == nil
                                ? .secondary
                                : (inspection.isExecutableBitSet == true ? .green : .red)
                        )
                        statusCell(
                            label: L("workbench.tech_gatekeeper"),
                            value: inspection.gatekeeperAccepted == nil
                                ? L("common.not_applicable")
                                : (inspection.gatekeeperAccepted == true ? L("workbench.tech_gk_pass") : L("workbench.tech_gk_fail")),
                            color: inspection.gatekeeperAccepted == nil
                                ? .secondary
                                : (inspection.gatekeeperAccepted == true ? .green : .orange)
                        )
                    }

                    if inspection.requiresRosetta2Missing {
                        BannerCard(
                            style: .warning,
                            title: L("workbench.rosetta_title"),
                            message: L("workbench.rosetta_subtitle"),
                            selectable: false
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

                    // Basic Metadata
                    SettingsSectionCard(L("inspector.meta_section")) {
                        VStack(alignment: .leading, spacing: 7) {
                            if let bid = inspection.bundleIdentifier {
                                metaRow(label: L("inspector.bundle_id"), value: bid, monospaced: true)
                            }
                            if !inspection.architectures.isEmpty {
                                metaRow(label: L("inspector.arch"), value: inspection.architectures.joined(separator: " / "), monospaced: true)
                            }
                            if inspection.nestedSignableCount > 0 {
                                metaRow(
                                    label: L("inspector.nested_components"),
                                    value: LPlural("inspector.nested_count_one", "inspector.nested_count", count: inspection.nestedSignableCount)
                                )
                            }
                            metaRow(label: L("inspector.type"), value: inspection.fileKind.localizedName)
                            if inspection.isOnReadOnlyVolume {
                                metaRow(label: L("inspector.volume"), value: L("inspector.volume_readonly"))
                            }
                        }
                        .padding(13)
                    }

                    // Extended Attributes
                    SettingsSectionCard(L("workbench.tech_xattr")) {
                        VStack(alignment: .leading, spacing: 6) {
                            if inspection.extendedAttributes.isEmpty {
                                Text(L("inspector.no_xattr"))
                                    .font(.system(size: 11.5))
                                    .foregroundColor(.secondary)
                            } else {
                                ForEach(inspection.extendedAttributes, id: \.self) { attr in
                                    Text("• \(attr)")
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundColor(.primary.opacity(0.86))
                                        .textSelection(.enabled)
                                }
                                if let q = inspection.quarantine {
                                    Text(q.rawValue)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundColor(.orange)
                                        .textSelection(.enabled)
                                        .padding(.top, 2)
                                }
                            }
                        }
                        .padding(13)
                    }

                    // Signing Authorities
                    if !inspection.signingAuthorities.isEmpty {
                        SettingsSectionCard(L("workbench.tech_authorities")) {
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(inspection.signingAuthorities, id: \.self) { auth in
                                    Text("• \(auth)")
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundColor(.primary.opacity(0.86))
                                        .textSelection(.enabled)
                                }
                            }
                            .padding(13)
                        }
                    }

                    // Entitlements (directly scrollable in the single sheet scroll view — no nested scroll!)
                    SettingsSectionCard(L("workbench.tech_entitlements", inspection.entitlementKeys.count)) {
                        VStack(alignment: .leading, spacing: 8) {
                            if let xml = inspection.entitlementsXML {
                                HStack {
                                    Spacer()
                                    Button {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(xml, forType: .string)
                                        showSheetToast(L("workbench.copied_entitlements"))
                                    } label: {
                                        Label(L("common.copy"), systemImage: "doc.on.doc")
                                    }
                                    .buttonStyle(AppButtonStyle(.secondary, size: .mini))
                                }

                                Text(xml)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundColor(.secondary)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(9)
                                    .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                            } else {
                                Text(L("inspector.no_entitlements"))
                                    .font(.system(size: 11.5))
                                    .foregroundColor(.secondary)
                            }
                        }
                        .padding(13)
                    }
                }
                .padding(18)
            }
        } else {
            VStack(spacing: 10) {
                ProgressView()
                Text(L("workbench.inspecting"))
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func statusCell(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(.secondary)
                .lineLimit(1)
            HStack(spacing: 6) {
                Circle().fill(color).frame(width: 7, height: 7)
                Text(value)
                    .font(.system(size: 12, weight: .semibold))
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 11)
        .padding(.vertical, 8)
        .surfaceCard(cornerRadius: 9, fillOpacity: 0.90)
        .help("\(label): \(value)")
    }

    private func metaRow(label: String, value: String, monospaced: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundColor(.secondary)
                .frame(width: 144, alignment: .leading)
            Text(value)
                .font(monospaced ? .system(size: 11, design: .monospaced) : .system(size: 11.5))
                .foregroundColor(.primary)
                .textSelection(.enabled)
        }
    }

    // MARK: - Commands Tab

    private var commandsContent: some View {
        let showingExecution = !item.steps.isEmpty
        return CommandTraceView(
            steps: showingExecution ? item.steps : item.previewSteps,
            isPreviewMode: !showingExecution,
            embeddedInScrollView: false,
            onCopyFeedback: { msg in showSheetToast(msg) }
        )
    }
}
