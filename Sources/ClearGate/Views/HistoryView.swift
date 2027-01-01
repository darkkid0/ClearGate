import AppKit
import SwiftUI

struct HistoryView: View {
    @ObservedObject var appState: AppState
    @ObservedObject var historyStore: HistoryStore
    @ObservedObject private var localeState = AppLocaleState.shared

    @State private var searchText = ""
    @State private var statusFilter: StatusFilter = .all
    @State private var expandedRecordID: UUID?

    enum StatusFilter: String, CaseIterable, Identifiable {
        case all
        case succeeded
        case failed
        var id: String { rawValue }
    }

    private var filteredRecords: [HistoryRecord] {
        historyStore.records.filter { record in
            switch statusFilter {
            case .all: break
            case .succeeded: if !record.succeeded { return false }
            case .failed: if record.succeeded { return false }
            }
            let q = searchText.trimmingCharacters(in: .whitespaces).lowercased()
            if !q.isEmpty {
                return record.targetName.lowercased().contains(q)
                    || record.targetPath.lowercased().contains(q)
                    || record.summary.lowercased().contains(q)
                    || record.steps.contains { $0.command.lowercased().contains(q) }
            }
            return true
        }
    }

    var body: some View {
        let _ = localeState.revision
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                AppTextField(
                    placeholder: L("history.search_placeholder"),
                    text: $searchText,
                    leadingIcon: "magnifyingglass",
                    showClearButton: true,
                    height: 30
                )

                AppSegmentedControl(
                    selection: $statusFilter,
                    options: [
                        .init(value: .all, label: L("history.filter_all")),
                        .init(value: .succeeded, label: L("history.filter_succeeded"), tint: .green),
                        .init(value: .failed, label: L("history.filter_failed"), tint: .red)
                    ],
                    height: 30,
                    compact: true
                )
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)

            Divider().opacity(0.6)

            if appState.incognitoMode {
                BannerCard(
                    style: .info,
                    message: L("history.incognito_notice"),
                    selectable: false,
                    lineLimit: 2
                )
                .padding(.horizontal, 20)
                .padding(.top, 12)
            }

            if filteredRecords.isEmpty {
                VStack(spacing: 10) {
                    IconWell(systemName: "clock.arrow.circlepath", color: .secondary, size: 42, iconScale: 0.46)
                    VStack(spacing: 3) {
                        Text(historyStore.records.isEmpty ? L("history.empty_title") : L("history.empty_filtered_title"))
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundColor(.secondary)
                        Text(L("history.empty_subtitle"))
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary.opacity(0.75))
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 10) {
                        ForEach(filteredRecords) { record in
                            historyCard(record: record)
                        }
                    }
                    .padding(20)
                }
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func historyCard(record: HistoryRecord) -> some View {
        let isExpanded = expandedRecordID == record.id

        return VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    expandedRecordID = isExpanded ? nil : record.id
                }
            } label: {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: record.succeeded ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .font(.system(size: 14))
                        .foregroundColor(record.succeeded ? .green : .red)

                    VStack(alignment: .leading, spacing: 2.5) {
                        HStack(spacing: 6) {
                            Text(record.targetName)
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundColor(.primary)
                                .lineLimit(1)

                            PillTag(text: record.action.shortTitle, color: record.action.accentColor)
                        }

                        Text("\(record.formattedTimestamp) · \(LPlural("history.steps_count_one", "history.steps_count", count: record.steps.count))")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.secondary)
                    }

                    Spacer()

                    Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundColor(.secondary.opacity(0.75))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                let fileExists = record.action != .gatekeeperEnable
                    && record.action != .gatekeeperDisable
                    && FileManager.default.fileExists(atPath: record.targetPath)
                SettingsDivider()

                VStack(alignment: .leading, spacing: 10) {
                    Text(record.targetPath)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)

                    Text(record.summary)
                        .font(.system(size: 11.5))
                        .foregroundColor(record.succeeded ? .secondary : .red)

                    HStack(spacing: 8) {
                        if fileExists {
                            Button {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: record.targetPath)])
                            } label: {
                                Label(L("history.reveal_finder"), systemImage: "folder")
                            }
                            .buttonStyle(AppButtonStyle(.secondary, size: .compact))

                            Button {
                                appState.rerunHistoryRecord(record)
                            } label: {
                                Label(L("history.rerun"), systemImage: "arrow.clockwise")
                            }
                            .buttonStyle(AppButtonStyle(.primary, size: .compact))
                            .disabled(appState.hasActiveOperations)
                        }

                        Spacer()

                        ToolbarIconButton(systemName: "trash", help: L("history.delete_record"), hoverTint: .red) {
                            historyStore.delete(id: record.id)
                            expandedRecordID = nil
                        }
                    }

                    if !record.steps.isEmpty {
                        CommandTraceView(
                            steps: record.steps,
                            isPreviewMode: false,
                            embeddedInScrollView: true,
                            onCopyFeedback: { msg in appState.showBanner(msg) }
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.75))
                    }
                }
                .padding(14)
            }
        }
        .surfaceCard(cornerRadius: 10, fillOpacity: 0.90)
    }
}
