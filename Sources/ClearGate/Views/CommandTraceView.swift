import AppKit
import SwiftUI

struct CommandTraceView: View {
    let steps: [CommandExecutionStep]
    let isPreviewMode: Bool
    var embeddedInScrollView: Bool = false
    var onCopyFeedback: ((String) -> Void)?

    @ObservedObject private var localeState = AppLocaleState.shared
    @State private var toggledStepIDs: Set<UUID> = []

    var body: some View {
        let _ = localeState.revision
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: isPreviewMode ? "eye" : "terminal")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundColor(isPreviewMode ? .orange : .accentColor)

                Text(isPreviewMode ? L("trace.preview_title") : L("trace.exec_title"))
                    .font(.system(size: 11.5, weight: .semibold))

                PillTag(text: LPlural("trace.step_count_one", "trace.step_count", count: steps.count), color: .secondary)

                Spacer()

                if !steps.isEmpty {
                    Button {
                        copyAllCommands()
                    } label: {
                        Label(L("trace.copy_all"), systemImage: "doc.on.doc")
                    }
                    .buttonStyle(AppButtonStyle(.subtle, size: .mini))
                    .help(L("trace.copy_all_help"))
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(.ultraThinMaterial)

            Divider().opacity(0.6)

            if steps.isEmpty {
                VStack {
                    Text(L("trace.empty"))
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: embeddedInScrollView ? nil : .infinity)
                .padding(20)
            } else if embeddedInScrollView {
                stepsStack
                    .padding(10)
            } else {
                ScrollView {
                    stepsStack
                        .padding(12)
                }
            }
        }
        .background(Color(nsColor: .textBackgroundColor).opacity(0.42))
    }

    private var stepsStack: some View {
        LazyVStack(spacing: 8) {
            ForEach(Array(steps.enumerated()), id: \.element.id) { index, step in
                let defaultExpanded = !step.succeeded && !step.isPreview && !step.isRunning && !step.stderr.isEmpty
                let isExpanded = defaultExpanded ? !toggledStepIDs.contains(step.id) : toggledStepIDs.contains(step.id)
                CommandStepRow(
                    index: index + 1,
                    step: step,
                    isExpanded: isExpanded,
                    onToggleExpand: {
                        if toggledStepIDs.contains(step.id) {
                            toggledStepIDs.remove(step.id)
                        } else {
                            toggledStepIDs.insert(step.id)
                        }
                    },
                    onCopy: {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(step.command, forType: .string)
                        onCopyFeedback?(L("trace.copied_cmd"))
                    }
                )
            }
        }
    }

    private func copyAllCommands() {
        let script = steps
            .filter { !$0.command.isEmpty }
            .map { "# \($0.title)\n\($0.command)" }
            .joined(separator: "\n\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(script, forType: .string)
        onCopyFeedback?(LPlural("trace.copied_all_one", "trace.copied_all", count: steps.count))
    }
}

private struct CommandStepRow: View {
    let index: Int
    let step: CommandExecutionStep
    let isExpanded: Bool
    let onToggleExpand: () -> Void
    let onCopy: () -> Void

    private var hasOutput: Bool {
        !step.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        !step.stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 6) {
                Group {
                    if step.isRunning {
                        ProgressView()
                            .controlSize(.mini)
                            .scaleEffect(0.7)
                    } else if step.isPreview {
                        Image(systemName: "circle.dotted")
                            .font(.system(size: 11))
                            .foregroundColor(.orange)
                    } else if step.exitCode == 0 {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 11))
                            .foregroundColor(.green)
                    } else {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                            .foregroundColor(.red)
                    }
                }
                .frame(width: 14)

                Text("\(index). \(step.title)")
                    .font(.system(size: 12, weight: .semibold))
                    .lineLimit(1)

                if step.usedAdminPrivileges {
                    PillTag(text: L("trace.admin_badge"), color: .orange)
                }

                Spacer()

                if !step.isPreview && !step.isRunning {
                    PillTag(text: L("trace.exit_code", step.exitCode), color: step.exitCode == 0 ? .green : .red)

                    if step.durationMs > 0 {
                        Text("\(step.durationMs)ms")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(.secondary)
                    }
                }

                ToolbarIconButton(systemName: "doc.on.doc", help: L("trace.copy_cmd"), size: 22, action: onCopy)

                if hasOutput {
                    ToolbarIconButton(
                        systemName: isExpanded ? "chevron.up" : "chevron.down",
                        help: isExpanded ? L("trace.collapse_output") : L("trace.expand_output"),
                        size: 22,
                        action: onToggleExpand
                    )
                }
            }

            Text(step.command)
                .font(.system(size: 11, design: .monospaced))
                .foregroundColor(.primary.opacity(0.88))
                .textSelection(.enabled)
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 6, style: .continuous))

            if isExpanded && hasOutput {
                VStack(alignment: .leading, spacing: 3) {
                    if !step.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Text(step.stdout)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.secondary)
                            .textSelection(.enabled)
                    }
                    if !step.stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Text(step.stderr)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(step.exitCode == 0 ? .secondary : .red)
                            .textSelection(.enabled)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.07), lineWidth: 0.75)
                )
            }
        }
        .padding(9)
        .surfaceCard(
            cornerRadius: 8,
            fillOpacity: 0.88,
            borderColor: step.isRunning ? Color.accentColor.opacity(0.45) : Color.primary.opacity(0.08)
        )
    }
}
