import SwiftUI

struct MainView: View {
    @ObservedObject var appState: AppState
    @ObservedObject private var localeState = AppLocaleState.shared

    var body: some View {
        let _ = localeState.revision
        ZStack {
            switch appState.selectedTab {
            case .workbench:
                WorkbenchView(appState: appState)
            case .history:
                HistoryView(appState: appState, historyStore: appState.historyStore)
            case .system:
                SystemSettingsView(appState: appState)
            case .about:
                AboutView()
            }
        }
        .frame(minWidth: 460, minHeight: 440)
        .sheet(isPresented: $appState.showCommandDrawer) {
            if let item = appState.selectedItem {
                InspectorSheetView(appState: appState, item: item)
            } else {
                EmptyView().onAppear { appState.showCommandDrawer = false }
            }
        }
        .overlay(alignment: .bottom) {
            if let banner = appState.banner {
                HStack(spacing: 7) {
                    Image(systemName: banner.isError ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
                        .font(.system(size: 13))
                        .foregroundStyle(banner.isError ? .red : .green)
                    Text(banner.message)
                        .font(.system(size: 12, weight: .medium))
                        .lineLimit(2)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.regularMaterial, in: Capsule())
                .overlay(
                    Capsule()
                        .stroke(Color.primary.opacity(0.08), lineWidth: 1)
                )
                .shadow(color: .black.opacity(0.12), radius: 8, y: 3)
                .padding(.bottom, (appState.selectedTab == .workbench && !appState.queue.isEmpty) ? 46 : 14)
                .padding(.horizontal, 20)
                .allowsHitTesting(false)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.25, dampingFraction: 0.88), value: appState.banner)
    }
}
