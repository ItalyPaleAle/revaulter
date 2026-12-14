import SwiftUI

enum AppSection: String, CaseIterable, Identifiable {
    case requests
    case signingKeys
    case auditLog
    case settings

    var id: String { rawValue }

    var title: LocalizedStringKey {
        switch self {
        case .requests: "Requests"
        case .signingKeys: "Signing keys"
        case .auditLog: "Audit log"
        case .settings: "Settings"
        }
    }

    var systemImage: String {
        switch self {
        case .requests: "tray.full"
        case .signingKeys: "key"
        case .auditLog: "list.bullet.rectangle"
        case .settings: "gearshape"
        }
    }
}

/// The unlocked account: tabs on iPhone and iPad, a sidebar on the Mac
struct MainView: View {
    let account: AccountModel

    @State private var section: AppSection = .requests

    var body: some View {
        #if os(macOS)
        MacMainView(account: account, section: $section)
        #else
        TabView(selection: $section) {
            Tab(AppSection.requests.title, systemImage: AppSection.requests.systemImage, value: AppSection.requests) {
                NavigationStack {
                    RequestsView(account: account)
                }
            }
            .badge(account.pendingRequests.count)

            Tab(AppSection.signingKeys.title, systemImage: AppSection.signingKeys.systemImage, value: AppSection.signingKeys) {
                NavigationStack {
                    SigningKeysView(account: account)
                }
            }

            Tab(AppSection.auditLog.title, systemImage: AppSection.auditLog.systemImage, value: AppSection.auditLog) {
                NavigationStack {
                    AuditLogView(account: account)
                }
            }

            Tab(AppSection.settings.title, systemImage: AppSection.settings.systemImage, value: AppSection.settings) {
                NavigationStack {
                    SettingsView(account: account)
                }
            }
        }
        .tabViewStyle(.sidebarAdaptable)
        #endif
    }
}

/// Toolbar items every iPhone and iPad screen shares: the account switcher and the lock button
struct AccountToolbar: ToolbarContent {
    let account: AccountModel
    @Environment(AppModel.self) private var model
    @Binding var showSwitcher: Bool

    var body: some ToolbarContent {
        #if os(iOS)
        ToolbarItem(placement: .topBarLeading) {
            Button {
                showSwitcher = true
            } label: {
                HStack(spacing: 6) {
                    Text(account.title)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .frame(maxWidth: 150)
                        .fixedSize(horizontal: true, vertical: false)
                    Image(systemName: "chevron.down")
                        .font(.caption.weight(.semibold))
                }
            }
            .accessibilityLabel(Text("Switch account, current account \(account.title) on \(account.key.host)"))
        }
        #endif
        ToolbarItem(placement: .primaryAction) {
            Button {
                model.lockActiveAccount()
            } label: {
                Label("Lock", systemImage: "lock.fill")
            }
            .keyboardShortcut("l", modifiers: [.command])
        }
    }
}

/// Adds the shared toolbar and the account switcher sheet
struct AccountChrome: ViewModifier {
    let account: AccountModel
    @Environment(AppModel.self) private var model
    @State private var showSwitcher = false
    @State private var openJoinAfterSwitcherDismiss = false

    func body(content: Content) -> some View {
        content
            .toolbar {
                AccountToolbar(account: account, showSwitcher: $showSwitcher)
            }
            .sheet(isPresented: $showSwitcher, onDismiss: {
                if openJoinAfterSwitcherDismiss {
                    openJoinAfterSwitcherDismiss = false
                    model.startJoin()
                }
            }) {
                AccountSwitcherView {
                    openJoinAfterSwitcherDismiss = true
                }
            }
            .onChange(of: model.sheetDismissGeneration) { _, _ in
                showSwitcher = false
            }
    }
}

extension View {
    func accountChrome(_ account: AccountModel) -> some View {
        modifier(AccountChrome(account: account))
    }
}

#if os(macOS)
/// The Mac window: the account switcher at the top of the sidebar, then the sections
private struct MacMainView: View {
    let account: AccountModel
    @Binding var section: AppSection

    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationSplitView {
            List(selection: Binding($section)) {
                Menu {
                    ForEach(model.accounts) { other in
                        Button {
                            model.select(other)
                        } label: {
                            if let count = other.pendingCount, count > 0 {
                                Text("\(other.title) — \(other.key.host) (\(count))")
                            } else {
                                Text("\(other.title) — \(other.key.host)")
                            }
                        }
                        .disabled(other.key == account.key)
                    }
                    Divider()
                    Button("Add account…") {
                        model.startJoin()
                    }
                    .disabled(!model.canPair)
                } label: {
                    AccountRow(account: account)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.visible)
                .padding(.vertical, 6)
                .selectionDisabled()

                ForEach(AppSection.allCases) { item in
                    Label(item.title, systemImage: item.systemImage)
                        .badge(item == .requests ? account.pendingRequests.count : 0)
                        .tag(item)
                }
            }
            .navigationSplitViewColumnWidth(min: 220, ideal: 250)
        } detail: {
            NavigationStack {
                switch section {
                case .requests:
                    RequestsView(account: account)
                case .signingKeys:
                    SigningKeysView(account: account)
                case .auditLog:
                    AuditLogView(account: account)
                case .settings:
                    SettingsView(account: account)
                }
            }
        }
        .frame(minWidth: 760, minHeight: 480)
    }
}
#endif
