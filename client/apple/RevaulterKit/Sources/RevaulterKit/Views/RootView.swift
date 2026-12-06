import SwiftUI

/// The app's window content: the welcome screen, the lock screen, or the open account
public struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var sceneID = UUID()

    public init() {}

    public var body: some View {
        content
            .trackingUserActivity {
                model.recordActivity()
            }
            .onChange(of: scenePhase, initial: true) { _, phase in
                model.scenePhaseChanged(sceneID: sceneID, to: phase)
            }
            .onDisappear {
                model.sceneRemoved(sceneID: sceneID)
            }
            .onOpenURL { url in
                model.handleOpenURL(url)
            }
            .sheet(isPresented: joinSheetPresented) {
                if let join = model.join {
                    NavigationStack {
                        JoinFlowView(join: join)
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button("Cancel") {
                                        model.endJoin()
                                    }
                                }
                            }
                    }
                    #if os(macOS)
                    .frame(minWidth: 460, minHeight: 560)
                    #endif
                }
            }
            #if os(iOS)
            .overlay {
                if model.isObscured {
                    PrivacyCover()
                }
            }
            #endif
    }

    @ViewBuilder
    private var content: some View {
        if let error = model.startupError {
            ContentUnavailableView {
                Label("Revaulter can't start", systemImage: "exclamationmark.triangle")
            } description: {
                Text(error.message)
            }
        } else if model.accounts.isEmpty {
            WelcomeView()
        } else if let account = model.activeAccount {
            if account.isUnlocked {
                MainView(account: account)
                    .id(account.key)
            } else {
                LockView(account: account)
                    .id(account.key)
            }
        }
    }

    /// The join sheet is for adding another account; the welcome screen shows the flow inline
    private var joinSheetPresented: Binding<Bool> {
        Binding {
            model.join != nil && !model.accounts.isEmpty
        } set: { presented in
            if !presented {
                model.endJoin()
            }
        }
    }
}

/// Shown before any account is paired
struct WelcomeView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            Group {
                if let join = model.join {
                    JoinFlowView(join: join)
                } else {
                    ProgressView()
                }
            }
            .navigationTitle("Revaulter")
        }
        .onAppear {
            model.startJoin()
        }
    }
}
