import SwiftUI

/// The lock screen: one Face ID or Touch ID prompt unlocks the account, plus the password if it has one
struct LockView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var needsPassword = false
    @State private var isUnlocking = false
    @State private var unlockTask: Task<Void, Never>?
    @State private var error: RevaulterError?
    @State private var showSwitcher = false
    @State private var openJoinAfterSwitcherDismiss = false
    @FocusState private var passwordFocused: Bool

    var body: some View {
        let biometry = model.biometry

        ScrollView {
            VStack(spacing: 24) {
                Spacer(minLength: 32)

                VStack(spacing: 12) {
                    RevaulterMark()
                    Text("Revaulter is locked")
                        .font(.title.bold())
                        .accessibilityAddTraits(.isHeader)
                    VStack(spacing: 2) {
                        if !account.displayName.isEmpty {
                            Text(account.displayName)
                                .font(.headline)
                        }
                        Text(account.key.host)
                            .foregroundStyle(.secondary)
                    }
                    if let count = account.pendingCount, count > 0 {
                        Label(count == 1 ? String(localized: "1 request waiting") : String(localized: "\(count) requests waiting"), systemImage: "tray.full.fill")
                            .font(.subheadline.weight(.medium))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(Color.accentColor.opacity(0.12), in: Capsule())
                    }
                }
                .multilineTextAlignment(.center)

                VStack(spacing: 12) {
                    if showsPasswordField {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Account password")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                            SecureField("Account password", text: $password, prompt: Text("Password"))
                                .textFieldStyle(.plain)
                                .textContentType(.password)
                                .focused($passwordFocused)
                                .submitLabel(.go)
                                .onSubmit(unlock)
                                .padding(16)
                                .background(.background, in: RoundedRectangle(cornerRadius: 14))
                        }
                    }

                    Button(action: unlock) {
                        HStack {
                            if isUnlocking {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: biometry.systemImage)
                            }
                            Text(biometry.unlockTitle)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .primaryActionStyle()
                    .controlSize(.large)
                    .disabled(isUnlocking || (showsPasswordField && password.isEmpty))
                    .keyboardShortcut(.defaultAction)

                    Button {
                        showSwitcher = true
                    } label: {
                        Text("Switch account")
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .disabled(isUnlocking)

                    if let error {
                        ErrorMessage(error: error)
                            .multilineTextAlignment(.leading)
                    }
                    if account.services.usesSoftwareKeys {
                        SoftwareKeysNotice()
                    }
                }
                .frame(maxWidth: 360)

                Spacer(minLength: 32)
            }
            .padding(.horizontal, 24)
            .frame(maxWidth: .infinity)
        }
        .defaultScrollAnchor(.center, for: .alignment)
        .scrollBounceBehavior(.basedOnSize)
        #if os(iOS)
        .background(Color(uiColor: .systemGroupedBackground))
        #endif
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
        .onDisappear {
            unlockTask?.cancel()
            unlockTask = nil
        }
        .task(id: account.key) {
            password = ""
            error = nil
            needsPassword = account.passwordRequirement == .required
            // Switching accounts prompts for Face ID or Touch ID right away
            if account.wantsUnlockPrompt {
                account.wantsUnlockPrompt = false
                if !needsPassword {
                    unlock()
                } else {
                    passwordFocused = true
                }
            }
        }
    }

    private var showsPasswordField: Bool {
        needsPassword || account.passwordRequirement == .required
    }

    private func unlock() {
        guard !isUnlocking else {
            return
        }
        isUnlocking = true
        error = nil
        let targetKey = account.key
        unlockTask = Task {
            defer {
                if model.activeKey == targetKey {
                    isUnlocking = false
                }
                unlockTask = nil
            }
            do throws(RevaulterError) {
                try await account.unlock(password: showsPasswordField ? password : "")
                password = ""
                model.recordActivity()
            } catch {
                guard model.activeKey == targetKey else {
                    return
                }
                switch error.code {
                case .passwordRequired:
                    needsPassword = true
                    passwordFocused = true
                case .wrongPassword:
                    needsPassword = true
                    password = ""
                    passwordFocused = true
                    self.error = error
                case .canceled, .locked:
                    break
                default:
                    self.error = error
                }
            }
        }
    }
}
