import SwiftUI

/// Lists paired accounts with their pending counts; choosing another one locks the open account
struct AccountSwitcherView: View {
    var onAddAccount: (() -> Void)?

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var removing: AccountModel?
    @State private var isRemoving = false
    @State private var error: RevaulterError?

    var body: some View {
        NavigationStack {
            List {
                if let error {
                    ErrorMessage(error: error)
                }

                Section {
                    ForEach(model.accounts) { account in
                        Button {
                            model.select(account)
                            dismiss()
                        } label: {
                            AccountRow(account: account, isActive: account.key == model.activeKey)
                        }
                        .buttonStyle(.plain)
                        .swipeActions {
                            Button("Remove", role: .destructive) {
                                removing = account
                            }
                        }
                        .contextMenu {
                            Button("Remove from this device", role: .destructive) {
                                removing = account
                            }
                        }
                    }
                }

                Section {
                    Button {
                        if let onAddAccount {
                            onAddAccount()
                            dismiss()
                        } else {
                            dismiss()
                            model.startJoin()
                        }
                    } label: {
                        Label("Add account", systemImage: "plus.circle.fill")
                    }
                    .disabled(!model.canPair)
                } footer: {
                    if !model.canPair {
                        Text(RevaulterError(code: .secureEnclaveUnavailable, detail: "").message)
                    }
                }

                if let active = model.activeAccount, !active.isUnlocked {
                    Section {
                        Button("Remove \(active.title) from this device", role: .destructive) {
                            removing = active
                        }
                    }
                }
            }
            .navigationTitle("Accounts")
            .inlineNavigationTitle()
            #if os(iOS)
            .listStyle(.insetGrouped)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        dismiss()
                    }
                }
            }
            .disabled(isRemoving)
            .interactiveDismissDisabled(isRemoving)
            .confirmationDialog("Remove this account from this device?", isPresented: removeDialogPresented, titleVisibility: .visible, presenting: removing) { account in
                Button("Remove \(account.title)", role: .destructive) {
                    remove(account)
                }
            } message: { account in
                Text("This deletes the keys for \(account.title) on this device. The credential stays on \(account.key.host) until you remove it from another device or the web app.")
            }
        }
        #if os(macOS)
        .frame(minWidth: 360, minHeight: 320)
        #else
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        #endif
    }

    private var removeDialogPresented: Binding<Bool> {
        Binding {
            removing != nil
        } set: { presented in
            if !presented {
                removing = nil
            }
        }
    }

    private func remove(_ account: AccountModel) {
        isRemoving = true
        Task {
            defer {
                isRemoving = false
            }
            do throws(RevaulterError) {
                try await model.removeLocally(account)
                if model.accounts.isEmpty {
                    dismiss()
                }
            } catch {
                self.error = error
            }
        }
    }
}

struct AccountRow: View {
    let account: AccountModel
    var isActive = false

    var body: some View {
        HStack(spacing: 12) {
            AccountAvatar(title: account.title, size: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text(account.title)
                    .font(.body.weight(.medium))
                    .foregroundStyle(.primary)
                Text(account.key.host)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if let count = account.pendingCount, count > 0 {
                Text("\(count)")
                    .font(.caption.weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(Color.criticalText)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.criticalText.opacity(0.1), in: Capsule())
                    .accessibilityLabel(Text("\(count) pending requests"))
            }
            if isActive {
                Image(systemName: "checkmark")
                    .foregroundStyle(Color.accentColor)
                    .accessibilityLabel(Text("Current account"))
            }
        }
        .contentShape(Rectangle())
    }
}
