import SwiftUI

/// Passkeys and devices that can unlock the account
struct CredentialsView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var credentials: [Credential] = []
    @State private var isLoading = false
    @State private var error: RevaulterError?
    @State private var renaming: Credential?
    @State private var newName = ""
    @State private var removing: Credential?
    @State private var showPairing = false

    var body: some View {
        List {
            if let error {
                ErrorMessage(error: error)
            }

            Section {
                ForEach(passkeys) { credential in
                    CredentialRow(credential: credential, isThisDevice: false, isLastPasskey: passkeys.count == 1)
                        .contextMenu {
                            Button("Rename") {
                                startRename(credential)
                            }
                            if passkeys.count > 1 {
                                Button("Remove", role: .destructive) {
                                    removing = credential
                                }
                            }
                        }
                        .swipeActions {
                            if passkeys.count > 1 {
                                Button("Remove", role: .destructive) {
                                    removing = credential
                                }
                            }
                            Button("Rename") {
                                startRename(credential)
                            }
                        }
                }
            } header: {
                Text("Passkeys")
            } footer: {
                Text("Every account keeps at least one passkey. Add passkeys in the web app.")
            }

            Section {
                ForEach(devices) { credential in
                    let isThisDevice = credential.credentialId == account.credentialID
                    CredentialRow(credential: credential, isThisDevice: isThisDevice, isLastPasskey: false)
                        .contextMenu {
                            Button("Rename") {
                                startRename(credential)
                            }
                            if !isThisDevice {
                                Button("Remove", role: .destructive) {
                                    removing = credential
                                }
                            }
                        }
                        .swipeActions {
                            if !isThisDevice {
                                Button("Remove", role: .destructive) {
                                    removing = credential
                                }
                            }
                            Button("Rename") {
                                startRename(credential)
                            }
                        }
                }

                Button {
                    showPairing = true
                } label: {
                    Label("Pair a device", systemImage: "qrcode")
                }
            } header: {
                Text("Devices")
            } footer: {
                Text("To remove this device, open Account on this device in Settings.")
            }
        }
        .navigationTitle("Credentials")
        .inlineNavigationTitle()
        .task {
            await load()
        }
        .refreshable {
            await load()
        }
        .sheet(isPresented: $showPairing, onDismiss: {
            Task {
                await load()
            }
        }) {
            PairDeviceView(account: account)
        }
        .onChange(of: model.sheetDismissGeneration) { _, _ in
            showPairing = false
        }
        .alert("Rename", isPresented: renameAlertPresented, presenting: renaming) { credential in
            TextField("Name", text: $newName)
            Button("Cancel", role: .cancel) {}
            Button("Save") {
                Task {
                    await rename(credential)
                }
            }
        }
        .confirmationDialog("Remove this credential?", isPresented: removeDialogPresented, titleVisibility: .visible, presenting: removing) { credential in
            Button("Remove \(credential.displayName)", role: .destructive) {
                Task {
                    await remove(credential)
                }
            }
        } message: { credential in
            Text(credential.isDevice ? "The device can't unlock this account anymore, and adding it back needs pairing." : "This passkey can't unlock this account anymore.")
        }
    }

    private var passkeys: [Credential] {
        credentials.filter(\.isPasskey)
    }

    private var devices: [Credential] {
        credentials.filter(\.isDevice)
    }

    private var renameAlertPresented: Binding<Bool> {
        Binding {
            renaming != nil
        } set: { presented in
            if !presented {
                renaming = nil
            }
        }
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

    private func startRename(_ credential: Credential) {
        newName = credential.displayName
        renaming = credential
    }

    private func load() async {
        isLoading = true
        defer {
            isLoading = false
        }
        do throws(RevaulterError) {
            credentials = try await account.credentials()
            error = nil
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }

    private func rename(_ credential: Credential) async {
        let name = newName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else {
            return
        }
        do throws(RevaulterError) {
            try await account.renameCredential(id: credential.id, to: name)
            await load()
        } catch {
            self.error = error
        }
    }

    private func remove(_ credential: Credential) async {
        do throws(RevaulterError) {
            try await account.deleteCredential(id: credential.id, name: credential.displayName)
            credentials.removeAll { $0.id == credential.id }
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }
}

private struct CredentialRow: View {
    let credential: Credential
    let isThisDevice: Bool
    let isLastPasskey: Bool

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: credential.isDevice ? "iphone.gen3" : "person.badge.key.fill")
                .foregroundStyle(Color.accentColor)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(credential.displayName.isEmpty ? String(localized: "Unnamed") : credential.displayName)
                Text(subtitle)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if credential.wrappedKeyStale == true {
                    Text("Not updated by the last password change: it still uses the password it had before")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            }
            Spacer()
            if isLastPasskey {
                Text("Last one")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
            }
        }
    }

    private var subtitle: String {
        let added = Date(timeIntervalSince1970: TimeInterval(credential.createdAt)).formatted(.dateTime.day().month(.abbreviated))
        if credential.isPasskey {
            return String(localized: "Passkey · added \(added)")
        }
        if isThisDevice {
            return String(localized: "This device · Secure Enclave")
        }
        if let lastUsed = credential.lastUsedAt, lastUsed > 0 {
            let used = Date(timeIntervalSince1970: TimeInterval(lastUsed)).relative(to: Date())
            return String(localized: "Secure Enclave · used \(used)")
        }
        return String(localized: "Secure Enclave · added \(added)")
    }
}
