import SwiftUI

/// Signing keys derived from the account's root key, as in the web app
struct SigningKeysView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var keys: [SigningKey] = []
    @State private var isLoading = false
    @State private var error: RevaulterError?
    @State private var showDerive = false
    @State private var pendingDelete: SigningKey?

    var body: some View {
        List {
            if let error {
                ErrorMessage(error: error)
            }

            if !keys.isEmpty {
                Section {
                    ForEach(keys) { key in
                        NavigationLink {
                            SigningKeyDetailView(account: account, key: key) { updated in
                                replace(updated)
                            } onDelete: {
                                keys.removeAll { $0.id == key.id }
                            }
                        } label: {
                            SigningKeyRow(key: key)
                        }
                        .swipeActions {
                            Button("Delete", role: .destructive) {
                                pendingDelete = key
                            }
                        }
                    }
                } header: {
                    Text("Derived from your root key")
                } footer: {
                    Text("Publishing attaches a proof signed by your anchor, so verifiers can trust the key.")
                }
            }
        }
        .overlay {
            if keys.isEmpty && isLoading {
                ProgressView("Loading signing keys…")
            } else if keys.isEmpty && error == nil {
                ContentUnavailableView {
                    Label("No signing keys", systemImage: "key")
                } description: {
                    Text("Derive a key to publish it, or let a sign request create it.")
                } actions: {
                    Button("Derive a key") {
                        showDerive = true
                    }
                    .primaryActionStyle()
                }
            }
        }
        .navigationTitle("Signing keys")
        .accountChrome(account)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showDerive = true
                } label: {
                    Label("Derive a key", systemImage: "plus")
                }
            }
        }
        .task {
            await load()
        }
        .refreshable {
            await load()
        }
        .sheet(isPresented: $showDerive) {
            DeriveSigningKeySheet(account: account) {
                Task {
                    await load()
                }
            }
        }
        .onChange(of: model.sheetDismissGeneration) { _, _ in
            showDerive = false
        }
        .confirmationDialog("Delete this signing key?", isPresented: deleteDialogPresented, titleVisibility: .visible, presenting: pendingDelete) { key in
            Button("Delete \(key.keyLabel)", role: .destructive) {
                Task {
                    await delete(key)
                }
            }
        } message: { _ in
            Text("Verifiers can no longer fetch it from the server. Deriving it again gives the same key.")
        }
    }

    private var deleteDialogPresented: Binding<Bool> {
        Binding {
            pendingDelete != nil
        } set: { presented in
            if !presented {
                pendingDelete = nil
            }
        }
    }

    private func load() async {
        isLoading = true
        defer {
            isLoading = false
        }
        do throws(RevaulterError) {
            keys = try await account.signingKeys().sorted { $0.keyLabel < $1.keyLabel }
            error = nil
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }

    private func delete(_ key: SigningKey) async {
        do throws(RevaulterError) {
            try await account.deleteSigningKey(id: key.id)
            keys.removeAll { $0.id == key.id }
        } catch {
            self.error = error
        }
    }

    private func replace(_ key: SigningKey) {
        if let index = keys.firstIndex(where: { $0.id == key.id }) {
            keys[index] = key
        }
    }
}

private struct SigningKeyRow: View {
    let key: SigningKey

    var body: some View {
        let label = VStack(alignment: .leading, spacing: 2) {
            Text(key.keyLabel)
                .font(.system(.body, design: .monospaced).weight(.medium))
            Text(key.published ? String(localized: "Published · \(shortID(key.id))") : String(localized: "Not published"))
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        let algorithm = Text(key.algorithm)
            .font(.system(.caption, design: .monospaced).weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
        AdaptiveRow(leading: label, trailing: algorithm)
    }
}

/// One signing key: its ID, public key, and publication
private struct SigningKeyDetailView: View {
    let account: AccountModel
    @State var key: SigningKey
    let onUpdate: (SigningKey) -> Void
    let onDelete: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var derived: DerivedSigningKey?
    @State private var isWorking = false
    @State private var error: RevaulterError?
    @State private var confirmDelete = false

    var body: some View {
        Form {
            Section {
                LabeledContent("Label") {
                    Text(key.keyLabel)
                        .font(.system(.body, design: .monospaced))
                }
                LabeledContent("Algorithm", value: key.algorithm)
                LabeledContent("Key ID") {
                    Text(key.id)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                        .multilineTextAlignment(.trailing)
                }
            }

            Section {
                Toggle("Published", isOn: Binding(get: { key.published }, set: { setPublished($0) }))
                    .disabled(isWorking)
            } footer: {
                Text("Published keys can be fetched by anyone who knows their key ID, with a proof signed by your anchor.")
            }

            if let derived {
                Section {
                    Text(derived.pem)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                    CopyButton(title: "Copy PEM", value: derived.pem)
                    if let jwk = derived.jwkJSON {
                        CopyButton(title: "Copy JWK", value: jwk)
                    }
                    if let ssh = derived.sshPublicKey, !ssh.isEmpty {
                        CopyButton(title: "Copy OpenSSH public key", value: ssh)
                    }
                } header: {
                    Text("Public key")
                } footer: {
                    Text("Derived on this device from your account keys.")
                }
            }

            if let error {
                Section {
                    ErrorMessage(error: error)
                }
            }

            Section {
                Button("Delete key", role: .destructive) {
                    confirmDelete = true
                }
                .disabled(isWorking)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(key.keyLabel)
        .inlineNavigationTitle()
        .task {
            await loadDetail()
        }
        .confirmationDialog("Delete this signing key?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                Task {
                    await delete()
                }
            }
        }
    }

    private func loadDetail() async {
        do throws(RevaulterError) {
            // Show the key derived here rather than the server's copy, which a compromised server could replace with its own
            let local = try await account.signingPublicKey(label: key.keyLabel, algorithm: key.algorithm)
            guard local.id == key.id else {
                throw RevaulterError(code: .other, detail: String(localized: "This key's ID on the server doesn't match the key derived on this device, so the server may be compromised. Don't use this key."))
            }
            derived = local

            // Verifiers fetch the server's copy, so warn if it differs from the derived key
            let stored = try await account.signingKeyDetail(id: key.id)
            if let pem = stored.pem, pem != local.pem {
                throw RevaulterError(code: .other, detail: String(localized: "The server's copy of this public key doesn't match the key derived on this device, so the server may be compromised. Use the public key shown here, not the one the server publishes."))
            }
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }

    private func setPublished(_ published: Bool) {
        isWorking = true
        error = nil
        Task {
            defer {
                isWorking = false
            }
            do throws(RevaulterError) {
                key = try await account.setSigningKeyPublished(id: key.id, published: published)
                onUpdate(key)
            } catch {
                self.error = error
            }
        }
    }

    private func delete() async {
        isWorking = true
        defer {
            isWorking = false
        }
        do throws(RevaulterError) {
            try await account.deleteSigningKey(id: key.id)
            onDelete()
            dismiss()
        } catch {
            self.error = error
        }
    }
}

/// Derives a signing key on this device and registers it, unpublished, on the server
private struct DeriveSigningKeySheet: View {
    static let algorithms = Go.signingAlgorithms

    let account: AccountModel
    let onDerived: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var label = ""
    @State private var algorithm = "ES256"
    @State private var publish = true
    @State private var derived: DerivedSigningKey?
    @State private var isWorking = false
    @State private var error: RevaulterError?

    var body: some View {
        NavigationStack {
            Form {
                if let derived {
                    Section {
                        LabeledContent("Label") {
                            Text(derived.keyLabel)
                                .font(.system(.body, design: .monospaced))
                        }
                        LabeledContent("Algorithm", value: derived.algorithm)
                        LabeledContent("Key ID") {
                            Text(shortID(derived.id))
                                .font(.system(.body, design: .monospaced))
                        }
                    }
                    Section("Public key") {
                        Text(derived.pem)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                        CopyButton(title: "Copy PEM", value: derived.pem)
                        if let jwk = derived.jwkJSON {
                            CopyButton(title: "Copy JWK", value: jwk)
                        }
                        if let ssh = derived.sshPublicKey, !ssh.isEmpty {
                            CopyButton(title: "Copy OpenSSH public key", value: ssh)
                        }
                    }
                } else {
                    Section {
                        TextField("Key label", text: $label)
                            .font(.system(.body, design: .monospaced))
                            .plainTextEntry()
                        Picker("Algorithm", selection: $algorithm) {
                            ForEach(Self.algorithms, id: \.self) { algorithm in
                                Text(algorithm).tag(algorithm)
                            }
                        }
                        Toggle("Publish", isOn: $publish)
                    } footer: {
                        Text("Labels use letters, digits, and . _ + -. The same label and algorithm always give the same key.")
                    }
                }

                if let error {
                    Section {
                        ErrorMessage(error: error)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(derived == nil ? "Derive a key" : "Key derived")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(derived == nil ? "Cancel" : "Done") {
                        dismiss()
                    }
                }
                if derived == nil {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Derive") {
                            Task {
                                await derive()
                            }
                        }
                        .disabled(label.trimmingCharacters(in: .whitespaces).isEmpty || isWorking)
                    }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 440, minHeight: 380)
        #endif
    }

    private func derive() async {
        isWorking = true
        error = nil
        defer {
            isWorking = false
        }
        do throws(RevaulterError) {
            let key = try await account.deriveSigningKey(label: label.trimmingCharacters(in: .whitespaces), algorithm: algorithm)
            if publish {
                _ = try await account.setSigningKeyPublished(id: key.id, published: true)
            }
            derived = key
            onDerived()
        } catch {
            self.error = error
        }
    }
}
