import SwiftUI

/// How the CLI authenticates the requests it sends: the request key, trusted OIDC issuers, or both
struct RequestAuthView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var isWorking = false
    @State private var error: RevaulterError?
    @State private var revealKey = false
    @State private var confirmRegenerate = false
    @State private var showAddIssuer = false
    @State private var removingIssuer: OIDCIssuer?

    var body: some View {
        Form {
            if let info = account.info {
                Section {
                    Toggle("Accept the request key", isOn: Binding {
                        info.requestKeyEnabled
                    } set: { enabled in
                        update(requestKey: enabled, oidc: info.requestOidcEnabled)
                    })
                    if let key = info.requestKey, !key.isEmpty {
                        LabeledContent("Request key") {
                            Text(revealKey ? key : String(repeating: "•", count: 16))
                                .font(.system(.footnote, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        Button(revealKey ? "Hide request key" : "Show request key") {
                            revealKey.toggle()
                        }
                        CopyButton(title: "Copy request key", value: key)
                    }
                    Button("Regenerate request key", role: .destructive) {
                        confirmRegenerate = true
                    }
                } header: {
                    Text("Request key")
                } footer: {
                    Text("The CLI sends the request key with each request. Anyone with it can ask you for approvals, but can't approve them.")
                }

                Section {
                    Toggle("Accept OIDC tokens", isOn: Binding {
                        info.requestOidcEnabled
                    } set: { enabled in
                        update(requestKey: info.requestKeyEnabled, oidc: enabled)
                    })
                    ForEach(info.requestOidcIssuers ?? []) { issuer in
                        OIDCIssuerRow(issuer: issuer)
                        .swipeActions {
                            Button("Remove", role: .destructive) {
                                removingIssuer = issuer
                            }
                        }
                        .contextMenu {
                            Button("Remove", role: .destructive) {
                                removingIssuer = issuer
                            }
                        }
                    }
                    Button {
                        showAddIssuer = true
                    } label: {
                        Label("Add issuer", systemImage: "plus")
                    }
                } header: {
                    Text("Trusted OIDC issuers")
                } footer: {
                    Text("Workloads such as GitHub Actions can authenticate with short-lived OIDC tokens instead of the request key.")
                }
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity)
            }

            if let error {
                Section {
                    ErrorMessage(error: error)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Request authentication")
        .inlineNavigationTitle()
        .disabled(isWorking)
        .task {
            do throws(RevaulterError) {
                try await account.refreshInfo()
            } catch {
                if !error.isCancellation {
                    self.error = error
                }
            }
        }
        .confirmationDialog("Regenerate the request key?", isPresented: $confirmRegenerate, titleVisibility: .visible) {
            Button("Regenerate", role: .destructive) {
                run {
                    try await account.regenerateRequestKey()
                }
            }
        } message: {
            Text("CLIs and scripts using the current key stop working until you give them the new one.")
        }
        .confirmationDialog("Remove this issuer?", isPresented: removeIssuerPresented, titleVisibility: .visible, presenting: removingIssuer) { issuer in
            Button("Remove", role: .destructive) {
                run {
                    try await account.deleteOIDCIssuer(id: issuer.id)
                }
            }
        }
        .sheet(isPresented: $showAddIssuer) {
            AddOIDCIssuerSheet(account: account)
        }
        .onChange(of: model.sheetDismissGeneration) { _, _ in
            showAddIssuer = false
        }
    }

    private var removeIssuerPresented: Binding<Bool> {
        Binding {
            removingIssuer != nil
        } set: { presented in
            if !presented {
                removingIssuer = nil
            }
        }
    }

    private func update(requestKey: Bool, oidc: Bool) {
        run {
            try await account.setRequestAuthMethods(requestKey: requestKey, oidc: oidc)
        }
    }

    private func run(_ body: @escaping @MainActor () async throws -> Void) {
        isWorking = true
        error = nil
        Task {
            defer {
                isWorking = false
            }
            do {
                try await body()
            } catch {
                let error = RevaulterError(error)
                if !error.isCancellation {
                    self.error = error
                }
            }
        }
    }
}

private struct OIDCIssuerRow: View {
    let issuer: OIDCIssuer

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
            Text(issuer.subject)
                .font(.system(.footnote, design: .monospaced))
                .foregroundStyle(.secondary)
            Text(issuer.issuer)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    private var title: String {
        if let name = issuer.displayName, !name.isEmpty {
            return name
        }
        return issuer.issuer
    }
}

private struct AddOIDCIssuerSheet: View {
    let account: AccountModel

    @Environment(\.dismiss) private var dismiss
    @State private var issuer = NewOIDCIssuer()
    @State private var isWorking = false
    @State private var error: RevaulterError?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name", text: $issuer.displayName)
                    TextField("Issuer URL", text: $issuer.issuer)
                        .plainTextEntry()
                    TextField("Audience", text: $issuer.audience)
                        .plainTextEntry()
                    TextField("Subject", text: $issuer.subject)
                        .plainTextEntry()
                    TextField("JWKS URL (optional)", text: $issuer.jwksUrl)
                        .plainTextEntry()
                } footer: {
                    Text("For GitHub Actions, the issuer is https://token.actions.githubusercontent.com and the subject names the repository and the branch or environment.")
                }
                if let error {
                    Section {
                        ErrorMessage(error: error)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Add issuer")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        Task {
                            await add()
                        }
                    }
                    .disabled(isWorking || issuer.issuer.isEmpty || issuer.audience.isEmpty || issuer.subject.isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 380)
        #endif
    }

    private func add() async {
        isWorking = true
        error = nil
        defer {
            isWorking = false
        }
        do throws(RevaulterError) {
            try await account.addOIDCIssuer(issuer)
            dismiss()
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }
}
