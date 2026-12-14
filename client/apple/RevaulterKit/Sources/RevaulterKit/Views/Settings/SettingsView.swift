import SwiftUI

/// Account and request settings from the web app, plus this device's account and app preferences
struct SettingsView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var credentialCount: Int?
    @State private var error: RevaulterError?

    var body: some View {
        @Bindable var settings = model.settings

        Form {
            Section {
                NavigationLink {
                    AccountDeviceView(account: account)
                } label: {
                    HStack(spacing: 12) {
                        AccountAvatar(title: account.title, size: 44)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(account.title)
                                .font(.headline)
                            Text(account.key.host)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }
                .accessibilityHint(Text("Shows this device’s credential, server anchor, and sign-out options"))
            }

            if let error {
                Section {
                    ErrorMessage(error: error)
                }
            }

            Section("Account") {
                NavigationLink {
                    DisplayNameView(account: account)
                } label: {
                    LabeledContent("Display name", value: account.info?.displayName ?? account.displayName)
                }
                NavigationLink {
                    PasswordSettingsView(account: account)
                } label: {
                    LabeledContent("Password", value: passwordLabel)
                }
                NavigationLink {
                    CredentialsView(account: account)
                } label: {
                    LabeledContent("Credentials", value: credentialCount.map { "\($0)" } ?? "")
                }
                NavigationLink {
                    AllowedIPsView(account: account)
                } label: {
                    LabeledContent("Allowed IPs", value: allowedIPsLabel)
                }
            }

            Section("Requests") {
                NavigationLink("Request authentication") {
                    RequestAuthView(account: account)
                }
            }

            Section {
                Picker("Lock when idle", selection: $settings.idleLockMinutes) {
                    ForEach(AppSettings.idleLockChoices, id: \.self) { minutes in
                        Text(minutes == 0 ? String(localized: "Never") : String(localized: "\(minutes) min")).tag(minutes)
                    }
                }
                Toggle("Show verification codes as emoji", isOn: $settings.verificationCodeAsEmoji)
                #if os(macOS)
                Toggle("Confirm each approval with Touch ID", isOn: $settings.confirmApprovalsWithBiometrics)
                #endif
            } header: {
                Text("App")
            } footer: {
                Text(Platform.isMac ? "The app also locks when your Mac sleeps or locks, and 5 seconds after it's hidden." : "The app also locks 5 seconds after it goes to the background.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
        .accountChrome(account)
        .task {
            await load()
        }
        .refreshable {
            await load()
        }
    }

    private var passwordLabel: String {
        switch account.passwordRequirement {
        case .required: String(localized: "On")
        case .notRequired: String(localized: "Off")
        case .unknown: ""
        }
    }

    private var allowedIPsLabel: String {
        guard let ranges = account.info?.allowedIps else {
            return ""
        }
        switch ranges.count {
        case 0: return String(localized: "Any")
        case 1: return String(localized: "1 range")
        default: return String(localized: "\(ranges.count) ranges")
        }
    }

    private func load() async {
        do throws(RevaulterError) {
            try await account.refreshInfo()
            credentialCount = try await account.credentials().count
            error = nil
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }
}

/// Changes the name shown in the app and the web app
private struct DisplayNameView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var isSaving = false
    @State private var error: RevaulterError?

    var body: some View {
        Form {
            Section {
                TextField("Display name", text: $name)
                    .onSubmit(save)
            }
            if let error {
                Section {
                    ErrorMessage(error: error)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Display name")
        .inlineNavigationTitle()
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Save", action: save)
                    .disabled(isSaving || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .onAppear {
            name = account.info?.displayName ?? account.displayName
        }
    }

    private func save() {
        isSaving = true
        Task {
            defer {
                isSaving = false
            }
            do throws(RevaulterError) {
                try await account.updateDisplayName(name.trimmingCharacters(in: .whitespaces))
                model.sortAccounts()
                dismiss()
            } catch {
                self.error = error
            }
        }
    }
}

/// The CLI's source IP allowlist
struct AllowedIPsView: View {
    let account: AccountModel

    @State private var ranges: [String] = []
    /// False until the current ranges loaded from the server, so saving can't replace ranges the view never showed
    @State private var isLoaded = false
    @State private var newRange = ""
    @State private var isSaving = false
    @State private var error: RevaulterError?
    @State private var saved = false

    var body: some View {
        Form {
            if isLoaded {
                rangesSection
            } else if error == nil {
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
        .navigationTitle("Allowed IPs")
        .inlineNavigationTitle()
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button(saved ? "Saved" : "Save") {
                    Task {
                        await save()
                    }
                }
                .disabled(isSaving || !isLoaded)
            }
        }
        .task {
            await load()
        }
    }

    private var rangesSection: some View {
        Section {
            ForEach(ranges, id: \.self) { range in
                HStack {
                    Text(range)
                        .font(.system(.body, design: .monospaced))
                    Spacer()
                    Button(role: .destructive) {
                        removeRange(range)
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .foregroundStyle(.red)
                            .frame(minWidth: 44, minHeight: 44)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(Text("Remove \(range)"))
                }
                .contextMenu {
                    Button("Remove", role: .destructive) {
                        removeRange(range)
                    }
                }
            }
            .onDelete { offsets in
                ranges.remove(atOffsets: offsets)
                saved = false
            }
            HStack {
                TextField("IP address or range, like 10.0.0.0/8", text: $newRange)
                    .font(.system(.body, design: .monospaced))
                    .plainTextEntry()
                    .onSubmit(add)
                Button("Add", action: add)
                    .disabled(newRange.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        } footer: {
            Text("Requests from other addresses are refused. With no ranges, requests can come from any address.")
        }
    }

    private func load() async {
        do throws(RevaulterError) {
            ranges = try await account.refreshInfo().allowedIps ?? []
            isLoaded = true
            error = nil
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }

    private func add() {
        let range = newRange.trimmingCharacters(in: .whitespaces)
        guard !range.isEmpty, !ranges.contains(range) else {
            return
        }
        ranges.append(range)
        newRange = ""
        saved = false
    }

    private func removeRange(_ range: String) {
        ranges.removeAll { $0 == range }
        saved = false
    }

    private func save() async {
        guard isLoaded else {
            return
        }
        add()
        isSaving = true
        error = nil
        defer {
            isSaving = false
        }
        do throws(RevaulterError) {
            try await account.setAllowedIPs(ranges)
            ranges = account.info?.allowedIps ?? ranges
            saved = true
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }
}

/// This device's credential for the account: server, device name, pinned anchor, sign out, and removal
struct AccountDeviceView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var fingerprint = ""
    @State private var confirmRemove = false
    @State private var offerLocalRemove = false
    @State private var isWorking = false
    @State private var error: RevaulterError?

    var body: some View {
        Form {
            Section {
                LabeledContent("Server", value: account.key.server)
                LabeledContent("Device credential", value: account.deviceName)
            }

            Section {
                FingerprintText(fingerprint: fingerprint)
            } header: {
                Text("Server anchor")
            } footer: {
                Text("The full anchor fingerprint can be compared with the CLI's trust store.")
            }

            if let error {
                Section {
                    ErrorMessage(error: error)
                }
            }

            Section {
                Button("Sign out") {
                    Task {
                        isWorking = true
                        await model.signOut(account)
                        isWorking = false
                    }
                }
                .disabled(isWorking || !account.hasSession)

                Button("Remove from this device", role: .destructive) {
                    confirmRemove = true
                }
                .disabled(isWorking)
            } footer: {
                Text("Signing out keeps this device's keys, so signing back in only takes \(model.biometry.name), and your account password if you set one. Removing deletes the device credential and its keys, and adding the account back needs pairing.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle(account.title)
        .inlineNavigationTitle()
        .onAppear {
            fingerprint = account.anchorFingerprint()
        }
        .confirmationDialog("Remove this account from this device?", isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                Task {
                    await remove()
                }
            }
        } message: {
            Text("This deletes the device credential from the server and this device's keys. Other accounts aren't affected.")
        }
        .confirmationDialog("Remove without contacting the server?", isPresented: $offerLocalRemove, titleVisibility: .visible) {
            Button("Remove from this device only", role: .destructive) {
                Task {
                    await removeLocally()
                }
            }
        } message: {
            Text("The device credential stays on the server until you remove it from another device or the web app.")
        }
    }

    private func remove() async {
        isWorking = true
        error = nil
        defer {
            isWorking = false
        }
        do throws(RevaulterError) {
            try await model.removeFromDevice(account)
        } catch {
            if error.isCancellation {
                return
            }
            self.error = error
            offerLocalRemove = true
        }
    }

    private func removeLocally() async {
        isWorking = true
        defer {
            isWorking = false
        }
        do throws(RevaulterError) {
            try await model.removeLocally(account)
        } catch {
            self.error = error
        }
    }
}
