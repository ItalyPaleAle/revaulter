import SwiftUI

/// Turns the account password on or off, or changes it, and updates the other devices with it
struct PasswordSettingsView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var newPassword = ""
    @State private var confirmPassword = ""
    @State private var devices: [Credential] = []
    @State private var selectedDevices: Set<String> = []
    @State private var isLoadingDevices = true
    @State private var devicesLoaded = false
    @State private var isWorking = false
    @State private var error: RevaulterError?
    @State private var result: String?
    @State private var confirmTurnOff = false

    var body: some View {
        let biometryName = model.biometry.name

        Form {
            Section {
                LabeledContent("Password", value: isOn ? String(localized: "On") : String(localized: "Off"))
            } footer: {
                Text("With a password, unlocking needs it in addition to \(biometryName) or a passkey. The server never sees it.")
            }

            Section {
                SecureField("New password", text: $newPassword)
                    .textContentType(.newPassword)
                SecureField("Confirm password", text: $confirmPassword)
                    .textContentType(.newPassword)
                Button(isOn ? "Change password" : "Turn on password") {
                    Task {
                        await change(to: newPassword)
                    }
                }
                .disabled(!devicesLoaded || isWorking || newPassword.isEmpty || newPassword != confirmPassword)
            } header: {
                Text(isOn ? "Change password" : "Turn on password")
            } footer: {
                Text("Your passkeys keep their current password until you sign in with each of them in the web app and change it there. If your password may have leaked, do that with every passkey.")
            }

            if isLoadingDevices {
                Section {
                    HStack(spacing: 10) {
                        ProgressView()
                            .controlSize(.small)
                        Text("Loading paired devices…")
                            .foregroundStyle(.secondary)
                    }
                }
            } else if !devicesLoaded {
                Section {
                    Button("Reload paired devices") {
                        Task {
                            await loadDevices()
                        }
                    }
                } footer: {
                    Text("Paired devices must be loaded before changing the password so they aren't left on the old password.")
                }
            } else if !devices.isEmpty {
                Section {
                    ForEach(devices) { device in
                        Toggle(device.displayName, isOn: Binding {
                            selectedDevices.contains(device.credentialId)
                        } set: { selected in
                            if selected {
                                selectedDevices.insert(device.credentialId)
                            } else {
                                selectedDevices.remove(device.credentialId)
                            }
                        })
                    }
                } header: {
                    Text("Also update these devices")
                } footer: {
                    Text("Devices you don't update keep unlocking with the old password.")
                }
            }

            if isOn {
                Section {
                    Button("Turn off password", role: .destructive) {
                        confirmTurnOff = true
                    }
                    .disabled(!devicesLoaded || isWorking)
                }
            }

            if let result {
                Section {
                    Label(result, systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                }
            }
            if let error {
                Section {
                    ErrorMessage(error: error)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Password")
        .inlineNavigationTitle()
        .disabled(isWorking)
        .overlay {
            if isWorking {
                ProgressView()
            }
        }
        .task {
            await loadDevices()
        }
        .confirmationDialog("Turn off the password?", isPresented: $confirmTurnOff, titleVisibility: .visible) {
            Button("Turn off", role: .destructive) {
                Task {
                    await change(to: "")
                }
            }
        } message: {
            Text("Unlocking will only need \(biometryName) or a passkey.")
        }
    }

    private var isOn: Bool {
        account.passwordRequirement == .required
    }

    private func loadDevices() async {
        isLoadingDevices = true
        error = nil
        defer {
            isLoadingDevices = false
        }
        do throws(RevaulterError) {
            let credentials = try await account.credentials()
            devices = credentials.filter { $0.isDevice && $0.credentialId != account.credentialID }
            selectedDevices = Set(devices.map(\.credentialId))
            devicesLoaded = true
        } catch {
            devicesLoaded = false
            if !error.isCancellation {
                self.error = error
            }
        }
    }

    private func change(to password: String) async {
        guard devicesLoaded else {
            return
        }
        isWorking = true
        error = nil
        result = nil
        defer {
            isWorking = false
        }
        do throws(RevaulterError) {
            let outcome = try await account.changePassword(password, deviceCredentialIDs: Array(selectedDevices))
            newPassword = ""
            confirmPassword = ""
            var message = password.isEmpty ? String(localized: "Password turned off.") : String(localized: "Password saved.")
            if outcome.skipped.count == 1 {
                message += " " + String(localized: "1 device wasn't updated.")
            } else if outcome.skipped.count > 1 {
                message += " " + String(localized: "\(outcome.skipped.count) devices weren't updated.")
            }
            result = message
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }
}
