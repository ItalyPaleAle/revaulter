import SwiftUI

/// Shows a pairing code for a new device, then confirms the device's 6-digit code and the password
struct PairDeviceView: View {
    let account: AccountModel

    @Environment(\.dismiss) private var dismiss
    @State private var model: PairDeviceModel?

    var body: some View {
        NavigationStack {
            Group {
                if let model {
                    PairDeviceSteps(model: model) {
                        dismiss()
                    }
                } else {
                    ProgressView()
                }
            }
            .navigationTitle("Pair a device")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        Task {
                            await model?.cancel()
                        }
                        dismiss()
                    }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 440, minHeight: 600)
        #endif
        .task {
            let model = PairDeviceModel(account: account)
            self.model = model
            await model.start()
        }
        .onDisappear {
            let current = model
            Task {
                await current?.cancelIfNeeded()
            }
        }
    }
}

private struct PairDeviceSteps: View {
    @Bindable var model: PairDeviceModel
    let onClose: () -> Void

    var body: some View {
        switch model.step {
        case .starting:
            ProgressView("Opening a pairing session…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .waitingForDevice(let invite):
            ShowCodeStep(invite: invite)
        case .confirming(_, let device):
            ConfirmDeviceStep(model: model, device: device)
        case .finishing:
            ProgressView("Pairing…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .done(let name):
            ContentUnavailableView {
                Label("\(name) is paired", systemImage: "checkmark.circle.fill")
            } description: {
                Text("It can unlock this account now.")
            } actions: {
                Button("Done", action: onClose)
                    .buttonStyle(.borderedProminent)
            }
        case .failed(let error):
            ContentUnavailableView {
                Label("Pairing didn't finish", systemImage: "exclamationmark.triangle")
            } description: {
                Text(error.message)
            } actions: {
                Button("Try again") {
                    Task {
                        await model.start()
                    }
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }
}

private struct ShowCodeStep: View {
    let invite: DeviceInvite

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Text("Open Revaulter on your iPhone, iPad or Mac and scan this code.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)

                QRCodeImage(text: invite.payload)
                    .frame(maxWidth: 260, maxHeight: 260)
                    .padding(16)
                    .background(.white, in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let remaining = max(0, Int(invite.expiresAt.timeIntervalSince(context.date)))
                    Text(remaining > 0 ? String(localized: "Expires in \(remaining / 60):\(String(format: "%02d", remaining % 60)) · single use") : String(localized: "Expired"))
                        .font(.footnote)
                        .monospacedDigit()
                        .foregroundStyle(remaining < 60 ? .red : .secondary)
                }

                HStack {
                    CopyButton(title: "Copy pairing link", value: invite.link)
                    ShareLink(item: invite.link) {
                        Label("Share", systemImage: "square.and.arrow.up")
                    }
                }
                .buttonStyle(.bordered)

                Text("On a Mac, paste the link in Revaulter, or open it. The code includes a secret that never reaches the server, so only share it with your own device.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                ProgressView()
                    .controlSize(.small)
                Text("Waiting for the device…")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding()
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
    }
}

private struct ConfirmDeviceStep: View {
    @Bindable var model: PairDeviceModel
    let device: InvitedDevice

    var body: some View {
        Form {
            Section {
                VStack(spacing: 8) {
                    Text(PairingCode.format(device.code))
                        .font(.system(size: 40, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .tracking(4)
                        .textSelection(.enabled)
                    Text("Check that the device shows the same code.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
            }

            Section("Device name") {
                TextField("Device name", text: $model.deviceName)
            }

            if model.passwordRequired {
                Section {
                    SecureField("Account password", text: $model.password)
                        .textContentType(.password)
                } footer: {
                    Text("The new device unlocks with the same password.")
                }
            }

            if let error = model.confirmError {
                Section {
                    ErrorMessage(error: error)
                }
            }

            Section {
                Button {
                    Task {
                        await model.confirm()
                    }
                } label: {
                    HStack {
                        Spacer()
                        Text("Pair device")
                            .fontWeight(.semibold)
                        Spacer()
                    }
                }
                .disabled(model.passwordRequired && model.password.isEmpty)

                Button(role: .destructive) {
                    Task {
                        await model.rejectCodes()
                    }
                } label: {
                    HStack {
                        Spacer()
                        Text("Codes don't match")
                        Spacer()
                    }
                }
            }
        }
        .formStyle(.grouped)
    }
}
