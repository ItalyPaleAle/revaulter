import SwiftUI

/// Adds an account by pairing with a device that's already set up: scan or paste the code, check the code, wait for confirmation
struct JoinFlowView: View {
    @Bindable var join: JoinModel

    var body: some View {
        Group {
            switch join.step {
            case .enterPayload:
                EnterPairingCodeStep(join: join)
            case .review(let details):
                ReviewPairingStep(join: join, details: details)
            case .creatingKeys(let details):
                WaitingStep(title: "Creating this device's keys…", details: details)
            case .waitingForCode(let details):
                WaitingStep(title: "Waiting for the other device…", details: details)
            case .checkCode(let details, let code):
                CheckCodeStep(details: details, code: code)
            case .failed(let error):
                ContentUnavailableView {
                    Label("Pairing didn't finish", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(error.message)
                } actions: {
                    Button("Start over") {
                        join.startOver()
                    }
                    .primaryActionStyle()
                }
            }
        }
        .navigationTitle(title)
        .inlineNavigationTitle()
    }

    private var title: LocalizedStringKey {
        switch join.step {
        case .enterPayload:
            Platform.isMac ? "Paste pairing link" : "Scan pairing code"
        case .review:
            "Pair this device"
        case .checkCode:
            "Check the code"
        default:
            "Pairing"
        }
    }
}

/// Scans the QR code on iPhone and iPad, or takes a pasted payload or link
private struct EnterPairingCodeStep: View {
    @Bindable var join: JoinModel
    @State private var pasted = ""
    @State private var isInspecting = false

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                if !join.canCreateKeys {
                    ErrorMessage(error: RevaulterError(code: .secureEnclaveUnavailable, detail: ""))
                }
                if join.usesSoftwareKeys {
                    SoftwareKeysNotice()
                }

                Text("On a device where you’re signed in, open **Settings → Credentials** and select **Pair a device**.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)

                #if os(iOS)
                if QRScannerView.isAvailable {
                    QRScannerView { payload in
                        submit(payload)
                    }
                    .aspectRatio(1, contentMode: .fit)
                    .frame(maxWidth: 360)
                    .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                    .accessibilityLabel(Text("Camera viewfinder for the pairing code"))
                } else {
                    Label("The camera isn't available, so paste the pairing link instead.", systemImage: "camera.fill")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                #endif

                VStack(spacing: 10) {
                    TextField("Pairing link", text: $pasted, axis: .vertical)
                        .font(.system(.footnote, design: .monospaced))
                        .lineLimit(2...4)
                        .plainTextEntry()
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            submit(pasted)
                        }
                    AdaptiveActions {
                        #if os(iOS)
                        PasteButton(payloadType: String.self) { values in
                            if let value = values.first {
                                submit(value)
                            }
                        }
                        .buttonStyle(.bordered)
                        .accessibilityLabel(Text("Paste pairing link"))
                        #else
                        Button("Paste pairing link") {
                            if let value = Platform.pastedString() {
                                pasted = value
                                submit(value)
                            }
                        }
                        .buttonStyle(.bordered)
                        #endif
                        Button("Continue") {
                            submit(pasted)
                        }
                        .primaryActionStyle()
                        .disabled(pasted.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                    .disabled(isInspecting)
                }

                if let error = join.inputError {
                    ErrorMessage(error: error)
                }
            }
            .padding()
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
        }
    }

    private func submit(_ payload: String) {
        guard !isInspecting else {
            return
        }
        isInspecting = true
        Task {
            await join.inspect(payload)
            isInspecting = false
        }
    }
}

/// Shows which server the code is for and the anchor this device will pin, before creating keys
private struct ReviewPairingStep: View {
    @Bindable var join: JoinModel
    let details: PairingDetails

    @Environment(AppModel.self) private var model

    var body: some View {
        let biometry = model.biometry

        Form {
            Section {
                LabeledContent("Server", value: details.server)
                TextField("Device name", text: $join.deviceName)
            } footer: {
                Text("Other devices show this name in the account's credentials.")
            }

            Section {
                FingerprintText(fingerprint: details.anchorFingerprint)
            } header: {
                Text("Server anchor to pin")
            } footer: {
                Text("This device trusts only this anchor for the account. You can compare it with the CLI's trust store.")
            }

            Section {
                Button {
                    join.join()
                } label: {
                    Label("Pair with \(biometry.name)", systemImage: biometry.systemImage)
                        .frame(maxWidth: .infinity)
                }
                .primaryActionStyle()
                .disabled(!join.canCreateKeys || join.isBusy)
                Button("Use a different code") {
                    join.startOver()
                }
            } footer: {
                Text("This creates four keys that never leave this device, in its Secure Enclave and Keychain.")
            }
        }
        .formStyle(.grouped)
    }
}

private struct WaitingStep: View {
    let title: LocalizedStringKey
    let details: PairingDetails

    var body: some View {
        VStack(spacing: 16) {
            Spacer()
            ProgressView()
            Text(title)
                .font(.headline)
            Text(details.server)
                .foregroundStyle(.secondary)
            Spacer()
        }
        .padding()
        .frame(maxWidth: .infinity)
    }
}

/// The 6-digit code and the pinned anchor, while the other device confirms
private struct CheckCodeStep: View {
    let details: PairingDetails
    let code: String

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                Text("Your other device shows a code too. Confirm there if they match.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)

                PairingCodeText(code: code)

                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Waiting for confirmation")
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text("Pinned server anchor")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                    FingerprintText(fingerprint: details.anchorFingerprint)
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .padding()
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
    }
}
