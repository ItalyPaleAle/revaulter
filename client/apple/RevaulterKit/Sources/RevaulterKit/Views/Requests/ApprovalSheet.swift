import SwiftUI

/// A request's details and verification code, before approving or declining it
struct ApprovalSheet: View {
    let account: AccountModel
    let request: ListedRequest

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let latest = current
                let summary = latest.summary
                let style = OperationStyle(summary.operation)
                let action = account.actionStates[request.id]
                let expired = summary.expiresAt <= context.date
                let canApprove = account.canApprove(latest, at: context.date)

                Form {
                    Section {
                        HStack(spacing: 12) {
                            OperationBadge(operation: summary.operation, size: 44)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(style.label)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(style.color)
                                Text(summary.keyLabel)
                                    .font(.system(.title3, design: .monospaced).weight(.semibold))
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    Section {
                        VStack(spacing: 8) {
                            VerificationCodeChip(state: account.openStates[request.id], large: true)
                            if case .failed(let error) = account.openStates[request.id] {
                                ErrorMessage(error: error)
                            }
                            if account.canRetryOpen(latest) {
                                Button("Load again") {
                                    account.retryOpen(latest)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                    } header: {
                        Text("Verification code")
                    } footer: {
                        Text("Check that the requester shows the same code before you approve.")
                    }

                    Section("Details") {
                        LabeledContent("Algorithm", value: summary.algorithm)
                        if let requestor = summary.requestor, !requestor.isEmpty {
                            LabeledContent("Requested by", value: requestor)
                        }
                        if let issuer = summary.oidcIssuer, !issuer.isEmpty {
                            LabeledContent("OIDC issuer", value: issuer)
                            if let subject = summary.oidcSubject, !subject.isEmpty {
                                LabeledContent("OIDC subject", value: subject)
                            }
                        } else if summary.requestorAuth == "requestKey" {
                            LabeledContent("Authenticated with", value: String(localized: "Request key"))
                        }
                        if let note = summary.note, !note.isEmpty {
                            LabeledContent("Note", value: note)
                        }
                        if case .ready(let opened) = account.openStates[request.id], !opened.signingKeyID.isEmpty {
                            LabeledContent("Signing key ID") {
                                Text(shortID(opened.signingKeyID))
                                    .font(.system(.body, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                        LabeledContent("Request") {
                            Text(shortID(summary.state))
                                .font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        LabeledContent("Expires") {
                            Text(expired ? String(localized: "Expired") : summary.expiresAt.relative(to: context.date))
                                .foregroundStyle(summary.expiresAt.timeIntervalSince(context.date) < 120 ? .red : .secondary)
                                .monospacedDigit()
                        }
                    }

                    Section {
                        if case .failed(let error) = action {
                            ErrorMessage(error: error)
                        }
                        Button {
                            Task {
                                await account.approve(latest)
                            }
                        } label: {
                            HStack {
                                Spacer()
                                if action == .approving {
                                    ProgressView()
                                } else {
                                    Text(action == .approved ? "Approved" : "Approve")
                                        .fontWeight(.semibold)
                                }
                                Spacer()
                            }
                        }
                        .disabled(action?.isWorking == true || action?.isDone == true || !canApprove)

                        Button(role: .destructive) {
                            Task {
                                await account.decline(latest)
                            }
                        } label: {
                            HStack {
                                Spacer()
                                Text(action == .declined ? "Declined" : "Decline")
                                Spacer()
                            }
                        }
                        .disabled(action?.isWorking == true || action?.isDone == true || expired)
                    } footer: {
                        Text("Approving decrypts the request on this device, runs the operation, and encrypts the result for the requester.")
                    }
                }
                .formStyle(.grouped)
                .onChange(of: action) { _, newValue in
                    if newValue?.isDone == true {
                        Task {
                            try? await Task.sleep(for: .milliseconds(600))
                            dismiss()
                        }
                    }
                }
            }
            .navigationTitle("Request")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        dismiss()
                    }
                }
            }
            // The requester canceled the request, or it expired, so there's nothing left to approve or decline
            .onChange(of: isListed) { _, listed in
                if !listed {
                    dismiss()
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 440, minHeight: 560)
        #endif
    }

    /// The latest listed version of the request
    private var current: ListedRequest {
        account.requests.first { $0.id == request.id } ?? request
    }

    /// False once the request left the list
    private var isListed: Bool {
        account.requests.contains { $0.id == request.id }
    }
}
