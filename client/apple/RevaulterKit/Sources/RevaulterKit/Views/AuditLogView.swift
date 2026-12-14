import SwiftUI

/// The account's audit log, newest first
struct AuditLogView: View {
    let account: AccountModel

    @State private var events: [AuditEvent] = []
    @State private var nextCursor = ""
    @State private var isLoading = false
    @State private var error: RevaulterError?

    var body: some View {
        List {
            if let error {
                ErrorMessage(error: error)
            }

            ForEach(events) { event in
                AuditEventRow(event: event, ownCredentialID: account.credentialID)
            }

            if !nextCursor.isEmpty {
                Button {
                    Task {
                        await load(reset: false)
                    }
                } label: {
                    HStack {
                        Spacer()
                        if isLoading {
                            ProgressView()
                        } else {
                            Text("Load more")
                        }
                        Spacer()
                    }
                }
                .disabled(isLoading)
            }
        }
        .overlay {
            if events.isEmpty && !isLoading && error == nil {
                ContentUnavailableView("No events yet", systemImage: "list.bullet.rectangle")
            } else if events.isEmpty && isLoading {
                ProgressView()
            }
        }
        .navigationTitle("Audit log")
        .accountChrome(account)
        .task {
            await load(reset: true)
        }
        .refreshable {
            await load(reset: true)
        }
    }

    private func load(reset: Bool) async {
        isLoading = true
        defer {
            isLoading = false
        }
        do throws(RevaulterError) {
            let page = try await account.auditEvents(cursor: reset ? "" : nextCursor)
            let loaded = page.events ?? []
            events = reset ? loaded : events + loaded
            nextCursor = page.nextCursor ?? ""
            error = nil
        } catch {
            if !error.isCancellation {
                self.error = error
            }
        }
    }
}

private struct AuditEventRow: View {
    let event: AuditEvent
    let ownCredentialID: String

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(color)
                .frame(width: 22)
                .accessibilityLabel(Text(event.outcome))
            VStack(alignment: .leading, spacing: 4) {
                let title = Text(Self.label(for: event.eventType))
                    .font(.body.weight(.medium))
                let time = Text(event.date, format: .relative(presentation: .named))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .help(Text(event.date.formatted(date: .abbreviated, time: .standard)))
                AdaptiveRow(leading: title, trailing: time)
                if !details.isEmpty {
                    Text(details)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }

    private var icon: String {
        switch event.outcome {
        case "success": "checkmark.circle.fill"
        case "denied": "hand.raised.fill"
        default: "xmark.octagon.fill"
        }
    }

    private var color: Color {
        switch event.outcome {
        case "success": .green
        case "denied": .orange
        default: .red
        }
    }

    private var details: String {
        var parts: [String] = []
        if let method = event.authMethod {
            parts.append(Self.authMethodLabel(method))
        }
        if let ip = event.clientIp, !ip.isEmpty {
            parts.append(ip)
        }
        if let credential = event.credentialId, !credential.isEmpty {
            parts.append(credential == ownCredentialID ? String(localized: "this device") : String(localized: "credential \(shortID(credential))"))
        }
        if let key = event.signingKeyId, !key.isEmpty {
            parts.append(String(localized: "key \(shortID(key))"))
        }
        if let state = event.requestState, !state.isEmpty {
            parts.append(String(localized: "request \(shortID(state))"))
        }
        return parts.joined(separator: " · ")
    }

    /// Turns "auth.device_login_finish" into "Auth › device login finish", like the web app
    static func label(for eventType: String) -> String {
        let text = eventType.replacingOccurrences(of: "_", with: " ").replacingOccurrences(of: ".", with: " › ")
        return text.prefix(1).uppercased() + text.dropFirst()
    }

    static func authMethodLabel(_ method: String) -> String {
        switch method {
        case "request_key": String(localized: "Request key")
        case "request_oidc": String(localized: "OIDC token")
        case "system": String(localized: "System")
        case "none": String(localized: "None")
        default: String(localized: "Session")
        }
    }
}
