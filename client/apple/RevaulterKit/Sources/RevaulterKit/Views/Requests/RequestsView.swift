import SwiftUI

/// Pending requests, updated live from the server's stream
struct RequestsView: View {
    let account: AccountModel

    @Environment(AppModel.self) private var model
    @State private var selected: ListedRequest?
    @State private var confirmDeclineAll = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let pending = account.requests.filter { request in
                request.summary.expiresAt > context.date || account.actionStates[request.id]?.isDone == true
            }
            let pendingCount = pending.filter { account.actionStates[$0.id]?.isDone != true }.count
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    StreamStatusLine(account: account)

                    if account.wrapperStale {
                        StaleWrapperBanner()
                    }

                    if let bulkError = account.bulkActionError {
                        ErrorMessage(error: bulkError)
                    }

                    if pending.isEmpty {
                        ContentUnavailableView {
                            if account.streamStatus == .live {
                                Label("No pending requests", systemImage: "tray")
                            } else {
                                Label("Waiting for connection", systemImage: "network")
                            }
                        } description: {
                            if account.streamStatus == .live {
                                Text("Requests show up here as soon as a CLI or script sends one.")
                            } else {
                                Text("New requests will appear when the app connects to the server.")
                            }
                        }
                        .padding(.top, 48)
                    } else {
                        if pendingCount > 1 {
                            BulkActionsBar(canApproveAll: account.canApproveAll(at: context.date)) {
                                Task {
                                    await account.approveAll()
                                }
                            } onDeclineAll: {
                                confirmDeclineAll = true
                            }
                        }

                        ForEach(pending) { request in
                            RequestCard(account: account, request: request, now: context.date) {
                                selected = request
                            }
                        }
                    }
                }
                .padding()
                .frame(maxWidth: 820)
                .frame(maxWidth: .infinity)
            }
        }
        #if os(iOS)
        .background(Color(uiColor: .systemGroupedBackground))
        #endif
        .navigationTitle("Requests")
        .accountChrome(account)
        .refreshable {
            account.stopStream()
            account.startStream()
        }
        .sheet(item: $selected) { request in
            ApprovalSheet(account: account, request: request)
        }
        .onChange(of: model.sheetDismissGeneration) { _, _ in
            selected = nil
        }
        .confirmationDialog("Decline all requests?", isPresented: $confirmDeclineAll, titleVisibility: .visible) {
            Button("Decline all", role: .destructive) {
                Task {
                    await account.declineAll()
                }
            }
        } message: {
            Text("The requesters will be told that you declined.")
        }
    }
}

/// "Live · vault.example.com", or the stream's connection state
private struct StreamStatusLine: View {
    let account: AccountModel

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
            Text(label)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .accessibilityElement(children: .combine)
    }

    private var label: String {
        switch account.streamStatus {
        case .live:
            String(localized: "Live · \(account.key.host)")
        case .connecting:
            String(localized: "Connecting to \(account.key.host)…")
        case .reconnecting(let reason):
            String(localized: "Reconnecting · \(reason)")
        case .offline:
            String(localized: "Offline · \(account.key.host)")
        }
    }

    private var color: Color {
        switch account.streamStatus {
        case .live: .green
        case .connecting, .reconnecting: .orange
        case .offline: .secondary
        }
    }
}

private struct BulkActionsBar: View {
    let canApproveAll: Bool
    let onApproveAll: () -> Void
    let onDeclineAll: () -> Void

    var body: some View {
        AdaptiveActions {
            Button(role: .destructive, action: onDeclineAll) {
                Text("Decline all")
                    .frame(maxWidth: .infinity)
            }
            Button(action: onApproveAll) {
                Text("Approve all")
                    .frame(maxWidth: .infinity)
            }
            .disabled(!canApproveAll)
        }
        .buttonStyle(.bordered)
        .font(.subheadline.weight(.semibold))
    }
}

/// Let long key names use the full line before wrapping
struct RequestHeading: View {
    let summary: RequestSummary
    var isDetail = false

    var body: some View {
        let style = OperationStyle(summary.operation)
        let operation = Text(style.label.uppercased())
            .font(.caption.weight(.bold))
            .tracking(0.6)
            .foregroundStyle(style.color)
        let key = Text(summary.keyLabel)
            .font(.system(isDetail ? .title3 : .body, design: .monospaced).weight(.medium))
            .foregroundStyle(.primary)

        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                operation
                key
            }
            VStack(alignment: .leading, spacing: 3) {
                operation
                key.fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// A request card with the operation's color, the key label, the requester, the note, and the expiry bar
struct RequestCard: View {
    let account: AccountModel
    let request: ListedRequest
    let now: Date
    let onOpen: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let summary = request.summary
        let action = account.actionStates[request.id]

        VStack(alignment: .leading, spacing: 12) {
            Button(action: onOpen) {
                HStack(alignment: .top, spacing: 12) {
                    OperationBadge(operation: summary.operation)
                    VStack(alignment: .leading, spacing: 5) {
                        RequestHeading(summary: summary)
                        Text(requesterLine(summary))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                        let age = Text(summary.createdAt.relative(to: now))
                        let expiry = Text(expiryLabel(summary))
                            .foregroundStyle(isExpiringSoon(summary) ? Color.criticalText : .secondary)
                        AdaptiveRow(leading: age, trailing: expiry)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                        ExpiryBar(summary: summary, now: now)
                            .accessibilityHidden(true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("Shows the request's details"))

            if case .failed(let error) = action {
                ErrorMessage(error: error)
            } else if case .failed(let error) = account.openStates[request.id] {
                ErrorMessage(error: error)
            }

            switch action {
            case .approved:
                Label("Approved", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(Color.emerald)
            case .declined:
                Label("Declined", systemImage: "xmark.circle.fill")
                    .foregroundStyle(Color.criticalText)
            default:
                let code = VerificationCodeChip(state: account.openStates[request.id])
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) {
                        code
                        actionButtons
                    }
                    VStack(spacing: 8) {
                        code
                        AdaptiveActions { actionButtons }
                    }
                }
                #if os(iOS)
                .controlSize(.large)
                #endif
                .disabled(action?.isWorking == true)
            }
        }
        .padding(16)
        #if os(iOS)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
        #else
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 16))
        #endif
        .animation(reduceMotion ? nil : .default, value: action)
    }

    @ViewBuilder
    private var actionButtons: some View {
        let action = account.actionStates[request.id]
        Button(role: .destructive) {
            Task {
                await account.decline(request)
            }
        } label: {
            Text(action == .declining ? "Declining…" : "Decline")
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .accessibilityLabel(Text("Decline request for \(request.summary.keyLabel)"))

        if account.canRetryOpen(request) {
            Button {
                account.retryOpen(request)
            } label: {
                Text("Load again")
                    .frame(maxWidth: .infinity)
            }
            .primaryActionStyle()
        } else {
            Button {
                Task {
                    await account.approve(request)
                }
            } label: {
                Text(action == .approving ? "Approving…" : "Approve")
                    .frame(maxWidth: .infinity)
            }
            .primaryActionStyle()
            .accessibilityLabel(Text("Approve request for \(request.summary.keyLabel)"))
            .disabled(!account.canApprove(request, at: now))
        }
    }

    private func requesterLine(_ summary: RequestSummary) -> String {
        var parts: [String] = []
        if let requestor = summary.requestor, !requestor.isEmpty {
            parts.append(String(localized: "from \(requestor)"))
        }
        if let note = summary.note, !note.isEmpty {
            parts.append(note)
        }
        return parts.isEmpty ? String(localized: "No note") : parts.joined(separator: " · ")
    }

    private func expiryLabel(_ summary: RequestSummary) -> String {
        let remaining = summary.expiresAt.timeIntervalSince(now)
        guard remaining > 0 else {
            return String(localized: "Expired")
        }
        return String(localized: "Expires \(summary.expiresAt.relative(to: now))")
    }

    private func isExpiringSoon(_ summary: RequestSummary) -> Bool {
        summary.expiresAt.timeIntervalSince(now) < 120
    }
}

/// The share of the request's lifetime that's left, red under two minutes
struct ExpiryBar: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let summary: RequestSummary
    let now: Date

    var body: some View {
        let total = max(1, summary.expiresAt.timeIntervalSince(summary.createdAt))
        let remaining = max(0, summary.expiresAt.timeIntervalSince(now))
        let fraction = min(1, remaining / total)
        let color: Color = remaining < 120 ? .red : .secondary

        GeometryReader { proxy in
            ZStack(alignment: .leading) {
                Capsule().fill(.quaternary)
                Capsule().fill(color).frame(width: proxy.size.width * fraction)
            }
        }
        .frame(height: 3)
        .animation(reduceMotion ? nil : .linear(duration: 1), value: fraction)
    }
}

/// The verification code the requester shows, as three emoji or six characters; tapping switches the format
struct VerificationCodeChip: View {
    let state: OpenState?
    var large = false

    @Environment(AppModel.self) private var model

    var body: some View {
        switch state {
        case .ready(let opened) where opened.hasVerificationCode:
            Button {
                model.settings.verificationCodeAsEmoji.toggle()
            } label: {
                Text(model.settings.verificationCodeAsEmoji ? opened.codeEmoji : opened.codeText)
                    .font(model.settings.verificationCodeAsEmoji ? (large ? .largeTitle : .title3) : .system(large ? .title : .body, design: .monospaced).weight(.semibold))
                    .tracking(model.settings.verificationCodeAsEmoji ? 2 : 3)
                    .lineLimit(1)
                    .minimumScaleFactor(0.4)
                    .padding(.horizontal, large ? 16 : 8)
                    .padding(.vertical, large ? 12 : 4)
                    .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .frame(minHeight: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Verification code"))
            .accessibilityValue(model.settings.verificationCodeAsEmoji ? Text(opened.codeEmoji) : Text(opened.codeText).speechSpellsOutCharacters())
            .accessibilityHint(Text(model.settings.verificationCodeAsEmoji ? "Shows the code as text" : "Shows the code as emoji"))
        case .ready:
            Label("No verification code", systemImage: "exclamationmark.triangle.fill")
                .font(.caption.weight(.medium))
                .foregroundStyle(.primary)
                .help(Text("You can't check where this request came from. Older versions of revaulter-cli don't send a code."))
        case .loading:
            ProgressView()
                .controlSize(.small)
                .accessibilityLabel(Text("Loading verification code"))
        case .failed, nil:
            EmptyView()
        }
    }
}
