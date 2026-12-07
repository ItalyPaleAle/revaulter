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
                            Label("No pending requests", systemImage: "tray")
                        } description: {
                            Text("Requests show up here as soon as a CLI or script sends one.")
                        }
                        .padding(.top, 48)
                    } else {
                        if pending.count > 1 {
                            BulkActionsBar(count: pending.count, canApproveAll: account.canApproveAll(at: context.date)) {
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
                .lineLimit(1)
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
    let count: Int
    /// False until every request shows its verification code, as in the web app
    let canApproveAll: Bool
    let onApproveAll: () -> Void
    let onDeclineAll: () -> Void

    var body: some View {
        HStack {
            Text("\(count) pending requests")
                .font(.footnote.weight(.medium))
                .foregroundStyle(.secondary)
            Spacer()
            Button("Decline all", role: .destructive, action: onDeclineAll)
                .buttonStyle(.bordered)
            Button("Approve all", action: onApproveAll)
                .buttonStyle(.borderedProminent)
                .disabled(!canApproveAll)
        }
        .controlSize(.small)
    }
}

/// A request card with the operation's color, the key label, the requester, the note, and the expiry bar
struct RequestCard: View {
    let account: AccountModel
    let request: ListedRequest
    let now: Date
    let onOpen: () -> Void

    @Environment(AppModel.self) private var model

    var body: some View {
        let summary = request.summary
        let style = OperationStyle(summary.operation)
        let action = account.actionStates[request.id]

        VStack(alignment: .leading, spacing: 12) {
            Button(action: onOpen) {
                HStack(alignment: .top, spacing: 12) {
                    OperationBadge(operation: summary.operation)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text(style.label.uppercased())
                                .font(.caption.weight(.semibold))
                                .tracking(0.6)
                                .foregroundStyle(style.color)
                            Text(summary.keyLabel)
                                .font(.system(.body, design: .monospaced).weight(.medium))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        Text(requesterLine(summary))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                        HStack {
                            Text(summary.createdAt.relative(to: now))
                            Spacer()
                            Text(expiryLabel(summary))
                                .foregroundStyle(isExpiringSoon(summary) ? .red : .secondary)
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("Shows the request's details"))

            ExpiryBar(summary: summary, now: now)

            HStack(spacing: 8) {
                VerificationCodeChip(state: account.openStates[request.id])
                Spacer(minLength: 0)
                actionArea(action)
            }

            if case .failed(let error) = action {
                ErrorMessage(error: error)
            } else if case .failed(let error) = account.openStates[request.id] {
                ErrorMessage(error: error)
            }
        }
        .padding(14)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(.separator.opacity(0.6))
        }
        .opacity(action?.isDone == true ? 0.6 : 1)
        .animation(.default, value: action)
    }

    @ViewBuilder
    private func actionArea(_ action: ActionState?) -> some View {
        switch action {
        case .approved:
            Label("Approved", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
                .font(.subheadline.weight(.medium))
        case .declined:
            Label("Declined", systemImage: "xmark.circle.fill")
                .foregroundStyle(.red)
                .font(.subheadline.weight(.medium))
        default:
            let working = action?.isWorking == true
            Button("Decline", role: .destructive) {
                Task {
                    await account.decline(request)
                }
            }
            .buttonStyle(.bordered)
            .disabled(working)

            if account.canRetryOpen(request) {
                // Opening the request failed for a reason that may go away, so load it again rather than approve without its code
                Button("Retry") {
                    account.retryOpen(request)
                }
                .buttonStyle(.borderedProminent)
                .disabled(working)
            } else {
                Button {
                    Task {
                        await account.approve(request)
                    }
                } label: {
                    if action == .approving {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text(isFailed(action) ? "Retry" : "Approve")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(working || !canApprove)
            }
        }
    }

    /// Requests can be approved only once their verification code shows, and before they expire, as in the web app
    private var canApprove: Bool {
        account.canApprove(request, at: now)
    }

    private func isFailed(_ action: ActionState?) -> Bool {
        if case .failed = action {
            return true
        }
        return false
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
    let summary: RequestSummary
    let now: Date

    var body: some View {
        let total = max(1, summary.expiresAt.timeIntervalSince(summary.createdAt))
        let remaining = max(0, summary.expiresAt.timeIntervalSince(now))
        let fraction = min(1, remaining / total)
        let color: Color = remaining < 120 ? .red : .accentColor

        GeometryReader { proxy in
            ZStack(alignment: .leading) {
                Capsule().fill(.quaternary)
                Capsule().fill(color).frame(width: proxy.size.width * fraction)
            }
        }
        .frame(height: 4)
        .animation(.linear(duration: 1), value: fraction)
        .accessibilityElement()
        .accessibilityLabel(Text("Time left"))
        .accessibilityValue(Text(summary.expiresAt.relative(to: now)))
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
                    .padding(.horizontal, large ? 20 : 10)
                    .padding(.vertical, large ? 12 : 4)
                    .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
            .buttonStyle(.plain)
            .accessibilityLabel(Text("Verification code \(opened.codeText)"))
            .accessibilityHint(Text(model.settings.verificationCodeAsEmoji ? "Shows the code as text" : "Shows the code as emoji"))
        case .ready:
            Label("No verification code", systemImage: "exclamationmark.triangle.fill")
                .font(.caption.weight(.medium))
                .foregroundStyle(.orange)
                .help(Text("You can't check where this request came from. Older versions of revaulter-cli don't send a code."))
        case .loading:
            ProgressView()
                .controlSize(.small)
        case .failed, nil:
            EmptyView()
        }
    }
}
