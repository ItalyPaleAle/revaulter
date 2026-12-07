import Foundation
import LocalAuthentication
import Observation
internal import Revaulter

/// A request opened and decrypted by the Go core, ready to approve
/// It holds the decrypted payload, so the account drops it when it locks
public struct OpenedRequest: Sendable {
    let pending: MobilePendingRequest
    public let codeEmoji: String
    public let codeText: String
    public let signingKeyID: String

    /// False for requests from older CLIs that don't send a verification code
    public var hasVerificationCode: Bool {
        !codeText.isEmpty
    }
}

/// Loading state of a request's decrypted details
public enum OpenState: Sendable {
    case loading
    case ready(OpenedRequest)
    case failed(RevaulterError)
}

/// State of an approval or a decline
public enum ActionState: Sendable, Equatable {
    case approving
    case declining
    case approved
    case declined
    case failed(RevaulterError)

    public var isWorking: Bool {
        self == .approving || self == .declining
    }

    public var isDone: Bool {
        self == .approved || self == .declined
    }
}

/// State of the live request stream
public enum StreamStatus: Sendable, Equatable {
    case offline
    case connecting
    case live
    case reconnecting(String)
}

public enum PasswordRequirement: Sendable {
    case unknown
    case required
    case notRequired

    init(goValue: String) {
        switch goValue {
        case MobilePasswordRequirementRequired: self = .required
        case MobilePasswordRequirementNotRequired: self = .notRequired
        default: self = .unknown
        }
    }
}

/// One paired account: its lock state, live requests, and the calls the screens make
@MainActor
@Observable
public final class AccountModel: Identifiable {
    private static let maxBatchConcurrency = 4

    public nonisolated let key: AccountKey
    public nonisolated var id: AccountKey { key }

    let account: MobileAccount
    let services: AppServices
    let settings: AppSettings

    public private(set) var displayName: String
    public private(set) var deviceName: String
    public private(set) var credentialID: String
    public private(set) var isUnlocked = false
    public private(set) var hasSession = false
    public private(set) var wrapperStale = false
    public private(set) var passwordRequirement: PasswordRequirement
    public private(set) var requests: [ListedRequest] = []
    public private(set) var openStates: [String: OpenState] = [:]
    public private(set) var actionStates: [String: ActionState] = [:]
    public private(set) var bulkActionError: RevaulterError?
    public private(set) var streamStatus: StreamStatus = .offline
    /// Account settings from the server, refreshed when settings screens open
    public private(set) var info: SessionInfo?
    /// Set when switching to this account, so the lock screen asks for Face ID right away
    public var wantsUnlockPrompt = false

    @ObservationIgnored private var streamTask: Task<Void, Never>?
    // Incremented whenever a stream starts or stops, so a stopped stream's late events are dropped
    @ObservationIgnored private var streamGeneration = 0
    @ObservationIgnored private var expiryTask: Task<Void, Never>?
    @ObservationIgnored private var pendingStreamUpdates: [String]?
    @ObservationIgnored private var openTasks: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var openQueue: [ListedRequest] = []
    @ObservationIgnored private var activeOpenCount = 0
    @ObservationIgnored private var unlockGeneration = 0
    @ObservationIgnored private var isUnlockInFlight = false
    @ObservationIgnored private var unlockCanceler: MobileCanceler?

    init(account: MobileAccount, services: AppServices, settings: AppSettings) {
        self.account = account
        self.services = services
        self.settings = settings
        self.key = AccountKey(server: account.server(), userID: account.userID())
        self.displayName = account.displayName()
        self.deviceName = account.deviceName()
        self.credentialID = account.credentialID()
        self.passwordRequirement = PasswordRequirement(goValue: account.cachedPasswordRequirement())
        self.hasSession = account.hasSession()
    }

    /// The display name, or the server's host before the first sign-in
    public var title: String {
        displayName.isEmpty ? key.host : displayName
    }

    public var initial: String {
        String(title.first.map { String($0) } ?? "?").uppercased()
    }

    public var pendingRequests: [ListedRequest] {
        let now = Int64(Date().timeIntervalSince1970)
        return requests.filter { $0.summary.isPending && $0.summary.expiry > now }
    }

    /// Pending requests, known only while a session is open
    public var pendingCount: Int? {
        hasSession ? pendingRequests.count : nil
    }

    // MARK: - Lock state

    /// Unlocks the account with one Face ID or Touch ID prompt, signing in first if needed
    public func unlock(password: String) async throws(RevaulterError) {
        guard !isUnlockInFlight else {
            throw RevaulterError(code: .canceled, detail: "")
        }
        isUnlockInFlight = true
        let canceler = MobileCanceler()
        unlockCanceler = canceler
        defer {
            isUnlockInFlight = false
            if unlockCanceler === canceler {
                unlockCanceler = nil
            }
        }

        // Captured before the prompt, so a lock while it's on screen also cancels this unlock
        let generation = unlockGeneration
        try await services.authenticator.authenticateIfNeeded(reason: String(localized: "Unlock \(title)"))
        guard generation == unlockGeneration else {
            throw RevaulterError(code: .locked, detail: "")
        }

        let account = self.account
        let result: MobileUnlockResult
        do {
            result = try await Go.run(canceler: canceler) { canceler in
                try account.unlock(password, canceler: canceler)
            }
        } catch {
            refreshFromCore()
            throw error
        }

        // A lock that happened while unlocking wins
        guard generation == unlockGeneration else {
            account.lock()
            throw RevaulterError(code: .locked, detail: "")
        }

        isUnlocked = true
        wrapperStale = result.stale
        refreshFromCore()
        startStream()
        openAllRequests()
    }

    /// Drops the account's keys and decrypted requests while keeping the session
    public func lock() {
        unlockGeneration += 1
        unlockCanceler?.cancel()
        unlockCanceler = nil
        isUnlocked = false
        for task in openTasks.values {
            task.cancel()
        }
        openTasks.removeAll()
        openQueue.removeAll()
        activeOpenCount = 0
        openStates.removeAll()
        actionStates.removeAll()
        bulkActionError = nil
        account.lock()
    }

    /// Signs out, keeping this device's keys so signing back in only needs Face ID or Touch ID
    public func signOut() async {
        lock()
        stopStream()
        let account = self.account
        _ = try? await Go.run { canceler in
            account.signOut(canceler)
        }
        expiryTask?.cancel()
        expiryTask = nil
        requests.removeAll()
        refreshFromCore()
    }

    /// Deletes this device's credential from the server, then its keys and stored state
    public func removeFromDevice() async throws(RevaulterError) {
        try await services.authenticator.authenticateIfNeeded(reason: String(localized: "Remove \(title) from this device"))
        let hadStream = streamTask != nil
        stopStream()
        let account = self.account
        do {
            try await Go.run { canceler in
                try account.remove(canceler)
            }
        } catch {
            refreshFromCore()
            if hadStream, hasSession {
                startStream()
            }
            throw error
        }
        lock()
    }

    /// Deletes this device's keys and stored state without contacting the server
    public func removeLocally() async throws(RevaulterError) {
        let hadStream = streamTask != nil
        stopStream()
        lock()
        let account = self.account
        do {
            try await Go.run { _ in
                try account.removeLocal()
            }
        } catch {
            refreshFromCore()
            if hadStream, hasSession {
                startStream()
            }
            throw error
        }
    }

    func refreshFromCore() {
        hasSession = account.hasSession()
        wrapperStale = account.wrapperStale()
        let name = account.displayName()
        if !name.isEmpty {
            displayName = name
        }
        deviceName = account.deviceName()
        let requirement = PasswordRequirement(goValue: account.passwordRequirement())
        if requirement != .unknown {
            passwordRequirement = requirement
        } else {
            passwordRequirement = PasswordRequirement(goValue: account.cachedPasswordRequirement())
        }
        if !hasSession {
            streamStatus = .offline
        }
    }

    // MARK: - Request stream

    /// Keeps a live request stream open while the account has a session
    func startStream() {
        guard streamTask == nil, account.hasSession() else {
            return
        }

        // Events from a stream that was stopped, or replaced by a newer one, are dropped
        streamGeneration += 1
        let generation = streamGeneration
        let account = self.account
        let handler = RequestStreamHandler { [weak self] json in
            Task { @MainActor in
                guard let self, self.streamGeneration == generation else {
                    return
                }
                self.receiveStreamEvent(json)
            }
        }
        streamTask = Task { [weak self] in
            var delay: Duration = .seconds(1)
            while !Task.isCancelled {
                self?.streamStatus = .connecting
                self?.pendingStreamUpdates = []
                do throws(RevaulterError) {
                    // Subscribe to the stream while fetching the initial list so no update in between is missed
                    let watchCanceler = MobileCanceler()
                    let watchTask = Task {
                        try await Go.run(canceler: watchCanceler) { canceler in
                            try account.watchRequests(handler, canceler: canceler)
                        }
                    }

                    do throws(RevaulterError) {
                        let listJSON = try await Go.run { canceler in
                            try Go.string { error in account.listRequestsJSON(canceler, error: error) }
                        }
                        if let self, self.streamGeneration == generation {
                            self.finishInitialSync(listJSON: listJSON)
                        }
                    } catch {
                        watchCanceler.cancel()
                        watchTask.cancel()
                        throw error
                    }

                    // watchTask is unstructured, so cancelling this task doesn't reach it: stop its Go call explicitly, or the connection stays open
                    do {
                        try await withTaskCancellationHandler {
                            try await watchTask.value
                        } onCancel: {
                            watchCanceler.cancel()
                            watchTask.cancel()
                        }
                    } catch {
                        throw RevaulterError(error)
                    }
                    // The server ended the stream, or it went idle: reconnect right away
                    delay = .seconds(1)
                } catch {
                    self?.pendingStreamUpdates = nil
                    // Only stopStream ends the loop; a connection the system dropped is retried
                    if Task.isCancelled {
                        return
                    }
                    if error.code == .signedOut || error.code == .unauthorized {
                        self?.sessionEnded()
                        return
                    }
                    self?.streamStatus = .reconnecting(error.isCancellation ? String(localized: "connection closed") : error.message)
                }

                try? await Task.sleep(for: delay)
                delay = min(delay * 2, .seconds(30))
            }
        }
    }

    func stopStream() {
        streamGeneration += 1
        streamTask?.cancel()
        streamTask = nil
        pendingStreamUpdates = nil
        expiryTask?.cancel()
        expiryTask = nil
        if streamStatus != .offline {
            streamStatus = .offline
        }
    }

    private func sessionEnded() {
        streamTask = nil
        pendingStreamUpdates = nil
        expiryTask?.cancel()
        expiryTask = nil
        refreshFromCore()
        streamStatus = .offline
    }

    private func receiveStreamEvent(_ json: String) {
        if pendingStreamUpdates != nil {
            pendingStreamUpdates?.append(json)
            return
        }
        applyStreamUpdate(json)
    }

    private func finishInitialSync(listJSON: String) {
        let buffered = pendingStreamUpdates ?? []
        pendingStreamUpdates = nil
        replaceRequests(listJSON: listJSON)
        for json in buffered {
            applyStreamUpdate(json)
        }
        streamStatus = .live
    }

    func replaceRequests(listJSON: String) {
        guard let summaries = try? JSONCoding.decode([RequestSummary].self, from: listJSON) else {
            return
        }
        // Keep the stream's exact JSON for requests that didn't change
        let existing = Dictionary(requests.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var listed: [ListedRequest] = []
        var changed: [String] = []
        for summary in summaries where summary.isPending {
            if let old = existing[summary.id], old.summary == summary {
                listed.append(old)
            } else if let request = try? ListedRequest(summary: summary) {
                listed.append(request)
                if existing[summary.id] != nil {
                    changed.append(summary.id)
                }
            }
        }
        requests = listed.sorted { $0.summary.date > $1.summary.date }
        dropStaleState()
        for id in changed {
            summaryChanged(id)
        }
        scheduleExpirySweep()
        openAllRequests()
    }

    func applyStreamUpdate(_ json: String) {
        guard let update = try? ListedRequest(json: json) else {
            return
        }
        if update.summary.isPending {
            let previous = requests.first { $0.id == update.id }
            requests.removeAll { $0.id == update.id }
            requests.append(update)
            requests.sort { $0.summary.date > $1.summary.date }
            if let previous, previous.summary != update.summary {
                summaryChanged(update.id)
            }
            scheduleExpirySweep()
            open(update)
        } else if actionStates[update.id]?.isDone == true {
            // Keep the card until finish() clears it after showing the confirmation
        } else {
            requests.removeAll { $0.id == update.id }
            openStates[update.id] = nil
            actionStates[update.id] = nil
            scheduleExpirySweep()
        }
    }

    /// Drops what was opened for a request whose summary changed, so its code is shown and approved only for the current version
    /// An open still in flight checks the summary when it finishes instead, and an approval in progress is left to the Go core, which rejects a mismatch
    private func summaryChanged(_ id: String) {
        guard actionStates[id]?.isWorking != true else {
            return
        }
        switch openStates[id] {
        case .ready, .failed:
            openStates[id] = nil
        case .loading, nil:
            break
        }
    }

    private func dropStaleState() {
        let ids = Set(requests.map(\.id))
        for id in openStates.keys where !ids.contains(id) {
            openStates[id] = nil
            openTasks[id]?.cancel()
            openTasks[id] = nil
        }
        openQueue.removeAll { !ids.contains($0.id) }
    }

    /// Removes expired requests on their deadline so badges update even when the stream is quiet
    private func scheduleExpirySweep() {
        expiryTask?.cancel()
        expiryTask = nil
        let now = Date()
        let active = requests.filter { actionStates[$0.id]?.isDone != true }
        guard let nextExpiry = active.map(\.summary.expiresAt).min() else {
            return
        }
        let wait = max(0, nextExpiry.timeIntervalSince(now)) + 0.05
        expiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(wait))
            guard !Task.isCancelled, let self else {
                return
            }
            self.pruneExpiredRequests()
        }
    }

    private func pruneExpiredRequests() {
        let now = Date()
        let before = requests.count
        requests.removeAll { request in
            request.summary.expiresAt <= now && actionStates[request.id]?.isDone != true
        }
        if requests.count != before {
            dropStaleState()
        }
        scheduleExpirySweep()
    }

    // MARK: - Approving

    /// Failures that opening the request again won't fix
    private static let permanentOpenFailures: Set<RevaulterError.Code> = [.requestUndecryptable, .invalidVerificationCode, .requestMismatch]

    /// True only once the request was decrypted and its verification code can be shown, and before it expires
    /// Approving earlier would skip the code the user must compare, as the web app also requires
    public func canApprove(_ request: ListedRequest, at now: Date = Date()) -> Bool {
        guard request.summary.expiresAt > now, case .ready = openStates[request.id] else {
            return false
        }
        return true
    }

    /// True when every pending request finished opening and at least one can be approved
    public func canApproveAll(at now: Date = Date()) -> Bool {
        let pending = pendingRequests.filter { actionStates[$0.id]?.isDone != true }
        for request in pending {
            switch openStates[request.id] {
            case .loading, nil:
                return false
            case .ready, .failed:
                continue
            }
        }
        return pending.contains { actionStates[$0.id]?.isWorking != true && canApprove($0, at: now) }
    }

    /// True when opening the request failed for a reason that may go away, such as a timeout
    public func canRetryOpen(_ request: ListedRequest) -> Bool {
        guard case .failed(let error) = openStates[request.id] else {
            return false
        }
        return !Self.permanentOpenFailures.contains(error.code)
    }

    /// Fetches and decrypts a request again after a failure that may go away
    public func retryOpen(_ request: ListedRequest) {
        guard canRetryOpen(request) else {
            return
        }
        openStates[request.id] = nil
        open(request)
    }

    private func openAllRequests() {
        for request in requests {
            open(request)
        }
    }

    /// Queues fetching and decrypting a request in the background, bounded so large queues don't flood threads
    private func open(_ request: ListedRequest) {
        guard isUnlocked, openStates[request.id] == nil else {
            return
        }
        openStates[request.id] = .loading
        openQueue.append(request)
        pumpOpenQueue()
    }

    private func pumpOpenQueue() {
        while isUnlocked, activeOpenCount < Self.maxBatchConcurrency, !openQueue.isEmpty {
            let request = openQueue.removeFirst()
            guard case .loading = openStates[request.id], openTasks[request.id] == nil else {
                continue
            }
            activeOpenCount += 1
            let account = self.account
            let generation = unlockGeneration
            openTasks[request.id] = Task { [weak self] in
                let state: OpenState
                do throws(RevaulterError) {
                    let pending = try await Go.run { canceler in
                        try account.openRequest(request.json, canceler: canceler)
                    }
                    state = .ready(OpenedRequest(
                        pending: pending,
                        codeEmoji: pending.verificationCodeEmoji(),
                        codeText: pending.verificationCodeText(),
                        signingKeyID: pending.signingKeyID()
                    ))
                } catch {
                    if error.isCancellation {
                        if let self, generation == self.unlockGeneration {
                            self.activeOpenCount = max(0, self.activeOpenCount - 1)
                            self.openTasks[request.id] = nil
                            self.pumpOpenQueue()
                        }
                        return
                    }
                    state = .failed(error)
                }
                guard let self, generation == self.unlockGeneration else {
                    return
                }
                self.activeOpenCount = max(0, self.activeOpenCount - 1)
                self.openStates[request.id] = state
                self.openTasks[request.id] = nil
                // The request changed while it opened, so open its current version instead
                if let current = self.requests.first(where: { $0.id == request.id }), current.summary != request.summary {
                    self.summaryChanged(request.id)
                    self.open(current)
                }
                self.pumpOpenQueue()
            }
        }
    }

    /// Returns the opened request, waiting for it or retrying a failed load
    func opened(_ request: ListedRequest) async throws(RevaulterError) -> OpenedRequest {
        if case .failed = openStates[request.id] {
            openStates[request.id] = nil
        }
        open(request)
        while true {
            switch openStates[request.id] {
            case .ready(let opened):
                return opened
            case .failed(let error):
                throw error
            case .loading:
                if let task = openTasks[request.id] {
                    await task.value
                } else {
                    try? await Task.sleep(for: .milliseconds(25))
                }
                if !isUnlocked {
                    throw RevaulterError(code: .locked, detail: "")
                }
            case nil:
                throw RevaulterError(code: .locked, detail: "")
            }
        }
    }

    /// Approves a request: the Go core decrypts the payload, runs the operation, and encrypts the response to the requester
    public func approve(_ request: ListedRequest) async {
        guard actionStates[request.id]?.isWorking != true, canApprove(request) else {
            return
        }
        bulkActionError = nil
        if settings.requiresApprovalConfirmation {
            do throws(RevaulterError) {
                try await ApprovalGate.confirm(reason: String(localized: "Approve the request for \(request.summary.keyLabel)"))
            } catch {
                if !error.isCancellation {
                    actionStates[request.id] = .failed(error)
                }
                return
            }
        }
        // performApprove records its own failures
        try? await performApprove(request)
    }

    private func performApprove(_ request: ListedRequest) async throws(RevaulterError) {
        actionStates[request.id] = .approving
        let opened: OpenedRequest
        do {
            opened = try await self.opened(request)
        } catch {
            settle(request, after: error)
            throw error
        }
        // Approve what's listed now, which the Go core checks against what it decrypted
        let current = requests.first { $0.id == request.id }?.json ?? request.json
        let account = self.account
        do {
            try await Go.run { canceler in
                try account.approve(current, request: opened.pending, canceler: canceler)
            }
        } catch {
            settle(request, after: error)
            throw error
        }
        finish(request, with: .approved)
    }

    /// Ends an approval or decline that failed: a cancellation clears it, so the request can be acted on again without an error, and anything else is shown
    private func settle(_ request: ListedRequest, after error: RevaulterError) {
        // Locking or a stream update may have cleared the state already
        guard actionStates[request.id]?.isWorking == true else {
            return
        }
        actionStates[request.id] = error.isCancellation ? nil : .failed(error)
    }

    public func decline(_ request: ListedRequest) async {
        guard actionStates[request.id]?.isWorking != true else {
            return
        }
        bulkActionError = nil
        actionStates[request.id] = .declining
        let account = self.account
        let state = request.summary.state
        do {
            try await Go.run { canceler in
                try account.decline(state, canceler: canceler)
            }
            finish(request, with: .declined)
        } catch {
            settle(request, after: error)
        }
    }

    /// Approves every pending request, asking for Touch ID once on the Mac if the setting is on
    public func approveAll() async {
        let now = Date()
        let pending = pendingRequests.filter { actionStates[$0.id]?.isWorking != true && actionStates[$0.id]?.isDone != true && canApprove($0, at: now) }
        guard !pending.isEmpty else {
            return
        }
        bulkActionError = nil
        if settings.requiresApprovalConfirmation {
            do throws(RevaulterError) {
                try await ApprovalGate.confirm(reason: String(localized: "Approve \(pending.count) requests"))
            } catch {
                if !error.isCancellation {
                    bulkActionError = error
                }
                return
            }
        }
        // Bound concurrent approvals so large batches don't trip server rate limits
        await runBounded(pending) { request in
            try? await self.performApprove(request)
        }
    }

    public func declineAll() async {
        bulkActionError = nil
        let pending = pendingRequests.filter { actionStates[$0.id]?.isWorking != true && actionStates[$0.id]?.isDone != true }
        await runBounded(pending) { request in
            await self.decline(request)
        }
    }

    private func runBounded(_ items: [ListedRequest], operation: @escaping @MainActor (ListedRequest) async -> Void) async {
        let queue = BatchQueue(items)
        let workers = (0..<min(Self.maxBatchConcurrency, items.count)).map { _ in
            Task {
                while let item = queue.next() {
                    await operation(item)
                }
            }
        }
        for worker in workers {
            await worker.value
        }
    }

    public func clearActionError(_ request: ListedRequest) {
        if case .failed = actionStates[request.id] {
            actionStates[request.id] = nil
        }
    }

    private func finish(_ request: ListedRequest, with state: ActionState) {
        actionStates[request.id] = state
        openStates[request.id] = nil
        Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(1100))
            guard let self else {
                return
            }
            self.requests.removeAll { $0.id == request.id }
            self.actionStates[request.id] = nil
            self.scheduleExpirySweep()
        }
    }

    // MARK: - Settings

    @discardableResult
    public func refreshInfo() async throws(RevaulterError) -> SessionInfo {
        let account = self.account
        let info = try await Go.run { canceler in
            try Go.decode(SessionInfo.self) { error in account.infoJSON(canceler, error: error) }
        }
        self.info = info
        refreshFromCore()
        return info
    }

    public func updateDisplayName(_ name: String) async throws(RevaulterError) {
        let account = self.account
        let stored = try await Go.run { canceler in
            try Go.string { error in account.updateDisplayName(name, canceler: canceler, error: error) }
        }
        displayName = stored
        info?.displayName = stored
    }

    /// Replaces the allowed IPs, and returns them as the server stored them
    @discardableResult
    public func setAllowedIPs(_ ranges: [String]) async throws(RevaulterError) -> [String] {
        try await confirmSensitiveAction(String(localized: "Change the allowed IPs"))
        let account = self.account
        let input = try encode(ranges)
        let stored = try await Go.run { canceler in
            try Go.decode([String].self) { error in account.setAllowedIPsJSON(input, canceler: canceler, error: error) }
        }
        info?.allowedIps = stored
        return stored
    }

    public func regenerateRequestKey() async throws(RevaulterError) {
        try await confirmSensitiveAction(String(localized: "Regenerate the request key"))
        let account = self.account
        let key = try await Go.run { canceler in
            try Go.string { error in account.regenerateRequestKey(canceler, error: error) }
        }
        info?.requestKey = key
    }

    public func setRequestAuthMethods(requestKey: Bool, oidc: Bool) async throws(RevaulterError) {
        try await confirmSensitiveAction(String(localized: "Change how requests authenticate"))
        let account = self.account
        let methods = try await Go.run { canceler in
            try Go.decode(RequestAuthMethods.self) { error in account.setRequestAuthMethodsJSON(requestKey, oidcEnabled: oidc, canceler: canceler, error: error) }
        }
        info?.requestKeyEnabled = methods.requestKeyEnabled
        info?.requestOidcEnabled = methods.requestOidcEnabled
    }

    public func addOIDCIssuer(_ issuer: NewOIDCIssuer) async throws(RevaulterError) {
        try await confirmSensitiveAction(String(localized: "Trust a new OIDC issuer"))
        let account = self.account
        let input = try encode(issuer)
        let issuers = try await Go.run { canceler in
            try Go.decode([OIDCIssuer].self) { error in account.addRequestOIDCIssuerJSON(input, canceler: canceler, error: error) }
        }
        info?.requestOidcIssuers = issuers
    }

    public func deleteOIDCIssuer(id: String) async throws(RevaulterError) {
        try await confirmSensitiveAction(String(localized: "Remove a trusted OIDC issuer"))
        let account = self.account
        let issuers = try await Go.run { canceler in
            try Go.decode([OIDCIssuer].self) { error in account.deleteRequestOIDCIssuerJSON(id, canceler: canceler, error: error) }
        }
        info?.requestOidcIssuers = issuers
    }

    /// Sets, changes, or removes (with an empty string) the password, re-wrapping the chosen devices too
    public func changePassword(_ newPassword: String, deviceCredentialIDs: [String]) async throws(RevaulterError) -> PasswordChangeResult {
        try await confirmSensitiveAction(String(localized: "Change your password"))
        let account = self.account
        let ids = try encode(deviceCredentialIDs)
        let result = try await Go.run { canceler in
            try Go.decode(PasswordChangeResult.self) { error in account.changePasswordJSON(newPassword, deviceCredentialIDsJSON: ids, canceler: canceler, error: error) }
        }
        refreshFromCore()
        passwordRequirement = newPassword.isEmpty ? .notRequired : .required
        wrapperStale = false
        if info != nil {
            _ = try? await refreshInfo()
        }
        return result
    }

    public func auditEvents(cursor: String) async throws(RevaulterError) -> AuditEventPage {
        let account = self.account
        return try await Go.run { canceler in
            try Go.decode(AuditEventPage.self) { error in account.auditEventsJSON(cursor, eventType: "", canceler: canceler, error: error) }
        }
    }

    // MARK: - Credentials

    public func credentials() async throws(RevaulterError) -> [Credential] {
        let account = self.account
        return try await Go.run { canceler in
            try Go.decode([Credential].self) { error in account.listCredentialsJSON(canceler, error: error) }
        }
    }

    public func renameCredential(id: String, to name: String) async throws(RevaulterError) {
        let account = self.account
        try await Go.run { canceler in
            try account.renameCredential(id, displayName: name, canceler: canceler)
        }
    }

    public func deleteCredential(id: String, name: String) async throws(RevaulterError) {
        try await confirmSensitiveAction(String(localized: "Remove \(name)"))
        let account = self.account
        try await Go.run { canceler in
            try account.deleteCredential(id, canceler: canceler)
        }
    }

    /// Opens a pairing session for another device
    public func inviteDevice() async throws(RevaulterError) -> DeviceInvite {
        let account = self.account
        let invite = try await Go.run { canceler in
            try account.inviteDevice(canceler)
        }
        return DeviceInvite(invite: invite)
    }

    // MARK: - Signing keys

    public func signingKeys() async throws(RevaulterError) -> [SigningKey] {
        let account = self.account
        return try await Go.run { canceler in
            try Go.decode([SigningKey].self) { error in account.listSigningKeysJSON(canceler, error: error) }
        }
    }

    public func signingKeyDetail(id: String) async throws(RevaulterError) -> SigningKeyDetail {
        let account = self.account
        return try await Go.run { canceler in
            try Go.decode(SigningKeyDetail.self) { error in account.getSigningKeyJSON(id, canceler: canceler, error: error) }
        }
    }

    /// Derives a signing key's public forms on this device, without contacting the server
    /// Show these rather than the server's copy, which a compromised server could replace with its own key
    public func signingPublicKey(label: String, algorithm: String) async throws(RevaulterError) -> DerivedSigningKey {
        let account = self.account
        return try await Go.run { _ in
            try Go.decode(DerivedSigningKey.self) { error in account.signingPublicKeyJSON(label, algorithm: algorithm, error: error) }
        }
    }

    /// Derives a signing key on this device and registers it unpublished on the server
    public func deriveSigningKey(label: String, algorithm: String) async throws(RevaulterError) -> DerivedSigningKey {
        let account = self.account
        return try await Go.run { canceler in
            try Go.decode(DerivedSigningKey.self) { error in account.deriveSigningKeyJSON(label, algorithm: algorithm, canceler: canceler, error: error) }
        }
    }

    public func setSigningKeyPublished(id: String, published: Bool) async throws(RevaulterError) -> SigningKey {
        let account = self.account
        return try await Go.run { canceler in
            try Go.decode(SigningKey.self) { error in account.setSigningKeyPublishedJSON(id, published: published, canceler: canceler, error: error) }
        }
    }

    public func deleteSigningKey(id: String) async throws(RevaulterError) {
        let account = self.account
        try await Go.run { canceler in
            try account.deleteSigningKey(id, canceler: canceler)
        }
    }

    public func anchorFingerprint() -> String {
        let fingerprint = (try? Go.string { error in account.anchorFingerprint(error) }) ?? ""
        return Fingerprint.format(fingerprint)
    }

    // MARK: - Helpers

    /// Shows Face ID or Touch ID with a specific reason before a call that needs a device signature, unless the unlock prompt is still valid
    private func confirmSensitiveAction(_ reason: String) async throws(RevaulterError) {
        try await services.authenticator.authenticateIfNeeded(reason: reason)
    }

    private func encode<T: Encodable>(_ value: T) throws(RevaulterError) -> String {
        do {
            return try JSONCoding.encode(value)
        } catch {
            throw RevaulterError(code: .other, detail: "Invalid input")
        }
    }
}

@MainActor
private final class BatchQueue {
    private var remaining: ArraySlice<ListedRequest>

    init(_ items: [ListedRequest]) {
        remaining = items[...]
    }

    func next() -> ListedRequest? {
        remaining.popFirst()
    }
}

/// Receives the Go core's streamed request updates on its own thread
final class RequestStreamHandler: NSObject, MobileRequestHandlerProtocol, @unchecked Sendable {
    private let onJSON: @Sendable (String) -> Void

    init(onJSON: @escaping @Sendable (String) -> Void) {
        self.onJSON = onJSON
    }

    func onRequest(_ requestJSON: String?) throws {
        if let requestJSON {
            onJSON(requestJSON)
        }
    }
}

/// The optional local check before approving on the Mac
enum ApprovalGate {
    static func confirm(reason: String) async throws(RevaulterError) {
        let context = LAContext()
        do {
            _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            throw RevaulterError(error)
        }
    }
}

/// Formats anchor fingerprints in the CLI's groups of four
enum Fingerprint {
    static func format(_ fingerprint: String) -> String {
        guard !fingerprint.isEmpty else {
            return ""
        }
        var error: NSError?
        let formatted = MobileFormatAnchorFingerprint(fingerprint, &error)
        return error == nil ? formatted : fingerprint
    }
}
