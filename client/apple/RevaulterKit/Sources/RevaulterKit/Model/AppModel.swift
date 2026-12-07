import Foundation
import Observation
import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif
internal import Revaulter

/// The app's state: paired accounts, which one is open, and when to lock it
/// Only one account is unlocked at a time, while every signed-in account keeps a live request stream in the foreground
@MainActor
@Observable
public final class AppModel {
    private static let defaultSceneID = UUID()

    public let settings: AppSettings
    public private(set) var accounts: [AccountModel] = []
    public private(set) var activeKey: AccountKey?
    /// Set when the app can't start, for example when the Keychain is unavailable
    public private(set) var startupError: RevaulterError?
    /// The join flow, while adding an account
    public private(set) var join: JoinModel?
    /// True while the app is in the background or inactive, so the window can hide its content
    public private(set) var isObscured = false
    /// Cached device biometry kind, refreshed off the main thread so views never block on LocalAuthentication XPC
    public private(set) var biometry: BiometryKind = .passcode
    /// Incremented before presenting a top-level sheet so child sheets dismiss cleanly first
    public private(set) var sheetDismissGeneration = 0

    @ObservationIgnored let services: AppServices?
    @ObservationIgnored private var scenePhases: [UUID: ScenePhase] = [:]
    @ObservationIgnored private var lastActivity = Date()
    @ObservationIgnored private var backgroundedAt: Date?
    @ObservationIgnored private var backgroundLockTask: Task<Void, Never>?
    @ObservationIgnored private var idleTask: Task<Void, Never>?
    @ObservationIgnored private var isForeground = true
    #if os(macOS)
    @ObservationIgnored private var macObservers: [any NSObjectProtocol] = []
    #endif

    /// Creates the app's model with the Secure Enclave, the Keychain, and URLSession
    public static func live(keyStorage: KeyStorage = .secureEnclave) -> AppModel {
        let settings = AppSettings()
        do throws(RevaulterError) {
            let services = try AppServices(keyStorage: keyStorage)
            let model = AppModel(services: services, settings: settings)
            model.loadAccounts()
            return model
        } catch {
            let model = AppModel(services: nil, settings: settings)
            model.startupError = error
            return model
        }
    }

    init(services: AppServices?, settings: AppSettings) {
        self.services = services
        self.settings = settings
        startIdleTimer()
        refreshBiometry()
        #if os(macOS)
        startMacObservers()
        #endif
    }

    public var activeAccount: AccountModel? {
        guard let activeKey else {
            return nil
        }
        return accounts.first { $0.key == activeKey }
    }

    // MARK: - Accounts

    /// Opens every account paired on this device, all locked
    func loadAccounts() {
        guard let services else {
            return
        }
        let keys: [AccountKey]
        do {
            keys = try services.accountStore.pairedAccounts()
        } catch {
            startupError = RevaulterError(code: .keychain, detail: error.localizedDescription)
            return
        }

        var loaded: [AccountModel] = []
        for key in keys {
            guard let account = try? services.client.open(key.server, userID: key.userID) else {
                continue
            }
            loaded.append(AccountModel(account: account, services: services, settings: settings))
        }
        accounts = loaded
        sortAccounts()

        let last = settings.lastAccount.flatMap(AccountKey.init(storageName:))
        activeKey = accounts.first { $0.key == last }?.key ?? accounts.first?.key
    }

    func sortAccounts() {
        accounts.sort { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }

    /// Switches accounts, locking the one that's open
    public func select(_ account: AccountModel) {
        guard account.key != activeKey else {
            return
        }
        lockActiveAccount()
        activeKey = account.key
        settings.lastAccount = account.key.storageName
        account.wantsUnlockPrompt = true
    }

    /// Locks the open account and drops the Face ID or Touch ID context, so unlocking prompts again
    public func lockActiveAccount() {
        activeAccount?.lock()
        services?.authenticator.invalidate()
    }

    /// Signs an account out, dropping the Face ID or Touch ID context first
    /// Otherwise the context could sign the account back in without a prompt while the logout call runs
    public func signOut(_ account: AccountModel) async {
        services?.authenticator.invalidate()
        await account.signOut()
    }

    func remove(_ account: AccountModel) {
        account.stopStream()
        accounts.removeAll { $0.key == account.key }
        if activeKey == account.key {
            activeKey = accounts.first?.key
            settings.lastAccount = activeKey?.storageName
        }
    }

    public func removeFromDevice(_ account: AccountModel) async throws(RevaulterError) {
        try await account.removeFromDevice()
        remove(account)
    }

    public func removeLocally(_ account: AccountModel) async throws(RevaulterError) {
        try await account.removeLocally()
        remove(account)
    }

    // MARK: - Joining

    public var canPair: Bool {
        services?.canCreateKeys ?? false
    }

    /// Starts the add-account flow, optionally with a payload from a link
    public func startJoin(payload: String? = nil) {
        guard let services else {
            return
        }
        // Never abort an in-progress key generation or code check, or replace a payload under review, when an external URL arrives
        if payload != nil, let join, join.ignoresIncomingLinks {
            return
        }

        if !accounts.isEmpty {
            sheetDismissGeneration += 1
        }
        if join == nil {
            join = JoinModel(services: services) { [weak self] account in
                await self?.paired(account)
            }
        }
        if let payload, let join {
            join.startOver()
            Task {
                await join.inspect(payload)
            }
        }
    }

    public func endJoin() {
        join?.cancel()
        join = nil
    }

    private func paired(_ mobileAccount: MobileAccount) async {
        guard let services else {
            return
        }
        // Lock any previously open account without invalidating the LAContext just evaluated for pairing
        activeAccount?.lock()
        let account = AccountModel(account: mobileAccount, services: services, settings: settings)
        accounts.removeAll { $0.key == account.key }
        accounts.append(account)
        sortAccounts()
        activeKey = account.key
        settings.lastAccount = account.key.storageName
        join = nil

        // The pairing prompt is still valid, so this signs in without another prompt
        // If the account has a password, the lock screen asks for it
        do throws(RevaulterError) {
            try await account.unlock(password: "")
        } catch {
            // The lock screen shows what's needed next
        }
    }

    /// Handles revaulter://pair/<payload> links
    public func handleOpenURL(_ url: URL) {
        guard url.scheme?.lowercased() == "revaulter", url.host?.lowercased() == "pair" else {
            return
        }
        let token = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !token.isEmpty else {
            return
        }
        startJoin(payload: url.absoluteString)
    }

    // MARK: - Lock timers and streams

    /// Records user activity, which postpones the idle lock
    public func recordActivity() {
        lastActivity = Date()
    }

    public func refreshBiometry() {
        Task.detached(priority: .utility) { [weak self] in
            let current = BiometryKind.current
            await MainActor.run {
                self?.biometry = current
            }
        }
    }

    public func scenePhaseChanged(to phase: ScenePhase) {
        scenePhaseChanged(sceneID: Self.defaultSceneID, to: phase)
    }

    public func scenePhaseChanged(sceneID: UUID, to phase: ScenePhase) {
        scenePhases[sceneID] = phase
        applyCombinedScenePhase()
    }

    public func sceneRemoved(sceneID: UUID) {
        scenePhases.removeValue(forKey: sceneID)
        if !scenePhases.isEmpty {
            applyCombinedScenePhase()
        }
    }

    private func applyCombinedScenePhase() {
        let phases = Array(scenePhases.values)
        if phases.contains(.active) {
            enterForeground()
        } else if phases.contains(.inactive) {
            isObscured = true
        } else if !phases.isEmpty {
            enterBackground()
        }
    }

    private func enterForeground() {
        isObscured = false
        backgroundLockTask?.cancel()
        backgroundLockTask = nil
        if let since = backgroundedAt {
            backgroundedAt = nil
            if LockPolicy(idleTimeout: settings.idleTimeout).shouldLockAfterBackground(since: since, now: Date()) {
                lockActiveAccount()
            }
        }
        isForeground = true
        recordActivity()
        refreshBiometry()
        startStreams()
    }

    private func enterBackground() {
        isObscured = true
        guard isForeground else {
            return
        }
        isForeground = false
        backgroundedAt = Date()
        scheduleBackgroundLock()
        stopStreams()
    }

    private func scheduleBackgroundLock() {
        backgroundLockTask?.cancel()
        #if os(iOS)
        // Ask for a few seconds of background time so the lock happens even if the app is suspended right after
        let activity = BackgroundActivity()
        activity.begin { [weak self] in
            self?.lockActiveAccount()
        }
        #endif
        backgroundLockTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(LockPolicy.backgroundDelay))
            if !Task.isCancelled {
                self?.lockActiveAccount()
            }
            #if os(iOS)
            activity.end()
            #endif
        }
    }

    #if os(macOS)
    private func startMacObservers() {
        let workspaceCenter = NSWorkspace.shared.notificationCenter
        let lockImmediately: @Sendable (Notification) -> Void = { [weak self] _ in
            Task { @MainActor in
                self?.lockActiveAccount()
            }
        }
        macObservers.append(workspaceCenter.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main, using: lockImmediately))
        macObservers.append(workspaceCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main, using: lockImmediately))
        macObservers.append(workspaceCenter.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main, using: lockImmediately))

        macObservers.append(DistributedNotificationCenter.default().addObserver(forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: lockImmediately))

        let appCenter = NotificationCenter.default
        macObservers.append(appCenter.addObserver(forName: NSApplication.didHideNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.enterBackground()
            }
        })
        macObservers.append(appCenter.addObserver(forName: NSApplication.didUnhideNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.enterForeground()
            }
        })
        macObservers.append(appCenter.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.enterForeground()
            }
        })
    }
    #endif

    private func startIdleTimer() {
        idleTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard let self else {
                    return
                }
                self.checkIdle()
            }
        }
    }

    private func checkIdle() {
        guard isForeground, let account = activeAccount, account.isUnlocked else {
            return
        }
        if LockPolicy(idleTimeout: settings.idleTimeout).shouldLockForIdle(lastActivity: lastActivity, now: Date()) {
            lockActiveAccount()
        }
    }

    /// Opens a request stream for every signed-in account
    func startStreams() {
        guard isForeground else {
            return
        }
        for account in accounts {
            account.refreshFromCore()
            account.startStream()
        }
    }

    func stopStreams() {
        for account in accounts {
            account.stopStream()
        }
    }
}

#if os(iOS)
/// Background time for locking after the app leaves the foreground
@MainActor
private final class BackgroundActivity {
    private var id = UIBackgroundTaskIdentifier.invalid

    func begin(onExpire: @escaping @MainActor () -> Void) {
        id = UIApplication.shared.beginBackgroundTask(withName: "Lock Revaulter") { [weak self] in
            if Thread.isMainThread {
                MainActor.assumeIsolated {
                    onExpire()
                    self?.end()
                }
            } else {
                Task { @MainActor in
                    onExpire()
                    self?.end()
                }
            }
        }
    }

    func end() {
        guard id != .invalid else {
            return
        }
        UIApplication.shared.endBackgroundTask(id)
        id = .invalid
    }
}
#endif
