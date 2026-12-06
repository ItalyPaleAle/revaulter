import Foundation
import Observation

/// App preferences, stored on this device only
@MainActor
@Observable
public final class AppSettings {
    /// Choices for "Lock when idle", in minutes; 0 means never
    public static let idleLockChoices = [1, 2, 5, 10, 15, 30, 0]

    private let defaults: UserDefaults

    /// Minutes of inactivity before the app locks, or 0 to never lock when idle
    public var idleLockMinutes: Int {
        didSet {
            defaults.set(idleLockMinutes, forKey: Keys.idleLockMinutes)
        }
    }

    /// On the Mac, asks for Touch ID before each approval, or once for Approve all
    public var confirmApprovalsWithBiometrics: Bool {
        didSet {
            defaults.set(confirmApprovalsWithBiometrics, forKey: Keys.confirmApprovals)
        }
    }

    /// Shows verification codes as emoji (the default) or as text
    public var verificationCodeAsEmoji: Bool {
        didSet {
            defaults.set(verificationCodeAsEmoji, forKey: Keys.codeAsEmoji)
        }
    }

    /// The account that was open last
    var lastAccount: String? {
        didSet {
            defaults.set(lastAccount, forKey: Keys.lastAccount)
        }
    }

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let idle = defaults.object(forKey: Keys.idleLockMinutes) as? Int
        idleLockMinutes = idle.flatMap { Self.idleLockChoices.contains($0) ? $0 : nil } ?? 10
        confirmApprovalsWithBiometrics = defaults.bool(forKey: Keys.confirmApprovals)
        verificationCodeAsEmoji = (defaults.object(forKey: Keys.codeAsEmoji) as? Bool) ?? true
        lastAccount = defaults.string(forKey: Keys.lastAccount)
    }

    /// The idle timeout, or nil to never lock when idle
    var idleTimeout: TimeInterval? {
        idleLockMinutes > 0 ? TimeInterval(idleLockMinutes * 60) : nil
    }

    /// True if approvals need a local Touch ID check, which only the Mac offers
    var requiresApprovalConfirmation: Bool {
        Platform.isMac && confirmApprovalsWithBiometrics
    }

    private enum Keys {
        static let idleLockMinutes = "idleLockMinutes"
        static let confirmApprovals = "confirmApprovalsWithBiometrics"
        static let codeAsEmoji = "verificationCodeAsEmoji"
        static let lastAccount = "lastAccount"
    }
}

/// When the app locks the open account
struct LockPolicy: Sendable {
    /// How long the app can stay in the background before it locks
    static let backgroundDelay: TimeInterval = 5

    var idleTimeout: TimeInterval?

    func shouldLockAfterBackground(since backgroundedAt: Date, now: Date) -> Bool {
        now.timeIntervalSince(backgroundedAt) >= Self.backgroundDelay
    }

    func shouldLockForIdle(lastActivity: Date, now: Date) -> Bool {
        guard let idleTimeout else {
            return false
        }
        return now.timeIntervalSince(lastActivity) >= idleTimeout
    }
}
