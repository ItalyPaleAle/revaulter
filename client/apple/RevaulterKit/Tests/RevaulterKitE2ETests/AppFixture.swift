import Foundation
import Testing
@testable import RevaulterKit

/// The app as it runs on a device, without its views: the real models, URLSessionTransport, and Go core
/// Keys are CryptoKit software keys and the Keychain is in memory, while promptCount tracks biometric evaluations
@MainActor
final class AppFixture {
    final class PromptCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0

        func increment() {
            lock.withLock { count += 1 }
        }

        func get() -> Int {
            lock.withLock { count }
        }
    }

    let items = InMemoryItemStore()
    let defaults: UserDefaults
    let prompts = PromptCounter()
    private(set) var model: AppModel

    var promptCount: Int {
        prompts.get()
    }

    init() throws {
        defaults = UserDefaults(suiteName: "revaulter.e2e.\(UUID().uuidString)")!
        model = try Self.makeModel(items: items, defaults: defaults, prompts: prompts)
    }

    private static func makeModel(items: InMemoryItemStore, defaults: UserDefaults, prompts: PromptCounter) throws -> AppModel {
        let authenticator = DeviceAuthenticator(
            requiresUserPresence: true,
            evaluateAsync: { _, _ in prompts.increment() },
            evaluateSync: { _, _ in prompts.increment() }
        )
        let services = try AppServices(keyStorage: .simulatorSoftwareKeys, authenticator: authenticator, itemStore: items)
        let model = AppModel(services: services, settings: AppSettings(defaults: defaults))
        model.loadAccounts()
        return model
    }

    /// Simulates an app restart: a new model over the same Keychain, with every account locked and signed out
    func restart() throws {
        model.lockActiveAccount()
        model.stopStreams()
        model = try Self.makeModel(items: items, defaults: defaults, prompts: prompts)
    }

    /// Pairs the app with the harness's account, as the user does by scanning the code and checking the 6-digit code
    /// The app then unlocks right away, which needs the password if the account has one
    func pair(with harness: Harness) async throws -> AccountModel {
        model.startJoin()
        let join = try #require(model.join)

        try harness.send(["cmd": "invite"])
        let invite = try await harness.next("invite")
        await join.inspect(try #require(invite.payload))
        if let error = join.inputError {
            throw error
        }
        guard case .review(let details) = join.step else {
            Issue.record("Expected the review step, got \(join.step)")
            throw Harness.Failure.timeout("the review step")
        }
        #expect(details.server == harness.server)
        #expect(details.userID == harness.userID)
        #expect(details.anchorFingerprint == Fingerprint.format(harness.anchorFingerprint))

        join.join()
        let harnessCode = try await harness.next("code")
        let appCode = try await eventually("the app's pairing code") { () throws -> String? in
            switch join.step {
            case .checkCode(_, let code):
                return code
            case .failed(let error):
                throw error
            default:
                return nil
            }
        }
        // The app shows the code as two groups of three digits
        #expect(appCode.replacingOccurrences(of: " ", with: "") == harnessCode.code)

        try harness.send(["cmd": "confirm"])
        let paired = try await harness.next("paired")
        return try await eventually("the paired account") {
            self.model.accounts.first { $0.credentialID == paired.credentialId }
        }
    }
}

/// Polls condition until it returns a value, or fails after timeout
@MainActor
func eventually<T>(_ description: String, timeout: Duration = .seconds(60), _ condition: @MainActor () throws -> T?) async throws -> T {
    let deadline = ContinuousClock.now + timeout
    while ContinuousClock.now < deadline {
        if let value = try condition() {
            return value
        }
        try await Task.sleep(for: .milliseconds(50))
    }
    throw Harness.Failure.timeout(description)
}

/// Waits until condition is true
@MainActor
func waitUntil(_ description: String, timeout: Duration = .seconds(60), _ condition: @MainActor () -> Bool) async throws {
    _ = try await eventually(description, timeout: timeout) { () -> Bool? in
        condition() ? true : nil
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}
