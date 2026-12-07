import Foundation
import LocalAuthentication

/// Holds the one LAContext that every device key operation uses, in the Secure Enclave or the Keychain, so unlocking shows a single Face ID or Touch ID prompt
/// The context is reused for confirmations within the OS's 5-minute reuse window, then evaluated again on the next key operation
public final class DeviceAuthenticator: @unchecked Sendable {
    /// Matches LATouchIDAuthenticationMaximumAllowableReuseDuration
    public static let reuseWindow: TimeInterval = 300

    /// When false, every check passes without prompting, for software keys in tests and DEBUG simulator builds
    public let requiresUserPresence: Bool

    private let lock = NSLock()
    // Serializes lazy evaluations so concurrent key operations show one prompt
    private let evaluationLock = NSLock()
    private var context: LAContext?
    private var evaluatedAt: Date?
    // Incremented by invalidate, so an evaluation that finishes afterwards isn't kept
    private var generation: UInt64 = 0
    // Contexts whose prompt is on screen, so invalidate can cancel them
    private var inFlight: [ObjectIdentifier: LAContext] = [:]
    private let now: @Sendable () -> Date
    private let evaluateAsync: @Sendable (LAContext, String) async throws -> Void
    private let evaluateSync: @Sendable (LAContext, String) throws -> Void

    public init(
        requiresUserPresence: Bool = true,
        now: @escaping @Sendable () -> Date = { Date() },
        evaluateAsync: (@Sendable (LAContext, String) async throws -> Void)? = nil,
        evaluateSync: (@Sendable (LAContext, String) throws -> Void)? = nil
    ) {
        self.requiresUserPresence = requiresUserPresence
        self.now = now
        self.evaluateAsync = evaluateAsync ?? { context, reason in
            _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        }
        self.evaluateSync = evaluateSync ?? { context, reason in
            let result = EvaluationResult()
            let done = DispatchSemaphore(value: 0)
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                if !success {
                    result.set(error ?? LAError(.authenticationFailed))
                }
                done.signal()
            }
            done.wait()
            if let failure = result.get() {
                throw failure
            }
        }
    }

    /// True if a context was evaluated within the reuse window
    public var isFresh: Bool {
        lock.withLock {
            freshContextLocked() != nil
        }
    }

    /// Evaluates a new context, prompting for Face ID, Touch ID, or the device passcode
    public func authenticate(reason: String) async throws(RevaulterError) {
        guard requiresUserPresence else {
            return
        }

        let context = LAContext()
        let started = begin(context)
        do {
            try await evaluateAsync(context, reason)
        } catch {
            end(context)
            throw RevaulterError(error)
        }
        try finish(context, startedAt: started)
    }

    /// Evaluates a new context unless the current one is still within the reuse window
    public func authenticateIfNeeded(reason: String) async throws(RevaulterError) {
        if isFresh {
            return
        }
        try await authenticate(reason: reason)
    }

    /// Returns the context for a key operation, evaluating a new one first if needed
    /// It blocks while the prompt is shown, so it must never run on the main thread
    func contextForKeyOperation(reason: String) throws -> LAContext? {
        guard requiresUserPresence else {
            return nil
        }

        let current = lock.withLock { freshContextLocked() }
        if let current {
            return current
        }

        evaluationLock.lock()
        defer { evaluationLock.unlock() }

        // Another thread may have evaluated a context while this one waited
        let evaluated = lock.withLock { freshContextLocked() }
        if let evaluated {
            return evaluated
        }

        let context = LAContext()
        let started = begin(context)
        do {
            try evaluateSync(context, reason)
        } catch {
            end(context)
            throw RevaulterError(error).bridgeError
        }
        do throws(RevaulterError) {
            try finish(context, startedAt: started)
        } catch {
            throw error.bridgeError
        }
        return context
    }

    /// Drops the context and cancels any prompt still on screen, so the next key operation prompts again
    /// A prompt that completes after this isn't kept, so locking can't leave a usable context behind
    public func invalidate() {
        let dropped = lock.withLock {
            generation &+= 1
            var dropped = Array(inFlight.values)
            inFlight.removeAll()
            if let context {
                dropped.append(context)
            }
            context = nil
            evaluatedAt = nil
            return dropped
        }
        for context in dropped {
            context.invalidate()
        }
    }

    /// Records a context whose evaluation is starting and returns the generation it started in
    private func begin(_ context: LAContext) -> UInt64 {
        lock.withLock {
            inFlight[ObjectIdentifier(context)] = context
            return generation
        }
    }

    /// Forgets a context whose evaluation failed
    private func end(_ context: LAContext) {
        _ = lock.withLock {
            inFlight.removeValue(forKey: ObjectIdentifier(context))
        }
    }

    /// Keeps a context that was evaluated, unless invalidate ran since its evaluation started
    private func finish(_ newContext: LAContext, startedAt started: UInt64) throws(RevaulterError) {
        let (kept, old) = lock.withLock { () -> (Bool, LAContext?) in
            inFlight.removeValue(forKey: ObjectIdentifier(newContext))
            guard generation == started else {
                return (false, nil)
            }
            let old = context
            context = newContext
            evaluatedAt = now()
            return (true, old)
        }
        guard kept else {
            newContext.invalidate()
            throw RevaulterError(code: .canceled, detail: "")
        }
        if old !== newContext {
            old?.invalidate()
        }
    }

    private func freshContextLocked() -> LAContext? {
        guard let context, let evaluatedAt else {
            return nil
        }
        let age = now().timeIntervalSince(evaluatedAt)
        guard age >= 0, age < Self.reuseWindow else {
            return nil
        }
        return context
    }
}

private final class EvaluationResult: @unchecked Sendable {
    private let lock = NSLock()
    private var error: (any Error)?

    func set(_ error: any Error) {
        lock.withLock {
            self.error = error
        }
    }

    func get() -> (any Error)? {
        lock.withLock { error }
    }
}

/// How the device authenticates the user, for button labels and icons
public enum BiometryKind: Sendable {
    case faceID
    case touchID
    case opticID
    case passcode

    public static var current: BiometryKind {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        switch context.biometryType {
        case .faceID:
            return .faceID
        case .touchID:
            return .touchID
        case .opticID:
            return .opticID
        default:
            return .passcode
        }
    }

    public var unlockTitle: String {
        switch self {
        case .faceID: String(localized: "Unlock with Face ID")
        case .touchID: String(localized: "Unlock with Touch ID")
        case .opticID: String(localized: "Unlock with Optic ID")
        case .passcode: String(localized: "Unlock")
        }
    }

    public var systemImage: String {
        switch self {
        case .faceID: "faceid"
        case .touchID: "touchid"
        case .opticID: "opticid"
        case .passcode: "lock.open"
        }
    }

    public var name: String {
        switch self {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        case .opticID: "Optic ID"
        case .passcode: String(localized: "your passcode")
        }
    }
}
