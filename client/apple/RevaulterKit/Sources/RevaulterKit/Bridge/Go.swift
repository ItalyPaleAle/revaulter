import Foundation
internal import Revaulter

// The façade's objects are safe for concurrent use from any thread
extension MobileClient: @retroactive @unchecked Sendable {}
extension MobileAccount: @retroactive @unchecked Sendable {}
extension MobileCanceler: @retroactive @unchecked Sendable {}
extension MobileJoining: @retroactive @unchecked Sendable {}
extension MobileInvite: @retroactive @unchecked Sendable {}
extension MobileInvitedDevice: @retroactive @unchecked Sendable {}
extension MobilePendingRequest: @retroactive @unchecked Sendable {}
extension MobileUnlockResult: @retroactive @unchecked Sendable {}
extension MobilePairingInfo: @retroactive @unchecked Sendable {}

/// Runs blocking calls into the Go core away from the main actor
enum Go {
    /// Queue for façade calls, which can block for a network round trip, a long poll, or a stream
    private static let queue = DispatchQueue(label: "revaulter.go", qos: .userInitiated, attributes: .concurrent)

    /// Runs body on a background thread with a fresh Canceler, and cancels the Go call when the calling task is cancelled
    /// Errors are converted to RevaulterError
    static func run<T: Sendable>(canceler: MobileCanceler = MobileCanceler(), _ body: @escaping @Sendable (MobileCanceler) throws -> T) async throws(RevaulterError) -> T {
        if Task.isCancelled {
            canceler.cancel()
            throw RevaulterError(code: .canceled, detail: "")
        }

        do {
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, any Error>) in
                    queue.async {
                        do {
                            continuation.resume(returning: try body(canceler))
                        } catch {
                            continuation.resume(throwing: error)
                        }
                    }
                }
            } onCancel: {
                canceler.cancel()
            }
        } catch {
            throw RevaulterError(error)
        }
    }

    /// Signing algorithms a signing key can be derived for, taken from the Go core so the list always matches what it accepts
    static let signingAlgorithms: [String] = {
        // The core always returns a valid JSON array; the fallback only guards against a broken build
        (try? JSONCoding.decode([String].self, from: MobileSigningAlgorithmsJSON())) ?? ["ES256"]
    }()

    /// Runs a fast, non-blocking façade call on a background thread
    static func detached(_ body: @escaping @Sendable () -> Void) {
        queue.async(execute: body)
    }

    /// Calls a façade method that returns a string and reports errors through an NSError pointer
    static func string(_ body: (NSErrorPointer) -> String) throws -> String {
        var error: NSError?
        let value = body(&error)
        if let error {
            throw error
        }
        return value
    }

    /// Calls a façade method that returns JSON and decodes it
    static func decode<T: Decodable>(_ type: T.Type, _ body: (NSErrorPointer) -> String) throws -> T {
        let json = try string(body)
        return try JSONCoding.decode(type, from: json)
    }
}

enum JSONCoding {
    static func decode<T: Decodable>(_ type: T.Type, from json: String) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: Data(json.utf8))
        } catch {
            throw RevaulterError(code: .other, detail: "The app couldn't read the server's response")
        }
    }

    static func encode<T: Encodable>(_ value: T) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(value)
        return String(decoding: data, as: UTF8.self)
    }
}
