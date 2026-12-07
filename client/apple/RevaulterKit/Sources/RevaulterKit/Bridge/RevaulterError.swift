import Foundation
import LocalAuthentication
internal import Revaulter

/// An error from the Go core or the platform layer, with a stable code and a message for the user
public struct RevaulterError: LocalizedError, Sendable, Equatable {
    public enum Code: String, Sendable, CaseIterable {
        case passwordRequired = "password_required"
        case wrongPassword = "wrong_password"
        case locked
        case signedOut = "signed_out"
        case noAccount = "no_account"
        case accountExists = "account_exists"
        case deviceLoginFailed = "device_login_failed"
        case notPinned = "not_pinned"
        case anchorMismatch = "anchor_mismatch"
        case storedKeysMismatch = "stored_keys_mismatch"
        case lastPasskey = "last_passkey"
        case ownCredential = "own_credential"
        case pairingCanceled = "pairing_canceled"
        case pairingExpired = "pairing_expired"
        case invalidPairingPayload = "invalid_pairing_payload"
        case requestMismatch = "request_mismatch"
        case requestUndecryptable = "request_undecryptable"
        case invalidVerificationCode = "invalid_verification_code"
        case canceled
        case timeout
        case unauthorized
        case rateLimited = "rate_limited"
        case server
        case other
        // Platform and bridged callback codes
        case authenticationFailed = "authentication_failed"
        case secureEnclaveUnavailable = "secure_enclave_unavailable"
        case keychain

        /// Maps a code from the Go core, using its exported constants
        init(goCode: String) {
            switch goCode {
            case MobileErrorCodePasswordRequired: self = .passwordRequired
            case MobileErrorCodeWrongPassword: self = .wrongPassword
            case MobileErrorCodeLocked: self = .locked
            case MobileErrorCodeSignedOut: self = .signedOut
            case MobileErrorCodeNoAccount: self = .noAccount
            case MobileErrorCodeAccountExists: self = .accountExists
            case MobileErrorCodeDeviceLoginFailed: self = .deviceLoginFailed
            case MobileErrorCodeNotPinned: self = .notPinned
            case MobileErrorCodeAnchorMismatch: self = .anchorMismatch
            case MobileErrorCodeStoredKeysMismatch: self = .storedKeysMismatch
            case MobileErrorCodeLastPasskey: self = .lastPasskey
            case MobileErrorCodeOwnCredential: self = .ownCredential
            case MobileErrorCodePairingCanceled: self = .pairingCanceled
            case MobileErrorCodePairingExpired: self = .pairingExpired
            case MobileErrorCodeInvalidPairingPayload: self = .invalidPairingPayload
            case MobileErrorCodeRequestMismatch: self = .requestMismatch
            case MobileErrorCodeRequestUndecryptable: self = .requestUndecryptable
            case MobileErrorCodeInvalidVerificationCode: self = .invalidVerificationCode
            case MobileErrorCodeAuthenticationFailed: self = .authenticationFailed
            case MobileErrorCodeSecureEnclaveUnavailable: self = .secureEnclaveUnavailable
            case MobileErrorCodeKeychain: self = .keychain
            case MobileErrorCodeCanceled: self = .canceled
            case MobileErrorCodeTimeout: self = .timeout
            case MobileErrorCodeUnauthorized: self = .unauthorized
            case MobileErrorCodeRateLimited: self = .rateLimited
            case MobileErrorCodeServer: self = .server
            default: self = .other
            }
        }
    }

    public let code: Code
    /// The underlying message, without the code prefix
    public let detail: String

    public init(code: Code, detail: String) {
        self.code = code
        self.detail = detail
    }

    /// Converts any error, parsing the "<code>: " prefix of Go errors
    public init(_ error: any Error) {
        switch error {
        case let error as RevaulterError:
            self = error
        case is CancellationError:
            self.init(code: .canceled, detail: "")
        case let error as LAError:
            switch error.code {
            case .userCancel, .appCancel, .systemCancel:
                self.init(code: .canceled, detail: error.localizedDescription)
            default:
                self.init(code: .authenticationFailed, detail: error.localizedDescription)
            }
        case let error as URLError where error.code == .cancelled:
            self.init(code: .canceled, detail: "")
        case let error as KeychainError:
            self.init(code: .keychain, detail: error.errorDescription ?? "")
        case DeviceKeyError.secureEnclaveUnavailable:
            self.init(code: .secureEnclaveUnavailable, detail: "")
        default:
            let message = (error as NSError).localizedDescription
            let goCode = MobileErrorCode(message)
            if goCode.isEmpty {
                self.init(code: .other, detail: message)
            } else {
                self.init(code: Code(goCode: goCode), detail: MobileErrorMessage(message))
            }
        }
    }

    /// Encodes the error with its stable code prefix so Go callbacks preserve it across gobind
    var bridgeError: NSError {
        let description = detail.isEmpty ? "\(code.rawValue): \(code.rawValue)" : "\(code.rawValue): \(detail)"
        return NSError(domain: "revaulter.bridge", code: 1, userInfo: [NSLocalizedDescriptionKey: description])
    }

    /// True when the user or the app cancelled the operation, which needs no message
    public var isCancellation: Bool {
        code == .canceled
    }

    public var errorDescription: String? {
        message
    }

    /// A message for the user
    public var message: String {
        switch code {
        case .passwordRequired:
            return String(localized: "Enter your account password.")
        case .wrongPassword:
            return String(localized: "That password isn't right.")
        case .locked:
            return String(localized: "Unlock the app first.")
        case .signedOut, .unauthorized:
            return String(localized: "You're signed out. Unlock the app to sign in again.")
        case .noAccount:
            return String(localized: "This account isn't on this device anymore.")
        case .accountExists:
            return String(localized: "This account is already on this device.")
        case .deviceLoginFailed:
            return String(localized: "The server didn't accept this device. It may have been removed from the account: remove it from this device and pair it again.")
        case .notPinned:
            return String(localized: "This account has no pinned server anchor. Remove it from this device and pair it again.")
        case .anchorMismatch:
            return String(localized: "The server's anchor doesn't match the one pinned for this account. Don't use this account until you know why: the server may be compromised.")
        case .storedKeysMismatch:
            return String(localized: "The keys stored on the server don't match your account keys (\(detail)). Approvals are blocked until this is fixed.")
        case .lastPasskey:
            return String(localized: "An account must keep at least one passkey.")
        case .ownCredential:
            return String(localized: "To remove this device, use Remove from this device.")
        case .pairingCanceled:
            return String(localized: "Pairing was canceled.")
        case .pairingExpired:
            return String(localized: "The pairing code expired. Start again with a new code.")
        case .invalidPairingPayload:
            return String(localized: "This isn't a valid Revaulter pairing code. Open Settings, then Credentials, then Pair a device on a device that's already set up.")
        case .requestMismatch:
            return String(localized: "This request changed after it was opened. Review it again.")
        case .requestUndecryptable:
            return String(localized: "This request can't be decrypted. It may not be meant for this account.")
        case .invalidVerificationCode:
            return String(localized: "This request has an invalid verification code.")
        case .canceled:
            return String(localized: "Canceled.")
        case .timeout:
            return String(localized: "The server took too long to answer. Check your connection and try again.")
        case .rateLimited:
            return String(localized: "Too many attempts. Wait a moment and try again.")
        case .server:
            return detail.isEmpty ? String(localized: "The server returned an error.") : String(localized: "The server returned an error: \(detail)")
        case .authenticationFailed:
            return String(localized: "Authentication failed. \(detail)")
        case .secureEnclaveUnavailable:
            return String(localized: "Revaulter needs the Secure Enclave for its device keys, and this device doesn't have one. Use an iPhone, an iPad, or a Mac with Apple silicon or a T2 chip.")
        case .keychain:
            return String(localized: "The app couldn't access the Keychain: \(detail)")
        case .other:
            return detail.isEmpty ? String(localized: "Something went wrong.") : detail
        }
    }
}
