import Foundation

/// The opaque handles the Go core stores in the account state for the four device keys
/// For Secure Enclave handles, the ML-DSA-87 and ML-KEM-1024 keys are their dataRepresentation, which only this device's Secure Enclave can use
/// The Secure Enclave has no P-384 keys, so there the P-384 keys are the names of the device-only Keychain items that hold them
/// Public keys are cached so reading them never needs the Secure Enclave, the Keychain, or the user
struct DeviceKeyHandles: Codable, Equatable, Sendable {
    static let currentVersion = 1

    enum Kind: String, Codable, Sendable {
        case secureEnclave = "secure-enclave"
        case software
    }

    struct Key: Codable, Equatable, Sendable {
        /// Secure Enclave dataRepresentation, Keychain item name, or the raw private key for software keys
        var key: Data
        /// P-384 keys use the 97-byte x963 representation, ML-DSA and ML-KEM keys their raw encoding
        var publicKey: Data
    }

    var v: Int
    var kind: Kind
    var signES384: Key
    var kaP384: Key
    var signMLDSA87: Key
    var kemMLKEM1024: Key

    init(kind: Kind, signES384: Key, kaP384: Key, signMLDSA87: Key, kemMLKEM1024: Key) {
        self.v = Self.currentVersion
        self.kind = kind
        self.signES384 = signES384
        self.kaP384 = kaP384
        self.signMLDSA87 = signMLDSA87
        self.kemMLKEM1024 = kemMLKEM1024
    }

    func encoded() throws -> Data {
        // JSONEncoder doesn't keep key order otherwise, so the same handles could encode to different bytes
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(self)
    }

    static func decode(_ data: Data?, expecting kind: Kind) throws -> DeviceKeyHandles {
        guard let data, !data.isEmpty else {
            throw DeviceKeyError.invalidHandles
        }
        let handles: DeviceKeyHandles
        do {
            handles = try JSONDecoder().decode(DeviceKeyHandles.self, from: data)
        } catch {
            throw DeviceKeyError.invalidHandles
        }
        guard handles.v == currentVersion else {
            throw DeviceKeyError.invalidHandles
        }
        guard handles.kind == kind else {
            throw DeviceKeyError.wrongKind(handles.kind)
        }
        return handles
    }
}

enum DeviceKeyError: LocalizedError, Sendable {
    case invalidHandles
    case wrongKind(DeviceKeyHandles.Kind)
    case secureEnclaveUnavailable
    case missingInput

    var errorDescription: String? {
        switch self {
        case .invalidHandles:
            "The stored device key handles are invalid"
        case .wrongKind(let kind):
            "The stored device keys are \(kind.rawValue) keys, which this build can't use"
        case .secureEnclaveUnavailable:
            "\(RevaulterError.Code.secureEnclaveUnavailable.rawValue): unavailable"
        case .missingInput:
            "Missing input for a device key operation"
        }
    }
}
