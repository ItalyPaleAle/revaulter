import CryptoKit
import Foundation
import LocalAuthentication
import Security
internal import Revaulter

/// Creates and loads the four device keys
/// The ML-DSA-87 and ML-KEM-1024 keys live in the Secure Enclave, which has no P-384 keys, so the two P-384 keys are device-only Keychain items
/// Every key requires user presence (Face ID, Touch ID, or the device passcode), never leaves this device, and is invalidated if the passcode is removed
/// There is no fallback: creating keys fails where the Secure Enclave is missing, including the iOS Simulator
final class SecureEnclaveKeyFactory: NSObject, MobileKeyFactoryProtocol, @unchecked Sendable {
    let authenticator: DeviceAuthenticator
    private let keychain = DeviceKeychain()

    init(authenticator: DeviceAuthenticator) {
        self.authenticator = authenticator
    }

    static var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    func createKeys() throws -> Data {
        guard Self.isAvailable else {
            throw DeviceKeyError.secureEnclaveUnavailable
        }

        let signMLDSA87 = try SecureEnclave.MLDSA87.PrivateKey(accessControl: Self.accessControl(secureEnclave: true))
        let kemMLKEM1024 = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: Self.accessControl(secureEnclave: true))

        // The P-384 keys are generated in memory, then stored with the same protection as the Secure Enclave keys
        let signES384 = P384.Signing.PrivateKey()
        let kaP384 = P384.KeyAgreement.PrivateKey()
        var stored: [Data] = []
        do {
            let signES384Name = try keychain.add(signES384.rawRepresentation)
            stored.append(signES384Name)
            let kaP384Name = try keychain.add(kaP384.rawRepresentation)
            stored.append(kaP384Name)

            let handles = DeviceKeyHandles(
                kind: .secureEnclave,
                signES384: .init(key: signES384Name, publicKey: signES384.publicKey.x963Representation),
                kaP384: .init(key: kaP384Name, publicKey: kaP384.publicKey.x963Representation),
                signMLDSA87: .init(key: signMLDSA87.dataRepresentation, publicKey: signMLDSA87.publicKey.rawRepresentation),
                kemMLKEM1024: .init(key: kemMLKEM1024.dataRepresentation, publicKey: kemMLKEM1024.publicKey.rawRepresentation)
            )
            return try handles.encoded()
        } catch {
            // Don't leave Keychain items behind for keys that were never handed to the Go core
            for name in stored {
                try? keychain.remove(name)
            }
            throw error
        }
    }

    func loadKeys(_ handles: Data?) throws -> any MobileDeviceKeysProtocol {
        let decoded = try DeviceKeyHandles.decode(handles, expecting: .secureEnclave)
        return SecureEnclaveDeviceKeys(handles: decoded, authenticator: authenticator, keychain: keychain)
    }

    func deleteKeys(_ handles: Data?) throws {
        let decoded = try DeviceKeyHandles.decode(handles, expecting: .secureEnclave)

        // Secure Enclave keys made with CryptoKit aren't stored in the Keychain
        // Each of their handles is the key encrypted by the Secure Enclave, so dropping it with the account state deletes the key
        // The P-384 keys are Keychain items, which must be removed explicitly
        // Try both even if the first fails, so one failure doesn't leave the other key behind
        var firstError: (any Error)?
        for name in [decoded.signES384.key, decoded.kaP384.key] {
            do {
                try keychain.remove(name)
            } catch {
                firstError = firstError ?? error
            }
        }
        if let firstError {
            throw firstError
        }
    }

    /// Keys are usable only on this device, while a passcode is set, after the user authenticates
    /// Secure Enclave keys also need privateKeyUsage, which Keychain items don't accept
    static func accessControl(secureEnclave: Bool) throws -> SecAccessControl {
        var flags: SecAccessControlCreateFlags = [.userPresence]
        if secureEnclave {
            flags.insert(.privateKeyUsage)
        }

        var error: Unmanaged<CFError>?
        let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &error)
        guard let access else {
            if let error {
                throw error.takeRetainedValue() as any Error
            }
            throw DeviceKeyError.invalidHandles
        }
        return access
    }
}

/// Performs private-key operations with the Secure Enclave and the Keychain, through the authenticator's shared LAContext
final class SecureEnclaveDeviceKeys: NSObject, MobileDeviceKeysProtocol, @unchecked Sendable {
    private let handles: DeviceKeyHandles
    private let authenticator: DeviceAuthenticator
    private let keychain: DeviceKeychain

    init(handles: DeviceKeyHandles, authenticator: DeviceAuthenticator, keychain: DeviceKeychain) {
        self.handles = handles
        self.authenticator = authenticator
        self.keychain = keychain
    }

    func signES384PublicKey() throws -> Data {
        handles.signES384.publicKey
    }

    func kaP384PublicKey() throws -> Data {
        handles.kaP384.publicKey
    }

    func signMLDSA87PublicKey() throws -> Data {
        handles.signMLDSA87.publicKey
    }

    func kemMLKEM1024PublicKey() throws -> Data {
        handles.kemMLKEM1024.publicKey
    }

    func signES384(_ message: Data?) throws -> Data {
        let key = try keychain.withKey(handles.signES384.key, context: context()) { raw in
            try P384.Signing.PrivateKey(rawRepresentation: raw)
        }
        // CryptoKit hashes the message with SHA-384 and returns the raw r||s signature
        return try key.signature(for: message ?? Data()).rawRepresentation
    }

    func signMLDSA87(_ message: Data?) throws -> Data {
        let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: handles.signMLDSA87.key, authenticationContext: context())
        // Pure ML-DSA-87 with an empty context string
        return try key.signature(for: message ?? Data())
    }

    func ecdhP384(_ ephemeralPublicKey: Data?) throws -> Data {
        guard let ephemeralPublicKey else {
            throw DeviceKeyError.missingInput
        }
        let publicKey = try P384.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey)
        let key = try keychain.withKey(handles.kaP384.key, context: context()) { raw in
            try P384.KeyAgreement.PrivateKey(rawRepresentation: raw)
        }
        // The shared secret is the 48-byte x-coordinate
        let secret = try key.sharedSecretFromKeyAgreement(with: publicKey)
        return secret.withUnsafeBytes { Data($0) }
    }

    func decapsulateMLKEM1024(_ ciphertext: Data?) throws -> Data {
        guard let ciphertext else {
            throw DeviceKeyError.missingInput
        }
        let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: handles.kemMLKEM1024.key, authenticationContext: context())
        let secret = try key.decapsulate(ciphertext)
        return secret.withUnsafeBytes { Data($0) }
    }

    private func context() throws -> LAContext? {
        try authenticator.contextForKeyOperation(reason: String(localized: "Use your Revaulter device key"))
    }
}

/// Device-only Keychain items that hold the raw P-384 device keys, named by random UUIDs
/// Each item has the same access control as the Secure Enclave keys, so reading one needs the user, and the shared LAContext covers it without another prompt
struct DeviceKeychain: Sendable {
    static let service = "revaulter.device-key"

    /// Stores a raw private key as a new item and returns the item's name
    func add(_ secret: Data) throws -> Data {
        let name = UUID().uuidString
        var query = baseQuery(name: name)
        query[kSecValueData as String] = secret
        query[kSecAttrAccessControl as String] = try SecureEnclaveKeyFactory.accessControl(secureEnclave: false)

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw Self.bridged(status)
        }
        return Data(name.utf8)
    }

    /// Reads a raw private key and passes it to body, then wipes this copy of it
    func withKey<T>(_ name: Data, context: LAContext?, _ body: (Data) throws -> T) throws -> T {
        var query = try baseQuery(name: Self.itemName(name))
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, var secret = result as? Data else {
            throw Self.bridged(status == errSecSuccess ? errSecInternalError : status)
        }
        defer {
            secret.resetBytes(in: 0..<secret.count)
        }
        return try body(secret)
    }

    func remove(_ name: Data) throws {
        let status = SecItemDelete(try baseQuery(name: Self.itemName(name)) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw Self.bridged(status)
        }
    }

    /// Item names are UUIDs, so anything else means the handles are corrupt
    private static func itemName(_ name: Data) throws -> String {
        guard let string = String(data: name, encoding: .utf8), UUID(uuidString: string) != nil else {
            throw DeviceKeyError.invalidHandles
        }
        return string
    }

    /// Keeps the canceled and keychain codes when the error crosses gobind
    private static func bridged(_ status: OSStatus) -> NSError {
        if status == errSecUserCanceled {
            return RevaulterError(code: .canceled, detail: "").bridgeError
        }
        return RevaulterError(KeychainError(status: status)).bridgeError
    }

    private func baseQuery(name: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: name,
            kSecAttrSynchronizable as String: false,
            // Use the iOS-style keychain on the Mac too, which supports ThisDeviceOnly items and access control
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
