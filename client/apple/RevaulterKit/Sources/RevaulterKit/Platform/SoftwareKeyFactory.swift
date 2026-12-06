#if DEBUG
import CryptoKit
import Foundation
internal import Revaulter

/// CryptoKit software keys with the same encodings as the device keys, for tests and DEBUG simulator builds only
/// The private keys are stored in the handles, so this factory is compiled out of Release builds
final class SoftwareKeyFactory: NSObject, MobileKeyFactoryProtocol, @unchecked Sendable {
    func createKeys() throws -> Data {
        let signES384 = P384.Signing.PrivateKey()
        let kaP384 = P384.KeyAgreement.PrivateKey()
        let signMLDSA87 = try MLDSA87.PrivateKey()
        let kemMLKEM1024 = try MLKEM1024.PrivateKey()

        let handles = DeviceKeyHandles(
            kind: .software,
            signES384: .init(key: signES384.rawRepresentation, publicKey: signES384.publicKey.x963Representation),
            kaP384: .init(key: kaP384.rawRepresentation, publicKey: kaP384.publicKey.x963Representation),
            signMLDSA87: .init(key: signMLDSA87.seedRepresentation, publicKey: signMLDSA87.publicKey.rawRepresentation),
            kemMLKEM1024: .init(key: kemMLKEM1024.seedRepresentation, publicKey: kemMLKEM1024.publicKey.rawRepresentation)
        )
        return try handles.encoded()
    }

    func loadKeys(_ handles: Data?) throws -> any MobileDeviceKeysProtocol {
        let decoded = try DeviceKeyHandles.decode(handles, expecting: .software)
        return try SoftwareDeviceKeys(handles: decoded)
    }

    func deleteKeys(_ handles: Data?) throws {}
}

final class SoftwareDeviceKeys: NSObject, MobileDeviceKeysProtocol, @unchecked Sendable {
    private let handles: DeviceKeyHandles
    private let signES384Key: P384.Signing.PrivateKey
    private let kaP384Key: P384.KeyAgreement.PrivateKey
    private let signMLDSA87Key: MLDSA87.PrivateKey
    private let kemMLKEM1024Key: MLKEM1024.PrivateKey

    init(handles: DeviceKeyHandles) throws {
        self.handles = handles
        signES384Key = try P384.Signing.PrivateKey(rawRepresentation: handles.signES384.key)
        kaP384Key = try P384.KeyAgreement.PrivateKey(rawRepresentation: handles.kaP384.key)
        signMLDSA87Key = try MLDSA87.PrivateKey(seedRepresentation: handles.signMLDSA87.key, publicKey: MLDSA87.PublicKey(rawRepresentation: handles.signMLDSA87.publicKey))
        kemMLKEM1024Key = try MLKEM1024.PrivateKey(seedRepresentation: handles.kemMLKEM1024.key, publicKey: MLKEM1024.PublicKey(rawRepresentation: handles.kemMLKEM1024.publicKey))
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
        try signES384Key.signature(for: message ?? Data()).rawRepresentation
    }

    func signMLDSA87(_ message: Data?) throws -> Data {
        try signMLDSA87Key.signature(for: message ?? Data())
    }

    func ecdhP384(_ ephemeralPublicKey: Data?) throws -> Data {
        guard let ephemeralPublicKey else {
            throw DeviceKeyError.missingInput
        }
        let publicKey = try P384.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey)
        let secret = try kaP384Key.sharedSecretFromKeyAgreement(with: publicKey)
        return secret.withUnsafeBytes { Data($0) }
    }

    func decapsulateMLKEM1024(_ ciphertext: Data?) throws -> Data {
        guard let ciphertext else {
            throw DeviceKeyError.missingInput
        }
        let secret = try kemMLKEM1024Key.decapsulate(ciphertext)
        return secret.withUnsafeBytes { Data($0) }
    }
}
#endif
