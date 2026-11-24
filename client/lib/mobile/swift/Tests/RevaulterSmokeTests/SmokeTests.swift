import CryptoKit
import Foundation
import Revaulter
import Testing

/// In-memory CryptoKit keys matching the Secure Enclave key encodings (uncompressed P-256 points, raw ML-DSA/ML-KEM public keys, and raw r||s signatures)
final class SoftwareDeviceKeys: NSObject, MobileDeviceKeysProtocol {
    let signP256Key = P256.Signing.PrivateKey()
    let kaP256Key = P256.KeyAgreement.PrivateKey()
    let signMLDSA65Key: MLDSA65.PrivateKey
    let kemMLKEM768Key: MLKEM768.PrivateKey

    init(mlDSA65: MLDSA65.PrivateKey, mlKEM768: MLKEM768.PrivateKey) {
        signMLDSA65Key = mlDSA65
        kemMLKEM768Key = mlKEM768
    }

    static func generate() throws -> SoftwareDeviceKeys {
        SoftwareDeviceKeys(mlDSA65: try MLDSA65.PrivateKey(), mlKEM768: try MLKEM768.PrivateKey())
    }

    func signP256PublicKey() throws -> Data {
        signP256Key.publicKey.x963Representation
    }

    func kaP256PublicKey() throws -> Data {
        kaP256Key.publicKey.x963Representation
    }

    func signMLDSA65PublicKey() throws -> Data {
        signMLDSA65Key.publicKey.rawRepresentation
    }

    func kemMLKEM768PublicKey() throws -> Data {
        kemMLKEM768Key.publicKey.rawRepresentation
    }

    func signP256(_ message: Data?) throws -> Data {
        try signP256Key.signature(for: message ?? Data()).rawRepresentation
    }

    func signMLDSA65(_ message: Data?) throws -> Data {
        try signMLDSA65Key.signature(for: message ?? Data())
    }

    func ecdh(_ ephemeralPublicKey: Data?) throws -> Data {
        let publicKey = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey ?? Data())
        let secret = try kaP256Key.sharedSecretFromKeyAgreement(with: publicKey)
        return secret.withUnsafeBytes { Data($0) }
    }

    func decapsulate(_ ciphertext: Data?) throws -> Data {
        let secret = try kemMLKEM768Key.decapsulate(ciphertext ?? Data())
        return secret.withUnsafeBytes { Data($0) }
    }
}

/// No-op platform stubs for offline Client tests
final class UnusedTransport: NSObject, MobileTransportProtocol {
    func `do`(_ request: MobileHTTPRequest?) throws -> MobileHTTPResponse {
        throw URLError(.notConnectedToInternet)
    }

    func stream(_ request: MobileHTTPRequest?, handler: (any MobileLineHandlerProtocol)?) throws -> MobileHTTPResponse {
        throw URLError(.notConnectedToInternet)
    }

    func cancel(_ requestID: Int64) {}
}

final class UnusedKeyFactory: NSObject, MobileKeyFactoryProtocol {
    func createKeys() throws -> Data {
        throw CocoaError(.featureUnsupported)
    }

    func loadKeys(_ handles: Data?) throws -> any MobileDeviceKeysProtocol {
        throw CocoaError(.featureUnsupported)
    }

    func deleteKeys(_ handles: Data?) throws {}
}

final class EmptyPinStore: NSObject, MobilePinStoreProtocol {
    func getPin(_ server: String?, userID: String?, error: NSErrorPointer) -> String {
        ""
    }

    func setPin(_ server: String?, userID: String?, fingerprint: String?) throws {}

    func deletePin(_ server: String?, userID: String?) throws {}
}

final class EmptyAccountStore: NSObject, MobileAccountStoreProtocol {
    func load(_ server: String?, userID: String?, error: NSErrorPointer) -> String {
        ""
    }

    func save(_ server: String?, userID: String?, stateJSON: String?) throws {}

    func delete(_ server: String?, userID: String?) throws {}
}

@Test func cryptoKitDeviceKeysSelfCheck() throws {
    var error: NSError?
    let ok = MobileCheckDeviceKeys(try SoftwareDeviceKeys.generate(), &error)
    #expect(error == nil, "\(error?.localizedDescription ?? "")")
    #expect(ok)
}

@Test func errorCodesAreExtracted() throws {
    var error: NSError?
    let ok = MobileCheckDeviceKeys(nil, &error)
    #expect(!ok)

    let message = try #require(error).localizedDescription
    #expect(MobileErrorCode(message) == MobileErrorCodeOther)
    #expect(MobileErrorMessage(message) == "missing device keys")
}

@Test func openUnpairedAccountFails() throws {
    var error: NSError?
    let client = try #require(MobileNewClient(UnusedTransport(), UnusedKeyFactory(), EmptyPinStore(), EmptyAccountStore(), &error))

    var thrown: Error?
    do {
        _ = try client.open("https://revaulter.example.com", userID: "user-1")
    } catch {
        thrown = error
    }

    let message = try #require(thrown as NSError?).localizedDescription
    #expect(MobileErrorCode(message) == MobileErrorCodeNoAccount)
}

final class MockInfoTransport: NSObject, MobileTransportProtocol {
    var seenURL: String?

    func `do`(_ request: MobileHTTPRequest?) throws -> MobileHTTPResponse {
        seenURL = request?.url
        let body = Data(#"{"product":"revaulter","apiVersion":2,"hasIntegrity":false}"#.utf8)
        return MobileNewHTTPResponse(200, #"{"Content-Type":"application/json"}"#, body)!
    }

    func stream(_ request: MobileHTTPRequest?, handler: (any MobileLineHandlerProtocol)?) throws -> MobileHTTPResponse {
        throw URLError(.unsupportedURL)
    }

    func cancel(_ requestID: Int64) {}
}

@Test func formatFingerprintAndTransportBridge() throws {
    var fpErr: NSError?
    let fp = MobileFormatAnchorFingerprint(String(repeating: "ab", count: 32), &fpErr)
    #expect(fpErr == nil)
    #expect(fp.hasPrefix("ABAB ABAB ABAB ABAB\n"))

    let transport = MockInfoTransport()
    let pinStore = EmptyPinStore()
    let accountStore = EmptyAccountStore()
    var err: NSError?
    let client = try #require(MobileNewClient(transport, UnusedKeyFactory(), pinStore, accountStore, &err))
    #expect(err == nil)
    _ = client
}
