import CryptoKit
import Foundation
import LocalAuthentication
import Revaulter
import Testing
@testable import RevaulterKit

@Suite("Device keys")
struct DeviceKeysTests {
    @Test func softwareKeysPassTheGoSelfCheck() throws {
        let factory = SoftwareKeyFactory()
        let handles = try factory.createKeys()
        let keys = try factory.loadKeys(handles)

        var error: NSError?
        let ok = MobileCheckDeviceKeys(keys, &error)
        #expect(error == nil, "\(error?.localizedDescription ?? "")")
        #expect(ok)
    }

    @Test func publicKeysUseTheDeviceKeyEncodings() throws {
        let factory = SoftwareKeyFactory()
        let keys = try factory.loadKeys(try factory.createKeys())

        // P-384 keys are 97-byte uncompressed points, ML-DSA-87 and ML-KEM-1024 keys their raw encodings
        #expect(try keys.signES384PublicKey().count == 97)
        #expect(try keys.signES384PublicKey().first == 0x04)
        #expect(try keys.kaP384PublicKey().count == 97)
        #expect(try keys.signMLDSA87PublicKey().count == 2592)
        #expect(try keys.kemMLKEM1024PublicKey().count == 1568)

        // Signatures are raw r||s and verify over SHA-384 of the message
        let message = Data("revaulter/v2/device-login\nv=1".utf8)
        let signature = try keys.signES384(message)
        #expect(signature.count == 96)
        let publicKey = try P384.Signing.PublicKey(x963Representation: keys.signES384PublicKey())
        #expect(publicKey.isValidSignature(try P384.Signing.ECDSASignature(rawRepresentation: signature), for: message))

        // ML-DSA-87 signs with an empty context
        let mldsa = try MLDSA87.PublicKey(rawRepresentation: keys.signMLDSA87PublicKey())
        let mldsaSignature = try keys.signMLDSA87(message)
        #expect(mldsaSignature.count == 4627)
        #expect(mldsa.isValidSignature(mldsaSignature, for: message))
        #expect(mldsa.isValidSignature(mldsaSignature, for: message, context: Data()))

        // ECDH returns the 48-byte x-coordinate
        let ephemeral = P384.KeyAgreement.PrivateKey()
        let secret = try keys.ecdhP384(ephemeral.publicKey.x963Representation)
        let expected = try ephemeral.sharedSecretFromKeyAgreement(with: P384.KeyAgreement.PublicKey(x963Representation: keys.kaP384PublicKey()))
        #expect(secret == expected.withUnsafeBytes { Data($0) })
        #expect(secret.count == 48)

        // ML-KEM-1024 decapsulation returns the 32-byte shared secret
        let kem = try MLKEM1024.PublicKey(rawRepresentation: keys.kemMLKEM1024PublicKey())
        let encapsulated = try kem.encapsulate()
        let decapsulated = try keys.decapsulateMLKEM1024(encapsulated.encapsulated)
        #expect(decapsulated == encapsulated.sharedSecret.withUnsafeBytes { Data($0) })
        #expect(decapsulated.count == 32)
    }

    @Test func handlesRoundTripAndRejectTheOtherKind() throws {
        let factory = SoftwareKeyFactory()
        let handles = try factory.createKeys()
        let decoded = try DeviceKeyHandles.decode(handles, expecting: .software)
        #expect(decoded.v == DeviceKeyHandles.currentVersion)
        #expect(try decoded.encoded() == handles)

        // Software handles never load as Secure Enclave keys, and the other way around
        let secureEnclave = SecureEnclaveKeyFactory(authenticator: DeviceAuthenticator())
        #expect(throws: DeviceKeyError.self) {
            try secureEnclave.loadKeys(handles)
        }

        var other = decoded
        other.kind = .secureEnclave
        #expect(throws: DeviceKeyError.self) {
            try factory.loadKeys(try other.encoded())
        }

        #expect(throws: DeviceKeyError.self) {
            try factory.loadKeys(Data("not JSON".utf8))
        }
        #expect(throws: DeviceKeyError.self) {
            try factory.loadKeys(nil)
        }
    }

    @Test func accessControlRequiresUserPresence() throws {
        // Creating the access control needs no Secure Enclave, so it runs everywhere
        _ = try SecureEnclaveKeyFactory.accessControl(secureEnclave: true)
        _ = try SecureEnclaveKeyFactory.accessControl(secureEnclave: false)
    }

    @Test func secureEnclaveFactoryRejectsHandlesItCantReadOnDelete() throws {
        // Decoding fails before any Keychain access, so this runs without entitlements
        let secureEnclave = SecureEnclaveKeyFactory(authenticator: DeviceAuthenticator())
        let software = try SoftwareKeyFactory().createKeys()
        #expect(throws: DeviceKeyError.self) {
            try secureEnclave.deleteKeys(software)
        }
        #expect(throws: DeviceKeyError.self) {
            try secureEnclave.deleteKeys(Data("not JSON".utf8))
        }
        #expect(throws: DeviceKeyError.self) {
            try secureEnclave.deleteKeys(nil)
        }
    }

    @Test func authenticatorWithoutUserPresenceNeverPrompts() async throws {
        let authenticator = DeviceAuthenticator(requiresUserPresence: false)
        try await authenticator.authenticate(reason: "test")
        #expect(try authenticator.contextForKeyOperation(reason: "test") == nil)
        #expect(!authenticator.isFresh)
    }

    @Test func authenticatorReusesContextWithinWindowAndBridgesCancellation() async throws {
        final class Clock: @unchecked Sendable {
            private let lock = NSLock()
            private var value = Date(timeIntervalSince1970: 1_700_000_000)
            var prompts = 0
            var shouldCancel = false

            func now() -> Date {
                lock.withLock { value }
            }

            func advance(_ seconds: TimeInterval) {
                lock.withLock { value = value.addingTimeInterval(seconds) }
            }

            func recordPrompt() throws {
                try lock.withLock {
                    prompts += 1
                    if shouldCancel {
                        throw LAError(.userCancel)
                    }
                }
            }
        }

        let clock = Clock()
        let authenticator = DeviceAuthenticator(
            requiresUserPresence: true,
            now: { clock.now() },
            evaluateAsync: { _, _ in try clock.recordPrompt() },
            evaluateSync: { _, _ in try clock.recordPrompt() }
        )

        #expect(!authenticator.isFresh)
        try await authenticator.authenticateIfNeeded(reason: "Unlock")
        #expect(authenticator.isFresh)
        #expect(clock.prompts == 1)

        // Calls within the 5-minute window reuse the evaluated LAContext without prompting again
        clock.advance(299)
        try await authenticator.authenticateIfNeeded(reason: "Confirm")
        _ = try authenticator.contextForKeyOperation(reason: "Sign")
        #expect(clock.prompts == 1)

        // At 300 seconds the context expires and prompts again
        clock.advance(1)
        #expect(!authenticator.isFresh)
        _ = try authenticator.contextForKeyOperation(reason: "Refresh")
        #expect(clock.prompts == 2)
        #expect(authenticator.isFresh)

        // Invalidating drops the context immediately, and user cancellation preserves the canceled code across gobind
        authenticator.invalidate()
        #expect(!authenticator.isFresh)
        clock.shouldCancel = true
        do {
            _ = try authenticator.contextForKeyOperation(reason: "Sign")
            Issue.record("expected cancellation")
        } catch {
            #expect(RevaulterError(error).isCancellation)
        }
    }

    @Test func authenticatorDropsPromptsThatFinishAfterInvalidate() async throws {
        final class Box: @unchecked Sendable {
            var authenticator: DeviceAuthenticator?
        }

        // Each prompt is interrupted by a lock, then completes as if the user authenticated anyway
        let box = Box()
        let authenticator = DeviceAuthenticator(
            requiresUserPresence: true,
            evaluateAsync: { _, _ in box.authenticator?.invalidate() },
            evaluateSync: { _, _ in box.authenticator?.invalidate() }
        )
        box.authenticator = authenticator

        do throws(RevaulterError) {
            try await authenticator.authenticate(reason: "Unlock")
            Issue.record("expected cancellation")
        } catch {
            #expect(error.isCancellation)
        }
        #expect(!authenticator.isFresh)

        do {
            _ = try authenticator.contextForKeyOperation(reason: "Sign")
            Issue.record("expected cancellation")
        } catch {
            #expect(RevaulterError(error).isCancellation)
        }
        #expect(!authenticator.isFresh)
    }
}
