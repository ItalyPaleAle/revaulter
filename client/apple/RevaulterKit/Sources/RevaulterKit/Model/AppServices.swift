import Foundation
internal import Revaulter

/// Where the app keeps each account's device keys
public enum KeyStorage: Sendable {
    /// The Secure Enclave, required by every Release build
    case secureEnclave
    #if DEBUG
    /// CryptoKit software keys, for DEBUG builds on the iOS Simulator, which has no Secure Enclave
    case simulatorSoftwareKeys
    #endif
}

/// The Go client and the platform services it runs on
final class AppServices: Sendable {
    let client: MobileClient
    let authenticator: DeviceAuthenticator
    let accountStore: KeychainAccountStore
    let keyStorage: KeyStorage

    init(
        keyStorage: KeyStorage,
        authenticator: DeviceAuthenticator? = nil,
        itemStore: any SecureItemStore = KeychainItemStore(),
        transport: URLSessionTransport = URLSessionTransport()
    ) throws(RevaulterError) {
        let resolvedAuthenticator: DeviceAuthenticator
        let keyFactory: any MobileKeyFactoryProtocol
        switch keyStorage {
        case .secureEnclave:
            resolvedAuthenticator = authenticator ?? DeviceAuthenticator()
            keyFactory = SecureEnclaveKeyFactory(authenticator: resolvedAuthenticator)
        #if DEBUG
        case .simulatorSoftwareKeys:
            resolvedAuthenticator = authenticator ?? DeviceAuthenticator(requiresUserPresence: false)
            keyFactory = SoftwareKeyFactory()
        #endif
        }

        let accountStore = KeychainAccountStore(store: itemStore)
        let pinStore = KeychainPinStore(store: itemStore)
        var error: NSError?
        let client = MobileNewClient(transport, keyFactory, pinStore, accountStore, &error)
        guard let client, error == nil else {
            throw RevaulterError(error ?? NSError(domain: "revaulter", code: 1))
        }

        self.client = client
        self.authenticator = resolvedAuthenticator
        self.accountStore = accountStore
        self.keyStorage = keyStorage
    }

    /// True if this device can create the keys pairing needs
    var canCreateKeys: Bool {
        switch keyStorage {
        case .secureEnclave:
            SecureEnclaveKeyFactory.isAvailable
        #if DEBUG
        case .simulatorSoftwareKeys:
            true
        #endif
        }
    }

    var usesSoftwareKeys: Bool {
        switch keyStorage {
        case .secureEnclave:
            false
        #if DEBUG
        case .simulatorSoftwareKeys:
            true
        #endif
        }
    }
}
