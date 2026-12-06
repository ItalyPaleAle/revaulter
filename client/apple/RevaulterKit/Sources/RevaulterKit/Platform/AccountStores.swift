import Foundation
internal import Revaulter

/// Identifies a paired account by its canonical server URL and user ID
public struct AccountKey: Hashable, Sendable, Codable {
    public let server: String
    public let userID: String

    public init(server: String, userID: String) {
        self.server = server
        self.userID = userID
    }

    /// Keychain account name; server URLs can't contain a newline
    var storageName: String {
        server + "\n" + userID
    }

    init?(storageName: String) {
        let parts = storageName.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else {
            return nil
        }
        self.server = String(parts[0])
        self.userID = String(parts[1])
    }

    /// The server's host, for compact labels
    public var host: String {
        URLComponents(string: server)?.host ?? server
    }
}

/// Stores each account's pinned anchor fingerprint in the Keychain
final class KeychainPinStore: NSObject, MobilePinStoreProtocol, @unchecked Sendable {
    static let service = "revaulter.anchor-pin"

    private let store: any SecureItemStore

    init(store: any SecureItemStore) {
        self.store = store
    }

    func getPin(_ server: String?, userID: String?, error: NSErrorPointer) -> String {
        do {
            let data = try store.data(service: Self.service, account: Self.name(server, userID))
            return data.map { String(decoding: $0, as: UTF8.self) } ?? ""
        } catch let caught {
            error?.pointee = caught as NSError
            return ""
        }
    }

    func setPin(_ server: String?, userID: String?, fingerprint: String?) throws {
        try store.set(Data((fingerprint ?? "").utf8), service: Self.service, account: Self.name(server, userID))
    }

    func deletePin(_ server: String?, userID: String?) throws {
        try store.remove(service: Self.service, account: Self.name(server, userID))
    }

    private static func name(_ server: String?, _ userID: String?) -> String {
        AccountKey(server: server ?? "", userID: userID ?? "").storageName
    }
}

/// Stores each paired account's state in the Keychain: credential ID, key handles, and cached names
/// The session token and wrapped keys never reach it; they stay in the Go core's memory
final class KeychainAccountStore: NSObject, MobileAccountStoreProtocol, @unchecked Sendable {
    static let service = "revaulter.account"

    private let store: any SecureItemStore

    init(store: any SecureItemStore) {
        self.store = store
    }

    /// Lists the accounts paired on this device
    func pairedAccounts() throws -> [AccountKey] {
        try store.accounts(service: Self.service).compactMap(AccountKey.init(storageName:))
    }

    func load(_ server: String?, userID: String?, error: NSErrorPointer) -> String {
        do {
            let data = try store.data(service: Self.service, account: Self.name(server, userID))
            return data.map { String(decoding: $0, as: UTF8.self) } ?? ""
        } catch let caught {
            error?.pointee = caught as NSError
            return ""
        }
    }

    func save(_ server: String?, userID: String?, stateJSON: String?) throws {
        try store.set(Data((stateJSON ?? "").utf8), service: Self.service, account: Self.name(server, userID))
    }

    func delete(_ server: String?, userID: String?) throws {
        try store.remove(service: Self.service, account: Self.name(server, userID))
    }

    private static func name(_ server: String?, _ userID: String?) -> String {
        AccountKey(server: server ?? "", userID: userID ?? "").storageName
    }
}
