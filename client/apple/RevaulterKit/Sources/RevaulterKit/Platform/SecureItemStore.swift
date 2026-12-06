import Foundation
import Security

/// Stores small secrets by service and account name
public protocol SecureItemStore: Sendable {
    func data(service: String, account: String) throws -> Data?
    func set(_ data: Data, service: String, account: String) throws
    func remove(service: String, account: String) throws
    /// Returns the account names of every item in service
    func accounts(service: String) throws -> [String]
}

/// Keychain generic passwords that never leave this device: they aren't synced, backed up, or readable while the device is locked
public struct KeychainItemStore: SecureItemStore {
    public init() {}

    public func data(service: String, account: String) throws -> Data? {
        var query = baseQuery(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            return result as? Data
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainError(status: status)
        }
    }

    public func set(_ data: Data, service: String, account: String) throws {
        let query = baseQuery(service: service, account: account)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]

        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        switch status {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            var add = query
            add.merge(attributes) { _, new in new }
            let addStatus = SecItemAdd(add as CFDictionary, nil)
            switch addStatus {
            case errSecSuccess:
                return
            case errSecDuplicateItem:
                let retryStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
                guard retryStatus == errSecSuccess else {
                    throw KeychainError(status: retryStatus)
                }
            default:
                throw KeychainError(status: addStatus)
            }
        default:
            throw KeychainError(status: status)
        }
    }

    public func remove(service: String, account: String) throws {
        let status = SecItemDelete(baseQuery(service: service, account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status)
        }
    }

    public func accounts(service: String) throws -> [String] {
        var query = baseQuery(service: service, account: nil)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            let items = result as? [[String: Any]] ?? []
            return items.compactMap { $0[kSecAttrAccount as String] as? String }
        case errSecItemNotFound:
            return []
        default:
            throw KeychainError(status: status)
        }
    }

    private func baseQuery(service: String, account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false,
            // Use the iOS-style keychain on the Mac too, which supports ThisDeviceOnly items
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        return query
    }
}

public struct KeychainError: LocalizedError, Sendable {
    public let status: OSStatus

    public var errorDescription: String? {
        let message = SecCopyErrorMessageString(status, nil) as String?
        return message ?? "Keychain error \(status)"
    }
}

/// An in-memory store for tests and previews
public final class InMemoryItemStore: SecureItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: [String: Data]] = [:]

    public init() {}

    public func data(service: String, account: String) throws -> Data? {
        lock.withLock { items[service]?[account] }
    }

    public func set(_ data: Data, service: String, account: String) throws {
        lock.withLock {
            items[service, default: [:]][account] = data
        }
    }

    public func remove(service: String, account: String) throws {
        lock.withLock {
            _ = items[service]?.removeValue(forKey: account)
        }
    }

    public func accounts(service: String) throws -> [String] {
        lock.withLock {
            items[service].map { Array($0.keys) } ?? []
        }
    }
}
