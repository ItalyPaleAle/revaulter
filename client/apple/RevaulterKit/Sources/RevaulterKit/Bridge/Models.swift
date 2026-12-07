import Foundation

// JSON values exchanged with the Go core
// Binary fields are unpadded base64url and timestamps are Unix seconds unless noted otherwise

/// A pending request as the request list and stream report it
public struct RequestSummary: Codable, Sendable, Hashable, Identifiable {
    public var state: String
    public var status: String
    public var operation: String
    public var userId: String
    public var keyLabel: String
    public var algorithm: String
    public var requestor: String?
    public var requestorAuth: String?
    public var oidcIssuer: String?
    public var oidcSubject: String?
    public var date: Int64
    public var expiry: Int64
    public var note: String?

    public var id: String { state }

    public var isPending: Bool { status == "pending" }
    public var createdAt: Date { Date(timeIntervalSince1970: TimeInterval(date)) }
    public var expiresAt: Date { Date(timeIntervalSince1970: TimeInterval(expiry)) }

    public init(state: String, status: String, operation: String, userId: String, keyLabel: String, algorithm: String, requestor: String? = nil, requestorAuth: String? = nil, oidcIssuer: String? = nil, oidcSubject: String? = nil, date: Int64, expiry: Int64, note: String? = nil) {
        self.state = state
        self.status = status
        self.operation = operation
        self.userId = userId
        self.keyLabel = keyLabel
        self.algorithm = algorithm
        self.requestor = requestor
        self.requestorAuth = requestorAuth
        self.oidcIssuer = oidcIssuer
        self.oidcSubject = oidcSubject
        self.date = date
        self.expiry = expiry
        self.note = note
    }
}

/// A listed request with the exact JSON the Go core sent, which it expects back when opening and approving it
public struct ListedRequest: Sendable, Hashable, Identifiable {
    public let summary: RequestSummary
    public let json: String

    public var id: String { summary.state }

    init(json: String) throws {
        self.summary = try JSONCoding.decode(RequestSummary.self, from: json)
        self.json = json
    }

    init(summary: RequestSummary) throws {
        self.summary = summary
        self.json = try JSONCoding.encode(summary)
    }
}

public struct OIDCIssuer: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var displayName: String?
    public var issuer: String
    public var audience: String
    public var subject: String
    public var jwksUrl: String?
    public var createdAt: Int64
}

/// A trusted OIDC issuer to add; the Go core rejects unknown or missing fields
public struct NewOIDCIssuer: Codable, Sendable, Hashable {
    public var displayName: String
    public var issuer: String
    public var audience: String
    public var subject: String
    public var jwksUrl: String

    public init(displayName: String = "", issuer: String = "", audience: String = "", subject: String = "", jwksUrl: String = "") {
        self.displayName = displayName
        self.issuer = issuer
        self.audience = audience
        self.subject = subject
        self.jwksUrl = jwksUrl
    }
}

public struct RequestAuthMethods: Codable, Sendable, Hashable {
    public var requestKeyEnabled: Bool
    public var requestOidcEnabled: Bool
}

public struct SessionInfo: Codable, Sendable, Hashable {
    public var authenticated: Bool
    public var userId: String
    public var displayName: String
    public var requestKey: String?
    public var requestKeyEnabled: Bool
    public var requestOidcEnabled: Bool
    public var requestOidcIssuers: [OIDCIssuer]?
    public var anchorFingerprint: String?
    public var wrappedKeyEpoch: Int64
    public var allowedIps: [String]?
    public var ttl: Int?
    public var credentialWrappedKeyEpoch: Int64?
}

public struct Credential: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var credentialId: String
    public var type: String
    public var displayName: String
    public var wrappedKeyEpoch: Int64?
    public var wrappedKeyStale: Bool?
    public var createdAt: Int64
    public var lastUsedAt: Int64?

    public var isPasskey: Bool { type == "passkey" }
    public var isDevice: Bool { type == "device" }
}

public struct SigningKey: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var algorithm: String
    public var keyLabel: String
    public var published: Bool
    public var hasProof: Bool?
    /// RFC 3339 timestamp
    public var createdAt: String?
}

public struct SigningKeyDetail: Codable, Sendable, Hashable {
    public var id: String
    public var algorithm: String
    public var keyLabel: String
    public var published: Bool
    public var pem: String?
}

/// A signing key derived on this device, as a JWK and in PEM and OpenSSH formats
public struct DerivedSigningKey: Codable, Sendable, Hashable {
    public var id: String
    public var keyLabel: String
    public var algorithm: String
    /// Every signing JWK (EC, OKP, and AKP for ML-DSA) has only string members
    public var jwk: [String: String]?
    public var pem: String
    /// Empty for algorithms that have no OpenSSH form, such as ML-DSA
    public var sshPublicKey: String?

    /// The JWK as indented JSON with sorted members, for copying
    public var jwkJSON: String? {
        guard let jwk, !jwk.isEmpty else {
            return nil
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(jwk) else {
            return nil
        }
        return String(decoding: data, as: UTF8.self)
    }
}

public struct AuditEvent: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var createdAt: Int64
    public var eventType: String
    public var outcome: String
    public var authMethod: String?
    public var signingKeyId: String?
    public var credentialId: String?
    public var requestState: String?
    public var clientIp: String?
    public var userAgent: String?

    public var date: Date { Date(timeIntervalSince1970: TimeInterval(createdAt)) }
    public var succeeded: Bool { outcome == "success" }
}

public struct AuditEventPage: Codable, Sendable, Hashable {
    public var events: [AuditEvent]?
    public var nextCursor: String?
}

public struct PasswordChangeResult: Codable, Sendable, Hashable {
    public var rewrapped: [String]
    public var skipped: [String]
}

/// What a pairing payload contains, read before joining
public struct PairingDetails: Sendable, Hashable {
    public var payload: String
    public var server: String
    public var userID: String
    public var anchorFingerprint: String
    public var alreadyPaired: Bool
}
