export type V2ResponseEnvelope = {
    transportAlg: 'mlkem1024p384+a256gcm'
    kemCiphertext: string
    nonce: string
    ciphertext: string
    resultType?: string
}

export type V2RequestCreateBody = {
    keyLabel: string
    algorithm: string
    timeout?: string
    note?: string
    requestEncAlg: string
    kemCiphertext: string
    encryptedPayloadNonce: string
    encryptedPayload: string
}

export type V2RequestPayloadInner = {
    value: string
    nonce?: string
    tag?: string
    additionalData?: string
    clientTransportKey: string
    verificationCode?: string
}

export type V2RequestEncEnvelope = {
    kemCiphertext: string
    nonce: string
    ciphertext: string
}

export type V2Operation = 'encrypt' | 'decrypt' | 'sign'

export type V2RequestorAuth = 'requestKey' | 'oidc'

export type V2PendingRequestItem = {
    state: string
    status: 'pending' | 'completed' | 'canceled' | 'expired' | 'removed'
    operation: V2Operation
    userId: string
    keyLabel: string
    algorithm: string
    requestor?: string
    requestorAuth?: V2RequestorAuth
    oidcIssuer?: string
    oidcSubject?: string
    date: number
    expiry: number
    note?: string
}

export type V2RequestDetail = {
    state: string
    status: string
    operation: V2Operation
    userId: string
    keyLabel: string
    algorithm: string
    requestor?: string
    requestorAuth?: V2RequestorAuth
    oidcIssuer?: string
    oidcSubject?: string
    date: number
    expiry: number
    note?: string
    encryptedRequest: V2RequestEncEnvelope
}

export type V2EcdsaSigningAlgorithm = 'ES256' | 'ES384' | 'ES512'

// JWA pairs each curve with one algorithm: P-256 with ES256, P-384 with ES384, and P-521 with ES512
export type V2EcSigningJwk = {
    kty: 'EC'
    crv: 'P-256' | 'P-384' | 'P-521'
    x: string
    y: string
    alg?: V2EcdsaSigningAlgorithm
    use?: 'sig'
    kid?: string
}

export type V2Ed25519SigningJwk = {
    kty: 'OKP'
    crv: 'Ed25519'
    x: string
    alg?: 'EdDSA'
    use?: 'sig'
    kid?: string
}

export type V2MlDsaSigningAlgorithm = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'

// AKP JWKs carry the raw FIPS 204 public key, and require `alg`, because the key alone doesn't say which parameter set it's for
export type V2AkpSigningJwk = {
    kty: 'AKP'
    alg: V2MlDsaSigningAlgorithm
    pub: string
    use?: 'sig'
    kid?: string
}

export type V2SigningJwk = V2EcSigningJwk | V2Ed25519SigningJwk | V2AkpSigningJwk

export type V2PublishedSigningKey = {
    id: string
    algorithm: string
    keyLabel: string
    published: boolean
    hasProof: boolean
    possessionVerified: boolean
    createdAt: string
    updatedAt: string
}

// Anchor and key-possession signatures authorizing signing-key publication
export type V2SigningKeyPublicationProof = {
    publicationPayload: string
    publicationSignatureEs384: string
    publicationSignatureMldsa87: string
    possessionSignature: string
}

export type DerivedSigningKey = {
    keyLabel: string
    algorithm: string
    jwk: V2SigningJwk
    pem: string
    sshPublicKey: string
    id: string
}

export type Argon2idCost = {
    m: number
    t: number
    p: number
}

export type V2RegisterBeginResponse = {
    challengeId: string
    challenge: string
    expiresAt: number
    mode: string
    options?: unknown
    basePrfSalt: string
}

/** Which credentials the CLI can use to authenticate requests */
export type V2RequestAuthMethods = {
    requestKeyEnabled: boolean
    requestOidcEnabled: boolean
}

/** A trusted OIDC issuer, whose JWTs the CLI can use as request credentials */
export type V2RequestOIDCIssuer = {
    id: string
    displayName?: string
    issuer: string
    audience: string
    subject: string
    jwksUrl?: string
    createdAt: number
}

export type V2AuthSessionInfo = {
    userId: string
    displayName: string
    requestKey: string
    requestKeyEnabled: boolean
    requestOidcEnabled: boolean
    requestOidcIssuers: V2RequestOIDCIssuer[]
    anchorFingerprint: string
    wrappedKeyEpoch: number
    allowedIps: string[]
    ttl: number
    credentialWrappedKeyEpoch: number
    // User's pubkey bundle version (0 before v3 migration)
    pubkeyBundleVersion: number
}

/** The public key bundle the server presents to the CLI, signed by the user's anchor */
export type V2PubkeyBundle = {
    userId: string
    requestEncAlg: string
    requestEncPubkey: string
    anchorEs384PublicKey: string
    anchorMldsa87PublicKey: string
    pubkeyBundleVersion: number
    pubkeyBundleSignatureEs384: string
    pubkeyBundleSignatureMldsa87: string
}

export type V2LoginBeginResponse = {
    challengeId: string
    challenge: string
    expiresAt: number
    mode: string
    options?: unknown
    basePrfSalt: string
}

export type V2LoginFinishResponse = {
    authenticated: boolean
    session?: V2AuthSessionInfo
    wrappedPrimaryKey?: string
    wrappedAnchorKey?: string
    credentialWrappedKeyEpoch?: number
    wrappedKeyStale: boolean
}

export type V2SessionResponse = {
    authenticated: boolean
    userId: string
    displayName: string
    requestKey: string
    requestKeyEnabled: boolean
    requestOidcEnabled: boolean
    requestOidcIssuers: V2RequestOIDCIssuer[]
    anchorFingerprint: string
    wrappedKeyEpoch: number
    allowedIps: string[]
    ttl: number
    credentialWrappedKeyEpoch: number
    pubkeyBundleVersion: number
}

/** A passkey is a WebAuthn credential, and a device is a native app's keys, added by pairing */
export type V2CredentialType = 'passkey' | 'device'

/** The four public keys of a device credential, each base64url-encoded */
export type V2DevicePublicKeys = {
    signEs384: string
    kaP384: string
    signMldsa87: string
    kemMlkem1024: string
}

export type V2CredentialItem = {
    // Record ID, used by the rename and delete endpoints
    id: string
    // WebAuthn credential ID for passkeys, or the ID the device generated when pairing
    credentialId: string
    type: V2CredentialType
    displayName: string
    wrappedKeyEpoch: number
    wrappedKeyStale: boolean
    createdAt: number
    lastUsedAt: number

    // Set for devices only, so clients can verify a device's attestation before wrapping keys for it
    publicKeys?: V2DevicePublicKeys
    attestationPayload?: string
    attestationSignatureEs384?: string
    attestationSignatureMldsa87?: string
}

/** One device's new wrappers in a wrapped-key update, signed by the anchor over the same confirmation challenge */
export type V2DeviceWrappedKeyUpdate = {
    credentialId: string
    wrappedPrimaryKey: string
    wrappedAnchorKey: string
    signatureEs384: string
    signatureMldsa87: string
}

/** Pairing session statuses, which only move forward: created, hello, nonce, completed */
export type V2PairingStatus = 'created' | 'hello' | 'nonce' | 'completed' | 'canceled' | 'expired'

/** The new device's reply to the pairing payload, mirroring internal/protocolv2.PairingHello */
export type V2PairingHello = {
    deviceName: string
    credentialId: string
    publicKeys: V2DevicePublicKeys
    signatureEs384: string
    signatureMldsa87: string
    mac: string
}

export type V2PairingCreateResponse = {
    sessionId: string
    expiresAt: number
}

export type V2PairingSessionResponse = {
    sessionId: string
    status: V2PairingStatus
    expiresAt: number
    hello?: V2PairingHello
}

export type V2PairingNonceRequest = {
    sessionId: string
    nonce: string
    nonceMac: string
    // Anchor signatures over the pairing nonce signature payload
    signatureEs384: string
    signatureMldsa87: string
}

export type V2PairingCompleteRequest = {
    sessionId: string
    displayName: string
    wrappedPrimaryKey: string
    wrappedAnchorKey: string
    attestationPayload: string
    attestationSignatureEs384: string
    attestationSignatureMldsa87: string
}

export type V2PairingCompleteResponse = {
    id: string
    credentialId: string
}

export type V2AuditEvent = {
    id: string
    createdAt: number
    eventType: string
    outcome: string
    authMethod: string
    actorUserId?: string
    targetUserId?: string
    signingKeyId?: string
    credentialId?: string
    requestState?: string
    httpRequestId?: string
    clientIp?: string
    userAgent?: string
    metadata: Record<string, unknown>
}

export type V2AuditEventsResponse = {
    events: V2AuditEvent[]
    nextCursor: string
}

/** Sensitive actions that must be confirmed with a fresh passkey assertion */
export type V2ReauthAction =
    | 'update-wrapped-key'
    | 'delete-credential'
    | 'allowed-ips'
    | 'regenerate-request-key'
    | 'request-auth-methods'
    | 'add-request-oidc-issuer'
    | 'delete-request-oidc-issuer'

export type V2ReauthBeginResponse = {
    challengeId: string
    challenge: string
    expiresAt: number
    options: unknown
}

/** Passkey assertion that confirms a sensitive action, sent with the request that performs it */
export type V2ReauthAssertion = {
    challengeId: string
    credential: unknown
}

export type V2AddCredentialBeginResponse = {
    challengeId: string
    challenge: string
    expiresAt: number
    options?: unknown
    basePrfSalt: string
}
