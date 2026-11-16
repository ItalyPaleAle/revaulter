export type V2ResponseEnvelope = {
    transportAlg: 'xwing+a256gcm'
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

/** How the requester authenticated */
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

export type V2EcP256SigningJwk = {
    kty: 'EC'
    crv: 'P-256'
    x: string
    y: string
    alg?: 'ES256'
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

export type V2SigningJwk = V2EcP256SigningJwk | V2Ed25519SigningJwk

export type V2PublishedSigningKey = {
    id: string
    algorithm: string
    keyLabel: string
    published: boolean
    hasProof: boolean
    createdAt: string
    updatedAt: string
}

// Optional fields the client sends to authorize publishing a signing key
// All four fields are required together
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
    // Epoch of the passkey the session signed in with, older than wrappedKeyEpoch if that passkey missed a password change
    credentialWrappedKeyEpoch: number
    // Version of the user's pubkey bundle, or 0 for accounts created before v3 that haven't published their X-Wing request key yet
    pubkeyBundleVersion: number
}

/** The public key bundle the server presents to the CLI, signed by the user's anchor */
export type V2PubkeyBundle = {
    userId: string
    requestEncXwingPubkey: string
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
    // Epoch of the passkey the session signed in with, older than wrappedKeyEpoch if that passkey missed a password change
    credentialWrappedKeyEpoch: number
    // Version of the user's pubkey bundle, or 0 for accounts created before v3 that haven't published their X-Wing request key yet
    pubkeyBundleVersion: number
}

export type V2CredentialItem = {
    id: string
    displayName: string
    wrappedKeyEpoch: number
    wrappedKeyStale: boolean
    createdAt: number
    lastUsedAt: number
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
