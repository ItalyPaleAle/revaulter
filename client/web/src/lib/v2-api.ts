import ndjson from '$lib/ndjson'
import { Request, ResponseNotOkError } from '$lib/request'
import { RequestQueue } from '$lib/request-queue'
import type {
    V2AddCredentialBeginResponse,
    V2AuditEventsResponse,
    V2AuthSessionInfo,
    V2CredentialItem,
    V2DeviceWrappedKeyUpdate,
    V2LoginBeginResponse,
    V2LoginFinishResponse,
    V2PairingCompleteRequest,
    V2PairingCompleteResponse,
    V2PairingCreateResponse,
    V2PairingNonceRequest,
    V2PairingSessionResponse,
    V2PairingStatus,
    V2PendingRequestItem,
    V2PubkeyBundle,
    V2PublishedSigningKey,
    V2ReauthAction,
    V2ReauthAssertion,
    V2ReauthBeginResponse,
    V2RegisterBeginResponse,
    V2RequestAuthMethods,
    V2RequestDetail,
    V2RequestOIDCIssuer,
    V2ResponseEnvelope,
    V2SessionResponse,
    V2SigningJwk,
    V2SigningKeyPublicationProof,
} from '$lib/v2-types'

/** Starts the public registration flow and returns the WebAuthn challenge/options payload */
export async function v2RegisterBegin(displayName: string) {
    const res = await Request<V2RegisterBeginResponse>('/v2/auth/register/begin', {
        postData: { displayName },
    })
    return res.data
}

/** Completes registration with the browser's WebAuthn credential response */
export async function v2RegisterFinish(args: { challengeId: string; credential: unknown }) {
    const res = await Request<{ registered: boolean; session: V2AuthSessionInfo }>('/v2/auth/register/finish', {
        postData: args,
    })
    return res.data
}

/** Starts a discoverable WebAuthn login ceremony */
export async function v2LoginBegin() {
    const res = await Request<V2LoginBeginResponse>('/v2/auth/login/begin', { method: 'POST' })
    return res.data
}

/** Finishes login by posting the WebAuthn assertion back to the server */
export async function v2LoginFinish(args: { challengeId: string; credential: unknown }) {
    const res = await Request<V2LoginFinishResponse>('/v2/auth/login/finish', {
        postData: {
            challengeId: args.challengeId,
            credential: args.credential,
        },
    })
    return res.data
}

/** Finalizes signup by storing the user's wrapped keys, anchor, signed pubkey bundle, and first-credential attestation */
export async function v2FinalizeSignup(args: {
    requestEncAlg: string
    requestEncPubkey: string
    wrappedPrimaryKey?: string
    anchorEs384PublicKey: string
    anchorMldsa87PublicKey: string
    pubkeyBundleSignatureEs384: string
    pubkeyBundleSignatureMldsa87: string
    pubkeyBundleVersion: number
    wrappedAnchorKey: string
    attestationPayload: string
    attestationSignatureEs384: string
    attestationSignatureMldsa87: string
}) {
    const body: Record<string, unknown> = {
        requestEncAlg: args.requestEncAlg,
        requestEncPubkey: args.requestEncPubkey,
        anchorEs384PublicKey: args.anchorEs384PublicKey,
        anchorMldsa87PublicKey: args.anchorMldsa87PublicKey,
        pubkeyBundleSignatureEs384: args.pubkeyBundleSignatureEs384,
        pubkeyBundleSignatureMldsa87: args.pubkeyBundleSignatureMldsa87,
        pubkeyBundleVersion: args.pubkeyBundleVersion,
        wrappedAnchorKey: args.wrappedAnchorKey,
        attestationPayload: args.attestationPayload,
        attestationSignatureEs384: args.attestationSignatureEs384,
        attestationSignatureMldsa87: args.attestationSignatureMldsa87,
    }
    if (args.wrappedPrimaryKey) {
        body.wrappedPrimaryKey = args.wrappedPrimaryKey
    }
    const res = await Request<{ ok: boolean; session?: V2AuthSessionInfo }>('/v2/auth/finalize-signup', {
        postData: body,
    })
    return res.data
}

/** Starts the passkey assertion that confirms a sensitive action */
export async function v2ReauthBegin(action: V2ReauthAction) {
    const res = await Request<V2ReauthBeginResponse>('/v2/auth/reauth/begin', {
        postData: { action },
    })
    return res.data
}

/** Updates the currently signed-in user's allowed IP allowlist */
export async function v2SetAllowedIPs(allowedIps: string[], reauth: V2ReauthAssertion) {
    const res = await Request<{ ok: boolean; allowedIps: string[] }>('/v2/auth/allowed-ips', {
        postData: { allowedIps, reauth },
    })
    return res.data
}

/** Regenerates the currently signed-in user's request key */
export async function v2RegenerateRequestKey(reauth: V2ReauthAssertion) {
    const res = await Request<{ ok: boolean; requestKey: string }>('/v2/auth/regenerate-request-key', {
        postData: { reauth },
    })
    return res.data
}

/** Sets which credentials the CLI can use to authenticate requests: the static request key, JWTs from trusted OIDC issuers, or both */
export async function v2SetRequestAuthMethods(methods: V2RequestAuthMethods, reauth: V2ReauthAssertion) {
    const res = await Request<{ ok: boolean } & V2RequestAuthMethods>('/v2/auth/request-auth-methods', {
        postData: { ...methods, reauth },
    })
    return res.data
}

/** Adds a trusted OIDC issuer, and returns the updated list */
export async function v2AddRequestOIDCIssuer(
    issuer: {
        displayName: string
        issuer: string
        audience: string
        subject: string
        jwksUrl: string
    },
    reauth: V2ReauthAssertion
) {
    const res = await Request<{ ok: boolean; requestOidcIssuers: V2RequestOIDCIssuer[] }>(
        '/v2/auth/request-oidc-issuers/add',
        {
            postData: { ...issuer, reauth },
        }
    )
    return res.data
}

/** Deletes a trusted OIDC issuer, and returns the updated list */
export async function v2DeleteRequestOIDCIssuer(id: string, reauth: V2ReauthAssertion) {
    const res = await Request<{ ok: boolean; requestOidcIssuers: V2RequestOIDCIssuer[] }>(
        '/v2/auth/request-oidc-issuers/delete',
        {
            postData: { id, reauth },
        }
    )
    return res.data
}

/** Returns the current authenticated session, if any */
export async function v2Session() {
    const res = await Request<V2SessionResponse>('/v2/auth/session')
    return res.data
}

/** Returns the public key bundle the server presents to the CLI for the signed-in user */
export async function v2PubkeyBundle() {
    const res = await Request<V2PubkeyBundle>('/v2/auth/pubkey-bundle')
    return res.data
}

/** Publishes the signed v3 pubkey bundle once for accounts created before v3 */
export async function v2SetPubkeyBundle(args: {
    requestEncAlg: string
    requestEncPubkey: string
    pubkeyBundleSignatureEs384: string
    pubkeyBundleSignatureMldsa87: string
    pubkeyBundleVersion: number
}) {
    const res = await Request<{ ok: boolean }>('/v2/auth/pubkey-bundle', {
        postData: args,
    })
    return res.data
}

/** Revokes the current session and clears the auth cookie */
export async function v2Logout() {
    const res = await Request<{ loggedOut: boolean }>('/v2/auth/logout', { method: 'POST' })
    return res.data
}

// Calls on single pending requests share a queue, so a large backlog or a bulk action stays within the server's per-user rate limit (120 requests per minute)
const pendingRequestQueue = new RequestQueue({
    concurrency: 4,
    retryBudgetMs: 120_000,
    defaultRetryAfterMs: 1000,
})

/** Lists the currently pending requests assigned to the signed-in user */
export async function v2List() {
    const res = await Request<V2PendingRequestItem[]>('/v2/api/list')
    return res.data
}

/** Fetches full details for a single pending request */
export async function v2GetRequest(state: string) {
    const res = await pendingRequestQueue.run(() => Request<V2RequestDetail>(`/v2/api/request/${state}`))
    return res.data
}

/** Confirms a pending request and sends the encrypted response envelope to the server
 * For sign operations, the derived public key (jwk + pem) is sent alongside the envelope so the server can auto-store it (published=false) if it isn't already known
 */
export async function v2Confirm(
    state: string,
    responseEnvelope: V2ResponseEnvelope,
    publicKey?: { jwk: V2SigningJwk; pem: string }
) {
    const body: Record<string, unknown> = { state, confirm: true, responseEnvelope }
    if (publicKey) {
        body.publicKey = publicKey
    }

    // A 429 from the rate limiter means the server didn't process the request, so retrying it can't confirm twice
    const res = await pendingRequestQueue.run(() =>
        Request<{ confirmed: boolean }>('/v2/api/confirm', {
            postData: body,
        })
    )
    return res.data
}

/** Cancels a pending request without returning any encrypted result payload */
export async function v2Cancel(state: string) {
    const res = await pendingRequestQueue.run(() =>
        Request<{ canceled: boolean }>('/v2/api/confirm', { postData: { state, cancel: true } })
    )
    return res.data
}

/** Updates the currently signed-in user's display name */
export async function v2UpdateDisplayName(displayName: string) {
    const res = await Request<{ ok: boolean; displayName: string }>('/v2/auth/update-display-name', {
        postData: { displayName },
    })
    return res.data
}

/**
 * Updates the wrapped primary key and anchor key of the passkey the user signed in with, and optionally of devices
 * The anchor signs each credential's new wrappers together with the challenge of the passkey confirmation, and the server applies them all in one transaction
 */
export async function v2UpdateWrappedKey(args: {
    credentialId: string
    wrappedPrimaryKey: string
    wrappedAnchorKey: string
    advanceEpoch: boolean
    signatureEs384: string
    signatureMldsa87: string
    reauth: V2ReauthAssertion
    devices?: V2DeviceWrappedKeyUpdate[]
    // Rejects the update if another client changed the password since this one read the epoch
    expectedWrappedKeyEpoch?: number
    // Rejects the update if a device was paired or removed since this one listed them, since pairing doesn't change the epoch
    expectedDeviceCredentialIds?: string[]
}) {
    const res = await Request<{ ok: boolean }>('/v2/auth/update-wrapped-key', {
        postData: args,
    })
    return res.data
}

/** Lists the passkeys and devices of the currently signed-in user */
export async function v2ListCredentials() {
    const res = await Request<V2CredentialItem[]>('/v2/auth/credentials')
    return res.data
}

/** Opens a pairing session for a new device, replacing any session the user still has open */
export async function v2PairingCreate(server: string) {
    const res = await Request<V2PairingCreateResponse>('/v2/auth/pairing/create', {
        postData: { server },
    })
    return res.data
}

/**
 * Returns a pairing session's status and, once it arrived, the new device's hello
 * With knownStatus, the server holds the request until the status changes, the session expires, or the request is aborted
 */
export async function v2PairingGet(
    sessionId: string,
    options: { knownStatus?: V2PairingStatus; signal?: AbortSignal } = {}
) {
    let url = `/v2/auth/pairing/${encodeURIComponent(sessionId)}`
    if (options.knownStatus) {
        url += `?knownStatus=${encodeURIComponent(options.knownStatus)}`
    }

    const res = await Request<V2PairingSessionResponse>(url, {
        // Long-polls wait for as long as the session is open
        timeout: options.knownStatus ? 0 : undefined,
        signal: options.signal,
    })
    return res.data
}

/** Sends the nonce and its MAC after the device's hello was verified */
export async function v2PairingNonce(args: V2PairingNonceRequest) {
    const res = await Request<{ ok: boolean }>('/v2/auth/pairing/nonce', {
        postData: args,
    })
    return res.data
}

/** Adds the paired device with its wrapped keys and anchor attestation */
export async function v2PairingComplete(args: V2PairingCompleteRequest) {
    const res = await Request<V2PairingCompleteResponse>('/v2/auth/pairing/complete', {
        postData: args,
    })
    return res.data
}

/** Ends a pairing session */
export async function v2PairingCancel(sessionId: string) {
    const res = await Request<{ ok: boolean }>('/v2/auth/pairing/cancel', {
        postData: { sessionId },
    })
    return res.data
}

/** Begins WebAuthn registration ceremony for adding a new credential */
export async function v2AddCredentialBegin(credentialName?: string) {
    const res = await Request<V2AddCredentialBeginResponse>('/v2/auth/credentials/add/begin', {
        postData: { credentialName: credentialName || '' },
    })
    return res.data
}

/**
 * Completes WebAuthn registration ceremony for adding a new credential.
 * The browser must also supply a wrapped anchor blob and a hybrid attestation
 * (both signatures) so the server can bind the new credential to the user's
 * existing anchor identity root before inserting it.
 */
export async function v2AddCredentialFinish(args: {
    challengeId: string
    credential: unknown
    credentialName?: string
    wrappedPrimaryKey?: string
    wrappedAnchorKey: string
    attestationPayload: string
    attestationSignatureEs384: string
    attestationSignatureMldsa87: string
}) {
    const res = await Request<{ ok: boolean }>('/v2/auth/credentials/add/finish', {
        postData: args,
    })
    return res.data
}

/** Renames a passkey or a device */
export async function v2RenameCredential(id: string, displayName: string) {
    const res = await Request<{ ok: boolean }>('/v2/auth/credentials/rename', {
        postData: { id, displayName },
    })
    return res.data
}

/** Error thrown when deleting a credential would leave the account without a passkey */
export class LastPasskeyError extends ResponseNotOkError {}

/**
 * Deletes a passkey or a device
 * Every account must keep at least one passkey, and the server refuses to delete the last one with LastPasskeyError
 */
export async function v2DeleteCredential(id: string, reauth: V2ReauthAssertion) {
    try {
        const res = await Request<{ ok: boolean }>('/v2/auth/credentials/delete', {
            postData: { id, reauth },
        })
        return res.data
    } catch (err) {
        if (err instanceof ResponseNotOkError && err.statusCode === 409 && /passkey/i.test(err.message)) {
            const lastPasskey = new LastPasskeyError(err.message)
            lastPasskey.statusCode = err.statusCode
            throw lastPasskey
        }
        throw err
    }
}

/** Lists the current user's published signing keys (metadata only) */
export async function v2ListSigningKeys() {
    const res = await Request<V2PublishedSigningKey[]>('/v2/api/signing-keys')
    return res.data
}

/** Fetches a single signing key owned by the current user, including JWK and PEM
 * The row is returned regardless of its published flag so the UI can re-export an auto-stored key without publishing it
 */
export async function v2GetSigningKey(id: string) {
    const res = await Request<V2PublishedSigningKey & { jwk: V2SigningJwk; pem: string }>(
        `/v2/api/signing-keys/${encodeURIComponent(id)}`
    )
    return res.data
}

/** Creates a new signing key for the current user
 * The server rejects the request with 409 Conflict if a key already exists for the same `(algorithm, keyLabel)`
 * `published=true` exposes the key via the public endpoint; `published=false` stores it but keeps the public endpoint hidden
 * A publication proof is required when `published=true` and optional otherwise; the proof locks the slot for later promotion without re-signing
 */
export async function v2CreateSigningKey(args: {
    algorithm: string
    keyLabel: string
    jwk: V2SigningJwk
    pem: string
    published: boolean
    proof?: V2SigningKeyPublicationProof
}) {
    const { proof, ...rest } = args
    const res = await Request<V2PublishedSigningKey>('/v2/api/signing-keys', {
        postData: { ...rest, ...(proof ?? {}) },
    })
    return res.data
}

/** Flips the published flag on an existing signing key
 * If the row already has a stored publication proof, no fresh proof is required to re-publish
 * If the row has no stored proof, publishing requires a fresh proof in `proof`
 */
export async function v2SetSigningKeyPublished(id: string, published: boolean, proof?: V2SigningKeyPublicationProof) {
    const res = await Request<V2PublishedSigningKey>(`/v2/api/signing-keys/${encodeURIComponent(id)}`, {
        postData: { published, ...(proof ?? {}) },
    })
    return res.data
}

/** Hard-deletes a signing key owned by the current user */
export async function v2DeleteSigningKey(id: string) {
    const res = await Request<{ deleted: boolean }>(`/v2/api/signing-keys/${encodeURIComponent(id)}`, {
        method: 'DELETE',
    })
    return res.data
}

/**
 * Lists audit events for the currently signed-in user with cursor-based pagination
 * Events of any of the given eventTypes are returned, and an empty or missing list returns events of every type
 * since and until are inclusive bounds in milliseconds since the Unix epoch, and are sent to the server with second precision
 */
export async function v2AuditEvents(
    args: { cursor?: string; eventTypes?: string[]; since?: number | null; until?: number | null } = {}
) {
    const params = new URLSearchParams()
    if (args.cursor) {
        params.set('cursor', args.cursor)
    }
    for (const eventType of args.eventTypes ?? []) {
        params.append('eventType', eventType)
    }
    if (args.since !== undefined && args.since !== null) {
        params.set('since', String(Math.floor(args.since / 1000)))
    }
    if (args.until !== undefined && args.until !== null) {
        params.set('until', String(Math.floor(args.until / 1000)))
    }
    const qs = params.toString()

    const url = qs ? `/v2/api/audit-events?${qs}` : '/v2/api/audit-events'

    const res = await Request<V2AuditEventsResponse>(url)
    return res.data
}

function isV2PendingRequestItem(v: unknown): v is V2PendingRequestItem {
    if (typeof v !== 'object' || v === null) {
        return false
    }
    const obj = v as Record<string, unknown>
    return typeof obj.state === 'string' && typeof obj.status === 'string'
}

/**
 * Streams pending request list updates over NDJSON. The server emits full list items
 * incrementally so the UI can update in real time without polling.
 */
export async function* v2ListStream(
    options: { signal?: AbortSignal } = {}
): AsyncGenerator<V2PendingRequestItem | null, void, unknown> {
    // Abort the streaming connection after 5 minutes of inactivity to prevent hanging connections from leaking resources
    const controller = new AbortController()
    const abortFromCaller = () => {
        controller.abort()
    }
    if (options.signal?.aborted) {
        controller.abort()
    } else {
        options.signal?.addEventListener('abort', abortFromCaller, { once: true })
    }
    const connectionTimeout = 5 * 60 * 1000 // 5 minutes
    let timer = setTimeout(() => controller.abort(), connectionTimeout)

    // Reset the timeout whenever we receive data
    const resetTimer = () => {
        clearTimeout(timer)
        timer = setTimeout(() => controller.abort(), connectionTimeout)
    }

    let reader: ReadableStreamDefaultReader | null = null
    try {
        // Request the streaming list endpoint explicitly as NDJSON and keep credentials attached
        const res = await fetch('/v2/api/list', {
            headers: new Headers({ accept: 'application/x-ndjson' }),
            credentials: 'same-origin',
            cache: 'no-store',
            signal: controller.signal,
        })
        if (!res.ok || !res.body) {
            // Throw a ResponseNotOkError so callers can branch on .statusCode (e.g. 401 -> redirect to sign-in)
            const err = new ResponseNotOkError(`Failed list stream: ${res.status}`)
            err.statusCode = res.status
            throw err
        }

        // Decode the response body as a stream of newline-delimited JSON objects
        reader = res.body.getReader()
        const gen = ndjson<V2PendingRequestItem>(reader, isV2PendingRequestItem)
        while (true) {
            const { done, value } = await gen.next()
            if (done) {
                break
            }

            // Reset the inactivity timeout each time we receive a frame
            resetTimer()

            // Yield `null` for empty keepalive frames so callers can distinguish them if needed
            yield value ?? null
        }
    } finally {
        options.signal?.removeEventListener('abort', abortFromCaller)
        clearTimeout(timer)
        controller.abort()
        await reader?.cancel().catch(() => {})
    }
}
