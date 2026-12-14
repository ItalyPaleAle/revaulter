/**
 * Checks the public keys the server stores for the user against the keys the browser derives from the passkey.
 * The CLI encrypts requests to the keys the server presents, so a server or database that swapped them could read requests.
 */
import { deriveRequestEncKeyPair, TRANSPORT_ALG } from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorEs384JwkToString,
    anchorMldsa87PubToString,
    canonicalPubkeyBundleMessage,
    PUBKEY_BUNDLE_VERSION,
    type PubkeyBundlePayload,
    pubkeyBundlePayloadCanonicalBody,
    signPubkeyBundleHybrid,
    verifyHybridSignature,
} from '$lib/crypto-anchor'
import type { V2PubkeyBundle } from '$lib/v2-types'

/** State of the check of the keys the server stores for the user */
export type StoredKeysCheck =
    | { status: 'idle' }
    | { status: 'checking' }
    | { status: 'ok' }
    | { status: 'mismatch'; problems: string[] }
    | { status: 'error'; message: string }

/**
 * Compares the public key bundle the server presents to the CLI with the keys derived from the primary key and the anchor.
 * Returns a description of each value that doesn't match, so an empty list means the stored keys are genuine.
 */
export async function findStoredKeyMismatches(params: {
    userId: string
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
    bundle: V2PubkeyBundle
    // Fingerprint the server computes from the anchor it stores, which the web UI used to show
    serverFingerprint?: string
    // Fingerprint computed from the anchor unwrapped with the passkey
    localFingerprint: string
}): Promise<string[]> {
    const { userId, primaryKey, anchor, bundle } = params
    const problems: string[] = []

    if (bundle.userId !== userId) {
        problems.push('user ID')
    }
    // An empty fingerprint means the server has no valid anchor stored for the user
    if (params.serverFingerprint !== undefined && params.serverFingerprint !== params.localFingerprint) {
        problems.push('anchor fingerprint')
    }

    // Anchor public keys
    if (bundle.anchorEs384PublicKey !== anchorEs384JwkToString(anchor.es384.publicKeyJwk)) {
        problems.push('anchor ES384 public key')
    }
    if (bundle.anchorMldsa87PublicKey !== anchorMldsa87PubToString(anchor.mldsa87.publicKey)) {
        problems.push('anchor ML-DSA-87 public key')
    }

    // Compare exact strings because the CLI verifies the bundle signature over the raw base64url string
    const { secretKey, publicKeyB64 } = await deriveRequestEncKeyPair({ userId, primaryKey })
    secretKey.fill(0)
    if (bundle.requestEncAlg !== TRANSPORT_ALG || bundle.requestEncPubkey !== publicKeyB64) {
        problems.push('request public key')
    }

    // The bundle signature, verified with the anchor unwrapped with the passkey
    // The signed payload covers the stored values exactly as the server sends them to the CLI
    if (!(await bundleSignatureValid(bundle, anchor))) {
        problems.push('public key bundle signature')
    }

    return problems
}

/**
 * Returns the CLI command that pins the user's anchor fingerprint for the server
 * With a request key, the CLI also checks the server against the fingerprint right away, and saves the anchor public keys and the request key hash in the same run
 */
export function trustCommand(server: string, userId: string, fingerprint: string, requestKey?: string): string {
    const parts = [
        'revaulter-cli trust',
        `--server ${shellArg(server)}`,
        `--user-id ${shellArg(userId)}`,
        `--fingerprint ${shellArg(fingerprint)}`,
    ]
    if (requestKey) {
        parts.push(`--request-key ${shellArg(requestKey)}`)
    }

    return parts.join(' ')
}

function pubkeyBundlePayload(
    userId: string,
    requestEncAlg: string,
    requestEncPubkey: string,
    anchor: AnchorKeyPair
): PubkeyBundlePayload {
    return {
        userId,
        requestEncAlg,
        requestEncPubkey,
        anchorEs384Crv: anchor.es384.publicKeyJwk.crv,
        anchorEs384Kty: anchor.es384.publicKeyJwk.kty,
        anchorEs384X: anchor.es384.publicKeyJwk.x,
        anchorEs384Y: anchor.es384.publicKeyJwk.y,
        anchorMldsa87PublicKey: anchorMldsa87PubToString(anchor.mldsa87.publicKey),
        v: PUBKEY_BUNDLE_VERSION,
    }
}

/** Derives the user's request key and signs the v3 pubkey bundle with the anchor */
export async function signRequestEncKeyBundle(params: {
    userId: string
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
}): Promise<{ requestEncAlg: string; requestEncPubkey: string; sigEs384: string; sigMldsa87: string }> {
    const { secretKey, publicKeyB64 } = await deriveRequestEncKeyPair({
        userId: params.userId,
        primaryKey: params.primaryKey,
    })
    secretKey.fill(0)
    const sig = await signPubkeyBundleHybrid(
        params.anchor,
        pubkeyBundlePayload(params.userId, TRANSPORT_ALG, publicKeyB64, params.anchor)
    )

    return { requestEncAlg: TRANSPORT_ALG, requestEncPubkey: publicKeyB64, ...sig }
}

async function bundleSignatureValid(bundle: V2PubkeyBundle, anchor: AnchorKeyPair): Promise<boolean> {
    if (bundle.pubkeyBundleVersion !== PUBKEY_BUNDLE_VERSION || bundle.requestEncAlg !== TRANSPORT_ALG) {
        return false
    }

    const body = pubkeyBundlePayloadCanonicalBody(
        pubkeyBundlePayload(bundle.userId, bundle.requestEncAlg, bundle.requestEncPubkey, anchor)
    )

    return verifyHybridSignature(
        { es384PublicKeyJwk: anchor.es384.publicKeyJwk, mldsa87PublicKey: anchor.mldsa87.publicKey },
        canonicalPubkeyBundleMessage(body),
        bundle.pubkeyBundleSignatureEs384,
        bundle.pubkeyBundleSignatureMldsa87
    )
}

// Quotes a value for a POSIX shell, unless it only contains characters that never need quoting
function shellArg(value: string): string {
    if (/^[A-Za-z0-9._:/@%+=-]+$/.test(value)) {
        return value
    }
    return `'${value.replaceAll("'", `'\\''`)}'`
}
