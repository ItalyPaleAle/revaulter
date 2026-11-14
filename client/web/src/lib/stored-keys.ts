/**
 * Checks the public keys the server stores for the user against the keys the browser derives from the passkey.
 * The CLI encrypts requests to the keys the server presents, so a server or database that swapped them could read requests.
 */
import { deriveRequestEncKeyPair, deriveRequestEncMlkemKeyPair } from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorEs384JwkToString,
    anchorMldsa87PubToString,
    canonicalPubkeyBundleMessage,
    type PubkeyBundlePayloadV1,
    pubkeyBundlePayloadCanonicalBody,
    pubkeyBundlePayloadV1CanonicalBody,
    verifyHybridSignature,
} from '$lib/crypto-anchor'
import { base64UrlToBytes } from '$lib/utils'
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
    if (params.serverFingerprint && params.serverFingerprint !== params.localFingerprint) {
        problems.push('anchor fingerprint')
    }

    // Anchor public keys
    if (bundle.anchorEs384PublicKey !== anchorEs384JwkToString(anchor.es384.publicKeyJwk)) {
        problems.push('anchor ES384 public key')
    }
    if (bundle.anchorMldsa87PublicKey !== anchorMldsa87PubToString(anchor.mldsa87.publicKey)) {
        problems.push('anchor ML-DSA-87 public key')
    }

    // Request public keys, which are derived from the primary key
    const { publicKeyJwk } = await deriveRequestEncKeyPair({ userId, primaryKey })
    const stored = bundle.ecdhP256
    if (
        !stored ||
        stored.kty !== publicKeyJwk.kty ||
        stored.crv !== publicKeyJwk.crv ||
        stored.x !== publicKeyJwk.x ||
        stored.y !== publicKeyJwk.y
    ) {
        problems.push('request ECDH public key')
    }
    const { encapsulationKeyB64 } = await deriveRequestEncMlkemKeyPair({ userId, primaryKey })
    if (!base64UrlEqual(bundle.mlkem768, encapsulationKeyB64)) {
        problems.push('request ML-KEM public key')
    }

    // The bundle signature, verified with the anchor unwrapped with the passkey
    // The signed payload covers the stored values exactly as the server sends them to the CLI
    if (!(await bundleSignatureValid(bundle, anchor))) {
        problems.push('public key bundle signature')
    }

    return problems
}

/** Returns the CLI command that pins the user's anchor fingerprint for the server */
export function trustCommand(server: string, userId: string, fingerprint: string): string {
    return [
        'revaulter-cli trust',
        `--server ${shellArg(server)}`,
        `--user-id ${shellArg(userId)}`,
        `--fingerprint ${shellArg(fingerprint)}`,
    ].join(' ')
}

async function bundleSignatureValid(bundle: V2PubkeyBundle, anchor: AnchorKeyPair): Promise<boolean> {
    const payload: PubkeyBundlePayloadV1 = {
        userId: bundle.userId,
        // The server sends the stored JSON as-is: parsing and re-serializing it keeps the members in the same order, so this reproduces the signed string
        requestEncEcdhPubkey: JSON.stringify(bundle.ecdhP256),
        requestEncMlkemPubkey: bundle.mlkem768,
        anchorEs384Crv: anchor.es384.publicKeyJwk.crv,
        anchorEs384Kty: anchor.es384.publicKeyJwk.kty,
        anchorEs384X: anchor.es384.publicKeyJwk.x,
        anchorEs384Y: anchor.es384.publicKeyJwk.y,
        anchorMldsa87PublicKey: anchorMldsa87PubToString(anchor.mldsa87.publicKey),
    }

    // Accounts created before bundles were versioned have a v1 bundle
    let body: string
    switch (bundle.pubkeyBundleVersion || 1) {
        case 1:
            body = pubkeyBundlePayloadV1CanonicalBody(payload)
            break
        case 2:
            body = pubkeyBundlePayloadCanonicalBody({ ...payload, v: 2 })
            break
        default:
            return false
    }

    return verifyHybridSignature(
        { es384PublicKeyJwk: anchor.es384.publicKeyJwk, mldsa87PublicKey: anchor.mldsa87.publicKey },
        canonicalPubkeyBundleMessage(body),
        bundle.pubkeyBundleSignatureEs384,
        bundle.pubkeyBundleSignatureMldsa87
    )
}

function base64UrlEqual(a: string, b: string): boolean {
    let aBytes: Uint8Array
    let bBytes: Uint8Array
    try {
        aBytes = base64UrlToBytes(a)
        bBytes = base64UrlToBytes(b)
    } catch {
        return false
    }

    if (aBytes.length === 0 || aBytes.length !== bBytes.length) {
        return false
    }
    return aBytes.every((v, i) => v === bBytes[i])
}

// Quotes a value for a POSIX shell, unless it only contains characters that never need quoting
function shellArg(value: string): string {
    if (/^[A-Za-z0-9._:/@%+=-]+$/.test(value)) {
        return value
    }
    return `'${value.replaceAll("'", `'\\''`)}'`
}
