/**
 * Device credentials: the four public keys a native app holds, and wrapping the user's keys for them
 * Byte formats mirror internal/protocolv2/device.go and internal/clientlib/cryptocore/device.go
 */
import { p384 } from '@noble/curves/nist.js'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { canonicalBody } from '$lib/canonical-body'
import { deriveWrappingKey, wrapPrimaryKey } from '$lib/crypto'
import {
    type AnchorKeyPair,
    type AttestationPayloadV2,
    serializeAnchorSecret,
    verifyCredentialAttestationV2,
    wrapAnchorKey,
} from '$lib/crypto-anchor'
import { asBuf, bytesToBase64Url, canonicalBase64UrlToBytes } from '$lib/utils'
import type { Argon2idCost } from '$lib/v2-types'

// Domain-separation prefixes, which must match internal/protocolv2/device.go
const DEVICE_PUBLIC_KEYS_PREFIX = 'revaulter/v2/device-public-keys\n'
const DEVICE_LOGIN_PREFIX = 'revaulter/v2/device-login\n'
const DEVICE_REAUTH_PREFIX = 'revaulter/v2/device-reauth\n'
const DEVICE_UNLOCK_INFO_PREFIX = 'revaulter/v2/deviceUnlock\n'

// Versions bound into the device canonical bodies
const DEVICE_PUBLIC_KEYS_VERSION = 1
const DEVICE_LOGIN_VERSION = 1
const DEVICE_REAUTH_VERSION = 1
const DEVICE_UNLOCK_VERSION = 1

// Fixed sizes mirrored from internal/protocolv2/credential_types.go and internal/protocolv2/anchor.go
export const P384_PUBLIC_KEY_SIZE = 97
export const ES384_SIGNATURE_SIZE = 96
export const MLDSA87_PUBLIC_KEY_SIZE = 2592
export const MLDSA87_SIGNATURE_SIZE = 4627
export const MLKEM1024_ENCAPSULATION_KEY_SIZE = 1568
export const DEVICE_CREDENTIAL_ID_SIZE = 16

/** The four public keys of a device credential, each canonical base64url, mirroring protocolv2.DevicePublicKeys */
export type DevicePublicKeys = {
    // P-384 ECDSA key for logins, confirmations, and the pairing hello (uncompressed point)
    signEs384: string
    // P-384 ECDH key, the classical half of the device's MLKEM1024-P384 unlock key (uncompressed point)
    kaP384: string
    // ML-DSA-87 key for logins, confirmations, and the pairing hello
    signMldsa87: string
    // ML-KEM-1024 encapsulation key, the post-quantum half of the device's MLKEM1024-P384 unlock key
    kemMlkem1024: string
}

/** Decoded and validated device public keys */
export type ParsedDevicePublicKeys = {
    signEs384: Uint8Array
    kaP384: Uint8Array
    signMldsa87: Uint8Array
    kemMlkem1024: Uint8Array
}

/** Encodes the public keys as ordered key=value lines, which the credential's public key hash covers */
export function devicePublicKeysCanonicalBody(keys: DevicePublicKeys): string {
    return canonicalBody([
        ['signEs384', keys.signEs384],
        ['kaP384', keys.kaP384],
        ['signMldsa87', keys.signMldsa87],
        ['kemMlkem1024', keys.kemMlkem1024],
        ['v', DEVICE_PUBLIC_KEYS_VERSION],
    ])
}

/** Returns base64url(SHA-256(prefix || canonical body)), the credentialPublicKeyHash that a device's attestation binds */
export async function devicePublicKeysHash(keys: DevicePublicKeys): Promise<string> {
    const msg = new TextEncoder().encode(DEVICE_PUBLIC_KEYS_PREFIX + devicePublicKeysCanonicalBody(keys))
    const digest = await crypto.subtle.digest('SHA-256', asBuf(msg))
    return bytesToBase64Url(new Uint8Array(digest))
}

/**
 * Decodes and validates the four public keys, mirroring protocolv2.DevicePublicKeys.Parse
 * It rejects wrong sizes, points off the curve, a signing key reused for key agreement, and ML-KEM keys that fail the FIPS 203 checks
 */
export function parseDevicePublicKeys(keys: DevicePublicKeys | null | undefined): ParsedDevicePublicKeys {
    if (!keys || typeof keys !== 'object') {
        throw new Error('The device public keys are missing')
    }

    const signEs384 = decodeField('signEs384', keys.signEs384, P384_PUBLIC_KEY_SIZE)
    assertP384Point('signEs384', signEs384)
    const kaP384 = decodeField('kaP384', keys.kaP384, P384_PUBLIC_KEY_SIZE)
    assertP384Point('kaP384', kaP384)

    // Each key has a single purpose, so the same point must not appear twice
    if (bytesEqual(signEs384, kaP384)) {
        throw new Error('signEs384 and kaP384 must be different keys')
    }

    const signMldsa87 = decodeField('signMldsa87', keys.signMldsa87, MLDSA87_PUBLIC_KEY_SIZE)
    const kemMlkem1024 = decodeField('kemMlkem1024', keys.kemMlkem1024, MLKEM1024_ENCAPSULATION_KEY_SIZE)

    // noble validates both halves of the unlock key when encapsulating, including the ML-KEM modulus check
    try {
        const { sharedSecret } = ml_kem1024_p384.encapsulate(deviceUnlockKey({ kemMlkem1024, kaP384 }))
        sharedSecret.fill(0)
    } catch {
        throw new Error('kemMlkem1024 is not a valid ML-KEM-1024 encapsulation key')
    }

    return { signEs384, kaP384, signMldsa87, kemMlkem1024 }
}

/** Returns the MLKEM1024-P384 public key the device's wrappers are encapsulated to: the ML-KEM-1024 key, then the P-384 key */
function deviceUnlockKey(keys: Pick<ParsedDevicePublicKeys, 'kemMlkem1024' | 'kaP384'>): Uint8Array {
    const out = new Uint8Array(keys.kemMlkem1024.length + keys.kaP384.length)
    out.set(keys.kemMlkem1024, 0)
    out.set(keys.kaP384, keys.kemMlkem1024.length)
    return out
}

/**
 * Verifies a device's ES384 and ML-DSA-87 signatures over the same message
 * ES384 signatures are raw r||s over SHA-384(msg), CryptoKit's format, without a low-S requirement
 * ML-DSA-87 is pure ML-DSA with an empty context string
 */
export function verifyDeviceSignatures(
    keys: ParsedDevicePublicKeys,
    msg: Uint8Array,
    sigEs384: string,
    sigMldsa87: string
): boolean {
    let es384Sig: Uint8Array
    let mldsaSig: Uint8Array
    try {
        es384Sig = canonicalBase64UrlToBytes(sigEs384)
        mldsaSig = canonicalBase64UrlToBytes(sigMldsa87)
    } catch {
        return false
    }
    if (es384Sig.length !== ES384_SIGNATURE_SIZE || mldsaSig.length !== MLDSA87_SIGNATURE_SIZE) {
        return false
    }

    try {
        const es384Valid = p384.verify(es384Sig, msg, keys.signEs384, { prehash: true, lowS: false, format: 'compact' })
        const mldsaValid = ml_dsa87.verify(mldsaSig, msg, keys.signMldsa87)
        return es384Valid && mldsaValid
    } catch {
        return false
    }
}

/** Mirrors protocolv2.DeviceLoginPayload */
export type DeviceLoginPayload = {
    challenge: string
    credentialId: string
    userId: string
}

export function deviceLoginPayloadCanonicalBody(payload: DeviceLoginPayload): string {
    return canonicalBody([
        ['challenge', payload.challenge],
        ['credentialId', payload.credentialId],
        ['userId', payload.userId],
        ['v', DEVICE_LOGIN_VERSION],
    ])
}

/** Returns the message both device signing keys sign to log in */
export function canonicalDeviceLoginMessage(payload: DeviceLoginPayload): Uint8Array {
    return new TextEncoder().encode(DEVICE_LOGIN_PREFIX + deviceLoginPayloadCanonicalBody(payload))
}

/** Mirrors protocolv2.DeviceReauthPayload */
export type DeviceReauthPayload = {
    action: string
    challenge: string
    credentialId: string
    userId: string
}

export function deviceReauthPayloadCanonicalBody(payload: DeviceReauthPayload): string {
    return canonicalBody([
        ['action', payload.action],
        ['challenge', payload.challenge],
        ['credentialId', payload.credentialId],
        ['userId', payload.userId],
        ['v', DEVICE_REAUTH_VERSION],
    ])
}

/** Returns the message both device signing keys sign to confirm a sensitive action */
export function canonicalDeviceReauthMessage(payload: DeviceReauthPayload): Uint8Array {
    return new TextEncoder().encode(DEVICE_REAUTH_PREFIX + deviceReauthPayloadCanonicalBody(payload))
}

/**
 * Returns the HKDF info for the secret that unwraps a device's copy of the primary key, mirroring protocolv2.DeviceUnlockInfo
 * It binds the user and credential, while the KEM combiner already binds the ciphertext and the device's P-384 key
 */
export function deviceUnlockInfo(userId: string, credentialId: string): string {
    return (
        DEVICE_UNLOCK_INFO_PREFIX +
        canonicalBody([
            ['credentialId', credentialId],
            ['userId', userId],
            ['v', DEVICE_UNLOCK_VERSION],
        ])
    )
}

/** Derives a device wrapper's 32-byte secret from the MLKEM1024-P384 shared secret; the caller must zero it */
export async function deriveDeviceSecret(
    sharedSecret: Uint8Array,
    userId: string,
    credentialId: string
): Promise<Uint8Array> {
    assertIdentifier('userId', userId)
    assertIdentifier('credentialId', credentialId)

    const ikm = await crypto.subtle.importKey('raw', asBuf(sharedSecret), 'HKDF', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: new Uint8Array(),
            info: new TextEncoder().encode(deviceUnlockInfo(userId, credentialId)),
        },
        ikm,
        256
    )
    return new Uint8Array(bits)
}

/**
 * Wraps the primary key and the anchor secret for a device, using only its public keys
 * A fresh MLKEM1024-P384 encapsulation gives a secret only the device can recover, and it's bound to the user and credential IDs
 * When a password is set, it's stretched with Argon2id as for passkeys, and passwordRequired is set on the envelope
 */
export async function wrapKeysForDevice(params: {
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
    userId: string
    credentialId: string
    publicKeys: DevicePublicKeys
    password?: string
    argon2idCost: Argon2idCost
}): Promise<{ wrappedPrimaryKey: string; wrappedAnchorKey: string }> {
    const { primaryKey, anchor, userId, credentialId, publicKeys, password, argon2idCost } = params
    if (primaryKey.length !== 32) {
        throw new Error('The primary key must be 32 bytes')
    }
    assertIdentifier('userId', userId)
    assertIdentifier('credentialId', credentialId)

    const parsed = parseDevicePublicKeys(publicKeys)
    const { cipherText, sharedSecret } = ml_kem1024_p384.encapsulate(deviceUnlockKey(parsed))

    let deviceSecret: Uint8Array | undefined
    let wrappingKeyBytes: Uint8Array | undefined
    try {
        deviceSecret = await deriveDeviceSecret(sharedSecret, userId, credentialId)
        const derived = await deriveWrappingKey({
            prfSecret: deviceSecret,
            userId,
            password: password || undefined,
            argon2idCost: password ? argon2idCost : undefined,
        })
        wrappingKeyBytes = derived.wrappingKeyBytes

        const wrappedPrimaryKey = await wrapPrimaryKey({
            primaryKey,
            wrappingKeyBytes,
            userId,
            passwordRequired: !!password,
            argon2idSalt: derived.argon2idSalt,
            argon2idCost: derived.argon2idCost,
            deviceKemCt: cipherText,
        })
        const wrappedAnchorKey = await wrapAnchorKey({
            anchorSecret: await serializeAnchorSecret(anchor),
            wrappingKeyBytes,
            userId,
        })

        return { wrappedPrimaryKey, wrappedAnchorKey }
    } finally {
        sharedSecret.fill(0)
        deviceSecret?.fill(0)
        wrappingKeyBytes?.fill(0)
    }
}

/** The fields of a device credential that its attestation covers, as GET /v2/auth/credentials returns them */
export type AttestedDeviceCredential = {
    credentialId: string
    publicKeys?: DevicePublicKeys
    attestationPayload?: string
    attestationSignatureEs384?: string
    attestationSignatureMldsa87?: string
}

/**
 * Checks that the user's anchor attested a device credential's public keys, mirroring verifyDeviceAttestation in internal/clientlib/session/settings.go
 * Clients only wrap keys for devices that pass this check, so the server can't substitute its own keys
 */
export async function verifyDeviceAttestation(
    anchor: AnchorKeyPair,
    userId: string,
    cred: AttestedDeviceCredential
): Promise<AttestationPayloadV2> {
    if (!cred.publicKeys) {
        throw new Error('The device public keys are missing')
    }
    parseDevicePublicKeys(cred.publicKeys)

    const payload = await verifyCredentialAttestationV2(
        { es384PublicKeyJwk: anchor.es384.publicKeyJwk, mldsa87PublicKey: anchor.mldsa87.publicKey },
        cred.attestationPayload ?? '',
        cred.attestationSignatureEs384 ?? '',
        cred.attestationSignatureMldsa87 ?? ''
    )

    if (
        payload.userId !== userId ||
        payload.credentialId !== cred.credentialId ||
        payload.credentialType !== 'device' ||
        payload.credentialPublicKeyHash !== (await devicePublicKeysHash(cred.publicKeys))
    ) {
        throw new Error('The attestation does not match the credential')
    }

    return payload
}

function decodeField(field: string, value: string, size: number): Uint8Array {
    let out: Uint8Array
    try {
        out = canonicalBase64UrlToBytes(value ?? '')
    } catch {
        throw new Error(`${field} is not valid base64url`)
    }
    if (out.length !== size) {
        throw new Error(`${field} must be ${size} bytes, got ${out.length}`)
    }
    return out
}

function assertP384Point(field: string, bytes: Uint8Array) {
    try {
        p384.Point.fromBytes(bytes)
    } catch {
        throw new Error(`${field} is not a valid P-384 public key`)
    }
}

function assertIdentifier(field: string, value: string) {
    if (!value || /[\r\n]/.test(value)) {
        throw new Error(`Invalid ${field}`)
    }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false
    }
    let diff = 0
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i]
    }
    return diff === 0
}
