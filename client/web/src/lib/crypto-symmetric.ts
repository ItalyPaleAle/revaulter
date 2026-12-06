import { chacha20poly1305, xchacha20poly1305 } from '@awasm/noble'

import { asBuf } from '$lib/utils'
import type { V2Operation } from '$lib/v2-types'

/**
 * Performs the requested AES-GCM operation with the derived key bytes. For decrypt,
 * callers may pass the authentication tag separately and it will be recombined into
 * the format expected by WebCrypto.
 */
export async function performAesGcmOperation(params: {
    mode: 'encrypt' | 'decrypt'
    keyBytes: Uint8Array
    value: Uint8Array
    nonce?: Uint8Array
    aad?: Uint8Array
    tag?: Uint8Array
}): Promise<Uint8Array> {
    // Import the raw operation key bytes as an AES-GCM CryptoKey
    const key = await crypto.subtle.importKey('raw', asBuf(params.keyBytes), { name: 'AES-GCM' }, false, [
        params.mode === 'encrypt' ? 'encrypt' : 'decrypt',
    ])

    // Use the supplied nonce when present, otherwise generate one for encryption callers
    // WebCrypto AES-GCM does not enforce a 12-byte IV
    const nonce = params.nonce ?? crypto.getRandomValues(new Uint8Array(AEAD_NONCE_LENGTH['aes-256-gcm']))
    assertNonceLength('aes-256-gcm', nonce)

    if (params.mode === 'encrypt') {
        // Encrypt the plaintext and bind any additional authenticated data into the tag
        const res = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: asBuf(nonce), additionalData: asBuf(params.aad) },
            key,
            asBuf(params.value)
        )
        return new Uint8Array(res)
    }

    // WebCrypto expects ciphertext || tag in one buffer and slices the last 16 bytes as the tag
    const combined = combineCiphertextAndTag(params.value, params.tag)

    try {
        // Decrypt and authenticate the combined ciphertext in one WebCrypto call
        const res = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: asBuf(nonce), additionalData: asBuf(params.aad) },
            key,
            asBuf(combined)
        )
        return new Uint8Array(res)
    } catch {
        throw new Error(
            'Decryption failed. This normally means that the ciphertext could not be authenticated. Check that the key label, user ID, nonce, tag, and additional data match the original encryption request.'
        )
    }
}

/** Splits ciphertext || tag into separate data and tag slices */
export function splitAeadCiphertextAndTag(ciphertextWithTag: Uint8Array, tagLen = AEAD_TAG_LENGTH) {
    if (ciphertextWithTag.length < tagLen) {
        throw new Error('Ciphertext is too short')
    }

    return {
        data: ciphertextWithTag.slice(0, ciphertextWithTag.length - tagLen),
        tag: ciphertextWithTag.slice(ciphertextWithTag.length - tagLen),
    }
}

/**
 * Performs the requested ChaCha20-Poly1305 operation with the supplied raw key bytes
 * Mirrors `performAesGcmOperation`'s parameter shape so callers can branch on algorithm and reuse the same input/output framing
 */
export async function performChaCha20Poly1305Operation(params: {
    mode: 'encrypt' | 'decrypt'
    keyBytes: Uint8Array
    value: Uint8Array
    nonce?: Uint8Array
    aad?: Uint8Array
    tag?: Uint8Array
}): Promise<Uint8Array> {
    return performChaChaOperation('chacha20-poly1305', params)
}

/** Encrypts or decrypts with XChaCha20-Poly1305 using a 24-byte nonce */
export async function performXChaCha20Poly1305Operation(params: {
    mode: 'encrypt' | 'decrypt'
    keyBytes: Uint8Array
    value: Uint8Array
    nonce?: Uint8Array
    aad?: Uint8Array
    tag?: Uint8Array
}): Promise<Uint8Array> {
    return performChaChaOperation('xchacha20-poly1305', params)
}

async function performChaChaOperation(
    primitive: 'chacha20-poly1305' | 'xchacha20-poly1305',
    params: {
        mode: 'encrypt' | 'decrypt'
        keyBytes: Uint8Array
        value: Uint8Array
        nonce?: Uint8Array
        aad?: Uint8Array
        tag?: Uint8Array
    }
): Promise<Uint8Array> {
    const nonce = params.nonce ?? crypto.getRandomValues(new Uint8Array(AEAD_NONCE_LENGTH[primitive]))
    assertNonceLength(primitive, nonce)

    const aad = params.aad && params.aad.length > 0 ? params.aad : undefined
    const cipher =
        primitive === 'xchacha20-poly1305'
            ? xchacha20poly1305(params.keyBytes, nonce, aad)
            : chacha20poly1305(params.keyBytes, nonce, aad)

    if (params.mode === 'encrypt') {
        return cipher.encrypt(params.value)
    }

    const combined = combineCiphertextAndTag(params.value, params.tag)

    try {
        return cipher.decrypt(combined)
    } catch {
        throw new Error(
            'Decryption failed. This normally means that the ciphertext could not be authenticated. Check that the key label, user ID, nonce, tag, and additional data match the original encryption request.'
        )
    }
}

/**
 * Encrypts or decrypts with the given AEAD primitive
 * Encrypt returns ciphertext || tag and generates a random nonce when omitted
 */
export async function performAeadOperation(
    primitive: AeadPrimitive,
    params: {
        mode: 'encrypt' | 'decrypt'
        keyBytes: Uint8Array
        value: Uint8Array
        nonce?: Uint8Array
        aad?: Uint8Array
        tag?: Uint8Array
    }
): Promise<Uint8Array> {
    switch (primitive) {
        case 'aes-256-gcm':
            return performAesGcmOperation(params)
        case 'chacha20-poly1305':
            return performChaCha20Poly1305Operation(params)
        case 'xchacha20-poly1305':
            return performXChaCha20Poly1305Operation(params)
        default:
            throw new Error(`Unsupported AEAD algorithm: ${primitive as string}`)
    }
}

/** Supported AEAD primitives */
export type AeadPrimitive = 'aes-256-gcm' | 'chacha20-poly1305' | 'xchacha20-poly1305'

export const AEAD_TAG_LENGTH = 16

export const AEAD_NONCE_LENGTH: Record<AeadPrimitive, number> = {
    'aes-256-gcm': 12,
    'chacha20-poly1305': 12,
    'xchacha20-poly1305': 24,
}

function assertNonceLength(primitive: AeadPrimitive, nonce: Uint8Array) {
    const expected = AEAD_NONCE_LENGTH[primitive]
    if (nonce.length !== expected) {
        throw new Error(`Invalid nonce: ${primitive} requires a ${expected}-byte nonce, got ${nonce.length} bytes`)
    }
}

/** Returns ciphertext || tag, validating the 16-byte tag length */
function combineCiphertextAndTag(value: Uint8Array, tag: Uint8Array | undefined): Uint8Array {
    if (!tag || tag.length === 0) {
        if (value.length < AEAD_TAG_LENGTH) {
            throw new Error('Invalid ciphertext: it is shorter than the authentication tag')
        }
        return value
    }

    if (tag.length !== AEAD_TAG_LENGTH) {
        throw new Error(`Invalid authentication tag: it must be ${AEAD_TAG_LENGTH} bytes, got ${tag.length} bytes`)
    }

    const out = new Uint8Array(value.length + tag.length)
    out.set(value, 0)
    out.set(tag, value.length)
    return out
}

/**
 * Normalizes an algorithm string to its canonical AEAD primitive, or null if unsupported
 * Accepted spellings match `IsSupportedEncryptionAlgorithm` on the server
 */
export function normalizeAeadAlgorithm(algo: string): AeadPrimitive | null {
    switch (algo.toLowerCase()) {
        case 'a256gcm':
        case 'aes-256-gcm':
        case 'aes256gcm':
            return 'aes-256-gcm'
        case 'c20p':
        case 'chacha20-poly1305':
        case 'chacha20poly1305':
            return 'chacha20-poly1305'
        case 'xc20p':
        case 'xchacha20-poly1305':
        case 'xchacha20poly1305':
            return 'xchacha20-poly1305'
        default:
            return null
    }
}

/** Reports whether an algorithm string is accepted for browser-side encrypt/decrypt operations (case-insensitive) */
export function isSupportedAeadAlgorithm(algo: string): boolean {
    return normalizeAeadAlgorithm(algo) !== null
}

/**
 * Builds the canonical AAD used when encrypting/decrypting request payloads.
 * This binds the plaintext metadata to the E2EE ciphertext so tampering with
 * keyLabel, algorithm, or operation causes decryption to fail.
 */
export function buildRequestEncAAD(algorithm: string, keyLabel: string, operation: string): Uint8Array {
    return new TextEncoder().encode(`algorithm=${algorithm}\nkeyLabel=${keyLabel}\noperation=${operation}\nv=1`)
}

/**
 * Builds the canonical AES-GCM additional authenticated data used for transport response envelopes shared between the browser and the CLI
 */
export function buildTransportAAD(state: string, operation: V2Operation, algorithm: string): Uint8Array {
    return new TextEncoder().encode(new TransportAADInfo(state, operation, algorithm).serialize())
}

class TransportAADInfo {
    private v = 1
    public state: string
    public operation: V2Operation
    public algorithm: string

    constructor(state: string, operation: V2Operation, algorithm: string) {
        this.state = state
        this.operation = operation
        this.algorithm = algorithm
    }

    public serialize(): string {
        // Keep the transport AAD format deterministic across browser and CLI implementations
        // This avoids relying on JSON field ordering when binding the response envelope
        return `algorithm=${this.algorithm}\noperation=${this.operation}\nstate=${this.state}\nv=${this.v}`
    }
}
