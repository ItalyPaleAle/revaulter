import { argon2id, sha512 as awasmSha512 } from '@awasm/noble'
import { concatBytes } from '@awasm/noble/utils.js'
import { eddsa } from '@noble/curves/abstract/edwards.js'
import { getMinHashLength, mapHashToField } from '@noble/curves/abstract/modular.js'
import { ed25519 } from '@noble/curves/ed25519.js'
import { p256, p384, p521 } from '@noble/curves/nist.js'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { canonicalSigningKeyPossessionMessage } from '$lib/crypto-anchor'
import { deriveMlDsaKeyPair, isMlDsaSigningAlgorithm, mlDsaSigningJwkToSpki, signMessageMlDsa } from '$lib/crypto-mldsa'
import { AEAD_NONCE_LENGTH, AEAD_TAG_LENGTH, normalizeAeadAlgorithm, performAeadOperation } from '$lib/crypto-symmetric'
import { assertCanonicalKeyLabel } from '$lib/key-label'
import { asBuf, base64UrlToBytes, bytesToBase64Url, canonicalBase64UrlToBytes } from '$lib/utils'
import type {
    Argon2idCost,
    V2EcdsaSigningAlgorithm,
    V2EcSigningJwk,
    V2RequestPayloadInner,
    V2ResponseEnvelope,
    V2SigningJwk,
} from '$lib/v2-types'

/** Mirrors internal/protocolv2.TransportAlg */
export const TRANSPORT_ALG = 'mlkem1024p384+a256gcm'

export const MLKEM1024_P384_SEED_SIZE = 32
export const MLKEM1024_P384_PUBLIC_KEY_SIZE = 1665
export const MLKEM1024_P384_CIPHERTEXT_SIZE = 1665
const ENVELOPE_NONCE_SIZE = 12
const ENVELOPE_TAG_SIZE = 16

/** Max decoded envelope ciphertext size in bytes (mirrors internal/protocolv2.MaxEnvelopeCiphertextSize) */
export const MAX_ENVELOPE_CIPHERTEXT_SIZE = 300 << 10

function decodeEnvelopeFields(env: { kemCiphertext: string; nonce: string; ciphertext: string }): {
    kemCiphertext: Uint8Array
    nonce: Uint8Array
    ciphertext: Uint8Array
} {
    const kemCiphertext = decodeEnvelopeField(env.kemCiphertext, 'KEM ciphertext')
    if (kemCiphertext.length !== MLKEM1024_P384_CIPHERTEXT_SIZE) {
        throw new Error(`Invalid envelope: the KEM ciphertext must be ${MLKEM1024_P384_CIPHERTEXT_SIZE} bytes`)
    }

    const nonce = decodeEnvelopeField(env.nonce, 'nonce')
    if (nonce.length !== ENVELOPE_NONCE_SIZE) {
        throw new Error(`Invalid envelope: the nonce must be ${ENVELOPE_NONCE_SIZE} bytes`)
    }

    // Refuse an oversized ciphertext before decoding it, so it's never allocated
    const tooLarge = `Invalid envelope: the ciphertext cannot be larger than ${MAX_ENVELOPE_CIPHERTEXT_SIZE >> 10} KB`
    if (
        typeof env.ciphertext === 'string' &&
        env.ciphertext.length > Math.ceil((MAX_ENVELOPE_CIPHERTEXT_SIZE * 4) / 3)
    ) {
        throw new Error(tooLarge)
    }
    const ciphertext = decodeEnvelopeField(env.ciphertext, 'ciphertext')
    if (ciphertext.length < ENVELOPE_TAG_SIZE) {
        throw new Error(`Invalid envelope: the ciphertext must be at least ${ENVELOPE_TAG_SIZE} bytes`)
    }
    if (ciphertext.length > MAX_ENVELOPE_CIPHERTEXT_SIZE) {
        throw new Error(tooLarge)
    }

    return { kemCiphertext, nonce, ciphertext }
}

function decodeEnvelopeField(value: string, name: string): Uint8Array {
    try {
        return canonicalBase64UrlToBytes(value ?? '')
    } catch {
        throw new Error(`Invalid envelope: the ${name} is not encoded as base64url`)
    }
}

/** Decodes and validates a canonical base64url MLKEM1024-P384 public key (FIPS 203 ML-KEM-1024 check and uncompressed on-curve P-384 point, matching internal/mlkem1024p384.NewPublicKey) */
export function decodeMlkem1024P384PublicKey(publicKeyB64: string): Uint8Array {
    let publicKey: Uint8Array
    try {
        publicKey = canonicalBase64UrlToBytes(publicKeyB64 ?? '')
    } catch {
        throw new Error('Invalid MLKEM1024-P384 public key: it is not encoded as base64url')
    }

    if (publicKey.length !== MLKEM1024_P384_PUBLIC_KEY_SIZE) {
        throw new Error(`Invalid MLKEM1024-P384 public key: it must be ${MLKEM1024_P384_PUBLIC_KEY_SIZE} bytes`)
    }

    // Noble validates both key halves during encapsulate, using scalar 1 for the P-384 candidate
    try {
        const dummyRand = new Uint8Array(80)
        dummyRand[79] = 1
        const { sharedSecret } = ml_kem1024_p384.encapsulate(publicKey, dummyRand)
        sharedSecret.fill(0)
    } catch {
        throw new Error('Invalid MLKEM1024-P384 public key: it is not a valid ML-KEM-1024 and P-384 key')
    }

    return publicKey
}

async function deriveEnvelopeAesKey(sharedSecret: Uint8Array, hkdfInfo: string): Promise<CryptoKey> {
    const hkdfKey = await crypto.subtle.importKey('raw', asBuf(sharedSecret), 'HKDF', false, ['deriveKey'])
    return crypto.subtle.deriveKey(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: new Uint8Array(),
            info: new TextEncoder().encode(hkdfInfo),
        },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    )
}

/** Encrypts the response payload to the client's ephemeral MLKEM1024-P384 transport key, bound to the request state */
export async function encryptTransportEnvelope(
    state: string,
    clientTransportKey: string,
    plaintext: Uint8Array,
    aad?: Uint8Array
): Promise<V2ResponseEnvelope> {
    const { cipherText, sharedSecret } = ml_kem1024_p384.encapsulate(decodeMlkem1024P384PublicKey(clientTransportKey))

    let aesKey: CryptoKey
    try {
        aesKey = await deriveEnvelopeAesKey(sharedSecret, `revaulter/v2/transport/${state}`)
    } finally {
        sharedSecret.fill(0)
    }

    const nonce = crypto.getRandomValues(new Uint8Array(ENVELOPE_NONCE_SIZE))

    const ciphertext = await crypto.subtle.encrypt(
        {
            name: 'AES-GCM',
            iv: asBuf(nonce),
            additionalData: asBuf(aad),
        },
        aesKey,
        asBuf(plaintext) as BufferSource
    )

    return {
        transportAlg: TRANSPORT_ALG,
        kemCiphertext: bytesToBase64Url(cipherText),
        nonce: bytesToBase64Url(nonce),
        ciphertext: bytesToBase64Url(ciphertext),
        resultType: 'bytes',
    }
}

/** Decrypts a response envelope using the client's 32-byte MLKEM1024-P384 transport seed and request state */
export async function decryptTransportEnvelope(
    state: string,
    transportSecretKey: Uint8Array,
    env: V2ResponseEnvelope,
    aad?: Uint8Array
): Promise<Uint8Array> {
    if (env.transportAlg !== TRANSPORT_ALG) {
        throw new Error(`Unsupported transportAlg: ${env.transportAlg}`)
    }
    const { kemCiphertext, nonce, ciphertext } = decodeEnvelopeFields(env)
    const sharedSecret = ml_kem1024_p384.decapsulate(kemCiphertext, transportSecretKey)

    let aesKey: CryptoKey
    try {
        aesKey = await deriveEnvelopeAesKey(sharedSecret, `revaulter/v2/transport/${state}`)
    } finally {
        sharedSecret.fill(0)
    }

    const plain = await crypto.subtle.decrypt(
        {
            name: 'AES-GCM',
            iv: asBuf(nonce) as BufferSource,
            additionalData: aad ? asBuf(aad) : undefined,
        },
        aesKey,
        asBuf(ciphertext)
    )

    return new Uint8Array(plain)
}

/**
 * Generates a random 256-bit primary key
 * This key is the root of all key derivation and is wrapped (encrypted) before storage
 */
export async function generatePrimaryKey(): Promise<Uint8Array> {
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'])
    return new Uint8Array(await crypto.subtle.exportKey('raw', key))
}

/**
 * Wrapped primary key envelope format
 * Serialized as compact JSON then base64url-encoded for storage
 */
export type WrappedPrimaryKeyEnvelope = {
    v: 1
    // Set only for the envelopes of device credentials, which unwrap with their MLKEM1024-P384 keys
    kind?: typeof WRAPPED_KEY_KIND_DEVICE
    passwordRequired: boolean
    argon2id?: {
        m: number
        t: number
        p: number
        salt: string // base64url
    }
    // MLKEM1024-P384 ciphertext of a device envelope, base64url
    kemCt?: string
    nonce: string // base64url
    ciphertext: string // base64url (AES-GCM ciphertext + tag)
}

/** Mirrors internal/protocolv2.WrappedKeyKindDevice */
export const WRAPPED_KEY_KIND_DEVICE = 'device'

/** Mirrors internal/protocolv2.DeviceKEMCiphertextSize: an ML-KEM-1024 ciphertext followed by an ephemeral P-384 key */
export const DEVICE_KEM_CIPHERTEXT_SIZE = MLKEM1024_P384_CIPHERTEXT_SIZE

/**
 * Derives the wrapping key used to wrap/unwrap the primary key
 * When a password is set, it is stretched via Argon2id before being used as HKDF salt
 * The Argon2id cost MUST be supplied by the caller: use the build-time `argon2idCost` constant for fresh wraps, or the cost stored inside the envelope being unwrapped
 */
export async function deriveWrappingKey(params: {
    prfSecret: Uint8Array
    userId: string
    password?: string
    argon2idSalt?: Uint8Array
    argon2idCost?: Argon2idCost
}): Promise<{
    wrappingKeyBytes: Uint8Array
    stretched?: Uint8Array
    argon2idSalt?: Uint8Array
    argon2idCost?: Argon2idCost
}> {
    let hkdfSalt: BufferSource = new Uint8Array()
    let stretched: Uint8Array | undefined
    let usedArgon2idSalt: Uint8Array | undefined
    let usedArgon2idCost: Argon2idCost | undefined

    if (params.password) {
        if (!params.argon2idCost) {
            throw new Error('argon2idCost is required when a password is provided')
        }

        usedArgon2idSalt = params.argon2idSalt ?? crypto.getRandomValues(new Uint8Array(16))
        usedArgon2idCost = params.argon2idCost
        stretched = await argon2id.async(params.password, usedArgon2idSalt, {
            t: usedArgon2idCost.t,
            m: usedArgon2idCost.m,
            p: usedArgon2idCost.p,
            dkLen: 32,
        })
        hkdfSalt = asBuf(stretched)
    }

    const ikm = await crypto.subtle.importKey('raw', asBuf(params.prfSecret), 'HKDF', false, ['deriveBits'])
    const info = new TextEncoder().encode(`revaulter/v2/primaryKeyWrap\nuserId=${params.userId}\nv=1`)

    const bits = await crypto.subtle.deriveBits(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: hkdfSalt,
            info: asBuf(info),
        },
        ikm,
        256
    )

    return {
        wrappingKeyBytes: new Uint8Array(bits),
        stretched,
        argon2idSalt: usedArgon2idSalt,
        argon2idCost: usedArgon2idCost,
    }
}

/**
 * Wraps (encrypts) the primary key using AES-256-GCM and returns a base64url-encoded JSON envelope
 */
export async function wrapPrimaryKey(params: {
    primaryKey: Uint8Array
    wrappingKeyBytes: Uint8Array
    userId: string
    passwordRequired: boolean
    argon2idSalt?: Uint8Array
    argon2idCost?: Argon2idCost
    // Makes a device envelope that carries this MLKEM1024-P384 ciphertext
    deviceKemCt?: Uint8Array
}): Promise<string> {
    const wrappingKey = await crypto.subtle.importKey(
        'raw',
        asBuf(params.wrappingKeyBytes),
        { name: 'AES-GCM' },
        false,
        ['encrypt']
    )
    const nonce = crypto.getRandomValues(new Uint8Array(12))
    const aad = new TextEncoder().encode(`revaulter/v2/wrapped-primary-key\nuserId=${params.userId}\nv=1`)

    const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: asBuf(nonce), additionalData: asBuf(aad) },
        wrappingKey,
        asBuf(params.primaryKey)
    )

    let argon2idParams: WrappedPrimaryKeyEnvelope['argon2id']
    if (params.passwordRequired) {
        if (!params.argon2idSalt || !params.argon2idCost) {
            throw new Error('argon2idSalt and argon2idCost are required when passwordRequired is true')
        }

        argon2idParams = {
            m: params.argon2idCost.m,
            t: params.argon2idCost.t,
            p: params.argon2idCost.p,
            salt: bytesToBase64Url(params.argon2idSalt),
        }
    }

    // Keys are in the order Go encodes them, and JSON.stringify skips the ones left undefined
    let envelope: WrappedPrimaryKeyEnvelope
    if (params.deviceKemCt) {
        if (params.deviceKemCt.length !== DEVICE_KEM_CIPHERTEXT_SIZE) {
            throw new Error(`The device KEM ciphertext must be ${DEVICE_KEM_CIPHERTEXT_SIZE} bytes`)
        }
        envelope = {
            v: 1,
            kind: WRAPPED_KEY_KIND_DEVICE,
            passwordRequired: params.passwordRequired,
            argon2id: argon2idParams,
            kemCt: bytesToBase64Url(params.deviceKemCt),
            nonce: bytesToBase64Url(nonce),
            ciphertext: bytesToBase64Url(ciphertext),
        }
    } else {
        envelope = {
            v: 1,
            passwordRequired: params.passwordRequired,
            nonce: bytesToBase64Url(nonce),
            ciphertext: bytesToBase64Url(ciphertext),
            argon2id: argon2idParams,
        }
    }

    const json = JSON.stringify(envelope)
    return bytesToBase64Url(new TextEncoder().encode(json))
}

/**
 * Parses and validates a wrapped primary key envelope from its base64url-encoded form
 */
// Cap untrusted server Argon2id params so unlock cannot stall
// Must match internal/server/wrapped-primary-key.go
const MAX_ARGON2ID_MEMORY_KIB = 256 << 10 // 256 MiB
const MAX_ARGON2ID_ITERATIONS = 8
const MAX_ARGON2ID_PARALLELISM = 4
const ARGON2ID_SALT_LENGTH = 16

function isIntegerInRange(value: unknown, min: number, max: number): boolean {
    return Number.isInteger(value) && (value as number) >= min && (value as number) <= max
}

export function parseWrappedPrimaryKeyEnvelope(wrapped: string): WrappedPrimaryKeyEnvelope {
    const json = new TextDecoder().decode(base64UrlToBytes(wrapped))
    const envelope = JSON.parse(json) as WrappedPrimaryKeyEnvelope

    if (envelope.v !== 1) {
        throw new Error(`Unsupported wrapped key version: ${envelope.v}`)
    }
    if (typeof envelope.passwordRequired !== 'boolean') {
        throw new Error('Invalid wrapped key envelope: missing passwordRequired')
    }
    if (!envelope.nonce || !envelope.ciphertext) {
        throw new Error('Invalid wrapped key envelope: missing nonce or ciphertext')
    }

    if (envelope.kind === undefined) {
        if (envelope.kemCt !== undefined) {
            throw new Error('Invalid wrapped key envelope: kemCt is only allowed in device envelopes')
        }
    } else if (envelope.kind === WRAPPED_KEY_KIND_DEVICE) {
        let kemCt: Uint8Array
        try {
            kemCt = canonicalBase64UrlToBytes(envelope.kemCt ?? '')
        } catch {
            throw new Error('Invalid wrapped key envelope: kemCt is not valid base64url')
        }
        if (kemCt.length !== DEVICE_KEM_CIPHERTEXT_SIZE) {
            throw new Error(`Invalid wrapped key envelope: kemCt must be ${DEVICE_KEM_CIPHERTEXT_SIZE} bytes`)
        }
    } else {
        throw new Error(`Invalid wrapped key envelope: unsupported kind ${JSON.stringify(envelope.kind)}`)
    }

    if (envelope.passwordRequired) {
        if (
            !envelope.argon2id ||
            typeof envelope.argon2id.m !== 'number' ||
            typeof envelope.argon2id.t !== 'number' ||
            typeof envelope.argon2id.p !== 'number' ||
            !envelope.argon2id.salt
        ) {
            throw new Error('Invalid wrapped key envelope: password required but argon2id params missing')
        }

        const { m, t, p } = envelope.argon2id
        if (!isIntegerInRange(p, 1, MAX_ARGON2ID_PARALLELISM)) {
            throw new Error('Invalid wrapped key envelope: Argon2id parallelism is out of range')
        }
        if (!isIntegerInRange(t, 1, MAX_ARGON2ID_ITERATIONS)) {
            throw new Error('Invalid wrapped key envelope: Argon2id iterations are out of range')
        }
        // Argon2id requires at least 8 KiB of memory per lane
        if (!isIntegerInRange(m, 8 * p, MAX_ARGON2ID_MEMORY_KIB)) {
            throw new Error('Invalid wrapped key envelope: Argon2id memory is out of range')
        }

        let salt: Uint8Array
        try {
            salt = base64UrlToBytes(envelope.argon2id.salt)
        } catch {
            throw new Error('Invalid wrapped key envelope: Argon2id salt is not valid base64')
        }
        if (salt.length !== ARGON2ID_SALT_LENGTH) {
            throw new Error(`Invalid wrapped key envelope: Argon2id salt must be ${ARGON2ID_SALT_LENGTH} bytes`)
        }
    }

    return envelope
}

/**
 * Unwraps (decrypts) the primary key from a wrapped envelope
 * Throws on authentication failure (wrong password or corrupted data)
 */
export async function unwrapPrimaryKey(params: {
    wrapped: string
    wrappingKeyBytes: Uint8Array
    userId: string
}): Promise<Uint8Array> {
    const envelope = parseWrappedPrimaryKeyEnvelope(params.wrapped)

    const wrappingKey = await crypto.subtle.importKey(
        'raw',
        asBuf(params.wrappingKeyBytes),
        { name: 'AES-GCM' },
        false,
        ['decrypt']
    )
    const nonce = base64UrlToBytes(envelope.nonce)
    const ciphertext = base64UrlToBytes(envelope.ciphertext)
    const aad = new TextEncoder().encode(`revaulter/v2/wrapped-primary-key\nuserId=${params.userId}\nv=1`)

    try {
        const primaryKey = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: asBuf(nonce), additionalData: asBuf(aad) },
            wrappingKey,
            asBuf(ciphertext)
        )
        return new Uint8Array(primaryKey)
    } catch {
        throw new Error('Failed to unwrap primary key. The password or passkey may be incorrect.')
    }
}

/**
 * Derives the logical operation key bytes used for application crypto such as
 * AES-GCM, ChaCha20-Poly1305, and XChaCha20-Poly1305 encryption/decryption
 * The derived key is bound to the user ID, key label, and algorithm
 *
 * Known AEAD algorithm names are canonicalized via `normalizeAeadAlgorithm` before binding into HKDF info, so encrypt and decrypt may use different accepted spellings (e.g. `A256GCM` and `aes-256-gcm`) and still produce the same operation key. Unrecognized algorithm strings fall through verbatim.
 */
export async function deriveOperationKeyBytes(params: {
    userId: string
    keyLabel: string
    algorithm: string
    primaryKey: Uint8Array
}): Promise<Uint8Array> {
    assertCanonicalKeyLabel(params.keyLabel)

    const ikm = await crypto.subtle.importKey('raw', asBuf(params.primaryKey), 'HKDF', false, ['deriveBits'])
    const canonical = normalizeAeadAlgorithm(params.algorithm) ?? params.algorithm
    const infoObj = new InfoObj(params.userId, params.keyLabel, canonical)

    const bits = await crypto.subtle.deriveBits(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: asBuf(new Uint8Array()),
            info: new TextEncoder().encode(infoObj.serialize()),
        },
        ikm,
        256
    )
    return new Uint8Array(bits)
}

/** Derives the operation key and decrypts an AEAD payload */
export async function decryptOperationValue(params: {
    userId: string
    keyLabel: string
    algorithm: string
    primaryKey: Uint8Array
    value: Uint8Array
    // Base64url-encoded
    nonce?: string
    tag?: string
    aad: Uint8Array
}): Promise<Uint8Array> {
    const primitive = normalizeAeadAlgorithm(params.algorithm)
    if (!primitive) {
        throw new Error(`Unsupported algorithm: ${params.algorithm}`)
    }

    const operationKey = await deriveOperationKeyBytes({
        userId: params.userId,
        keyLabel: params.keyLabel,
        algorithm: params.algorithm,
        primaryKey: params.primaryKey,
    })

    const nonce = params.nonce ? base64UrlToBytes(params.nonce) : new Uint8Array()
    if (nonce.length === 0) {
        throw new Error('Missing nonce for decrypt')
    }
    if (nonce.length !== AEAD_NONCE_LENGTH[primitive]) {
        throw new Error(
            `decrypt: the nonce for ${params.algorithm} must be ${AEAD_NONCE_LENGTH[primitive]} bytes, got ${nonce.length}`
        )
    }

    const tag = params.tag ? base64UrlToBytes(params.tag) : new Uint8Array()
    if (tag.length === 0) {
        throw new Error('Missing authentication tag for decrypt')
    }
    if (tag.length !== AEAD_TAG_LENGTH) {
        throw new Error(`decrypt: the authentication tag must be ${AEAD_TAG_LENGTH} bytes, got ${tag.length}`)
    }

    return performAeadOperation(primitive, {
        mode: 'decrypt',
        keyBytes: operationKey,
        value: params.value,
        nonce,
        aad: params.aad,
        tag,
    })
}

class InfoObj {
    private v = 1
    public userId: string
    public keyLabel: string
    public algorithm: string

    constructor(userId: string, keyLabel: string, algorithm: string) {
        this.userId = userId
        this.keyLabel = keyLabel
        this.algorithm = algorithm
    }

    public serialize(): string {
        // Build a canonical info string that is deterministic across implementations
        // Fields are sorted alphabetically and separated by newlines
        // No JSON serialization dependency
        return `algorithm=${this.algorithm}\nkeyLabel=${this.keyLabel}\nuserId=${this.userId}\nv=${this.v}`
    }
}

/** Derives the 32-byte MLKEM1024-P384 request-encryption seed from the primary key
 * Caller must zero it */
async function deriveRequestEncSeed(params: { userId: string; primaryKey: Uint8Array }): Promise<Uint8Array> {
    const ikm = await crypto.subtle.importKey('raw', asBuf(params.primaryKey), 'HKDF', false, ['deriveBits'])
    const info = new TextEncoder().encode(
        `revaulter/v2/requestEncKey\nalg=MLKEM1024-P384\nuserId=${params.userId}\nv=1`
    )

    const seedBits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: asBuf(new Uint8Array()), info: asBuf(info) },
        ikm,
        MLKEM1024_P384_SEED_SIZE * 8
    )

    return new Uint8Array(seedBits)
}

/**
 * Derives the user's deterministic MLKEM1024-P384 request-encryption keypair from the primary key
 * Callers must zero `secretKey` when done
 */
export async function deriveRequestEncKeyPair(params: {
    userId: string
    primaryKey: Uint8Array
}): Promise<{ secretKey: Uint8Array; publicKeyB64: string }> {
    const seed = await deriveRequestEncSeed(params)

    // keygen returns a copy of seed as secretKey, so zero our local seed
    try {
        const { secretKey, publicKey } = ml_kem1024_p384.keygen(seed)
        return {
            secretKey,
            publicKeyB64: bytesToBase64Url(publicKey),
        }
    } finally {
        seed.fill(0)
    }
}

/** Parses and validates a decrypted request payload */
function parseRequestPayloadInner(plain: ArrayBuffer): V2RequestPayloadInner {
    let parsed: unknown
    try {
        parsed = JSON.parse(new TextDecoder().decode(plain))
    } catch {
        throw new Error('Invalid request payload: it is not valid JSON')
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new Error('Invalid request payload: it is not an object')
    }

    const obj = parsed as Record<string, unknown>
    for (const field of ['value', 'nonce', 'tag', 'additionalData', 'verificationCode'] as const) {
        if (obj[field] !== undefined && typeof obj[field] !== 'string') {
            throw new Error(`Invalid request payload: ${field} must be a string`)
        }
    }
    if (typeof obj.clientTransportKey !== 'string') {
        throw new Error('Invalid request payload: clientTransportKey must be a string')
    }

    return {
        value: (obj.value as string | undefined) ?? '',
        nonce: obj.nonce as string | undefined,
        tag: obj.tag as string | undefined,
        additionalData: obj.additionalData as string | undefined,
        clientTransportKey: obj.clientTransportKey,
        verificationCode: obj.verificationCode as string | undefined,
    }
}

/** Decrypts a request payload envelope with the user's MLKEM1024-P384 request key */
export async function decryptRequestPayload(params: {
    userId: string
    primaryKey: Uint8Array
    kemCiphertext: string
    nonce: string
    ciphertext: string
    aad: Uint8Array
}): Promise<V2RequestPayloadInner> {
    const { kemCiphertext, nonce, ciphertext } = decodeEnvelopeFields(params)

    const seed = await deriveRequestEncSeed({
        userId: params.userId,
        primaryKey: params.primaryKey,
    })
    let aesKey: CryptoKey
    let sharedSecret: Uint8Array | undefined
    try {
        sharedSecret = ml_kem1024_p384.decapsulate(kemCiphertext, seed)
        aesKey = await deriveEnvelopeAesKey(sharedSecret, 'revaulter/v2/request-enc')
    } finally {
        seed.fill(0)
        sharedSecret?.fill(0)
    }

    const plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: asBuf(nonce), additionalData: asBuf(params.aad) },
        aesKey,
        asBuf(ciphertext)
    )

    const inner = parseRequestPayloadInner(plain)

    // The response is encrypted to this key, so check it before the user approves the request
    decodeMlkem1024P384PublicKey(inner.clientTransportKey)

    return inner
}

/**
 * Derives a deterministic signing private key from the primary key
 * The derivation is bound to userId, keyLabel, and algorithm, and is domain-separated from request-encryption and symmetric operation keys
 */
export async function deriveSigningKeyPair(params: {
    userId: string
    keyLabel: string
    algorithm: string
    primaryKey: Uint8Array
}): Promise<DerivedSigningKeyPair> {
    if (!SIGNING_ALGORITHMS.includes(params.algorithm as SigningAlgorithm)) {
        throw new Error(`Unsupported signing algorithm: ${params.algorithm}`)
    }

    // The server and the CLI always refer to keys by their canonical label, so deriving from any other spelling would produce a key nothing else uses
    assertCanonicalKeyLabel(params.keyLabel)

    const ikm = await crypto.subtle.importKey('raw', asBuf(params.primaryKey), 'HKDF', false, ['deriveBits'])
    const info = new TextEncoder().encode(
        `revaulter/v2/signingKey\nalgorithm=${params.algorithm}\nkeyLabel=${params.keyLabel}\nuserId=${params.userId}\nv=1`
    )

    if (isEcdsaSigningAlgorithm(params.algorithm)) {
        return deriveEcdsaKeyPair(ikm, info, params.algorithm)
    }

    if (isMlDsaSigningAlgorithm(params.algorithm)) {
        return deriveMlDsaKeyPair(ikm, info, params.algorithm)
    }

    return deriveEd25519KeyPair(ikm, info)
}

type DerivedSigningKeyPair = { secretKey: Uint8Array; publicJwk: V2SigningJwk }

async function hkdfDeriveBits(ikm: CryptoKey, info: Uint8Array, bits: number): Promise<Uint8Array> {
    const rawBits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: asBuf(new Uint8Array()), info: asBuf(info) },
        ikm,
        bits
    )
    return new Uint8Array(rawBits)
}

/**
 * Curve, hash, and encodings of each ECDSA signing algorithm, mirroring internal/protocolv2.ECDSAParameters
 * coordinateSize is the size of a coordinate and of a secret scalar: P-521's 521 bits round up to 66 bytes
 */
const ECDSA_PARAMETERS = {
    ES256: { curve: p256, crv: 'P-256', sshCurve: 'nistp256', hash: 'SHA-256', digestSize: 32, coordinateSize: 32 },
    ES384: { curve: p384, crv: 'P-384', sshCurve: 'nistp384', hash: 'SHA-384', digestSize: 48, coordinateSize: 48 },
    ES512: { curve: p521, crv: 'P-521', sshCurve: 'nistp521', hash: 'SHA-512', digestSize: 64, coordinateSize: 66 },
} as const satisfies Record<
    V2EcdsaSigningAlgorithm,
    {
        curve: typeof p256
        crv: V2EcSigningJwk['crv']
        sshCurve: string
        hash: string
        digestSize: number
        coordinateSize: number
    }
>

/** Reports whether a signing algorithm is one of the ECDSA algorithms */
export function isEcdsaSigningAlgorithm(algorithm: string): algorithm is V2EcdsaSigningAlgorithm {
    return Object.hasOwn(ECDSA_PARAMETERS, algorithm)
}

/** Returns the size of the digest an ECDSA algorithm signs, in bytes */
export function ecdsaDigestSize(algorithm: V2EcdsaSigningAlgorithm): number {
    return ECDSA_PARAMETERS[algorithm].digestSize
}

/** Returns the ECDSA parameters for a JWK curve, as each curve is used by exactly one algorithm */
function ecdsaParametersForCurve(crv: string) {
    for (const params of Object.values(ECDSA_PARAMETERS)) {
        if (params.crv === crv) {
            return params
        }
    }

    throw new Error(`Unsupported EC curve: ${crv}`)
}

async function deriveEcdsaKeyPair(
    ikm: CryptoKey,
    info: Uint8Array,
    algorithm: V2EcdsaSigningAlgorithm
): Promise<DerivedSigningKeyPair> {
    const { curve, crv, coordinateSize } = ECDSA_PARAMETERS[algorithm]

    // Derive 1.5x the byte length of the scalar (48, 72, or 99 bytes), matching mapHashToField's minimum
    // The extra bits make modular bias negligible when reducing mod (n - 1) per FIPS 186-5 A.2.1
    const order = curve.Point.Fn.ORDER
    const rawBits = await hkdfDeriveBits(ikm, info, getMinHashLength(order) * 8)
    let secretKey: Uint8Array
    try {
        secretKey = mapHashToField(rawBits, order)
    } finally {
        rawBits.fill(0)
    }

    try {
        // Derive the uncompressed public point (0x04 || X || Y) from the scalar and split into JWK x/y
        const pubBytes = curve.getPublicKey(secretKey, false)
        if (pubBytes.length !== 1 + 2 * coordinateSize || pubBytes[0] !== 0x04) {
            throw new Error(`Failed to derive uncompressed ${crv} public key`)
        }
        const x = bytesToBase64Url(pubBytes.subarray(1, 1 + coordinateSize))
        const y = bytesToBase64Url(pubBytes.subarray(1 + coordinateSize))

        return {
            secretKey,
            publicJwk: { kty: 'EC', crv, x, y },
        }
    } catch (err) {
        secretKey.fill(0)
        throw err
    }
}

// Used for both Ed25519 and Ed25519ph
async function deriveEd25519KeyPair(ikm: CryptoKey, info: Uint8Array): Promise<DerivedSigningKeyPair> {
    const secretKey = await hkdfDeriveBits(ikm, info, 256)
    const publicKey = ed25519.getPublicKey(secretKey)

    return {
        secretKey,
        publicJwk: {
            kty: 'OKP',
            crv: 'Ed25519',
            x: bytesToBase64Url(publicKey),
        },
    }
}

/** Signing algorithms the sign operation supports, mirroring internal/protocolv2.NormalizeSigningAlgorithm */
export const SIGNING_ALGORITHMS = [
    'ES256',
    'ES384',
    'ES512',
    'Ed25519',
    'Ed25519ph',
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
] as const

export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number]

/** Reports whether keys for a signing algorithm have an OpenSSH public key form */
export function signingAlgorithmHasSshKey(algorithm: string): boolean {
    return isEcdsaSigningAlgorithm(algorithm) || algorithm === 'Ed25519'
}

/**
 * Signs a pre-computed digest (SHA-256/384/512) with an ECDSA raw private scalar without re-hashing
 * Returns a deterministic (RFC 6979), low-S raw r||s signature (64, 96, or 132 bytes)
 */
export async function signDigestEcdsa(
    algorithm: V2EcdsaSigningAlgorithm,
    scalar: Uint8Array,
    digest: Uint8Array
): Promise<Uint8Array> {
    const { curve, digestSize, coordinateSize } = ECDSA_PARAMETERS[algorithm]
    if (digest.length !== digestSize) {
        throw new Error(`Expected ${digestSize}-byte digest, got ${digest.length}`)
    }
    const sig = curve.sign(digest, scalar, { prehash: false, format: 'compact' })
    if (sig.length !== 2 * coordinateSize) {
        throw new Error(`Expected ${2 * coordinateSize}-byte compact signature, got ${sig.length}`)
    }
    return sig
}

/**
 * Signs raw message bytes with Ed25519 and returns the raw 64-byte signature
 */
export async function signMessageEd25519(secretKey: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
    const sig = ed25519.sign(message, secretKey)
    if (sig.length !== 64) {
        throw new Error(`Expected 64-byte Ed25519 signature, got ${sig.length}`)
    }
    return sig
}

const ed25519phScheme = (() => {
    const adjustScalarBytes = (bytes: Uint8Array) => {
        const out = bytes.slice()
        out[0] &= 248
        out[31] &= 127
        out[31] |= 64
        return out
    }
    const ed25519Domain = (data: Uint8Array, ctx: Uint8Array, phflag: boolean) => {
        if (ctx.length > 255) {
            throw new Error('Context is too big')
        }
        return concatBytes(
            new TextEncoder().encode('SigEd25519 no Ed25519 collisions'),
            new Uint8Array([phflag ? 1 : 0, ctx.length]),
            ctx,
            data
        )
    }
    // FHash requires an ArrayBuffer-backed result, so copy the digest instead of returning the input view
    const identityPrehash = (message: Uint8Array) => message.slice()

    return eddsa(ed25519.Point, awasmSha512, {
        adjustScalarBytes,
        domain: ed25519Domain,
        prehash: identityPrehash,
        zip215: true,
    })
})()

/**
 * Signs a pre-computed 64-byte SHA-512 digest with the Ed25519ph dom2 prefix but without re-hashing the digest
 */
export async function signDigestEd25519ph(secretKey: Uint8Array, digest: Uint8Array): Promise<Uint8Array> {
    if (digest.length !== 64) {
        throw new Error(`Expected 64-byte digest, got ${digest.length}`)
    }

    const sig = ed25519phScheme.sign(digest, secretKey)
    if (sig.length !== 64) {
        throw new Error(`Expected 64-byte Ed25519ph signature, got ${sig.length}`)
    }

    return sig
}

/**
 * Signs a signing-key publication payload with the signing key itself to prove possession
 * Mirrors internal/protocolv2.VerifySigningKeyPossession
 */
export async function signSigningKeyPossession(params: {
    algorithm: string
    secretKey: Uint8Array
    canonicalBody: string
}): Promise<string> {
    const message = canonicalSigningKeyPossessionMessage(params.canonicalBody)

    let signature: Uint8Array
    switch (params.algorithm) {
        case 'ES256':
        case 'ES384':
        case 'ES512': {
            const digest = new Uint8Array(
                await crypto.subtle.digest(ECDSA_PARAMETERS[params.algorithm].hash, asBuf(message))
            )
            signature = await signDigestEcdsa(params.algorithm, params.secretKey, digest)
            break
        }
        case 'Ed25519':
            signature = await signMessageEd25519(params.secretKey, message)
            break
        case 'Ed25519ph': {
            const digest = new Uint8Array(await crypto.subtle.digest('SHA-512', asBuf(message)))
            signature = await signDigestEd25519ph(params.secretKey, digest)
            break
        }
        case 'ML-DSA-44':
        case 'ML-DSA-65':
        case 'ML-DSA-87':
            signature = await signMessageMlDsa(params.algorithm, params.secretKey, message)
            break
        default:
            throw new Error(`Unsupported signing algorithm: ${params.algorithm}`)
    }

    return bytesToBase64Url(signature)
}

/**
 * Computes the RFC 7638 JWK thumbprint for a signing public key and returns it as a base64url-encoded SHA-256 digest.
 * For AKP (ML-DSA) keys the thumbprint covers alg, kty, and pub
 */
export async function computeSigningKeyThumbprint(jwk: V2SigningJwk): Promise<string> {
    let canonical: string
    switch (jwk.kty) {
        case 'EC':
            canonical = `{"crv":${JSON.stringify(jwk.crv)},"kty":${JSON.stringify(jwk.kty)},"x":${JSON.stringify(jwk.x)},"y":${JSON.stringify(jwk.y)}}`
            break
        case 'OKP':
            canonical = `{"crv":${JSON.stringify(jwk.crv)},"kty":${JSON.stringify(jwk.kty)},"x":${JSON.stringify(jwk.x)}}`
            break
        case 'AKP':
            canonical = `{"alg":${JSON.stringify(jwk.alg)},"kty":${JSON.stringify(jwk.kty)},"pub":${JSON.stringify(jwk.pub)}}`
            break
    }

    const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical))

    return bytesToBase64Url(new Uint8Array(hash))
}

/**
 * Converts a signing public JWK to a PEM-encoded PKIX public key
 */
export async function signingJwkToPem(jwk: V2SigningJwk): Promise<string> {
    let spki: Uint8Array
    if (jwk.kty === 'EC') {
        // Reject curves outside ECDSA_PARAMETERS before encoding SPKI via WebCrypto
        const { crv } = ecdsaParametersForCurve(jwk.crv)
        const pub = await crypto.subtle.importKey(
            'jwk',
            { kty: jwk.kty, crv, x: jwk.x, y: jwk.y, ext: true } as JsonWebKey,
            { name: 'ECDSA', namedCurve: crv },
            true,
            ['verify']
        )
        spki = new Uint8Array(await crypto.subtle.exportKey('spki', pub))
    } else if (jwk.kty === 'AKP') {
        spki = mlDsaSigningJwkToSpki(jwk)
    } else {
        // CryptoKey doesn't support Ed25519 so we just write the SPKI header and encoded bytes directly
        const x = base64UrlToBytes(jwk.x)
        if (x.length !== 32) {
            throw new Error('Invalid Ed25519 public JWK')
        }

        spki = new Uint8Array(44)
        spki.set([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00], 0)
        spki.set(x, 12)
    }

    let binary = ''
    for (const b of spki) {
        binary += String.fromCharCode(b)
    }
    const b64 = btoa(binary)
    const lines: string[] = []
    for (let i = 0; i < b64.length; i += 64) {
        lines.push(b64.slice(i, i + 64))
    }

    return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`
}

/** Converts a signing public JWK to the OpenSSH authorized_keys public-key format */
export function signingJwkToSshPublicKey(jwk: V2SigningJwk, comment?: string): string {
    if (comment && /[\r\n]/.test(comment)) {
        throw new Error('SSH public key comment must not contain line breaks')
    }

    let keyType: string
    let blob: Uint8Array
    if (jwk.kty === 'AKP') {
        throw new Error(`${jwk.alg} keys have no SSH public key form`)
    } else if (jwk.kty === 'EC') {
        const { curve, crv, sshCurve, coordinateSize } = ecdsaParametersForCurve(jwk.crv)
        let x: Uint8Array
        let y: Uint8Array
        try {
            x = canonicalBase64UrlToBytes(jwk.x)
            y = canonicalBase64UrlToBytes(jwk.y)
        } catch {
            throw new Error(`Invalid ${crv} public JWK`)
        }
        if (x.length !== coordinateSize || y.length !== coordinateSize) {
            throw new Error(`Invalid ${crv} public JWK`)
        }

        keyType = `ecdsa-sha2-${sshCurve}`
        const point = new Uint8Array(1 + 2 * coordinateSize)
        point[0] = 0x04
        point.set(x, 1)
        point.set(y, 1 + coordinateSize)
        try {
            curve.Point.fromBytes(point)
        } catch {
            throw new Error(`Invalid ${crv} public JWK`)
        }
        blob = sshWireStrings([new TextEncoder().encode(keyType), new TextEncoder().encode(sshCurve), point])
    } else {
        if (jwk.crv !== 'Ed25519') {
            throw new Error('Invalid Ed25519 public JWK')
        }
        let x: Uint8Array
        try {
            x = canonicalBase64UrlToBytes(jwk.x)
        } catch {
            throw new Error('Invalid Ed25519 public JWK')
        }
        if (x.length !== 32) {
            throw new Error('Invalid Ed25519 public JWK')
        }

        keyType = 'ssh-ed25519'
        blob = sshWireStrings([new TextEncoder().encode(keyType), x])
    }

    const suffix = comment ? ` ${comment}` : ''
    return `${keyType} ${bytesToBase64(blob)}${suffix}\n`
}

function sshWireStrings(parts: Uint8Array[]): Uint8Array {
    let total = 0
    for (const part of parts) {
        total += 4 + part.length
    }

    const out = new Uint8Array(total)
    let offset = 0
    for (const part of parts) {
        out[offset] = (part.length >>> 24) & 0xff
        out[offset + 1] = (part.length >>> 16) & 0xff
        out[offset + 2] = (part.length >>> 8) & 0xff
        out[offset + 3] = part.length & 0xff
        offset += 4
        out.set(part, offset)
        offset += part.length
    }

    return out
}

function bytesToBase64(bytes: Uint8Array): string {
    let binary = ''
    for (const b of bytes) {
        binary += String.fromCharCode(b)
    }

    return btoa(binary)
}
