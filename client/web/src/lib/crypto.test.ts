import { argon2id } from '@awasm/noble'
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js'
import { p256, p384, p521 } from '@noble/curves/nist.js'
import { bytesToHex } from '@noble/curves/utils.js'

import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { describe, expect, it } from 'vitest'

import {
    computeSigningKeyThumbprint,
    decodeMlkem1024P384PublicKey,
    decryptRequestPayload,
    decryptTransportEnvelope,
    deriveOperationKeyBytes,
    deriveRequestEncKeyPair,
    deriveSigningKeyPair,
    deriveWrappingKey,
    encryptTransportEnvelope,
    generatePrimaryKey,
    MAX_ENVELOPE_CIPHERTEXT_SIZE,
    MLKEM1024_P384_CIPHERTEXT_SIZE,
    MLKEM1024_P384_PUBLIC_KEY_SIZE,
    parseWrappedPrimaryKeyEnvelope,
    signDigestEcdsa,
    signDigestEd25519ph,
    signingJwkToPem,
    signingJwkToSshPublicKey,
    signMessageEd25519,
    TRANSPORT_ALG,
    unwrapPrimaryKey,
    wrapPrimaryKey,
} from '$lib/crypto'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import type { V2EcdsaSigningAlgorithm, V2EcSigningJwk, V2Ed25519SigningJwk } from '$lib/v2-types'

// Shared test primary key: 32 bytes of 0xAA (used as IKM for HKDF derivation tests)
const TEST_PRIMARY_KEY = new Uint8Array(32).fill(0xaa)

function invalidMlkem1024P384PublicKeys(): Record<string, string> {
    const valid = ml_kem1024_p384.keygen().publicKey
    const out: Record<string, string> = {}

    // Set the first 12-bit ML-KEM-1024 coefficient to unreduced values (0xFFF and q = 3329)
    const unreducedMax = valid.slice()
    unreducedMax[0] = 0xff
    unreducedMax[1] |= 0x0f
    out['ML-KEM coefficient 0xFFF'] = bytesToBase64Url(unreducedMax)
    const unreducedQ = valid.slice()
    unreducedQ[0] = 0x01
    unreducedQ[1] = (unreducedQ[1] & 0xf0) | 0x0d
    out['ML-KEM coefficient 3329'] = bytesToBase64Url(unreducedQ)

    // Off-curve P-384 point (y set to 0)
    const offCurve = valid.slice()
    offCurve.fill(0, 1568 + 1 + 48)
    out['off-curve P-384 point'] = bytesToBase64Url(offCurve)

    // Compressed P-384 point prefix
    const compressed = valid.slice()
    compressed[1568] = 0x02
    out['compressed P-384 point'] = bytesToBase64Url(compressed)

    // Point at infinity
    const infinity = valid.slice()
    infinity.fill(0, 1568)
    out['P-384 point at infinity'] = bytesToBase64Url(infinity)

    return out
}

// Shared test PRF secret: 32 bytes of 0xBB (used for wrapping key derivation tests)
const TEST_PRF_SECRET = new Uint8Array(32).fill(0xbb)

// Low-cost Argon2id parameters used only for tests to keep derivation fast
const TEST_ARGON2ID_COST = { m: 8, t: 1, p: 1 }

describe('generatePrimaryKey', () => {
    it('produces 32 bytes', async () => {
        const pk = await generatePrimaryKey()
        expect(pk.length).toBe(32)
    })

    it('produces different keys each call', async () => {
        const pk1 = await generatePrimaryKey()
        const pk2 = await generatePrimaryKey()
        expect(bytesToHex(pk1)).not.toBe(bytesToHex(pk2))
    })
})

describe('argon2id (awasm-noble) determinism', () => {
    // Pinned vector to catch any awasm-noble change that would break existing wrapped-primary-key envelopes
    // The same (password, salt, t, m, p, dkLen) was verified to produce the same output under @noble/hashes 2.2.0 (RFC 9106 conformant)
    it('matches the pinned RFC 9106-conformant vector for ASCII inputs', async () => {
        const password = new TextEncoder().encode('password')
        const salt = new TextEncoder().encode('saltsalt12345678')
        const expected = '4599a3b4658f4a3266e49ef7964b36d9dc8cc6b75a30295ac3b02d85539c0072'

        const out = await argon2id.async(password, salt, { t: 2, m: 256, p: 1, dkLen: 32 })
        expect(bytesToHex(out)).toBe(expected)
    })

    it('matches the pinned vector for binary salt at low cost (deriveWrappingKey-style inputs)', async () => {
        const password = new TextEncoder().encode('test-password')
        const salt = new Uint8Array(16).fill(0x42)
        const expected = 'd7a02862ff4436f797551af3df85d4ea5951e76a0997ffdb8ca2d38497ec9002'

        const out = await argon2id.async(password, salt, { t: 1, m: 8, p: 1, dkLen: 32 })
        expect(bytesToHex(out)).toBe(expected)
    })
})

describe('deriveWrappingKey', () => {
    it('produces 32 bytes without password', async () => {
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
        })
        expect(wrappingKeyBytes.length).toBe(32)
    })

    it('is deterministic without password', async () => {
        const r1 = await deriveWrappingKey({ prfSecret: TEST_PRF_SECRET, userId: 'user-1' })
        const r2 = await deriveWrappingKey({ prfSecret: TEST_PRF_SECRET, userId: 'user-1' })
        expect(bytesToHex(r1.wrappingKeyBytes)).toBe(bytesToHex(r2.wrappingKeyBytes))
    })

    it('differs for different users', async () => {
        const r1 = await deriveWrappingKey({ prfSecret: TEST_PRF_SECRET, userId: 'user-1' })
        const r2 = await deriveWrappingKey({ prfSecret: TEST_PRF_SECRET, userId: 'user-2' })
        expect(bytesToHex(r1.wrappingKeyBytes)).not.toBe(bytesToHex(r2.wrappingKeyBytes))
    })

    it('returns argon2idSalt and stretched when password is provided', async () => {
        const { wrappingKeyBytes, stretched, argon2idSalt } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
            password: 'hunter2',
            argon2idCost: TEST_ARGON2ID_COST,
        })
        expect(wrappingKeyBytes.length).toBe(32)
        expect(stretched).toBeDefined()
        expect(stretched?.length).toBe(32)
        expect(argon2idSalt).toBeDefined()
        expect(argon2idSalt?.length).toBe(16)
    }, 30_000)

    it('throws when password is provided without argon2idCost', async () => {
        await expect(
            deriveWrappingKey({
                prfSecret: TEST_PRF_SECRET,
                userId: 'user-1',
                password: 'hunter2',
            })
        ).rejects.toThrow(/argon2idCost is required/)
    })

    it('is deterministic with password and fixed salt', async () => {
        const fixedSalt = new Uint8Array(16).fill(0x42)
        const r1 = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
            password: 'hunter2',
            argon2idSalt: fixedSalt,
            argon2idCost: TEST_ARGON2ID_COST,
        })
        const r2 = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
            password: 'hunter2',
            argon2idSalt: fixedSalt,
            argon2idCost: TEST_ARGON2ID_COST,
        })
        expect(bytesToHex(r1.wrappingKeyBytes)).toBe(bytesToHex(r2.wrappingKeyBytes))
    }, 30_000)

    it('password changes the wrapping key', async () => {
        const fixedSalt = new Uint8Array(16).fill(0x42)
        const r1 = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
            password: 'password-a',
            argon2idSalt: fixedSalt,
            argon2idCost: TEST_ARGON2ID_COST,
        })
        const r2 = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
            password: 'password-b',
            argon2idSalt: fixedSalt,
            argon2idCost: TEST_ARGON2ID_COST,
        })
        expect(bytesToHex(r1.wrappingKeyBytes)).not.toBe(bytesToHex(r2.wrappingKeyBytes))
    }, 30_000)
})

describe('wrapPrimaryKey / unwrapPrimaryKey', () => {
    it('round-trips without password', async () => {
        const pk = await generatePrimaryKey()
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey: pk,
            wrappingKeyBytes,
            userId: 'user-1',
            passwordRequired: false,
        })

        const unwrapped = await unwrapPrimaryKey({
            wrapped,
            wrappingKeyBytes,
            userId: 'user-1',
        })
        expect(bytesToHex(unwrapped)).toBe(bytesToHex(pk))
    })

    it('round-trips with password', async () => {
        const pk = await generatePrimaryKey()
        const { wrappingKeyBytes, argon2idSalt } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
            password: 'test-password',
            argon2idCost: TEST_ARGON2ID_COST,
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey: pk,
            wrappingKeyBytes,
            userId: 'user-1',
            passwordRequired: true,
            argon2idSalt,
            argon2idCost: TEST_ARGON2ID_COST,
        })

        const unwrapped = await unwrapPrimaryKey({
            wrapped,
            wrappingKeyBytes,
            userId: 'user-1',
        })
        expect(bytesToHex(unwrapped)).toBe(bytesToHex(pk))
    }, 30_000)

    it('envelope has correct structure without password', async () => {
        const pk = await generatePrimaryKey()
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey: pk,
            wrappingKeyBytes,
            userId: 'user-1',
            passwordRequired: false,
        })

        const envelope = parseWrappedPrimaryKeyEnvelope(wrapped)
        expect(envelope.v).toBe(1)
        expect(envelope.passwordRequired).toBe(false)
        expect(envelope.argon2id).toBeUndefined()
        expect(envelope.nonce).toBeTruthy()
        expect(envelope.ciphertext).toBeTruthy()
    })

    it('envelope has correct structure with password', async () => {
        const pk = await generatePrimaryKey()
        const salt = new Uint8Array(16).fill(0x11)
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
            password: 'pw',
            argon2idSalt: salt,
            argon2idCost: TEST_ARGON2ID_COST,
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey: pk,
            wrappingKeyBytes,
            userId: 'user-1',
            passwordRequired: true,
            argon2idSalt: salt,
            argon2idCost: TEST_ARGON2ID_COST,
        })

        const envelope = parseWrappedPrimaryKeyEnvelope(wrapped)
        expect(envelope.v).toBe(1)
        expect(envelope.passwordRequired).toBe(true)
        expect(envelope.argon2id).toBeDefined()
        expect(envelope.argon2id?.m).toBe(TEST_ARGON2ID_COST.m)
        expect(envelope.argon2id?.t).toBe(TEST_ARGON2ID_COST.t)
        expect(envelope.argon2id?.p).toBe(TEST_ARGON2ID_COST.p)
        expect(envelope.argon2id?.salt).toBeTruthy()
    }, 30_000)

    it('rejects wrong wrapping key', async () => {
        const pk = await generatePrimaryKey()
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey: pk,
            wrappingKeyBytes,
            userId: 'user-1',
            passwordRequired: false,
        })

        const wrongKey = crypto.getRandomValues(new Uint8Array(32))
        await expect(
            unwrapPrimaryKey({
                wrapped,
                wrappingKeyBytes: wrongKey,
                userId: 'user-1',
            })
        ).rejects.toThrow('Failed to unwrap')
    })

    it('rejects wrong userId (AAD mismatch)', async () => {
        const pk = await generatePrimaryKey()
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: TEST_PRF_SECRET,
            userId: 'user-1',
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey: pk,
            wrappingKeyBytes,
            userId: 'user-1',
            passwordRequired: false,
        })

        await expect(
            unwrapPrimaryKey({
                wrapped,
                wrappingKeyBytes,
                userId: 'user-2',
            })
        ).rejects.toThrow('Failed to unwrap')
    })
})

describe('parseWrappedPrimaryKeyEnvelope', () => {
    it('rejects invalid version', () => {
        const json = JSON.stringify({ v: 2, passwordRequired: false, nonce: 'aaa', ciphertext: 'bbb' })
        const encoded = bytesToBase64Url(new TextEncoder().encode(json))
        expect(() => parseWrappedPrimaryKeyEnvelope(encoded)).toThrow('Unsupported wrapped key version')
    })

    it('rejects missing passwordRequired', () => {
        const json = JSON.stringify({ v: 1, nonce: 'aaa', ciphertext: 'bbb' })
        const encoded = bytesToBase64Url(new TextEncoder().encode(json))
        expect(() => parseWrappedPrimaryKeyEnvelope(encoded)).toThrow('missing passwordRequired')
    })

    it('rejects password-required envelope without argon2id params', () => {
        const json = JSON.stringify({ v: 1, passwordRequired: true, nonce: 'aaa', ciphertext: 'bbb' })
        const encoded = bytesToBase64Url(new TextEncoder().encode(json))
        expect(() => parseWrappedPrimaryKeyEnvelope(encoded)).toThrow('argon2id params missing')
    })

    function passwordEnvelope(argon2id: { m: number; t: number; p: number }, salt = 'c2FsdHNhbHRzYWx0c2FsdA'): string {
        const json = JSON.stringify({
            v: 1,
            passwordRequired: true,
            argon2id: { ...argon2id, salt },
            nonce: 'aaa',
            ciphertext: 'bbb',
        })
        return bytesToBase64Url(new TextEncoder().encode(json))
    }

    it.each([
        ['15 bytes', 15],
        ['17 bytes', 17],
        ['1 byte', 1],
    ])('rejects an Argon2id salt of %s', (_name, length) => {
        const salt = bytesToBase64Url(new Uint8Array(length).fill(0x42))
        expect(() => parseWrappedPrimaryKeyEnvelope(passwordEnvelope({ m: 1024, t: 4, p: 1 }, salt))).toThrow(
            'Argon2id salt must be 16 bytes'
        )
    })

    it('accepts an Argon2id salt of 16 bytes', () => {
        const salt = bytesToBase64Url(new Uint8Array(16).fill(0x42))
        expect(parseWrappedPrimaryKeyEnvelope(passwordEnvelope({ m: 1024, t: 4, p: 1 }, salt)).argon2id?.salt).toBe(
            salt
        )
    })

    it.each([
        ['the production cost', { m: 128 << 10, t: 4, p: 1 }],
        ['the e2e cost', { m: 8, t: 1, p: 1 }],
        ['the maximum cost', { m: 256 << 10, t: 8, p: 4 }],
    ])('accepts %s', (_name, argon2id) => {
        expect(parseWrappedPrimaryKeyEnvelope(passwordEnvelope(argon2id)).argon2id).toMatchObject(argon2id)
    })

    // The envelope comes from the server, so absurd values must not reach Argon2id and stall the unlock
    it.each([
        ['memory above 256 MiB', { m: (256 << 10) + 1, t: 4, p: 1 }, 'memory'],
        ['memory below 8 KiB per lane', { m: 15, t: 1, p: 2 }, 'memory'],
        ['non-integer memory', { m: 1024.5, t: 4, p: 1 }, 'memory'],
        ['too many iterations', { m: 1024, t: 9, p: 1 }, 'iterations'],
        ['zero iterations', { m: 1024, t: 0, p: 1 }, 'iterations'],
        ['too much parallelism', { m: 1024, t: 4, p: 5 }, 'parallelism'],
        ['zero parallelism', { m: 1024, t: 4, p: 0 }, 'parallelism'],
    ])('rejects %s', (_name, argon2id, field) => {
        expect(() => parseWrappedPrimaryKeyEnvelope(passwordEnvelope(argon2id))).toThrow(`Argon2id ${field}`)
    })
})

describe('deriveOperationKeyBytes', () => {
    it('produces 32 bytes', async () => {
        const key = await deriveOperationKeyBytes({
            userId: 'user-1',
            keyLabel: 'disk-key',
            algorithm: 'A256GCM',
            primaryKey: TEST_PRIMARY_KEY,
        })
        expect(key.length).toBe(32)
    })

    it('refuses a key label that is not in canonical form', async () => {
        for (const keyLabel of ['Disk-Key', 'disk key', '']) {
            await expect(
                deriveOperationKeyBytes({
                    userId: 'user-1',
                    keyLabel,
                    algorithm: 'A256GCM',
                    primaryKey: TEST_PRIMARY_KEY,
                })
            ).rejects.toThrow()
        }
    })

    it('is deterministic', async () => {
        const params = {
            userId: 'user-1',
            keyLabel: 'disk-key',
            algorithm: 'A256GCM',
            primaryKey: TEST_PRIMARY_KEY,
        }
        const k1 = await deriveOperationKeyBytes(params)
        const k2 = await deriveOperationKeyBytes(params)
        expect(bytesToHex(k1)).toBe(bytesToHex(k2))
    })

    it('differs when userId changes', async () => {
        const base = {
            userId: 'user-1',
            keyLabel: 'disk-key',
            algorithm: 'A256GCM',
            primaryKey: TEST_PRIMARY_KEY,
        }
        const k1 = await deriveOperationKeyBytes(base)
        const k2 = await deriveOperationKeyBytes({ ...base, userId: 'user-2' })
        expect(bytesToHex(k1)).not.toBe(bytesToHex(k2))
    })

    it('differs when keyLabel changes', async () => {
        const base = {
            userId: 'user-1',
            keyLabel: 'disk-key',
            algorithm: 'A256GCM',
            primaryKey: TEST_PRIMARY_KEY,
        }
        const k1 = await deriveOperationKeyBytes(base)
        const k2 = await deriveOperationKeyBytes({ ...base, keyLabel: 'other-key' })
        expect(bytesToHex(k1)).not.toBe(bytesToHex(k2))
    })

    it('differs when primaryKey changes', async () => {
        const base = {
            userId: 'user-1',
            keyLabel: 'disk-key',
            algorithm: 'A256GCM',
            primaryKey: TEST_PRIMARY_KEY,
        }
        const k1 = await deriveOperationKeyBytes(base)
        const k2 = await deriveOperationKeyBytes({
            ...base,
            primaryKey: new Uint8Array(32).fill(0xbb),
        })
        expect(bytesToHex(k1)).not.toBe(bytesToHex(k2))
    })
})

describe('deriveRequestEncKeyPair', () => {
    it('is deterministic', async () => {
        const params = { userId: 'user-1', primaryKey: TEST_PRIMARY_KEY }
        const kp1 = await deriveRequestEncKeyPair(params)
        const kp2 = await deriveRequestEncKeyPair(params)
        expect(kp1.publicKeyB64).toBe(kp2.publicKeyB64)
        expect(bytesToHex(kp1.secretKey)).toBe(bytesToHex(kp2.secretKey))
    })

    it('produces different keys for different users', async () => {
        const kp1 = await deriveRequestEncKeyPair({ userId: 'user-1', primaryKey: TEST_PRIMARY_KEY })
        const kp2 = await deriveRequestEncKeyPair({ userId: 'user-2', primaryKey: TEST_PRIMARY_KEY })
        expect(kp1.publicKeyB64).not.toBe(kp2.publicKeyB64)
    })

    it('produces different keys for different primary keys', async () => {
        const kp1 = await deriveRequestEncKeyPair({ userId: 'user-1', primaryKey: TEST_PRIMARY_KEY })
        const kp2 = await deriveRequestEncKeyPair({
            userId: 'user-1',
            primaryKey: new Uint8Array(32).fill(0xcc),
        })
        expect(kp1.publicKeyB64).not.toBe(kp2.publicKeyB64)
    })

    it('returns a 32-byte seed and a 1665-byte MLKEM1024-P384 public key', async () => {
        const { secretKey, publicKeyB64 } = await deriveRequestEncKeyPair({
            userId: 'u',
            primaryKey: TEST_PRIMARY_KEY,
        })
        expect(secretKey.length).toBe(32)
        expect(base64UrlToBytes(publicKeyB64).length).toBe(MLKEM1024_P384_PUBLIC_KEY_SIZE)
        expect(bytesToBase64Url(ml_kem1024_p384.getPublicKey(secretKey))).toBe(publicKeyB64)
    })
})

describe('decryptRequestPayload', () => {
    async function encryptRequest(publicKeyB64: string, inner: object, aad: Uint8Array) {
        const { cipherText, sharedSecret } = ml_kem1024_p384.encapsulate(base64UrlToBytes(publicKeyB64))
        const hkdfKey = await crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey'])
        const aesKey = await crypto.subtle.deriveKey(
            {
                name: 'HKDF',
                hash: 'SHA-256',
                salt: new Uint8Array(),
                info: new TextEncoder().encode('revaulter/v2/request-enc'),
            },
            hkdfKey,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt']
        )
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const ciphertext = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: aad as BufferSource },
            aesKey,
            new TextEncoder().encode(JSON.stringify(inner))
        )
        return {
            kemCiphertext: bytesToBase64Url(cipherText),
            nonce: bytesToBase64Url(nonce),
            ciphertext: bytesToBase64Url(new Uint8Array(ciphertext)),
        }
    }

    const aad = new TextEncoder().encode('algorithm=A256GCM\nkeyLabel=disk-key\noperation=encrypt\nv=1')
    const transportKey = bytesToBase64Url(ml_kem1024_p384.keygen().publicKey)

    it('decrypts a request encrypted to the request key', async () => {
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const env = await encryptRequest(publicKeyB64, { value: 'aGVsbG8', clientTransportKey: transportKey }, aad)

        const inner = await decryptRequestPayload({ userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad, ...env })
        expect(inner.value).toBe('aGVsbG8')
        expect(inner.clientTransportKey).toBe(transportKey)

        await expect(
            decryptRequestPayload({ userId: 'other', primaryKey: TEST_PRIMARY_KEY, aad, ...env })
        ).rejects.toThrow()
        await expect(
            decryptRequestPayload({
                userId: 'u',
                primaryKey: TEST_PRIMARY_KEY,
                aad: new TextEncoder().encode('algorithm=A256GCM\nkeyLabel=disk-key\noperation=decrypt\nv=1'),
                ...env,
            })
        ).rejects.toThrow()
    })

    it('rejects envelope fields of the wrong size', async () => {
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const env = await encryptRequest(publicKeyB64, { value: 'aGVsbG8', clientTransportKey: transportKey }, aad)
        const params = { userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad }

        await expect(
            decryptRequestPayload({ ...params, ...env, kemCiphertext: bytesToBase64Url(new Uint8Array(1568)) })
        ).rejects.toThrow(`KEM ciphertext must be ${MLKEM1024_P384_CIPHERTEXT_SIZE} bytes`)
        await expect(
            decryptRequestPayload({ ...params, ...env, nonce: bytesToBase64Url(new Uint8Array(16)) })
        ).rejects.toThrow('nonce must be 12 bytes')
        await expect(
            decryptRequestPayload({ ...params, ...env, ciphertext: bytesToBase64Url(new Uint8Array(15)) })
        ).rejects.toThrow('ciphertext must be at least 16 bytes')
    })

    it('rejects an invalid P-384 point in the KEM ciphertext', async () => {
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const env = await encryptRequest(publicKeyB64, { value: 'aGVsbG8', clientTransportKey: transportKey }, aad)
        const kemCiphertext = base64UrlToBytes(env.kemCiphertext)
        kemCiphertext.fill(0, 1568)

        await expect(
            decryptRequestPayload({
                userId: 'u',
                primaryKey: TEST_PRIMARY_KEY,
                aad,
                ...env,
                kemCiphertext: bytesToBase64Url(kemCiphertext),
            })
        ).rejects.toThrow()
    })

    it('rejects envelope fields that are not canonical base64url', async () => {
        const params = { userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad }
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const env = await encryptRequest(publicKeyB64, { value: 'aGVsbG8', clientTransportKey: transportKey }, aad)

        // A 12-byte nonce plus one character decodes to 12 bytes with a lenient decoder
        await expect(decryptRequestPayload({ ...params, ...env, nonce: `${env.nonce}A` })).rejects.toThrow('base64url')
        await expect(decryptRequestPayload({ ...params, ...env, nonce: `${env.nonce}==` })).rejects.toThrow('base64url')
        await expect(
            decryptRequestPayload({
                ...params,
                ...env,
                kemCiphertext: `${env.kemCiphertext.slice(0, 10)}\n${env.kemCiphertext.slice(10)}`,
            })
        ).rejects.toThrow('base64url')
    })

    it('rejects an oversized ciphertext', async () => {
        const params = { userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad }
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const env = await encryptRequest(publicKeyB64, { value: 'aGVsbG8', clientTransportKey: transportKey }, aad)

        await expect(
            decryptRequestPayload({
                ...params,
                ...env,
                ciphertext: bytesToBase64Url(new Uint8Array(MAX_ENVELOPE_CIPHERTEXT_SIZE + 1)),
            })
        ).rejects.toThrow('cannot be larger than 300 KB')
        await expect(
            decryptRequestPayload({ ...params, ...env, ciphertext: 'A'.repeat(MAX_ENVELOPE_CIPHERTEXT_SIZE * 2) })
        ).rejects.toThrow('cannot be larger than 300 KB')
    })

    it('rejects a request whose transport key is not a valid MLKEM1024-P384 key', async () => {
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })

        for (const [name, clientTransportKey] of Object.entries(invalidMlkem1024P384PublicKeys())) {
            const env = await encryptRequest(publicKeyB64, { value: 'aGVsbG8', clientTransportKey }, aad)
            await expect(
                decryptRequestPayload({ userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad, ...env }),
                name
            ).rejects.toThrow('Invalid MLKEM1024-P384 public key')
        }
    })

    it('rejects a request whose transport key is not canonical base64url', async () => {
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const valid = base64UrlToBytes(transportKey)
        const nonCanonical = [
            `${transportKey.slice(0, 100)}\n${transportKey.slice(100)}`,
            `${transportKey}==`,
            btoa(String.fromCharCode(...valid)),
        ]

        for (const clientTransportKey of nonCanonical) {
            const env = await encryptRequest(publicKeyB64, { value: 'aGVsbG8', clientTransportKey }, aad)
            await expect(
                decryptRequestPayload({ userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad, ...env })
            ).rejects.toThrow('Invalid MLKEM1024-P384 public key')
        }
    })

    it('rejects a payload that does not have the expected shape', async () => {
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const payloads: object[] = [
            [],
            { value: 'aGVsbG8' },
            { value: 'aGVsbG8', clientTransportKey: 42 },
            { value: 42, clientTransportKey: transportKey },
            { value: 'aGVsbG8', nonce: {}, clientTransportKey: transportKey },
            { value: 'aGVsbG8', clientTransportKey: transportKey, verificationCode: 123456 },
        ]

        for (const inner of payloads) {
            const env = await encryptRequest(publicKeyB64, inner, aad)
            await expect(
                decryptRequestPayload({ userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad, ...env })
            ).rejects.toThrow('Invalid request payload')
        }
    })

    it('rejects a request whose transport key has the wrong size', async () => {
        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: 'u', primaryKey: TEST_PRIMARY_KEY })
        const env = await encryptRequest(
            publicKeyB64,
            { value: 'aGVsbG8', clientTransportKey: bytesToBase64Url(new Uint8Array(1216)) },
            aad
        )

        await expect(decryptRequestPayload({ userId: 'u', primaryKey: TEST_PRIMARY_KEY, aad, ...env })).rejects.toThrow(
            'Invalid MLKEM1024-P384 public key'
        )
    })
})

describe('decodeMlkem1024P384PublicKey', () => {
    it('accepts a valid key', () => {
        const { publicKey } = ml_kem1024_p384.keygen()
        expect(decodeMlkem1024P384PublicKey(bytesToBase64Url(publicKey))).toEqual(publicKey)
    })

    it('rejects keys that requests cannot be encrypted to', () => {
        for (const [name, key] of Object.entries(invalidMlkem1024P384PublicKeys())) {
            expect(() => decodeMlkem1024P384PublicKey(key), name).toThrow('Invalid MLKEM1024-P384 public key')
        }
    })
})

describe('transport envelope encrypt/decrypt round-trip', () => {
    it('encrypts and decrypts with MLKEM1024-P384', async () => {
        // Simulate the CLI, which generates a new MLKEM1024-P384 transport key for each request
        const transport = ml_kem1024_p384.keygen()

        const plaintext = new TextEncoder().encode('secret response data')
        const aad = new TextEncoder().encode('algorithm=A256GCM\noperation=encrypt\nstate=test-state\nv=1')

        // Browser encrypts the response envelope
        const envelope = await encryptTransportEnvelope(
            'test-state',
            bytesToBase64Url(transport.publicKey),
            plaintext,
            aad
        )

        expect(envelope.transportAlg).toBe(TRANSPORT_ALG)
        expect(base64UrlToBytes(envelope.kemCiphertext).length).toBe(MLKEM1024_P384_CIPHERTEXT_SIZE)
        expect(base64UrlToBytes(envelope.nonce).length).toBe(12)
        expect(envelope.ciphertext).toBeTruthy()

        // CLI decrypts the response envelope
        const decrypted = await decryptTransportEnvelope('test-state', transport.secretKey, envelope, aad)

        expect(new TextDecoder().decode(decrypted)).toBe('secret response data')
    })

    it('rejects envelope with wrong state', async () => {
        const transport = ml_kem1024_p384.keygen()
        const envelope = await encryptTransportEnvelope(
            'state-A',
            bytesToBase64Url(transport.publicKey),
            new TextEncoder().encode('data')
        )

        // Decrypt with a different state — HKDF produces a different key, so decryption fails
        await expect(decryptTransportEnvelope('state-B', transport.secretKey, envelope)).rejects.toThrow()
    })

    it('rejects transport keys that are not MLKEM1024-P384 keys', async () => {
        await expect(
            encryptTransportEnvelope(
                'state-A',
                bytesToBase64Url(new Uint8Array(1568)),
                new TextEncoder().encode('data')
            )
        ).rejects.toThrow('Invalid MLKEM1024-P384 public key')

        const infinity = ml_kem1024_p384.keygen().publicKey
        infinity.fill(0, 1568)
        await expect(
            encryptTransportEnvelope('state-A', bytesToBase64Url(infinity), new TextEncoder().encode('data'))
        ).rejects.toThrow()
    })
})

describe('deriveSigningKeyPair', () => {
    it('is deterministic for the same inputs', async () => {
        for (const algorithm of ['ES256', 'Ed25519', 'Ed25519ph']) {
            const a = await deriveSigningKeyPair({
                userId: 'user-1',
                keyLabel: 'payments',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })
            const b = await deriveSigningKeyPair({
                userId: 'user-1',
                keyLabel: 'payments',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })
            expect(a.publicJwk).toStrictEqual(b.publicJwk)
        }
    })

    it('is domain-separated by userId, keyLabel, and primary key', async () => {
        for (const algorithm of ['ES256', 'Ed25519', 'Ed25519ph']) {
            const base = await deriveSigningKeyPair({
                userId: 'user-1',
                keyLabel: 'payments',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })
            const diffUser = await deriveSigningKeyPair({
                userId: 'user-2',
                keyLabel: 'payments',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })
            const diffLabel = await deriveSigningKeyPair({
                userId: 'user-1',
                keyLabel: 'refunds',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })
            const diffKey = await deriveSigningKeyPair({
                userId: 'user-1',
                keyLabel: 'payments',
                algorithm,
                primaryKey: new Uint8Array(32).fill(0xcc),
            })
            expect(diffUser.publicJwk).not.toStrictEqual(base.publicJwk)
            expect(diffLabel.publicJwk).not.toStrictEqual(base.publicJwk)
            expect(diffKey.publicJwk).not.toStrictEqual(base.publicJwk)
        }
    })

    it('rejects unsupported algorithms', async () => {
        await expect(
            deriveSigningKeyPair({
                userId: 'u',
                keyLabel: 'k',
                algorithm: 'RS256',
                primaryKey: TEST_PRIMARY_KEY,
            })
        ).rejects.toThrow(/Unsupported signing algorithm/)
    })

    // The server and the CLI refer to keys by their lowercase label, so a key derived from any other spelling would never be used to sign
    it.each(['Prod-Key', 'prod key', ''])('rejects the non-canonical key label %j', async (keyLabel) => {
        await expect(
            deriveSigningKeyPair({
                userId: 'u',
                keyLabel,
                algorithm: 'ES256',
                primaryKey: TEST_PRIMARY_KEY,
            })
        ).rejects.toThrow(/not in canonical form/)
    })

    it('returns algorithm-appropriate public JWKs without private material', async () => {
        const es256 = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k-es',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        expect(es256.publicJwk.kty).toBe('EC')
        expect((es256.publicJwk as V2EcSigningJwk).crv).toBe('P-256')
        expect((es256.publicJwk as Record<string, unknown>).d).toBeUndefined()

        const ed25519Key = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k-ed',
            algorithm: 'Ed25519',
            primaryKey: TEST_PRIMARY_KEY,
        })
        expect(ed25519Key.publicJwk.kty).toBe('OKP')
        expect((ed25519Key.publicJwk as V2Ed25519SigningJwk).crv).toBe('Ed25519')
        expect((ed25519Key.publicJwk as Record<string, unknown>).d).toBeUndefined()
    })
})

describe('signDigestEcdsa', () => {
    /** Reconstructs the uncompressed P-256 public key bytes (0x04 || X || Y) from the public JWK */
    function publicKeyBytesFromJwk(jwk: { x: string; y: string }): Uint8Array {
        const x = base64UrlToBytes(jwk.x)
        const y = base64UrlToBytes(jwk.y)
        const out = new Uint8Array(65)
        out[0] = 0x04
        out.set(x, 1)
        out.set(y, 33)
        return out
    }

    it('produces a 64-byte raw r||s signature that verifies against the supplied digest', async () => {
        const { secretKey, publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const digest = new Uint8Array(32)
        crypto.getRandomValues(digest)
        const sig = await signDigestEcdsa('ES256', secretKey, digest)
        expect(sig).toBeInstanceOf(Uint8Array)
        expect(sig.length).toBe(64)
        expect(publicJwk.kty).toBe('EC')
        if (publicJwk.kty !== 'EC') {
            throw new Error('expected EC signing key')
        }

        // Verify with prehash:false because the browser now signs the digest directly without re-hashing
        const pubBytes = publicKeyBytesFromJwk(publicJwk)
        const ok = p256.verify(sig, digest, pubBytes, { prehash: false, format: 'compact' })
        expect(ok).toBe(true)
    })

    it('does not verify when the digest is treated as a message that should be hashed (regression check for the prior bug)', async () => {
        const { secretKey, publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const digest = new Uint8Array(32)
        crypto.getRandomValues(digest)
        const sig = await signDigestEcdsa('ES256', secretKey, digest)
        expect(publicJwk.kty).toBe('EC')
        if (publicJwk.kty !== 'EC') {
            throw new Error('expected EC signing key')
        }
        const pubBytes = publicKeyBytesFromJwk(publicJwk)

        // Under the old (buggy) WebCrypto path the browser signed SHA-256(digest)
        // With the fix, signing over the digest directly must NOT verify against SHA-256(digest)
        const rehashed = new Uint8Array(await crypto.subtle.digest('SHA-256', digest as BufferSource))
        const okRehashed = p256.verify(sig, rehashed, pubBytes, { prehash: false, format: 'compact' })
        expect(okRehashed).toBe(false)
    })

    it('rejects digests that are not 32 bytes', async () => {
        const { secretKey } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        await expect(signDigestEcdsa('ES256', secretKey, new Uint8Array(31))).rejects.toThrow(/32-byte digest/)
        await expect(signDigestEcdsa('ES256', secretKey, new Uint8Array(33))).rejects.toThrow(/32-byte digest/)
    })

    const ecdsaCases: {
        algorithm: V2EcdsaSigningAlgorithm
        curve: typeof p384 | typeof p521
        crv: string
        hash: string
        digestSize: number
        coordinateSize: number
    }[] = [
        { algorithm: 'ES384', curve: p384, crv: 'P-384', hash: 'SHA-384', digestSize: 48, coordinateSize: 48 },
        { algorithm: 'ES512', curve: p521, crv: 'P-521', hash: 'SHA-512', digestSize: 64, coordinateSize: 66 },
    ]

    it.each(ecdsaCases)(
        '$algorithm signs a $digestSize-byte digest with a deterministic, low-S signature on $crv',
        async ({ algorithm, curve, crv, hash, digestSize, coordinateSize }) => {
            const { secretKey, publicJwk } = await deriveSigningKeyPair({
                userId: 'u',
                keyLabel: 'k',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })
            expect(secretKey.length).toBe(coordinateSize)
            if (publicJwk.kty !== 'EC') {
                throw new Error('expected EC signing key')
            }
            expect(publicJwk.crv).toBe(crv)
            expect(base64UrlToBytes(publicJwk.x).length).toBe(coordinateSize)
            expect(base64UrlToBytes(publicJwk.y).length).toBe(coordinateSize)

            const message = new TextEncoder().encode('the message to sign')
            const digest = new Uint8Array(await crypto.subtle.digest(hash, message as BufferSource))
            expect(digest.length).toBe(digestSize)

            const sig = await signDigestEcdsa(algorithm, secretKey, digest)
            expect(sig.length).toBe(2 * coordinateSize)
            expect(await signDigestEcdsa(algorithm, secretKey, digest)).toEqual(sig)

            // noble's verify rejects high-S signatures by default, so this also checks the signature is low-S
            const pubBytes = new Uint8Array(1 + 2 * coordinateSize)
            pubBytes[0] = 0x04
            pubBytes.set(base64UrlToBytes(publicJwk.x), 1)
            pubBytes.set(base64UrlToBytes(publicJwk.y), 1 + coordinateSize)
            expect(curve.verify(sig, digest, pubBytes, { prehash: false, format: 'compact' })).toBe(true)

            // WebCrypto verifies the same signature over the message, as a JWS verifier would
            const pub = await crypto.subtle.importKey(
                'jwk',
                { ...publicJwk, ext: true } as JsonWebKey,
                { name: 'ECDSA', namedCurve: crv },
                false,
                ['verify']
            )
            expect(
                await crypto.subtle.verify({ name: 'ECDSA', hash }, pub, sig as BufferSource, message as BufferSource)
            ).toBe(true)

            await expect(signDigestEcdsa(algorithm, secretKey, new Uint8Array(32))).rejects.toThrow(
                new RegExp(`${digestSize}-byte digest`)
            )
        }
    )

    it('derives a different key for each ECDSA algorithm', async () => {
        const thumbprints = new Set<string>()
        for (const algorithm of ['ES256', 'ES384', 'ES512']) {
            const { publicJwk } = await deriveSigningKeyPair({
                userId: 'u',
                keyLabel: 'k',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })
            thumbprints.add(await computeSigningKeyThumbprint(publicJwk))
        }
        expect(thumbprints.size).toBe(3)
    })
})

describe('signMessageEd25519', () => {
    it('matches noble Ed25519 signatures over raw message bytes', async () => {
        const { secretKey, publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'Ed25519',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const msg = new TextEncoder().encode('hello ed25519')
        const sig = await signMessageEd25519(secretKey, msg)
        expect(sig.length).toBe(64)
        expect(sig).toStrictEqual(ed25519.sign(msg, secretKey))
        expect(ed25519.verify(sig, msg, base64UrlToBytes((publicJwk as V2Ed25519SigningJwk).x))).toBe(true)
    })
})

describe('signDigestEd25519ph', () => {
    it('matches standard Ed25519ph signing of the original message digest', async () => {
        const { secretKey, publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'Ed25519ph',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const msg = new TextEncoder().encode('hello ed25519ph')
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-512', msg as BufferSource))
        const sig = await signDigestEd25519ph(secretKey, digest)
        expect(sig.length).toBe(64)
        expect(sig).toStrictEqual(ed25519ph.sign(msg, secretKey))
        expect(ed25519ph.verify(sig, msg, base64UrlToBytes((publicJwk as V2Ed25519SigningJwk).x))).toBe(true)
    })

    it('rejects digests that are not 64 bytes', async () => {
        const { secretKey } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'Ed25519ph',
            primaryKey: TEST_PRIMARY_KEY,
        })
        await expect(signDigestEd25519ph(secretKey, new Uint8Array(63))).rejects.toThrow(/64-byte digest/)
        await expect(signDigestEd25519ph(secretKey, new Uint8Array(65))).rejects.toThrow(/64-byte digest/)
    })
})

describe('computeSigningKeyThumbprint', () => {
    it('matches the expected base64url-encoded SHA-256 over the canonical JWK', async () => {
        const jwk = {
            kty: 'EC' as const,
            crv: 'P-256' as const,
            x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
        }
        const canonical = `{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
        const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical))
        const expected = bytesToBase64Url(new Uint8Array(hash))

        const got = await computeSigningKeyThumbprint(jwk)
        expect(got).toBe(expected)

        // base64url-unpadded length for 32 bytes is 43 chars
        expect(got).toHaveLength(43)
    })

    it('is deterministic across calls', async () => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const a = await computeSigningKeyThumbprint(publicJwk)
        const b = await computeSigningKeyThumbprint(publicJwk)
        expect(a).toBe(b)
    })

    it('differs for different keys', async () => {
        const k1 = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k1',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const k2 = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k2',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const tp1 = await computeSigningKeyThumbprint(k1.publicJwk)
        const tp2 = await computeSigningKeyThumbprint(k2.publicJwk)
        expect(tp1).not.toBe(tp2)
    })
})

describe('signingJwkToPem', () => {
    it('round-trips through SPKI back to the same public JWK', async () => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const pem = await signingJwkToPem(publicJwk)
        expect(pem.startsWith('-----BEGIN PUBLIC KEY-----\n')).toBe(true)
        expect(pem.endsWith('-----END PUBLIC KEY-----\n')).toBe(true)
        expect(publicJwk.kty).toBe('EC')
        if (publicJwk.kty !== 'EC') {
            throw new Error('expected EC signing key')
        }

        // Lines between the envelope must be pure base64 wrapped at 64 chars
        const body = pem.replace('-----BEGIN PUBLIC KEY-----\n', '').replace('-----END PUBLIC KEY-----\n', '')
        const lines = body.split('\n').filter((l) => l.length > 0)
        for (let i = 0; i < lines.length - 1; i++) {
            expect(lines[i].length).toBe(64)
        }

        const der = Uint8Array.from(atob(lines.join('')), (c) => c.charCodeAt(0))
        const pub = await crypto.subtle.importKey(
            'spki',
            der as BufferSource,
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['verify']
        )
        const reJwk = (await crypto.subtle.exportKey('jwk', pub)) as JsonWebKey
        expect(reJwk.kty).toBe('EC')
        expect(reJwk.crv).toBe('P-256')
        expect(reJwk.x).toBe(publicJwk.x)
        expect(reJwk.y).toBe(publicJwk.y)
    })

    it.each([
        { algorithm: 'ES384', crv: 'P-384' },
        { algorithm: 'ES512', crv: 'P-521' },
    ])('round-trips an $algorithm key through SPKI', async ({ algorithm, crv }) => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm,
            primaryKey: TEST_PRIMARY_KEY,
        })
        if (publicJwk.kty !== 'EC') {
            throw new Error('expected EC signing key')
        }
        const pem = await signingJwkToPem(publicJwk)

        const body = pem.replace('-----BEGIN PUBLIC KEY-----\n', '').replace('-----END PUBLIC KEY-----\n', '')
        const der = Uint8Array.from(atob(body.replaceAll('\n', '')), (c) => c.charCodeAt(0))
        const pub = await crypto.subtle.importKey(
            'spki',
            der as BufferSource,
            { name: 'ECDSA', namedCurve: crv },
            true,
            ['verify']
        )
        const reJwk = (await crypto.subtle.exportKey('jwk', pub)) as JsonWebKey
        expect(reJwk.crv).toBe(crv)
        expect(reJwk.x).toBe(publicJwk.x)
        expect(reJwk.y).toBe(publicJwk.y)
    })

    it('rejects an EC JWK on a curve no signing algorithm uses', async () => {
        await expect(
            signingJwkToPem({ kty: 'EC', crv: 'P-192', x: 'AA', y: 'AA' } as unknown as V2EcSigningJwk)
        ).rejects.toThrow(/Unsupported EC curve/)
    })

    it('serializes an Ed25519 public JWK as PKIX PEM', async () => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k-ed',
            algorithm: 'Ed25519',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const pem = await signingJwkToPem(publicJwk)
        expect(pem.startsWith('-----BEGIN PUBLIC KEY-----\n')).toBe(true)
        expect(pem.endsWith('-----END PUBLIC KEY-----\n')).toBe(true)
    })
})

describe('signingJwkToSshPublicKey', () => {
    it('serializes a P-256 JWK as an OpenSSH authorized_keys line', async () => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'ES256',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const ssh = signingJwkToSshPublicKey(publicJwk, 'k-ES256')
        const parts = ssh.trim().split(' ')
        expect(parts).toHaveLength(3)
        expect(parts[0]).toBe('ecdsa-sha2-nistp256')
        expect(parts[2]).toBe('k-ES256')
        expect(publicJwk.kty).toBe('EC')
        if (publicJwk.kty !== 'EC') {
            throw new Error('expected EC signing key')
        }

        const blob = Uint8Array.from(atob(parts[1]), (c) => c.charCodeAt(0))
        let offset = 0
        const readString = () => {
            const len = (blob[offset] << 24) | (blob[offset + 1] << 16) | (blob[offset + 2] << 8) | blob[offset + 3]
            offset += 4
            const out = blob.slice(offset, offset + len)
            offset += len
            return out
        }

        expect(new TextDecoder().decode(readString())).toBe('ecdsa-sha2-nistp256')
        expect(new TextDecoder().decode(readString())).toBe('nistp256')
        const point = readString()
        expect(point[0]).toBe(0x04)
        expect(bytesToBase64Url(point.slice(1, 33))).toBe(publicJwk.x)
        expect(bytesToBase64Url(point.slice(33, 65))).toBe(publicJwk.y)
        expect(offset).toBe(blob.length)
    })

    it.each([
        { algorithm: 'ES384', keyType: 'ecdsa-sha2-nistp384', curve: 'nistp384', coordinateSize: 48 },
        { algorithm: 'ES512', keyType: 'ecdsa-sha2-nistp521', curve: 'nistp521', coordinateSize: 66 },
    ])('serializes an $algorithm JWK as $keyType', async ({ algorithm, keyType, curve, coordinateSize }) => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm,
            primaryKey: TEST_PRIMARY_KEY,
        })
        if (publicJwk.kty !== 'EC') {
            throw new Error('expected EC signing key')
        }
        const ssh = signingJwkToSshPublicKey(publicJwk, `k-${algorithm}`)
        const parts = ssh.trim().split(' ')
        expect(parts).toHaveLength(3)
        expect(parts[0]).toBe(keyType)

        const blob = Uint8Array.from(atob(parts[1]), (c) => c.charCodeAt(0))
        let offset = 0
        const readString = () => {
            const len = (blob[offset] << 24) | (blob[offset + 1] << 16) | (blob[offset + 2] << 8) | blob[offset + 3]
            offset += 4
            const out = blob.slice(offset, offset + len)
            offset += len
            return out
        }

        expect(new TextDecoder().decode(readString())).toBe(keyType)
        expect(new TextDecoder().decode(readString())).toBe(curve)
        const point = readString()
        expect(point.length).toBe(1 + 2 * coordinateSize)
        expect(point[0]).toBe(0x04)
        expect(bytesToBase64Url(point.slice(1, 1 + coordinateSize))).toBe(publicJwk.x)
        expect(bytesToBase64Url(point.slice(1 + coordinateSize))).toBe(publicJwk.y)
        expect(offset).toBe(blob.length)
    })

    it('serializes an Ed25519 JWK as an OpenSSH authorized_keys line', async () => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k-ed',
            algorithm: 'Ed25519',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const ssh = signingJwkToSshPublicKey(publicJwk, 'k-Ed25519')
        const parts = ssh.trim().split(' ')
        expect(parts).toHaveLength(3)
        expect(parts[0]).toBe('ssh-ed25519')
        expect(parts[2]).toBe('k-Ed25519')
    })

    it('rejects off-curve or unpadded EC JWKs and line breaks in SSH comments', async () => {
        const { publicJwk } = await deriveSigningKeyPair({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'ES512',
            primaryKey: TEST_PRIMARY_KEY,
        })
        if (publicJwk.kty !== 'EC') {
            throw new Error('expected EC signing key')
        }

        expect(() => signingJwkToSshPublicKey(publicJwk, 'bad\ncomment')).toThrow(/line breaks/)
        expect(() => signingJwkToSshPublicKey(publicJwk, 'bad\rcomment')).toThrow(/line breaks/)

        // 65-byte unpadded P-521 coordinate must be rejected
        const shortX = bytesToBase64Url(new Uint8Array(65))
        expect(() => signingJwkToSshPublicKey({ ...publicJwk, x: shortX })).toThrow(/Invalid P-521 public JWK/)

        // 66-byte coordinate >= field prime (top byte 0xff) or off-curve point must be rejected
        const outOfRangeX = bytesToBase64Url(new Uint8Array(66).fill(0xff))
        expect(() => signingJwkToSshPublicKey({ ...publicJwk, x: outOfRangeX })).toThrow(/Invalid P-521 public JWK/)
    })
})
