import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { describe, it } from 'vitest'
import {
    computeSigningKeyThumbprint,
    deriveOperationKeyBytes,
    deriveRequestEncKeyPair,
    deriveSigningKeyPair,
    deriveWrappingKey,
    signingJwkToPem,
    wrapPrimaryKey,
} from '$lib/crypto'
import {
    anchorFingerprint,
    generateAnchorKeyPair,
    serializeAnchorSecret,
    signCredentialAttestationV2Hybrid,
    wrapAnchorKey,
} from '$lib/crypto-anchor'
import { devicePublicKeysHash, wrapKeysForDevice } from '$lib/crypto-device'
import { newTestCredentialId, newTestDevice, type TestDeviceSeeds } from '$lib/device-test-helpers'
import { bytesToBase64Url } from '$lib/utils'
import type { Argon2idCost } from '$lib/v2-types'

/**
 * Writes the key hierarchy sections of testdata/protocol-canonical-vectors.json with the web client's code
 * The Go library in internal/clientlib must reproduce the derivations and open the wrappers, and canonical-vectors.test.ts checks every section against the web code
 * The deviceWrappedKeys section holds device wrappers made by the web client, which Go opens with its software device keys
 * The wrappers use random nonces and a random anchor, so each run writes new ones: run it only when these sections need to change
 *
 * pnpm run generate:vectors
 */
const vectorsPath = join(dirname(fileURLToPath(import.meta.url)), '../../../testdata/protocol-canonical-vectors.json')

// Low Argon2id costs keep the tests fast, and p=2 covers parallel lanes
const lowCost: Argon2idCost = { m: 8, t: 1, p: 1 }
const parallelCost: Argon2idCost = { m: 16, t: 2, p: 2 }

function bytes(start: number, length = 32): Uint8Array {
    return Uint8Array.from({ length }, (_, i) => (start + i) & 0xff)
}

async function wrappingKeyVectors() {
    const cases: {
        name: string
        userId: string
        secret: Uint8Array
        password?: string
        salt?: Uint8Array
        cost?: Argon2idCost
    }[] = [
        { name: 'without a password', userId: 'vector-user-1', secret: bytes(0x00) },
        {
            name: 'with a password',
            userId: 'vector-user-1',
            secret: bytes(0x00),
            password: 'correct horse battery staple',
            salt: bytes(0x10, 16),
            cost: lowCost,
        },
        {
            // noble encodes the password as UTF-8 without normalizing it, and Go must do the same
            name: 'with a non-ASCII password and parallel lanes',
            userId: 'vector-user-2',
            secret: bytes(0x40),
            password: 'pässwörd 🔑',
            salt: bytes(0x20, 16),
            cost: parallelCost,
        },
    ]

    const out = []
    for (const tc of cases) {
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: tc.secret,
            userId: tc.userId,
            password: tc.password,
            argon2idSalt: tc.salt,
            argon2idCost: tc.cost,
        })
        out.push({
            name: tc.name,
            userId: tc.userId,
            secret: bytesToBase64Url(tc.secret),
            password: tc.password ?? '',
            argon2id:
                tc.cost && tc.salt
                    ? { m: tc.cost.m, t: tc.cost.t, p: tc.cost.p, salt: bytesToBase64Url(tc.salt) }
                    : undefined,
            wrappingKey: bytesToBase64Url(wrappingKeyBytes),
        })
    }

    return out
}

async function derivationVectors() {
    const cases = [
        { name: 'first user', userId: 'vector-user-1', primaryKey: bytes(0xa0) },
        { name: 'second user', userId: 'vector-user-2', primaryKey: bytes(0x55) },
    ]

    // Every spelling of an AEAD algorithm gives the same key, and an unknown algorithm is bound verbatim
    const operationKeyInputs = [
        { keyLabel: 'default', algorithm: 'A256GCM' },
        { keyLabel: 'default', algorithm: 'aes-256-gcm' },
        { keyLabel: 'default', algorithm: 'C20P' },
        { keyLabel: 'default', algorithm: 'XC20P' },
        { keyLabel: 'default', algorithm: 'xchacha20-poly1305' },
        { keyLabel: 'backups.2026', algorithm: 'XC20P' },
        { keyLabel: 'default', algorithm: 'unknown-alg' },
    ]
    const signingKeyInputs = [
        { keyLabel: 'default', algorithm: 'ES256' },
        { keyLabel: 'default', algorithm: 'Ed25519' },
        { keyLabel: 'default', algorithm: 'Ed25519ph' },
        { keyLabel: 'release+ci', algorithm: 'ES256' },
        { keyLabel: 'default', algorithm: 'ES384' },
        { keyLabel: 'default', algorithm: 'ES512' },
        { keyLabel: 'default', algorithm: 'ML-DSA-44' },
        { keyLabel: 'default', algorithm: 'ML-DSA-65' },
        { keyLabel: 'default', algorithm: 'ML-DSA-87' },
    ]

    const out = []
    for (const tc of cases) {
        const { secretKey, publicKeyB64 } = await deriveRequestEncKeyPair({
            userId: tc.userId,
            primaryKey: tc.primaryKey,
        })
        secretKey.fill(0)

        const operationKeys = []
        for (const input of operationKeyInputs) {
            const key = await deriveOperationKeyBytes({ userId: tc.userId, primaryKey: tc.primaryKey, ...input })
            operationKeys.push({ ...input, key: bytesToBase64Url(key) })
        }

        const signingKeys = []
        for (const input of signingKeyInputs) {
            const { secretKey, publicJwk } = await deriveSigningKeyPair({
                userId: tc.userId,
                primaryKey: tc.primaryKey,
                ...input,
            })
            secretKey.fill(0)
            signingKeys.push({
                ...input,
                jwk: publicJwk,
                thumbprint: await computeSigningKeyThumbprint(publicJwk),
                pem: await signingJwkToPem(publicJwk),
            })
        }

        out.push({
            name: tc.name,
            userId: tc.userId,
            primaryKey: bytesToBase64Url(tc.primaryKey),
            requestEncPublicKey: publicKeyB64,
            operationKeys,
            signingKeys,
        })
    }

    return out
}

async function wrappedKeysVectors() {
    const cases = [
        { name: 'without a password', userId: 'vector-user-1', password: '' },
        { name: 'with a password', userId: 'vector-user-2', password: 'pässwörd 🔑' },
    ]

    const out = []
    for (const tc of cases) {
        const prfSecret = crypto.getRandomValues(new Uint8Array(32))
        const primaryKey = crypto.getRandomValues(new Uint8Array(32))
        const anchor = await generateAnchorKeyPair()

        const { wrappingKeyBytes, argon2idSalt, argon2idCost } = await deriveWrappingKey({
            prfSecret,
            userId: tc.userId,
            password: tc.password || undefined,
            argon2idCost: tc.password ? lowCost : undefined,
        })
        const wrappedPrimaryKey = await wrapPrimaryKey({
            primaryKey,
            wrappingKeyBytes,
            userId: tc.userId,
            passwordRequired: tc.password !== '',
            argon2idSalt,
            argon2idCost,
        })
        const wrappedAnchorKey = await wrapAnchorKey({
            anchorSecret: await serializeAnchorSecret(anchor),
            wrappingKeyBytes,
            userId: tc.userId,
        })

        out.push({
            name: tc.name,
            userId: tc.userId,
            prfSecret: bytesToBase64Url(prfSecret),
            password: tc.password,
            primaryKey: bytesToBase64Url(primaryKey),
            anchorFingerprint: await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey),
            wrappedPrimaryKey,
            wrappedAnchorKey,
        })
    }

    return out
}

// Prefix of the software device key handles that devicekeys.LoadSoftwareKeys in internal/clientlib reads
const softwareHandlesPrefix = 'revaulter/v2/software-device-keys\nv=1\n'

/** Encodes a test device's private keys as Go's software key handles: the two P-384 scalars, the ML-DSA-87 seed, then the ML-KEM-1024 seed */
function softwareKeyHandles(seeds: TestDeviceSeeds): Uint8Array {
    const prefix = new TextEncoder().encode(softwareHandlesPrefix)
    const parts = [prefix, seeds.signEs384Scalar, seeds.kaP384Scalar, seeds.mldsa87Seed, seeds.mlkem1024Seed]
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
    let offset = 0
    for (const part of parts) {
        out.set(part, offset)
        offset += part.length
    }
    return out
}

// Device wrappers made by the web client, with software device keys that Go loads, and the device's v2 attestation signed by the anchor
async function deviceWrappedKeysVectors() {
    const cases = [
        { name: 'without a password', userId: 'vector-user-1', password: '' },
        { name: 'with a password', userId: 'vector-user-2', password: 'pässwörd 🔑' },
    ]

    const out = []
    for (const tc of cases) {
        const device = newTestDevice()
        const credentialId = newTestCredentialId()
        const primaryKey = crypto.getRandomValues(new Uint8Array(32))
        const anchor = await generateAnchorKeyPair()

        const wrapped = await wrapKeysForDevice({
            primaryKey,
            anchor,
            userId: tc.userId,
            credentialId,
            publicKeys: device.publicKeys,
            password: tc.password,
            argon2idCost: lowCost,
        })
        const attestation = await signCredentialAttestationV2Hybrid(anchor, {
            userId: tc.userId,
            credentialId,
            credentialType: 'device',
            credentialPublicKeyHash: await devicePublicKeysHash(device.publicKeys),
            wrappedKeyEpoch: 2,
            createdAt: 1761300000,
        })

        out.push({
            name: tc.name,
            userId: tc.userId,
            credentialId,
            password: tc.password,
            primaryKey: bytesToBase64Url(primaryKey),
            anchorFingerprint: await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey),
            softwareKeyHandles: bytesToBase64Url(softwareKeyHandles(device.seeds)),
            publicKeys: device.publicKeys,
            wrappedPrimaryKey: wrapped.wrappedPrimaryKey,
            wrappedAnchorKey: wrapped.wrappedAnchorKey,
            attestationPayload: attestation.canonicalBody,
            attestationSignatureEs384: attestation.sigEs384,
            attestationSignatureMldsa87: attestation.sigMldsa87,
        })
    }

    return out
}

describe.runIf(process.env.REVAULTER_GENERATE_VECTORS === '1')('generate the key hierarchy vectors', () => {
    it('writes the vectors', async () => {
        const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8'))
        vectors.wrappingKey = await wrappingKeyVectors()
        vectors.derivation = await derivationVectors()
        vectors.wrappedKeys = await wrappedKeysVectors()
        vectors.deviceWrappedKeys = await deviceWrappedKeysVectors()

        // The file is indented with 4 spaces, so unchanged sections are written back byte for byte
        writeFileSync(vectorsPath, `${JSON.stringify(vectors, null, 4)}\n`)
    })
})
