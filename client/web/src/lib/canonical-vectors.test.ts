import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { ed25519 } from '@noble/curves/ed25519.js'
import { p256 } from '@noble/curves/nist.js'
import { describe, expect, it } from 'vitest'
import {
    computeSigningKeyThumbprint,
    decryptRequestPayload,
    decryptTransportEnvelope,
    deriveRequestEncXwingKeyPair,
    signSigningKeyPossession,
} from '$lib/crypto'
import {
    anchorEs384JwkToString,
    attestationPayloadCanonicalBody,
    canonicalAttestationMessage,
    canonicalPubkeyBundleMessage,
    canonicalSigningKeyPossessionMessage,
    canonicalSigningKeyPublicationMessage,
    canonicalWrappedKeyUpdateMessage,
    pubkeyBundlePayloadCanonicalBody,
    signingKeyPublicationPayloadCanonicalBody,
    wrappedKeyHash,
    wrappedKeyUpdatePayloadCanonicalBody,
} from '$lib/crypto-anchor'
import { buildRequestEncAAD, buildTransportAAD } from '$lib/crypto-symmetric'
import { normalizeKeyLabel } from '$lib/key-label'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import type { V2Operation, V2SigningJwk } from '$lib/v2-types'
import { parseVerificationCode } from '$lib/verification-code'

/**
 * Shared Go/TypeScript test vectors for every byte string both implementations must construct identically.
 *
 * The Go suites in internal/protocolv2/canonical_vectors_test.go and internal/clientcore/canonical_vectors_test.go read the same
 * file, so a change to either implementation that is not mirrored in the other fails both test suites instead of
 * silently producing signatures or AEAD tags the other side cannot verify.
 *
 * If a value here changes the wire format changed, and every
 * already-issued signature over the old bytes stops verifying.
 */
const vectorsPath = join(
    dirname(fileURLToPath(import.meta.url)),
    '../../../../testdata/protocol-canonical-vectors.json'
)
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8'))

const decoder = new TextDecoder()

describe('shared canonical vectors', () => {
    it('loads the shared vectors file', () => {
        expect(vectors.attestation.length).toBeGreaterThan(0)
    })

    describe('es384JwkCanonicalBody', () => {
        for (const tc of vectors.es384JwkCanonicalBody) {
            it(tc.name, () => {
                expect(anchorEs384JwkToString(tc.jwk)).toBe(tc.canonicalBody)
            })
        }
    })

    describe('attestation', () => {
        for (const tc of vectors.attestation) {
            it(tc.name, () => {
                const body = attestationPayloadCanonicalBody(tc.payload)
                expect(body).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalAttestationMessage(body))).toBe(tc.message)
            })
        }
    })

    describe('pubkeyBundle', () => {
        for (const tc of vectors.pubkeyBundle) {
            it(tc.name, () => {
                const body = pubkeyBundlePayloadCanonicalBody(tc.payload)
                expect(body).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalPubkeyBundleMessage(body))).toBe(tc.message)
            })
        }
    })

    describe('signingKeyPublication', () => {
        for (const tc of vectors.signingKeyPublication) {
            it(tc.name, () => {
                const body = signingKeyPublicationPayloadCanonicalBody(tc.payload)
                expect(body).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalSigningKeyPublicationMessage(body))).toBe(tc.message)
            })
        }
    })

    describe('signingKeyPossession', () => {
        it('has a vector for every signing algorithm', () => {
            expect(
                vectors.signingKeyPossession.map((tc: { payload: { algorithm: string } }) => tc.payload.algorithm)
            ).toEqual(['ES256', 'Ed25519', 'Ed25519ph'])
        })

        for (const tc of vectors.signingKeyPossession) {
            it(tc.name, async () => {
                const secretKey = base64UrlToBytes(tc.secretKey)

                // The vector's JWK is the public half of its secret key, and its thumbprint is the payload's keyId
                if (tc.payload.algorithm === 'ES256') {
                    const pub = p256.getPublicKey(secretKey, false)
                    expect(bytesToBase64Url(pub.subarray(1, 33))).toBe(tc.jwk.x)
                    expect(bytesToBase64Url(pub.subarray(33, 65))).toBe(tc.jwk.y)
                } else {
                    expect(bytesToBase64Url(ed25519.getPublicKey(secretKey))).toBe(tc.jwk.x)
                }
                expect(await computeSigningKeyThumbprint(tc.jwk)).toBe(tc.payload.keyId)

                const body = signingKeyPublicationPayloadCanonicalBody(tc.payload)
                expect(body).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalSigningKeyPossessionMessage(body))).toBe(tc.message)

                // Signatures are deterministic, and the Go suite verifies the same bytes
                const signature = await signSigningKeyPossession({
                    algorithm: tc.payload.algorithm,
                    secretKey,
                    canonicalBody: body,
                })
                expect(signature).toBe(tc.signature)
            })
        }
    })

    describe('wrappedKeyUpdate', () => {
        it('has vectors', () => {
            expect(vectors.wrappedKeyUpdate.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.wrappedKeyUpdate) {
            it(tc.name, async () => {
                expect(await wrappedKeyHash(tc.wrappedPrimaryKey)).toBe(tc.payload.wrappedPrimaryKeyHash)
                expect(await wrappedKeyHash(tc.wrappedAnchorKey)).toBe(tc.payload.wrappedAnchorKeyHash)

                const body = wrappedKeyUpdatePayloadCanonicalBody(tc.payload)
                expect(body).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalWrappedKeyUpdateMessage(body))).toBe(tc.message)
            })
        }
    })

    describe('transportAad', () => {
        for (const tc of vectors.transportAad) {
            it(tc.name, () => {
                const aad = buildTransportAAD(tc.state, tc.operation as V2Operation, tc.algorithm)
                expect(decoder.decode(aad)).toBe(tc.aad)
            })
        }
    })

    describe('requestEncAad', () => {
        for (const tc of vectors.requestEncAad) {
            it(tc.name, () => {
                const aad = buildRequestEncAAD(tc.algorithm, tc.keyLabel, tc.operation)
                expect(decoder.decode(aad)).toBe(tc.aad)
            })
        }
    })

    // The browser derives the request key and decrypts request envelopes, while Go clients encrypt them and decrypt response envelopes, so these check that both sides use the same derivation, HKDF labels, and AAD
    describe('requestEncKey', () => {
        for (const tc of vectors.requestEncKey) {
            it(tc.name, async () => {
                const { secretKey, publicKeyB64 } = await deriveRequestEncXwingKeyPair({
                    userId: tc.userId,
                    primaryKey: base64UrlToBytes(tc.primaryKey),
                })
                expect(bytesToBase64Url(secretKey)).toBe(tc.seed)
                expect(publicKeyB64).toBe(tc.publicKey)
            })
        }
    })

    describe('requestEnvelope', () => {
        for (const tc of vectors.requestEnvelope) {
            it(tc.name, async () => {
                const inner = await decryptRequestPayload({
                    userId: tc.userId,
                    primaryKey: base64UrlToBytes(tc.primaryKey),
                    kemCiphertext: tc.kemCiphertext,
                    nonce: tc.nonce,
                    ciphertext: tc.ciphertext,
                    aad: buildRequestEncAAD(tc.algorithm, tc.keyLabel, tc.operation),
                })
                expect(inner).toEqual(JSON.parse(tc.plaintext))
            })
        }
    })

    describe('responseEnvelope', () => {
        for (const tc of vectors.responseEnvelope) {
            it(tc.name, async () => {
                const plain = await decryptTransportEnvelope(
                    tc.state,
                    base64UrlToBytes(tc.transportSeed),
                    tc.envelope,
                    buildTransportAAD(tc.state, tc.operation, tc.algorithm)
                )
                expect(decoder.decode(plain)).toBe(tc.plaintext)
            })
        }
    })

    describe('jwkThumbprint', () => {
        for (const tc of vectors.jwkThumbprint) {
            it(tc.name, async () => {
                expect(await computeSigningKeyThumbprint(tc.jwk as V2SigningJwk)).toBe(tc.thumbprint)
            })
        }
    })

    describe('keyLabel', () => {
        it('has vectors', () => {
            expect(vectors.keyLabel.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.keyLabel) {
            it(tc.name, () => {
                expect(normalizeKeyLabel(tc.input)).toBe(tc.canonical)
            })
        }
    })

    describe('verificationCode', () => {
        it('has vectors', () => {
            expect(vectors.verificationCode.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.verificationCode) {
            it(tc.name, () => {
                const code = parseVerificationCode(tc.input)
                if (tc.text === null) {
                    expect(code).toBeNull()
                    return
                }
                expect(code?.text).toBe(tc.text)
                expect(code?.emoji.join(' ')).toBe(tc.emoji)
            })
        }
    })

    describe('verificationCodeEmojis', () => {
        it('lists every emoji in order', () => {
            const emojis = vectors.verificationCodeEmojis.split(' ')
            expect(emojis).toHaveLength(64)

            // The lowest 6 bits of a code pick its first emoji, so the codes from 0 to 63 go through the whole list
            const alphabet = '0123456789ABCDEFGHIJKLMNPQRSTUVWXYZ'
            const got = emojis.map(
                (_: string, i: number) =>
                    parseVerificationCode(
                        `0000${alphabet[Math.floor(i / alphabet.length)]}${alphabet[i % alphabet.length]}`
                    )?.emoji[0]
            )
            expect(got).toEqual(emojis)
        })
    })
})
