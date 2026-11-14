import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'
import { computeSigningKeyThumbprint } from '$lib/crypto'
import {
    anchorEs384JwkToString,
    attestationPayloadCanonicalBody,
    canonicalAttestationMessage,
    canonicalPubkeyBundleMessage,
    canonicalSigningKeyPublicationMessage,
    canonicalWrappedKeyUpdateMessage,
    pubkeyBundlePayloadCanonicalBody,
    signingKeyPublicationPayloadCanonicalBody,
    wrappedKeyHash,
    wrappedKeyUpdatePayloadCanonicalBody,
} from '$lib/crypto-anchor'
import { buildRequestEncAAD, buildTransportAAD } from '$lib/crypto-symmetric'
import { normalizeKeyLabel } from '$lib/key-label'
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

    describe('pubkeyBundleV2', () => {
        for (const tc of vectors.pubkeyBundleV2) {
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
