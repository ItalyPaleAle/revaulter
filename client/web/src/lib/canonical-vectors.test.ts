import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { ed25519 } from '@noble/curves/ed25519.js'
import { p256, p384, p521 } from '@noble/curves/nist.js'
import { describe, expect, it } from 'vitest'
import {
    computeSigningKeyThumbprint,
    decryptRequestPayload,
    decryptTransportEnvelope,
    deriveOperationKeyBytes,
    deriveRequestEncKeyPair,
    deriveSigningKeyPair,
    deriveWrappingKey,
    parseWrappedPrimaryKeyEnvelope,
    signingJwkToPem,
    signSigningKeyPossession,
    unwrapPrimaryKey,
} from '$lib/crypto'
import {
    anchorEs384JwkToString,
    anchorFingerprint,
    attestationPayloadCanonicalBody,
    attestationPayloadV2CanonicalBody,
    canonicalAttestationMessage,
    canonicalPairingNonceSignatureMessage,
    canonicalPubkeyBundleMessage,
    canonicalSigningKeyPossessionMessage,
    canonicalSigningKeyPublicationMessage,
    canonicalWrappedKeyUpdateMessage,
    parseAttestationPayloadV2,
    pubkeyBundlePayloadCanonicalBody,
    signingKeyPublicationPayloadCanonicalBody,
    unwrapAnchorKey,
    wrappedKeyHash,
    wrappedKeyUpdatePayloadCanonicalBody,
} from '$lib/crypto-anchor'
import {
    canonicalDeviceLoginMessage,
    canonicalDeviceReauthMessage,
    deviceLoginPayloadCanonicalBody,
    devicePublicKeysCanonicalBody,
    devicePublicKeysHash,
    deviceReauthPayloadCanonicalBody,
    deviceUnlockInfo,
    verifyDeviceAttestation,
} from '$lib/crypto-device'
import { buildRequestEncAAD, buildTransportAAD } from '$lib/crypto-symmetric'
import { newTestDevice } from '$lib/device-test-helpers'
import { normalizeKeyLabel } from '$lib/key-label'
import {
    canonicalPairingHelloMessage,
    canonicalPairingNonceMessage,
    derivePairingMacKey,
    pairingCode,
    pairingHelloMac,
    pairingMacKeyInfo,
    pairingNonceMac,
    pairingPayloadCanonicalBody,
    pairingPayloadLink,
    pairingPayloadText,
} from '$lib/pairing'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import type { V2Operation, V2SigningJwk } from '$lib/v2-types'
import { parseVerificationCode } from '$lib/verification-code'

/**
 * Shared Go/TypeScript test vectors for every byte string both implementations must construct identically.
 *
 * The Go suites in internal/protocolv2/canonical_vectors_test.go and internal/clientlib/cryptocore/canonical_vectors_test.go read the same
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
            ).toEqual(['ES256', 'ES384', 'ES512', 'Ed25519', 'Ed25519ph'])
        })

        for (const tc of vectors.signingKeyPossession) {
            it(tc.name, async () => {
                const secretKey = base64UrlToBytes(tc.secretKey)

                const ecdsaCurves: Record<string, typeof p256 | typeof p384 | typeof p521> = {
                    ES256: p256,
                    ES384: p384,
                    ES512: p521,
                }
                const curve = ecdsaCurves[tc.payload.algorithm]
                if (curve) {
                    // The secret key is the raw scalar, and the public point is 0x04 || X || Y
                    const pub = curve.getPublicKey(secretKey, false)
                    const coordinateSize = (pub.length - 1) / 2
                    expect(bytesToBase64Url(pub.subarray(1, 1 + coordinateSize))).toBe(tc.jwk.x)
                    expect(bytesToBase64Url(pub.subarray(1 + coordinateSize))).toBe(tc.jwk.y)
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

    describe('requestEncKey', () => {
        for (const tc of vectors.requestEncKey) {
            it(tc.name, async () => {
                const { secretKey, publicKeyB64 } = await deriveRequestEncKeyPair({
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

    describe('wrappingKey', () => {
        it('has vectors', () => {
            expect(vectors.wrappingKey.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.wrappingKey) {
            it(tc.name, async () => {
                const { wrappingKeyBytes } = await deriveWrappingKey({
                    prfSecret: base64UrlToBytes(tc.secret),
                    userId: tc.userId,
                    password: tc.password || undefined,
                    argon2idSalt: tc.argon2id ? base64UrlToBytes(tc.argon2id.salt) : undefined,
                    argon2idCost: tc.argon2id,
                })
                expect(bytesToBase64Url(wrappingKeyBytes)).toBe(tc.wrappingKey)
            })
        }
    })

    describe('derivation', () => {
        it('has vectors', () => {
            expect(vectors.derivation.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.derivation) {
            it(tc.name, async () => {
                const primaryKey = base64UrlToBytes(tc.primaryKey)

                const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: tc.userId, primaryKey })
                expect(publicKeyB64).toBe(tc.requestEncPublicKey)

                for (const op of tc.operationKeys) {
                    const key = await deriveOperationKeyBytes({
                        userId: tc.userId,
                        keyLabel: op.keyLabel,
                        algorithm: op.algorithm,
                        primaryKey,
                    })
                    expect(bytesToBase64Url(key)).toBe(op.key)
                }

                for (const sk of tc.signingKeys) {
                    const { publicJwk } = await deriveSigningKeyPair({
                        userId: tc.userId,
                        keyLabel: sk.keyLabel,
                        algorithm: sk.algorithm,
                        primaryKey,
                    })
                    expect(publicJwk).toEqual(sk.jwk)
                    expect(await computeSigningKeyThumbprint(publicJwk)).toBe(sk.thumbprint)
                    expect(await signingJwkToPem(publicJwk)).toBe(sk.pem)
                }
            })
        }
    })

    describe('devicePublicKeys', () => {
        it('has vectors', () => {
            expect(vectors.devicePublicKeys.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.devicePublicKeys) {
            it(tc.name, async () => {
                expect(devicePublicKeysCanonicalBody(tc.keys)).toBe(tc.canonicalBody)
                expect(await devicePublicKeysHash(tc.keys)).toBe(tc.hash)
            })
        }
    })

    describe('attestationV2', () => {
        it('has a vector for each credential type', () => {
            expect(
                vectors.attestationV2.map((tc: { payload: { credentialType: string } }) => tc.payload.credentialType)
            ).toEqual(['passkey', 'device'])
        })

        for (const tc of vectors.attestationV2) {
            it(tc.name, () => {
                const body = attestationPayloadV2CanonicalBody(tc.payload)
                expect(body).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalAttestationMessage(body))).toBe(tc.message)
                expect(parseAttestationPayloadV2(tc.canonicalBody)).toEqual(tc.payload)
            })
        }

        it('keeps v1 bodies apart from v2', () => {
            for (const tc of vectors.attestation) {
                expect(() => parseAttestationPayloadV2(tc.canonicalBody)).toThrow()
            }
        })
    })

    describe('deviceLogin', () => {
        it('has vectors', () => {
            expect(vectors.deviceLogin.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.deviceLogin) {
            it(tc.name, () => {
                expect(deviceLoginPayloadCanonicalBody(tc.payload)).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalDeviceLoginMessage(tc.payload))).toBe(tc.message)
            })
        }
    })

    describe('deviceReauth', () => {
        it('has vectors', () => {
            expect(vectors.deviceReauth.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.deviceReauth) {
            it(tc.name, () => {
                expect(deviceReauthPayloadCanonicalBody(tc.payload)).toBe(tc.canonicalBody)
                expect(decoder.decode(canonicalDeviceReauthMessage(tc.payload))).toBe(tc.message)
            })
        }
    })

    describe('deviceUnlockInfo', () => {
        it('has vectors', () => {
            expect(vectors.deviceUnlockInfo.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.deviceUnlockInfo) {
            it(tc.name, () => {
                expect(deviceUnlockInfo(tc.userId, tc.credentialId)).toBe(tc.info)
            })
        }
    })

    describe('pairingPayload', () => {
        it('has vectors', () => {
            expect(vectors.pairingPayload.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.pairingPayload) {
            it(tc.name, () => {
                expect(pairingPayloadCanonicalBody(tc.payload)).toBe(tc.canonicalBody)
                expect(pairingPayloadText(tc.payload)).toBe(tc.text)
                expect(pairingPayloadLink(tc.payload)).toBe(tc.link)
            })
        }
    })

    describe('pairingMacKey', () => {
        it('has vectors', () => {
            expect(vectors.pairingMacKey.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.pairingMacKey) {
            it(tc.name, async () => {
                expect(pairingMacKeyInfo(tc.sessionId)).toBe(tc.info)
                const macKey = await derivePairingMacKey(base64UrlToBytes(tc.secret), tc.sessionId)
                expect(bytesToBase64Url(macKey)).toBe(tc.macKey)
            })
        }
    })

    describe('pairingTranscript', () => {
        it('has vectors', () => {
            expect(vectors.pairingTranscript.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.pairingTranscript) {
            it(tc.name, async () => {
                expect(decoder.decode(canonicalPairingHelloMessage(tc.transcript))).toBe(tc.message)
                const mac = await pairingHelloMac(base64UrlToBytes(tc.macKey), tc.transcript)
                expect(bytesToBase64Url(mac)).toBe(tc.mac)
            })
        }
    })

    describe('pairingNonce', () => {
        it('has vectors', () => {
            expect(vectors.pairingNonce.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.pairingNonce) {
            it(tc.name, async () => {
                expect(decoder.decode(canonicalPairingNonceMessage(tc.payload))).toBe(tc.message)
                const macKey = base64UrlToBytes(tc.macKey)
                expect(bytesToBase64Url(await pairingNonceMac(macKey, tc.payload))).toBe(tc.mac)
                expect(await pairingCode(macKey, tc.payload)).toBe(tc.code)
            })
        }
    })

    describe('pairingNonceSignature', () => {
        it('has vectors', () => {
            expect(vectors.pairingNonceSignature.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.pairingNonceSignature) {
            it(tc.name, () => {
                expect(decoder.decode(canonicalPairingNonceSignatureMessage(tc.payload))).toBe(tc.message)
            })
        }
    })

    describe('deviceWrappedKeys', () => {
        it('has vectors', () => {
            expect(vectors.deviceWrappedKeys.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.deviceWrappedKeys) {
            it(tc.name, async () => {
                // The handles hold the two P-384 scalars, the ML-DSA-87 seed, and the ML-KEM-1024 seed, after a prefix
                const handles = base64UrlToBytes(tc.softwareKeyHandles)
                const prefixLength = new TextEncoder().encode('revaulter/v2/software-device-keys\nv=1\n').length
                const at = (offset: number, length: number) =>
                    handles.slice(prefixLength + offset, prefixLength + offset + length)
                const device = newTestDevice({
                    signEs384Scalar: at(0, 48),
                    kaP384Scalar: at(48, 48),
                    mldsa87Seed: at(96, 32),
                    mlkem1024Seed: at(128, 64),
                })
                expect(device.publicKeys).toEqual(tc.publicKeys)

                const opened = await device.unwrap({
                    wrappedPrimaryKey: tc.wrappedPrimaryKey,
                    wrappedAnchorKey: tc.wrappedAnchorKey,
                    userId: tc.userId,
                    credentialId: tc.credentialId,
                    password: tc.password,
                })
                expect(bytesToBase64Url(opened.primaryKey)).toBe(tc.primaryKey)
                expect(await anchorFingerprint(opened.anchor.es384.publicKeyJwk, opened.anchor.mldsa87.publicKey)).toBe(
                    tc.anchorFingerprint
                )

                const attested = await verifyDeviceAttestation(opened.anchor, tc.userId, tc)
                expect(attested.credentialType).toBe('device')
            })
        }
    })

    describe('wrappedKeys', () => {
        it('has vectors', () => {
            expect(vectors.wrappedKeys.length).toBeGreaterThan(0)
        })

        for (const tc of vectors.wrappedKeys) {
            it(tc.name, async () => {
                const envelope = parseWrappedPrimaryKeyEnvelope(tc.wrappedPrimaryKey)
                expect(envelope.passwordRequired).toBe(tc.password !== '')

                const { wrappingKeyBytes } = await deriveWrappingKey({
                    prfSecret: base64UrlToBytes(tc.prfSecret),
                    userId: tc.userId,
                    password: tc.password || undefined,
                    argon2idSalt: envelope.argon2id ? base64UrlToBytes(envelope.argon2id.salt) : undefined,
                    argon2idCost: envelope.argon2id,
                })

                const primaryKey = await unwrapPrimaryKey({
                    wrapped: tc.wrappedPrimaryKey,
                    wrappingKeyBytes,
                    userId: tc.userId,
                })
                expect(bytesToBase64Url(primaryKey)).toBe(tc.primaryKey)

                const anchor = await unwrapAnchorKey({
                    wrapped: tc.wrappedAnchorKey,
                    wrappingKeyBytes,
                    userId: tc.userId,
                })
                expect(await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)).toBe(
                    tc.anchorFingerprint
                )
            })
        }
    })
})
