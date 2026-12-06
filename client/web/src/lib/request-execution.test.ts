import { shake256 } from '@awasm/noble/noble.js'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { describe, expect, it } from 'vitest'

import { decryptTransportEnvelope, deriveSigningKeyPair } from '$lib/crypto'
import { buildTransportAAD } from '$lib/crypto-symmetric'
import {
    buildResponseEnvelope,
    DETAIL_MISMATCH_MESSAGE,
    decryptAndValidateRequestPayload,
} from '$lib/request-execution'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import type { V2PendingRequestItem, V2RequestDetail, V2RequestPayloadInner } from '$lib/v2-types'

const USER_ID = 'user-1'
const PRIMARY_KEY = new Uint8Array(32).fill(0x42)

function makeListItem(overrides?: Partial<V2PendingRequestItem>): V2PendingRequestItem {
    return {
        state: '3f1c2a7e-5b6d-4e8f-9a0b-1c2d3e4f5a6b',
        status: 'pending',
        operation: 'encrypt',
        userId: USER_ID,
        keyLabel: 'my-key',
        algorithm: 'A256GCM',
        requestor: '127.0.0.1',
        requestorAuth: 'requestKey',
        date: 1_700_000_000,
        expiry: 1_700_000_300,
        ...overrides,
    }
}

function makeRequestDetail(overrides?: Partial<V2RequestDetail>): V2RequestDetail {
    return {
        ...makeListItem(),
        note: '',
        oidcIssuer: '',
        oidcSubject: '',
        encryptedRequest: {
            kemCiphertext: '',
            nonce: '',
            ciphertext: '',
        },
        ...overrides,
    }
}

describe('decryptAndValidateRequestPayload', () => {
    it('rejects a detail response that differs from the listed item', async () => {
        const item = makeListItem()
        const req = makeRequestDetail({ keyLabel: 'different-key' })

        const res = await decryptAndValidateRequestPayload({
            item,
            req,
            userId: USER_ID,
            primaryKey: PRIMARY_KEY,
        })
        expect(res).toEqual({
            status: 'invalid',
            message: DETAIL_MISMATCH_MESSAGE,
        })
    })

    it('rejects a request whose envelope cannot be decrypted', async () => {
        const item = makeListItem()
        const req = makeRequestDetail()

        const res = await decryptAndValidateRequestPayload({
            item,
            req,
            userId: USER_ID,
            primaryKey: PRIMARY_KEY,
        })
        expect(res).toEqual({
            status: 'invalid',
            message: "This request can't be decrypted, so it can't be approved.",
        })
    })
})

describe('buildResponseEnvelope', () => {
    const transportKeyPair = ml_kem1024_p384.keygen()
    const clientTransportKey = bytesToBase64Url(transportKeyPair.publicKey)

    it('encrypts and decrypts an AEAD value end-to-end', async () => {
        const plaintext = new TextEncoder().encode('secret message')
        const encryptReq = makeRequestDetail({ operation: 'encrypt', algorithm: 'A256GCM' })
        const encryptInput: V2RequestPayloadInner = {
            value: bytesToBase64Url(plaintext),
            clientTransportKey,
        }

        const { envelope: encEnvelope, publicKey } = await buildResponseEnvelope({
            req: encryptReq,
            input: encryptInput,
            userId: USER_ID,
            primaryKey: PRIMARY_KEY,
        })
        expect(publicKey).toBeUndefined()

        const encPlainBytes = await decryptTransportEnvelope(
            encryptReq.state,
            transportKeyPair.secretKey,
            encEnvelope,
            buildTransportAAD(encryptReq.state, encryptReq.operation, encryptReq.algorithm)
        )
        const encResult = JSON.parse(new TextDecoder().decode(encPlainBytes)) as {
            value: string
            nonce: string
            tag: string
        }

        const decryptReq = makeRequestDetail({ operation: 'decrypt', algorithm: 'A256GCM' })
        const decryptInput: V2RequestPayloadInner = {
            value: encResult.value,
            nonce: encResult.nonce,
            tag: encResult.tag,
            clientTransportKey,
        }
        const { envelope: decEnvelope } = await buildResponseEnvelope({
            req: decryptReq,
            input: decryptInput,
            userId: USER_ID,
            primaryKey: PRIMARY_KEY,
        })

        const decPlainBytes = await decryptTransportEnvelope(
            decryptReq.state,
            transportKeyPair.secretKey,
            decEnvelope,
            buildTransportAAD(decryptReq.state, decryptReq.operation, decryptReq.algorithm)
        )
        const decResult = JSON.parse(new TextDecoder().decode(decPlainBytes)) as { value: string }
        expect(base64UrlToBytes(decResult.value)).toEqual(plaintext)
    })

    it('signs an Ed25519 message and returns the public key', async () => {
        const signReq = makeRequestDetail({ operation: 'sign', algorithm: 'Ed25519' })
        const signInput: V2RequestPayloadInner = {
            value: bytesToBase64Url(new TextEncoder().encode('payload to sign')),
            clientTransportKey,
        }

        const { envelope, publicKey } = await buildResponseEnvelope({
            req: signReq,
            input: signInput,
            userId: USER_ID,
            primaryKey: PRIMARY_KEY,
        })
        expect(publicKey?.jwk.kty).toBe('OKP')
        expect(publicKey?.pem).toContain('BEGIN PUBLIC KEY')

        const plainBytes = await decryptTransportEnvelope(
            signReq.state,
            transportKeyPair.secretKey,
            envelope,
            buildTransportAAD(signReq.state, signReq.operation, signReq.algorithm)
        )
        const signed = JSON.parse(new TextDecoder().decode(plainBytes)) as {
            signature: string
            signingKeyId: string
        }
        expect(base64UrlToBytes(signed.signature).length).toBe(64)
        expect(signed.signingKeyId.length).toBeGreaterThan(0)
    })

    it.each([
        { algorithm: 'ES256', crv: 'P-256', digestSize: 32, sigSize: 64, wrongSize: 48 },
        { algorithm: 'ES384', crv: 'P-384', digestSize: 48, sigSize: 96, wrongSize: 32 },
        { algorithm: 'ES512', crv: 'P-521', digestSize: 64, sigSize: 132, wrongSize: 66 },
    ])(
        'signs an $algorithm digest and rejects wrong digest sizes',
        async ({ algorithm, crv, digestSize, sigSize, wrongSize }) => {
            const signReq = makeRequestDetail({ operation: 'sign', algorithm })
            const digest = new Uint8Array(digestSize).fill(0x5a)

            const { envelope, publicKey } = await buildResponseEnvelope({
                req: signReq,
                input: { value: bytesToBase64Url(digest), clientTransportKey },
                userId: USER_ID,
                primaryKey: PRIMARY_KEY,
            })
            expect(publicKey?.jwk.kty).toBe('EC')
            if (publicKey?.jwk.kty === 'EC') {
                expect(publicKey.jwk.crv).toBe(crv)
            }
            expect(publicKey?.pem).toContain('BEGIN PUBLIC KEY')

            const plainBytes = await decryptTransportEnvelope(
                signReq.state,
                transportKeyPair.secretKey,
                envelope,
                buildTransportAAD(signReq.state, signReq.operation, signReq.algorithm)
            )
            const signed = JSON.parse(new TextDecoder().decode(plainBytes)) as {
                signature: string
                signingKeyId: string
            }
            expect(base64UrlToBytes(signed.signature).length).toBe(sigSize)
            expect(signed.signingKeyId.length).toBeGreaterThan(0)

            await expect(
                buildResponseEnvelope({
                    req: signReq,
                    input: { value: bytesToBase64Url(new Uint8Array(wrongSize)), clientTransportKey },
                    userId: USER_ID,
                    primaryKey: PRIMARY_KEY,
                })
            ).rejects.toThrow(`sign: ${algorithm} digest must be exactly ${digestSize} bytes`)
        }
    )

    it('signs ML-DSA μ, with signatures a standard verifier accepts', async () => {
        const message = new TextEncoder().encode('release manifest')
        const signReq = makeRequestDetail({ operation: 'sign', algorithm: 'ML-DSA-65', keyLabel: 'release' })

        // The requester computes μ from the public key the web UI stored when the key was created
        const { secretKey, publicJwk } = await deriveSigningKeyPair({
            userId: USER_ID,
            keyLabel: 'release',
            algorithm: 'ML-DSA-65',
            primaryKey: PRIMARY_KEY,
        })
        secretKey.fill(0)
        if (publicJwk.kty !== 'AKP') {
            throw new Error('expected an AKP JWK')
        }
        const publicKey = base64UrlToBytes(publicJwk.pub)

        // μ = SHAKE256(SHAKE256(pk, 64) || 0x00 || 0x00 || message, 64)
        const tr = shake256(publicKey, { dkLen: 64 })
        const muInput = new Uint8Array(tr.length + 2 + message.length)
        muInput.set(tr, 0)
        muInput.set(message, tr.length + 2)
        const mu = shake256(muInput, { dkLen: 64 })

        const { envelope, publicKey: returnedKey } = await buildResponseEnvelope({
            req: signReq,
            input: { value: bytesToBase64Url(mu), clientTransportKey },
            userId: USER_ID,
            primaryKey: PRIMARY_KEY,
        })
        expect(returnedKey?.jwk).toEqual(publicJwk)
        expect(returnedKey?.pem).toContain('BEGIN PUBLIC KEY')

        const plain = await decryptTransportEnvelope(
            signReq.state,
            transportKeyPair.secretKey,
            envelope,
            buildTransportAAD(signReq.state, signReq.operation, signReq.algorithm)
        )
        const signed = JSON.parse(new TextDecoder().decode(plain)) as { signature: string }
        expect(ml_dsa65.verify(base64UrlToBytes(signed.signature), message, publicKey)).toBe(true)
    })

    it('rejects ML-DSA values that are not μ', async () => {
        const signReq = makeRequestDetail({ operation: 'sign', algorithm: 'ML-DSA-87' })
        for (const value of [new Uint8Array(32), new TextEncoder().encode('a message instead of μ')]) {
            await expect(
                buildResponseEnvelope({
                    req: signReq,
                    input: { value: bytesToBase64Url(value), clientTransportKey },
                    userId: USER_ID,
                    primaryKey: PRIMARY_KEY,
                })
            ).rejects.toThrow('sign: ML-DSA-87 μ must be exactly 64 bytes')
        }
    })

    it('rejects non-empty nonce on sign and encrypt requests', async () => {
        const signReq = makeRequestDetail({ operation: 'sign', algorithm: 'Ed25519' })
        await expect(
            buildResponseEnvelope({
                req: signReq,
                input: {
                    value: bytesToBase64Url(new Uint8Array(32)),
                    nonce: bytesToBase64Url(new Uint8Array(12)),
                    clientTransportKey,
                },
                userId: USER_ID,
                primaryKey: PRIMARY_KEY,
            })
        ).rejects.toThrow('sign: nonce must be empty')

        const encReq = makeRequestDetail({ operation: 'encrypt', algorithm: 'A256GCM' })
        await expect(
            buildResponseEnvelope({
                req: encReq,
                input: {
                    value: bytesToBase64Url(new Uint8Array(16)),
                    nonce: bytesToBase64Url(new Uint8Array(12)),
                    clientTransportKey,
                },
                userId: USER_ID,
                primaryKey: PRIMARY_KEY,
            })
        ).rejects.toThrow('encrypt: nonce must be empty')
    })
})
