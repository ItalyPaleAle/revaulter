import { shake256 } from '@awasm/noble/noble.js'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { describe, expect, it } from 'vitest'

import {
    computeSigningKeyThumbprint,
    deriveSigningKeyPair,
    signingJwkToPem,
    signingJwkToSshPublicKey,
    signSigningKeyPossession,
} from '$lib/crypto'
import { isMlDsaSigningAlgorithm, mlDsaSigningJwkToSpki, signMessageMlDsa, signMuMlDsa } from '$lib/crypto-mldsa'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import type { V2AkpSigningJwk, V2MlDsaSigningAlgorithm } from '$lib/v2-types'

// Shared test primary key: 32 bytes of 0xAA (used as IKM for HKDF derivation tests)
const TEST_PRIMARY_KEY = new Uint8Array(32).fill(0xaa)

describe('ML-DSA signing', () => {
    const algorithms: { alg: V2MlDsaSigningAlgorithm; dsa: typeof ml_dsa65 }[] = [
        { alg: 'ML-DSA-44', dsa: ml_dsa44 },
        { alg: 'ML-DSA-65', dsa: ml_dsa65 },
        { alg: 'ML-DSA-87', dsa: ml_dsa87 },
    ]

    /** Computes μ for pure ML-DSA with an empty context, matching internal/protocolv2.MLDSAMu */
    function computeMu(publicKey: Uint8Array, message: Uint8Array): Uint8Array {
        const tr = shake256(publicKey, { dkLen: 64 })
        const input = new Uint8Array(tr.length + 2 + message.length)
        input.set(tr, 0)
        input.set(message, tr.length + 2)
        return shake256(input, { dkLen: 64 })
    }

    it('identifies ML-DSA signing algorithms', () => {
        expect(isMlDsaSigningAlgorithm('ML-DSA-44')).toBe(true)
        expect(isMlDsaSigningAlgorithm('ML-DSA-65')).toBe(true)
        expect(isMlDsaSigningAlgorithm('ML-DSA-87')).toBe(true)
        expect(isMlDsaSigningAlgorithm('ES256')).toBe(false)
        expect(isMlDsaSigningAlgorithm('Ed25519')).toBe(false)
    })

    for (const { alg, dsa } of algorithms) {
        describe(alg, () => {
            it('derives a deterministic AKP key, unique to the algorithm and label', async () => {
                const derive = (keyLabel: string, algorithm: string) =>
                    deriveSigningKeyPair({ userId: 'u', keyLabel, algorithm, primaryKey: TEST_PRIMARY_KEY })

                const a = await derive('k', alg)
                const b = await derive('k', alg)
                const jwk = a.publicJwk as V2AkpSigningJwk
                expect(jwk).toEqual(b.publicJwk)
                expect(Object.keys(jwk).sort()).toEqual(['alg', 'kty', 'pub'])
                expect(jwk.kty).toBe('AKP')
                expect(jwk.alg).toBe(alg)
                expect(base64UrlToBytes(jwk.pub).length).toBe(dsa.lengths.publicKey)

                const otherLabel = (await derive('other', alg)).publicJwk as V2AkpSigningJwk
                expect(otherLabel.pub).not.toBe(jwk.pub)
            })

            it('signs the message and μ with signatures a standard verifier accepts', async () => {
                const { secretKey, publicJwk } = await deriveSigningKeyPair({
                    userId: 'u',
                    keyLabel: 'k',
                    algorithm: alg,
                    primaryKey: TEST_PRIMARY_KEY,
                })
                const publicKey = base64UrlToBytes((publicJwk as V2AkpSigningJwk).pub)
                const message = new TextEncoder().encode('a release manifest')

                const sig = await signMessageMlDsa(alg, secretKey, message)
                expect(sig.length).toBe(dsa.lengths.signature)
                expect(dsa.verify(sig, message, publicKey)).toBe(true)

                const muSig = await signMuMlDsa(alg, secretKey, computeMu(publicKey, message))
                expect(muSig.length).toBe(dsa.lengths.signature)
                expect(dsa.verify(muSig, message, publicKey)).toBe(true)
                expect(dsa.verify(muSig, new TextEncoder().encode('another manifest'), publicKey)).toBe(false)

                // Signatures are hedged, so they differ every time
                expect(bytesToBase64Url(await signMessageMlDsa(alg, secretKey, message))).not.toBe(
                    bytesToBase64Url(sig)
                )

                await expect(signMuMlDsa(alg, secretKey, new Uint8Array(32))).rejects.toThrow('Expected 64-byte μ')
            })

            it('proves possession with pure ML-DSA over the possession message', async () => {
                const { secretKey, publicJwk } = await deriveSigningKeyPair({
                    userId: 'u',
                    keyLabel: 'k',
                    algorithm: alg,
                    primaryKey: TEST_PRIMARY_KEY,
                })
                const canonicalBody = `userId=u\nalgorithm=${alg}\nkeyLabel=k\nkeyId=x\nwrappedKeyEpoch=1\ncreatedAt=1\nv=1`
                const sig = base64UrlToBytes(
                    await signSigningKeyPossession({ algorithm: alg, secretKey, canonicalBody })
                )
                const message = new TextEncoder().encode(`revaulter/v2/signing-key-possession\n${canonicalBody}`)
                expect(dsa.verify(sig, message, base64UrlToBytes((publicJwk as V2AkpSigningJwk).pub))).toBe(true)
            })

            it('encodes the thumbprint over alg, kty, and pub, and the PEM as SPKI', async () => {
                const { publicJwk } = await deriveSigningKeyPair({
                    userId: 'u',
                    keyLabel: 'k',
                    algorithm: alg,
                    primaryKey: TEST_PRIMARY_KEY,
                })
                const jwk = publicJwk as V2AkpSigningJwk
                const canonical = `{"alg":"${jwk.alg}","kty":"AKP","pub":"${jwk.pub}"}`
                const expected = new Uint8Array(
                    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical))
                )
                expect(await computeSigningKeyThumbprint(jwk)).toBe(bytesToBase64Url(expected))

                // The SPKI ends with the raw public key
                const pem = await signingJwkToPem(jwk)
                const der = Uint8Array.from(atob(pem.replace(/-----(BEGIN|END) PUBLIC KEY-----|\n/g, '')), (c) =>
                    c.charCodeAt(0)
                )
                const publicKeyLength = base64UrlToBytes(jwk.pub).length
                expect(publicKeyLength).toBe(dsa.lengths.publicKey)
                expect(bytesToBase64Url(der.subarray(der.length - publicKeyLength))).toBe(jwk.pub)

                expect(() => mlDsaSigningJwkToSpki({ ...jwk, pub: bytesToBase64Url(new Uint8Array(16)) })).toThrow(
                    'Invalid ML-DSA public JWK'
                )
                expect(() => signingJwkToSshPublicKey(jwk)).toThrow('no SSH public key form')
            })
        })
    }
})
