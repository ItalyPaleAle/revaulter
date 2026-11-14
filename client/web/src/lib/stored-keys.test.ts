import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { describe, expect, it } from 'vitest'

import { deriveRequestEncKeyPair, deriveRequestEncMlkemKeyPair, generatePrimaryKey } from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorEs384JwkToString,
    anchorFingerprint,
    anchorMldsa87PubToString,
    canonicalPubkeyBundleMessage,
    generateAnchorKeyPair,
    type PubkeyBundlePayloadV1,
    pubkeyBundlePayloadV1CanonicalBody,
    signPubkeyBundleHybrid,
} from '$lib/crypto-anchor'
import { findStoredKeyMismatches, trustCommand } from '$lib/stored-keys'
import { asBuf, bytesToBase64Url } from '$lib/utils'
import type { V2PubkeyBundle } from '$lib/v2-types'

const USER_ID = 'user-1'

// Builds the bundle the browser creates at signup, as the server returns it
async function makeBundle(primaryKey: Uint8Array, anchor: AnchorKeyPair, version: 1 | 2 = 2): Promise<V2PubkeyBundle> {
    const { publicKeyJwk } = await deriveRequestEncKeyPair({ userId: USER_ID, primaryKey })
    const { encapsulationKeyB64 } = await deriveRequestEncMlkemKeyPair({ userId: USER_ID, primaryKey })
    const payload: PubkeyBundlePayloadV1 = {
        userId: USER_ID,
        requestEncEcdhPubkey: JSON.stringify(publicKeyJwk),
        requestEncMlkemPubkey: encapsulationKeyB64,
        anchorEs384Crv: anchor.es384.publicKeyJwk.crv,
        anchorEs384Kty: anchor.es384.publicKeyJwk.kty,
        anchorEs384X: anchor.es384.publicKeyJwk.x,
        anchorEs384Y: anchor.es384.publicKeyJwk.y,
        anchorMldsa87PublicKey: anchorMldsa87PubToString(anchor.mldsa87.publicKey),
    }

    let sig: { sigEs384: string; sigMldsa87: string }
    if (version === 2) {
        sig = await signPubkeyBundleHybrid(anchor, { ...payload, v: 2 })
    } else {
        // The web client no longer signs v1 bundles, so sign the legacy message directly
        const msg = canonicalPubkeyBundleMessage(pubkeyBundlePayloadV1CanonicalBody(payload))
        const esSig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, anchor.es384.privateKey, asBuf(msg))
        const mlSig = ml_dsa87.sign(msg, ml_dsa87.keygen(anchor.mldsa87.seed).secretKey)
        sig = { sigEs384: bytesToBase64Url(new Uint8Array(esSig)), sigMldsa87: bytesToBase64Url(new Uint8Array(mlSig)) }
    }

    // Round-trip through JSON like the server response
    return JSON.parse(
        JSON.stringify({
            userId: USER_ID,
            ecdhP256: publicKeyJwk,
            mlkem768: encapsulationKeyB64,
            anchorEs384PublicKey: anchorEs384JwkToString(anchor.es384.publicKeyJwk),
            anchorMldsa87PublicKey: payload.anchorMldsa87PublicKey,
            pubkeyBundleVersion: version,
            pubkeyBundleSignatureEs384: sig.sigEs384,
            pubkeyBundleSignatureMldsa87: sig.sigMldsa87,
        })
    ) as V2PubkeyBundle
}

async function setup() {
    const primaryKey = await generatePrimaryKey()
    const anchor = await generateAnchorKeyPair()
    const localFingerprint = await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)
    return { primaryKey, anchor, localFingerprint }
}

describe('findStoredKeyMismatches', () => {
    it('accepts the bundle created at signup', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            serverFingerprint: localFingerprint,
            localFingerprint,
        })
        expect(problems).toEqual([])
    })

    it('accepts a legacy v1 bundle', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor, 1)

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual([])
    })

    it('treats a missing bundle version as v1', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor, 1)
        delete bundle.pubkeyBundleVersion

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual([])
    })

    it('detects keys swapped for ones signed by another anchor', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()

        // An attacker replaces the request keys, the anchor, and the bundle signatures with its own
        const attackerPrimaryKey = await generatePrimaryKey()
        const attackerAnchor = await generateAnchorKeyPair()
        const bundle = await makeBundle(attackerPrimaryKey, attackerAnchor)
        const attackerFingerprint = await anchorFingerprint(
            attackerAnchor.es384.publicKeyJwk,
            attackerAnchor.mldsa87.publicKey
        )

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            serverFingerprint: attackerFingerprint,
            localFingerprint,
        })
        expect(problems).toEqual([
            'anchor fingerprint',
            'anchor ES384 public key',
            'anchor ML-DSA-87 public key',
            'request ECDH public key',
            'request ML-KEM public key',
            'public key bundle signature',
        ])
    })

    it('detects request keys swapped while keeping the anchor', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)
        const other = await makeBundle(await generatePrimaryKey(), anchor)
        bundle.mlkem768 = other.mlkem768

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual(['request ML-KEM public key', 'public key bundle signature'])
    })

    it('detects an invalid bundle signature', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)
        const other = await makeBundle(primaryKey, await generateAnchorKeyPair())
        bundle.pubkeyBundleSignatureMldsa87 = other.pubkeyBundleSignatureMldsa87

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual(['public key bundle signature'])
    })

    it('rejects an unknown bundle version', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)
        bundle.pubkeyBundleVersion = 3

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual(['public key bundle signature'])
    })

    it('detects a bundle for another user', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)

        const problems = await findStoredKeyMismatches({
            userId: 'user-2',
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toContain('user ID')
    })
})

describe('trustCommand', () => {
    it('builds the command to pin the fingerprint', () => {
        expect(trustCommand('https://revaulter.example.com', '3f1c9a8e-0d6b-4a1f-9a63-2b5e4c7d8e90', 'abcd')).toBe(
            'revaulter-cli trust --server https://revaulter.example.com --user-id 3f1c9a8e-0d6b-4a1f-9a63-2b5e4c7d8e90 --fingerprint abcd'
        )
    })

    it('quotes values that need it', () => {
        expect(trustCommand("https://a b'c", 'u', 'f')).toBe(
            "revaulter-cli trust --server 'https://a b'\\''c' --user-id u --fingerprint f"
        )
    })
})
