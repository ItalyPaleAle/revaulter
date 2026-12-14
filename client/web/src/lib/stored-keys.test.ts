import { describe, expect, it } from 'vitest'

import { deriveRequestEncKeyPair, generatePrimaryKey, TRANSPORT_ALG } from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorEs384JwkToString,
    anchorFingerprint,
    anchorMldsa87PubToString,
    canonicalPubkeyBundleMessage,
    generateAnchorKeyPair,
    pubkeyBundlePayloadCanonicalBody,
    verifyHybridSignature,
} from '$lib/crypto-anchor'
import { findStoredKeyMismatches, signRequestEncKeyBundle, trustCommand } from '$lib/stored-keys'
import type { V2PubkeyBundle } from '$lib/v2-types'

const USER_ID = 'user-1'

// Builds the bundle the browser creates, as the server returns it
async function makeBundle(primaryKey: Uint8Array, anchor: AnchorKeyPair): Promise<V2PubkeyBundle> {
    const signed = await signRequestEncKeyBundle({ userId: USER_ID, primaryKey, anchor })

    // Round-trip through JSON like the server response
    return JSON.parse(
        JSON.stringify({
            userId: USER_ID,
            requestEncAlg: signed.requestEncAlg,
            requestEncPubkey: signed.requestEncPubkey,
            anchorEs384PublicKey: anchorEs384JwkToString(anchor.es384.publicKeyJwk),
            anchorMldsa87PublicKey: anchorMldsa87PubToString(anchor.mldsa87.publicKey),
            pubkeyBundleVersion: 3,
            pubkeyBundleSignatureEs384: signed.sigEs384,
            pubkeyBundleSignatureMldsa87: signed.sigMldsa87,
        })
    ) as V2PubkeyBundle
}

async function setup() {
    const primaryKey = await generatePrimaryKey()
    const anchor = await generateAnchorKeyPair()
    const localFingerprint = await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)
    return { primaryKey, anchor, localFingerprint }
}

describe('signRequestEncKeyBundle', () => {
    it('signs the bundle that covers the request key derived from the primary key', async () => {
        const { primaryKey, anchor } = await setup()
        const signed = await signRequestEncKeyBundle({ userId: USER_ID, primaryKey, anchor })

        const { publicKeyB64 } = await deriveRequestEncKeyPair({ userId: USER_ID, primaryKey })
        expect(signed.requestEncAlg).toBe(TRANSPORT_ALG)
        expect(signed.requestEncPubkey).toBe(publicKeyB64)

        const body = pubkeyBundlePayloadCanonicalBody({
            userId: USER_ID,
            requestEncAlg: TRANSPORT_ALG,
            requestEncPubkey: publicKeyB64,
            anchorEs384Crv: anchor.es384.publicKeyJwk.crv,
            anchorEs384Kty: anchor.es384.publicKeyJwk.kty,
            anchorEs384X: anchor.es384.publicKeyJwk.x,
            anchorEs384Y: anchor.es384.publicKeyJwk.y,
            anchorMldsa87PublicKey: anchorMldsa87PubToString(anchor.mldsa87.publicKey),
            v: 3,
        })
        const valid = await verifyHybridSignature(
            { es384PublicKeyJwk: anchor.es384.publicKeyJwk, mldsa87PublicKey: anchor.mldsa87.publicKey },
            canonicalPubkeyBundleMessage(body),
            signed.sigEs384,
            signed.sigMldsa87
        )
        expect(valid).toBe(true)
    })
})

describe('findStoredKeyMismatches', () => {
    it('accepts the bundle the browser signed', async () => {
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

    it('detects keys swapped for ones signed by another anchor', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()

        // An attacker replaces the request key, the anchor, and the bundle signatures with its own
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
            'request public key',
            'public key bundle signature',
        ])
    })

    it('detects a request key swapped while keeping the anchor', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)
        const other = await makeBundle(await generatePrimaryKey(), anchor)
        bundle.requestEncPubkey = other.requestEncPubkey

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual(['request public key', 'public key bundle signature'])
    })

    it('detects a request key signed by the anchor for another primary key', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(await generatePrimaryKey(), anchor)

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual(['request public key'])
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

    it('rejects bundles of other algorithms', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)
        bundle.requestEncAlg = 'xwing+a256gcm'

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual(['request public key', 'public key bundle signature'])
    })

    it('rejects bundles of other versions', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)
        bundle.pubkeyBundleVersion = 2

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            localFingerprint,
        })
        expect(problems).toEqual(['public key bundle signature'])
    })

    it('detects a server that has no anchor fingerprint', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const bundle = await makeBundle(primaryKey, anchor)

        const problems = await findStoredKeyMismatches({
            userId: USER_ID,
            primaryKey,
            anchor,
            bundle,
            serverFingerprint: '',
            localFingerprint,
        })
        expect(problems).toEqual(['anchor fingerprint'])
    })

    it('rejects bundle signatures that are not canonical base64url', async () => {
        const { primaryKey, anchor, localFingerprint } = await setup()
        const valid = await makeBundle(primaryKey, anchor)

        // A lenient decoder would decode each of these to the signature's bytes
        const variants: Partial<V2PubkeyBundle>[] = [
            { pubkeyBundleSignatureEs384: `${valid.pubkeyBundleSignatureEs384}A` },
            {
                pubkeyBundleSignatureEs384: `${valid.pubkeyBundleSignatureEs384.slice(0, 10)}\n${valid.pubkeyBundleSignatureEs384.slice(10)}`,
            },
            { pubkeyBundleSignatureMldsa87: `${valid.pubkeyBundleSignatureMldsa87}==` },
        ]
        for (const variant of variants) {
            const problems = await findStoredKeyMismatches({
                userId: USER_ID,
                primaryKey,
                anchor,
                bundle: { ...valid, ...variant },
                localFingerprint,
            })
            expect(problems).toEqual(['public key bundle signature'])
        }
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

    it('adds the request key when there is one', () => {
        expect(trustCommand('https://revaulter.example.com', 'u', 'abcd', 'AbCd-01_ef')).toBe(
            'revaulter-cli trust --server https://revaulter.example.com --user-id u --fingerprint abcd --request-key AbCd-01_ef'
        )
        expect(trustCommand('https://revaulter.example.com', 'u', 'abcd', '')).toBe(
            'revaulter-cli trust --server https://revaulter.example.com --user-id u --fingerprint abcd'
        )
    })

    it('quotes a request key that needs it', () => {
        expect(trustCommand('https://revaulter.example.com', 'u', 'abcd', "a b'c")).toBe(
            "revaulter-cli trust --server https://revaulter.example.com --user-id u --fingerprint abcd --request-key 'a b'\\''c'"
        )
    })
})
