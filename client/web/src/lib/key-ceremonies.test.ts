import { describe, expect, it } from 'vitest'

import { generatePrimaryKey } from '$lib/crypto'
import { anchorFingerprint, generateAnchorKeyPair } from '$lib/crypto-anchor'
import {
    createAddPasskeyBundle,
    createSigningKeyPublicationProof,
    createSignupKeyBundle,
    deriveSigningKeyMaterial,
    signWrappedKeysUpdate,
    unwrapKeysWithPassword,
    unwrapKeysWithPrf,
    wrapKeysForPasswordChange,
} from '$lib/key-ceremonies'

const USER_ID = 'user-ceremony-1'
const PRF_SECRET = new Uint8Array(32).fill(0x5a)

describe('key-ceremonies', () => {
    it('creates a signup bundle and unwraps keys with PRF only', async () => {
        const { primaryKey, anchor, finalizePayload } = await createSignupKeyBundle({
            prfSecret: PRF_SECRET,
            userId: USER_ID,
            credentialId: 'cred-1',
            credentialPublicKeyHash: 'hash-1',
        })

        const unwrapped = await unwrapKeysWithPrf({
            prfSecret: PRF_SECRET,
            userId: USER_ID,
            wrappedPrimaryKey: finalizePayload.wrappedPrimaryKey,
            wrappedAnchorKey: finalizePayload.wrappedAnchorKey,
        })

        expect(unwrapped.primaryKey).toEqual(primaryKey)
        if (!unwrapped.anchor) {
            throw new Error('Expected unwrapped anchor to be present')
        }
        const expectedFp = await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)
        const actualFp = await anchorFingerprint(
            unwrapped.anchor.es384.publicKeyJwk,
            unwrapped.anchor.mldsa87.publicKey
        )
        expect(actualFp).toBe(expectedFp)
    })

    it('wraps and unwraps keys with a password and signs wrapped-key updates', async () => {
        const primaryKey = await generatePrimaryKey()
        const anchor = await generateAnchorKeyPair()

        const wrapped = await wrapKeysForPasswordChange({
            prfSecret: PRF_SECRET,
            userId: USER_ID,
            primaryKey,
            anchor,
            password: 'correct-horse-battery-staple',
        })

        const unwrapped = await unwrapKeysWithPassword({
            prfSecret: PRF_SECRET,
            userId: USER_ID,
            password: 'correct-horse-battery-staple',
            wrappedPrimaryKey: wrapped.wrappedPrimaryKey,
            wrappedAnchorKey: wrapped.wrappedAnchorKey,
        })
        expect(unwrapped.primaryKey).toEqual(primaryKey)
        expect(unwrapped.anchor).not.toBeNull()

        const sig = await signWrappedKeysUpdate({
            anchor,
            userId: USER_ID,
            credentialId: 'cred-1',
            wrappedPrimaryKey: wrapped.wrappedPrimaryKey,
            wrappedAnchorKey: wrapped.wrappedAnchorKey,
            challenge: 'challenge-123',
        })
        expect(sig.sigEs384.length).toBeGreaterThan(0)
        expect(sig.sigMldsa87.length).toBeGreaterThan(0)
    }, 15_000)

    it('creates an add-passkey bundle that unwraps to the same keys', async () => {
        const primaryKey = await generatePrimaryKey()
        const anchor = await generateAnchorKeyPair()
        const secondPrf = new Uint8Array(32).fill(0x7c)

        const bundle = await createAddPasskeyBundle({
            prfSecret: secondPrf,
            userId: USER_ID,
            primaryKey,
            anchor,
            credentialId: 'cred-2',
            credentialPublicKeyHash: 'hash-2',
            wrappedKeyEpoch: 2,
        })

        const unwrapped = await unwrapKeysWithPrf({
            prfSecret: secondPrf,
            userId: USER_ID,
            wrappedPrimaryKey: bundle.wrappedPrimaryKey,
            wrappedAnchorKey: bundle.wrappedAnchorKey,
        })
        expect(unwrapped.primaryKey).toEqual(primaryKey)
    })

    it('derives signing key material and signs a publication proof', async () => {
        const primaryKey = await generatePrimaryKey()
        const anchor = await generateAnchorKeyPair()

        const derived = await deriveSigningKeyMaterial({
            userId: USER_ID,
            primaryKey,
            label: 'My-Signing-Key',
            algorithm: 'Ed25519',
        })
        expect(derived.keyLabel).toBe('my-signing-key')
        expect(derived.sshPublicKey).toContain('ssh-ed25519 ')

        const proof = await createSigningKeyPublicationProof({
            anchor,
            userId: USER_ID,
            primaryKey,
            derived,
            wrappedKeyEpoch: 1,
        })
        expect(proof.publicationPayload).toContain('my-signing-key')
        expect(proof.publicationSignatureEs384.length).toBeGreaterThan(0)
        expect(proof.publicationSignatureMldsa87.length).toBeGreaterThan(0)
        expect(proof.possessionSignature.length).toBeGreaterThan(0)
    })
})
