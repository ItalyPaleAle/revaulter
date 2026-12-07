import { describe, expect, it } from 'vitest'

import { generatePrimaryKey } from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorFingerprint,
    generateAnchorKeyPair,
    signCredentialAttestationV2Hybrid,
} from '$lib/crypto-anchor'
import { devicePublicKeysHash } from '$lib/crypto-device'
import { newTestCredentialId, newTestDevice } from '$lib/device-test-helpers'
import {
    createAddPasskeyBundle,
    createSigningKeyPublicationProof,
    createSignupKeyBundle,
    deriveSigningKeyMaterial,
    signWrappedKeysUpdate,
    unwrapKeysWithPassword,
    unwrapKeysWithPrf,
    wrapKeysForDevicesPasswordChange,
    wrapKeysForPasswordChange,
} from '$lib/key-ceremonies'
import type { V2CredentialItem } from '$lib/v2-types'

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

describe('wrapKeysForDevicesPasswordChange', () => {
    async function deviceCredential(anchor: AnchorKeyPair): Promise<V2CredentialItem> {
        const device = newTestDevice()
        const credentialId = newTestCredentialId()
        const signed = await signCredentialAttestationV2Hybrid(anchor, {
            userId: USER_ID,
            credentialId,
            credentialType: 'device',
            credentialPublicKeyHash: await devicePublicKeysHash(device.publicKeys),
            wrappedKeyEpoch: 1,
            createdAt: 1761300000,
        })
        return {
            id: `record-${credentialId}`,
            credentialId,
            type: 'device',
            displayName: 'Test iPhone',
            wrappedKeyEpoch: 1,
            wrappedKeyStale: false,
            createdAt: 1761300000,
            lastUsedAt: 0,
            publicKeys: device.publicKeys,
            attestationPayload: signed.canonicalBody,
            attestationSignatureEs384: signed.sigEs384,
            attestationSignatureMldsa87: signed.sigMldsa87,
        }
    }

    it('expects every listed device, including the ones it skips', async () => {
        const anchor = await generateAnchorKeyPair()
        const attested = await deviceCredential(anchor)
        // Attested by another anchor, so it's skipped but still part of the expected set
        const foreign = await deviceCredential(await generateAnchorKeyPair())
        const passkey: V2CredentialItem = {
            id: 'record-passkey',
            credentialId: 'passkey-1',
            type: 'passkey',
            displayName: 'Passkey',
            wrappedKeyEpoch: 1,
            wrappedKeyStale: false,
            createdAt: 1761300000,
            lastUsedAt: 0,
        }

        const res = await wrapKeysForDevicesPasswordChange({
            credentials: [passkey, attested, foreign],
            userId: USER_ID,
            primaryKey: await generatePrimaryKey(),
            anchor,
            deviceCredentialIds: [attested.credentialId, foreign.credentialId],
        })

        expect(res.devices.map((d) => d.credentialId)).toEqual([attested.credentialId])
        expect(res.skipped.map((c) => c.credentialId)).toEqual([foreign.credentialId])
        expect(res.unselected).toEqual([])
        expect(res.expectedDeviceCredentialIds).toEqual([attested.credentialId, foreign.credentialId])
    })

    it('wraps only the devices the user chose, and still expects the others', async () => {
        const anchor = await generateAnchorKeyPair()
        const chosen = await deviceCredential(anchor)
        // Attested by the same anchor, as a device the user removed and a compromised server listed again would be
        const notChosen = await deviceCredential(anchor)

        const res = await wrapKeysForDevicesPasswordChange({
            credentials: [chosen, notChosen],
            userId: USER_ID,
            primaryKey: await generatePrimaryKey(),
            anchor,
            deviceCredentialIds: [chosen.credentialId],
        })

        expect(res.devices.map((d) => d.credentialId)).toEqual([chosen.credentialId])
        expect(res.unselected.map((c) => c.credentialId)).toEqual([notChosen.credentialId])
        expect(res.skipped).toEqual([])
        expect(res.expectedDeviceCredentialIds).toEqual([chosen.credentialId, notChosen.credentialId])
    })

    it('expects no devices when there are none', async () => {
        const res = await wrapKeysForDevicesPasswordChange({
            credentials: [],
            userId: USER_ID,
            primaryKey: await generatePrimaryKey(),
            anchor: await generateAnchorKeyPair(),
            deviceCredentialIds: [],
        })
        expect(res.expectedDeviceCredentialIds).toEqual([])
    })
})
