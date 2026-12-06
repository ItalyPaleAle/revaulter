import { p384 } from '@noble/curves/nist.js'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { describe, expect, it } from 'vitest'

import { generatePrimaryKey, parseWrappedPrimaryKeyEnvelope } from '$lib/crypto'
import {
    anchorFingerprint,
    generateAnchorKeyPair,
    serializeAnchorSecret,
    signCredentialAttestationV2Hybrid,
} from '$lib/crypto-anchor'
import {
    canonicalDeviceLoginMessage,
    devicePublicKeysHash,
    parseDevicePublicKeys,
    verifyDeviceAttestation,
    verifyDeviceSignatures,
    wrapKeysForDevice,
} from '$lib/crypto-device'
import { newTestCredentialId, newTestDevice } from '$lib/device-test-helpers'
import { bytesToBase64Url, canonicalBase64UrlToBytes } from '$lib/utils'

const lowCost = { m: 8, t: 1, p: 1 }

describe('device public keys', () => {
    it('parses valid keys', () => {
        const device = newTestDevice()
        const parsed = parseDevicePublicKeys(device.publicKeys)
        expect(parsed.signEs384).toHaveLength(97)
        expect(parsed.kaP384).toHaveLength(97)
        expect(parsed.signMldsa87).toHaveLength(2592)
        expect(parsed.kemMlkem1024).toHaveLength(1568)
    })

    it('rejects wrong sizes, invalid points, reused keys, and invalid ML-KEM keys', () => {
        const { publicKeys } = newTestDevice()

        const short = bytesToBase64Url(canonicalBase64UrlToBytes(publicKeys.signEs384).subarray(0, 96))
        expect(() => parseDevicePublicKeys({ ...publicKeys, signEs384: short })).toThrow(/signEs384 must be 97 bytes/)

        // An uncompressed point that isn't on the curve
        const offCurve = canonicalBase64UrlToBytes(publicKeys.kaP384)
        offCurve[96] ^= 0x01
        expect(() => parseDevicePublicKeys({ ...publicKeys, kaP384: bytesToBase64Url(offCurve) })).toThrow(
            /kaP384 is not a valid P-384 public key/
        )

        expect(() => parseDevicePublicKeys({ ...publicKeys, kaP384: publicKeys.signEs384 })).toThrow(
            /must be different keys/
        )

        // Coefficients of 0xfff are out of range, which the FIPS 203 modulus check rejects
        const badKem = new Uint8Array(1568).fill(0xff)
        expect(() => parseDevicePublicKeys({ ...publicKeys, kemMlkem1024: bytesToBase64Url(badKem) })).toThrow(
            /kemMlkem1024/
        )

        // Padding and standard base64 characters are rejected, since the hash covers the encoded strings
        expect(() => parseDevicePublicKeys({ ...publicKeys, signMldsa87: `${publicKeys.signMldsa87}=` })).toThrow(
            /base64url/
        )
    })

    it('hashes the canonical body', async () => {
        const { publicKeys } = newTestDevice()
        const hash = await devicePublicKeysHash(publicKeys)
        expect(canonicalBase64UrlToBytes(hash)).toHaveLength(32)
        expect(await devicePublicKeysHash({ ...newTestDevice().publicKeys })).not.toBe(hash)
    })
})

describe('device signatures', () => {
    const msg = canonicalDeviceLoginMessage({ challenge: 'Y2hhbGxlbmdl', credentialId: 'cred', userId: 'user' })

    it('verifies both signatures, including high-S ES384 signatures', () => {
        const device = newTestDevice()
        const keys = parseDevicePublicKeys(device.publicKeys)

        const low = device.sign(msg)
        expect(verifyDeviceSignatures(keys, msg, low.es384, low.mldsa87)).toBe(true)

        // CryptoKit and Go don't normalize s, so the signature with s > n/2 must verify too
        const high = device.sign(msg, { highS: true })
        expect(high.es384).not.toBe(low.es384)
        expect(verifyDeviceSignatures(keys, msg, high.es384, high.mldsa87)).toBe(true)
    })

    it('rejects either signature alone being wrong', () => {
        const device = newTestDevice()
        const other = newTestDevice()
        const keys = parseDevicePublicKeys(device.publicKeys)
        const sigs = device.sign(msg)
        const otherSigs = other.sign(msg)

        expect(verifyDeviceSignatures(keys, msg, otherSigs.es384, sigs.mldsa87)).toBe(false)
        expect(verifyDeviceSignatures(keys, msg, sigs.es384, otherSigs.mldsa87)).toBe(false)
        expect(verifyDeviceSignatures(keys, new TextEncoder().encode('other'), sigs.es384, sigs.mldsa87)).toBe(false)

        // DER signatures aren't accepted, only raw r||s
        const der = p384.Signature.fromBytes(canonicalBase64UrlToBytes(sigs.es384), 'compact').toBytes('der')
        expect(verifyDeviceSignatures(keys, msg, bytesToBase64Url(der), sigs.mldsa87)).toBe(false)
    })
})

describe('wrapping keys for a device', () => {
    it.each([
        { name: 'without a password', password: '' },
        { name: 'with a password', password: 'pässwörd 🔑' },
    ])('round-trips $name', async ({ password }) => {
        const device = newTestDevice()
        const anchor = await generateAnchorKeyPair()
        const primaryKey = await generatePrimaryKey()
        const userId = 'device-user'
        const credentialId = newTestCredentialId()

        const wrapped = await wrapKeysForDevice({
            primaryKey,
            anchor,
            userId,
            credentialId,
            publicKeys: device.publicKeys,
            password,
            argon2idCost: lowCost,
        })

        const envelope = parseWrappedPrimaryKeyEnvelope(wrapped.wrappedPrimaryKey)
        expect(envelope.kind).toBe('device')
        expect(envelope.passwordRequired).toBe(password !== '')
        expect(canonicalBase64UrlToBytes(envelope.kemCt as string)).toHaveLength(1665)

        const opened = await device.unwrap({ ...wrapped, userId, credentialId, password })
        expect(opened.primaryKey).toEqual(primaryKey)
        expect(await serializeAnchorSecret(opened.anchor)).toEqual(await serializeAnchorSecret(anchor))
        expect(await anchorFingerprint(opened.anchor.es384.publicKeyJwk, opened.anchor.mldsa87.publicKey)).toBe(
            await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)
        )

        // The secret is bound to the credential and user IDs
        await expect(
            device.unwrap({ ...wrapped, userId, credentialId: newTestCredentialId(), password })
        ).rejects.toThrow()
        await expect(device.unwrap({ ...wrapped, userId: 'other-user', credentialId, password })).rejects.toThrow()
        if (password) {
            await expect(device.unwrap({ ...wrapped, userId, credentialId, password: 'wrong' })).rejects.toThrow()
        }

        // Another device can't open the wrapper
        await expect(newTestDevice().unwrap({ ...wrapped, userId, credentialId, password })).rejects.toThrow()
    })

    it('uses the standard MLKEM1024-P384 KEM, so noble decapsulates with the combined seed', async () => {
        // Device keys made from a 32-byte MLKEM1024-P384 seed are equivalent to the two component keys
        const seed = crypto.getRandomValues(new Uint8Array(32))
        const { publicKey } = ml_kem1024_p384.keygen(seed)
        const device = newTestDevice()
        const publicKeys = {
            ...device.publicKeys,
            kemMlkem1024: bytesToBase64Url(publicKey.subarray(0, 1568)),
            kaP384: bytesToBase64Url(publicKey.subarray(1568)),
        }

        const wrapped = await wrapKeysForDevice({
            primaryKey: await generatePrimaryKey(),
            anchor: await generateAnchorKeyPair(),
            userId: 'u',
            credentialId: newTestCredentialId(),
            publicKeys,
            argon2idCost: lowCost,
        })
        const envelope = parseWrappedPrimaryKeyEnvelope(wrapped.wrappedPrimaryKey)
        const shared = ml_kem1024_p384.decapsulate(canonicalBase64UrlToBytes(envelope.kemCt as string), seed)
        expect(shared).toHaveLength(32)
    })

    it('rejects invalid device keys before encapsulating', async () => {
        const device = newTestDevice()
        await expect(
            wrapKeysForDevice({
                primaryKey: await generatePrimaryKey(),
                anchor: await generateAnchorKeyPair(),
                userId: 'u',
                credentialId: newTestCredentialId(),
                publicKeys: { ...device.publicKeys, kaP384: device.publicKeys.signEs384 },
                argon2idCost: lowCost,
            })
        ).rejects.toThrow(/different keys/)
    })
})

describe('device attestations', () => {
    async function attestedDevice() {
        const device = newTestDevice()
        const anchor = await generateAnchorKeyPair()
        const credentialId = newTestCredentialId()
        const signed = await signCredentialAttestationV2Hybrid(anchor, {
            userId: 'user-1',
            credentialId,
            credentialType: 'device',
            credentialPublicKeyHash: await devicePublicKeysHash(device.publicKeys),
            wrappedKeyEpoch: 2,
            createdAt: 1761300000,
        })
        return {
            anchor,
            cred: {
                credentialId,
                publicKeys: device.publicKeys,
                attestationPayload: signed.canonicalBody,
                attestationSignatureEs384: signed.sigEs384,
                attestationSignatureMldsa87: signed.sigMldsa87,
            },
        }
    }

    it('accepts an attestation the anchor signed for these keys', async () => {
        const { anchor, cred } = await attestedDevice()
        const payload = await verifyDeviceAttestation(anchor, 'user-1', cred)
        expect(payload.wrappedKeyEpoch).toBe(2)
    })

    it('rejects swapped keys, another user, another credential, another anchor, and passkey attestations', async () => {
        const { anchor, cred } = await attestedDevice()

        await expect(
            verifyDeviceAttestation(anchor, 'user-1', { ...cred, publicKeys: newTestDevice().publicKeys })
        ).rejects.toThrow(/does not match/)
        await expect(verifyDeviceAttestation(anchor, 'user-2', cred)).rejects.toThrow(/does not match/)
        await expect(
            verifyDeviceAttestation(anchor, 'user-1', { ...cred, credentialId: newTestCredentialId() })
        ).rejects.toThrow(/does not match/)
        await expect(verifyDeviceAttestation(await generateAnchorKeyPair(), 'user-1', cred)).rejects.toThrow(
            /not valid/
        )
        await expect(verifyDeviceAttestation(anchor, 'user-1', { ...cred, publicKeys: undefined })).rejects.toThrow(
            /missing/
        )

        const passkey = await signCredentialAttestationV2Hybrid(anchor, {
            userId: 'user-1',
            credentialId: cred.credentialId,
            credentialType: 'passkey',
            credentialPublicKeyHash: await devicePublicKeysHash(cred.publicKeys),
            wrappedKeyEpoch: 2,
            createdAt: 1761300000,
        })
        await expect(
            verifyDeviceAttestation(anchor, 'user-1', {
                ...cred,
                attestationPayload: passkey.canonicalBody,
                attestationSignatureEs384: passkey.sigEs384,
                attestationSignatureMldsa87: passkey.sigMldsa87,
            })
        ).rejects.toThrow(/does not match/)
    })
})
