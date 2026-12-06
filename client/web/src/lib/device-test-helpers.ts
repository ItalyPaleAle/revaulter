/**
 * Software device keys for tests, standing in for a native app's device keys
 * The app never uses this module: it only exists so tests can play the new device
 */
import { sha3_256 } from '@awasm/noble'
import { p384 } from '@noble/curves/nist.js'
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { deriveWrappingKey, parseWrappedPrimaryKeyEnvelope, unwrapPrimaryKey } from '$lib/crypto'
import { type AnchorKeyPair, unwrapAnchorKey } from '$lib/crypto-anchor'
import { type DevicePublicKeys, deriveDeviceSecret } from '$lib/crypto-device'
import { base64UrlToBytes, bytesToBase64Url, canonicalBase64UrlToBytes } from '$lib/utils'

const MLKEM1024_CIPHERTEXT_SIZE = 1568

/** The private keys of a software device, in the order Go's devicekeys.LoadSoftwareKeys reads them */
export type TestDeviceSeeds = {
    signEs384Scalar: Uint8Array
    kaP384Scalar: Uint8Array
    mldsa87Seed: Uint8Array
    mlkem1024Seed: Uint8Array
}

export type TestDevice = {
    seeds: TestDeviceSeeds
    publicKeys: DevicePublicKeys
    // Signs msg with both signing keys, returning base64url signatures; highS returns the ES384 signature with s > n/2, as CryptoKit may
    sign: (msg: Uint8Array, opts?: { highS?: boolean }) => { es384: string; mldsa87: string }
    // Runs the MLKEM1024-P384 decapsulation from the two component keys, as the native apps do
    decapsulate: (kemCt: Uint8Array) => Uint8Array
    // Opens a device envelope and its wrapped anchor
    unwrap: (params: {
        wrappedPrimaryKey: string
        wrappedAnchorKey: string
        userId: string
        credentialId: string
        password?: string
    }) => Promise<{ primaryKey: Uint8Array; anchor: AnchorKeyPair }>
}

/** Creates a software device, from fixed seeds or random ones */
export function newTestDevice(seeds?: TestDeviceSeeds): TestDevice {
    const s: TestDeviceSeeds = seeds ?? {
        signEs384Scalar: p384.utils.randomSecretKey(),
        kaP384Scalar: p384.utils.randomSecretKey(),
        mldsa87Seed: crypto.getRandomValues(new Uint8Array(32)),
        mlkem1024Seed: crypto.getRandomValues(new Uint8Array(64)),
    }

    const signEs384Pub = p384.getPublicKey(s.signEs384Scalar, false)
    const kaP384Pub = p384.getPublicKey(s.kaP384Scalar, false)
    const mldsa = ml_dsa87.keygen(s.mldsa87Seed)
    const mlkem = ml_kem1024.keygen(s.mlkem1024Seed)

    const publicKeys: DevicePublicKeys = {
        signEs384: bytesToBase64Url(signEs384Pub),
        kaP384: bytesToBase64Url(kaP384Pub),
        signMldsa87: bytesToBase64Url(mldsa.publicKey),
        kemMlkem1024: bytesToBase64Url(mlkem.publicKey),
    }

    const sign = (msg: Uint8Array, opts: { highS?: boolean } = {}) => {
        let sig = p384.sign(msg, s.signEs384Scalar, { prehash: true, format: 'compact' })
        if (opts.highS) {
            // noble returns low-S signatures, and (r, n - s) is the other valid signature
            const parsed = p384.Signature.fromBytes(sig, 'compact')
            sig = new p384.Signature(parsed.r, p384.Point.Fn.ORDER - parsed.s).toBytes('compact')
        }
        return {
            es384: bytesToBase64Url(sig),
            mldsa87: bytesToBase64Url(ml_dsa87.sign(msg, mldsa.secretKey)),
        }
    }

    const decapsulate = (kemCt: Uint8Array) => {
        const ctM = kemCt.subarray(0, MLKEM1024_CIPHERTEXT_SIZE)
        const ctP = kemCt.subarray(MLKEM1024_CIPHERTEXT_SIZE)
        const ssM = ml_kem1024.decapsulate(ctM, mlkem.secretKey)
        // P-384 contributes the x-coordinate of the shared point, which is what CryptoKit returns
        const ssP = p384.getSharedSecret(s.kaP384Scalar, ctP, true).subarray(1)

        const label = new TextEncoder().encode('MLKEM1024-P384')
        const input = new Uint8Array(ssM.length + ssP.length + ctP.length + kaP384Pub.length + label.length)
        let offset = 0
        for (const part of [ssM, ssP, ctP, kaP384Pub, label]) {
            input.set(part, offset)
            offset += part.length
        }
        return sha3_256(input)
    }

    const unwrap: TestDevice['unwrap'] = async (params) => {
        const envelope = parseWrappedPrimaryKeyEnvelope(params.wrappedPrimaryKey)
        if (envelope.kind !== 'device' || !envelope.kemCt) {
            throw new Error('Not a device envelope')
        }

        const sharedSecret = decapsulate(canonicalBase64UrlToBytes(envelope.kemCt))
        const deviceSecret = await deriveDeviceSecret(sharedSecret, params.userId, params.credentialId)
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: deviceSecret,
            userId: params.userId,
            password: params.password || undefined,
            argon2idSalt: envelope.argon2id ? base64UrlToBytes(envelope.argon2id.salt) : undefined,
            argon2idCost: envelope.argon2id,
        })

        const primaryKey = await unwrapPrimaryKey({
            wrapped: params.wrappedPrimaryKey,
            wrappingKeyBytes,
            userId: params.userId,
        })
        const anchor = await unwrapAnchorKey({
            wrapped: params.wrappedAnchorKey,
            wrappingKeyBytes,
            userId: params.userId,
        })

        return { primaryKey, anchor }
    }

    return { seeds: s, publicKeys, sign, decapsulate, unwrap }
}

/** Returns a random device credential ID, as a device generates it when pairing */
export function newTestCredentialId(): string {
    return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)))
}
