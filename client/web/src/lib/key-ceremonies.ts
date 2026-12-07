import { argon2idCost } from '$lib/argon2id-cost'
import {
    computeSigningKeyThumbprint,
    deriveSigningKeyPair,
    deriveWrappingKey,
    generatePrimaryKey,
    parseWrappedPrimaryKeyEnvelope,
    signingAlgorithmHasSshKey,
    signingJwkToPem,
    signingJwkToSshPublicKey,
    signSigningKeyPossession,
    unwrapPrimaryKey,
    wrapPrimaryKey,
} from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorEs384JwkToString,
    anchorMldsa87PubToString,
    generateAnchorKeyPair,
    PUBKEY_BUNDLE_VERSION,
    SIGNING_KEY_PUBLICATION_VERSION,
    serializeAnchorSecret,
    signCredentialAttestationV2Hybrid,
    signSigningKeyPublicationHybrid,
    signWrappedKeyUpdateHybrid,
    unwrapAnchorKey,
    wrapAnchorKey,
} from '$lib/crypto-anchor'
import { verifyDeviceAttestation, wrapKeysForDevice } from '$lib/crypto-device'
import { KEY_LABEL_RULES, normalizeKeyLabel } from '$lib/key-label'
import { signRequestEncKeyBundle } from '$lib/stored-keys'
import { base64UrlToBytes } from '$lib/utils'
import type {
    Argon2idCost,
    DerivedSigningKey,
    V2CredentialItem,
    V2DevicePublicKeys,
    V2DeviceWrappedKeyUpdate,
    V2SigningKeyPublicationProof,
} from '$lib/v2-types'

/**
 * Unwraps the primary key and optional hybrid anchor key using only the passkey's PRF output
 */
export async function unwrapKeysWithPrf(params: {
    prfSecret: Uint8Array
    userId: string
    wrappedPrimaryKey: string
    wrappedAnchorKey: string | null
}): Promise<{ primaryKey: Uint8Array; anchor: AnchorKeyPair | null }> {
    const { prfSecret, userId, wrappedPrimaryKey, wrappedAnchorKey } = params

    const { wrappingKeyBytes } = await deriveWrappingKey({
        prfSecret,
        userId,
    })
    const primaryKey = await unwrapPrimaryKey({
        wrapped: wrappedPrimaryKey,
        wrappingKeyBytes,
        userId,
    })

    // Also unwrap the hybrid anchor so subsequent credential-add flows can sign attestations
    let anchor: AnchorKeyPair | null = null
    if (wrappedAnchorKey) {
        anchor = await unwrapAnchorKey({
            wrapped: wrappedAnchorKey,
            wrappingKeyBytes,
            userId,
        })
    }

    return { primaryKey, anchor }
}

/**
 * Unwraps the primary key and optional hybrid anchor key using the passkey's PRF output and the user's password
 */
export async function unwrapKeysWithPassword(params: {
    prfSecret: Uint8Array
    userId: string
    password: string
    wrappedPrimaryKey: string
    wrappedAnchorKey: string | null
}): Promise<{ primaryKey: Uint8Array; anchor: AnchorKeyPair | null }> {
    const { prfSecret, userId, password, wrappedPrimaryKey, wrappedAnchorKey } = params

    // Note: we are not trimming or otherwise normalizing the password as we must accept it as-is to ensure consistent key derivation
    if (password === '') {
        throw new Error('Password is required')
    }

    // Parse Argon2id params from the wrapped-key envelope
    const envelope = parseWrappedPrimaryKeyEnvelope(wrappedPrimaryKey)
    if (!envelope.argon2id) {
        throw new Error('Wrapped key envelope is missing Argon2id parameters')
    }

    const argon2idSalt = base64UrlToBytes(envelope.argon2id.salt)
    const envelopeArgon2idCost: Argon2idCost = {
        m: envelope.argon2id.m,
        t: envelope.argon2id.t,
        p: envelope.argon2id.p,
    }

    // Derive the wrapping key using Argon2id-stretched password as HKDF salt
    const { wrappingKeyBytes } = await deriveWrappingKey({
        prfSecret,
        userId,
        password,
        argon2idSalt,
        argon2idCost: envelopeArgon2idCost,
    })

    // Unwrap — success proves the password is correct (replaces canary)
    const primaryKey = await unwrapPrimaryKey({
        wrapped: wrappedPrimaryKey,
        wrappingKeyBytes,
        userId,
    })

    // Unwrap the hybrid anchor secret too so the session can add new credentials
    let anchor: AnchorKeyPair | null = null
    if (wrappedAnchorKey) {
        anchor = await unwrapAnchorKey({
            wrapped: wrappedAnchorKey,
            wrappingKeyBytes,
            userId,
        })
    }

    return { primaryKey, anchor }
}

/**
 * Generates a fresh primary key and hybrid anchor for signup, wraps both under the first passkey's PRF secret (and optional password), and signs the initial pubkey bundle and credential attestation
 */
export async function createSignupKeyBundle(params: {
    prfSecret: Uint8Array
    userId: string
    password?: string
    credentialId: string
    credentialPublicKeyHash: string
}): Promise<{
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
    finalizePayload: {
        requestEncAlg: string
        requestEncPubkey: string
        wrappedPrimaryKey: string
        anchorEs384PublicKey: string
        anchorMldsa87PublicKey: string
        pubkeyBundleSignatureEs384: string
        pubkeyBundleSignatureMldsa87: string
        pubkeyBundleVersion: number
        wrappedAnchorKey: string
        attestationPayload: string
        attestationSignatureEs384: string
        attestationSignatureMldsa87: string
    }
}> {
    const { prfSecret, userId, password, credentialId, credentialPublicKeyHash } = params

    // Generate a random primary key and a fresh hybrid anchor (the user's long-lived identity root)
    const primaryKey = await generatePrimaryKey()
    const anchor = await generateAnchorKeyPair()

    // Derive wrapping key (with optional Argon2id if password is set)
    const {
        wrappingKeyBytes,
        argon2idSalt,
        argon2idCost: usedCost,
    } = await deriveWrappingKey({
        prfSecret,
        userId,
        password: password || undefined,
        argon2idCost: password ? argon2idCost : undefined,
    })

    // Wrap the primary key
    const wrappedPrimaryKey = await wrapPrimaryKey({
        primaryKey,
        wrappingKeyBytes,
        userId,
        passwordRequired: !!password,
        argon2idSalt,
        argon2idCost: usedCost,
    })

    // Wrap the anchor secret blob using the same wrapping key
    const anchorSecret = await serializeAnchorSecret(anchor)
    const wrappedAnchorKey = await wrapAnchorKey({
        anchorSecret,
        wrappingKeyBytes,
        userId,
    })

    // Canonical wire strings for the anchor pubkeys — signed by the anchor and also stored on the user row
    const anchorEs384PublicKey = anchorEs384JwkToString(anchor.es384.publicKeyJwk)
    const anchorMldsa87PublicKey = anchorMldsa87PubToString(anchor.mldsa87.publicKey)

    // Derive and sign the request encryption key bundle
    const bundle = await signRequestEncKeyBundle({
        userId,
        primaryKey,
        anchor,
    })

    // Sign the first-credential attestation with the fresh anchor
    const attestSig = await signCredentialAttestationV2Hybrid(anchor, {
        userId,
        credentialId,
        credentialType: 'passkey',
        credentialPublicKeyHash,
        wrappedKeyEpoch: 1,
        createdAt: Math.floor(Date.now() / 1000),
    })

    return {
        primaryKey,
        anchor,
        finalizePayload: {
            requestEncAlg: bundle.requestEncAlg,
            requestEncPubkey: bundle.requestEncPubkey,
            wrappedPrimaryKey,
            anchorEs384PublicKey,
            anchorMldsa87PublicKey,
            pubkeyBundleSignatureEs384: bundle.sigEs384,
            pubkeyBundleSignatureMldsa87: bundle.sigMldsa87,
            pubkeyBundleVersion: PUBKEY_BUNDLE_VERSION,
            wrappedAnchorKey,
            attestationPayload: attestSig.canonicalBody,
            attestationSignatureEs384: attestSig.sigEs384,
            attestationSignatureMldsa87: attestSig.sigMldsa87,
        },
    }
}

/**
 * Wraps the current primary key and anchor for a newly registered passkey and signs its attestation with the user's anchor
 */
export async function createAddPasskeyBundle(params: {
    prfSecret: Uint8Array
    userId: string
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
    password?: string
    credentialId: string
    credentialPublicKeyHash: string
    wrappedKeyEpoch: number
}): Promise<{
    wrappedPrimaryKey: string
    wrappedAnchorKey: string
    attestationPayload: string
    attestationSignatureEs384: string
    attestationSignatureMldsa87: string
}> {
    const { prfSecret, userId, primaryKey, anchor, password, credentialId, credentialPublicKeyHash, wrappedKeyEpoch } =
        params

    // Derive the wrapping key for the new credential, re-using the current session password (if any) so all passkeys added while signed in share the same password gate
    const {
        wrappingKeyBytes,
        argon2idSalt,
        argon2idCost: usedCost,
    } = await deriveWrappingKey({
        prfSecret,
        userId,
        password: password || undefined,
        argon2idCost: password ? argon2idCost : undefined,
    })

    const wrappedPrimaryKey = await wrapPrimaryKey({
        primaryKey,
        wrappingKeyBytes,
        userId,
        passwordRequired: !!password,
        argon2idSalt,
        argon2idCost: usedCost,
    })

    // Wrap a copy of the anchor secret with the new credential's wrapping key so the user can sign in with it later
    const anchorSecret = await serializeAnchorSecret(anchor)
    const wrappedAnchorKey = await wrapAnchorKey({
        anchorSecret,
        wrappingKeyBytes,
        userId,
    })

    // Sign an attestation binding this credential to the user's existing anchor
    // Inherit the current passkey's epoch since the new wrapper reuses its session password
    const attestSig = await signCredentialAttestationV2Hybrid(anchor, {
        userId,
        credentialId,
        credentialType: 'passkey',
        credentialPublicKeyHash,
        wrappedKeyEpoch,
        createdAt: Math.floor(Date.now() / 1000),
    })

    return {
        wrappedPrimaryKey,
        wrappedAnchorKey,
        attestationPayload: attestSig.canonicalBody,
        attestationSignatureEs384: attestSig.sigEs384,
        attestationSignatureMldsa87: attestSig.sigMldsa87,
    }
}

/**
 * Re-wraps the primary key and hybrid anchor key for the active credential when setting, changing, or removing its password
 */
export async function wrapKeysForPasswordChange(params: {
    prfSecret: Uint8Array
    userId: string
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
    password?: string
}): Promise<{ wrappedPrimaryKey: string; wrappedAnchorKey: string }> {
    const { prfSecret, userId, primaryKey, anchor, password } = params

    const {
        wrappingKeyBytes,
        argon2idSalt,
        argon2idCost: usedCost,
    } = await deriveWrappingKey({
        prfSecret,
        userId,
        password: password || undefined,
        argon2idCost: password ? argon2idCost : undefined,
    })

    const wrappedPrimaryKey = await wrapPrimaryKey({
        primaryKey,
        wrappingKeyBytes,
        userId,
        passwordRequired: !!password,
        argon2idSalt,
        argon2idCost: usedCost,
    })

    // The wrapped primary key lives on the specific credential that signed us in, not on the user record
    const anchorSecret = await serializeAnchorSecret(anchor)
    const wrappedAnchorKey = await wrapAnchorKey({
        anchorSecret,
        wrappingKeyBytes,
        userId,
    })

    return { wrappedPrimaryKey, wrappedAnchorKey }
}

/**
 * Signs a wrapped-key update payload with the user's hybrid anchor, binding the new wrappers to the passkey reauth challenge
 */
export async function signWrappedKeysUpdate(params: {
    anchor: AnchorKeyPair
    userId: string
    credentialId: string
    wrappedPrimaryKey: string
    wrappedAnchorKey: string
    challenge: string
}): Promise<{ sigEs384: string; sigMldsa87: string }> {
    const { anchor, userId, credentialId, wrappedPrimaryKey, wrappedAnchorKey, challenge } = params
    return signWrappedKeyUpdateHybrid(anchor, {
        userId,
        credentialId,
        wrappedPrimaryKey,
        wrappedAnchorKey,
        challenge,
    })
}

/** Most devices one password change can re-wrap, matching maxDeviceWrappedKeyUpdates on the server */
export const MAX_REWRAPPED_DEVICES = 100

/** A device's new wrappers, before the anchor signs them over the confirmation's challenge */
export type DeviceWrappers = {
    credentialId: string
    wrappedPrimaryKey: string
    wrappedAnchorKey: string
}

/**
 * Re-wraps the primary key and anchor for every device whose attestation the anchor verifies, mirroring ChangePassword in internal/clientlib/session/settings.go
 * Devices that fail the check, or that go over the limit, are returned as skipped: they keep their wrappers and the password they had before
 * expectedDeviceCredentialIds lists every device the server returned, skipped ones included, so the server can reject the update if a device was paired or removed in the meantime
 * deviceCredentialIds are the devices the user chose to update; the others are returned as unselected, and keep their wrappers and password too
 */
export async function wrapKeysForDevicesPasswordChange(params: {
    credentials: V2CredentialItem[]
    userId: string
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
    password?: string
    deviceCredentialIds: string[]
}): Promise<{
    devices: DeviceWrappers[]
    skipped: V2CredentialItem[]
    unselected: V2CredentialItem[]
    expectedDeviceCredentialIds: string[]
}> {
    const { credentials, userId, primaryKey, anchor, password } = params
    const chosen = new Set(params.deviceCredentialIds)

    const devices: DeviceWrappers[] = []
    const skipped: V2CredentialItem[] = []
    const unselected: V2CredentialItem[] = []
    const seen = new Set<string>()
    for (const cred of credentials) {
        if (cred.type !== 'device' || !cred.credentialId) {
            continue
        }
        if (seen.has(cred.credentialId)) {
            throw new Error(`The server returned the device credential ${cred.credentialId} twice`)
        }
        seen.add(cred.credentialId)

        // Only wrap for devices the user reviewed and chose, so a device the server adds to the list doesn't get the keys
        if (!chosen.has(cred.credentialId)) {
            unselected.push(cred)
            continue
        }

        // Only wrap for device keys that the user's anchor attested, so the server can't substitute its own
        try {
            await verifyDeviceAttestation(anchor, userId, cred)
        } catch {
            skipped.push(cred)
            continue
        }
        if (devices.length >= MAX_REWRAPPED_DEVICES) {
            skipped.push(cred)
            continue
        }

        const wrapped = await wrapKeysForDevice({
            primaryKey,
            anchor,
            userId,
            credentialId: cred.credentialId,
            publicKeys: cred.publicKeys as V2DevicePublicKeys,
            password: password || undefined,
            argon2idCost,
        })
        devices.push({ credentialId: cred.credentialId, ...wrapped })
    }

    return { devices, skipped, unselected, expectedDeviceCredentialIds: Array.from(seen) }
}

/** Signs each device's new wrappers with the anchor, bound to the challenge of the passkey confirmation */
export async function signDeviceWrappedKeysUpdates(params: {
    anchor: AnchorKeyPair
    userId: string
    devices: DeviceWrappers[]
    challenge: string
}): Promise<V2DeviceWrappedKeyUpdate[]> {
    const { anchor, userId, devices, challenge } = params

    const out: V2DeviceWrappedKeyUpdate[] = []
    for (const d of devices) {
        const sig = await signWrappedKeyUpdateHybrid(anchor, {
            userId,
            credentialId: d.credentialId,
            wrappedPrimaryKey: d.wrappedPrimaryKey,
            wrappedAnchorKey: d.wrappedAnchorKey,
            challenge,
        })
        out.push({ ...d, signatureEs384: sig.sigEs384, signatureMldsa87: sig.sigMldsa87 })
    }

    return out
}

/**
 * Normalizes a signing-key label and derives its public JWK, thumbprint ID, PEM, and SSH public key
 */
export async function deriveSigningKeyMaterial(params: {
    userId: string
    primaryKey: Uint8Array
    label: string
    algorithm: string
}): Promise<DerivedSigningKey> {
    const { userId, primaryKey, label, algorithm } = params

    // Derive from the canonical label, which is the one the server stores and the CLI sends in sign requests
    const keyLabel = normalizeKeyLabel(label)
    if (!keyLabel) {
        throw new Error(KEY_LABEL_RULES)
    }

    const { secretKey, publicJwk } = await deriveSigningKeyPair({
        userId,
        keyLabel,
        algorithm,
        primaryKey,
    })
    secretKey.fill(0)

    const [id, pem] = await Promise.all([computeSigningKeyThumbprint(publicJwk), signingJwkToPem(publicJwk)])
    const sshPublicKey = signingAlgorithmHasSshKey(algorithm)
        ? signingJwkToSshPublicKey(publicJwk, `${keyLabel}-${algorithm}`)
        : ''

    return { keyLabel, algorithm, jwk: publicJwk, pem, sshPublicKey, id }
}

/**
 * Signs a hybrid anchor publication proof and private-key possession signature for a derived signing key
 */
export async function createSigningKeyPublicationProof(params: {
    anchor: AnchorKeyPair
    userId: string
    primaryKey: Uint8Array
    derived: DerivedSigningKey
    wrappedKeyEpoch: number
}): Promise<V2SigningKeyPublicationProof> {
    const { anchor, userId, primaryKey, derived, wrappedKeyEpoch } = params

    const signed = await signSigningKeyPublicationHybrid(anchor, {
        userId,
        algorithm: derived.algorithm,
        keyLabel: derived.keyLabel,
        keyId: derived.id,
        wrappedKeyEpoch,
        createdAt: Math.floor(Date.now() / 1000),
        v: SIGNING_KEY_PUBLICATION_VERSION,
    })

    // Sign the payload with the signing key itself to prove possession of the private key
    const { secretKey } = await deriveSigningKeyPair({
        userId,
        keyLabel: derived.keyLabel,
        algorithm: derived.algorithm,
        primaryKey,
    })
    let possessionSignature: string
    try {
        possessionSignature = await signSigningKeyPossession({
            algorithm: derived.algorithm,
            secretKey,
            canonicalBody: signed.canonicalBody,
        })
    } finally {
        secretKey.fill(0)
    }

    return {
        publicationPayload: signed.canonicalBody,
        publicationSignatureEs384: signed.sigEs384,
        publicationSignatureMldsa87: signed.sigMldsa87,
        possessionSignature,
    }
}
