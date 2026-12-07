/**
 * Pairing, from the side of the existing client that adds a device
 * The payload's secret never reaches the server, and a key derived from it authenticates every message the server relays
 * Byte formats mirror internal/protocolv2/pairing.go, and the flow mirrors PairingInvite in internal/clientlib/cryptocore/pairing.go
 */
import { canonicalBody, validateCanonicalText } from '$lib/canonical-body'
import type { AnchorKeyPair } from '$lib/crypto-anchor'
import { anchorFingerprint, signCredentialAttestationV2Hybrid, signPairingNonceHybrid } from '$lib/crypto-anchor'
import {
    DEVICE_CREDENTIAL_ID_SIZE,
    devicePublicKeysHash,
    ES384_SIGNATURE_SIZE,
    MLDSA87_SIGNATURE_SIZE,
    type ParsedDevicePublicKeys,
    parseDevicePublicKeys,
    verifyDeviceSignatures,
    wrapKeysForDevice,
} from '$lib/crypto-device'
import { asBuf, bytesToBase64Url, canonicalBase64UrlToBytes } from '$lib/utils'
import type { Argon2idCost, V2PairingCompleteRequest, V2PairingHello } from '$lib/v2-types'

// Prefixes of the payload's text and link forms
export const PAIRING_PAYLOAD_PREFIX = 'revaulter-pair:'
export const PAIRING_LINK_PREFIX = 'revaulter://pair/'

// Domain-separation prefixes and HKDF info, which must match internal/protocolv2/pairing.go
const PAIRING_HELLO_PREFIX = 'revaulter/v2/pair/hello\n'
const PAIRING_NONCE_PREFIX = 'revaulter/v2/pair/nonce\n'
const PAIRING_CODE_PREFIX = 'revaulter/v2/pair/code\n'

// Mirrors internal/protocolv2.PairingVersion
export const PAIRING_VERSION = 1

// Pairing sizes and limits
export const PAIRING_SECRET_SIZE = 32
export const PAIRING_SESSION_ID_SIZE = 16
export const PAIRING_NONCE_SIZE = 32
export const PAIRING_MAC_SIZE = 32
export const MAX_DEVICE_NAME_LENGTH = 100

/** What the existing client shows to the new device, mirroring protocolv2.PairingPayload */
export type PairingPayload = {
    // Base URL of the Revaulter server
    server: string
    userId: string
    // Base64url of 16 random bytes
    sessionId: string
    // Base64url of 32 random bytes, which never reach the server
    secret: string
    // Lowercase hex SHA-256 anchor fingerprint, which the new device pins
    anchorFingerprint: string
    v: number
}

export function pairingPayloadCanonicalBody(p: PairingPayload): string {
    return canonicalBody([
        ['server', p.server],
        ['userId', p.userId],
        ['sessionId', p.sessionId],
        ['secret', p.secret],
        ['anchorFingerprint', p.anchorFingerprint],
        ['v', p.v],
    ])
}

/** Returns the text form of the payload, which is also what the QR code encodes */
export function pairingPayloadText(p: PairingPayload): string {
    return PAIRING_PAYLOAD_PREFIX + bytesToBase64Url(new TextEncoder().encode(pairingPayloadCanonicalBody(p)))
}

/** Returns the payload as a link that opens the native app */
export function pairingPayloadLink(p: PairingPayload): string {
    return PAIRING_LINK_PREFIX + bytesToBase64Url(new TextEncoder().encode(pairingPayloadCanonicalBody(p)))
}

/** Returns the HKDF info of the pairing MAC key, which binds it to the session */
export function pairingMacKeyInfo(sessionId: string): string {
    return `revaulter/v2/pair/mac\nsessionId=${sessionId}\nv=1`
}

/** Derives the key that authenticates the pairing messages from the payload secret */
export async function derivePairingMacKey(secret: Uint8Array, sessionId: string): Promise<Uint8Array> {
    if (secret.length !== PAIRING_SECRET_SIZE) {
        throw new Error(`The pairing secret must be ${PAIRING_SECRET_SIZE} bytes`)
    }
    if (!sessionId || /[\r\n]/.test(sessionId)) {
        throw new Error('Invalid pairing sessionId')
    }

    const ikm = await crypto.subtle.importKey('raw', asBuf(secret), 'HKDF', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: new Uint8Array(),
            info: new TextEncoder().encode(pairingMacKeyInfo(sessionId)),
        },
        ikm,
        256
    )
    return new Uint8Array(bits)
}

/** Binds a hello's device name, credential ID, and public keys to the payload, mirroring protocolv2.PairingTranscript */
export type PairingTranscript = {
    server: string
    userId: string
    sessionId: string
    anchorFingerprint: string
    credentialId: string
    deviceName: string
    signEs384: string
    kaP384: string
    signMldsa87: string
    kemMlkem1024: string
    v: number
}

/** Builds the transcript of a hello from the payload that the existing client showed */
export function newPairingTranscript(payload: PairingPayload, hello: V2PairingHello): PairingTranscript {
    return {
        server: payload.server,
        userId: payload.userId,
        sessionId: payload.sessionId,
        anchorFingerprint: payload.anchorFingerprint,
        credentialId: hello.credentialId,
        deviceName: hello.deviceName,
        signEs384: hello.publicKeys.signEs384,
        kaP384: hello.publicKeys.kaP384,
        signMldsa87: hello.publicKeys.signMldsa87,
        kemMlkem1024: hello.publicKeys.kemMlkem1024,
        v: PAIRING_VERSION,
    }
}

export function pairingTranscriptCanonicalBody(t: PairingTranscript): string {
    return canonicalBody([
        ['server', t.server],
        ['userId', t.userId],
        ['sessionId', t.sessionId],
        ['anchorFingerprint', t.anchorFingerprint],
        ['credentialId', t.credentialId],
        ['deviceName', t.deviceName],
        ['signEs384', t.signEs384],
        ['kaP384', t.kaP384],
        ['signMldsa87', t.signMldsa87],
        ['kemMlkem1024', t.kemMlkem1024],
        ['v', t.v],
    ])
}

/** Returns the message that the hello's signatures and MAC cover */
export function canonicalPairingHelloMessage(t: PairingTranscript): Uint8Array {
    return new TextEncoder().encode(PAIRING_HELLO_PREFIX + pairingTranscriptCanonicalBody(t))
}

/** Returns the MAC the new device attaches to its hello */
export function pairingHelloMac(macKey: Uint8Array, t: PairingTranscript): Promise<Uint8Array> {
    return hmacSha256(macKey, canonicalPairingHelloMessage(t))
}

/** What the existing client MACs after accepting a hello, mirroring protocolv2.PairingNoncePayload */
export type PairingNoncePayload = {
    helloMac: string
    nonce: string
    v: number
}

export function pairingNonceCanonicalBody(p: PairingNoncePayload): string {
    return canonicalBody([
        ['helloMac', p.helloMac],
        ['nonce', p.nonce],
        ['v', p.v],
    ])
}

/** Returns the message that the nonce MAC covers */
export function canonicalPairingNonceMessage(p: PairingNoncePayload): Uint8Array {
    return new TextEncoder().encode(PAIRING_NONCE_PREFIX + pairingNonceCanonicalBody(p))
}

/** Returns the MAC the existing client attaches to the nonce */
export function pairingNonceMac(macKey: Uint8Array, p: PairingNoncePayload): Promise<Uint8Array> {
    return hmacSha256(macKey, canonicalPairingNonceMessage(p))
}

/** Returns the zero-padded 6-digit code both screens show: the first 4 bytes of an HMAC over the nonce payload, big-endian, modulo 10^6 */
export async function pairingCode(macKey: Uint8Array, p: PairingNoncePayload): Promise<string> {
    const sum = await hmacSha256(macKey, new TextEncoder().encode(PAIRING_CODE_PREFIX + pairingNonceCanonicalBody(p)))
    const n = new DataView(sum.buffer, sum.byteOffset, sum.byteLength).getUint32(0, false)
    return String(n % 1_000_000).padStart(6, '0')
}

/** The nonce the existing client sends with its MAC and the anchor's signatures, and the code to show */
export type PairingNonce = {
    nonce: string
    nonceMac: string
    signatureEs384: string
    signatureMldsa87: string
    code: string
}

/**
 * Checks a hello's structure and returns its parsed public keys, mirroring protocolv2.PairingHello.Validate
 * It doesn't verify the signatures or the MAC, which need the transcript
 */
export function validatePairingHello(hello: V2PairingHello | null | undefined): ParsedDevicePublicKeys {
    if (!hello || typeof hello !== 'object') {
        throw new Error('The hello is missing')
    }

    validateCanonicalText('deviceName', hello.deviceName, MAX_DEVICE_NAME_LENGTH)
    decodeSized('credentialId', hello.credentialId, DEVICE_CREDENTIAL_ID_SIZE)
    const keys = parseDevicePublicKeys(hello.publicKeys)
    decodeSized('signatureEs384', hello.signatureEs384, ES384_SIGNATURE_SIZE)
    decodeSized('signatureMldsa87', hello.signatureMldsa87, MLDSA87_SIGNATURE_SIZE)
    decodeSized('mac', hello.mac, PAIRING_MAC_SIZE)

    return keys
}

/**
 * The existing client's side of a pairing session that the server created
 * It shows the payload, accepts the device's hello, sends a nonce, and completes the session once the user confirmed the codes match
 */
export class PairingInvite {
    readonly payload: PairingPayload
    private macKey: Uint8Array | null
    private acceptedHello: V2PairingHello | null = null
    private noncePayload: PairingNoncePayload | null = null

    private constructor(payload: PairingPayload, macKey: Uint8Array) {
        this.payload = payload
        this.macKey = macKey
    }

    /** Starts the existing client's side of a session; anchorFingerprint is the one of the unlocked anchor */
    static async create(params: {
        server: string
        userId: string
        sessionId: string
        anchorFingerprint: string
    }): Promise<PairingInvite> {
        decodeSized('sessionId', params.sessionId, PAIRING_SESSION_ID_SIZE)
        if (!/^[0-9a-f]{64}$/.test(params.anchorFingerprint)) {
            throw new Error('anchorFingerprint must be 64 lowercase hex characters')
        }

        const secret = crypto.getRandomValues(new Uint8Array(PAIRING_SECRET_SIZE))
        try {
            const payload: PairingPayload = {
                server: params.server,
                userId: params.userId,
                sessionId: params.sessionId,
                secret: bytesToBase64Url(secret),
                anchorFingerprint: params.anchorFingerprint,
                v: PAIRING_VERSION,
            }
            // Fails on values that would break the canonical body
            pairingPayloadCanonicalBody(payload)

            return new PairingInvite(payload, await derivePairingMacKey(secret, params.sessionId))
        } finally {
            secret.fill(0)
        }
    }

    /** The text form of the payload, which the QR code shows */
    get text(): string {
        return pairingPayloadText(this.payload)
    }

    /** The link form of the payload, which opens the native app */
    get link(): string {
        return pairingPayloadLink(this.payload)
    }

    /** The accepted hello, or null before acceptHello succeeds */
    get hello(): V2PairingHello | null {
        return this.acceptedHello
    }

    /**
     * Verifies the new device's hello and fixes it as the one this session pairs
     * The MAC proves the device saw the payload secret, and the two signatures prove it holds its signing keys
     */
    async acceptHello(hello: V2PairingHello): Promise<void> {
        const macKey = this.requireMacKey()
        if (this.acceptedHello) {
            throw new Error('A hello was already accepted for this pairing session')
        }

        const keys = validatePairingHello(hello)
        const transcript = newPairingTranscript(this.payload, hello)

        // The MAC is compared in constant time by WebCrypto
        const hmacKey = await importHmacKey(macKey, ['verify'])
        const macValid = await crypto.subtle.verify(
            'HMAC',
            hmacKey,
            asBuf(canonicalBase64UrlToBytes(hello.mac)),
            asBuf(canonicalPairingHelloMessage(transcript))
        )
        if (!macValid) {
            throw new Error('The pairing MAC is not valid')
        }

        if (
            !verifyDeviceSignatures(
                keys,
                canonicalPairingHelloMessage(transcript),
                hello.signatureEs384,
                hello.signatureMldsa87
            )
        ) {
            throw new Error("The hello's signatures are not valid")
        }

        this.acceptedHello = structuredClone(hello)
    }

    /**
     * Picks the nonce for the accepted hello, returning it with its MAC and the anchor's signatures for the server, and the code to show
     * The nonce is chosen after the hello is fixed, so nobody can grind device keys to get a chosen code
     * The anchor signature lets the device check that the nonce comes from this client and was chosen for its own hello, so a relay that learned the payload secret can't pick it
     */
    async newNonce(anchor: AnchorKeyPair): Promise<PairingNonce> {
        const macKey = this.requireMacKey()
        if (!this.acceptedHello) {
            throw new Error('No hello was accepted for this pairing session')
        }
        if (this.noncePayload) {
            throw new Error('A nonce was already sent for this pairing session')
        }
        // The device pinned the payload's fingerprint, so only that anchor's signatures verify there
        const fingerprint = await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)
        if (fingerprint !== this.payload.anchorFingerprint) {
            throw new Error("The anchor doesn't match the pairing payload")
        }

        const payload: PairingNoncePayload = {
            helloMac: this.acceptedHello.mac,
            nonce: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(PAIRING_NONCE_SIZE))),
            v: PAIRING_VERSION,
        }
        const sig = await signPairingNonceHybrid(anchor, {
            userId: this.payload.userId,
            sessionId: this.payload.sessionId,
            helloMac: payload.helloMac,
            nonce: payload.nonce,
            v: PAIRING_VERSION,
        })
        // Set only once signing worked, so a failure can be retried
        this.noncePayload = payload

        return {
            nonce: payload.nonce,
            nonceMac: bytesToBase64Url(await pairingNonceMac(macKey, payload)),
            signatureEs384: sig.sigEs384,
            signatureMldsa87: sig.sigMldsa87,
            code: await pairingCode(macKey, payload),
        }
    }

    /**
     * Wraps the user's keys for the device and signs its attestation with the anchor, once the user confirmed that both screens show the same code
     * password must be the account's password, which the caller checks, or empty when the account has none
     * wrappedKeyEpoch is the epoch of the credential the existing client signed in with, which the server requires in the attestation
     */
    async complete(params: {
        primaryKey: Uint8Array
        anchor: AnchorKeyPair
        displayName: string
        password: string
        argon2idCost: Argon2idCost
        wrappedKeyEpoch: number
        now?: Date
    }): Promise<V2PairingCompleteRequest> {
        this.requireMacKey()
        const hello = this.acceptedHello
        if (!hello || !this.noncePayload) {
            throw new Error("The pairing session can't be completed before the codes are shown")
        }

        const wrapped = await wrapKeysForDevice({
            primaryKey: params.primaryKey,
            anchor: params.anchor,
            userId: this.payload.userId,
            credentialId: hello.credentialId,
            publicKeys: hello.publicKeys,
            password: params.password,
            argon2idCost: params.argon2idCost,
        })

        const attestation = await signCredentialAttestationV2Hybrid(params.anchor, {
            userId: this.payload.userId,
            credentialId: hello.credentialId,
            credentialType: 'device',
            credentialPublicKeyHash: await devicePublicKeysHash(hello.publicKeys),
            wrappedKeyEpoch: params.wrappedKeyEpoch,
            createdAt: Math.floor((params.now ?? new Date()).getTime() / 1000),
        })

        return {
            sessionId: this.payload.sessionId,
            displayName: params.displayName,
            wrappedPrimaryKey: wrapped.wrappedPrimaryKey,
            wrappedAnchorKey: wrapped.wrappedAnchorKey,
            attestationPayload: attestation.canonicalBody,
            attestationSignatureEs384: attestation.sigEs384,
            attestationSignatureMldsa87: attestation.sigMldsa87,
        }
    }

    /** Zeroes the MAC key, which ends the session for this client */
    destroy() {
        this.macKey?.fill(0)
        this.macKey = null
    }

    private requireMacKey(): Uint8Array {
        if (!this.macKey) {
            throw new Error('The pairing session was destroyed')
        }
        return this.macKey
    }
}

async function importHmacKey(key: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
    return crypto.subtle.importKey('raw', asBuf(key), { name: 'HMAC', hash: 'SHA-256' }, false, usages)
}

async function hmacSha256(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
    const hmacKey = await importHmacKey(key, ['sign'])
    return new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, asBuf(msg)))
}

function decodeSized(field: string, value: string, size: number): Uint8Array {
    let out: Uint8Array
    try {
        out = canonicalBase64UrlToBytes(value ?? '')
    } catch {
        throw new Error(`${field} is not valid base64url`)
    }
    if (out.length !== size) {
        throw new Error(`${field} must be ${size} bytes, got ${out.length}`)
    }
    return out
}
