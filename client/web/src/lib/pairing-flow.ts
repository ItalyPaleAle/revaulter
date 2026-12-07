/**
 * Runs a pairing session from the web client, which is always the existing client that shows the payload
 * Mirrors Invite in internal/clientlib/session/pairing.go
 */
import type { AnchorKeyPair } from '$lib/crypto-anchor'
import { PairingInvite } from '$lib/pairing'
import { ResponseNotOkError } from '$lib/request'
import {
    v2PairingCancel,
    v2PairingComplete,
    v2PairingCreate,
    v2PairingGet,
    v2PairingNonce,
    v2Session,
} from '$lib/v2-api'
import type {
    Argon2idCost,
    V2PairingCompleteRequest,
    V2PairingCompleteResponse,
    V2PairingCreateResponse,
    V2PairingNonceRequest,
    V2PairingSessionResponse,
    V2PairingStatus,
} from '$lib/v2-types'

/** The server calls the flow makes, which tests can replace */
export type PairingApi = {
    create: (server: string) => Promise<V2PairingCreateResponse>
    get: (
        sessionId: string,
        options: { knownStatus?: V2PairingStatus; signal?: AbortSignal }
    ) => Promise<V2PairingSessionResponse>
    nonce: (args: V2PairingNonceRequest) => Promise<unknown>
    complete: (args: V2PairingCompleteRequest) => Promise<V2PairingCompleteResponse>
    cancel: (sessionId: string) => Promise<unknown>
    credentialWrappedKeyEpoch: () => Promise<number>
}

export const defaultPairingApi: PairingApi = {
    create: v2PairingCreate,
    get: v2PairingGet,
    nonce: v2PairingNonce,
    complete: v2PairingComplete,
    cancel: v2PairingCancel,
    credentialWrappedKeyEpoch: async () => (await v2Session()).credentialWrappedKeyEpoch,
}

/** The unlocked keys and session state that pairing needs */
export type PairingFlowKeys = {
    userId: string
    primaryKey: Uint8Array
    anchor: AnchorKeyPair
    // Fingerprint of the unlocked anchor, which the new device pins
    anchorFingerprint: string
    // The password the signed-in credential unlocked with, or null when it has none
    password: string | null
    // Epoch of the signed-in credential's wrappers, which the device inherits
    credentialWrappedKeyEpoch: number
    argon2idCost: Argon2idCost
}

/** The device that answered the payload, and the code both screens show */
export type PairingDevice = {
    deviceName: string
    credentialId: string
    code: string
}

/** Thrown when the session ends before the device was paired */
export class PairingEndedError extends Error {
    readonly reason: 'expired' | 'canceled' | 'replaced'

    constructor(reason: 'expired' | 'canceled' | 'replaced') {
        const messages = {
            expired: 'The pairing code expired. Start again to get a new one.',
            canceled: 'The pairing session was canceled.',
            replaced: 'The pairing session ended because another one was started.',
        }
        super(messages[reason])
        this.reason = reason
    }
}

/** Thrown when the password entered to confirm the pairing isn't the account's */
export class PairingPasswordError extends Error {}

export class PairingFlow {
    private readonly keys: PairingFlowKeys
    private readonly api: PairingApi
    private readonly server: string
    private invite: PairingInvite | null = null
    private ended = false
    // Set by cancel, including before start finished creating the session
    private canceled = false

    constructor(keys: PairingFlowKeys, options: { api?: PairingApi; server?: string } = {}) {
        this.keys = keys
        this.api = options.api ?? defaultPairingApi
        this.server = options.server ?? window.location.origin
    }

    /** The session ID, once the session was created */
    get sessionId(): string | null {
        return this.invite?.payload.sessionId ?? null
    }

    /** Opens the session on the server and returns the payload to show */
    async start(): Promise<{ text: string; link: string; expiresAt: number }> {
        if (this.invite) {
            throw new Error('The pairing session was already started')
        }

        const created = await this.api.create(this.server)
        let invite: PairingInvite
        try {
            invite = await PairingInvite.create({
                server: this.server,
                userId: this.keys.userId,
                sessionId: created.sessionId,
                anchorFingerprint: this.keys.anchorFingerprint,
            })
        } catch (err) {
            await this.api.cancel(created.sessionId).catch(() => {})
            throw err
        }

        // Canceled while the session was being created: end it now, or it stays open and blocks password changes until it expires
        if (this.canceled) {
            invite.destroy()
            this.ended = true
            await this.api.cancel(created.sessionId).catch(() => {})
            throw new PairingEndedError('canceled')
        }

        this.invite = invite
        return { text: invite.text, link: invite.link, expiresAt: created.expiresAt }
    }

    /**
     * Waits for the device's hello, verifies it, and sends the nonce
     * Returns the device's name and the code to compare, or throws PairingEndedError if the session ends first
     */
    async waitForDevice(signal?: AbortSignal): Promise<PairingDevice> {
        const invite = this.requireInvite()
        const sessionId = invite.payload.sessionId

        let res: V2PairingSessionResponse
        while (true) {
            signal?.throwIfAborted()

            const started = Date.now()
            try {
                res = await this.api.get(sessionId, { knownStatus: 'created', signal })
            } catch (err) {
                if (err instanceof ResponseNotOkError && err.statusCode === 404) {
                    throw new PairingEndedError('replaced')
                }
                // A newer poll for the same session replaced this one: wait and poll again
                if (err instanceof ResponseNotOkError && err.statusCode === 409) {
                    await delay(500, signal)
                    continue
                }
                throw err
            }

            if (res.status === 'expired' || res.status === 'canceled') {
                this.ended = true
                throw new PairingEndedError(res.status)
            }
            if (res.status !== 'created') {
                break
            }

            // The server answers a long-poll right away only in rare cases, so don't spin
            if (Date.now() - started < 50) {
                await delay(200, signal)
            }
        }

        if (res.status !== 'hello' || !res.hello) {
            throw new Error(`Unexpected pairing status "${res.status}" while waiting for the device`)
        }

        try {
            await invite.acceptHello(res.hello)
        } catch (err) {
            // A hello that fails verification didn't come from the device that scanned the code, so end the session
            await this.cancel()
            throw new Error(
                `The device's reply couldn't be verified, so pairing was canceled: ${err instanceof Error ? err.message : String(err)}`
            )
        }

        const { nonce, nonceMac, signatureEs384, signatureMldsa87, code } = await invite.newNonce(this.keys.anchor)
        await this.api.nonce({ sessionId, nonce, nonceMac, signatureEs384, signatureMldsa87 })

        return { deviceName: res.hello.deviceName, credentialId: res.hello.credentialId, code }
    }

    /**
     * Completes the pairing once the user confirmed that both screens show the same code
     * When the account has a password, the user must enter it, and it protects the device's wrappers
     */
    async confirm(password: string): Promise<V2PairingCompleteResponse> {
        const invite = this.requireInvite()
        const hello = invite.hello
        if (!hello) {
            throw new Error('No device has joined the pairing session')
        }

        // Check the password against the one the signed-in credential unlocked with, so the device can't get a different one
        let wrapPassword = ''
        if (this.keys.password !== null) {
            if (password === '') {
                throw new PairingPasswordError('Enter your account password')
            }
            if (password !== this.keys.password) {
                throw new PairingPasswordError('The password is incorrect')
            }
            wrapPassword = password
        }

        // The device inherits the epoch of the credential the session signed in with, which must still be the one the password was checked against
        const epoch = await this.api.credentialWrappedKeyEpoch()
        if (epoch !== this.keys.credentialWrappedKeyEpoch) {
            throw new Error('Your password changed since you signed in. Sign in again, then pair the device.')
        }

        const req = await invite.complete({
            primaryKey: this.keys.primaryKey,
            anchor: this.keys.anchor,
            // The server names the credential after the device
            displayName: '',
            password: wrapPassword,
            argon2idCost: this.keys.argon2idCost,
            wrappedKeyEpoch: epoch,
        })
        const res = await this.api.complete(req)

        this.ended = true
        invite.destroy()
        return res
    }

    /** Ends the session on the server, unless it already ended, and forgets the payload secret */
    async cancel(): Promise<void> {
        this.canceled = true
        // Before the session exists, start sees the flag and ends it once it's created
        const invite = this.invite
        if (!invite) {
            return
        }

        invite.destroy()
        if (this.ended) {
            return
        }
        this.ended = true

        try {
            await this.api.cancel(invite.payload.sessionId)
        } catch (err) {
            // The session may have ended on its own already
            if (err instanceof ResponseNotOkError && (err.statusCode === 404 || err.statusCode === 409)) {
                return
            }
            throw err
        }
    }

    private requireInvite(): PairingInvite {
        if (!this.invite) {
            throw new Error('The pairing session was not started')
        }
        return this.invite
    }
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve, reject) => {
        if (signal?.aborted) {
            reject(signal.reason)
            return
        }
        const timer = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort)
            resolve()
        }, ms)
        const onAbort = () => {
            clearTimeout(timer)
            reject(signal?.reason)
        }
        signal?.addEventListener('abort', onAbort, { once: true })
    })
}
