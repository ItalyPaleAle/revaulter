import { describe, expect, it } from 'vitest'

import { parseCanonicalBody } from '$lib/canonical-body'
import { generatePrimaryKey, parseWrappedPrimaryKeyEnvelope } from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorFingerprint,
    canonicalPairingNonceSignatureMessage,
    generateAnchorKeyPair,
    verifyHybridSignature,
} from '$lib/crypto-anchor'
import { verifyDeviceAttestation } from '$lib/crypto-device'
import { newTestCredentialId, newTestDevice, type TestDevice } from '$lib/device-test-helpers'
import {
    canonicalPairingHelloMessage,
    derivePairingMacKey,
    newPairingTranscript,
    PAIRING_LINK_PREFIX,
    PAIRING_PAYLOAD_PREFIX,
    PairingInvite,
    type PairingNoncePayload,
    type PairingPayload,
    pairingCode,
    pairingHelloMac,
    pairingNonceMac,
} from '$lib/pairing'
import { type PairingApi, PairingEndedError, PairingFlow, PairingPasswordError } from '$lib/pairing-flow'
import { ResponseNotOkError } from '$lib/request'
import { base64UrlToBytes, bytesToBase64Url, canonicalBase64UrlToBytes } from '$lib/utils'
import type { V2PairingHello, V2PairingNonceRequest, V2PairingSessionResponse } from '$lib/v2-types'

const lowCost = { m: 8, t: 1, p: 1 }
const sessionId = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)))

/** Parses the text form of a payload, as the new device does */
function parsePayloadText(text: string): PairingPayload {
    expect(text.startsWith(PAIRING_PAYLOAD_PREFIX)).toBe(true)
    const body = new TextDecoder().decode(base64UrlToBytes(text.slice(PAIRING_PAYLOAD_PREFIX.length)))
    const f = parseCanonicalBody(body, ['server', 'userId', 'sessionId', 'secret', 'anchorFingerprint', 'v'])
    return {
        server: f.server,
        userId: f.userId,
        sessionId: f.sessionId,
        secret: f.secret,
        anchorFingerprint: f.anchorFingerprint,
        v: Number(f.v),
    }
}

/** Plays the new device: builds the hello from the payload, then checks the nonce and computes the code */
async function deviceSide(text: string, device: TestDevice, deviceName = 'iPhone 17 Pro') {
    const payload = parsePayloadText(text)
    const macKey = await derivePairingMacKey(canonicalBase64UrlToBytes(payload.secret), payload.sessionId)
    const hello: V2PairingHello = {
        deviceName,
        credentialId: newTestCredentialId(),
        publicKeys: device.publicKeys,
        signatureEs384: '',
        signatureMldsa87: '',
        mac: '',
    }
    const transcript = newPairingTranscript(payload, hello)
    const sigs = device.sign(canonicalPairingHelloMessage(transcript))
    hello.signatureEs384 = sigs.es384
    hello.signatureMldsa87 = sigs.mldsa87
    hello.mac = bytesToBase64Url(await pairingHelloMac(macKey, transcript))

    // The device checks the MAC, and the anchor's signatures over its own hello, with anchor keys that match the pinned fingerprint
    const codeFor = async (sent: Omit<V2PairingNonceRequest, 'sessionId'>, anchor: AnchorKeyPair) => {
        const noncePayload: PairingNoncePayload = { helloMac: hello.mac, nonce: sent.nonce, v: 1 }
        expect(bytesToBase64Url(await pairingNonceMac(macKey, noncePayload))).toBe(sent.nonceMac)

        expect(await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)).toBe(
            payload.anchorFingerprint
        )
        const msg = canonicalPairingNonceSignatureMessage({
            userId: payload.userId,
            sessionId: payload.sessionId,
            helloMac: hello.mac,
            nonce: sent.nonce,
            v: 1,
        })
        const signed = await verifyHybridSignature(
            { es384PublicKeyJwk: anchor.es384.publicKeyJwk, mldsa87PublicKey: anchor.mldsa87.publicKey },
            msg,
            sent.signatureEs384,
            sent.signatureMldsa87
        )
        expect(signed).toBe(true)

        return pairingCode(macKey, noncePayload)
    }

    return { payload, hello, codeFor }
}

async function newInvite() {
    const anchor = await generateAnchorKeyPair()
    const fingerprint = await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)
    const invite = await PairingInvite.create({
        server: 'https://vault.example.com',
        userId: 'user-1',
        sessionId,
        anchorFingerprint: fingerprint,
    })
    return { anchor, fingerprint, invite }
}

describe('PairingInvite', () => {
    it('makes a payload whose text and link forms carry the same body', async () => {
        const { fingerprint, invite } = await newInvite()
        expect(invite.link.startsWith(PAIRING_LINK_PREFIX)).toBe(true)
        expect(invite.link.slice(PAIRING_LINK_PREFIX.length)).toBe(invite.text.slice(PAIRING_PAYLOAD_PREFIX.length))

        const payload = parsePayloadText(invite.text)
        expect(payload.server).toBe('https://vault.example.com')
        expect(payload.userId).toBe('user-1')
        expect(payload.sessionId).toBe(sessionId)
        expect(payload.anchorFingerprint).toBe(fingerprint)
        expect(canonicalBase64UrlToBytes(payload.secret)).toHaveLength(32)
        expect(payload.v).toBe(1)

        // Each session gets a new secret
        const other = await PairingInvite.create({ ...payload, anchorFingerprint: fingerprint })
        expect(parsePayloadText(other.text).secret).not.toBe(payload.secret)
    })

    it('rejects an invalid session ID or fingerprint', async () => {
        const { fingerprint } = await newInvite()
        await expect(
            PairingInvite.create({ server: 'https://x', userId: 'u', sessionId: 'abc', anchorFingerprint: fingerprint })
        ).rejects.toThrow(/sessionId/)
        await expect(
            PairingInvite.create({
                server: 'https://x',
                userId: 'u',
                sessionId,
                anchorFingerprint: fingerprint.toUpperCase(),
            })
        ).rejects.toThrow(/anchorFingerprint/)
    })

    it('pairs a device: both sides compute the same code, and the device opens its wrappers', async () => {
        const { anchor, invite } = await newInvite()
        const device = newTestDevice()
        const { hello, codeFor } = await deviceSide(invite.text, device)

        await invite.acceptHello(hello)
        const sent = await invite.newNonce(anchor)
        expect(sent.code).toMatch(/^[0-9]{6}$/)
        expect(await codeFor(sent, anchor)).toBe(sent.code)

        const primaryKey = await generatePrimaryKey()
        const before = Math.floor(Date.now() / 1000)
        const req = await invite.complete({
            primaryKey,
            anchor,
            displayName: '',
            password: 'hunter2',
            argon2idCost: lowCost,
            wrappedKeyEpoch: 4,
        })
        expect(req.sessionId).toBe(sessionId)
        expect(parseWrappedPrimaryKeyEnvelope(req.wrappedPrimaryKey).passwordRequired).toBe(true)

        // The attestation binds the device's keys, and passes the check clients run before re-wrapping
        const attested = await verifyDeviceAttestation(anchor, 'user-1', {
            credentialId: hello.credentialId,
            publicKeys: hello.publicKeys,
            attestationPayload: req.attestationPayload,
            attestationSignatureEs384: req.attestationSignatureEs384,
            attestationSignatureMldsa87: req.attestationSignatureMldsa87,
        })
        expect(attested.wrappedKeyEpoch).toBe(4)
        expect(attested.createdAt).toBeGreaterThanOrEqual(before)

        const opened = await device.unwrap({
            wrappedPrimaryKey: req.wrappedPrimaryKey,
            wrappedAnchorKey: req.wrappedAnchorKey,
            userId: 'user-1',
            credentialId: hello.credentialId,
            password: 'hunter2',
        })
        expect(opened.primaryKey).toEqual(primaryKey)
    })

    it('rejects a tampered hello', async () => {
        const { invite } = await newInvite()
        const device = newTestDevice()
        const { hello } = await deviceSide(invite.text, device)

        // Another device's keys, which the MAC doesn't cover
        await expect(invite.acceptHello({ ...hello, publicKeys: newTestDevice().publicKeys })).rejects.toThrow(/MAC/)
        // Another name
        await expect(invite.acceptHello({ ...hello, deviceName: 'Evil Mac' })).rejects.toThrow(/MAC/)
        // A MAC made without the payload secret
        const wrongMac = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)))
        await expect(invite.acceptHello({ ...hello, mac: wrongMac })).rejects.toThrow(/MAC/)
        // A control character in the name
        await expect(invite.acceptHello({ ...hello, deviceName: 'iPhone\n' })).rejects.toThrow(/control/)

        // The original hello is still accepted, once
        await invite.acceptHello(hello)
        await expect(invite.acceptHello(hello)).rejects.toThrow(/already accepted/)
    })

    it('rejects a hello whose signatures are not over the transcript', async () => {
        const { invite } = await newInvite()
        const device = newTestDevice()
        const { hello, payload } = await deviceSide(invite.text, device)

        // Signed by the device, but over another session's transcript, with a valid MAC
        const otherTranscript = newPairingTranscript({ ...payload, server: 'https://other.example.com' }, hello)
        const sigs = device.sign(canonicalPairingHelloMessage(otherTranscript))
        const macKey = await derivePairingMacKey(canonicalBase64UrlToBytes(payload.secret), payload.sessionId)
        const forged = { ...hello, signatureEs384: sigs.es384, signatureMldsa87: sigs.mldsa87 }
        forged.mac = bytesToBase64Url(await pairingHelloMac(macKey, newPairingTranscript(payload, forged)))

        await expect(invite.acceptHello(forged)).rejects.toThrow(/signatures/)
    })

    it('needs a hello before the nonce, and the nonce before completing', async () => {
        const { anchor, invite } = await newInvite()
        await expect(invite.newNonce(anchor)).rejects.toThrow(/No hello/)

        const { hello } = await deviceSide(invite.text, newTestDevice())
        await invite.acceptHello(hello)
        await expect(
            invite.complete({
                primaryKey: await generatePrimaryKey(),
                anchor,
                displayName: '',
                password: '',
                argon2idCost: lowCost,
                wrappedKeyEpoch: 1,
            })
        ).rejects.toThrow(/before the codes/)

        // Only the anchor the payload pins can sign the nonce
        await expect(invite.newNonce(await generateAnchorKeyPair())).rejects.toThrow(/doesn't match/)

        await invite.newNonce(anchor)
        await expect(invite.newNonce(anchor)).rejects.toThrow(/already sent/)

        invite.destroy()
        await expect(invite.newNonce(anchor)).rejects.toThrow(/destroyed/)
    })

    it('signs the nonce for the accepted hello only', async () => {
        const { anchor, invite } = await newInvite()
        const { hello } = await deviceSide(invite.text, newTestDevice())
        // The relay knows the payload secret, and answers the existing client with its own device's hello
        const relay = await deviceSide(invite.text, newTestDevice())
        await invite.acceptHello(relay.hello)

        const sent = await invite.newNonce(anchor)
        const msg = canonicalPairingNonceSignatureMessage({
            userId: 'user-1',
            sessionId,
            helloMac: hello.mac,
            nonce: sent.nonce,
            v: 1,
        })
        const anchorKeys = { es384PublicKeyJwk: anchor.es384.publicKeyJwk, mldsa87PublicKey: anchor.mldsa87.publicKey }
        expect(await verifyHybridSignature(anchorKeys, msg, sent.signatureEs384, sent.signatureMldsa87)).toBe(false)
        expect(await relay.codeFor(sent, anchor)).toBe(sent.code)
    })
})

/** A fake server that relays between the flow and a test device */
function fakeServer(
    opts: {
        statuses?: V2PairingSessionResponse['status'][]
        epoch?: number
        // create waits for it, so tests can act while the session is being created
        createGate?: Promise<void>
    } = {}
) {
    const calls: string[] = []
    let hello: V2PairingHello | undefined
    let nonce: V2PairingNonceRequest | undefined
    const queued = [...(opts.statuses ?? [])]
    let completed: unknown

    const api: PairingApi = {
        create: async (server) => {
            calls.push(`create ${server}`)
            await opts.createGate
            return { sessionId, expiresAt: Math.floor(Date.now() / 1000) + 300 }
        },
        get: async (id, options) => {
            calls.push(`get ${options.knownStatus}`)
            const status = queued.shift() ?? (hello ? 'hello' : 'created')
            return { sessionId: id, status, expiresAt: 0, hello: status === 'hello' ? hello : undefined }
        },
        nonce: async (args) => {
            calls.push('nonce')
            nonce = args
            return { ok: true }
        },
        complete: async (args) => {
            calls.push('complete')
            completed = args
            return { id: 'record-1', credentialId: hello?.credentialId ?? '' }
        },
        cancel: async () => {
            calls.push('cancel')
            return { ok: true }
        },
        credentialWrappedKeyEpoch: async () => opts.epoch ?? 3,
    }

    return {
        api,
        calls,
        setHello: (h: V2PairingHello) => {
            hello = h
        },
        nonce: () => nonce,
        completed: () => completed as { wrappedPrimaryKey: string; wrappedAnchorKey: string },
    }
}

async function newFlow(password: string | null, server: ReturnType<typeof fakeServer>) {
    const anchor = await generateAnchorKeyPair()
    const primaryKey = await generatePrimaryKey()
    const flow = new PairingFlow(
        {
            userId: 'user-1',
            primaryKey,
            anchor,
            anchorFingerprint: await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey),
            password,
            credentialWrappedKeyEpoch: 3,
            argon2idCost: lowCost,
        },
        { api: server.api, server: 'http://localhost:8080' }
    )
    return { flow, primaryKey, anchor }
}

describe('PairingFlow', () => {
    it('runs the whole flow against a relay', async () => {
        const server = fakeServer({ statuses: ['created'] })
        const { flow, primaryKey, anchor } = await newFlow('hunter2', server)
        const device = newTestDevice()

        const started = await flow.start()
        expect(parsePayloadText(started.text).server).toBe('http://localhost:8080')
        const side = await deviceSide(started.text, device, 'Test iPhone')
        server.setHello(side.hello)

        const paired = await flow.waitForDevice()
        expect(paired.deviceName).toBe('Test iPhone')
        const sent = server.nonce()
        if (!sent) {
            throw new Error('The flow sent no nonce')
        }
        expect(sent.sessionId).toBe(sessionId)
        expect(await side.codeFor(sent, anchor)).toBe(paired.code)

        await expect(flow.confirm('')).rejects.toBeInstanceOf(PairingPasswordError)
        await expect(flow.confirm('wrong')).rejects.toBeInstanceOf(PairingPasswordError)
        const res = await flow.confirm('hunter2')
        expect(res.credentialId).toBe(side.hello.credentialId)

        const opened = await device.unwrap({
            ...server.completed(),
            userId: 'user-1',
            credentialId: side.hello.credentialId,
            password: 'hunter2',
        })
        expect(opened.primaryKey).toEqual(primaryKey)

        // A completed session isn't canceled
        await flow.cancel()
        expect(server.calls).toEqual([
            'create http://localhost:8080',
            'get created',
            'get created',
            'nonce',
            'complete',
        ])
    })

    it('ignores the password field for accounts without a password', async () => {
        const server = fakeServer()
        const { flow } = await newFlow(null, server)
        const started = await flow.start()
        const side = await deviceSide(started.text, newTestDevice())
        server.setHello(side.hello)
        await flow.waitForDevice()

        await flow.confirm('typed anyway')
        expect(parseWrappedPrimaryKeyEnvelope(server.completed().wrappedPrimaryKey).passwordRequired).toBe(false)
    })

    it('refuses to complete after the password changed', async () => {
        const server = fakeServer({ epoch: 4 })
        const { flow } = await newFlow(null, server)
        const started = await flow.start()
        server.setHello((await deviceSide(started.text, newTestDevice())).hello)
        await flow.waitForDevice()

        await expect(flow.confirm('')).rejects.toThrow(/password changed/)
        expect(server.calls).not.toContain('complete')
    })

    it('cancels the session when the hello does not verify', async () => {
        const server = fakeServer()
        const { flow } = await newFlow(null, server)
        const started = await flow.start()
        const { hello } = await deviceSide(started.text, newTestDevice())
        server.setHello({ ...hello, deviceName: 'Swapped by the server' })

        await expect(flow.waitForDevice()).rejects.toThrow(/couldn't be verified/)
        expect(server.calls.at(-1)).toBe('cancel')
        expect(server.calls).not.toContain('nonce')
    })

    it('stops when the session expires or is replaced', async () => {
        const expired = fakeServer({ statuses: ['expired'] })
        const first = await newFlow(null, expired)
        await first.flow.start()
        await expect(first.flow.waitForDevice()).rejects.toBeInstanceOf(PairingEndedError)
        // The session already ended, so there's nothing to cancel
        await first.flow.cancel()
        expect(expired.calls).not.toContain('cancel')

        const replaced = fakeServer()
        replaced.api.get = async () => {
            const err = new ResponseNotOkError('Pairing session not found')
            err.statusCode = 404
            throw err
        }
        const second = await newFlow(null, replaced)
        await second.flow.start()
        await expect(second.flow.waitForDevice()).rejects.toThrow(/another one was started/)
    })

    it('ends a session canceled while it was being created', async () => {
        let release = () => {}
        const server = fakeServer({ createGate: new Promise<void>((resolve) => (release = resolve)) })
        const { flow } = await newFlow(null, server)

        // The dialog closes while create is in flight
        const started = flow.start()
        await flow.cancel()
        expect(server.calls).toEqual(['create http://localhost:8080'])

        release()
        await expect(started).rejects.toBeInstanceOf(PairingEndedError)
        expect(server.calls).toEqual(['create http://localhost:8080', 'cancel'])
        expect(flow.sessionId).toBeNull()

        // Canceling again doesn't call the server twice
        await flow.cancel()
        expect(server.calls).toEqual(['create http://localhost:8080', 'cancel'])
    })

    it('cancels an open session, and stops waiting when aborted', async () => {
        const server = fakeServer()
        const { flow } = await newFlow(null, server)
        await flow.start()

        const controller = new AbortController()
        server.api.get = (_id, options) =>
            new Promise((_resolve, reject) => {
                options.signal?.addEventListener('abort', () => reject(options.signal?.reason))
            })
        const waiting = flow.waitForDevice(controller.signal)
        controller.abort(new Error('closed'))
        await expect(waiting).rejects.toThrow('closed')

        await flow.cancel()
        expect(server.calls).toContain('cancel')
    })
})
