import { bytesToHex, hexToBytes } from '@noble/curves/utils.js'
import { describe, expect, it } from 'vitest'

import {
    AEAD_NONCE_LENGTH,
    buildRequestEncAAD,
    buildTransportAAD,
    isSupportedAeadAlgorithm,
    normalizeAeadAlgorithm,
    performAeadOperation,
    performAesGcmOperation,
    performChaCha20Poly1305Operation,
    performXChaCha20Poly1305Operation,
    splitAeadCiphertextAndTag,
} from '$lib/crypto-symmetric'
import { deriveOperationKeyBytes } from './crypto'

// Shared test primary key: 32 bytes of 0xAA (used as IKM for HKDF derivation tests)
const TEST_PRIMARY_KEY = new Uint8Array(32).fill(0xaa)

describe('buildTransportAAD', () => {
    it('matches the Go CLI format', () => {
        const aad = buildTransportAAD('state-42', 'encrypt', 'A256GCM')
        expect(bytesToHex(aad)).toBe(
            '616c676f726974686d3d4132353647434d0a6f7065726174696f6e3d656e63727970740a73746174653d73746174652d34320a763d31'
        )
    })

    it('produces the expected human-readable string', () => {
        const aad = buildTransportAAD('s1', 'decrypt', 'A256GCM')
        const str = new TextDecoder().decode(aad)
        expect(str).toBe('algorithm=A256GCM\noperation=decrypt\nstate=s1\nv=1')
    })

    it('sorts fields alphabetically', () => {
        const str = new TextDecoder().decode(buildTransportAAD('x', 'encrypt', 'a'))
        const lines = str.split('\n')
        expect(lines[0]).toMatch(/^algorithm=/)
        expect(lines[1]).toMatch(/^operation=/)
        expect(lines[2]).toMatch(/^state=/)
        expect(lines[3]).toMatch(/^v=/)
    })

    it('binds the algorithm name verbatim — different name forms produce different AAD', () => {
        // The algorithm string flows into AAD verbatim, so the CLI and browser must use matching forms even though both are accepted for dispatch
        const a = buildTransportAAD('s', 'encrypt', 'A256GCM')
        const b = buildTransportAAD('s', 'encrypt', 'aes-256-gcm')
        expect(bytesToHex(a)).not.toBe(bytesToHex(b))
    })
})

describe('buildRequestEncAAD', () => {
    it('matches the Go CLI format', () => {
        const aad = buildRequestEncAAD('A256GCM', 'disk-key', 'encrypt')
        expect(bytesToHex(aad)).toBe(
            '616c676f726974686d3d4132353647434d0a6b65794c6162656c3d6469736b2d6b65790a6f7065726174696f6e3d656e63727970740a763d31'
        )
    })

    it('produces the expected human-readable string', () => {
        const aad = buildRequestEncAAD('A256GCM', 'disk-key', 'decrypt')
        const str = new TextDecoder().decode(aad)
        expect(str).toBe('algorithm=A256GCM\nkeyLabel=disk-key\noperation=decrypt\nv=1')
    })
})

describe('performAesGcmOperation', () => {
    // Test vector from Go: key=e105..., nonce=000102..., plain="hello world", aad="aad-test"
    const TV_KEY = hexToBytes('e105e4fbd91e213395c486229e05c167733d6b550a5a33dfaf7578228f305569')
    const TV_NONCE = hexToBytes('000102030405060708090a0b')
    const TV_PLAIN = new TextEncoder().encode('hello world')
    const TV_AAD = new TextEncoder().encode('aad-test')
    const TV_CT = hexToBytes('bdc0ea59da6f9e0d98224c')
    const TV_TAG = hexToBytes('288c2ba2dc96b65b6904aea70f7f8f64')
    const TV_CT_WITH_TAG = hexToBytes('bdc0ea59da6f9e0d98224c288c2ba2dc96b65b6904aea70f7f8f64')

    it('encrypts to match Go AES-GCM output', async () => {
        const result = await performAesGcmOperation({
            mode: 'encrypt',
            keyBytes: TV_KEY,
            value: TV_PLAIN,
            nonce: TV_NONCE,
            aad: TV_AAD,
        })
        // WebCrypto returns ciphertext+tag concatenated
        expect(bytesToHex(result)).toBe(bytesToHex(TV_CT_WITH_TAG))
    })

    it('decrypts Go-produced ciphertext with separate tag', async () => {
        const result = await performAesGcmOperation({
            mode: 'decrypt',
            keyBytes: TV_KEY,
            value: TV_CT,
            nonce: TV_NONCE,
            aad: TV_AAD,
            tag: TV_TAG,
        })
        expect(new TextDecoder().decode(result)).toBe('hello world')
    })

    it('decrypts Go-produced ciphertext with combined tag', async () => {
        const result = await performAesGcmOperation({
            mode: 'decrypt',
            keyBytes: TV_KEY,
            value: TV_CT_WITH_TAG,
            nonce: TV_NONCE,
            aad: TV_AAD,
        })
        expect(new TextDecoder().decode(result)).toBe('hello world')
    })

    it('encrypt then decrypt round-trips with explicit nonce', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const plaintext = new TextEncoder().encode('round trip test')
        const aad = new TextEncoder().encode('context')

        const encrypted = await performAesGcmOperation({
            mode: 'encrypt',
            keyBytes: key,
            value: plaintext,
            nonce,
            aad,
        })

        const { data: ct, tag } = splitAeadCiphertextAndTag(encrypted)

        const decrypted = await performAesGcmOperation({
            mode: 'decrypt',
            keyBytes: key,
            value: ct,
            nonce,
            aad,
            tag,
        })
        expect(new TextDecoder().decode(decrypted)).toBe('round trip test')
    })

    it('rejects tampered ciphertext', async () => {
        const tampered = new Uint8Array(TV_CT_WITH_TAG)
        tampered[0] ^= 0xff

        await expect(
            performAesGcmOperation({
                mode: 'decrypt',
                keyBytes: TV_KEY,
                value: tampered,
                nonce: TV_NONCE,
                aad: TV_AAD,
            })
        ).rejects.toThrow('Decryption failed')
    })

    it('rejects wrong AAD', async () => {
        await expect(
            performAesGcmOperation({
                mode: 'decrypt',
                keyBytes: TV_KEY,
                value: TV_CT_WITH_TAG,
                nonce: TV_NONCE,
                aad: new TextEncoder().encode('wrong-aad'),
            })
        ).rejects.toThrow('Decryption failed')
    })

    it('generates a random nonce when none is provided for encrypt', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const plain = new TextEncoder().encode('test')

        const r1 = await performAesGcmOperation({ mode: 'encrypt', keyBytes: key, value: plain })
        const r2 = await performAesGcmOperation({ mode: 'encrypt', keyBytes: key, value: plain })
        // Different random nonces should produce different ciphertexts
        expect(bytesToHex(r1)).not.toBe(bytesToHex(r2))
    })
})

describe('performChaCha20Poly1305Operation', () => {
    it('round-trips with explicit nonce and AAD', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const plaintext = new TextEncoder().encode('chacha round trip')
        const aad = new TextEncoder().encode('context')

        const encrypted = await performChaCha20Poly1305Operation({
            mode: 'encrypt',
            keyBytes: key,
            value: plaintext,
            nonce,
            aad,
        })

        // The combined buffer is ciphertext||tag with a 16-byte Poly1305 tag
        expect(encrypted.length).toBe(plaintext.length + 16)
        const { data, tag } = splitAeadCiphertextAndTag(encrypted)
        expect(tag.length).toBe(16)

        const decrypted = await performChaCha20Poly1305Operation({
            mode: 'decrypt',
            keyBytes: key,
            value: data,
            nonce,
            aad,
            tag,
        })
        expect(new TextDecoder().decode(decrypted)).toBe('chacha round trip')
    })

    it('round-trips without AAD', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const plaintext = new TextEncoder().encode('no aad')

        const encrypted = await performChaCha20Poly1305Operation({
            mode: 'encrypt',
            keyBytes: key,
            value: plaintext,
            nonce,
        })

        const decrypted = await performChaCha20Poly1305Operation({
            mode: 'decrypt',
            keyBytes: key,
            value: encrypted,
            nonce,
        })
        expect(new TextDecoder().decode(decrypted)).toBe('no aad')
    })

    it('decrypt accepts the combined ciphertext+tag form', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const plaintext = new TextEncoder().encode('combined form')
        const aad = new TextEncoder().encode('a')

        const combined = await performChaCha20Poly1305Operation({
            mode: 'encrypt',
            keyBytes: key,
            value: plaintext,
            nonce,
            aad,
        })

        const decrypted = await performChaCha20Poly1305Operation({
            mode: 'decrypt',
            keyBytes: key,
            value: combined,
            nonce,
            aad,
        })
        expect(new TextDecoder().decode(decrypted)).toBe('combined form')
    })

    it('rejects ciphertext decrypted under a different AAD', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const plaintext = new TextEncoder().encode('aad bound')

        const encrypted = await performChaCha20Poly1305Operation({
            mode: 'encrypt',
            keyBytes: key,
            value: plaintext,
            nonce,
            aad: new TextEncoder().encode('expected'),
        })

        await expect(
            performChaCha20Poly1305Operation({
                mode: 'decrypt',
                keyBytes: key,
                value: encrypted,
                nonce,
                aad: new TextEncoder().encode('attacker'),
            })
        ).rejects.toThrow('Decryption failed')
    })

    it('rejects tampered ciphertext', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const plaintext = new TextEncoder().encode('integrity test')

        const encrypted = await performChaCha20Poly1305Operation({
            mode: 'encrypt',
            keyBytes: key,
            value: plaintext,
            nonce,
        })

        const tampered = new Uint8Array(encrypted)
        tampered[0] ^= 0xff

        await expect(
            performChaCha20Poly1305Operation({
                mode: 'decrypt',
                keyBytes: key,
                value: tampered,
                nonce,
            })
        ).rejects.toThrow('Decryption failed')
    })

    it('generates a random 12-byte nonce when none is provided for encrypt', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const plain = new TextEncoder().encode('test')

        const r1 = await performChaCha20Poly1305Operation({ mode: 'encrypt', keyBytes: key, value: plain })
        const r2 = await performChaCha20Poly1305Operation({ mode: 'encrypt', keyBytes: key, value: plain })
        expect(bytesToHex(r1)).not.toBe(bytesToHex(r2))
    })
})

describe('performXChaCha20Poly1305Operation', () => {
    // Test vector from draft-irtf-cfrg-xchacha-03, appendix A.3.1
    const TV_KEY = hexToBytes('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f')
    const TV_NONCE = hexToBytes('404142434445464748494a4b4c4d4e4f5051525354555657')
    const TV_AAD = hexToBytes('50515253c0c1c2c3c4c5c6c7')
    const TV_PLAIN = new TextEncoder().encode(
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    )
    const TV_CT = hexToBytes(
        'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e'
    )
    const TV_TAG = hexToBytes('c0875924c1c7987947deafd8780acf49')

    it('encrypts to match the draft test vector', async () => {
        const result = await performXChaCha20Poly1305Operation({
            mode: 'encrypt',
            keyBytes: TV_KEY,
            value: TV_PLAIN,
            nonce: TV_NONCE,
            aad: TV_AAD,
        })
        const { data, tag } = splitAeadCiphertextAndTag(result)
        expect(bytesToHex(data)).toBe(bytesToHex(TV_CT))
        expect(bytesToHex(tag)).toBe(bytesToHex(TV_TAG))
    })

    it('decrypts the draft test vector with a separate tag', async () => {
        const result = await performXChaCha20Poly1305Operation({
            mode: 'decrypt',
            keyBytes: TV_KEY,
            value: TV_CT,
            nonce: TV_NONCE,
            aad: TV_AAD,
            tag: TV_TAG,
        })
        expect(new TextDecoder().decode(result)).toBe(new TextDecoder().decode(TV_PLAIN))
    })

    it('rejects tampered ciphertext', async () => {
        const tampered = new Uint8Array(TV_CT)
        tampered[0] ^= 0xff

        await expect(
            performXChaCha20Poly1305Operation({
                mode: 'decrypt',
                keyBytes: TV_KEY,
                value: tampered,
                nonce: TV_NONCE,
                aad: TV_AAD,
                tag: TV_TAG,
            })
        ).rejects.toThrow('Decryption failed')
    })

    it('generates a random 24-byte nonce when none is provided for encrypt', async () => {
        const key = crypto.getRandomValues(new Uint8Array(32))
        const plain = new TextEncoder().encode('test')

        const r1 = await performXChaCha20Poly1305Operation({ mode: 'encrypt', keyBytes: key, value: plain })
        const r2 = await performXChaCha20Poly1305Operation({ mode: 'encrypt', keyBytes: key, value: plain })
        expect(bytesToHex(r1)).not.toBe(bytesToHex(r2))
    })
})

describe('AEAD nonce and tag sizes', () => {
    const key = new Uint8Array(32).fill(0x42)
    const value = new TextEncoder().encode('size checks')

    it('requires a 24-byte nonce for XChaCha20-Poly1305 and a 12-byte nonce for the others', async () => {
        await expect(
            performXChaCha20Poly1305Operation({ mode: 'encrypt', keyBytes: key, value, nonce: new Uint8Array(12) })
        ).rejects.toThrow('requires a 24-byte nonce, got 12 bytes')
        await expect(
            performChaCha20Poly1305Operation({ mode: 'encrypt', keyBytes: key, value, nonce: new Uint8Array(24) })
        ).rejects.toThrow('requires a 12-byte nonce, got 24 bytes')
        // WebCrypto would accept any IV length for AES-GCM, so this is checked explicitly
        await expect(
            performAesGcmOperation({ mode: 'encrypt', keyBytes: key, value, nonce: new Uint8Array(16) })
        ).rejects.toThrow('requires a 12-byte nonce, got 16 bytes')
        await expect(
            performAesGcmOperation({
                mode: 'decrypt',
                keyBytes: key,
                value,
                nonce: new Uint8Array(8),
                tag: new Uint8Array(16),
            })
        ).rejects.toThrow('requires a 12-byte nonce, got 8 bytes')
    })

    it('rejects a tag that is not 16 bytes', async () => {
        for (const primitive of ['aes-256-gcm', 'chacha20-poly1305', 'xchacha20-poly1305'] as const) {
            const nonce = new Uint8Array(AEAD_NONCE_LENGTH[primitive])
            const combined = await performAeadOperation(primitive, { mode: 'encrypt', keyBytes: key, value, nonce })
            const { data, tag } = splitAeadCiphertextAndTag(combined)

            // WebCrypto's AES-GCM would take the last 16 bytes of value||tag as the tag, so a longer tag must not authenticate a shortened ciphertext
            const longTag = new Uint8Array(20)
            longTag.set(data.slice(data.length - 4), 0)
            longTag.set(tag, 4)
            await expect(
                performAeadOperation(primitive, {
                    mode: 'decrypt',
                    keyBytes: key,
                    value: data.slice(0, data.length - 4),
                    nonce,
                    tag: longTag,
                })
            ).rejects.toThrow('must be 16 bytes, got 20 bytes')

            await expect(
                performAeadOperation(primitive, {
                    mode: 'decrypt',
                    keyBytes: key,
                    value: data,
                    nonce,
                    tag: tag.slice(0, 12),
                })
            ).rejects.toThrow('must be 16 bytes, got 12 bytes')

            const decrypted = await performAeadOperation(primitive, {
                mode: 'decrypt',
                keyBytes: key,
                value: data,
                nonce,
                tag,
            })
            expect(new TextDecoder().decode(decrypted)).toBe('size checks')
        }
    })

    it('rejects a combined ciphertext shorter than the tag', async () => {
        await expect(
            performAesGcmOperation({
                mode: 'decrypt',
                keyBytes: key,
                value: new Uint8Array(15),
                nonce: new Uint8Array(12),
            })
        ).rejects.toThrow('shorter than the authentication tag')
    })
})

describe('end-to-end operation key + AEAD round-trip per algorithm name', () => {
    // Each name form derives a distinct operation key (the algorithm string is part of HKDF info), so encrypt and decrypt must be paired with the SAME name
    const cases = [
        { algorithm: 'A256GCM', primitive: 'aes-256-gcm' as const },
        { algorithm: 'aes-256-gcm', primitive: 'aes-256-gcm' as const },
        { algorithm: 'C20P', primitive: 'chacha20-poly1305' as const },
        { algorithm: 'chacha20-poly1305', primitive: 'chacha20-poly1305' as const },
        { algorithm: 'XC20P', primitive: 'xchacha20-poly1305' as const },
        { algorithm: 'xchacha20-poly1305', primitive: 'xchacha20-poly1305' as const },
    ]

    for (const { algorithm, primitive } of cases) {
        it(`round-trips with algorithm=${algorithm} (${primitive})`, async () => {
            const operationKey = await deriveOperationKeyBytes({
                userId: 'user-1',
                keyLabel: 'k',
                algorithm,
                primaryKey: TEST_PRIMARY_KEY,
            })

            const nonce = crypto.getRandomValues(new Uint8Array(AEAD_NONCE_LENGTH[primitive]))
            const plaintext = new TextEncoder().encode(`hello ${algorithm}`)
            const aad = new TextEncoder().encode('aad')

            const combined = await performAeadOperation(primitive, {
                mode: 'encrypt',
                keyBytes: operationKey,
                value: plaintext,
                nonce,
                aad,
            })

            const decrypted = await performAeadOperation(primitive, {
                mode: 'decrypt',
                keyBytes: operationKey,
                value: combined,
                nonce,
                aad,
            })
            expect(new TextDecoder().decode(decrypted)).toBe(`hello ${algorithm}`)
        })
    }

    it('XC20P derives its own operation key, separate from the A256GCM and C20P keys of the same label', async () => {
        const derive = (algorithm: string) =>
            deriveOperationKeyBytes({ userId: 'u', keyLabel: 'k', algorithm, primaryKey: TEST_PRIMARY_KEY })
        const [xc20p, xchacha, c20p, a256gcm] = await Promise.all([
            derive('XC20P'),
            derive('xchacha20-poly1305'),
            derive('C20P'),
            derive('A256GCM'),
        ])

        // All accepted spellings of XC20P derive the same key
        expect(bytesToHex(xchacha)).toBe(bytesToHex(xc20p))
        expect(bytesToHex(xc20p)).not.toBe(bytesToHex(c20p))
        expect(bytesToHex(xc20p)).not.toBe(bytesToHex(a256gcm))
    })

    it('XC20P operation key matches the pinned value', async () => {
        // The HKDF info binds the canonical name `xchacha20-poly1305`
        // Pinning the output means a change to the derivation can't silently make existing ciphertexts undecryptable
        const key = await deriveOperationKeyBytes({
            userId: 'user-1',
            keyLabel: 'disk-key',
            algorithm: 'XC20P',
            primaryKey: TEST_PRIMARY_KEY,
        })
        expect(bytesToHex(key)).toBe('fc17857f4d3d62c587433dea761ad63aff525230f776ffdfd581b3158ed7dc53')
    })

    it('different accepted name forms produce the same operation key (HKDF canonicalizes the algorithm)', async () => {
        const forms = ['A256GCM', 'aes-256-gcm', 'AES-256-GCM', 'aes256gcm']
        const keys = await Promise.all(
            forms.map((algorithm) =>
                deriveOperationKeyBytes({
                    userId: 'u',
                    keyLabel: 'k',
                    algorithm,
                    primaryKey: TEST_PRIMARY_KEY,
                })
            )
        )
        const ref = bytesToHex(keys[0])
        for (const key of keys) {
            expect(bytesToHex(key)).toBe(ref)
        }
    })

    it('encrypt with one accepted algorithm form decrypts under any other accepted form', async () => {
        // Encrypt under A256GCM, decrypt under aes-256-gcm (and vice versa) — both must succeed because the operation key derivation canonicalizes the algorithm name
        const userId = 'u'
        const keyLabel = 'k'
        const nonce = crypto.getRandomValues(new Uint8Array(12))
        const plaintext = new TextEncoder().encode('cross-form round trip')
        const aad = new TextEncoder().encode('aad')

        const encKey = await deriveOperationKeyBytes({
            userId,
            keyLabel,
            algorithm: 'A256GCM',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const combined = await performAesGcmOperation({
            mode: 'encrypt',
            keyBytes: encKey,
            value: plaintext,
            nonce,
            aad,
        })

        const decKey = await deriveOperationKeyBytes({
            userId,
            keyLabel,
            algorithm: 'aes-256-gcm',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const decrypted = await performAesGcmOperation({
            mode: 'decrypt',
            keyBytes: decKey,
            value: combined,
            nonce,
            aad,
        })
        expect(new TextDecoder().decode(decrypted)).toBe('cross-form round trip')
    })

    it('unknown algorithm strings still flow through HKDF verbatim (graceful fallback)', async () => {
        const k1 = await deriveOperationKeyBytes({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'unknown-A',
            primaryKey: TEST_PRIMARY_KEY,
        })
        const k2 = await deriveOperationKeyBytes({
            userId: 'u',
            keyLabel: 'k',
            algorithm: 'unknown-B',
            primaryKey: TEST_PRIMARY_KEY,
        })
        expect(bytesToHex(k1)).not.toBe(bytesToHex(k2))
    })
})

describe('algorithm name handling', () => {
    it('normalizeAeadAlgorithm accepts all name forms (case-insensitive) and returns canonical long-form names', () => {
        expect(normalizeAeadAlgorithm('A256GCM')).toBe('aes-256-gcm')
        expect(normalizeAeadAlgorithm('a256gcm')).toBe('aes-256-gcm')
        expect(normalizeAeadAlgorithm('aes-256-gcm')).toBe('aes-256-gcm')
        expect(normalizeAeadAlgorithm('AES-256-GCM')).toBe('aes-256-gcm')
        expect(normalizeAeadAlgorithm('aes256gcm')).toBe('aes-256-gcm')

        expect(normalizeAeadAlgorithm('C20P')).toBe('chacha20-poly1305')
        expect(normalizeAeadAlgorithm('c20p')).toBe('chacha20-poly1305')
        expect(normalizeAeadAlgorithm('chacha20-poly1305')).toBe('chacha20-poly1305')
        expect(normalizeAeadAlgorithm('ChaCha20-Poly1305')).toBe('chacha20-poly1305')
        expect(normalizeAeadAlgorithm('chacha20poly1305')).toBe('chacha20-poly1305')

        expect(normalizeAeadAlgorithm('XC20P')).toBe('xchacha20-poly1305')
        expect(normalizeAeadAlgorithm('xc20p')).toBe('xchacha20-poly1305')
        expect(normalizeAeadAlgorithm('xchacha20-poly1305')).toBe('xchacha20-poly1305')
        expect(normalizeAeadAlgorithm('XChaCha20-Poly1305')).toBe('xchacha20-poly1305')
        expect(normalizeAeadAlgorithm('xchacha20poly1305')).toBe('xchacha20-poly1305')
    })

    it('normalizeAeadAlgorithm returns null for unknown algorithms', () => {
        expect(normalizeAeadAlgorithm('rsa-oaep')).toBe(null)
        expect(normalizeAeadAlgorithm('ES256')).toBe(null)
        expect(normalizeAeadAlgorithm('')).toBe(null)
    })

    it('isSupportedAeadAlgorithm matches normalizeAeadAlgorithm', () => {
        expect(isSupportedAeadAlgorithm('A256GCM')).toBe(true)
        expect(isSupportedAeadAlgorithm('aes-256-gcm')).toBe(true)
        expect(isSupportedAeadAlgorithm('C20P')).toBe(true)
        expect(isSupportedAeadAlgorithm('chacha20-poly1305')).toBe(true)
        expect(isSupportedAeadAlgorithm('XC20P')).toBe(true)
        expect(isSupportedAeadAlgorithm('xchacha20-poly1305')).toBe(true)
        expect(isSupportedAeadAlgorithm('rsa-oaep')).toBe(false)
        expect(isSupportedAeadAlgorithm('xchacha20')).toBe(false)
    })
})

describe('splitAeadCiphertextAndTag', () => {
    it('splits combined output into ciphertext and 16-byte tag', () => {
        const combined = hexToBytes('bdc0ea59da6f9e0d98224c288c2ba2dc96b65b6904aea70f7f8f64')
        const { data, tag } = splitAeadCiphertextAndTag(combined)
        expect(bytesToHex(data)).toBe('bdc0ea59da6f9e0d98224c')
        expect(bytesToHex(tag)).toBe('288c2ba2dc96b65b6904aea70f7f8f64')
        expect(tag.length).toBe(16)
    })

    it('handles minimum-length input (tag only, no ciphertext)', () => {
        const tagOnly = new Uint8Array(16).fill(0xab)
        const { data, tag } = splitAeadCiphertextAndTag(tagOnly)
        expect(data.length).toBe(0)
        expect(tag.length).toBe(16)
    })

    it('throws for input shorter than tag length', () => {
        expect(() => splitAeadCiphertextAndTag(new Uint8Array(15))).toThrow('too short')
    })

    it('supports custom tag length', () => {
        const input = new Uint8Array(20).fill(0xcc)
        const { data, tag } = splitAeadCiphertextAndTag(input, 8)
        expect(data.length).toBe(12)
        expect(tag.length).toBe(8)
    })
})
