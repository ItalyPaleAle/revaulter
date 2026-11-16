import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { bytesToHex, hexToBytes } from '@noble/curves/utils.js'
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { describe, expect, it } from 'vitest'

/**
 * X-Wing (MLKEM768-X25519) known-answer tests from draft-ietf-hpke-pq, shared with internal/xwing/xwing_test.go
 * The browser uses noble's implementation and Go clients use internal/xwing, so both must pass the same vectors
 */
const vectorsPath = join(dirname(fileURLToPath(import.meta.url)), '../../../../testdata/xwing-vectors.json')
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as {
    vectors: {
        name: string
        seed: string
        publicKey: string
        encapsulationRandomness: string
        ciphertext: string
        sharedSecret: string
    }[]
}

// Encodings of X25519 points of low order, shared with internal/xwing/xwing_test.go
const lowOrderPoints = (
    JSON.parse(
        readFileSync(
            join(dirname(fileURLToPath(import.meta.url)), '../../../../testdata/x25519-low-order-points.json'),
            'utf8'
        )
    ) as { points: string[] }
).points

describe('X-Wing vectors', () => {
    it('loads the vectors', () => {
        expect(vectors.vectors.length).toBeGreaterThan(0)
    })

    for (const tc of vectors.vectors) {
        it(tc.name, () => {
            // The private key is the seed
            const { secretKey, publicKey } = ml_kem768_x25519.keygen(hexToBytes(tc.seed))
            expect(bytesToHex(secretKey)).toBe(tc.seed)
            expect(bytesToHex(publicKey)).toBe(tc.publicKey)

            expect(bytesToHex(ml_kem768_x25519.decapsulate(hexToBytes(tc.ciphertext), secretKey))).toBe(tc.sharedSecret)

            const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(
                publicKey,
                hexToBytes(tc.encapsulationRandomness)
            )
            expect(bytesToHex(cipherText)).toBe(tc.ciphertext)
            expect(bytesToHex(sharedSecret)).toBe(tc.sharedSecret)
        })
    }

    it('loads the low-order points', () => {
        expect(lowOrderPoints.length).toBe(14)
    })

    for (const point of lowOrderPoints) {
        it(`rejects the low-order X25519 point ${point}, like Go`, () => {
            const tc = vectors.vectors[0]

            const ciphertext = hexToBytes(tc.ciphertext)
            ciphertext.set(hexToBytes(point), 1088)
            expect(() => ml_kem768_x25519.decapsulate(ciphertext, hexToBytes(tc.seed))).toThrow()

            const publicKey = hexToBytes(tc.publicKey)
            publicKey.set(hexToBytes(point), 1184)
            expect(() => ml_kem768_x25519.encapsulate(publicKey)).toThrow()
        })
    }

    it('returns a different secret for an altered ML-KEM ciphertext, like Go', () => {
        // ML-KEM returns a secret that doesn't match for an altered ciphertext, so the AEAD that follows fails
        const tc = vectors.vectors[0]
        for (const offset of [0, 500, 1087]) {
            const ciphertext = hexToBytes(tc.ciphertext)
            ciphertext[offset] ^= 0x01
            const sharedSecret = ml_kem768_x25519.decapsulate(ciphertext, hexToBytes(tc.seed))
            expect(sharedSecret.length).toBe(32)
            expect(bytesToHex(sharedSecret)).not.toBe(tc.sharedSecret)
        }
    })
})
