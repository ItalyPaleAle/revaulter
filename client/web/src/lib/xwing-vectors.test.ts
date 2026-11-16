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

    it('rejects a low-order X25519 point, like Go', () => {
        const tc = vectors.vectors[0]
        const ciphertext = hexToBytes(tc.ciphertext)
        ciphertext.fill(0, 1088)
        expect(() => ml_kem768_x25519.decapsulate(ciphertext, hexToBytes(tc.seed))).toThrow()
    })
})
