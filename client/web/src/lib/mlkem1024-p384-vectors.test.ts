import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { bytesToHex, hexToBytes } from '@noble/curves/utils.js'
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js'
import { describe, expect, it } from 'vitest'

/** MLKEM1024-P384 known-answer tests from draft-ietf-hpke-pq, shared with internal/mlkem1024p384/mlkem1024p384_test.go */
const vectorsPath = join(dirname(fileURLToPath(import.meta.url)), '../../../../testdata/mlkem1024-p384-vectors.json')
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

describe('MLKEM1024-P384 vectors', () => {
    it('loads the vectors', () => {
        expect(vectors.vectors.length).toBeGreaterThan(0)
    })

    for (const tc of vectors.vectors) {
        it(tc.name, () => {
            const { secretKey, publicKey } = ml_kem1024_p384.keygen(hexToBytes(tc.seed))
            expect(bytesToHex(secretKey)).toBe(tc.seed)
            expect(bytesToHex(publicKey)).toBe(tc.publicKey)

            expect(bytesToHex(ml_kem1024_p384.decapsulate(hexToBytes(tc.ciphertext), secretKey))).toBe(tc.sharedSecret)

            const { cipherText, sharedSecret } = ml_kem1024_p384.encapsulate(
                publicKey,
                hexToBytes(tc.encapsulationRandomness)
            )
            expect(bytesToHex(cipherText)).toBe(tc.ciphertext)
            expect(bytesToHex(sharedSecret)).toBe(tc.sharedSecret)
        })
    }

    it('returns a different secret for an altered ML-KEM ciphertext, like Go', () => {
        // ML-KEM uses implicit rejection rather than throwing on tampered ciphertexts
        const tc = vectors.vectors[0]
        for (const offset of [0, 700, 1567]) {
            const ciphertext = hexToBytes(tc.ciphertext)
            ciphertext[offset] ^= 0x01
            const sharedSecret = ml_kem1024_p384.decapsulate(ciphertext, hexToBytes(tc.seed))
            expect(sharedSecret.length).toBe(32)
            expect(bytesToHex(sharedSecret)).not.toBe(tc.sharedSecret)
        }
    })
})
