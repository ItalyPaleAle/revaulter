import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { bytesToHex, hexToBytes } from '@noble/curves/utils.js'
import { ml_kem768_p256 } from '@noble/post-quantum/hybrid.js'
import { describe, expect, it } from 'vitest'

/** MLKEM768-P256 known-answer tests from draft-ietf-hpke-pq, shared with internal/mlkem768p256/mlkem768p256_test.go */
const vectorsPath = join(dirname(fileURLToPath(import.meta.url)), '../../../../testdata/mlkem768-p256-vectors.json')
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

/** Pads the vectors' randomness to the 32 + 128 bytes noble expects.
 * The first P-256 candidate is valid, so the padding is never read */
function nobleEncapsulationRandomness(hex: string): Uint8Array {
    const random = hexToBytes(hex)
    const out = new Uint8Array(32 + 128)
    out.set(random.subarray(0, out.length))
    return out
}

describe('MLKEM768-P256 vectors', () => {
    it('loads the vectors', () => {
        expect(vectors.vectors.length).toBeGreaterThan(0)
    })

    for (const tc of vectors.vectors) {
        it(tc.name, () => {
            const { secretKey, publicKey } = ml_kem768_p256.keygen(hexToBytes(tc.seed))
            expect(bytesToHex(secretKey)).toBe(tc.seed)
            expect(bytesToHex(publicKey)).toBe(tc.publicKey)

            expect(bytesToHex(ml_kem768_p256.decapsulate(hexToBytes(tc.ciphertext), secretKey))).toBe(tc.sharedSecret)

            const { cipherText, sharedSecret } = ml_kem768_p256.encapsulate(
                publicKey,
                nobleEncapsulationRandomness(tc.encapsulationRandomness)
            )
            expect(bytesToHex(cipherText)).toBe(tc.ciphertext)
            expect(bytesToHex(sharedSecret)).toBe(tc.sharedSecret)
        })
    }
})
