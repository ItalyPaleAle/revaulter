import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'
import { decryptOperationValue, deriveOperationKeyBytes } from '$lib/crypto'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'

/**
 * Data encrypted by the v2.9.0 release, which this release must still decrypt
 * The vectors were made by the v2.9.0 code, so they catch any change to how operation keys are derived or ciphertexts are decrypted
 */
const vectorsPath = join(dirname(fileURLToPath(import.meta.url)), '../../../../testdata/v2.9.0-compat-vectors.json')
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as {
    operations: {
        name: string
        userId: string
        primaryKey: string
        keyLabel: string
        algorithm: string
        operationKey: string
        plaintext: string
        additionalData?: string
        cliOutput: string
    }[]
    editFile: {
        userId: string
        primaryKey: string
        keyLabel: string
        algorithm: string
        operationKey: string
        contentKey: string
        file: string
    }
}

describe('data encrypted by v2.9.0', () => {
    it('loads the vectors', () => {
        expect(vectors.operations.length).toBeGreaterThan(0)
    })

    for (const tc of vectors.operations) {
        describe(tc.name, () => {
            it('derives the same operation key', async () => {
                const key = await deriveOperationKeyBytes({
                    userId: tc.userId,
                    keyLabel: tc.keyLabel,
                    algorithm: tc.algorithm,
                    primaryKey: base64UrlToBytes(tc.primaryKey),
                })
                expect(bytesToBase64Url(key)).toBe(tc.operationKey)
            })

            it('decrypts the output of revaulter-cli encrypt', async () => {
                // revaulter-cli decrypt --json sends these fields in the request payload as they are
                const out = JSON.parse(tc.cliOutput)
                expect(out.kind).toBe('revaulter/1')
                expect(out.algorithm).toBe(tc.algorithm)
                expect(out.keyLabel).toBe(tc.keyLabel)
                expect(out.additionalData).toBe(tc.additionalData)

                const plain = await decryptOperationValue({
                    userId: tc.userId,
                    keyLabel: out.keyLabel,
                    algorithm: out.algorithm,
                    primaryKey: base64UrlToBytes(tc.primaryKey),
                    value: base64UrlToBytes(out.value),
                    nonce: out.nonce,
                    tag: out.tag,
                    aad: out.additionalData ? base64UrlToBytes(out.additionalData) : new Uint8Array(),
                })
                expect(bytesToBase64Url(plain)).toBe(tc.plaintext)
            })
        })
    }

    it('unwraps the content key of a revaulter-edit file', async () => {
        const ef = vectors.editFile

        // The wrapped key is in the protected header of the file
        const header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(ef.file.split('.')[0])))
        expect(header.revaulter.keyLabel).toBe(ef.keyLabel)
        expect(header.revaulter.algorithm).toBe(ef.algorithm)

        const contentKey = await decryptOperationValue({
            userId: ef.userId,
            keyLabel: header.revaulter.keyLabel,
            algorithm: header.revaulter.algorithm,
            primaryKey: base64UrlToBytes(ef.primaryKey),
            value: base64UrlToBytes(header.revaulter.wrappedKey),
            nonce: header.revaulter.wrappedKeyNonce,
            tag: header.revaulter.wrappedKeyTag,
            aad: new Uint8Array(),
        })
        expect(bytesToBase64Url(contentKey)).toBe(ef.contentKey)
    })
})
