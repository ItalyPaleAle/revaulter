import { describe, expect, it } from 'vitest'

import { base64UrlToBytes, bytesToBase64Url, canonicalBase64UrlToBytes } from '$lib/utils'

describe('canonicalBase64UrlToBytes', () => {
    // 4 bytes leave 4 unused bits in the last character, and the bytes include ones that encode to '-' and '_'
    const data = new Uint8Array([0xfb, 0xff, 0xbf, 0x01])
    const canonical = bytesToBase64Url(data)

    it('decodes canonical base64url', () => {
        expect(canonical).toBe('-_-_AQ')
        expect(canonicalBase64UrlToBytes(canonical)).toEqual(data)
        expect(canonicalBase64UrlToBytes('')).toEqual(new Uint8Array())
    })

    it('rejects every other encoding', () => {
        const invalid = {
            padding: `${canonical}==`,
            'standard alphabet': '+/+/AQ',
            'non-zero trailing bits': '-_-_AR',
            'line feed': `${canonical.slice(0, 3)}\n${canonical.slice(3)}`,
            'carriage return': `${canonical.slice(0, 3)}\r${canonical.slice(3)}`,
            space: ` ${canonical}`,
            'length 1 modulo 4': canonical.slice(0, 5),
        }
        for (const [name, value] of Object.entries(invalid)) {
            expect(() => canonicalBase64UrlToBytes(value), name).toThrow()
        }
    })
})

describe('base64UrlToBytes', () => {
    it('accepts base64url and standard base64, with or without padding', () => {
        const data = new Uint8Array([0xfb, 0xff, 0xbf, 0x01])
        expect(base64UrlToBytes('-_-_AQ')).toEqual(data)
        expect(base64UrlToBytes('+/+/AQ==')).toEqual(data)
    })

    it('rejects a length that leaves a single character, instead of dropping it', () => {
        expect(() => base64UrlToBytes('A')).toThrow()
        expect(() => base64UrlToBytes('AAAAA')).toThrow()
        expect(() => base64UrlToBytes('AAAA A')).toThrow()
    })
})
