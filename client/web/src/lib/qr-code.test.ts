import decodeQR from 'qr/decode.js'
import { describe, expect, it } from 'vitest'

import { QR_QUIET_ZONE, qrModules, qrModulesPath } from '$lib/qr-code'

// A pairing payload in its text form, with a UUID user ID as the server assigns them
const payload = `revaulter-pair:${Buffer.from(
    [
        'server=https://vault.example.com',
        'userId=f3c0c2a4-1d6e-4c55-9a3e-0b8f2c1d7e90',
        'sessionId=oKGio6SlpqeoqaqrrK2urw',
        'secret=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
        'anchorFingerprint=220a412a5d135da21fbe7b6b95c53f9ccfe9778e253f3f07995ea6c02d4c3009',
        'v=1',
    ].join('\n')
).toString('base64url')}`

/** Rasterizes a path made by qrModulesPath to RGBA pixels, the way a browser draws it with crispEdges */
function rasterizePath(path: string, viewSize: number, pixelsPerModule: number) {
    const width = viewSize * pixelsPerModule
    // White background, as the component's rect
    const data = new Uint8Array(width * width * 4).fill(255)
    for (const [, x, y, w] of path.matchAll(/M(\d+),(\d+)h(\d+)v1h-\d+z/g)) {
        for (let py = Number(y) * pixelsPerModule; py < (Number(y) + 1) * pixelsPerModule; py++) {
            for (let px = Number(x) * pixelsPerModule; px < (Number(x) + Number(w)) * pixelsPerModule; px++) {
                const i = (py * width + px) * 4
                data[i] = 0x0a
                data[i + 1] = 0x0a
                data[i + 2] = 0x0a
            }
        }
    }
    return { width, height: width, data }
}

describe('qrModules', () => {
    it('returns a square bitmap without a border', () => {
        const modules = qrModules(payload)
        // The 345-byte payload in byte mode at medium error correction needs version 14, which is 73 modules wide
        expect(payload).toHaveLength(345)
        expect(modules).toHaveLength(73)
        for (const row of modules) {
            expect(row).toHaveLength(73)
        }

        // The top-left finder pattern starts in the first module, since there's no border
        expect(modules[0].slice(0, 8)).toEqual([true, true, true, true, true, true, true, false])
    })
})

describe('qrModulesPath', () => {
    it('merges runs and shifts them by the quiet zone', () => {
        const modules = [
            [true, true, false, true],
            [false, false, false, false],
            [false, true, true, true],
        ]
        expect(qrModulesPath(modules, 4)).toBe('M4,4h2v1h-2zM7,4h1v1h-1zM5,6h3v1h-3z')
        expect(qrModulesPath(modules, 0)).toBe('M0,0h2v1h-2zM3,0h1v1h-1zM1,2h3v1h-3z')
        expect(qrModulesPath([[false, false]])).toBe('')
    })

    it('renders a code that decodes back to the payload', () => {
        const modules = qrModules(payload)
        const viewSize = modules.length + QR_QUIET_ZONE * 2
        const image = rasterizePath(qrModulesPath(modules), viewSize, 4)

        expect(decodeQR(image)).toBe(payload)
    })
})
