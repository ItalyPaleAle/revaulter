import encodeQR from 'qr'

// Quiet zone around the code, in modules, which scanners need to find it
export const QR_QUIET_ZONE = 4

/** Encodes text in byte mode with medium error correction, and returns the dark modules as modules[y][x], without a border */
export function qrModules(text: string): boolean[][] {
    // The library needs a border of at least one module, so request one and remove it
    const bordered = encodeQR(text, 'raw', { ecc: 'medium', encoding: 'byte', border: 1 })
    return bordered.slice(1, -1).map((row) => row.slice(1, -1))
}

/** Returns an SVG path of the dark modules, shifted by border modules on every side, merging each row's runs into one rectangle */
export function qrModulesPath(modules: boolean[][], border = QR_QUIET_ZONE): string {
    const parts: string[] = []
    for (let y = 0; y < modules.length; y++) {
        const row = modules[y]
        let x = 0
        while (x < row.length) {
            if (!row[x]) {
                x++
                continue
            }
            let end = x
            while (end < row.length && row[end]) {
                end++
            }
            parts.push(`M${x + border},${y + border}h${end - x}v1h${x - end}z`)
            x = end
        }
    }
    return parts.join('')
}
