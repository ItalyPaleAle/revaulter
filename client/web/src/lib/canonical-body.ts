/**
 * Canonical bodies are ordered `key=value` lines separated by `\n`, with no trailing newline
 * They mirror canonicalBodyFromTaggedFields and parseTaggedFields in internal/protocolv2/anchor.go
 */

export type CanonicalField = readonly [key: string, value: string | number]

/** Encodes fields in the given order, rejecting values that could inject another line */
export function canonicalBody(fields: readonly CanonicalField[]): string {
    const lines: string[] = []
    for (const [key, value] of fields) {
        const str = typeof value === 'number' ? canonicalInteger(key, value) : value
        if (/[\r\n]/.test(str)) {
            throw new Error(`Field ${key} contains a line break`)
        }
        lines.push(`${key}=${str}`)
    }
    return lines.join('\n')
}

/** Parses a canonical body that must list exactly the given keys, in order, once each */
export function parseCanonicalBody(body: string, keys: readonly string[]): Record<string, string> {
    const lines = body.split('\n')
    if (lines.length !== keys.length) {
        throw new Error(`Expected ${keys.length} lines, got ${lines.length}`)
    }

    const out: Record<string, string> = {}
    for (let i = 0; i < lines.length; i++) {
        const eq = lines[i].indexOf('=')
        if (eq < 0) {
            throw new Error(`Line ${i} is missing '='`)
        }
        const key = lines[i].slice(0, eq)
        if (key !== keys[i]) {
            throw new Error(`Line ${i}: expected key "${keys[i]}", got "${key}"`)
        }
        out[key] = lines[i].slice(eq + 1)
    }

    return out
}

/** Parses a canonical decimal integer, as Go's strconv.ParseInt and FormatInt round-trip it */
export function parseCanonicalInteger(key: string, value: string): number {
    if (!/^-?(0|[1-9][0-9]*)$/.test(value) || value === '-0') {
        throw new Error(`${key}: non-canonical integer`)
    }

    const n = Number(value)
    if (!Number.isSafeInteger(n)) {
        throw new Error(`${key}: integer out of range`)
    }

    return n
}

function canonicalInteger(key: string, value: number): string {
    if (!Number.isSafeInteger(value)) {
        throw new Error(`Field ${key} must be an integer`)
    }
    return String(value)
}

/**
 * Validates a free-form canonical body value, mirroring protocolv2.ValidateCanonicalText
 * The value can't be empty, can't exceed maxLength bytes of UTF-8, and can't contain control characters or lone surrogates
 */
export function validateCanonicalText(field: string, value: string, maxLength: number): void {
    if (typeof value !== 'string' || value === '') {
        throw new Error(`${field} is empty`)
    }
    if (/\p{Cs}/u.test(value)) {
        throw new Error(`${field} is not valid UTF-8`)
    }
    if (new TextEncoder().encode(value).length > maxLength) {
        throw new Error(`${field} must be at most ${maxLength} bytes`)
    }
    if (/\p{Cc}/u.test(value)) {
        throw new Error(`${field} contains a control character`)
    }
}
