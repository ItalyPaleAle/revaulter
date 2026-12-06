// Base-35 alphabet: 0-9 and A-Z without O (avoiding confusion with 0)
const ALPHABET = '0123456789ABCDEFGHIJKLMNPQRSTUVWXYZ'

const CODE_LENGTH = 6
const EMOJI_COUNT = 3

// 64 single-code-point emojis (6 bits each, split cleanly by `[...]`), matching internal/protocolv2/verification-code.go
const EMOJIS = [
    ...'🐶🐱🐰🦊🐻🐼🐨🦁🐮🐷🐸🐵🐧🐢🐙🦋',
    ...'🍎🍋🍌🍉🍇🍓🍒🍍🥕🌽🍄🍕🍔🍩🧀🥐',
    ...'🌵🌲🌻🌹🍀🍁🌙⭐🌈🔥💧⚡🌍⛄🌊🌋',
    ...'🎈🎁🔑🔔🎸🥁📚🔨⚓🚗🚲🚀⛵🏠⏰💡',
]

export type VerificationCode = {
    /** Formatted as "XXX XXX" */
    text: string
    emoji: string[]
}

/** Parses a 6-character case-insensitive verification code (mapping O to 0), or returns null if invalid */
export function parseVerificationCode(input: string): VerificationCode | null {
    if (input.length !== CODE_LENGTH) {
        return null
    }

    // Read the code as a number in base 35
    // Only ASCII letters are uppercased, because toUpperCase maps some other letters to ASCII ones
    let canonical = ''
    let n = 0
    for (const c of input) {
        let upper = c >= 'a' && c <= 'z' ? String.fromCharCode(c.charCodeAt(0) - 32) : c
        if (upper === 'O') {
            upper = '0'
        }

        const digit = ALPHABET.indexOf(upper)
        if (digit < 0) {
            return null
        }

        canonical += upper

        // The largest code is 35^6 - 1, so this is exact
        n = n * ALPHABET.length + digit
    }

    // Take 6 bits for each emoji, starting from the lowest ones
    const emoji: string[] = []
    for (let i = 0; i < EMOJI_COUNT; i++) {
        emoji.push(EMOJIS[n % EMOJIS.length])
        n = Math.floor(n / EMOJIS.length)
    }

    return {
        text: `${canonical.slice(0, CODE_LENGTH / 2)} ${canonical.slice(CODE_LENGTH / 2)}`,
        emoji,
    }
}
