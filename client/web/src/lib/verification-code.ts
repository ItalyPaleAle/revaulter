/** Characters of a verification code: digits and uppercase letters, except O, which looks like 0 */
const ALPHABET = '0123456789ABCDEFGHIJKLMNPQRSTUVWXYZ'

/** Number of characters in a verification code */
const CODE_LENGTH = 6

/** Number of emojis a verification code is displayed with */
const EMOJI_COUNT = 3

/**
 * Emojis a verification code is displayed with.
 * Each emoji stands for 6 bits of the code, so there are exactly 64.
 * Every emoji is a single code point, so spreading a string splits it into its emojis.
 * Go has the same list, in internal/protocolv2/verification-code.go.
 */
const EMOJIS = [
    ...'🐶🐱🐰🦊🐻🐼🐨🦁🐮🐷🐸🐵🐧🐢🐙🦋',
    ...'🍎🍋🍌🍉🍇🍓🍒🍍🥕🌽🍄🍕🍔🍩🧀🥐',
    ...'🌵🌲🌻🌹🍀🍁🌙⭐🌈🔥💧⚡🌍⛄🌊🌋',
    ...'🎈🎁🔑🔔🎸🥁📚🔨⚓🚗🚲🚀⛵🏠⏰💡',
]

/** A verification code, ready to be displayed */
export type VerificationCode = {
    /** Code as text, in two groups of 3 characters */
    text: string
    /** Code as 3 emojis */
    emoji: string[]
}

/**
 * Parses the verification code of a request.
 * Codes are case-insensitive, and the letter O is read as 0, which is the character it gets confused with.
 * Returns null if the code isn't valid.
 */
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
