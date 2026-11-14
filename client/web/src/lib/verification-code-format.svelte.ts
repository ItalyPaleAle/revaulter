/** How verification codes are displayed */
export type VerificationCodeFormat = 'emoji' | 'text'

/** Key in localStorage where the last format the user picked is saved */
const storageKey = 'revaulter-verification-code-format'

function loadFormat(): VerificationCodeFormat {
    // Storage can be missing, or throw when the browser blocks it, in which case the format isn't persisted
    try {
        return globalThis.localStorage?.getItem(storageKey) === 'text' ? 'text' : 'emoji'
    } catch {
        return 'emoji'
    }
}

function saveFormat(format: VerificationCodeFormat) {
    try {
        globalThis.localStorage?.setItem(storageKey, format)
    } catch {
        // Ignore the error: the format just isn't persisted
    }
}

const state = $state<{ format: VerificationCodeFormat }>({ format: loadFormat() })

/** Format verification codes are displayed in, which is shared by every request */
export const verificationCodeFormat = {
    get current(): VerificationCodeFormat {
        return state.format
    },

    /** Switches between emojis and text, and saves the choice */
    toggle() {
        state.format = state.format === 'emoji' ? 'text' : 'emoji'
        saveFormat(state.format)
    },
}
