export type VerificationCodeFormat = 'emoji' | 'text'

const storageKey = 'revaulter-verification-code-format'

function loadFormat(): VerificationCodeFormat {
    // Default to 'emoji' when localStorage is unavailable or blocked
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
        // Storage unavailable or blocked
    }
}

const state = $state<{ format: VerificationCodeFormat }>({ format: loadFormat() })

/** Shared display format for request verification codes */
export const verificationCodeFormat = {
    get current(): VerificationCodeFormat {
        return state.format
    },

    toggle() {
        state.format = state.format === 'emoji' ? 'text' : 'emoji'
        saveFormat(state.format)
    },
}
