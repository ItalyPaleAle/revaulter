const storageKey = 'revaulter-pending-signup'

// Remembers the public key hash of a passkey registered for a signup that isn't finalized yet, so the signup can be resumed after a reload
// The hash isn't a secret, but it must be the one computed by this browser when the passkey was created
export function savePendingSignup(credentialId: string, publicKeyHash: string): void {
    try {
        localStorage.setItem(storageKey, JSON.stringify({ credentialId, publicKeyHash }))
    } catch {
        // Without storage, the sign-in that follows reports that the signup can't be finished
    }
}

// Returns the public key hash saved for the passkey, or null if there's none
export function loadPendingSignup(credentialId: string): string | null {
    try {
        const saved = JSON.parse(localStorage.getItem(storageKey) ?? 'null')
        if (saved?.credentialId === credentialId && typeof saved.publicKeyHash === 'string') {
            return saved.publicKeyHash || null
        }
    } catch {
        // Treat unavailable storage and invalid data as if nothing was saved
    }
    return null
}

export function clearPendingSignup(): void {
    try {
        localStorage.removeItem(storageKey)
    } catch {
        // Nothing to clear if storage is unavailable
    }
}
