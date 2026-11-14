import { afterEach, describe, expect, it, vi } from 'vitest'

const storageKey = 'revaulter-verification-code-format'

/** Returns a minimal in-memory Storage */
function memoryStorage(initial: Record<string, string> = {}) {
    const items = new Map(Object.entries(initial))
    return {
        getItem: (key: string) => items.get(key) ?? null,
        setItem: (key: string, value: string) => {
            items.set(key, value)
        },
        items,
    }
}

/** Imports a fresh copy of the module, which reads the saved format when it's loaded */
async function loadModule() {
    vi.resetModules()
    const mod = await import('$lib/verification-code-format.svelte')
    return mod.verificationCodeFormat
}

describe('verificationCodeFormat', () => {
    afterEach(() => {
        vi.unstubAllGlobals()
    })

    it('shows emojis by default', async () => {
        vi.stubGlobal('localStorage', memoryStorage())
        const format = await loadModule()
        expect(format.current).toBe('emoji')
    })

    it('toggles between emojis and text, and saves the last choice', async () => {
        const storage = memoryStorage()
        vi.stubGlobal('localStorage', storage)
        const format = await loadModule()

        format.toggle()
        expect(format.current).toBe('text')
        expect(storage.items.get(storageKey)).toBe('text')

        format.toggle()
        expect(format.current).toBe('emoji')
        expect(storage.items.get(storageKey)).toBe('emoji')
    })

    it('restores the saved choice', async () => {
        vi.stubGlobal('localStorage', memoryStorage({ [storageKey]: 'text' }))
        const format = await loadModule()
        expect(format.current).toBe('text')
    })

    it('ignores unknown saved values', async () => {
        vi.stubGlobal('localStorage', memoryStorage({ [storageKey]: 'other' }))
        const format = await loadModule()
        expect(format.current).toBe('emoji')
    })

    it('works without storage, without persisting the choice', async () => {
        vi.stubGlobal('localStorage', undefined)
        const format = await loadModule()
        expect(format.current).toBe('emoji')
        format.toggle()
        expect(format.current).toBe('text')
    })

    it('works when storage throws', async () => {
        vi.stubGlobal('localStorage', {
            getItem: () => {
                throw new Error('blocked')
            },
            setItem: () => {
                throw new Error('blocked')
            },
        })
        const format = await loadModule()
        expect(format.current).toBe('emoji')
        format.toggle()
        expect(format.current).toBe('text')
    })
})
