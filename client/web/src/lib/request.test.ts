import { describe, expect, it } from 'vitest'

import { ResponseNotOkError, ThrowResponseNotOk } from '$lib/request'

async function errorFor(headers: Record<string, string>) {
    const res = new Response(JSON.stringify({ error: 'Too many requests, please retry later' }), {
        status: 429,
        headers: { 'Content-Type': 'application/json', ...headers },
    })
    try {
        await ThrowResponseNotOk(res)
    } catch (err) {
        expect(err).toBeInstanceOf(ResponseNotOkError)
        return err as ResponseNotOkError
    }
    throw new Error('ThrowResponseNotOk did not throw')
}

describe('ThrowResponseNotOk', () => {
    it('reads Retry-After in seconds', async () => {
        const err = await errorFor({ 'Retry-After': '7' })
        expect(err.statusCode).toBe(429)
        expect(err.message).toBe('Too many requests, please retry later')
        expect(err.retryAfterSeconds).toBe(7)
    })

    it('leaves out a missing Retry-After or one that is not in seconds', async () => {
        expect((await errorFor({})).retryAfterSeconds).toBeUndefined()
        expect((await errorFor({ 'Retry-After': 'Wed, 25 Nov 2026 08:00:00 GMT' })).retryAfterSeconds).toBeUndefined()
        expect((await errorFor({ 'Retry-After': '-1' })).retryAfterSeconds).toBeUndefined()
    })
})
