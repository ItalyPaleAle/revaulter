import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { ResponseNotOkError } from '$lib/request'
import { RequestQueue } from '$lib/request-queue'

function tooManyRequests(retryAfterSeconds?: number) {
    const err = new ResponseNotOkError('Too many requests, please retry later')
    err.statusCode = 429
    err.retryAfterSeconds = retryAfterSeconds
    return err
}

function newQueue(concurrency = 2) {
    return new RequestQueue({ concurrency, retryBudgetMs: 10_000, defaultRetryAfterMs: 500 })
}

describe('RequestQueue', () => {
    beforeEach(() => {
        vi.useFakeTimers()
    })

    afterEach(() => {
        vi.useRealTimers()
    })

    it('runs at most the configured number of calls at a time', async () => {
        const queue = newQueue(2)
        let active = 0
        let maxActive = 0
        const results = Promise.all(
            Array.from({ length: 6 }, (_, i) =>
                queue.run(async () => {
                    active++
                    maxActive = Math.max(maxActive, active)
                    await new Promise((resolve) => setTimeout(resolve, 100))
                    active--
                    return i
                })
            )
        )

        await vi.runAllTimersAsync()
        await expect(results).resolves.toEqual([0, 1, 2, 3, 4, 5])
        expect(maxActive).toBe(2)
    })

    it('pauses every call for the Retry-After time after a 429', async () => {
        const queue = newQueue(2)
        const start = Date.now()
        const calls: { name: string; at: number }[] = []
        let limited = true

        const first = queue.run(async () => {
            calls.push({ name: 'first', at: Date.now() - start })
            if (limited) {
                limited = false
                throw tooManyRequests(3)
            }
            return 'first'
        })
        // Give the first call time to fail, so the second one starts while the queue is paused
        await vi.advanceTimersByTimeAsync(10)
        const second = queue.run(async () => {
            calls.push({ name: 'second', at: Date.now() - start })
            return 'second'
        })

        await vi.runAllTimersAsync()
        await expect(first).resolves.toBe('first')
        await expect(second).resolves.toBe('second')
        expect(calls).toEqual([
            { name: 'first', at: 0 },
            { name: 'first', at: 3000 },
            { name: 'second', at: 3000 },
        ])
    })

    it('waits the default time when a 429 has no Retry-After header', async () => {
        const queue = newQueue()
        const start = Date.now()
        const attempts: number[] = []
        const res = queue.run(async () => {
            attempts.push(Date.now() - start)
            if (attempts.length < 3) {
                throw tooManyRequests()
            }
            return 'ok'
        })

        await vi.runAllTimersAsync()
        await expect(res).resolves.toBe('ok')
        expect(attempts).toEqual([0, 500, 1000])
    })

    it('fails with the last 429 once the retry budget would run out', async () => {
        const queue = newQueue()
        let attempts = 0
        const res = queue.run(async () => {
            attempts++
            throw tooManyRequests(4)
        })
        const assertion = expect(res).rejects.toMatchObject({ statusCode: 429 })

        await vi.runAllTimersAsync()
        await assertion
        // Retries at 4s and 8s fit in the 10s budget; one at 12s doesn't
        expect(attempts).toBe(3)
    })

    it("doesn't retry other errors, and frees the slot for the next call", async () => {
        const queue = newQueue(1)
        let attempts = 0
        const failing = queue.run(async () => {
            attempts++
            const err = new ResponseNotOkError('Request not found')
            err.statusCode = 404
            throw err
        })
        const next = queue.run(async () => 'next')

        await expect(failing).rejects.toMatchObject({ statusCode: 404 })
        await expect(next).resolves.toBe('next')
        expect(attempts).toBe(1)
    })
})
