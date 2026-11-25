import { ResponseNotOkError } from '$lib/request'
import { waitPromise } from '$lib/utils'

export interface RequestQueueOptions {
    // Maximum number of calls running at the same time
    concurrency: number
    // How long a call keeps retrying after 429 responses before it fails with the last one, in ms
    // It starts counting when the call leaves the queue
    retryBudgetMs: number
    // Wait after a 429 response that has no usable Retry-After header, in ms
    defaultRetryAfterMs: number
}

/**
 * Runs API calls a few at a time, retrying calls that get a 429 Too Many Requests response
 * The server limits requests per user, so a 429 pauses every call in the queue until the time in its Retry-After header has passed
 * A call that gets a 429 keeps its place and retries first once the pause ends
 */
export class RequestQueue {
    private readonly opts: RequestQueueOptions
    private active = 0
    private readonly waiting: (() => void)[] = []
    private pausedUntil = 0

    constructor(opts: RequestQueueOptions) {
        this.opts = opts
    }

    async run<T>(call: () => Promise<T>): Promise<T> {
        await this.acquire()
        try {
            const deadline = Date.now() + this.opts.retryBudgetMs
            for (;;) {
                await this.waitWhilePaused()
                try {
                    return await call()
                } catch (err) {
                    const delay = this.retryDelay(err)
                    if (delay === null || Date.now() + delay > deadline) {
                        throw err
                    }
                    this.pausedUntil = Math.max(this.pausedUntil, Date.now() + delay)
                }
            }
        } finally {
            this.release()
        }
    }

    // Returns how long to wait before retrying after err, or null if err isn't a 429 response
    private retryDelay(err: unknown): number | null {
        if (!(err instanceof ResponseNotOkError) || err.statusCode !== 429) {
            return null
        }
        if (err.retryAfterSeconds === undefined) {
            return this.opts.defaultRetryAfterMs
        }
        return err.retryAfterSeconds * 1000
    }

    private acquire(): Promise<void> {
        if (this.active < this.opts.concurrency) {
            this.active++
            return Promise.resolve()
        }
        return new Promise((resolve) => {
            this.waiting.push(resolve)
        })
    }

    private release() {
        const next = this.waiting.shift()
        if (next) {
            // The slot passes to the next call, so the count of active calls doesn't change
            next()
            return
        }
        this.active--
    }

    private async waitWhilePaused() {
        // Check again after waking up, because another call may have extended the pause
        let delay = this.pausedUntil - Date.now()
        while (delay > 0) {
            await waitPromise(delay)
            delay = this.pausedUntil - Date.now()
        }
    }
}
