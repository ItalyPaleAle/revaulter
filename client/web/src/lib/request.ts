import { TimeoutError, timeoutPromise } from '$lib/utils'

const requestTimeout = 15000 // 15s

interface RequestOptions {
    method?: string
    headers?: Record<string, string>
    body?: BodyInit
    postData?: unknown
    // Request timeout in ms; 0 disables it, for long-polls
    timeout?: number
    // Aborts the request when the caller is no longer interested in it
    signal?: AbortSignal
}

/**
 * Error returned by Request in case of a non-2xx status code
 */
export class ResponseNotOkError extends Error {
    statusCode?: number
    retryAfterSeconds?: number
}

function parseRetryAfterSeconds(response: globalThis.Response): number | undefined {
    const value = response.headers.get('retry-after')?.trim()
    if (!value || !/^\d+$/.test(value)) {
        return undefined
    }
    return Number.parseInt(value, 10)
}

async function parseErrorMessage(response: globalThis.Response): Promise<string> {
    const contentType = response.headers.get('content-type') || ''

    if (contentType.match(/application\/json/i)) {
        try {
            const body = (await response.json()) as { error?: string }
            if (body?.error) {
                return body.error
            }
        } catch {
            // Fall back to text handling below
        }
    }

    const text = (await response.text()).trim()
    if (text !== '') {
        return text
    }

    switch (response.status) {
        case 429:
            return 'Too many requests, please retry shortly'
        default:
            return 'Invalid response status code'
    }
}

/**
 * Response object
 */
export type Response<T> = {
    data: T
}

/**
 * Performs API requests.
 */
export async function Request<T>(url: string, options: RequestOptions = {}): Promise<Response<T>> {
    // Set the options
    const reqOptions: RequestInit = {
        method: 'GET',
        cache: 'no-store',
        credentials: 'same-origin',
    }
    const headers = new Headers()

    // HTTP method
    if (options.method) {
        reqOptions.method = options.method
    }

    // Headers
    if (options.headers && typeof options.headers == 'object') {
        for (const key in options.headers) {
            if (Object.hasOwn(options.headers, key)) {
                headers.set(key, options.headers[key])
            }
        }
        reqOptions.headers = headers
    }

    // Request body
    // Disallow for GET and HEAD requests
    if (options.body && reqOptions.method != 'GET' && reqOptions.method != 'HEAD') {
        reqOptions.body = options.body
    }

    // POST data, if any
    if (options.postData) {
        // Ensure method is POST
        reqOptions.method = 'POST'
        reqOptions.body = JSON.stringify(options.postData)
        headers.set('Content-Type', 'application/json')
    }
    reqOptions.headers = headers

    // Timeout
    const controller = new AbortController()
    let timeout: number | null = null
    if (options.timeout === undefined || options.timeout === null || options.timeout > 0) {
        timeout = options.timeout || requestTimeout
        reqOptions.signal = controller.signal
    }

    // Abort the request together with the caller's signal
    const abortFromCaller = () => {
        controller.abort(options.signal?.reason)
    }
    if (options.signal) {
        if (options.signal.aborted) {
            controller.abort(options.signal.reason)
        } else {
            options.signal.addEventListener('abort', abortFromCaller, { once: true })
        }
        reqOptions.signal = controller.signal
    }

    // Make the request
    try {
        let p = fetch(url, reqOptions)
        if (timeout !== null) {
            p = timeoutPromise(p, timeout)
        }
        const response = await p

        // Check if we have a response with status code 200-299
        // Otherwise, this method throws
        await ThrowResponseNotOk(response)

        // We're expecting a JSON document on success
        const ct = response.headers.get('content-type')
        if (!ct?.match(/application\/json/i)) {
            throw Error('Response was not JSON')
        }

        // Get the JSON data from the response
        const body = (await response.json()) as T

        // Response
        return {
            data: body,
        }
    } catch (err) {
        if (err instanceof TimeoutError) {
            controller.abort()
            throw Error('Request has timed out')
        }
        throw err
    } finally {
        options.signal?.removeEventListener('abort', abortFromCaller)
    }
}

/**
 * Throws an error when the response is not OK
 * @param response Response object
 */
export async function ThrowResponseNotOk(response: globalThis.Response) {
    if (!response.ok) {
        const e = new ResponseNotOkError('Invalid response status code')
        e.statusCode = response.status
        e.retryAfterSeconds = parseRetryAfterSeconds(response)
        e.message = await parseErrorMessage(response)
        throw e
    }
}
