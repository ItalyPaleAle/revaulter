import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { Request } from '$lib/request'
import { getAvailableUpdate, getLatestRelease, UpdateCheck } from '$lib/update-check.svelte'

vi.mock('$lib/request', () => ({
    Request: vi.fn(),
}))

const requestMock = vi.mocked(Request)

beforeEach(() => {
    requestMock.mockReset()
})

afterEach(() => {
    vi.useRealTimers()
})

describe('getAvailableUpdate', () => {
    it('returns the newer version when an update is available', async () => {
        requestMock.mockResolvedValue({
            data: { product: 'revaulter', version: '3.0.0', latestVersion: 'v3.1.0', updateAvailable: true },
        })

        await expect(getAvailableUpdate()).resolves.toBe('v3.1.0')
        expect(requestMock).toHaveBeenCalledWith('/info')
    })

    it.each([
        ['the server is up to date', { latestVersion: 'v3.1.0', updateAvailable: false }],
        ['update checks are disabled', { updateAvailable: false }],
        ['the version is missing', { updateAvailable: true }],
        ['the version is empty', { latestVersion: '', updateAvailable: true }],
        ['updateAvailable is not a boolean', { latestVersion: 'v3.1.0', updateAvailable: 'true' }],
    ])('returns null when %s', async (_, data) => {
        requestMock.mockResolvedValue({ data })

        await expect(getAvailableUpdate()).resolves.toBeNull()
    })
})

describe('getLatestRelease', () => {
    it('returns the latest version and its release notes and URL', async () => {
        requestMock.mockResolvedValue({
            data: {
                latestVersion: 'v3.1.0',
                releaseNotes: '## Changes',
                releaseNotesUrl: 'https://releases.example.com/v3.1.0',
                updateAvailable: true,
            },
        })

        await expect(getLatestRelease()).resolves.toEqual({
            version: 'v3.1.0',
            releaseNotes: '## Changes',
            releaseNotesUrl: 'https://releases.example.com/v3.1.0',
        })
        expect(requestMock).toHaveBeenCalledWith('/v2/api/latest-version')
    })

    it.each([
        ['missing', {}],
        ['empty', { releaseNotes: '' }],
        ['not a string', { releaseNotes: ['## Changes'] }],
    ])('returns no release notes when they are %s', async (_, data) => {
        requestMock.mockResolvedValue({ data: { latestVersion: 'v3.1.0', updateAvailable: true, ...data } })

        await expect(getLatestRelease()).resolves.toEqual({
            version: 'v3.1.0',
            releaseNotes: null,
            releaseNotesUrl: null,
        })
    })

    it.each([{}, { releaseNotesUrl: '/releases/v3.1.0' }, { releaseNotesUrl: 'javascript:void(0)' }])(
        'keeps the release notes when there is no absolute HTTP(S) URL (%j)',
        async (data) => {
            requestMock.mockResolvedValue({ data: { latestVersion: 'v3.1.0', releaseNotes: '## Changes', ...data } })

            await expect(getLatestRelease()).resolves.toEqual({
                version: 'v3.1.0',
                releaseNotes: '## Changes',
                releaseNotesUrl: null,
            })
        }
    )

    it.each([
        ['update checks are disabled', { updateAvailable: false }],
        ['the version is empty', { latestVersion: '', releaseNotes: '## Changes', updateAvailable: false }],
    ])('returns null when %s', async (_, data) => {
        requestMock.mockResolvedValue({ data })

        await expect(getLatestRelease()).resolves.toBeNull()
    })
})

describe('UpdateCheck', () => {
    it('keeps what is shown when a refresh fails', async () => {
        const check = new UpdateCheck()

        requestMock.mockResolvedValue({ data: { latestVersion: 'v3.1.0', updateAvailable: true } })
        await check.refresh()
        expect(check.availableVersion).toBe('v3.1.0')

        requestMock.mockRejectedValue(new Error('network error'))
        await check.refresh()
        expect(check.availableVersion).toBe('v3.1.0')

        requestMock.mockResolvedValue({ data: { latestVersion: 'v3.1.0', updateAvailable: false } })
        await check.refresh()
        expect(check.availableVersion).toBeNull()
    })

    it('hides a dismissed version until an even newer one is found', async () => {
        const check = new UpdateCheck()

        requestMock.mockResolvedValue({ data: { latestVersion: 'v3.1.0', updateAvailable: true } })
        await check.refresh()
        expect(check.notifiedVersion).toBe('v3.1.0')

        check.dismiss()
        expect(check.notifiedVersion).toBeNull()
        expect(check.availableVersion).toBe('v3.1.0')

        // Refreshing doesn't bring back the dismissed version
        await check.refresh()
        expect(check.notifiedVersion).toBeNull()

        requestMock.mockResolvedValue({ data: { latestVersion: 'v3.2.0', updateAvailable: true } })
        await check.refresh()
        expect(check.notifiedVersion).toBe('v3.2.0')
    })

    it('refreshes periodically until stopped', async () => {
        vi.useFakeTimers()
        requestMock.mockResolvedValue({ data: { updateAvailable: false } })

        const check = new UpdateCheck()
        const stop = check.start()
        expect(requestMock).toHaveBeenCalledTimes(1)

        await vi.advanceTimersByTimeAsync(6 * 60 * 60 * 1000)
        expect(requestMock).toHaveBeenCalledTimes(2)

        stop()
        await vi.advanceTimersByTimeAsync(24 * 60 * 60 * 1000)
        expect(requestMock).toHaveBeenCalledTimes(2)
    })
})
