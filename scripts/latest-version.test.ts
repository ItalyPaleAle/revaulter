// Run with: node --test scripts/*.test.ts

import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
    compareVersions,
    findLatestVersion,
    getReleaseNotes,
    gitHubEnvEntry,
    listTags,
    nextPageUrl,
    parseVersion,
} from './latest-version.ts'

describe('parseVersion', () => {
    it('parses released versions', () => {
        assert.deepEqual(parseVersion('v3.0.0'), { major: 3, minor: 0, patch: 0 })
        assert.deepEqual(parseVersion('v2.10.13'), { major: 2, minor: 10, patch: 13 })
    })

    for (const tag of [
        // Prereleases and builds
        'v3.1.0-beta.1',
        'v3.1.0-rc.1',
        'v3.0.0+build.5',
        // Not complete versions
        'v3',
        'v3.1',
        'v3.1.0.1',
        // Missing "v" prefix or surrounding text
        '3.0.0',
        'V3.0.0',
        'version-3.0.0',
        'v3.0.0 ',
        'v3.0.0\n',
        // Leading zeros
        'v03.0.0',
        'v3.01.0',
        // Not safe integers
        'v99999999999999999999.0.0',
        '',
    ]) {
        it(`returns null for '${tag}'`, () => {
            assert.equal(parseVersion(tag), null)
        })
    }
})

describe('compareVersions', () => {
    it('compares major, then minor, then patch numerically', () => {
        const v = (major: number, minor: number, patch: number) => ({ major, minor, patch })
        assert.ok(compareVersions(v(3, 0, 0), v(2, 99, 99)) > 0)
        assert.ok(compareVersions(v(3, 10, 0), v(3, 9, 0)) > 0)
        assert.ok(compareVersions(v(3, 0, 10), v(3, 0, 9)) > 0)
        assert.ok(compareVersions(v(2, 9, 0), v(3, 0, 0)) < 0)
        assert.equal(compareVersions(v(3, 0, 0), v(3, 0, 0)), 0)
    })
})

describe('findLatestVersion', () => {
    it('returns the highest released version', () => {
        assert.equal(findLatestVersion(['v2.9.0', 'v3.0.0', 'v2.10.0', 'v3.0.1', 'v1.0.0']), 'v3.0.1')
    })

    it('compares numbers, not text', () => {
        assert.equal(findLatestVersion(['v3.9.0', 'v3.10.0', 'v3.2.0']), 'v3.10.0')
    })

    it('skips prereleases and tags that are not versions', () => {
        assert.equal(findLatestVersion(['v3.0.0', 'v3.1.0-beta.1', 'v4.0.0-rc.1', 'latest', 'v9']), 'v3.0.0')
    })

    it('counts a backport released after a newer version as older', () => {
        assert.equal(findLatestVersion(['v3.0.0', 'v2.9.1']), 'v3.0.0')
    })

    it('returns null when no tag is a released version', () => {
        assert.equal(findLatestVersion([]), null)
        assert.equal(findLatestVersion(['v3.1.0-beta.1', 'nightly']), null)
    })
})

describe('nextPageUrl', () => {
    it('returns the next page', () => {
        const link =
            '<https://api.github.com/repositories/1/tags?per_page=100&page=2>; rel="next", <https://api.github.com/repositories/1/tags?per_page=100&page=5>; rel="last"'
        assert.equal(nextPageUrl(link), 'https://api.github.com/repositories/1/tags?per_page=100&page=2')
    })

    it('returns null on the last page', () => {
        const link =
            '<https://api.github.com/repositories/1/tags?per_page=100&page=1>; rel="first", <https://api.github.com/repositories/1/tags?per_page=100&page=4>; rel="prev"'
        assert.equal(nextPageUrl(link), null)
        assert.equal(nextPageUrl(null), null)
        assert.equal(nextPageUrl(''), null)
    })

    it('refuses a next page outside the GitHub API', () => {
        assert.throws(() => nextPageUrl('<https://example.com/tags?page=2>; rel="next"'), /not on the GitHub API/)
    })
})

function fakeGitHub(responses: Array<Response | Error>) {
    const requests: Array<{ url: string; headers: Record<string, string> }> = []
    const fetchFn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
        requests.push({ url: String(input), headers: (init?.headers ?? {}) as Record<string, string> })
        const next = responses.shift()
        if (!next) {
            throw new Error('Unexpected request')
        }
        if (next instanceof Error) {
            throw next
        }
        return next
    }

    const sleeps: number[] = []
    const sleep = async (ms: number) => {
        sleeps.push(ms)
    }

    return { fetch: fetchFn as typeof fetch, sleep, requests, sleeps }
}

function tagsPage(names: string[], next?: string): Response {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' }
    if (next) {
        headers.Link = `<${next}>; rel="next"`
    }
    return new Response(JSON.stringify(names.map((name) => ({ name }))), { status: 200, headers })
}

describe('listTags', () => {
    it('lists the tags on every page', async () => {
        const page2 = 'https://api.github.com/repositories/1/tags?per_page=100&page=2'
        const gh = fakeGitHub([tagsPage(['v3.0.0', 'v2.9.0'], page2), tagsPage(['v1.0.0'])])

        const tags = await listTags({ repo: 'ItalyPaleAle/revaulter', token: 'test-token', ...gh })
        assert.deepEqual(tags, ['v3.0.0', 'v2.9.0', 'v1.0.0'])

        assert.deepEqual(
            gh.requests.map((r) => r.url),
            ['https://api.github.com/repos/ItalyPaleAle/revaulter/tags?per_page=100', page2]
        )
        for (const req of gh.requests) {
            assert.equal(req.headers.Authorization, 'Bearer test-token')
        }
    })

    it('sends no token when there is none', async () => {
        const gh = fakeGitHub([tagsPage(['v3.0.0'])])

        await listTags({ repo: 'ItalyPaleAle/revaulter', ...gh })
        assert.equal(gh.requests[0]?.headers.Authorization, undefined)
    })

    it('tries again after server errors and network errors', async () => {
        const gh = fakeGitHub([
            new Response('unavailable', { status: 503 }),
            new TypeError('fetch failed', { cause: new Error('getaddrinfo ENOTFOUND api.github.com') }),
            tagsPage(['v3.0.0']),
        ])

        const tags = await listTags({ repo: 'ItalyPaleAle/revaulter', ...gh })
        assert.deepEqual(tags, ['v3.0.0'])
        assert.deepEqual(gh.sleeps, [1000, 2000])
    })

    it('waits as long as a secondary rate limit asks', async () => {
        const gh = fakeGitHub([
            new Response('slow down', { status: 403, headers: { 'Retry-After': '7' } }),
            tagsPage(['v3.0.0']),
        ])

        const tags = await listTags({ repo: 'ItalyPaleAle/revaulter', ...gh })
        assert.deepEqual(tags, ['v3.0.0'])
        assert.deepEqual(gh.sleeps, [7000])
    })

    it('gives up after 4 attempts', async () => {
        const gh = fakeGitHub([
            new Response('error', { status: 500 }),
            new Response('error', { status: 502 }),
            new Response('error', { status: 503 }),
            new Response('error', { status: 504 }),
        ])

        await assert.rejects(listTags({ repo: 'ItalyPaleAle/revaulter', ...gh }), /failed after 4 attempts/)
        assert.equal(gh.requests.length, 4)
    })

    it('fails right away on errors that would happen again', async () => {
        for (const res of [
            new Response('not found', { status: 404 }),
            new Response('bad credentials', { status: 401 }),
            // Primary rate limit (no Retry-After)
            new Response('rate limit exceeded', { status: 403, headers: { 'X-RateLimit-Remaining': '0' } }),
        ]) {
            const gh = fakeGitHub([res])

            await assert.rejects(listTags({ repo: 'ItalyPaleAle/revaulter', ...gh }), /status code/)
            assert.equal(gh.requests.length, 1)
            assert.deepEqual(gh.sleeps, [])
        }
    })

    it('fails when the response is not a list of tags', async () => {
        for (const body of ['{"message": "oops"}', '[{"commit": {}}]']) {
            const gh = fakeGitHub([new Response(body, { status: 200 })])

            await assert.rejects(listTags({ repo: 'ItalyPaleAle/revaulter', ...gh }), /Unexpected response/)
        }
    })

    it('refuses repositories that are not "owner/repo"', async () => {
        for (const repo of [
            '',
            'revaulter',
            'ItalyPaleAle/revaulter/tags',
            '../revaulter',
            'ItalyPaleAle/..',
            'ItalyPaleAle/revaulter?x=1',
        ]) {
            const gh = fakeGitHub([])

            await assert.rejects(listTags({ repo, ...gh }), /Invalid repository/)
            assert.equal(gh.requests.length, 0)
        }
    })
})

function jsonResponse(body: unknown): Response {
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
}

describe('getReleaseNotes', () => {
    const repo = 'ItalyPaleAle/revaulter'
    const signature = '-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n'

    it('returns the message of a signed tag without the signature', async () => {
        const gh = fakeGitHub([
            jsonResponse({ object: { type: 'tag', sha: 'abc123' } }),
            jsonResponse({ message: `## Changes\n\n- One\n- Two\n${signature}`, verification: { signature } }),
        ])

        const notes = await getReleaseNotes({ repo, tag: 'v3.0.0', ...gh })
        assert.equal(notes, '## Changes\n\n- One\n- Two')
        assert.deepEqual(
            gh.requests.map((r) => r.url),
            [
                'https://api.github.com/repos/ItalyPaleAle/revaulter/git/ref/tags/v3.0.0',
                'https://api.github.com/repos/ItalyPaleAle/revaulter/git/tags/abc123',
            ]
        )
    })

    it('returns the message of an unsigned tag', async () => {
        const gh = fakeGitHub([
            jsonResponse({ object: { type: 'tag', sha: 'abc123' } }),
            jsonResponse({ message: 'Fixes a bug\n', verification: { signature: null } }),
        ])

        assert.equal(await getReleaseNotes({ repo, tag: 'v3.0.1', ...gh }), 'Fixes a bug')
    })

    it('returns null for a lightweight tag', async () => {
        const gh = fakeGitHub([jsonResponse({ object: { type: 'commit', sha: 'abc123' } })])

        assert.equal(await getReleaseNotes({ repo, tag: 'v3.0.1', ...gh }), null)
        assert.equal(gh.requests.length, 1)
    })

    it('returns null for a tag with only a signature', async () => {
        const gh = fakeGitHub([
            jsonResponse({ object: { type: 'tag', sha: 'abc123' } }),
            jsonResponse({ message: `\n${signature}`, verification: { signature } }),
        ])

        assert.equal(await getReleaseNotes({ repo, tag: 'v3.0.1', ...gh }), null)
    })

    it('fails when a response is unexpected', async () => {
        for (const responses of [
            [jsonResponse({ message: 'Not Found' })],
            [jsonResponse({ object: { type: 'tag', sha: 'abc123' } }), jsonResponse({ tag: 'v3.0.0' })],
        ]) {
            const gh = fakeGitHub(responses)

            await assert.rejects(getReleaseNotes({ repo, tag: 'v3.0.0', ...gh }), /Unexpected response/)
        }
    })
})

describe('gitHubEnvEntry', () => {
    it('sets a value with newlines using a delimiter', () => {
        const value = 'line one\nline two\nEOF\n'
        const entry = gitHubEnvEntry('LATEST_DOCUMENT', value)

        const match = /^LATEST_DOCUMENT<<(EOF_[0-9a-f]{32})\n([\s\S]*)\n\1\n$/.exec(entry)
        assert.ok(match, entry)
        assert.equal(match[2], value)
    })

    it('uses a different delimiter each time', () => {
        const delimiter = (entry: string) => entry.slice(0, entry.indexOf('\n'))
        assert.notEqual(delimiter(gitHubEnvEntry('NAME', 'value')), delimiter(gitHubEnvEntry('NAME', 'value')))
    })

    it('refuses invalid names', () => {
        for (const name of ['', 'LATEST-DOCUMENT', '1LATEST', 'NAME<<EOF', 'NAME\nOTHER']) {
            assert.throws(() => gitHubEnvEntry(name, 'value'), /Invalid environment variable name/)
        }
    })
})
