#!/usr/bin/env node

// Builds the JSON document published at /latest with the version, release URL, and optional Markdown notes
// Uses Git tags rather than GitHub releases because docs deploy on tag push before the release workflow finishes, and because a patch release on an older major branch would otherwise become GitHub's "latest" release
//
// Usage: node scripts/latest-version.ts [--github-env NAME] [owner/repo]
// Defaults to GITHUB_REPOSITORY and uses GITHUB_TOKEN or GH_TOKEN when set

import { randomBytes } from 'node:crypto'
import { appendFileSync } from 'node:fs'
import { parseArgs } from 'node:util'

const apiOrigin = 'https://api.github.com'

const tagsPerPage = 100
const maxPages = 100

const maxAttempts = 4
const requestTimeout = 30_000
const retryDelay = 1_000
const maxRetryDelay = 60_000

export type Version = {
    major: number
    minor: number
    patch: number
}

// Stable semver tags only (vMAJOR.MINOR.PATCH, no prerelease or build metadata)
const versionPattern = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/

/** Parses a stable "vMAJOR.MINOR.PATCH" tag, or returns null */
export function parseVersion(tag: string): Version | null {
    const match = versionPattern.exec(tag)
    if (!match) {
        return null
    }

    const version = { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) }
    if (
        !Number.isSafeInteger(version.major) ||
        !Number.isSafeInteger(version.minor) ||
        !Number.isSafeInteger(version.patch)
    ) {
        return null
    }
    return version
}

export function compareVersions(a: Version, b: Version): number {
    return a.major - b.major || a.minor - b.minor || a.patch - b.patch
}

/** Returns the highest stable version tag, or null if none match */
export function findLatestVersion(tags: Iterable<string>): string | null {
    let latest: { tag: string; version: Version } | null = null
    for (const tag of tags) {
        const version = parseVersion(tag)
        if (version && (!latest || compareVersions(version, latest.version) > 0)) {
            latest = { tag, version }
        }
    }

    return latest?.tag ?? null
}

/** Extracts the rel="next" URL from a GitHub Link header */
export function nextPageUrl(link: string | null): string | null {
    if (!link) {
        return null
    }

    for (const part of link.split(',')) {
        const match = /^\s*<([^>]+)>\s*;(.*)$/.exec(part)
        if (!match?.[1] || !/(^|;)\s*rel="?next"?\s*(;|$)/.test(match[2] ?? '')) {
            continue
        }

        // Reject cross-origin pagination URLs so we never send the token elsewhere
        const url = new URL(match[1])
        if (url.origin !== apiOrigin) {
            throw new Error(`The next page of tags is not on the GitHub API: ${url.href}`)
        }
        return url.href
    }

    return null
}

export type LatestDocument = {
    version: string
    releaseNotesUrl: string
    releaseNotes?: string
}

export type GitHubOptions = {
    repo: string
    token?: string
    fetch?: typeof fetch
    sleep?: (ms: number) => Promise<void>
}

function validateRepo(repo: string): void {
    // Disallow "." and ".." repo names so the value can't traverse URL paths
    if (!/^[A-Za-z0-9-]+\/(?!\.\.?$)[A-Za-z0-9_.-]+$/.test(repo)) {
        throw new Error(`Invalid repository: '${repo}', which must be in the "owner/repo" format`)
    }
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null
}

export async function listTags(opts: GitHubOptions): Promise<string[]> {
    validateRepo(opts.repo)

    const tags: string[] = []
    let url: string | null = `${apiOrigin}/repos/${opts.repo}/tags?per_page=${tagsPerPage}`
    for (let page = 1; url; page++) {
        if (page > maxPages) {
            throw new Error(`The repository has more than ${maxPages} pages of tags`)
        }

        const res = await getWithRetries(url, opts)
        const body: unknown = await res.json()
        if (!Array.isArray(body)) {
            throw new Error(`Unexpected response when listing tags from ${url}: it's not an array`)
        }
        for (const item of body) {
            const name: unknown = item?.name
            if (typeof name !== 'string') {
                throw new Error(`Unexpected response when listing tags from ${url}: a tag has no name`)
            }
            tags.push(name)
        }

        url = nextPageUrl(res.headers.get('link'))
    }

    return tags
}

/** Returns the annotated tag message (without any signature), or null for lightweight or empty tags */
export async function getReleaseNotes(opts: GitHubOptions & { tag: string }): Promise<string | null> {
    validateRepo(opts.repo)

    // Lightweight tags point directly to a commit rather than a tag object
    const refUrl = `${apiOrigin}/repos/${opts.repo}/git/ref/tags/${encodeURIComponent(opts.tag)}`
    const ref: unknown = await (await getWithRetries(refUrl, opts)).json()
    const object = isRecord(ref) ? ref.object : undefined
    if (!isRecord(object) || typeof object.type !== 'string' || typeof object.sha !== 'string') {
        throw new Error(`Unexpected response when getting the tag from ${refUrl}`)
    }
    if (object.type !== 'tag') {
        return null
    }

    const tagUrl = `${apiOrigin}/repos/${opts.repo}/git/tags/${encodeURIComponent(object.sha)}`
    const tag: unknown = await (await getWithRetries(tagUrl, opts)).json()
    if (!isRecord(tag) || typeof tag.message !== 'string') {
        throw new Error(`Unexpected response when getting the tag message from ${tagUrl}`)
    }

    // Strip trailing signature from signed tag messages
    let notes = tag.message.trimEnd()
    const signature = isRecord(tag.verification) ? tag.verification.signature : undefined
    if (typeof signature === 'string' && signature.trim() !== '' && notes.endsWith(signature.trimEnd())) {
        notes = notes.slice(0, -signature.trimEnd().length).trimEnd()
    }

    return notes === '' ? null : notes
}

type Attempt = { res: Response } | { failure: string; retry: boolean; retryAfter?: number }

async function getWithRetries(url: string, opts: GitHubOptions): Promise<Response> {
    const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)))

    for (let attempt = 1; ; attempt++) {
        const result = await attemptGet(url, opts)
        if ('res' in result) {
            return result.res
        }
        if (!result.retry) {
            throw new Error(`Request to ${url} failed: ${result.failure}`)
        }
        if (attempt >= maxAttempts) {
            throw new Error(`Request to ${url} failed after ${attempt} attempts: ${result.failure}`)
        }

        const delay = Math.min(result.retryAfter ?? retryDelay * 2 ** (attempt - 1), maxRetryDelay)
        console.error(`Request to ${url} failed, trying again in ${delay / 1000}s: ${result.failure}`)
        await sleep(delay)
    }
}

async function attemptGet(url: string, opts: GitHubOptions): Promise<Attempt> {
    const fetchFn = opts.fetch ?? fetch
    const headers: Record<string, string> = {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'revaulter-latest-version',
    }
    if (opts.token) {
        headers.Authorization = `Bearer ${opts.token}`
    }

    let res: Response
    try {
        res = await fetchFn(url, { headers, signal: AbortSignal.timeout(requestTimeout) })
    } catch (err) {
        return { failure: errorMessage(err), retry: true }
    }
    if (res.ok) {
        return { res }
    }

    const body = (await res.text()).slice(0, 500)
    const failure = `response has status code ${res.status}: ${body}`

    if (res.status >= 500) {
        return { failure, retry: true }
    }

    // Retry secondary rate limits that include Retry-After; primary rate limits omit it and take up to an hour to reset
    const retryAfter = Number(res.headers.get('retry-after'))
    if ((res.status === 403 || res.status === 429) && Number.isFinite(retryAfter) && retryAfter > 0) {
        return { failure, retry: true, retryAfter: retryAfter * 1000 }
    }
    return { failure, retry: false }
}

// Include err.cause since Node's fetch wraps the underlying network error in TypeError("fetch failed")
function errorMessage(err: unknown): string {
    if (!(err instanceof Error)) {
        return String(err)
    }
    if (err.cause === undefined) {
        return err.message
    }
    return `${err.message}: ${errorMessage(err.cause)}`
}

/** Formats a multiline GITHUB_ENV assignment using a random delimiter not present in value */
export function gitHubEnvEntry(name: string, value: string): string {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
        throw new Error(`Invalid environment variable name: '${name}'`)
    }

    let delimiter: string
    do {
        delimiter = `EOF_${randomBytes(16).toString('hex')}`
    } while (value.includes(delimiter))

    return `${name}<<${delimiter}\n${value}\n${delimiter}\n`
}

async function main(): Promise<void> {
    const { values, positionals } = parseArgs({
        allowPositionals: true,
        options: {
            'github-env': { type: 'string' },
        },
    })
    const envName = values['github-env']
    const envFile = process.env.GITHUB_ENV
    if (envName !== undefined && !envFile) {
        throw new Error('--github-env works only in GitHub Actions, where GITHUB_ENV is set')
    }

    const repo = positionals[0] || process.env.GITHUB_REPOSITORY
    if (!repo) {
        throw new Error('Pass the repository as "owner/repo", or set GITHUB_REPOSITORY')
    }
    const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || undefined

    const tags = await listTags({ repo, token })

    // Include the triggering tag directly in case the tags API lags behind the push
    if (process.env.GITHUB_REF_TYPE === 'tag' && process.env.GITHUB_REF_NAME) {
        tags.push(process.env.GITHUB_REF_NAME)
    }

    const latest = findLatestVersion(tags)
    if (!latest) {
        throw new Error(`None of the ${tags.length} tags in ${repo} is a released version`)
    }

    const doc: LatestDocument = {
        version: latest,
        releaseNotesUrl: `https://github.com/${repo}/releases/tag/${encodeURIComponent(latest)}`,
    }
    const releaseNotes = await getReleaseNotes({ repo, tag: latest, token })
    if (releaseNotes) {
        doc.releaseNotes = releaseNotes
    }

    // Keep stdout clean so callers can capture the JSON
    console.error(
        `The latest of ${tags.length} tags in ${repo} is ${latest}, ${releaseNotes ? 'with' : 'without'} release notes`
    )
    const json = JSON.stringify(doc)
    console.log(json)

    if (envName !== undefined && envFile) {
        appendFileSync(envFile, gitHubEnvEntry(envName, json))
        console.error(`Set ${envName} for the next steps`)
    }
}

if (import.meta.main) {
    try {
        await main()
    } catch (err) {
        console.error(errorMessage(err))
        process.exitCode = 1
    }
}
