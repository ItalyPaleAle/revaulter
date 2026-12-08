import { Request } from '$lib/request'

// Poll interval for long-lived tabs (the server itself checks once a day)
const refreshInterval = 6 * 60 * 60 * 1000

type ServerInfo = {
    latestVersion?: unknown
    updateAvailable?: unknown
}

/** Returns the available update version from GET /info, or null if up to date or disabled */
export async function getAvailableUpdate(): Promise<string | null> {
    const response = await Request<ServerInfo>('/info')
    const { latestVersion, updateAvailable } = response.data ?? {}
    if (updateAvailable !== true || typeof latestVersion !== 'string' || latestVersion === '') {
        return null
    }

    return latestVersion
}

type LatestVersionResponse = {
    latestVersion?: unknown
    releaseNotes?: unknown
    releaseNotesUrl?: unknown
}

export type LatestRelease = {
    version: string
    releaseNotes: string | null
    releaseNotesUrl: string | null
}

function parseReleaseNotesUrl(value: unknown): string | null {
    if (typeof value !== 'string') {
        return null
    }

    try {
        const url = new URL(value)
        return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null
    } catch {
        return null
    }
}

/** Fetches the latest release, or null if unavailable */
export async function getLatestRelease(): Promise<LatestRelease | null> {
    const response = await Request<LatestVersionResponse>('/v2/api/latest-version')
    const { latestVersion, releaseNotes, releaseNotesUrl } = response.data ?? {}
    if (typeof latestVersion !== 'string' || latestVersion === '') {
        return null
    }

    return {
        version: latestVersion,
        releaseNotes: typeof releaseNotes === 'string' && releaseNotes !== '' ? releaseNotes : null,
        releaseNotesUrl: parseReleaseNotesUrl(releaseNotesUrl),
    }
}

/** Reactive update-check state shared between the header and Settings */
export class UpdateCheck {
    availableVersion = $state<string | null>(null)

    // Dismissing isn't saved, so the notice comes back when the page is reloaded, or when an even newer version is found
    dismissedVersion = $state<string | null>(null)

    /** Newer version to tell the user about, or null when there's none or its notice was dismissed */
    get notifiedVersion(): string | null {
        return this.availableVersion !== this.dismissedVersion ? this.availableVersion : null
    }

    /** Hides the notice about the newer version that is available */
    dismiss(): void {
        this.dismissedVersion = this.availableVersion
    }

    async refresh(): Promise<void> {
        try {
            this.availableVersion = await getAvailableUpdate()
        } catch {
            // Ignore transient errors and keep the last known state
        }
    }

    start(): () => void {
        void this.refresh()
        const interval = setInterval(() => {
            void this.refresh()
        }, refreshInterval)

        return () => {
            clearInterval(interval)
        }
    }
}
