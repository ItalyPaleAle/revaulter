import { Request } from '$lib/request'

// Poll interval for long-lived tabs (the server itself checks once a day)
const refreshInterval = 6 * 60 * 60 * 1000

type ServerInfo = {
    latestVersion?: unknown
    updateAvailable?: unknown
}

export function releaseNotesUrl(version: string): string {
    return `https://github.com/ItalyPaleAle/revaulter/releases/tag/${encodeURIComponent(version)}`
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
}

export type LatestRelease = {
    version: string
    releaseNotes: string | null
}

/** Fetches the latest release and Markdown release notes, or null if unavailable */
export async function getLatestRelease(): Promise<LatestRelease | null> {
    const response = await Request<LatestVersionResponse>('/v2/api/latest-version')
    const { latestVersion, releaseNotes } = response.data ?? {}
    if (typeof latestVersion !== 'string' || latestVersion === '') {
        return null
    }

    return {
        version: latestVersion,
        releaseNotes: typeof releaseNotes === 'string' && releaseNotes !== '' ? releaseNotes : null,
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
