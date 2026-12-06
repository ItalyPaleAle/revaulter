<script lang="ts">
import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import LoadingSpinner from '$components/LoadingSpinner.svelte'

interface Props {
    clientVersion: string
    onReload: () => Promise<void>
    serverVersion: string
}

let { clientVersion, onReload, serverVersion }: Props = $props()

let reloading = $state(false)

function formatVersion(version: string): string {
    if (!version || version === 'canary' || version.startsWith('v')) {
        return version
    }
    return `v${version}`
}

async function reload(): Promise<void> {
    if (reloading) {
        return
    }

    reloading = true
    await onReload()
}
</script>

<main class="flex min-h-screen items-center justify-center px-6 py-12">
    <section
        class="w-full max-w-sm rounded-xl border border-neutral-200 bg-white p-6 text-center dark:border-neutral-800 dark:bg-neutral-900"
        aria-labelledby="update-title"
        aria-describedby="update-description"
    >
        <div class="mx-auto mb-4 inline-flex h-11 w-11 items-center justify-center rounded-[11px] bg-neutral-100 text-neutral-600 dark:bg-neutral-800 dark:text-neutral-300">
            <Icon icon="refresh-cw" title="" size="5" />
        </div>

        <h1 id="update-title" class="text-[17px] font-semibold tracking-tight text-neutral-950 dark:text-neutral-50">
            Update available
        </h1>
        <p id="update-description" class="mt-1.5 text-sm leading-5 text-neutral-500 dark:text-neutral-400">
            A newer version of Revaulter is running on the server. Reload to continue.
        </p>

        {#if clientVersion && serverVersion}
            <div class="mt-4">
                <div class="inline-flex items-center gap-1.5 rounded-md border border-neutral-200 bg-neutral-50 px-2.5 py-1 text-xs text-neutral-600 dark:border-neutral-800 dark:bg-neutral-800/60 dark:text-neutral-300">
                    <span class="mono">{formatVersion(clientVersion)}</span>
                    <span class="text-neutral-400 dark:text-neutral-500">→</span>
                    <span class="mono font-medium text-neutral-900 dark:text-neutral-50">{formatVersion(serverVersion)}</span>
                </div>
            </div>
        {/if}

        <div class="mt-6">
            <Button variant="primary" size="md" width="full" disabled={reloading} onclick={() => void reload()}>
                {#if reloading}
                    <LoadingSpinner size="0.9rem" />
                    Reloading…
                {:else}
                    <Icon icon="refresh-cw" title="" size="3.5" />
                    Reload Revaulter
                {/if}
            </Button>
        </div>
    </section>
</main>
