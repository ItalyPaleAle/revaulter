<script lang="ts">
import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import ReleaseNotesModal from '$components/ReleaseNotesModal.svelte'

interface Props {
    currentVersion: string
    availableVersion: string
    onDismiss: () => void
}

let { currentVersion, availableVersion, onDismiss }: Props = $props()

let releaseNotesOpen = $state(false)
let releaseNotesButton: HTMLButtonElement | undefined = $state()

function closeReleaseNotes() {
    releaseNotesOpen = false
    releaseNotesButton?.focus()
}
</script>

<div
    class="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 rounded-lg border border-yellow-300 bg-yellow-50 py-1.5 pr-1.5 pl-3.5 text-sm text-yellow-900 dark:border-yellow-900/60 dark:bg-yellow-950/30 dark:text-yellow-100"
>
    <span role="status" class="inline-flex items-start gap-2.5 py-1">
        <!-- Aligned with the first line, in case the text wraps -->
        <span class="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-yellow-500" aria-hidden="true"></span>
        <span>
            Revaulter <span class="mono font-medium">{availableVersion}</span> is available. This server runs
            <span class="mono">{currentVersion}</span>.
        </span>
    </span>
    <span class="inline-flex items-center gap-1">
        <Button
            bind:ref={releaseNotesButton}
            variant="unstyled"
            size="none"
            class="rounded-md px-2 py-1 underline underline-offset-2 hover:text-yellow-950 dark:hover:text-yellow-50"
            onclick={() => {
                releaseNotesOpen = true
            }}
        >
            Release notes
        </Button>
        <Button
            variant="unstyled"
            size="none"
            class="h-7 w-7 rounded-md hover:bg-yellow-100 hover:text-yellow-950 dark:hover:bg-yellow-900/40 dark:hover:text-yellow-50"
            ariaLabel="Dismiss"
            onclick={onDismiss}
        >
            <Icon icon="x" title="" size="4" />
        </Button>
    </span>
</div>

{#if releaseNotesOpen}
    <ReleaseNotesModal {availableVersion} onClose={closeReleaseNotes} />
{/if}
