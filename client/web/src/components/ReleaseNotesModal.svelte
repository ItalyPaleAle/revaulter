<script lang="ts">
import { onMount } from 'svelte'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import LoadingSpinner from '$components/LoadingSpinner.svelte'
import { renderReleaseNotes } from '$lib/release-notes'
import { getLatestRelease, type LatestRelease } from '$lib/update-check.svelte'

interface Props {
    /** Newer version that is available, such as "v3.1.0" */
    availableVersion: string
    onClose: () => void
}

let { availableVersion, onClose }: Props = $props()

const titleId = $props.id()

let dialogElement: HTMLDivElement | undefined = $state()
let status = $state<'loading' | 'loaded' | 'failed'>('loading')
let release = $state<LatestRelease | null>(null)

// The server may have found an even newer version since the notice was shown, and the notes are for that one
const notesVersion = $derived(release?.version ?? availableVersion)
const notesHtml = $derived(release?.releaseNotes ? renderReleaseNotes(release.releaseNotes) : null)

onMount(() => {
    dialogElement?.focus()
    void loadReleaseNotes()
})

async function loadReleaseNotes() {
    try {
        release = await getLatestRelease()
        status = 'loaded'
    } catch {
        status = 'failed'
    }
}

function handleWindowKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
        onClose()
    }
}
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<!-- svelte-ignore a11y_click_events_have_key_events -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="fixed inset-0 z-40 bg-neutral-950/50 backdrop-blur-sm" onclick={onClose}></div>
<section class="pointer-events-none fixed inset-0 z-50 flex items-center justify-center py-6">
    <div
        bind:this={dialogElement}
        class="pointer-events-auto flex max-h-full w-[92vw] max-w-2xl flex-col overflow-hidden rounded-2xl border border-neutral-200 bg-white shadow-2xl outline-none dark:border-neutral-800 dark:bg-neutral-900"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabindex="-1"
    >
        <div class="flex items-center justify-between gap-3 border-b border-neutral-200 px-5 py-4 dark:border-neutral-800">
            <h2 id={titleId} class="text-[15px] font-semibold text-neutral-950 dark:text-neutral-50">
                What's new in <span class="mono">{notesVersion}</span>
            </h2>
            <Button variant="icon" size="icon" ariaLabel="Close release notes" onclick={onClose}>
                <Icon icon="x" title="Close" size="4" />
            </Button>
        </div>

        <div class="min-h-0 flex-1 overflow-y-auto px-5 py-4 text-sm text-neutral-800 dark:text-neutral-200">
            {#if status === 'loading'}
                <p class="flex items-center gap-2">
                    <LoadingSpinner size="1rem" />
                    Loading the release notes…
                </p>
            {:else if status === 'failed'}
                <p>The release notes couldn't be loaded.</p>
            {:else if notesHtml}
                <div class="release-notes">
                    <!-- renderReleaseNotes escapes raw HTML and drops dangerous links -->
                    {@html notesHtml}
                </div>
            {:else}
                <p>There are no release notes for <span class="mono">{notesVersion}</span> here.</p>
            {/if}
        </div>

        {#if release?.releaseNotesUrl}
            <div class="border-t border-neutral-200 px-5 py-3 text-sm dark:border-neutral-800">
                <a
                    href={release.releaseNotesUrl}
                    target="_blank"
                    rel="noreferrer"
                    class="font-medium text-neutral-700 underline underline-offset-2 hover:text-neutral-950 dark:text-neutral-300 dark:hover:text-neutral-50"
                >
                    View the release
                </a>
            </div>
        {/if}
    </div>
</section>

<style>
    /* Tailwind resets the styles of these elements, so the notes get their own */
    .release-notes > :global(:first-child) {
        margin-top: 0;
    }

    .release-notes :global(:where(h1, h2, h3, h4, h5, h6)) {
        margin-top: 1.25rem;
        font-weight: 600;
    }

    .release-notes :global(h1) {
        font-size: 1.25rem;
    }

    .release-notes :global(h2) {
        font-size: 1.0625rem;
    }

    .release-notes :global(:where(p, ul, ol, blockquote, pre, hr)) {
        margin-top: 0.625rem;
    }

    .release-notes :global(ul) {
        list-style: disc;
        padding-left: 1.25rem;
    }

    .release-notes :global(ol) {
        list-style: decimal;
        padding-left: 1.25rem;
    }

    .release-notes :global(li) {
        margin-top: 0.25rem;
    }

    .release-notes :global(li > :where(ul, ol)) {
        margin-top: 0.25rem;
    }

    .release-notes :global(blockquote) {
        border-left: 3px solid color-mix(in oklch, currentColor 25%, transparent);
        padding-left: 0.75rem;
    }

    .release-notes :global(strong) {
        font-weight: 600;
    }

    .release-notes :global(a) {
        text-decoration: underline;
        text-underline-offset: 2px;
    }

    .release-notes :global(code) {
        border-radius: 0.25rem;
        background: color-mix(in oklch, currentColor 10%, transparent);
        padding: 0.1em 0.3em;
        font-size: 0.9em;
    }

    .release-notes :global(pre) {
        overflow-x: auto;
        border-radius: 0.375rem;
        background: color-mix(in oklch, currentColor 8%, transparent);
        padding: 0.5rem 0.75rem;
    }

    .release-notes :global(pre code) {
        background: none;
        padding: 0;
    }

    .release-notes :global(hr) {
        border-color: color-mix(in oklch, currentColor 20%, transparent);
    }
</style>
