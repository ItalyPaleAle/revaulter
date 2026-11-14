<script lang="ts">
import { onMount } from 'svelte'

import Icon from '$components/Icon.svelte'

// Shown on top of every other view, including the settings modal, while the user signs in or confirms an action with a passkey
// It has no controls: the user confirms or cancels in the browser's passkey prompt

interface Props {
    // Tells the user what the passkey is for
    message: string
}

let { message }: Props = $props()

let dialogElement: HTMLDivElement | undefined = $state()

onMount(() => {
    // Move the focus to the dialog, and give it back when the dialog closes
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
    dialogElement?.focus()

    // Keep keyboard events from reaching the views underneath, so Escape doesn't close the settings modal and Tab doesn't move the focus behind this dialog
    const handleKeyDown = (event: KeyboardEvent) => {
        if (event.key === 'Tab') {
            event.preventDefault()
        }
        event.stopPropagation()
    }
    window.addEventListener('keydown', handleKeyDown, true)

    return () => {
        window.removeEventListener('keydown', handleKeyDown, true)
        if (previousFocus?.isConnected) {
            previousFocus.focus()
        }
    }
})
</script>

<div class="fixed inset-0 z-60 bg-neutral-950/40 backdrop-blur-sm"></div>
<section class="fixed inset-0 z-70 flex items-center justify-center px-4 py-6">
    <div
        bind:this={dialogElement}
        class="flex w-full max-w-sm flex-col items-center gap-4 rounded-2xl border border-neutral-200 bg-white px-6 py-8 text-center shadow-2xl outline-none dark:border-neutral-800 dark:bg-neutral-900"
        role="dialog"
        aria-modal="true"
        aria-labelledby="passkey-confirm-text"
        tabindex="-1"
    >
        <div class="flex h-14 w-14 items-center justify-center rounded-full bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
            <Icon icon="fingerprint" title="" size="7" />
        </div>
        <p id="passkey-confirm-text" class="text-[15px] leading-6 text-neutral-700 dark:text-neutral-300">{message}</p>
    </div>
</section>
