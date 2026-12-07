<script lang="ts">
import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import TextField from '$components/TextField.svelte'

import { type StoredKeysCheck, trustCommand } from '$lib/stored-keys'

interface Props {
    userId: string
    displayName: string
    anchorFingerprint: string
    requestKey: string
    requestKeyEnabled: boolean
    storedKeysCheck: StoredKeysCheck
    busy: boolean
    onUpdateDisplayName: (name: string) => Promise<void>
    onRetryStoredKeysCheck: () => Promise<void>
}

let {
    userId,
    displayName,
    anchorFingerprint,
    requestKey,
    requestKeyEnabled,
    storedKeysCheck,
    busy,
    onUpdateDisplayName,
    onRetryStoredKeysCheck,
}: Props = $props()

let editingDisplayName = $state(false)
let editDisplayNameValue = $state('')

// The command is built from values the browser can vouch for: the address it loaded the app from, the user ID that unlocked the keys, and the fingerprint of the unwrapped anchor
// With the request key, the CLI can fetch the keys and check them against the fingerprint in the same run, instead of waiting for the next time it connects
let cliTrustRequestKey = $derived(requestKeyEnabled ? requestKey : '')
let cliTrustCommand = $derived(
    anchorFingerprint ? trustCommand(window.location.origin, userId, anchorFingerprint, cliTrustRequestKey) : ''
)
let trustCommandCopied = $state(false)
let trustCommandCopiedTimer: ReturnType<typeof setTimeout> | null = null

async function copyTrustCommand() {
    await navigator.clipboard.writeText(cliTrustCommand)
    trustCommandCopied = true
    if (trustCommandCopiedTimer) {
        clearTimeout(trustCommandCopiedTimer)
    }
    trustCommandCopiedTimer = setTimeout(() => {
        trustCommandCopied = false
        trustCommandCopiedTimer = null
    }, 2000)
}

function formatFingerprint(fp: string): string {
    const upper = fp.toUpperCase()
    const groups: string[] = []
    for (let i = 0; i < upper.length; i += 4) {
        groups.push(upper.slice(i, i + 4))
    }

    const lines: string[] = []
    for (let i = 0; i < groups.length; i += 4) {
        lines.push(groups.slice(i, i + 4).join(' '))
    }

    return lines.join('\n')
}

function startEditDisplayName() {
    editDisplayNameValue = displayName
    editingDisplayName = true
}

function cancelEditDisplayName() {
    editingDisplayName = false
}

async function saveDisplayName() {
    await onUpdateDisplayName(editDisplayNameValue)
    editingDisplayName = false
}
</script>

<div class="space-y-6">
    <!-- Display name -->
    <div class="space-y-2">
        <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Display name</div>
        {#if editingDisplayName}
            <div class="flex items-center gap-2">
                <div class="flex-1">
                    <TextField
                        type="text"
                        placeholder="Display name"
                        bind:value={editDisplayNameValue}
                        disabled={busy}
                    />
                </div>
                <Button variant="primary" onclick={saveDisplayName} disabled={busy}>Save</Button>
                <Button variant="secondary" onclick={cancelEditDisplayName}>Cancel</Button>
            </div>
        {:else}
            <div class="flex items-center gap-2">
                <span class="text-sm text-neutral-700 dark:text-neutral-300">{displayName || userId}</span>
                <Button variant="icon" size="icon" ariaLabel="Edit display name" onclick={startEditDisplayName}>
                    <Icon icon="pencil" title="Edit" size="3.5" />
                </Button>
            </div>
        {/if}
    </div>

    <!-- User ID -->
    <div class="space-y-2">
        <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">User ID</div>
        <div class="mono text-sm text-neutral-600 dark:text-neutral-400">{userId}</div>
    </div>

    <!-- Anchor fingerprint -->
    <div class="space-y-2">
        <div class="flex items-center gap-1.5 text-sm font-medium text-neutral-900 dark:text-neutral-50">
            <Icon icon="fingerprint" title="Anchor fingerprint" size="4" />
            Anchor fingerprint
        </div>
        {#if anchorFingerprint}
            <pre class="mono rounded-lg border border-neutral-200 bg-neutral-50 px-4 py-3 text-sm text-neutral-900 dark:border-neutral-800 dark:bg-neutral-950/40 dark:text-neutral-100 whitespace-pre inline-block">{formatFingerprint(anchorFingerprint)}</pre>
            <p class="text-xs text-neutral-500 dark:text-neutral-400">
                If the CLI asks you to confirm a fingerprint, check that it matches this one.
            </p>
        {/if}
        {#if storedKeysCheck.status === 'ok' && cliTrustCommand}
            <p class="text-xs text-neutral-500 dark:text-neutral-400 pt-4">
                {#if cliTrustRequestKey}
                    To trust your account in the CLI, run this command. The CLI checks the server against this fingerprint right away, instead of trusting whatever it presents on first contact. The command includes your request key, so keep it private.
                {:else}
                    To trust your account in the CLI, run this command. The CLI then checks the server against this fingerprint the next time it connects, instead of trusting whatever it presents on first contact.
                {/if}
            </p>
            <div class="flex min-w-0 items-start rounded-lg border border-neutral-200 bg-neutral-50 max-w-3/4 dark:border-neutral-800 dark:bg-neutral-950/40">
                <code class="mono min-w-0 flex-1 wrap-break-word px-3 py-2 text-xs leading-5 text-neutral-900 dark:text-neutral-100" data-testid="cli-trust-command">{cliTrustCommand}</code>
                <Button
                    variant="unstyled"
                    size="none"
                    class="shrink-0 self-stretch rounded-none rounded-r-lg border-l border-neutral-200 px-2.5 py-2 text-neutral-500 hover:bg-neutral-100 hover:text-neutral-900 dark:border-neutral-800 dark:text-neutral-400 dark:hover:bg-neutral-800 dark:hover:text-neutral-50"
                    ariaLabel="Copy command to clipboard"
                    onclick={() => void copyTrustCommand()}
                >
                    {#if trustCommandCopied}
                        <Icon icon="check" title="Copied" size="4" />
                    {:else}
                        <Icon icon="copy" title="Copy to clipboard" size="4" />
                    {/if}
                </Button>
            </div>
        {:else if storedKeysCheck.status === 'mismatch'}
            <p class="text-xs text-rose-700 dark:text-rose-300">
                The keys the server stores for your account don't match the keys from your passkey, so the command to trust your account in the CLI isn't shown.
            </p>
        {:else if storedKeysCheck.status === 'error'}
            <div class="flex flex-wrap items-center gap-2">
                <p class="text-xs text-amber-800 dark:text-amber-300">
                    The keys the server stores for your account couldn't be checked: {storedKeysCheck.message}
                </p>
                <Button variant="secondary" size="sm" onclick={() => void onRetryStoredKeysCheck()}>
                    <Icon icon="refresh-cw" title="" size="3.5" />
                    Retry
                </Button>
            </div>
        {:else}
            <p class="text-xs text-neutral-500 dark:text-neutral-400">Checking the keys the server stores for your account…</p>
        {/if}
    </div>
</div>
