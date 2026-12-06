<script lang="ts">
import { formatDistanceToNowStrict } from 'date-fns'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import TextField from '$components/TextField.svelte'

import type { V2CredentialItem } from '$lib/v2-types'

interface Props {
    credentials: V2CredentialItem[]
    busy: boolean
    onAddPasskey: (name: string) => Promise<void>
    onRenamePasskey: (id: string, name: string) => Promise<void>
    onDeletePasskey: (id: string) => Promise<void>
}

let { credentials, busy, onAddPasskey, onRenamePasskey, onDeletePasskey }: Props = $props()

let renamingCredentialId = $state<string | null>(null)
let renameValue = $state('')
let addPasskeyName = $state('')
let showAddPasskey = $state(false)

function startRenameCredential(id: string, currentName: string) {
    renamingCredentialId = id
    renameValue = currentName
}

function cancelRenameCredential() {
    renamingCredentialId = null
}

async function saveRenameCredential(id: string) {
    await onRenamePasskey(id, renameValue)
    renamingCredentialId = null
}

async function handleAddPasskey() {
    await onAddPasskey(addPasskeyName)
    addPasskeyName = ''
    showAddPasskey = false
}

function formatTimestamp(value: number | string): string {
    if (!value) {
        return 'Never'
    }

    const date = typeof value === 'string' ? new Date(value) : new Date(value * 1000)
    if (Number.isNaN(date.getTime())) {
        return 'Never'
    }

    return formatDistanceToNowStrict(date, { addSuffix: true })
}
</script>

<div class="space-y-4">
    <div>
        <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Registered passkeys</div>
        <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
            Manage the passkeys used to authenticate with this account. At least one passkey must remain.
        </p>
    </div>

    {#if credentials.length === 0}
        <div class="rounded-lg border border-dashed border-neutral-300 bg-white px-6 py-8 text-center text-sm text-neutral-500 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-400">
            No credentials found.
        </div>
    {:else}
        <div class="divide-y divide-neutral-200 overflow-hidden rounded-lg border border-neutral-200 dark:divide-neutral-800 dark:border-neutral-800">
            {#each credentials as cred (cred.id)}
                <div class="flex items-center gap-3 px-4 py-3">
                    <div class="min-w-0 flex-1">
                        {#if renamingCredentialId === cred.id}
                            <div class="flex items-center gap-2">
                                <div class="flex-1">
                                    <TextField
                                        type="text"
                                        placeholder="Passkey name"
                                        bind:value={renameValue}
                                        disabled={busy}
                                    />
                                </div>
                                <Button variant="primary" size="sm" onclick={() => saveRenameCredential(cred.id)} disabled={busy}>Save</Button>
                                <Button variant="secondary" size="sm" onclick={cancelRenameCredential}>Cancel</Button>
                            </div>
                        {:else}
                            <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">
                                {cred.displayName || 'Passkey'}
                            </div>
                            <div class="mt-0.5 text-xs text-neutral-500 dark:text-neutral-400">
                                Created {formatTimestamp(cred.createdAt)} · Last used {formatTimestamp(cred.lastUsedAt)}
                            </div>
                            {#if cred.wrappedKeyStale}
                                <div class="mt-0.5 text-xs text-amber-700 dark:text-amber-300">
                                    Not updated by your last password change: this passkey still uses the password it had before
                                </div>
                            {/if}
                        {/if}
                    </div>
                    {#if renamingCredentialId !== cred.id}
                        <div class="flex shrink-0 items-center gap-1">
                            <Button variant="icon" size="icon" ariaLabel="Rename passkey" onclick={() => startRenameCredential(cred.id, cred.displayName)}>
                                <Icon icon="pencil" title="Rename" size="3.5" />
                            </Button>
                            <Button
                                variant="icon"
                                size="icon"
                                ariaLabel="Delete passkey"
                                onclick={() => onDeletePasskey(cred.id)}
                                disabled={credentials.length <= 1 || busy}
                            >
                                <Icon icon="trash" title="Delete" size="3.5" />
                            </Button>
                        </div>
                    {/if}
                </div>
            {/each}
        </div>
    {/if}

    {#if showAddPasskey}
        <div class="rounded-lg border border-neutral-200 p-4 dark:border-neutral-800">
            <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Add a passkey</div>
            <div class="mt-3 max-w-sm space-y-1.5">
                <label class="block text-xs font-medium text-neutral-700 dark:text-neutral-300" for="settings-passkey-name">Passkey name (optional)</label>
                <TextField
                    id="settings-passkey-name"
                    type="text"
                    placeholder="e.g. MacBook Pro"
                    bind:value={addPasskeyName}
                    disabled={busy}
                />
            </div>
            <div class="mt-3 flex gap-2">
                <Button variant="primary" onclick={handleAddPasskey} disabled={busy}>
                    Register passkey
                </Button>
                <Button
                    variant="secondary"
                    onclick={() => {
                        showAddPasskey = false
                        addPasskeyName = ''
                    }}
                >
                    Cancel
                </Button>
            </div>
        </div>
    {:else}
        <Button
            variant="secondary"
            onclick={() => {
                showAddPasskey = true
            }}
        >
            <Icon icon="plus" title="Add passkey" size="4" />
            Add passkey
        </Button>
    {/if}
</div>
