<script lang="ts">
import { formatDistanceToNowStrict } from 'date-fns'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import TextField from '$components/TextField.svelte'

import type { V2CredentialItem } from '$lib/v2-types'

interface Props {
    credentials: V2CredentialItem[]
    busy: boolean
    // Set when pairing isn't possible right now, with the reason to show
    pairingDisabledReason: string | null
    onAddPasskey: (name: string) => Promise<void>
    onRenameCredential: (id: string, name: string) => Promise<void>
    onDeleteCredential: (id: string) => Promise<void>
    onPairDevice: () => void
}

let {
    credentials,
    busy,
    pairingDisabledReason,
    onAddPasskey,
    onRenameCredential,
    onDeleteCredential,
    onPairDevice,
}: Props = $props()

let renamingCredentialId = $state<string | null>(null)
let renameValue = $state('')
let addPasskeyName = $state('')
let showAddPasskey = $state(false)

// Credentials without a type predate devices, so they're passkeys
let passkeys = $derived(credentials.filter((cred) => cred.type !== 'device'))
let devices = $derived(credentials.filter((cred) => cred.type === 'device'))

function startRenameCredential(id: string, currentName: string) {
    renamingCredentialId = id
    renameValue = currentName
}

function cancelRenameCredential() {
    renamingCredentialId = null
}

async function saveRenameCredential(id: string) {
    await onRenameCredential(id, renameValue)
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

{#snippet credentialRow(cred: V2CredentialItem, kind: 'passkey' | 'device', canDelete: boolean)}
    <div class="flex items-center gap-3 px-4 py-3">
        <div class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-neutral-100 text-neutral-500 dark:bg-neutral-800 dark:text-neutral-400">
            <Icon icon={kind === 'device' ? 'smartphone' : 'fingerprint'} title="" size="4" />
        </div>
        <div class="min-w-0 flex-1">
            {#if renamingCredentialId === cred.id}
                <div class="flex items-center gap-2">
                    <div class="flex-1">
                        <TextField
                            type="text"
                            placeholder={kind === 'device' ? 'Device name' : 'Passkey name'}
                            bind:value={renameValue}
                            disabled={busy}
                        />
                    </div>
                    <Button variant="primary" size="sm" onclick={() => saveRenameCredential(cred.id)} disabled={busy}>Save</Button>
                    <Button variant="secondary" size="sm" onclick={cancelRenameCredential}>Cancel</Button>
                </div>
            {:else}
                <div class="text-sm font-medium break-words text-neutral-900 dark:text-neutral-50">
                    {cred.displayName || (kind === 'device' ? 'Device' : 'Passkey')}
                </div>
                <div class="mt-0.5 text-xs text-neutral-500 dark:text-neutral-400">
                    {#if kind === 'device'}
                        Device · Paired {formatTimestamp(cred.createdAt)} · Last used {formatTimestamp(cred.lastUsedAt)}
                    {:else}
                        Passkey · Created {formatTimestamp(cred.createdAt)} · Last used {formatTimestamp(cred.lastUsedAt)}
                    {/if}
                </div>
                {#if cred.wrappedKeyStale}
                    <div class="mt-0.5 text-xs text-amber-700 dark:text-amber-300">
                        Not updated by your last password change: this {kind} still uses the password it had before
                    </div>
                {/if}
            {/if}
        </div>
        {#if renamingCredentialId !== cred.id}
            <div class="flex shrink-0 items-center gap-1">
                <Button
                    variant="icon"
                    size="icon"
                    ariaLabel={kind === 'device' ? 'Rename device' : 'Rename passkey'}
                    onclick={() => startRenameCredential(cred.id, cred.displayName)}
                    disabled={busy}
                >
                    <Icon icon="pencil" title="Rename" size="3.5" />
                </Button>
                {#if canDelete}
                    <Button
                        variant="icon"
                        size="icon"
                        ariaLabel={kind === 'device' ? 'Remove device' : 'Delete passkey'}
                        onclick={() => onDeleteCredential(cred.id)}
                        disabled={busy}
                    >
                        <Icon icon="trash" title={kind === 'device' ? 'Remove' : 'Delete'} size="3.5" />
                    </Button>
                {/if}
            </div>
        {/if}
    </div>
{/snippet}

<div class="space-y-8">
    <section class="space-y-4">
        <div>
            <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Passkeys</div>
            <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                Passkeys sign you in to this web app. Every account keeps at least one passkey, so the last one can't be deleted.
            </p>
        </div>

        {#if passkeys.length === 0}
            <div class="rounded-lg border border-dashed border-neutral-300 bg-white px-6 py-8 text-center text-sm text-neutral-500 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-400">
                No passkeys found.
            </div>
        {:else}
            <div class="divide-y divide-neutral-200 overflow-hidden rounded-lg border border-neutral-200 dark:divide-neutral-800 dark:border-neutral-800">
                {#each passkeys as cred (cred.id)}
                    {@render credentialRow(cred, 'passkey', passkeys.length > 1)}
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
    </section>

    <section class="space-y-4 border-t border-neutral-200 pt-6 dark:border-neutral-800">
        <div>
            <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Devices</div>
            <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                The Revaulter app on your iPhone, iPad or Mac. Each device has its own keys, which never leave it. Remove a device you no longer use or have lost.
            </p>
        </div>

        {#if devices.length === 0}
            <div class="rounded-lg border border-dashed border-neutral-300 bg-white px-6 py-8 text-center text-sm text-neutral-500 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-400">
                No devices paired yet.
            </div>
        {:else}
            <div class="divide-y divide-neutral-200 overflow-hidden rounded-lg border border-neutral-200 dark:divide-neutral-800 dark:border-neutral-800">
                {#each devices as cred (cred.id)}
                    {@render credentialRow(cred, 'device', true)}
                {/each}
            </div>
        {/if}

        <div class="flex flex-wrap items-center gap-3">
            <Button variant="secondary" onclick={onPairDevice} disabled={busy || pairingDisabledReason !== null}>
                <Icon icon="qr-code" title="" size="4" />
                Pair a device
            </Button>
            {#if pairingDisabledReason}
                <span class="text-xs text-neutral-500 dark:text-neutral-400">{pairingDisabledReason}</span>
            {/if}
        </div>
    </section>
</div>
