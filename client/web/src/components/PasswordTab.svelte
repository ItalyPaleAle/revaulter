<script lang="ts">
import Button from '$components/Button.svelte'
import TextField from '$components/TextField.svelte'

import { formatRelativeTimestamp } from '$lib/relative-time'
import type { V2CredentialItem } from '$lib/v2-types'

interface Props {
    hasPassword: boolean
    hasOtherPasskeys: boolean
    // Paired devices, which the user chooses to update along with the passkey
    devices: V2CredentialItem[]
    busy: boolean
    onChangePassword: (password: string, deviceCredentialIds: string[]) => Promise<void>
    onRemovePassword: (deviceCredentialIds: string[]) => Promise<void>
}

let { hasPassword, hasOtherPasskeys, devices, busy, onChangePassword, onRemovePassword }: Props = $props()

let passwordInput = $state('')
let passwordConfirm = $state('')
let passwordError = $state<string | null>(null)
let confirmingRemovePassword = $state(false)
// Devices the user unchecked; every other listed device is updated, as in the native apps
let deselected = $state<string[]>([])

let hasDevices = $derived(devices.length > 0)
let selectedDevices = $derived(devices.filter((device) => !deselected.includes(device.credentialId)))

function setDeviceSelected(credentialId: string, selected: boolean) {
    if (selected) {
        deselected = deselected.filter((id) => id !== credentialId)
    } else if (!deselected.includes(credentialId)) {
        deselected = [...deselected, credentialId]
    }
}

function selectedDeviceIds(): string[] {
    return selectedDevices.map((device) => device.credentialId)
}

function deviceName(device: V2CredentialItem): string {
    return device.displayName || 'Unnamed device'
}

async function handleChangePassword() {
    passwordError = null
    if (passwordInput === '') {
        passwordError = 'Password is required'
        return
    }
    if (passwordInput !== passwordConfirm) {
        passwordError = 'Passwords do not match'
        return
    }
    await onChangePassword(passwordInput, selectedDeviceIds())
    passwordInput = ''
    passwordConfirm = ''
}

function promptRemovePassword() {
    confirmingRemovePassword = true
}

function cancelRemovePassword() {
    confirmingRemovePassword = false
}

async function handleRemovePassword() {
    confirmingRemovePassword = false
    await onRemovePassword(selectedDeviceIds())
}
</script>

{#snippet deviceChoices()}
    {#if hasDevices}
        <fieldset class="md:max-w-8/12">
            <legend class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Paired devices to update</legend>
            <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                Selected devices get the same change as this passkey. Unselect any device you don't recognize, then remove it under Credentials.
            </p>
            <div class="mt-3 divide-y divide-neutral-200 overflow-hidden rounded-lg border border-neutral-200 dark:divide-neutral-800 dark:border-neutral-800">
                {#each devices as device (device.credentialId)}
                    <label class="flex gap-3 px-3.5 py-2.5 {busy ? 'cursor-not-allowed opacity-60' : 'cursor-pointer'}">
                        <input
                            type="checkbox"
                            class="mt-0.5 size-4 shrink-0 cursor-pointer accent-neutral-900 disabled:cursor-not-allowed dark:accent-neutral-100"
                            checked={!deselected.includes(device.credentialId)}
                            disabled={busy}
                            onchange={(event) => setDeviceSelected(device.credentialId, event.currentTarget.checked)}
                        />
                        <span class="min-w-0">
                            <span class="block break-words text-sm font-medium text-neutral-900 dark:text-neutral-50">{deviceName(device)}</span>
                            <span class="block text-xs text-neutral-500 dark:text-neutral-400">
                                Paired {formatRelativeTimestamp(device.createdAt)} · Last used {formatRelativeTimestamp(device.lastUsedAt)}
                            </span>
                        </span>
                    </label>
                {/each}
            </div>
        </fieldset>
    {/if}
{/snippet}

{#snippet otherPasskeysNotice()}
    {#if hasOtherPasskeys}
        <div class="mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 text-sm text-amber-800 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200 md:max-w-8/12">
            <p>
                This applies to the passkey you signed in with{#if hasDevices}{' '}and to the paired devices you select{/if}.
                Your other passkeys keep unlocking with their current password until you sign in with each of them and change it here.
            </p>
            <p class="mt-2">
                If you're changing your password because it may have leaked, do this with every passkey and delete any passkey you can't sign in with.
            </p>
        </div>
    {:else if hasDevices}
        <p class="mt-2 text-sm text-neutral-500 dark:text-neutral-400">
            The paired devices you select are updated too, and unlock with the new password.
        </p>
    {/if}
{/snippet}

<div class="space-y-6">
    {#if hasPassword}
        <div>
            <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Change password</div>
            <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                Your primary key will be re-wrapped with the new password.
            </p>
            {@render otherPasskeysNotice()}
        </div>

        {@render deviceChoices()}

        <div class="max-w-sm space-y-3">
            <div class="space-y-1.5">
                <label class="block text-xs font-medium text-neutral-700 dark:text-neutral-300" for="settings-new-password">New password</label>
                <TextField
                    id="settings-new-password"
                    type="password"
                    placeholder="Enter new password"
                    bind:value={passwordInput}
                    disabled={busy}
                />
            </div>
            <div class="space-y-1.5">
                <label class="block text-xs font-medium text-neutral-700 dark:text-neutral-300" for="settings-confirm-password">Confirm new password</label>
                <TextField
                    id="settings-confirm-password"
                    type="password"
                    placeholder="Confirm new password"
                    bind:value={passwordConfirm}
                    disabled={busy}
                />
            </div>
        </div>

        {#if passwordError}
            <div class="rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                {passwordError}
            </div>
        {/if}

        <div class="flex gap-3">
            <Button variant="primary" onclick={handleChangePassword} disabled={busy}>
                Change password
            </Button>
        </div>

        <div class="border-t border-neutral-200 pt-6 dark:border-neutral-800">
            <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Remove password</div>
            <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                This passkey will unlock without a password, so your primary key will be protected only by the passkey's PRF output.
                {#if hasDevices}The paired devices you select will unlock without a password too.{/if}
                {#if hasOtherPasskeys}Your other passkeys aren't affected.{/if}
            </p>
            <div class="mt-3">
                {#if confirmingRemovePassword}
                    <div class="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 dark:border-amber-900/70 dark:bg-amber-950/40">
                        <p class="text-sm font-medium text-amber-800 dark:text-amber-200">Are you sure you want to remove your password?</p>
                        <p class="mt-1 text-sm text-amber-700 dark:text-amber-300">This will re-wrap your primary key without password protection.</p>
                        {#if selectedDevices.length > 0}
                            <p class="mt-1 text-sm text-amber-700 dark:text-amber-300">
                                These devices will unlock without a password too: {selectedDevices.map(deviceName).join(', ')}.
                            </p>
                        {/if}
                        <div class="mt-3 flex gap-2">
                            <Button variant="danger" onclick={handleRemovePassword} disabled={busy}>
                                Yes, remove password
                            </Button>
                            <Button variant="secondary" onclick={cancelRemovePassword}>
                                Cancel
                            </Button>
                        </div>
                    </div>
                {:else}
                    <Button variant="danger" onclick={promptRemovePassword} disabled={busy}>
                        Remove password
                    </Button>
                {/if}
            </div>
        </div>
    {:else}
        <div>
            <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Set a password</div>
            <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                No password is currently set. Adding a password provides an extra layer of protection for your primary key.
            </p>
            {@render otherPasskeysNotice()}
        </div>

        {@render deviceChoices()}

        <div class="max-w-sm space-y-3">
            <div class="space-y-1.5">
                <label class="block text-xs font-medium text-neutral-700 dark:text-neutral-300" for="settings-set-password">Password</label>
                <TextField
                    id="settings-set-password"
                    type="password"
                    placeholder="Enter password"
                    bind:value={passwordInput}
                    disabled={busy}
                />
            </div>
            <div class="space-y-1.5">
                <label class="block text-xs font-medium text-neutral-700 dark:text-neutral-300" for="settings-set-confirm">Confirm password</label>
                <TextField
                    id="settings-set-confirm"
                    type="password"
                    placeholder="Confirm password"
                    bind:value={passwordConfirm}
                    disabled={busy}
                />
            </div>
        </div>

        {#if passwordError}
            <div class="rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                {passwordError}
            </div>
        {/if}

        <Button variant="primary" onclick={handleChangePassword} disabled={busy}>
            Set password
        </Button>
    {/if}
</div>
