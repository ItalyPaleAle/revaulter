<script lang="ts">
import Button from '$components/Button.svelte'
import TextField from '$components/TextField.svelte'

interface Props {
    hasPassword: boolean
    hasOtherPasskeys: boolean
    // Paired devices get the new password too
    hasDevices: boolean
    busy: boolean
    onChangePassword: (password: string) => Promise<void>
    onRemovePassword: () => Promise<void>
}

let { hasPassword, hasOtherPasskeys, hasDevices, busy, onChangePassword, onRemovePassword }: Props = $props()

let passwordInput = $state('')
let passwordConfirm = $state('')
let passwordError = $state<string | null>(null)
let confirmingRemovePassword = $state(false)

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
    await onChangePassword(passwordInput)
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
    await onRemovePassword()
}
</script>

{#snippet otherPasskeysNotice()}
    {#if hasOtherPasskeys}
        <div class="mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 text-sm text-amber-800 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200 md:max-w-8/12">
            <p>
                This applies to the passkey you signed in with{#if hasDevices}{' '}and to your paired devices{/if}.
                Your other passkeys keep unlocking with their current password until you sign in with each of them and change it here.
            </p>
            <p class="mt-2">
                If you're changing your password because it may have leaked, do this with every passkey, and delete any passkey you can't sign in with.
            </p>
        </div>
    {:else if hasDevices}
        <p class="mt-2 text-sm text-neutral-500 dark:text-neutral-400">
            Your paired devices are updated too, and unlock with the new password.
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
                {#if hasDevices}Your paired devices will unlock without a password too.{/if}
                {#if hasOtherPasskeys}Your other passkeys aren't affected.{/if}
            </p>
            <div class="mt-3">
                {#if confirmingRemovePassword}
                    <div class="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 dark:border-amber-900/70 dark:bg-amber-950/40">
                        <p class="text-sm font-medium text-amber-800 dark:text-amber-200">Are you sure you want to remove your password?</p>
                        <p class="mt-1 text-sm text-amber-700 dark:text-amber-300">This will re-wrap your primary key without password protection.</p>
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
