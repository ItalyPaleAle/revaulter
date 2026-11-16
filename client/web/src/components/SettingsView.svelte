<script lang="ts">
import { formatDistanceToNowStrict } from 'date-fns'

import AuditLogTab from '$components/AuditLogTab.svelte'
import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import RequestAuthTab from '$components/RequestAuthTab.svelte'
import SigningKeysTab from '$components/SigningKeysTab.svelte'
import TextField from '$components/TextField.svelte'

import { appVersion } from '$lib/app-version'
import { type StoredKeysCheck, trustCommand } from '$lib/stored-keys'
import type {
    DerivedSigningKey,
    V2CredentialItem,
    V2PublishedSigningKey,
    V2RequestAuthMethods,
    V2RequestOIDCIssuer,
} from '$lib/v2-types'

type SettingsTab = 'user' | 'request-auth' | 'ip-restrictions' | 'password' | 'passkeys' | 'signing-keys' | 'audit-log'

interface Props {
    userId: string
    displayName: string
    requestKey: string
    requestKeyEnabled: boolean
    requestOidcEnabled: boolean
    requestOidcIssuers: V2RequestOIDCIssuer[]
    anchorFingerprint: string
    storedKeysCheck: StoredKeysCheck
    onRetryStoredKeysCheck: () => Promise<void>
    allowedIpsText: string
    hasPassword: boolean
    credentials: V2CredentialItem[]
    signingKeys: V2PublishedSigningKey[]
    busy: boolean
    error: string | null
    errorHelpHref: string | null
    success: string | null
    onUpdateDisplayName: (name: string) => Promise<void>
    onRegenerateRequestKey: () => Promise<void>
    onSetRequestAuthMethods: (methods: V2RequestAuthMethods) => Promise<void>
    onAddRequestOIDCIssuer: (issuer: {
        displayName: string
        issuer: string
        audience: string
        subject: string
        jwksUrl: string
    }) => Promise<boolean>
    onDeleteRequestOIDCIssuer: (id: string) => Promise<void>
    onAllowedIpsTextInput: (value: string) => void
    onUpdateAllowedIps: () => Promise<void>
    onChangePassword: (password: string) => Promise<void>
    onRemovePassword: () => Promise<void>
    onAddPasskey: (name: string) => Promise<void>
    onRenamePasskey: (id: string, name: string) => Promise<void>
    onDeletePasskey: (id: string) => Promise<void>
    onDeriveSigningKey: (keyLabel: string, algorithm: string) => Promise<DerivedSigningKey>
    onPublishSigningKey: (derived: DerivedSigningKey) => Promise<void>
    onUnpublishSigningKey: (id: string) => Promise<void>
    onDeleteSigningKey: (id: string) => Promise<void>
}

let {
    userId,
    displayName,
    requestKey,
    requestKeyEnabled,
    requestOidcEnabled,
    requestOidcIssuers,
    anchorFingerprint,
    storedKeysCheck,
    onRetryStoredKeysCheck,
    allowedIpsText,
    hasPassword,
    credentials,
    signingKeys,
    busy,
    error,
    errorHelpHref,
    success,
    onUpdateDisplayName,
    onRegenerateRequestKey,
    onSetRequestAuthMethods,
    onAddRequestOIDCIssuer,
    onDeleteRequestOIDCIssuer,
    onAllowedIpsTextInput,
    onUpdateAllowedIps,
    onChangePassword,
    onRemovePassword,
    onAddPasskey,
    onRenamePasskey,
    onDeletePasskey,
    onDeriveSigningKey,
    onPublishSigningKey,
    onUnpublishSigningKey,
    onDeleteSigningKey,
}: Props = $props()

let activeTab = $state<SettingsTab>('user')
let mobileMenuOpen = $state(false)

let editingDisplayName = $state(false)
let editDisplayNameValue = $state('')

let passwordInput = $state('')
let passwordConfirm = $state('')
let passwordError = $state<string | null>(null)

let confirmingRemovePassword = $state(false)

let renamingCredentialId = $state<string | null>(null)
let renameValue = $state('')
let addPasskeyName = $state('')
let showAddPasskey = $state(false)

// The command is built from values the browser can vouch for: the address it loaded the app from, the user ID that unlocked the keys, and the fingerprint of the unwrapped anchor
let cliTrustCommand = $derived(anchorFingerprint ? trustCommand(window.location.origin, userId, anchorFingerprint) : '')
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

function setActiveTab(val: SettingsTab) {
    activeTab = val
    mobileMenuOpen = false
    error = null
    success = null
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

const tabSections: { id: SettingsTab; label: string; icon: string }[][] = [
    [
        { id: 'user', label: 'User', icon: 'user' },
        { id: 'passkeys', label: 'Passkeys', icon: 'shield' },
        { id: 'password', label: 'Password', icon: 'lock-closed' },
    ],
    [{ id: 'signing-keys', label: 'Signing keys', icon: 'lock-keyhole' }],
    [
        { id: 'request-auth', label: 'Request auth', icon: 'key-round' },
        { id: 'ip-restrictions', label: 'Firewall', icon: 'brick-wall-shield' },
    ],
    [{ id: 'audit-log', label: 'Audit logs', icon: 'scroll-text' }],
]

const allTabs = tabSections.flat()
let activeTabMeta = $derived(allTabs.find((tab) => tab.id === activeTab) ?? allTabs[0])
const formattedVersion = appVersion === 'canary' || appVersion.startsWith('v') ? appVersion : `v${appVersion}`
</script>

{#snippet otherPasskeysNotice()}
    {#if credentials.length > 1}
        <div class="mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 text-sm text-amber-800 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200 md:max-w-8/12">
            <p>
                This applies only to the passkey you signed in with.
                Your other passkeys keep unlocking with their current password until you sign in with each of them and change it here.
            </p>
            <p class="mt-2">
                If you're changing your password because it may have leaked, do this with every passkey, and delete any passkey you can't sign in with.
            </p>
        </div>
    {/if}
{/snippet}

<div class="flex flex-col gap-6 md:flex-row md:items-start md:gap-8">
    <!-- Left sidebar -->
    <aside class="flex flex-col md:w-56 md:shrink-0">
        <!-- Mobile collapsible menu trigger -->
        <Button
            variant="secondary"
            class="flex w-full items-center justify-between md:hidden"
            ariaLabel="Toggle settings menu"
            onclick={() => {
                mobileMenuOpen = !mobileMenuOpen
            }}
        >
            <span class="inline-flex items-center gap-2">
                <Icon icon={activeTabMeta.icon} title="" size="4" />
                {activeTabMeta.label}
            </span>
            <Icon icon={mobileMenuOpen ? 'x' : 'menu'} title="" size="4" />
        </Button>

        <div
            class={`${mobileMenuOpen ? 'mt-2 flex' : 'hidden'} flex-col justify-between rounded-xl border border-neutral-200 bg-white p-3 md:mt-0 md:flex md:min-h-112 dark:border-neutral-800 dark:bg-neutral-900`}
        >
            <nav aria-label="Settings" class="flex flex-col">
                {#each tabSections as section, sectionIdx (sectionIdx)}
                    <div
                        class={`flex flex-col gap-0.5 ${sectionIdx > 0 ? 'mt-2 border-t border-neutral-200 pt-2 dark:border-neutral-800' : ''}`}
                    >
                        {#each section as tab (tab.id)}
                            <Button
                                variant="unstyled"
                                size="none"
                                class={`flex w-full items-center justify-start gap-2 rounded-lg px-3 py-2 text-left text-[13px] font-medium transition ${activeTab === tab.id ? 'bg-neutral-100 text-neutral-900 dark:bg-neutral-800 dark:text-neutral-50' : 'text-neutral-500 hover:bg-neutral-50 hover:text-neutral-900 dark:text-neutral-400 dark:hover:bg-neutral-800/60 dark:hover:text-neutral-50'}`}
                                onclick={() => setActiveTab(tab.id)}
                            >
                                <Icon icon={tab.icon} title={tab.label} size="3.5" />
                                {tab.label}
                            </Button>
                        {/each}
                    </div>
                {/each}
            </nav>

            <!-- Bottom-left version and links -->
            <div class="mt-6 border-t border-neutral-200 px-2 pt-3 pb-1 text-xs text-neutral-500 dark:border-neutral-800 dark:text-neutral-400">
                <div class="mono font-medium text-neutral-700 dark:text-neutral-300">
                    Revaulter {formattedVersion}
                </div>
                <div class="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <a
                        href="https://revaulter.italypaleale.me"
                        target="_blank"
                        rel="noreferrer"
                        class="text-neutral-500 underline-offset-2 hover:text-neutral-900 hover:underline dark:text-neutral-400 dark:hover:text-neutral-100"
                    >
                        Documentation
                    </a>
                    <span class="text-neutral-300 dark:text-neutral-700">·</span>
                    <a
                        href="https://github.com/ItalyPaleAle/revaulter"
                        target="_blank"
                        rel="noreferrer"
                        class="text-neutral-500 underline-offset-2 hover:text-neutral-900 hover:underline dark:text-neutral-400 dark:hover:text-neutral-100"
                    >
                        GitHub
                    </a>
                </div>
            </div>
        </div>
    </aside>

    <!-- Content area -->
    <div class="min-w-0 flex-1 rounded-xl border border-neutral-200 bg-white px-5 py-5 sm:px-6 sm:py-6 dark:border-neutral-800 dark:bg-neutral-900">
            {#if activeTab === 'user'}
                <!-- User tab -->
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
                        {/if}
                        {#if storedKeysCheck.status === 'ok' && cliTrustCommand}
                            <p class="text-xs text-neutral-500 dark:text-neutral-400">
                                To trust your account in the CLI, run this command. The CLI then checks the server against this fingerprint, instead of trusting whatever it presents on first contact.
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
                            <p class="text-xs text-neutral-500 dark:text-neutral-400">
                                If the CLI asks you to confirm a fingerprint, check that it matches this one.
                            </p>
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
            {:else if activeTab === 'request-auth'}
                <RequestAuthTab
                    {userId}
                    {requestKey}
                    {requestKeyEnabled}
                    {requestOidcEnabled}
                    {requestOidcIssuers}
                    {busy}
                    {onRegenerateRequestKey}
                    {onSetRequestAuthMethods}
                    {onAddRequestOIDCIssuer}
                    {onDeleteRequestOIDCIssuer}
                />
            {:else if activeTab === 'ip-restrictions'}
                <!-- IP Restrictions tab -->
                <div class="space-y-4">
                    <div>
                        <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Allowed IPs</div>
                        <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                            One IP or CIDR per line, up to 32. Leave empty to allow requests from any IP.
                        </p>
                    </div>

                    <textarea
                        class="mono min-h-40 w-full rounded-lg border border-neutral-300 bg-white px-3 py-2 text-sm coarse:text-base text-neutral-950 outline-none transition focus:border-neutral-900 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-50 dark:focus:border-neutral-300"
                        value={allowedIpsText}
                        oninput={(event) => {
                            onAllowedIpsTextInput((event.currentTarget as HTMLTextAreaElement).value)
                        }}
                        disabled={busy}
                    ></textarea>

                    <div class="flex justify-end">
                        <Button
                            variant="primary"
                            onclick={onUpdateAllowedIps}
                            disabled={busy}
                        >
                            Save allowed IPs
                        </Button>
                    </div>
                </div>
            {:else if activeTab === 'password'}
                <!-- Password tab -->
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
                                {#if credentials.length > 1}Your other passkeys aren't affected.{/if}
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
            {:else if activeTab === 'passkeys'}
                <!-- Passkeys tab -->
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
            {:else if activeTab === 'signing-keys'}
                <SigningKeysTab
                    {signingKeys}
                    {busy}
                    {onDeriveSigningKey}
                    {onPublishSigningKey}
                    {onUnpublishSigningKey}
                    {onDeleteSigningKey}
                />
            {:else if activeTab === 'audit-log'}
                <AuditLogTab />
            {/if}
            {#if error}
                <div class="mt-6 rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                    {error}
                    {#if errorHelpHref}
                        <a class="ml-1 underline" href={errorHelpHref} target="_blank" rel="noreferrer">Learn about compatible passkeys</a>
                    {/if}
                </div>
            {:else if success}
                <div class="mt-6 rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/40 dark:text-emerald-200">
                    {success}
                </div>
            {/if}
    </div>
</div>
