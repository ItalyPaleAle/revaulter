<script lang="ts">
import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import Logo from '$components/Logo.svelte'
import PendingItem from '$components/PendingItem.svelte'
import SettingsView from '$components/SettingsView.svelte'

import type { StoredKeysCheck } from '$lib/stored-keys'
import type {
    DerivedSigningKey,
    V2CredentialItem,
    V2PendingRequestItem,
    V2PublishedSigningKey,
    V2RequestAuthMethods,
    V2RequestOIDCIssuer,
} from '$lib/v2-types'

interface Props {
    allowedIpsText: string
    credentials: V2CredentialItem[]
    displayName: string
    hasPassword: boolean
    listConnected: boolean
    onAddPasskey: (name: string) => Promise<void>
    onAllowedIpsTextInput: (value: string) => void
    onChangePassword: (password: string) => Promise<void>
    onDeletePasskey: (id: string) => Promise<void>
    onDeleteSigningKey: (id: string) => Promise<void>
    onDeriveSigningKey: (keyLabel: string, algorithm: string) => Promise<DerivedSigningKey>
    onLogout: () => Promise<void>
    onPublishSigningKey: (derived: DerivedSigningKey) => Promise<void>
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
    onRemoveItem: (state: string) => void
    onRemovePassword: () => Promise<void>
    onRetryStoredKeysCheck: () => Promise<void>
    onRenamePasskey: (id: string, name: string) => Promise<void>
    onUnpublishSigningKey: (id: string) => Promise<void>
    onUpdateAllowedIps: () => Promise<void>
    onUpdateDisplayName: (name: string) => Promise<void>
    pageError: string | null
    pendingItems: V2PendingRequestItem[]
    primaryKey: Uint8Array | null
    requestKey: string
    requestKeyEnabled: boolean
    requestOidcEnabled: boolean
    requestOidcIssuers: V2RequestOIDCIssuer[]
    anchorFingerprint: string
    storedKeysCheck: StoredKeysCheck
    sessionLabel: string
    settingsBusy: boolean
    settingsError: string | null
    settingsErrorHelpHref: string | null
    settingsSuccess: string | null
    signingKeys: V2PublishedSigningKey[]
    userId: string
}

let {
    allowedIpsText,
    credentials,
    displayName,
    hasPassword,
    listConnected,
    onAddPasskey,
    onAllowedIpsTextInput,
    onChangePassword,
    onDeletePasskey,
    onDeleteSigningKey,
    onDeriveSigningKey,
    onLogout,
    onPublishSigningKey,
    onRegenerateRequestKey,
    onSetRequestAuthMethods,
    onAddRequestOIDCIssuer,
    onDeleteRequestOIDCIssuer,
    onRemoveItem,
    onRemovePassword,
    onRetryStoredKeysCheck,
    onRenamePasskey,
    onUnpublishSigningKey,
    onUpdateAllowedIps,
    onUpdateDisplayName,
    pageError,
    pendingItems,
    primaryKey,
    requestKey,
    requestKeyEnabled,
    requestOidcEnabled,
    requestOidcIssuers,
    anchorFingerprint,
    storedKeysCheck,
    sessionLabel,
    settingsBusy,
    settingsError,
    settingsErrorHelpHref,
    settingsSuccess,
    signingKeys,
    userId,
}: Props = $props()

function isSettingsPath(pathname: string): boolean {
    return pathname === '/settings' || pathname === '/settings/'
}

let settingsPageOpen = $state(false)
let settingsButton: HTMLButtonElement | undefined = $state()
let bulkAction = $state<{ id: number; action: 'confirm' | 'cancel' } | null>(null)
let itemConfirmStatuses = $state<Record<string, 'loading' | 'ready' | 'unavailable'>>({})
let now = $state(Date.now())
let bulkActionId = 0

// Approvals stay disabled until the keys the server stores are confirmed to be the ones derived from the passkey
let confirmBlocked = $derived(storedKeysCheck.status !== 'ok')
let confirmAllDisabled = $derived.by(() => {
    if (confirmBlocked || !primaryKey || pendingItems.length === 0) {
        return true
    }
    let readyCount = 0
    for (const item of pendingItems) {
        const status = itemConfirmStatuses[item.state] ?? 'loading'
        if (status === 'loading') {
            return true
        }
        if (status === 'ready') {
            readyCount += 1
        }
    }
    return readyCount === 0
})

$effect(() => {
    if (typeof window !== 'undefined' && isSettingsPath(window.location.pathname)) {
        window.history.replaceState({}, '', '/')
    }
    const id = setInterval(() => {
        now = Date.now()
    }, 5000)
    return () => clearInterval(id)
})

function handlePopState() {
    settingsPageOpen = isSettingsPath(window.location.pathname)
}

function openSettingsPage() {
    if (typeof window !== 'undefined' && !isSettingsPath(window.location.pathname)) {
        window.history.pushState({}, '', '/settings')
    }
    settingsPageOpen = true
}

function closeSettingsPage() {
    if (typeof window !== 'undefined' && isSettingsPath(window.location.pathname)) {
        window.history.pushState({}, '', '/')
    }
    settingsPageOpen = false
    settingsButton?.focus()
}

function handleItemConfirmStatusChange(state: string, status: 'loading' | 'ready' | 'unavailable' | undefined) {
    if (status === undefined) {
        delete itemConfirmStatuses[state]
        return
    }
    if (itemConfirmStatuses[state] === status) {
        return
    }
    itemConfirmStatuses[state] = status
}

function approveAll() {
    if (confirmAllDisabled) {
        return
    }

    bulkActionId += 1
    bulkAction = { id: bulkActionId, action: 'confirm' }
}

function rejectAll() {
    bulkActionId += 1
    bulkAction = { id: bulkActionId, action: 'cancel' }
}
</script>

<svelte:window onpopstate={handlePopState} />

<div class="mx-auto w-full max-w-230 px-6 pt-12 pb-32">
    <!-- Header -->
    <div class={`${settingsPageOpen ? 'mb-6 items-center' : 'mb-10 items-start'} flex justify-between gap-4`}>
        <div>
            <h1 class={`${settingsPageOpen ? '' : 'mb-4 '}inline-flex items-center gap-2.5`}>
                <Logo size={38} />
                <span class="text-lg sm:text-3xl font-semibold leading-tigh tracking-tight text-neutral-950 dark:text-neutral-50">
                    {settingsPageOpen ? 'Settings' : 'Pending approvals'}
                </span>
            </h1>
            {#if !settingsPageOpen}
                <p class="text-sm text-neutral-500 dark:text-neutral-400">
                    Review inbound encrypt, decrypt, and signing requests for
                    <span class="mono text-neutral-900 dark:text-neutral-100">{sessionLabel}</span>.
                </p>
            {/if}
        </div>

        <div class="flex flex-col items-end gap-4">
            <div class="flex items-center gap-2">
                {#if settingsPageOpen}
                    <span class="group relative">
                        <Button
                            variant="icon"
                            size="icon"
                            ariaLabel="Close settings"
                            onclick={closeSettingsPage}
                        >
                            <Icon icon="arrow-left" title="Back" size="4" />
                        </Button>
                        <span class="pointer-events-none absolute top-full right-0 z-10 mt-2 scale-95 whitespace-nowrap rounded-md bg-neutral-900 px-2 py-1 text-xs font-medium text-white opacity-0 shadow-md transition duration-150 group-hover:scale-100 group-hover:opacity-100 dark:bg-neutral-100 dark:text-neutral-900">
                            Back
                        </span>
                    </span>
                {:else}
                    <span class="group relative">
                        <Button
                            bind:ref={settingsButton}
                            variant="icon"
                            size="icon"
                            ariaLabel="Open settings"
                            onclick={openSettingsPage}
                        >
                            <Icon icon="settings" title="Settings" size="4" />
                        </Button>
                        <span class="pointer-events-none absolute top-full left-1/2 z-10 mt-2 -translate-x-1/2 scale-95 whitespace-nowrap rounded-md bg-neutral-900 px-2 py-1 text-xs font-medium text-white opacity-0 shadow-md transition duration-150 group-hover:scale-100 group-hover:opacity-100 dark:bg-neutral-100 dark:text-neutral-900">
                            Settings
                        </span>
                    </span>
                    <span class="group relative">
                        <Button
                            variant="icon"
                            size="icon"
                            ariaLabel="Sign out"
                            onclick={() => void onLogout()}
                        >
                            <Icon icon="log-out" title="Sign out" size="4" />
                        </Button>
                        <span class="pointer-events-none absolute top-full right-0 z-10 mt-2 scale-95 whitespace-nowrap rounded-md bg-neutral-900 px-2 py-1 text-xs font-medium text-white opacity-0 shadow-md transition duration-150 group-hover:scale-100 group-hover:opacity-100 dark:bg-neutral-100 dark:text-neutral-900">
                            Sign out
                        </span>
                    </span>
                {/if}
            </div>
            {#if !settingsPageOpen}
                <!-- Live status -->
                <div class="inline-flex items-center gap-2 text-xs text-neutral-500 dark:text-neutral-400">
                    {#if listConnected}
                        <span class="h-1.5 w-1.5 rounded-full bg-emerald-500 live-dot"></span>
                        Connected
                    {:else}
                        <span class="h-1.5 w-1.5 rounded-full bg-neutral-400 dark:bg-neutral-600"></span>
                        Connecting…
                    {/if}
                </div>
            {/if}
        </div>
    </div>

    {#if pageError}
        <div class="mb-4 rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
            {pageError}
        </div>
    {/if}

    {#if settingsPageOpen}
        <SettingsView
            {userId}
            {displayName}
            {requestKey}
            {requestKeyEnabled}
            {requestOidcEnabled}
            {requestOidcIssuers}
            {anchorFingerprint}
            {storedKeysCheck}
            {onRetryStoredKeysCheck}
            {allowedIpsText}
            {hasPassword}
            {credentials}
            {signingKeys}
            busy={settingsBusy}
            error={settingsError}
            errorHelpHref={settingsErrorHelpHref}
            success={settingsSuccess}
            {onUpdateDisplayName}
            {onRegenerateRequestKey}
            {onSetRequestAuthMethods}
            {onAddRequestOIDCIssuer}
            {onDeleteRequestOIDCIssuer}
            {onAllowedIpsTextInput}
            {onUpdateAllowedIps}
            {onChangePassword}
            {onRemovePassword}
            {onAddPasskey}
            {onRenamePasskey}
            {onDeletePasskey}
            {onDeriveSigningKey}
            {onPublishSigningKey}
            {onUnpublishSigningKey}
            {onDeleteSigningKey}
        />
    {:else}
        {#if storedKeysCheck.status === 'mismatch'}
            <div role="alert" class="mb-4 rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-3 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                <div class="mb-1 flex items-center gap-1.5 font-medium">
                    <Icon icon="triangle-alert" title="" size="4" />
                    Approvals are disabled
                </div>
                <p>
                    The keys the server stores for your account don't match the keys from your passkey ({storedKeysCheck.problems.join(', ')}).
                    Someone with access to the server may have changed them to read your requests.
                    Don't trust this server in the CLI until you find out why.
                </p>
            </div>
        {:else if storedKeysCheck.status === 'error'}
            <div role="alert" class="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-900 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200">
                <span>Approvals are paused because the keys the server stores for your account couldn't be checked: {storedKeysCheck.message}</span>
                <Button variant="secondary" size="sm" onclick={() => void onRetryStoredKeysCheck()}>
                    <Icon icon="refresh-cw" title="" size="3.5" />
                    Retry
                </Button>
            </div>
        {/if}

        <!-- Message list -->
        {#if pendingItems.length === 0}
            <div class="rounded-xl border border-dashed border-neutral-300 bg-white px-6 py-20 text-center dark:border-neutral-700 dark:bg-neutral-900">
                <div class="mx-auto mb-4 inline-flex h-11 w-11 items-center justify-center rounded-[11px] bg-neutral-100 text-neutral-500 dark:bg-neutral-800 dark:text-neutral-400">
                    <Icon icon="check" title="" size="5" />
                </div>
                <div class="mb-1 text-[15px] font-medium text-neutral-900 dark:text-neutral-50">All clear</div>
                <div class="mx-auto max-w-xs text-sm text-neutral-500 dark:text-neutral-400">
                    New approvals will appear here as soon as they are assigned to you.
                </div>
                <div class="mx-auto mt-8 max-w-sm border-t border-neutral-200 pt-6 text-sm text-neutral-500 dark:border-neutral-800 dark:text-neutral-400">
                    New to Revaulter? Visit the
                    <a
                        href="https://revaulter.italypaleale.me"
                        target="_blank"
                        class="inline-flex items-center gap-1 font-medium text-neutral-900 underline-offset-2 hover:underline dark:text-neutral-100"
                    >
                        documentation
                        <Icon icon="arrow-right" title="" size="3.5" />
                    </a>
                    for getting started guides and documentation.
                </div>
            </div>
        {:else}
            <div class="overflow-hidden rounded-xl border border-neutral-200 bg-white dark:border-neutral-800 dark:bg-neutral-900">
                {#if pendingItems.length > 1}
                    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-neutral-200 bg-neutral-50 px-4 py-3 dark:border-neutral-800 dark:bg-neutral-900/70">
                        <div class="text-xs font-medium text-neutral-500 dark:text-neutral-400">
                            {pendingItems.length} pending approvals
                        </div>
                        <div class="flex items-center gap-2">
                            <Button variant="primary" size="sm" disabled={confirmAllDisabled} onclick={approveAll}>
                                <Icon icon="check" title="" size="3.5" />
                                Confirm all
                            </Button>
                            <Button variant="ghost" size="sm" onclick={rejectAll}>
                                <Icon icon="x" title="" size="3.5" />
                                Decline all
                            </Button>
                        </div>
                    </div>
                {/if}
                {#each pendingItems as item, idx (item.state)}
                    {#if primaryKey}
                        <div class={idx === 0 ? '' : 'border-t border-neutral-200 dark:border-neutral-800'}>
                            <PendingItem
                                {bulkAction}
                                {confirmBlocked}
                                {item}
                                {now}
                                {primaryKey}
                                {userId}
                                onConfirmStatusChange={handleItemConfirmStatusChange}
                                onRemoved={onRemoveItem}
                            />
                        </div>
                    {/if}
                {/each}
            </div>
        {/if}
    {/if}
</div>

<style>
    .live-dot {
        animation: pulse-ring 2s ease-in-out infinite;
    }

    @media (prefers-reduced-motion: reduce) {
        .live-dot {
            animation: none;
        }
    }
</style>
