<script lang="ts">
import { tick } from 'svelte'
import Router, { push, replace, router } from 'svelte-spa-router'
import { wrap } from 'svelte-spa-router/wrap'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import Logo from '$components/Logo.svelte'
import PendingApprovalsView from '$components/PendingApprovalsView.svelte'
import SettingsRoute from '$components/SettingsRoute.svelte'

import type { PairingFlow } from '$lib/pairing-flow'
import { PendingRequestCards } from '$lib/pending-request-cards.svelte'
import { setReadyViewContext } from '$lib/ready-context'
import { defaultSettingsTab, isSettingsTab, settingsTabPath } from '$lib/settings-tabs'
import type { StoredKeysCheck } from '$lib/stored-keys'
import { UpdateCheck } from '$lib/update-check.svelte'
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
    onChangePassword: (password: string, deviceCredentialIds: string[]) => Promise<void>
    onDeleteCredential: (id: string) => Promise<void>
    pairingDisabledReason: string | null
    createPairingFlow: () => PairingFlow
    onDevicePaired: (deviceName: string) => Promise<void>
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
    onRemovePassword: (deviceCredentialIds: string[]) => Promise<void>
    onRenameCredential: (id: string, name: string) => Promise<void>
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
    onRetryStoredKeysCheck: () => Promise<void>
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
    onDeleteCredential,
    pairingDisabledReason,
    createPairingFlow,
    onDevicePaired,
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
    onRenameCredential,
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
    onRetryStoredKeysCheck,
    sessionLabel,
    settingsBusy,
    settingsError,
    settingsErrorHelpHref,
    settingsSuccess,
    signingKeys,
    userId,
}: Props = $props()

// Kept here rather than in the list, so the cards keep their state while Settings is open
const pendingRequestCards = new PendingRequestCards()
$effect(() => {
    pendingRequestCards.retain(pendingItems.map((item) => item.state))
})

const updateCheck = new UpdateCheck()
$effect(() => updateCheck.start())

setReadyViewContext({
    get allowedIpsText() {
        return allowedIpsText
    },
    get anchorFingerprint() {
        return anchorFingerprint
    },
    get availableVersion() {
        return updateCheck.notifiedVersion
    },
    get credentials() {
        return credentials
    },
    get displayName() {
        return displayName
    },
    get hasPassword() {
        return hasPassword
    },
    get pairingDisabledReason() {
        return pairingDisabledReason
    },
    get pendingItems() {
        return pendingItems
    },
    pendingRequestCards,
    get primaryKey() {
        return primaryKey
    },
    get requestKey() {
        return requestKey
    },
    get requestKeyEnabled() {
        return requestKeyEnabled
    },
    get requestOidcEnabled() {
        return requestOidcEnabled
    },
    get requestOidcIssuers() {
        return requestOidcIssuers
    },
    get settingsBusy() {
        return settingsBusy
    },
    get settingsError() {
        return settingsError
    },
    get settingsErrorHelpHref() {
        return settingsErrorHelpHref
    },
    get settingsSuccess() {
        return settingsSuccess
    },
    get signingKeys() {
        return signingKeys
    },
    get storedKeysCheck() {
        return storedKeysCheck
    },
    get userId() {
        return userId
    },
    onAddPasskey: (name) => onAddPasskey(name),
    onDismissUpdate: () => updateCheck.dismiss(),
    onAddRequestOIDCIssuer: (issuer) => onAddRequestOIDCIssuer(issuer),
    onAllowedIpsTextInput: (value) => onAllowedIpsTextInput(value),
    onChangePassword: (password, deviceCredentialIds) => onChangePassword(password, deviceCredentialIds),
    createPairingFlow: () => createPairingFlow(),
    onDeleteCredential: (id) => onDeleteCredential(id),
    onDeleteRequestOIDCIssuer: (id) => onDeleteRequestOIDCIssuer(id),
    onDeleteSigningKey: (id) => onDeleteSigningKey(id),
    onDeriveSigningKey: (keyLabel, algorithm) => onDeriveSigningKey(keyLabel, algorithm),
    onDevicePaired: (deviceName) => onDevicePaired(deviceName),
    onPublishSigningKey: (derived) => onPublishSigningKey(derived),
    onRegenerateRequestKey: () => onRegenerateRequestKey(),
    onRemoveItem: (state) => onRemoveItem(state),
    onRemovePassword: (deviceCredentialIds) => onRemovePassword(deviceCredentialIds),
    onRenameCredential: (id, name) => onRenameCredential(id, name),
    onRetryStoredKeysCheck: () => onRetryStoredKeysCheck(),
    onSetRequestAuthMethods: (methods) => onSetRequestAuthMethods(methods),
    onUnpublishSigningKey: (id) => onUnpublishSigningKey(id),
    onUpdateAllowedIps: () => onUpdateAllowedIps(),
    onUpdateDisplayName: (name) => onUpdateDisplayName(name),
})

const routes = {
    '/': PendingApprovalsView,
    // Settings without a tab opens the default one, so each tab has a single URL
    '/settings': wrap({
        component: SettingsRoute,
        conditions: [
            () => {
                void replace(settingsTabPath(defaultSettingsTab))
                return false
            },
        ],
    }),
    // Unknown tabs go back to the list, like any other unknown path
    '/settings/:tab': wrap({
        component: SettingsRoute,
        conditions: [
            (detail) => {
                if (isSettingsTab(detail.params?.tab)) {
                    return true
                }
                void replace('/')
                return false
            },
        ],
    }),
    '*': wrap({
        component: PendingApprovalsView,
        conditions: [
            () => {
                void replace('/')
                return false
            },
        ],
    }),
}

let settingsButton: HTMLButtonElement | undefined = $state()
let settingsPageOpen = $derived(router.location === '/settings' || router.location.startsWith('/settings/'))

async function openSettingsPage() {
    if (!settingsPageOpen) {
        await push(settingsTabPath(defaultSettingsTab))
    }
}

async function closeSettingsPage() {
    if (settingsPageOpen) {
        await push('/')
    }
    await tick()
    settingsButton?.focus()
}
</script>

<div class="mx-auto w-full max-w-230 px-6 pt-12 pb-32">
    <!-- Header -->
    <div class={`${settingsPageOpen ? 'mb-6 items-center' : 'mb-10 items-start'} flex justify-between gap-4`}>
        <div>
            <div class={`${settingsPageOpen ? '' : 'mb-4 '}inline-flex items-center gap-2.5`}>
                {#if settingsPageOpen}
                    <!-- The logo leads back to the list, like the close button -->
                    <Button
                        variant="unstyled"
                        size="none"
                        ariaLabel="Back to pending approvals"
                        onclick={() => void closeSettingsPage()}
                    >
                        <Logo size={38} />
                    </Button>
                {:else}
                    <Logo size={38} />
                {/if}
                <h1 class="text-lg sm:text-3xl font-semibold leading-tigh tracking-tight text-neutral-950 dark:text-neutral-50">
                    {settingsPageOpen ? 'Settings' : 'Pending approvals'}
                </h1>
            </div>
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
                            onclick={() => void closeSettingsPage()}
                        >
                            <Icon icon="x" title="Close" size="4" />
                        </Button>
                        <span class="pointer-events-none absolute top-full right-0 z-10 mt-2 scale-95 whitespace-nowrap rounded-md bg-neutral-900 px-2 py-1 text-xs font-medium text-white opacity-0 shadow-md transition duration-150 group-hover:scale-100 group-hover:opacity-100 dark:bg-neutral-100 dark:text-neutral-900">
                            Close
                        </span>
                    </span>
                {:else}
                    <span class="group relative">
                        <Button
                            bind:ref={settingsButton}
                            variant="icon"
                            size="icon"
                            class="relative"
                            ariaLabel={updateCheck.notifiedVersion ? 'Open settings, update available' : 'Open settings'}
                            onclick={() => void openSettingsPage()}
                        >
                            <Icon icon="settings" title="Settings" size="4" />
                            {#if updateCheck.notifiedVersion}
                                <span
                                    class="absolute top-1.5 right-1.5 h-2 w-2 rounded-full bg-yellow-500 ring-2 ring-white dark:ring-neutral-900"
                                    aria-hidden="true"
                                ></span>
                            {/if}
                        </Button>
                        <span class="pointer-events-none absolute top-full left-1/2 z-10 mt-2 -translate-x-1/2 scale-95 whitespace-nowrap rounded-md bg-neutral-900 px-2 py-1 text-xs font-medium text-white opacity-0 shadow-md transition duration-150 group-hover:scale-100 group-hover:opacity-100 dark:bg-neutral-100 dark:text-neutral-900">
                            {updateCheck.notifiedVersion ? 'Settings · Update available' : 'Settings'}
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

    <Router {routes} />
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
