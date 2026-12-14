<script lang="ts">
import AuditLogTab from '$components/AuditLogTab.svelte'
import Button from '$components/Button.svelte'
import CredentialsTab from '$components/CredentialsTab.svelte'
import FirewallTab from '$components/FirewallTab.svelte'
import Icon from '$components/Icon.svelte'
import NewVersionNotice from '$components/NewVersionNotice.svelte'
import PairDeviceDialog from '$components/PairDeviceDialog.svelte'
import PasswordTab from '$components/PasswordTab.svelte'
import RequestAuthTab from '$components/RequestAuthTab.svelte'
import SigningKeysTab from '$components/SigningKeysTab.svelte'
import UserTab from '$components/UserTab.svelte'

import { appVersion } from '$lib/app-version'
import type { PairingFlow } from '$lib/pairing-flow'
import { type SettingsTab, settingsTabSections, settingsTabs } from '$lib/settings-tabs'
import type { StoredKeysCheck } from '$lib/stored-keys'
import type {
    DerivedSigningKey,
    V2CredentialItem,
    V2PublishedSigningKey,
    V2RequestAuthMethods,
    V2RequestOIDCIssuer,
} from '$lib/v2-types'

interface Props {
    activeTab: SettingsTab
    onSelectTab: (tab: SettingsTab) => void
    availableVersion: string | null
    onDismissUpdate: () => void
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
    onChangePassword: (password: string, deviceCredentialIds: string[]) => Promise<void>
    onRemovePassword: (deviceCredentialIds: string[]) => Promise<void>
    onAddPasskey: (name: string) => Promise<void>
    onRenameCredential: (id: string, name: string) => Promise<void>
    onDeleteCredential: (id: string) => Promise<void>
    // Set when pairing isn't possible right now, with the reason to show
    pairingDisabledReason: string | null
    createPairingFlow: () => PairingFlow
    onDevicePaired: (deviceName: string) => Promise<void>
    onDeriveSigningKey: (keyLabel: string, algorithm: string) => Promise<DerivedSigningKey>
    onPublishSigningKey: (derived: DerivedSigningKey) => Promise<void>
    onUnpublishSigningKey: (id: string) => Promise<void>
    onDeleteSigningKey: (id: string) => Promise<void>
}

let {
    activeTab,
    onSelectTab,
    availableVersion,
    onDismissUpdate,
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
    onRenameCredential,
    onDeleteCredential,
    pairingDisabledReason,
    createPairingFlow,
    onDevicePaired,
    onDeriveSigningKey,
    onPublishSigningKey,
    onUnpublishSigningKey,
    onDeleteSigningKey,
}: Props = $props()

let mobileMenuOpen = $state(false)
let previousTab: SettingsTab | null = null
let pairingOpen = $state(false)

// Only passkeys are confirmed with WebAuthn, and each keeps its own password
let passkeyCount = $derived(credentials.filter((cred) => cred.type !== 'device').length)

function openPairing() {
    error = null
    success = null
    pairingOpen = true
}

async function handleDevicePaired(deviceName: string) {
    pairingOpen = false
    await onDevicePaired(deviceName)
}

// The tab comes from the URL, so it can also change through the browser's back and forward buttons
// Clear the previous tab's messages whenever it changes, so they don't show up on another tab
$effect(() => {
    const tab = activeTab
    const changed = previousTab !== null && previousTab !== tab
    previousTab = tab
    if (!changed) {
        return
    }
    mobileMenuOpen = false
    error = null
    success = null
})

function selectTab(tab: SettingsTab) {
    mobileMenuOpen = false
    onSelectTab(tab)
}

let activeTabMeta = $derived(settingsTabs.find((tab) => tab.id === activeTab) ?? settingsTabs[0])
const formattedVersion = appVersion === 'canary' || appVersion.startsWith('v') ? appVersion : `v${appVersion}`

// Classes for a menu item, shared by the mobile dropdown and the icon rail
function tabStateClass(id: SettingsTab): string {
    if (activeTab === id) {
        return 'bg-neutral-100 text-neutral-900 dark:bg-neutral-800 dark:text-neutral-50'
    }
    return 'text-neutral-500 hover:bg-neutral-50 hover:text-neutral-900 dark:text-neutral-400 dark:hover:bg-neutral-800/60 dark:hover:text-neutral-50'
}
</script>

<div class="flex flex-col gap-6 md:flex-row md:items-start md:gap-5">
    <aside class="flex flex-col md:sticky md:top-6 md:shrink-0">
        <!-- On small screens, the menu is a dropdown with labels, since tooltips need a pointer that can hover -->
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

        {#if mobileMenuOpen}
            <nav
                aria-label="Settings"
                class="mt-2 flex flex-col rounded-xl border border-neutral-200 bg-white p-3 md:hidden dark:border-neutral-800 dark:bg-neutral-900"
            >
                {#each settingsTabSections as section, sectionIdx (sectionIdx)}
                    <div
                        class={`flex flex-col gap-0.5 ${sectionIdx > 0 ? 'mt-2 border-t border-neutral-200 pt-2 dark:border-neutral-800' : ''}`}
                    >
                        {#each section as tab (tab.id)}
                            <Button
                                variant="unstyled"
                                size="none"
                                class={`flex w-full items-center justify-start gap-2 rounded-lg px-3 py-2 text-left text-[13px] font-medium transition ${tabStateClass(tab.id)}`}
                                ariaCurrent={activeTab === tab.id ? 'page' : undefined}
                                onclick={() => selectTab(tab.id)}
                            >
                                <Icon icon={tab.icon} title="" size="3.5" />
                                {tab.label}
                            </Button>
                        {/each}
                    </div>
                {/each}
            </nav>
        {/if}

        <!-- On larger screens, the menu is an icon rail, so the content gets the full width -->
        <nav
            aria-label="Settings"
            class="hidden flex-col items-center rounded-xl border border-neutral-200 bg-white p-1.5 md:flex dark:border-neutral-800 dark:bg-neutral-900"
        >
            {#each settingsTabSections as section, sectionIdx (sectionIdx)}
                <div
                    class={`flex flex-col items-center gap-1 ${sectionIdx > 0 ? 'mt-1.5 border-t border-neutral-200 pt-1.5 dark:border-neutral-800' : ''}`}
                >
                    {#each section as tab (tab.id)}
                        <span class="group relative">
                            <Button
                                variant="unstyled"
                                size="icon"
                                class={tabStateClass(tab.id)}
                                ariaLabel={tab.label}
                                ariaCurrent={activeTab === tab.id ? 'page' : undefined}
                                onclick={() => selectTab(tab.id)}
                            >
                                <Icon icon={tab.icon} title="" size="4" />
                            </Button>
                            <span
                                class="pointer-events-none absolute top-1/2 left-full z-10 ml-2 -translate-y-1/2 scale-95 whitespace-nowrap rounded-md bg-neutral-900 px-2 py-1 text-xs font-medium text-white opacity-0 shadow-md transition duration-150 group-hover:scale-100 group-hover:opacity-100 group-has-focus-visible:scale-100 group-has-focus-visible:opacity-100 dark:bg-neutral-100 dark:text-neutral-900"
                                aria-hidden="true"
                            >
                                {tab.label}
                            </span>
                        </span>
                    {/each}
                </div>
            {/each}
        </nav>
    </aside>

    <!-- Content area, with the new version notice above the tab, next to the menu -->
    <div class="flex min-w-0 flex-1 flex-col gap-4">
        {#if availableVersion}
            <NewVersionNotice currentVersion={formattedVersion} {availableVersion} onDismiss={onDismissUpdate} />
        {/if}
        <div class="rounded-xl border border-neutral-200 bg-white px-5 py-5 sm:px-6 sm:py-6 dark:border-neutral-800 dark:bg-neutral-900">
            {#if activeTab === 'user'}
                <UserTab
                    {userId}
                    {displayName}
                    {anchorFingerprint}
                    {requestKey}
                    {requestKeyEnabled}
                    {storedKeysCheck}
                    {busy}
                    {onUpdateDisplayName}
                    {onRetryStoredKeysCheck}
                />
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
            {:else if activeTab === 'firewall'}
                <FirewallTab
                    {allowedIpsText}
                    {busy}
                    {onAllowedIpsTextInput}
                    {onUpdateAllowedIps}
                />
            {:else if activeTab === 'password'}
                <PasswordTab
                    {hasPassword}
                    hasOtherPasskeys={passkeyCount > 1}
                    devices={credentials.filter((cred) => cred.type === 'device')}
                    {busy}
                    {onChangePassword}
                    {onRemovePassword}
                />
            {:else if activeTab === 'credentials'}
                <CredentialsTab
                    {credentials}
                    {busy}
                    {pairingDisabledReason}
                    {onAddPasskey}
                    {onRenameCredential}
                    {onDeleteCredential}
                    onPairDevice={openPairing}
                />
            {:else if activeTab === 'signing-keys'}
                <SigningKeysTab
                    {signingKeys}
                    {busy}
                    {onDeriveSigningKey}
                    {onPublishSigningKey}
                    {onUnpublishSigningKey}
                    {onDeleteSigningKey}
                />
            {:else if activeTab === 'audit-logs'}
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
</div>

<footer class="mt-8 flex flex-wrap items-center justify-center gap-x-2.5 gap-y-1 text-xs text-neutral-500 dark:text-neutral-400">
    <span class="mono font-medium text-neutral-700 dark:text-neutral-300">Revaulter {formattedVersion}</span>
    <span class="text-neutral-300 dark:text-neutral-700">·</span>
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
</footer>

{#if pairingOpen}
    <PairDeviceDialog
        createFlow={createPairingFlow}
        passwordRequired={hasPassword}
        onClose={() => {
            pairingOpen = false
        }}
        onPaired={handleDevicePaired}
    />
{/if}
