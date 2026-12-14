<script lang="ts">
import { push } from 'svelte-spa-router'

import SettingsView from '$components/SettingsView.svelte'

import { getReadyViewContext } from '$lib/ready-context'
import { defaultSettingsTab, isSettingsTab, type SettingsTab, settingsTabPath } from '$lib/settings-tabs'

interface Props {
    params?: Record<string, string | null> | null
}

const { params }: Props = $props()

const ctx = getReadyViewContext()

// The route only matches known tabs, so the fallback is only a safeguard
let activeTab = $derived.by<SettingsTab>(() => {
    const tab = params?.tab
    return isSettingsTab(tab) ? tab : defaultSettingsTab
})

function selectTab(tab: SettingsTab) {
    if (tab !== activeTab) {
        void push(settingsTabPath(tab))
    }
}
</script>

<SettingsView
    {activeTab}
    onSelectTab={selectTab}
    availableVersion={ctx.availableVersion}
    onDismissUpdate={ctx.onDismissUpdate}
    userId={ctx.userId}
    displayName={ctx.displayName}
    requestKey={ctx.requestKey}
    requestKeyEnabled={ctx.requestKeyEnabled}
    requestOidcEnabled={ctx.requestOidcEnabled}
    requestOidcIssuers={ctx.requestOidcIssuers}
    anchorFingerprint={ctx.anchorFingerprint}
    storedKeysCheck={ctx.storedKeysCheck}
    onRetryStoredKeysCheck={ctx.onRetryStoredKeysCheck}
    allowedIpsText={ctx.allowedIpsText}
    hasPassword={ctx.hasPassword}
    credentials={ctx.credentials}
    signingKeys={ctx.signingKeys}
    busy={ctx.settingsBusy}
    error={ctx.settingsError}
    errorHelpHref={ctx.settingsErrorHelpHref}
    success={ctx.settingsSuccess}
    onUpdateDisplayName={ctx.onUpdateDisplayName}
    onRegenerateRequestKey={ctx.onRegenerateRequestKey}
    onSetRequestAuthMethods={ctx.onSetRequestAuthMethods}
    onAddRequestOIDCIssuer={ctx.onAddRequestOIDCIssuer}
    onDeleteRequestOIDCIssuer={ctx.onDeleteRequestOIDCIssuer}
    onAllowedIpsTextInput={ctx.onAllowedIpsTextInput}
    onUpdateAllowedIps={ctx.onUpdateAllowedIps}
    onChangePassword={ctx.onChangePassword}
    onRemovePassword={ctx.onRemovePassword}
    onAddPasskey={ctx.onAddPasskey}
    onRenameCredential={ctx.onRenameCredential}
    onDeleteCredential={ctx.onDeleteCredential}
    pairingDisabledReason={ctx.pairingDisabledReason}
    createPairingFlow={ctx.createPairingFlow}
    onDevicePaired={ctx.onDevicePaired}
    onDeriveSigningKey={ctx.onDeriveSigningKey}
    onPublishSigningKey={ctx.onPublishSigningKey}
    onUnpublishSigningKey={ctx.onUnpublishSigningKey}
    onDeleteSigningKey={ctx.onDeleteSigningKey}
/>
