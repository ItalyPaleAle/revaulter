<script lang="ts">
import SettingsView from '$components/SettingsView.svelte'

import { getReadyViewContext } from '$lib/ready-context'

const ctx = getReadyViewContext()
</script>

<SettingsView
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
    onRenamePasskey={ctx.onRenamePasskey}
    onDeletePasskey={ctx.onDeletePasskey}
    onDeriveSigningKey={ctx.onDeriveSigningKey}
    onPublishSigningKey={ctx.onPublishSigningKey}
    onUnpublishSigningKey={ctx.onUnpublishSigningKey}
    onDeleteSigningKey={ctx.onDeleteSigningKey}
/>
