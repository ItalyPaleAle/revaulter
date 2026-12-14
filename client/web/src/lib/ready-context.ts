import { getContext, setContext } from 'svelte'

import type { PairingFlow } from '$lib/pairing-flow'
import type { PendingRequestCards } from '$lib/pending-request-cards.svelte'
import type { StoredKeysCheck } from '$lib/stored-keys'
import type {
    DerivedSigningKey,
    V2CredentialItem,
    V2PendingRequestItem,
    V2PublishedSigningKey,
    V2RequestAuthMethods,
    V2RequestOIDCIssuer,
} from '$lib/v2-types'

const READY_VIEW_CONTEXT_KEY = Symbol('ready-view')

export interface ReadyViewContext {
    readonly allowedIpsText: string
    readonly anchorFingerprint: string
    readonly availableVersion: string | null
    readonly credentials: V2CredentialItem[]
    readonly displayName: string
    readonly hasPassword: boolean
    // Set when pairing isn't possible right now, with the reason to show
    readonly pairingDisabledReason: string | null
    readonly pendingItems: V2PendingRequestItem[]
    readonly pendingRequestCards: PendingRequestCards
    readonly primaryKey: Uint8Array | null
    readonly requestKey: string
    readonly requestKeyEnabled: boolean
    readonly requestOidcEnabled: boolean
    readonly requestOidcIssuers: V2RequestOIDCIssuer[]
    readonly settingsBusy: boolean
    readonly settingsError: string | null
    readonly settingsErrorHelpHref: string | null
    readonly settingsSuccess: string | null
    readonly signingKeys: V2PublishedSigningKey[]
    readonly storedKeysCheck: StoredKeysCheck
    readonly userId: string
    onAddPasskey: (name: string) => Promise<void>
    onDismissUpdate: () => void
    onAddRequestOIDCIssuer: (issuer: {
        displayName: string
        issuer: string
        audience: string
        subject: string
        jwksUrl: string
    }) => Promise<boolean>
    onAllowedIpsTextInput: (value: string) => void
    // deviceCredentialIds are the paired devices the user chose to update too
    onChangePassword: (password: string, deviceCredentialIds: string[]) => Promise<void>
    // Creates a pairing session's flow from the unlocked keys
    createPairingFlow: () => PairingFlow
    onDeleteCredential: (id: string) => Promise<void>
    onDeleteRequestOIDCIssuer: (id: string) => Promise<void>
    onDeleteSigningKey: (id: string) => Promise<void>
    onDeriveSigningKey: (keyLabel: string, algorithm: string) => Promise<DerivedSigningKey>
    onDevicePaired: (deviceName: string) => Promise<void>
    onPublishSigningKey: (derived: DerivedSigningKey) => Promise<void>
    onRegenerateRequestKey: () => Promise<void>
    onRemoveItem: (state: string) => void
    onRemovePassword: (deviceCredentialIds: string[]) => Promise<void>
    onRenameCredential: (id: string, name: string) => Promise<void>
    onRetryStoredKeysCheck: () => Promise<void>
    onSetRequestAuthMethods: (methods: V2RequestAuthMethods) => Promise<void>
    onUnpublishSigningKey: (id: string) => Promise<void>
    onUpdateAllowedIps: () => Promise<void>
    onUpdateDisplayName: (name: string) => Promise<void>
}

export function setReadyViewContext(ctx: ReadyViewContext): void {
    setContext(READY_VIEW_CONTEXT_KEY, ctx)
}

export function getReadyViewContext(): ReadyViewContext {
    return getContext<ReadyViewContext>(READY_VIEW_CONTEXT_KEY)
}
