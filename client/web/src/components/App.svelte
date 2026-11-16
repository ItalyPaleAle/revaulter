<script lang="ts">
import { onMount } from 'svelte'

import AuthAccessView from '$components/AuthAccessView.svelte'
import AuthSetupView from '$components/AuthSetupView.svelte'
import PasskeyConfirmModal from '$components/PasskeyConfirmModal.svelte'
import ReadyView from '$components/ReadyView.svelte'
import UpdateAvailable from '$components/UpdateAvailable.svelte'
import { appVersion, getServerVersion, reloadWithLatestClient, versionsMatch } from '$lib/app-version'
import { argon2idCost } from '$lib/argon2id-cost'
import {
    computeSigningKeyThumbprint,
    deriveSigningKeyPair,
    deriveWrappingKey,
    generatePrimaryKey,
    parseWrappedPrimaryKeyEnvelope,
    signingJwkToPem,
    signingJwkToSshPublicKey,
    signSigningKeyPossession,
    unwrapPrimaryKey,
    wrapPrimaryKey,
} from '$lib/crypto'
import {
    type AnchorKeyPair,
    anchorEs384JwkToString,
    anchorFingerprint,
    anchorMldsa87PubToString,
    generateAnchorKeyPair,
    PUBKEY_BUNDLE_VERSION,
    SIGNING_KEY_PUBLICATION_VERSION,
    serializeAnchorSecret,
    signCredentialAttestationHybrid,
    signSigningKeyPublicationHybrid,
    signWrappedKeyUpdateHybrid,
    unwrapAnchorKey,
    wrapAnchorKey,
} from '$lib/crypto-anchor'
import { KEY_LABEL_RULES, normalizeKeyLabel } from '$lib/key-label'
import { ResponseNotOkError } from '$lib/request'
import { findStoredKeyMismatches, type StoredKeysCheck, signRequestEncKeyBundle } from '$lib/stored-keys'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import {
    v2AddCredentialBegin,
    v2AddCredentialFinish,
    v2AddRequestOIDCIssuer,
    v2CreateSigningKey,
    v2DeleteCredential,
    v2DeleteRequestOIDCIssuer,
    v2DeleteSigningKey,
    v2FinalizeSignup,
    v2ListCredentials,
    v2ListSigningKeys,
    v2ListStream,
    v2LoginBegin,
    v2LoginFinish,
    v2Logout,
    v2PubkeyBundle,
    v2ReauthBegin,
    v2RegenerateRequestKey,
    v2RegisterBegin,
    v2RegisterFinish,
    v2RenameCredential,
    v2Session,
    v2SetAllowedIPs,
    v2SetPubkeyBundle,
    v2SetRequestAuthMethods,
    v2SetSigningKeyPublished,
    v2UpdateDisplayName,
    v2UpdateWrappedKey,
} from '$lib/v2-api'
import type {
    Argon2idCost,
    DerivedSigningKey,
    V2AuthSessionInfo,
    V2CredentialItem,
    V2PendingRequestItem,
    V2PublishedSigningKey,
    V2ReauthAction,
    V2ReauthAssertion,
    V2RequestAuthMethods,
    V2SessionResponse,
    V2SigningKeyPublicationProof,
} from '$lib/v2-types'
import { PrfUnavailableError, webauthnLoginWithPrf, webauthnReauthenticate, webauthnRegister } from '$lib/webauthn'

type UIState = 'boot' | 'signin' | 'signup' | 'password-login' | 'password-setup' | 'ready'

const missingPrfError = 'Authenticator did not return PRF output'
const signupMissingPrfError =
    'This passkey does not support the PRF extension Revaulter needs to protect your local keys. Sign up with a PRF-capable passkey or use a browser and authenticator that support WebAuthn PRF.'
const addPasskeyMissingPrfError =
    'This passkey does not support the PRF extension Revaulter needs to protect your local keys. Add a PRF-capable passkey or use a browser and authenticator that support WebAuthn PRF.'
const prfHelpHref = 'https://revaulter.italypaleale.me/docs/what-is-revaulter/#supported-passkeys'

let uiState = $state<UIState>('boot')
let serverVersion = $state<string | null>(null)
let authBusy = $state(false)
let authError = $state<string | null>(null)
let pageError = $state<string | null>(null)
let signupDisabled = $state(false)

let displayName = $state('')
let passwordInput = $state('')
let loginWrappedPrimaryKey = $state<string | null>(null)
// The credential ID (base64url) of the currently signed-in passkey
let sessionCredentialId = $state<string | null>(null)
let loginWrappedKeyStale = $state(false)
// The plaintext password is kept in memory while the session is active adding passkeys and the changing password can wrap new keys without re-prompting
let sessionPassword = $state<string | null>(null)
let allowedIpsText = $state('')
let settingsBusy = $state(false)
let settingsError = $state<string | null>(null)
let settingsSuccess = $state<string | null>(null)
// Set while the user confirms a sensitive action with a passkey
// Message of the passkey dialog, which is shown while the browser asks for a passkey
let passkeyPrompt = $state<string | null>(null)
const authErrorHelpHref = $derived(authError === signupMissingPrfError ? prfHelpHref : null)
const settingsErrorHelpHref = $derived(settingsError === addPasskeyMissingPrfError ? prfHelpHref : null)
let credentials = $state<V2CredentialItem[]>([])
let signingKeys = $state<V2PublishedSigningKey[]>([])
let hasPassword = $state(false)

let session = $state<V2SessionResponse | null>(null)
let prfSecret = $state<Uint8Array | null>(null)
let primaryKey = $state<Uint8Array | null>(null)
// Unwrapped hybrid anchor keypair for the current session
// Used to sign attestations when adding new credentials
let sessionAnchor = $state<AnchorKeyPair | null>(null)
// Wrapped anchor blob returned by the login finish response, unwrapped once we have the wrapping key
let loginWrappedAnchorKey = $state<string | null>(null)
// Public key (SPKI, base64url) of a freshly-registered credential
// Held briefly until the matching finalize step consumes it
let pendingCredentialPublicKeyHash = $state<string | null>(null)
// Anchor fingerprint computed from the anchor unwrapped with the passkey, never taken from the server
let localAnchorFingerprint = $state('')
// Result of checking the keys the server stores against the ones derived from the passkey
// Approvals stay disabled until it's ok
let storedKeysCheck = $state<StoredKeysCheck>({ status: 'idle' })
// Incremented when a check starts or the session ends, so a check that finishes late doesn't overwrite newer state
let storedKeysCheckRun = 0

let items = $state<Record<string, V2PendingRequestItem>>({})
let listConnected = $state(false)
let stopStream: (() => Promise<void>) | null = null
let awaitingReadySessionRefresh = $state(false)

onMount(() => {
    void initialize()
    return () => {
        teardownListStream()
    }
})

async function initialize() {
    authError = null
    pageError = null

    try {
        const currentServerVersion = await getServerVersion()
        if (!versionsMatch(appVersion, currentServerVersion)) {
            serverVersion = currentServerVersion
            return
        }

        await v2Session()

        // While sessions could survive page reloads, but the PRF secret is intentionally kept in memory only
        // We remove the session state too
        clearLocalAuthState()
        authError = 'Session exists but local key material is missing. Sign in again to continue.'
        uiState = 'signin'
    } catch (err) {
        if (err instanceof ResponseNotOkError) {
            if (err.statusCode === 401) {
                uiState = 'signin'
                return
            }
        }

        pageError = err instanceof Error ? err.message : String(err)
        uiState = 'signin'
    }
}

async function reloadForUpdate(): Promise<void> {
    if (!serverVersion) {
        return
    }

    await reloadWithLatestClient()
}

function toSessionResponse(authSession: V2AuthSessionInfo): V2SessionResponse {
    return {
        authenticated: true,
        userId: authSession.userId,
        displayName: authSession.displayName,
        requestKey: authSession.requestKey,
        requestKeyEnabled: authSession.requestKeyEnabled,
        requestOidcEnabled: authSession.requestOidcEnabled,
        requestOidcIssuers: authSession.requestOidcIssuers ?? [],
        anchorFingerprint: authSession.anchorFingerprint,
        wrappedKeyEpoch: authSession.wrappedKeyEpoch,
        credentialWrappedKeyEpoch: authSession.credentialWrappedKeyEpoch,
        pubkeyBundleVersion: authSession.pubkeyBundleVersion,
        allowedIps: authSession.allowedIps,
        ttl: authSession.ttl,
    }
}

function setPrfSecret(v: Uint8Array) {
    prfSecret = v
}

async function teardownListStream() {
    const stop = stopStream
    if (stop) {
        await stop()
    }
    stopStream = null
    listConnected = false
}

function clearLocalAuthState() {
    void teardownListStream()
    session = null
    prfSecret = null
    primaryKey = null
    sessionAnchor = null
    loginWrappedAnchorKey = null
    pendingCredentialPublicKeyHash = null
    loginWrappedPrimaryKey = null
    sessionCredentialId = null
    loginWrappedKeyStale = false
    sessionPassword = null
    allowedIpsText = ''
    settingsError = null
    settingsSuccess = null
    signingKeys = []
    storedKeysCheckRun++
    localAnchorFingerprint = ''
    storedKeysCheck = { status: 'idle' }
}

function enterReadyView() {
    uiState = 'ready'
    passwordInput = ''
    authError = null
    settingsError = null
    settingsSuccess = null
    allowedIpsText = session?.allowedIps.join('\n') ?? ''
    startListStream()
    void doLoadCredentials()
    void doLoadSigningKeys()
    void checkStoredKeys()
}

// Checks that the keys the server stores, which it presents to the CLI, are the ones derived from the passkey
// A server or database that swapped them could read the requests that the CLI encrypts
async function checkStoredKeys() {
    storedKeysCheckRun++
    const run = storedKeysCheckRun
    const userId = session?.userId
    const serverFingerprint = session?.anchorFingerprint
    const pk = primaryKey
    const anchor = sessionAnchor

    localAnchorFingerprint = ''
    if (!userId || !pk) {
        storedKeysCheck = { status: 'error', message: 'Your keys are not unlocked' }
        return
    }
    if (!anchor) {
        // Every passkey stores a wrapped anchor, so a missing one means the server's data was changed
        storedKeysCheck = { status: 'mismatch', problems: ['anchor key wrapped for this passkey'] }
        return
    }

    storedKeysCheck = { status: 'checking' }
    try {
        const fingerprint = await anchorFingerprint(anchor.es384.publicKeyJwk, anchor.mldsa87.publicKey)
        if (run !== storedKeysCheckRun) {
            return
        }
        localAnchorFingerprint = fingerprint

        // Accounts created before v3 have no X-Wing request key yet, so clients can't encrypt requests to them until it's published
        // The server only accepts a bundle signed by the anchor stored at signup, and only once
        if (session && session.pubkeyBundleVersion !== PUBKEY_BUNDLE_VERSION) {
            // If the server stores another anchor, it would pair the published key with that anchor, so the mismatch is shown instead
            if (serverFingerprint !== fingerprint) {
                storedKeysCheck = { status: 'mismatch', problems: ['anchor fingerprint'] }
                return
            }

            const signed = await signRequestEncKeyBundle({ userId, primaryKey: pk, anchor })
            try {
                await v2SetPubkeyBundle({
                    requestEncXwingPubkey: signed.requestEncXwingPubkey,
                    pubkeyBundleSignatureEs384: signed.sigEs384,
                    pubkeyBundleSignatureMldsa87: signed.sigMldsa87,
                    pubkeyBundleVersion: PUBKEY_BUNDLE_VERSION,
                })
            } catch (err) {
                // The server refuses the bundle when it stores another request key (409), or when the anchor it stores didn't sign it (400)
                // Both mean that the keys the server stores don't match the passkey, and retrying won't change that
                if (err instanceof ResponseNotOkError && (err.statusCode === 409 || err.statusCode === 400)) {
                    if (run === storedKeysCheckRun) {
                        storedKeysCheck = {
                            status: 'mismatch',
                            problems: [err.statusCode === 409 ? 'request public key' : 'public key bundle signature'],
                        }
                    }
                    return
                }
                throw err
            }
            if (run !== storedKeysCheckRun) {
                return
            }
            if (session) {
                session.pubkeyBundleVersion = PUBKEY_BUNDLE_VERSION
            }
        }

        const bundle = await v2PubkeyBundle()
        const problems = await findStoredKeyMismatches({
            userId,
            primaryKey: pk,
            anchor,
            bundle,
            serverFingerprint,
            localFingerprint: fingerprint,
        })
        if (run !== storedKeysCheckRun) {
            return
        }
        storedKeysCheck = problems.length === 0 ? { status: 'ok' } : { status: 'mismatch', problems }
    } catch (err) {
        if (run !== storedKeysCheckRun) {
            return
        }
        storedKeysCheck = { status: 'error', message: err instanceof Error ? err.message : String(err) }
    }
}

function openSignIn() {
    authError = null
    passwordInput = ''
    loginWrappedPrimaryKey = null
    uiState = 'signin'
}

function openSignup() {
    authError = null
    passwordInput = ''
    loginWrappedPrimaryKey = null
    uiState = 'signup'
}

async function returnToSignIn() {
    if (session) {
        await doLogout()
        return
    }
    openSignIn()
}

function sessionLabel() {
    if (!session) {
        return ''
    }
    return session.displayName.trim() || session.userId
}

// Asks the user to sign in with a passkey, showing the passkey dialog while the browser asks for it
async function signInWithPasskey() {
    passkeyPrompt = 'Use your passkey to sign in.'
    try {
        const begin = await v2LoginBegin()
        const assertion = await webauthnLoginWithPrf({
            challenge: begin.challenge,
            prfSalt: base64UrlToBytes(begin.basePrfSalt),
            options: begin.options,
        })
        return { begin, assertion }
    } finally {
        passkeyPrompt = null
    }
}

async function beginPasskeyLoginStep(): Promise<'authenticated' | 'password-required'> {
    primaryKey = null
    sessionAnchor = null
    sessionPassword = null
    loginWrappedPrimaryKey = null
    loginWrappedAnchorKey = null
    loginWrappedKeyStale = false

    const { begin, assertion } = await signInWithPasskey()
    const finish = await v2LoginFinish({
        challengeId: begin.challengeId,
        credential: (assertion.raw as { credential?: unknown })?.credential ?? {
            id: assertion.id,
            signCount: assertion.signCount,
        },
    })

    if (!finish.authenticated || !finish.session) {
        throw new Error('Login did not complete')
    }
    if (!assertion.prfSecret || assertion.prfSecret.length === 0) {
        throw new Error(missingPrfError)
    }

    session = toSessionResponse(finish.session)
    setPrfSecret(assertion.prfSecret)
    sessionCredentialId = assertion.id
    loginWrappedPrimaryKey = finish.wrappedPrimaryKey ?? null
    loginWrappedAnchorKey = finish.wrappedAnchorKey ?? null
    loginWrappedKeyStale = finish.wrappedKeyStale

    if (finish.wrappedPrimaryKey) {
        // Parse the envelope to determine whether a password is needed
        const envelope = parseWrappedPrimaryKeyEnvelope(finish.wrappedPrimaryKey)
        hasPassword = envelope.passwordRequired
        if (envelope.passwordRequired) {
            return 'password-required'
        }

        // No password required — unwrap immediately with PRF only
        const { wrappingKeyBytes } = await deriveWrappingKey({
            prfSecret: assertion.prfSecret,
            userId: finish.session.userId,
        })
        primaryKey = await unwrapPrimaryKey({
            wrapped: finish.wrappedPrimaryKey,
            wrappingKeyBytes,
            userId: finish.session.userId,
        })

        // Also unwrap the hybrid anchor so subsequent credential-add flows can sign attestations
        if (loginWrappedAnchorKey) {
            sessionAnchor = await unwrapAnchorKey({
                wrapped: loginWrappedAnchorKey,
                wrappingKeyBytes,
                userId: finish.session.userId,
            })
        }
        loginWrappedPrimaryKey = null
        loginWrappedAnchorKey = null
    } else {
        hasPassword = false
    }

    return 'authenticated'
}

async function unlockWithPassword(password: string) {
    const wrappedPrimaryKey = loginWrappedPrimaryKey
    const wrappedAnchorKey = loginWrappedAnchorKey

    if (!wrappedPrimaryKey) {
        throw new Error('Password unlock is not active')
    }
    if (!prfSecret || !session) {
        throw new Error('Missing local key material')
    }

    // Note: we are not trimming or otherwise normalizing the password as we must accept it as-is to ensure consistent key derivation
    if (password === '') {
        throw new Error('Password is required')
    }

    // Parse Argon2id params from the wrapped-key envelope
    const envelope = parseWrappedPrimaryKeyEnvelope(wrappedPrimaryKey)
    if (!envelope.argon2id) {
        throw new Error('Wrapped key envelope is missing Argon2id parameters')
    }

    const argon2idSalt = base64UrlToBytes(envelope.argon2id.salt)
    const envelopeArgon2idCost: Argon2idCost = {
        m: envelope.argon2id.m,
        t: envelope.argon2id.t,
        p: envelope.argon2id.p,
    }

    // Derive the wrapping key using Argon2id-stretched password as HKDF salt
    const { wrappingKeyBytes } = await deriveWrappingKey({
        prfSecret,
        userId: session.userId,
        password,
        argon2idSalt,
        argon2idCost: envelopeArgon2idCost,
    })

    // Unwrap — success proves the password is correct (replaces canary)
    primaryKey = await unwrapPrimaryKey({
        wrapped: wrappedPrimaryKey,
        wrappingKeyBytes,
        userId: session.userId,
    })

    // Unwrap the hybrid anchor secret too. Without it the session cannot add new credentials.
    if (wrappedAnchorKey) {
        sessionAnchor = await unwrapAnchorKey({
            wrapped: wrappedAnchorKey,
            wrappingKeyBytes,
            userId: session.userId,
        })
    }

    loginWrappedKeyStale = false

    loginWrappedPrimaryKey = null
    loginWrappedAnchorKey = null

    // Keep the password in memory for the rest of the session so we can re-wrap the primary key when adding new passkeys or changing credentials without re-prompting
    sessionPassword = password
}

async function doLogin() {
    authBusy = true
    authError = null
    pageError = null

    try {
        const outcome = await beginPasskeyLoginStep()
        if (outcome === 'password-required') {
            passwordInput = ''
            uiState = 'password-login'
            return
        }

        enterReadyView()
    } catch (err) {
        clearLocalAuthState()
        authError = err instanceof Error ? err.message : String(err)
        uiState = 'signin'
    } finally {
        authBusy = false
    }
}

async function doRegister() {
    authBusy = true
    authError = null
    pageError = null

    try {
        const begin = await v2RegisterBegin(displayName)
        const cred = await webauthnRegister({
            options: begin.options,
        })

        // Stash the credential public key hash so we can sign it into the attestation after password setup
        pendingCredentialPublicKeyHash = cred.publicKeyHash
        await v2RegisterFinish({
            challengeId: begin.challengeId,
            credential: (cred.raw as { credential?: unknown })?.credential ?? cred,
        })

        const outcome = await beginPasskeyLoginStep()
        if (outcome === 'password-required') {
            passwordInput = ''
            uiState = 'password-login'
            return
        }

        passwordInput = ''
        uiState = 'password-setup'
    } catch (err) {
        clearLocalAuthState()
        if (err instanceof ResponseNotOkError && err.statusCode === 403) {
            signupDisabled = true
            authError = err.message || 'Account creation is disabled on this server.'
            uiState = 'signin'
        } else {
            authError =
                err instanceof PrfUnavailableError
                    ? signupMissingPrfError
                    : err instanceof Error
                      ? err.message
                      : String(err)
        }
    } finally {
        authBusy = false
    }
}

async function doFinishPasswordLogin() {
    authBusy = true
    authError = null
    awaitingReadySessionRefresh = true

    try {
        await unlockWithPassword(passwordInput)
        enterReadyView()
    } catch (err) {
        authError = err instanceof Error ? err.message : 'Incorrect password'
    } finally {
        awaitingReadySessionRefresh = false
        authBusy = false
    }
}

async function doSkipPassword() {
    passwordInput = ''
    await doSetPassword()
}

async function doSetPassword() {
    // This method can be invoked with an empty password too
    if (!prfSecret || !session) {
        clearLocalAuthState()
        authError = 'Missing local key material. Sign in again to continue.'
        uiState = 'signin'
        return
    }
    if (!sessionCredentialId || !pendingCredentialPublicKeyHash) {
        clearLocalAuthState()
        authError = 'Missing credential identity for signup. Sign in again to continue.'
        uiState = 'signin'
        return
    }

    authBusy = true
    authError = null

    try {
        // Generate a random primary key and a fresh hybrid anchor (the user's long-lived identity root)
        const pk = await generatePrimaryKey()
        const anchor = await generateAnchorKeyPair()

        // Derive wrapping key (with optional Argon2id if password is set)
        const {
            wrappingKeyBytes,
            argon2idSalt,
            argon2idCost: usedCost,
        } = await deriveWrappingKey({
            prfSecret,
            userId: session.userId,
            password: passwordInput || undefined,
            argon2idCost: passwordInput ? argon2idCost : undefined,
        })

        // Wrap the primary key
        const wrapped = await wrapPrimaryKey({
            primaryKey: pk,
            wrappingKeyBytes,
            userId: session.userId,
            passwordRequired: !!passwordInput,
            argon2idSalt,
            argon2idCost: usedCost,
        })

        // Wrap the anchor secret blob using the same wrapping key
        const anchorSecret = await serializeAnchorSecret(anchor)
        const wrappedAnchor = await wrapAnchorKey({
            anchorSecret,
            wrappingKeyBytes,
            userId: session.userId,
        })

        // Canonical wire strings for the anchor pubkeys — signed by the anchor and also stored on the user row.
        const anchorEs384Str = anchorEs384JwkToString(anchor.es384.publicKeyJwk)
        const anchorMldsa87Str = anchorMldsa87PubToString(anchor.mldsa87.publicKey)

        // Derive the request encryption key from the primary key, and sign the pubkey bundle that covers it
        // The CLI pins the anchor and verifies these signatures on every request
        const bundle = await signRequestEncKeyBundle({
            userId: session.userId,
            primaryKey: pk,
            anchor,
        })

        // Sign the first-credential attestation with the fresh anchor.
        const attestSig = await signCredentialAttestationHybrid(anchor, {
            userId: session.userId,
            credentialId: sessionCredentialId,
            credentialPublicKeyHash: pendingCredentialPublicKeyHash,
            wrappedKeyEpoch: 1,
            createdAt: Math.floor(Date.now() / 1000),
        })

        const finalize = await v2FinalizeSignup({
            requestEncXwingPubkey: bundle.requestEncXwingPubkey,
            wrappedPrimaryKey: wrapped,
            anchorEs384PublicKey: anchorEs384Str,
            anchorMldsa87PublicKey: anchorMldsa87Str,
            pubkeyBundleSignatureEs384: bundle.sigEs384,
            pubkeyBundleSignatureMldsa87: bundle.sigMldsa87,
            pubkeyBundleVersion: PUBKEY_BUNDLE_VERSION,
            wrappedAnchorKey: wrappedAnchor,
            attestationPayload: attestSig.canonicalBody,
            attestationSignatureEs384: attestSig.sigEs384,
            attestationSignatureMldsa87: attestSig.sigMldsa87,
        })
        if (finalize.session) {
            session = toSessionResponse(finalize.session)
        }
        session = await v2Session()
        primaryKey = pk
        sessionAnchor = anchor
        hasPassword = !!passwordInput
        pendingCredentialPublicKeyHash = null

        // Remember the password used during signup so subsequent add-passkey operations can wrap the new credential with the same password
        sessionPassword = passwordInput || null
        loginWrappedPrimaryKey = null
        loginWrappedAnchorKey = null
        enterReadyView()
    } catch (err) {
        authError = err instanceof Error ? err.message : String(err)
    } finally {
        awaitingReadySessionRefresh = false
        authBusy = false
    }
}

async function doLogout() {
    void teardownListStream()
    try {
        await v2Logout()
    } catch {
        // Ignore logout failures and still clear the local session state.
    }

    clearLocalAuthState()
    items = {}
    passwordInput = ''
    authError = null
    uiState = 'signin'
}

// Asks the user to confirm a sensitive action with a passkey
// Returns the assertion to send with the request that performs the action, and the challenge it signed
async function confirmWithPasskey(action: V2ReauthAction): Promise<{ reauth: V2ReauthAssertion; challenge: string }> {
    passkeyPrompt = 'Use your passkey to confirm this change.'
    try {
        const begin = await v2ReauthBegin(action)
        const credential = await webauthnReauthenticate(begin.options)
        return {
            reauth: { challengeId: begin.challengeId, credential },
            challenge: begin.challenge,
        }
    } finally {
        passkeyPrompt = null
    }
}

// Returns the message to show for an error from a settings action
function settingsErrorMessage(err: unknown): string {
    // Browsers report a passkey prompt that was canceled or timed out as NotAllowedError
    if (err instanceof DOMException && err.name === 'NotAllowedError') {
        return 'The passkey confirmation was canceled or timed out.'
    }
    return err instanceof Error ? err.message : String(err)
}

const parseAllowedIpsInput = (raw: string) =>
    raw
        .split(/[\n,]/)
        .map((entry) => entry.trim())
        .filter((entry) => entry !== '')

async function doUpdateAllowedIps() {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const { reauth } = await confirmWithPasskey('allowed-ips')
        const res = await v2SetAllowedIPs(parseAllowedIpsInput(allowedIpsText), reauth)
        if (session) {
            session = { ...session, allowedIps: res.allowedIps }
        }
        allowedIpsText = res.allowedIps.join('\n')
        settingsSuccess = res.allowedIps.length === 0 ? 'Allowed IP restrictions removed' : 'Allowed IPs updated'
    } catch (err) {
        settingsError = settingsErrorMessage(err)
    } finally {
        settingsBusy = false
    }
}

async function doRegenerateRequestKey() {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const { reauth } = await confirmWithPasskey('regenerate-request-key')
        const res = await v2RegenerateRequestKey(reauth)
        if (session) {
            session = { ...session, requestKey: res.requestKey }
        }
        settingsSuccess = 'Request key regenerated.'
    } catch (err) {
        settingsError = settingsErrorMessage(err)
    } finally {
        settingsBusy = false
    }
}

async function doSetRequestAuthMethods(methods: V2RequestAuthMethods) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const { reauth } = await confirmWithPasskey('request-auth-methods')
        const res = await v2SetRequestAuthMethods(methods, reauth)
        if (session) {
            session = {
                ...session,
                requestKeyEnabled: res.requestKeyEnabled,
                requestOidcEnabled: res.requestOidcEnabled,
            }
        }
        settingsSuccess = 'Authentication methods updated'
    } catch (err) {
        settingsError = settingsErrorMessage(err)
    } finally {
        settingsBusy = false
    }
}

async function doAddRequestOIDCIssuer(issuer: {
    displayName: string
    issuer: string
    audience: string
    subject: string
    jwksUrl: string
}): Promise<boolean> {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const { reauth } = await confirmWithPasskey('add-request-oidc-issuer')
        const res = await v2AddRequestOIDCIssuer(issuer, reauth)
        if (session) {
            session = { ...session, requestOidcIssuers: res.requestOidcIssuers }
        }
        settingsSuccess = 'OIDC issuer added'
        return true
    } catch (err) {
        settingsError = settingsErrorMessage(err)
        return false
    } finally {
        settingsBusy = false
    }
}

async function doDeleteRequestOIDCIssuer(id: string) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const { reauth } = await confirmWithPasskey('delete-request-oidc-issuer')
        const res = await v2DeleteRequestOIDCIssuer(id, reauth)
        if (session) {
            session = { ...session, requestOidcIssuers: res.requestOidcIssuers }
        }
        settingsSuccess = 'OIDC issuer removed'
    } catch (err) {
        settingsError = settingsErrorMessage(err)
    } finally {
        settingsBusy = false
    }
}

async function doLoadCredentials() {
    try {
        credentials = (await v2ListCredentials()) ?? []
    } catch (err) {
        settingsError = err instanceof Error ? err.message : String(err)
    }
}

async function doLoadSigningKeys() {
    try {
        signingKeys = (await v2ListSigningKeys()) ?? []
    } catch (err) {
        settingsError = err instanceof Error ? err.message : String(err)
    }
}

async function doDeriveSigningKey(label: string, algorithm: string): Promise<DerivedSigningKey> {
    if (!session || !primaryKey) {
        throw new Error('Missing local key material')
    }

    // Derive from the canonical label, which is the one the server stores and the CLI sends in sign requests
    const keyLabel = normalizeKeyLabel(label)
    if (!keyLabel) {
        throw new Error(KEY_LABEL_RULES)
    }

    const { publicJwk } = await deriveSigningKeyPair({
        userId: session.userId,
        keyLabel,
        algorithm,
        primaryKey,
    })
    const [id, pem] = await Promise.all([computeSigningKeyThumbprint(publicJwk), signingJwkToPem(publicJwk)])
    const sshPublicKey =
        algorithm === 'Ed25519ph' ? '' : signingJwkToSshPublicKey(publicJwk, `${keyLabel}-${algorithm}`)

    // Attempt to register the derived key as unpublished
    // If a row already exists for this (algorithm, keyLabel) the server returns 409 and we treat that as a no-op since the caller just needs the derived material returned
    try {
        await v2CreateSigningKey({
            algorithm,
            keyLabel,
            jwk: publicJwk,
            pem,
            published: false,
        })
    } catch (err) {
        if (!(err instanceof ResponseNotOkError) || err.statusCode !== 409) {
            throw err
        }
    }
    await doLoadSigningKeys()

    // Versions before the label was canonicalized in the browser derived keys from the label as typed, while the server stored it in lowercase
    // A stored row with a different ID holds one of those keys, which sign requests never use
    const stored = signingKeys.find((k) => k.algorithm === algorithm && k.keyLabel === keyLabel)
    if (stored && stored.id !== id) {
        throw new Error(
            `The stored ${algorithm} key "${keyLabel}" doesn't match the key derived from this label. It was probably created by an older version of Revaulter from a label with uppercase letters. Delete it, then derive the key again.`
        )
    }

    return { keyLabel, algorithm, jwk: publicJwk, pem, sshPublicKey, id }
}

async function doPublishSigningKey(derived: DerivedSigningKey) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        if (!sessionAnchor || !session || !primaryKey) {
            throw new Error('Anchor key is not available — please sign in again to publish a signing key.')
        }

        // The publication proof binds the canonical body the server stores to the anchor pinned at registration
        // We always sign at publish time (and on re-publish if the row has no stored proof), so the server can verify the binding without trusting the browser
        const known = signingKeys.find((k) => k.id === derived.id)
        const needsFreshProof = !known || !known.hasProof

        let proof: V2SigningKeyPublicationProof | undefined
        if (needsFreshProof) {
            const signed = await signSigningKeyPublicationHybrid(sessionAnchor, {
                userId: session.userId,
                algorithm: derived.algorithm,
                keyLabel: derived.keyLabel,
                keyId: derived.id,
                wrappedKeyEpoch: session.wrappedKeyEpoch,
                createdAt: Math.floor(Date.now() / 1000),
                v: SIGNING_KEY_PUBLICATION_VERSION,
            })

            // The signing key also signs the payload, which proves to the server that this user holds its private key
            const { secretKey } = await deriveSigningKeyPair({
                userId: session.userId,
                keyLabel: derived.keyLabel,
                algorithm: derived.algorithm,
                primaryKey,
            })
            let possessionSignature: string
            try {
                possessionSignature = await signSigningKeyPossession({
                    algorithm: derived.algorithm,
                    secretKey,
                    canonicalBody: signed.canonicalBody,
                })
            } finally {
                secretKey.fill(0)
            }

            proof = {
                publicationPayload: signed.canonicalBody,
                publicationSignatureEs384: signed.sigEs384,
                publicationSignatureMldsa87: signed.sigMldsa87,
                possessionSignature,
            }
        }

        if (known) {
            // Existing row: send proof only when it is missing one — otherwise the toggle is a flag flip
            await v2SetSigningKeyPublished(derived.id, true, proof)
        } else {
            await v2CreateSigningKey({
                algorithm: derived.algorithm,
                keyLabel: derived.keyLabel,
                jwk: derived.jwk,
                pem: derived.pem,
                published: true,
                proof,
            })
        }
        await doLoadSigningKeys()
        settingsSuccess = `Signing key "${derived.keyLabel}" published.`
    } catch (err) {
        settingsError = err instanceof Error ? err.message : String(err)
    } finally {
        settingsBusy = false
    }
}

async function doUnpublishSigningKey(id: string) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        await v2SetSigningKeyPublished(id, false)
        await doLoadSigningKeys()
        settingsSuccess = 'Signing key unpublished.'
    } catch (err) {
        settingsError = err instanceof Error ? err.message : String(err)
    } finally {
        settingsBusy = false
    }
}

async function doDeleteSigningKey(id: string) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        await v2DeleteSigningKey(id)
        await doLoadSigningKeys()
        settingsSuccess = 'Signing key deleted.'
    } catch (err) {
        settingsError = err instanceof Error ? err.message : String(err)
    } finally {
        settingsBusy = false
    }
}

async function doUpdateDisplayName(name: string) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const res = await v2UpdateDisplayName(name)
        if (session) {
            session = { ...session, displayName: res.displayName }
        }
        settingsSuccess = 'Display name updated.'
    } catch (err) {
        settingsError = err instanceof Error ? err.message : String(err)
    } finally {
        settingsBusy = false
    }
}

async function doAddPasskey(name: string) {
    if (!session || !primaryKey) {
        settingsError = 'Missing local key material'
        return
    }
    if (!sessionAnchor) {
        settingsError = 'Missing anchor secret; sign in again and retry.'
        return
    }

    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const begin = await v2AddCredentialBegin(name)
        const cred = await webauthnRegister({
            options: begin.options,
        })

        // The new credential has its own unique PRF secret, so we must perform a PRF assertion with the newly created credential to derive its wrapping key
        // Use a client-generated random challenge since this ceremony is only used to evaluate PRF locally and is not sent back to the server
        const prfChallenge = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)))
        const prfAssertion = await webauthnLoginWithPrf({
            challenge: prfChallenge,
            prfSalt: base64UrlToBytes(begin.basePrfSalt),
            options: {
                publicKey: {
                    allowCredentials: [{ type: 'public-key', id: cred.id }],
                    userVerification: 'required',
                },
            },
        })
        if (!prfAssertion.prfSecret || prfAssertion.prfSecret.length === 0) {
            throw new Error('Authenticator did not return PRF output for the new credential')
        }

        // Derive the wrapping key for the new credential, re-using the current session password (if any) so all passkeys added while signed in share the same password gate
        const password = sessionPassword ?? undefined
        const {
            wrappingKeyBytes,
            argon2idSalt,
            argon2idCost: usedCost,
        } = await deriveWrappingKey({
            prfSecret: prfAssertion.prfSecret,
            userId: session.userId,
            password,
            argon2idCost: password ? argon2idCost : undefined,
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey,
            wrappingKeyBytes,
            userId: session.userId,
            passwordRequired: !!password,
            argon2idSalt,
            argon2idCost: usedCost,
        })

        // Wrap a copy of the anchor secret with the new credential's wrapping key so the user can sign in with it later.
        const anchorSecret = await serializeAnchorSecret(sessionAnchor)
        const wrappedAnchor = await wrapAnchorKey({
            anchorSecret,
            wrappingKeyBytes,
            userId: session.userId,
        })

        // Sign an attestation binding this credential to the user's existing anchor.
        // The new passkey is wrapped with the password of the passkey this session signed in with, so it takes that passkey's epoch
        // If that passkey missed a password change, the new one then shows as not updated by it too
        const attestSig = await signCredentialAttestationHybrid(sessionAnchor, {
            userId: session.userId,
            credentialId: cred.id,
            credentialPublicKeyHash: cred.publicKeyHash,
            wrappedKeyEpoch: session.credentialWrappedKeyEpoch,
            createdAt: Math.floor(Date.now() / 1000),
        })

        await v2AddCredentialFinish({
            challengeId: begin.challengeId,
            credential: (cred.raw as { credential?: unknown })?.credential ?? cred,
            credentialName: name,
            wrappedPrimaryKey: wrapped,
            wrappedAnchorKey: wrappedAnchor,
            attestationPayload: attestSig.canonicalBody,
            attestationSignatureEs384: attestSig.sigEs384,
            attestationSignatureMldsa87: attestSig.sigMldsa87,
        })
        await doLoadCredentials()
        settingsSuccess = 'Passkey added.'
    } catch (err) {
        settingsError =
            err instanceof PrfUnavailableError
                ? addPasskeyMissingPrfError
                : err instanceof Error
                  ? err.message
                  : String(err)
    } finally {
        settingsBusy = false
    }
}

async function doRenamePasskey(id: string, name: string) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        await v2RenameCredential(id, name)
        await doLoadCredentials()
        settingsSuccess = 'Passkey renamed.'
    } catch (err) {
        settingsError = err instanceof Error ? err.message : String(err)
    } finally {
        settingsBusy = false
    }
}

async function doDeletePasskey(id: string) {
    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const { reauth } = await confirmWithPasskey('delete-credential')
        await v2DeleteCredential(id, reauth)
        await doLoadCredentials()
        settingsSuccess = 'Passkey deleted.'
    } catch (err) {
        settingsError = settingsErrorMessage(err)
    } finally {
        settingsBusy = false
    }
}

async function doChangePassword(password: string) {
    if (!prfSecret || !session || !primaryKey || !sessionCredentialId || !sessionAnchor) {
        settingsError = 'Missing local key material'
        return
    }

    // Captured before the change so the success message can tell setting a first password apart from changing it
    const hadPassword = hasPassword

    settingsBusy = true
    settingsError = null
    settingsSuccess = null
    try {
        const {
            wrappingKeyBytes,
            argon2idSalt,
            argon2idCost: usedCost,
        } = await deriveWrappingKey({
            prfSecret,
            userId: session.userId,
            password: password || undefined,
            argon2idCost: password ? argon2idCost : undefined,
        })

        const wrapped = await wrapPrimaryKey({
            primaryKey,
            wrappingKeyBytes,
            userId: session.userId,
            passwordRequired: !!password,
            argon2idSalt,
            argon2idCost: usedCost,
        })

        // The wrapped primary key lives on the specific credential that signed us in, not on the user record
        const anchorSecret = await serializeAnchorSecret(sessionAnchor)
        const wrappedAnchor = await wrapAnchorKey({
            anchorSecret,
            wrappingKeyBytes,
            userId: session.userId,
        })

        // Confirm with the passkey the user signed in with, then sign the new wrappers with the anchor, binding them to the confirmation
        const { reauth, challenge } = await confirmWithPasskey('update-wrapped-key')
        const sig = await signWrappedKeyUpdateHybrid(sessionAnchor, {
            userId: session.userId,
            credentialId: sessionCredentialId,
            wrappedPrimaryKey: wrapped,
            wrappedAnchorKey: wrappedAnchor,
            challenge,
        })
        await v2UpdateWrappedKey({
            credentialId: sessionCredentialId,
            wrappedPrimaryKey: wrapped,
            wrappedAnchorKey: wrappedAnchor,
            advanceEpoch: true,
            signatureEs384: sig.sigEs384,
            signatureMldsa87: sig.sigMldsa87,
            reauth,
        })
        hasPassword = !!password
        // Keep the new password in memory so subsequent add-passkey calls wrap with it (or clear it when removed)
        sessionPassword = password || null

        // The change advanced the wrapped key epoch, which passkeys added later in this session must sign
        session = await v2Session()
        await doLoadCredentials()
        // Other passkeys keep their own wrapped key, so they still unlock exactly as they did before this change
        const hasOtherPasskeys = credentials.length > 1
        if (!password) {
            settingsSuccess = hasOtherPasskeys
                ? 'Password removed for this passkey only. Your other passkeys still unlock the way they did before.'
                : 'Password removed.'
        } else {
            const action = hadPassword ? 'changed' : 'set'
            settingsSuccess = hasOtherPasskeys
                ? `Password ${action} for this passkey only. Your other passkeys still unlock with the password they had before.`
                : `Password ${action}.`
        }
    } catch (err) {
        settingsError = settingsErrorMessage(err)
    } finally {
        settingsBusy = false
    }
}

async function doRemovePassword() {
    await doChangePassword('')
}

function startListStream() {
    if (stopStream) {
        return
    }

    let stopped = false
    const streamController = new AbortController()
    const stream = v2ListStream({ signal: streamController.signal })
    stopStream = async () => {
        stopped = true
        stopStream = null
        listConnected = false
        streamController.abort()
        await stream.return(undefined)
    }

    void (async () => {
        listConnected = false
        try {
            for await (const item of stream) {
                if (stopped) {
                    return
                }
                listConnected = true
                if (!item) {
                    continue
                }
                if (item.status === 'removed') {
                    delete items[item.state]
                    items = { ...items }
                    continue
                }
                items = {
                    ...items,
                    [item.state]: item,
                }
            }
        } catch (err) {
            if (stopped) {
                return
            }

            if (err instanceof ResponseNotOkError && err.statusCode === 401) {
                clearLocalAuthState()
                items = {}
                authError = 'Session expired. Sign in again.'
                uiState = 'signin'
                return
            }
            if (err instanceof ResponseNotOkError && err.statusCode === 403 && awaitingReadySessionRefresh) {
                return
            }
            pageError = err instanceof Error ? err.message : String(err)
        } finally {
            if (!stopped) {
                stopStream = null
                listConnected = false
                if (uiState === 'ready') {
                    setTimeout(() => {
                        if (uiState === 'ready' && !stopStream) {
                            startListStream()
                        }
                    }, 500)
                }
            }
        }
    })()
}

function removeItem(state: string) {
    delete items[state]
    items = { ...items }
}

function sortedItems() {
    return Object.values(items).sort((a, b) => a.date - b.date)
}
</script>

<div class="min-h-screen">
    {#if serverVersion}
        <UpdateAvailable clientVersion={appVersion} onReload={reloadForUpdate} {serverVersion} />
    {:else if uiState === 'ready'}
        <ReadyView
            allowedIpsText={allowedIpsText}
            {credentials}
            displayName={session?.displayName ?? ''}
            {hasPassword}
            listConnected={listConnected}
            onAddPasskey={doAddPasskey}
            onAllowedIpsTextInput={(value) => {
                allowedIpsText = value
            }}
            onChangePassword={doChangePassword}
            onDeletePasskey={doDeletePasskey}
            onDeleteSigningKey={doDeleteSigningKey}
            onDeriveSigningKey={doDeriveSigningKey}
            onLogout={doLogout}
            onPublishSigningKey={doPublishSigningKey}
            onRegenerateRequestKey={doRegenerateRequestKey}
            onSetRequestAuthMethods={doSetRequestAuthMethods}
            onAddRequestOIDCIssuer={doAddRequestOIDCIssuer}
            onDeleteRequestOIDCIssuer={doDeleteRequestOIDCIssuer}
            onRemoveItem={removeItem}
            onRemovePassword={doRemovePassword}
            onRenamePasskey={doRenamePasskey}
            onUnpublishSigningKey={doUnpublishSigningKey}
            onUpdateAllowedIps={doUpdateAllowedIps}
            onUpdateDisplayName={doUpdateDisplayName}
            pageError={pageError}
            pendingItems={sortedItems()}
            {primaryKey}
            requestKey={session?.requestKey ?? ''}
            requestKeyEnabled={session?.requestKeyEnabled ?? true}
            requestOidcEnabled={session?.requestOidcEnabled ?? false}
            requestOidcIssuers={session?.requestOidcIssuers ?? []}
            anchorFingerprint={localAnchorFingerprint}
            {storedKeysCheck}
            onRetryStoredKeysCheck={checkStoredKeys}
            sessionLabel={sessionLabel()}
            settingsBusy={settingsBusy}
            settingsError={settingsError}
            settingsErrorHelpHref={settingsErrorHelpHref}
            settingsSuccess={settingsSuccess}
            {signingKeys}
            userId={session?.userId ?? ''}
        />
    {:else if uiState === 'signup' || uiState === 'password-setup'}
        <AuthSetupView
            authBusy={authBusy}
            authError={authError}
            authErrorHelpHref={authErrorHelpHref}
            displayName={displayName}
            onDisplayNameInput={(value) => {
                displayName = value
            }}
            onPasswordInput={(value) => {
                passwordInput = value
            }}
            onRegister={doRegister}
            onReturnToSignIn={returnToSignIn}
            onSetPassword={doSetPassword}
            onSkipPassword={doSkipPassword}
            pageError={pageError}
            passwordInput={passwordInput}
            uiState={uiState}
        />
    {:else}
        <AuthAccessView
            authBusy={authBusy}
            authError={authError}
            loginWrappedPrimaryKey={loginWrappedPrimaryKey}
            loginWrappedKeyStale={loginWrappedKeyStale}
            onFinishPasswordLogin={doFinishPasswordLogin}
            onLogin={doLogin}
            onOpenSignup={openSignup}
            onPasswordInput={(value) => {
                passwordInput = value
            }}
            onReturnToSignIn={returnToSignIn}
            pageError={pageError}
            passwordInput={passwordInput}
            sessionLabel={sessionLabel()}
            signupDisabled={signupDisabled}
            uiState={uiState}
        />
    {/if}

    {#if passkeyPrompt}
        <PasskeyConfirmModal message={passkeyPrompt} />
    {/if}
</div>
