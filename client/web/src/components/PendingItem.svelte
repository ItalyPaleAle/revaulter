<script lang="ts">
import { formatDistanceStrict } from 'date-fns'
import { onMount, untrack } from 'svelte'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import LoadingSpinner from '$components/LoadingSpinner.svelte'

import {
    computeSigningKeyThumbprint,
    decryptRequestPayload,
    deriveOperationKeyBytes,
    deriveSigningKeyPair,
    encryptTransportEnvelope,
    signDigestEd25519ph,
    signDigestEs256,
    signingJwkToPem,
    signMessageEd25519,
} from '$lib/crypto'
import {
    buildRequestEncAAD,
    buildTransportAAD,
    isSupportedAeadAlgorithm,
    normalizeAeadAlgorithm,
    performAesGcmOperation,
    performChaCha20Poly1305Operation,
    splitAeadCiphertextAndTag,
} from '$lib/crypto-symmetric'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import { v2Cancel, v2Confirm, v2GetRequest } from '$lib/v2-api'
import type {
    V2PendingRequestItem,
    V2RequestDetail,
    V2RequestPayloadInner,
    V2ResponseEnvelope,
    V2SigningJwk,
} from '$lib/v2-types'
import { parseVerificationCode, type VerificationCode } from '$lib/verification-code'
import { verificationCodeFormat } from '$lib/verification-code-format.svelte'

interface Props {
    bulkAction?: { id: number; action: 'confirm' | 'cancel' } | null
    // When set, the request can be declined but not confirmed
    confirmBlocked?: boolean
    item: V2PendingRequestItem
    now: number
    primaryKey: Uint8Array
    onRemoved?: (state: string) => void
}

let { bulkAction = null, confirmBlocked = false, item, now, primaryKey, onRemoved }: Props = $props()

let working = $state(false)
let localStatus = $state<string>('pending')
let error = $state<string | null>(null)
let detail = $state<V2RequestDetail | null>(null)
let payload = $state<PayloadState>({ status: 'loading' })
let payloadLoad: Promise<PayloadState> | null = null
let removeTimer: ReturnType<typeof setTimeout> | null = null
// A bulk action issued before this item was mounted targeted the requests listed at the time, so it must not apply to this one
let handledBulkActionId = $state(untrack(() => bulkAction?.id ?? 0))

$effect(() => {
    if (
        localStatus === '_processing' ||
        localStatus === 'confirmed' ||
        localStatus === 'canceled' ||
        localStatus === '_failed'
    ) {
        return
    }
    localStatus = item.status
})

/**
 * State of the request's encrypted payload, which is decrypted as soon as the request is shown, to display its verification code.
 * A request whose payload can't be decrypted, or that carries an invalid code, can't be confirmed.
 */
type PayloadState =
    | { status: 'loading' }
    | { status: 'ready'; req: V2RequestDetail; input: V2RequestPayloadInner; code: VerificationCode | null }
    | { status: 'invalid'; message: string }
    | { status: 'error'; message: string }

async function ensureDetail() {
    if (detail) {
        return detail
    }
    detail = await v2GetRequest(item.state)
    return detail
}

/** Loads the request and decrypts its payload, once */
function loadPayload(): Promise<PayloadState> {
    if (!payloadLoad) {
        payloadLoad = decryptPayload().then((res) => {
            payload = res
            // Loading the request can fail because of the network, so it's tried again on the next confirmation
            if (res.status === 'error') {
                payloadLoad = null
            }
            return res
        })
    }
    return payloadLoad
}

async function decryptPayload(): Promise<PayloadState> {
    let req: V2RequestDetail
    try {
        req = await ensureDetail()
    } catch (err) {
        return { status: 'error', message: err instanceof Error ? err.message : String(err) }
    }

    let input: V2RequestPayloadInner
    try {
        input = await decryptRequestPayload({
            userId: req.userId,
            primaryKey,
            cliEphemeralPublicKey: req.encryptedRequest.cliEphemeralPublicKey,
            mlkemCiphertext: req.encryptedRequest.mlkemCiphertext,
            nonce: req.encryptedRequest.nonce,
            ciphertext: req.encryptedRequest.ciphertext,
            aad: buildRequestEncAAD(req.algorithm, req.keyLabel, req.operation),
        })
    } catch {
        return { status: 'invalid', message: "This request can't be decrypted, so it can't be approved." }
    }

    // Requests from older clients have no code
    if (input.verificationCode === undefined || input.verificationCode === '') {
        return { status: 'ready', req, input, code: null }
    }

    const code = typeof input.verificationCode === 'string' ? parseVerificationCode(input.verificationCode) : null
    if (!code) {
        return { status: 'invalid', message: "This request has an invalid verification code, so it can't be approved." }
    }

    return { status: 'ready', req, input, code }
}

onMount(() => {
    void loadPayload()
})

async function doCancel() {
    if (working || (localStatus !== 'pending' && localStatus !== '_failed')) {
        return
    }
    error = null
    working = true
    localStatus = '_processing'
    try {
        const res = await v2Cancel(item.state)
        if (!res?.canceled) {
            throw new Error('Cancel failed')
        }
        localStatus = 'canceled'
        scheduleRemoval()
    } catch (err) {
        localStatus = '_failed'
        error = err instanceof Error ? err.message : String(err)
    } finally {
        working = false
    }
}

async function doConfirm() {
    if (
        confirmBlocked ||
        working ||
        payload.status === 'invalid' ||
        (localStatus !== 'pending' && localStatus !== '_failed')
    ) {
        return
    }
    error = null
    working = true
    localStatus = '_processing'
    try {
        const loaded = await loadPayload()
        if (loaded.status !== 'ready') {
            throw new Error(loaded.status === 'loading' ? 'The request is still loading' : loaded.message)
        }
        const { envelope, publicKey } = await buildResponseEnvelope(loaded.req, loaded.input)
        const res = await v2Confirm(item.state, envelope, publicKey)
        if (!res?.confirmed) {
            throw new Error('Confirm failed')
        }
        localStatus = 'confirmed'
        scheduleRemoval()
    } catch (err) {
        localStatus = '_failed'
        error = err instanceof Error ? err.message : String(err)
    } finally {
        working = false
    }
}

function scheduleRemoval() {
    if (removeTimer) {
        clearTimeout(removeTimer)
    }
    removeTimer = setTimeout(() => {
        onRemoved?.(item.state)
    }, 1100)
}

$effect(() => {
    if (!bulkAction || handledBulkActionId === bulkAction.id) {
        return
    }
    handledBulkActionId = bulkAction.id

    if (bulkAction.action === 'confirm') {
        void doConfirm()
        return
    }

    void doCancel()
})

async function buildResponseEnvelope(
    req: V2RequestDetail,
    input: V2RequestPayloadInner
): Promise<{ envelope: V2ResponseEnvelope; publicKey?: { jwk: V2SigningJwk; pem: string } }> {
    // Validate the algorithm against what the operation supports
    switch (req.operation) {
        case 'sign':
            if (!['ES256', 'Ed25519', 'Ed25519ph'].includes(req.algorithm)) {
                throw new Error(`Unsupported signing algorithm: ${req.algorithm}`)
            }
            break

        case 'encrypt':
        case 'decrypt':
            if (!isSupportedAeadAlgorithm(req.algorithm)) {
                throw new Error(`Unsupported algorithm: ${req.algorithm}`)
            }
            break

        default:
            throw new Error(`Unsupported operation: ${req.operation}`)
    }

    // The payload was decrypted with hybrid ECDH + ML-KEM when the request was shown
    const value = base64UrlToBytes(input.value)
    const aad = input.additionalData ? base64UrlToBytes(input.additionalData) : new Uint8Array()

    let resultPlain: Uint8Array
    let publicKey: { jwk: V2SigningJwk; pem: string } | undefined
    switch (req.operation) {
        case 'sign': {
            // Sign operations carry only the algorithm-specific signing bytes in `value`
            // `nonce`, `tag`, and `additionalData` must be empty — enforced here because the server cannot inspect the decrypted inner payload
            if (input.nonce) {
                throw new Error('sign: nonce must be empty')
            }
            if (input.tag) {
                throw new Error('sign: tag must be empty')
            }
            if (input.additionalData) {
                throw new Error('sign: additionalData must be empty')
            }

            const { secretKey, publicJwk } = await deriveSigningKeyPair({
                userId: req.userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
            })

            let signature: Uint8Array
            switch (req.algorithm) {
                case 'ES256':
                    // For ES256, the value is pre-hashed always
                    if (value.length !== 32) {
                        throw new Error('sign: ES256 digest must be exactly 32 bytes')
                    }
                    signature = await signDigestEs256(secretKey, value)
                    break

                case 'Ed25519':
                    // For Ed25519 the value is not pre-hashed
                    signature = await signMessageEd25519(secretKey, value)
                    break

                case 'Ed25519ph':
                    // Variant of Ed25519 where the value is prehashed
                    // Note that this is a different algorithm than Ed25519, and signatures are incompatible
                    if (value.length !== 64) {
                        throw new Error('sign: Ed25519ph digest must be exactly 64 bytes')
                    }
                    signature = await signDigestEd25519ph(secretKey, value)
                    break

                default:
                    throw new Error(`Unsupported signing algorithm: ${req.algorithm}`)
            }

            const [pem, signingKeyId] = await Promise.all([
                signingJwkToPem(publicJwk),
                computeSigningKeyThumbprint(publicJwk),
            ])
            publicKey = { jwk: publicJwk, pem }
            resultPlain = new TextEncoder().encode(
                JSON.stringify({
                    state: req.state,
                    operation: req.operation,
                    algorithm: req.algorithm,
                    keyLabel: req.keyLabel,
                    signingKeyId,
                    signature: bytesToBase64Url(signature),
                })
            )
            break
        }

        case 'encrypt': {
            // Encrypt always generates a fresh random nonce; a CLI-supplied nonce would risk reuse under the same key, breaking AEAD security
            if (input.nonce) {
                throw new Error('encrypt: nonce must be empty')
            }
            if (input.tag) {
                throw new Error('encrypt: tag must be empty')
            }

            const operationKey = await deriveOperationKeyBytes({
                userId: req.userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
            })

            const nonce = crypto.getRandomValues(new Uint8Array(12))

            // Dispatch on the normalized algorithm; the validation switch above already gated unsupported values
            const primitive = normalizeAeadAlgorithm(req.algorithm)
            const opParams = { mode: 'encrypt' as const, keyBytes: operationKey, value, nonce, aad }
            const combined =
                primitive === 'chacha20-poly1305'
                    ? await performChaCha20Poly1305Operation(opParams)
                    : await performAesGcmOperation(opParams)

            const split = splitAeadCiphertextAndTag(combined)

            resultPlain = new TextEncoder().encode(
                JSON.stringify({
                    state: req.state,
                    operation: req.operation,
                    algorithm: req.algorithm,
                    value: bytesToBase64Url(split.data),
                    nonce: bytesToBase64Url(nonce),
                    tag: bytesToBase64Url(split.tag),
                    additionalData: input.additionalData || undefined,
                })
            )
            break
        }

        case 'decrypt': {
            const operationKey = await deriveOperationKeyBytes({
                userId: req.userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
            })

            const nonce = input.nonce ? base64UrlToBytes(input.nonce) : new Uint8Array()
            if (nonce.length === 0) {
                throw new Error('Missing nonce for decrypt')
            }

            const tag = input.tag ? base64UrlToBytes(input.tag) : new Uint8Array()
            if (tag.length === 0) {
                throw new Error('Missing authentication tag for decrypt')
            }

            const primitive = normalizeAeadAlgorithm(req.algorithm)
            const opParams = { mode: 'decrypt' as const, keyBytes: operationKey, value, nonce, aad, tag }
            const plain =
                primitive === 'chacha20-poly1305'
                    ? await performChaCha20Poly1305Operation(opParams)
                    : await performAesGcmOperation(opParams)

            resultPlain = new TextEncoder().encode(
                JSON.stringify({
                    state: req.state,
                    operation: req.operation,
                    algorithm: req.algorithm,
                    value: bytesToBase64Url(plain),
                })
            )
            break
        }

        default:
            throw new Error(`Unsupported operation: ${req.operation}`)
    }

    const transportAAD = buildTransportAAD(req.state, req.operation, req.algorithm)
    const envelope = await encryptTransportEnvelope(
        req.state,
        input.clientTransportEcdhKey,
        input.clientTransportMlkemKey,
        resultPlain,
        transportAAD
    )

    return { envelope, publicKey }
}

/** Visual metadata per operation — icon, label, and accent color classes */
const OP_META = {
    encrypt: {
        label: 'Encrypt',
        icon: 'lock-closed',
        colorClass: 'text-sky-600 dark:text-sky-400',
        bgClass: 'bg-sky-50 dark:bg-sky-950/40',
    },
    decrypt: {
        label: 'Decrypt',
        icon: 'lock-open',
        colorClass: 'text-emerald-600 dark:text-emerald-400',
        bgClass: 'bg-emerald-50 dark:bg-emerald-950/40',
    },
    sign: {
        label: 'Sign',
        icon: 'user-round-pen',
        colorClass: 'text-amber-700 dark:text-amber-400',
        bgClass: 'bg-amber-50 dark:bg-amber-950/40',
    },
} as const

function expiresIn(item: V2PendingRequestItem) {
    return formatDistanceStrict(new Date(item.expiry * 1000), new Date(now), { addSuffix: true })
}

function ttlPercent(item: V2PendingRequestItem) {
    const total = (item.expiry - item.date) * 1000
    if (total <= 0) {
        return 0
    }
    const remaining = item.expiry * 1000 - now
    return Math.max(0, Math.min(100, (remaining / total) * 100))
}

function ttlIsLow(item: V2PendingRequestItem) {
    return item.expiry * 1000 - now < 120_000
}

function ageLabel(item: V2PendingRequestItem) {
    return formatDistanceStrict(new Date(item.date * 1000), new Date(now), { addSuffix: true })
}

let meta = $derived(OP_META[item.operation])
let requestorAuthLabel = $derived(
    item.requestorAuth === 'oidc' ? 'OIDC' : item.requestorAuth === 'requestKey' ? 'request key' : null
)
let showCodeAsEmoji = $derived(verificationCodeFormat.current === 'emoji')
let confirmed = $derived(localStatus === 'confirmed')
let canceled = $derived(localStatus === 'canceled')
let terminal = $derived(confirmed || canceled)

$effect(() => {
    return () => {
        if (removeTimer) {
            clearTimeout(removeTimer)
        }
    }
})
</script>

{#snippet codeLabel()}
    <span class="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-neutral-400">
        Verification code
        <Icon
            icon="info"
            title="Check that it matches the code shown where you made the request. The server can't see or change it."
            size="3.5"
        />
    </span>
{/snippet}

<div
    class={`operation-card px-6 py-5 transition-colors ${confirmed ? 'operation-card-complete bg-emerald-50/60 dark:bg-emerald-950/20' : canceled ? 'operation-card-canceled bg-rose-50/60 dark:bg-rose-950/20' : ''} ${terminal ? 'opacity-70' : ''}`}
>
    <div class="flex items-start gap-4">
        <!-- Icon puck -->
        <div
            class={`operation-puck mt-0.5 inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${meta.bgClass} ${meta.colorClass} ${confirmed ? `operation-complete operation-${item.operation}` : ''}`}
            title={item.algorithm}
        >
            <span class="operation-icon">
                <Icon icon={meta.icon} title={meta.label} size="5" />
            </span>
        </div>

        <!-- Main -->
        <div class="min-w-0 flex-1">
            <!-- Label row -->
            <div class="flex flex-wrap items-baseline gap-2">
                <span class={`text-[11px] font-semibold uppercase tracking-wider ${meta.colorClass}`}>{meta.label}</span>
                <span class="text-neutral-300 dark:text-neutral-600">·</span>
                <span class="mono text-[13px] font-medium text-neutral-900 dark:text-neutral-50">{item.keyLabel}</span>
                <span class="text-neutral-300 dark:text-neutral-600">·</span>
                <span class="mono text-[12px] text-neutral-500 dark:text-neutral-400">{item.algorithm}</span>
            </div>

            <!-- Requestor + note -->
            <div class="mt-1 text-[13px] leading-5 text-neutral-500 dark:text-neutral-400">
                {#if item.requestor}
                    from <span class="mono text-neutral-900 dark:text-neutral-100">{item.requestor}</span>
                {/if}
                {#if requestorAuthLabel}
                    <span>via {requestorAuthLabel}</span>
                {/if}
                {#if item.note}
                    {#if item.requestor || requestorAuthLabel}
                        <span class="mx-1.5 text-neutral-300 dark:text-neutral-600">·</span>
                    {/if}
                    <span>{item.note}</span>
                {/if}
            </div>

            <!-- Subject and issuer of the requester's OIDC token -->
            {#if item.requestorAuth === 'oidc' && (item.oidcSubject || item.oidcIssuer)}
                <div class="mt-0.5 text-[12px] leading-5 text-neutral-500 dark:text-neutral-400">
                    {#if item.oidcSubject}
                        <div class="mono break-all text-neutral-900 dark:text-neutral-100">{item.oidcSubject}</div>
                    {/if}
                    {#if item.oidcIssuer}
                        <div>issued by <span class="mono break-all">{item.oidcIssuer}</span></div>
                    {/if}
                </div>
            {/if}

            <!-- Verification code -->
            <div class="mt-3" data-testid="verification-code">
                {#if payload.status === 'loading'}
                    <div class="flex h-8 items-center gap-2">
                        {@render codeLabel()}
                        <span class="text-neutral-400 dark:text-neutral-500" aria-label="Loading">· · ·</span>
                    </div>
                {:else if payload.status === 'ready' && payload.code}
                    <div class="flex h-8 items-center gap-2">
                        {@render codeLabel()}
                        <Button
                            variant="unstyled"
                            size="none"
                            class="rounded-md px-1.5 py-0.5 hover:bg-neutral-100 dark:hover:bg-neutral-800"
                            title={showCodeAsEmoji ? 'Show as text' : 'Show as emoji'}
                            ariaLabel={`Verification code ${showCodeAsEmoji ? payload.code.emoji.join(' ') : payload.code.text}, ${showCodeAsEmoji ? 'show as text' : 'show as emoji'}`}
                            onclick={() => verificationCodeFormat.toggle()}
                        >
                            {#if showCodeAsEmoji}
                                <span class="flex gap-2 text-xl leading-7">
                                    {#each payload.code.emoji as emoji, i (i)}
                                        <span>{emoji}</span>
                                    {/each}
                                </span>
                            {:else}
                                <span class="mono text-base font-semibold leading-7 tracking-widest text-neutral-900 dark:text-neutral-50">{payload.code.text}</span>
                            {/if}
                        </Button>
                    </div>
                {:else if payload.status === 'ready'}
                    <div class="flex gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200">
                        <span class="mt-px shrink-0"><Icon icon="triangle-alert" title="" size="3.5" /></span>
                        <div>
                            <div class="font-medium">No verification code</div>
                            <div>You can't check where this request came from. Older versions of revaulter-cli don't send a code.</div>
                        </div>
                    </div>
                {:else if payload.status === 'invalid'}
                    <div class="flex gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                        <span class="mt-px shrink-0"><Icon icon="x-circle" title="" size="3.5" /></span>
                        <div>{payload.message}</div>
                    </div>
                {:else}
                    <div class="flex gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                        <span class="mt-px shrink-0"><Icon icon="x-circle" title="" size="3.5" /></span>
                        <div>Couldn't load this request: {payload.message}</div>
                    </div>
                {/if}
            </div>

            <!-- Meta row -->
            <div class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-neutral-400 dark:text-neutral-500">
                <span>{ageLabel(item)}</span>
                <span>·</span>
                <span
                    class={`tabular-nums ${ttlIsLow(item) ? 'text-rose-600 dark:text-rose-400' : ''}`}
                >
                    Expires {expiresIn(item)}
                </span>
                <span>·</span>
                <span class="mono truncate underline decoration-neutral-300 underline-offset-2 dark:decoration-neutral-700" title={item.state}>
                    {item.state}
                </span>
            </div>

            <!-- TTL progress bar -->
            <div class="mt-2.5 h-0.5 w-full overflow-hidden rounded-sm bg-neutral-200 dark:bg-neutral-800">
                <div
                    class={`h-full transition-[width] duration-1000 ease-linear ${ttlIsLow(item) ? 'bg-rose-500 dark:bg-rose-400' : 'bg-neutral-500 dark:bg-neutral-400'}`}
                    style={`width: ${ttlPercent(item)}%;`}
                ></div>
            </div>

            {#if error}
                <div class="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                    {error}
                </div>
            {/if}
        </div>

        <!-- Actions column -->
        <div class="flex min-w-24 shrink-0 flex-col gap-1.5">
            {#if confirmed}
                <div class="inline-flex items-center gap-1.5 px-3 py-2 text-[13px] font-medium text-emerald-600 dark:text-emerald-400">
                    <Icon icon="check" title="" size="3.5" />
                    Confirmed
                </div>
            {:else if canceled}
                <div class="inline-flex items-center gap-1.5 px-3 py-2 text-[13px] font-medium text-rose-600 dark:text-rose-400">
                    <Icon icon="x" title="" size="3.5" />
                    Canceled
                </div>
            {:else}
                <Button
                    variant="primary"
                    size="sm"
                    disabled={confirmBlocked ||
                        working ||
                        payload.status === 'invalid' ||
                        (localStatus !== 'pending' && localStatus !== '_failed')}
                    onclick={doConfirm}
                >
                    {#if working && localStatus === '_processing'}
                        <LoadingSpinner size="0.85rem" />
                    {:else}
                        <Icon icon="check" title="" size="3.5" />
                        {localStatus === '_failed' ? 'Retry' : 'Confirm'}
                    {/if}
                </Button>
                <Button
                    variant="ghost"
                    size="sm"
                    disabled={working || (localStatus !== 'pending' && localStatus !== '_failed')}
                    onclick={doCancel}
                >
                    <Icon icon="x" title="" size="3.5" />
                    Decline
                </Button>
            {/if}
        </div>
    </div>
</div>

<style>
    .operation-card {
        will-change: transform, opacity;
    }

    .operation-card-complete {
        animation: card-complete-slide 980ms cubic-bezier(0.2, 0.8, 0.2, 1) both;
    }

    .operation-card-canceled {
        animation: card-canceled-slide 980ms cubic-bezier(0.2, 0.8, 0.2, 1) both;
    }

    .operation-puck {
        position: relative;
        overflow: visible;
    }

    .operation-puck::after {
        content: '';
        position: absolute;
        inset: -3px;
        border-radius: 0.75rem;
        border: 1px solid currentColor;
        opacity: 0;
        transform: scale(0.78);
    }

    .operation-icon {
        display: inline-flex;
    }

    .operation-complete {
        animation: complete-puck 680ms cubic-bezier(0.2, 0.8, 0.2, 1) both;
    }

    .operation-complete::after {
        animation: complete-ring 760ms ease-out both;
    }

    .operation-complete.operation-encrypt .operation-icon {
        animation: encrypt-seal 680ms ease-out both;
    }

    .operation-complete.operation-decrypt .operation-icon {
        animation: decrypt-open 680ms ease-out both;
    }

    .operation-complete.operation-sign .operation-icon {
        animation: sign-stamp 720ms cubic-bezier(0.2, 0.8, 0.2, 1) both;
    }

    @keyframes card-complete-slide {
        0% {
            transform: translateX(0);
            opacity: 1;
        }
        28% {
            transform: translateX(10px);
            opacity: 1;
        }
        100% {
            transform: translateX(56px);
            opacity: 0;
        }
    }

    @keyframes card-canceled-slide {
        0% {
            transform: translateX(0);
            opacity: 1;
        }
        28% {
            transform: translateX(-10px);
            opacity: 1;
        }
        100% {
            transform: translateX(-56px);
            opacity: 0;
        }
    }

    @keyframes complete-puck {
        0% {
            transform: scale(1);
        }
        38% {
            transform: scale(1.12);
        }
        100% {
            transform: scale(1);
        }
    }

    @keyframes complete-ring {
        0% {
            opacity: 0.42;
            transform: scale(0.82);
        }
        100% {
            opacity: 0;
            transform: scale(1.55);
        }
    }

    @keyframes encrypt-seal {
        0% {
            transform: translateY(-1px) scale(0.92);
            opacity: 0.7;
        }
        42% {
            transform: translateY(1px) scale(1.12);
            opacity: 1;
        }
        100% {
            transform: translateY(0) scale(1);
        }
    }

    @keyframes decrypt-open {
        0% {
            transform: rotate(-10deg) scale(0.92);
            opacity: 0.7;
        }
        45% {
            transform: rotate(10deg) scale(1.12);
            opacity: 1;
        }
        100% {
            transform: rotate(0) scale(1);
        }
    }

    @keyframes sign-stamp {
        0% {
            transform: translateY(-5px) rotate(-5deg) scale(1.08);
            opacity: 0.78;
        }
        42% {
            transform: translateY(2px) rotate(0) scale(0.94);
            opacity: 1;
        }
        72% {
            transform: translateY(-1px) scale(1.05);
        }
        100% {
            transform: translateY(0) scale(1);
        }
    }

    @media (prefers-reduced-motion: reduce) {
        .operation-complete,
        .operation-complete::after,
        .operation-card-complete,
        .operation-card-canceled,
        .operation-complete.operation-encrypt .operation-icon,
        .operation-complete.operation-decrypt .operation-icon,
        .operation-complete.operation-sign .operation-icon {
            animation: none;
        }
    }
</style>
