<script lang="ts">
import { formatDistanceStrict } from 'date-fns'
import { onMount, untrack } from 'svelte'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import LoadingSpinner from '$components/LoadingSpinner.svelte'

import {
    computeSigningKeyThumbprint,
    decryptOperationValue,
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
    AEAD_NONCE_LENGTH,
    AEAD_TAG_LENGTH,
    buildRequestEncAAD,
    buildTransportAAD,
    isSupportedAeadAlgorithm,
    normalizeAeadAlgorithm,
    performAeadOperation,
    splitAeadCiphertextAndTag,
} from '$lib/crypto-symmetric'
import { findRequestDetailMismatch } from '$lib/request-details'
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
    // ID of the signed-in user, whose keys the request is approved with
    userId: string
    onRemoved?: (state: string) => void
}

let { bulkAction = null, confirmBlocked = false, item, now, primaryKey, userId, onRemoved }: Props = $props()

const DETAIL_MISMATCH_MESSAGE =
    "The server sent details for this request that don't match the ones shown, so it can't be approved."

let working = $state(false)
let localStatus = $state<string>('pending')
let error = $state<string | null>(null)
let detail = $state<V2RequestDetail | null>(null)
let payloadState = $state<PayloadState>({ status: 'loading' })
// The list stream can update the item after its request was loaded, so the request is checked against the item again whenever either changes
let payload = $derived.by((): PayloadState => {
    if (payloadState.status === 'ready' && findRequestDetailMismatch(item, payloadState.req, userId) !== null) {
        return { status: 'invalid', message: DETAIL_MISMATCH_MESSAGE }
    }
    return payloadState
})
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
            payloadState = res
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

    // The card shows the listed request, while the one decrypted and executed below comes from another endpoint
    // The AAD binds the payload to the operation, key label, and algorithm of the request, so those must match what the user sees
    if (findRequestDetailMismatch(item, req, userId) !== null) {
        return { status: 'invalid', message: DETAIL_MISMATCH_MESSAGE }
    }

    let input: V2RequestPayloadInner
    try {
        input = await decryptRequestPayload({
            userId,
            primaryKey,
            kemCiphertext: req.encryptedRequest.kemCiphertext,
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
        // The item may have changed while the request was loading
        if (findRequestDetailMismatch(item, loaded.req, userId) !== null) {
            throw new Error(DETAIL_MISMATCH_MESSAGE)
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
                userId,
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
                userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
            })

            // Dispatch on the normalized algorithm; the validation switch above already gated unsupported values
            const primitive = normalizeAeadAlgorithm(req.algorithm)
            if (!primitive) {
                throw new Error(`Unsupported algorithm: ${req.algorithm}`)
            }

            const nonce = crypto.getRandomValues(new Uint8Array(AEAD_NONCE_LENGTH[primitive]))
            const combined = await performAeadOperation(primitive, {
                mode: 'encrypt',
                keyBytes: operationKey,
                value,
                nonce,
                aad,
            })

            const split = splitAeadCiphertextAndTag(combined, AEAD_TAG_LENGTH)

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
            const plain = await decryptOperationValue({
                userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
                value,
                nonce: input.nonce,
                tag: input.tag,
                aad,
            })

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
    const envelope = await encryptTransportEnvelope(req.state, input.clientTransportKey, resultPlain, transportAAD)

    return { envelope, publicKey }
}

/** Visual metadata per operation — icon, label, and accent color classes */
const OP_META = {
    encrypt: {
        label: 'Encrypt',
        icon: 'lock-closed',
        colorClass: 'text-sky-600 dark:text-sky-400',
        bgClass: 'bg-sky-50 dark:bg-sky-950/40',
        ringClass: 'hover:ring-2 hover:ring-sky-500/30 dark:hover:ring-sky-400/30',
    },
    decrypt: {
        label: 'Decrypt',
        icon: 'lock-open',
        colorClass: 'text-emerald-600 dark:text-emerald-400',
        bgClass: 'bg-emerald-50 dark:bg-emerald-950/40',
        ringClass: 'hover:ring-2 hover:ring-emerald-500/30 dark:hover:ring-emerald-400/30',
    },
    sign: {
        label: 'Sign',
        icon: 'user-round-pen',
        colorClass: 'text-amber-700 dark:text-amber-400',
        bgClass: 'bg-amber-50 dark:bg-amber-950/40',
        ringClass: 'hover:ring-2 hover:ring-amber-500/30 dark:hover:ring-amber-400/30',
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

function formatExactTime(epochSec: number) {
    return new Date(epochSec * 1000).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
    })
}

let detailsModalOpen = $state(false)
let detailsButton: HTMLButtonElement | undefined = $state()

function openDetailsModal() {
    detailsModalOpen = true
}

function closeDetailsModal() {
    detailsModalOpen = false
    detailsButton?.focus()
}

function handleWindowKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && detailsModalOpen) {
        closeDetailsModal()
    }
}

let meta = $derived(OP_META[item.operation])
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

<svelte:window onkeydown={handleWindowKeydown} />

<div
    class={`operation-card px-4 py-4 transition-colors sm:px-5 ${confirmed ? 'operation-card-complete bg-emerald-50/60 dark:bg-emerald-950/20' : canceled ? 'operation-card-canceled bg-rose-50/60 dark:bg-rose-950/20' : ''} ${terminal ? 'opacity-70' : ''}`}
>
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:gap-4">
        <!-- Left: Clickable operation icon + 2-line summary -->
        <div class="flex min-w-0 flex-1 items-start gap-3.5 sm:items-center">
            <Button
                bind:ref={detailsButton}
                variant="unstyled"
                size="none"
                class={`operation-puck mt-0.5 inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg sm:mt-0 ${meta.bgClass} ${meta.colorClass} ${meta.ringClass} ${confirmed ? `operation-complete operation-${item.operation}` : ''}`}
                title="View request details"
                ariaLabel={`View ${meta.label} request details for ${item.keyLabel}`}
                onclick={openDetailsModal}
            >
                <span class="operation-icon">
                    <Icon icon={meta.icon} title={meta.label} size="5" />
                </span>
            </Button>

            <div class="min-w-0 flex-1">
                <!-- Label + key row -->
                <div class="flex flex-wrap items-baseline gap-2">
                    <span class={`text-[11px] font-semibold uppercase tracking-wider ${meta.colorClass}`}>{meta.label}</span>
                    <span class="text-neutral-300 dark:text-neutral-700">·</span>
                    <span class="mono break-all text-[14px] font-medium text-neutral-950 dark:text-neutral-50">{item.keyLabel}</span>
                </div>

                <!-- Note + requestor + age row -->
                <div class="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] text-neutral-500 dark:text-neutral-400">
                    {#if item.note}
                        <span class="font-medium text-neutral-800 dark:text-neutral-200">{item.note}</span>
                        <span class="text-neutral-300 dark:text-neutral-700">·</span>
                    {/if}
                    {#if item.requestor}
                        <span class="mono text-xs">{item.requestor}</span>
                        <span class="text-neutral-300 dark:text-neutral-700">·</span>
                    {/if}
                    <span
                        class="text-xs tabular-nums text-neutral-400 dark:text-neutral-500"
                        title={`Expires ${expiresIn(item)}`}
                    >
                        {ageLabel(item)}
                    </span>
                </div>
            </div>
        </div>

        <!-- Right on desktop / Row below on mobile: Verification code + Actions -->
        <div class="flex items-center justify-between gap-3 pl-12.5 sm:shrink-0 sm:justify-end sm:pl-0">
            <div data-testid="verification-code">
                {#if payload.status === 'loading'}
                    <span
                        class="inline-flex h-8 items-center rounded-lg border border-neutral-200 bg-neutral-50 px-2.5 text-xs text-neutral-400 dark:border-neutral-800 dark:bg-neutral-800/60"
                        aria-label="Loading"
                    >
                        · · ·
                    </span>
                {:else if payload.status === 'ready' && payload.code}
                    <Button
                        variant="unstyled"
                        size="none"
                        class="inline-flex items-center gap-2 rounded-lg border border-neutral-200/90 bg-neutral-50/90 px-3 py-1.5 hover:border-neutral-300 hover:bg-neutral-100 dark:border-neutral-800 dark:bg-neutral-800/60 dark:hover:border-neutral-700 dark:hover:bg-neutral-800"
                        title={showCodeAsEmoji ? 'Show as text' : 'Show as emoji'}
                        ariaLabel={`Verification code ${showCodeAsEmoji ? payload.code.emoji.join(' ') : payload.code.text}, ${showCodeAsEmoji ? 'show as text' : 'show as emoji'}`}
                        onclick={() => verificationCodeFormat.toggle()}
                    >
                        {#if showCodeAsEmoji}
                            <span class="flex items-center gap-1.5 text-xl leading-none">
                                {#each payload.code.emoji as emoji, i (i)}
                                    <span>{emoji}</span>
                                {/each}
                            </span>
                        {:else}
                            <span class="mono text-sm font-semibold tracking-widest text-neutral-900 dark:text-neutral-50">{payload.code.text}</span>
                        {/if}
                    </Button>
                {:else if payload.status === 'ready'}
                    <span
                        class="inline-flex items-center gap-1.5 rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-800 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-300"
                        title="You can't check where this request came from. Older versions of revaulter-cli don't send a code."
                    >
                        <Icon icon="triangle-alert" title="" size="3.5" />
                        No verification code
                    </span>
                {/if}
            </div>

            <div class="flex shrink-0 items-center gap-1.5">
                {#if confirmed}
                    <div class="inline-flex items-center gap-1.5 px-3 py-1.5 text-[13px] font-medium text-emerald-600 dark:text-emerald-400">
                        <Icon icon="check" title="" size="3.5" />
                        Confirmed
                    </div>
                {:else if canceled}
                    <div class="inline-flex items-center gap-1.5 px-3 py-1.5 text-[13px] font-medium text-rose-600 dark:text-rose-400">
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
                        variant="icon"
                        size="none"
                        class="h-[30px] w-[30px] p-0"
                        title="Decline"
                        ariaLabel="Decline"
                        disabled={working || (localStatus !== 'pending' && localStatus !== '_failed')}
                        onclick={doCancel}
                    >
                        <Icon icon="x" title="Decline" size="3.5" />
                    </Button>
                {/if}
            </div>
        </div>
    </div>

    {#if payload.status === 'invalid'}
        <div class="mt-3 ml-12.5 flex gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
            <span class="mt-px shrink-0"><Icon icon="x-circle" title="" size="3.5" /></span>
            <div>{payload.message}</div>
        </div>
    {:else if payload.status === 'error'}
        <div class="mt-3 ml-12.5 flex gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
            <span class="mt-px shrink-0"><Icon icon="x-circle" title="" size="3.5" /></span>
            <div>Couldn't load this request: {payload.message}</div>
        </div>
    {/if}

    {#if error}
        <div class="mt-3 ml-12.5 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
            {error}
        </div>
    {/if}

    <!-- Padded inset TTL progress bar -->
    <div class="mt-3.5 pl-12.5">
        <div
            class="h-1 w-full overflow-hidden rounded-full bg-neutral-100 dark:bg-neutral-800"
            title={`Expires ${expiresIn(item)}`}
        >
            <div
                class={`h-full rounded-full transition-[width] duration-1000 ease-linear ${ttlIsLow(item) ? 'bg-rose-500 dark:bg-rose-400' : 'bg-neutral-400 dark:bg-neutral-500'}`}
                style={`width: ${ttlPercent(item)}%;`}
            ></div>
        </div>
    </div>
</div>

{#if detailsModalOpen}
    <!-- svelte-ignore a11y_click_events_have_key_events -->
    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <div
        class="fixed inset-0 z-40 bg-neutral-950/50 backdrop-blur-sm"
        onclick={closeDetailsModal}
    ></div>
    <section class="pointer-events-none fixed inset-0 z-50 flex items-center justify-center px-4 py-6">
        <div
            class="pointer-events-auto flex w-full max-w-md flex-col overflow-hidden rounded-2xl border border-neutral-200 bg-white shadow-2xl outline-none dark:border-neutral-800 dark:bg-neutral-900"
            role="dialog"
            aria-modal="true"
            aria-labelledby={`request-detail-title-${item.state}`}
            tabindex="-1"
        >
            <!-- Modal Header -->
            <div class="flex items-center justify-between gap-3 border-b border-neutral-200 px-5 py-4 dark:border-neutral-800">
                <div class="flex min-w-0 items-center gap-3">
                    <div
                        class={`inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${meta.bgClass} ${meta.colorClass}`}
                    >
                        <Icon icon={meta.icon} title={meta.label} size="5" />
                    </div>
                    <div class="min-w-0">
                        <h2 id={`request-detail-title-${item.state}`} class="text-[15px] font-semibold text-neutral-950 dark:text-neutral-50">
                            {meta.label} request
                        </h2>
                        <div class="mono truncate text-xs text-neutral-500 dark:text-neutral-400">
                            {item.keyLabel}
                        </div>
                    </div>
                </div>

                <Button
                    variant="icon"
                    size="icon"
                    ariaLabel="Close request details"
                    onclick={closeDetailsModal}
                >
                    <Icon icon="x" title="Close" size="4" />
                </Button>
            </div>

            <!-- Modal Body -->
            <dl class="divide-y divide-neutral-100 px-5 py-2 text-sm dark:divide-neutral-800/80">
                <div class="flex items-baseline justify-between gap-4 py-2.5">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Key label</dt>
                    <dd class="mono break-all text-right text-[13px] font-medium text-neutral-950 dark:text-neutral-50">
                        {item.keyLabel}
                    </dd>
                </div>

                <div class="flex items-baseline justify-between gap-4 py-2.5">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Algorithm</dt>
                    <dd class="mono text-right text-[13px] text-neutral-900 dark:text-neutral-100">
                        {item.algorithm}
                    </dd>
                </div>

                {#if item.note}
                    <div class="flex items-baseline justify-between gap-4 py-2.5">
                        <dt class="shrink-0 text-xs font-medium text-neutral-500 dark:text-neutral-400">Note</dt>
                        <dd class="text-right text-[13px] text-neutral-900 dark:text-neutral-100">
                            {item.note}
                        </dd>
                    </div>
                {/if}

                {#if payload.status === 'ready' && payload.code}
                    <div class="flex items-center justify-between gap-4 py-2.5">
                        <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Verification code</dt>
                        <dd class="flex items-center gap-2.5">
                            <span class="flex gap-1 text-lg leading-none">
                                {#each payload.code.emoji as emoji, i (i)}
                                    <span>{emoji}</span>
                                {/each}
                            </span>
                            <span class="text-neutral-300 dark:text-neutral-700">·</span>
                            <span class="mono text-xs font-semibold tracking-widest text-neutral-800 dark:text-neutral-200">
                                {payload.code.text}
                            </span>
                        </dd>
                    </div>
                {/if}

                {#if item.requestor}
                    <div class="flex items-baseline justify-between gap-4 py-2.5">
                        <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Requestor IP</dt>
                        <dd class="mono text-right text-[13px] text-neutral-900 dark:text-neutral-100">
                            {item.requestor}
                        </dd>
                    </div>
                {/if}

                {#if item.requestorAuth}
                    <div class="flex items-baseline justify-between gap-4 py-2.5">
                        <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Authentication</dt>
                        <dd class="text-right text-[13px] text-neutral-900 dark:text-neutral-100">
                            {item.requestorAuth === 'oidc' ? 'OIDC' : 'Request key'}
                        </dd>
                    </div>
                {/if}

                {#if item.requestorAuth === 'oidc' && (item.oidcSubject || item.oidcIssuer)}
                    <div class="py-3">
                        <dt class="mb-1.5 text-xs font-medium text-neutral-500 dark:text-neutral-400">OIDC identity</dt>
                        <dd class="space-y-2 rounded-lg border border-neutral-200/80 bg-neutral-50 px-3 py-2.5 text-xs dark:border-neutral-800 dark:bg-neutral-800/50">
                            {#if item.oidcSubject}
                                <div>
                                    <div class="text-[11px] font-medium text-neutral-400 dark:text-neutral-500">Subject</div>
                                    <div class="mono mt-0.5 break-all text-neutral-900 dark:text-neutral-100">
                                        {item.oidcSubject}
                                    </div>
                                </div>
                            {/if}
                            {#if item.oidcIssuer}
                                <div>
                                    <div class="text-[11px] font-medium text-neutral-400 dark:text-neutral-500">Issuer</div>
                                    <div class="mono mt-0.5 break-all text-neutral-900 dark:text-neutral-100">
                                        {item.oidcIssuer}
                                    </div>
                                </div>
                            {/if}
                        </dd>
                    </div>
                {/if}

                <div class="flex items-baseline justify-between gap-4 py-2.5">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Requested</dt>
                    <dd class="text-right text-xs text-neutral-700 dark:text-neutral-300">
                        {ageLabel(item)} ({formatExactTime(item.date)})
                    </dd>
                </div>

                <div class="flex items-baseline justify-between gap-4 py-2.5">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Expires</dt>
                    <dd class={`text-right text-xs ${ttlIsLow(item) ? 'font-medium text-rose-600 dark:text-rose-400' : 'text-neutral-700 dark:text-neutral-300'}`}>
                        {expiresIn(item)} ({formatExactTime(item.expiry)})
                    </dd>
                </div>

                <div class="py-2.5">
                    <dt class="mb-1 text-xs font-medium text-neutral-500 dark:text-neutral-400">Request ID</dt>
                    <dd class="mono break-all text-xs text-neutral-600 dark:text-neutral-400">
                        {item.state}
                    </dd>
                </div>
            </dl>
        </div>
    </section>
{/if}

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
