<script lang="ts">
import { formatDistanceStrict } from 'date-fns'
import { onMount, untrack } from 'svelte'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import LoadingSpinner from '$components/LoadingSpinner.svelte'

import type { PendingRequestCard } from '$lib/pending-request-cards.svelte'
import { findRequestDetailMismatch } from '$lib/request-details'
import {
    buildResponseEnvelope,
    DETAIL_MISMATCH_MESSAGE,
    decryptAndValidateRequestPayload,
    type PayloadState,
} from '$lib/request-execution'
import { v2Cancel, v2Confirm, v2GetRequest } from '$lib/v2-api'
import type { V2PendingRequestItem, V2RequestDetail } from '$lib/v2-types'
import { verificationCodeFormat } from '$lib/verification-code-format.svelte'

interface Props {
    bulkAction?: { id: number; action: 'confirm' | 'cancel' } | null
    // State of this card, which outlives the component
    card: PendingRequestCard
    // When set, the request can be declined but not confirmed
    confirmBlocked?: boolean
    item: V2PendingRequestItem
    now: number
    primaryKey: Uint8Array
    userId: string
    onConfirmStatusChange?: (state: string, status: 'loading' | 'ready' | 'unavailable' | undefined) => void
    onRemoved?: (state: string) => void
}

let {
    bulkAction = null,
    card,
    confirmBlocked = false,
    item,
    now,
    primaryKey,
    userId,
    onConfirmStatusChange,
    onRemoved,
}: Props = $props()

// Re-verify fetched details whenever the streamed list item updates
let payload = $derived.by((): PayloadState => {
    const loaded = card.payloadState
    if (loaded.status === 'ready' && findRequestDetailMismatch(item, loaded.req, userId) !== null) {
        return { status: 'invalid', message: DETAIL_MISMATCH_MESSAGE }
    }
    return loaded
})
// A bulk action issued before this item was mounted targeted the requests listed at the time, so it must not apply to this one
let handledBulkActionId = $state(untrack(() => bulkAction?.id ?? 0))

$effect(() => {
    if (
        card.localStatus === '_processing' ||
        card.localStatus === 'confirmed' ||
        card.localStatus === 'canceled' ||
        card.localStatus === '_failed'
    ) {
        return
    }
    card.localStatus = item.status
})

// The functions below can still be running after the card is unmounted, so they read the props they need before awaiting, and keep their results in card

async function ensureDetail() {
    if (card.detail) {
        return card.detail
    }
    card.detail = await v2GetRequest(item.state)
    return card.detail
}

function loadPayload(): Promise<PayloadState> {
    if (!card.payloadLoad) {
        card.payloadState = { status: 'loading' }
        card.payloadLoad = decryptPayload().then((res) => {
            card.payloadState = res
            // Don't cache transient fetch errors so retry can fetch again
            if (res.status === 'error') {
                card.payloadLoad = null
            }
            return res
        })
    }
    return card.payloadLoad
}

function retryLoadPayload() {
    if (card.payloadLoad || card.working || terminal) {
        return
    }
    card.error = null
    void loadPayload()
}

async function decryptPayload(): Promise<PayloadState> {
    const params = { item, userId, primaryKey }
    let req: V2RequestDetail
    try {
        req = await ensureDetail()
    } catch (err) {
        return { status: 'error', message: err instanceof Error ? err.message : String(err) }
    }

    return decryptAndValidateRequestPayload({ ...params, req })
}

onMount(() => {
    const state = item.state
    // Only the first mount loads the payloa
    // After that, the card has it, or an error to retry
    if (card.payloadState.status === 'loading') {
        void loadPayload()
    }

    return () => {
        onConfirmStatusChange?.(state, undefined)
    }
})

async function doCancel() {
    if (card.working || (card.localStatus !== 'pending' && card.localStatus !== '_failed')) {
        return
    }

    const state = item.state
    card.error = null
    card.working = true
    card.localStatus = '_processing'
    try {
        const res = await v2Cancel(state)
        if (!res?.canceled) {
            throw new Error('Cancel failed')
        }

        card.localStatus = 'canceled'
    } catch (err) {
        card.localStatus = '_failed'
        card.error = err instanceof Error ? err.message : String(err)
    } finally {
        card.working = false
    }
}

let canConfirm = $derived(
    !confirmBlocked &&
        !card.working &&
        payload.status === 'ready' &&
        (card.localStatus === 'pending' || card.localStatus === '_failed')
)

async function doConfirm() {
    if (!canConfirm || payload.status !== 'ready') {
        return
    }

    const loaded = payload
    const state = item.state
    card.error = null
    card.working = true
    card.localStatus = '_processing'

    try {
        if (findRequestDetailMismatch(item, loaded.req, userId) !== null) {
            throw new Error(DETAIL_MISMATCH_MESSAGE)
        }

        const { envelope, publicKey } = await buildResponseEnvelope({
            req: loaded.req,
            input: loaded.input,
            userId,
            primaryKey,
        })

        const res = await v2Confirm(state, envelope, publicKey)
        if (!res?.confirmed) {
            throw new Error('Confirm failed')
        }

        card.localStatus = 'confirmed'
    } catch (err) {
        card.localStatus = '_failed'
        card.error = err instanceof Error ? err.message : String(err)
    } finally {
        card.working = false
    }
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

function isExpired(item: V2PendingRequestItem) {
    return new Date(item.expiry * 1000) < new Date(now)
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
let confirmed = $derived(card.localStatus === 'confirmed')
let canceled = $derived(card.localStatus === 'canceled')
let terminal = $derived(confirmed || canceled)
let itemConfirmStatus = $derived<'loading' | 'ready' | 'unavailable'>(
    terminal ? 'unavailable' : payload.status === 'loading' ? 'loading' : canConfirm ? 'ready' : 'unavailable'
)

$effect(() => {
    onConfirmStatusChange?.(item.state, itemConfirmStatus)
})

// Remove the card shortly after it's confirmed or canceled, including when that finished while the card was unmounted
$effect(() => {
    if (!terminal) {
        return
    }

    const state = untrack(() => item.state)
    const timer = setTimeout(() => {
        onRemoved?.(state)
    }, 1100)
    return () => clearTimeout(timer)
})
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div
    class={`operation-card px-4 py-4 transition-colors sm:px-5 ${confirmed ? 'operation-card-complete bg-emerald-50/60 dark:bg-emerald-950/20' : canceled ? 'operation-card-canceled bg-rose-50/60 dark:bg-rose-950/20' : ''} ${terminal ? 'opacity-70' : ''}`}
>
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:gap-4">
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
                <div class="flex flex-wrap items-baseline gap-2">
                    <span class={`text-[11px] font-semibold uppercase tracking-wider ${meta.colorClass}`}>{meta.label}</span>
                    <span class="text-neutral-300 dark:text-neutral-700">·</span>
                    <span class="mono break-all text-[14px] font-medium text-neutral-950 dark:text-neutral-50">{item.keyLabel}</span>
                </div>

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
                        disabled={!canConfirm}
                        onclick={doConfirm}
                    >
                        {#if card.working && card.localStatus === '_processing'}
                            <LoadingSpinner size="0.85rem" />
                        {:else}
                            <Icon icon="check" title="" size="3.5" />
                            {card.localStatus === '_failed' && payload.status === 'ready' ? 'Retry' : 'Confirm'}
                        {/if}
                    </Button>
                    <Button
                        variant="icon"
                        size="none"
                        class="h-7.5 w-7.5 p-0"
                        title="Decline"
                        ariaLabel="Decline"
                        disabled={card.working || (card.localStatus !== 'pending' && card.localStatus !== '_failed')}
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
        <div class="mt-3 ml-12.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
            <div class="flex gap-2">
                <span class="mt-px shrink-0"><Icon icon="x-circle" title="" size="3.5" /></span>
                <div>Couldn't load this request: {payload.message}</div>
            </div>
            <Button variant="secondary" size="sm" onclick={retryLoadPayload}>
                <Icon icon="refresh-cw" title="" size="3.5" />
                Retry
            </Button>
        </div>
    {/if}

    {#if card.error}
        <div class="mt-3 ml-12.5 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
            {card.error}
        </div>
    {/if}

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
            class="pointer-events-auto flex w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-neutral-200 bg-white shadow-2xl outline-none dark:border-neutral-800 dark:bg-neutral-900"
            role="dialog"
            aria-modal="true"
            aria-labelledby={`request-detail-title-${item.state}`}
            tabindex="-1"
        >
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

            <dl class="divide-y divide-neutral-100 px-5 py-2 text-sm dark:divide-neutral-800/80">
                <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Key label</dt>
                    <dd class="mono break-all text-[13px] font-medium text-neutral-950 dark:text-neutral-50">
                        {item.keyLabel}
                    </dd>
                </div>

                <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Algorithm</dt>
                    <dd class="mono text-[13px] text-neutral-900 dark:text-neutral-100">
                        {item.algorithm}
                    </dd>
                </div>

                {#if item.note}
                    <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                        <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Note</dt>
                        <dd class="text-[13px] text-neutral-900 dark:text-neutral-100">
                            {item.note}
                        </dd>
                    </div>
                {/if}

                {#if payload.status === 'ready' && payload.code}
                    <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:gap-x-4">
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
                    <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                        <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Requestor IP</dt>
                        <dd class="mono break-all text-[13px] text-neutral-900 dark:text-neutral-100">
                            {item.requestor}
                        </dd>
                    </div>
                {/if}

                {#if item.requestorAuth}
                    <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                        <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Authentication</dt>
                        <dd class="text-[13px] text-neutral-900 dark:text-neutral-100">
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

                <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Requested</dt>
                    <dd class="text-xs text-neutral-700 dark:text-neutral-300">
                        {ageLabel(item)} ({formatExactTime(item.date)})
                    </dd>
                </div>

                <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Expires</dt>
                    <dd class={`text-xs ${ttlIsLow(item) ? 'font-medium text-rose-600 dark:text-rose-400' : 'text-neutral-700 dark:text-neutral-300'}`}>
                        {#if isExpired(item)}
                            Expired
                        {:else}
                            {expiresIn(item)} ({formatExactTime(item.expiry)})
                        {/if}
                    </dd>
                </div>

                <div class="flex flex-col gap-1 py-2.5 sm:flex-row sm:flex-wrap sm:items-baseline sm:justify-between sm:gap-x-4">
                    <dt class="text-xs font-medium text-neutral-500 dark:text-neutral-400">Request ID</dt>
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
