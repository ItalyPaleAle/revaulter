<script lang="ts">
import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import PendingItem from '$components/PendingItem.svelte'

import { getReadyViewContext } from '$lib/ready-context'

const ctx = getReadyViewContext()

let bulkAction = $state<{ id: number; action: 'confirm' | 'cancel' } | null>(null)
let itemConfirmStatuses = $state<Record<string, 'loading' | 'ready' | 'unavailable'>>({})
let now = $state(Date.now())
let bulkActionId = 0

// Approvals stay disabled until the keys the server stores are confirmed to be the ones derived from the passkey
let confirmBlocked = $derived(ctx.storedKeysCheck.status !== 'ok')
let confirmAllDisabled = $derived.by(() => {
    if (confirmBlocked || !ctx.primaryKey || ctx.pendingItems.length === 0) {
        return true
    }
    let readyCount = 0
    for (const item of ctx.pendingItems) {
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
    const id = setInterval(() => {
        now = Date.now()
    }, 5000)
    return () => clearInterval(id)
})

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

{#if ctx.storedKeysCheck.status === 'mismatch'}
    <div role="alert" class="mb-4 rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-3 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
        <div class="mb-1 flex items-center gap-1.5 font-medium">
            <Icon icon="triangle-alert" title="" size="4" />
            Approvals are disabled
        </div>
        <p>
            The keys the server stores for your account don't match the keys from your passkey ({ctx.storedKeysCheck.problems.join(', ')}).
            Someone with access to the server may have changed them to read your requests.
            Don't trust this server in the CLI until you find out why.
        </p>
    </div>
{:else if ctx.storedKeysCheck.status === 'error'}
    <div role="alert" class="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-900 dark:border-amber-900/70 dark:bg-amber-950/40 dark:text-amber-200">
        <span>Approvals are paused because the keys the server stores for your account couldn't be checked: {ctx.storedKeysCheck.message}</span>
        <Button variant="secondary" size="sm" onclick={() => void ctx.onRetryStoredKeysCheck()}>
            <Icon icon="refresh-cw" title="" size="3.5" />
            Retry
        </Button>
    </div>
{/if}

<!-- Message list -->
{#if ctx.pendingItems.length === 0}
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
        {#if ctx.pendingItems.length > 1}
            <div class="flex flex-wrap items-center justify-between gap-3 border-b border-neutral-200 bg-neutral-50 px-4 py-3 dark:border-neutral-800 dark:bg-neutral-900/70">
                <div class="text-xs font-medium text-neutral-500 dark:text-neutral-400">
                    {ctx.pendingItems.length} pending approvals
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
        {#each ctx.pendingItems as item, idx (item.state)}
            {#if ctx.primaryKey}
                <div class={idx === 0 ? '' : 'border-t border-neutral-200 dark:border-neutral-800'}>
                    <PendingItem
                        {bulkAction}
                        card={ctx.pendingRequestCards.get(item.state)}
                        {confirmBlocked}
                        {item}
                        {now}
                        primaryKey={ctx.primaryKey}
                        userId={ctx.userId}
                        onConfirmStatusChange={handleItemConfirmStatusChange}
                        onRemoved={ctx.onRemoveItem}
                    />
                </div>
            {/if}
        {/each}
    </div>
{/if}
