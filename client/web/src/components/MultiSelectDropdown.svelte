<script lang="ts" module>
export type MultiSelectOption = {
    value: string
    label: string
}
</script>

<script lang="ts">
import { tick } from 'svelte'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'

import { listenForDismiss } from '$lib/dismiss'

interface Props {
    // Name of what's being filtered, used in the button's accessible name, and shown before the current selection when there's no icon
    label: string
    // Name of an icon shown at the start of the button, in place of the label
    icon?: string
    options: MultiSelectOption[]
    // Values of the selected options
    // The component doesn't change it: it reports the new selection with onchange
    selected: string[]
    // Shown on the button when every option is selected
    allLabel?: string
    // Shown on the button when no option is selected
    noneLabel?: string
    disabled?: boolean
    onchange: (selected: string[]) => void
}

let {
    label,
    icon,
    options,
    selected,
    allLabel = 'All',
    noneLabel = 'None',
    disabled = false,
    onchange,
}: Props = $props()

const panelId = $props.id()

let open = $state(false)
let root: HTMLDivElement | undefined = $state()
let trigger: HTMLButtonElement | undefined = $state()

let selectedSet = $derived(new Set(selected))
let summary = $derived.by(() => {
    if (selectedSet.size === 0) {
        return noneLabel
    }
    if (options.every((option) => selectedSet.has(option.value))) {
        return allLabel
    }
    if (selectedSet.size === 1) {
        return options.find((option) => selectedSet.has(option.value))?.label ?? noneLabel
    }
    return `${selectedSet.size} selected`
})

// While open, close on a pointer down outside the dropdown, or on Escape
$effect(() => {
    if (!open || !root) {
        return
    }

    return listenForDismiss(root, {
        onOutside: () => {
            open = false
        },
        onEscape: () => void close(),
    })
})

// Reports a selection in the order of the options, regardless of the order the user clicked them in
function emit(next: Set<string>) {
    onchange(options.filter((option) => next.has(option.value)).map((option) => option.value))
}

function toggle(value: string) {
    const next = new Set(selectedSet)
    if (next.has(value)) {
        next.delete(value)
    } else {
        next.add(value)
    }
    emit(next)
}

function selectOnly(value: string) {
    emit(new Set([value]))
}

function selectAll() {
    emit(new Set(options.map((option) => option.value)))
}

async function close() {
    open = false
    await tick()
    trigger?.focus()
}

// Keyboard users who tab out of the dropdown leave it closed behind them
// Safari doesn't focus checkboxes and buttons on click, so a focus change without a new target is ignored, and outside clicks are handled by the pointerdown listener instead
function handleFocusOut(event: FocusEvent) {
    const next = event.relatedTarget as Node | null
    if (next && root && !root.contains(next)) {
        open = false
    }
}
</script>

<div class="relative inline-block" bind:this={root} onfocusout={handleFocusOut}>
    <Button
        bind:ref={trigger}
        variant="unstyled"
        size="none"
        class="h-9 w-80 max-w-full overflow-hidden border border-neutral-300 bg-white text-[13px] text-neutral-900 hover:bg-neutral-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-50 dark:hover:bg-neutral-800"
        ariaLabel={`${label}: ${summary}`}
        ariaExpanded={open}
        ariaControls={panelId}
        {disabled}
        onclick={() => {
            open = !open
        }}
    >
        <!-- A fixed width keeps the button from moving under the pointer when the selection changes -->
        <span class="flex h-full w-full min-w-0 items-stretch">
            {#if icon}
                <span class="flex w-9 shrink-0 items-center justify-center border-r border-neutral-300 text-neutral-500 dark:border-neutral-700 dark:text-neutral-400">
                    <Icon {icon} title="" size="4" />
                </span>
            {/if}
            <span class="flex min-w-0 flex-1 items-center justify-between gap-2 px-3">
                <span class="min-w-0 truncate">
                    {#if !icon}
                        <span class="text-neutral-500 dark:text-neutral-400">{label}</span>
                    {/if}
                    {summary}
                </span>
                <span class={`shrink-0 text-neutral-400 transition-transform dark:text-neutral-500 ${open ? 'rotate-180' : ''}`}>
                    <Icon icon="chevron-down" title="" size="4" />
                </span>
            </span>
        </span>
    </Button>

    {#if open}
        <div
            id={panelId}
            role="group"
            aria-label={label}
            class="absolute left-0 top-full z-20 mt-1 w-80 max-w-[calc(100vw-3rem)] overflow-hidden rounded-lg border border-neutral-200 bg-white shadow-lg dark:border-neutral-800 dark:bg-neutral-900"
        >
            <ul class="max-h-80 overflow-y-auto py-1">
                {#each options as option (option.value)}
                    {@const checked = selectedSet.has(option.value)}
                    <!-- When this is the only selected option, the button selects everything again -->
                    {@const onlyThis = checked && selectedSet.size === 1}
                    <!-- Keyboard focus highlights the row like hover does, while focus left behind by a click doesn't -->
                    <li class="group/row relative flex items-center transition hover:bg-neutral-100 has-focus-visible:bg-neutral-100 dark:hover:bg-neutral-800 dark:has-focus-visible:bg-neutral-800">
                        <label class="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 py-1.5 pr-16 pl-3 text-[13px] text-neutral-900 dark:text-neutral-50">
                            <input
                                type="checkbox"
                                class="size-4 shrink-0 cursor-pointer accent-neutral-900 dark:accent-neutral-100"
                                {checked}
                                onchange={() => toggle(option.value)}
                            />
                            <span class="truncate">{option.label}</span>
                        </label>
                        <!-- Shown on hover and keyboard focus, and always on touch screens since they can't hover -->
                        <Button
                            variant="unstyled"
                            size="none"
                            class="absolute right-2 px-1.5 py-0.5 text-xs text-neutral-500 opacity-0 hover:bg-neutral-200 hover:text-neutral-900 group-hover/row:opacity-100 group-has-focus-visible/row:opacity-100 coarse:opacity-100 dark:text-neutral-400 dark:hover:bg-neutral-700 dark:hover:text-neutral-50"
                            ariaLabel={onlyThis ? 'Select all' : `Select only ${option.label}`}
                            onclick={() => (onlyThis ? selectAll() : selectOnly(option.value))}
                        >
                            {onlyThis ? 'All' : 'Only'}
                        </Button>
                    </li>
                {/each}
            </ul>
        </div>
    {/if}
</div>
