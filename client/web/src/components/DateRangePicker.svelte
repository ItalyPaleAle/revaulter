<script lang="ts">
import { addMonths, isAfter, isBefore, startOfDay, startOfMonth } from 'date-fns'
import { tick } from 'svelte'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import TextField from '$components/TextField.svelte'

import {
    calendarCells,
    type DateRangePreset,
    type DateRangeValue,
    earliestRangeStart,
    endOfMinute,
    formatDateRange,
    fromDateTimeInputs,
    resolveDateRange,
    toDateInputValue,
    toTimeInputValue,
    validateDateRange,
} from '$lib/date-range'
import { listenForDismiss } from '$lib/dismiss'

interface Props {
    // Name of the control, used in its accessible name
    label: string
    presets: DateRangePreset[]
    value: DateRangeValue
    // How many days back a custom range can start
    maxDays: number
    disabled?: boolean
    // The component doesn't change value: it reports the new selection with onchange
    onchange: (value: DateRangeValue) => void
}

let { label, presets, value, maxDays, disabled = false, onchange }: Props = $props()

const id = $props.id()
const presetsPanelId = `${id}-presets`
const customPanelId = `${id}-custom`
const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone
const monthFormat = new Intl.DateTimeFormat(undefined, { month: 'long', year: 'numeric' })
const dayLabelFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'full' })
// January 4, 2026 is a Sunday, so these are the weekday initials starting from Sunday
const weekdayFormat = new Intl.DateTimeFormat(undefined, { weekday: 'narrow' })
const weekdays = Array.from({ length: 7 }, (_, i) => weekdayFormat.format(new Date(2026, 0, 4 + i)))

let openPanel = $state<'presets' | 'custom' | null>(null)
let root: HTMLDivElement | undefined = $state()
let presetsButton: HTMLButtonElement | undefined = $state()
let customButton: HTMLButtonElement | undefined = $state()

// Fields of the custom range form, in the formats of <input type="date"> and <input type="time">
let startDate = $state('')
let startTime = $state('')
let endDate = $state('')
let endTime = $state('')
// The calendar's first click picks a whole day, and the second one extends the range to another day
let pickingEnd = $state(false)
let viewMonth = $state(startOfMonth(new Date()))
// When the custom form was opened, which bounds the days that can be picked
let openedAt = $state(Date.now())

let summary = $derived.by(() => {
    if (value.kind === 'custom') {
        return formatDateRange(value.start, value.end)
    }
    const presetId = value.presetId
    return presets.find((p) => p.id === presetId)?.label ?? ''
})

let formStart = $derived(fromDateTimeInputs(startDate, startTime))
// The end includes the whole minute it's set to
let formEnd = $derived.by(() => {
    const end = fromDateTimeInputs(endDate, endTime)
    return end === null ? null : endOfMinute(end)
})
let formError = $derived(validateDateRange(formStart, formEnd, openedAt, maxDays))

let earliestDay = $derived(new Date(earliestRangeStart(openedAt, maxDays)))
let today = $derived(startOfDay(openedAt))
let minDateValue = $derived(toDateInputValue(earliestDay.getTime()))
let maxDateValue = $derived(toDateInputValue(today.getTime()))
let cells = $derived(calendarCells(viewMonth))
let canGoBack = $derived(isAfter(viewMonth, startOfMonth(earliestDay)))
let canGoForward = $derived(isBefore(viewMonth, startOfMonth(today)))

// While a panel is open, close it on a pointer down outside the picker, or on Escape
$effect(() => {
    if (!openPanel || !root) {
        return
    }

    return listenForDismiss(root, {
        onOutside: () => {
            openPanel = null
        },
        onEscape: () => void closePanel(),
    })
})

// Closes the open panel and moves focus back to the button that opened it
async function closePanel() {
    const button = openPanel === 'custom' ? customButton : presetsButton
    openPanel = null
    await tick()
    button?.focus()
}

// Keyboard users who tab out of the picker leave it closed behind them
// Safari doesn't focus buttons on click, so a focus change without a new target is ignored, and outside clicks are handled by the pointerdown listener instead
function handleFocusOut(event: FocusEvent) {
    const next = event.relatedTarget as Node | null
    if (next && root && !root.contains(next)) {
        openPanel = null
    }
}

function togglePresets() {
    openPanel = openPanel === 'presets' ? null : 'presets'
}

function toggleCustom() {
    if (openPanel === 'custom') {
        openPanel = null
        return
    }
    openCustom()
}

// Opens the custom range form, filled in with the current selection
function openCustom() {
    const now = Date.now()
    const resolved = resolveDateRange(value, presets, now)
    const start = resolved.start ?? earliestRangeStart(now, maxDays)
    const end = resolved.end ?? now

    openedAt = now
    startDate = toDateInputValue(start)
    startTime = toTimeInputValue(start)
    endDate = toDateInputValue(end)
    endTime = toTimeInputValue(end)
    viewMonth = startOfMonth(end)
    pickingEnd = false
    openPanel = 'custom'
}

function selectPreset(presetId: string) {
    onchange({ kind: 'preset', presetId })
    void closePanel()
}

function apply(event: SubmitEvent) {
    event.preventDefault()
    if (formError !== null || formStart === null || formEnd === null) {
        return
    }
    onchange({ kind: 'custom', start: formStart, end: formEnd })
    void closePanel()
}

function pickDay(day: Date) {
    const picked = toDateInputValue(day.getTime())
    if (!pickingEnd) {
        startDate = picked
        startTime = '00:00'
        endDate = picked
        endTime = '23:59'
        pickingEnd = true
        return
    }

    // Dates in the YYYY-MM-DD format sort as strings
    if (picked < startDate) {
        startDate = picked
    } else {
        endDate = picked
    }
    pickingEnd = false
}

function dayClass(dayValue: string, isDisabled: boolean): string {
    if (dayValue === startDate || dayValue === endDate) {
        return 'bg-neutral-900 text-white dark:bg-neutral-100 dark:text-neutral-900'
    }
    if (startDate < dayValue && dayValue < endDate) {
        return 'bg-neutral-100 text-neutral-900 dark:bg-neutral-800 dark:text-neutral-50'
    }
    if (isDisabled) {
        return 'text-neutral-400 dark:text-neutral-600'
    }
    return 'text-neutral-900 hover:bg-neutral-100 dark:text-neutral-50 dark:hover:bg-neutral-800'
}
</script>

{#snippet dateTimeFields(name: string, date: string, time: string, setDate: (value: string) => void, setTime: (value: string) => void)}
    <fieldset>
        <legend class="mb-1 text-xs font-medium text-neutral-600 dark:text-neutral-300">{name}</legend>
        <!-- The browsers' own pickers are hidden, since the calendar below replaces them -->
        <div class="flex gap-2">
            <div class="min-w-0 flex-1">
                <TextField
                    type="date"
                    size="sm"
                    ariaLabel={`${name} date`}
                    min={minDateValue}
                    max={maxDateValue}
                    class="[&::-webkit-calendar-picker-indicator]:hidden"
                    value={date}
                    oninput={(event) => setDate((event.target as HTMLInputElement).value)}
                />
            </div>
            <div class="w-24 shrink-0">
                <TextField
                    type="time"
                    size="sm"
                    ariaLabel={`${name} time`}
                    class="[&::-webkit-calendar-picker-indicator]:hidden"
                    value={time}
                    oninput={(event) => setTime((event.target as HTMLInputElement).value)}
                />
            </div>
        </div>
    </fieldset>
{/snippet}

<div class="relative inline-block w-80 max-w-full" bind:this={root} onfocusout={handleFocusOut}>
    <div class="flex h-9 w-full overflow-hidden rounded-lg border border-neutral-300 bg-white dark:border-neutral-700 dark:bg-neutral-900">
        <Button
            bind:ref={customButton}
            variant="unstyled"
            size="none"
            class="w-9 shrink-0 rounded-none border-r border-neutral-300 text-neutral-500 hover:bg-neutral-50 hover:text-neutral-900 focus-visible:ring-inset dark:border-neutral-700 dark:text-neutral-400 dark:hover:bg-neutral-800 dark:hover:text-neutral-50"
            ariaLabel="Choose a custom date range"
            ariaExpanded={openPanel === 'custom'}
            ariaControls={customPanelId}
            {disabled}
            onclick={toggleCustom}
        >
            <Icon icon="calendar" title="" size="4" />
        </Button>
        <Button
            bind:ref={presetsButton}
            variant="unstyled"
            size="none"
            class="min-w-0 flex-1 rounded-none px-3 text-[13px] text-neutral-900 hover:bg-neutral-50 focus-visible:ring-inset dark:text-neutral-50 dark:hover:bg-neutral-800"
            ariaLabel={`${label}: ${summary}`}
            ariaExpanded={openPanel === 'presets'}
            ariaControls={presetsPanelId}
            {disabled}
            onclick={togglePresets}
        >
            <span class="flex w-full min-w-0 items-center justify-between gap-2">
                <span class="min-w-0 truncate">{summary}</span>
                <span class={`shrink-0 text-neutral-400 transition-transform dark:text-neutral-500 ${openPanel === 'presets' ? 'rotate-180' : ''}`}>
                    <Icon icon="chevron-down" title="" size="4" />
                </span>
            </span>
        </Button>
    </div>

    {#if openPanel === 'presets'}
        <div
            id={presetsPanelId}
            role="group"
            aria-label={label}
            class="absolute left-0 top-full z-20 mt-1 w-full overflow-hidden rounded-lg border border-neutral-200 bg-white p-1 shadow-lg dark:border-neutral-800 dark:bg-neutral-900"
        >
            <ul>
                {#each presets as preset (preset.id)}
                    {@const selected = value.kind === 'preset' && value.presetId === preset.id}
                    <li>
                        <Button
                            variant="unstyled"
                            size="none"
                            width="full"
                            class="px-2.5 py-1.5 text-[13px] text-neutral-900 hover:bg-neutral-100 dark:text-neutral-50 dark:hover:bg-neutral-800"
                            ariaPressed={selected}
                            onclick={() => selectPreset(preset.id)}
                        >
                            <span class="flex w-full items-center justify-between gap-2 font-normal">
                                {preset.label}
                                {#if selected}
                                    <Icon icon="check" title="" size="3.5" />
                                {/if}
                            </span>
                        </Button>
                    </li>
                {/each}
                <li class="mt-1 border-t border-neutral-200 pt-1 dark:border-neutral-800">
                    <Button
                        variant="unstyled"
                        size="none"
                        width="full"
                        class="px-2.5 py-1.5 text-[13px] text-neutral-900 hover:bg-neutral-100 dark:text-neutral-50 dark:hover:bg-neutral-800"
                        ariaPressed={value.kind === 'custom'}
                        onclick={openCustom}
                    >
                        <span class="flex w-full items-center justify-between gap-2 font-normal">
                            Custom range…
                            {#if value.kind === 'custom'}
                                <Icon icon="check" title="" size="3.5" />
                            {/if}
                        </span>
                    </Button>
                </li>
            </ul>
        </div>
    {/if}

    {#if openPanel === 'custom'}
        <div
            id={customPanelId}
            role="group"
            aria-label={`${label}: custom range`}
            class="absolute left-0 top-full z-20 mt-1 w-72 max-w-[calc(100vw-3rem)] rounded-lg border border-neutral-200 bg-white shadow-lg dark:border-neutral-800 dark:bg-neutral-900"
        >
            <form class="flex flex-col gap-2 p-2.5" onsubmit={apply}>
                {@render dateTimeFields(
                    'Start',
                    startDate,
                    startTime,
                    (v) => {
                        startDate = v
                    },
                    (v) => {
                        startTime = v
                    }
                )}
                {@render dateTimeFields(
                    'End',
                    endDate,
                    endTime,
                    (v) => {
                        endDate = v
                    },
                    (v) => {
                        endTime = v
                    }
                )}

                <Button type="submit" variant="secondary" size="sm" width="full" disabled={formError !== null}>
                    Apply
                    <span aria-hidden="true" class="text-neutral-400 dark:text-neutral-500">↵</span>
                </Button>

                <div aria-live="polite" class="empty:hidden text-xs text-rose-600 dark:text-rose-400">
                    {#if formError}{formError}{/if}
                </div>

                <p class="text-xs text-neutral-500 dark:text-neutral-400">Local time ({timeZone})</p>
            </form>

            <div class="border-t border-neutral-200 p-2.5 dark:border-neutral-800">
                <div class="mb-1 flex items-center justify-between">
                    <span class="text-[13px] font-medium text-neutral-900 dark:text-neutral-50">{monthFormat.format(viewMonth)}</span>
                    <span class="flex gap-1">
                        <Button
                            variant="ghost"
                            size="none"
                            class="size-6"
                            ariaLabel="Previous month"
                            disabled={!canGoBack}
                            onclick={() => {
                                viewMonth = addMonths(viewMonth, -1)
                            }}
                        >
                            <Icon icon="chevron-left" title="" size="4" />
                        </Button>
                        <Button
                            variant="ghost"
                            size="none"
                            class="size-6"
                            ariaLabel="Next month"
                            disabled={!canGoForward}
                            onclick={() => {
                                viewMonth = addMonths(viewMonth, 1)
                            }}
                        >
                            <Icon icon="chevron-right" title="" size="4" />
                        </Button>
                    </span>
                </div>

                <div class="grid grid-cols-7 justify-items-center gap-y-0.5" role="group" aria-label={monthFormat.format(viewMonth)}>
                    {#each weekdays as weekday, i (i)}
                        <span aria-hidden="true" class="flex h-6 w-8 items-center justify-center text-xs text-neutral-500 dark:text-neutral-400">{weekday}</span>
                    {/each}
                    {#each cells as day, i (i)}
                        {#if day}
                            {@const dayValue = toDateInputValue(day.getTime())}
                            {@const isDisabled = isBefore(day, earliestDay) || isAfter(day, today)}
                            <Button
                                variant="unstyled"
                                size="none"
                                class={`size-8 text-[13px] ${dayClass(dayValue, isDisabled)} ${dayValue === maxDateValue ? 'underline underline-offset-4' : ''}`}
                                ariaLabel={dayLabelFormat.format(day)}
                                ariaPressed={startDate <= dayValue && dayValue <= endDate}
                                ariaCurrent={dayValue === maxDateValue ? 'date' : undefined}
                                disabled={isDisabled}
                                onclick={() => pickDay(day)}
                            >
                                {day.getDate()}
                            </Button>
                        {:else}
                            <span class="size-8"></span>
                        {/if}
                    {/each}
                </div>
            </div>
        </div>
    {/if}
</div>
