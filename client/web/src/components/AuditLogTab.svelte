<script lang="ts">
import { formatDistanceToNowStrict, isToday, isYesterday } from 'date-fns'
import { SvelteSet } from 'svelte/reactivity'

import Button from '$components/Button.svelte'
import DateRangePicker from '$components/DateRangePicker.svelte'
import Icon from '$components/Icon.svelte'
import MultiSelectDropdown from '$components/MultiSelectDropdown.svelte'

import { type DateRangePreset, type DateRangeValue, resolveDateRange } from '$lib/date-range'
import { v2AuditEvents } from '$lib/v2-api'
import type { V2AuditEvent } from '$lib/v2-types'

type AuditDayGroup = {
    key: string
    label: string
    events: V2AuditEvent[]
}

type MetadataRow = {
    key: string
    label: string
    value: string
    mono: boolean
}

let auditEvents = $state<V2AuditEvent[]>([])
let auditCursor = $state('')
let auditLoading = $state(false)
let auditHasMore = $state(false)
let auditError = $state<string | null>(null)
let loaded = $state(false)
let copiedId = $state<string | null>(null)
let copyResetTimer: ReturnType<typeof setTimeout> | null = null
const expandedIds = new SvelteSet<string>()

let dayGroups = $derived(groupByDay(auditEvents))

async function copyToClipboard(value: string) {
    try {
        await navigator.clipboard.writeText(value)
        copiedId = value
        if (copyResetTimer) {
            clearTimeout(copyResetTimer)
        }
        copyResetTimer = setTimeout(() => {
            copiedId = null
            copyResetTimer = null
        }, 2000)
    } catch {
        // Clipboard write can fail in insecure contexts
        // Ignore the error
    }
}

const eventTypeOptions = [
    'auth.register_finish',
    'auth.finalize_signup',
    'auth.pubkey_bundle_set',
    'auth.login_finish',
    'auth.logout',
    'auth.request_key_regenerate',
    'auth.request_auth_methods_change',
    'auth.request_oidc_issuer_add',
    'auth.request_oidc_issuer_delete',
    'auth.allowed_ips_change',
    'auth.display_name_change',
    'auth.wrapped_key_update',
    'auth.credential_add_finish',
    'auth.credential_rename',
    'auth.credential_delete',
    'auth.device_login_finish',
    'auth.pairing_create',
    'auth.pairing_hello',
    'auth.pairing_complete',
    'auth.pairing_cancel',
    'request.create',
    'request.confirm',
    'request.cancel',
    'request.expire',
    'signing_key.create',
    'signing_key.publish',
    'signing_key.unpublish',
    'signing_key.delete',
    'signing_key.auto_store',
]

const eventTypeDropdownOptions = eventTypeOptions.map((eventType) => ({
    value: eventType,
    label: eventTypeLabel(eventType),
}))

// Every event type is selected by default
let selectedEventTypes = $state<string[]>([...eventTypeOptions])

const minuteMs = 60_000
const dayMs = 24 * 60 * minuteMs

// Events are retained for 30 days, so the last preset covers all of them
const dateRangePresets: DateRangePreset[] = [
    { id: '30m', label: 'Last 30 minutes', durationMs: 30 * minuteMs },
    { id: '1h', label: 'Last hour', durationMs: 60 * minuteMs },
    { id: '12h', label: 'Last 12 hours', durationMs: 12 * 60 * minuteMs },
    { id: '1d', label: 'Last day', durationMs: dayMs },
    { id: '7d', label: 'Last week', durationMs: 7 * dayMs },
    { id: '30d', label: 'Last 30 days', durationMs: 30 * dayMs },
]

// A custom range can start up to a day before the oldest retained events
const dateRangeMaxDays = 31

const defaultDateRange: DateRangeValue = { kind: 'preset', presetId: '30d' }
let dateRange = $state<DateRangeValue>(defaultDateRange)

// Presets are relative to the current time, so they're resolved when the filter changes, and every page of results uses the same bounds
let resolvedDateRange = resolveDateRange(defaultDateRange, dateRangePresets, Date.now())

// Incremented when the filter changes, so responses for a previous filter are discarded
let loadGeneration = 0

// Labels for the metadata keys the server records
// Keys not listed here are humanized from their camelCase name
const metadataLabels: Record<string, string> = {
    keyLabel: 'Key',
    note: 'Note',
    operation: 'Operation',
    algorithm: 'Algorithm',
    jwtIssuer: 'Token issuer',
    jwtSubject: 'Token subject',
    jwtId: 'Token ID',
    published: 'Published',
    hasProof: 'Publication proof',
    pairingSessionId: 'Pairing session ID',
    oldCount: 'Allowed IPs before',
    newCount: 'Allowed IPs after',
    reauthCredentialId: 'Confirmed with passkey',
    requestKeyEnabled: 'Request key enabled',
    requestOidcEnabled: 'OIDC tokens enabled',
    issuerId: 'Issuer ID',
    issuer: 'Issuer',
    audience: 'Audience',
    subject: 'Subject',
    discovery: 'JWKS discovery',
    reason: 'Reason',
}

// Metadata keys shown first in the details, in this order, because they identify what the event acted on
const metadataPriority = ['keyLabel', 'note', 'operation', 'algorithm']

$effect(() => {
    if (!loaded && !auditLoading) {
        loaded = true
        void loadAuditEvents()
    }
})

async function loadAuditEvents(cursor?: string) {
    const generation = loadGeneration
    auditLoading = true
    auditError = null
    try {
        // With every event type selected, ask for all events, which also includes types this client doesn't know about
        const eventTypes = selectedEventTypes.length === eventTypeOptions.length ? [] : selectedEventTypes
        const res = await v2AuditEvents({
            cursor,
            eventTypes,
            since: resolvedDateRange.start,
            until: resolvedDateRange.end,
        })
        if (generation !== loadGeneration) {
            return
        }
        if (cursor) {
            auditEvents = [...auditEvents, ...res.events]
        } else {
            auditEvents = res.events
        }
        auditCursor = res.nextCursor
        auditHasMore = res.nextCursor !== ''
    } catch (err) {
        if (generation !== loadGeneration) {
            return
        }
        auditError = err instanceof Error ? err.message : String(err)
    } finally {
        if (generation === loadGeneration) {
            auditLoading = false
        }
    }
}

function handleEventTypesChange(next: string[]) {
    selectedEventTypes = next
    reloadAuditEvents()
}

function handleDateRangeChange(next: DateRangeValue) {
    dateRange = next
    resolvedDateRange = resolveDateRange(next, dateRangePresets, Date.now())
    reloadAuditEvents()
}

// Clears the list and loads the first page for the current filters
function reloadAuditEvents() {
    loadGeneration++
    auditEvents = []
    auditCursor = ''
    auditHasMore = false
    auditError = null
    expandedIds.clear()

    // With no event type selected there's nothing to load
    if (selectedEventTypes.length === 0) {
        auditLoading = false
        return
    }

    void loadAuditEvents()
}

function toggleExpanded(id: string) {
    if (expandedIds.has(id)) {
        expandedIds.delete(id)
    } else {
        expandedIds.add(id)
    }
}

function eventDate(entry: V2AuditEvent): Date {
    return new Date(entry.createdAt * 1000)
}

// Groups events by local calendar day, keeping the order the server returned them in (newest first)
function groupByDay(events: V2AuditEvent[]): AuditDayGroup[] {
    const groups = new Map<string, AuditDayGroup>()
    for (const entry of events) {
        const date = eventDate(entry)
        const key = Number.isNaN(date.getTime()) ? 'unknown' : date.toDateString()
        let group = groups.get(key)
        if (!group) {
            group = { key, label: formatDayLabel(date), events: [] }
            groups.set(key, group)
        }
        group.events.push(entry)
    }
    return [...groups.values()]
}

function formatDayLabel(date: Date): string {
    if (Number.isNaN(date.getTime())) {
        return 'Unknown date'
    }
    if (isToday(date)) {
        return 'Today'
    }
    if (isYesterday(date)) {
        return 'Yesterday'
    }

    const sameYear = date.getFullYear() === new Date().getFullYear()
    return new Intl.DateTimeFormat(undefined, {
        weekday: 'short',
        month: 'short',
        day: 'numeric',
        year: sameYear ? undefined : 'numeric',
    }).format(date)
}

function formatTimeOfDay(unix: number): string {
    const date = new Date(unix * 1000)
    if (Number.isNaN(date.getTime())) {
        return '-'
    }

    return new Intl.DateTimeFormat(undefined, {
        hour: 'numeric',
        minute: '2-digit',
    }).format(date)
}

function eventTypeLabel(eventType: string): string {
    return eventType.replace(/_/g, ' ').replace(/\./g, ' › ')
}

function auditOutcomeClass(outcome: string): string {
    switch (outcome) {
        case 'success':
            return 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300'
        case 'failure':
            return 'bg-rose-100 text-rose-800 dark:bg-rose-950/50 dark:text-rose-300'
        case 'denied':
            return 'bg-amber-100 text-amber-800 dark:bg-amber-950/50 dark:text-amber-300'
        default:
            return 'bg-neutral-100 text-neutral-800 dark:bg-neutral-800 dark:text-neutral-300'
    }
}

function formatRelativeTimestamp(unix: number): string {
    const date = new Date(unix * 1000)
    if (Number.isNaN(date.getTime())) {
        return 'Unknown'
    }

    return formatDistanceToNowStrict(date, { addSuffix: true })
}

function formatExactTimestamp(unix: number): string {
    const date = new Date(unix * 1000)
    if (Number.isNaN(date.getTime())) {
        return 'Unknown time'
    }

    return new Intl.DateTimeFormat(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
        second: '2-digit',
        timeZoneName: 'short',
    }).format(date)
}

function authMethodLabel(method: string): string {
    switch (method) {
        case 'request_key':
            return 'Request key'
        case 'request_oidc':
            return 'OIDC token'
        case 'system':
            return 'System'
        case 'none':
            return 'None'
        default:
            return 'Session'
    }
}

function credentialKindLabel(eventType: string): { title: string; copy: string } {
    switch (eventType) {
        case 'auth.device_login_finish':
        case 'auth.pairing_hello':
        case 'auth.pairing_complete':
            return { title: 'Device', copy: 'device ID' }
        case 'auth.credential_rename':
        case 'auth.credential_delete':
        case 'auth.wrapped_key_update':
            return { title: 'Credential', copy: 'credential ID' }
        default:
            return { title: 'Passkey', copy: 'passkey ID' }
    }
}

function resourceLabel(entry: V2AuditEvent): string {
    if (entry.requestState) {
        return `Request ${shortenId(entry.requestState)}`
    }
    if (entry.signingKeyId) {
        return `Signing key ${shortenId(entry.signingKeyId)}`
    }
    if (entry.credentialId) {
        return `${credentialKindLabel(entry.eventType).title} ${shortenId(entry.credentialId)}`
    }
    return 'Account'
}

function metadataString(entry: V2AuditEvent, key: string): string {
    const value = entry.metadata?.[key]
    if (typeof value !== 'string' || value === '') {
        return ''
    }
    return value
}

// Facts shown under the event name, so most entries can be read without expanding them
function summaryParts(entry: V2AuditEvent): string[] {
    const parts: string[] = []
    const keyLabel = metadataString(entry, 'keyLabel')
    if (keyLabel) {
        parts.push(`Key: ${keyLabel}`)
    }
    const note = metadataString(entry, 'note')
    if (note) {
        parts.push(`Note: ${note}`)
    }
    parts.push(authMethodLabel(entry.authMethod))
    if (entry.clientIp) {
        parts.push(entry.clientIp)
    }
    return parts
}

function shortenId(id: string): string {
    if (id.length <= 16) {
        return id
    }
    return `${id.slice(0, 8)}…${id.slice(-8)}`
}

function resourceCopyTarget(entry: V2AuditEvent): { value: string; label: string } | null {
    if (entry.requestState) {
        return { value: entry.requestState, label: 'request ID' }
    }
    if (entry.signingKeyId) {
        return { value: entry.signingKeyId, label: 'signing key ID' }
    }
    if (entry.credentialId) {
        return { value: entry.credentialId, label: credentialKindLabel(entry.eventType).copy }
    }
    return null
}

function capitalize(value: string): string {
    return value.charAt(0).toUpperCase() + value.slice(1)
}

function humanizeMetadataKey(key: string): string {
    const label = metadataLabels[key]
    if (label) {
        return label
    }

    const words = key
        .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
        .toLowerCase()
        .replace(/\bid\b/g, 'ID')
    return capitalize(words)
}

function formatMetadataValue(value: unknown): string {
    if (value === null || value === undefined) {
        return ''
    }
    if (typeof value === 'boolean') {
        return value ? 'Yes' : 'No'
    }
    if (typeof value === 'string' || typeof value === 'number') {
        return String(value)
    }
    return JSON.stringify(value)
}

function metadataRows(entry: V2AuditEvent): MetadataRow[] {
    const metadata = entry.metadata ?? {}
    const keys = Object.keys(metadata).sort((a, b) => {
        const ia = metadataPriority.indexOf(a)
        const ib = metadataPriority.indexOf(b)
        return (ia === -1 ? metadataPriority.length : ia) - (ib === -1 ? metadataPriority.length : ib)
    })

    const rows: MetadataRow[] = []
    for (const key of keys) {
        const value = formatMetadataValue(metadata[key])
        if (value === '') {
            continue
        }
        rows.push({ key, label: humanizeMetadataKey(key), value, mono: key.endsWith('Id') })
    }
    return rows
}
</script>

{#snippet copyButton(value: string, label: string)}
    <button
        type="button"
        class="flex shrink-0 cursor-pointer items-center justify-center rounded p-0.5 text-neutral-400 transition hover:bg-neutral-200/70 hover:text-neutral-900 dark:text-neutral-500 dark:hover:bg-neutral-800 dark:hover:text-neutral-50"
        aria-label={`Copy ${label}`}
        onclick={() => copyToClipboard(value)}
    >
        {#if copiedId === value}
            <Icon icon="check" title="Copied" size="3.5" />
        {:else}
            <Icon icon="copy" title={`Copy ${label}`} size="3.5" />
        {/if}
    </button>
{/snippet}

{#snippet outcomeBadge(outcome: string)}
    <span class="inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium {auditOutcomeClass(outcome)}">
        {outcome}
    </span>
{/snippet}

<div class="space-y-4">
    <div>
        <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Audit log</div>
        <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
            Recent actions performed on your account. Entries are retained for 30 days.
        </p>
    </div>

    <div class="flex flex-wrap items-end gap-3">
        <MultiSelectDropdown
            label="Event"
            icon="funnel"
            options={eventTypeDropdownOptions}
            selected={selectedEventTypes}
            allLabel="All events"
            noneLabel="No events"
            onchange={handleEventTypesChange}
        />
        <DateRangePicker
            label="Date range"
            presets={dateRangePresets}
            value={dateRange}
            maxDays={dateRangeMaxDays}
            onchange={handleDateRangeChange}
        />
    </div>

    {#if auditError}
        <div class="rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
            {auditError}
        </div>
    {/if}

    {#if selectedEventTypes.length === 0}
        <div class="rounded-lg border border-dashed border-neutral-300 bg-white px-6 py-8 text-center text-sm text-neutral-500 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-400">
            Select at least one event type to see audit events.
        </div>
    {:else if auditEvents.length === 0 && !auditLoading}
        <div class="rounded-lg border border-dashed border-neutral-300 bg-white px-6 py-8 text-center text-sm text-neutral-500 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-400">
            No audit events found.
        </div>
    {:else if auditEvents.length === 0 && auditLoading}
        <div class="rounded-lg border border-neutral-200 bg-white px-6 py-8 text-center text-sm text-neutral-500 dark:border-neutral-800 dark:bg-neutral-900 dark:text-neutral-400">
            Loading audit events...
        </div>
    {:else}
        <div class="overflow-hidden rounded-lg border border-neutral-200 dark:border-neutral-800">
            {#each dayGroups as group (group.key)}
                <section aria-label={group.label} class="border-neutral-200 not-first:border-t dark:border-neutral-800">
                    <h3 class="border-b border-neutral-200 bg-neutral-50 px-4 py-1.5 text-xs font-medium text-neutral-500 dark:border-neutral-800 dark:bg-neutral-950/40 dark:text-neutral-400">
                        {group.label}
                    </h3>
                    <ul class="divide-y divide-neutral-200 dark:divide-neutral-800">
                        {#each group.events as entry (entry.id)}
                            {@const expanded = expandedIds.has(entry.id)}
                            {@const copyTarget = resourceCopyTarget(entry)}
                            <li>
                                <Button
                                    variant="unstyled"
                                    size="none"
                                    width="full"
                                    class="group"
                                    ariaExpanded={expanded}
                                    ariaControls={`audit-event-${entry.id}`}
                                    onclick={() => toggleExpanded(entry.id)}
                                >
                                    <span class="flex w-full min-w-0 items-start gap-3 px-4 py-2.5 text-left font-normal transition group-hover:bg-neutral-50 dark:group-hover:bg-neutral-800/60">
                                        <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                                            <span class="flex flex-wrap items-center gap-x-2 gap-y-1">
                                                <span class="text-[13px] font-medium text-neutral-900 dark:text-neutral-50">
                                                    {eventTypeLabel(entry.eventType)}
                                                </span>
                                                <span class="mono whitespace-nowrap text-xs text-neutral-500 dark:text-neutral-400">
                                                    {resourceLabel(entry)}
                                                </span>
                                                {#if entry.outcome !== 'success'}
                                                    {@render outcomeBadge(entry.outcome)}
                                                {/if}
                                            </span>
                                            <span class="truncate text-xs text-neutral-500 dark:text-neutral-400">
                                                {summaryParts(entry).join(' · ')}
                                            </span>
                                        </span>
                                        <time
                                            class="mono shrink-0 pt-px text-xs text-neutral-500 dark:text-neutral-400"
                                            datetime={eventDate(entry).toISOString()}
                                            title={formatExactTimestamp(entry.createdAt)}
                                        >
                                            {formatTimeOfDay(entry.createdAt)}
                                        </time>
                                        <span class={`shrink-0 text-neutral-400 transition-transform dark:text-neutral-500 ${expanded ? '' : '-rotate-90'}`}>
                                            <Icon icon="chevron-down" title="" size="4" />
                                        </span>
                                    </span>
                                </Button>

                                {#if expanded}
                                    <dl
                                        id={`audit-event-${entry.id}`}
                                        class="grid grid-cols-1 gap-x-4 gap-y-1 border-t border-neutral-200 bg-neutral-50/70 px-4 py-3 text-xs sm:grid-cols-[9rem_minmax(0,1fr)] sm:gap-y-2 dark:border-neutral-800 dark:bg-neutral-950/30"
                                    >
                                        <dt class="text-neutral-500 dark:text-neutral-400">Time</dt>
                                        <dd class="text-neutral-900 dark:text-neutral-100">
                                            {formatExactTimestamp(entry.createdAt)}
                                            <span class="text-neutral-500 dark:text-neutral-400">({formatRelativeTimestamp(entry.createdAt)})</span>
                                        </dd>

                                        <dt class="text-neutral-500 dark:text-neutral-400">Event</dt>
                                        <dd class="mono text-neutral-900 dark:text-neutral-100">{entry.eventType}</dd>

                                        <dt class="text-neutral-500 dark:text-neutral-400">Outcome</dt>
                                        <dd>{@render outcomeBadge(entry.outcome)}</dd>

                                        <dt class="text-neutral-500 dark:text-neutral-400">Auth method</dt>
                                        <dd class="text-neutral-900 dark:text-neutral-100">{authMethodLabel(entry.authMethod)}</dd>

                                        <dt class="text-neutral-500 dark:text-neutral-400">IP address</dt>
                                        <dd class="mono text-neutral-900 dark:text-neutral-100">{entry.clientIp || '-'}</dd>

                                        {#if entry.userAgent}
                                            <dt class="text-neutral-500 dark:text-neutral-400">User agent</dt>
                                            <dd class="break-words text-neutral-900 dark:text-neutral-100">{entry.userAgent}</dd>
                                        {/if}

                                        {#if copyTarget}
                                            <dt class="text-neutral-500 dark:text-neutral-400">{capitalize(copyTarget.label)}</dt>
                                            <dd class="flex min-w-0 items-start gap-1.5">
                                                <span class="mono break-all text-neutral-900 dark:text-neutral-100">{copyTarget.value}</span>
                                                {@render copyButton(copyTarget.value, copyTarget.label)}
                                            </dd>
                                        {/if}

                                        {#if entry.httpRequestId}
                                            <dt class="text-neutral-500 dark:text-neutral-400">HTTP request ID</dt>
                                            <dd class="flex min-w-0 items-start gap-1.5">
                                                <span class="mono break-all text-neutral-900 dark:text-neutral-100">{entry.httpRequestId}</span>
                                                {@render copyButton(entry.httpRequestId, 'HTTP request ID')}
                                            </dd>
                                        {/if}

                                        {#each metadataRows(entry) as row (row.key)}
                                            <dt class="text-neutral-500 dark:text-neutral-400">{row.label}</dt>
                                            <dd class={`text-neutral-900 dark:text-neutral-100 ${row.mono ? 'mono break-all' : 'break-words'}`}>{row.value}</dd>
                                        {/each}
                                    </dl>
                                {/if}
                            </li>
                        {/each}
                    </ul>
                </section>
            {/each}
        </div>

        <div class="flex items-center justify-between">
            <div class="text-xs text-neutral-500 dark:text-neutral-400">
                {auditEvents.length} event{auditEvents.length !== 1 ? 's' : ''}
            </div>
            {#if auditHasMore}
                <Button
                    variant="secondary"
                    size="sm"
                    onclick={() => loadAuditEvents(auditCursor)}
                    disabled={auditLoading}
                >
                    {#if auditLoading}
                        <Icon icon="loader" title="Loading" size="3.5" />
                    {:else}
                        <Icon icon="chevron-down" title="Load more" size="3.5" />
                    {/if}
                    Load more
                </Button>
            {/if}
        </div>
    {/if}
</div>
