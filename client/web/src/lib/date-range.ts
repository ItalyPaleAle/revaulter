import { addDays, endOfDay, getDay, getDaysInMonth, startOfDay, startOfMonth, subDays } from 'date-fns'

// All times are milliseconds since the Unix epoch, and dates are in the browser's time zone

// A preset covers the given duration up to the time it's resolved, like "Last hour"
export type DateRangePreset = {
    id: string
    label: string
    durationMs: number
}

// A selection in the date range picker
// Presets are relative, so they're resolved against the current time whenever they're used
export type DateRangeValue = { kind: 'preset'; presetId: string } | { kind: 'custom'; start: number; end: number }

// A null bound means the range is open on that side
export type ResolvedDateRange = {
    start: number | null
    end: number | null
}

const minuteMs = 60_000

// Returns the absolute range for a selection at the time now
// A preset ends at the current time, so it's left open-ended and includes events recorded after it's resolved
export function resolveDateRange(value: DateRangeValue, presets: DateRangePreset[], now: number): ResolvedDateRange {
    if (value.kind === 'custom') {
        return { start: value.start, end: value.end }
    }

    const preset = presets.find((p) => p.id === value.presetId)
    if (!preset) {
        return { start: null, end: null }
    }
    return { start: now - preset.durationMs, end: null }
}

// The earliest time a range can start: the beginning of the day maxDays ago
export function earliestRangeStart(now: number, maxDays: number): number {
    return startOfDay(subDays(now, maxDays)).getTime()
}

// The latest time a range can end: the end of today
export function latestRangeEnd(now: number): number {
    return endOfDay(now).getTime()
}

// The last millisecond of the minute, so an end time typed with minute precision includes that whole minute
export function endOfMinute(ms: number): number {
    return Math.floor(ms / minuteMs) * minuteMs + minuteMs - 1
}

function pad(n: number): string {
    return String(n).padStart(2, '0')
}

// Formats a time as the value of an <input type="date">
export function toDateInputValue(ms: number): string {
    const d = new Date(ms)
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

// Formats a time as the value of an <input type="time">, with minute precision
export function toTimeInputValue(ms: number): string {
    const d = new Date(ms)
    return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

// Parses the values of an <input type="date"> and an <input type="time">, and returns null if either is incomplete or invalid
export function fromDateTimeInputs(date: string, time: string): number | null {
    const dateMatch = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date)
    const timeMatch = /^(\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?$/.exec(time)
    if (!dateMatch || !timeMatch) {
        return null
    }

    const [year, month, day] = [Number(dateMatch[1]), Number(dateMatch[2]), Number(dateMatch[3])]
    const [hours, minutes] = [Number(timeMatch[1]), Number(timeMatch[2])]
    const result = new Date(year, month - 1, day, hours, minutes)

    // The Date constructor rolls over out-of-range parts, such as February 30, so check they round-trip
    if (result.getFullYear() !== year || result.getMonth() !== month - 1 || result.getDate() !== day) {
        return null
    }
    return result.getTime()
}

// Returns why a custom range can't be applied, or null if it can
export function validateDateRange(
    start: number | null,
    end: number | null,
    now: number,
    maxDays: number
): string | null {
    if (start === null) {
        return 'Enter a valid start date and time.'
    }
    if (end === null) {
        return 'Enter a valid end date and time.'
    }
    if (start < earliestRangeStart(now, maxDays)) {
        return `The start can't be more than ${maxDays} days ago.`
    }
    if (end > latestRangeEnd(now)) {
        return "The end can't be after today."
    }
    if (start >= end) {
        return 'The start must be before the end.'
    }
    return null
}

// Returns the cells of a month calendar whose weeks start on Sunday
// Cells before the first day and after the last day of the month are null, so the result fills whole weeks
export function calendarCells(month: Date): (Date | null)[] {
    const first = startOfMonth(month)
    const cells: (Date | null)[] = []
    for (let i = 0; i < getDay(first); i++) {
        cells.push(null)
    }
    const days = getDaysInMonth(first)
    for (let i = 0; i < days; i++) {
        cells.push(addDays(first, i))
    }
    while (cells.length % 7 !== 0) {
        cells.push(null)
    }
    return cells
}

// Formats a range for display, such as "Dec 5, 3:00 PM – Dec 6, 1:14 PM", leaving out the parts both ends share
export function formatDateRange(start: number, end: number): string {
    return new Intl.DateTimeFormat(undefined, {
        month: 'short',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
    }).formatRange(start, end)
}
