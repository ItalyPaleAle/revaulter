import { describe, expect, it } from 'vitest'

import {
    calendarCells,
    type DateRangePreset,
    earliestRangeStart,
    endOfMinute,
    fromDateTimeInputs,
    resolveDateRange,
    toDateInputValue,
    toTimeInputValue,
    validateDateRange,
} from '$lib/date-range'

const presets: DateRangePreset[] = [
    { id: '1h', label: 'Last hour', durationMs: 60 * 60_000 },
    { id: '1d', label: 'Last day', durationMs: 24 * 60 * 60_000 },
]

// Local times, so the tests pass in any time zone
const now = new Date(2026, 11, 6, 13, 14, 30).getTime()

describe('resolveDateRange', () => {
    it('resolves a preset to an open-ended range that starts the preset duration ago', () => {
        expect(resolveDateRange({ kind: 'preset', presetId: '1h' }, presets, now)).toEqual({
            start: now - 60 * 60_000,
            end: null,
        })
    })

    it('returns a custom range as is', () => {
        expect(resolveDateRange({ kind: 'custom', start: 10, end: 20 }, presets, now)).toEqual({ start: 10, end: 20 })
    })

    it('leaves the range open for an unknown preset', () => {
        expect(resolveDateRange({ kind: 'preset', presetId: 'nope' }, presets, now)).toEqual({ start: null, end: null })
    })
})

describe('date and time inputs', () => {
    it('round-trips a local time with minute precision', () => {
        expect(toDateInputValue(now)).toBe('2026-12-06')
        expect(toTimeInputValue(now)).toBe('13:14')
        expect(fromDateTimeInputs('2026-12-06', '13:14')).toBe(new Date(2026, 11, 6, 13, 14).getTime())
    })

    it('pads single-digit parts', () => {
        const t = new Date(2026, 0, 2, 3, 4).getTime()
        expect(toDateInputValue(t)).toBe('2026-01-02')
        expect(toTimeInputValue(t)).toBe('03:04')
    })

    it('accepts times with seconds', () => {
        expect(fromDateTimeInputs('2026-12-06', '13:14:30')).toBe(new Date(2026, 11, 6, 13, 14).getTime())
    })

    it('rejects incomplete and impossible values', () => {
        expect(fromDateTimeInputs('', '13:14')).toBeNull()
        expect(fromDateTimeInputs('2026-12-06', '')).toBeNull()
        expect(fromDateTimeInputs('2026-02-30', '10:00')).toBeNull()
        expect(fromDateTimeInputs('Dec 6, 2026', '10:00')).toBeNull()
    })

    it('extends a time to the end of its minute', () => {
        const minute = new Date(2026, 11, 6, 13, 14).getTime()
        expect(endOfMinute(minute)).toBe(minute + 59_999)
        expect(endOfMinute(minute + 30_000)).toBe(minute + 59_999)
    })
})

describe('validateDateRange', () => {
    const start = new Date(2026, 11, 5, 10, 0).getTime()
    const end = new Date(2026, 11, 6, 12, 0).getTime()

    it('accepts a range within the allowed window', () => {
        expect(validateDateRange(start, end, now, 31)).toBeNull()
    })

    it('reports missing values', () => {
        expect(validateDateRange(null, end, now, 31)).toMatch(/start/)
        expect(validateDateRange(start, null, now, 31)).toMatch(/end/)
    })

    it('allows the start at the beginning of the day maxDays ago, but not earlier', () => {
        const earliest = earliestRangeStart(now, 31)
        expect(earliest).toBe(new Date(2026, 10, 5).getTime())
        expect(validateDateRange(earliest, end, now, 31)).toBeNull()
        expect(validateDateRange(earliest - 1, end, now, 31)).toBe("The start can't be more than 31 days ago.")
    })

    it('allows the end up to the end of today', () => {
        const endOfToday = new Date(2026, 11, 6, 23, 59, 59, 999).getTime()
        expect(validateDateRange(start, endOfToday, now, 31)).toBeNull()
        expect(validateDateRange(start, endOfToday + 1, now, 31)).toBe("The end can't be after today.")
    })

    it('requires the start to be before the end', () => {
        expect(validateDateRange(end, start, now, 31)).toBe('The start must be before the end.')
        expect(validateDateRange(start, start, now, 31)).toBe('The start must be before the end.')
    })
})

describe('calendarCells', () => {
    it('pads the first week up to the first day of the month', () => {
        // December 1, 2026 is a Tuesday
        const cells = calendarCells(new Date(2026, 11, 15))
        expect(cells.slice(0, 2)).toEqual([null, null])
        expect(cells[2]).toEqual(new Date(2026, 11, 1))
        expect(cells.filter((c) => c !== null)).toHaveLength(31)
        expect(cells.length % 7).toBe(0)
    })

    it('fills whole weeks without padding when the month starts on Sunday and ends on Saturday', () => {
        // February 2026 starts on a Sunday and has 28 days
        const cells = calendarCells(new Date(2026, 1, 1))
        expect(cells).toHaveLength(28)
        expect(cells.every((c) => c !== null)).toBe(true)
    })
})
