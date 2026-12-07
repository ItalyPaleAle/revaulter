import { formatDistanceToNowStrict } from 'date-fns'

/**
 * Formats a timestamp relative to now, such as "3 days ago"
 * Numbers are Unix seconds, strings are anything Date parses, and a missing or invalid value reads "Never"
 */
export function formatRelativeTimestamp(value: number | string | undefined | null): string {
    if (!value) {
        return 'Never'
    }

    const date = typeof value === 'string' ? new Date(value) : new Date(value * 1000)
    if (Number.isNaN(date.getTime())) {
        return 'Never'
    }

    return formatDistanceToNowStrict(date, { addSuffix: true })
}
