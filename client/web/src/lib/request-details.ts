import type { V2PendingRequestItem, V2RequestDetail } from '$lib/v2-types'

// Request fields shown in the approval card and details modal (userId is checked separately)
const SHOWN_FIELDS = [
    'state',
    'operation',
    'keyLabel',
    'algorithm',
    'note',
    'requestor',
    'requestorAuth',
    'oidcIssuer',
    'oidcSubject',
    'date',
    'expiry',
] as const

/**
 * Returns the first field where the fetched request detail differs from the listed item (or `userId`), or null if they match
 * Prevents a server from displaying one request in the list while returning another for execution
 */
export function findRequestDetailMismatch(
    shown: V2PendingRequestItem,
    req: V2RequestDetail,
    userId: string
): string | null {
    if (!userId || req.userId !== userId || shown.userId !== userId) {
        return 'userId'
    }

    for (const field of SHOWN_FIELDS) {
        // The list omits empty values, which the request has as empty strings
        if ((shown[field] ?? '') !== (req[field] ?? '')) {
            return field
        }
    }

    return null
}
