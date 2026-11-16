import type { V2PendingRequestItem, V2RequestDetail } from '$lib/v2-types'

// Fields of a request that the approval card and its details show, besides the user ID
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
 * Returns the name of the first field that differs between the listed request the user sees and the request that is decrypted and executed, or null if they match.
 * The card is rendered from the list, while the request comes from another endpoint: a server that sent different values could get the user to approve an operation other than the one shown.
 * The user ID must also be the signed-in user's, since keys are derived from it.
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
