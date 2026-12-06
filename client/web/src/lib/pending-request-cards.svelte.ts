import type { PayloadState } from '$lib/request-execution'
import type { V2RequestDetail } from '$lib/v2-types'

/**
 * State of the card for a pending request
 * It's kept outside the card component so it survives the list being unmounted, for example while Settings is open
 * Otherwise, showing the list again would fetch every request again and forget actions in progress
 */
export class PendingRequestCard {
    localStatus = $state<string>('pending')
    working = $state(false)
    error = $state<string | null>(null)
    payloadState = $state<PayloadState>({ status: 'loading' })
    detail: V2RequestDetail | null = null
    payloadLoad: Promise<PayloadState> | null = null
}

/** Cards of the pending requests, by request state */
export class PendingRequestCards {
    private readonly cards = new Map<string, PendingRequestCard>()

    get(state: string): PendingRequestCard {
        let card = this.cards.get(state)
        if (!card) {
            card = new PendingRequestCard()
            this.cards.set(state, card)
        }
        return card
    }

    /** Drops the cards of requests that aren't listed anymore, together with their decrypted payloads */
    retain(states: Iterable<string>) {
        const keep = new Set(states)
        for (const state of this.cards.keys()) {
            if (!keep.has(state)) {
                this.cards.delete(state)
            }
        }
    }
}
