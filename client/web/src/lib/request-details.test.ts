import { describe, expect, it } from 'vitest'

import { findRequestDetailMismatch } from '$lib/request-details'
import type { V2PendingRequestItem, V2RequestDetail } from '$lib/v2-types'

const USER_ID = 'user-1'

function listItem(): V2PendingRequestItem {
    // The list omits empty values
    return {
        state: '3f1c2a7e-5b6d-4e8f-9a0b-1c2d3e4f5a6b',
        status: 'pending',
        operation: 'encrypt',
        userId: USER_ID,
        keyLabel: 'scratch-key',
        algorithm: 'A256GCM',
        requestor: '10.0.0.1',
        requestorAuth: 'oidc',
        oidcIssuer: 'https://token.actions.githubusercontent.com',
        oidcSubject: 'repo:example/app:ref:refs/heads/main',
        date: 1_700_000_000,
        expiry: 1_700_000_300,
    }
}

function requestDetail(): V2RequestDetail {
    // The request has empty strings for the values the list omits
    return {
        ...listItem(),
        note: '',
        encryptedRequest: { kemCiphertext: '', nonce: '', ciphertext: '' },
    }
}

describe('findRequestDetailMismatch', () => {
    it('accepts a request that matches the listed one', () => {
        expect(findRequestDetailMismatch(listItem(), requestDetail(), USER_ID)).toBeNull()
    })

    it('ignores the status, which changes over time', () => {
        expect(findRequestDetailMismatch(listItem(), { ...requestDetail(), status: 'completed' }, USER_ID)).toBeNull()
    })

    it('detects every field that differs from the one shown', () => {
        const changes: Partial<V2RequestDetail>[] = [
            { state: 'other-state' },
            { operation: 'sign' },
            { keyLabel: 'prod-signing-key' },
            { algorithm: 'ES256' },
            { note: 'deploy' },
            { requestor: '10.0.0.2' },
            { requestorAuth: 'requestKey' },
            { oidcIssuer: 'https://other.example.com' },
            { oidcSubject: 'repo:attacker/app:ref:refs/heads/main' },
            { date: 1_700_000_001 },
            { expiry: 1_700_000_301 },
        ]
        for (const change of changes) {
            const field = Object.keys(change)[0]
            expect(findRequestDetailMismatch(listItem(), { ...requestDetail(), ...change }, USER_ID)).toBe(field)
        }
    })

    it("requires the signed-in user's ID", () => {
        expect(findRequestDetailMismatch(listItem(), { ...requestDetail(), userId: 'user-2' }, USER_ID)).toBe('userId')
        expect(findRequestDetailMismatch({ ...listItem(), userId: 'user-2' }, requestDetail(), USER_ID)).toBe('userId')
        expect(findRequestDetailMismatch(listItem(), requestDetail(), 'user-2')).toBe('userId')
        expect(findRequestDetailMismatch(listItem(), requestDetail(), '')).toBe('userId')
    })
})
