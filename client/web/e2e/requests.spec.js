import { createPublicKey, randomUUID, verify } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { expect, test } from '@playwright/test'

import {
    clearRequestKey,
    fetchRequestPubkey,
    getSeededRequest,
    openSettingsTab,
    registerAndReachReady,
    resetBrowserState,
    resetState,
    seedPendingRequest,
    seedUser,
    startCLIRequest,
    waitForListStream,
} from './helpers.mjs'

test.beforeEach(async ({ page, request }) => {
    await resetState(request)
    await resetBrowserState(page)
})

test('empty ready state is shown when there are no requests', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Request User')

    try {
        await waitForListStream(page)
        await expect(page.getByText('All clear')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('seeded encrypt request appears in the list', { tag: '@requeststream' }, async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Request User')
    await seedPendingRequest(request, {
        userId: auth.session.userId,
        operation: 'encrypt',
        keyLabel: 'disk-key',
        algorithm: 'A256GCM',
        requestor: '203.0.113.20',
        note: 'boot unlock',
    })

    try {
        await expect(page.getByText('Encrypt', { exact: true }).last()).toBeVisible()
        await expect(page.getByText('disk-key')).toBeVisible()
        await expect(page.getByText('203.0.113.20')).toBeVisible()
        await expect(page.getByText('boot unlock')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('seeded decrypt request appears in the list', { tag: '@requeststream' }, async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Request User')
    await seedPendingRequest(request, {
        userId: auth.session.userId,
        operation: 'decrypt',
        keyLabel: 'db-key',
        algorithm: 'A256GCM',
        requestor: '203.0.113.21',
    })

    try {
        await expect(page.getByText('Decrypt', { exact: true }).last()).toBeVisible()
        await expect(page.getByText('db-key')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('canceling a pending request removes it from the UI and updates state', { tag: '@requeststream' }, async ({
    page,
    request,
}) => {
    const auth = await registerAndReachReady(page, 'Request User')
    const seeded = await seedPendingRequest(request, {
        userId: auth.session.userId,
        operation: 'encrypt',
        keyLabel: 'cancel-key',
        algorithm: 'A256GCM',
        requestor: '203.0.113.22',
    })

    try {
        await page.getByRole('button', { name: 'Decline' }).click()
        await expect(page.getByText('All clear')).toBeVisible()

        const rec = await getSeededRequest(request, seeded.state)
        expect(rec.status).toBe('canceled')
    } finally {
        await auth.passkey.dispose()
    }
})

test('second long-poll subscriber evicts the first and the response is unavailable to the evicted caller', {
    tag: '@requeststream',
}, async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Subscriber Evict User')

    try {
        await waitForListStream(page)

        const seeded = await seedPendingRequest(request, {
            userId: auth.session.userId,
            operation: 'encrypt',
            keyLabel: 'evict-key',
            algorithm: 'A256GCM',
            requestor: '198.51.100.30',
        })

        await expect(page.getByText('evict-key')).toBeVisible()

        const url = `/v2/request/result/${seeded.state}`
        const requestOpts = {
            headers: { Authorization: `RequestKey ${auth.session.requestKey}` },
        }

        // Start subscriber #1 — it should block on the still-pending request
        const sub1Promise = request.get(url, requestOpts)

        // Give the server a moment to register subscriber #1 before subscriber #2 evicts it
        await page.waitForTimeout(500)

        // Subscriber #2 takes over the subscription, which evicts subscriber #1
        const sub2Promise = request.get(url, requestOpts)

        // Evicted subscriber #1 must return 202 pending without receiving any result
        const sub1Res = await sub1Promise
        expect(sub1Res.status()).toBe(202)
        const sub1Body = await sub1Res.json()
        expect(sub1Body.pending).toBe(true)
        expect(sub1Body.responseEnvelope).toBeUndefined()

        // Cancel the pending request from the UI so subscriber #2 can observe the terminal state
        await page.getByRole('button', { name: 'Decline' }).click()
        await expect(page.getByText('All clear')).toBeVisible()

        // Subscriber #2 receives the terminal response
        const sub2Res = await sub2Promise
        expect(sub2Res.status()).toBe(409)
        const sub2Body = await sub2Res.json()
        expect(sub2Body.failed).toBe(true)

        // Any further long-poll on the same state must report not-found because the response is consumed
        const tailRes = await request.get(url, requestOpts)
        expect(tailRes.status()).toBe(404)
    } finally {
        await auth.passkey.dispose()
    }
})

test('requests for another user are not shown', { tag: '@requeststream' }, async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Request User')
    await seedUser(request, {
        userId: 'other-user',
        displayName: 'Other User',
        state: 'ready-no-password',
    })
    await seedPendingRequest(request, {
        userId: 'other-user',
        operation: 'encrypt',
        keyLabel: 'other-key',
        algorithm: 'A256GCM',
        requestor: '203.0.113.23',
    })

    try {
        await waitForListStream(page)
        await expect(page.getByText('other-key')).toHaveCount(0)
        await expect(page.getByText('All clear')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('new seeded request appears without reload after stream is connected', { tag: '@requeststream' }, async ({
    page,
    request,
}) => {
    const auth = await registerAndReachReady(page, 'Request User')

    try {
        await waitForListStream(page)
        await expect(page.getByText('All clear')).toBeVisible()

        await seedPendingRequest(request, {
            userId: auth.session.userId,
            operation: 'encrypt',
            keyLabel: 'stream-key',
            algorithm: 'A256GCM',
            requestor: '203.0.113.24',
        })

        await expect(page.getByText('stream-key')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

// A bulk action applies only to the requests listed when it is clicked: a request that arrives later must wait for its own decision
// Seeded requests carry a payload encrypted to the user's keys, so a bulk confirm reaches the server for each item it touches
for (const action of ['Confirm all', 'Decline all']) {
    test(`requests arriving after "${action}" stay pending`, { tag: '@requeststream' }, async ({ page, request }) => {
        const auth = await registerAndReachReady(page, 'Bulk Action User')
        const seedData = {
            userId: auth.session.userId,
            operation: 'encrypt',
            algorithm: 'A256GCM',
            requestor: '203.0.113.25',
            payload: { value: Buffer.from('bulk').toString('base64url'), verificationCode: 'K7F3QX' },
        }

        // Record every browser call that confirms or cancels the late request
        // Every card loads its request's details when it's shown, so those calls don't count
        const lateState = randomUUID()
        const lateCalls = []
        page.on('request', (req) => {
            if (req.method() === 'POST' && (req.postData() ?? '').includes(lateState)) {
                lateCalls.push(`${req.method()} ${req.url()}`)
            }
        })

        try {
            await waitForListStream(page)

            const first = await seedPendingRequest(request, { ...seedData, keyLabel: 'bulk-key-1' })
            const second = await seedPendingRequest(request, { ...seedData, keyLabel: 'bulk-key-2' })
            await expect(page.getByText('2 pending approvals')).toBeVisible()

            // Wait until the bulk action has reached the server for both listed requests
            const actsOn = (state) => (res) =>
                res.request().method() === 'POST' && (res.request().postData() ?? '').includes(state)
            const handled = Promise.all([
                page.waitForResponse(actsOn(first.state)),
                page.waitForResponse(actsOn(second.state)),
            ])
            await page.getByRole('button', { name: action }).click()
            await handled

            await seedPendingRequest(request, { ...seedData, keyLabel: 'bulk-key-late', state: lateState })
            await expect(page.getByText('bulk-key-late')).toBeVisible()

            // Give a stale bulk action time to act on the new request before checking that nothing touched it
            await page.waitForTimeout(1500)
            expect(lateCalls).toEqual([])

            const rec = await getSeededRequest(request, lateState)
            expect(rec.status).toBe('pending')
            await expect(page.getByText('bulk-key-late')).toBeVisible()
        } finally {
            await auth.passkey.dispose()
        }
    })
}

test('a request shows its verification code, which switches between emojis and text', {
    tag: '@requeststream',
}, async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Verification Code User')
    const seedData = {
        userId: auth.session.userId,
        operation: 'encrypt',
        algorithm: 'A256GCM',
        requestor: '203.0.113.30',
        requestorAuth: 'requestKey',
        payload: { value: Buffer.from('hello').toString('base64url'), verificationCode: 'k7f3qx' },
    }
    const savedFormat = () => page.evaluate(() => localStorage.getItem('revaulter-verification-code-format'))

    try {
        await waitForListStream(page)
        await seedPendingRequest(request, { ...seedData, keyLabel: 'code-key-1' })

        const first = page.locator('.operation-card').filter({ hasText: 'code-key-1' })
        await expect(first.getByRole('button', { name: 'Confirm' })).toBeEnabled()

        // Clicking the operation icon opens the details modal with the algorithm and auth method
        await first.getByRole('button', { name: 'View Encrypt request details for code-key-1' }).click()
        const dialog = page.getByRole('dialog')
        await expect(dialog.getByText('A256GCM')).toBeVisible()
        await expect(dialog.getByText('Request key')).toBeVisible()
        await dialog.getByRole('button', { name: 'Close request details' }).click()

        // Emojis are shown by default, and clicking the code switches to text
        const firstCode = first.getByRole('button', { name: /^Verification code/ })
        await expect(firstCode).toHaveAccessibleName('Verification code 🐙 🐷 🔥, show as text')
        await firstCode.click()
        await expect(firstCode).toHaveAccessibleName('Verification code K7F 3QX, show as emoji')
        await expect(firstCode).toHaveText('K7F 3QX')
        expect(await savedFormat()).toBe('text')

        // The choice applies to every request
        await seedPendingRequest(request, { ...seedData, keyLabel: 'code-key-2' })
        const secondCode = page
            .locator('.operation-card')
            .filter({ hasText: 'code-key-2' })
            .getByRole('button', { name: /^Verification code/ })
        await expect(secondCode).toHaveText('K7F 3QX')

        await secondCode.click()
        await expect(firstCode).toHaveAccessibleName('Verification code 🐙 🐷 🔥, show as text')
        await expect(secondCode).toHaveAccessibleName('Verification code 🐙 🐷 🔥, show as text')
        expect(await savedFormat()).toBe('emoji')
    } finally {
        await auth.passkey.dispose()
    }
})

test('requests without a valid verification code say why', { tag: '@requeststream' }, async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Missing Code User')
    const seedData = {
        userId: auth.session.userId,
        operation: 'encrypt',
        algorithm: 'A256GCM',
        requestor: '203.0.113.31',
    }
    const value = Buffer.from('hello').toString('base64url')

    try {
        await waitForListStream(page)
        await seedPendingRequest(request, { ...seedData, keyLabel: 'no-code-key', payload: { value } })
        await seedPendingRequest(request, {
            ...seedData,
            keyLabel: 'bad-code-key',
            payload: { value, verificationCode: 'K7F3Q!' },
        })
        // Without a payload, the request carries one that can't be decrypted
        await seedPendingRequest(request, { ...seedData, keyLabel: 'dummy-key' })

        // Older clients don't send a code, so the request can still be confirmed
        const noCode = page.locator('.operation-card').filter({ hasText: 'no-code-key' })
        await expect(noCode.getByText('No verification code')).toBeVisible()
        await expect(noCode.getByRole('button', { name: 'Confirm' })).toBeEnabled()

        const badCode = page.locator('.operation-card').filter({ hasText: 'bad-code-key' })
        await expect(
            badCode.getByText("This request has an invalid verification code, so it can't be approved.")
        ).toBeVisible()
        await expect(badCode.getByRole('button', { name: 'Confirm' })).toBeDisabled()
        await expect(badCode.getByRole('button', { name: 'Decline' })).toBeEnabled()

        const dummy = page.locator('.operation-card').filter({ hasText: 'dummy-key' })
        await expect(dummy.getByText("This request can't be decrypted, so it can't be approved.")).toBeVisible()
        await expect(dummy.getByRole('button', { name: 'Confirm' })).toBeDisabled()
        await expect(dummy.getByRole('button', { name: 'Decline' })).toBeEnabled()
    } finally {
        await auth.passkey.dispose()
    }
})

test('OIDC requests show the subject and issuer of the token', { tag: '@requeststream' }, async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'OIDC Request User')

    try {
        await waitForListStream(page)
        await seedPendingRequest(request, {
            userId: auth.session.userId,
            operation: 'sign',
            keyLabel: 'release',
            algorithm: 'Ed25519',
            requestor: '203.0.113.32',
            requestorAuth: 'oidc',
            oidcIssuer: 'https://token.actions.githubusercontent.com',
            oidcSubject: 'repo:acme/app:ref:refs/tags/v3.1.0',
            note: 'Release v3.1.0',
        })

        const card = page.locator('.operation-card').filter({ hasText: 'release' })
        await card.getByRole('button', { name: 'View Sign request details for release' }).click()
        const dialog = page.getByRole('dialog')
        await expect(dialog.getByText('Ed25519')).toBeVisible()
        await expect(dialog.getByText('OIDC', { exact: true })).toBeVisible()
        await expect(dialog.getByText('repo:acme/app:ref:refs/tags/v3.1.0')).toBeVisible()
        await expect(dialog.getByText('https://token.actions.githubusercontent.com')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('regenerating the request key invalidates the old public key endpoint', async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Request User')
    const oldKey = auth.session.requestKey

    try {
        const before = await fetchRequestPubkey(request, oldKey)
        expect(before.status).toBe(200)

        await openSettingsTab(page, 'Request auth')
        await page.getByRole('button', { name: 'Regenerate Regenerate' }).click()
        await page.getByRole('button', { name: 'Yes, regenerate' }).click()
        await expect(page.getByText('Request key regenerated.')).toBeVisible()

        const current = await page.request.get('/v2/auth/session')
        const session = await current.json()
        const newKey = session.requestKey

        expect(newKey).not.toBe(oldKey)

        const oldKeyResponse = await fetchRequestPubkey(request, oldKey)
        expect(oldKeyResponse.status).toBe(404)

        const newKeyResponse = await fetchRequestPubkey(request, newKey)
        expect(newKeyResponse.status).toBe(200)
    } finally {
        await auth.passkey.dispose()
    }
})

test('an account created before v3 publishes its request key the first time the user signs in', async ({
    page,
    request,
}) => {
    const auth = await registerAndReachReady(page, 'Upgrade User')
    const requestKey = auth.session.requestKey

    try {
        // The key the browser published at signup
        const signup = await fetchRequestPubkey(request, requestKey)
        expect(signup.status).toBe(200)
        const signupBundle = JSON.parse(signup.text)
        expect(signupBundle.pubkeyBundleVersion).toBe(3)

        // After the migration, clients can't get a request key until the user signs in
        await clearRequestKey(request, auth.session.userId)
        const cleared = await fetchRequestPubkey(request, requestKey)
        expect(cleared.status).toBe(409)
        expect(cleared.text).toContain('must sign in to Revaulter once')

        // Signing in publishes the key again
        await page.getByRole('button', { name: 'Sign out' }).click()
        await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()
        const [published] = await Promise.all([
            page.waitForResponse((response) => {
                return response.url().includes('/v2/auth/pubkey-bundle') && response.request().method() === 'POST'
            }),
            page.getByRole('button', { name: 'Continue with passkey' }).click(),
        ])
        expect(published.ok()).toBe(true)
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()

        // It's derived from the primary key, so it's the same key, and the server only stores it once
        const upgraded = await fetchRequestPubkey(request, requestKey)
        expect(upgraded.status).toBe(200)
        const upgradedBundle = JSON.parse(upgraded.text)
        expect(upgradedBundle.requestEncXwingPubkey).toBe(signupBundle.requestEncXwingPubkey)
        expect(upgradedBundle.pubkeyBundleVersion).toBe(3)

        // The CLI can send requests to it again
        await waitForListStream(page)
        const encryptRun = startCLIRequest({
            operation: 'encrypt',
            requestKey,
            keyLabel: 'upgrade-key',
            algorithm: 'A256GCM',
            note: 'after upgrade',
            value: 'hello after upgrade',
        })
        await expect(page.getByText('after upgrade')).toBeVisible()
        await page.getByRole('button', { name: 'Confirm' }).click()
        const encryptResult = await encryptRun.done
        expect(encryptResult.json.keyLabel).toBe('upgrade-key')
    } finally {
        await auth.passkey.dispose()
    }
})

test('cli sign round-trips and the signature verifies against the browser-derived public key', {
    tag: '@requeststream',
}, async ({ page }) => {
    const auth = await registerAndReachReady(page, 'CLI Sign User')

    // Create a temp file with known content
    // CLI will SHA-256 it internally and request the browser to sign the digest
    const tmpRoot = mkdtempSync(join(tmpdir(), 'revaulter-e2e-sign-'))
    const inputPath = join(tmpRoot, 'sign-input.bin')
    const message = Buffer.from('revaulter sign e2e — the quick brown fox jumps over the lazy dog', 'utf8')
    writeFileSync(inputPath, message)

    try {
        await waitForListStream(page)

        // Capture the public key the browser sends alongside the response envelope
        // This is the ground truth for verification: server auto-stores exactly this JWK as published=false
        const confirmRequestPromise = page.waitForRequest(
            (req) => req.url().endsWith('/v2/api/confirm') && req.method() === 'POST'
        )

        const signRun = startCLIRequest({
            operation: 'sign',
            requestKey: auth.session.requestKey,
            keyLabel: 'sign-e2e-label',
            algorithm: 'ES256',
            note: 'cli sign e2e',
            input: inputPath,
        })

        await expect(page.getByText('cli sign e2e')).toBeVisible()

        // The card shows the same verification code as the CLI
        const cliCode = await signRun.verificationCode
        const code = page.getByRole('button', { name: /^Verification code/ })
        await expect(code).toHaveAccessibleName(`Verification code ${cliCode.emoji}, show as text`)
        await code.click()
        await expect(code).toHaveText(cliCode.text)

        await page.getByRole('button', { name: 'Confirm' }).click()

        const confirmRequest = await confirmRequestPromise
        const confirmBody = JSON.parse(confirmRequest.postData() || '{}')
        expect(confirmBody.confirm).toBe(true)
        expect(confirmBody.publicKey).toBeDefined()
        expect(confirmBody.publicKey.jwk).toBeDefined()
        expect(confirmBody.publicKey.pem).toMatch(/-----BEGIN PUBLIC KEY-----/)

        const signResult = await signRun.done
        expect(signResult.json.operation).toBe('sign')
        expect(signResult.json.algorithm).toBe('ES256')
        expect(signResult.json.keyLabel).toBe('sign-e2e-label')
        expect(typeof signResult.json.signature).toBe('string')

        // Signature is base64url-encoded raw r||s (64 bytes for ES256)
        const sigBytes = Buffer.from(signResult.json.signature, 'base64url')
        expect(sigBytes.length).toBe(64)

        // The browser signs the 32-byte SHA-256 digest of the message directly (prehashed)
        // Node's verify with 'sha256' hashes the message once, matching standard ES256 semantics
        const publicKey = createPublicKey({ key: confirmBody.publicKey.jwk, format: 'jwk' })
        const ok = verify('sha256', message, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBytes)
        expect(ok, 'CLI signature must verify against the browser-derived public key').toBe(true)

        // And the same signature must not verify against a tampered message — sanity check
        const tampered = Buffer.concat([message, Buffer.from('!')])
        const bad = verify('sha256', tampered, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBytes)
        expect(bad, 'signature must not verify against a tampered message').toBe(false)
    } finally {
        rmSync(tmpRoot, { recursive: true, force: true })
        await auth.passkey.dispose()
    }
})

// Cover the JOSE-style and long-form name pair for AES-GCM, ChaCha20-Poly1305, and XChaCha20-Poly1305
// Encrypt and decrypt must use the SAME spelling because the algorithm string is bound into the AAD verbatim
for (const algorithm of ['A256GCM', 'aes-256-gcm', 'C20P', 'chacha20-poly1305', 'XC20P', 'xchacha20-poly1305']) {
    test(`cli encrypt then decrypt round-trips hello world (algorithm=${algorithm})`, {
        tag: '@requeststream',
    }, async ({ page }) => {
        const auth = await registerAndReachReady(page, `CLI Crypto User ${algorithm}`)

        try {
            await waitForListStream(page)

            const encryptRun = startCLIRequest({
                operation: 'encrypt',
                requestKey: auth.session.requestKey,
                keyLabel: 'disk-key',
                algorithm,
                note: 'cli round trip encrypt',
                value: 'hello world',
            })

            await expect(page.getByText('cli round trip encrypt')).toBeVisible()
            await page.getByRole('button', { name: 'Confirm' }).click()

            const encryptResult = await encryptRun.done
            expect(encryptResult.json.kind).toBe('revaulter/1')
            expect(encryptResult.json.algorithm).toBe(algorithm)
            expect(encryptResult.json.keyLabel).toBe('disk-key')
            expect(typeof encryptResult.json.value).toBe('string')
            expect(typeof encryptResult.json.nonce).toBe('string')
            expect(typeof encryptResult.json.tag).toBe('string')

            // XChaCha20-Poly1305 uses a 24-byte nonce, the others a 12-byte one, and all a 16-byte tag
            const expectedNonceLength = algorithm.toLowerCase().startsWith('x') ? 24 : 12
            expect(Buffer.from(encryptResult.json.nonce, 'base64url').length).toBe(expectedNonceLength)
            expect(Buffer.from(encryptResult.json.tag, 'base64url').length).toBe(16)

            const decryptRun = startCLIRequest({
                operation: 'decrypt',
                requestKey: auth.session.requestKey,
                keyLabel: 'disk-key',
                algorithm,
                note: 'cli round trip decrypt',
                value: encryptResult.json.value,
                nonce: encryptResult.json.nonce,
                tag: encryptResult.json.tag,
                aad: encryptResult.json.additionalData,
            })

            await expect(page.getByText('cli round trip decrypt')).toBeVisible()
            await page.getByRole('button', { name: 'Confirm' }).click()

            const decryptResult = await decryptRun.done
            expect(decryptResult.json.operation).toBe('decrypt')
            expect(decryptResult.json.decodedValue).toBe('hello world')
        } finally {
            await auth.passkey.dispose()
        }
    })
}
