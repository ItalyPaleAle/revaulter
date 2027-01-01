import { createPublicKey } from 'node:crypto'

import { expect, test } from '@playwright/test'

import {
    fetchRequestPubkey,
    openAllowedIPs,
    openSettings,
    openSettingsTab,
    registerAndReachReady,
    resetBrowserState,
    resetState,
} from './helpers.mjs'
import { createVirtualPasskey } from './passkeys.mjs'

test.beforeEach(async ({ page, request }) => {
    await resetState(request)
    await resetBrowserState(page)
})

test('settings page opens at /#/settings/user with sidebar tabs and footer links', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettings(page)
        const url = new URL(page.url())
        expect(url.pathname).toBe('/')
        expect(url.hash).toBe('#/settings/user')

        // On wide screens the menu shows icons only, so tabs are found by their accessible name
        const nav = page.getByRole('navigation', { name: 'Settings' })
        for (const name of ['User', 'Passkeys', 'Password', 'Signing keys', 'Request auth', 'Firewall', 'Audit logs']) {
            await expect(nav.getByRole('button', { name, exact: true })).toBeVisible()
        }

        await expect(page.getByText(/^Revaulter\s+/)).toBeVisible()
        await expect(page.getByRole('link', { name: 'Documentation' })).toHaveAttribute(
            'href',
            'https://revaulter.italypaleale.me'
        )
        await expect(page.getByRole('link', { name: 'GitHub' })).toHaveAttribute(
            'href',
            'https://github.com/ItalyPaleAle/revaulter'
        )
    } finally {
        await auth.passkey.dispose()
    }
})

test('each settings tab has its own URL', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettings(page)
        expect(new URL(page.url()).hash).toBe('#/settings/user')

        const nav = page.getByRole('navigation', { name: 'Settings' })
        await nav.getByRole('button', { name: 'Passkeys', exact: true }).click()
        await expect.poll(() => new URL(page.url()).hash).toBe('#/settings/passkeys')
        await expect(page.getByText('Registered passkeys', { exact: true })).toBeVisible()

        await nav.getByRole('button', { name: 'Firewall', exact: true }).click()
        await expect.poll(() => new URL(page.url()).hash).toBe('#/settings/firewall')
        await expect(page.getByText('Allowed IPs', { exact: true })).toBeVisible()

        // Browser Back returns to the previous tab
        await page.goBack()
        await expect.poll(() => new URL(page.url()).hash).toBe('#/settings/passkeys')
        await expect(page.getByText('Registered passkeys', { exact: true })).toBeVisible()

        // Opening a tab's URL directly shows that tab
        await page.evaluate(() => {
            window.location.hash = '#/settings/audit-logs'
        })
        await expect(page.getByText('Audit log', { exact: true })).toBeVisible()

        // Settings without a tab opens the default one
        await page.evaluate(() => {
            window.location.hash = '#/settings'
        })
        await expect.poll(() => new URL(page.url()).hash).toBe('#/settings/user')
    } finally {
        await auth.passkey.dispose()
    }
})

// Dev builds disable update checks, so the update fields on /info and /v2/api/latest-version are stubbed
async function mockAvailableUpdate(page, releaseNotes, link) {
    await page.route('**/info', async (route) => {
        const response = await route.fetch()
        const info = await response.json()
        await route.fulfill({ response, json: { ...info, latestVersion: 'v99.0.0', updateAvailable: true } })
    })
    await page.route('**/v2/api/latest-version', async (route) => {
        const response = await route.fetch()
        const latest = await response.json()
        await route.fulfill({
            response,
            json: { ...latest, latestVersion: 'v99.0.0', updateAvailable: true, releaseNotes, link },
        })
    })
}

test('a new version is shown on the Settings button and in the settings', async ({ page }) => {
    await mockAvailableUpdate(page, '## Changes')
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await expect(page.getByRole('button', { name: 'Open settings, update available' })).toBeVisible()

        await openSettings(page)
        await expect(page.getByRole('status').filter({ hasText: 'is available' })).toContainText(
            'Revaulter v99.0.0 is available'
        )

        // The notice is shown on every tab
        await page
            .getByRole('navigation', { name: 'Settings' })
            .getByRole('button', { name: 'Passkeys', exact: true })
            .click()
        await expect(page.getByText('Revaulter v99.0.0 is available')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('release notes open in a modal', async ({ page }) => {
    await mockAvailableUpdate(
        page,
        [
            '## Changes',
            '',
            '- Sign with `ssh-agent`, see the [docs](https://revaulter.italypaleale.me/docs/)',
            '',
            '<img src=x onerror="window.releaseNotesScriptRan = true">',
            '',
            '[Not a link](javascript:window.releaseNotesScriptRan=true)',
        ].join('\n'),
        'https://releases.example.com/v99.0.0'
    )
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettings(page)
        const notesButton = page.getByRole('button', { name: 'Release notes' })
        await notesButton.click()

        const dialog = page.getByRole('dialog', { name: "What's new in v99.0.0" })
        await expect(dialog).toBeVisible()
        await expect(dialog.getByRole('heading', { name: 'Changes', exact: true })).toBeVisible()
        await expect(dialog.getByRole('listitem').filter({ hasText: 'Sign with ssh-agent' })).toBeVisible()
        await expect(dialog.getByRole('link', { name: 'docs', exact: true })).toHaveAttribute('target', '_blank')
        await expect(dialog.getByRole('link', { name: 'View the release' })).toHaveAttribute(
            'href',
            'https://releases.example.com/v99.0.0'
        )

        // Raw HTML is escaped and javascript: links are stripped
        await expect(dialog.getByText('<img src=x onerror="window.releaseNotesScriptRan = true">')).toBeVisible()
        await expect(dialog.getByRole('link', { name: 'Not a link' })).toHaveAttribute('href', '')
        expect(await page.evaluate(() => window.releaseNotesScriptRan)).toBeUndefined()

        // Escape closes the modal and gives the focus back to the button that opened it
        await page.keyboard.press('Escape')
        await expect(dialog).toHaveCount(0)
        await expect(notesButton).toBeFocused()

        await notesButton.click()
        await dialog.getByRole('button', { name: 'Close release notes' }).click()
        await expect(dialog).toHaveCount(0)

        // The settings stay open
        await expect(page.getByRole('button', { name: 'Close settings' })).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('the new version notice can be dismissed', async ({ page }) => {
    await mockAvailableUpdate(page, '## Changes')
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettings(page)
        const notice = page.getByRole('status').filter({ hasText: 'is available' })
        await expect(notice).toBeVisible()

        await page.getByRole('button', { name: 'Dismiss' }).click()
        await expect(notice).toHaveCount(0)

        // It stays hidden on other tabs, and the Settings button loses its dot
        await page
            .getByRole('navigation', { name: 'Settings' })
            .getByRole('button', { name: 'Passkeys', exact: true })
            .click()
        await expect(notice).toHaveCount(0)
        await page.getByRole('button', { name: 'Close settings' }).click()
        await expect(page.getByRole('button', { name: 'Open settings', exact: true })).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('nothing is shown when there is no new version', async ({ page }) => {
    // Dev builds have update checks disabled by default
    const serverInfo = page.waitForResponse('**/info')
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        const res = await serverInfo
        expect(res.status()).toBe(200)
        const info = await res.json()
        expect(info.latestVersion).toBeUndefined()
        expect(info.updateAvailable).toBe(false)

        await expect(page.getByRole('button', { name: 'Open settings', exact: true })).toBeVisible()
        await openSettings(page)
        await expect(page.getByRole('status').filter({ hasText: 'is available' })).toHaveCount(0)
    } finally {
        await auth.passkey.dispose()
    }
})

test('settings page navigates back to / and collapses menu on mobile', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettings(page)
        expect(new URL(page.url()).hash).toBe('#/settings/user')
        await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible()

        await page.setViewportSize({ width: 375, height: 667 })
        const menuToggle = page.getByRole('button', { name: 'Toggle settings menu' })
        const nav = page.getByRole('navigation', { name: 'Settings' })
        await expect(menuToggle).toBeVisible()
        await expect(nav).toBeHidden()
        await menuToggle.click()
        await expect(nav).toBeVisible()
        await nav.getByRole('button', { name: 'Passkeys', exact: true }).click()
        await expect(nav).toBeHidden()
        await expect.poll(() => new URL(page.url()).hash).toBe('#/settings/passkeys')

        await page.getByRole('button', { name: 'Close settings' }).click()
        const closedUrl = new URL(page.url())
        expect(closedUrl.pathname).toBe('/')
        expect(closedUrl.hash).toBe('#/')
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()

        // The logo also closes Settings
        await openSettings(page)
        await page.getByRole('button', { name: 'Back to pending approvals' }).click()
        await expect.poll(() => new URL(page.url()).hash).toBe('#/')
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()

        // Browser Back from /#/settings/user also returns to /#/ and closes Settings
        await openSettings(page)
        expect(new URL(page.url()).hash).toBe('#/settings/user')
        await page.goBack()
        expect(new URL(page.url()).hash).toBe('#/')
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()

        // Unknown paths, including unknown settings tabs, go back to the list
        for (const hash of ['#/unknown', '#/settings/unknown']) {
            await page.evaluate((h) => {
                window.location.hash = h
            }, hash)
            await expect.poll(() => new URL(page.url()).hash).toBe('#/')
            await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()
        }
    } finally {
        await auth.passkey.dispose()
    }
})

test('settings panel opens and request key can be regenerated', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettingsTab(page, 'Request auth')

        // The request key is inside the bordered container
        const requestKeyValue = page.locator('div.overflow-x-auto.mono', { hasText: 'rvk_' })
        const before = await requestKeyValue.textContent()
        await page.getByRole('button', { name: 'Regenerate Regenerate' }).click()
        await page.getByRole('button', { name: 'Yes, regenerate' }).click()
        await expect(page.getByText('Request key regenerated.')).toBeVisible()
        await expect(requestKeyValue).not.toHaveText(before || '')
    } finally {
        await auth.passkey.dispose()
    }
})

test('a dialog asks for the passkey on top of the settings while a change is confirmed', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettingsTab(page, 'Request auth')

        // Hold the start of the confirmation, so the dialog stays open until the test releases it
        let releaseConfirmation = () => {}
        const confirmationReleased = new Promise((resolve) => {
            releaseConfirmation = resolve
        })
        await page.route('**/v2/auth/reauth/begin', async (route) => {
            await confirmationReleased
            await route.continue()
        })

        await page.getByRole('button', { name: 'Regenerate Regenerate' }).click()
        await page.getByRole('button', { name: 'Yes, regenerate' }).click()

        const confirmDialog = page.getByRole('dialog', { name: 'Use your passkey to confirm this change.' })
        await expect(confirmDialog).toBeVisible()
        await expect(confirmDialog).toBeFocused()

        // Escape doesn't close the passkey confirmation dialog or leave the settings page
        await page.keyboard.press('Escape')
        await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible()

        releaseConfirmation()
        await expect(page.getByText('Request key regenerated.')).toBeVisible()
        await expect(confirmDialog).toBeHidden()
    } finally {
        await page.unroute('**/v2/auth/reauth/begin')
        await auth.passkey.dispose()
    }
})

test('request auth tab enables OIDC tokens and the request key independently', async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettingsTab(page, 'Request auth')

        const requestKeyToggle = page.getByRole('checkbox', { name: /^Request key/ })
        const oidcToggle = page.getByRole('checkbox', { name: /^OIDC tokens/ })

        // By default, only the request key is enabled, and the OIDC settings are hidden
        await expect(requestKeyToggle).toBeChecked()
        await expect(oidcToggle).not.toBeChecked()
        await expect(page.getByRole('button', { name: 'Add trusted issuer' })).toBeHidden()

        // Enabling OIDC tokens shows the user ID and the trusted issuers, and keeps the request key working
        await oidcToggle.check()
        await expect(page.getByText('Authentication methods updated')).toBeVisible()
        await expect(oidcToggle).toBeChecked()
        await expect(requestKeyToggle).toBeChecked()
        await expect(page.getByText(auth.session.userId, { exact: true })).toBeVisible()
        expect((await fetchRequestPubkey(request, auth.session.requestKey)).status).toBe(200)

        // The audience defaults to the public endpoint of the server
        await page.getByRole('button', { name: 'Add trusted issuer' }).click()
        await expect(page.getByLabel('Audience')).toHaveValue(new URL(page.url()).origin)

        // A subject made only of wildcards is rejected
        await page.getByLabel('Issuer', { exact: true }).fill('https://token.actions.githubusercontent.com')
        await page.getByLabel('Subject').fill('*')
        await page.getByRole('button', { name: 'Add issuer' }).click()
        await expect(page.getByText('subject must not consist only of wildcards')).toBeVisible()

        await page.getByLabel('Name (optional)').fill('Release workflow')
        await page.getByLabel('Subject').fill('repo:example/app:ref:refs/tags/*')
        await page.getByRole('button', { name: 'Add issuer' }).click()
        await expect(page.getByText('OIDC issuer added')).toBeVisible()
        await expect(page.getByText('Release workflow')).toBeVisible()
        await expect(page.getByText('OIDC discovery')).toBeVisible()

        // Disabling the request key hides it, and the server rejects it
        await requestKeyToggle.uncheck()
        await expect(requestKeyToggle).not.toBeChecked()
        await expect(page.getByRole('button', { name: 'Regenerate Regenerate' })).toBeHidden()
        expect((await fetchRequestPubkey(request, auth.session.requestKey)).status).toBe(403)

        // Disabling OIDC tokens hides the issuers without deleting them
        await oidcToggle.uncheck()
        await expect(oidcToggle).not.toBeChecked()
        await expect(page.getByText('Release workflow')).toBeHidden()
        await oidcToggle.check()
        await expect(oidcToggle).toBeChecked()
        await expect(page.getByText('Release workflow')).toBeVisible()

        await page.getByRole('button', { name: 'Remove OIDC issuer' }).click()
        await expect(page.getByText('OIDC issuer removed')).toBeVisible()
        await expect(page.getByText('No trusted issuers.')).toBeVisible()

        // Re-enabling the request key makes it work again
        // The checkbox changes as soon as it's clicked, so wait for the key to be shown again, which happens once the server has saved the change
        await requestKeyToggle.check()
        await expect(requestKeyToggle).toBeChecked()
        await expect(page.getByRole('button', { name: 'Regenerate Regenerate' })).toBeVisible()
        expect((await fetchRequestPubkey(request, auth.session.requestKey)).status).toBe(200)
    } finally {
        await auth.passkey.dispose()
    }
})

test('user tab includes the request key in the trust command only while it is enabled', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        // Settings open on the User tab
        await openSettings(page)
        const settingsNav = page.getByRole('navigation', { name: 'Settings' })
        const trustCommand = page.getByTestId('cli-trust-command')
        await expect(trustCommand).toContainText(`--request-key ${auth.session.requestKey}`)

        // Disable the request key
        // The key is hidden once the server has saved the change
        await settingsNav.getByRole('button', { name: 'Request auth', exact: true }).click()
        await page.getByRole('checkbox', { name: /^Request key/ }).uncheck()
        await expect(page.getByRole('button', { name: 'Regenerate Regenerate' })).toBeHidden()

        // Without the request key, the command only pins the fingerprint
        await settingsNav.getByRole('button', { name: 'User', exact: true }).click()
        await expect(trustCommand).toContainText('--fingerprint ')
        await expect(trustCommand).not.toContainText('--request-key')
    } finally {
        await auth.passkey.dispose()
    }
})

test.describe('request auth toggle', () => {
    test.use({ serviceWorkers: 'block' })

    test('request auth toggle reverts when saving fails', async ({ page, request }) => {
        const auth = await registerAndReachReady(page, 'Settings User')

        try {
            await openSettingsTab(page, 'Request auth')

            // Make the next save fail
            await page.route('**/v2/auth/request-auth-methods', (route) =>
                route.fulfill({
                    status: 500,
                    contentType: 'application/json',
                    body: JSON.stringify({ error: 'Simulated failure' }),
                })
            )

            const requestKeyToggle = page.getByRole('checkbox', { name: /^Request key/ })
            await requestKeyToggle.click()
            await expect(page.getByText('Simulated failure')).toBeVisible()

            // The checkbox shows the saved value again, and the key still works
            await expect(requestKeyToggle).toBeChecked()
            await expect(page.getByRole('button', { name: 'Regenerate Regenerate' })).toBeVisible()
            expect((await fetchRequestPubkey(request, auth.session.requestKey)).status).toBe(200)
        } finally {
            await auth.passkey.dispose()
        }
    })
})

test('display name can be updated', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettings(page)

        // Click edit button for display name
        await page.getByRole('button', { name: 'Edit display name' }).click()
        await page.locator('input[placeholder="Display name"]').fill('New Name')
        await page.getByRole('button', { name: 'Save' }).first().click()
        await expect(page.getByText('Display name updated.')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('allowed IPs can be updated successfully', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openAllowedIPs(page)
        await page.locator('textarea').fill('127.0.0.1\n10.0.0.0/8')
        await page.getByRole('button', { name: 'Save allowed IPs' }).click()
        await expect(page.getByText('Allowed IPs updated')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('invalid allowed IP input shows validation error', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openAllowedIPs(page)
        await page.locator('textarea').fill('not-an-ip')
        await page.getByRole('button', { name: 'Save allowed IPs' }).click()
        await expect(page.getByText('invalid IP: not-an-ip')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('passkeys tab shows credentials', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettingsTab(page, 'Passkeys')
        // Should show at least one passkey with creation timestamp
        await expect(page.getByText('Created')).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('adding a passkey without PRF stops before server persistence', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')
    const incompatiblePasskey = await createVirtualPasskey(page, { hasPrf: false })

    try {
        let addCredentialFinishes = 0
        page.on('request', (request) => {
            if (new URL(request.url()).pathname === '/v2/auth/credentials/add/finish') {
                addCredentialFinishes += 1
            }
        })

        await openSettingsTab(page, 'Passkeys')
        await page.getByRole('button', { name: 'Add passkey' }).click()
        await page.getByLabel('Passkey name (optional)').fill('No PRF')
        await page.getByRole('button', { name: 'Register passkey' }).click()

        await expect(
            page.getByText(
                'This passkey does not support the PRF extension Revaulter needs to protect your local keys. Add a PRF-capable passkey or use a browser and authenticator that support WebAuthn PRF.'
            )
        ).toBeVisible()
        await expect(page.getByRole('link', { name: 'Learn about compatible passkeys' })).toHaveAttribute(
            'href',
            'https://revaulter.italypaleale.me/docs/what-is-revaulter/#supported-passkeys'
        )
        expect(addCredentialFinishes).toBe(0)
    } finally {
        await incompatiblePasskey.dispose()
        await auth.passkey.dispose()
    }
})

test('passkey delete button is disabled when only one passkey', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettingsTab(page, 'Passkeys')
        // The delete button should be disabled when there's only one credential
        const deleteBtn = page.getByRole('button', { name: 'Delete passkey' })
        await expect(deleteBtn).toBeDisabled()
    } finally {
        await auth.passkey.dispose()
    }
})

test('password tab shows set password form when no password', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await openSettingsTab(page, 'Password')
        await expect(page.getByText('No password is currently set')).toBeVisible()
        await expect(page.getByRole('button', { name: 'Set password' })).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('logout returns the user to sign-in', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Settings User')

    try {
        await page.getByRole('button', { name: 'Sign out' }).click()
        await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()
    } finally {
        await auth.passkey.dispose()
    }
})

test('signing key can be derived, published, and re-published with stored proof', async ({ page, request }) => {
    const auth = await registerAndReachReady(page, 'Signing Key User')

    try {
        await openSettingsTab(page, 'Signing keys')
        await page.locator('input#signing-key-label').fill('e2e-publish')
        await page.getByRole('button', { name: 'Derive key' }).click()

        // The derived key card surfaces the key id; capture it for the public-fetch assertion below
        await expect(page.getByText('Derived key')).toBeVisible()
        const keyIdLocator = page.locator('div.mono.mt-1.break-all').first()
        const keyId = (await keyIdLocator.textContent())?.trim()
        if (!keyId) {
            throw new Error('Could not read derived key id from the settings UI')
        }

        // Publish the derived key — this signs the publication payload with the session anchor
        // The derived-key publish button has accessible name "Publish Publish" (icon title + label); the stored-key list uses aria-label "Publish key", so we target the exact form
        const publishButton = page.getByRole('button', { name: 'Publish Publish', exact: true })
        await publishButton.click()
        // After publishing the button is replaced with a "Published" status badge; "Published" also appears as a tooltip title inside the badge's check icon, so we wait for the publish button to disappear instead
        await expect(publishButton).toBeHidden()

        // Public .jwk response carries the proof + anchor pubkeys; .pem stays raw PEM
        const jwkRes = await request.get(`/v2/signing-keys/${keyId}.jwk`)
        expect(jwkRes.status()).toBe(200)
        const jwk = await jwkRes.json()
        expect(jwk.publicationPayload).toBeTruthy()
        expect(jwk.publicationSignatureEs384).toBeTruthy()
        expect(jwk.publicationSignatureMldsa87).toBeTruthy()
        expect(jwk.anchorEs384PublicKey).toBeTruthy()
        expect(jwk.anchorMldsa87PublicKey).toBeTruthy()

        const pemRes = await request.get(`/v2/signing-keys/${keyId}.pem`)
        expect(pemRes.status()).toBe(200)
        const pemText = await pemRes.text()
        expect(pemText).toContain('-----BEGIN PUBLIC KEY-----')
        expect(pemText).not.toContain('publicationPayload')
    } finally {
        await auth.passkey.dispose()
    }
})

for (const { algorithm, crv } of [
    { algorithm: 'ES384', crv: 'P-384' },
    { algorithm: 'ES512', crv: 'P-521' },
]) {
    test(`${algorithm} signing key can be derived and published`, async ({ page, request }) => {
        const auth = await registerAndReachReady(page, `Signing Key User ${algorithm}`)

        try {
            await openSettingsTab(page, 'Signing keys')
            await page.locator('input#signing-key-label').fill(`e2e-${algorithm.toLowerCase()}`)
            await page.locator('select#signing-key-algorithm').selectOption(algorithm)
            await page.getByRole('button', { name: 'Derive key' }).click()

            await expect(page.getByText('Derived key')).toBeVisible()
            const keyId = (await page.locator('div.mono.mt-1.break-all').first().textContent())?.trim()
            if (!keyId) {
                throw new Error('Could not read derived key id from the settings UI')
            }

            // Publishing sends the proof of possession, which the server checks with the key's own curve and hash
            const publishButton = page.getByRole('button', { name: 'Publish Publish', exact: true })
            await publishButton.click()
            await expect(publishButton).toBeHidden()

            const jwkRes = await request.get(`/v2/signing-keys/${keyId}.jwk`)
            expect(jwkRes.status()).toBe(200)
            const body = await jwkRes.json()
            expect(body.algorithm).toBe(algorithm)
            expect(body.jwk.kty).toBe('EC')
            expect(body.jwk.crv).toBe(crv)
            expect(body.publicationPayload).toContain(`algorithm=${algorithm}`)

            const pemRes = await request.get(`/v2/signing-keys/${keyId}.pem`)
            expect(pemRes.status()).toBe(200)
            const pemKey = createPublicKey(await pemRes.text())
            expect(pemKey.asymmetricKeyDetails?.namedCurve).toBe(crv === 'P-384' ? 'secp384r1' : 'secp521r1')
            const jwkKey = createPublicKey({ key: body.jwk, format: 'jwk' })
            expect(pemKey.equals(jwkKey)).toBe(true)
        } finally {
            await auth.passkey.dispose()
        }
    })
}

test('legacy unpublished signing key without possession proof sends a fresh proof when published', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Legacy Signing Key User')

    try {
        await openSettingsTab(page, 'Signing keys')
        await page.locator('input#signing-key-label').fill('legacy-unpub')
        await page.getByRole('button', { name: 'Derive key' }).click()
        await expect(page.getByText('Derived key')).toBeVisible()

        const keyId = (await page.locator('div.mono.mt-1.break-all').first().textContent())?.trim()
        if (!keyId) {
            throw new Error('Could not read derived key id from the settings UI')
        }

        // Simulate a migrated v2 unpublished row reporting hasProof=true but possessionVerified=false on list reload
        await page.route('**/v2/api/signing-keys', async (route) => {
            if (route.request().method() !== 'GET') {
                await route.continue()
                return
            }
            const res = await route.fetch()
            const items = await res.json()
            for (const item of items) {
                if (item.id === keyId && !item.published) {
                    item.hasProof = true
                    item.possessionVerified = false
                }
            }
            await route.fulfill({ response: res, json: items })
        })

        // Trigger a fresh list fetch via the stored-key Publish action, which re-derives and reloads signingKeys first
        const publishReqPromise = page.waitForRequest(
            (req) => req.method() === 'POST' && req.url().endsWith(`/v2/api/signing-keys/${keyId}`)
        )
        await page.getByRole('button', { name: 'Publish key' }).click()
        const publishReq = await publishReqPromise
        const publishBody = JSON.parse(publishReq.postData() || '{}')
        expect(publishBody.published).toBe(true)
        expect(publishBody.publicationPayload).toBeTruthy()
        expect(publishBody.possessionSignature).toBeTruthy()

        await expect(page.getByText('Signing key "legacy-unpub" published.')).toBeVisible()
    } finally {
        await page.unrouteAll({ behavior: 'ignoreErrors' })
        await auth.passkey.dispose()
    }
})

test('audit log can be filtered by event type', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Audit User')

    try {
        await openSettingsTab(page, 'Audit logs')

        const registerLabel = 'auth › register finish'
        const rows = page.getByRole('region').getByRole('listitem')
        const registerRows = rows.filter({ hasText: registerLabel })
        const otherRows = rows.filter({ hasNotText: registerLabel })
        await expect(registerRows.first()).toBeVisible()
        await expect(otherRows.first()).toBeVisible()

        // Every event type is selected by default
        await page.getByRole('button', { name: 'Event: All events' }).click()
        const panel = page.getByRole('group', { name: 'Event' })
        const checkboxes = panel.getByRole('checkbox')
        await expect(checkboxes.first()).toBeVisible()
        await expect(panel.getByRole('checkbox', { checked: false })).toHaveCount(0)

        // "Only" shows up on hover, and leaves just that event type selected
        const registerOption = panel.getByRole('listitem').filter({ hasText: registerLabel })
        await registerOption.hover()
        await registerOption.getByRole('button', { name: `Select only ${registerLabel}` }).click()
        await expect(page.getByRole('button', { name: `Event: ${registerLabel}` })).toBeVisible()
        await expect(panel.getByRole('checkbox', { checked: true })).toHaveCount(1)
        await expect(registerOption.getByRole('checkbox')).toBeChecked()
        await expect(registerRows.first()).toBeVisible()
        await expect(otherRows).toHaveCount(0)

        // On the only selected event type, the same button selects everything again
        await registerOption.getByRole('button', { name: 'Select all' }).click()
        await expect(page.getByRole('button', { name: 'Event: All events' })).toBeVisible()
        await expect(otherRows.first()).toBeVisible()
        await expect(registerRows.first()).toBeVisible()

        // Unchecking an event type hides its events
        await registerOption.getByRole('checkbox').uncheck()
        const total = await checkboxes.count()
        await expect(page.getByRole('button', { name: `Event: ${total - 1} selected` })).toBeVisible()
        await expect(otherRows.first()).toBeVisible()
        await expect(registerRows).toHaveCount(0)

        // With nothing selected, there's nothing to list
        await registerOption.hover()
        await registerOption.getByRole('button', { name: `Select only ${registerLabel}` }).click()
        await registerOption.getByRole('checkbox').uncheck()
        await expect(page.getByRole('button', { name: 'Event: No events' })).toBeVisible()
        await expect(page.getByText('Select at least one event type to see audit events.')).toBeVisible()
        await expect(rows).toHaveCount(0)

        // Escape closes the dropdown and moves focus back to its button
        await page.keyboard.press('Escape')
        await expect(panel).toBeHidden()
        await expect(page.getByRole('button', { name: 'Event: No events' })).toBeFocused()

        // Clicking outside closes it too
        await page.getByRole('button', { name: 'Event: No events' }).click()
        await expect(panel).toBeVisible()
        await page.getByText('Recent actions performed on your account.').click()
        await expect(panel).toBeHidden()
    } finally {
        await auth.passkey.dispose()
    }
})

test('audit log can be filtered by date range', async ({ page }) => {
    const auth = await registerAndReachReady(page, 'Audit Range User')

    // Returns the local date offset days from today, in the format of <input type="date">
    const localDate = (offset) =>
        page.evaluate((o) => {
            const d = new Date()
            d.setDate(d.getDate() + o)
            return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
        }, offset)

    try {
        await openSettingsTab(page, 'Audit logs')
        const rows = page.getByRole('region').getByRole('listitem')
        await expect(rows.first()).toBeVisible()

        // Presets replace the selection right away
        await page.getByRole('button', { name: 'Date range: Last 30 days' }).click()
        await page.getByRole('button', { name: 'Last 30 minutes', exact: true }).click()
        await expect(page.getByRole('button', { name: 'Date range: Last 30 minutes' })).toBeVisible()
        await expect(rows.first()).toBeVisible()

        // The custom range form starts from the current selection
        await page.getByRole('button', { name: 'Choose a custom date range' }).click()
        const panel = page.getByRole('group', { name: 'Date range: custom range' })
        const today = await localDate(0)
        await expect(panel.getByLabel('End date')).toHaveValue(today)

        // A range that ended before the account was created has no events
        const yesterday = await localDate(-1)
        await panel.getByLabel('Start date').fill(yesterday)
        await panel.getByLabel('Start time').fill('00:00')
        await panel.getByLabel('End date').fill(yesterday)
        await panel.getByLabel('End time').fill('01:00')
        await panel.getByRole('button', { name: /^Apply/ }).click()
        await expect(panel).toBeHidden()
        await expect(page.getByRole('button', { name: /^Date range: (?!Last)/ })).toBeVisible()
        await expect(page.getByText('No audit events found.')).toBeVisible()

        // Ranges that end before they start, or start too long ago, can't be applied
        await page.getByRole('button', { name: 'Choose a custom date range' }).click()
        await panel.getByLabel('Start time').fill('02:00')
        await expect(panel.getByText('The start must be before the end.')).toBeVisible()
        await expect(panel.getByRole('button', { name: /^Apply/ })).toBeDisabled()
        await panel.getByLabel('Start date').fill(await localDate(-40))
        await expect(panel.getByText("The start can't be more than 31 days ago.")).toBeVisible()
        await expect(panel.getByRole('button', { name: /^Apply/ })).toBeDisabled()

        // Clicking a day in the calendar selects the whole day
        // The calendar opens on the month of the end date, which on the 1st is the month before today's
        if (yesterday.slice(0, 7) !== today.slice(0, 7)) {
            await panel.getByRole('button', { name: 'Next month' }).click()
        }
        await panel.locator('[aria-current="date"]').click()
        await expect(panel.getByLabel('Start date')).toHaveValue(today)
        await expect(panel.getByLabel('Start time')).toHaveValue('00:00')
        await expect(panel.getByLabel('End date')).toHaveValue(today)
        await expect(panel.getByLabel('End time')).toHaveValue('23:59')

        // Pressing Enter in a field applies the range
        await panel.getByLabel('End time').press('Enter')
        await expect(panel).toBeHidden()
        await expect(rows.first()).toBeVisible()

        // The calendar doesn't go past the current month, or back further than the allowed range
        await page.getByRole('button', { name: 'Choose a custom date range' }).click()
        await expect(panel.getByRole('button', { name: 'Next month' })).toBeDisabled()
        const previousMonth = panel.getByRole('button', { name: 'Previous month' })
        for (let i = 0; i < 3 && (await previousMonth.isEnabled()); i++) {
            await previousMonth.click()
        }
        await expect(previousMonth).toBeDisabled()

        // Escape closes the panel and moves focus back to the calendar button
        await page.keyboard.press('Escape')
        await expect(panel).toBeHidden()
        await expect(page.getByRole('button', { name: 'Choose a custom date range' })).toBeFocused()
    } finally {
        await auth.passkey.dispose()
    }
})
