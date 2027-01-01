import { expect, test } from '@playwright/test'

import {
    clearSiteStorage,
    completePasswordSetup,
    createPasskeyManager,
    installSessionCookie,
    loginToPasswordPrompt,
    registerThroughUI,
    resetBrowserState,
    resetState,
    seedUser,
    skipPasswordSetup,
    unlockWithPassword,
} from './helpers.mjs'
import { createVirtualPasskey } from './passkeys.mjs'

test.beforeEach(async ({ page, request }) => {
    await resetState(request)
    await resetBrowserState(page)
})

test('sign-in page renders on a clean instance', async ({ page }) => {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Create a new account' })).toBeVisible()
})

test('user can register and skip password setup', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Skip Password User')

    try {
        await skipPasswordSetup(page)
        await expect(page.getByText('All clear')).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

test('user can register and save a password', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Password User')

    try {
        await completePasswordSetup(page, 'hunter2')
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

// The PRF output wraps the primary key, so the login must succeed without it ever being posted to the server
test('passwordless ready user logs in directly to ready view without sending the PRF output', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Passwordless User')

    try {
        await skipPasswordSetup(page)
        await openSignInState(page)
        await expect(
            page.getByText('Session exists but local key material is missing. Sign in again to continue.')
        ).toBeVisible()

        const loginRequest = page.waitForRequest((request) => {
            return request.url().includes('/v2/auth/login/finish') && request.method() === 'POST'
        })
        await page.getByRole('button', { name: 'Continue with passkey' }).click()
        const requestBody = (await loginRequest).postDataJSON()
        expect(requestBody.credential.clientExtensionResults.prf).toEqual({ enabled: true })
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

// Clearing browser storage reproduces a returning user whose server credential and authenticator passkey predate the current client session
// This guards against accidentally depending on local registration state during assertion serialization
test('registered passkey still signs in after site storage is cleared', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Returning Passkey User')

    try {
        await skipPasswordSetup(page)
        await page.context().clearCookies()
        await clearSiteStorage(page)
        await page.reload()
        await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()

        await page.getByRole('button', { name: 'Continue with passkey' }).click()
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

test('a dialog asks for the passkey while signing in', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Sign In Dialog User')

    try {
        await skipPasswordSetup(page)
        await page.context().clearCookies()
        await clearSiteStorage(page)
        await page.reload()
        await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()

        // Hold the start of the sign-in, so the dialog stays open until the test releases it
        let releaseSignIn = () => {}
        const signInReleased = new Promise((resolve) => {
            releaseSignIn = resolve
        })
        await page.route('**/v2/auth/login/begin', async (route) => {
            await signInReleased
            await route.continue()
        })

        await page.getByRole('button', { name: 'Continue with passkey' }).click()
        const signInDialog = page.getByRole('dialog', { name: 'Use your passkey to sign in.' })
        await expect(signInDialog).toBeVisible()
        await expect(signInDialog).toBeFocused()

        releaseSignIn()
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()
        await expect(signInDialog).toBeHidden()
    } finally {
        await page.unroute('**/v2/auth/login/begin')
        await passkey.dispose()
    }
})

test('registration explains when the authenticator does not support PRF', async ({ page }) => {
    const passkey = await createVirtualPasskey(page, { hasPrf: false })

    try {
        let registerFinishes = 0
        let loginBegins = 0
        page.on('request', (request) => {
            const path = new URL(request.url()).pathname
            if (path === '/v2/auth/register/finish') {
                registerFinishes += 1
            }
            if (path === '/v2/auth/login/begin') {
                loginBegins += 1
            }
        })

        await page.goto('/')
        await page.getByRole('button', { name: 'Create a new account' }).click()
        await page.getByLabel('Display name (optional)').fill('No PRF User')
        await page.getByRole('button', { name: 'Create account with passkey' }).click()
        await expect(
            page.getByText(
                'This passkey does not support the PRF extension Revaulter needs to protect your local keys. Sign up with a PRF-capable passkey or use a browser and authenticator that support WebAuthn PRF.'
            )
        ).toBeVisible()
        await expect(page.getByRole('link', { name: 'Learn about compatible passkeys.' })).toHaveAttribute(
            'href',
            'https://revaulter.italypaleale.me/docs/what-is-revaulter/#supported-passkeys'
        )
        expect(registerFinishes).toBe(0)
        expect(loginBegins).toBe(0)
    } finally {
        await passkey.dispose()
    }
})

test('user can register and later return to sign-in after password setup', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Password User')

    try {
        await completePasswordSetup(page, 'hunter2')
        await openSignInState(page)
        await expect(page.getByRole('button', { name: 'Continue with passkey' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

test('password-protected user can unlock with the correct password', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Protected User')

    try {
        await completePasswordSetup(page, 'hunter2')
        await openSignInState(page)

        await loginToPasswordPrompt(page)
        await unlockWithPassword(page, 'hunter2')
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

test('password-protected user sees an error for a wrong password and can recover', async ({ page }) => {
    const passkey = await registerThroughUI(page, 'Protected User')

    try {
        await completePasswordSetup(page, 'hunter2')
        await openSignInState(page)

        await loginToPasswordPrompt(page)
        await unlockWithPassword(page, 'wrong-password')
        await expect(
            page.getByText('Failed to unwrap primary key. The password or passkey may be incorrect.')
        ).toBeVisible()
        await expect(page.getByRole('heading', { name: 'Unlock with your password' })).toBeVisible()

        await unlockWithPassword(page, 'hunter2')
        await expect(page.getByRole('heading', { name: 'Pending approvals' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

test('expired ready session forces the UI back to sign-in', async ({ page, request }) => {
    const passkey = await registerThroughUI(page, 'Session User')

    try {
        await skipPasswordSetup(page)
        await resetState(request)

        await page.goto('/')
        await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

test('reload during non-ready setup resumes via session endpoint', async ({ page, request, context }) => {
    await seedUser(request, {
        userId: 'user-nonready',
        displayName: 'Non-ready User',
        state: 'registered-nonready',
    })
    await installSessionCookie(context, request, 'user-nonready')

    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Finish setting up your account' })).toBeVisible()
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Finish setting up your account' })).toBeVisible()
})

for (const reload of [false, true]) {
    test(`interrupted signup can be resumed ${reload ? 'after a reload' : 'in place'}`, async ({ page }) => {
        const passkey = await createVirtualPasskey(page)

        try {
            // Fail the sign-in that follows the registration of the passkey
            await page.route('**/v2/auth/login/begin', (route) => route.abort(), { times: 1 })
            await page.goto('/')
            await page.getByRole('button', { name: 'Create a new account' }).click()
            await page.getByRole('button', { name: 'Create account with passkey' }).click()
            await expect(page.getByRole('heading', { name: 'Finish setting up your account' })).toBeVisible()

            if (reload) {
                await page.reload()
            }
            await page.getByRole('button', { name: 'Continue account setup' }).click()
            await expect(page.getByRole('heading', { name: 'Add a password' })).toBeVisible()
            await skipPasswordSetup(page)
        } finally {
            await passkey.dispose()
        }
    })
}

test('interrupted signup can be resumed from the sign-in page', async ({ page }) => {
    const passkey = await createVirtualPasskey(page)

    try {
        await page.route('**/v2/auth/login/begin', (route) => route.abort(), { times: 1 })
        await page.goto('/')
        await page.getByRole('button', { name: 'Create a new account' }).click()
        await page.getByRole('button', { name: 'Create account with passkey' }).click()
        await page.getByRole('button', { name: 'Back to sign in' }).click()

        await page.getByRole('button', { name: 'Continue with passkey' }).click()
        await expect(page.getByRole('heading', { name: 'Add a password' })).toBeVisible()
        await skipPasswordSetup(page)
    } finally {
        await passkey.dispose()
    }
})

test('interrupted signup can not be resumed without the passkey hash saved by the browser', async ({ page }) => {
    const passkey = await createVirtualPasskey(page)

    try {
        await page.route('**/v2/auth/login/begin', (route) => route.abort(), { times: 1 })
        await page.goto('/')
        await page.getByRole('button', { name: 'Create a new account' }).click()
        await page.getByRole('button', { name: 'Create account with passkey' }).click()
        await expect(page.getByRole('heading', { name: 'Finish setting up your account' })).toBeVisible()

        await page.evaluate(() => localStorage.clear())
        await page.reload()
        await page.getByRole('button', { name: 'Continue account setup' }).click()
        await expect(page.getByText('can only be finished in the browser where it was started')).toBeVisible()
        await expect(page.getByRole('heading', { name: 'Finish setting up your account' })).toBeVisible()

        // The same happens when signing in from the sign-in page, and a reload must not offer to resume the setup
        await page.getByRole('button', { name: 'Back to sign in' }).click()
        await page.getByRole('button', { name: 'Continue with passkey' }).click()
        await expect(page.getByText('can only be finished in the browser where it was started')).toBeVisible()
        await page.reload()
        await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()
    } finally {
        await passkey.dispose()
    }
})

test('signup is rejected when the sign-in uses the passkey of another interrupted signup', async ({ page }) => {
    const manager = await createPasskeyManager(page)

    try {
        // Leave the signup of a first passkey unfinished
        const first = await manager.addAuthenticator({ active: true })
        await manager.setActive(first)
        await page.route('**/v2/auth/login/begin', (route) => route.abort(), { times: 1 })
        await page.goto('/')
        await page.getByRole('button', { name: 'Create a new account' }).click()
        await page.getByRole('button', { name: 'Create account with passkey' }).click()
        await page.getByRole('button', { name: 'Back to sign in' }).click()

        // Register a second passkey, then sign in with the first one
        const second = await manager.addAuthenticator()
        await manager.setActive(second)
        await page.route(
            '**/v2/auth/login/begin',
            async (route) => {
                await manager.setActive(first)
                await route.continue()
            },
            { times: 1 }
        )
        await page.getByRole('button', { name: 'Create a new account' }).click()
        await page.getByRole('button', { name: 'Create account with passkey' }).click()
        await expect(page.getByText('can only be finished in the browser where it was started')).toBeVisible()

        // The second signup can still be finished with its own passkey
        await manager.setActive(second)
        await page.getByRole('button', { name: 'Continue account setup' }).click()
        await expect(page.getByRole('heading', { name: 'Add a password' })).toBeVisible()
        await skipPasswordSetup(page)
    } finally {
        await manager.dispose()
    }
})

async function openSignInState(page) {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()
}
