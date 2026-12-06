import { expect, test } from '@playwright/test'

import { startDevice } from './device-helpers.mjs'
import {
    completePasswordSetup,
    openSettingsTab,
    readSession,
    registerThroughUI,
    resetBrowserState,
    resetState,
    setPasswordThroughSettings,
    skipPasswordSetup,
} from './helpers.mjs'

test.beforeEach(async ({ page, request }) => {
    await resetState(request)
    await resetBrowserState(page)

    // Keep what the page copies, since not every browser lets tests read the clipboard
    await page.addInitScript(() => {
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {
                writeText: async (text) => {
                    window.__copiedText = text
                },
                readText: async () => window.__copiedText ?? '',
            },
        })
    })
})

// Opens Pair a device from the Credentials tab and returns the pairing link the dialog copies
async function openPairingDialog(page) {
    await page.getByRole('button', { name: 'Pair a device' }).click()

    const dialog = page.getByRole('dialog', { name: 'Pair a device' })
    await expect(dialog.getByRole('img', { name: 'Pairing QR code' })).toBeVisible()
    await expect(dialog.getByText(/Expires in \d:\d\d · single use/)).toBeVisible()

    await dialog.getByRole('button', { name: 'Copy pairing link' }).click()
    await expect(dialog.getByRole('button', { name: 'Copied' })).toBeVisible()
    const link = await page.evaluate(() => window.__copiedText)
    expect(link).toMatch(/^revaulter:\/\/pair\/[A-Za-z0-9_-]+$/)
    return link
}

function formatCode(code) {
    return `${code.slice(0, 3)} ${code.slice(3)}`
}

test('pairs a device that unlocks with the account password, and re-wraps it on a password change', async ({
    page,
}) => {
    test.setTimeout(300_000)

    const passkey = await registerThroughUI(page, 'Pairing User')
    await completePasswordSetup(page, 'hunter2')
    const device = await startDevice({ name: 'E2E iPhone' })

    try {
        await openSettingsTab(page, 'Credentials')
        await expect(page.getByText('No devices paired yet.')).toBeVisible()
        const link = await openPairingDialog(page)

        // The device verifies the payload, sends its hello, and shows the code once the web client sent the nonce
        const deviceCode = await device.join(link)
        const confirm = page.getByRole('dialog', { name: 'Confirm the new device' })
        await expect(confirm.getByText('E2E iPhone')).toBeVisible()
        await expect(confirm.getByText(formatCode(deviceCode))).toBeVisible()

        // The password must be the account's, or the device would get a different one
        await confirm.getByLabel('Account password').fill('hunter3')
        await confirm.getByRole('button', { name: 'Pair device' }).click()
        await expect(confirm.getByText('The password is incorrect')).toBeVisible()

        await confirm.getByLabel('Account password').fill('hunter2')
        await confirm.getByRole('button', { name: 'Pair device' }).click()
        await expect(page.getByText('E2E iPhone is paired.')).toBeVisible()
        await expect(confirm).toBeHidden()
        const paired = await device.waitForPaired()

        // The device is listed with its type, and the only passkey can't be deleted
        await expect(page.getByText(/^Device · Paired/)).toBeVisible()
        await expect(page.getByRole('button', { name: 'Remove device' })).toHaveCount(1)
        await expect(page.getByRole('button', { name: 'Delete passkey' })).toHaveCount(0)

        // The device logs in with its keys, unwraps them with the password, and checks them against the anchor it pinned
        await expect(device.unlockError('')).resolves.toMatchObject({ errorCode: 'password_required' })
        const unlocked = await device.unlock('hunter2')
        expect(unlocked.credentialId).toBe(paired.credentialId)
        expect(unlocked.anchorFingerprint).toBe((await readSession(page)).anchorFingerprint)

        // Changing the password re-wraps the device in the same update, so the old password stops working on it
        await page.getByRole('button', { name: 'Close settings' }).click()
        await setPasswordThroughSettings(page, 'hunter3')
        await expect(device.unlockError('hunter2')).resolves.toMatchObject({ errorCode: 'wrong_password' })
        const rewrapped = await device.unlock('hunter3')
        expect(rewrapped.stale).toBeFalsy()
    } finally {
        await device.stop()
        await passkey.dispose()
    }
})

test('cancels pairing when the codes do not match, then pairs, renames, and removes a device', async ({ page }) => {
    test.setTimeout(300_000)

    const passkey = await registerThroughUI(page, 'Pairing User Without Password')
    await skipPasswordSetup(page)
    const device = await startDevice({ name: 'E2E Mac' })

    try {
        await openSettingsTab(page, 'Credentials')

        // Codes that don't match end the session, which the device sees
        const firstLink = await openPairingDialog(page)
        await device.join(firstLink)
        const confirm = page.getByRole('dialog', { name: 'Confirm the new device' })
        await expect(confirm.getByLabel('Account password')).toHaveCount(0)
        await confirm.getByRole('button', { name: "Codes don't match" }).click()
        await expect(page.getByText("Pairing was canceled because the codes didn't match")).toBeVisible()
        await expect(device.nextError()).resolves.toMatchObject({ errorCode: 'pairing_canceled' })
        await page.getByRole('button', { name: 'Close', exact: true }).click()

        // A new session pairs the device, which unlocks without a password
        const link = await openPairingDialog(page)
        expect(link).not.toBe(firstLink)
        await device.join(link)
        await page.getByRole('button', { name: 'Pair device' }).click()
        await expect(page.getByText('E2E Mac is paired.')).toBeVisible()
        await device.waitForPaired()
        await device.unlock()

        await page.getByRole('button', { name: 'Rename device' }).click()
        await page.getByPlaceholder('Device name').fill('Work Mac')
        await page.getByRole('button', { name: 'Save' }).click()
        await expect(page.getByText('Device renamed.')).toBeVisible()
        await expect(page.getByText('Work Mac', { exact: true })).toBeVisible()

        // Removing the device is confirmed with the passkey, and the device can't sign in anymore
        await page.getByRole('button', { name: 'Remove device' }).click()
        await expect(page.getByText('Device removed.')).toBeVisible()
        await expect(page.getByText('No devices paired yet.')).toBeVisible()
        await expect(device.unlockError()).resolves.toMatchObject({ event: 'error', cmd: 'unlock' })
    } finally {
        await device.stop()
        await passkey.dispose()
    }
})
