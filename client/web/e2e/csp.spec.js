import { expect, test } from '@playwright/test'

import { resetState } from './helpers.mjs'

test('web client loads without Content-Security-Policy violations', async ({ page, request }) => {
    await resetState(request)

    // Register before navigation so violations during initial HTML parsing are captured
    await page.addInitScript(() => {
        window.__cspViolations = []
        document.addEventListener('securitypolicyviolation', (event) => {
            window.__cspViolations.push(`${event.effectiveDirective} blocked ${event.blockedURI}: ${event.sample}`)
        })
    })

    await page.goto('/')
    await expect(page.locator('script[type="importmap"]')).toHaveCount(1)
    await expect(page.getByRole('heading', { name: 'Sign in to Revaulter' })).toBeVisible()

    expect(await page.evaluate(() => window.__cspViolations)).toEqual([])
})
