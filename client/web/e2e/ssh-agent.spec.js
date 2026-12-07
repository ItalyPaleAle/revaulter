import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { expect, test } from '@playwright/test'

import { openSettingsTab, registerAndReachReady, resetBrowserState, resetState, waitForListStream } from './helpers.mjs'
import {
    listSshAgentKeys,
    missingCommands,
    runCLITrust,
    runCLITrustCommand,
    startGitCommand,
    startLocalSshServer,
    startSshAgent,
    startSshCommand,
    stopProcess,
} from './ssh-agent-helpers.mjs'

test.beforeEach(async ({ page, request }) => {
    await resetState(request)
    await resetBrowserState(page)
})

test('ssh-agent serves the public key and approves SSH auth through Revaulter', { tag: '@requeststream' }, async ({
    page,
}) => {
    const missing = missingCommands(['ssh-add', 'ssh'])
    test.skip(missing.length > 0, `${missing.join(' and ')} not found on PATH`)

    const auth = await registerAndReachReady(page, 'SSH Agent User')
    const tmpRoot = mkdtempSync(join(tmpdir(), 'revaulter-e2e-ssh-agent-'))
    const trustStorePath = join(tmpRoot, 'trust.json')
    const socketPath = join(tmpRoot, 'agent.sock')
    const keyLabel = 'ssh-e2e'
    let agentRun
    let serverRun
    let sshProcess

    try {
        // Create the signing key and publish it
        // Publishing attaches the anchor-signed proof the agent requires before it will advertise the key
        await openSettingsTab(page, 'Signing keys')
        await page.locator('input#signing-key-label').fill(keyLabel)
        await page.getByRole('button', { name: 'Derive key' }).click()
        await expect(page.getByText('Derived key')).toBeVisible()
        // Publish from the stored-keys row: its accessible name is unambiguous
        await page.getByRole('button', { name: 'Publish key' }).click()
        await expect(page.getByText(`Signing key "${keyLabel}" published.`)).toBeVisible()

        // Copy the command that pins the anchor fingerprint from the User tab
        // It's shown only once the browser has checked the keys the server stores against the passkey
        const userTab = page
            .getByRole('navigation', { name: 'Settings' })
            .getByRole('button', { name: 'User', exact: true })
        await userTab.click()
        await expect(userTab).toHaveAttribute('aria-current', 'page')
        const trustCommand = await page.getByTestId('cli-trust-command').textContent()
        expect(trustCommand).toContain(`--user-id ${auth.session.userId}`)
        expect(trustCommand).toContain(`--request-key ${auth.session.requestKey}`)
        await page.getByRole('button', { name: 'Close settings' }).click()
        await waitForListStream(page)

        // Trust the anchor key locally with the copied command
        // It includes the request key, so the CLI checks the server's anchor against the fingerprint right away, and saves everything the pin needs
        await runCLITrustCommand({
            command: trustCommand,
            trustStorePath,
        })
        const trustStoreEntries = Object.values(JSON.parse(readFileSync(trustStorePath, 'utf8')).entries)
        expect(trustStoreEntries).toHaveLength(1)
        expect(trustStoreEntries[0].fingerprint).toBeTruthy()
        expect(trustStoreEntries[0].anchorEs384PublicKey).toBeTruthy()
        expect(trustStoreEntries[0].anchorMldsa87PublicKey).toBeTruthy()
        expect(trustStoreEntries[0].requestKeyHash).toBeTruthy()

        // Start the SSH agent
        agentRun = await startSshAgent({
            keyLabel,
            requestKey: auth.session.requestKey,
            socketPath,
            trustStorePath,
        })

        // List the public key which is the authorized_key
        const exportedKeys = await listSshAgentKeys(socketPath)
        expect(exportedKeys).toHaveLength(1)
        expect(exportedKeys[0]).toContain('ecdsa-sha2-nistp256')
        expect(exportedKeys[0]).toContain(`revaulter/${keyLabel}`)

        // Start a local SSH test server
        serverRun = await startLocalSshServer({
            authorizedKey: exportedKeys[0],
        })

        // Connect via SSH
        sshProcess = startSshCommand({
            address: serverRun.address,
            socketPath,
        })

        // Approve the request via Revaulter
        // The note names the user the SSH client logs in as
        await expect(page.getByText('SSH auth as playwright', { exact: true })).toBeVisible()
        await expect(page.getByText(keyLabel)).toBeVisible()
        await page.getByRole('button', { name: 'Confirm' }).click()

        const sshResult = await sshProcess.done
        expect(sshResult.stdout).toContain('hello from revaulter ssh e2e')
        expect(agentRun.output().stderr).toContain('Waiting for browser confirmation')
    } finally {
        await stopProcess(sshProcess)
        await stopProcess(serverRun)
        if (serverRun) {
            serverRun.cleanup()
        }
        await stopProcess(agentRun)
        rmSync(tmpRoot, { recursive: true, force: true })
        await auth.passkey.dispose()
    }
})

test('ssh-agent signs git commits through Revaulter', { tag: '@requeststream' }, async ({ page }) => {
    const missing = missingCommands(['ssh-add', 'git', 'ssh-keygen'])
    test.skip(missing.length > 0, `${missing.join(' and ')} not found on PATH`)

    const auth = await registerAndReachReady(page, 'Git Signing User')
    const tmpRoot = mkdtempSync(join(tmpdir(), 'revaulter-e2e-git-signing-'))
    const trustStorePath = join(tmpRoot, 'trust.json')
    const socketPath = join(tmpRoot, 'agent.sock')
    const repoDir = join(tmpRoot, 'repo')
    const keyLabel = 'git-e2e'
    const email = 'git-e2e@example.com'
    let agentRun
    let commitRun

    try {
        await openSettingsTab(page, 'Signing keys')
        await page.locator('input#signing-key-label').fill(keyLabel)
        await page.getByRole('button', { name: 'Derive key' }).click()
        await expect(page.getByText('Derived key')).toBeVisible()
        await page.getByRole('button', { name: 'Publish key' }).click()
        await expect(page.getByText(`Signing key "${keyLabel}" published.`)).toBeVisible()
        await page.getByRole('button', { name: 'Close settings' }).click()
        await waitForListStream(page)

        await runCLITrust({
            requestKey: auth.session.requestKey,
            userId: auth.session.userId,
            trustStorePath,
        })
        agentRun = await startSshAgent({
            keyLabel,
            requestKey: auth.session.requestKey,
            socketPath,
            trustStorePath,
        })

        // Configure git to sign with the agent's key, as the docs describe
        const [publicKey] = await listSshAgentKeys(socketPath)
        const publicKeyPath = join(tmpRoot, 'signing-key.pub')
        const allowedSignersPath = join(tmpRoot, 'allowed_signers')
        writeFileSync(publicKeyPath, `${publicKey}\n`)
        writeFileSync(allowedSignersPath, `${email} namespaces="git" ${publicKey}\n`)
        mkdirSync(repoDir)
        const gitConfig = [
            '-c',
            'user.name=Git E2E',
            '-c',
            `user.email=${email}`,
            '-c',
            'gpg.format=ssh',
            '-c',
            `user.signingkey=${publicKeyPath}`,
            '-c',
            `gpg.ssh.allowedSignersFile=${allowedSignersPath}`,
        ]
        await startGitCommand({ repoDir, socketPath, args: ['init', '--quiet'] }).done

        // Commit with a signature, and approve the request in Revaulter
        commitRun = startGitCommand({
            repoDir,
            socketPath,
            args: [...gitConfig, 'commit', '--allow-empty', '--gpg-sign', '--message', 'Signed through Revaulter'],
        })
        await expect(page.getByText('Git signature', { exact: true })).toBeVisible()
        await expect(page.getByText(keyLabel)).toBeVisible()
        await page.getByRole('button', { name: 'Confirm' }).click()
        await commitRun.done

        // git checks the signature against the allowed signers file
        const verifyResult = await startGitCommand({
            repoDir,
            socketPath,
            args: [...gitConfig, 'verify-commit', 'HEAD'],
        }).done
        expect(verifyResult.stderr).toContain(`Good "git" signature for ${email}`)
    } finally {
        await stopProcess(commitRun)
        await stopProcess(agentRun)
        rmSync(tmpRoot, { recursive: true, force: true })
        await auth.passkey.dispose()
    }
})

test('ssh-agent refuses to advertise a signing key that has not been published', async ({ page }) => {
    // Without ssh-add, listing the keys would reject because the command fails to spawn, not because the agent refused the key
    const missing = missingCommands(['ssh-add'])
    test.skip(missing.length > 0, `${missing.join(' and ')} not found on PATH`)

    // An auto-stored or merely derived key carries no anchor-signed publication proof
    // Advertising it anyway would let a compromised server hand back a key of its own, which the user would then copy into authorized_keys
    const auth = await registerAndReachReady(page, 'SSH Agent Unpublished User')
    const tmpRoot = mkdtempSync(join(tmpdir(), 'revaulter-e2e-ssh-agent-unpublished-'))
    const trustStorePath = join(tmpRoot, 'trust.json')
    const socketPath = join(tmpRoot, 'agent.sock')
    const keyLabel = 'ssh-e2e-unpublished'
    let agentRun

    try {
        // Derive the signing key but deliberately leave it unpublished
        await openSettingsTab(page, 'Signing keys')
        await page.locator('input#signing-key-label').fill(keyLabel)
        await page.getByRole('button', { name: 'Derive key' }).click()
        await expect(page.getByText('Derived key')).toBeVisible()
        await page.getByRole('button', { name: 'Close settings' }).click()
        await waitForListStream(page)

        await runCLITrust({
            requestKey: auth.session.requestKey,
            userId: auth.session.userId,
            trustStorePath,
        })

        // The agent starts fine: the key is only fetched when a client asks for it
        agentRun = await startSshAgent({
            keyLabel,
            requestKey: auth.session.requestKey,
            socketPath,
            trustStorePath,
        })

        await expect(listSshAgentKeys(socketPath)).rejects.toThrow()
        expect(agentRun.output().stderr).toContain('no publication proof')
    } finally {
        await stopProcess(agentRun)
        rmSync(tmpRoot, { recursive: true, force: true })
        await auth.passkey.dispose()
    }
})
