import { spawn } from 'node:child_process'
import { accessSync, constants, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'

const defaultServerURL = process.env.PLAYWRIGHT_TEST_BASE_URL || 'http://localhost:41741'
const currentDir = dirname(fileURLToPath(import.meta.url))
const repoRoot = resolve(currentDir, '..', '..', '..')

function goEnv() {
    return {
        ...process.env,
    }
}

// Returns the commands that are not found as an executable in any PATH directory
// Tests use this to skip, rather than fail, when the OpenSSH client tools they drive are not installed
export function missingCommands(commands) {
    const dirs = (process.env.PATH || '').split(delimiter).filter(Boolean)
    return commands.filter((command) => {
        return !dirs.some((dir) => {
            try {
                accessSync(join(dir, command), constants.X_OK)
                return true
            } catch {
                return false
            }
        })
    })
}

function spawnCaptured(command, args, options = {}) {
    const child = spawn(command, args, {
        cwd: options.cwd || repoRoot,
        env: options.env || process.env,
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: options.detached || false,
    })

    let stdout = ''
    let stderr = ''

    child.stdout.on('data', (chunk) => {
        stdout += chunk.toString()
    })
    child.stderr.on('data', (chunk) => {
        stderr += chunk.toString()
    })

    const done = new Promise((resolve, reject) => {
        child.on('error', reject)
        child.on('close', (code, signal) => {
            if (code === 0) {
                resolve({ stdout, stderr })
                return
            }

            reject(
                new Error(
                    `${command} exited with non-zero status ${signal || code}\nSTDERR:\n${stderr || '(empty)'}\nSTDOUT:\n${stdout || '(empty)'}`
                )
            )
        })
    })

    return {
        child,
        detached: options.detached || false,
        done,
        output() {
            return { stdout, stderr }
        },
    }
}

async function waitForOutput(getOutput, predicate, errorMessage, timeoutMs = 30_000) {
    const started = Date.now()

    while (Date.now() - started < timeoutMs) {
        const output = getOutput()
        if (predicate(output)) {
            return output
        }

        await new Promise((resolve) => {
            setTimeout(resolve, 50)
        })
    }

    const output = getOutput()
    throw new Error(`${errorMessage}\nSTDOUT:\n${output.stdout}\nSTDERR:\n${output.stderr}`)
}

export async function runCLITrust({ requestKey, userId, trustStorePath, server = defaultServerURL }) {
    const trustRun = spawnCaptured(
        'go',
        [
            'run',
            './cmd/cli',
            'trust',
            '--server',
            server,
            '--request-key',
            requestKey,
            '--user-id',
            userId,
            '--trust-store',
            trustStorePath,
            '--yes',
        ],
        { env: goEnv() }
    )
    return trustRun.done
}

// Runs the trust command the web UI shows under Settings → User, as a user would paste it
export async function runCLITrustCommand({ command, trustStorePath }) {
    const [binary, subcommand, ...args] = command.trim().split(/\s+/)
    if (binary !== 'revaulter-cli' || subcommand !== 'trust') {
        throw new Error(`Unexpected trust command: ${command}`)
    }

    const trustRun = spawnCaptured('go', ['run', './cmd/cli', 'trust', ...args, '--trust-store', trustStorePath], {
        env: goEnv(),
    })
    return trustRun.done
}

export async function startSshAgent({ keyLabel, requestKey, socketPath, trustStorePath, server = defaultServerURL }) {
    const agentRun = spawnCaptured(
        'go',
        [
            'run',
            './cmd/cli',
            'ssh-agent',
            '--server',
            server,
            '--request-key',
            requestKey,
            '--key-label',
            keyLabel,
            '--socket',
            socketPath,
            '--trust-store',
            trustStorePath,
        ],
        { detached: true, env: goEnv() }
    )

    await waitForOutput(
        agentRun.output,
        (output) => {
            return (
                output.stderr.includes(`export SSH_AUTH_SOCK='${socketPath}'`) ||
                output.stderr.includes(`export SSH_AUTH_SOCK=${socketPath}`)
            )
        },
        'Timed out waiting for revaulter ssh-agent to start'
    )

    return agentRun
}

export async function listSshAgentKeys(socketPath) {
    const listRun = spawnCaptured('ssh-add', ['-L'], {
        env: {
            ...process.env,
            SSH_AUTH_SOCK: socketPath,
        },
    })

    const result = await listRun.done
    return result.stdout.trim().split('\n').filter(Boolean)
}

export async function startLocalSshServer({ authorizedKey, message = 'hello from revaulter ssh e2e\n' }) {
    const tempRoot = mkdtempSync(join(tmpdir(), 'revaulter-e2e-ssh-server-'))
    const authorizedKeyPath = join(tempRoot, 'authorized_key')
    writeFileSync(authorizedKeyPath, `${authorizedKey.trim()}\n`)

    const serverRun = spawnCaptured(
        'go',
        [
            'run',
            '-tags',
            'e2e',
            './tools/e2e-ssh-server',
            '--authorized-key-file',
            authorizedKeyPath,
            '--message',
            message,
        ],
        { detached: true, env: goEnv() }
    )

    const output = await waitForOutput(
        serverRun.output,
        (currentOutput) => {
            return /^READY /m.test(currentOutput.stdout)
        },
        'Timed out waiting for local SSH server to start'
    )

    const match = output.stdout.match(/^READY (.+)$/m)
    if (!match) {
        throw new Error(`Could not parse SSH server address\n${output.stdout}`)
    }

    return {
        ...serverRun,
        address: match[1].trim(),
        cleanup() {
            rmSync(tempRoot, { recursive: true, force: true })
        },
    }
}

export function startSshCommand({ address, socketPath, user = 'playwright' }) {
    const addressParts = address.split(':')
    const port = addressParts.pop()
    const host = addressParts.join(':')

    if (!port || !host) {
        throw new Error(`Invalid SSH server address: ${address}`)
    }

    return spawnCaptured(
        'ssh',
        [
            '-T',
            '-o',
            `IdentityAgent=${socketPath}`,
            '-o',
            'IdentityFile=/dev/null',
            '-o',
            'IdentitiesOnly=no',
            '-o',
            'PubkeyAuthentication=yes',
            '-o',
            'PreferredAuthentications=publickey',
            '-o',
            'BatchMode=yes',
            '-o',
            'StrictHostKeyChecking=no',
            '-o',
            'UserKnownHostsFile=/dev/null',
            '-p',
            port,
            `${user}@${host}`,
            'revaulter-ssh-e2e',
        ],
        {
            env: {
                ...process.env,
                SSH_AUTH_SOCK: socketPath,
            },
        }
    )
}

// Starts a git command in repoDir, isolated from the user's git configuration, with SSH_AUTH_SOCK pointing at the agent
export function startGitCommand({ repoDir, args, socketPath }) {
    return spawnCaptured('git', args, {
        cwd: repoDir,
        env: {
            ...process.env,
            GIT_CONFIG_GLOBAL: '/dev/null',
            GIT_CONFIG_NOSYSTEM: '1',
            SSH_AUTH_SOCK: socketPath,
        },
    })
}

export async function stopProcess(run) {
    if (!run) {
        return
    }

    const exited = run.done.catch(() => undefined)
    if (run.child.exitCode === null && !run.child.killed) {
        if (run.detached && run.child.pid) {
            try {
                process.kill(-run.child.pid, 'SIGTERM')
            } catch {
                run.child.kill('SIGTERM')
            }
        } else {
            run.child.kill('SIGTERM')
        }
    }

    const timeout = new Promise((resolve) => {
        setTimeout(resolve, 5000)
    })
    const completed = await Promise.race([exited.then(() => true), timeout.then(() => false)])
    if (!completed && run.child.exitCode === null && !run.child.killed) {
        if (run.detached && run.child.pid) {
            try {
                process.kill(-run.child.pid, 'SIGKILL')
            } catch {
                run.child.kill('SIGKILL')
            }
        } else {
            run.child.kill('SIGKILL')
        }
        await exited
    }
}
