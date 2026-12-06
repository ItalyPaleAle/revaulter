import { spawn } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'

const currentDir = dirname(fileURLToPath(import.meta.url))
const repoRoot = resolve(currentDir, '..', '..', '..')

// Starts tools/e2e-device, which plays a native app with software device keys
// It's built with the "e2e" tag because the software keys are test-only
// Commands and events are JSON lines, documented in tools/e2e-device/main.go
export async function startDevice({ name = 'E2E iPhone' } = {}) {
    const child = spawn('go', ['run', '-tags', 'e2e', './tools/e2e-device', '--name', name], {
        cwd: repoRoot,
        env: process.env,
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: true,
    })

    let stderr = ''
    child.stderr.on('data', (chunk) => {
        stderr += chunk.toString()
    })

    // Events are queued until a waiter takes them, so none is lost between commands
    const events = []
    const waiters = []
    let buffer = ''
    child.stdout.on('data', (chunk) => {
        buffer += chunk.toString()
        let newline = buffer.indexOf('\n')
        while (newline >= 0) {
            const line = buffer.slice(0, newline).trim()
            buffer = buffer.slice(newline + 1)
            newline = buffer.indexOf('\n')
            if (line === '') {
                continue
            }
            const event = JSON.parse(line)
            const waiter = waiters.shift()
            if (waiter) {
                waiter(event)
            } else {
                events.push(event)
            }
        }
    })

    const exited = new Promise((resolveExit) => {
        child.on('close', (code) => {
            resolveExit(code)
        })
    })

    // Returns the next event, failing on an error event or one of another type
    async function next(type, timeoutMs = 60_000) {
        const event =
            events.shift() ??
            (await new Promise((resolveEvent, reject) => {
                const timer = setTimeout(() => {
                    const index = waiters.indexOf(onEvent)
                    if (index >= 0) {
                        waiters.splice(index, 1)
                    }
                    reject(new Error(`Timed out waiting for the device's "${type}" event\nSTDERR:\n${stderr}`))
                }, timeoutMs)
                const onEvent = (e) => {
                    clearTimeout(timer)
                    resolveEvent(e)
                }
                waiters.push(onEvent)
                exited.then((code) => {
                    clearTimeout(timer)
                    reject(new Error(`The device exited with ${code} while waiting for "${type}"\nSTDERR:\n${stderr}`))
                })
            }))

        if (type !== 'error' && event.event === 'error') {
            const err = new Error(`The device failed: ${event.error}`)
            err.code = event.errorCode
            throw err
        }
        if (event.event !== type) {
            throw new Error(`Expected the device's "${type}" event, got ${JSON.stringify(event)}`)
        }
        return event
    }

    function send(command) {
        child.stdin.write(`${JSON.stringify(command)}\n`)
    }

    // The first build of the helper can take a while
    await next('ready', 180_000)

    return {
        // Sends the pairing payload, then returns the code the device shows
        async join(payload) {
            send({ cmd: 'join', payload })
            return (await next('code')).code
        },
        waitForPaired() {
            return next('paired')
        },
        async unlock(password = '') {
            send({ cmd: 'unlock', password })
            return next('unlocked')
        },
        // Unlocks expecting a failure, and returns its error event
        async unlockError(password = '') {
            send({ cmd: 'unlock', password })
            return next('error')
        },
        nextError() {
            return next('error')
        },
        async stop() {
            if (child.exitCode !== null) {
                return
            }
            send({ cmd: 'quit' })
            const timeout = new Promise((resolveTimeout) => {
                setTimeout(() => resolveTimeout('timeout'), 5000)
            })
            if ((await Promise.race([exited, timeout])) === 'timeout') {
                try {
                    process.kill(-child.pid, 'SIGKILL')
                } catch {
                    child.kill('SIGKILL')
                }
            }
        },
    }
}
