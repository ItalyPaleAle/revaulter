<script lang="ts">
import { onMount, tick } from 'svelte'

import Button from '$components/Button.svelte'
import Icon from '$components/Icon.svelte'
import LoadingSpinner from '$components/LoadingSpinner.svelte'
import QrCode from '$components/QrCode.svelte'
import TextField from '$components/TextField.svelte'

import { type PairingDevice, type PairingFlow, PairingPasswordError } from '$lib/pairing-flow'

// Pairs a native app from the web client: shows the payload, waits for the device, then confirms it once the user compared the codes

interface Props {
    // Creates the flow with the unlocked keys, and throws if they're missing
    createFlow: () => PairingFlow
    // Whether the account password must be entered to confirm
    passwordRequired: boolean
    onClose: () => void
    onPaired: (deviceName: string) => void | Promise<void>
}

let { createFlow, passwordRequired, onClose, onPaired }: Props = $props()

type Step = 'starting' | 'scan' | 'confirm' | 'pairing' | 'error'

let step = $state<Step>('starting')
let errorMessage = $state<string | null>(null)
let payloadText = $state('')
let payloadLink = $state('')
let expiresAt = $state(0)
let device = $state<PairingDevice | null>(null)
let password = $state('')
let passwordError = $state<string | null>(null)
let copied = $state(false)
let now = $state(Date.now())
let dialogElement: HTMLDivElement | undefined = $state()

let flow: PairingFlow | null = null
// Ends the long-poll when the dialog closes or the user cancels
const waitController = new AbortController()
// Set once the session ended, so closing the dialog doesn't cancel it again
let ended = false
let copiedTimer: ReturnType<typeof setTimeout> | undefined

let remainingSeconds = $derived(Math.max(0, Math.ceil(expiresAt - now / 1000)))
let formattedCode = $derived(device ? `${device.code.slice(0, 3)} ${device.code.slice(3)}` : '')

// What screen readers announce: each step and the code's expiry, but not the countdown, which changes every second
let announcement = $derived.by(() => {
    switch (step) {
        case 'scan':
            return remainingSeconds > 0 ? 'Scan the QR code with the new device.' : 'The pairing code expired.'
        case 'confirm':
            // Spelled out digit by digit, so it's read as a code rather than a number
            return device ? `The device joined. Check that it shows the code ${device.code.split('').join(' ')}.` : ''
        case 'pairing':
            return 'Pairing the device.'
        default:
            return ''
    }
})

// Each step replaces the dialog's content, which would drop focus to the page, so keep it in the dialog
$effect(() => {
    const current = step
    if (current === 'starting') {
        return
    }
    void tick().then(() => {
        const passwordField =
            current === 'confirm' && passwordRequired ? document.getElementById('pair-device-password') : null
        ;(passwordField ?? dialogElement)?.focus()
    })
})

onMount(() => {
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
    dialogElement?.focus()

    const timer = setInterval(() => {
        now = Date.now()
    }, 1000)

    // Escape cancels the pairing, and doesn't reach the settings page underneath
    const handleKeyDown = (event: KeyboardEvent) => {
        if (event.key !== 'Escape') {
            return
        }
        event.preventDefault()
        event.stopPropagation()
        // Don't end the session while the device is being added
        if (step !== 'pairing') {
            void close()
        }
    }
    window.addEventListener('keydown', handleKeyDown, true)

    void run()

    return () => {
        clearInterval(timer)
        clearTimeout(copiedTimer)
        window.removeEventListener('keydown', handleKeyDown, true)
        waitController.abort()
        if (!ended) {
            ended = true
            void flow?.cancel().catch(() => {})
        }
        if (previousFocus?.isConnected) {
            previousFocus.focus()
        }
    }
})

function messageOf(err: unknown): string {
    return err instanceof Error ? err.message : String(err)
}

async function fail(err: unknown) {
    errorMessage = messageOf(err)
    step = 'error'
    if (!ended) {
        ended = true
        await flow?.cancel().catch(() => {})
    }
}

async function run() {
    try {
        flow = createFlow()
        const started = await flow.start()
        payloadText = started.text
        payloadLink = started.link
        expiresAt = started.expiresAt
        step = 'scan'

        device = await flow.waitForDevice(waitController.signal)
        step = 'confirm'
    } catch (err) {
        if (waitController.signal.aborted) {
            return
        }
        await fail(err)
    }
}

async function copyLink() {
    try {
        await navigator.clipboard.writeText(payloadLink)
        copied = true
        clearTimeout(copiedTimer)
        copiedTimer = setTimeout(() => {
            copied = false
        }, 2000)
    } catch {
        errorMessage = "Couldn't copy the link to the clipboard"
    }
}

async function pairDevice() {
    if (!flow || !device) {
        return
    }

    passwordError = null
    errorMessage = null
    step = 'pairing'
    try {
        await flow.confirm(password)
        ended = true
        password = ''
        await onPaired(device.deviceName)
    } catch (err) {
        if (err instanceof PairingPasswordError) {
            passwordError = err.message
            step = 'confirm'
            return
        }
        await fail(err)
    }
}

async function codesDontMatch() {
    await fail(
        new Error(
            "Pairing was canceled because the codes didn't match. Someone else may have scanned the code. Start again to pair your device."
        )
    )
}

async function close() {
    waitController.abort()
    if (!ended) {
        ended = true
        await flow?.cancel().catch(() => {})
    }
    onClose()
}

function formatRemaining(seconds: number): string {
    const m = Math.floor(seconds / 60)
    const s = seconds % 60
    return `${m}:${String(s).padStart(2, '0')}`
}
</script>

<div class="fixed inset-0 z-40 bg-neutral-950/50 backdrop-blur-sm"></div>
<section class="fixed inset-0 z-50 flex items-center justify-center px-4 py-6">
    <div
        bind:this={dialogElement}
        class="flex max-h-full w-full max-w-sm flex-col gap-4 overflow-y-auto rounded-2xl border border-neutral-200 bg-white px-6 py-6 shadow-2xl outline-none dark:border-neutral-800 dark:bg-neutral-900"
        role="dialog"
        aria-modal="true"
        aria-labelledby="pair-device-title"
        tabindex="-1"
    >
        <p class="sr-only" aria-live="polite">{announcement}</p>
        {#if step === 'starting' || step === 'scan'}
            <div>
                <h2 id="pair-device-title" class="text-base font-semibold text-neutral-950 dark:text-neutral-50">Pair a device</h2>
                <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
                    Open Revaulter on your iPhone, iPad or Mac and scan this code.
                </p>
            </div>

            <div class="mx-auto flex aspect-square w-full max-w-64 items-center justify-center overflow-hidden rounded-xl border border-neutral-200 dark:border-neutral-700">
                {#if step === 'scan'}
                    <QrCode text={payloadText} label="Pairing QR code" class="h-full w-full" />
                {:else}
                    <LoadingSpinner size="1.5rem" />
                {/if}
            </div>

            {#if step === 'scan'}
                <div class="text-center text-xs text-neutral-500 dark:text-neutral-400">
                    {#if remainingSeconds > 0}
                        Expires in <span class="mono">{formatRemaining(remainingSeconds)}</span> · single use
                    {:else}
                        Expired
                    {/if}
                </div>
            {/if}

            {#if errorMessage}
                <div class="rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200">
                    {errorMessage}
                </div>
            {/if}

            <div class="flex flex-wrap justify-center gap-2">
                <Button variant="secondary" onclick={copyLink} disabled={step !== 'scan'}>
                    <Icon icon={copied ? 'check' : 'copy'} title="" size="4" />
                    {copied ? 'Copied' : 'Copy pairing link'}
                </Button>
                <Button variant="ghost" onclick={() => void close()}>Cancel</Button>
            </div>
        {:else if step === 'confirm' || step === 'pairing'}
            <div>
                <h2 id="pair-device-title" class="text-base font-semibold text-neutral-950 dark:text-neutral-50">Confirm the new device</h2>
                <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">Check that the device shows the same code.</p>
            </div>

            <div class="flex items-center gap-3 rounded-lg border border-neutral-200 px-3.5 py-3 dark:border-neutral-800">
                <div class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-neutral-100 text-neutral-600 dark:bg-neutral-800 dark:text-neutral-300">
                    <Icon icon="smartphone" title="" size="4.5" />
                </div>
                <div class="min-w-0 break-words text-sm font-medium text-neutral-900 dark:text-neutral-50">{device?.deviceName}</div>
            </div>

            <p class="mono text-center text-3xl font-semibold tracking-widest text-neutral-950 dark:text-neutral-50">
                <span class="sr-only">Pairing code </span>{formattedCode}
            </p>

            {#if passwordRequired}
                <div class="space-y-1.5">
                    <label class="block text-xs font-medium text-neutral-700 dark:text-neutral-300" for="pair-device-password">Account password</label>
                    <TextField
                        id="pair-device-password"
                        type="password"
                        autocomplete="current-password"
                        bind:value={password}
                        disabled={step === 'pairing'}
                    />
                    {#if passwordError}
                        <p class="text-xs text-rose-700 dark:text-rose-300">{passwordError}</p>
                    {/if}
                </div>
            {/if}

            <div class="flex flex-wrap gap-2">
                <Button variant="primary" onclick={pairDevice} disabled={step === 'pairing'}>
                    {#if step === 'pairing'}
                        <LoadingSpinner size="1rem" />
                    {:else}
                        <Icon icon="check" title="" size="4" />
                    {/if}
                    Pair device
                </Button>
                <Button variant="secondary" onclick={codesDontMatch} disabled={step === 'pairing'}>Codes don't match</Button>
            </div>
        {:else}
            <div>
                <h2 id="pair-device-title" class="text-base font-semibold text-neutral-950 dark:text-neutral-50">Pairing stopped</h2>
            </div>
            <div class="rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 dark:border-rose-900/70 dark:bg-rose-950/40 dark:text-rose-200" role="alert">
                {errorMessage}
            </div>
            <div class="flex gap-2">
                <Button variant="secondary" onclick={() => void close()}>Close</Button>
            </div>
        {/if}
    </div>
</section>
