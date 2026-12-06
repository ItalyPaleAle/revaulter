<script lang="ts">
import Button from '$components/Button.svelte'

interface Props {
    allowedIpsText: string
    busy: boolean
    onAllowedIpsTextInput: (value: string) => void
    onUpdateAllowedIps: () => Promise<void>
}

let { allowedIpsText, busy, onAllowedIpsTextInput, onUpdateAllowedIps }: Props = $props()
</script>

<div class="space-y-4">
    <div>
        <div class="text-sm font-medium text-neutral-900 dark:text-neutral-50">Allowed IPs</div>
        <p class="mt-1 text-sm text-neutral-500 dark:text-neutral-400">
            One IP or CIDR per line, up to 32. Leave empty to allow requests from any IP.
        </p>
    </div>

    <textarea
        class="mono min-h-40 w-full rounded-lg border border-neutral-300 bg-white px-3 py-2 text-sm coarse:text-base text-neutral-950 outline-none transition focus:border-neutral-900 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-50 dark:focus:border-neutral-300"
        value={allowedIpsText}
        oninput={(event) => {
            onAllowedIpsTextInput((event.currentTarget as HTMLTextAreaElement).value)
        }}
        disabled={busy}
    ></textarea>

    <div class="flex justify-end">
        <Button
            variant="primary"
            onclick={onUpdateAllowedIps}
            disabled={busy}
        >
            Save allowed IPs
        </Button>
    </div>
</div>
