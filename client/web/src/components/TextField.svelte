<script lang="ts">
import type { HTMLInputAttributes } from 'svelte/elements'

interface Props {
    ariaLabel?: string
    autocomplete?: HTMLInputAttributes['autocomplete']
    autofocus?: boolean
    class?: string
    disabled?: boolean
    id?: string
    // Bounds for date and time inputs
    max?: string
    min?: string
    name?: string
    oninput?: (event: Event) => void
    placeholder?: string
    required?: boolean
    // The small size is for compact layouts, such as popovers
    size?: 'md' | 'sm'
    type?: 'text' | 'password' | 'email' | 'date' | 'time'
    value?: string
}

let {
    ariaLabel,
    autocomplete,
    autofocus,
    class: className = '',
    disabled = false,
    id,
    max,
    min,
    name,
    oninput,
    placeholder,
    required = false,
    size = 'md',
    type = 'text',
    value = $bindable(''),
}: Props = $props()
</script>

<!-- svelte-ignore a11y_autofocus -->
<input
    aria-label={ariaLabel}
    {autocomplete}
    {autofocus}
    {disabled}
    {id}
    {max}
    {min}
    {name}
    {placeholder}
    {required}
    {type}
    bind:value
    class={`${size === 'sm' ? 'h-8 px-2.5 text-[13px]' : 'h-10.5 px-3 text-sm'} w-full rounded-lg border border-neutral-300 bg-white coarse:text-base text-neutral-900 outline-none transition-colors focus:border-neutral-900 disabled:cursor-not-allowed disabled:opacity-60 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-50 dark:focus:border-neutral-300 ${className}`}
    oninput={oninput}
/>
