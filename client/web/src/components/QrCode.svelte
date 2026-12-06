<script lang="ts">
import { QR_QUIET_ZONE, qrModules, qrModulesPath } from '$lib/qr-code'

interface Props {
    text: string
    label: string
    class?: string
}

let { text, label, class: className = '' }: Props = $props()

let modules = $derived(qrModules(text))
let viewSize = $derived(modules.length + QR_QUIET_ZONE * 2)
let path = $derived(qrModulesPath(modules, QR_QUIET_ZONE))
</script>

<!-- Always dark on light, in dark mode too, since that's what scanners read best -->
<svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox={`0 0 ${viewSize} ${viewSize}`}
    shape-rendering="crispEdges"
    role="img"
    aria-label={label}
    class={className}
>
    <rect width={viewSize} height={viewSize} fill="#ffffff" />
    <path d={path} fill="#0a0a0a" />
</svg>
