// Listens for the interactions that dismiss a popover: a pointer down outside root, and Escape
// Escape is listened for on the whole document because Safari doesn't focus checkboxes and buttons on click, so focus may not be inside root
// Returns a function that removes the listeners
export function listenForDismiss(
    root: HTMLElement,
    handlers: { onOutside: () => void; onEscape: () => void }
): () => void {
    const handlePointerDown = (event: PointerEvent) => {
        if (!root.contains(event.target as Node)) {
            handlers.onOutside()
        }
    }
    const handleKeydown = (event: KeyboardEvent) => {
        if (event.key === 'Escape') {
            event.preventDefault()
            handlers.onEscape()
        }
    }

    document.addEventListener('pointerdown', handlePointerDown)
    document.addEventListener('keydown', handleKeydown)

    return () => {
        document.removeEventListener('pointerdown', handlePointerDown)
        document.removeEventListener('keydown', handleKeydown)
    }
}
