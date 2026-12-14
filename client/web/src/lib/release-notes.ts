import { micromark } from 'micromark'

/**
 * Converts release notes from Markdown to safe HTML
 */
export function renderReleaseNotes(markdown: string): string {
    const html = micromark(markdown, {
        allowDangerousHtml: false,
        allowDangerousProtocol: false,
    })

    // Links open in a new tab, without telling the site that the user came from this server
    // micromark writes every link as `<a href="`, and escapes the same text in the notes, so this only matches the links it made
    return html.replaceAll('<a href="', '<a target="_blank" rel="noreferrer" href="')
}
