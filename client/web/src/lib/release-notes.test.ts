import { describe, expect, it } from 'vitest'

import { renderReleaseNotes } from '$lib/release-notes'

describe('renderReleaseNotes', () => {
    it('renders Markdown', () => {
        const html = renderReleaseNotes('## Changes\n\n- **New**: signing with `ssh-agent`\n\n> Read the upgrade guide')
        expect(html).toContain('<h2>Changes</h2>')
        expect(html).toContain('<li><strong>New</strong>: signing with <code>ssh-agent</code></li>')
        expect(html).toContain('<blockquote>')
    })

    it('opens links in a new tab', () => {
        const html = renderReleaseNotes(
            'See the [upgrade guide](https://revaulter.italypaleale.me/docs/upgrading-to-v3/)'
        )
        expect(html).toContain(
            '<a target="_blank" rel="noreferrer" href="https://revaulter.italypaleale.me/docs/upgrading-to-v3/">upgrade guide</a>'
        )
    })

    it('escapes raw HTML', () => {
        const html = renderReleaseNotes(
            '<script>alert(1)</script>\n\nHello <img src=x onerror="alert(1)"> and <a href="https://example.com">a link</a>'
        )
        expect(html).not.toContain('<script')
        expect(html).not.toContain('<img')
        expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')

        // Escaped HTML links aren't rewritten with target="_blank"
        expect(html).toContain('&lt;a href=&quot;https://example.com&quot;&gt;a link&lt;/a&gt;')
        expect(html).not.toContain('target=')
    })

    it('strips dangerous URL protocols from links', () => {
        const html = renderReleaseNotes('[Click](javascript:alert(1)) and <javascript:alert(2)>')
        expect(html).not.toMatch(/href="[^"]*javascript/i)
        expect(html).toContain('<a target="_blank" rel="noreferrer" href="">Click</a>')
    })
})
