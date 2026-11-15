package webclient

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsHashedAsset(t *testing.T) {
	// Names produced by the "[name].[hash].[ext]" pattern in client/web/vite.config.ts
	for _, p := range []string{
		"index.BRYUrt02.js",
		"lib.DU433BE-.js",
		"index.CXWoQZjQ.css",
		"geist-cyrillic-ext-wght-normal.DjL33-gN.woff2",
		"apple-touch-icon-dark.CiRuYt5U.png",
		"assets/hero.RwBZym1m.avif",
	} {
		assert.True(t, IsHashedAsset(p), p)
	}

	// Files that keep their name across builds
	for _, p := range []string{
		"index.html",
		"sw.js",
		"registerSW.js",
		"manifest.webmanifest",
		"favicon-dark.svg",
		"",
		// No name before the hash
		".BRYUrt02.js",
		// Hash that's too short or too long
		"index.BRYUrt0.js",
		"index.BRYUrt02X.js",
		// Characters that aren't in a hash or an extension
		"index.BRYU+t02.js",
		"index.BRYUrt02.j-s",
		// No extension
		"index.BRYUrt02.",
		"index.BRYUrt02",
		// A hashed name in a directory, but not in the file name
		"assets.BRYUrt02/index.js",
	} {
		assert.False(t, IsHashedAsset(p), p)
	}
}

func TestIsHTMLPage(t *testing.T) {
	assert.True(t, IsHTMLPage("index.html"))
	assert.True(t, IsHTMLPage("docs/INDEX.HTM"))
	assert.False(t, IsHTMLPage("index.BRYUrt02.js"))
	assert.False(t, IsHTMLPage(""))
}
