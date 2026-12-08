package webclient

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContentSecurityPolicyWithoutImportMaps(t *testing.T) {
	const want = "default-src 'none'; " +
		"script-src 'self' 'wasm-unsafe-eval'; " +
		"style-src 'self'; " +
		"img-src 'self'; " +
		"font-src 'self'; " +
		"connect-src 'self'; " +
		"manifest-src 'self'; " +
		"worker-src 'self'; " +
		"frame-ancestors 'none'; " +
		"base-uri 'none'; " +
		"form-action 'none'"

	assert.Equal(t, want, ContentSecurityPolicy(nil))
	assert.Equal(t, want, ContentSecurityPolicy([]byte(`<!doctype html><title>Revaulter</title><script type="module" src="/index.BRYUrt02.js"></script>`)))
}

func TestContentSecurityPolicyAllowsImportMaps(t *testing.T) {
	const scriptSrc = "script-src 'self' 'wasm-unsafe-eval'"

	// Hashes computed with `printf '%s' "$text" | openssl dgst -sha256 -binary | base64`
	const (
		integrityMap  = `{"integrity":{"/lib.BDPNNJE6.js":"sha384-abc"}}`
		integrityHash = "'sha256-9VfBDUMppB/hcIxH8k5JSTPf30CVH8OBo+LCDX5PJk4='"
		emptyMap      = `{"imports":{}}`
		emptyHash     = "'sha256-URrTy+Il/Nz0lHojVUx275hWqAWhkSF0VsHbUM4/6Hw='"
		// {"imports":{}\n}
		lfHash = "'sha256-Er5xRAJLDKlJHecq/7eLy+labZClTxBjbpgr6n3sArA='"
		// {"imports":{"/a.js":"/b.js?x=1&amp;y=2"}}
		entityHash = "'sha256-gVqK3yhIXLKLLNUr54ik8rhOTWT4QILbFPTeAzCds0I='"
	)

	tests := []struct {
		name      string
		page      string
		scriptSrc string
	}{
		{
			name:      "import map emitted by vite-plugin-sri-gen",
			page:      `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><script type="importmap">` + integrityMap + `</script><title>Revaulter</title></head><body></body></html>`,
			scriptSrc: scriptSrc + " " + integrityHash,
		},
		{
			name:      "type matched case-insensitively after trimming whitespace",
			page:      `<script type=" ImportMap ">` + integrityMap + `</script>`,
			scriptSrc: scriptSrc + " " + integrityHash,
		},
		{
			name:      "several import maps in document order without duplicates",
			page:      `<script type="importmap">` + emptyMap + `</script><script type="importmap">` + integrityMap + `</script><script type="importmap">` + emptyMap + `</script>`,
			scriptSrc: scriptSrc + " " + emptyHash + " " + integrityHash,
		},
		{
			name:      "CRLF normalized to LF before hashing",
			page:      "<script type=\"importmap\">{\"imports\":{}\r\n}</script>",
			scriptSrc: scriptSrc + " " + lfHash,
		},
		{
			name:      "character references are not decoded inside script",
			page:      `<script type="importmap">{"imports":{"/a.js":"/b.js?x=1&amp;y=2"}}</script>`,
			scriptSrc: scriptSrc + " " + entityHash,
		},
		{
			name:      "other scripts stay blocked",
			page:      `<script>alert(1)</script><script type="module">import "/x.js"</script><script type="importmapx">{}</script><script type="module" type="importmap">{}</script><script type="module" data-type="importmap">{}</script><script type="importmap" src="/map.json">{}</script>`,
			scriptSrc: scriptSrc,
		},
		{
			name:      "script in another namespace",
			page:      `<svg><script type="importmap">` + integrityMap + `</script></svg>`,
			scriptSrc: scriptSrc,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := ContentSecurityPolicy([]byte(tt.page))
			assert.Contains(t, policy, "; "+tt.scriptSrc+"; ")
		})
	}
}
