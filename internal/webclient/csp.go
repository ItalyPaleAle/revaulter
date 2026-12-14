package webclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// ContentSecurityPolicy returns the Content-Security-Policy value for an HTML page
// 'wasm-unsafe-eval' allows WebAssembly crypto (@awasm/noble), and worker-src 'self' lets sw.js load to unregister itself
// Inline import maps (emitted by vite-plugin-sri-gen for module SRI) are allowed by SHA-256 hash
func ContentSecurityPolicy(page []byte) string {
	var b strings.Builder
	b.WriteString("default-src 'none'; ")
	b.WriteString("script-src 'self' 'wasm-unsafe-eval'")
	for _, hash := range importMapHashSources(page) {
		b.WriteByte(' ')
		b.WriteString(hash)
	}
	b.WriteString("; " +
		"style-src 'self'; " +
		"img-src 'self'; " +
		"font-src 'self'; " +
		"connect-src 'self'; " +
		"manifest-src 'self'; " +
		"worker-src 'self'; " +
		"frame-ancestors 'none'; " +
		"base-uri 'none'; " +
		"form-action 'none'")
	return b.String()
}

func importMapHashSources(page []byte) []string {
	if len(page) == 0 {
		return nil
	}

	// Parse as HTML5 so script text matches what browsers hash (e.g. CRLF normalization and foreign namespaces)
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		return nil
	}

	var hashes []string
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode || n.DataAtom != atom.Script || n.Namespace != "" || !isInlineImportMap(n) {
			continue
		}

		var text strings.Builder
		for c := range n.ChildNodes() {
			if c.Type == html.TextNode {
				text.WriteString(c.Data)
			}
		}

		sum := sha256.Sum256([]byte(text.String()))
		hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !slices.Contains(hashes, hash) {
			hashes = append(hashes, hash)
		}
	}

	return hashes
}

// isInlineImportMap reports whether n is an inline <script type="importmap"> element
func isInlineImportMap(n *html.Node) bool {
	isMap := false
	seenType := false
	for _, a := range n.Attr {
		if a.Namespace != "" {
			continue
		}
		switch a.Key {
		case "src":
			return false
		case "type":
			if seenType {
				continue
			}
			seenType = true
			// HTML strips ASCII whitespace around the type attribute and matches "importmap" case-insensitively
			isMap = strings.EqualFold(strings.Trim(a.Val, "\t\n\f\r "), "importmap")
			if !isMap {
				return false
			}
		}
	}

	return isMap
}
