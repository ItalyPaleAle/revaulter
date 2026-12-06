// Package webclient defines the response headers the server sends with the web client's files
// `revaulter-cli check` uses the same definitions to verify that a server sends them unchanged
package webclient

import (
	"path"
	"strings"
)

// ContentSecurityPolicy is the Content-Security-Policy value sent with HTML pages
// 'wasm-unsafe-eval' allows WebAssembly crypto (@awasm/noble), and worker-src 'self' lets sw.js load to unregister itself
const ContentSecurityPolicy = "default-src 'none'; " +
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

// FrameOptions is the X-Frame-Options value sent with every HTML page, for browsers that don't support CSP frame-ancestors
const FrameOptions = "DENY"

// ContentTypeOptions is the X-Content-Type-Options value sent with every response
const ContentTypeOptions = "nosniff"

// ReferrerPolicy is the Referrer-Policy value sent with every response
// Using "same-origin" instead of "no-referrer" preserves the Origin header on same-origin POST requests
const ReferrerPolicy = "same-origin"

// CrossOriginOpenerPolicy is the Cross-Origin-Opener-Policy value sent with every response
const CrossOriginOpenerPolicy = "same-origin"

// CrossOriginResourcePolicy is the Cross-Origin-Resource-Policy value sent with every response
const CrossOriginResourcePolicy = "same-origin"

// HashedAssetCacheControl is the Cache-Control value for files whose name contains a hash of their content
const HashedAssetCacheControl = "public, max-age=2592000"

// RevalidateCacheControl is the Cache-Control value for every other file, including index.html and sw.js
const RevalidateCacheControl = "no-cache"

// viteHashLength is the length of the content hash Vite puts in file names
const viteHashLength = 8

// IsHashedAsset reports whether p matches Vite's "[name].[8-char base64url hash].[alphanumeric ext]" pattern
func IsHashedAsset(p string) bool {
	base := path.Base(p)

	// Split off the extension
	dot := strings.LastIndexByte(base, '.')
	if dot < 0 {
		return false
	}
	ext := base[dot+1:]
	rest := base[:dot]

	// Split off the hash, which must follow a non-empty name
	dot = strings.LastIndexByte(rest, '.')
	if dot < 1 {
		return false
	}
	hash := rest[dot+1:]

	return len(hash) == viteHashLength &&
		ext != "" &&
		!strings.ContainsFunc(ext, func(r rune) bool { return !isASCIIAlphanumeric(r) }) &&
		!strings.ContainsFunc(hash, func(r rune) bool { return !isASCIIAlphanumeric(r) && r != '-' && r != '_' })
}

func isASCIIAlphanumeric(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// IsHTMLPage reports whether p has an .html or .htm extension
func IsHTMLPage(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return ext == ".html" || ext == ".htm"
}
