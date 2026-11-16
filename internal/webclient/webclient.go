// Package webclient defines the response headers the server sends with the web client's files
// `revaulter-cli check` uses the same definitions to verify that a server sends them unchanged
package webclient

import (
	"path"
	"strings"
)

// ContentSecurityPolicy is sent with every HTML page of the web client
//
//	default-src 'none'  — deny everything not explicitly allowed
//	script-src 'self' 'wasm-unsafe-eval'
//	                    — JS only from same origin (Vite/SRI bundles) - 'wasm-unsafe-eval' is required for mlkem-wasm
//	style-src 'self'    — CSS only from same origin (Tailwind bundle)
//	img-src 'self'      — images from same origin
//	font-src 'self'     — fonts from same origin
//	connect-src 'self'  — fetch/XHR/WebSocket to same origin only
//	manifest-src 'self' — PWA manifest from same origin
//	worker-src 'self'   — service worker from same origin (it only unregisters itself, but must be allowed to load to do that)
//	frame-ancestors 'none' — equivalent to X-Frame-Options: DENY but CSP level 2+
//	base-uri 'none'     — prevent <base> tag injection that would reroute relative URLs
//	form-action 'none'  — no HTML form submissions (SPA, all interaction is via fetch)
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
// Other sites never get a Referer, and same-origin requests keep it and their Origin header, which "no-referrer" would turn into "null" on POST requests
const ReferrerPolicy = "same-origin"

// CrossOriginOpenerPolicy is the Cross-Origin-Opener-Policy value sent with every response
// Pages from other origins that open the app, or that it opens, get no reference to its window
const CrossOriginOpenerPolicy = "same-origin"

// CrossOriginResourcePolicy is the Cross-Origin-Resource-Policy value sent with every response
// Other origins can't embed the app's responses, such as scripts or images, in their pages
// It doesn't affect requests from servers or CLIs, nor CORS requests
const CrossOriginResourcePolicy = "same-origin"

// HashedAssetCacheControl is the Cache-Control value for files whose name contains a hash of their content
const HashedAssetCacheControl = "public, max-age=2592000"

// RevalidateCacheControl is the Cache-Control value for every other file, including index.html and sw.js
// Browsers must check with the server before reusing a stored copy, so they always get what the server serves now
const RevalidateCacheControl = "no-cache"

// viteHashLength is the length of the content hash Vite puts in file names
const viteHashLength = 8

// IsHashedAsset reports whether the file at p (relative to the web client's root) has a content hash in its name
// These are the names Vite produces with the "[name].[hash].[ext]" pattern, such as "index.BRYUrt02.js": a non-empty name, an 8-character base64url hash, and an alphanumeric extension
// Such a file never changes, and index.html pins scripts and styles by their hash with Subresource Integrity, so it can be cached for a long time
// Any other file, such as index.html, sw.js, or the web app manifest, can change in place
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

// isASCIIAlphanumeric reports whether r is an ASCII letter or digit
func isASCIIAlphanumeric(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// IsHTMLPage reports whether the file at p is an HTML page, which gets the page security headers
func IsHTMLPage(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return ext == ".html" || ext == ".htm"
}
