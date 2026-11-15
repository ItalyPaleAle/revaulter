package server

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/client/web"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/webclient"
)

//go:generate ../../client/web/build.sh

const staticBaseDir = "dist"

func (s *Server) serveClient() []gin.HandlerFunc {
	return []gin.HandlerFunc{
		func(c *gin.Context) {
			if !prepareStaticResponse(c) {
				return
			}

			// Serve the request from the embedded FS
			serveStaticFiles(c, c.Request.URL.Path, web.StaticFS)
		},
	}
}

// Invoked before serving static files from embedded FS or proxy
func prepareStaticResponse(c *gin.Context) (ok bool) {
	// Only respond to GET requests
	if c.Request.Method != http.MethodGet {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Not found"))
		return false
	}

	return true
}

// Serve static files from an embedded FS
func serveStaticFiles(c *gin.Context, reqPath string, filesystem fs.FS) {
	// Normalize the request path before use
	// Backslashes are converted to forward slashes because some browsers parse "\" as "/" in Location headers, which would let "\evil.com" be interpreted as the protocol-relative URL "//evil.com"
	// path.Clean collapses "..", duplicate slashes, and trailing slashes, then prefixes with "/" and ensures the cleaned result is a host-relative absolute path
	reqPath = path.Clean("/" + strings.ReplaceAll(reqPath, `\`, "/"))
	reqPath = strings.TrimPrefix(reqPath, "/")

	// Serve the root SPA entrypoint for client-side routes
	if reqPath == "settings" {
		reqPath = "index.html"
	}

	// Check if the static file exists
	f, err := filesystem.Open(staticBaseDir + "/" + reqPath)
	if err != nil {
		// If there's no "index.html" at the end, try appending that
		if reqPath != "index.html" && !strings.HasSuffix(reqPath, "/index.html") {
			// ...but first make sure there's a trailing slash
			if reqPath != "" && !strings.HasSuffix(reqPath, "/") {
				safeRedirectLocation(c, reqPath)
				return
			}
			serveStaticFiles(c, path.Join(reqPath, "index.html"), filesystem)
			return
		}
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Page not found"))
		return
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Page not found"))
			return
		case errors.Is(err, fs.ErrPermission):
			AbortWithErrorJSON(c, NewResponseError(http.StatusForbidden, "Forbidden"))
			return
		default:
			AbortWithErrorJSON(c, err)
			return
		}
	}

	// If it's a directory, load the index.html file
	if stat.IsDir() {
		// Redirect if the directory name doesn't end in a slash
		if reqPath != "" && !strings.HasSuffix(reqPath, "/") {
			safeRedirectLocation(c, reqPath)
			return
		}

		// Load the index.html file in the directory instead
		serveStaticFiles(c, path.Join(reqPath, "index.html"), filesystem)
		return
	}

	// Apply page security headers to the actual file being served, including SPA index fallbacks
	if webclient.IsHTMLPage(reqPath) {
		setPageSecurityHeaders(c.Writer)
	}

	setStaticCacheHeaders(c.Writer, reqPath)

	// File should implement io.Seeker when it's not a directory
	fseek, ok := f.(io.ReadSeekCloser)
	if !ok {
		AbortWithErrorJSON(c, fmt.Errorf("file %s does not implement io.ReadSeekCloser", stat.Name()))
		return
	}

	// A zero modification time keeps ServeContent from sending Last-Modified or answering If-Modified-Since (see setStaticCacheHeaders)
	http.ServeContent(c.Writer, c.Request, stat.Name(), time.Time{}, fseek)
}

// safeRedirectLocation emits a 301 redirect whose Location is guaranteed to be a host-relative URL starting with a single "/"
// This prevents user-controlled path segments from producing protocol-relative Locations such as "//evil.com" that would navigate the browser to a different origin
// The original request's query string is NOT forwarded to prevent certain attacks (static-file directory redirects don't need a query string anyways)
func safeRedirectLocation(c *gin.Context, reqPath string) {
	// reqPath has already been normalized by serveStaticFiles, so this just reattaches the leading slash and appends the trailing slash for the redirect
	redirect := "/" + reqPath + "/"
	c.Header("Location", redirect)
	c.Status(http.StatusMovedPermanently)
}

// setStaticCacheHeaders sets the Cache-Control header for the file at reqPath
// Only files with a content hash in their name can be cached for a long time: index.html pins scripts and styles by their hash, so a tampered copy in a browser's cache can't run
// Every other file, including index.html, sw.js, and the web app manifest, must be revalidated on every use, so a tampered copy served during a compromise doesn't outlive it
// The responses carry no Last-Modified or ETag header, so revalidating always downloads the file again: a validator stored with a tampered copy could otherwise make the server confirm that copy as current
func setStaticCacheHeaders(w http.ResponseWriter, reqPath string) {
	if config.Get().Dev.DisableClientCache || !webclient.IsHashedAsset(reqPath) {
		w.Header().Set("Cache-Control", webclient.RevalidateCacheControl)
		return
	}

	w.Header().Set("Cache-Control", webclient.HashedAssetCacheControl)
}

func setPageSecurityHeaders(w http.ResponseWriter) {
	// The policy is defined, with an explanation of each directive, in the webclient package, which `revaulter-cli check` uses to verify it
	w.Header().Set("Content-Security-Policy", webclient.ContentSecurityPolicy)

	// Legacy clickjacking protection for browsers that don't support CSP frame-ancestors
	w.Header().Set("X-Frame-Options", webclient.FrameOptions)

	// Disable FLOC
	w.Header().Set("Permissions-Policy", "interest-cohort=()")

	// Disable indexing by search engines
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}
