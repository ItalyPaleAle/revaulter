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

func (s *Server) serveClient() ([]gin.HandlerFunc, error) {
	staticSrv, err := newStaticFileServer(web.StaticFS)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize static file server: %w", err)
	}

	return []gin.HandlerFunc{
		func(c *gin.Context) {
			if !prepareStaticResponse(c) {
				return
			}

			// Serve the request from the embedded FS
			staticSrv.serve(c, c.Request.URL.Path)
		},
	}, nil
}

type staticFileServer struct {
	fs      fs.FS
	pageCSP map[string]string
}

// newStaticFileServer precomputes the Content-Security-Policy for every HTML page under staticBaseDir
func newStaticFileServer(filesystem fs.FS) (*staticFileServer, error) {
	pageCSP := make(map[string]string)

	err := fs.WalkDir(filesystem, staticBaseDir, func(filePath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !webclient.IsHTMLPage(d.Name()) {
			return nil
		}

		page, err := fs.ReadFile(filesystem, filePath)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", filePath, err)
		}

		relPath := strings.TrimPrefix(filePath, staticBaseDir+"/")
		pageCSP[relPath] = webclient.ContentSecurityPolicy(page)
		return nil
	})
	if err != nil {
		return nil, err
	}

	return &staticFileServer{
		fs:      filesystem,
		pageCSP: pageCSP,
	}, nil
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
func (s *staticFileServer) serve(c *gin.Context, reqPath string) {
	// Normalize the request path before use
	// Backslashes are converted to forward slashes because some browsers parse "\" as "/" in Location headers, which would let "\evil.com" be interpreted as the protocol-relative URL "//evil.com"
	// path.Clean collapses "..", duplicate slashes, and trailing slashes, then prefixes with "/" and ensures the cleaned result is a host-relative absolute path
	reqPath = path.Clean("/" + strings.ReplaceAll(reqPath, `\`, "/"))
	reqPath = strings.TrimPrefix(reqPath, "/")

	// Check if the static file exists
	f, err := s.fs.Open(staticBaseDir + "/" + reqPath)
	if err != nil {
		// If there's no "index.html" at the end, try appending that
		if reqPath != "index.html" && !strings.HasSuffix(reqPath, "/index.html") {
			// ...but first make sure there's a trailing slash
			if reqPath != "" && !strings.HasSuffix(reqPath, "/") {
				safeRedirectLocation(c, reqPath)
				return
			}
			s.serve(c, path.Join(reqPath, "index.html"))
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
		s.serve(c, path.Join(reqPath, "index.html"))
		return
	}

	// Apply page security headers to the actual file being served, including SPA index fallbacks
	if webclient.IsHTMLPage(reqPath) {
		csp, ok := s.pageCSP[reqPath]
		if !ok {
			AbortWithErrorJSON(c, fmt.Errorf("missing Content-Security-Policy for %s", reqPath))
			return
		}

		setPageSecurityHeaders(c.Writer, csp)
	}

	setStaticCacheHeaders(c.Writer, reqPath)

	// File should implement io.Seeker when it's not a directory
	fseek, ok := f.(io.ReadSeekCloser)
	if !ok {
		AbortWithErrorJSON(c, fmt.Errorf("file %s does not implement io.ReadSeekCloser", stat.Name()))
		return
	}

	// Pass a zero modtime so ServeContent omits Last-Modified and never returns 304 for unhashed files
	http.ServeContent(c.Writer, c.Request, stat.Name(), time.Time{}, fseek)
}

// safeRedirectLocation emits a 301 redirect whose Location is guaranteed to be a host-relative URL starting with a single "/"
// This prevents user-controlled path segments from producing protocol-relative Locations such as "//evil.com" that would navigate the browser to a different origin
// The original request's query string is NOT forwarded to prevent certain attacks (static-file directory redirects don't need a query string anyways)
func safeRedirectLocation(c *gin.Context, reqPath string) {
	// reqPath has already been normalized by staticFileServer.serve, so this just reattaches the leading slash and appends the trailing slash for the redirect
	redirect := "/" + reqPath + "/"
	c.Header("Location", redirect)
	c.Status(http.StatusMovedPermanently)
}

// setStaticCacheHeaders caches content-hashed assets long-term and forces revalidation for everything else
func setStaticCacheHeaders(w http.ResponseWriter, reqPath string) {
	if config.Get().Dev.DisableClientCache || !webclient.IsHashedAsset(reqPath) {
		w.Header().Set("Cache-Control", webclient.RevalidateCacheControl)
		return
	}

	w.Header().Set("Cache-Control", webclient.HashedAssetCacheControl)
}

func setPageSecurityHeaders(w http.ResponseWriter, csp string) {
	w.Header().Set("Content-Security-Policy", csp)

	// Legacy clickjacking protection for browsers that don't support CSP frame-ancestors
	w.Header().Set("X-Frame-Options", webclient.FrameOptions)

	// Disable FLOC
	w.Header().Set("Permissions-Policy", "interest-cohort=()")

	// Disable indexing by search engines
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}
