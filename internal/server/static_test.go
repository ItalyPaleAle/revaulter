package server

import (
	"encoding/json"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/client/web"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/webclient"
)

func TestServeStaticFilesSetsSecurityHeadersForRootIndex(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	staticSrv, err := newStaticFileServer(web.StaticFS)
	require.NoError(t, err)

	staticSrv.serve(c, "/")

	index, err := fs.ReadFile(web.StaticFS, "dist/index.html")
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, string(index), w.Body.String())
	require.Equal(t, webclient.ContentSecurityPolicy(index), w.Header().Get("Content-Security-Policy"))
	require.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
	require.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
}

const staticTestIndex = `<!doctype html><script type="importmap">{"integrity":{"/lib.BDPNNJE6.js":"sha384-abc"}}</script><title>Revaulter</title>`

// staticTestFS mimics the layout of the built web client
var staticTestFS = fstest.MapFS{
	"dist/index.html":           {Data: []byte(staticTestIndex), ModTime: time.Now()},
	"dist/sw.js":                {Data: []byte("self.registration.unregister()"), ModTime: time.Now()},
	"dist/manifest.webmanifest": {Data: []byte(`{"name":"Revaulter"}`), ModTime: time.Now()},
	"dist/index.BRYUrt02.js":    {Data: []byte("console.log('revaulter')"), ModTime: time.Now()},
	"dist/hero.RwBZym1m.avif":   {Data: []byte("avif"), ModTime: time.Now()},
}

func serveStaticTestFile(t *testing.T, reqPath string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()

	staticSrv, err := newStaticFileServer(staticTestFS)
	require.NoError(t, err)

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, reqPath, nil)
	maps.Copy(c.Request.Header, header)

	staticSrv.serve(c, reqPath)
	c.Writer.WriteHeaderNow()

	return w
}

func TestWebManifestIconsExist(t *testing.T) {
	gin.SetMode(gin.TestMode)
	staticSrv, err := newStaticFileServer(web.StaticFS)
	require.NoError(t, err)

	serve := func(t *testing.T, p string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, p, nil)
		staticSrv.serve(c, p)
		return w
	}

	w := serve(t, "/manifest.webmanifest")
	require.Equal(t, http.StatusOK, w.Code)

	var manifest struct {
		Icons []struct {
			Src  string `json:"src"`
			Type string `json:"type"`
		} `json:"icons"`
	}
	err = json.Unmarshal(w.Body.Bytes(), &manifest)
	require.NoError(t, err)
	require.NotEmpty(t, manifest.Icons)

	// Manifest icon paths are unhashed static files not verified at bundle time
	base, err := url.Parse("/manifest.webmanifest")
	require.NoError(t, err)
	for _, icon := range manifest.Icons {
		t.Run(icon.Src, func(t *testing.T) {
			ref, err := url.Parse(icon.Src)
			require.NoError(t, err)
			iconPath := base.ResolveReference(ref).Path

			w := serve(t, iconPath)
			require.Equal(t, http.StatusOK, w.Code, "icon %s must be served at %s", icon.Src, iconPath)
			require.Equal(t, icon.Type, w.Header().Get("Content-Type"))
		})
	}
}

func TestServeStaticFilesCacheHeaders(t *testing.T) {
	tests := []struct {
		path         string
		cacheControl string
	}{
		// Files that keep their name across builds must be revalidated on every use
		{path: "/", cacheControl: "no-cache"},
		{path: "/index.html", cacheControl: "no-cache"},
		{path: "/sw.js", cacheControl: "no-cache"},
		{path: "/manifest.webmanifest", cacheControl: "no-cache"},
		// Files with a content hash in their name never change
		{path: "/index.BRYUrt02.js", cacheControl: "public, max-age=2592000"},
		{path: "/hero.RwBZym1m.avif", cacheControl: "public, max-age=2592000"},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			w := serveStaticTestFile(t, tt.path, nil)

			require.Equal(t, http.StatusOK, w.Code)
			require.Equal(t, tt.cacheControl, w.Header().Get("Cache-Control"))
			require.Empty(t, w.Header().Get("Last-Modified"))
			require.Empty(t, w.Header().Get("ETag"))
		})
	}
}

func TestServeStaticFilesIgnoresConditionalRequests(t *testing.T) {
	w := serveStaticTestFile(t, "/", http.Header{
		"If-Modified-Since": []string{time.Now().Add(365 * 24 * time.Hour).UTC().Format(http.TimeFormat)},
		"If-None-Match":     []string{`"forged"`},
	})

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, staticTestIndex, w.Body.String())
}

func TestServeStaticFilesAllowsImportMap(t *testing.T) {
	// SHA-256 hash of the import map in staticTestIndex
	const scriptSrc = "script-src 'self' 'wasm-unsafe-eval' 'sha256-9VfBDUMppB/hcIxH8k5JSTPf30CVH8OBo+LCDX5PJk4='; "

	for _, p := range []string{"/", "/index.html"} {
		t.Run(p, func(t *testing.T) {
			w := serveStaticTestFile(t, p, nil)

			require.Equal(t, http.StatusOK, w.Code)
			require.Equal(t, staticTestIndex, w.Body.String())
			require.Contains(t, w.Header().Get("Content-Security-Policy"), scriptSrc)
		})
	}

	w := serveStaticTestFile(t, "/index.BRYUrt02.js", nil)
	require.Equal(t, http.StatusOK, w.Code)
	require.Empty(t, w.Header().Get("Content-Security-Policy"))
}

func TestServeStaticFilesDisableClientCache(t *testing.T) {
	restore := config.SetTestConfig(map[string]any{})
	defer restore()
	config.Get().Dev.DisableClientCache = true

	w := serveStaticTestFile(t, "/index.BRYUrt02.js", nil)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
}

func TestSafeRedirectLocation_DropsQueryString(t *testing.T) {
	// Forwarding RawQuery verbatim into the Location header would let a `next=http://evil.example` parameter ride along on the redirect
	// The redirect itself stays same-origin, but downstream JS that consumes `next` could be tricked into navigating off-origin
	// safeRedirectLocation must therefore drop the query entirely
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/foo?next=http://evil.example&x=1", nil)

	safeRedirectLocation(c, "foo")
	// Gin buffers the status until something is written
	// Flush so the recorder reports the real code
	c.Writer.WriteHeaderNow()

	require.Equal(t, http.StatusMovedPermanently, w.Code)
	require.Equal(t, "/foo/", w.Header().Get("Location"))
}

func TestSafeRedirectLocation_NoQueryStringStillSlashSuffix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/bar", nil)

	safeRedirectLocation(c, "bar")
	c.Writer.WriteHeaderNow()

	require.Equal(t, http.StatusMovedPermanently, w.Code)
	require.Equal(t, "/bar/", w.Header().Get("Location"))
}
