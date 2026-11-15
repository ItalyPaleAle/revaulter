package server

import (
	"encoding/json"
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

	serveStaticFiles(c, "/", web.StaticFS)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, webclient.ContentSecurityPolicy, w.Header().Get("Content-Security-Policy"))
	require.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
	require.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
}

func TestServeStaticFilesServesIndexForSettingsRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/settings", nil)

	serveStaticFiles(c, "/settings", web.StaticFS)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, webclient.ContentSecurityPolicy, w.Header().Get("Content-Security-Policy"))
	require.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
	require.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
}

// staticTestFS mimics the layout of the built web client
var staticTestFS = fstest.MapFS{
	"dist/index.html":           {Data: []byte("<!doctype html><title>Revaulter</title>"), ModTime: time.Now()},
	"dist/sw.js":                {Data: []byte("self.registration.unregister()"), ModTime: time.Now()},
	"dist/manifest.webmanifest": {Data: []byte(`{"name":"Revaulter"}`), ModTime: time.Now()},
	"dist/index.BRYUrt02.js":    {Data: []byte("console.log('revaulter')"), ModTime: time.Now()},
	"dist/hero.RwBZym1m.avif":   {Data: []byte("avif"), ModTime: time.Now()},
}

func serveStaticTestFile(t *testing.T, reqPath string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, reqPath, nil)
	maps.Copy(c.Request.Header, header)

	serveStaticFiles(c, reqPath, staticTestFS)
	c.Writer.WriteHeaderNow()

	return w
}

func TestWebManifestIconsExist(t *testing.T) {
	gin.SetMode(gin.TestMode)
	serve := func(t *testing.T, p string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, p, nil)
		serveStaticFiles(c, p, web.StaticFS)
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
	err := json.Unmarshal(w.Body.Bytes(), &manifest)
	require.NoError(t, err)
	require.NotEmpty(t, manifest.Icons)

	// Browsers need the icons to offer to install the app, and the manifest can't refer to the hashed names Vite gives to imported assets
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
		{path: "/settings", cacheControl: "no-cache"},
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
	// A copy cached during a compromise could carry any validator, so the server must never confirm a cached copy as current
	w := serveStaticTestFile(t, "/", http.Header{
		"If-Modified-Since": []string{time.Now().Add(365 * 24 * time.Hour).UTC().Format(http.TimeFormat)},
		"If-None-Match":     []string{`"forged"`},
	})

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "<!doctype html><title>Revaulter</title>", w.Body.String())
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
