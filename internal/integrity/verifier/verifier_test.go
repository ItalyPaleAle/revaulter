package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/integrity"
	"github.com/italypaleale/revaulter/internal/webclient"
)

// newStubServer returns an httptest.Server whose handlers are looked up by path
// Test cases hand in a path→handler map; missing paths 404
func newStubServer(t *testing.T, handlers map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for p, h := range handlers {
		mux.HandleFunc(p, h)
	}
	return httptest.NewServer(mux)
}

func newStubTLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	protocols := &http.Protocols{}
	protocols.SetHTTP2(true)
	srv.Config.Protocols = protocols
	srv.EnableHTTP2 = true
	srv.StartTLS()
	return srv
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestCheck_EmptyServerRejected(t *testing.T) {
	_, err := Check(t.Context(), Options{})
	require.Error(t, err)
	require.ErrorContains(t, err, "server is required")
}

func TestCheck_ServerUnreachable(t *testing.T) {
	// A closed httptest server: connect attempts fail immediately
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.Close()

	_, err := Check(t.Context(), Options{Server: srv.URL})
	require.Error(t, err)
	require.ErrorContains(t, err, "fetch /info")
}

func TestCheck_HasIntegrityFalseReturnsSentinel(t *testing.T) {
	srv := newStubServer(t, map[string]http.HandlerFunc{
		"/info": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, InfoResponse{
				Product:      "revaulter",
				APIVersion:   2,
				Version:      "v1.0.0",
				Commit:       "abc",
				BuildDate:    "2026-04-16T00:00:00Z",
				HasIntegrity: false,
			})
		},
	})
	defer srv.Close()

	_, err := Check(t.Context(), Options{Server: srv.URL})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrNoIntegrity)
}

func TestCheck_UnexpectedAPIVersion(t *testing.T) {
	srv := newStubServer(t, map[string]http.HandlerFunc{
		"/info": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, InfoResponse{APIVersion: 1, Version: "v1.0.0", HasIntegrity: true})
		},
	})
	defer srv.Close()

	_, err := Check(t.Context(), Options{Server: srv.URL})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrUnexpectedAPIVer)
}

func TestCheck_IntegrityEndpoint404(t *testing.T) {
	srv := newStubServer(t, map[string]http.HandlerFunc{
		"/info": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, InfoResponse{APIVersion: 2, Version: "v1.0.0", HasIntegrity: true})
		},
	})
	defer srv.Close()

	_, err := Check(t.Context(), Options{Server: srv.URL})
	require.Error(t, err)
	require.ErrorContains(t, err, "fetch /info/integrity")
}

func TestCheck_EmptyManifestRejected(t *testing.T) {
	srv := newStubServer(t, map[string]http.HandlerFunc{
		"/info": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, InfoResponse{APIVersion: 2, Version: "v1.0.0", HasIntegrity: true})
		},
		"/info/integrity": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, map[string]any{"manifest": "", "bundle": json.RawMessage("{}")})
		},
	})
	defer srv.Close()

	_, err := Check(t.Context(), Options{Server: srv.URL})
	require.Error(t, err)
	require.ErrorContains(t, err, "empty manifest")
}

func TestCheck_BundleVerificationFailsWithNoFallback(t *testing.T) {
	// Any well-formed-but-not-a-Sigstore-bundle will fail the primary verify step
	// With NoRekorFallback, the error should surface directly (not attempt fallback)
	srv := newStubServer(t, map[string]http.HandlerFunc{
		"/info": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, InfoResponse{APIVersion: 2, Version: "v1.0.0", HasIntegrity: true})
		},
		"/info/integrity": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, map[string]any{
				"manifest": "v1.0.0|abc\n2026-04-16T00:00:00Z\n",
				"bundle":   json.RawMessage(`{"not":"a bundle"}`),
			})
		},
	})
	defer srv.Close()

	_, err := Check(t.Context(), Options{Server: srv.URL, NoRekorFallback: true})
	require.Error(t, err)
	require.ErrorContains(t, err, "signature verification failed")
}

func TestMismatch_StringSize(t *testing.T) {
	m := Mismatch{Path: "index.html", Reason: "size", Expected: "100", Actual: "101"}
	assert.Equal(t, "index.html: size mismatch (manifest=100, actual=101)", m.String())
}

func TestMismatch_StringSha256(t *testing.T) {
	m := Mismatch{Path: "app.js", Reason: "sha256", Expected: "aa", Actual: "bb"}
	assert.Equal(t, "app.js: sha256 mismatch (manifest=aa, actual=bb)", m.String())
}

func TestNewHTTPClient_InvalidURL(t *testing.T) {
	_, err := NewHTTPClient("://bad", false, false)
	require.Error(t, err)
}

func TestNewHTTPClient_HTTPAllowsH2C(t *testing.T) {
	c, err := NewHTTPClient("http://localhost:8080", false, false)
	require.NoError(t, err)
	transport, ok := c.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.Protocols)
	assert.True(t, transport.Protocols.UnencryptedHTTP2())
	assert.False(t, transport.Protocols.HTTP1())
}

func TestNewHTTPClient_InsecureSkipsTLSVerify(t *testing.T) {
	c, err := NewHTTPClient("https://localhost", true, false)
	require.NoError(t, err)
	transport, ok := c.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.TLSClientConfig)
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
	require.NotNil(t, transport.Protocols)
	assert.True(t, transport.Protocols.HTTP2())
}

func TestNewHTTPClient_DoesNotFollowRedirects(t *testing.T) {
	redirected := false
	target := newStubTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	srv := newStubTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()

	client, err := NewHTTPClient(srv.URL, true, true)
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)

	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()

	assert.Equal(t, http.StatusFound, res.StatusCode)
	assert.False(t, redirected)
	assert.Equal(t, target.URL, res.Header.Get("Location"))
}

// Small sanity test for doJSONRequest's error path (caller sees the server-side "error" field)
func TestDoJSONRequest_PropagatesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "boom"})
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	var out map[string]any
	err = doJSONRequest(http.DefaultClient, req, &out)
	require.Error(t, err)
	require.ErrorContains(t, err, "boom")
	require.ErrorContains(t, err, "500")
}

func TestDoJSONRequest_RejectsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"manifest":"`))
		_, _ = w.Write([]byte(strings.Repeat("a", maxDocumentSize)))
		_, _ = w.Write([]byte(`"}`))
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	var out integrityResponse
	err = doJSONRequest(http.DefaultClient, req, &out)
	require.ErrorIs(t, err, ErrDocumentTooLarge)
}

func TestMismatch_StringHeader(t *testing.T) {
	m := Mismatch{Path: "/", Reason: "header", Header: "Cache-Control", Expected: "no-cache or no-store", Actual: "public, max-age=60"}
	assert.Equal(t, `/: unexpected Cache-Control header "public, max-age=60" (expected no-cache or no-store)`, m.String())
}

func TestRequiresRevalidation(t *testing.T) {
	assert.True(t, requiresRevalidation("no-cache"))
	assert.True(t, requiresRevalidation("private, No-Store"))
	assert.True(t, requiresRevalidation("public, max-age=0, no-cache"))
	assert.False(t, requiresRevalidation(""))
	assert.False(t, requiresRevalidation("public, max-age=2592000"))
	assert.False(t, requiresRevalidation(`no-cache="Set-Cookie"`))
}

type fixtureFile struct {
	path        string
	body        string
	contentType string
}

var fixtureFiles = []fixtureFile{
	{path: "index.BRYUrt02.js", body: "console.log('revaulter')", contentType: "text/javascript; charset=utf-8"},
	{path: "index.html", body: `<!doctype html><script type="importmap">{"integrity":{"/index.BRYUrt02.js":"sha384-abc"}}</script><title>Revaulter</title>`, contentType: "text/html; charset=utf-8"},
	{path: "sw.js", body: "self.registration.unregister()", contentType: "text/javascript; charset=utf-8"},
}

func fixtureManifest() integrity.Manifest {
	m := integrity.Manifest{
		Version:   "v1.0.0",
		Commit:    "abc",
		BuildDate: "2026-04-16T00:00:00Z",
	}
	for _, f := range fixtureFiles {
		sum := sha256.Sum256([]byte(f.body))
		m.Files = append(m.Files, integrity.FileEntry{
			Path:   f.path,
			Size:   int64(len(f.body)),
			Sha256: hex.EncodeToString(sum[:]),
		})
	}
	return m
}

// newFixtureServer serves fixtureFiles with standard webclient headers, calling tamper when non-nil
func newFixtureServer(t *testing.T, tamper func(urlPath string, header http.Header, body *string)) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		filePath := strings.TrimPrefix(r.URL.Path, "/")
		if filePath == "" {
			filePath = "index.html"
		}

		var file *fixtureFile
		for i := range fixtureFiles {
			if fixtureFiles[i].path == filePath {
				file = &fixtureFiles[i]
			}
		}
		if file == nil {
			http.NotFound(w, r)
			return
		}

		h := w.Header()
		h.Set("X-Content-Type-Options", webclient.ContentTypeOptions)
		h.Set("Referrer-Policy", webclient.ReferrerPolicy)
		h.Set("Cross-Origin-Opener-Policy", webclient.CrossOriginOpenerPolicy)
		h.Set("Cross-Origin-Resource-Policy", webclient.CrossOriginResourcePolicy)
		h.Set("Content-Type", file.contentType)
		if webclient.IsHTMLPage(file.path) {
			h.Set("Content-Security-Policy", webclient.ContentSecurityPolicy([]byte(file.body)))
			h.Set("X-Frame-Options", webclient.FrameOptions)
		}
		if webclient.IsHashedAsset(file.path) {
			h.Set("Cache-Control", webclient.HashedAssetCacheControl)
		} else {
			h.Set("Cache-Control", webclient.RevalidateCacheControl)
		}

		body := file.body
		if tamper != nil {
			tamper(r.URL.Path, h, &body)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	return srv
}

func runVerifyManifestFiles(t *testing.T, srv *httptest.Server, manifest integrity.Manifest) ([]Mismatch, error) {
	t.Helper()
	return verifyManifestFiles(t.Context(), srv.Client(), slog.New(slog.DiscardHandler), srv.URL, manifest)
}

func TestVerifyManifestFiles_UnmodifiedServer(t *testing.T) {
	srv := newFixtureServer(t, nil)

	mismatches, err := runVerifyManifestFiles(t, srv, fixtureManifest())
	require.NoError(t, err)
	assert.Empty(t, mismatches)
}

func TestVerifyManifestFiles_ChecksRootPage(t *testing.T) {
	srv := newFixtureServer(t, func(urlPath string, _ http.Header, body *string) {
		if urlPath == "/" {
			*body = strings.Replace(*body, "Revaulter", "Revau1ter", 1)
		}
	})

	mismatches, err := runVerifyManifestFiles(t, srv, fixtureManifest())
	require.NoError(t, err)
	require.Len(t, mismatches, 1)
	assert.Equal(t, "/", mismatches[0].Path)
	assert.Equal(t, "sha256", mismatches[0].Reason)
}

func TestVerifyManifestFiles_ChangedImportMap(t *testing.T) {
	// Even if the server updates CSP to match a tampered import map, the page fails the sha256 check
	srv := newFixtureServer(t, func(urlPath string, h http.Header, body *string) {
		if urlPath == "/" {
			*body = strings.Replace(*body, "sha384-abc", "sha384-xyz", 1)
			h.Set("Content-Security-Policy", webclient.ContentSecurityPolicy([]byte(*body)))
		}
	})

	mismatches, err := runVerifyManifestFiles(t, srv, fixtureManifest())
	require.NoError(t, err)
	require.Len(t, mismatches, 1)
	assert.Equal(t, "/", mismatches[0].Path)
	assert.Equal(t, "sha256", mismatches[0].Reason)
}

func TestVerifyManifestFiles_RequiresIndexEntry(t *testing.T) {
	srv := newFixtureServer(t, nil)

	manifest := fixtureManifest()
	manifest.Files = manifest.Files[:1]
	_, err := runVerifyManifestFiles(t, srv, manifest)
	require.ErrorContains(t, err, "no entry for index.html")
}

func TestVerifyManifestFiles_RejectsOversizedBody(t *testing.T) {
	srv := newFixtureServer(t, func(urlPath string, _ http.Header, body *string) {
		if urlPath == "/sw.js" {
			*body = strings.Repeat("a", maxDocumentSize+1)
		}
	})

	_, err := runVerifyManifestFiles(t, srv, fixtureManifest())
	require.ErrorIs(t, err, ErrDocumentTooLarge)
	require.ErrorContains(t, err, "fetch sw.js")
}

func TestVerifyManifestFiles_ChecksHeaders(t *testing.T) {
	tests := []struct {
		name       string
		urlPath    string
		change     func(h http.Header)
		wantPath   string
		wantHeader string
	}{
		{
			name:       "CSP removed from the root page",
			urlPath:    "/",
			change:     func(h http.Header) { h.Del("Content-Security-Policy") },
			wantPath:   "/",
			wantHeader: "Content-Security-Policy",
		},
		{
			name:       "CSP weakened on index.html",
			urlPath:    "/index.html",
			change:     func(h http.Header) { h.Set("Content-Security-Policy", "default-src *") },
			wantPath:   "index.html",
			wantHeader: "Content-Security-Policy",
		},
		{
			name:       "CSP that blocks the import map",
			urlPath:    "/",
			change:     func(h http.Header) { h.Set("Content-Security-Policy", webclient.ContentSecurityPolicy(nil)) },
			wantPath:   "/",
			wantHeader: "Content-Security-Policy",
		},
		{
			name:       "second CSP header",
			urlPath:    "/",
			change:     func(h http.Header) { h.Add("Content-Security-Policy", "default-src *") },
			wantPath:   "/",
			wantHeader: "Content-Security-Policy",
		},
		{
			name:       "X-Frame-Options removed",
			urlPath:    "/",
			change:     func(h http.Header) { h.Del("X-Frame-Options") },
			wantPath:   "/",
			wantHeader: "X-Frame-Options",
		},
		{
			name:       "nosniff removed from a script",
			urlPath:    "/index.BRYUrt02.js",
			change:     func(h http.Header) { h.Del("X-Content-Type-Options") },
			wantPath:   "index.BRYUrt02.js",
			wantHeader: "X-Content-Type-Options",
		},
		{
			name:       "Referrer-Policy removed from a script",
			urlPath:    "/index.BRYUrt02.js",
			change:     func(h http.Header) { h.Del("Referrer-Policy") },
			wantPath:   "index.BRYUrt02.js",
			wantHeader: "Referrer-Policy",
		},
		{
			name:       "Referrer-Policy weakened on the root page",
			urlPath:    "/",
			change:     func(h http.Header) { h.Set("Referrer-Policy", "unsafe-url") },
			wantPath:   "/",
			wantHeader: "Referrer-Policy",
		},
		{
			name:       "Cross-Origin-Resource-Policy removed from a script",
			urlPath:    "/index.BRYUrt02.js",
			change:     func(h http.Header) { h.Del("Cross-Origin-Resource-Policy") },
			wantPath:   "index.BRYUrt02.js",
			wantHeader: "Cross-Origin-Resource-Policy",
		},
		{
			name:       "Cross-Origin-Opener-Policy removed from the root page",
			urlPath:    "/",
			change:     func(h http.Header) { h.Del("Cross-Origin-Opener-Policy") },
			wantPath:   "/",
			wantHeader: "Cross-Origin-Opener-Policy",
		},
		{
			name:       "script served as a page",
			urlPath:    "/index.BRYUrt02.js",
			change:     func(h http.Header) { h.Set("Content-Type", "text/html; charset=utf-8") },
			wantPath:   "index.BRYUrt02.js",
			wantHeader: "Content-Type",
		},
		{
			name:       "page served with another charset",
			urlPath:    "/",
			change:     func(h http.Header) { h.Set("Content-Type", "text/html; charset=iso-8859-1") },
			wantPath:   "/",
			wantHeader: "Content-Type",
		},
		{
			name:       "root page cached for a long time",
			urlPath:    "/",
			change:     func(h http.Header) { h.Set("Cache-Control", "public, max-age=2592000") },
			wantPath:   "/",
			wantHeader: "Cache-Control",
		},
		{
			name:       "service worker cached for a long time",
			urlPath:    "/sw.js",
			change:     func(h http.Header) { h.Del("Cache-Control") },
			wantPath:   "sw.js",
			wantHeader: "Cache-Control",
		},
		{
			name:    "root page not stored at all",
			urlPath: "/",
			change:  func(h http.Header) { h.Set("Cache-Control", "no-store") },
		},
		{
			name:    "hashed asset without caching",
			urlPath: "/index.BRYUrt02.js",
			change:  func(h http.Header) { h.Set("Cache-Control", "no-cache") },
		},
		{
			name:    "headers that vary",
			urlPath: "/",
			change: func(h http.Header) {
				h.Set("ETag", `"abc"`)
				h.Set("Server", "nginx")
				h.Set("Strict-Transport-Security", "max-age=31536000")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newFixtureServer(t, func(urlPath string, h http.Header, _ *string) {
				if urlPath == tt.urlPath {
					tt.change(h)
				}
			})

			mismatches, err := runVerifyManifestFiles(t, srv, fixtureManifest())
			require.NoError(t, err)

			if tt.wantHeader == "" {
				assert.Empty(t, mismatches)
				return
			}
			require.Len(t, mismatches, 1)
			assert.Equal(t, tt.wantPath, mismatches[0].Path)
			assert.Equal(t, "header", mismatches[0].Reason)
			assert.Equal(t, tt.wantHeader, mismatches[0].Header)
		})
	}
}
