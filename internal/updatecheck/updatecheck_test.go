package updatecheck

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanonical(t *testing.T) {
	tests := []struct {
		version string
		want    string
	}{
		{version: "3.0.0", want: "v3.0.0"},
		{version: "v3.0.0", want: "v3.0.0"},
		{version: "3.1.0-beta.1", want: "v3.1.0-beta.1"},
		{version: "v3.1", want: "v3.1.0"},
		{version: "3.0.0+build.5", want: "v3.0.0"},
		{version: "", want: ""},
		{version: "canary", want: ""},
		{version: "edge", want: ""},
		{version: "main", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			assert.Equal(t, tt.want, Canonical(tt.version))
		})
	}
}

func TestIsRelease(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		// Releases, with or without the leading "v"
		{version: "3.0.0", want: true},
		{version: "v2.9.0", want: true},

		// Prereleases other than development builds
		{version: "3.1.0-beta.1", want: true},
		{version: "3.1.0-alpha", want: true},
		{version: "3.1.0-rc.2", want: true},

		// Development builds
		{version: "canary", want: false},
		{version: "edge", want: false},
		{version: "my-branch", want: false},
		{version: "", want: false},
		{version: "3.1.0-dev", want: false},
		{version: "3.1.0-dev.20261207", want: false},
		{version: "3.1.0-canary.4", want: false},
		{version: "3.1.0-Nightly", want: false},
		{version: "3.1.0-snapshot", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			assert.Equal(t, tt.want, IsRelease(tt.version))
		})
	}
}

func TestIsNewer(t *testing.T) {
	tests := []struct {
		name    string
		current string
		latest  string
		want    bool
	}{
		{name: "newer patch", current: "3.0.0", latest: "v3.0.1", want: true},
		{name: "newer major", current: "2.9.0", latest: "v3.0.0", want: true},
		{name: "same version", current: "3.0.0", latest: "v3.0.0", want: false},
		{name: "older version", current: "3.1.0", latest: "v3.0.0", want: false},
		{name: "release of the current prerelease", current: "3.1.0-beta.1", latest: "v3.1.0", want: true},
		{name: "prerelease newer than the latest release", current: "3.1.0-beta.1", latest: "v3.0.0", want: false},
		{name: "current isn't a version", current: "canary", latest: "v3.0.0", want: false},
		{name: "latest isn't a version", current: "3.0.0", latest: "nope", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsNewer(tt.current, tt.latest))
		})
	}
}

func TestFetcherLatestVersion(t *testing.T) {
	newFetcher := func(t *testing.T, handler http.HandlerFunc) *Fetcher {
		t.Helper()

		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)

		return &Fetcher{
			URL:    srv.URL + "/latest",
			Client: srv.Client(),
		}
	}

	t.Run("returns the latest version", func(t *testing.T) {
		f := newFetcher(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/latest", r.URL.Path)
			assert.Empty(t, r.URL.RawQuery)
			assert.Equal(t, "Revaulter", r.Header.Get("User-Agent"))
			assert.Equal(t, "application/json", r.Header.Get("Accept"))

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version": "v3.1.0"}`))
		})

		latest, err := f.LatestRelease(t.Context())
		require.NoError(t, err)
		assert.Equal(t, Release{Version: "v3.1.0"}, latest)
	})

	t.Run("adds the leading v", func(t *testing.T) {
		f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"version": "3.1.0"}`))
		})

		latest, err := f.LatestRelease(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "v3.1.0", latest.Version)
	})

	t.Run("returns the release notes and URL", func(t *testing.T) {
		notes := strings.Repeat("- A change in this release\n", 1000)
		doc, err := json.Marshal(map[string]string{
			"version":         "v3.1.0",
			"releaseNotes":    "\n" + notes,
			"releaseNotesUrl": "https://releases.example.com/v3.1.0",
		})
		require.NoError(t, err)
		f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(doc)
		})

		latest, err := f.LatestRelease(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "v3.1.0", latest.Version)
		assert.Equal(t, strings.TrimSpace(notes), latest.ReleaseNotes)
		assert.Equal(t, "https://releases.example.com/v3.1.0", latest.ReleaseNotesURL)
	})

	t.Run("fails when the release notes aren't a string", func(t *testing.T) {
		f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"version": "v3.1.0", "releaseNotes": ["a change"]}`))
		})

		_, err := f.LatestRelease(t.Context())
		require.ErrorContains(t, err, "failed to parse")
	})

	t.Run("fails when the status isn't 200", func(t *testing.T) {
		f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})

		_, err := f.LatestRelease(t.Context())
		require.ErrorContains(t, err, "status code 403")
	})

	t.Run("fails when the response isn't JSON", func(t *testing.T) {
		f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<html>challenge</html>`))
		})

		_, err := f.LatestRelease(t.Context())
		require.ErrorContains(t, err, "failed to parse")
	})

	t.Run("fails when the version isn't valid", func(t *testing.T) {
		f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"version": "latest"}`))
		})

		_, err := f.LatestRelease(t.Context())
		require.ErrorContains(t, err, "doesn't contain a valid version")
	})

	t.Run("fails when the response is too large", func(t *testing.T) {
		f := newFetcher(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"version": "v3.1.0", "padding": "` + strings.Repeat("a", maxResponseSize) + `"}`))
		})

		_, err := f.LatestRelease(t.Context())
		require.ErrorContains(t, err, "failed to parse")
	})
}
