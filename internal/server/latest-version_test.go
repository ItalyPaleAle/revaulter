package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/buildinfo"
	"github.com/italypaleale/revaulter/internal/updatecheck"
)

type testLatestVersionFetcher struct {
	lock    sync.Mutex
	version string
	err     error
	calls   atomic.Int32
}

func (f *testLatestVersionFetcher) fetch(_ context.Context) (string, error) {
	f.calls.Add(1)

	f.lock.Lock()
	defer f.lock.Unlock()
	return f.version, f.err
}

func (f *testLatestVersionFetcher) set(version string, err error) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.version = version
	f.err = err
}

func TestLatestVersionCache(t *testing.T) {
	t.Run("keeps the version until it expires", func(t *testing.T) {
		fetcher := &testLatestVersionFetcher{version: "v3.1.0"}
		c := newLatestVersionCache(fetcher.fetch)

		assert.Equal(t, "v3.1.0", c.Get(t.Context()))

		fetcher.set("v3.2.0", nil)
		assert.Equal(t, "v3.1.0", c.Get(t.Context()))
		assert.Equal(t, int32(1), fetcher.calls.Load())
	})

	t.Run("loads the version again once it expires", func(t *testing.T) {
		fetcher := &testLatestVersionFetcher{version: "v3.1.0"}
		c := newLatestVersionCache(fetcher.fetch)
		c.ttl = 0

		assert.Equal(t, "v3.1.0", c.Get(t.Context()))

		fetcher.set("v3.2.0", nil)
		assert.Equal(t, "v3.2.0", c.Get(t.Context()))
		assert.Equal(t, int32(2), fetcher.calls.Load())
	})

	t.Run("keeps the previous version when loading fails", func(t *testing.T) {
		fetcher := &testLatestVersionFetcher{version: "v3.1.0"}
		c := newLatestVersionCache(fetcher.fetch)
		c.ttl = 0

		assert.Equal(t, "v3.1.0", c.Get(t.Context()))

		fetcher.set("", errors.New("simulated"))
		assert.Equal(t, "v3.1.0", c.Get(t.Context()))
		assert.Equal(t, int32(2), fetcher.calls.Load())
	})

	t.Run("waits until it expires to try again after a failure", func(t *testing.T) {
		fetcher := &testLatestVersionFetcher{err: errors.New("simulated")}
		c := newLatestVersionCache(fetcher.fetch)

		assert.Empty(t, c.Get(t.Context()))
		assert.Empty(t, c.Get(t.Context()))
		assert.Equal(t, int32(1), fetcher.calls.Load())
	})

	t.Run("requests wait for the load in progress instead of starting another", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			c := newLatestVersionCache(func(context.Context) (string, error) {
				calls.Add(1)
				<-release
				return "v3.2.0", nil
			})

			results := make(chan string, 3)
			for range 3 {
				go func() {
					results <- c.Get(t.Context())
				}()
			}

			synctest.Wait()
			assert.Equal(t, int32(1), calls.Load())

			close(release)
			for range 3 {
				assert.Equal(t, "v3.2.0", <-results)
			}
			assert.Equal(t, int32(1), calls.Load())
		})
	})

	t.Run("the load isn't cancelled with the request that started it", func(t *testing.T) {
		c := newLatestVersionCache(func(ctx context.Context) (string, error) {
			return "v3.1.0", ctx.Err()
		})

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		assert.Equal(t, "v3.1.0", c.Get(ctx))
	})
}

func setTestAppVersion(t *testing.T, version string) {
	t.Helper()

	prev := buildinfo.AppVersion
	buildinfo.AppVersion = version
	t.Cleanup(func() {
		buildinfo.AppVersion = prev
	})
}

func getTestJSON(t *testing.T, client *http.Client, path string, cookie *http.Cookie) (int, []byte) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), nil)
	require.NoError(t, err)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	return res.StatusCode, body
}

func getInfo(t *testing.T, client *http.Client) v2InfoResponse {
	t.Helper()

	status, body := getTestJSON(t, client, "/info", nil)
	require.Equal(t, http.StatusOK, status)

	var info v2InfoResponse
	err := json.Unmarshal(body, &info)
	require.NoError(t, err)

	return info
}

func startUpdateCheckTestServer(t *testing.T, dbName string, release *updatecheck.Release) (*Server, *http.Client) {
	t.Helper()

	setTestConfig(t, dbName)
	setTestAppVersion(t, "3.0.0")

	srv := newTestServer(t, nil, nil, nil)
	if release != nil {
		srv.actors.SetTestLatestVersionFetcher(func(context.Context) (updatecheck.Release, error) {
			return *release, nil
		})
	}
	startTestServer(t, srv)

	// Wait for the background check before any test calls GET /info and caches an empty result
	if release != nil {
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			res, err := srv.actors.LatestVersion(t.Context())
			require.NoError(c, err)
			assert.Equal(c, release.Version, res.LatestVersion)
		}, 10*time.Second, 50*time.Millisecond, "the update check did not run")
	}

	return srv, clientForListener(srv.appListener)
}

func TestInfoLatestVersion(t *testing.T) {
	t.Run("update checks disabled", func(t *testing.T) {
		_, client := startUpdateCheckTestServer(t, "info-update-check-disabled.db", nil)

		info := getInfo(t, client)
		assert.Empty(t, info.LatestVersion)
		assert.False(t, info.UpdateAvailable)
	})

	t.Run("update checks enabled", func(t *testing.T) {
		_, client := startUpdateCheckTestServer(t, "info-update-check-enabled.db", &updatecheck.Release{
			Version:         "v3.1.0",
			ReleaseNotes:    "## Changes",
			ReleaseNotesURL: "https://releases.example.com/v3.1.0",
		})

		info := getInfo(t, client)
		assert.Equal(t, "v3.1.0", info.LatestVersion)
		assert.True(t, info.UpdateAvailable)

		_, body := getTestJSON(t, client, "/info", nil)
		assert.NotContains(t, string(body), `"releaseNotes"`)
		assert.NotContains(t, string(body), `"releaseNotesUrl"`)

		setTestAppVersion(t, "3.1.0")
		info = getInfo(t, client)
		assert.Equal(t, "v3.1.0", info.LatestVersion)
		assert.False(t, info.UpdateAvailable)
	})
}

func TestV2APILatestVersion(t *testing.T) {
	getLatestVersion := func(t *testing.T, client *http.Client, cookie *http.Cookie) v2LatestVersionResponse {
		t.Helper()

		status, body := getTestJSON(t, client, "/v2/api/latest-version", cookie)
		require.Equal(t, http.StatusOK, status, string(body))

		var res v2LatestVersionResponse
		err := json.Unmarshal(body, &res)
		require.NoError(t, err)

		return res
	}

	t.Run("returns the latest version and its release notes and URL", func(t *testing.T) {
		srv, client := startUpdateCheckTestServer(t, "latest-version-enabled.db", &updatecheck.Release{
			Version:         "v3.1.0",
			ReleaseNotes:    "## Changes\n\n- One",
			ReleaseNotesURL: "https://releases.example.com/v3.1.0",
		})
		cookie, _ := seedV2SessionCookie(t, srv, "user-latest-version", "Alice")

		res := getLatestVersion(t, client, cookie)
		assert.Equal(t, v2LatestVersionResponse{
			LatestVersion:   "v3.1.0",
			ReleaseNotes:    "## Changes\n\n- One",
			ReleaseNotesURL: "https://releases.example.com/v3.1.0",
			UpdateAvailable: true,
		}, res)

		setTestAppVersion(t, "3.1.0")
		res = getLatestVersion(t, client, cookie)
		assert.Equal(t, "v3.1.0", res.LatestVersion)
		assert.False(t, res.UpdateAvailable)
	})

	t.Run("requires signing in", func(t *testing.T) {
		_, client := startUpdateCheckTestServer(t, "latest-version-unauthenticated.db", &updatecheck.Release{
			Version:      "v3.1.0",
			ReleaseNotes: "## Changes",
		})

		status, body := getTestJSON(t, client, "/v2/api/latest-version", nil)
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.NotContains(t, string(body), "Changes")
	})

	t.Run("update checks disabled", func(t *testing.T) {
		srv, client := startUpdateCheckTestServer(t, "latest-version-disabled.db", nil)
		cookie, _ := seedV2SessionCookie(t, srv, "user-latest-version", "Alice")

		res := getLatestVersion(t, client, cookie)
		assert.Equal(t, v2LatestVersionResponse{}, res)
	})
}
