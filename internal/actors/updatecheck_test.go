package actors

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/italypaleale/francis/actor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/buildinfo"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/updatecheck"
)

type testVersionFetcher struct {
	mu      sync.Mutex
	version string
	notes   string
	err     error
	calls   atomic.Int32
}

func (f *testVersionFetcher) fetch(_ context.Context) (updatecheck.Release, error) {
	f.calls.Add(1)

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return updatecheck.Release{}, f.err
	}
	return updatecheck.Release{Version: f.version, ReleaseNotes: f.notes}, nil
}

func (f *testVersionFetcher) setVersion(version string, notes string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.version = version
	f.notes = notes
}

type testLogRecorder struct {
	mu      sync.Mutex
	records []slog.Record
}

func (r *testLogRecorder) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

func (r *testLogRecorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, rec.Clone())
	return nil
}

func (r *testLogRecorder) WithAttrs(_ []slog.Attr) slog.Handler {
	return r
}

func (r *testLogRecorder) WithGroup(_ string) slog.Handler {
	return r
}

func (r *testLogRecorder) newVersionWarnings() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	var versions []string
	for _, rec := range r.records {
		if rec.Level != slog.LevelWarn || rec.Message != "A new version of Revaulter is available" {
			continue
		}
		rec.Attrs(func(a slog.Attr) bool {
			if a.Key == "latestVersion" {
				versions = append(versions, a.Value.String())
				return false
			}
			return true
		})
	}
	return versions
}

func newUpdateCheckTestHost(t *testing.T, dbConn *db.DB, francisDSN string, fetcher *testVersionFetcher, logs *testLogRecorder) *Host {
	t.Helper()

	opts := NewHostOptions{DB: dbConn}
	if fetcher != nil {
		opts.FetchLatestVersion = fetcher.fetch
	}
	if logs != nil {
		opts.Log = slog.New(logs)
	}
	h := newUnstartedTestHostWithOptions(t, opts, francisDSN)
	RunTestHost(t, h)

	return h
}

// Must be called before starting test hosts
func setTestAppVersion(t *testing.T, version string) {
	t.Helper()

	prev := buildinfo.AppVersion
	buildinfo.AppVersion = version
	t.Cleanup(func() {
		buildinfo.AppVersion = prev
	})
}

func runUpdateCheck(t *testing.T, h *Host) {
	t.Helper()

	start := time.Now()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		res, err := h.LatestVersion(t.Context())
		require.NoError(c, err)
		if res.CheckedAt.After(start) {
			return
		}

		// Re-arm on each poll in case Bootstrap overwrote the alarm with the next daily schedule
		err = h.host.Service().SetAlarm(t.Context(), actorTypeUpdateCheck, actor.SingletonActorID, updateCheckAlarm, actor.AlarmProperties{
			DueTime:  time.Now(),
			Interval: updateCheckIntervalISO,
		})
		require.NoError(c, err)
		c.Errorf("the update check did not run yet")
	}, 10*time.Second, 100*time.Millisecond, "the update check did not run")
}

func assertNewVersionWarnings(t *testing.T, logs *testLogRecorder, versions ...string) {
	t.Helper()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, versions, logs.newVersionWarnings())
	}, 10*time.Second, 50*time.Millisecond)
	assert.Never(t, func() bool {
		return len(logs.newVersionWarnings()) > len(versions)
	}, 300*time.Millisecond, 50*time.Millisecond, "a new version was logged again")
}

func waitForLatestVersion(t *testing.T, h *Host, version string) UpdateCheckResult {
	t.Helper()

	var res UpdateCheckResult
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var err error
		res, err = h.LatestVersion(t.Context())
		require.NoError(c, err)
		assert.Equal(c, version, res.LatestVersion)
	}, 10*time.Second, 50*time.Millisecond, "the update check did not return the expected version")

	return res
}

func TestUpdateCheck(t *testing.T) {
	// Subtests share francisDSN to exercise state persistence across restarts
	dbConn := newTestDB(t)
	francisDSN := filepath.Join(t.TempDir(), "francis.db")

	t.Run("checks when the host starts and saves the result", func(t *testing.T) {
		fetcher := &testVersionFetcher{version: "v3.1.0", notes: "## Changes\n\n- One"}
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, fetcher, nil)
		require.True(t, h.UpdateChecksEnabled())

		res := waitForLatestVersion(t, h, "v3.1.0")
		assert.Equal(t, "## Changes\n\n- One", res.ReleaseNotes)
		assert.WithinDuration(t, time.Now(), res.CheckedAt, time.Minute)
		assert.Equal(t, int32(1), fetcher.calls.Load())
	})

	t.Run("doesn't check again after a restart when the result is recent", func(t *testing.T) {
		fetcher := &testVersionFetcher{version: "v3.2.0"}
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, fetcher, nil)

		res, err := h.LatestVersion(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "v3.1.0", res.LatestVersion)
		assert.Equal(t, "## Changes\n\n- One", res.ReleaseNotes)

		assert.Never(t, func() bool {
			return fetcher.calls.Load() > 0
		}, time.Second, 50*time.Millisecond, "the update check ran again")
	})

	t.Run("disabling update checks removes the result", func(t *testing.T) {
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, nil, nil)
		require.False(t, h.UpdateChecksEnabled())

		res, err := h.LatestVersion(t.Context())
		require.NoError(t, err)
		assert.Empty(t, res.LatestVersion)
		assert.Empty(t, res.ReleaseNotes)

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var st updateCheckState
			stErr := h.host.Service().GetState(t.Context(), actorTypeUpdateCheck, actor.SingletonActorID, &st)
			assert.ErrorIs(c, stErr, actor.ErrStateNotFound)
		}, 10*time.Second, 50*time.Millisecond, "the result of the update check was not removed")
	})

	t.Run("a failed check doesn't save a result", func(t *testing.T) {
		fetcher := &testVersionFetcher{err: errors.New("simulated")}
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, fetcher, nil)

		require.Eventually(t, func() bool {
			return fetcher.calls.Load() > 0
		}, 10*time.Second, 50*time.Millisecond, "the update check did not run")

		res, err := h.LatestVersion(t.Context())
		require.NoError(t, err)
		assert.Empty(t, res.LatestVersion)
		assert.True(t, res.CheckedAt.IsZero())
	})

	t.Run("checks right away after a restart when there's no result", func(t *testing.T) {
		fetcher := &testVersionFetcher{version: "v3.2.0"}
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, fetcher, nil)

		waitForLatestVersion(t, h, "v3.2.0")
		assert.Equal(t, int32(1), fetcher.calls.Load())
	})
}

func TestUpdateCheckLogsNewVersions(t *testing.T) {
	setTestAppVersion(t, "3.0.0")

	// Subtests share francisDSN to exercise LoggedVersion persistence across restarts
	dbConn := newTestDB(t)
	francisDSN := filepath.Join(t.TempDir(), "francis.db")
	fetcher := &testVersionFetcher{version: "v3.0.1"}

	t.Run("logs each newer version once", func(t *testing.T) {
		logs := &testLogRecorder{}
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, fetcher, logs)

		waitForLatestVersion(t, h, "v3.0.1")
		assertNewVersionWarnings(t, logs, "v3.0.1")

		runUpdateCheck(t, h)
		assertNewVersionWarnings(t, logs, "v3.0.1")

		fetcher.setVersion("v3.0.2", "")
		runUpdateCheck(t, h)
		assertNewVersionWarnings(t, logs, "v3.0.1", "v3.0.2")
	})

	t.Run("doesn't log a version again after a restart", func(t *testing.T) {
		logs := &testLogRecorder{}
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, fetcher, logs)

		runUpdateCheck(t, h)
		assertNewVersionWarnings(t, logs)
	})

	t.Run("doesn't log an older version", func(t *testing.T) {
		logs := &testLogRecorder{}
		h := newUpdateCheckTestHost(t, dbConn, francisDSN, fetcher, logs)

		// Simulate a yanked release
		fetcher.setVersion("v3.0.1", "")
		runUpdateCheck(t, h)
		assertNewVersionWarnings(t, logs)
	})
}

func TestUpdateCheckDoesntLogCurrentVersion(t *testing.T) {
	setTestAppVersion(t, "3.0.1")

	logs := &testLogRecorder{}
	fetcher := &testVersionFetcher{version: "v3.0.1"}
	h := newUpdateCheckTestHost(t, newTestDB(t), ":memory:", fetcher, logs)

	waitForLatestVersion(t, h, "v3.0.1")
	assertNewVersionWarnings(t, logs)
}

func TestUpdateCheckReplacesReleaseNotes(t *testing.T) {
	fetcher := &testVersionFetcher{version: "v3.1.0", notes: "## Changes"}
	h := newUpdateCheckTestHost(t, newTestDB(t), ":memory:", fetcher, nil)

	res := waitForLatestVersion(t, h, "v3.1.0")
	assert.Equal(t, "## Changes", res.ReleaseNotes)

	fetcher.setVersion("v3.1.1", "")
	runUpdateCheck(t, h)
	res = waitForLatestVersion(t, h, "v3.1.1")
	assert.Empty(t, res.ReleaseNotes)
}
