package server

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/italypaleale/revaulter/internal/utils/logging"
)

const (
	latestVersionCacheTTL    = 30 * time.Second
	latestVersionLoadTimeout = 10 * time.Second
)

// latestVersionCache caches the latest version string in memory so unauthenticated GET /info calls don't hit the update-check actor on every request
type latestVersionCache struct {
	fetch  func(ctx context.Context) (string, error)
	ttl    time.Duration
	cached atomic.Pointer[latestVersionEntry]
	loads  singleflight.Group
}

type latestVersionEntry struct {
	version string
	expires time.Time
}

func newLatestVersionCache(fetch func(ctx context.Context) (string, error)) *latestVersionCache {
	return &latestVersionCache{
		fetch: fetch,
		ttl:   latestVersionCacheTTL,
	}
}

func (c *latestVersionCache) Get(ctx context.Context) string {
	entry := c.cached.Load()
	if entry != nil && time.Now().Before(entry.expires) {
		return entry.version
	}

	res, _, _ := c.loads.Do("", func() (any, error) {
		return c.load(ctx), nil
	})
	version, _ := res.(string)
	return version
}

func (c *latestVersionCache) load(ctx context.Context) string {
	prev := c.cached.Load()
	if prev != nil && time.Now().Before(prev.expires) {
		return prev.version
	}

	// Detach from the caller's cancellation since singleflight shares this load across requests
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), latestVersionLoadTimeout)
	defer cancel()

	version, err := c.fetch(loadCtx)
	if err != nil {
		// Preserve any previous cached value until the next TTL expiry so a failing actor isn't queried on every request
		logging.LogFromContext(ctx).WarnContext(ctx, "Failed to load the latest version of Revaulter", slog.Any("error", err))
		version = ""
		if prev != nil {
			version = prev.version
		}
	}

	c.cached.Store(&latestVersionEntry{
		version: version,
		expires: time.Now().Add(c.ttl),
	})
	return version
}
