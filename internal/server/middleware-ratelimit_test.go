package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
)

func TestMiddlewareRateLimit_AllowsRequestsUpToConfiguredLimit(t *testing.T) {
	router, handlerCalls := newRateLimitTestRouter(t, 2, nil)

	first := performRateLimitRequest(t, router, "198.51.100.10:1001", "")
	second := performRateLimitRequest(t, router, "198.51.100.10:1001", "")

	require.Equal(t, http.StatusOK, first.Code)
	require.Equal(t, http.StatusOK, second.Code)
	require.Equal(t, int32(2), handlerCalls.Load())
}

func TestMiddlewareRateLimit_BlocksRequestsAboveConfiguredLimitForSameIP(t *testing.T) {
	router, handlerCalls := newRateLimitTestRouter(t, 1, nil)

	first := performRateLimitRequest(t, router, "198.51.100.20:1001", "")
	second := performRateLimitRequest(t, router, "198.51.100.20:2002", "")

	require.Equal(t, http.StatusOK, first.Code)
	require.Equal(t, http.StatusTooManyRequests, second.Code)
	require.Equal(t, int32(1), handlerCalls.Load())
}

func TestMiddlewareRateLimit_TracksLimitsPerClientIP(t *testing.T) {
	router, handlerCalls := newRateLimitTestRouter(t, 1, nil)

	clientAFirst := performRateLimitRequest(t, router, "198.51.100.30:1001", "")
	clientBFirst := performRateLimitRequest(t, router, "198.51.100.31:1001", "")
	clientASecond := performRateLimitRequest(t, router, "198.51.100.30:2002", "")

	require.Equal(t, http.StatusOK, clientAFirst.Code)
	require.Equal(t, http.StatusOK, clientBFirst.Code)
	require.Equal(t, http.StatusTooManyRequests, clientASecond.Code)
	require.Equal(t, int32(2), handlerCalls.Load())
}

func TestMiddlewareRateLimit_UsesForwardedClientIPFromTrustedProxy(t *testing.T) {
	router, handlerCalls := newRateLimitTestRouter(t, 1, []string{"10.0.0.0/8"})

	first := performRateLimitRequest(t, router, "10.1.2.3:1001", "203.0.113.9")
	second := performRateLimitRequest(t, router, "10.1.2.3:2002", "203.0.113.9")
	third := performRateLimitRequest(t, router, "10.1.2.3:3003", "203.0.113.10")

	require.Equal(t, http.StatusOK, first.Code)
	require.Equal(t, http.StatusTooManyRequests, second.Code)
	require.Equal(t, http.StatusOK, third.Code)
	require.Equal(t, int32(2), handlerCalls.Load())
}

func TestMiddlewareRateLimit_SetsRetryAfter(t *testing.T) {
	router, _ := newRateLimitTestRouter(t, 1, nil)

	first := performRateLimitRequest(t, router, "198.51.100.40:1001", "")
	second := performRateLimitRequest(t, router, "198.51.100.40:1001", "")

	require.Equal(t, http.StatusOK, first.Code)
	require.Empty(t, first.Header().Get("Retry-After"))

	require.Equal(t, http.StatusTooManyRequests, second.Code)
	retryAfter, err := strconv.Atoi(second.Header().Get("Retry-After"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, retryAfter, 1)
	require.LessOrEqual(t, retryAfter, 60)
	require.Contains(t, second.Header().Get("Content-Type"), "application/json")
	require.Contains(t, second.Body.String(), "Too many requests")
}

func TestMiddlewareRateLimit_FailsOpen(t *testing.T) {
	// The Francis host is never started, so the limit can't be checked
	host := newRateLimitTestHost(t)
	rl, err := host.NewRateLimiter("test-limiter", actors.WithRate(1, time.Minute))
	require.NoError(t, err)

	handlerCalls := &atomic.Int32{}
	router := gin.New()
	router.Use(MiddlewareRateLimit(rl))
	router.GET("/limited", func(c *gin.Context) {
		handlerCalls.Add(1)
		c.String(http.StatusOK, "ok")
	})

	for range 3 {
		res := performRateLimitRequest(t, router, "198.51.100.50:1001", "")
		require.Equal(t, http.StatusOK, res.Code)
	}
	require.Equal(t, int32(3), handlerCalls.Load())
}

func TestMiddlewareRateLimit_FailsClosed(t *testing.T) {
	// The Francis host is never started, so the limit can't be checked
	host := newRateLimitTestHost(t)
	rl, err := host.NewRateLimiter("test-limiter", actors.WithRate(10, time.Minute), actors.WithFailClosed())
	require.NoError(t, err)

	handlerCalls := &atomic.Int32{}
	router := gin.New()
	router.Use(MiddlewareRateLimit(rl))
	router.GET("/limited", func(c *gin.Context) {
		handlerCalls.Add(1)
		c.String(http.StatusOK, "ok")
	})

	res := performRateLimitRequest(t, router, "198.51.100.51:1001", "")
	require.Equal(t, http.StatusTooManyRequests, res.Code)
	require.NotEmpty(t, res.Header().Get("Retry-After"))
	require.Zero(t, handlerCalls.Load())
}

func TestMiddlewareRateLimit_CountsIPv6ClientsByPrefix(t *testing.T) {
	router, handlerCalls := newRateLimitTestRouter(t, 1, nil)

	// Two addresses in the same /64 share a budget, and another /64 has its own
	first := performRateLimitRequest(t, router, "[2001:db8:1:2::1]:1001", "")
	samePrefix := performRateLimitRequest(t, router, "[2001:db8:1:2:ffff::9]:1001", "")
	otherPrefix := performRateLimitRequest(t, router, "[2001:db8:1:3::1]:1001", "")

	require.Equal(t, http.StatusOK, first.Code)
	require.Equal(t, http.StatusTooManyRequests, samePrefix.Code)
	require.Equal(t, http.StatusOK, otherPrefix.Code)
	require.Equal(t, int32(2), handlerCalls.Load())
}

func TestRateLimitClientKey(t *testing.T) {
	tests := map[string]string{
		"198.51.100.10":           "ip:198.51.100.10",
		"::ffff:198.51.100.10":    "ip:198.51.100.10",
		"2001:db8:1:2::1":         "ip6-64:2001:db8:1:2::",
		"2001:db8:1:2:abcd:ef::9": "ip6-64:2001:db8:1:2::",
		"fe80::1%eth0":            "ip6-64:fe80::",
		"not-an-ip":               "ip:not-an-ip",
	}
	for in, want := range tests {
		require.Equal(t, want, rateLimitClientKey(in), in)
	}
}

func TestMiddlewareUserRateLimit_CountsBySignedInUser(t *testing.T) {
	host := newRateLimitTestHost(t)
	rl, err := host.NewRateLimiter("test-user-limiter", actors.WithRate(1, time.Minute))
	require.NoError(t, err)
	actors.RunTestHost(t, host)

	router := gin.New()
	router.Use(func(c *gin.Context) {
		// Stands in for the session middleware
		userID := c.GetHeader("X-Test-User")
		if userID != "" {
			c.Set(contextKeyUserID, userID)
		}
	})
	router.Use(MiddlewareUserRateLimit(rl))
	router.GET("/limited", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	do := func(userID string) int {
		req := httptest.NewRequest(http.MethodGet, "/limited", nil)
		req.RemoteAddr = "198.51.100.80:1001"
		if userID != "" {
			req.Header.Set("X-Test-User", userID)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}

	// Users behind the same address have separate budgets
	require.Equal(t, http.StatusOK, do("user-alice"))
	require.Equal(t, http.StatusOK, do("user-bob"))
	require.Equal(t, http.StatusTooManyRequests, do("user-alice"))
}

// newRateLimitTestHost returns a Francis host for the rate limit tests, which is not started yet
func newRateLimitTestHost(t *testing.T) *actors.Host {
	t.Helper()

	t.Cleanup(config.SetTestConfig(map[string]any{
		"francisPeerAddress": actors.TestPeerAddress(t),
		"francisDatabaseDSN": ":memory:",
	}))

	host, err := actors.NewHost(actors.NewHostOptions{
		Log: slog.New(slog.DiscardHandler),
		DB:  db.NewTestDatabaseForServerTests(t),
	})
	require.NoError(t, err)

	return host
}

func newRateLimitTestRouter(t *testing.T, rpm int, trustedProxies []string) (*gin.Engine, *atomic.Int32) {
	t.Helper()

	// Rate limiters run on a Francis host, which must be started after they're registered
	host := newRateLimitTestHost(t)
	rl, err := host.NewRateLimiter("test-limiter", actors.WithRate(rpm, time.Minute))
	require.NoError(t, err)
	actors.RunTestHost(t, host)

	handlerCalls := &atomic.Int32{}
	router := gin.New()

	err = router.SetTrustedProxies(trustedProxies)
	require.NoError(t, err)

	router.Use(MiddlewareRateLimit(rl))
	router.GET("/limited", func(c *gin.Context) {
		handlerCalls.Add(1)
		c.String(http.StatusOK, "ok")
	})

	return router, handlerCalls
}

func performRateLimitRequest(t *testing.T, router http.Handler, remoteAddr string, forwardedFor string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/limited", nil)
	req.RemoteAddr = remoteAddr

	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)

	return recorder
}
