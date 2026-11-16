package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/config"
)

func TestGetRequestIDUsesTrustedHeaderWhenValid(t *testing.T) {
	t.Cleanup(config.SetTestConfig(map[string]any{
		"trustedRequestIdHeader": "X-Request-ID",
	}))

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-Request-ID", "trace-123:edge_1")

	id, err := (&Server{}).getRequestID(c)
	require.NoError(t, err)
	require.Equal(t, "trace-123:edge_1", id)
}

func TestGetRequestIDRejectsInvalidTrustedHeader(t *testing.T) {
	t.Cleanup(config.SetTestConfig(map[string]any{
		"trustedRequestIdHeader": "X-Request-ID",
	}))

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-Request-ID", "trace bad")

	id, err := (&Server{}).getRequestID(c)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	require.NotEqual(t, "trace bad", id)
}

func TestValidTrustedRequestID(t *testing.T) {
	require.True(t, validateTrustedRequestID("abc-DEF_123.trace:edge"))
	require.False(t, validateTrustedRequestID(""))
	require.False(t, validateTrustedRequestID("bad value"))
	require.False(t, validateTrustedRequestID("bad/value"))
	require.False(t, validateTrustedRequestID("bad\nvalue"))
}

func TestMiddlewareSecurityHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := &Server{}
	router := gin.New()
	router.Use(srv.MiddlewareSecurityHeaders)
	router.GET("/api", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	router.NoRoute(func(c *gin.Context) {
		c.Status(http.StatusNotFound)
	})

	for _, path := range []string{"/api", "/missing"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))

		require.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"), path)
		require.Equal(t, "same-origin", w.Header().Get("Referrer-Policy"), path)
		require.Equal(t, "same-origin", w.Header().Get("Cross-Origin-Opener-Policy"), path)
		require.Equal(t, "same-origin", w.Header().Get("Cross-Origin-Resource-Policy"), path)
		require.Empty(t, w.Header().Get("Strict-Transport-Security"), path)
	}
}
