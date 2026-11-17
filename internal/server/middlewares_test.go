package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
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

func TestMiddlewareRecovery(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Captures what's logged with slog, and what gin prints itself, until the end of the test
	capture := func(t *testing.T) (logs *strings.Builder, ginOutput *bytes.Buffer) {
		t.Helper()
		logs = &strings.Builder{}
		prevLogger := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))

		ginOutput = &bytes.Buffer{}
		prevGinWriter := gin.DefaultErrorWriter
		gin.DefaultErrorWriter = ginOutput

		t.Cleanup(func() {
			slog.SetDefault(prevLogger)
			gin.DefaultErrorWriter = prevGinWriter
		})
		return logs, ginOutput
	}

	newRouter := func(handler gin.HandlerFunc) *gin.Engine {
		srv := &Server{}
		router := gin.New()
		router.Use(srv.MiddlewareRecovery())
		router.Use(func(c *gin.Context) {
			c.Set("request-id", "test-request-id")
		})
		router.GET("/items/:secret", handler)
		return router
	}

	t.Run("Panics are logged and the client gets an internal server error", func(t *testing.T) {
		logs, ginOutput := capture(t)
		router := newRouter(func(c *gin.Context) {
			panic("simulated panic")
		})

		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/items/hunter2", nil))

		require.Equal(t, http.StatusInternalServerError, w.Code)
		require.JSONEq(t, `{"error":"An internal error occurred"}`, w.Body.String())

		require.Contains(t, logs.String(), "level=ERROR")
		require.Contains(t, logs.String(), "Panic while handling the request")
		require.Contains(t, logs.String(), "id=test-request-id")
		require.Contains(t, logs.String(), "route=/items/:secret")
		require.Contains(t, logs.String(), "simulated panic")
		require.Contains(t, logs.String(), "stack=")
		require.NotContains(t, logs.String(), "hunter2", "the path can contain values that must not be logged")
		require.Empty(t, ginOutput.String(), "gin must not print the panic itself")
	})

	t.Run("Panics from a broken connection are not logged", func(t *testing.T) {
		logs, ginOutput := capture(t)
		router := newRouter(func(c *gin.Context) {
			panic(fmt.Errorf("write failed: %w", syscall.EPIPE))
		})

		req := httptest.NewRequest(http.MethodGet, "/items/x", nil)
		req.Header.Set("Cookie", "session=secret-cookie")
		router.ServeHTTP(httptest.NewRecorder(), req)

		require.Empty(t, logs.String())
		require.Empty(t, ginOutput.String(), "gin.Recovery would print the request's headers, including cookies")
	})
}
