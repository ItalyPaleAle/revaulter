package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"uuid"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/italypaleale/revaulter/internal/buildinfo"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/webclient"
)

// MiddlewareMaxBodySize is a middleware that limits the size of the request body
func (s *Server) MiddlewareMaxBodySize(maxSize int64) func(c *gin.Context) {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxSize)
	}
}

// MiddlewareRecovery recovers from panics in the next handlers, logs them with their stack trace, and responds with an internal server error
// It replaces gin.Recovery, which prints panics to stderr with the log package instead of slog, and for panics caused by a broken connection also prints the request's headers, including cookies
// Panics caused by a broken connection, and http.ErrAbortHandler, aren't logged, since they're not bugs, and gin aborts those requests without a response
func (s *Server) MiddlewareRecovery() gin.HandlerFunc {
	// Without a writer, gin doesn't print anything itself
	return gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, rec any) {
		// Middlewares such as otelgin restore the request's original context when a panic unwinds them, so the request-scoped logger is usually gone at this point
		// The request ID is in the Gin context instead, which isn't restored
		// The route is logged instead of the path, which can contain values that the logger middleware masks
		slog.ErrorContext(c.Request.Context(), "Panic while handling the request",
			slog.String("id", c.GetString("request-id")),
			slog.String("route", c.FullPath()),
			slog.Any("panic", rec),
			slog.String("stack", string(debug.Stack())),
		)

		// The response hides the error's message, like for every internal server error
		AbortWithErrorJSON(c, fmt.Errorf("panic: %v", rec))
	})
}

// MiddlewareRequestId is a middleware that generates a unique request ID for each request
func (s *Server) MiddlewareRequestId(c *gin.Context) {
	// Get the request ID
	reqId, err := s.getRequestID(c)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Set in the context and response header
	c.Set("request-id", reqId)
	c.Header("x-request-id", reqId)

	// Add the request ID to the span if tracing is enabled
	if s.tracer != nil {
		span := trace.SpanFromContext(c.Request.Context())
		span.SetAttributes(attribute.String(buildinfo.AppName+".request_id", reqId))
	}
}

func (s *Server) getRequestID(c *gin.Context) (string, error) {
	// Check if we have a trusted request ID header and it has a value
	headerName := config.Get().TrustedRequestIdHeader
	if headerName != "" {
		v := strings.TrimSpace(c.GetHeader(headerName))
		if validateTrustedRequestID(v) {
			return v, nil
		}
	}

	// If we get here, we have no request ID found in headers, so let's generate a new UUID
	return uuid.NewV4().String(), nil
}

// validateTrustedRequestID validates that the request ID header matches `[A-Za-z0-9._:-]{1,128}`
func validateTrustedRequestID(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}

	for _, ch := range v {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			continue
		}

		switch ch {
		case '.', '_', ':', '-':
			continue
		default:
			return false
		}
	}

	return true
}

// MiddlewareSecurityHeaders sets the security headers that every response gets
// - X-Content-Type-Options stops browsers from guessing a response's content type, so they never run a response as a page or a script unless its type says it is one
// - Referrer-Policy keeps URLs of the app from being sent to other sites
// - Cross-Origin-Opener-Policy isolates the app's window from pages of other origins
// - Cross-Origin-Resource-Policy stops other origins from embedding the app's responses
func (s *Server) MiddlewareSecurityHeaders(c *gin.Context) {
	h := c.Writer.Header()
	h.Set("X-Content-Type-Options", webclient.ContentTypeOptions)
	h.Set("Referrer-Policy", webclient.ReferrerPolicy)
	h.Set("Cross-Origin-Opener-Policy", webclient.CrossOriginOpenerPolicy)
	h.Set("Cross-Origin-Resource-Policy", webclient.CrossOriginResourcePolicy)
}

// MiddlewareNoCache is a middleware that disables caching on clients and CDNs
func (s *Server) MiddlewareNoCache(c *gin.Context) {
	c.Header("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate")
	c.Header("Pragma", "no-cache")
}

// MiddlewareCSRF offers CSRF protection for browser-facing endpoints
// This rejects cross-origin requests on state-changing methods (POST, PUT, DELETE, etc) by checking the Sec-Fetch-Site and Origin headers
// Requests with a Bearer-scheme Authorization header are exempt because bearer tokens cannot be auto-attached by a browser, making them immune to CSRF
func (s *Server) MiddlewareCSRF() func(c *gin.Context) {
	cop := http.NewCrossOriginProtection()
	return func(c *gin.Context) {
		// Bearer-authenticated requests are immune to CSRF by definition
		// Other schemes (Basic, Digest, ...) can be auto-attached by browsers and must not be exempted
		authHeader := c.GetHeader("Authorization")
		if len(authHeader) > 7 && strings.ToLower(authHeader[:7]) == "bearer " {
			c.Next()
			return
		}

		cop.
			Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c.Next()
			})).
			ServeHTTP(c.Writer, c.Request)

		// If CrossOriginProtection rejected the request, abort the Gin chain
		if c.Writer.Status() == http.StatusForbidden {
			c.Abort()
			return
		}
	}
}
