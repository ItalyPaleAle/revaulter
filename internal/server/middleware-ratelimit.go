package server

import (
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/actors"
)

// newRateLimitMiddleware registers a rate limiter on the Francis host, and returns a middleware that applies it by client IP
func (s *Server) newRateLimitMiddleware(name string, opts ...actors.RateLimiterOption) (gin.HandlerFunc, error) {
	rl, err := s.actors.NewRateLimiter(name, opts...)
	if err != nil {
		return nil, err
	}

	return MiddlewareRateLimit(rl), nil
}

// newUserRateLimitMiddleware registers a Francis rate limiter keyed by signed-in user
func (s *Server) newUserRateLimitMiddleware(name string, opts ...actors.RateLimiterOption) (gin.HandlerFunc, error) {
	rl, err := s.actors.NewRateLimiter(name, opts...)
	if err != nil {
		return nil, err
	}

	return MiddlewareUserRateLimit(rl), nil
}

// MiddlewareRateLimit returns a Gin middleware that enforces a per-client-IP rate limit
// IPv6 addresses are grouped by /64 prefix
// Requests that exceed the limit receive HTTP 429 Too Many Requests, with a Retry-After header
// Check errors fail open unless rl was created with WithFailClosed
func MiddlewareRateLimit(rl *actors.RateLimiter) gin.HandlerFunc {
	return func(c *gin.Context) {
		clientIP := c.ClientIP()
		if clientIP == "" {
			clientIP = c.RemoteIP()
		}

		applyRateLimit(c, rl, rateLimitClientKey(clientIP))
	}
}

// MiddlewareUserRateLimit returns a Gin middleware that rate-limits by signed-in user, falling back to client IP
// It must run after the session middleware
func MiddlewareUserRateLimit(rl *actors.RateLimiter) gin.HandlerFunc {
	return func(c *gin.Context) {
		key := c.GetString(contextKeyUserID)
		if key == "" {
			key = rateLimitClientKey(c.ClientIP())
		} else {
			key = "user:" + key
		}

		applyRateLimit(c, rl, key)
	}
}

func applyRateLimit(c *gin.Context, rl *actors.RateLimiter, key string) {
	allowed, retryAfter := rl.Allow(c.Request.Context(), key)
	if !allowed {
		setRetryAfter(c, retryAfter)
		AbortWithErrorJSON(c, NewResponseError(http.StatusTooManyRequests, "Too many requests; please retry later"))
		return
	}

	c.Next()
}

// rateLimitClientKey keys IPv4 (including IPv4-mapped IPv6) by address and IPv6 by /64 prefix
func rateLimitClientKey(clientIP string) string {
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return "ip:" + clientIP
	}

	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return "ip:" + addr.String()
	}

	// Keys can't contain slashes, so the prefix length is left out
	prefix := netip.PrefixFrom(addr, 64).Masked()
	return "ip6-64:" + prefix.Addr().String()
}

// setRetryAfter sets the Retry-After header, in whole seconds rounded up
func setRetryAfter(c *gin.Context, retryAfter time.Duration) {
	seconds := max(int(math.Ceil(retryAfter.Seconds())), 1)
	c.Header("Retry-After", strconv.Itoa(seconds))
}
