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

// newUserRateLimitMiddleware registers a rate limiter on the Francis host, and returns a middleware that applies it by signed-in user
func (s *Server) newUserRateLimitMiddleware(name string, opts ...actors.RateLimiterOption) (gin.HandlerFunc, error) {
	rl, err := s.actors.NewRateLimiter(name, opts...)
	if err != nil {
		return nil, err
	}

	return MiddlewareUserRateLimit(rl), nil
}

// MiddlewareRateLimit returns a Gin middleware that enforces a per-client-IP rate limit
// IPv6 clients are counted by their /64 prefix, which a single client usually controls whole
// Requests that exceed the limit receive HTTP 429 Too Many Requests, with a Retry-After header
// If the limit can't be checked, the request is allowed, unless the limiter fails closed
func MiddlewareRateLimit(rl *actors.RateLimiter) gin.HandlerFunc {
	return func(c *gin.Context) {
		clientIP := c.ClientIP()
		if clientIP == "" {
			clientIP = c.RemoteIP()
		}

		applyRateLimit(c, rl, rateLimitClientKey(clientIP))
	}
}

// MiddlewareUserRateLimit returns a Gin middleware that enforces a rate limit per signed-in user
// It must run after the session middleware, and counts requests without a user by client IP
// Users behind the same address then don't share a budget for the calls they make once signed in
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

// rateLimitClientKey returns the key a client's requests are counted under
// IPv6 clients are counted as a whole /64
// IPv4 addresses, including IPv4-mapped IPv6 ones, are counted by address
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
