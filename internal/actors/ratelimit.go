package actors

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/italypaleale/francis/builtin/ratelimit"
)

const (
	// rateLimitTimeout bounds how long a rate limit check can take
	rateLimitTimeout = 2 * time.Second

	// failClosedRetryAfter is the retry delay returned when a fail-closed check errors
	failClosedRetryAfter = 2 * time.Second
)

// RateLimiter throttles calls by key, such as a client IP or a user ID
// It's backed by a Francis rate limiter, so all replicas share the same budget for each key
type RateLimiter struct {
	name       string
	host       *Host
	svc        *ratelimit.RateLimitService
	log        *slog.Logger
	failClosed bool
}

type rateLimiterOptions struct {
	rate       int
	per        time.Duration
	failClosed bool
}

type RateLimiterOption func(o *rateLimiterOptions)

// WithRate sets the per-key rate and burst to rate calls per period
func WithRate(rate int, per time.Duration) RateLimiterOption {
	return func(o *rateLimiterOptions) {
		o.rate = rate
		o.per = per
	}
}

// WithFailClosed refuses calls when the rate limit check fails instead of failing open
func WithFailClosed() RateLimiterOption {
	return func(o *rateLimiterOptions) {
		o.failClosed = true
	}
}

// NewRateLimiter registers a rate limiter (WithRate is required)
// It must be called before Run
func (h *Host) NewRateLimiter(name string, opts ...RateLimiterOption) (*RateLimiter, error) {
	var o rateLimiterOptions
	for _, opt := range opts {
		opt(&o)
	}

	if o.rate <= 0 || o.per <= 0 {
		return nil, fmt.Errorf("rate limiter '%s' needs a positive rate and period, set with WithRate", name)
	}

	rl, err := ratelimit.New(name,
		ratelimit.WithRate(o.rate),
		ratelimit.WithPer(o.per),
		ratelimit.WithBurst(o.rate),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create rate limiter '%s': %w", name, err)
	}

	err = h.host.RegisterBuiltInActor(rl)
	if err != nil {
		return nil, fmt.Errorf("failed to register rate limiter '%s': %w", name, err)
	}

	return &RateLimiter{
		name:       name,
		host:       h,
		svc:        rl.Service(h.host.Service()),
		log:        h.log.With(slog.String("rateLimiter", name)),
		failClosed: o.failClosed,
	}, nil
}

// Allow reports whether a call for the key is admitted, and if not, how long the caller should wait before retrying
// Check errors fail open unless the limiter was configured with WithFailClosed
func (r *RateLimiter) Allow(ctx context.Context, key string) (allowed bool, retryAfter time.Duration) {
	err := r.host.checkRunning()
	if err != nil {
		return r.checkFailed(ctx, key, err)
	}

	allowCtx, cancel := context.WithTimeout(ctx, rateLimitTimeout)
	defer cancel()

	allowed, retryAfter, err = r.svc.Allow(allowCtx, key)
	if err != nil {
		// When the caller's context is done, nobody is waiting for the result, so there's nothing to report
		if ctx.Err() != nil {
			if r.failClosed {
				return false, failClosedRetryAfter
			}

			return true, 0
		}

		return r.checkFailed(ctx, key, err)
	}

	return allowed, retryAfter
}

// checkFailed logs a rate limit check error and returns the fail-open or fail-closed result
func (r *RateLimiter) checkFailed(ctx context.Context, key string, err error) (allowed bool, retryAfter time.Duration) {
	msg := "Rate limit check failed, allowing the call"
	if r.failClosed {
		msg = "Rate limit check failed, refusing the call"
	}
	r.log.ErrorContext(ctx, msg,
		slog.String("key", key),
		slog.Any("error", err),
		slog.Bool("timeout", errors.Is(err, context.DeadlineExceeded)),
	)

	if r.failClosed {
		return false, failClosedRetryAfter
	}
	return true, 0
}
