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
	// rateLimitTimeout bounds how long a rate limit check can take before the call is allowed through, or refused for limiters that fail closed
	rateLimitTimeout = 2 * time.Second

	// failClosedRetryAfter is how long callers of a limiter that fails closed are told to wait when the limit can't be checked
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

// rateLimiterOptions holds the options of a RateLimiter
type rateLimiterOptions struct {
	rate       int
	per        time.Duration
	failClosed bool
}

// RateLimiterOption configures a RateLimiter
type RateLimiterOption func(o *rateLimiterOptions)

// WithRate makes the limiter admit rate calls per period for each key
// The bucket holds rate tokens, so a fresh key can make rate calls at once, and then one more each time a token refills
// It's required
func WithRate(rate int, per time.Duration) RateLimiterOption {
	return func(o *rateLimiterOptions) {
		o.rate = rate
		o.per = per
	}
}

// WithFailClosed makes the limiter refuse calls when the limit can't be checked, instead of allowing them
// It's for limits that protect against attacks, such as guessing, rather than only against overload
func WithFailClosed() RateLimiterOption {
	return func(o *rateLimiterOptions) {
		o.failClosed = true
	}
}

// NewRateLimiter registers a rate limiter with the given options, of which WithRate is required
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
// When the limit can't be checked, the call is allowed, unless the limiter was created with WithFailClosed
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

// checkFailed handles a limit that couldn't be checked, by allowing the call or refusing it as configured
// The failure is logged as an error, since it either lets callers past the limit or refuses everyone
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
