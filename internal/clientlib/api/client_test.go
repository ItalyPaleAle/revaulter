package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
)

func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	client, err := NewClient(srv.URL+"/", NewHTTPTransport(srv.Client()))
	require.NoError(t, err)
	client.SetSessionToken("token-1")
	return client
}

func TestNewClient(t *testing.T) {
	tests := map[string]struct {
		server string
		valid  bool
	}{
		"https":                {"https://revaulter.example.com", true},
		"https with path":      {"https://example.com/revaulter/", true},
		"http on loopback":     {"http://127.0.0.1:8080", true},
		"http on localhost":    {"http://localhost:8080", true},
		"http elsewhere":       {"http://revaulter.example.com", false},
		"with query":           {"https://revaulter.example.com/?a=b", false},
		"with credentials":     {"https://user:pass@revaulter.example.com", false},
		"not a URL":            {"revaulter.example.com", false},
		"unsupported protocol": {"ftp://revaulter.example.com", false},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			client, err := NewClient(tt.server, nil)
			if !tt.valid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.False(t, strings.HasSuffix(client.Server(), "/"))
		})
	}
}

func TestClientCalls(t *testing.T) {
	t.Run("sends bearer token and JSON", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/v2/auth/update-display-name", r.URL.Path)
			assert.Equal(t, "Bearer token-1", r.Header.Get("Authorization"))
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))

			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.JSONEq(t, `{"displayName":"Alice"}`, string(body))

			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"ok":true,"displayName":"Alice"}`))
		})

		name, err := client.UpdateDisplayName(t.Context(), "Alice")
		require.NoError(t, err)
		assert.Equal(t, "Alice", name)
	})

	t.Run("omits token on anonymous calls", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Empty(t, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"challengeId":"c","challenge":"x","expiresAt":1}`))
		})

		res, err := client.DeviceLoginBegin(t.Context(), "user-1", "cred-1")
		require.NoError(t, err)
		assert.Equal(t, "c", res.ChallengeID)
	})

	t.Run("rejects non-JSON response", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html></html>`))
		})

		_, err := client.Session(t.Context())
		require.ErrorContains(t, err, "not JSON")
	})
}

// TestClientRejectsUnsafeIDs checks that IDs the server sends are validated when they're received, since other calls put them in the URL path as-is
func TestClientRejectsUnsafeIDs(t *testing.T) {
	respond := func(contentType string, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			_, _ = w.Write([]byte(body))
		}
	}

	t.Run("request state in the list", func(t *testing.T) {
		client := newTestClient(t, respond("application/json", `[{"state":"../pubkey","status":"pending"}]`))
		_, err := client.ListRequests(t.Context())
		require.ErrorIs(t, err, errInvalidRequestState)
	})

	t.Run("request state in the stream", func(t *testing.T) {
		client := newTestClient(t, respond("application/x-ndjson", `{"state":"a/b","status":"pending"}`+"\n"))
		err := client.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
			t.Fatal("onRequest must not be called")
			return nil
		})
		require.ErrorIs(t, err, errInvalidRequestState)
	})

	t.Run("signing key ID in the list", func(t *testing.T) {
		client := newTestClient(t, respond("application/json", `[{"id":"key?x=1"}]`))
		_, err := client.ListSigningKeys(t.Context())
		require.ErrorIs(t, err, errInvalidSigningKeyID)
	})

	t.Run("signing key ID after creating a key", func(t *testing.T) {
		client := newTestClient(t, respond("application/json", `{"id":".."}`))
		_, err := client.CreateSigningKey(t.Context(), &CreateSigningKeyRequest{})
		require.ErrorIs(t, err, errInvalidSigningKeyID)
	})

	t.Run("pairing session ID", func(t *testing.T) {
		client := newTestClient(t, respond("application/json", `{"sessionId":"a#b","expiresAt":1}`))
		_, err := client.PairingCreate(t.Context(), "https://revaulter.example")
		require.ErrorContains(t, err, "invalid pairing session ID")
	})
}

func TestClientErrors(t *testing.T) {
	tests := map[string]struct {
		status      int
		contentType string
		header      map[string]string
		body        string
		message     string
		retryAfter  time.Duration
	}{
		"JSON error": {
			status:      http.StatusConflict,
			contentType: "application/json",
			body:        `{"error":"An account must keep at least one passkey"}`,
			message:     "An account must keep at least one passkey",
		},
		"text error": {
			status:      http.StatusBadGateway,
			contentType: "text/plain",
			body:        "upstream unavailable\n",
			message:     "upstream unavailable",
		},
		"HTML error page": {
			status:      http.StatusBadGateway,
			contentType: "text/html",
			body:        "<html>Bad gateway</html>",
			message:     "Bad Gateway",
		},
		"rate limited": {
			status:     http.StatusTooManyRequests,
			header:     map[string]string{"Retry-After": "42"},
			message:    "Too many requests, please retry shortly",
			retryAfter: 42 * time.Second,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				for k, v := range tt.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})

			_, err := client.Session(t.Context())
			apiErr, ok := errors.AsType[*Error](err)
			require.True(t, ok, "unexpected error: %v", err)
			assert.Equal(t, tt.status, apiErr.StatusCode)
			assert.Equal(t, tt.message, apiErr.Message)
			assert.Equal(t, tt.retryAfter, apiErr.RetryAfter)
			assert.Equal(t, tt.status, StatusCode(err))
		})
	}

	assert.Zero(t, StatusCode(errors.New("not an API error")))
	assert.False(t, IsUnauthorized(nil))
}

func TestWatchRequests(t *testing.T) {
	t.Run("skips keepalives and decodes updates", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "application/x-ndjson", r.Header.Get("Accept"))
			w.Header().Set("Content-Type", "application/x-ndjson")

			items := []any{
				map[string]any{},
				map[string]any{"state": "s1", "status": "pending", "operation": "encrypt", "userId": "user-1", "keyLabel": "k", "algorithm": "A256GCM", "date": 1, "expiry": 2},
				map[string]any{"state": "s1", "status": RequestStatusRemoved, "userId": "user-1"},
			}
			enc := json.NewEncoder(w)
			for _, item := range items {
				_ = enc.Encode(item)
			}
		})

		var got []cryptocore.RequestSummary
		err := client.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
			got = append(got, *item)
			return nil
		})
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, "pending", got[0].Status)
		assert.Equal(t, "A256GCM", got[0].Algorithm)
		assert.Equal(t, RequestStatusRemoved, got[1].Status)
	})

	t.Run("fails on error response", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"User session is invalid or expired"}`))
		})

		err := client.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
			t.Fatal("no update expected")
			return nil
		})
		assert.True(t, IsUnauthorized(err))
	})

	t.Run("stops on handler error", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(`{"state":"s1","status":"pending"}` + "\n"))
		})

		errStop := errors.New("stop")
		err := client.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
			return errStop
		})
		require.ErrorIs(t, err, errStop)
	})

	t.Run("ends cleanly on idle timeout", func(t *testing.T) {
		prev := streamIdleTimeout
		streamIdleTimeout = 100 * time.Millisecond
		t.Cleanup(func() {
			streamIdleTimeout = prev
		})

		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte("{}\n"))
			flusher, ok := w.(http.Flusher)
			if ok {
				flusher.Flush()
			}
			<-r.Context().Done()
		})

		err := client.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
			return nil
		})
		require.NoError(t, err)
	})

	t.Run("returns error on context cancellation", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte("{}\n"))
			flusher, ok := w.(http.Flusher)
			if ok {
				flusher.Flush()
			}
			<-r.Context().Done()
		})

		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		err := client.WatchRequests(ctx, func(item *cryptocore.RequestSummary) error {
			return nil
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})
}

func TestHTTPTransportLimits(t *testing.T) {
	t.Run("response exceeds size limit", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat(" ", MaxResponseSize+1)))
		})

		_, err := client.Session(t.Context())
		require.ErrorContains(t, err, "too large")
	})

	t.Run("stream line exceeds size limit", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(strings.Repeat("a", MaxStreamLineSize+1)))
		})

		err := client.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
			return nil
		})
		require.ErrorContains(t, err, "failed to read stream")
	})
}
