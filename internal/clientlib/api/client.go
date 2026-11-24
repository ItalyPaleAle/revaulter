// Package api implements the HTTP client for the Revaulter approver endpoints
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const (
	defaultTimeout = 30 * time.Second
	// Includes a buffer for the server to close the connection
	longPollTimeout = protocolv2.PairingTTL + 30*time.Second

	jsonContentType   = "application/json"
	ndJSONContentType = "application/x-ndjson"
)

// Error represents a non-2xx HTTP response
type Error struct {
	StatusCode int
	// Server error message, or a status text fallback
	Message string
	// Populated from Retry-After on 429 responses
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("server returned %d (retry after %s): %s", e.StatusCode, e.RetryAfter, e.Message)
	}

	return fmt.Sprintf("server returned %d: %s", e.StatusCode, e.Message)
}

// StatusCode returns the HTTP status code if err wraps *Error
func StatusCode(err error) int {
	apiErr, ok := errors.AsType[*Error](err)
	if !ok {
		// Return 0 if the error isn't an API error
		return 0
	}

	return apiErr.StatusCode
}

// IsUnauthorized reports whether err is a 401 response
func IsUnauthorized(err error) bool {
	return StatusCode(err) == http.StatusUnauthorized
}

// Client calls the Revaulter API for a single server and is safe for concurrent use
type Client struct {
	server    string
	transport Transport

	token atomic.Pointer[string]
}

// NewClient creates a client for server (https, or http on loopback)
// If transport is nil, a default net/http transport is used
func NewClient(server string, transport Transport) (*Client, error) {
	canonical, err := protocolv2.CanonicalizePairingServer(server)
	if err != nil {
		return nil, fmt.Errorf("invalid server address: %w", err)
	}

	if transport == nil {
		transport = NewHTTPTransport(nil)
	}

	return &Client{
		server:    canonical,
		transport: transport,
	}, nil
}

func (c *Client) Server() string {
	return c.server
}

// SetSessionToken sets or clears the bearer token sent on authenticated calls
func (c *Client) SetSessionToken(token string) {
	c.token.Store(&token)
}

func (c *Client) SessionToken() string {
	v := c.token.Load()
	if v != nil {
		return *v
	}
	return ""
}

type callOptions struct {
	// Override defaultTimeout for long-poll calls
	longPoll time.Duration
	// Omit the Authorization header
	anonymous bool
	// Explicit bearer token to use instead of reading c.SessionToken()
	sessionToken string
}

func (c *Client) get(ctx context.Context, path string, out any, opts callOptions) error {
	return c.call(ctx, http.MethodGet, path, nil, out, opts)
}

func (c *Client) post(ctx context.Context, path string, body any, out any, opts callOptions) error {
	return c.call(ctx, http.MethodPost, path, body, out, opts)
}

func (c *Client) call(ctx context.Context, method string, path string, body any, out any, opts callOptions) error {
	timeout := defaultTimeout
	if opts.longPoll > 0 {
		timeout = opts.longPoll
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := c.newRequest(method, path, body, opts)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", jsonContentType)

	res, err := c.transport.Do(ctx, req)
	if err != nil {
		return err
	}

	err = responseError(res)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}

	if !isContentType(res.Header, jsonContentType) {
		return errors.New("response is not JSON")
	}
	err = json.Unmarshal(res.Body, out)
	if err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}

	return nil
}

func (c *Client) newRequest(method string, path string, body any, opts callOptions) (*Request, error) {
	req := &Request{
		Method: method,
		URL:    c.server + path,
		Header: http.Header{},
	}

	if body != nil {
		enc, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to encode request: %w", err)
		}
		req.Body = enc
		req.Header.Set("Content-Type", jsonContentType)
	}

	if !opts.anonymous {
		token := opts.sessionToken
		if token == "" {
			token = c.SessionToken()
		}
		if token != "" {
			req.Header.Set("Authorization", protocolv2.AuthSchemeBearer+" "+token)
		}
	}

	return req, nil
}

func responseError(res *Response) error {
	if res.StatusCode >= 200 && res.StatusCode <= 299 {
		return nil
	}

	e := &Error{
		StatusCode: res.StatusCode,
		Message:    errorMessage(res),
	}

	if res.StatusCode == http.StatusTooManyRequests {
		seconds, err := strconv.Atoi(res.Header.Get("Retry-After"))
		if err == nil && seconds > 0 {
			e.RetryAfter = time.Duration(seconds) * time.Second
		}
	}

	return e
}

func errorMessage(res *Response) string {
	// Try parsing as JSON first
	if isContentType(res.Header, jsonContentType) {
		var body struct {
			Error string `json:"error"`
		}
		err := json.Unmarshal(res.Body, &body)
		if err == nil && body.Error != "" {
			if len(body.Error) > 1024 {
				return body.Error[:1024]
			}
			return body.Error
		}
	}

	// Text
	text := strings.TrimSpace(string(res.Body))
	if text != "" && len(text) <= 1024 && !isContentType(res.Header, "text/html") {
		return text
	}

	if res.StatusCode == http.StatusTooManyRequests {
		return "Too many requests, please retry shortly"
	}

	return http.StatusText(res.StatusCode)
}

func isContentType(header http.Header, mediaType string) bool {
	parsed, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		return false
	}

	return strings.EqualFold(parsed, mediaType)
}
