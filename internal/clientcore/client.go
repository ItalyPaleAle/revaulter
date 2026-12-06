// Package clientcore contains the low-level implementation of a client for the Revaulter v2 protocol
package clientcore

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/italypaleale/revaulter/internal/buildinfo"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// DefaultUserAgent is the User-Agent header sent by clients that do not configure one
var DefaultUserAgent = "Revaulter/" + buildinfo.AppVersion

// ErrUserIDRequired is returned when the client isn't configured with a user ID, and it can't take the user ID from the trust store
var ErrUserIDRequired = errors.New("the user ID is required")

// ConfirmAnchorFunc is invoked on first contact with a server, before its anchor is pinned in the trust store
// Implementations return true to accept the fingerprint, or an error to abort
// A nil ConfirmAnchorFunc makes the client fail closed on first contact, which is what non-interactive callers want
type ConfirmAnchorFunc func(server string, userID string, fingerprint string) (bool, error)

// Config is the configuration for a Client
type Config struct {
	// Address of the Revaulter server, including the scheme
	Server string
	// Static request key used to authenticate with the server, sent with the RequestKey authentication scheme
	// Exactly one of RequestKey, OIDCToken, and OIDCTokenProvider must be set
	RequestKey string
	// JWT signed by one of the user's trusted OIDC issuers, sent with the Bearer authentication scheme
	// Exactly one of RequestKey, OIDCToken, and OIDCTokenProvider must be set, and OIDCToken requires UserID
	OIDCToken string
	// Function that returns a JWT signed by one of the user's trusted OIDC issuers, sent with the Bearer authentication scheme
	// It's invoked every time a request needs the credential, so it can return a fresh token when the previous one expires
	// Exactly one of RequestKey, OIDCToken, and OIDCTokenProvider must be set, and OIDCTokenProvider requires UserID
	OIDCTokenProvider func(ctx context.Context) string
	// ID of the user the requests are for
	// When set, the server checks that it matches the user the credential belongs to
	// It's required with OIDC tokens
	// With RequestKey and the trust store, it's required when the trust store has no anchor pinned for the server, or anchors for several users
	// Otherwise, the client expects the user whose anchor is pinned
	// It's optional with AnchorFingerprint and NoTrustStore
	UserID string

	// Optional pre-configured HTTP client
	// When nil, a client is created using the Insecure and NoH2C options
	HTTPClient *http.Client
	// Skip TLS certificate validation
	// Ignored when HTTPClient is set
	Insecure bool
	// Do not attempt connecting with HTTP/2 Cleartext when not using TLS
	// Ignored when HTTPClient is set
	NoH2C bool
	// Value of the User-Agent header, defaulting to DefaultUserAgent
	UserAgent string

	// Optional logger
	Logger *slog.Logger

	// Expected fingerprint of the user's anchor
	// When set, the server's anchor is checked against it on every connection and the trust store isn't used at all
	// It's mutually exclusive with TrustStorePath, NoTrustStore, and ConfirmAnchor
	AnchorFingerprint string
	// Path to the anchor trust store, defaulting to DefaultTrustStorePath
	TrustStorePath string
	// Disable anchor pinning and all signature verification that depends on it
	NoTrustStore bool
	// Callback invoked to accept an anchor on first contact
	ConfirmAnchor ConfirmAnchorFunc
}

// Client is a low-level client for the Revaulter v2 protocol
type Client struct {
	server        string
	authorization func(ctx context.Context) (string, error)
	userID        string
	// When userID is empty, the ID of the only user whose anchor is pinned for the server
	pinnedUserID string
	httpClient   *http.Client
	log          *slog.Logger

	anchorFingerprint string
	trustStorePath    string
	noTrustStore      bool
	confirmAnchor     ConfirmAnchorFunc
}

// NewClient creates a new Client
func NewClient(cfg Config) (*Client, error) {
	server := strings.TrimSuffix(cfg.Server, "/")
	if server == "" {
		return nil, errors.New("property Server is required")
	}

	authorization, err := credentialAuthorization(cfg)
	if err != nil {
		return nil, err
	}

	anchorFingerprint, err := expectedAnchorFingerprint(cfg)
	if err != nil {
		return nil, err
	}

	pinnedUserID, err := userIDFromTrustStore(cfg, server, anchorFingerprint)
	if err != nil {
		return nil, err
	}

	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient, err = NewHTTPClient(log, server, cfg.Insecure, cfg.NoH2C, cfg.UserAgent)
		if err != nil {
			return nil, err
		}
	} else {
		// Callers can bring their own HTTP client, but the User-Agent is always ours
		httpClient = withUserAgent(httpClient, cfg.UserAgent)
	}

	return &Client{
		server:            server,
		authorization:     authorization,
		userID:            cfg.UserID,
		pinnedUserID:      pinnedUserID,
		httpClient:        httpClient,
		log:               log,
		anchorFingerprint: anchorFingerprint,
		trustStorePath:    cfg.TrustStorePath,
		noTrustStore:      cfg.NoTrustStore,
		confirmAnchor:     cfg.ConfirmAnchor,
	}, nil
}

// expectedAnchorFingerprint validates the AnchorFingerprint property and returns it in its canonical form
// It returns an empty string when the property isn't set
func expectedAnchorFingerprint(cfg Config) (string, error) {
	if cfg.AnchorFingerprint == "" {
		return "", nil
	}

	// The fingerprint replaces the trust store, so the options that configure it don't apply
	switch {
	case cfg.NoTrustStore:
		return "", errors.New("properties AnchorFingerprint and NoTrustStore are mutually exclusive")
	case cfg.TrustStorePath != "":
		return "", errors.New("properties AnchorFingerprint and TrustStorePath are mutually exclusive")
	case cfg.ConfirmAnchor != nil:
		return "", errors.New("properties AnchorFingerprint and ConfirmAnchor are mutually exclusive")
	}

	fp, err := NormalizeAnchorFingerprint(cfg.AnchorFingerprint)
	if err != nil {
		return "", fmt.Errorf("invalid property AnchorFingerprint: %w", err)
	}

	return fp, nil
}

// userIDFromTrustStore returns the ID of the user to expect when the client isn't configured with one, which is the only user whose anchor is pinned for the server
// The user ID must never come from the server: a malicious server could answer for a user with no pin yet, turning an anchor mismatch into a first contact, or for another user whose pin matches its keys
// It returns an empty string when the client is configured with a user ID, or doesn't use the trust store
func userIDFromTrustStore(cfg Config, server string, anchorFingerprint string) (string, error) {
	// With an anchor fingerprint, the anchor is fixed and the server can't answer for another user
	if cfg.UserID != "" || cfg.NoTrustStore || anchorFingerprint != "" {
		return "", nil
	}

	path, err := ResolveTrustStorePath(cfg.TrustStorePath)
	if err != nil {
		return "", err
	}

	ts, err := LoadTrustStore(path)
	if err != nil {
		return "", err
	}

	pinned := ts.PinnedUserIDs(server)
	switch len(pinned) {
	case 0:
		return "", fmt.Errorf("%w because no anchor is pinned for %s yet - use the ID shown in the web UI under Settings → User", ErrUserIDRequired, server)
	case 1:
		return pinned[0], nil
	default:
		return "", fmt.Errorf("%w because anchors for several users are pinned for %s - use the ID shown in the web UI under Settings → User", ErrUserIDRequired, server)
	}
}

// Server returns the address of the server the client is configured to use
func (c *Client) Server() string {
	return c.server
}

// Logger returns the logger used by the client
func (c *Client) Logger() *slog.Logger {
	return c.log
}

// userAgentTransport sets the User-Agent header on every outgoing request
type userAgentTransport struct {
	base      http.RoundTripper
	userAgent string
}

func (t *userAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone the request because RoundTripper must not modify the input
	r := req.Clone(req.Context())
	r.Header.Set("User-Agent", t.userAgent)
	return t.base.RoundTrip(r)
}

// withUserAgent returns a copy of the HTTP client whose transport sets the User-Agent header on every request
func withUserAgent(client *http.Client, userAgent string) *http.Client {
	if userAgent == "" {
		userAgent = DefaultUserAgent
	}

	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}

	res := *client
	res.Transport = &userAgentTransport{
		base:      base,
		userAgent: userAgent,
	}

	return &res
}

// NewHTTPClient returns an HTTP client configured for talking to a Revaulter server
func NewHTTPClient(log *slog.Logger, server string, insecure bool, noH2C bool, userAgent string) (*http.Client, error) {
	serverURL, err := url.Parse(server)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL: %w", err)
	}

	if userAgent == "" {
		userAgent = DefaultUserAgent
	}

	// TLS connections use HTTP/2 only
	// Plain HTTP connections use h2c with prior knowledge, or HTTP/1.1 when h2c is disabled
	protocols := &http.Protocols{}
	switch {
	case serverURL.Scheme == "http" && !noH2C:
		protocols.SetUnencryptedHTTP2(true)
	case serverURL.Scheme == "http":
		protocols.SetHTTP1(true)
	default:
		protocols.SetHTTP2(true)
	}

	transport := &http.Transport{
		IdleConnTimeout: 90 * time.Second,
		HTTP2: &http.HTTP2Config{
			WriteByteTimeout: 30 * time.Second,
		},
		Protocols: protocols,
	}
	if serverURL.Scheme == "http" && log != nil {
		log.Warn("Server URL uses the 'http://' scheme: traffic is unencrypted and integrity checks can be bypassed by a network attacker")
	}
	if insecure {
		if log != nil {
			log.Warn("TLS certificate validation is disabled")
		}
		transport.TLSClientConfig = &tls.Config{
			// #nosec G402 -- option explicitly set by users
			InsecureSkipVerify: true,
		}
	}

	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &userAgentTransport{
			base:      transport,
			userAgent: userAgent,
		},
	}, nil
}

// credentialAuthorization validates the credential in cfg, and returns a function that returns the value of the Authorization header that carries it
func credentialAuthorization(cfg Config) (func(ctx context.Context) (string, error), error) {
	// Exactly one credential must be set
	var set int
	if cfg.RequestKey != "" {
		set++
	}
	if cfg.OIDCToken != "" {
		set++
	}
	if cfg.OIDCTokenProvider != nil {
		set++
	}
	switch {
	case set == 0:
		return nil, errors.New("one of the properties RequestKey, OIDCToken, or OIDCTokenProvider is required")
	case set > 1:
		return nil, errors.New("properties RequestKey, OIDCToken, and OIDCTokenProvider are mutually exclusive")
	case cfg.RequestKey == "" && cfg.UserID == "":
		return nil, errors.New("property UserID is required with OIDC tokens")
	}

	switch {
	case cfg.RequestKey != "":
		if protocolv2.LooksLikeJWT(cfg.RequestKey) {
			return nil, errors.New("property RequestKey contains a JWT: pass OIDC tokens in the OIDCToken property")
		}
		authorization := protocolv2.AuthSchemeRequestKey + " " + cfg.RequestKey
		return func(context.Context) (string, error) {
			return authorization, nil
		}, nil

	case cfg.OIDCToken != "":
		if !protocolv2.LooksLikeJWT(cfg.OIDCToken) {
			return nil, errors.New("property OIDCToken does not contain a JWT")
		}
		authorization := protocolv2.AuthSchemeBearer + " " + cfg.OIDCToken
		return func(context.Context) (string, error) {
			return authorization, nil
		}, nil

	default:
		provider := cfg.OIDCTokenProvider
		return func(ctx context.Context) (string, error) {
			token := provider(ctx)
			if token == "" {
				return "", errors.New("the OIDC token provider returned an empty token")
			}
			if !protocolv2.LooksLikeJWT(token) {
				return "", errors.New("the OIDC token provider returned a value that is not a JWT")
			}
			return protocolv2.AuthSchemeBearer + " " + token, nil
		}, nil
	}
}

// newRequestWithAuthorization builds an HTTP request for the v2 request endpoints
// The authorization is sent in the Authorization header, and the user ID, when configured, in the X-Revaulter-User header
func (c *Client) newRequestWithAuthorization(ctx context.Context, method, authorization, pathSuffix string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.server+"/v2/request/"+pathSuffix, body)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", authorization)
	if c.userID != "" {
		req.Header.Set(protocolv2.UserIDHeader, c.userID)
	}

	return req, nil
}

// newRequest builds an HTTP request for the v2 request endpoints, authenticated with the client's credential
func (c *Client) newRequest(ctx context.Context, method, pathSuffix string, body io.Reader) (*http.Request, error) {
	authorization, err := c.authorization(ctx)
	if err != nil {
		return nil, err
	}

	return c.newRequestWithAuthorization(ctx, method, authorization, pathSuffix, body)
}

// maxResponseBodySize caps server responses (must fit a base64-encoded MaxEnvelopeCiphertextSize envelope)
const maxResponseBodySize = 1 << 20 // 1 MiB

// doJSONRequest performs an HTTP request and decodes the JSON response into out
func doJSONRequest(client *http.Client, req *http.Request, out any) error {
	// #nosec G704 -- redirects are disabled on the client and req targets are built from the validated server URL selected by the caller
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBodySize+1))
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}
	if len(body) > maxResponseBodySize {
		return fmt.Errorf("response is larger than %d KB", maxResponseBodySize>>10)
	}

	if res.StatusCode >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)

		return &HTTPStatusError{
			StatusCode: res.StatusCode,
			Message:    e.Error,
			Body:       body,
		}
	}

	return json.Unmarshal(body, out)
}

// HTTPStatusError is returned when the server responds with an error status code
type HTTPStatusError struct {
	// StatusCode is the HTTP status code of the response
	StatusCode int
	// Message is the error message in the response body, if any
	Message string
	// Body is the raw response body, for endpoints that send more than an error message
	Body []byte
}

// Error implements the error interface
func (e *HTTPStatusError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s (status %d)", e.Message, e.StatusCode)
	}

	return fmt.Sprintf("response status code: %d", e.StatusCode)
}

// doJSON performs an HTTP request with the client's HTTP client and decodes the JSON response into out
func (c *Client) doJSON(req *http.Request, out any) error {
	return doJSONRequest(c.httpClient, req, out)
}
