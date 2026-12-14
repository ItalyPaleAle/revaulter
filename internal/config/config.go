package config

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/italypaleale/go-kit/auditlogs/siem"
	"github.com/italypaleale/go-kit/webhook"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// Config is the struct containing configuration
type Config struct {
	// Endpoint of the webhook, where notifications are sent to.
	// Leave unset to disable webhook notifications.
	WebhookUrl string `env:"WEBHOOKURL" yaml:"webhookUrl"`

	// The format for the webhook.
	// Currently, these values are supported:
	//
	// - `plain`: sends a webhook with content type `text/plain`, where the request's body is the entire message
	// - `slack`: for usage with Slack or Slack-compatible endpoints
	// - `discord`: for usage with Discord (sends Slack-compatible messages)
	// - `ntfy`: for usage with ntfy (the URL must include the topic, e.g. `https://ntfy.sh/mytopic`)
	// - `telegram`: for usage with a Telegram bot (the URL must be like `https://api.telegram.org/bot<token>/sendMessage?chat_id=<chat>`)
	// - `googlechat`: for usage with Google Chat incoming webhooks
	// - `teams`: for usage with Microsoft Teams, via a Workflows webhook like the one created by the "Send webhook alerts to a channel" template
	// +default "plain"
	WebhookFormat string `env:"WEBHOOKFORMAT" yaml:"webhookFormat"`

	// Value sent verbatim as the `Authorization` header on webhook requests
	// Revaulter does NOT add an authentication scheme prefix, so include one yourself if your downstream expects it
	// For example, set this to `Bearer abc123` for bearer-token auth, or `Basic dXNlcjpwYXNz` for HTTP Basic
	// Leave unset to omit the header entirely
	// This is not used with the `telegram` format, where the bot token is part of the URL
	WebhookKey string `env:"WEBHOOKKEY" yaml:"webhookKey"`

	// If true, webhook notifications can be sent to private addresses (e.g. in the LAN)
	// By default, these connections are refused to guard against server-side request forgery
	// +default false
	WebhookAllowPrivateAddresses bool `env:"WEBHOOKALLOWPRIVATEADDRESSES" yaml:"webhookAllowPrivateAddresses"`

	// If set, streams the audit log to this endpoint, for ingestion by a SIEM or another log collector (Splunk HEC, Elastic, Vector, Fluent Bit, Cribl, a plain webhook receiver, …)
	// Delivery is at-least-once, so the collector must deduplicate on the event `id`
	AuditStreamUrl string `env:"AUDITSTREAMURL" yaml:"auditStreamUrl"`

	// The wire format for the audit log stream:
	// - `ndjson`: one compact JSON object per line, sent with content type `application/x-ndjson`
	// - `json`: a single JSON envelope per request, sent with content type `application/json`
	// +default "ndjson"
	AuditStreamFormat string `env:"AUDITSTREAMFORMAT" yaml:"auditStreamFormat"`

	// Value sent as-is as the authorization header on audit log stream requests
	// Revaulter does NOT add an authentication scheme prefix, so include one yourself if your collector expects it
	// For example, set this to `Splunk 00000000-0000-0000-0000-000000000000` for a Splunk HEC token, or `Bearer abc123` for bearer-token auth
	// Leave unset to omit the header entirely
	AuditStreamKey string `env:"AUDITSTREAMKEY" yaml:"auditStreamKey"`

	// Name of the header the `auditStreamKey` value is sent in
	// This is overridable because several collectors do not use `Authorization`
	// +default "Authorization"
	AuditStreamAuthHeader string `env:"AUDITSTREAMAUTHHEADER" yaml:"auditStreamAuthHeader"`

	// Maximum number of audit events sent in a single request, between 1 and 1000
	// If the collector rejects a body as too large, Revaulter automatically halves this value for subsequent requests, down to a floor of 1
	// +default 100
	AuditStreamBatchSize int `env:"AUDITSTREAMBATCHSIZE" yaml:"auditStreamBatchSize"`

	// How long Revaulter waits before checking for new audit events when there is nothing to send, as a Go duration between 1s and 5m
	// A newly-written event wakes the shipper early, so this is primarily meant as fallback
	// +default 10s
	AuditStreamFlushInterval time.Duration `env:"AUDITSTREAMFLUSHINTERVAL" yaml:"auditStreamFlushInterval"`

	// Restricts the audit log stream to the listed event types
	// Each entry is either an exact event type, such as `request.confirm`, or an area wildcard, such as `request.*`
	// An empty list streams every event type
	AuditStreamEventTypes []string `env:"AUDITSTREAMEVENTTYPES" yaml:"auditStreamEventTypes"`

	// The URL your application can be reached at. This is used in the links that are sent in webhook notifications.
	// This is optional, but recommended.
	// +default `https://localhost:<port>` if TLS is enabled, or `http://localhost:<port>` otherwise
	BaseUrl string `env:"BASEURL" yaml:"baseUrl"`

	// Port to bind to.
	// +default 8080
	Port int `env:"PORT" yaml:"port"`

	// Address/interface to bind to.
	// +default "0.0.0.0"
	Bind string `env:"BIND" yaml:"bind"`

	// Path where to load TLS certificates from. Within the folder, the files must be named `tls-cert.pem` and `tls-key.pem`. Revaulter watches for changes in this folder and automatically reloads the TLS certificates when they're updated.
	// If empty, certificates are loaded from the same folder where the loaded `config.yaml` is located.
	// +default the same folder as the `config.yaml` file
	TLSPath string `env:"TLSPATH" yaml:"tlsPath"`

	// Full, PEM-encoded TLS certificate. Using `tlsCertPEM` and `tlsKeyPEM` is an alternative method of passing TLS certificates than using `tlsPath`.
	TLSCertPEM string `env:"TLSCERTPEM" yaml:"tlsCertPEM"`

	// Full, PEM-encoded TLS key. Using `tlsCertPEM` and `tlsKeyPEM` is an alternative method of passing TLS certificates than using `tlsPath`.
	TLSKeyPEM string `env:"TLSKEYPEM" yaml:"tlsKeyPEM"`

	// Connection string for the database. The backend is inferred from the DSN (for example: `postgres://`, `postgresql://`, `sqlite://`).
	// If no scheme is present, the value is treated as a local SQLite file path.
	// +required
	DatabaseDSN string `env:"DATABASEDSN" yaml:"databaseDSN"`

	// Address (host:port) that the other replicas use to reach this one, when running multiple replicas.
	// This replica must be able to listen on it, and the other replicas must be able to reach it over UDP.
	// It should never be exposed publicly.
	// When this is not a loopback address, `sessionSigningKey` is required, so every replica accepts the sessions signed by the others.
	// +default "127.0.0.1:7571"
	FrancisPeerAddress string `env:"FRANCISPEERADDRESS" yaml:"francisPeerAddress"`

	// UDP port this replica listens on for the other replicas.
	// Set this only if it's different from the port in `francisPeerAddress`, for example when traffic to that port is forwarded to another port on this host.
	// +default the port of `francisPeerAddress`
	FrancisBindPort int `env:"FRANCISBINDPORT" yaml:"francisBindPort"`

	// Connection string for the database that holds short-lived data, such as pending requests and unfinished signups, using the same format as `databaseDSN`.
	// This data is never included in backups.
	// It's recommended to use the default value.
	// +default for Postgres, a `francis` schema in the database of `databaseDSN`; for SQLite, a file next to the main database, named after it with the `.francis.db` extension
	FrancisDatabaseDSN string `env:"FRANCISDATABASEDSN" yaml:"francisDatabaseDSN"`

	// Instance-wide secret to derive encryption keys.
	// It should be at least 32 characters long. It's recommended to generate with `openssl rand -base64 32`.
	//
	// IMPORTANT: rotating `secretKey` changes the PRF salt for every user effectively bricks every existing account. Treat this value as immutable for the lifetime of the instance - if you must rotate it, plan on every user re-registering from scratch.
	//
	// Note: this value is NOT used to encrypt anything server-side: all request payloads and responses are end-to-end encrypted in the browser, and the server only stores opaque envelopes.
	// +required
	SecretKey string `env:"SECRETKEY" yaml:"secretKey"`

	// Secret used to sign session tokens
	// It should be at least 32 characters long. It's recommended to generate with `openssl rand -base64 32`
	// If unset, Revaulter generates a random session signing key at startup, which invalidates existing sessions on restart
	SessionSigningKey string `env:"SESSIONSIGNINGKEY" yaml:"sessionSigningKey"`

	// WebAuthn RP ID for authentication
	// If empty, derived from `baseUrl`
	WebAuthnRPID string `env:"WEBAUTHNRPID" yaml:"webauthnRpId"`

	// WebAuthn RP display name for authentication.
	// +default "Revaulter"
	WebAuthnRPName string `env:"WEBAUTHNRPNAME" yaml:"webauthnRpName"`

	// Allowed origins for WebAuthn auth.
	// If empty, falls back to `baseUrl`
	WebAuthnOrigins []string `env:"WEBAUTHNORIGINS" yaml:"webauthnOrigins"`

	// Controls whether new user accounts can be created.
	// If unset, anyone can create the first account, and once an account exists, account creation is disabled.
	// Set to `true` to always disable account creation, or to `false` to always allow it.
	DisableSignup *bool `env:"DISABLESIGNUP" yaml:"disableSignup"`

	// If true, Revaulter can connect to private, loopback, link-local, and other non-public addresses when it fetches the OpenID Connect discovery documents and JWKS of the OIDC issuers that users trust
	// By default, these connections are refused, because the URLs are configured by users
	// +default false
	OIDCAllowPrivateAddresses bool `env:"OIDCALLOWPRIVATEADDRESSES" yaml:"oidcAllowPrivateAddresses"`

	// Timeout for sessions before having to authenticate again, as a Go duration.
	// This must be between 1 minute and 1 hour.
	// +default 5m
	SessionTimeout time.Duration `env:"SESSIONTIMEOUT" yaml:"sessionTimeout"`

	// Default timeout for request operations, as a Go duration.
	// This is the default value, and can be overridden in each request.
	// +default 5m
	RequestTimeout time.Duration `env:"REQUESTTIMEOUT" yaml:"requestTimeout"`

	// List of IPs or CIDRs of trusted proxies, which enables trusting the X-Forwarded-* headers
	// For example, `10.0.0.0/8`
	TrustedProxies []string `env:"TRUSTEDPROXIES" yaml:"trustedProxies"`

	// If true, calls to the healthcheck endpoint (`/healthz`) are included in the logs.
	// +default false
	LogHealthChecks bool `env:"LOGHEALTHCHECKS" yaml:"logHealthChecks"`

	// String with the name of a header to trust as ID of each request. The ID is included in logs and in responses as `X-Request-ID` header.
	// Common values can include:
	//
	// - `X-Request-ID`: a [de-facto standard](https://http.dev/x-request-id ) that's vendor agnostic
	// - `CF-Ray`: when the application is served by a [Cloudflare CDN](https://developers.cloudflare.com/fundamentals/get-started/reference/cloudflare-ray-id/)
	//
	// If this option is empty, or if it contains the name of a header that is not found in an incoming request, a random UUID is generated as request ID.
	TrustedRequestIdHeader string `env:"TRUSTEDREQUESTIDHEADER" yaml:"trustedRequestIdHeader"`

	// Controls log level and verbosity. Supported values: `debug`, `info` (default), `warn`, `error`.
	// +default "info"
	LogLevel string `env:"LOGLEVEL" yaml:"logLevel"`

	// If true, emits logs formatted as JSON, otherwise uses a text-based structured log format.
	// +default false if a TTY is attached (e.g. in development), true otherwise.
	LogAsJSON bool `env:"LOGASJSON" yaml:"logAsJson"`

	// If true, disables daily checks for new Revaulter releases.
	// Checks are anonymous and do not send telemetry information, however the server's access log may store your node's public IP address for a brief period.
	// +default false
	DisableUpdateChecks bool `env:"DISABLEUPDATECHECKS" yaml:"disableUpdateChecks"`

	// Dev is meant for development only
	// It's undocumented
	Dev Dev `yaml:"-"`

	// internal keys
	internal internal `yaml:"-"`
}

// Dev includes options using during development only
type Dev struct {
	// If true, disables caching on the client
	DisableClientCache bool
	// If true, disables serving the client-side app
	DisableClientServing bool
}

// Internal properties
type internal struct {
	instanceID string

	// Path to the config file that was loaded
	configFileLoaded string

	// Session token signing key
	tokenSigningKey jwk.SymmetricKey

	// Base64-encoded PRF salt
	prfSalt string

	// Pre-shared key the Francis cluster CA is derived from
	francisPSK []byte
}

// GetPRFSalt returns the PRF salt
func (c *Config) GetPRFSalt() string {
	return c.internal.prfSalt
}

// TokenSigningKey returns the derived signing key used for JWT sessions
func (c *Config) TokenSigningKey() jwk.SymmetricKey {
	return c.internal.tokenSigningKey
}

// FrancisPSK returns the pre-shared key the Francis cluster CA is derived from
// Replicas that share `secretKey` derive the same key, so they trust each other
func (c *Config) FrancisPSK() []byte {
	return c.internal.francisPSK
}

// FrancisPeerAddressIsLoopback returns true if `francisPeerAddress` is a loopback address, meaning this replica can't form a cluster with others
// It returns false if the address can't be parsed
func (c *Config) FrancisPeerAddressIsLoopback() bool {
	host, _, err := net.SplitHostPort(c.FrancisPeerAddress)
	if err != nil {
		return false
	}

	if strings.ToLower(host) == "localhost" {
		return true
	}

	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// GetLoadedConfigPath returns the path to the config file that was loaded
func (c *Config) GetLoadedConfigPath() string {
	return c.internal.configFileLoaded
}

// SetLoadedConfigPath sets the path to the config file that was loaded
func (c *Config) SetLoadedConfigPath(filePath string) {
	c.internal.configFileLoaded = filePath
}

// GetInstanceID returns the instance ID.
func (c *Config) GetInstanceID() string {
	return c.internal.instanceID
}

// GetTLSPath returns the path to look for TLS certificates in
func (c *Config) GetTLSPath() string {
	// If the TLSPath option is set, return that
	if c.TLSPath != "" {
		return c.TLSPath
	}

	// Start from the path where the config file is present
	file := c.GetLoadedConfigPath()
	if file != "" {
		return filepath.Dir(file)
	}

	// No path found
	return ""
}

// GetWebhookOpts returns the options for the webhook client
func (c *Config) GetWebhookOpts(log *slog.Logger) webhook.NewWebhookOpts {
	return webhook.NewWebhookOpts{
		URL:             c.WebhookUrl,
		Key:             c.WebhookKey,
		Format:          webhook.WebhookFormat(c.WebhookFormat),
		Logger:          log,
		AllowPrivateIPs: c.WebhookAllowPrivateAddresses,
		// Each notification is a job of the revaulter.notifier actor, which retries it when it fails
		MaxAttempts: 1,
	}
}

// recommendedSecretLength is the character length recommended for secretKey and required for sessionSigningKey
const recommendedSecretLength = 32

// Validate the configuration and performs some sanitization
func (c *Config) Validate(logger *slog.Logger) error {
	// Check required variables
	if c.DatabaseDSN == "" {
		return errors.New("config entry key 'databaseDSN' missing")
	}
	if c.SecretKey == "" {
		return errors.New("config entry key 'secretKey' missing")
	}

	// Validate the webhook URL when webhook notifications are enabled
	if c.WebhookUrl != "" {
		parsedWebhook, err := url.Parse(c.WebhookUrl)
		if err != nil {
			return fmt.Errorf("config entry key 'webhookUrl' is invalid: %w", err)
		}

		if parsedWebhook.Scheme != "http" && parsedWebhook.Scheme != "https" {
			return fmt.Errorf("config entry key 'webhookUrl' has disallowed scheme %q: only http and https are permitted", parsedWebhook.Scheme)
		}
	}

	// Normalize and validate webhook format
	c.WebhookFormat = strings.ToLower(c.WebhookFormat)
	switch c.WebhookFormat {
	case "discord", "slack", "plain", "ntfy", "telegram", "googlechat", "teams", "":
		// All good
	default:
		return errors.New("config entry key 'webhookFormat' is invalid")
	}

	// Validate the audit log stream options
	err := c.validateAuditStream()
	if err != nil {
		return err
	}

	// Changing secretKey breaks existing accounts, so shorter keys from older installs only warn
	if len(c.SecretKey) < 20 {
		return errors.New("secret key is too short: must be at least 20 characters")
	}
	if len(c.SecretKey) < recommendedSecretLength && logger != nil {
		logger.Warn("config entry key 'secretKey' is shorter than 32 characters: values generated with 'openssl rand -base64 32' are recommended. NOTE: changing it makes every existing account unusable")
	}

	// Enforce 32 characters minimum for the session signing key
	if c.SessionSigningKey != "" && len(c.SessionSigningKey) < recommendedSecretLength {
		return fmt.Errorf("session signing key is too short: must be at least %d characters", recommendedSecretLength)
	}

	// Validate the Francis options
	err = c.validateFrancisConfig()
	if err != nil {
		return err
	}

	// Check for invalid values
	if c.SessionTimeout < time.Minute || c.SessionTimeout > time.Hour {
		return errors.New("config entry key 'sessionTimeout' is invalid: must be between 1m and 1h")
	}
	if c.RequestTimeout < time.Second {
		return errors.New("config entry key 'requestTimeout' is invalid: must be greater than 1s")
	}

	return nil
}

// validateFrancisConfig validates the options for the embedded Francis host
func (c *Config) validateFrancisConfig() error {
	if c.FrancisPeerAddress == "" {
		return errors.New("config entry key 'francisPeerAddress' is required")
	}

	_, portStr, err := net.SplitHostPort(c.FrancisPeerAddress)
	if err != nil {
		return fmt.Errorf("config entry key 'francisPeerAddress' is invalid: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("config entry key 'francisPeerAddress' is invalid: port must be between 1 and 65535")
	}

	if c.FrancisBindPort < 0 || c.FrancisBindPort > 65535 {
		return errors.New("config entry key 'francisBindPort' is invalid: must be between 1 and 65535")
	}

	// Sessions signed by one replica must be accepted by the others, which a random per-process key prevents
	if c.SessionSigningKey == "" && !c.FrancisPeerAddressIsLoopback() {
		return errors.New("config entry key 'sessionSigningKey' is required when 'francisPeerAddress' is not a loopback address")
	}

	return nil
}

// validateAuditStream validates and normalizes the audit log stream options
func (c *Config) validateAuditStream() error {
	// Every option is inert while the feature is disabled
	if c.AuditStreamUrl == "" {
		return nil
	}

	parsed, err := url.Parse(c.AuditStreamUrl)
	if err != nil {
		return fmt.Errorf("config entry key 'auditStreamUrl' is invalid: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("config entry key 'auditStreamUrl' has disallowed scheme %q: only http and https are permitted", parsed.Scheme)
	}

	c.AuditStreamFormat = strings.ToLower(c.AuditStreamFormat)
	switch c.AuditStreamFormat {
	case "ndjson", "json", "":
		// All good
	default:
		return errors.New("config entry key 'auditStreamFormat' is invalid: supported values are 'ndjson' and 'json'")
	}

	if c.AuditStreamBatchSize == 0 {
		c.AuditStreamBatchSize = siem.DefaultBatchSize
	}
	if c.AuditStreamBatchSize < siem.MinBatchSize || c.AuditStreamBatchSize > siem.MaxBatchSize {
		return fmt.Errorf("config entry key 'auditStreamBatchSize' is invalid: must be between %d and %d", siem.MinBatchSize, siem.MaxBatchSize)
	}

	if c.AuditStreamFlushInterval == 0 {
		c.AuditStreamFlushInterval = siem.DefaultFlushInterval
	}
	if c.AuditStreamFlushInterval < siem.MinFlushInterval || c.AuditStreamFlushInterval > siem.MaxFlushInterval {
		return fmt.Errorf("config entry key 'auditStreamFlushInterval' is invalid: must be between %v and %v", siem.MinFlushInterval, siem.MaxFlushInterval)
	}

	auditStreamEventTypeRegexp := regexp.MustCompile(`^[a-z_]+\.([a-z_]+|\*)$`)
	for i, entry := range c.AuditStreamEventTypes {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if !auditStreamEventTypeRegexp.MatchString(entry) {
			return fmt.Errorf(`config entry key 'auditStreamEventTypes' contains an invalid entry %q: expected the form "area.verb" or "area.*"`, c.AuditStreamEventTypes[i])
		}

		c.AuditStreamEventTypes[i] = entry
	}

	return nil
}

// SetSecretKey derives the instance-wide deterministic WebAuthn PRF salt from `secretKey` and the token signing key.
// The resulting salt is NOT used to encrypt any server-side data
// It is purely the input-material anchor that every user's in-browser key derivation (static ECDH/ML-KEM decryption keys and per-operation AES-GCM keys) is bound to.
func (c *Config) SetSecretKey(logger *slog.Logger) (err error) {
	if c.SecretKey == "" {
		return errors.New("secret key value is empty")
	}
	sk := []byte(c.SecretKey)

	// Use HKDF to derive the 128-bit PRF salt
	prfSalt, err := hkdf.Key(sha256.New, sk, nil, "revaulter-prf-salt", 16)
	if err != nil {
		return fmt.Errorf("failed to derive PRF salt: %w", err)
	}
	c.internal.prfSalt = base64.RawURLEncoding.EncodeToString(prfSalt)

	// Use HKDF to derive the 256-bit pre-shared key for the Francis cluster
	c.internal.francisPSK, err = hkdf.Key(sha256.New, sk, nil, "revaulter-francis-psk", 32)
	if err != nil {
		return fmt.Errorf("failed to derive Francis cluster key: %w", err)
	}

	// Use HKDF to derive the 256-bit token signing key from a session-specific secret
	tokenSigningKeyRaw, err := c.tokenSigningKeyRaw(logger)
	if err != nil {
		return err
	}

	// Import the token signing key as a jwk.Key
	c.internal.tokenSigningKey, err = jwk.Import[jwk.SymmetricKey](tokenSigningKeyRaw)
	if err != nil {
		return fmt.Errorf("failed to import token signing key as jwk.Key: %w", err)
	}

	// Calculate the key ID
	_ = c.internal.tokenSigningKey.Set(jwk.KeyIDKey, computeKeyId(tokenSigningKeyRaw))

	return nil
}

func (c *Config) tokenSigningKeyRaw(logger *slog.Logger) ([]byte, error) {
	if c.SessionSigningKey != "" {
		// If there's a sessionSigningKey, use HKDF to derive a 256-bit key
		tokenSigningKeyRaw, err := hkdf.Key(sha256.New, []byte(c.SessionSigningKey), nil, "revaulter-session-token", 32)
		if err != nil {
			return nil, fmt.Errorf("failed to derive token signing key: %w", err)
		}

		return tokenSigningKeyRaw, nil
	}

	if logger != nil {
		logger.Warn("config entry key 'sessionSigningKey' is empty: generated a random session signing key for this process")
	}

	// Generate a random key
	tokenSigningKeyRaw := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, tokenSigningKeyRaw)
	if err != nil {
		return nil, fmt.Errorf("failed to generate random token signing key: %w", err)
	}

	return tokenSigningKeyRaw, nil
}

// Returns the key ID from a key
func computeKeyId(k []byte) string {
	h := sha256.Sum256(k)
	return base64.RawURLEncoding.EncodeToString(h[0:12])
}
