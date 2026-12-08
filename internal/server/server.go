package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	location "github.com/gin-contrib/location/v2"
	"github.com/gin-gonic/gin"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"
	slogkit "github.com/italypaleale/go-kit/slog"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdkTrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/buildinfo"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/metrics"
	"github.com/italypaleale/revaulter/internal/requestjwt"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

const (
	ndJSONContentType = "application/x-ndjson"
	jsonContentType   = "application/json; charset=utf-8"
)

// These variables are overwritten in e2e_routes_testbuild when building for e2e tests
var (
	// List of test routes
	testRoutes []func(s *Server, r gin.IRouter)
	// Rate limit for CLI request creation
	// 200 req/m
	requestRateLimit = 200
	// Rate limit for the unauthenticated login and registration endpoints, per client IP
	// 30 req/m
	authRateLimitRPM = 30
	// Rate limit for authenticated endpoints, per user
	// 120 req/m
	userRateLimitRPM = 120
	// Rate limit for unauthenticated public signing key fetch
	// 120 req/m
	publicKeyRateLimitRPM = 120
	// Rate limit for the new device's unauthenticated pairing status long-poll, per client IP
	// 180 req/m
	pairingPollRateLimitRPM = 120
	// Rate limit for wrapped primary key delivery, per user
	// 4 logins per 10 minutes
	wrappedKeyRateLimit       = 4
	wrappedKeyRateLimitPeriod = 10 * time.Minute
)

// Server is the server based on Gin
type Server struct {
	appRouter  *gin.Engine
	httpClient *http.Client
	metrics    *metrics.RevaulterMetrics

	// Embedded Francis host, which runs the actors that hold short-lived state
	// It also runs the audit log stream and prunes the audit logs
	// It's started before the server runs, and stopped after it has drained
	actors *actors.Host

	// Database
	db       *db.DB
	webAuthn *webauthnlib.WebAuthn

	// Verifies the JWTs that users with OIDC tokens enabled send as request credentials, and caches the issuers' signing keys
	requestJWT *requestjwt.Verifier

	// Short-lived cache of the latest release version for GET /info
	latestVersion *latestVersionCache

	// Per-user rate limiter for wrapped primary key delivery
	// Protects delivery of the wrapped root-key blob to a WebAuthn-authenticated client
	// and reduces abuse of the password-gated unwrap flow
	wrappedKeyLimiter *actors.RateLimiter

	// When true, session cookies are always Secure because every configured WebAuthn origin uses HTTPS
	cookiesAlwaysSecure bool

	// Servers
	appSrv *http.Server

	// Method that forces a reload of TLS certificates from disk
	tlsCertWatchFn tlsCertWatchFn

	// TLS configuration for the app server
	tlsConfig *tls.Config

	tracer  *sdkTrace.TracerProvider
	running atomic.Bool
	wg      sync.WaitGroup

	// Listeners for the app and metrics servers
	// These can be used for testing without having to start an actual TCP listener
	appListener net.Listener
}

// NewServerOpts contains options for the NewServer method
type NewServerOpts struct {
	Log           *slog.Logger
	Metrics       *metrics.RevaulterMetrics
	TraceExporter sdkTrace.SpanExporter
	DB            *db.DB

	// Francis host for the actors, which also sends the notifications for new requests
	// The caller must start it before running the server, and stop it after the server returns
	Actors *actors.Host
}

// NewServer creates a new Server object and initializes it
func NewServer(opts NewServerOpts) (*Server, error) {
	if opts.Actors == nil {
		return nil, errors.New("option Actors is required")
	}

	// Create the HTTP client
	// Update its transport to include tracing information
	httpClient := &http.Client{
		Timeout: 15 * time.Second,
	}
	httpClient.Transport = otelhttp.NewTransport(httpClient.Transport)

	s := &Server{
		metrics: opts.Metrics,
		db:      opts.DB,
		actors:  opts.Actors,

		httpClient: httpClient,

		requestJWT: requestjwt.NewVerifier(requestjwt.NewVerifierOptions{
			HTTPClient: requestjwt.NewHTTPClient(requestjwt.HTTPClientOptions{
				AllowPrivateAddresses: config.Get().OIDCAllowPrivateAddresses,
			}),
			Logger: opts.Log,
		}),
	}

	s.latestVersion = newLatestVersionCache(func(ctx context.Context) (string, error) {
		res, err := s.actors.LatestVersion(ctx)
		if err != nil {
			return "", err
		}

		return res.LatestVersion, nil
	})

	// Init the object
	err := s.init(opts.Log, opts.TraceExporter)
	if err != nil {
		return nil, err
	}

	return s, nil
}

// Init the Server object and create a Gin server
func (s *Server) init(log *slog.Logger, traceExporter sdkTrace.SpanExporter) (err error) {
	// Init tracer
	err = s.initTracer(traceExporter)
	if err != nil {
		return err
	}

	s.webAuthn, err = s.initWebAuthn()
	if err != nil {
		return fmt.Errorf("failed to initialize WebAuthn config: %w", err)
	}

	// Decide on cookie security from the same origins that WebAuthn ceremonies are checked against
	var mixedOrigins bool
	s.cookiesAlwaysSecure, mixedOrigins = cookieSecurityForOrigins(s.webAuthn.Config.RPOrigins)
	if mixedOrigins {
		log.Warn("The configured WebAuthn origins include both https:// and http:// origins, so session cookies are marked Secure only for requests that arrive over HTTPS or with an 'X-Forwarded-Proto: https' header - remove the http:// origins in production")
	}

	// Throttle wrapped primary key delivery per user (fail-closed)
	s.wrappedKeyLimiter, err = s.actors.NewRateLimiter(
		"revaulter-wrapped-key",
		actors.WithRate(wrappedKeyRateLimit, wrappedKeyRateLimitPeriod),
		actors.WithFailClosed(),
	)
	if err != nil {
		return err
	}

	// Init the app server
	err = s.initAppServer(log)
	if err != nil {
		return err
	}

	return nil
}

func (s *Server) initTracer(exporter sdkTrace.SpanExporter) error {
	cfg := config.Get()

	// If tracing is disabled, this is a no-op
	if exporter == nil {
		return nil
	}

	resource, err := cfg.GetOtelResource(buildinfo.AppName)
	if err != nil {
		return fmt.Errorf("failed to get OpenTelemetry resource: %w", err)
	}

	s.tracer = sdkTrace.NewTracerProvider(
		sdkTrace.WithResource(resource),
		sdkTrace.WithBatcher(exporter),
	)
	otel.SetTracerProvider(s.tracer)
	otel.SetTextMapPropagator(
		propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}),
	)

	return nil
}

func (s *Server) initAppServer(log *slog.Logger) (err error) {
	cfg := config.Get()

	// Load the TLS configuration
	s.tlsConfig, s.tlsCertWatchFn, err = s.loadTLSConfig(log)
	if err != nil {
		return fmt.Errorf("failed to load TLS configuration: %w", err)
	}

	// Create the Gin router and add various middlewares
	s.appRouter = gin.New()
	s.appRouter.Use(s.MiddlewareRecovery())
	s.appRouter.Use(s.MiddlewareSecurityHeaders)
	s.appRouter.Use(s.MiddlewareMaxBodySize(1 << 20)) // 1MB
	s.appRouter.Use(location.Default())

	// Configure the trusted proxies
	err = s.configureTrustedProxies()
	if err != nil {
		return err
	}

	loggerMw := s.MiddlewareLogger(log)
	addStandardMiddlewares := func(r gin.IRoutes) {
		if s.tracer != nil {
			r.Use(otelgin.Middleware(buildinfo.AppName, otelgin.WithTracerProvider(s.tracer)))
		}

		r.Use(s.MiddlewareRequestId)
		r.Use(s.MiddlewareNoCache)

		if s.metrics != nil {
			r.Use(s.MiddlewareCountMetrics)
		}

		r.Use(loggerMw)
	}

	// Add routes
	// Start with the healthz route
	// This has less middlewares
	healthzGroup := s.appRouter.Group("/healthz", s.MiddlewareNoCache)
	if s.metrics != nil {
		healthzGroup.Use(s.MiddlewareCountMetrics)
	}
	if cfg.LogHealthChecks {
		healthzGroup.Use(loggerMw)
	}
	healthzGroup.GET("", gin.WrapF(s.RouteHealthzHandler))

	// Unauthenticated info endpoint for server discovery
	infoGroup := s.appRouter.Group("/info")
	addStandardMiddlewares(infoGroup)
	infoGroup.GET("", s.RouteInfoHandler)
	infoGroup.GET("/integrity", s.RouteInfoIntegrityHandler)

	// CSRF middleware for browser-facing endpoints
	csrfMw := s.MiddlewareCSRF()

	// Session middleware with and without requireReady
	sessionMw := s.MiddlewareSession(false)
	sessionReadyMw := s.MiddlewareSession(true)

	// Register Francis-backed rate limiters shared across replicas
	// Auth fails closed since login and registration already depend on Francis
	requestRateLimiter, err := s.newRateLimitMiddleware(
		"revaulter-request",
		actors.WithRate(requestRateLimit, time.Minute),
	)
	if err != nil {
		return err
	}
	authRateLimiter, err := s.newRateLimitMiddleware(
		"revaulter-auth",
		actors.WithRate(authRateLimitRPM, time.Minute),
		actors.WithFailClosed(),
	)
	if err != nil {
		return err
	}
	userRateLimiter, err := s.newUserRateLimitMiddleware(
		"revaulter-user",
		actors.WithRate(userRateLimitRPM, time.Minute),
	)
	if err != nil {
		return err
	}
	publicKeyRateLimiter, err := s.newRateLimitMiddleware(
		"revaulter-pubkey",
		actors.WithRate(publicKeyRateLimitRPM, time.Minute),
	)
	if err != nil {
		return err
	}
	pairingPollRateLimiter, err := s.newRateLimitMiddleware(
		"revaulter-pairing-poll",
		actors.WithRate(pairingPollRateLimitRPM, time.Minute),
	)
	if err != nil {
		return err
	}

	// v2 routes (WebAuthn + browser crypto flow)
	v2RouteGroup := s.appRouter.Group("/v2")
	addStandardMiddlewares(v2RouteGroup)

	// Request group is API-to-server (not browser-originated), so no CSRF middleware
	// The result route also accepts the per-request result token, so it uses a different authentication middleware
	v2RequestGroup := v2RouteGroup.Group("/request")
	v2RequestGroup.Use(requestRateLimiter)
	v2RequestGroup.POST("/encrypt", s.MiddlewareRequestKey, s.RouteV2RequestCreate("encrypt"))
	v2RequestGroup.POST("/decrypt", s.MiddlewareRequestKey, s.RouteV2RequestCreate("decrypt"))
	v2RequestGroup.POST("/sign", s.MiddlewareRequestKey, s.RouteV2RequestCreate("sign"))
	v2RequestGroup.GET("/pubkey", s.MiddlewareRequestKey, s.RouteV2RequestPubkey)
	v2RequestGroup.GET("/signing-pubkey", s.MiddlewareRequestKey, s.RouteV2RequestSigningPubkey)
	v2RequestGroup.GET("/result/:state", s.MiddlewareRequestResult, s.RouteV2RequestResult)

	// Public (unauthenticated) signing key fetch endpoints, rate-limited
	// Paths carry the format as a dot-extension
	// - JWK: <id>.jwk and <id>.json
	// - PEM: <id>.pem and <id>.pub
	v2SigningKeysGroup := v2RouteGroup.Group("/signing-keys")
	v2SigningKeysGroup.Use(publicKeyRateLimiter)
	v2SigningKeysGroup.GET("/:filename", s.RouteV2SigningKeyPublic)

	// API and auth groups are browser-facing, apply CSRF protection
	v2APIGroup := v2RouteGroup.Group("/api")
	v2APIGroup.Use(csrfMw, sessionReadyMw, userRateLimiter)
	v2APIGroup.GET("/list", s.RouteV2APIList)
	v2APIGroup.GET("/request/:state", s.RouteV2APIRequestGet)
	v2APIGroup.POST("/confirm", s.RouteV2APIConfirm)
	v2APIGroup.GET("/signing-keys", s.RouteV2APISigningKeyList)
	v2APIGroup.POST("/signing-keys", s.RouteV2APISigningKeyCreate)
	v2APIGroup.GET("/signing-keys/:id", s.RouteV2APISigningKeyGet)
	v2APIGroup.POST("/signing-keys/:id", s.RouteV2APISigningKeyUpdate)
	v2APIGroup.DELETE("/signing-keys/:id", s.RouteV2APISigningKeyDelete)
	v2APIGroup.GET("/audit-events", s.RouteV2APIAuditEvents)
	v2APIGroup.GET("/latest-version", s.RouteV2APILatestVersion)

	v2AuthGroup := v2RouteGroup.Group("/auth")
	v2AuthGroup.Use(csrfMw)
	v2AuthGroup.POST("/register/begin", authRateLimiter, s.RouteV2AuthRegisterBegin)
	v2AuthGroup.POST("/register/finish", authRateLimiter, s.RouteV2AuthRegisterFinish)
	v2AuthGroup.POST("/login/begin", authRateLimiter, s.RouteV2AuthLoginBegin)
	v2AuthGroup.POST("/login/finish", authRateLimiter, s.RouteV2AuthLoginFinish)
	v2AuthGroup.POST("/device/login/begin", authRateLimiter, s.MiddlewareMaxBodySize(maxDeviceLoginBodySize), s.RouteV2AuthDeviceLoginBegin)
	v2AuthGroup.POST("/device/login/finish", authRateLimiter, s.MiddlewareMaxBodySize(maxDeviceLoginBodySize), s.RouteV2AuthDeviceLoginFinish)
	v2AuthGroup.GET("/session", sessionReadyMw, userRateLimiter, s.RouteV2AuthSession)
	v2AuthGroup.GET("/pubkey-bundle", sessionReadyMw, userRateLimiter, s.RouteV2AuthPubkeyBundle)
	v2AuthGroup.POST("/pubkey-bundle", sessionReadyMw, userRateLimiter, s.RouteV2AuthSetPubkeyBundle)
	v2AuthGroup.POST("/finalize-signup", sessionMw, userRateLimiter, s.RouteV2AuthFinalizeSignup)
	v2AuthGroup.POST("/reauth/begin", sessionReadyMw, userRateLimiter, s.RouteV2AuthReauthBegin)
	v2AuthGroup.POST("/allowed-ips", sessionReadyMw, userRateLimiter, s.RouteV2AuthAllowedIPs)
	v2AuthGroup.POST("/regenerate-request-key", sessionReadyMw, userRateLimiter, s.RouteV2AuthRequestKeyRegenerate)
	v2AuthGroup.POST("/request-auth-methods", sessionReadyMw, userRateLimiter, s.RouteV2AuthRequestAuthMethods)
	v2AuthGroup.POST("/request-oidc-issuers/add", sessionReadyMw, userRateLimiter, s.RouteV2AuthAddRequestOIDCIssuer)
	v2AuthGroup.POST("/request-oidc-issuers/delete", sessionReadyMw, userRateLimiter, s.RouteV2AuthDeleteRequestOIDCIssuer)
	v2AuthGroup.POST("/update-display-name", sessionReadyMw, userRateLimiter, s.RouteV2AuthUpdateDisplayName)
	v2AuthGroup.POST("/update-wrapped-key", sessionReadyMw, userRateLimiter, s.RouteV2AuthUpdateWrappedKey)
	v2AuthGroup.GET("/credentials", sessionReadyMw, userRateLimiter, s.RouteV2AuthListCredentials)
	v2AuthGroup.POST("/credentials/add/begin", sessionReadyMw, userRateLimiter, s.RouteV2AuthAddCredentialBegin)
	v2AuthGroup.POST("/credentials/add/finish", sessionReadyMw, userRateLimiter, s.RouteV2AuthAddCredentialFinish)
	v2AuthGroup.POST("/credentials/rename", sessionReadyMw, userRateLimiter, s.RouteV2AuthRenameCredential)
	v2AuthGroup.POST("/credentials/delete", sessionReadyMw, userRateLimiter, s.RouteV2AuthDeleteCredential)
	v2AuthGroup.POST("/logout", sessionMw, userRateLimiter, s.RouteV2AuthLogout)
	v2AuthGroup.POST("/pairing/create", sessionReadyMw, userRateLimiter, s.RouteV2PairingCreate)
	v2AuthGroup.POST("/pairing/hello", authRateLimiter, s.MiddlewareMaxBodySize(maxPairingHelloBodySize), s.RouteV2PairingHello)
	v2AuthGroup.GET("/pairing/:id", sessionReadyMw, userRateLimiter, s.RouteV2PairingGet)
	v2AuthGroup.POST("/pairing/nonce", sessionReadyMw, userRateLimiter, s.RouteV2PairingNonce)
	v2AuthGroup.POST("/pairing/complete", sessionReadyMw, userRateLimiter, s.RouteV2PairingComplete)
	v2AuthGroup.POST("/pairing/cancel", sessionReadyMw, userRateLimiter, s.RouteV2PairingCancel)

	// The new device's unauthenticated status long-poll has its own rate-limit
	v2AuthGroup.POST("/pairing/device-status", pairingPollRateLimiter, s.MiddlewareMaxBodySize(maxPairingDeviceStatusBodySize), s.RouteV2PairingDeviceStatus)

	// Add test routes if any
	for _, addRoutes := range testRoutes {
		addRoutes(s, s.appRouter)
	}

	// Static files as fallback
	// This doesn't include most middlewares
	if !cfg.Dev.DisableClientServing {
		clientHandlers, err := s.serveClient()
		if err != nil {
			return err
		}

		s.appRouter.NoRoute(clientHandlers...)
	}

	return nil
}

func (s *Server) configureTrustedProxies() error {
	trustedProxies := config.Get().TrustedProxies
	if len(trustedProxies) == 0 {
		// Set Gin to not trust any proxy
		trustedProxies = nil
	}

	err := s.appRouter.SetTrustedProxies(trustedProxies)
	if err != nil {
		return fmt.Errorf("error setting trusted proxies in server: %w", err)
	}

	return nil
}

func (s *Server) getBaseURL() string {
	cfg := config.Get()

	// If there's an explicit value in the configuration, use that
	if cfg.BaseUrl != "" {
		return cfg.BaseUrl
	}

	// Build our own
	if s.tlsConfig != nil {
		return "https://localhost:" + strconv.Itoa(cfg.Port)
	} else {
		return "http://localhost:" + strconv.Itoa(cfg.Port)
	}
}

// Run the web server
// Note this function is blocking, and will return only when the servers are shut down via context cancellation
func (s *Server) Run(ctx context.Context) error {
	if !s.running.CompareAndSwap(false, true) {
		return errors.New("server is already running")
	}
	defer s.running.Store(false)
	defer s.wg.Wait()

	// Stop refreshing the JWKS of trusted OIDC issuers
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		_ = s.requestJWT.Close(closeCtx)
	}()

	// App server
	// Increment the wait group only once the server has started, since the deferred shutdown below decrements it
	err := s.startAppServer(ctx)
	if err != nil {
		return fmt.Errorf("failed to start app server: %w", err)
	}

	s.wg.Add(1)
	defer func() {
		// Handle graceful shutdown
		defer s.wg.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.appSrv.Shutdown(shutdownCtx)
		shutdownCancel()
		if err != nil {
			// Log the error only (could be context canceled)
			logging.LogFromContext(ctx).WarnContext(ctx,
				"App server shutdown error",
				slog.Any("error", err),
			)
		}
	}()

	// If we have a tlsCertWatchFn, invoke that
	if s.tlsCertWatchFn != nil {
		err = s.tlsCertWatchFn(ctx)
		if err != nil {
			return fmt.Errorf("failed to watch for TLS certificates: %w", err)
		}
	}

	// Block until the context is canceled
	<-ctx.Done()

	// Servers are stopped with deferred calls
	return nil
}

func (s *Server) startAppServer(ctx context.Context) error {
	cfg := config.Get()
	log := logging.LogFromContext(ctx)

	// Create the HTTP(S) server
	// WriteTimeout is intentionally left unset because long-polling and NDJSON streaming routes legitimately hold the response open for minutes
	s.appSrv = &http.Server{
		Addr:              net.JoinHostPort(cfg.Bind, strconv.Itoa(cfg.Port)),
		BaseContext:       func(_ net.Listener) context.Context { return ctx },
		MaxHeaderBytes:    1 << 20,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	s.appSrv.Handler = s.appRouter
	if s.tlsConfig != nil {
		// Using TLS
		s.appSrv.TLSConfig = s.tlsConfig
	} else {
		// Not using TLS
		// Enable HTTP/2 cleartext (h2c) so clients on a trusted network can still negotiate HTTP/2
		log.WarnContext(ctx, "Starting app server without TLS - this is not recommended unless Revaulter is exposed through a proxy that offers TLS termination")
		protocols := &http.Protocols{}
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		s.appSrv.Protocols = protocols
	}

	// Create the listener if we don't have one already
	if s.appListener == nil {
		var err error
		s.appListener, err = net.Listen("tcp", s.appSrv.Addr)
		if err != nil {
			return fmt.Errorf("failed to create TCP listener: %w", err)
		}
	}

	// Start the HTTP(S) server in a background goroutine
	log.InfoContext(ctx, "App server started",
		slog.String("bind", cfg.Bind),
		slog.Int("port", cfg.Port),
		slog.Bool("tls", s.tlsConfig != nil),
		slog.String("url", s.getBaseURL()),
	)

	go func() {
		defer s.appListener.Close()

		// Next call blocks until the server is shut down
		var srvErr error
		if s.tlsConfig != nil {
			srvErr = s.appSrv.ServeTLS(s.appListener, "", "")
		} else {
			srvErr = s.appSrv.Serve(s.appListener)
		}
		if srvErr != http.ErrServerClosed {
			slogkit.FatalError(log, "Error starting app server", srvErr)
		}
	}()

	return nil
}

// Loads the TLS configuration
func (s *Server) loadTLSConfig(log *slog.Logger) (tlsConfig *tls.Config, watchFn tlsCertWatchFn, err error) {
	cfg := config.Get()

	tlsConfig = &tls.Config{
		MinVersion: minTLSVersion,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
		},
	}

	// First, check if we have actual keys
	tlsCert := cfg.TLSCertPEM
	tlsKey := cfg.TLSKeyPEM

	// If we don't have actual keys, then we need to load from file and reload when the files change
	if tlsCert == "" && tlsKey == "" {
		// Look for the path to use
		tlsPath := cfg.GetTLSPath()
		if tlsPath == "" {
			// No config file loaded, so don't attempt to load TLS certs
			return nil, nil, nil
		}

		var provider *tlsCertProvider
		provider, err = newTLSCertProvider(tlsPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to load TLS certificates from path '%s': %w", tlsPath, err)
		}

		// If newTLSCertProvider returns nil, there are no TLS certificates, so disable TLS
		if provider == nil {
			return nil, nil, nil
		}

		log.Debug("Loaded TLS certificates from disk", "path", tlsPath)

		tlsConfig.GetCertificate = provider.GetCertificateFn()

		return tlsConfig, provider.Watch, nil
	}

	// Assume the values from the config file are PEM-encoded certs and key
	if tlsCert == "" || tlsKey == "" {
		// If tlsCert and/or tlsKey is empty, do not use TLS
		return nil, nil, nil
	}

	cert, err := tls.X509KeyPair([]byte(tlsCert), []byte(tlsKey))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse TLS certificate or key: %w", err)
	}
	tlsConfig.Certificates = []tls.Certificate{cert}

	log.Debug("Loaded TLS certificates from PEM values")

	return tlsConfig, nil, nil
}
