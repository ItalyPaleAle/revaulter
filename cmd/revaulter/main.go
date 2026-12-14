package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/italypaleale/go-kit/servicerunner"
	"github.com/italypaleale/go-kit/signals"
	slogkit "github.com/italypaleale/go-kit/slog"
	"github.com/italypaleale/go-kit/webhook"
	"go.opentelemetry.io/contrib/exporters/autoexport"

	"github.com/italypaleale/revaulter/cmd/revaulter/backup"
	"github.com/italypaleale/revaulter/cmd/revaulter/healthcheck"
	"github.com/italypaleale/revaulter/cmd/revaulter/migrate"
	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/buildinfo"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	revaultermetrics "github.com/italypaleale/revaulter/internal/metrics"
	"github.com/italypaleale/revaulter/internal/server"
	"github.com/italypaleale/revaulter/internal/updatecheck"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

func main() {
	// Init a logger used for initialization only, to report initialization errors
	initLogger := slog.Default().
		With(slog.String("app", buildinfo.AppName)).
		With(slog.String("version", buildinfo.AppVersion))

	// Load config
	err := loadConfig()
	if err != nil {
		lce, ok := errors.AsType[*loadConfigError](err)
		if ok {
			lce.LogFatal(initLogger)
		} else {
			slogkit.FatalError(initLogger, "Failed to load configuration", err)
			return
		}
	}
	conf := config.Get()

	// Handle sub-commands before any server setup
	if len(os.Args) > 1 {
		switch os.Args[1] {

		// "migrate" runs migrations
		case "migrate":
			migrate.Run(initLogger)
			os.Exit(0)
			return

		// "healthcheck" performs healthchecks on a running server
		case "healthcheck":
			err = healthcheck.Run(os.Args[2:])
			if err != nil {
				slogkit.FatalError(initLogger, "Healthcheck error", err)
				return
			}
			os.Exit(0)
			return

		// "backup" creates a backup of the database
		case "backup":
			backup.RunBackup(initLogger, os.Args[2:])
			os.Exit(0)
			return

		// "restore" restores the database from backup
		case "restore":
			backup.RunRestore(initLogger, os.Args[2:])
			os.Exit(0)
			return
		}
	}

	// Set Gin to Release mode
	gin.SetMode(gin.ReleaseMode)

	// Shutdown functions
	shutdownFns := make([]servicerunner.Service, 0, 3)

	// Get the logger and set it in the context
	log, shutdownFn, err := getLogger(context.Background(), conf)
	if err != nil {
		slogkit.FatalError(initLogger, "Failed to create logger", err)
		return
	}
	slog.SetDefault(log)
	if shutdownFn != nil {
		shutdownFns = append(shutdownFns, shutdownFn)
	}

	// Validate the configuration
	err = processConfig(log, conf)
	if err != nil {
		slogkit.FatalError(log, "Invalid configuration", err)
		return
	}

	log.Info("Starting Revaulter", "build", buildinfo.BuildDescription)

	// Get a context that is canceled when the application receives a termination signal
	// We store the logger in the context too
	ctx := logging.LogToContext(context.Background(), log)
	ctx = signals.SignalContext(ctx)

	// Init the whc object
	var whc webhook.Webhook
	if conf.WebhookUrl != "" {
		whc, err = webhook.NewWebhook(conf.GetWebhookOpts(log.With(slog.String("component", "webhook"))))
		if err != nil {
			slogkit.FatalError(log, "Failed to create webhook client", err)
			return
		}
	}

	// Initialize the database
	connCtx, connCancel := context.WithTimeout(ctx, 20*time.Second)
	dbConn, err := db.Open(connCtx, conf.DatabaseDSN)
	connCancel()
	if err != nil {
		slogkit.FatalError(log, "Failed to open database", err)
		return
	}

	// Run DB migrations
	err = db.RunMigrations(ctx, dbConn, log)
	if err != nil {
		_ = dbConn.Close(ctx)
		slogkit.FatalError(log, "Failed to run database migrations", err)
		return
	}

	shutdownFns = append(shutdownFns, dbConn.Close)

	// Init metrics
	metrics, metricsShutdownFn, err := revaultermetrics.NewRevaulterMetrics(ctx, log)
	if err != nil {
		slogkit.FatalError(log, "Failed to init metrics", err)
		return
	}
	if metricsShutdownFn != nil {
		shutdownFns = append(shutdownFns, metricsShutdownFn)
	}

	// Get the trace exporter
	// If the env var OTEL_TRACES_EXPORTER is empty, we set it to "none"
	if os.Getenv("OTEL_TRACES_EXPORTER") == "" {
		os.Setenv("OTEL_TRACES_EXPORTER", "none")
	}
	traceExporter, err := autoexport.NewSpanExporter(ctx)
	if err != nil {
		slogkit.FatalError(log, "Failed to init trace exporter", err)
		return
	}
	shutdownFns = append(shutdownFns, traceExporter.Shutdown)

	// Create the Francis host which runs the actors that hold short-lived state
	actorsOpts := actors.NewHostOptions{
		Log:     log,
		DB:      dbConn,
		Metrics: metrics,
		// Notifications for new requests are sent as jobs, which are retried when they fail
		Notifier: server.NewWebhookNotifier(whc),
	}

	if !conf.DisableUpdateChecks && updatecheck.IsRelease(buildinfo.AppVersion) {
		actorsOpts.FetchLatestVersion = updatecheck.NewFetcher().LatestRelease
	} else {
		log.Debug("Update checks are disabled")
	}

	actorsHost, err := actors.NewHost(actorsOpts)
	if err != nil {
		slogkit.FatalError(log, "Failed to create the Francis host", err)
		return
	}

	// Create the Server object
	srv, err := server.NewServer(server.NewServerOpts{
		Log:           log,
		Metrics:       metrics,
		TraceExporter: traceExporter,
		DB:            dbConn,
		Actors:        actorsHost,
	})
	if err != nil {
		slogkit.FatalError(log, "Cannot initialize the server", err)
		return
	}

	// The server starts once the Francis host is ready, so actors can be called from the first request
	// The Francis host stops only after the server has drained, as in-flight requests may still call actors
	actorsReady := servicerunner.NewReady()
	serverDrained := servicerunner.NewReady()

	// Run the services
	// This call blocks until the context is canceled, or until one of the services stops
	err = servicerunner.
		NewServiceRunner(
			func(ctx context.Context) error {
				return actorsHost.Run(ctx, actorsReady, serverDrained)
			},
			func(ctx context.Context) error {
				defer serverDrained.Signal()
				return actorsReady.Await(srv.Run)(ctx)
			},
		).
		Run(ctx)
	if err != nil {
		slogkit.FatalError(log, "Failed to run services", err)
		return
	}

	// Invoke all shutdown functions
	// We give these a timeout of 5s
	// We need to ensure that all functions run till completion, so we set WaitAll
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	sr := servicerunner.NewServiceRunner(shutdownFns...)
	sr.WaitAll = true
	err = sr.Run(shutdownCtx)
	if err != nil {
		log.Error("Error shutting down services", slog.Any("error", err))
	}
}
