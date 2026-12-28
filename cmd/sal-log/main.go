package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Frostnovaxd/SAL-log/internal/alerts"
	"github.com/Frostnovaxd/SAL-log/internal/api"
	"github.com/Frostnovaxd/SAL-log/internal/auth"
	"github.com/Frostnovaxd/SAL-log/internal/config"
	"github.com/Frostnovaxd/SAL-log/internal/dedup"
	"github.com/Frostnovaxd/SAL-log/internal/ledger"
	"github.com/Frostnovaxd/SAL-log/internal/manifest"
)

func fatalExit(logger *slog.Logger, notifier alerts.Notifier, eventKey, msg string, err error) {
	logger.Error(msg, "err", err)
	if notifier != nil && notifier.Enabled() {
		alertCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, alertErr := notifier.Notify(
			alertCtx,
			eventKey,
			"[SAL-log] Fatal exit: "+msg,
			fmt.Sprintf("SAL-log exited unexpectedly.\nReason: %s\nError: %v\n", msg, err),
		); alertErr != nil {
			logger.Warn("failed to send fatal exit alert", "err", alertErr)
		}
	}
	os.Exit(1)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	notifier := alerts.NewResendNotifier(alerts.ResendConfig{
		APIKey:   cfg.ResendAPIKey,
		From:     cfg.AlertFrom,
		To:       cfg.AlertTo,
		Cooldown: cfg.AlertCooldown,
	})

	var validator *manifest.Validator
	if os.Getenv("SAL_SCHEMA_PATH") != "" {
		validator, err = manifest.NewValidatorFromFile(cfg.SchemaPath)
	} else {
		validator, err = manifest.NewEmbeddedValidator()
	}
	if err != nil {
		fatalExit(logger, notifier, "fatal_startup_schema", "failed to load event schemas", err)
	}

	var authenticator auth.Authenticator
	switch cfg.AuthMode {
	case config.AuthModeBootstrap:
		authenticator, err = auth.NewBootstrapAuthenticator(cfg.BootstrapToken)
		if err != nil {
			fatalExit(logger, notifier, "fatal_startup_auth", "failed to initialize bootstrap authenticator", err)
		}
	case config.AuthModeGitHubOAuth:
		authenticator = auth.NewGitHubOAuthAuthenticator(cfg.GitHubAPIBaseURL, cfg.GitHubCacheTTL, nil)
	default:
		fatalExit(logger, notifier, "fatal_startup_auth", "unsupported auth mode", fmt.Errorf("%q", cfg.AuthMode))
	}

	limiter := auth.NewRateLimiter(cfg.RateLimitPerMin, cfg.RateLimitBurst)

	rootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tesseraLedger, err := ledger.NewTesseraLedger(rootCtx, ledger.Options{
		LogDir:               cfg.LogDir,
		AntispamDir:          cfg.AntispamDir,
		Origin:               cfg.LogOrigin,
		SigningKey:           cfg.LogSigningKey,
		CheckpointInterval:   cfg.CheckpointInterval,
		AntispamInMemEntries: cfg.AntispamInMemEntries,
	})
	if err != nil {
		fatalExit(logger, notifier, "fatal_startup_ledger", "failed to initialize tessera ledger", err)
	}

	dedupStore, err := dedup.Open(cfg.DedupPath)
	if err != nil {
		fatalExit(logger, notifier, "fatal_startup_dedup", "failed to open dedup index", err)
	}
	backfilled, err := dedupStore.BackfillFromLog(rootCtx, tesseraLedger.LogReader())
	if err != nil {
		fatalExit(logger, notifier, "fatal_startup_dedup_backfill", "failed to backfill dedup index from log tiles", err)
	}
	if backfilled > 0 {
		logger.Info("backfilled dedup index from existing log tiles",
			"backfilled_leaves", backfilled,
			"total_indexed_leaves", dedupStore.IndexedCount(),
		)
	}

	handler := api.NewHandler(validator, tesseraLedger, cfg.MaxBodyBytes).
		WithNotifier(notifier).
		WithDedupStore(dedupStore)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler.Routes(authenticator, limiter),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10, // 16 KiB
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting sal-log server",
			"listen_addr", cfg.ListenAddr,
			"origin", tesseraLedger.Origin(),
			"log_dir", cfg.LogDir,
			"auth_mode", cfg.AuthMode,
			"checkpoint_interval", cfg.CheckpointInterval.String(),
			"max_body_bytes", cfg.MaxBodyBytes,
			"alerts_enabled", notifier.Enabled(),
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	var unexpectedErr error
	select {
	case sig := <-sigCh:
		logger.Info("received shutdown signal", "signal", sig.String())
	case err := <-errCh:
		if err != nil {
			unexpectedErr = err
			logger.Error("http server error", "err", err)
		}
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("http server shutdown error", "err", err)
	}
	if err := dedupStore.Close(); err != nil {
		logger.Error("dedup index close error", "err", err)
	}
	if err := tesseraLedger.Shutdown(shutdownCtx); err != nil {
		fatalExit(logger, notifier, "fatal_shutdown_ledger", "tessera ledger shutdown error", err)
	}
	if unexpectedErr != nil {
		fatalExit(logger, notifier, "fatal_http_server", "http server exited unexpectedly", unexpectedErr)
	}

	logger.Info("sal-log shut down cleanly")
}
