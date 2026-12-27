package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Frostnovaxd/SAL-log/internal/api"
	"github.com/Frostnovaxd/SAL-log/internal/auth"
	"github.com/Frostnovaxd/SAL-log/internal/config"
	"github.com/Frostnovaxd/SAL-log/internal/ledger"
	"github.com/Frostnovaxd/SAL-log/internal/manifest"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	validator, err := manifest.NewValidatorFromFile(cfg.SchemaPath)
	if err != nil {
		logger.Error("failed to load manifest schema", "schema_path", cfg.SchemaPath, "err", err)
		os.Exit(1)
	}

	var authenticator auth.Authenticator
	switch cfg.AuthMode {
	case config.AuthModeBootstrap:
		authenticator, err = auth.NewBootstrapAuthenticator(cfg.BootstrapToken)
		if err != nil {
			logger.Error("failed to initialize bootstrap authenticator", "err", err)
			os.Exit(1)
		}
	case config.AuthModeGitHubOAuth:
		authenticator = auth.NewGitHubOAuthAuthenticator(cfg.GitHubAPIBaseURL, cfg.GitHubCacheTTL, nil)
	default:
		logger.Error("unsupported auth mode", "auth_mode", cfg.AuthMode)
		os.Exit(1)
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
		logger.Error("failed to initialize tessera ledger", "err", err)
		os.Exit(1)
	}

	handler := api.NewHandler(validator, tesseraLedger, cfg.MaxBodyBytes)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler.Routes(authenticator, limiter),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting sal-log server",
			"listen_addr", cfg.ListenAddr,
			"origin", tesseraLedger.Origin(),
			"log_dir", cfg.LogDir,
			"auth_mode", cfg.AuthMode,
			"checkpoint_interval", cfg.CheckpointInterval.String(),
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("received shutdown signal", "signal", sig.String())
	case err := <-errCh:
		if err != nil {
			logger.Error("http server error", "err", err)
		}
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("http server shutdown error", "err", err)
	}
	if err := tesseraLedger.Shutdown(shutdownCtx); err != nil {
		logger.Error("tessera ledger shutdown error", "err", err)
		os.Exit(1)
	}

	logger.Info("sal-log shut down cleanly")
}
