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

	"github.com/dependencytrack/grype-analyzer/server/internal/api"
	"github.com/dependencytrack/grype-analyzer/server/internal/config"
	"github.com/dependencytrack/grype-analyzer/server/internal/db"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load()
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	slog.Info("starting grype server", "config", cfg.Redacted())

	if err := os.MkdirAll(cfg.DBDir, 0o700); err != nil {
		slog.Error("unable to create vulnerability DB directory", "dir", cfg.DBDir, "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	manager, err := db.New(ctx, db.Config{
		DBDir:          cfg.DBDir,
		AutoUpdate:     cfg.AutoUpdate,
		UpdateInterval: cfg.UpdateInterval,
		MaxBuiltAge:    cfg.MaxBuiltAge,
		Logger:         slog.Default(),
	})
	if err != nil {
		slog.Error("unable to start: vulnerability database unavailable", "error", err)
		os.Exit(1)
	}

	server := &http.Server{
		Addr:              cfg.Addr,
		Handler:           api.New(manager, cfg.Token, slog.Default()),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", cfg.Addr)
		errCh <- server.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("HTTP server failed", "error", err)
			_ = manager.Close()
			os.Exit(1)
		}
	case <-ctx.Done():
		slog.Info("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Warn("graceful shutdown failed", "error", err)
	}
	if err := manager.Close(); err != nil {
		slog.Warn("unable to close vulnerability DB", "error", err)
	}
	slog.Info("grype server stopped")
}
