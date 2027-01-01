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

	"github.com/k8s-sentinel/sentinel/internal/api"
	"github.com/k8s-sentinel/sentinel/internal/config"
	"github.com/k8s-sentinel/sentinel/internal/guardrails"
	"github.com/k8s-sentinel/sentinel/internal/k8s"
	"github.com/k8s-sentinel/sentinel/internal/metrics"
	"github.com/k8s-sentinel/sentinel/internal/notify"
	"github.com/k8s-sentinel/sentinel/internal/operator"
	"github.com/k8s-sentinel/sentinel/internal/store"
	"github.com/k8s-sentinel/sentinel/internal/web"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	policy := api.DefaultPolicy(cfg.DefaultDryRun)
	var backend k8s.ClusterBackend
	switch cfg.Mode {
	case config.ModeKube:
		kc, err := k8s.NewKubeClient(cfg.Kubeconfig)
		if err != nil {
			logger.Error("failed to initialize kubernetes client", "err", err)
			os.Exit(1)
		}
		backend = kc
	case config.ModeSimulate:
		backend = k8s.NewSimulator(policy)
	default:
		logger.Error("unknown mode (expected simulate or kube)", "mode", cfg.Mode)
		os.Exit(1)
	}

	st := store.New(policy, cfg.MaxAuditEvents)
	guards := guardrails.New()
	reg := metrics.New()
	notifier := notify.New(cfg.WebhookURL, logger)
	ctrl := operator.New(cfg, backend, st, guards, reg, notifier, logger)
	srv := web.NewServer(backend, st, ctrl, guards, reg, logger)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("sentinel dashboard & API listening", "addr", cfg.ListenAddr, "mode", backend.Mode())
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server failed", "err", err)
			stop()
		}
	}()

	_ = ctrl.Run(ctx)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	logger.Info("sentinel shutdown complete")
}
