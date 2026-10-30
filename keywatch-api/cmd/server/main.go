package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/keywatch/keywatch-api/internal/alerter"
	"github.com/keywatch/keywatch-api/internal/antibot"
	"github.com/keywatch/keywatch-api/internal/api"
	"github.com/keywatch/keywatch-api/internal/config"
	"github.com/keywatch/keywatch-api/internal/github"
	"github.com/keywatch/keywatch-api/internal/ratelimit"
	"github.com/keywatch/keywatch-api/internal/scanner"
	"github.com/keywatch/keywatch-api/internal/store"
	"github.com/keywatch/keywatch-api/internal/verifier"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := store.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("failed to connect to postgres", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := store.Migrate(ctx, pool); err != nil {
		logger.Error("failed to run database migrations", "error", err)
		os.Exit(1)
	}

	rl := ratelimit.NewFromConfig(cfg.RedisAddr, cfg.RedisPassword, cfg.UpstashRESTURL, cfg.UpstashRESTToken)
	rl.SetTrustedProxies(cfg.TrustedProxies)
	defer func() { _ = rl.Close() }()

	// Pipeline: GitHub Poller -> RE2/Entropy Scanner -> Bounded Queue -> SSRF-Safe Verifier -> Outbox Alerter
	verifyQueue := make(chan scanner.VerifyJob, 256)
	sc := scanner.NewService(pool, cfg.KeyHashSalt, verifyQueue, logger)
	vp := verifier.NewWorkerPool(pool, cfg.EncryptionKey, verifyQueue, logger)
	gh := github.NewPoller(cfg.GitHubTokens, sc, logger)
	al := alerter.NewService(pool, cfg.EncryptionKey, logger)
	if cfg.AppEnv == "development" {
		al.SetAllowLocalWebhooks(true)
	}
	ab := antibot.NewGuard(pool, rl.Store(), logger, 0)
	ab.SetTrustedProxies(cfg.TrustedProxies)

	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	var pollerWG sync.WaitGroup
	var verifierWG sync.WaitGroup

	pollerWG.Add(1)
	go func() {
		defer pollerWG.Done()
		ab.StartLogWriter(workerCtx)
	}()

	pollerWG.Add(1)
	go func() {
		defer pollerWG.Done()
		sc.StartRuleReloader(workerCtx, 30*time.Second)
	}()

	pollerWG.Add(1)
	go func() {
		defer pollerWG.Done()
		gh.Start(workerCtx, 24)
	}()

	verifierWG.Add(1)
	go func() {
		defer verifierWG.Done()
		// Drains remaining jobs after verifyQueue is closed.
		vp.Start(context.Background(), 4)
	}()

	pollerWG.Add(1)
	go func() {
		defer pollerWG.Done()
		al.StartOutboxWorker(workerCtx, 2*time.Second)
	}()

	srv := api.NewServer(cfg, pool, al, sc, rl, ab, logger)
	srv.SetTelemetry(gh, vp)
	if err := srv.BootstrapAdmin(ctx); err != nil {
		logger.Error("failed to bootstrap admin user", "error", err)
		os.Exit(1)
	}
	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		logger.Info("keywatch-api listening", "port", cfg.Port, "env", cfg.AppEnv)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down gracefully")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("http shutdown error", "error", err)
	}

	// Stop pollers first, then close verifyQueue so verifier workers drain in-flight jobs.
	cancelWorkers()
	pollerWG.Wait()
	close(verifyQueue)
	verifierWG.Wait()
	logger.Info("all workers drained; exiting")
}
