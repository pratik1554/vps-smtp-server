// Command smtp-admin runs the admin REST API and the Postfix policy service.
//
// It listens on loopback only; Caddy terminates TLS in front of the API, and
// Postfix reaches the policy service over loopback.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentclient"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/api"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/config"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/policy"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/webhook"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			os.Exit(healthcheck())
		case "snapshot":
			if err := snapshot(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "smtp-admin snapshot: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "smtp-admin: %v\n", err)
		os.Exit(1)
	}
}

// snapshot writes a transactionally consistent copy of the state database:
//
//	smtp-admin snapshot <state-dir> <output|->
//
// backup.sh runs it inside the admin container so the archive never contains a
// torn copy of a live SQLite database.
func snapshot(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: smtp-admin snapshot <state-dir> <output|->")
	}
	if args[1] == "-" {
		return store.SnapshotTo(args[0], os.Stdout)
	}
	f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := store.SnapshotTo(args[0], f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}

func run() error {
	cfg, err := config.LoadAdmin()
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := store.Open(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("open state: %w", err)
	}
	defer st.Close()

	ag := agentclient.New(cfg.AgentURL, cfg.AgentToken)
	wh := webhook.NewService(st, logger, webhook.Options{
		Timeout:     cfg.WebhookTimeout,
		MaxAttempts: cfg.WebhookMaxAttempts,
		RetryBase:   cfg.WebhookRetryBase,
		RetryMax:    cfg.WebhookRetryMax,
	})
	pol := policy.New(st, logger, policy.Options{
		Hostname: cfg.SMTPHostname,
		OnEvent: func(eventType string, data any) {
			if err := wh.Emit(eventType, data); err != nil {
				logger.Warn("cannot queue webhook event", "event", eventType, "err", err)
			}
		},
	})
	srv := api.New(api.Config{
		AdminToken:            cfg.AdminToken,
		InternalToken:         cfg.InternalToken,
		SMTPHostname:          cfg.SMTPHostname,
		PrimaryDomain:         cfg.PrimaryDomain,
		PublicIP:              cfg.PublicIP,
		SelectorPrefix:        cfg.SelectorPrefix,
		DefaultQuota:          cfg.DefaultQuota,
		RateLimitPerMinute:    cfg.RateLimitPerMinute,
		BounceCorrelationDays: cfg.BounceCorrelationDays,
		StateDir:              cfg.StateDir,
		DiskWarnPercent:       cfg.DiskWarnPercent,
		Webhooks:              wh,
	}, st, ag, pol.Metrics(), logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	apiListener, err := net.Listen("tcp", cfg.APIListen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.APIListen, err)
	}
	policyListener, err := net.Listen("tcp", cfg.PolicyListen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.PolicyListen, err)
	}

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() { errCh <- pol.Serve(policyListener) }()
	go func() {
		if err := httpServer.Serve(apiListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	go reconcileLoop(ctx, srv, st, logger, cfg.RetentionDays)
	go wh.Run(ctx)

	logger.Info("smtp-admin started",
		"api", cfg.APIListen, "policy", cfg.PolicyListen, "state", cfg.StateDir)

	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err := <-errCh:
		if err != nil {
			return err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	_ = policyListener.Close()

	if err := st.Flush(); err != nil {
		logger.Error("cannot flush send counters", "err", err)
	}
	return nil
}

// reconcileLoop keeps the mail container in step with the stored state. It also
// repairs anything that was missed while the agent was restarting, persists
// the daily send counters so that a restart does not reset a quota, and prunes
// intake records past the retention period.
func reconcileLoop(ctx context.Context, srv *api.Server, st *store.Store, logger *slog.Logger, retentionDays int) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	lastPrune := time.Time{}
	for {
		if err := srv.Reconcile(ctx); err != nil {
			logger.Warn("cannot push state to the mail agent", "err", err)
		}
		if err := srv.SyncDelivery(ctx); err != nil {
			logger.Debug("cannot read delivery events", "err", err)
		}
		st.PruneCounters(time.Now(), 7)
		if retentionDays > 0 && time.Since(lastPrune) > time.Hour {
			lastPrune = time.Now()
			removed, err := st.PruneRecords(time.Now(), retentionDays)
			switch {
			case err != nil:
				logger.Warn("cannot prune old intake records", "err", err)
			case removed > 0:
				logger.Info("pruned expired intake records", "removed", removed, "retention_days", retentionDays)
			}
		}
		if err := st.Flush(); err != nil {
			logger.Warn("cannot persist send counters", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func healthcheck() int {
	cfg, err := config.LoadAdmin()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://"+cfg.APIListen+"/healthz", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+cfg.AdminToken)

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthz returned %d\n", resp.StatusCode)
		return 1
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if body.Status != "ok" {
		fmt.Fprintf(os.Stderr, "admin api is %s\n", body.Status)
		return 1
	}
	return 0
}
