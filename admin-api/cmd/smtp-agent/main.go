// Command smtp-agent runs inside the mail container.
//
// Subcommands:
//
//	serve       control API on loopback, certificate sync, state rendering
//	deliver     pipe transport: forward an intake message to the admin API
//	sink        pipe transport used by the tests: write the message to disk
//	selfsign    write a temporary self-signed certificate
//	healthcheck container health probe
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agent"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/config"
)

// Exit statuses understood by Postfix's pipe(8) transport.
const (
	exitTempFail = 75
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		if err := serve(); err != nil {
			fmt.Fprintf(os.Stderr, "smtp-agent: %v\n", err)
			os.Exit(1)
		}
	case "deliver":
		os.Exit(deliver(os.Args[2:]))
	case "sink":
		os.Exit(sink(os.Args[2:]))
	case "selfsign":
		if err := selfsign(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "smtp-agent: %v\n", err)
			os.Exit(1)
		}
	case "healthcheck":
		os.Exit(healthcheck())
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: smtp-agent <command>

  serve                       run the control API and certificate sync
  deliver <sender> <recipient>  forward an intake message from stdin
  sink <sender> <recipient>     write a message from stdin to the sink directory
  selfsign --host H --dir D    write a temporary self-signed certificate
  healthcheck                  probe the local control API
`)
}

func serve() error {
	cfg, err := config.LoadAgent()
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	a := agent.New(cfg, logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := a.LoadSpec(ctx); err != nil {
		logger.Warn("cannot restore state from spec.json", "err", err)
	}
	go a.CertWatch(ctx)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Info("smtp-agent started", "listen", cfg.Listen, "test_mode", cfg.TestMode)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// pipeConfig loads the configuration for a pipe transport invocation. Postfix
// runs pipe commands with a minimal environment, so the values are also read
// from the file the entrypoint writes (see config.EnvFile).
func pipeConfig() (agent.Config, error) {
	if err := config.LoadEnvFile(config.EnvFile); err != nil {
		return agent.Config{}, err
	}
	return config.LoadAgent()
}

// envelopeArgs accepts either the two arguments Postfix supplies or a single
// recipient when an empty envelope sender collapsed in argv expansion.
func envelopeArgs(args []string) (sender, recipient string, ok bool) {
	switch len(args) {
	case 2:
		return args[0], args[1], true
	case 1:
		return "", args[0], true
	default:
		return "", "", false
	}
}

func deliver(args []string) int {
	sender, recipient, ok := envelopeArgs(args)
	if !ok {
		fmt.Fprintln(os.Stderr, "usage: smtp-agent deliver <sender> <recipient>")
		return exitTempFail
	}
	cfg, err := pipeConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitTempFail
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return agent.Deliver(ctx, cfg, sender, recipient, os.Stdin)
}

func sink(args []string) int {
	sender, recipient, ok := envelopeArgs(args)
	if !ok {
		fmt.Fprintln(os.Stderr, "usage: smtp-agent sink <sender> <recipient>")
		return exitTempFail
	}
	cfg, err := pipeConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitTempFail
	}
	return agent.Sink(cfg, sender, recipient, os.Stdin)
}

func selfsign(args []string) error {
	fs := flag.NewFlagSet("selfsign", flag.ContinueOnError)
	host := fs.String("host", "", "hostname for the certificate")
	dir := fs.String("dir", "", "directory to write mail.crt and mail.key into")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *host == "" || *dir == "" {
		return errors.New("--host and --dir are required")
	}
	return agent.SelfSign(*host, *dir)
}

func healthcheck() int {
	cfg, err := config.LoadAgent()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://"+cfg.Listen+"/v1/health", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "agent health returned %d\n", resp.StatusCode)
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
		fmt.Fprintf(os.Stderr, "agent is %s\n", body.Status)
		return 1
	}
	return 0
}
