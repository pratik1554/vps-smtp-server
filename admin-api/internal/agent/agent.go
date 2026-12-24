// Package agent runs inside the mail container. It is the only component that
// touches Postfix, Dovecot and Rspamd state: it renders the credential and DKIM
// files from a specification pushed by the admin API, answers queue and log
// queries, keeps the TLS certificate in sync with Caddy, and forwards intake
// mail to the admin API.
//
// It listens on loopback only and requires a bearer token, so it is reachable
// from the other containers on the host network and from nowhere else.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/disk"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
)

// Config is the agent's runtime configuration.
type Config struct {
	Listen        string // loopback address, e.g. 127.0.0.1:9081
	Token         string
	StateDir      string // where spec.json is kept
	PostfixDir    string
	PostfixQueue  string
	DovecotUsers  string
	RspamdConfDir string
	RspamdAddr    string // milter address, e.g. 127.0.0.1:11332
	DKIMDir       string
	MailLog       string
	CaddyDataDir  string
	TLSHost       string
	TLSDir        string
	RspamdUser    string
	RspamdGroup   string
	AdminAPIURL   string
	InternalToken string
	SinkDir       string
	CertInterval  time.Duration
	TestMode      bool
	// DiskWarnPercent is the fill percentage at which the disk checks fail.
	DiskWarnPercent float64
}

// Agent serves the control API and owns the rendered files.
type Agent struct {
	cfg Config
	log *slog.Logger

	mu         sync.Mutex
	deliveries *deliveryReader
}

// New builds an agent.
func New(cfg Config, log *slog.Logger) *Agent {
	if cfg.CertInterval <= 0 {
		cfg.CertInterval = 30 * time.Second
	}
	return &Agent{cfg: cfg, log: log}
}

// Handler returns the HTTP handler with authentication applied.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", a.auth(a.handleHealth))
	mux.HandleFunc("PUT /v1/state", a.auth(a.handleState))
	mux.HandleFunc("POST /v1/dkim/keys", a.auth(a.handleEnsureKey))
	mux.HandleFunc("GET /v1/queue", a.auth(a.handleQueue))
	mux.HandleFunc("DELETE /v1/queue/{id}", a.auth(a.handleQueueDelete))
	mux.HandleFunc("POST /v1/queue/flush", a.auth(a.handleQueueFlush))
	mux.HandleFunc("GET /v1/logs", a.auth(a.handleLogs))
	mux.HandleFunc("GET /v1/delivery", a.auth(a.handleDelivery))
	return mux
}

func (a *Agent) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !httpx.TokenMatches(httpx.Bearer(r), a.cfg.Token) {
			httpx.WriteError(w, http.StatusUnauthorized, "invalid or missing bearer token")
			return
		}
		next(w, r)
	}
}

// LoadSpec re-applies the last specification pushed by the admin API, so that a
// restarted container renders the same files even before the API reconnects.
func (a *Agent) LoadSpec(ctx context.Context) error {
	data, err := os.ReadFile(filepath.Join(a.cfg.StateDir, "spec.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st agentapi.State
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	res, err := a.Apply(ctx, st)
	if err != nil {
		return err
	}
	a.log.Info("restored state from spec.json",
		"users", len(st.Users), "domains", len(st.Domains), "warnings", res.Warnings)
	return nil
}

// Apply renders every file the specification implies and reloads the services
// whose input changed. It is idempotent: unchanged files are not rewritten and
// unchanged services are not reloaded.
func (a *Agent) Apply(ctx context.Context, st agentapi.State) (agentapi.ApplyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	var res agentapi.ApplyResult

	if err := a.saveSpec(st); err != nil {
		return res, err
	}

	usersChanged, err := a.renderUsers(st.Users)
	if err != nil {
		return res, err
	}
	res.UsersChanged = usersChanged
	if usersChanged {
		if err := a.reloadDovecot(ctx); err != nil {
			res.Warnings = append(res.Warnings, "dovecot reload: "+err.Error())
		}
	}

	fromAuthChanged, err := a.renderFromAuth(st.Users)
	if err != nil {
		return res, err
	}
	res.FromAuthChanged = fromAuthChanged

	domainsChanged, keys, warnings, err := a.renderDomains(st.Domains)
	if err != nil {
		return res, err
	}
	res.DomainsChanged = domainsChanged
	res.Keys = keys
	res.Warnings = append(res.Warnings, warnings...)
	if domainsChanged {
		if err := a.reloadPostfix(ctx); err != nil {
			res.Warnings = append(res.Warnings, "postfix reload: "+err.Error())
		}
	}

	return res, nil
}

func (a *Agent) saveSpec(st agentapi.State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(a.cfg.StateDir, "spec.json"), data, 0o600)
}

// --- HTTP handlers ----------------------------------------------------------

func (a *Agent) handleHealth(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, a.health(r.Context()))
}

func (a *Agent) handleState(w http.ResponseWriter, r *http.Request) {
	var st agentapi.State
	if err := httpx.DecodeJSON(w, r, &st, 1<<20); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := a.Apply(r.Context(), st)
	if err != nil {
		a.log.Error("cannot apply state", "err", err)
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (a *Agent) handleEnsureKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain   string `json:"domain"`
		Selector string `json:"selector"`
	}
	if err := httpx.DecodeJSON(w, r, &req, 1<<16); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := a.EnsureKey(req.Domain, req.Selector)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, info)
}

func (a *Agent) handleQueue(w http.ResponseWriter, r *http.Request) {
	entries, err := a.queue(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []agentapi.QueueEntry{}
	}
	httpx.WriteJSON(w, http.StatusOK, entries)
}

func (a *Agent) handleQueueDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.deleteQueue(r.Context(), r.PathValue("id")); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Agent) handleQueueFlush(w http.ResponseWriter, r *http.Request) {
	if err := a.flushQueue(r.Context()); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (a *Agent) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines := 200
	if v := r.URL.Query().Get("lines"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 5000 {
			lines = n
		}
	}
	out, err := tailFile(a.cfg.MailLog, lines)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"lines": out})
}

// handleDelivery returns the per-recipient delivery results Postfix logged
// since the previous call. The admin API turns them into delivery events.
func (a *Agent) handleDelivery(w http.ResponseWriter, r *http.Request) {
	limit := 500
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 5000 {
			limit = n
		}
	}
	events, err := a.delivery(limit)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if events == nil {
		events = []agentapi.DeliveryEvent{}
	}
	httpx.WriteJSON(w, http.StatusOK, events)
}

// --- helpers ----------------------------------------------------------------

func (a *Agent) health(ctx context.Context) agentapi.Health {
	checks := []agentapi.Check{}

	if err := a.postfixStatus(ctx); err != nil {
		checks = append(checks, agentapi.Check{Name: "postfix", OK: false, Detail: err.Error()})
	} else {
		checks = append(checks, agentapi.Check{Name: "postfix", OK: true})
	}

	authSocket := filepath.Join(a.cfg.PostfixQueue, "private", "auth")
	if _, err := os.Stat(authSocket); err != nil {
		checks = append(checks, agentapi.Check{Name: "dovecot-auth", OK: false, Detail: err.Error()})
	} else {
		checks = append(checks, agentapi.Check{Name: "dovecot-auth", OK: true})
	}

	if conn, err := net.DialTimeout("tcp", a.cfg.RspamdAddr, 2*time.Second); err != nil {
		checks = append(checks, agentapi.Check{Name: "rspamd-milter", OK: false, Detail: err.Error()})
	} else {
		conn.Close()
		checks = append(checks, agentapi.Check{Name: "rspamd-milter", OK: true})
	}

	checks = append(checks, a.certificateCheck())

	disks := []agentapi.DiskUsage{}
	for _, target := range []struct{ label, path string }{
		{"disk-queue", a.cfg.PostfixQueue},
		{"disk-log", filepath.Dir(a.cfg.MailLog)},
		{"disk-dkim", a.cfg.DKIMDir},
	} {
		if target.path == "" {
			continue
		}
		u, err := disk.Stat(target.path)
		if err != nil {
			checks = append(checks, agentapi.Check{Name: target.label, OK: false, Detail: err.Error()})
			continue
		}
		disks = append(disks, agentapi.DiskUsage{
			Path:        u.Path,
			UsedPercent: u.UsedPercent,
			FreeBytes:   u.FreeBytes,
			TotalBytes:  u.TotalBytes,
		})
		ok := !disk.Warn(u, a.cfg.DiskWarnPercent)
		detail := fmt.Sprintf("%.1f%% used, %s free", u.UsedPercent, disk.FormatBytes(u.FreeBytes))
		if !ok {
			detail += fmt.Sprintf(" (warning at %.0f%%)", a.cfg.DiskWarnPercent)
		}
		checks = append(checks, agentapi.Check{Name: target.label, OK: ok, Detail: detail})
	}

	status := "ok"
	for _, c := range checks {
		if !c.OK {
			status = "degraded"
			break
		}
	}
	return agentapi.Health{Status: status, Checks: checks, Disks: disks}
}
