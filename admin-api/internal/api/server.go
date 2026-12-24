// Package api implements the admin REST API, the inbound intake endpoint and
// the reconciliation loop that keeps the mail container in step with the state
// held here.
//
// The API is the source of truth for accounts, domains, quotas and DKIM key
// metadata. The mail agent renders files from a specification pushed to it, so
// nothing in the mail container has to be edited by hand.
package api

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentclient"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/dashboard"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/disk"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/policy"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/validate"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/webhook"
)

// Config is the API's static configuration.
type Config struct {
	AdminToken     string
	InternalToken  string
	SMTPHostname   string
	PrimaryDomain  string
	PublicIP       string
	SelectorPrefix string
	DefaultQuota   model.Quota
	// RateLimitPerMinute caps requests per client IP per minute. Zero
	// disables the limiter.
	RateLimitPerMinute int
	// BounceCorrelationDays is how far back a bounce notification may look
	// for a matching delivery record. Zero means the default of 30 days.
	BounceCorrelationDays int
	// StateDir is where the SQLite database lives; its filesystem is checked
	// against DiskWarnPercent.
	StateDir string
	// DiskWarnPercent marks a filesystem as too full when it reaches this
	// percentage. Zero disables the warning.
	DiskWarnPercent float64
	// Webhooks is the durable webhook service; nil disables event fanout and
	// test delivery (the management API and store still work).
	Webhooks *webhook.Service
}

// syncStatus is the outcome of the last reconciliation with the mail agent.
type syncStatus struct {
	At       time.Time         `json:"at"`
	OK       bool              `json:"ok"`
	Error    string            `json:"error,omitempty"`
	Warnings []string          `json:"warnings,omitempty"`
	Keys     map[string]string `json:"keys,omitempty"`
}

// Server serves the admin API.
type Server struct {
	cfg      Config
	st       *store.Store
	ag       *agentclient.Client
	metrics  *policy.Metrics
	log      *slog.Logger
	limiter  *rateLimiter
	webhooks *webhook.Service

	reconcileMu sync.Mutex
	syncMu      sync.Mutex
	sync        syncStatus
}

// New builds the API server.
func New(cfg Config, st *store.Store, ag *agentclient.Client, metrics *policy.Metrics, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, st: st, ag: ag, metrics: metrics, log: log, webhooks: cfg.Webhooks}
	if cfg.RateLimitPerMinute > 0 {
		s.limiter = newRateLimiter(cfg.RateLimitPerMinute)
	}
	return s
}

// Handler returns the HTTP handler. Everything except the liveness probe
// requires a bearer credential: the admin token (full access) or a scoped API
// key. The intake endpoint uses its own shared secret, because the mail agent
// is not an administrator.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /livez", s.handleLive)
	// The static dashboard is unauthenticated by necessity; every API call it
	// makes still carries a bearer token and is checked by auth below.
	mux.Handle("GET /{$}", dashboard.Handler())
	mux.Handle("GET /assets/{name}", dashboard.Handler())
	mux.HandleFunc("GET /healthz", s.auth(scopeRead, s.handleHealth))
	mux.HandleFunc("GET /metrics", s.auth(scopeRead, s.handleMetrics))
	mux.HandleFunc("GET /v1/me", s.auth(scopeRead, s.handleMe))

	mux.HandleFunc("GET /v1/users", s.auth(scopeRead, s.handleListUsers))
	mux.HandleFunc("POST /v1/users", s.auth(scopeWrite, s.handleCreateUser))
	mux.HandleFunc("PUT /v1/users/{username}", s.auth(scopeWrite, s.handleUpdateUser))
	mux.HandleFunc("DELETE /v1/users/{username}", s.auth(scopeWrite, s.handleDeleteUser))
	mux.HandleFunc("POST /v1/users/{username}/password", s.auth(scopeWrite, s.handleRotatePassword))

	mux.HandleFunc("GET /v1/domains", s.auth(scopeRead, s.handleListDomains))
	mux.HandleFunc("POST /v1/domains", s.auth(scopeWrite, s.handleCreateDomain))
	mux.HandleFunc("GET /v1/domains/{domain}", s.auth(scopeRead, s.handleGetDomain))
	mux.HandleFunc("DELETE /v1/domains/{domain}", s.auth(scopeWrite, s.handleDeleteDomain))
	mux.HandleFunc("PUT /v1/domains/{domain}/quota", s.auth(scopeWrite, s.handleSetQuota))
	mux.HandleFunc("GET /v1/domains/{domain}/dns", s.auth(scopeRead, s.handleDomainDNS))
	mux.HandleFunc("GET /v1/domains/{domain}/verify", s.auth(scopeRead, s.handleDomainVerify))
	mux.HandleFunc("POST /v1/domains/{domain}/dkim/prepare", s.auth(scopeWrite, s.handleDKIMPrepare))
	mux.HandleFunc("POST /v1/domains/{domain}/dkim/activate", s.auth(scopeWrite, s.handleDKIMActivate))

	mux.HandleFunc("GET /v1/queue", s.auth(scopeRead, s.handleQueue))
	mux.HandleFunc("DELETE /v1/queue/{id}", s.auth(scopeWrite, s.handleQueueDelete))
	mux.HandleFunc("POST /v1/queue/flush", s.auth(scopeWrite, s.handleQueueFlush))
	mux.HandleFunc("GET /v1/logs", s.auth(scopeRead, s.handleLogs))

	mux.HandleFunc("GET /v1/bounces", s.auth(scopeRead, s.handleBounces))
	mux.HandleFunc("GET /v1/suppressions", s.auth(scopeRead, s.handleSuppressions))
	mux.HandleFunc("POST /v1/suppressions", s.auth(scopeWrite, s.handleCreateSuppression))
	mux.HandleFunc("DELETE /v1/suppressions/{email}", s.auth(scopeWrite, s.handleDeleteSuppression))
	mux.HandleFunc("GET /v1/dmarc/reports", s.auth(scopeRead, s.handleDMARCReports))
	mux.HandleFunc("GET /v1/inbound", s.auth(scopeRead, s.handleInboundList))
	mux.HandleFunc("GET /v1/inbound/{id}/raw", s.auth(scopeRead, s.handleInboundRaw))

	mux.HandleFunc("GET /v1/messages", s.auth(scopeRead, s.handleMessages))
	mux.HandleFunc("GET /v1/messages/{id}", s.auth(scopeRead, s.handleMessage))
	mux.HandleFunc("GET /v1/messages/{id}/events", s.auth(scopeRead, s.handleMessageEvents))
	mux.HandleFunc("GET /v1/stats/delivery", s.auth(scopeRead, s.handleDeliveryStats))
	mux.HandleFunc("GET /v1/stats/domains", s.auth(scopeRead, s.handleDomainStats))

	mux.HandleFunc("GET /v1/api-keys", s.auth(scopeAdmin, s.handleListAPIKeys))
	mux.HandleFunc("POST /v1/api-keys", s.auth(scopeAdmin, s.handleCreateAPIKey))
	mux.HandleFunc("DELETE /v1/api-keys/{id}", s.auth(scopeAdmin, s.handleDeleteAPIKey))

	mux.HandleFunc("GET /v1/webhook-events", s.auth(scopeRead, s.handleWebhookEvents))
	mux.HandleFunc("GET /v1/webhooks", s.auth(scopeRead, s.handleListWebhooks))
	mux.HandleFunc("POST /v1/webhooks", s.auth(scopeWrite, s.handleCreateWebhook))
	mux.HandleFunc("GET /v1/webhooks/{id}", s.auth(scopeRead, s.handleGetWebhook))
	mux.HandleFunc("PUT /v1/webhooks/{id}", s.auth(scopeWrite, s.handleUpdateWebhook))
	mux.HandleFunc("DELETE /v1/webhooks/{id}", s.auth(scopeWrite, s.handleDeleteWebhook))
	mux.HandleFunc("POST /v1/webhooks/{id}/rotate-secret", s.auth(scopeWrite, s.handleRotateWebhookSecret))
	mux.HandleFunc("POST /v1/webhooks/{id}/test", s.auth(scopeWrite, s.handleTestWebhook))
	mux.HandleFunc("GET /v1/webhook-deliveries", s.auth(scopeRead, s.handleListWebhookDeliveries))
	mux.HandleFunc("GET /v1/webhook-deliveries/{id}", s.auth(scopeRead, s.handleGetWebhookDelivery))
	mux.HandleFunc("POST /v1/webhook-deliveries/{id}/retry", s.auth(scopeWrite, s.handleRetryWebhookDelivery))

	mux.HandleFunc("POST /v1/sync", s.auth(scopeWrite, s.handleSync))
	mux.HandleFunc("POST /internal/v1/inbound", s.handleInbound)

	if s.limiter != nil {
		return s.limiter.wrap(mux)
	}
	return mux
}

// Credential scopes. The admin token has every scope; an API key carries the
// scopes it was created with.
const (
	scopeRead  = "read"
	scopeWrite = "write"
	scopeAdmin = "admin"
)

// authInfo is stored in the request context by auth for handlers such as
// /v1/me that need to describe the caller.
type authInfo struct {
	Name   string   `json:"name"`
	KeyID  string   `json:"key_id,omitempty"`
	Scopes []string `json:"scopes"`
	APIKey bool     `json:"api_key"`
}

type authInfoKey struct{}

// auth wraps a handler with bearer authentication and scope checking.
func (s *Server) auth(scope string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := httpx.Bearer(r)
		if token == "" {
			httpx.WriteError(w, http.StatusUnauthorized, "invalid or missing bearer token")
			return
		}
		if httpx.TokenMatches(token, s.cfg.AdminToken) {
			info := authInfo{Name: "admin token", Scopes: []string{scopeRead, scopeWrite, scopeAdmin}}
			next(w, r.WithContext(context.WithValue(r.Context(), authInfoKey{}, info)))
			return
		}
		key, ok := s.st.APIKeyByHash(store.HashToken(token))
		if !ok {
			httpx.WriteError(w, http.StatusUnauthorized, "invalid or missing bearer token")
			return
		}
		if !hasScope(key.Scopes, scope) {
			httpx.WriteError(w, http.StatusForbidden, "this API key does not have the "+scope+" scope")
			return
		}
		s.st.TouchAPIKey(key.ID)
		info := authInfo{Name: key.Name, KeyID: key.ID, Scopes: key.Scopes, APIKey: true}
		next(w, r.WithContext(context.WithValue(r.Context(), authInfoKey{}, info)))
	}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	info, _ := r.Context().Value(authInfoKey{}).(authInfo)
	if info.Scopes == nil {
		info.Scopes = []string{}
	}
	httpx.WriteJSON(w, http.StatusOK, info)
}

// hasScope reports whether a key may use a scope. The admin scope implies the
// others, and write implies read.
func hasScope(scopes []string, want string) bool {
	for _, s := range scopes {
		switch s {
		case scopeAdmin:
			return true
		case scopeWrite:
			if want == scopeRead || want == scopeWrite {
				return true
			}
		case want:
			return true
		}
	}
	return false
}

// --- per-IP rate limiting ---------------------------------------------------
//
// The admin API is token-authenticated, but a stolen or guessed token should
// not be able to hammer it, and an unauthenticated flood should not be free
// either. The limiter is a fixed window per client IP. The intake endpoint is
// exempt: it is called by the mail agent for every bounce, and deferring mail
// because the limiter said no would lose bounces.

type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	count int
}

func newRateLimiter(perMinute int) *rateLimiter {
	return &rateLimiter{limit: perMinute, window: time.Minute, hits: map[string]*rateWindow{}}
}

func (l *rateLimiter) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/internal/") {
			next.ServeHTTP(w, r)
			return
		}
		if retryAfter, ok := l.allow(clientIP(r)); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			httpx.WriteError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allow records one request for ip and reports whether it is within the
// limit. When it is not, it returns how long the caller should wait.
func (l *rateLimiter) allow(ip string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	// Bound the map: a flood from many addresses must not grow it without
	// limit. Expired windows are dropped on the way through.
	if len(l.hits) > 10000 {
		for k, win := range l.hits {
			if now.Sub(win.start) >= l.window {
				delete(l.hits, k)
			}
		}
	}

	win, ok := l.hits[ip]
	if !ok || now.Sub(win.start) >= l.window {
		l.hits[ip] = &rateWindow{start: now, count: 1}
		return 0, true
	}
	if win.count >= l.limit {
		return l.window - now.Sub(win.start), false
	}
	win.count++
	return 0, true
}

// clientIP returns the client address for rate limiting. Behind Caddy the
// peer is always loopback, so the first X-Forwarded-For hop is the real
// client; without a proxy the connection address is used.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
			return strings.TrimSpace(first)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// --- reconciliation ---------------------------------------------------------

// desiredState is the specification the mail agent renders its files from.
//
// A user with an empty Domains list may use any registered sending domain, so
// the effective list sent to the agent is resolved here: for each enabled
// account, every registered domain that the account allows (exact or
// subdomain match). The list is sorted because the store returns domains
// sorted and the agent renders it deterministically.
func (s *Server) desiredState() agentapi.State {
	st := agentapi.State{Users: []agentapi.User{}, Domains: []agentapi.DomainState{}}
	domains := s.st.Domains()
	for _, u := range s.st.Users() {
		if !u.Enabled {
			continue
		}
		allowed := make([]string, 0, len(domains))
		for _, d := range domains {
			if u.AllowsDomain(d.Name) {
				allowed = append(allowed, d.Name)
			}
		}
		st.Users = append(st.Users, agentapi.User{
			Username: u.Username,
			Hash:     u.Hash,
			Domains:  allowed,
		})
	}
	for _, d := range domains {
		ds := agentapi.DomainState{Domain: d.Name}
		if k := d.ActiveKey(); k != nil {
			ds.ActiveSelector = k.Selector
		}
		if k := d.PendingKey(); k != nil {
			ds.PendingSelector = k.Selector
		}
		st.Domains = append(st.Domains, ds)
	}
	return st
}

// Reconcile pushes the desired state to the mail agent and records what the
// agent reports back. It is safe to call concurrently and is idempotent, so it
// runs after every change and periodically as a repair loop.
func (s *Server) Reconcile(ctx context.Context) error {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()

	res, err := s.ag.Apply(ctx, s.desiredState())
	status := syncStatus{At: time.Now().UTC()}
	if err != nil {
		status.Error = err.Error()
		s.setSync(status)
		return err
	}

	status.OK = true
	status.Warnings = res.Warnings
	status.Keys = map[string]string{}

	reported := map[string]agentapi.KeyInfo{}
	for _, k := range res.Keys {
		reported[k.Domain+"/"+k.Selector] = k
	}
	for _, d := range s.st.Domains() {
		// Only the keys the agent is supposed to use are compared; retired
		// keys stay in the record for reference but are not expected on disk
		// in the agent's report.
		for _, k := range []*model.DKIMKey{d.ActiveKey(), d.PendingKey()} {
			if k == nil {
				continue
			}
			id := d.Name + "/" + k.Selector
			info, ok := reported[id]
			switch {
			case !ok:
				status.Keys[id] = "missing"
			case info.DNSTxt != k.DNSTxt:
				status.Keys[id] = "mismatch"
			default:
				status.Keys[id] = "ok"
			}
		}
	}

	s.setSync(status)
	return nil
}

func (s *Server) setSync(status syncStatus) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	s.sync = status
}

func (s *Server) snapshotSync() syncStatus {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.sync
}

// --- health and metrics -----------------------------------------------------

func (s *Server) handleLive(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	agentHealth, agentErr := s.ag.Health(r.Context())
	sync := s.snapshotSync()

	status := "ok"
	if agentErr != nil || agentHealth.Status != "ok" || !sync.OK {
		status = "degraded"
	}
	for _, state := range sync.Keys {
		if state != "ok" {
			status = "degraded"
		}
	}

	body := map[string]any{
		"status":   status,
		"agent":    agentHealth,
		"sync":     sync,
		"webhooks": s.st.WebhookStats(),
	}
	if agentErr != nil {
		body["agent_error"] = agentErr.Error()
	}
	if s.cfg.StateDir != "" {
		u, err := disk.Stat(s.cfg.StateDir)
		if err != nil {
			status = "degraded"
			body["disk_error"] = err.Error()
		} else {
			body["disk"] = u
			if disk.Warn(u, s.cfg.DiskWarnPercent) {
				status = "degraded"
			}
		}
		body["status"] = status
	}
	httpx.WriteJSON(w, http.StatusOK, body)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	requests, decisions := s.metrics.Snapshot()
	stats := s.st.Stats()

	var b strings.Builder
	b.WriteString("# HELP vpssmtp_policy_requests_total Policy requests received from Postfix.\n")
	b.WriteString("# TYPE vpssmtp_policy_requests_total counter\n")
	fmt.Fprintf(&b, "vpssmtp_policy_requests_total %d\n", requests)

	b.WriteString("# HELP vpssmtp_policy_decisions_total Policy decisions by kind.\n")
	b.WriteString("# TYPE vpssmtp_policy_decisions_total counter\n")
	for name, n := range decisions {
		fmt.Fprintf(&b, "vpssmtp_policy_decisions_total{kind=%q} %d\n", name, n)
	}

	b.WriteString("# HELP vpssmtp_records Records held by the admin API.\n")
	b.WriteString("# TYPE vpssmtp_records gauge\n")
	for kind, n := range map[string]int{
		"users":              stats.Users,
		"domains":            stats.Domains,
		"suppressions":       stats.Suppressions,
		"bounces":            stats.Bounces,
		"dmarc_reports":      stats.DMARCReports,
		"inbound":            stats.Inbound,
		"messages":           stats.Messages,
		"events":             stats.Events,
		"webhooks":           stats.Webhooks,
		"webhook_deliveries": stats.Deliveries,
	} {
		fmt.Fprintf(&b, "vpssmtp_records{kind=%q} %d\n", kind, n)
	}

	wstats := s.st.WebhookStats()
	b.WriteString("# HELP vpssmtp_webhook_endpoints Configured webhook endpoints.\n")
	b.WriteString("# TYPE vpssmtp_webhook_endpoints gauge\n")
	fmt.Fprintf(&b, "vpssmtp_webhook_endpoints{state=%q} %d\n", "enabled", wstats.EnabledEndpoints)
	fmt.Fprintf(&b, "vpssmtp_webhook_endpoints{state=%q} %d\n", "disabled", wstats.Endpoints-wstats.EnabledEndpoints)
	b.WriteString("# HELP vpssmtp_webhook_deliveries Webhook deliveries by state.\n")
	b.WriteString("# TYPE vpssmtp_webhook_deliveries gauge\n")
	fmt.Fprintf(&b, "vpssmtp_webhook_deliveries{state=%q} %d\n", model.WebhookStatusPending, wstats.PendingDeliveries)
	fmt.Fprintf(&b, "vpssmtp_webhook_deliveries{state=%q} %d\n", model.WebhookStatusDead, wstats.DeadDeliveries)
	fmt.Fprintf(&b, "vpssmtp_webhook_deliveries{state=%q} %d\n", model.WebhookStatusSucceeded, wstats.SucceededDeliveries)

	disks := []disk.Usage{}
	if s.cfg.StateDir != "" {
		if u, err := disk.Stat(s.cfg.StateDir); err == nil {
			disks = append(disks, u)
		}
	}
	if health, err := s.ag.Health(r.Context()); err == nil {
		for _, d := range health.Disks {
			disks = append(disks, disk.Usage{
				Path:        d.Path,
				UsedPercent: d.UsedPercent,
				FreeBytes:   d.FreeBytes,
				TotalBytes:  d.TotalBytes,
			})
		}
	}
	b.WriteString("# HELP vpssmtp_disk_used_percent Percentage of the filesystem used, counting space unavailable to new writers.\n")
	b.WriteString("# TYPE vpssmtp_disk_used_percent gauge\n")
	for _, u := range disks {
		fmt.Fprintf(&b, "vpssmtp_disk_used_percent{path=%q} %g\n", u.Path, u.UsedPercent)
	}
	b.WriteString("# HELP vpssmtp_disk_free_bytes Bytes still available on the filesystem.\n")
	b.WriteString("# TYPE vpssmtp_disk_free_bytes gauge\n")
	for _, u := range disks {
		fmt.Fprintf(&b, "vpssmtp_disk_free_bytes{path=%q} %d\n", u.Path, u.FreeBytes)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	if err := s.Reconcile(r.Context()); err != nil {
		httpx.WriteJSON(w, http.StatusBadGateway, map[string]any{
			"error": err.Error(),
			"sync":  s.snapshotSync(),
		})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.snapshotSync())
}

// --- helpers ----------------------------------------------------------------

// emit queues a webhook event. Delivery is asynchronous and failures are
// logged without failing the API call that produced the event.
func (s *Server) emit(eventType string, data any) {
	if s.webhooks == nil {
		return
	}
	if err := s.webhooks.Emit(eventType, data); err != nil && s.log != nil {
		s.log.Warn("cannot queue webhook event", "event", eventType, "err", err)
	}
}

func limitParam(r *http.Request, def, max int) int {
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= max {
			return n
		}
	}
	return def
}

// normalizeDomains lowercases and validates a list of sender domains.
func normalizeDomains(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, d := range in {
		name := model.NormalizeDomain(d)
		if name == "" {
			continue
		}
		if err := validate.Domain(name); err != nil {
			return nil, err
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out, nil
}

func validateQuota(q model.Quota) error {
	if q.DailyLimit < 0 {
		return fmt.Errorf("daily_limit must not be negative")
	}
	if q.RampStart < 0 {
		return fmt.Errorf("ramp_start must not be negative")
	}
	if q.RampGrowth < 0 {
		return fmt.Errorf("ramp_growth must not be negative")
	}
	if q.RampCap < 0 {
		return fmt.Errorf("ramp_cap must not be negative")
	}
	return nil
}

// defaultSelector returns the selector for a key created now, for example
// s202612.
func (s *Server) defaultSelector() string {
	prefix := s.cfg.SelectorPrefix
	if prefix == "" {
		prefix = "s"
	}
	return prefix + time.Now().UTC().Format("200601")
}

// nextSelector returns a selector that the domain does not use yet, so that a
// rotation always produces a genuinely new key.
func (s *Server) nextSelector(d model.Domain) string {
	base := s.defaultSelector()
	used := map[string]bool{}
	for _, k := range d.Keys {
		used[k.Selector] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; i < 50; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if !used[candidate] {
			return candidate
		}
	}
	return base + "-" + time.Now().UTC().Format("150405")
}
