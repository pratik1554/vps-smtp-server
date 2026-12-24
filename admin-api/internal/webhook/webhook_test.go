package webhook

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

func TestValidateEndpointURL(t *testing.T) {
	valid := []string{
		"https://hooks.example.com/vps-smtp",
		"https://hooks.example.com:8443/path?token=abc",
		"https://8.8.8.8/hook",
		"HTTPS://HOOKS.EXAMPLE.COM/x",
		"https://hooks.example.com./x",
	}
	for _, raw := range valid {
		if err := ValidateEndpointURL(raw); err != nil {
			t.Errorf("ValidateEndpointURL(%q) = %v, want nil", raw, err)
		}
	}
	invalid := []string{
		"",
		"http://hooks.example.com/x",
		"ftp://hooks.example.com/x",
		"https:///nohost",
		"https://user:pass@hooks.example.com/x",
		"https://hooks.example.com/x#fragment",
		"https://localhost/x",
		"https://foo.localhost/x",
		"https://printer.local/x",
		"https://metadata.internal/x",
		"https://intranet/x",
		"https://127.0.0.1/x",
		"https://10.0.0.1/x",
		"https://172.16.0.5/x",
		"https://192.168.1.5/x",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/x",
		"https://[fc00::1]/x",
		"https://hooks.example.com:0/x",
		"https://hooks.example.com:70000/x",
		"https://hooks.exämple.com/x",
		"https://" + strings.Repeat("a", 2050) + ".example.com/x",
	}
	for _, raw := range invalid {
		if err := ValidateEndpointURL(raw); err == nil {
			t.Errorf("ValidateEndpointURL(%q) succeeded, want error", raw)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":              true,
		"93.184.216.34":        true,
		"2606:4700:4700::1111": true,
		"127.0.0.1":            false,
		"10.0.0.1":             false,
		"172.16.0.1":           false,
		"192.168.1.1":          false,
		"169.254.169.254":      false,
		"100.64.0.1":           false,
		"192.0.2.1":            false,
		"198.51.100.1":         false,
		"203.0.113.1":          false,
		"198.18.0.1":           false,
		"0.0.0.0":              false,
		"224.0.0.1":            false,
		"192.0.0.1":            false,
		"::1":                  false,
		"fc00::1":              false,
		"fe80::1":              false,
		"::ffff:127.0.0.1":     false,
		"2001:db8::1":          false,
		"::":                   false,
	}
	for raw, want := range cases {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if got := IsPublicIP(ip); got != want {
			t.Errorf("IsPublicIP(%s) = %v, want %v", raw, got, want)
		}
	}
	if IsPublicIP(netip.Addr{}) {
		t.Error("the zero address must not be public")
	}
}

func TestSignAndVerify(t *testing.T) {
	secret, err := NewSecret()
	if err != nil {
		t.Fatalf("new secret: %v", err)
	}
	if !strings.HasPrefix(secret, "whsec_") || len(secret) < 40 {
		t.Errorf("secret = %q", secret)
	}
	body := []byte(`{"id":"evt_1","type":"webhook.test","data":{}}`)
	now := time.Unix(1700000000, 0)
	header := Sign(secret, now.Unix(), body)
	if !strings.HasPrefix(header, "t=1700000000,v1=") {
		t.Fatalf("signature header = %q", header)
	}
	if !Verify(secret, header, body, 5*time.Minute, now.Add(2*time.Minute)) {
		t.Error("valid signature rejected")
	}
	if Verify(secret, header, []byte(`{"tampered":true}`), 5*time.Minute, now) {
		t.Error("tampered body accepted")
	}
	if Verify("whsec_other", header, body, 5*time.Minute, now) {
		t.Error("wrong secret accepted")
	}
	if Verify(secret, header, body, 5*time.Minute, now.Add(6*time.Minute)) {
		t.Error("expired timestamp accepted")
	}
	if !Verify(secret, header, body, 0, now.Add(24*time.Hour)) {
		t.Error("zero tolerance should skip freshness check")
	}
	for _, bad := range []string{"", "garbage", "t=abc,v1=00", "v1=00", "t=1700000000,v1=zz"} {
		if Verify(secret, bad, body, 5*time.Minute, now) {
			t.Errorf("malformed header %q accepted", bad)
		}
	}
}

type receivedRequest struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
	At     time.Time
}

type receiver struct {
	mu       sync.Mutex
	status   int
	body     string
	requests []receivedRequest
	targets  int
	delay    time.Duration
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/redirect" {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.requests = append(r.requests, receivedRequest{Method: req.Method, Path: req.URL.Path, Header: req.Header.Clone(), Body: body, At: time.Now()})
		r.mu.Unlock()
		w.Header().Set("Location", "/target")
		w.WriteHeader(http.StatusFound)
		return
	}
	if req.URL.Path == "/target" {
		r.mu.Lock()
		r.targets++
		r.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.requests = append(r.requests, receivedRequest{Method: req.Method, Path: req.URL.Path, Header: req.Header.Clone(), Body: body, At: time.Now()})
	status, responseBody, delay := r.status, r.body, r.delay
	r.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-req.Context().Done():
			return
		}
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, responseBody)
}

func (r *receiver) snapshot() []receivedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]receivedRequest(nil), r.requests...)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func addTestEndpoint(t *testing.T, st *store.Store, id, url string, events []string, secret string) model.WebhookEndpoint {
	t.Helper()
	ep := model.WebhookEndpoint{
		ID: id, Name: id, URL: url, Events: events, Enabled: true, Secret: secret,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err := st.AddWebhookEndpoint(ep); err != nil {
		t.Fatalf("add endpoint: %v", err)
	}
	return ep
}

func TestWorkerSignsAndDelivers(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	rec := &receiver{status: http.StatusOK, body: "ok"}
	srv := httptest.NewTLSServer(rec)
	defer srv.Close()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	secret := "whsec_test_secret"
	ep := addTestEndpoint(t, st, "wh_1", srv.URL+"/hook", []string{"message.*"}, secret)
	svc := NewService(st, testLogger(), Options{
		HTTPClient: srv.Client(), Timeout: 2 * time.Second, MaxAttempts: 3,
		RetryBase: 10 * time.Second, RetryMax: time.Minute,
		Now: func() time.Time { return now },
	})

	if err := svc.Emit(model.EventMessageDelivered, map[string]any{
		"message": map[string]any{"id": "m1", "recipient": "rcpt@example.net"},
		"detail":  "250 ok",
	}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("ProcessOnce = %d, want 1", n)
	}
	reqs := rec.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	got := reqs[0]
	if got.Method != http.MethodPost || got.Path != "/hook" {
		t.Errorf("request = %s %s", got.Method, got.Path)
	}
	if got.Header.Get("Content-Type") != "application/json" {
		t.Errorf("content-type = %q", got.Header.Get("Content-Type"))
	}
	if got.Header.Get(HeaderEvent) != model.EventMessageDelivered {
		t.Errorf("event header = %q", got.Header.Get(HeaderEvent))
	}
	if got.Header.Get(HeaderAttempt) != "1" || got.Header.Get(HeaderDelivery) == "" || got.Header.Get(HeaderEventID) == "" {
		t.Errorf("delivery headers = %v", got.Header)
	}
	if !Verify(secret, got.Header.Get(HeaderSignature), got.Body, time.Minute, now) {
		t.Error("signature header did not verify against the delivered body")
	}
	if got.Header.Get(HeaderTimestamp) != "1798113600" {
		t.Errorf("timestamp header = %q", got.Header.Get(HeaderTimestamp))
	}
	var envelope struct {
		ID        string         `json:"id"`
		Type      string         `json:"type"`
		CreatedAt time.Time      `json:"created_at"`
		Data      map[string]any `json:"data"`
	}
	if err := json.Unmarshal(got.Body, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if !strings.HasPrefix(envelope.ID, "evt_") || envelope.Type != model.EventMessageDelivered || !envelope.CreatedAt.Equal(now) {
		t.Errorf("envelope = %+v", envelope)
	}
	if envelope.Data["detail"] != "250 ok" {
		t.Errorf("envelope data = %+v", envelope.Data)
	}

	deliveries := st.WebhookDeliveries(model.WebhookDeliveryFilter{WebhookID: ep.ID})
	if len(deliveries) != 1 || deliveries[0].Status != model.WebhookStatusSucceeded ||
		deliveries[0].Attempts != 1 || deliveries[0].LastStatus != 200 ||
		!deliveries[0].DeliveredAt.Equal(now) {
		t.Fatalf("deliveries = %+v", deliveries)
	}
	attempts := st.WebhookDeliveryAttempts(deliveries[0].ID)
	if len(attempts) != 1 || attempts[0].StatusCode != 200 || attempts[0].Error != "" {
		t.Errorf("attempts = %+v", attempts)
	}
	if n := svc.ProcessOnce(context.Background()); n != 0 {
		t.Errorf("ProcessOnce with empty queue = %d, want 0", n)
	}
	if len(rec.snapshot()) != 1 {
		t.Errorf("unexpected extra request")
	}
}

func TestWorkerRetriesBacksOffAndGoesDead(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	rec := &receiver{status: http.StatusInternalServerError, body: "database down"}
	srv := httptest.NewTLSServer(rec)
	defer srv.Close()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ep := addTestEndpoint(t, st, "wh_1", srv.URL+"/hook", []string{"*"}, "whsec_test")
	svc := NewService(st, testLogger(), Options{
		HTTPClient: srv.Client(), Timeout: 2 * time.Second, MaxAttempts: 3,
		RetryBase: 10 * time.Second, RetryMax: 25 * time.Second,
		Now: func() time.Time { return now },
	})
	if err := svc.Emit(model.EventBounceReceived, map[string]any{"id": "b1"}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	t0 := now
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("first attempt = %d", n)
	}
	deliveries := st.WebhookDeliveries(model.WebhookDeliveryFilter{WebhookID: ep.ID})
	if len(deliveries) != 1 {
		t.Fatalf("deliveries = %+v", deliveries)
	}
	d := deliveries[0]
	if d.Status != model.WebhookStatusPending || d.Attempts != 1 ||
		!d.NextAttemptAt.Equal(t0.Add(10*time.Second)) || !strings.Contains(d.LastError, "HTTP 500") ||
		!strings.Contains(d.LastError, "database down") {
		t.Fatalf("after first failure = %+v", d)
	}

	if n := svc.ProcessOnce(context.Background()); n != 0 {
		t.Fatalf("attempted before backoff elapsed: %d", n)
	}
	now = t0.Add(9 * time.Second)
	if n := svc.ProcessOnce(context.Background()); n != 0 {
		t.Fatalf("attempted before backoff elapsed: %d", n)
	}
	now = t0.Add(10 * time.Second)
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("second attempt = %d", n)
	}
	d, _ = st.WebhookDelivery(d.ID)
	if d.Status != model.WebhookStatusPending || d.Attempts != 2 ||
		!d.NextAttemptAt.Equal(t0.Add(30*time.Second)) {
		t.Fatalf("after second failure = %+v", d)
	}
	now = t0.Add(30 * time.Second)
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("third attempt = %d", n)
	}
	d, _ = st.WebhookDelivery(d.ID)
	if d.Status != model.WebhookStatusDead || d.Attempts != 3 || !d.NextAttemptAt.IsZero() {
		t.Fatalf("after third failure = %+v", d)
	}
	if n := svc.ProcessOnce(context.Background()); n != 0 {
		t.Fatalf("dead delivery was attempted again: %d", n)
	}
	if attempts := st.WebhookDeliveryAttempts(d.ID); len(attempts) != 3 {
		t.Errorf("attempt history = %+v", attempts)
	}

	// Manual retry resets the attempt counter and delivers successfully.
	if err := st.RetryWebhookDelivery(d.ID, now); err != nil {
		t.Fatalf("retry: %v", err)
	}
	rec.mu.Lock()
	rec.status = http.StatusNoContent
	rec.body = ""
	rec.mu.Unlock()
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("retry attempt = %d", n)
	}
	detail, _ := st.WebhookDelivery(d.ID)
	if detail.Status != model.WebhookStatusSucceeded || detail.Attempts != 1 || detail.LastStatus != 204 {
		t.Errorf("after retry = %+v", detail)
	}
	if attempts := st.WebhookDeliveryAttempts(d.ID); len(attempts) != 4 {
		t.Errorf("attempt history after retry = %+v", attempts)
	}
}

func TestWorkerDoesNotFollowRedirects(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	rec := &receiver{}
	srv := httptest.NewTLSServer(rec)
	defer srv.Close()
	addTestEndpoint(t, st, "wh_1", srv.URL+"/redirect", []string{"*"}, "whsec_test")
	svc := NewService(st, testLogger(), Options{
		HTTPClient: srv.Client(), Timeout: 2 * time.Second, MaxAttempts: 2,
		RetryBase: time.Second, RetryMax: time.Minute,
	})
	if err := svc.Emit(model.EventWebhookTest, map[string]any{}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("attempt = %d", n)
	}
	rec.mu.Lock()
	targets := rec.targets
	rec.mu.Unlock()
	if targets != 0 {
		t.Errorf("worker followed a redirect (%d target requests)", targets)
	}
	deliveries := st.WebhookDeliveries(model.WebhookDeliveryFilter{Limit: 10})
	if len(deliveries) != 1 || deliveries[0].LastStatus != http.StatusFound ||
		!strings.Contains(deliveries[0].LastError, "HTTP 302") {
		t.Errorf("redirect delivery = %+v", deliveries)
	}
}

func TestWorkerBlocksPrivateAddressAtDialTime(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	rec := &receiver{}
	srv := httptest.NewTLSServer(rec)
	defer srv.Close()
	addTestEndpoint(t, st, "wh_1", srv.URL+"/hook", []string{"*"}, "whsec_test")
	now := time.Now().UTC()
	svc := NewService(st, testLogger(), Options{
		Timeout: 2 * time.Second, MaxAttempts: 1, RetryBase: time.Second, RetryMax: time.Minute,
		Now: func() time.Time { return now },
	})
	if err := svc.Emit(model.EventWebhookTest, map[string]any{}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("attempt = %d", n)
	}
	if len(rec.snapshot()) != 0 {
		t.Error("worker connected to a loopback webhook target")
	}
	deliveries := st.WebhookDeliveries(model.WebhookDeliveryFilter{Limit: 10})
	if len(deliveries) != 1 || deliveries[0].Status != model.WebhookStatusDead ||
		!strings.Contains(deliveries[0].LastError, "non-public") {
		t.Errorf("blocked delivery = %+v", deliveries)
	}
}

func TestWorkerTimesOutSlowEndpoint(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	rec := &receiver{status: http.StatusOK, delay: 2 * time.Second}
	srv := httptest.NewTLSServer(rec)
	defer srv.Close()
	addTestEndpoint(t, st, "wh_1", srv.URL+"/slow", []string{"*"}, "whsec_test")
	svc := NewService(st, testLogger(), Options{
		HTTPClient: srv.Client(), Timeout: 50 * time.Millisecond, MaxAttempts: 1,
		RetryBase: time.Second, RetryMax: time.Minute,
	})
	if err := svc.Emit(model.EventWebhookTest, map[string]any{}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	started := time.Now()
	if n := svc.ProcessOnce(context.Background()); n != 1 {
		t.Fatalf("attempt = %d", n)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("timeout took %v", elapsed)
	}
	deliveries := st.WebhookDeliveries(model.WebhookDeliveryFilter{Limit: 10})
	if len(deliveries) != 1 || deliveries[0].Status != model.WebhookStatusDead ||
		!strings.Contains(strings.ToLower(deliveries[0].LastError), "deadline") {
		t.Errorf("timeout delivery = %+v", deliveries)
	}
}

func TestEnqueueTestBypassesSubscriptions(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ep := addTestEndpoint(t, st, "wh_1", "https://hooks.example.invalid/x", []string{"bounce.received"}, "whsec_test")
	svc := NewService(st, testLogger(), Options{MaxAttempts: 1})
	d, err := svc.EnqueueTest(ep)
	if err != nil {
		t.Fatalf("enqueue test: %v", err)
	}
	if d.EventType != model.EventWebhookTest || d.Status != model.WebhookStatusPending ||
		!strings.Contains(string(d.Payload), `"webhook.test"`) {
		t.Errorf("test delivery = %+v payload=%s", d, d.Payload)
	}
}
