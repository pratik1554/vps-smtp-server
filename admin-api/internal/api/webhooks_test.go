package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/webhook"
)

func newWebhookTestServer(t *testing.T) (*Server, *store.Store, http.Handler) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := webhook.NewService(st, log, webhook.Options{
		MaxAttempts: 2, RetryBase: time.Second, RetryMax: time.Minute,
	})
	s := New(Config{AdminToken: "secret", InternalToken: "internal", Webhooks: svc}, st, nil, nil, log)
	return s, st, s.Handler()
}

func callAPI(t *testing.T, h http.Handler, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = strings.NewReader(string(data))
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWebhookManagementAPI(t *testing.T) {
	_, st, h := newWebhookTestServer(t)

	rec := callAPI(t, h, "secret", http.MethodGet, "/v1/me", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/me = %d: %s", rec.Code, rec.Body.String())
	}
	var me authInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if me.Name == "" || len(me.Scopes) != 3 || me.APIKey {
		t.Errorf("me = %+v", me)
	}

	badBodies := []map[string]any{
		{"name": "x", "url": "http://hooks.example.com/x", "events": []string{"*"}},
		{"name": "x", "url": "https://127.0.0.1/x", "events": []string{"*"}},
		{"name": "x", "url": "https://localhost/x", "events": []string{"*"}},
		{"name": "x", "url": "https://user:pass@hooks.example.com/x", "events": []string{"*"}},
		{"name": "x", "url": "https://hooks.example.com/x#frag", "events": []string{"*"}},
		{"name": "", "url": "https://hooks.example.com/x", "events": []string{"*"}},
		{"name": "x", "url": "https://hooks.example.com/x", "events": []string{"not.real"}},
		{"name": "x", "url": "https://hooks.example.com/x", "events": []string{}},
	}
	for _, body := range badBodies {
		rec := callAPI(t, h, "secret", http.MethodPost, "/v1/webhooks", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad create %v = %d, want 400: %s", body, rec.Code, rec.Body.String())
		}
	}

	rec = callAPI(t, h, "secret", http.MethodPost, "/v1/webhooks", map[string]any{
		"name":        "delivery hooks",
		"url":         "https://hooks.example.invalid/vps-smtp",
		"description": "test endpoint",
		"events":      []string{"message.*", "bounce.received"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		URL         string   `json:"url"`
		Events      []string `json:"events"`
		Enabled     bool     `json:"enabled"`
		Secret      string   `json:"secret"`
		Description string   `json:"description"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if !strings.HasPrefix(created.ID, "wh_") || created.Name != "delivery hooks" ||
		!strings.HasPrefix(created.Secret, "whsec_") || !created.Enabled ||
		len(created.Events) != 2 || created.Events[0] != "bounce.received" || created.Events[1] != "message.*" {
		t.Fatalf("created = %+v", created)
	}

	rec = callAPI(t, h, "secret", http.MethodGet, "/v1/webhooks", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list webhooks = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), created.Secret) || strings.Contains(rec.Body.String(), `"secret"`) {
		t.Errorf("list leaked the signing secret: %s", rec.Body.String())
	}
	var listed []model.WebhookEndpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil || len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("listed = %+v (%v)", listed, err)
	}
	rec = callAPI(t, h, "secret", http.MethodGet, "/v1/webhooks/"+created.ID, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), created.Secret) {
		t.Errorf("get webhook = %d body=%s", rec.Code, rec.Body.String())
	}

	rec = callAPI(t, h, "secret", http.MethodPut, "/v1/webhooks/"+created.ID, map[string]any{"enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable webhook = %d: %s", rec.Code, rec.Body.String())
	}
	var updated model.WebhookEndpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil || updated.Enabled {
		t.Errorf("update enable = %+v (%v)", updated, err)
	}
	ep, _ := st.WebhookEndpoint(created.ID)
	if ep.Secret != created.Secret {
		t.Error("updating an endpoint must not change its secret")
	}
	if rec := callAPI(t, h, "secret", http.MethodPut, "/v1/webhooks/"+created.ID, map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("empty update = %d, want 400", rec.Code)
	}
	if rec := callAPI(t, h, "secret", http.MethodPut, "/v1/webhooks/"+created.ID, map[string]any{"url": "https://10.0.0.1/x"}); rec.Code != http.StatusBadRequest {
		t.Errorf("private URL update = %d, want 400", rec.Code)
	}
	rec = callAPI(t, h, "secret", http.MethodPut, "/v1/webhooks/"+created.ID, map[string]any{
		"name": "renamed", "events": []string{"*"}, "enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename webhook = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil || updated.Name != "renamed" ||
		!updated.Enabled || len(updated.Events) != 1 || updated.Events[0] != "*" {
		t.Errorf("updated = %+v (%v)", updated, err)
	}
	if strings.Contains(rec.Body.String(), `"secret"`) {
		t.Errorf("update leaked secret field: %s", rec.Body.String())
	}

	rec = callAPI(t, h, "secret", http.MethodPost, "/v1/webhooks/"+created.ID+"/rotate-secret", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate secret = %d: %s", rec.Code, rec.Body.String())
	}
	var rotated struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rotated); err != nil || rotated.ID != created.ID ||
		!strings.HasPrefix(rotated.Secret, "whsec_") || rotated.Secret == created.Secret {
		t.Fatalf("rotated = %+v (%v)", rotated, err)
	}
	ep, _ = st.WebhookEndpoint(created.ID)
	if ep.Secret != rotated.Secret {
		t.Error("rotated secret was not stored")
	}

	rec = callAPI(t, h, "secret", http.MethodPost, "/v1/webhooks/"+created.ID+"/test", nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("test webhook = %d: %s", rec.Code, rec.Body.String())
	}
	var testDelivery model.WebhookDelivery
	if err := json.Unmarshal(rec.Body.Bytes(), &testDelivery); err != nil ||
		testDelivery.ID == "" || testDelivery.EventType != model.EventWebhookTest ||
		testDelivery.Status != model.WebhookStatusPending {
		t.Fatalf("test delivery = %+v (%v)", testDelivery, err)
	}

	rec = callAPI(t, h, "secret", http.MethodGet, "/v1/webhook-deliveries?webhook_id="+created.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list deliveries = %d: %s", rec.Code, rec.Body.String())
	}
	var deliveries []model.WebhookDelivery
	if err := json.Unmarshal(rec.Body.Bytes(), &deliveries); err != nil || len(deliveries) != 1 {
		t.Fatalf("deliveries = %+v (%v)", deliveries, err)
	}
	if rec := callAPI(t, h, "secret", http.MethodGet, "/v1/webhook-deliveries?status=bogus", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid status filter = %d, want 400", rec.Code)
	}
	rec = callAPI(t, h, "secret", http.MethodGet, "/v1/webhook-deliveries/"+testDelivery.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get delivery = %d: %s", rec.Code, rec.Body.String())
	}
	var detail struct {
		Delivery model.WebhookDelivery  `json:"delivery"`
		Attempts []model.WebhookAttempt `json:"attempts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil ||
		detail.Delivery.EventType != model.EventWebhookTest ||
		!strings.Contains(string(detail.Delivery.Payload), `"webhook.test"`) || len(detail.Attempts) != 0 {
		t.Errorf("delivery detail = %s (%v)", rec.Body.String(), err)
	}
	rec = callAPI(t, h, "secret", http.MethodPost, "/v1/webhook-deliveries/"+testDelivery.ID+"/retry", nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("retry delivery = %d: %s", rec.Code, rec.Body.String())
	}

	rec = callAPI(t, h, "secret", http.MethodGet, "/v1/webhook-events", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), model.EventMessageDelivered) {
		t.Errorf("webhook events = %d %s", rec.Code, rec.Body.String())
	}

	if rec := callAPI(t, h, "secret", http.MethodDelete, "/v1/webhooks/"+created.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete webhook = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callAPI(t, h, "secret", http.MethodGet, "/v1/webhooks/"+created.ID, nil); rec.Code != http.StatusNotFound {
		t.Errorf("deleted webhook get = %d, want 404", rec.Code)
	}
	if rec := callAPI(t, h, "secret", http.MethodGet, "/v1/webhook-deliveries/"+testDelivery.ID, nil); rec.Code != http.StatusNotFound {
		t.Errorf("deleted delivery get = %d, want 404", rec.Code)
	}
	if rec := callAPI(t, h, "secret", http.MethodDelete, "/v1/webhooks/"+created.ID, nil); rec.Code != http.StatusNotFound {
		t.Errorf("second delete = %d, want 404", rec.Code)
	}
}

func TestWebhookAPIScopes(t *testing.T) {
	_, st, h := newWebhookTestServer(t)
	if err := st.AddAPIKey(model.APIKey{ID: "k-read", Name: "reader", Scopes: []string{"read"}},
		store.HashToken("read-token")); err != nil {
		t.Fatalf("add read key: %v", err)
	}
	if err := st.AddAPIKey(model.APIKey{ID: "k-write", Name: "writer", Scopes: []string{"write"}},
		store.HashToken("write-token")); err != nil {
		t.Fatalf("add write key: %v", err)
	}

	rec := callAPI(t, h, "read-token", http.MethodGet, "/v1/me", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("read /v1/me = %d", rec.Code)
	}
	var me authInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &me)
	if !me.APIKey || me.KeyID != "k-read" || len(me.Scopes) != 1 || me.Scopes[0] != "read" {
		t.Errorf("read key me = %+v", me)
	}
	if rec := callAPI(t, h, "read-token", http.MethodGet, "/v1/webhooks", nil); rec.Code != http.StatusOK {
		t.Errorf("read token list webhooks = %d, want 200", rec.Code)
	}
	if rec := callAPI(t, h, "read-token", http.MethodGet, "/v1/webhook-events", nil); rec.Code != http.StatusOK {
		t.Errorf("read token events = %d, want 200", rec.Code)
	}
	body := map[string]any{"name": "nope", "url": "https://hooks.example.invalid/x", "events": []string{"*"}}
	if rec := callAPI(t, h, "read-token", http.MethodPost, "/v1/webhooks", body); rec.Code != http.StatusForbidden {
		t.Errorf("read token create webhook = %d, want 403", rec.Code)
	}
	rec = callAPI(t, h, "write-token", http.MethodPost, "/v1/webhooks", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("write token create webhook = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAPIEventsAreQueuedForWebhooks(t *testing.T) {
	_, st, h := newWebhookTestServer(t)
	if err := st.UpsertDomain(model.Domain{Name: "example.com"}); err != nil {
		t.Fatalf("register domain: %v", err)
	}
	rec := callAPI(t, h, "secret", http.MethodPost, "/v1/webhooks", map[string]any{
		"name": "suppression hooks", "url": "https://hooks.example.invalid/x", "events": []string{"suppression.*"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = callAPI(t, h, "secret", http.MethodPost, "/v1/suppressions", map[string]any{
		"domain": "example.com", "email": "Bad@Example.com", "reason": "manual test",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create suppression = %d: %s", rec.Code, rec.Body.String())
	}
	rec = callAPI(t, h, "secret", http.MethodDelete, "/v1/suppressions/bad@example.com?domain=example.com", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete suppression = %d: %s", rec.Code, rec.Body.String())
	}

	rec = callAPI(t, h, "secret", http.MethodGet, "/v1/webhook-deliveries?webhook_id="+created.ID, nil)
	var deliveries []model.WebhookDelivery
	if err := json.Unmarshal(rec.Body.Bytes(), &deliveries); err != nil {
		t.Fatalf("decode deliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("deliveries = %+v", deliveries)
	}
	seen := map[string]bool{}
	for _, d := range deliveries {
		seen[d.EventType] = true
		detail, ok := st.WebhookDelivery(d.ID)
		if !ok {
			t.Fatalf("delivery %s missing", d.ID)
		}
		var envelope model.WebhookEvent
		if err := json.Unmarshal(detail.Payload, &envelope); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if envelope.Type != d.EventType || envelope.ID == "" || envelope.CreatedAt.IsZero() {
			t.Errorf("envelope = %+v", envelope)
		}
		if envelope.Type == model.EventSuppressionCreated {
			data, _ := envelope.Data.(map[string]any)
			if data["email"] != "bad@example.com" || data["domain"] != "example.com" {
				t.Errorf("suppression.created data = %+v", data)
			}
		}
	}
	if !seen[model.EventSuppressionCreated] || !seen[model.EventSuppressionDeleted] {
		t.Errorf("event types = %v", seen)
	}
}
