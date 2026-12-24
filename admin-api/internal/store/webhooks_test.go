package store

import (
	"strings"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

func webhookEndpoint(id, name, url string, events []string, enabled bool) model.WebhookEndpoint {
	return model.WebhookEndpoint{
		ID:        id,
		Name:      name,
		URL:       url,
		Events:    events,
		Enabled:   enabled,
		Secret:    "whsec_test-" + id,
		CreatedAt: testNow,
		UpdatedAt: testNow,
	}
}

func TestWebhookEndpointCRUDAndSecretHandling(t *testing.T) {
	st := open(t)
	ep := webhookEndpoint("wh_1", "first", "https://hooks.example.com/a", []string{"message.*"}, true)
	if err := st.AddWebhookEndpoint(ep); err != nil {
		t.Fatalf("add endpoint: %v", err)
	}
	got, ok := st.WebhookEndpoint("wh_1")
	if !ok || got.Secret != ep.Secret || got.Name != "first" || !got.Enabled {
		t.Fatalf("endpoint = %+v (ok=%v)", got, ok)
	}
	list := st.WebhookEndpoints()
	if len(list) != 1 || list[0].ID != "wh_1" {
		t.Fatalf("list = %+v", list)
	}

	got.Name = "renamed"
	got.Enabled = false
	if err := st.UpdateWebhookEndpoint(got); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, _ = st.WebhookEndpoint("wh_1")
	if got.Name != "renamed" || got.Enabled || got.Secret != ep.Secret {
		t.Errorf("after update = %+v", got)
	}
	if err := st.SetWebhookSecret("wh_1", "whsec_new", testNow.Add(time.Hour)); err != nil {
		t.Fatalf("rotate secret: %v", err)
	}
	got, _ = st.WebhookEndpoint("wh_1")
	if got.Secret != "whsec_new" || !got.UpdatedAt.Equal(testNow.Add(time.Hour)) {
		t.Errorf("after secret rotation = %+v", got)
	}
	if err := st.UpdateWebhookEndpoint(model.WebhookEndpoint{ID: "missing"}); err != ErrNotFound {
		t.Errorf("update missing = %v, want ErrNotFound", err)
	}
	if err := st.SetWebhookSecret("missing", "x", testNow); err != ErrNotFound {
		t.Errorf("secret missing = %v, want ErrNotFound", err)
	}
}

func TestWebhookFanoutMatchesSubscriptionsAndEnabledState(t *testing.T) {
	st := open(t)
	endpoints := []model.WebhookEndpoint{
		webhookEndpoint("wh_msg", "messages", "https://hooks.example.com/m", []string{"message.*"}, true),
		webhookEndpoint("wh_bounce", "bounces", "https://hooks.example.com/b", []string{"bounce.received"}, true),
		webhookEndpoint("wh_all", "all", "https://hooks.example.com/all", []string{"*"}, false),
		webhookEndpoint("wh_none", "none", "https://hooks.example.com/none", []string{"domain.created"}, true),
	}
	for _, ep := range endpoints {
		if err := st.AddWebhookEndpoint(ep); err != nil {
			t.Fatalf("add %s: %v", ep.ID, err)
		}
	}

	evt := model.WebhookEvent{
		ID:        "evt_1",
		Type:      model.EventMessageDelivered,
		CreatedAt: testNow,
		Data:      map[string]any{"message": map[string]any{"id": "m1"}},
	}
	n, err := st.FanoutWebhookEvent(evt)
	if err != nil || n != 1 {
		t.Fatalf("fanout message = %d, %v; want 1, nil", n, err)
	}
	deliveries := st.WebhookDeliveries(model.WebhookDeliveryFilter{Limit: 10})
	if len(deliveries) != 1 {
		t.Fatalf("deliveries = %+v", deliveries)
	}
	d := deliveries[0]
	if d.WebhookID != "wh_msg" || d.EventID != "evt_1" || d.EventType != model.EventMessageDelivered ||
		d.Status != model.WebhookStatusPending || d.Attempts != 0 || len(d.Payload) != 0 {
		t.Errorf("unexpected delivery = %+v", d)
	}
	if !d.CreatedAt.Equal(evt.CreatedAt) || !d.NextAttemptAt.Equal(evt.CreatedAt) {
		t.Errorf("delivery was not scheduled from the event timestamp: %+v", d)
	}
	if d.WebhookName != "messages" || d.WebhookURL != "https://hooks.example.com/m" {
		t.Errorf("delivery endpoint details = %+v", d)
	}

	detail, ok := st.WebhookDelivery(d.ID)
	if !ok || !strings.Contains(string(detail.Payload), `"message"`) || !strings.Contains(string(detail.Payload), `"evt_1"`) {
		t.Errorf("detail payload = %s (ok=%v)", detail.Payload, ok)
	}

	n, err = st.FanoutWebhookEvent(model.WebhookEvent{ID: "evt_2", Type: model.EventBounceReceived, CreatedAt: testNow})
	if err != nil || n != 1 {
		t.Fatalf("fanout bounce = %d, %v; want 1", n, err)
	}
	n, err = st.FanoutWebhookEvent(model.WebhookEvent{ID: "evt_3", Type: model.EventDMARCReceived, CreatedAt: testNow})
	if err != nil || n != 0 {
		t.Fatalf("fanout dmarc = %d, %v; want 0", n, err)
	}
}

func TestWebhookDeliveryLifecycle(t *testing.T) {
	st := open(t)
	ep := webhookEndpoint("wh_1", "hooks", "https://hooks.example.com/h", []string{"*"}, true)
	if err := st.AddWebhookEndpoint(ep); err != nil {
		t.Fatalf("add endpoint: %v", err)
	}
	payload := []byte(`{"id":"evt_1","type":"webhook.test","data":{}}`)
	d, err := st.EnqueueWebhookDelivery(ep.ID, "evt_1", model.EventWebhookTest, payload)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if d.Status != model.WebhookStatusPending || len(d.Payload) == 0 {
		t.Fatalf("enqueued = %+v", d)
	}
	base := time.Now().UTC()

	if got := st.ClaimDueWebhookDeliveries(base.Add(-time.Hour), time.Minute, 10); len(got) != 0 {
		t.Fatalf("claimed before due: %+v", got)
	}
	claimed := st.ClaimDueWebhookDeliveries(base, time.Minute, 10)
	if len(claimed) != 1 || claimed[0].ID != d.ID || !strings.Contains(string(claimed[0].Payload), "evt_1") {
		t.Fatalf("claimed = %+v", claimed)
	}
	if got := st.ClaimDueWebhookDeliveries(base.Add(30*time.Second), time.Minute, 10); len(got) != 0 {
		t.Fatalf("claimed while leased: %+v", got)
	}
	// The lease expires, so a crashed worker's delivery is retried.
	claimed = st.ClaimDueWebhookDeliveries(base.Add(2*time.Minute), time.Minute, 10)
	if len(claimed) != 1 || claimed[0].ID != d.ID {
		t.Fatalf("claimed after lease expiry = %+v", claimed)
	}

	failedAt := base.Add(2 * time.Minute)
	next := failedAt.Add(30 * time.Second)
	if err := st.FinishWebhookDelivery(WebhookDeliveryResult{
		ID: d.ID, Attempts: 1, StatusCode: 500, Error: "HTTP 500",
		Duration: 25 * time.Millisecond, NextAttemptAt: next, At: failedAt,
	}); err != nil {
		t.Fatalf("finish failure: %v", err)
	}
	got, _ := st.WebhookDelivery(d.ID)
	if got.Status != model.WebhookStatusPending || got.Attempts != 1 || got.LastStatus != 500 ||
		got.LastError != "HTTP 500" || !got.NextAttemptAt.Equal(next) {
		t.Errorf("after failure = %+v", got)
	}
	if got := st.ClaimDueWebhookDeliveries(next.Add(-time.Second), time.Minute, 10); len(got) != 0 {
		t.Fatalf("claimed before retry due: %+v", got)
	}
	claimed = st.ClaimDueWebhookDeliveries(next, time.Minute, 10)
	if len(claimed) != 1 {
		t.Fatalf("retry not claimable: %+v", claimed)
	}
	okAt := next.Add(time.Second)
	if err := st.FinishWebhookDelivery(WebhookDeliveryResult{
		ID: d.ID, Attempts: 2, Success: true, StatusCode: 204,
		Duration: 10 * time.Millisecond, At: okAt,
	}); err != nil {
		t.Fatalf("finish success: %v", err)
	}
	got, _ = st.WebhookDelivery(d.ID)
	if got.Status != model.WebhookStatusSucceeded || got.Attempts != 2 || got.LastStatus != 204 ||
		got.LastError != "" || !got.DeliveredAt.Equal(okAt) {
		t.Errorf("after success = %+v", got)
	}
	attempts := st.WebhookDeliveryAttempts(d.ID)
	if len(attempts) != 2 || attempts[0].StatusCode != 500 || attempts[1].StatusCode != 204 {
		t.Errorf("attempts = %+v", attempts)
	}

	// A failure with no next attempt marks the delivery dead.
	base2 := time.Now().UTC()
	d2, err := st.EnqueueWebhookDelivery(ep.ID, "evt_2", model.EventWebhookTest, payload)
	if err != nil {
		t.Fatalf("enqueue second: %v", err)
	}
	_ = st.ClaimDueWebhookDeliveries(base2, time.Minute, 10)
	if err := st.FinishWebhookDelivery(WebhookDeliveryResult{
		ID: d2.ID, Attempts: 8, Error: "HTTP 500", At: base2,
	}); err != nil {
		t.Fatalf("finish dead: %v", err)
	}
	got, _ = st.WebhookDelivery(d2.ID)
	if got.Status != model.WebhookStatusDead {
		t.Errorf("dead delivery = %+v", got)
	}

	retryAt := base2.Add(time.Hour)
	if err := st.RetryWebhookDelivery(d2.ID, retryAt); err != nil {
		t.Fatalf("retry: %v", err)
	}
	got, _ = st.WebhookDelivery(d2.ID)
	if got.Status != model.WebhookStatusPending || got.Attempts != 0 || got.LastError != "" ||
		!got.NextAttemptAt.Equal(retryAt) || !got.DeliveredAt.IsZero() {
		t.Errorf("retried delivery = %+v", got)
	}
	if err := st.RetryWebhookDelivery("missing", base2); err != ErrNotFound {
		t.Errorf("retry missing = %v, want ErrNotFound", err)
	}

	stats := st.WebhookStats()
	if stats.Endpoints != 1 || stats.EnabledEndpoints != 1 || stats.PendingDeliveries != 1 ||
		stats.SucceededDeliveries != 1 || stats.DeadDeliveries != 0 {
		t.Errorf("stats = %+v", stats)
	}
}

func TestDeleteWebhookCascadesAndPrune(t *testing.T) {
	st := open(t)
	ep := webhookEndpoint("wh_1", "hooks", "https://hooks.example.com/h", []string{"*"}, true)
	if err := st.AddWebhookEndpoint(ep); err != nil {
		t.Fatalf("add endpoint: %v", err)
	}
	d, err := st.EnqueueWebhookDelivery(ep.ID, "evt_1", model.EventWebhookTest, []byte(`{}`))
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	_ = st.ClaimDueWebhookDeliveries(time.Now(), time.Minute, 10)
	_ = st.FinishWebhookDelivery(WebhookDeliveryResult{ID: d.ID, Attempts: 1, Error: "failed", NextAttemptAt: time.Now().Add(time.Hour), At: time.Now()})

	// Prune an old delivery and its attempts, keeping a recent one.
	if _, err := st.db.Exec(`UPDATE webhook_deliveries SET created_at = ? WHERE id = ?`,
		ts(time.Now().AddDate(0, 0, -60)), d.ID); err != nil {
		t.Fatalf("age delivery: %v", err)
	}
	removed, err := st.PruneRecords(time.Now(), 30)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if removed == 0 {
		t.Error("prune removed nothing")
	}
	if _, ok := st.WebhookDelivery(d.ID); ok {
		t.Error("old webhook delivery survived pruning")
	}
	if attempts := st.WebhookDeliveryAttempts(d.ID); len(attempts) != 0 {
		t.Errorf("old webhook attempts survived pruning: %+v", attempts)
	}

	// Deleting the endpoint also removes queued deliveries and attempts.
	d2, err := st.EnqueueWebhookDelivery(ep.ID, "evt_2", model.EventWebhookTest, []byte(`{}`))
	if err != nil {
		t.Fatalf("enqueue second: %v", err)
	}
	if err := st.DeleteWebhookEndpoint(ep.ID); err != nil {
		t.Fatalf("delete endpoint: %v", err)
	}
	if _, ok := st.WebhookDelivery(d2.ID); ok {
		t.Error("delivery survived endpoint deletion")
	}
	if err := st.DeleteWebhookEndpoint(ep.ID); err != ErrNotFound {
		t.Errorf("second delete = %v, want ErrNotFound", err)
	}
}
