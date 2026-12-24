package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

var testNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func open(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestStateSurvivesReload(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	if err := st.UpsertUser(model.User{
		Username:  "a@example.com",
		Hash:      "hash",
		Enabled:   true,
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	if err := st.UpsertDomain(model.Domain{
		Name: "example.com",
		Keys: []model.DKIMKey{{
			Selector:  "s202612",
			DNSTxt:    "v=DKIM1; k=rsa; p=AAA",
			Active:    true,
			CreatedAt: testNow,
		}},
		Quota:     model.Quota{DailyLimit: 10},
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("upsert domain: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	user, ok := reopened.User("A@Example.com")
	if !ok || user.Hash != "hash" || !user.Enabled {
		t.Errorf("user did not survive a reload: %+v (ok=%v)", user, ok)
	}

	domain, ok := reopened.MatchDomain("mail.example.com")
	if !ok || domain.Name != "example.com" || domain.Quota.DailyLimit != 10 {
		t.Errorf("subdomain lookup failed: %+v (ok=%v)", domain, ok)
	}
	if len(domain.Keys) != 1 || domain.Keys[0].Selector != "s202612" {
		t.Errorf("DKIM keys did not survive: %+v", domain.Keys)
	}
	if _, ok := reopened.MatchDomain("example.net"); ok {
		t.Error("an unrelated domain matched")
	}
}

func TestUpsertKeepsCreationTime(t *testing.T) {
	st := open(t)

	if err := st.UpsertDomain(model.Domain{Name: "example.com", CreatedAt: testNow}); err != nil {
		t.Fatalf("create: %v", err)
	}
	later := testNow.Add(48 * time.Hour)
	if err := st.UpsertDomain(model.Domain{
		Name:      "example.com",
		Quota:     model.Quota{DailyLimit: 5},
		CreatedAt: later,
	}); err != nil {
		t.Fatalf("update: %v", err)
	}

	domain, _ := st.Domain("example.com")
	if !domain.CreatedAt.Equal(testNow) {
		t.Errorf("creation time changed to %s, want %s", domain.CreatedAt, testNow)
	}
	if domain.Quota.DailyLimit != 5 {
		t.Errorf("quota was not updated: %+v", domain.Quota)
	}
}

func TestReserveQuotas(t *testing.T) {
	st := open(t)

	keys := []QuotaKey{
		{Kind: "user", Name: "a@example.com", Limit: 2},
		{Kind: "domain", Name: "example.com", Limit: 3},
	}

	for i := 0; i < 2; i++ {
		if allowed, blocked := st.ReserveQuotas(testNow, keys); !allowed {
			t.Fatalf("reservation %d refused because of %q", i, blocked)
		}
	}

	allowed, blocked := st.ReserveQuotas(testNow, keys)
	if allowed {
		t.Fatal("the third reservation should have been refused")
	}
	if blocked != "a@example.com" {
		t.Errorf("blocked = %q, want the account", blocked)
	}

	if got := st.Usage("user", "a@example.com", testNow); got != 2 {
		t.Errorf("user usage = %d, want 2", got)
	}
	// A refused reservation must not consume the other counter.
	if got := st.Usage("domain", "example.com", testNow); got != 2 {
		t.Errorf("domain usage = %d, want 2", got)
	}

	// A new day starts the counters again.
	nextDay := testNow.Add(24 * time.Hour)
	if allowed, _ := st.ReserveQuotas(nextDay, keys); !allowed {
		t.Error("the quota should reset on a new day")
	}
}

func TestPruneCounters(t *testing.T) {
	st := open(t)

	old := testNow.AddDate(0, 0, -10)
	if allowed, _ := st.ReserveQuotas(old, []QuotaKey{{Kind: "domain", Name: "example.com"}}); !allowed {
		t.Fatal("the reservation should have been allowed")
	}
	if got := st.Usage("domain", "example.com", old); got != 1 {
		t.Fatalf("usage before pruning = %d, want 1", got)
	}

	st.PruneCounters(testNow, 7)
	if got := st.Usage("domain", "example.com", old); got != 0 {
		t.Errorf("usage after pruning = %d, want 0", got)
	}
}

func TestBounceRoundTrip(t *testing.T) {
	st := open(t)

	bounce := model.Bounce{
		ID:              NewID(),
		ReceivedAt:      testNow,
		EnvelopeSender:  "MAILER-DAEMON@remote.test",
		IntakeRecipient: "bounces@example.com",
		Failures: []model.BounceFailure{{
			FinalRecipient: "gone@example.com",
			Status:         "5.1.1",
			Hard:           true,
			Verified:       true,
		}},
		Size: 42,
	}
	if err := st.AddBounce(bounce, nil); err != nil {
		t.Fatalf("add bounce: %v", err)
	}

	got := st.Bounces(10)
	if len(got) != 1 {
		t.Fatalf("got %d bounces, want 1", len(got))
	}
	if got[0].Failures[0].FinalRecipient != "gone@example.com" || !got[0].Failures[0].Verified {
		t.Errorf("unexpected failure: %+v", got[0].Failures[0])
	}
	if st.Stats().Bounces != 1 {
		t.Errorf("stats report %d bounces, want 1", st.Stats().Bounces)
	}
}

func TestInboundRawIsStoredOnce(t *testing.T) {
	st := open(t)

	id := NewID()
	if err := st.AddInbound(model.InboundMessage{ID: id, ReceivedAt: testNow, Kind: "bounce"}, []byte("raw body")); err != nil {
		t.Fatalf("add inbound: %v", err)
	}
	raw, ok := st.RawInbound(id)
	if !ok || string(raw) != "raw body" {
		t.Errorf("raw inbound = %q (ok=%v), want the stored message", raw, ok)
	}
}

func TestPruneRecords(t *testing.T) {
	st := open(t)

	old := testNow.AddDate(0, 0, -40)
	recent := testNow.AddDate(0, 0, -1)

	if err := st.AddBounce(model.Bounce{ID: "old-bounce", ReceivedAt: old}, nil); err != nil {
		t.Fatalf("add old bounce: %v", err)
	}
	if err := st.AddBounce(model.Bounce{ID: "new-bounce", ReceivedAt: recent}, nil); err != nil {
		t.Fatalf("add new bounce: %v", err)
	}
	if err := st.AddInbound(model.InboundMessage{ID: "old-inbound", ReceivedAt: old}, []byte("raw")); err != nil {
		t.Fatalf("add old inbound: %v", err)
	}
	if err := st.RecordMessage(model.Message{ID: "old-message", CreatedAt: old, Domain: "example.com", Recipient: "a@x.test"}); err != nil {
		t.Fatalf("record old message: %v", err)
	}
	if err := st.RecordMessage(model.Message{ID: "new-message", CreatedAt: recent, Domain: "example.com", Recipient: "a@x.test"}); err != nil {
		t.Fatalf("record new message: %v", err)
	}
	if err := st.AddEvent(model.Event{ID: "old-event", MessageID: "old-message", At: old, Type: model.EventSubmitted}); err != nil {
		t.Fatalf("add old event: %v", err)
	}
	if err := st.AuditFields(old, "old.action", "test", nil); err != nil {
		t.Fatalf("audit old: %v", err)
	}
	if err := st.AuditFields(recent, "new.action", "test", nil); err != nil {
		t.Fatalf("audit new: %v", err)
	}

	removed, err := st.PruneRecords(testNow, 30)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if removed != 5 {
		t.Errorf("removed %d rows, want 5 (bounce, inbound, message, event, audit)", removed)
	}
	if got := st.Bounces(10); len(got) != 1 || got[0].ID != "new-bounce" {
		t.Errorf("bounces after pruning = %+v, want only the new one", got)
	}
	if got := st.Inbound(10); len(got) != 0 {
		t.Errorf("inbound after pruning = %+v, want none", got)
	}
	if got := st.Messages(MessageFilter{Limit: 10}); len(got) != 1 || got[0].ID != "new-message" {
		t.Errorf("messages after pruning = %+v, want only the new one", got)
	}

	// Pruning again is a no-op, and zero days disables it entirely.
	removed, err = st.PruneRecords(testNow, 30)
	if err != nil || removed != 0 {
		t.Errorf("second prune removed %d, err %v; want 0, nil", removed, err)
	}
	removed, err = st.PruneRecords(testNow, 0)
	if err != nil || removed != 0 {
		t.Errorf("disabled prune removed %d, err %v; want 0, nil", removed, err)
	}
}

func TestSuppressionsAreDomainScoped(t *testing.T) {
	st := open(t)

	if st.Suppressed("example.com", "gone@example.com") {
		t.Error("nothing should be suppressed yet")
	}
	if err := st.AddSuppression(model.Suppression{
		Domain: "example.com",
		Email:  "Gone@Example.com",
		Reason: "user unknown (5.1.1)",
		Status: "5.1.1",
		At:     testNow,
	}); err != nil {
		t.Fatalf("add suppression: %v", err)
	}
	if !st.Suppressed("example.com", "gone@example.com") {
		t.Error("the address should be suppressed for its own domain")
	}
	if st.Suppressed("other.test", "gone@example.com") {
		t.Error("a suppression must not leak into another sending domain")
	}
	if got := st.Suppressions("example.com", 10); len(got) != 1 || got[0].Email != "gone@example.com" {
		t.Errorf("unexpected list: %+v", got)
	}
	if got := st.Suppressions("other.test", 10); len(got) != 0 {
		t.Errorf("another domain's list should be empty: %+v", got)
	}

	// A record without a domain (imported from the pre-SQLite layout) applies
	// to every domain.
	if err := st.AddSuppression(model.Suppression{Email: "legacy@example.com", At: testNow}); err != nil {
		t.Fatalf("add legacy suppression: %v", err)
	}
	if !st.Suppressed("anything.test", "legacy@example.com") {
		t.Error("a server-wide suppression must apply to every domain")
	}

	if err := st.DeleteSuppression("example.com", "GONE@example.com"); err != nil {
		t.Fatalf("delete suppression: %v", err)
	}
	if st.Suppressed("example.com", "gone@example.com") {
		t.Error("the address should no longer be suppressed")
	}
	if err := st.DeleteSuppression("example.com", "gone@example.com"); err != ErrNotFound {
		t.Errorf("second delete = %v, want ErrNotFound", err)
	}
}

func TestMessageCorrelation(t *testing.T) {
	st := open(t)

	older := model.Message{
		ID:        "m1",
		CreatedAt: testNow.Add(-2 * time.Hour),
		Account:   "a@example.com",
		Sender:    "a@example.com",
		Domain:    "example.com",
		Recipient: "rcpt@elsewhere.test",
		Token:     "tok-1",
	}
	newer := model.Message{
		ID:        "m2",
		CreatedAt: testNow.Add(-time.Hour),
		Account:   "a@example.com",
		Sender:    "a@example.com",
		Domain:    "example.com",
		Recipient: "rcpt@elsewhere.test",
		Token:     "tok-2",
		Session:   "127.0.0.1:1234|a@example.com",
	}
	for _, m := range []model.Message{older, newer} {
		if err := st.RecordMessage(m); err != nil {
			t.Fatalf("record %s: %v", m.ID, err)
		}
	}

	got, ok := st.MatchMessage("example.com", "RCPT@elsewhere.test", testNow.Add(-24*time.Hour))
	if !ok || got.ID != "m2" {
		t.Errorf("most recent match = %+v (ok=%v), want m2", got, ok)
	}
	if _, ok := st.MatchMessage("other.test", "rcpt@elsewhere.test", testNow.Add(-24*time.Hour)); ok {
		t.Error("a message must not match another sending domain")
	}
	if _, ok := st.MatchMessage("example.com", "rcpt@elsewhere.test", testNow); ok {
		t.Error("a message older than the window must not match")
	}
	if m, ok := st.MatchMessageByToken("tok-1"); !ok || m.ID != "m1" {
		t.Errorf("token match = %+v (ok=%v), want m1", m, ok)
	}

	// A bounced record no longer matches, so a second notification for the
	// same recipient cannot suppress twice.
	if err := st.UpdateMessageStatus("m2", model.StatusBounced); err != nil {
		t.Fatalf("update status: %v", err)
	}
	got, ok = st.MatchMessage("example.com", "rcpt@elsewhere.test", testNow.Add(-24*time.Hour))
	if !ok || got.ID != "m1" {
		t.Errorf("after a bounce the match = %+v (ok=%v), want m1", got, ok)
	}

	// The end-of-data hook links the queue id and records the queued event.
	linked, err := st.AttachQueueID("127.0.0.1:1234|a@example.com", "ABC123")
	if err != nil || len(linked) != 1 || linked[0].ID != "m2" {
		t.Fatalf("attach queue id = %+v, %v; want [m2], nil", linked, err)
	}
	m, ok := st.MatchMessageByQueue("ABC123", "rcpt@elsewhere.test")
	if !ok || m.ID != "m2" {
		t.Errorf("queue match = %+v (ok=%v), want m2", m, ok)
	}
	events := st.Events("m2", 10)
	if len(events) != 1 || events[0].Type != model.EventQueued {
		t.Errorf("events = %+v, want one queued event", events)
	}
}

func TestAPIKeys(t *testing.T) {
	st := open(t)

	hash := HashToken("secret-token")
	if err := st.AddAPIKey(model.APIKey{ID: "k1", Name: "reader", Scopes: []string{"read"}}, hash); err != nil {
		t.Fatalf("add key: %v", err)
	}
	key, ok := st.APIKeyByHash(hash)
	if !ok || key.Name != "reader" || len(key.Scopes) != 1 {
		t.Errorf("lookup = %+v (ok=%v)", key, ok)
	}
	if _, ok := st.APIKeyByHash(HashToken("other")); ok {
		t.Error("an unknown token must not resolve")
	}
	if got := st.APIKeys(); len(got) != 1 {
		t.Errorf("keys = %+v, want one", got)
	}
	if err := st.DeleteAPIKey("k1"); err != nil {
		t.Fatalf("delete key: %v", err)
	}
	if err := st.DeleteAPIKey("k1"); err != ErrNotFound {
		t.Errorf("second delete = %v, want ErrNotFound", err)
	}
}

func TestLegacyStateIsImported(t *testing.T) {
	dir := t.TempDir()

	legacy := map[string]any{
		"version": 1,
		"users": map[string]any{
			"a@example.com": map[string]any{
				"username": "a@example.com", "hash": "hash", "enabled": true,
				"domains": []string{"example.com"}, "daily_limit": 5,
			},
		},
		"domains": map[string]any{
			"example.com": map[string]any{
				"domain": "example.com",
				"keys":   []map[string]any{{"selector": "s1", "dns_txt": "v=DKIM1; k=rsa; p=AAA", "active": true}},
				"quota":  map[string]any{"daily_limit": 10},
			},
		},
		"suppressions": map[string]any{
			"gone@example.com": map[string]any{"email": "gone@example.com", "reason": "hard bounce", "status": "5.1.1"},
		},
		"counters": map[string]any{"user:a@example.com:2026-12-23": 3},
	}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0o600); err != nil {
		t.Fatalf("write state.json: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "bounces"), 0o750); err != nil {
		t.Fatalf("mkdir bounces: %v", err)
	}
	bounce := model.Bounce{ID: "legacy-bounce", ReceivedAt: testNow, IntakeRecipient: "bounces@example.com"}
	raw, _ := json.Marshal(bounce)
	if err := os.WriteFile(filepath.Join(dir, "bounces", "legacy-bounce.json"), raw, 0o600); err != nil {
		t.Fatalf("write bounce: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bounces", "legacy-bounce.eml"), []byte("raw"), 0o600); err != nil {
		t.Fatalf("write bounce raw: %v", err)
	}

	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open with legacy state: %v", err)
	}
	defer st.Close()

	user, ok := st.User("a@example.com")
	if !ok || user.DailyLimit != 5 || !user.Enabled {
		t.Errorf("imported user = %+v (ok=%v)", user, ok)
	}
	domain, ok := st.Domain("example.com")
	if !ok || len(domain.Keys) != 1 || domain.Quota.DailyLimit != 10 {
		t.Errorf("imported domain = %+v (ok=%v)", domain, ok)
	}
	if !st.Suppressed("example.com", "gone@example.com") {
		t.Error("the imported suppression must apply to every domain")
	}
	if got := st.Usage("user", "a@example.com", testNow); got != 3 {
		t.Errorf("imported counter = %d, want 3", got)
	}
	if got := st.Bounces(10); len(got) != 1 || got[0].ID != "legacy-bounce" {
		t.Errorf("imported bounces = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json.migrated")); err != nil {
		t.Errorf("state.json was not renamed: %v", err)
	}

	// A second start must not import anything twice.
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer again.Close()
	if got := again.Users(); len(got) != 1 {
		t.Errorf("users after reopen = %d, want 1", len(got))
	}
}
