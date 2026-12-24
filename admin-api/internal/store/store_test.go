package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

var testNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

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

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}

	user, ok := reopened.User("A@Example.com")
	if !ok || user.Hash != "hash" {
		t.Errorf("user did not survive a reload: %+v (ok=%v)", user, ok)
	}

	domain, ok := reopened.MatchDomain("mail.example.com")
	if !ok || domain.Name != "example.com" {
		t.Errorf("subdomain lookup failed: %+v (ok=%v)", domain, ok)
	}
	if _, ok := reopened.MatchDomain("example.net"); ok {
		t.Error("an unrelated domain matched")
	}
}

func TestUpsertKeepsCreationTime(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}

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
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}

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
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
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
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	bounce := model.Bounce{
		ID:              NewID(),
		ReceivedAt:      testNow,
		EnvelopeSender:  "MAILER-DAEMON@remote.test",
		IntakeRecipient: "bounces@example.com",
		Failures: []model.BounceFailure{{
			FinalRecipient: "gone@example.com",
			Status:         "5.1.1",
			Hard:           true,
		}},
		Size: 42,
	}
	if err := st.AddBounce(bounce, []byte("raw message")); err != nil {
		t.Fatalf("add bounce: %v", err)
	}

	got := st.Bounces(10)
	if len(got) != 1 {
		t.Fatalf("got %d bounces, want 1", len(got))
	}
	if got[0].Failures[0].FinalRecipient != "gone@example.com" {
		t.Errorf("unexpected failure: %+v", got[0].Failures[0])
	}
	if st.Stats().Bounces != 1 {
		t.Errorf("stats report %d bounces, want 1", st.Stats().Bounces)
	}
}

func TestPruneRecords(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	oldID := testNow.AddDate(0, 0, -40).UTC().Format(idTimeLayout) + "-deadbeef"
	newID := testNow.AddDate(0, 0, -1).UTC().Format(idTimeLayout) + "-cafebabe"

	if err := st.AddBounce(model.Bounce{ID: oldID, ReceivedAt: testNow.AddDate(0, 0, -40)}, []byte("old raw")); err != nil {
		t.Fatalf("add old bounce: %v", err)
	}
	if err := st.AddBounce(model.Bounce{ID: newID, ReceivedAt: testNow.AddDate(0, 0, -1)}, []byte("new raw")); err != nil {
		t.Fatalf("add new bounce: %v", err)
	}
	if err := st.AddInbound(model.InboundMessage{ID: oldID, ReceivedAt: testNow.AddDate(0, 0, -40)}, []byte("old inbound")); err != nil {
		t.Fatalf("add old inbound: %v", err)
	}

	auditOld := `{"at":"` + testNow.AddDate(0, 0, -40).UTC().Format(time.RFC3339) + `","action":"old"}`
	auditNew := `{"at":"` + testNow.AddDate(0, 0, -1).UTC().Format(time.RFC3339) + `","action":"new"}`
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(auditOld+"\n"+auditNew+"\n"), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}

	removed, err := st.PruneRecords(testNow, 30)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if removed != 2 {
		t.Errorf("removed %d records, want 2 (old bounce and old inbound)", removed)
	}
	if got := st.Bounces(10); len(got) != 1 || got[0].ID != newID {
		t.Errorf("bounces after pruning = %+v, want only the new one", got)
	}
	if got := st.Inbound(10); len(got) != 0 {
		t.Errorf("inbound after pruning = %+v, want none", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "bounces", oldID+".eml")); !os.IsNotExist(err) {
		t.Errorf("old raw companion still present, stat err = %v", err)
	}
	audit, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if strings.Contains(string(audit), `"old"`) || !strings.Contains(string(audit), `"new"`) {
		t.Errorf("audit after pruning = %q, want only the new line", audit)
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

func TestSuppressions(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	if st.Suppressed("gone@example.com") {
		t.Error("nothing should be suppressed yet")
	}
	if err := st.AddSuppression(model.Suppression{
		Email:  "Gone@Example.com",
		Reason: "hard bounce",
		Status: "5.1.1",
		At:     testNow,
	}); err != nil {
		t.Fatalf("add suppression: %v", err)
	}
	if !st.Suppressed("gone@example.com") {
		t.Error("the address should be suppressed")
	}
	if got := st.Suppressions(10); len(got) != 1 || got[0].Email != "gone@example.com" {
		t.Errorf("unexpected list: %+v", got)
	}
	if err := st.DeleteSuppression("GONE@example.com"); err != nil {
		t.Fatalf("delete suppression: %v", err)
	}
	if st.Suppressed("gone@example.com") {
		t.Error("the address should no longer be suppressed")
	}
	if err := st.DeleteSuppression("gone@example.com"); err != ErrNotFound {
		t.Errorf("second delete = %v, want ErrNotFound", err)
	}
}
