package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

func TestRateLimitReturns429(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	s := New(Config{AdminToken: "secret", RateLimitPerMinute: 2}, st, nil, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	handler := s.Handler()

	call := func(path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if got := call("/v1/users"); got != http.StatusOK {
		t.Fatalf("first request = %d, want 200", got)
	}
	if got := call("/v1/users"); got != http.StatusOK {
		t.Fatalf("second request = %d, want 200", got)
	}
	if got := call("/v1/users"); got != http.StatusTooManyRequests {
		t.Fatalf("third request = %d, want 429", got)
	}

	// The intake endpoint is exempt: the mail agent must be able to deliver
	// bounces even when an administrator is being rate limited.
	req := httptest.NewRequest(http.MethodPost, "/internal/v1/inbound", strings.NewReader(""))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusTooManyRequests {
		t.Errorf("intake endpoint was rate limited (%d), want it exempt", rec.Code)
	}
}

func TestRateLimitDisabledByZero(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	s := New(Config{AdminToken: "secret"}, st, nil, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s.limiter != nil {
		t.Error("a zero limit must disable the limiter")
	}
}

func TestDesiredStateResolvesAllowedDomains(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	for _, d := range []model.Domain{
		{Name: "example.com", Keys: []model.DKIMKey{{Selector: "s1", Active: true}}, CreatedAt: now},
		{Name: "sub.example.com", CreatedAt: now},
		{Name: "other.test", CreatedAt: now},
	} {
		if err := st.UpsertDomain(d); err != nil {
			t.Fatalf("upsert domain %s: %v", d.Name, err)
		}
	}
	users := []model.User{
		{Username: "all@example.com", Hash: "h", Enabled: true},
		{Username: "only@example.com", Hash: "h", Domains: []string{"example.com"}, Enabled: true},
		{Username: "sub@example.com", Hash: "h", Domains: []string{"sub.example.com"}, Enabled: true},
		{Username: "off@example.com", Hash: "h", Enabled: false},
	}
	for _, u := range users {
		if err := st.UpsertUser(u); err != nil {
			t.Fatalf("upsert user %s: %v", u.Username, err)
		}
	}

	s := &Server{st: st}
	state := s.desiredState()
	if len(state.Users) != 3 {
		t.Fatalf("got %d enabled users, want 3: %+v", len(state.Users), state.Users)
	}

	got := map[string]string{}
	for _, u := range state.Users {
		got[u.Username] = strings.Join(u.Domains, ",")
	}
	want := map[string]string{
		"all@example.com":  "example.com,other.test,sub.example.com",
		"only@example.com": "example.com,sub.example.com",
		"sub@example.com":  "sub.example.com",
	}
	for name, domains := range want {
		if got[name] != domains {
			t.Errorf("user %s effective domains = %q, want %q", name, got[name], domains)
		}
	}
	if _, ok := got["off@example.com"]; ok {
		t.Error("a disabled user must not be sent to the agent")
	}
}

func TestPruneKeys(t *testing.T) {
	now := time.Now()
	keys := []model.DKIMKey{
		{Selector: "oldest", CreatedAt: now.Add(-72 * time.Hour)},
		{Selector: "older", CreatedAt: now.Add(-48 * time.Hour)},
		{Selector: "recent", CreatedAt: now.Add(-24 * time.Hour)},
		{Selector: "active", CreatedAt: now, Active: true},
	}

	got := pruneKeys(keys)
	if len(got) != 3 {
		t.Fatalf("got %d keys, want 3: %+v", len(got), got)
	}

	names := map[string]bool{}
	for _, k := range got {
		names[k.Selector] = true
	}
	if !names["active"] || !names["recent"] || !names["older"] {
		t.Errorf("unexpected keys kept: %+v", got)
	}
	if names["oldest"] {
		t.Error("the oldest retired key should have been dropped")
	}
}

func TestNextSelectorAvoidsCollisions(t *testing.T) {
	s := &Server{cfg: Config{SelectorPrefix: "s"}}
	base := s.defaultSelector()

	empty := model.Domain{Name: "example.com"}
	if got := s.nextSelector(empty); got != base {
		t.Errorf("nextSelector on an unused domain = %q, want %q", got, base)
	}

	used := model.Domain{Name: "example.com", Keys: []model.DKIMKey{{Selector: base}}}
	if got := s.nextSelector(used); got == base {
		t.Errorf("nextSelector returned the selector already in use: %q", got)
	}
}

func TestIsDMARCRecipient(t *testing.T) {
	cases := map[string]bool{
		"dmarc@example.com":         true,
		"DMARC@example.com":         true,
		"dmarc+reports@example.com": true,
		"bounces@example.com":       false,
		"dmarc":                     false,
		"":                          false,
	}
	for recipient, want := range cases {
		if got := isDMARCRecipient(recipient); got != want {
			t.Errorf("isDMARCRecipient(%q) = %v, want %v", recipient, got, want)
		}
	}
}

func TestNormalizeDomains(t *testing.T) {
	got, err := normalizeDomains([]string{"Example.COM", "example.com.", "other.test", ""})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(got) != 2 || got[0] != "example.com" || got[1] != "other.test" {
		t.Errorf("got %v", got)
	}

	if _, err := normalizeDomains([]string{"not a domain"}); err == nil {
		t.Error("expected an error for an invalid domain")
	}
}

func TestValidateQuota(t *testing.T) {
	if err := validateQuota(model.Quota{DailyLimit: 100, RampStart: 50, RampGrowth: 1.5}); err != nil {
		t.Errorf("valid quota rejected: %v", err)
	}
	if err := validateQuota(model.Quota{DailyLimit: -1}); err == nil {
		t.Error("a negative daily limit was accepted")
	}
	if err := validateQuota(model.Quota{RampGrowth: -1}); err == nil {
		t.Error("a negative growth factor was accepted")
	}
}

func TestEffectiveDailyLimitRamps(t *testing.T) {
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	d := model.Domain{
		Name:      "example.com",
		CreatedAt: created,
		Quota:     model.Quota{DailyLimit: 500, RampStart: 50, RampGrowth: 2, RampCap: 500},
	}

	if got := d.EffectiveDailyLimit(created); got != 50 {
		t.Errorf("day one limit = %d, want 50", got)
	}
	if got := d.EffectiveDailyLimit(created.Add(24 * time.Hour)); got != 100 {
		t.Errorf("day two limit = %d, want 100", got)
	}
	if got := d.EffectiveDailyLimit(created.Add(72 * time.Hour)); got != 400 {
		t.Errorf("day four limit = %d, want 400", got)
	}
	if got := d.EffectiveDailyLimit(created.Add(30 * 24 * time.Hour)); got != 500 {
		t.Errorf("the ramp should stop at the cap, got %d", got)
	}

	unlimited := model.Domain{Name: "example.com", CreatedAt: created}
	if got := unlimited.EffectiveDailyLimit(created); got != 0 {
		t.Errorf("a domain without a quota should be unlimited, got %d", got)
	}
}
