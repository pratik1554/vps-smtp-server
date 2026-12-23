package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
)

func newTestAgent(t *testing.T) (*Agent, Config) {
	t.Helper()

	dir := t.TempDir()
	cfg := Config{
		StateDir:      filepath.Join(dir, "state"),
		PostfixDir:    filepath.Join(dir, "postfix"),
		PostfixQueue:  filepath.Join(dir, "queue"),
		DovecotUsers:  filepath.Join(dir, "dovecot", "users"),
		RspamdConfDir: filepath.Join(dir, "rspamd"),
		DKIMDir:       filepath.Join(dir, "dkim"),
		MailLog:       filepath.Join(dir, "mail.log"),
		TLSDir:        filepath.Join(dir, "tls"),
		TLSHost:       "mail.example.com",
		TestMode:      true,
	}
	return New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))), cfg
}

func TestApplyRendersFiles(t *testing.T) {
	a, cfg := newTestAgent(t)

	state := agentapi.State{
		Users: []agentapi.User{
			{Username: "b@example.com", Hash: "$2a$12$bbb", Domains: []string{"sub.example.com", "example.com", "example.com"}},
			{Username: "a@example.com", Hash: "$2a$12$aaa", Domains: []string{"example.com"}},
			// An account with no allowed domain stays out of from_auth.map so
			// that Rspamd rejects its mail.
			{Username: "c@example.com", Hash: "$2a$12$ccc"},
		},
		Domains: []agentapi.DomainState{{Domain: "example.com", ActiveSelector: "s202612"}},
	}

	res, err := a.Apply(context.Background(), state)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !res.UsersChanged || !res.FromAuthChanged || !res.DomainsChanged {
		t.Errorf("expected changes to be reported, got %+v", res)
	}

	users, err := os.ReadFile(cfg.DovecotUsers)
	if err != nil {
		t.Fatalf("read users: %v", err)
	}
	want := "a@example.com:{BLF-CRYPT}$2a$12$aaa\nb@example.com:{BLF-CRYPT}$2a$12$bbb\nc@example.com:{BLF-CRYPT}$2a$12$ccc\n"
	if string(users) != want {
		t.Errorf("users file = %q, want %q", users, want)
	}

	fromAuth, err := os.ReadFile(filepath.Join(cfg.RspamdConfDir, "from_auth.map"))
	if err != nil {
		t.Fatalf("read from_auth.map: %v", err)
	}
	wantFromAuth := "a@example.com example.com\nb@example.com example.com,sub.example.com\n"
	if string(fromAuth) != wantFromAuth {
		t.Errorf("from_auth.map = %q, want %q", fromAuth, wantFromAuth)
	}

	relay, err := os.ReadFile(filepath.Join(cfg.PostfixDir, "relay_domains"))
	if err != nil {
		t.Fatalf("read relay_domains: %v", err)
	}
	if !strings.Contains(string(relay), `/^example\.com$/ OK`) {
		t.Errorf("relay_domains is missing the registered domain: %q", relay)
	}
	if !strings.Contains(string(relay), `/^mail\.example\.com$/ OK`) {
		t.Errorf("relay_domains is missing the mail hostname: %q", relay)
	}

	transport, err := os.ReadFile(filepath.Join(cfg.PostfixDir, "transport"))
	if err != nil {
		t.Fatalf("read transport: %v", err)
	}
	if !strings.Contains(string(transport), `/@example\.com$/ bouncepipe:`) {
		t.Errorf("transport is missing the address rule: %q", transport)
	}

	// The signing key does not exist yet. A domain without a key must stay out
	// of the signing maps, so that Rspamd does not try to sign with a file
	// that is not there, and the agent must say so.
	for _, name := range []string{"dkim_selectors.map", "dkim_paths.map"} {
		data, err := os.ReadFile(filepath.Join(cfg.RspamdConfDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if len(data) != 0 {
			t.Errorf("%s should be empty without a key, got %q", name, data)
		}
	}
	if len(res.Keys) != 0 {
		t.Errorf("expected no keys, got %+v", res.Keys)
	}
	if len(res.Warnings) == 0 {
		t.Error("expected a warning about the missing key")
	}

	// Once the key exists, the next apply puts the domain into the maps.
	if _, err := a.EnsureKey("example.com", "s202612"); err != nil {
		t.Fatalf("ensure key: %v", err)
	}

	res, err = a.Apply(context.Background(), state)
	if err != nil {
		t.Fatalf("apply with a key: %v", err)
	}
	if !res.DomainsChanged {
		t.Error("expected the signing maps to change once the key exists")
	}
	if res.UsersChanged {
		t.Error("the credentials should not have changed")
	}
	if len(res.Keys) != 1 || res.Keys[0].DNSTxt == "" {
		t.Fatalf("expected one key with a dns record, got %+v", res.Keys)
	}

	selectors, err := os.ReadFile(filepath.Join(cfg.RspamdConfDir, "dkim_selectors.map"))
	if err != nil {
		t.Fatalf("read selector map: %v", err)
	}
	if string(selectors) != "example.com s202612\n" {
		t.Errorf("selector map = %q", selectors)
	}

	paths, err := os.ReadFile(filepath.Join(cfg.RspamdConfDir, "dkim_paths.map"))
	if err != nil {
		t.Fatalf("read path map: %v", err)
	}
	wantPath := "example.com " + filepath.Join(cfg.DKIMDir, "example.com.s202612.key") + "\n"
	if string(paths) != wantPath {
		t.Errorf("path map = %q, want %q", paths, wantPath)
	}

	// Applying the same state again must be a no-op.
	third, err := a.Apply(context.Background(), state)
	if err != nil {
		t.Fatalf("third apply: %v", err)
	}
	if third.UsersChanged || third.FromAuthChanged || third.DomainsChanged {
		t.Errorf("the third apply reported changes: %+v", third)
	}
}

func TestRenderFromAuthRejectsUnsafeUsername(t *testing.T) {
	a, _ := newTestAgent(t)

	_, err := a.Apply(context.Background(), agentapi.State{
		Users: []agentapi.User{
			{Username: "bad user@example.com", Hash: "hash", Domains: []string{"example.com"}},
		},
	})
	if err == nil {
		t.Fatal("expected an error for a username containing whitespace")
	}
}

func TestEnsureKeyIsIdempotent(t *testing.T) {
	a, cfg := newTestAgent(t)

	info, err := a.EnsureKey("example.com", "s202612")
	if err != nil {
		t.Fatalf("ensure key: %v", err)
	}
	if !info.Created {
		t.Error("the first call should create the key")
	}
	if !strings.HasPrefix(info.DNSTxt, "v=DKIM1; k=rsa; p=") {
		t.Errorf("unexpected dns record: %q", info.DNSTxt)
	}
	if _, err := os.Stat(filepath.Join(cfg.DKIMDir, "example.com.s202612.key")); err != nil {
		t.Fatalf("key file: %v", err)
	}

	again, err := a.EnsureKey("example.com", "s202612")
	if err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	if again.Created {
		t.Error("the second call should reuse the existing key")
	}
	if again.DNSTxt != info.DNSTxt {
		t.Error("the dns record changed between calls")
	}
}

func TestEnsureKeyRejectsBadInput(t *testing.T) {
	a, _ := newTestAgent(t)

	if _, err := a.EnsureKey("not a domain", "s1"); err == nil {
		t.Error("expected an error for the domain")
	}
	if _, err := a.EnsureKey("example.com", "bad selector"); err == nil {
		t.Error("expected an error for the selector")
	}
}

func TestSelfSign(t *testing.T) {
	dir := t.TempDir()
	if err := SelfSign("mail.example.com", dir); err != nil {
		t.Fatalf("selfsign: %v", err)
	}
	for _, name := range []string{"mail.crt", "mail.key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if info.Size() == 0 {
			t.Errorf("%s is empty", name)
		}
	}
}
