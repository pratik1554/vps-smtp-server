package dkim

import (
	"bytes"
	"strings"
	"testing"
)

func TestGenerateAndLoad(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !bytes.Contains(key.PrivatePEM, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("unexpected private key format: %q", string(key.PrivatePEM[:40]))
	}
	if !strings.HasPrefix(key.DNSTxt, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("unexpected dns record: %q", key.DNSTxt)
	}

	txt, fingerprint, err := Load(key.PrivatePEM)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if txt != key.DNSTxt {
		t.Error("the dns record changed after reloading the key")
	}
	if fingerprint != key.Fingerprint {
		t.Error("the fingerprint changed after reloading the key")
	}
}

func TestPublicKeyFromRecord(t *testing.T) {
	if got := PublicKeyFromRecord("v=DKIM1; k=rsa; p=ABC DEF; t=s"); got != "ABCDEF" {
		t.Errorf("got %q, want ABCDEF", got)
	}
	if got := PublicKeyFromRecord("v=DKIM1; k=rsa"); got != "" {
		t.Errorf("got %q, want an empty string", got)
	}
}

func TestLoadRejectsGarbage(t *testing.T) {
	if _, _, err := Load([]byte("this is not a key")); err == nil {
		t.Fatal("expected an error")
	}
}
