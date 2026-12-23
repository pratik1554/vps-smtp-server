package validate

import (
	"strings"
	"testing"
)

func TestDomain(t *testing.T) {
	good := []string{"example.com", "mail.example.co.uk", "EXAMPLE.com", "example.com."}
	for _, name := range good {
		if err := Domain(name); err != nil {
			t.Errorf("Domain(%q) = %v, want nil", name, err)
		}
	}

	bad := []string{"", "example", "-example.com", "example..com", "exa mple.com", "https://example.com"}
	for _, name := range bad {
		if err := Domain(name); err == nil {
			t.Errorf("Domain(%q) = nil, want an error", name)
		}
	}
}

func TestSelector(t *testing.T) {
	good := []string{"s202612", "default", "s.1", "a_b"}
	for _, s := range good {
		if err := Selector(s); err != nil {
			t.Errorf("Selector(%q) = %v, want nil", s, err)
		}
	}

	bad := []string{"", "-leading", "with space", "with/slash", strings.Repeat("a", 64)}
	for _, s := range bad {
		if err := Selector(s); err == nil {
			t.Errorf("Selector(%q) = nil, want an error", s)
		}
	}
}

func TestUsername(t *testing.T) {
	good := []string{"user@example.com", "first.last+tag@example.com"}
	for _, name := range good {
		if err := Username(name); err != nil {
			t.Errorf("Username(%q) = %v, want nil", name, err)
		}
	}

	bad := []string{"user", "@example.com", "user@", "user@bad domain", "us er@example.com"}
	for _, name := range bad {
		if err := Username(name); err == nil {
			t.Errorf("Username(%q) = nil, want an error", name)
		}
	}
}

func TestPassword(t *testing.T) {
	if err := Password(strings.Repeat("a", 12)); err != nil {
		t.Errorf("a 12 byte password was rejected: %v", err)
	}
	if err := Password(strings.Repeat("a", 11)); err == nil {
		t.Error("an 11 byte password was accepted")
	}
	if err := Password(strings.Repeat("a", 73)); err == nil {
		t.Error("a password longer than bcrypt's limit was accepted")
	}
}
