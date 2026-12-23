// Package validate holds the input checks shared by the HTTP API and the mail
// agent, so that a value accepted by one is accepted by the other.
package validate

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	domainRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	localRE    = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}$`)
	selectorRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
)

// MaxPasswordBytes is the bcrypt input limit. Longer passwords are rejected
// rather than silently truncated.
const MaxPasswordBytes = 72

// MinPasswordBytes is the shortest password the API accepts.
const MinPasswordBytes = 12

// Domain checks a domain name.
func Domain(name string) error {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return fmt.Errorf("domain is required")
	}
	if len(name) > 253 {
		return fmt.Errorf("domain %q is longer than 253 characters", name)
	}
	if !domainRE.MatchString(name) {
		return fmt.Errorf("domain %q is not a valid domain name", name)
	}
	return nil
}

// Selector checks a DKIM selector, which becomes a DNS label.
func Selector(s string) error {
	if !selectorRE.MatchString(s) {
		return fmt.Errorf("selector %q may only contain letters, digits, dots, dashes and underscores", s)
	}
	return nil
}

// Username checks an SMTP account name. Accounts are email addresses so that
// every credential is tied to a sending domain.
func Username(name string) error {
	name = strings.TrimSpace(name)
	at := strings.LastIndex(name, "@")
	if at <= 0 || at == len(name)-1 {
		return fmt.Errorf("username %q must be an email address", name)
	}
	if !localRE.MatchString(name[:at]) {
		return fmt.Errorf("username %q has an invalid local part", name)
	}
	return Domain(name[at+1:])
}

// Password checks a submission password.
func Password(pw string) error {
	if len(pw) < MinPasswordBytes {
		return fmt.Errorf("password must be at least %d bytes", MinPasswordBytes)
	}
	if len(pw) > MaxPasswordBytes {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordBytes)
	}
	return nil
}
