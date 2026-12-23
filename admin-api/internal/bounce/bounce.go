// Package bounce parses delivery status notifications (RFC 3464) well enough
// to know which recipients failed and whether the failure is permanent.
package bounce

import (
	"bufio"
	"bytes"
	"net/mail"
	"regexp"
	"strings"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/mimeutil"
)

// Failure categories. Only a confirmed 5.1.1 "user unknown" is safe to
// suppress: other permanent failures (mailbox full, policy rejection, ...) can
// be fixed, so they are recorded but must not stop future mail.
const (
	CategoryUserUnknown = "user_unknown"
	CategoryPermanent   = "permanent"
	CategoryTemporary   = "temporary"
	CategoryUnknown     = "unknown"
)

// Failure is one recipient of a delivery status notification. Category
// classifies the status code and Suppress reports whether the recipient should
// be added to the suppression list. Hard is kept for compatibility with API
// clients: it is true for any 5.x.x status (and for "Action: failed" without a
// status), which is broader than the suppression decision.
type Failure struct {
	FinalRecipient    string
	OriginalRecipient string
	Action            string
	Status            string
	Diagnostic        string
	Hard              bool
	Category          string
	Suppress          bool
}

// Report is what a delivery status notification says.
type Report struct {
	Failures []Failure
}

var diagnosticPrefixRE = regexp.MustCompile(`^[A-Za-z0-9-]+\s*;\s*`)

// Parse extracts the per-recipient delivery status from a message. It prefers
// the structured message/delivery-status part and falls back to scanning the
// raw message, which is what badly behaved senders leave us.
func Parse(raw []byte) (*Report, error) {
	if _, err := mail.ReadMessage(bytes.NewReader(raw)); err != nil {
		return nil, err
	}

	if parts, err := mimeutil.Walk(raw); err == nil {
		for _, p := range parts {
			if p.ContentType != "message/delivery-status" {
				continue
			}
			if failures := parseBlocks(p.Data); len(failures) > 0 {
				return &Report{Failures: failures}, nil
			}
		}
	}

	if failures := parseBlocks(raw); len(failures) > 0 {
		return &Report{Failures: failures}, nil
	}
	return &Report{}, nil
}

// parseBlocks reads the field blocks of a delivery-status body. A block starts
// at a Final-Recipient field or after a blank line, and continuation lines are
// folded into the field above them.
func parseBlocks(data []byte) []Failure {
	var out []Failure
	fields := map[string]string{}
	lastKey := ""

	flush := func() {
		if f, ok := failureFrom(fields); ok {
			out = append(out, f)
		}
		fields = map[string]string{}
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			lastKey = ""
			continue
		}
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && lastKey != "" {
			fields[lastKey] = strings.TrimSpace(fields[lastKey] + " " + strings.TrimSpace(line))
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			lastKey = ""
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		switch key {
		case "final-recipient", "original-recipient", "action", "status", "diagnostic-code":
			if key == "final-recipient" && fields["final-recipient"] != "" {
				// A new recipient started without a blank line in between.
				flush()
			}
			fields[key] = strings.TrimSpace(value)
			lastKey = key
		default:
			lastKey = ""
		}
	}
	flush()
	return out
}

func failureFrom(fields map[string]string) (Failure, bool) {
	if len(fields) == 0 {
		return Failure{}, false
	}
	f := Failure{
		FinalRecipient:    cleanAddress(fields["final-recipient"]),
		OriginalRecipient: cleanAddress(fields["original-recipient"]),
		Action:            strings.ToLower(fields["action"]),
		Status:            strings.TrimSpace(fields["status"]),
		Diagnostic:        strings.TrimSpace(diagnosticPrefixRE.ReplaceAllString(fields["diagnostic-code"], "")),
	}
	if f.FinalRecipient == "" && f.OriginalRecipient == "" && f.Status == "" && f.Action == "" {
		return Failure{}, false
	}
	f.Category, f.Hard, f.Suppress = classify(f)
	return f, true
}

// classify maps a failure's status code to a category and to the permanent
// (Hard) and suppression decisions. A 5.1.1 status is the only one that
// suppresses; any other 5.x.x is permanent but recorded only; 4.x.x is
// temporary; an absent or malformed status is record-only.
func classify(f Failure) (category string, hard, suppress bool) {
	code := statusCode(f.Status)
	switch {
	case code == "5.1.1":
		return CategoryUserUnknown, true, true
	case strings.HasPrefix(code, "5."):
		return CategoryPermanent, true, false
	case strings.HasPrefix(code, "4."):
		return CategoryTemporary, false, false
	default:
		// Keep the historical Hard behaviour for "Action: failed" without a
		// status, but never suppress without a confirmed 5.1.1.
		return CategoryUnknown, f.Action == "failed", false
	}
}

// statusCode takes the numeric status code from a Status field, dropping any
// trailing comment or whitespace.
func statusCode(status string) string {
	status = strings.TrimSpace(status)
	if i := strings.IndexAny(status, " \t("); i >= 0 {
		status = status[:i]
	}
	return status
}

func cleanAddress(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ";"); i >= 0 {
		v = v[i+1:]
	}
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "<")
	v = strings.TrimSuffix(v, ">")
	return strings.ToLower(strings.TrimSpace(v))
}
