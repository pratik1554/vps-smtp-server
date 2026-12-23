package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/bounce"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

func postDSN(t *testing.T, s *Server, recipient, status string) {
	t.Helper()

	raw := "From: MAILER-DAEMON@remote.test\r\n" +
		"To: bounces@example.com\r\n" +
		"Subject: Delivery Status Notification\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; " + recipient + "\r\n" +
		"Action: failed\r\n" +
		"Status: " + status + "\r\n" +
		"Diagnostic-Code: smtp; 550 " + status + " delivery failed\r\n"

	req := httptest.NewRequest(http.MethodPost, "/internal/inbound", strings.NewReader(raw))
	req.Header.Set("X-Internal-Token", "internal")
	req.Header.Set("X-Envelope-Sender", "")
	req.Header.Set("X-Envelope-Recipient", "bounces@example.com")
	rec := httptest.NewRecorder()
	s.handleInbound(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("inbound for %s (%s) = %d: %s", recipient, status, rec.Code, rec.Body.String())
	}
}

func TestInboundSuppressesOnlyUserUnknown(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	s := New(Config{InternalToken: "internal"}, st, nil, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	cases := []struct {
		recipient  string
		status     string
		hard       bool
		suppress   bool
		category   string
		suppressed bool
	}{
		{"gone@example.com", "5.1.1", true, true, bounce.CategoryUserUnknown, true},
		{"full@example.com", "5.2.2", true, false, bounce.CategoryPermanent, false},
		{"blocked@example.com", "5.7.1", true, false, bounce.CategoryPermanent, false},
		{"temporary@example.com", "4.2.2", false, false, bounce.CategoryTemporary, false},
	}
	for _, tc := range cases {
		postDSN(t, s, tc.recipient, tc.status)
	}

	for _, tc := range cases {
		t.Run(tc.status, func(t *testing.T) {
			if got := st.Suppressed(tc.recipient); got != tc.suppressed {
				t.Errorf("Suppressed(%s) = %v, want %v", tc.recipient, got, tc.suppressed)
			}

			var found bool
			for _, b := range st.Bounces(50) {
				for _, f := range b.Failures {
					if f.FinalRecipient != tc.recipient {
						continue
					}
					found = true
					if f.Status != tc.status {
						t.Errorf("status = %q, want %q", f.Status, tc.status)
					}
					if f.Hard != tc.hard {
						t.Errorf("hard = %v, want %v", f.Hard, tc.hard)
					}
					if f.Category != tc.category {
						t.Errorf("category = %q, want %q", f.Category, tc.category)
					}
					if f.Suppress != tc.suppress {
						t.Errorf("suppress = %v, want %v", f.Suppress, tc.suppress)
					}
				}
			}
			if !found {
				t.Errorf("no stored bounce failure for %s", tc.recipient)
			}
		})
	}

	suppressions := st.Suppressions(10)
	if len(suppressions) != 1 || suppressions[0].Email != "gone@example.com" {
		t.Errorf("suppressions = %+v, want only gone@example.com", suppressions)
	}
	if len(suppressions) == 1 && !strings.Contains(suppressions[0].Reason, "5.1.1") {
		t.Errorf("suppression reason = %q, want the status", suppressions[0].Reason)
	}
}
