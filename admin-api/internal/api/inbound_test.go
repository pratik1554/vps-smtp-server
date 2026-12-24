package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/bounce"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

func newInboundServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.UpsertDomain(model.Domain{Name: "example.com"}); err != nil {
		t.Fatalf("register domain: %v", err)
	}
	s := New(Config{InternalToken: "internal"}, st, nil, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	return s, st
}

func postDSN(t *testing.T, s *Server, intake, recipient, status string) {
	t.Helper()

	raw := "From: MAILER-DAEMON@remote.test\r\n" +
		"To: " + intake + "\r\n" +
		"Subject: Delivery Status Notification\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; " + recipient + "\r\n" +
		"Action: failed\r\n" +
		"Status: " + status + "\r\n" +
		"Diagnostic-Code: smtp; 550 " + status + " delivery failed\r\n"

	req := httptest.NewRequest(http.MethodPost, "/internal/v1/inbound", strings.NewReader(raw))
	req.Header.Set("X-Internal-Token", "internal")
	req.Header.Set("X-Envelope-Sender", "")
	req.Header.Set("X-Envelope-Recipient", intake)
	rec := httptest.NewRecorder()
	s.handleInbound(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("inbound for %s (%s) = %d: %s", recipient, status, rec.Code, rec.Body.String())
	}
}

func TestInboundSuppressesOnlyVerifiedUserUnknown(t *testing.T) {
	s, st := newInboundServer(t)

	cases := []struct {
		recipient  string
		status     string
		hard       bool
		suppress   bool
		category   string
		suppressed bool
		wantState  string
	}{
		{"gone@example.com", "5.1.1", true, true, bounce.CategoryUserUnknown, true, model.StatusBounced},
		{"full@example.com", "5.2.2", true, false, bounce.CategoryPermanent, false, model.StatusBounced},
		{"blocked@example.com", "5.7.1", true, false, bounce.CategoryPermanent, false, model.StatusBounced},
		{"temporary@example.com", "4.2.2", false, false, bounce.CategoryTemporary, false, model.StatusDeferred},
	}
	now := time.Now().UTC()
	for _, tc := range cases {
		if err := st.RecordMessage(model.Message{
			ID:        "msg-" + tc.status,
			CreatedAt: now.Add(-time.Minute),
			Account:   "sender@example.com",
			Sender:    "sender@example.com",
			Domain:    "example.com",
			Recipient: tc.recipient,
		}); err != nil {
			t.Fatalf("record message for %s: %v", tc.recipient, err)
		}
	}
	for _, tc := range cases {
		postDSN(t, s, "bounces@example.com", tc.recipient, tc.status)
	}

	for _, tc := range cases {
		t.Run(tc.status, func(t *testing.T) {
			if got := st.Suppressed("example.com", tc.recipient); got != tc.suppressed {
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
					if !f.Verified || f.MessageID == "" {
						t.Errorf("a matched failure must be verified and linked: %+v", f)
					}
				}
			}
			if !found {
				t.Errorf("no stored bounce failure for %s", tc.recipient)
			}

			msg, ok := st.Message("msg-" + tc.status)
			if !ok {
				t.Fatalf("delivery record for %s disappeared", tc.recipient)
			}
			if msg.Status != tc.wantState {
				t.Errorf("delivery status = %q, want %q", msg.Status, tc.wantState)
			}
		})
	}

	suppressions := st.Suppressions("example.com", 10)
	if len(suppressions) != 1 || suppressions[0].Email != "gone@example.com" {
		t.Errorf("suppressions = %+v, want only gone@example.com", suppressions)
	}
	if len(suppressions) == 1 {
		if !strings.Contains(suppressions[0].Reason, "5.1.1") {
			t.Errorf("suppression reason = %q, want the status", suppressions[0].Reason)
		}
		if suppressions[0].Domain != "example.com" || suppressions[0].Source != "bounce" {
			t.Errorf("suppression must be scoped and sourced: %+v", suppressions[0])
		}
	}
}

func TestUnverifiedBounceNeverSuppresses(t *testing.T) {
	s, st := newInboundServer(t)

	// No delivery record exists for this recipient: the notification could
	// have been forged by anyone who can reach bounces@example.com.
	postDSN(t, s, "bounces@example.com", "victim@elsewhere.test", "5.1.1")

	if st.Suppressed("example.com", "victim@elsewhere.test") {
		t.Error("an unverified bounce must not suppress the address")
	}
	bounces := st.Bounces(10)
	if len(bounces) != 1 || len(bounces[0].Failures) != 1 {
		t.Fatalf("the failure must still be recorded: %+v", bounces)
	}
	f := bounces[0].Failures[0]
	if f.Verified {
		t.Error("a failure without a matching delivery record must not be verified")
	}
	if f.MessageID != "" {
		t.Errorf("an unverified failure must not be linked: %+v", f)
	}
}

func TestBounceTokenMatchesTheExactDelivery(t *testing.T) {
	s, st := newInboundServer(t)

	if err := st.RecordMessage(model.Message{
		ID:        "msg-token",
		CreatedAt: time.Now().UTC().Add(-time.Minute),
		Account:   "sender@example.com",
		Sender:    "bounces+tok123@example.com",
		Domain:    "example.com",
		Recipient: "gone@example.com",
		Token:     "tok123",
	}); err != nil {
		t.Fatalf("record message: %v", err)
	}

	postDSN(t, s, "bounces+tok123@example.com", "gone@example.com", "5.1.1")
	if !st.Suppressed("example.com", "gone@example.com") {
		t.Error("a token-matched 5.1.1 bounce must suppress the address")
	}

	// The same token for a different recipient must not verify.
	if err := st.RecordMessage(model.Message{
		ID:        "msg-token-2",
		CreatedAt: time.Now().UTC(),
		Domain:    "example.com",
		Recipient: "other@example.com",
		Token:     "tok999",
	}); err != nil {
		t.Fatalf("record message: %v", err)
	}
	postDSN(t, s, "bounces+tok999@example.com", "someone-else@example.com", "5.1.1")
	if st.Suppressed("example.com", "someone-else@example.com") {
		t.Error("a token must only verify the recipient it was issued for")
	}
}
