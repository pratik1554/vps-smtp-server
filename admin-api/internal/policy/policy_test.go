package policy

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

var testNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// newTestServer builds a policy service over a temporary store with one
// registered domain and two accounts. A limit of zero means unlimited, so
// tests that are not about quotas pass zero for both.
func newTestServer(t *testing.T, userLimit, domainLimit int) (*Server, *store.Store) {
	t.Helper()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.UpsertDomain(model.Domain{
		Name: "example.com",
		Keys: []model.DKIMKey{{
			Selector:  "s202612",
			DNSTxt:    "v=DKIM1; k=rsa; p=AAA",
			CreatedAt: testNow,
			Active:    true,
		}},
		Quota:     model.Quota{DailyLimit: domainLimit},
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("upsert domain: %v", err)
	}
	if err := st.UpsertUser(model.User{
		Username:   "sender@example.com",
		Hash:       "hash",
		Domains:    []string{"example.com"},
		DailyLimit: userLimit,
		Enabled:    true,
		CreatedAt:  testNow,
	}); err != nil {
		t.Fatalf("upsert restricted user: %v", err)
	}
	if err := st.UpsertUser(model.User{
		Username:  "any@example.com",
		Hash:      "hash",
		Enabled:   true,
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("upsert unrestricted user: %v", err)
	}

	srv := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
		Hostname: "mail.example.com",
		Now:      func() time.Time { return testNow },
	})
	return srv, st
}

func request(attrs map[string]string) map[string]string {
	// This is the request Postfix's smtpd(8) sends to check_policy_service.
	out := map[string]string{
		"request":        "smtpd_access_policy",
		"protocol_state": "RCPT",
		"protocol_name":  "ESMTP",
	}
	for k, v := range attrs {
		out[k] = v
	}
	return out
}

func TestSubmissionEmitsLifecycleEvents(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.UpsertDomain(model.Domain{Name: "example.com", CreatedAt: testNow}); err != nil {
		t.Fatalf("upsert domain: %v", err)
	}
	if err := st.UpsertUser(model.User{
		Username: "sender@example.com", Hash: "hash", Domains: []string{"example.com"},
		Enabled: true, CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("upsert user: %v", err)
	}

	type emitted struct {
		eventType string
		data      any
	}
	var events []emitted
	srv := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
		Hostname: "mail.example.com",
		Now:      func() time.Time { return testNow },
		OnEvent: func(eventType string, data any) {
			events = append(events, emitted{eventType: eventType, data: data})
		},
	})

	attrs := request(map[string]string{
		"sasl_username":  "sender@example.com",
		"sender":         "sender@example.com",
		"recipient":      "rcpt@elsewhere.test",
		"client_address": "127.0.0.1",
		"client_port":    "12345",
	})
	if got := srv.decide(attrs); got != "dunno" {
		t.Fatalf("submission decision = %q", got)
	}
	if len(events) != 1 || events[0].eventType != model.EventMessageSubmitted {
		t.Fatalf("events after submission = %+v", events)
	}
	data, ok := events[0].data.(map[string]any)
	if !ok {
		t.Fatalf("submitted event data = %T", events[0].data)
	}
	msg, ok := data["message"].(model.Message)
	if !ok || msg.Recipient != "rcpt@elsewhere.test" || msg.Status != model.StatusSubmitted {
		t.Errorf("submitted message = %+v", data["message"])
	}

	end := request(map[string]string{
		"protocol_state": "END-OF-MESSAGE",
		"sasl_username":  "sender@example.com",
		"client_address": "127.0.0.1",
		"client_port":    "12345",
		"queue_id":       "ABC123",
	})
	if got := srv.decide(end); got != "dunno" {
		t.Fatalf("end-of-data decision = %q", got)
	}
	if len(events) != 2 || events[1].eventType != model.EventMessageQueued {
		t.Fatalf("events after end-of-data = %+v", events)
	}
	data, _ = events[1].data.(map[string]any)
	msg, _ = data["message"].(model.Message)
	if msg.ID == "" || msg.QueueID != "ABC123" {
		t.Errorf("queued message = %+v", msg)
	}
}

func TestDecide(t *testing.T) {
	srv, _ := newTestServer(t, 0, 0)

	cases := []struct {
		name  string
		attrs map[string]string
		want  string
	}{
		{
			name:  "unknown request type is ignored",
			attrs: map[string]string{"request": "smtpd_end_of_data"},
			want:  "dunno",
		},
		{
			name:  "inbound mail for a domain we do not host",
			attrs: request(map[string]string{"recipient": "someone@elsewhere.test"}),
			want:  "dunno",
		},
		{
			name:  "inbound mail for an unknown mailbox at our domain",
			attrs: request(map[string]string{"recipient": "someone@example.com"}),
			want:  "550 5.1.1 mailbox unavailable",
		},
		{
			name:  "inbound bounce notification",
			attrs: request(map[string]string{"recipient": "bounces@example.com"}),
			want:  "ok",
		},
		{
			name:  "inbound bounce notification with a plus extension",
			attrs: request(map[string]string{"recipient": "bounces+abc123@example.com"}),
			want:  "ok",
		},
		{
			name:  "inbound mail to postmaster on the mail hostname",
			attrs: request(map[string]string{"recipient": "postmaster@mail.example.com"}),
			want:  "ok",
		},
		{
			name: "submission from an account that does not exist",
			attrs: request(map[string]string{
				"sasl_username": "nobody@example.com",
				"sender":        "a@example.com",
				"recipient":     "b@elsewhere.test",
			}),
			want: "550 5.7.1 Submission account <nobody@example.com> is not registered or is disabled",
		},
		{
			name: "submission without an envelope sender",
			attrs: request(map[string]string{
				"sasl_username": "sender@example.com",
				"sender":        "",
				"recipient":     "b@elsewhere.test",
			}),
			want: "550 5.7.1 An envelope sender is required for authenticated submission",
		},
		{
			name: "submission from a domain the account may not use",
			attrs: request(map[string]string{
				"sasl_username": "sender@example.com",
				"sender":        "a@other.test",
				"recipient":     "b@elsewhere.test",
			}),
			want: "550 5.7.1 Sender domain <other.test> is not permitted for this account",
		},
		{
			name: "submission from an unregistered domain",
			attrs: request(map[string]string{
				"sasl_username": "any@example.com",
				"sender":        "a@unknown.test",
				"recipient":     "b@elsewhere.test",
			}),
			want: "550 5.7.1 Sender domain <unknown.test> is not registered on this server",
		},
		{
			name: "submission to a mailbox at our own domain",
			attrs: request(map[string]string{
				"sasl_username": "sender@example.com",
				"sender":        "a@example.com",
				"recipient":     "colleague@example.com",
			}),
			want: "550 5.1.1 mailbox unavailable",
		},
		{
			name: "submission accepted",
			attrs: request(map[string]string{
				"sasl_username": "sender@example.com",
				"sender":        "a@example.com",
				"recipient":     "b@elsewhere.test",
			}),
			want: "dunno",
		},
		{
			name: "submission from a subdomain of a registered domain",
			attrs: request(map[string]string{
				"sasl_username": "any@example.com",
				"sender":        "a@mail.example.com",
				"recipient":     "b@elsewhere.test",
			}),
			want: "dunno",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := srv.decide(tc.attrs)
			if got != tc.want {
				t.Errorf("decide() = %q, want %q", got, tc.want)
			}
			// Postfix replaces the SMTP code and enhanced status of the
			// reject/defer action names, so a refusal must be a numeric
			// reply for the client to see what we intend.
			for _, name := range []string{"reject", "defer"} {
				if strings.HasPrefix(strings.ToLower(got), name) {
					t.Errorf("answer %q uses the %q action, which loses the reply code", got, name)
				}
			}
			if strings.ContainsAny(got, "\r\n") {
				t.Errorf("answer %q must be a single line", got)
			}
		})
	}
}

func TestUserQuotaIsEnforced(t *testing.T) {
	srv, _ := newTestServer(t, 2, 3)
	attrs := request(map[string]string{
		"sasl_username": "sender@example.com",
		"sender":        "a@example.com",
		"recipient":     "b@elsewhere.test",
	})

	// The account may send two recipients a day.
	for i := 0; i < 2; i++ {
		if got := srv.decide(attrs); got != "dunno" {
			t.Fatalf("recipient %d: got %q, want dunno", i, got)
		}
	}
	got := srv.decide(attrs)
	want := "450 4.7.1 Daily sending limit reached for sender@example.com"
	if got != want {
		t.Fatalf("third recipient: got %q, want %q", got, want)
	}
}

func TestDomainQuotaIsEnforced(t *testing.T) {
	srv, _ := newTestServer(t, 0, 3)
	attrs := request(map[string]string{
		"sasl_username": "any@example.com",
		"sender":        "a@example.com",
		"recipient":     "b@elsewhere.test",
	})

	// The domain may send three recipients a day and this account has no limit
	// of its own.
	for i := 0; i < 3; i++ {
		if got := srv.decide(attrs); got != "dunno" {
			t.Fatalf("recipient %d: got %q, want dunno", i, got)
		}
	}
	got := srv.decide(attrs)
	want := "450 4.7.1 Daily sending limit reached for example.com"
	if got != want {
		t.Fatalf("fourth recipient: got %q, want %q", got, want)
	}
}

func TestSuppressedRecipientIsRejectedWithoutUsingQuota(t *testing.T) {
	srv, st := newTestServer(t, 2, 10)
	if err := st.AddSuppression(model.Suppression{
		Domain: "example.com",
		Email:  "Gone@Elsewhere.Test",
		Reason: "user unknown (5.1.1)",
		Status: "5.1.1",
		At:     testNow,
	}); err != nil {
		t.Fatalf("add suppression: %v", err)
	}

	base := map[string]string{
		"sasl_username": "sender@example.com",
		"sender":        "a@example.com",
	}
	toSuppressed := request(base)
	toSuppressed["recipient"] = "gone@elsewhere.test"
	want := "550 5.1.1 address is suppressed after a previous bounce"
	for i := 0; i < 2; i++ {
		if got := srv.decide(toSuppressed); got != want {
			t.Fatalf("attempt %d: got %q, want %q", i, got, want)
		}
	}

	// Rejecting a suppressed recipient must not consume quota: the account
	// can still send its two allowed recipients.
	allowed := request(base)
	for i, rcpt := range []string{"one@elsewhere.test", "two@elsewhere.test"} {
		allowed["recipient"] = rcpt
		if got := srv.decide(allowed); got != "dunno" {
			t.Fatalf("allowed recipient %d: got %q, want dunno", i, got)
		}
	}
	allowed["recipient"] = "three@elsewhere.test"
	if got := srv.decide(allowed); got != "450 4.7.1 Daily sending limit reached for sender@example.com" {
		t.Fatalf("recipient over the quota: got %q, want a deferral", got)
	}
	// Another account is unaffected: the suppression list is per recipient
	// and shared by the server, not per account.
	other := request(map[string]string{
		"sasl_username": "any@example.com",
		"sender":        "x@example.com",
		"recipient":     "one@elsewhere.test",
	})
	if got := srv.decide(other); got != "dunno" {
		t.Fatalf("unrelated account: got %q, want dunno", got)
	}
}

func TestAcceptedSubmissionIsRecordedAndLinkedToTheQueue(t *testing.T) {
	srv, st := newTestServer(t, 0, 0)

	attrs := request(map[string]string{
		"sasl_username":  "sender@example.com",
		"sender":         "a@example.com",
		"recipient":      "b@elsewhere.test",
		"client_address": "127.0.0.1",
		"client_port":    "4321",
	})
	if got := srv.decide(attrs); got != "dunno" {
		t.Fatalf("submission = %q, want dunno", got)
	}

	messages := st.Messages(store.MessageFilter{Limit: 10})
	if len(messages) != 1 {
		t.Fatalf("recorded %d delivery records, want 1", len(messages))
	}
	msg := messages[0]
	if msg.Recipient != "b@elsewhere.test" || msg.Domain != "example.com" || msg.Status != model.StatusSubmitted {
		t.Errorf("unexpected record: %+v", msg)
	}
	if msg.Token == "" {
		t.Error("a delivery record must carry a bounce token")
	}
	if events := st.Events(msg.ID, 10); len(events) != 1 || events[0].Type != model.EventSubmitted {
		t.Errorf("events = %+v, want one submitted event", events)
	}

	// The end-of-data query links the queue id Postfix assigned.
	eod := request(map[string]string{
		"protocol_state": "END-OF-MESSAGE",
		"sasl_username":  "sender@example.com",
		"client_address": "127.0.0.1",
		"client_port":    "4321",
		"queue_id":       "ABC123",
	})
	if got := srv.decide(eod); got != "dunno" {
		t.Fatalf("end of data = %q, want dunno", got)
	}
	linked, ok := st.MatchMessageByQueue("ABC123", "b@elsewhere.test")
	if !ok || linked.ID != msg.ID {
		t.Errorf("queue id was not linked: %+v (ok=%v)", linked, ok)
	}
	if events := st.Events(msg.ID, 10); len(events) != 2 || events[1].Type != model.EventQueued {
		t.Errorf("events after end of data = %+v, want a queued event", events)
	}
}

func TestEndOfDataNeverDecides(t *testing.T) {
	srv, _ := newTestServer(t, 0, 0)

	// An end-of-data query for an unknown session must not reserve quota or
	// reject anything.
	attrs := request(map[string]string{
		"protocol_state": "END-OF-MESSAGE",
		"sasl_username":  "sender@example.com",
		"sender":         "a@example.com",
		"recipient":      "b@elsewhere.test",
		"queue_id":       "ZZZ999",
	})
	if got := srv.decide(attrs); got != "dunno" {
		t.Fatalf("end of data = %q, want dunno", got)
	}
	if got := srv.decide(request(map[string]string{
		"sasl_username": "sender@example.com",
		"sender":        "a@example.com",
		"recipient":     "b@elsewhere.test",
	})); got != "dunno" {
		t.Fatalf("submission after end of data = %q, want dunno (no quota was reserved)", got)
	}
}

func TestReadRequest(t *testing.T) {
	input := "request=smtpd_access_policy\nprotocol_state=RCPT\nsasl_username=a@example.com\nrecipient=b@elsewhere.test\n\n"
	attrs, err := readRequest(bufio.NewReader(strings.NewReader(input)))
	if err != nil {
		t.Fatalf("readRequest: %v", err)
	}
	if len(attrs) != 4 {
		t.Fatalf("got %d attributes, want 4: %v", len(attrs), attrs)
	}
	if attrs["sasl_username"] != "a@example.com" {
		t.Errorf("sasl_username = %q", attrs["sasl_username"])
	}
	if attrs["recipient"] != "b@elsewhere.test" {
		t.Errorf("recipient = %q", attrs["recipient"])
	}
}

func TestServeAnswersSeveralRequestsOnOneConnection(t *testing.T) {
	srv, _ := newTestServer(t, 0, 0)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() { _ = srv.Serve(listener) }()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)
	ask := func(recipient string) string {
		if _, err := fmt.Fprintf(conn, "request=smtpd_access_policy\nprotocol_state=RCPT\nrecipient=%s\n\n", recipient); err != nil {
			t.Fatalf("write: %v", err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if _, err := reader.ReadString('\n'); err != nil {
			t.Fatalf("read terminator: %v", err)
		}
		return strings.TrimSpace(line)
	}

	if got := ask("bounces@example.com"); got != "action=ok" {
		t.Errorf("first answer = %q, want action=ok", got)
	}
	if got := ask("someone@elsewhere.test"); got != "action=dunno" {
		t.Errorf("second answer = %q, want action=dunno", got)
	}
}

func TestIntakeLocalPart(t *testing.T) {
	cases := map[string]string{
		"bounces@example.com":     "bounces",
		"bounces+tag@example.com": "bounces",
		"Bounces@Example.com":     "bounces",
		"dmarc@example.com":       "dmarc",
		"someone@example.com":     "someone",
		"postmaster@mail.test":    "postmaster",
	}
	for in, want := range cases {
		if got := intakeLocalPart(in); got != want {
			t.Errorf("intakeLocalPart(%q) = %q, want %q", in, got, want)
		}
	}
}
