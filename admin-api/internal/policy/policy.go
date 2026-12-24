// Package policy implements the Postfix policy service that decides, for every
// recipient, whether the message may be accepted.
//
// The service speaks the Postfix policy protocol: a request is a block of
// key=value lines terminated by an empty line, and the answer is a single
// "action=..." line followed by an empty line. Postfix keeps the connection
// open and sends one request per recipient.
//
// Two kinds of traffic arrive here:
//
//   - unauthenticated mail on port 25, which may only reach our own intake
//     addresses (bounces@, dmarc@, postmaster@, abuse@) for registered domains;
//   - authenticated submissions on ports 587 and 465, which are checked against
//     the account's sender domains, the suppression list and the daily quotas
//     that implement the warm-up schedule. The per-message recipient limit is
//     enforced by Postfix itself (smtpd_recipient_limit in master.cf).
//
// Every accepted recipient is recorded as a delivery record, so that a later
// bounce notification can be verified against mail this server really accepted,
// and so that delivery events from the mail log can be attached to it.
//
// The service fails closed: if a decision cannot be made, mail is deferred and
// retried rather than accepted without the checks.
//
// Answers are Postfix access(5) actions. A refusal is returned as a numeric
// SMTP reply so that the client sees exactly the code and enhanced status we
// intend: "action=550 5.7.1 Sender domain <x> is not permitted for this
// account". Postfix sends it as
//
//	550 5.7.1 <recipient>: Recipient address rejected: Sender domain <x> is not permitted for this account
//
// The action names "reject" and "defer" must not be used: Postfix ignores any
// code in their text and substitutes its own (554/450 with 5.7.1/4.7.1).
package policy

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

const (
	idleTimeout  = 2 * time.Minute
	writeTimeout = 10 * time.Second
)

// Options configures the service.
type Options struct {
	// Hostname is the mail hostname, which is treated as one of our own
	// domains so that postmaster@<mail hostname> is accepted.
	Hostname string
	// OnEvent, when set, receives lifecycle events for webhook fanout. It
	// must not block for long and must not fail a policy decision.
	OnEvent func(eventType string, data any)
	// Now can be replaced in tests.
	Now func() time.Time
}

// Metrics counts requests and decisions for the metrics endpoint.
type Metrics struct {
	mu        sync.Mutex
	requests  int64
	decisions map[string]int64
}

// NewMetrics returns an empty metric set.
func NewMetrics() *Metrics {
	return &Metrics{decisions: map[string]int64{}}
}

func (m *Metrics) inc(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests++
	m.decisions[name]++
}

// Snapshot returns the request count and a copy of the decision counters.
func (m *Metrics) Snapshot() (int64, map[string]int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int64, len(m.decisions))
	for k, v := range m.decisions {
		out[k] = v
	}
	return m.requests, out
}

// Server answers policy requests.
type Server struct {
	st      *store.Store
	log     *slog.Logger
	metrics *Metrics
	opts    Options
	intake  map[string]struct{}
}

// New builds a policy service.
func New(st *store.Store, log *slog.Logger, opts Options) *Server {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Server{
		st:      st,
		log:     log,
		metrics: NewMetrics(),
		opts:    opts,
		intake: map[string]struct{}{
			"bounces":    {},
			"dmarc":      {},
			"postmaster": {},
			"abuse":      {},
		},
	}
}

// Metrics exposes the counters so that the HTTP API can publish them.
func (s *Server) Metrics() *Metrics { return s.metrics }

// Serve accepts connections until the listener is closed.
func (s *Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
			return
		}
		attrs, err := readRequest(r)
		if err != nil {
			return
		}
		action := s.decide(attrs)
		if err := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
			return
		}
		if _, err := w.WriteString("action=" + action + "\n\n"); err != nil {
			return
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

// readRequest reads one request: key=value lines up to an empty line.
func readRequest(r *bufio.Reader) (map[string]string, error) {
	attrs := make(map[string]string, 32)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) && line == "" {
				return nil, io.EOF
			}
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return attrs, nil
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		attrs[strings.TrimSpace(key)] = value
	}
}

func (s *Server) decide(a map[string]string) string {
	s.metrics.inc("requests")
	// Postfix's smtpd(8) sends request=smtpd_access_policy for every policy
	// query; older releases and our own tests used the request name as the
	// phase, so accept that spelling too. Everything else is not ours.
	switch a["request"] {
	case "smtpd_access_policy", "smtpd_recipient":
	default:
		return "dunno"
	}
	// The end-of-data hook never decides anything: it only links the queue id
	// Postfix assigned to the delivery records created for this session.
	switch strings.ToUpper(strings.TrimSpace(a["protocol_state"])) {
	case "", "RCPT":
	case "END-OF-MESSAGE", "DATA":
		return s.endOfData(a)
	default:
		return "dunno"
	}
	user := strings.TrimSpace(a["sasl_username"])
	recipient := strings.TrimSpace(a["recipient"])
	if user == "" {
		return s.inbound(recipient)
	}
	return s.submission(user, strings.TrimSpace(a["sender"]), recipient, sessionKey(a))
}

// sessionKey identifies one SMTP session. Postfix runs a policy client per
// smtpd process, so the client address and port plus the authenticated user
// are unique for the lifetime of a connection.
func sessionKey(a map[string]string) string {
	addr := strings.TrimSpace(a["client_address"])
	port := strings.TrimSpace(a["client_port"])
	user := strings.TrimSpace(a["sasl_username"])
	if addr == "" && port == "" {
		return ""
	}
	return addr + ":" + port + "|" + user
}

// endOfData attaches the queue id to the delivery records of this session.
func (s *Server) endOfData(a map[string]string) string {
	session := sessionKey(a)
	queueID := strings.TrimSpace(a["queue_id"])
	if session == "" || queueID == "" {
		return "dunno"
	}
	if linked, err := s.st.AttachQueueID(session, queueID); err != nil {
		s.log.Warn("cannot attach queue id to delivery records", "err", err)
	} else {
		for _, msg := range linked {
			s.emit(model.EventMessageQueued, map[string]any{
				"message": msg,
				"detail":  "accepted into the Postfix queue",
			})
		}
	}
	s.metrics.inc("submission_queued")
	return "dunno"
}

// emit passes an event to the webhook fanout without letting a failure change
// a mail decision.
func (s *Server) emit(eventType string, data any) {
	if s.opts.OnEvent == nil {
		return
	}
	s.opts.OnEvent(eventType, data)
}

// inbound handles unauthenticated mail on port 25.
func (s *Server) inbound(recipient string) string {
	domain := domainOf(recipient)
	if domain == "" || !s.isOwn(domain) {
		// Not addressed to us. Postfix's reject_unauth_destination answers
		// with a relay denial, which is the right response to a stranger.
		s.metrics.inc("inbound_not_ours")
		return "dunno"
	}
	if _, ok := s.intake[intakeLocalPart(recipient)]; !ok {
		s.metrics.inc("inbound_rejected")
		return "550 5.1.1 mailbox unavailable"
	}
	s.metrics.inc("inbound_accepted")
	return "ok"
}

// submission handles authenticated mail on ports 587 and 465.
func (s *Server) submission(user, sender, recipient, session string) string {
	u, ok := s.st.User(user)
	if !ok || !u.Enabled {
		s.metrics.inc("submission_unknown_user")
		return "550 5.7.1 Submission account <" + user + "> is not registered or is disabled"
	}

	// An authenticated client has no reason to send with an empty envelope
	// sender, and an empty sender would bypass both the domain check and the
	// quota accounting.
	if sender == "" {
		s.metrics.inc("submission_no_sender")
		return "550 5.7.1 An envelope sender is required for authenticated submission"
	}
	senderDomain := domainOf(sender)
	if senderDomain == "" {
		s.metrics.inc("submission_invalid_sender")
		return "550 5.7.1 Invalid envelope sender address"
	}
	if !u.AllowsDomain(senderDomain) {
		s.metrics.inc("submission_sender_not_permitted")
		return "550 5.7.1 Sender domain <" + senderDomain + "> is not permitted for this account"
	}
	d, ok := s.st.MatchDomain(senderDomain)
	if !ok {
		s.metrics.inc("submission_domain_unregistered")
		return "550 5.7.1 Sender domain <" + senderDomain + "> is not registered on this server"
	}

	// We host no mailboxes, so mail to our own domains cannot be delivered
	// except through the intake addresses.
	if rd := domainOf(recipient); rd != "" && s.isOwn(rd) {
		if _, ok := s.intake[intakeLocalPart(recipient)]; !ok {
			s.metrics.inc("submission_own_domain")
			return "550 5.1.1 mailbox unavailable"
		}
	}

	if s.st.Suppressed(d.Name, recipient) {
		s.metrics.inc("submission_suppressed")
		return "550 5.1.1 address is suppressed after a previous bounce"
	}

	now := s.opts.Now()
	keys := []store.QuotaKey{
		{Kind: "user", Name: u.Username, Limit: int64(u.DailyLimit)},
		{Kind: "domain", Name: d.Name, Limit: int64(d.EffectiveDailyLimit(now))},
	}
	if allowed, blocked := s.st.ReserveQuotas(now, keys); !allowed {
		s.metrics.inc("submission_quota")
		s.log.Info("daily limit reached", "kind", blocked, "user", user)
		return "450 4.7.1 Daily sending limit reached for " + blocked
	}

	s.recordSubmission(u.Username, sender, d.Name, recipient, session, now)

	s.metrics.inc("submission_accepted")
	return "dunno"
}

// recordSubmission stores the delivery record that later bounce notifications
// and delivery events are correlated against. A tracking failure must never
// refuse mail, so it is logged and counted but does not change the decision.
func (s *Server) recordSubmission(account, sender, domain, recipient, session string, now time.Time) {
	msg := model.Message{
		ID:        store.NewID(),
		CreatedAt: now,
		Account:   account,
		Sender:    sender,
		Domain:    domain,
		Recipient: recipient,
		Status:    model.StatusSubmitted,
		Session:   session,
		Token:     newBounceToken(),
	}
	if err := s.st.RecordMessage(msg); err != nil {
		s.metrics.inc("submission_tracking_failed")
		s.log.Warn("cannot record the delivery", "err", err, "recipient", recipient)
		return
	}
	if err := s.st.AddEvent(model.Event{
		MessageID: msg.ID,
		At:        now,
		Type:      model.EventSubmitted,
		Recipient: recipient,
		Detail:    "accepted by the policy service",
	}); err != nil {
		s.log.Warn("cannot record the submission event", "err", err)
	}
	s.emit(model.EventMessageSubmitted, map[string]any{
		"message": msg,
		"detail":  "accepted by the policy service",
	})
}

// newBounceToken returns the opaque identifier a client may put in the
// envelope sender (bounces+<token>@<domain>) so that a bounce can be matched
// to this exact delivery record.
func newBounceToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

// isOwn reports whether a domain belongs to this server: a registered sending
// domain, the mail hostname, or localhost.
func (s *Server) isOwn(domain string) bool {
	if domain == model.NormalizeDomain(s.opts.Hostname) || domain == "localhost" {
		return true
	}
	_, ok := s.st.MatchDomain(domain)
	return ok
}

func domainOf(addr string) string {
	addr = strings.TrimSpace(addr)
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return model.NormalizeDomain(addr[i+1:])
	}
	return ""
}

func localPart(addr string) string {
	addr = strings.TrimSpace(addr)
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return strings.ToLower(addr[:i])
	}
	return strings.ToLower(addr)
}

// intakeLocalPart returns the local part used to match intake addresses, with
// any "+extension" removed so that bounces+<id>@example.com reaches the intake.
func intakeLocalPart(addr string) string {
	lp := localPart(addr)
	if i := strings.Index(lp, "+"); i > 0 {
		lp = lp[:i]
	}
	return lp
}
