package api

import (
	"bytes"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/bounce"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/dmarc"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/mimeutil"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

// maxInboundBytes matches the limit the mail agent enforces before it forwards
// a message here.
const maxInboundBytes = 30 << 20

// handleInbound receives a message from the mail agent's intake transport:
// bounce notifications, DMARC aggregate reports and mail to postmaster@ or
// abuse@. It classifies the message, parses what it can and stores both the
// metadata and the raw message.
func (s *Server) handleInbound(w http.ResponseWriter, r *http.Request) {
	if !httpx.TokenMatches(r.Header.Get("X-Internal-Token"), s.cfg.InternalToken) {
		httpx.WriteError(w, http.StatusUnauthorized, "invalid internal token")
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInboundBytes))
	if err != nil {
		httpx.WriteError(w, http.StatusRequestEntityTooLarge, "message is too large")
		return
	}
	if len(raw) == 0 {
		httpx.WriteError(w, http.StatusBadRequest, "empty message")
		return
	}

	sender := strings.TrimSpace(r.Header.Get("X-Envelope-Sender"))
	recipient := strings.TrimSpace(r.Header.Get("X-Envelope-Recipient"))
	id := store.NewID()
	now := time.Now().UTC()

	record := model.InboundMessage{
		ID:         id,
		ReceivedAt: now,
		Sender:     sender,
		Recipient:  recipient,
		Kind:       "other",
		Subject:    subjectOf(raw),
		Size:       len(raw),
		RelatedID:  id,
	}

	switch {
	case isDMARCRecipient(recipient):
		if report, payload, ok := parseDMARC(raw); ok {
			report.ID = id
			report.ReceivedAt = now
			report.Recipient = recipient
			report.Size = len(raw)
			if err := s.st.AddDMARC(*report, payload); err != nil {
				httpx.WriteError(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.emit(model.EventDMARCReceived, *report)
			record.Kind = "dmarc"
		}
	default:
		if report, err := bounce.Parse(raw); err == nil && len(report.Failures) > 0 {
			b := model.Bounce{
				ID:              id,
				ReceivedAt:      now,
				EnvelopeSender:  sender,
				IntakeRecipient: recipient,
				Failures:        make([]model.BounceFailure, 0, len(report.Failures)),
				Size:            len(raw),
			}
			since := now.AddDate(0, 0, -s.correlationDays())
			for _, f := range report.Failures {
				bf := model.BounceFailure{
					FinalRecipient: f.FinalRecipient,
					Action:         f.Action,
					Status:         f.Status,
					Diagnostic:     f.Diagnostic,
					Hard:           f.Hard,
					Category:       f.Category,
					Suppress:       f.Suppress,
				}
				// A bounce notification is unauthenticated. It may only change
				// suppression state when it can be tied to a message this
				// server actually accepted for that recipient, either through
				// the bounce token in the envelope sender or by matching the
				// recipient against recent delivery records.
				if msg, ok := s.matchBounce(recipient, f.FinalRecipient, since); ok {
					bf.Verified = true
					bf.MessageID = msg.ID
					s.recordBounceEvent(msg, f, now)
					// Only a confirmed 5.1.1 "user unknown" suppresses the
					// address. Other permanent failures (mailbox full, policy
					// rejection) are recorded but left mailable: they can be
					// fixed, and suppressing them would lose legitimate mail.
					if f.Suppress && f.FinalRecipient != "" {
						sup := model.Suppression{
							Domain:    msg.Domain,
							Email:     f.FinalRecipient,
							Reason:    "user unknown (5.1.1)",
							Status:    f.Status,
							Source:    "bounce",
							MessageID: msg.ID,
							At:        now,
						}
						if err := s.st.AddSuppression(sup); err != nil {
							s.log.Error("cannot record suppression", "err", err)
						} else {
							s.emit(model.EventSuppressionCreated, sup)
						}
						_ = s.st.AddEvent(model.Event{
							MessageID: msg.ID,
							At:        now,
							Type:      model.EventSuppressed,
							Recipient: f.FinalRecipient,
							Detail:    "recipient suppressed after a verified 5.1.1 bounce",
						})
					}
				} else {
					s.log.Warn("ignoring an unverified bounce failure",
						"recipient", f.FinalRecipient, "status", f.Status)
				}
				b.Failures = append(b.Failures, bf)
				if b.OriginalRecipient == "" {
					b.OriginalRecipient = f.OriginalRecipient
				}
			}
			// The raw message is stored once, with the uniform inbound
			// record below; the bounce table keeps metadata only, so a
			// large report is not written to disk twice.
			if err := s.st.AddBounce(b, nil); err != nil {
				httpx.WriteError(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.emit(model.EventBounceReceived, b)
			record.Kind = "bounce"
		}
	}

	if err := s.st.AddInbound(record, raw); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "kind": record.Kind})
}

// correlationDays is how far back a bounce may look for a matching delivery
// record. It is configurable so that a deployment with long retry windows can
// widen it.
func (s *Server) correlationDays() int {
	if s.cfg.BounceCorrelationDays > 0 {
		return s.cfg.BounceCorrelationDays
	}
	return 30
}

// matchBounce ties a failure in a delivery status notification to a delivery
// record. The token in a plus-addressed intake recipient (bounces+<token>@)
// wins; otherwise the most recent record for the same recipient and sending
// domain is used. The record's recipient must match the failure's recipient.
func (s *Server) matchBounce(intakeRecipient, finalRecipient string, since time.Time) (model.Message, bool) {
	if finalRecipient == "" {
		return model.Message{}, false
	}
	if token := intakeToken(intakeRecipient); token != "" {
		if msg, ok := s.st.MatchMessageByToken(token); ok &&
			strings.EqualFold(msg.Recipient, finalRecipient) {
			return msg, true
		}
		return model.Message{}, false
	}
	at := strings.LastIndex(intakeRecipient, "@")
	if at <= 0 {
		return model.Message{}, false
	}
	d, ok := s.st.MatchDomain(intakeRecipient[at+1:])
	if !ok {
		return model.Message{}, false
	}
	return s.st.MatchMessage(d.Name, finalRecipient, since)
}

// intakeToken returns the plus-address extension of an intake recipient, which
// carries the bounce token when a client used one as envelope sender.
func intakeToken(recipient string) string {
	at := strings.LastIndex(recipient, "@")
	if at <= 0 {
		return ""
	}
	local := recipient[:at]
	i := strings.Index(local, "+")
	if i <= 0 {
		return ""
	}
	return local[i+1:]
}

// recordBounceEvent attaches the outcome of a verified bounce to its delivery
// record.
func (s *Server) recordBounceEvent(msg model.Message, f bounce.Failure, at time.Time) {
	eventType := model.EventBounced
	status := model.StatusBounced
	if f.Category == bounce.CategoryTemporary {
		eventType = model.EventDeferred
		status = model.StatusDeferred
	}
	detail := f.Status
	if f.Diagnostic != "" {
		detail += " " + f.Diagnostic
	}
	if err := s.st.AddEvent(model.Event{
		MessageID: msg.ID,
		At:        at,
		Type:      eventType,
		Recipient: f.FinalRecipient,
		Detail:    strings.TrimSpace(detail),
		QueueID:   msg.QueueID,
	}); err != nil {
		s.log.Warn("cannot record the bounce event", "err", err)
	}
	if err := s.st.UpdateMessageStatus(msg.ID, status); err != nil {
		s.log.Warn("cannot update the delivery status", "err", err)
		return
	}
	updated, ok := s.st.Message(msg.ID)
	if !ok {
		updated = msg
		updated.Status = status
	}
	webhookEvent := model.EventMessageBounced
	if eventType == model.EventDeferred {
		webhookEvent = model.EventMessageDeferred
	}
	s.emit(webhookEvent, map[string]any{
		"message":   updated,
		"detail":    strings.TrimSpace(detail),
		"recipient": f.FinalRecipient,
		"queue_id":  msg.QueueID,
		"failure":   f,
		"at":        at,
	})
}

// isDMARCRecipient reports whether the message was addressed to the DMARC
// reporting mailbox, including plus-addressed variants.
func isDMARCRecipient(recipient string) bool {
	at := strings.LastIndex(recipient, "@")
	if at <= 0 {
		return false
	}
	local := strings.ToLower(recipient[:at])
	if i := strings.Index(local, "+"); i > 0 {
		local = local[:i]
	}
	return local == "dmarc"
}

// parseDMARC looks for an aggregate report among the message's parts. The
// payload may be plain XML, gzipped XML or a zip archive.
func parseDMARC(raw []byte) (*model.DMARCReport, []byte, bool) {
	parts, err := mimeutil.Walk(raw)
	if err != nil {
		return nil, nil, false
	}
	for _, p := range parts {
		if len(p.Data) == 0 {
			continue
		}
		rep, err := dmarc.Parse(p.Data)
		if err != nil {
			continue
		}
		return &model.DMARCReport{
			OrgName:   rep.OrgName,
			ReportID:  rep.ReportID,
			DateBegin: rep.DateBegin,
			DateEnd:   rep.DateEnd,
			Records:   rep.Records,
		}, p.Data, true
	}
	return nil, nil, false
}

func subjectOf(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	subject := strings.TrimSpace(msg.Header.Get("Subject"))
	if len(subject) > 200 {
		subject = subject[:200]
	}
	return subject
}
