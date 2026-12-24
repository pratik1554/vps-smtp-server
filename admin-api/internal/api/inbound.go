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
			for _, f := range report.Failures {
				b.Failures = append(b.Failures, model.BounceFailure{
					FinalRecipient: f.FinalRecipient,
					Action:         f.Action,
					Status:         f.Status,
					Diagnostic:     f.Diagnostic,
					Hard:           f.Hard,
					Category:       f.Category,
					Suppress:       f.Suppress,
				})
				if b.OriginalRecipient == "" {
					b.OriginalRecipient = f.OriginalRecipient
				}
				// Only a confirmed 5.1.1 "user unknown" suppresses the
				// address. Other permanent failures (mailbox full, policy
				// rejection) are recorded but left mailable: they can be
				// fixed, and suppressing them would lose legitimate mail.
				if f.Suppress && f.FinalRecipient != "" {
					if err := s.st.AddSuppression(model.Suppression{
						Email:  f.FinalRecipient,
						Reason: "user unknown (5.1.1)",
						Status: f.Status,
						At:     now,
					}); err != nil {
						s.log.Error("cannot record suppression", "err", err)
					}
				}
			}
			// The raw message is stored once, with the uniform inbound
			// record below; the bounce directory keeps metadata only, so a
			// large report is not written to disk twice.
			if err := s.st.AddBounce(b, nil); err != nil {
				httpx.WriteError(w, http.StatusInternalServerError, err.Error())
				return
			}
			record.Kind = "bounce"
		}
	}

	if err := s.st.AddInbound(record, raw); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "kind": record.Kind})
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
// payload may be plain XML or gzipped XML; zip archives are not supported.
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
