package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

// --- delivery tracking ------------------------------------------------------

func (s *Server) handleMessages(w http.ResponseWriter, r *http.Request) {
	messages := s.st.Messages(store.MessageFilter{
		Domain:  r.URL.Query().Get("domain"),
		Account: r.URL.Query().Get("account"),
		Status:  r.URL.Query().Get("status"),
		Limit:   limitParam(r, 100, 1000),
	})
	if messages == nil {
		messages = []model.Message{}
	}
	httpx.WriteJSON(w, http.StatusOK, messages)
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	m, ok := s.st.Message(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "no such message")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, m)
}

func (s *Server) handleMessageEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.st.Message(id); !ok {
		httpx.WriteError(w, http.StatusNotFound, "no such message")
		return
	}
	events := s.st.Events(id, limitParam(r, 100, 1000))
	if events == nil {
		events = []model.Event{}
	}
	httpx.WriteJSON(w, http.StatusOK, events)
}

// statsWindow is the period the statistics endpoints cover; ?days= overrides it.
func statsWindow(r *http.Request) time.Time {
	days := 7
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			days = n
		}
	}
	if days > 365 {
		days = 365
	}
	return time.Now().UTC().AddDate(0, 0, -days)
}

func (s *Server) handleDeliveryStats(w http.ResponseWriter, r *http.Request) {
	since := statsWindow(r)
	counts := s.st.DeliveryStats(since)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"since":     since,
		"submitted": counts[model.StatusSubmitted],
		"queued":    counts[model.StatusQueued],
		"delivered": counts[model.StatusDelivered],
		"deferred":  counts[model.StatusDeferred],
		"bounced":   counts[model.StatusBounced],
	})
}

func (s *Server) handleDomainStats(w http.ResponseWriter, r *http.Request) {
	stats := s.st.DomainStats(statsWindow(r))
	if stats == nil {
		stats = []store.DomainStat{}
	}
	httpx.WriteJSON(w, http.StatusOK, stats)
}

// SyncDelivery pulls the delivery results the mail agent read from the mail
// log and attaches them to the delivery records they belong to. Records are
// matched by queue id and recipient, which the policy service links at
// end-of-data; a result that matches nothing is ignored rather than guessed.
func (s *Server) SyncDelivery(ctx context.Context) error {
	if s.ag == nil {
		return nil
	}
	events, err := s.ag.Delivery(ctx, 1000)
	if err != nil {
		return err
	}
	for _, ev := range events {
		msg, ok := s.st.MatchMessageByQueue(ev.QueueID, ev.Recipient)
		if !ok {
			continue
		}
		eventType := model.EventDelivered
		status := model.StatusDelivered
		switch ev.Status {
		case "deferred":
			eventType, status = model.EventDeferred, model.StatusDeferred
		case "bounced":
			eventType, status = model.EventBounced, model.StatusBounced
		}
		if err := s.st.AddEvent(model.Event{
			MessageID: msg.ID,
			At:        ev.At,
			Type:      eventType,
			Recipient: ev.Recipient,
			Detail:    ev.Detail,
			QueueID:   ev.QueueID,
		}); err != nil {
			s.log.Warn("cannot record a delivery event", "err", err)
			continue
		}
		if err := s.st.UpdateMessageStatus(msg.ID, status); err != nil {
			s.log.Warn("cannot update a delivery status", "err", err)
			continue
		}
		updated, ok := s.st.Message(msg.ID)
		if !ok {
			updated = msg
			updated.Status = status
		}
		webhookEvent := model.EventMessageDelivered
		switch eventType {
		case model.EventDeferred:
			webhookEvent = model.EventMessageDeferred
		case model.EventBounced:
			webhookEvent = model.EventMessageBounced
		}
		s.emit(webhookEvent, map[string]any{
			"message":   updated,
			"detail":    ev.Detail,
			"recipient": ev.Recipient,
			"queue_id":  ev.QueueID,
			"at":        ev.At,
		})
	}
	return nil
}

// --- suppressions -----------------------------------------------------------

func (s *Server) handleSuppressions(w http.ResponseWriter, r *http.Request) {
	suppressions := s.st.Suppressions(r.URL.Query().Get("domain"), limitParam(r, 100, 10000))
	if suppressions == nil {
		suppressions = []model.Suppression{}
	}
	httpx.WriteJSON(w, http.StatusOK, suppressions)
}

// handleCreateSuppression adds a suppression by hand, for an address an
// operator knows to be dead before any bounce arrives.
func (s *Server) handleCreateSuppression(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		Email  string `json:"email"`
		Reason string `json:"reason"`
	}
	if err := httpx.DecodeJSON(w, r, &req, 1<<16); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") {
		httpx.WriteError(w, http.StatusBadRequest, "email is required")
		return
	}
	d, ok := s.st.MatchDomain(req.Domain)
	if !ok {
		httpx.WriteError(w, http.StatusBadRequest, "domain is not registered on this server")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "added manually"
	}
	sup := model.Suppression{
		Domain: d.Name,
		Email:  email,
		Reason: reason,
		Source: "manual",
		At:     time.Now().UTC(),
	}
	if err := s.st.AddSuppression(sup); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("suppression.create", "api", map[string]any{"domain": d.Name, "email": email})
	s.emit(model.EventSuppressionCreated, sup)
	httpx.WriteJSON(w, http.StatusCreated, sup)
}

func (s *Server) handleDeleteSuppression(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	domain := r.URL.Query().Get("domain")
	if err := s.st.DeleteSuppression(domain, email); err != nil {
		if err == store.ErrNotFound {
			httpx.WriteError(w, http.StatusNotFound, "address is not suppressed")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("suppression.delete", "api", map[string]any{"domain": domain, "email": email})
	s.emit(model.EventSuppressionDeleted, map[string]any{
		"domain": model.NormalizeDomain(domain),
		"email":  email,
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleInboundRaw returns the stored raw message of an intake record.
func (s *Server) handleInboundRaw(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.st.RawInbound(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "no raw message for this record")
		return
	}
	w.Header().Set("Content-Type", "message/rfc822")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
