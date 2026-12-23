package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

// The queue and log endpoints are thin proxies onto the mail agent, which is
// the only component that may run Postfix commands.

func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request) {
	entries, err := s.ag.Queue(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusBadGateway, err.Error())
		return
	}
	if entries == nil {
		entries = []agentapi.QueueEntry{}
	}
	httpx.WriteJSON(w, http.StatusOK, entries)
}

func (s *Server) handleQueueDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.ag.DeleteQueue(r.Context(), id); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.st.Audit("queue.delete", "api", map[string]any{"queue_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleQueueFlush(w http.ResponseWriter, r *http.Request) {
	if err := s.ag.FlushQueue(r.Context()); err != nil {
		httpx.WriteError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.st.Audit("queue.flush", "api", nil)
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines, err := s.ag.Logs(r.Context(), limitParam(r, 200, 5000))
	if err != nil {
		httpx.WriteError(w, http.StatusBadGateway, err.Error())
		return
	}
	if lines == nil {
		lines = []string{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

func (s *Server) handleBounces(w http.ResponseWriter, r *http.Request) {
	bounces := s.st.Bounces(limitParam(r, 100, 1000))
	if bounces == nil {
		bounces = []model.Bounce{}
	}
	httpx.WriteJSON(w, http.StatusOK, bounces)
}

func (s *Server) handleSuppressions(w http.ResponseWriter, r *http.Request) {
	suppressions := s.st.Suppressions(limitParam(r, 100, 10000))
	if suppressions == nil {
		suppressions = []model.Suppression{}
	}
	httpx.WriteJSON(w, http.StatusOK, suppressions)
}

func (s *Server) handleDeleteSuppression(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	if err := s.st.DeleteSuppression(email); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "address is not suppressed")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("suppression.delete", "api", map[string]any{"email": email})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDMARCReports(w http.ResponseWriter, r *http.Request) {
	reports := s.st.DMARCReports(limitParam(r, 100, 1000))
	if reports == nil {
		reports = []model.DMARCReport{}
	}
	httpx.WriteJSON(w, http.StatusOK, reports)
}

func (s *Server) handleInboundList(w http.ResponseWriter, r *http.Request) {
	messages := s.st.Inbound(limitParam(r, 100, 1000))
	if messages == nil {
		messages = []model.InboundMessage{}
	}
	httpx.WriteJSON(w, http.StatusOK, messages)
}
