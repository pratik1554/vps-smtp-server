package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/webhook"
)

func (s *Server) handleWebhookEvents(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, model.SupportedWebhookEvents)
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, _ *http.Request) {
	endpoints := s.st.WebhookEndpoints()
	if endpoints == nil {
		endpoints = []model.WebhookEndpoint{}
	}
	httpx.WriteJSON(w, http.StatusOK, endpoints)
}

func (s *Server) handleGetWebhook(w http.ResponseWriter, r *http.Request) {
	ep, ok := s.st.WebhookEndpoint(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "no such webhook")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ep)
}

type webhookCreateRequest struct {
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	Description string   `json:"description"`
	Events      []string `json:"events"`
	Enabled     *bool    `json:"enabled"`
}

func validateWebhookFields(name, rawURL, description string, events []string) (string, string, string, []string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", "", nil, errors.New("name is required")
	}
	if len(name) > 120 {
		return "", "", "", nil, errors.New("name must be at most 120 characters")
	}
	rawURL = strings.TrimSpace(rawURL)
	if err := webhook.ValidateEndpointURL(rawURL); err != nil {
		return "", "", "", nil, err
	}
	description = strings.TrimSpace(description)
	if len(description) > 1000 {
		return "", "", "", nil, errors.New("description must be at most 1000 characters")
	}
	normalized, err := model.NormalizeWebhookEvents(events)
	if err != nil {
		return "", "", "", nil, err
	}
	return name, rawURL, description, normalized, nil
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req webhookCreateRequest
	if err := httpx.DecodeJSON(w, r, &req, 64<<10); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	name, rawURL, description, events, err := validateWebhookFields(req.Name, req.URL, req.Description, req.Events)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	secret, err := webhook.NewSecret()
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "cannot generate a signing secret")
		return
	}
	now := time.Now().UTC()
	ep := model.WebhookEndpoint{
		ID:          store.NewPrefixedID("wh"),
		Name:        name,
		URL:         rawURL,
		Events:      events,
		Description: description,
		Enabled:     true,
		Secret:      secret,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if req.Enabled != nil {
		ep.Enabled = *req.Enabled
	}
	if err := s.st.AddWebhookEndpoint(ep); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("webhook.create", "api", map[string]any{"id": ep.ID, "name": ep.Name, "events": ep.Events})
	if ep.Enabled && s.webhooks != nil {
		s.webhooks.Notify()
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":          ep.ID,
		"name":        ep.Name,
		"url":         ep.URL,
		"events":      ep.Events,
		"description": ep.Description,
		"enabled":     ep.Enabled,
		"created_at":  ep.CreatedAt,
		"updated_at":  ep.UpdatedAt,
		"secret":      secret,
	})
}

type webhookUpdateRequest struct {
	Name        *string   `json:"name"`
	URL         *string   `json:"url"`
	Description *string   `json:"description"`
	Events      *[]string `json:"events"`
	Enabled     *bool     `json:"enabled"`
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	ep, ok := s.st.WebhookEndpoint(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "no such webhook")
		return
	}
	var req webhookUpdateRequest
	if err := httpx.DecodeJSON(w, r, &req, 64<<10); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name == nil && req.URL == nil && req.Description == nil && req.Events == nil && req.Enabled == nil {
		httpx.WriteError(w, http.StatusBadRequest, "no fields to update")
		return
	}
	if req.Name != nil {
		ep.Name = *req.Name
	}
	if req.URL != nil {
		ep.URL = *req.URL
	}
	if req.Description != nil {
		ep.Description = *req.Description
	}
	if req.Events != nil {
		ep.Events = *req.Events
	}
	name, rawURL, description, events, err := validateWebhookFields(ep.Name, ep.URL, ep.Description, ep.Events)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	ep.Name, ep.URL, ep.Description, ep.Events = name, rawURL, description, events
	if req.Enabled != nil {
		ep.Enabled = *req.Enabled
	}
	ep.UpdatedAt = time.Now().UTC()
	if err := s.st.UpdateWebhookEndpoint(ep); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "no such webhook")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("webhook.update", "api", map[string]any{"id": ep.ID, "name": ep.Name, "enabled": ep.Enabled, "events": ep.Events})
	if ep.Enabled && s.webhooks != nil {
		s.webhooks.Notify()
	}
	httpx.WriteJSON(w, http.StatusOK, ep)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.st.DeleteWebhookEndpoint(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "no such webhook")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("webhook.delete", "api", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	ep, ok := s.st.WebhookEndpoint(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "no such webhook")
		return
	}
	secret, err := webhook.NewSecret()
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "cannot generate a signing secret")
		return
	}
	now := time.Now().UTC()
	if err := s.st.SetWebhookSecret(ep.ID, secret, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "no such webhook")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("webhook.rotate_secret", "api", map[string]any{"id": ep.ID, "name": ep.Name})
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"id":         ep.ID,
		"secret":     secret,
		"updated_at": now,
	})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	ep, ok := s.st.WebhookEndpoint(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "no such webhook")
		return
	}
	var (
		d   model.WebhookDelivery
		err error
	)
	if s.webhooks != nil {
		d, err = s.webhooks.EnqueueTest(ep)
	} else {
		now := time.Now().UTC()
		evt := model.WebhookEvent{
			ID:        store.NewPrefixedID("evt"),
			Type:      model.EventWebhookTest,
			CreatedAt: now,
			Data: map[string]any{
				"message":      "This is a test event from vps-smtp-server.",
				"webhook_id":   ep.ID,
				"webhook_name": ep.Name,
			},
		}
		var payload []byte
		payload, err = json.Marshal(evt)
		if err == nil {
			d, err = s.st.EnqueueWebhookDelivery(ep.ID, evt.ID, evt.Type, payload)
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "no such webhook")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("webhook.test", "api", map[string]any{"id": ep.ID, "delivery_id": d.ID})
	httpx.WriteJSON(w, http.StatusAccepted, d)
}

func (s *Server) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	switch status {
	case "", model.WebhookStatusPending, model.WebhookStatusSucceeded, model.WebhookStatusDead:
	default:
		httpx.WriteError(w, http.StatusBadRequest, "status must be pending, succeeded or dead")
		return
	}
	deliveries := s.st.WebhookDeliveries(model.WebhookDeliveryFilter{
		WebhookID: strings.TrimSpace(r.URL.Query().Get("webhook_id")),
		Status:    status,
		Limit:     limitParam(r, 100, 1000),
	})
	if deliveries == nil {
		deliveries = []model.WebhookDelivery{}
	}
	httpx.WriteJSON(w, http.StatusOK, deliveries)
}

func (s *Server) handleGetWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	d, ok := s.st.WebhookDelivery(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "no such webhook delivery")
		return
	}
	attempts := s.st.WebhookDeliveryAttempts(d.ID)
	if attempts == nil {
		attempts = []model.WebhookAttempt{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"delivery": d,
		"attempts": attempts,
	})
}

func (s *Server) handleRetryWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.st.RetryWebhookDelivery(id, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "no such webhook delivery")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.webhooks != nil {
		s.webhooks.Notify()
	}
	s.st.Audit("webhook.retry", "api", map[string]any{"delivery_id": id})
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"id": id, "status": model.WebhookStatusPending})
}
