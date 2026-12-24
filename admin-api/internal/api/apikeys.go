package api

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

// validScopes are the scopes an API key may carry.
var validScopes = map[string]bool{scopeRead: true, scopeWrite: true, scopeAdmin: true}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys := s.st.APIKeys()
	if keys == nil {
		keys = []model.APIKey{}
	}
	httpx.WriteJSON(w, http.StatusOK, keys)
}

// handleCreateAPIKey issues a scoped credential. The token is returned once and
// never again: only its hash is stored.
func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := httpx.DecodeJSON(w, r, &req, 1<<16); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		httpx.WriteError(w, http.StatusBadRequest, "name is required")
		return
	}
	scopes := make([]string, 0, len(req.Scopes))
	for _, scope := range req.Scopes {
		scope = strings.ToLower(strings.TrimSpace(scope))
		if !validScopes[scope] {
			httpx.WriteError(w, http.StatusBadRequest, "unknown scope "+scope)
			return
		}
		scopes = append(scopes, scope)
	}
	if len(scopes) == 0 {
		scopes = []string{scopeRead}
	}

	token, err := newAPIToken()
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "cannot generate a token")
		return
	}
	key := model.APIKey{
		ID:        store.NewID(),
		Name:      name,
		Scopes:    scopes,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.st.AddAPIKey(key, store.HashToken(token)); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("api_key.create", "api", map[string]any{"id": key.ID, "name": name, "scopes": scopes})
	s.emit(model.EventAPIKeyCreated, map[string]any{
		"id":         key.ID,
		"name":       key.Name,
		"scopes":     key.Scopes,
		"created_at": key.CreatedAt,
	})

	httpx.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":         key.ID,
		"name":       key.Name,
		"scopes":     key.Scopes,
		"created_at": key.CreatedAt,
		"token":      token,
	})
}

func (s *Server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.st.DeleteAPIKey(id); err != nil {
		if err == store.ErrNotFound {
			httpx.WriteError(w, http.StatusNotFound, "no such API key")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("api_key.delete", "api", map[string]any{"id": id})
	s.emit(model.EventAPIKeyDeleted, map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

func newAPIToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "vps_" + hex.EncodeToString(b[:]), nil
}
