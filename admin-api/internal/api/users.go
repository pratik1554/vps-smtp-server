package api

import (
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/validate"
)

// bcryptCost is deliberately slow: these hashes guard SMTP credentials that are
// reachable from the internet.
const bcryptCost = 12

// passwordAlphabet omits the characters that are easy to confuse when a
// generated password is read aloud or copied from a terminal.
const passwordAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

type userRequest struct {
	Username   string   `json:"username"`
	Password   string   `json:"password"`
	Domains    []string `json:"domains"`
	DailyLimit int      `json:"daily_limit"`
	Enabled    *bool    `json:"enabled"`
}

// userUpdateRequest carries only the fields that are present, so that a caller
// can change one setting without resending the rest.
type userUpdateRequest struct {
	Domains    *[]string `json:"domains"`
	DailyLimit *int      `json:"daily_limit"`
	Enabled    *bool     `json:"enabled"`
}

type passwordRequest struct {
	Password string `json:"password"`
}

type userResponse struct {
	Username   string    `json:"username"`
	Domains    []string  `json:"domains"`
	DailyLimit int       `json:"daily_limit"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	UsageToday int64     `json:"usage_today"`

	// Password is only ever set in the response to a create or rotate call.
	// It is not stored and cannot be read back.
	Password string `json:"password,omitempty"`
}

func (s *Server) userView(u model.User) userResponse {
	return userResponse{
		Username:   u.Username,
		Domains:    u.Domains,
		DailyLimit: u.DailyLimit,
		Enabled:    u.Enabled,
		CreatedAt:  u.CreatedAt,
		UpdatedAt:  u.UpdatedAt,
		UsageToday: s.st.Usage("user", u.Username, time.Now().UTC()),
	}
}

func generatePassword() (string, error) {
	const length = 24
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = passwordAlphabet[int(buf[i])%len(passwordAlphabet)]
	}
	return string(buf), nil
}

func (s *Server) handleListUsers(w http.ResponseWriter, _ *http.Request) {
	users := s.st.Users()
	out := make([]userResponse, 0, len(users))
	for _, u := range users {
		out = append(out, s.userView(u))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := httpx.DecodeJSON(w, r, &req, 1<<20); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	username := strings.ToLower(strings.TrimSpace(req.Username))
	if err := validate.Username(username); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, exists := s.st.User(username); exists {
		httpx.WriteError(w, http.StatusConflict, "user already exists")
		return
	}
	if req.DailyLimit < 0 {
		httpx.WriteError(w, http.StatusBadRequest, "daily_limit must not be negative")
		return
	}
	domains, err := normalizeDomains(req.Domains)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	password := req.Password
	if password == "" {
		if password, err = generatePassword(); err != nil {
			httpx.WriteError(w, http.StatusInternalServerError, "cannot generate a password")
			return
		}
	}
	if err := validate.Password(password); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "cannot hash the password")
		return
	}

	now := time.Now().UTC()
	u := model.User{
		Username:   username,
		Hash:       string(hash),
		Domains:    domains,
		DailyLimit: req.DailyLimit,
		Enabled:    true,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if req.Enabled != nil {
		u.Enabled = *req.Enabled
	}
	if err := s.st.UpsertUser(u); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.st.Audit("user.create", "api", map[string]any{"username": username})
	s.reconcileOrLog(r)

	view := s.userView(u)
	s.emit(model.EventUserCreated, view)
	view.Password = password
	httpx.WriteJSON(w, http.StatusCreated, view)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.PathValue("username")))
	u, ok := s.st.User(name)
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "user not found")
		return
	}

	var req userUpdateRequest
	if err := httpx.DecodeJSON(w, r, &req, 1<<20); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Domains != nil {
		domains, err := normalizeDomains(*req.Domains)
		if err != nil {
			httpx.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		u.Domains = domains
	}
	if req.DailyLimit != nil {
		if *req.DailyLimit < 0 {
			httpx.WriteError(w, http.StatusBadRequest, "daily_limit must not be negative")
			return
		}
		u.DailyLimit = *req.DailyLimit
	}
	if req.Enabled != nil {
		u.Enabled = *req.Enabled
	}

	if err := s.st.UpsertUser(u); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("user.update", "api", map[string]any{"username": name})
	s.reconcileOrLog(r)

	view := s.userView(u)
	s.emit(model.EventUserUpdated, view)
	httpx.WriteJSON(w, http.StatusOK, view)
}

func (s *Server) handleRotatePassword(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.PathValue("username")))
	u, ok := s.st.User(name)
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "user not found")
		return
	}

	var req passwordRequest
	if err := httpx.DecodeJSON(w, r, &req, 1<<16); err != nil && !errors.Is(err, io.EOF) {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	password := req.Password
	if password == "" {
		var err error
		if password, err = generatePassword(); err != nil {
			httpx.WriteError(w, http.StatusInternalServerError, "cannot generate a password")
			return
		}
	}
	if err := validate.Password(password); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "cannot hash the password")
		return
	}

	u.Hash = string(hash)
	if err := s.st.UpsertUser(u); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("user.rotate_password", "api", map[string]any{"username": name})
	s.reconcileOrLog(r)

	view := s.userView(u)
	s.emit(model.EventUserUpdated, view)
	view.Password = password
	httpx.WriteJSON(w, http.StatusOK, view)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.PathValue("username")))
	if err := s.st.DeleteUser(name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "user not found")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("user.delete", "api", map[string]any{"username": name})
	s.reconcileOrLog(r)
	s.emit(model.EventUserDeleted, map[string]any{"username": name})
	w.WriteHeader(http.StatusNoContent)
}

// reconcileOrLog pushes the new state to the mail agent. A failure is not
// fatal for the request: the change is already stored and the periodic repair
// loop will retry, so the caller is told the truth about the change it made.
func (s *Server) reconcileOrLog(r *http.Request) {
	if err := s.Reconcile(r.Context()); err != nil {
		s.log.Error("cannot push state to the mail agent", "err", err)
	}
}
