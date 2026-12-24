package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/dnsrec"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/httpx"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/validate"
)

type domainRequest struct {
	Domain   string       `json:"domain"`
	Selector string       `json:"selector"`
	Quota    *model.Quota `json:"quota"`
}

type dkimRequest struct {
	Selector string `json:"selector"`
}

type keyView struct {
	Selector  string    `json:"selector"`
	DNSTxt    string    `json:"dns_txt"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
	// Status is what the mail agent last reported for this key: ok, missing
	// or mismatch.
	Status string `json:"status,omitempty"`
}

type domainView struct {
	Domain         string      `json:"domain"`
	Keys           []keyView   `json:"keys"`
	Quota          model.Quota `json:"quota"`
	EffectiveLimit int         `json:"effective_daily_limit"`
	UsageToday     int64       `json:"usage_today"`
	CreatedAt      time.Time   `json:"created_at"`
	UpdatedAt      time.Time   `json:"updated_at"`
}

type dnsResponse struct {
	Domain  string          `json:"domain"`
	Records []dnsrec.Record `json:"records"`
	Notes   []string        `json:"notes"`
}

func (s *Server) domainView(d model.Domain) domainView {
	sync := s.snapshotSync()
	keys := make([]keyView, 0, len(d.Keys))
	for _, k := range d.Keys {
		keys = append(keys, keyView{
			Selector:  k.Selector,
			DNSTxt:    k.DNSTxt,
			Active:    k.Active,
			CreatedAt: k.CreatedAt,
			Status:    sync.Keys[d.Name+"/"+k.Selector],
		})
	}
	now := time.Now().UTC()
	return domainView{
		Domain:         d.Name,
		Keys:           keys,
		Quota:          d.Quota,
		EffectiveLimit: d.EffectiveDailyLimit(now),
		UsageToday:     s.st.Usage("domain", d.Name, now),
		CreatedAt:      d.CreatedAt,
		UpdatedAt:      d.UpdatedAt,
	}
}

func (s *Server) handleListDomains(w http.ResponseWriter, _ *http.Request) {
	domains := s.st.Domains()
	out := make([]domainView, 0, len(domains))
	for _, d := range domains {
		out = append(out, s.domainView(d))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	d, ok := s.st.Domain(r.PathValue("domain"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "domain not found")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.domainView(d))
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	var req domainRequest
	if err := httpx.DecodeJSON(w, r, &req, 1<<20); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := model.NormalizeDomain(req.Domain)
	if err := validate.Domain(name); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, exists := s.st.Domain(name); exists {
		httpx.WriteError(w, http.StatusConflict, "domain already registered")
		return
	}

	selector := strings.TrimSpace(req.Selector)
	if selector == "" {
		selector = s.defaultSelector()
	}
	if err := validate.Selector(selector); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	quota := s.cfg.DefaultQuota
	if req.Quota != nil {
		quota = *req.Quota
	}
	if err := validateQuota(quota); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	info, err := s.ag.EnsureKey(r.Context(), name, selector)
	if err != nil {
		httpx.WriteError(w, http.StatusBadGateway, "cannot create the DKIM key: "+err.Error())
		return
	}

	now := time.Now().UTC()
	d := model.Domain{
		Name: name,
		Keys: []model.DKIMKey{{
			Selector:  info.Selector,
			DNSTxt:    info.DNSTxt,
			CreatedAt: now,
			Active:    true,
		}},
		Quota:     quota,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.st.UpsertDomain(d); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.st.Audit("domain.create", "api", map[string]any{"domain": name, "selector": info.Selector})
	s.reconcileOrLog(r)
	view := s.domainView(d)
	s.emit(model.EventDomainCreated, view)
	httpx.WriteJSON(w, http.StatusCreated, view)
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	name := model.NormalizeDomain(r.PathValue("domain"))
	if err := s.st.DeleteDomain(name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteError(w, http.StatusNotFound, "domain not found")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("domain.delete", "api", map[string]any{"domain": name})
	s.reconcileOrLog(r)
	s.emit(model.EventDomainDeleted, map[string]any{"domain": name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetQuota(w http.ResponseWriter, r *http.Request) {
	d, ok := s.st.Domain(r.PathValue("domain"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "domain not found")
		return
	}

	var quota model.Quota
	if err := httpx.DecodeJSON(w, r, &quota, 1<<16); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateQuota(quota); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	d.Quota = quota
	if err := s.st.UpsertDomain(d); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("domain.quota", "api", map[string]any{"domain": d.Name, "quota": quota})
	s.reconcileOrLog(r)
	view := s.domainView(d)
	s.emit(model.EventDomainUpdated, view)
	httpx.WriteJSON(w, http.StatusOK, view)
}

func (s *Server) handleDomainDNS(w http.ResponseWriter, r *http.Request) {
	d, ok := s.st.Domain(r.PathValue("domain"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "domain not found")
		return
	}

	notes := []string{
		"The PTR record for " + s.cfg.PublicIP + " must point at " + s.cfg.SMTPHostname +
			". It is set in the VPS provider's control panel, not in DNS.",
		"Publish the DKIM record exactly as shown. Providers that split long TXT values do that themselves.",
		"Keep DMARC at p=none until the aggregate reports show that SPF and DKIM pass for all your mail.",
	}
	if s.cfg.PublicIP == "" {
		notes = append(notes, "PUBLIC_IP is not configured, so no A record is shown.")
	}

	httpx.WriteJSON(w, http.StatusOK, dnsResponse{
		Domain:  d.Name,
		Records: dnsrec.Records(d.Name, s.cfg.SMTPHostname, s.cfg.PublicIP, d),
		Notes:   notes,
	})
}

func (s *Server) handleDomainVerify(w http.ResponseWriter, r *http.Request) {
	d, ok := s.st.Domain(r.PathValue("domain"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "domain not found")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	checks := dnsrec.Verify(ctx, net.DefaultResolver, d.Name, s.cfg.SMTPHostname, s.cfg.PublicIP, d)
	allOK := true
	for _, c := range checks {
		if !c.OK {
			allOK = false
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"domain": d.Name,
		"ok":     allOK,
		"checks": checks,
	})
}

// handleDKIMPrepare creates a new key and publishes its record without
// switching signing to it. The old key keeps signing until activate is called,
// so a rotation never leaves a window where mail is signed with a key that DNS
// does not know yet.
func (s *Server) handleDKIMPrepare(w http.ResponseWriter, r *http.Request) {
	d, ok := s.st.Domain(r.PathValue("domain"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req dkimRequest
	if err := httpx.DecodeJSON(w, r, &req, 1<<16); err != nil && !errors.Is(err, io.EOF) {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	selector := strings.TrimSpace(req.Selector)
	if selector == "" {
		selector = s.nextSelector(d)
	}
	if err := validate.Selector(selector); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if active := d.ActiveKey(); active != nil && active.Selector == selector {
		httpx.WriteError(w, http.StatusConflict, "that selector is already the active key")
		return
	}

	info, err := s.ag.EnsureKey(r.Context(), d.Name, selector)
	if err != nil {
		httpx.WriteError(w, http.StatusBadGateway, "cannot create the DKIM key: "+err.Error())
		return
	}

	now := time.Now().UTC()
	keys := make([]model.DKIMKey, 0, len(d.Keys)+1)
	for _, k := range d.Keys {
		// Drop earlier pending keys: only one rotation can be in flight.
		if !k.Active || k.Selector == selector {
			continue
		}
		keys = append(keys, k)
	}
	keys = append(keys, model.DKIMKey{
		Selector:  info.Selector,
		DNSTxt:    info.DNSTxt,
		CreatedAt: now,
		Active:    false,
	})
	d.Keys = keys

	if err := s.st.UpsertDomain(d); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("dkim.prepare", "api", map[string]any{"domain": d.Name, "selector": info.Selector})
	s.reconcileOrLog(r)

	resp := map[string]any{
		"domain":   d.Name,
		"selector": info.Selector,
		"record": dnsrec.Record{
			Type:  "TXT",
			Name:  info.Selector + "._domainkey." + d.Name,
			Value: info.DNSTxt,
			TTL:   300,
		},
		"next": "publish the record, wait for it to propagate, verify it with /verify, then call /dkim/activate",
	}
	s.emit(model.EventDomainDKIMPrepared, resp)
	httpx.WriteJSON(w, http.StatusOK, resp)
}

// handleDKIMActivate switches signing to the pending key.
func (s *Server) handleDKIMActivate(w http.ResponseWriter, r *http.Request) {
	d, ok := s.st.Domain(r.PathValue("domain"))
	if !ok {
		httpx.WriteError(w, http.StatusNotFound, "domain not found")
		return
	}
	pending := d.PendingKey()
	if pending == nil {
		httpx.WriteError(w, http.StatusConflict, "there is no pending key to activate")
		return
	}

	for i := range d.Keys {
		d.Keys[i].Active = d.Keys[i].Selector == pending.Selector
	}
	d.Keys = pruneKeys(d.Keys)

	if err := s.st.UpsertDomain(d); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.st.Audit("dkim.activate", "api", map[string]any{"domain": d.Name, "selector": pending.Selector})
	s.reconcileOrLog(r)
	view := s.domainView(d)
	s.emit(model.EventDomainDKIMRotated, view)
	httpx.WriteJSON(w, http.StatusOK, view)
}

// pruneKeys keeps the active key and the two most recent retired ones, so that
// the record does not grow without bound over many rotations.
func pruneKeys(keys []model.DKIMKey) []model.DKIMKey {
	sorted := append([]model.DKIMKey(nil), keys...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].CreatedAt.After(sorted[j].CreatedAt)
	})
	out := make([]model.DKIMKey, 0, len(sorted))
	retired := 0
	for _, k := range sorted {
		if !k.Active {
			if retired >= 2 {
				continue
			}
			retired++
		}
		out = append(out, k)
	}
	return out
}
