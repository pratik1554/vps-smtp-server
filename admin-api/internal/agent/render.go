package agent

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/dkim"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/fsutil"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/validate"
)

func writeFile(path string, data []byte, perm os.FileMode) error {
	return fsutil.WriteFileAtomic(path, data, perm)
}

func (a *Agent) keyPath(domain, selector string) string {
	return filepath.Join(a.cfg.DKIMDir, domain+"."+selector+".key")
}

// keyInfo reads an existing key and derives its DNS record. The caller must
// hold the mutex.
func (a *Agent) keyInfo(domain, selector string) (agentapi.KeyInfo, error) {
	data, err := os.ReadFile(a.keyPath(domain, selector))
	if err != nil {
		return agentapi.KeyInfo{}, err
	}
	txt, fp, err := dkim.Load(data)
	if err != nil {
		return agentapi.KeyInfo{}, fmt.Errorf("read key %s.%s: %w", domain, selector, err)
	}
	return agentapi.KeyInfo{
		Domain:      domain,
		Selector:    selector,
		DNSTxt:      txt,
		Fingerprint: fp,
	}, nil
}

// EnsureKey returns the DKIM key for a domain and selector, generating it when
// it does not exist yet. An existing but unreadable key is never replaced: the
// published DNS record would stop matching and every signature would fail.
func (a *Agent) EnsureKey(domain, selector string) (agentapi.KeyInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	domain = model.NormalizeDomain(domain)
	selector = strings.TrimSpace(selector)
	if err := validate.Domain(domain); err != nil {
		return agentapi.KeyInfo{}, err
	}
	if err := validate.Selector(selector); err != nil {
		return agentapi.KeyInfo{}, err
	}

	info, err := a.keyInfo(domain, selector)
	switch {
	case err == nil:
		return info, nil
	case errors.Is(err, os.ErrNotExist):
		// Generate below.
	default:
		return agentapi.KeyInfo{}, err
	}

	key, err := dkim.Generate()
	if err != nil {
		return agentapi.KeyInfo{}, err
	}
	path := a.keyPath(domain, selector)
	if err := writeFile(path, key.PrivatePEM, 0o640); err != nil {
		return agentapi.KeyInfo{}, err
	}
	a.chownRspamd(path)
	a.log.Info("generated dkim key", "domain", domain, "selector", selector)

	return agentapi.KeyInfo{
		Domain:      domain,
		Selector:    selector,
		DNSTxt:      key.DNSTxt,
		Fingerprint: key.Fingerprint,
		Created:     true,
	}, nil
}

// renderUsers writes the Dovecot password file. The caller must hold the mutex.
func (a *Agent) renderUsers(users []agentapi.User) (bool, error) {
	sorted := append([]agentapi.User(nil), users...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Username < sorted[j].Username })

	var b strings.Builder
	for _, u := range sorted {
		name := strings.TrimSpace(u.Username)
		if name == "" {
			continue
		}
		if strings.ContainsAny(name, ":\r\n") {
			return false, fmt.Errorf("invalid username %q", name)
		}
		if u.Hash == "" {
			return false, fmt.Errorf("user %q has no password hash", name)
		}
		b.WriteString(name)
		b.WriteString(":{BLF-CRYPT}")
		b.WriteString(u.Hash)
		b.WriteByte('\n')
	}

	data := []byte(b.String())
	same, err := fsutil.SameContent(a.cfg.DovecotUsers, data)
	if err != nil {
		return false, err
	}
	if same {
		return false, nil
	}
	if err := writeFile(a.cfg.DovecotUsers, data, 0o600); err != nil {
		return false, err
	}
	a.log.Info("wrote submission credentials", "users", len(sorted))
	return true, nil
}

// renderFromAuth writes the Rspamd map that authorizes From: header domains
// per authenticated submission account. Each line is "username d1,d2,...".
// An account without an allowed domain is omitted: Rspamd fails closed for
// unknown users, so such an account cannot submit through Rspamd. Rspamd
// watches the map file and reloads it on its own; no service reload is needed.
// The caller must hold the mutex.
func (a *Agent) renderFromAuth(users []agentapi.User) (bool, error) {
	// Merge duplicate usernames (defensive: the API store keys users by name)
	// so that the map never contains the same key twice.
	allowed := map[string]map[string]bool{}
	for _, u := range users {
		name := strings.TrimSpace(u.Username)
		if name == "" {
			continue
		}
		// The map is whitespace-separated key/value lines, so a username must
		// not contain whitespace, a comma or a line break.
		if strings.ContainsAny(name, " \t\r\n\v\f,:") {
			return false, fmt.Errorf("invalid username %q for from_auth map", name)
		}
		for _, raw := range u.Domains {
			domain := model.NormalizeDomain(raw)
			if domain == "" {
				continue
			}
			if strings.ContainsAny(domain, " \t\r\n\v\f,:") {
				return false, fmt.Errorf("invalid domain %q for user %q", raw, name)
			}
			if allowed[name] == nil {
				allowed[name] = map[string]bool{}
			}
			allowed[name][domain] = true
		}
	}

	names := make([]string, 0, len(allowed))
	for name := range allowed {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		domains := make([]string, 0, len(allowed[name]))
		for domain := range allowed[name] {
			domains = append(domains, domain)
		}
		sort.Strings(domains)
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(strings.Join(domains, ","))
		b.WriteByte('\n')
	}

	data := []byte(b.String())
	path := filepath.Join(a.cfg.RspamdConfDir, "from_auth.map")
	same, err := fsutil.SameContent(path, data)
	if err != nil {
		return false, err
	}
	if same {
		return false, nil
	}
	// The file is readable by the Rspamd worker, which runs as another user.
	if err := writeFile(path, data, 0o644); err != nil {
		return false, err
	}
	a.log.Info("wrote From header authorization map", "users", len(names))
	return true, nil
}

// renderDomains writes the Rspamd DKIM maps and the Postfix maps that make the
// registered domains authorised destinations. The caller must hold the mutex.
func (a *Agent) renderDomains(doms []agentapi.DomainState) (bool, []agentapi.KeyInfo, []string, error) {
	var (
		selectors strings.Builder
		paths     strings.Builder
		relay     strings.Builder
		transport strings.Builder
		keys      []agentapi.KeyInfo
		warnings  []string
	)

	own := map[string]bool{}
	addOwn := func(name string) {
		name = model.NormalizeDomain(name)
		if name == "" || own[name] {
			return
		}
		own[name] = true
		quoted := regexp.QuoteMeta(name)
		relay.WriteString("/^" + quoted + "$/ OK\n")
		// Postfix looks up the full address first and the bare domain
		// afterwards; both forms route to the intake.
		transport.WriteString("/^" + quoted + "$/ bouncepipe:\n")
		transport.WriteString("/@" + quoted + "$/ bouncepipe:\n")
	}

	for _, d := range doms {
		name := model.NormalizeDomain(d.Domain)
		if name == "" {
			continue
		}
		addOwn(name)

		if d.ActiveSelector == "" {
			warnings = append(warnings,
				fmt.Sprintf("domain %s has no active DKIM selector; its mail will not be signed", name))
			continue
		}
		info, err := a.keyInfo(name, d.ActiveSelector)
		if err != nil {
			warnings = append(warnings,
				fmt.Sprintf("domain %s selector %s: %v", name, d.ActiveSelector, err))
			continue
		}
		keys = append(keys, info)
		selectors.WriteString(name + " " + d.ActiveSelector + "\n")
		paths.WriteString(name + " " + a.keyPath(name, d.ActiveSelector) + "\n")

		if d.PendingSelector != "" && d.PendingSelector != d.ActiveSelector {
			pending, err := a.keyInfo(name, d.PendingSelector)
			if err != nil {
				warnings = append(warnings,
					fmt.Sprintf("domain %s pending selector %s: %v", name, d.PendingSelector, err))
				continue
			}
			keys = append(keys, pending)
		}
	}

	// The mail hostname is an intake domain too, so that postmaster@<mail
	// hostname> is accepted.
	addOwn(a.cfg.TLSHost)

	files := []struct {
		path string
		data []byte
	}{
		{filepath.Join(a.cfg.RspamdConfDir, "dkim_selectors.map"), []byte(selectors.String())},
		{filepath.Join(a.cfg.RspamdConfDir, "dkim_paths.map"), []byte(paths.String())},
		{filepath.Join(a.cfg.PostfixDir, "relay_domains"), []byte(relay.String())},
		{filepath.Join(a.cfg.PostfixDir, "transport"), []byte(transport.String())},
	}

	changed := false
	for _, f := range files {
		same, err := fsutil.SameContent(f.path, f.data)
		if err != nil {
			return false, keys, warnings, err
		}
		if same {
			continue
		}
		if err := writeFile(f.path, f.data, 0o644); err != nil {
			return false, keys, warnings, err
		}
		changed = true
	}
	if changed {
		a.log.Info("wrote domain maps", "domains", len(doms), "intake_domains", len(own))
	}
	return changed, keys, warnings, nil
}

// chownRspamd makes a key file readable by the Rspamd worker processes.
func (a *Agent) chownRspamd(path string) {
	if a.cfg.RspamdUser == "" {
		return
	}
	u, err := user.Lookup(a.cfg.RspamdUser)
	if err != nil {
		a.log.Warn("rspamd user not found; DKIM keys may not be readable",
			"user", a.cfg.RspamdUser, "err", err)
		return
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		a.log.Warn("rspamd uid is not numeric", "uid", u.Uid)
		return
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		a.log.Warn("rspamd gid is not numeric", "gid", u.Gid)
		return
	}
	if a.cfg.RspamdGroup != "" {
		if g, err := user.LookupGroup(a.cfg.RspamdGroup); err == nil {
			if n, err := strconv.Atoi(g.Gid); err == nil {
				gid = n
			}
		}
	}
	if err := os.Chown(path, uid, gid); err != nil {
		a.log.Warn("cannot change ownership of DKIM key", "path", path, "err", err)
	}
}
