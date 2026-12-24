// Package store persists accounts, domains, quotas, suppressions and inbound
// mail metadata as plain JSON on disk.
//
// state.json holds everything that changes through the admin API and is written
// atomically. Inbound mail is stored as one small JSON file per message, so a
// large DMARC report never rewrites the whole state. Daily send counters are
// only marked dirty and flushed periodically by the caller, because they change
// on every recipient.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/fsutil"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

const (
	stateVersion    = 1
	maxSuppressions = 100000
	maxRawBytes     = 1 << 20
	dayLayout       = "2006-01-02"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

type state struct {
	Version      int                          `json:"version"`
	Users        map[string]*model.User       `json:"users"`
	Domains      map[string]*model.Domain     `json:"domains"`
	Suppressions map[string]model.Suppression `json:"suppressions"`
	Counters     map[string]int64             `json:"counters"`
	UpdatedAt    time.Time                    `json:"updated_at"`
}

// QuotaKey identifies one daily counter together with its limit. A limit of
// zero means unlimited.
type QuotaKey struct {
	Kind  string
	Name  string
	Limit int64
}

// Stats is a snapshot of the record counts, used by the metrics endpoint.
type Stats struct {
	Users        int
	Domains      int
	Suppressions int
	Bounces      int
	DMARCReports int
	Inbound      int
}

// Store is safe for concurrent use.
type Store struct {
	mu    sync.Mutex
	dir   string
	st    state
	dirty bool
}

// Open loads the state directory, creating it and its subdirectories if
// needed.
func Open(dir string) (*Store, error) {
	s := &Store{dir: dir}
	for _, sub := range []string{"", "bounces", "dmarc", "inbound"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			return nil, err
		}
	}
	s.st = state{
		Version:      stateVersion,
		Users:        map[string]*model.User{},
		Domains:      map[string]*model.Domain{},
		Suppressions: map[string]model.Suppression{},
		Counters:     map[string]int64{},
	}

	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(data, &s.st); err != nil {
		return nil, err
	}
	s.normalise()
	return s, nil
}

func (s *Store) normalise() {
	if s.st.Users == nil {
		s.st.Users = map[string]*model.User{}
	}
	if s.st.Domains == nil {
		s.st.Domains = map[string]*model.Domain{}
	}
	if s.st.Suppressions == nil {
		s.st.Suppressions = map[string]model.Suppression{}
	}
	if s.st.Counters == nil {
		s.st.Counters = map[string]int64{}
	}
	s.st.Version = stateVersion
}

// saveLocked persists the state. The caller must hold the mutex.
func (s *Store) saveLocked() error {
	s.st.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(s.dir, "state.json"), data, 0o600); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

// Flush writes pending counter changes to disk. It is called periodically and
// on shutdown; losing a few seconds of counters only makes a daily quota
// slightly more generous after a restart.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.saveLocked()
}

// --- users ------------------------------------------------------------------

// User returns a copy of one account.
func (s *Store) User(name string) (model.User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.st.Users[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return model.User{}, false
	}
	return cloneUser(u), true
}

// Users returns all accounts, sorted by username.
func (s *Store) Users() []model.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.User, 0, len(s.st.Users))
	for _, u := range s.st.Users {
		out = append(out, cloneUser(u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// UpsertUser creates or replaces an account, keeping the original creation
// time.
func (s *Store) UpsertUser(u model.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(u.Username))
	if key == "" {
		return errors.New("username is required")
	}
	u.Username = key
	if existing, ok := s.st.Users[key]; ok {
		u.CreatedAt = existing.CreatedAt
	}
	u.UpdatedAt = time.Now().UTC()
	c := cloneUser(&u)
	s.st.Users[key] = &c
	return s.saveLocked()
}

// DeleteUser removes an account.
func (s *Store) DeleteUser(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(name))
	if _, ok := s.st.Users[key]; !ok {
		return ErrNotFound
	}
	delete(s.st.Users, key)
	return s.saveLocked()
}

// --- domains ----------------------------------------------------------------

// Domain returns a copy of one registered domain.
func (s *Store) Domain(name string) (model.Domain, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.st.Domains[model.NormalizeDomain(name)]
	if !ok {
		return model.Domain{}, false
	}
	return cloneDomain(d), true
}

// Domains returns all registered domains, sorted by name.
func (s *Store) Domains() []model.Domain {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Domain, 0, len(s.st.Domains))
	for _, d := range s.st.Domains {
		out = append(out, cloneDomain(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// MatchDomain returns the registered domain that covers name, either because
// it is the same domain or because name is a subdomain of it. A sender at
// bounce.mail.example.com is therefore covered by example.com.
func (s *Store) MatchDomain(name string) (model.Domain, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = model.NormalizeDomain(name)
	for name != "" {
		if d, ok := s.st.Domains[name]; ok {
			return cloneDomain(d), true
		}
		i := strings.Index(name, ".")
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	return model.Domain{}, false
}

// UpsertDomain creates or replaces a domain, keeping the original creation
// time so that a warm-up ramp is not restarted by an edit.
func (s *Store) UpsertDomain(d model.Domain) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := model.NormalizeDomain(d.Name)
	if key == "" {
		return errors.New("domain is required")
	}
	d.Name = key
	if existing, ok := s.st.Domains[key]; ok {
		d.CreatedAt = existing.CreatedAt
	}
	d.UpdatedAt = time.Now().UTC()
	c := cloneDomain(&d)
	s.st.Domains[key] = &c
	return s.saveLocked()
}

// DeleteDomain removes a domain and its keys.
func (s *Store) DeleteDomain(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := model.NormalizeDomain(name)
	if _, ok := s.st.Domains[key]; !ok {
		return ErrNotFound
	}
	delete(s.st.Domains, key)
	return s.saveLocked()
}

// --- suppressions -----------------------------------------------------------

// Suppressed reports whether an address is on the suppression list.
func (s *Store) Suppressed(email string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.st.Suppressions[normalizeEmail(email)]
	return ok
}

// AddSuppression records a hard bounce. The list is capped: when it is full,
// the oldest entries are dropped.
func (s *Store) AddSuppression(sup model.Suppression) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	email := normalizeEmail(sup.Email)
	if email == "" {
		return errors.New("email is required")
	}
	sup.Email = email
	if sup.At.IsZero() {
		sup.At = time.Now().UTC()
	}
	s.st.Suppressions[email] = sup

	if len(s.st.Suppressions) > maxSuppressions {
		all := make([]model.Suppression, 0, len(s.st.Suppressions))
		for _, v := range s.st.Suppressions {
			all = append(all, v)
		}
		sort.Slice(all, func(i, j int) bool { return all[i].At.Before(all[j].At) })
		for _, v := range all[:len(all)-maxSuppressions] {
			delete(s.st.Suppressions, v.Email)
		}
	}
	return s.saveLocked()
}

// Suppressions returns the most recent entries first.
func (s *Store) Suppressions(limit int) []model.Suppression {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Suppression, 0, len(s.st.Suppressions))
	for _, v := range s.st.Suppressions {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// DeleteSuppression removes an address from the suppression list.
func (s *Store) DeleteSuppression(email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := normalizeEmail(email)
	if _, ok := s.st.Suppressions[key]; !ok {
		return ErrNotFound
	}
	delete(s.st.Suppressions, key)
	return s.saveLocked()
}

// --- counters ---------------------------------------------------------------

func counterKey(kind, name string, day time.Time) string {
	return kind + ":" + strings.ToLower(name) + ":" + day.UTC().Format(dayLayout)
}

// Usage returns how many recipients have been accepted today for one counter.
func (s *Store) Usage(kind, name string, day time.Time) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Counters[counterKey(kind, name, day)]
}

// ReserveQuotas checks every limit and, only if all of them allow it, counts
// one recipient against each. Checking and incrementing under a single lock is
// what keeps two concurrent sessions from both slipping past a limit.
func (s *Store) ReserveQuotas(day time.Time, keys []QuotaKey) (allowed bool, blocked string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	counts := make([]int64, len(keys))
	for i, k := range keys {
		counts[i] = s.st.Counters[counterKey(k.Kind, k.Name, day)]
		if k.Limit > 0 && counts[i] >= k.Limit {
			return false, k.Name
		}
	}
	for i, k := range keys {
		s.st.Counters[counterKey(k.Kind, k.Name, day)] = counts[i] + 1
	}
	s.dirty = true
	return true, ""
}

// PruneCounters drops counters older than keepDays.
func (s *Store) PruneCounters(now time.Time, keepDays int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := now.UTC().AddDate(0, 0, -keepDays).Format(dayLayout)
	for k := range s.st.Counters {
		i := strings.LastIndex(k, ":")
		if i < 0 || k[i+1:] < cutoff {
			delete(s.st.Counters, k)
			s.dirty = true
		}
	}
}

// recordDirs are the directories holding one file per intake record.
var recordDirs = []string{"bounces", "dmarc", "inbound"}

// idTimeLayout matches the timestamp prefix NewID puts at the front of every
// record identifier, so a record's age can be read from its file name.
const idTimeLayout = "20060102T150405Z"

// PruneRecords deletes intake records older than keepDays and drops audit
// lines older than that too. A non-positive keepDays disables pruning.
// Record files are deleted together with their raw companions (.eml/.xml).
// It returns how many records were removed.
func (s *Store) PruneRecords(now time.Time, keepDays int) (int, error) {
	if keepDays <= 0 {
		return 0, nil
	}
	cutoff := now.UTC().AddDate(0, 0, -keepDays)
	removed := 0

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, dir := range recordDirs {
		root := filepath.Join(s.dir, dir)
		entries, err := os.ReadDir(root)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return removed, err
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".json") {
				continue
			}
			ts, ok := recordTime(name)
			if !ok || !ts.Before(cutoff) {
				continue
			}
			base := strings.TrimSuffix(name, ".json")
			for _, sibling := range []string{name, base + ".eml", base + ".xml"} {
				if err := os.Remove(filepath.Join(root, sibling)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return removed, err
				}
			}
			removed++
		}
	}

	if err := s.pruneAuditLocked(cutoff); err != nil {
		return removed, err
	}
	return removed, nil
}

// recordTime extracts the timestamp NewID embedded in a record file name.
func recordTime(fileName string) (time.Time, bool) {
	if len(fileName) < len(idTimeLayout) {
		return time.Time{}, false
	}
	ts, err := time.Parse(idTimeLayout, fileName[:len(idTimeLayout)])
	if err != nil {
		return time.Time{}, false
	}
	return ts, true
}

// pruneAuditLocked rewrites audit.jsonl without lines older than cutoff. The
// caller must hold the mutex.
func (s *Store) pruneAuditLocked(cutoff time.Time) error {
	path := filepath.Join(s.dir, "audit.jsonl")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var keep []string
	dropped := false
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry struct {
			At time.Time `json:"at"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err == nil && !entry.At.IsZero() && entry.At.Before(cutoff) {
			dropped = true
			continue
		}
		keep = append(keep, line)
	}
	if !dropped {
		return nil
	}
	out := ""
	if len(keep) > 0 {
		out = strings.Join(keep, "\n") + "\n"
	}
	return fsutil.WriteFileAtomic(path, []byte(out), 0o600)
}

// --- inbound mail -----------------------------------------------------------

// NewID returns an identifier that sorts chronologically, so listing files by
// name is the same as listing them by arrival time.
func NewID() string {
	var b [4]byte
	suffix := "00000000"
	if _, err := rand.Read(b[:]); err == nil {
		suffix = hex.EncodeToString(b[:])
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + suffix
}

func (s *Store) writeRecordLocked(dir, id string, v any, raw []byte, rawExt string) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	base := filepath.Join(s.dir, dir, id)
	if err := fsutil.WriteFileAtomic(base+".json", data, 0o600); err != nil {
		return err
	}
	if len(raw) > 0 && len(raw) <= maxRawBytes {
		if err := fsutil.WriteFileAtomic(base+rawExt, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// readRecords returns the newest metadata files of a directory, newest first.
func (s *Store) readRecords(dir string, limit int) [][]byte {
	entries, err := os.ReadDir(filepath.Join(s.dir, dir))
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if limit > 0 && len(names) > limit {
		names = names[:limit]
	}
	out := make([][]byte, 0, len(names))
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(s.dir, dir, n))
		if err != nil {
			continue
		}
		out = append(out, data)
	}
	return out
}

// AddBounce stores a parsed delivery status notification.
func (s *Store) AddBounce(b model.Bounce, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeRecordLocked("bounces", b.ID, b, raw, ".eml")
}

// Bounces returns the most recent bounces first.
func (s *Store) Bounces(limit int) []model.Bounce {
	var out []model.Bounce
	for _, data := range s.readRecords("bounces", limit) {
		var b model.Bounce
		if json.Unmarshal(data, &b) == nil {
			out = append(out, b)
		}
	}
	return out
}

// AddDMARC stores a DMARC aggregate report and its raw payload.
func (s *Store) AddDMARC(r model.DMARCReport, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeRecordLocked("dmarc", r.ID, r, raw, ".xml")
}

// DMARCReports returns the most recent reports first.
func (s *Store) DMARCReports(limit int) []model.DMARCReport {
	var out []model.DMARCReport
	for _, data := range s.readRecords("dmarc", limit) {
		var r model.DMARCReport
		if json.Unmarshal(data, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// AddInbound stores the uniform record kept for every intake message.
func (s *Store) AddInbound(m model.InboundMessage, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeRecordLocked("inbound", m.ID, m, raw, ".eml")
}

// Inbound returns the most recent intake messages first.
func (s *Store) Inbound(limit int) []model.InboundMessage {
	var out []model.InboundMessage
	for _, data := range s.readRecords("inbound", limit) {
		var m model.InboundMessage
		if json.Unmarshal(data, &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// --- audit ------------------------------------------------------------------

// Audit appends one line to audit.jsonl. Failures are ignored on purpose: an
// audit write must never break an administrative action.
func (s *Store) Audit(action, actor string, fields map[string]any) {
	entry := map[string]any{
		"at":     time.Now().UTC(),
		"action": action,
		"actor":  actor,
	}
	for k, v := range fields {
		entry[k] = v
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"),
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

// --- helpers ----------------------------------------------------------------

// Stats counts the records, for the metrics endpoint.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	st := Stats{
		Users:        len(s.st.Users),
		Domains:      len(s.st.Domains),
		Suppressions: len(s.st.Suppressions),
	}
	s.mu.Unlock()

	st.Bounces = countFiles(filepath.Join(s.dir, "bounces"))
	st.DMARCReports = countFiles(filepath.Join(s.dir, "dmarc"))
	st.Inbound = countFiles(filepath.Join(s.dir, "inbound"))
	return st
}

func countFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

func normalizeEmail(e string) string {
	return strings.ToLower(strings.TrimSpace(e))
}

func cloneUser(u *model.User) model.User {
	c := *u
	c.Domains = append([]string(nil), u.Domains...)
	return c
}

func cloneDomain(d *model.Domain) model.Domain {
	c := *d
	c.Keys = append([]model.DKIMKey(nil), d.Keys...)
	return c
}
