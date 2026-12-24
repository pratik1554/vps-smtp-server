// Package store persists accounts, domains, quotas, suppressions, delivery
// history and inbound mail in a single SQLite database (WAL mode) inside the
// state directory.
//
// Everything the admin API changes is written in a transaction, so a crash
// cannot leave half-updated state, and the growing event history (delivery
// records, events, bounces, DMARC reports, raw intake messages, audit lines)
// is indexed and pruned with SQL instead of by walking directories.
//
// A state directory written by an older version (state.json plus one file per
// record) is imported once on Open and the old files are left in place under a
// .migrated name.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

const (
	stateVersion    = 1
	maxSuppressions = 100000
	maxRawBytes     = 1 << 20
	dayLayout       = "2006-01-02"
	dbFile          = "state.db"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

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
	Messages     int
	Events       int
	Webhooks     int
	Deliveries   int
}

// MessageFilter narrows a delivery record listing.
type MessageFilter struct {
	Domain  string
	Account string
	Status  string
	Limit   int
}

// DomainStat is one row of the per-domain delivery statistics.
type DomainStat struct {
	Domain    string `json:"domain"`
	Submitted int64  `json:"submitted"`
	Delivered int64  `json:"delivered"`
	Deferred  int64  `json:"deferred"`
	Bounced   int64  `json:"bounced"`
}

// Store is safe for concurrent use.
type Store struct {
	mu  sync.Mutex
	dir string
	db  *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY,
  hash TEXT NOT NULL,
  domains TEXT NOT NULL DEFAULT '[]',
  daily_limit INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
  name TEXT PRIMARY KEY,
  keys TEXT NOT NULL DEFAULT '[]',
  quota TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS suppressions (
  domain TEXT NOT NULL,
  email TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'bounce',
  message_id TEXT NOT NULL DEFAULT '',
  at INTEGER NOT NULL,
  PRIMARY KEY (domain, email)
);
CREATE INDEX IF NOT EXISTS suppressions_at ON suppressions (at DESC);

CREATE TABLE IF NOT EXISTS counters (
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  day TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (kind, name, day)
);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  account TEXT NOT NULL DEFAULT '',
  sender TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '',
  recipient TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'submitted',
  queue_id TEXT NOT NULL DEFAULT '',
  session TEXT NOT NULL DEFAULT '',
  token TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS messages_lookup ON messages (domain, recipient, created_at DESC);
CREATE INDEX IF NOT EXISTS messages_session ON messages (session, created_at DESC);
CREATE INDEX IF NOT EXISTS messages_queue ON messages (queue_id);
CREATE INDEX IF NOT EXISTS messages_created ON messages (created_at DESC);
CREATE INDEX IF NOT EXISTS messages_token ON messages (token);

CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  type TEXT NOT NULL,
  recipient TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  queue_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_message ON events (message_id, at);

CREATE TABLE IF NOT EXISTS bounces (id TEXT PRIMARY KEY, received_at INTEGER NOT NULL, data TEXT NOT NULL, raw BLOB);
CREATE TABLE IF NOT EXISTS dmarc (id TEXT PRIMARY KEY, received_at INTEGER NOT NULL, data TEXT NOT NULL, raw BLOB);
CREATE TABLE IF NOT EXISTS inbound (id TEXT PRIMARY KEY, received_at INTEGER NOT NULL, data TEXT NOT NULL, raw BLOB);
CREATE INDEX IF NOT EXISTS bounces_at ON bounces (received_at DESC);
CREATE INDEX IF NOT EXISTS dmarc_at ON dmarc (received_at DESC);
CREATE INDEX IF NOT EXISTS inbound_at ON inbound (received_at DESC);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  fields TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_at ON audit (at DESC);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0
);
`

// Open opens (or creates) the database in dir and imports a legacy JSON state
// directory once.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, dbFile)
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	// One connection keeps writes serialized (and avoids SQLITE_BUSY); the
	// mutex below makes the read-modify-write sequences explicit.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA foreign_keys=ON",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %w", pragma, err)
		}
	}
	if _, err := db.Exec(schema + webhookSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
		db.Close()
		return nil, err
	}

	s := &Store{dir: dir, db: db}
	if err := s.importLegacy(); err != nil {
		db.Close()
		return nil, fmt.Errorf("import legacy state: %w", err)
	}
	return s, nil
}

// Close releases the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Flush is kept for callers that used to persist buffered counters. Writes are
// transactional now, so there is nothing to flush.
func (s *Store) Flush() error { return nil }

func ts(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().UnixNano()
}

func fromTS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// --- meta -------------------------------------------------------------------

// Meta returns a stored string value.
func (s *Store) Meta(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if err != nil {
		return "", false
	}
	return v, true
}

// SetMeta stores a string value.
func (s *Store) SetMeta(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// --- users ------------------------------------------------------------------

// User returns a copy of one account.
func (s *Store) User(name string) (model.User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.userLocked(strings.ToLower(strings.TrimSpace(name)))
	return u, ok
}

func (s *Store) userLocked(name string) (model.User, bool) {
	var (
		u        model.User
		domains  string
		enabled  int
		created  int64
		updated  int64
		username string
	)
	err := s.db.QueryRow(`SELECT username, hash, domains, daily_limit, enabled, created_at, updated_at
		FROM users WHERE username = ?`, name).
		Scan(&username, &u.Hash, &domains, &u.DailyLimit, &enabled, &created, &updated)
	if err != nil {
		return model.User{}, false
	}
	u.Username = username
	u.Enabled = enabled != 0
	u.CreatedAt = fromTS(created)
	u.UpdatedAt = fromTS(updated)
	_ = json.Unmarshal([]byte(domains), &u.Domains)
	return u, true
}

// Users returns all accounts, sorted by username.
func (s *Store) Users() []model.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT username FROM users ORDER BY username`)
	if err != nil {
		return nil
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			names = append(names, name)
		}
	}
	rows.Close()

	out := make([]model.User, 0, len(names))
	for _, name := range names {
		if u, ok := s.userLocked(name); ok {
			out = append(out, u)
		}
	}
	return out
}

// UpsertUser creates or replaces an account, keeping the original creation
// time.
func (s *Store) UpsertUser(u model.User) error {
	key := strings.ToLower(strings.TrimSpace(u.Username))
	if key == "" {
		return errors.New("username is required")
	}
	u.Username = key

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.userLocked(key); ok {
		u.CreatedAt = existing.CreatedAt
	}
	u.UpdatedAt = time.Now().UTC()
	domains, err := json.Marshal(u.Domains)
	if err != nil {
		return err
	}
	enabled := 0
	if u.Enabled {
		enabled = 1
	}
	_, err = s.db.Exec(`INSERT INTO users (username, hash, domains, daily_limit, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(username) DO UPDATE SET
			hash = excluded.hash, domains = excluded.domains, daily_limit = excluded.daily_limit,
			enabled = excluded.enabled, updated_at = excluded.updated_at`,
		key, u.Hash, string(domains), u.DailyLimit, enabled, ts(u.CreatedAt), ts(u.UpdatedAt))
	return err
}

// DeleteUser removes an account.
func (s *Store) DeleteUser(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM users WHERE username = ?`, strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- domains ----------------------------------------------------------------

func (s *Store) domainLocked(name string) (model.Domain, bool) {
	var (
		d       model.Domain
		keys    string
		quota   string
		created int64
		updated int64
	)
	err := s.db.QueryRow(`SELECT name, keys, quota, created_at, updated_at FROM domains WHERE name = ?`, name).
		Scan(&d.Name, &keys, &quota, &created, &updated)
	if err != nil {
		return model.Domain{}, false
	}
	d.CreatedAt = fromTS(created)
	d.UpdatedAt = fromTS(updated)
	_ = json.Unmarshal([]byte(keys), &d.Keys)
	_ = json.Unmarshal([]byte(quota), &d.Quota)
	return d, true
}

// Domain returns a copy of one registered domain.
func (s *Store) Domain(name string) (model.Domain, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.domainLocked(model.NormalizeDomain(name))
}

// Domains returns all registered domains, sorted by name.
func (s *Store) Domains() []model.Domain {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT name FROM domains ORDER BY name`)
	if err != nil {
		return nil
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			names = append(names, name)
		}
	}
	rows.Close()

	out := make([]model.Domain, 0, len(names))
	for _, name := range names {
		if d, ok := s.domainLocked(name); ok {
			out = append(out, d)
		}
	}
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
		if d, ok := s.domainLocked(name); ok {
			return d, true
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
	key := model.NormalizeDomain(d.Name)
	if key == "" {
		return errors.New("domain is required")
	}
	d.Name = key

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.domainLocked(key); ok {
		d.CreatedAt = existing.CreatedAt
	}
	d.UpdatedAt = time.Now().UTC()
	keys, err := json.Marshal(d.Keys)
	if err != nil {
		return err
	}
	quota, err := json.Marshal(d.Quota)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO domains (name, keys, quota, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			keys = excluded.keys, quota = excluded.quota, updated_at = excluded.updated_at`,
		key, string(keys), string(quota), ts(d.CreatedAt), ts(d.UpdatedAt))
	return err
}

// DeleteDomain removes a domain and its keys.
func (s *Store) DeleteDomain(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM domains WHERE name = ?`, model.NormalizeDomain(name))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- suppressions -----------------------------------------------------------
//
// A suppression is scoped to the registered sending domain that produced the
// bounce, so one tenant's bounce can never stop another tenant's mail.

// Suppressed reports whether an address is suppressed for a sending domain. A
// record with an empty domain applies to every domain; those only come from
// the pre-SQLite layout, where suppressions were server-wide.
func (s *Store) Suppressed(domain, email string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	err := s.db.QueryRow(`SELECT 1 FROM suppressions WHERE email = ? AND (domain = ? OR domain = '') LIMIT 1`,
		normalizeEmail(email), model.NormalizeDomain(domain)).Scan(&n)
	return err == nil
}

// AddSuppression records a suppression for one sending domain. The list is
// capped: when it is full, the oldest entries are dropped.
func (s *Store) AddSuppression(sup model.Suppression) error {
	email := normalizeEmail(sup.Email)
	if email == "" {
		return errors.New("email is required")
	}
	domain := model.NormalizeDomain(sup.Domain)
	if sup.At.IsZero() {
		sup.At = time.Now().UTC()
	}
	if sup.Source == "" {
		sup.Source = "bounce"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.Exec(`INSERT INTO suppressions (domain, email, reason, status, source, message_id, at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(domain, email) DO UPDATE SET
			reason = excluded.reason, status = excluded.status, source = excluded.source,
			message_id = excluded.message_id, at = excluded.at`,
		domain, email, sup.Reason, sup.Status, sup.Source, sup.MessageID, ts(sup.At)); err != nil {
		return err
	}

	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM suppressions`).Scan(&total); err != nil {
		return err
	}
	if total > maxSuppressions {
		if _, err := s.db.Exec(`DELETE FROM suppressions WHERE rowid IN (
			SELECT rowid FROM suppressions ORDER BY at ASC LIMIT ?)`,
			total-maxSuppressions); err != nil {
			return err
		}
	}
	return nil
}

// Suppressions returns the most recent entries first. An empty domain returns
// every entry.
func (s *Store) Suppressions(domain string, limit int) []model.Suppression {
	s.mu.Lock()
	defer s.mu.Unlock()

	query := `SELECT domain, email, reason, status, source, message_id, at FROM suppressions`
	args := []any{}
	if d := model.NormalizeDomain(domain); d != "" {
		query += ` WHERE domain = ?`
		args = append(args, d)
	}
	query += ` ORDER BY at DESC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []model.Suppression
	for rows.Next() {
		var (
			sup model.Suppression
			at  int64
		)
		if err := rows.Scan(&sup.Domain, &sup.Email, &sup.Reason, &sup.Status, &sup.Source, &sup.MessageID, &at); err != nil {
			continue
		}
		sup.At = fromTS(at)
		out = append(out, sup)
	}
	return out
}

// DeleteSuppression removes an address from the suppression list. An empty
// domain removes the address for every domain.
func (s *Store) DeleteSuppression(domain, email string) error {
	email = normalizeEmail(email)

	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		res sql.Result
		err error
	)
	if d := model.NormalizeDomain(domain); d != "" {
		res, err = s.db.Exec(`DELETE FROM suppressions WHERE domain = ? AND email = ?`, d, email)
	} else {
		res, err = s.db.Exec(`DELETE FROM suppressions WHERE email = ?`, email)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- counters ---------------------------------------------------------------

func counterKey(kind, name string, day time.Time) string {
	return kind + ":" + strings.ToLower(name) + ":" + day.UTC().Format(dayLayout)
}

// Usage returns how many recipients have been accepted today for one counter.
func (s *Store) Usage(kind, name string, day time.Time) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	err := s.db.QueryRow(`SELECT count FROM counters WHERE kind = ? AND name = ? AND day = ?`,
		kind, strings.ToLower(name), day.UTC().Format(dayLayout)).Scan(&n)
	if err != nil {
		return 0
	}
	return n
}

// ReserveQuotas checks every limit and, only if all of them allow it, counts
// one recipient against each. Checking and incrementing in one transaction is
// what keeps two concurrent sessions from both slipping past a limit.
func (s *Store) ReserveQuotas(day time.Time, keys []QuotaKey) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return false, ""
	}
	defer tx.Rollback()

	dayStr := day.UTC().Format(dayLayout)
	counts := make([]int64, len(keys))
	for i, k := range keys {
		name := strings.ToLower(k.Name)
		var n int64
		err := tx.QueryRow(`SELECT count FROM counters WHERE kind = ? AND name = ? AND day = ?`,
			k.Kind, name, dayStr).Scan(&n)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, ""
		}
		counts[i] = n
		if k.Limit > 0 && n >= k.Limit {
			return false, k.Name
		}
	}
	for i, k := range keys {
		if _, err := tx.Exec(`INSERT INTO counters (kind, name, day, count) VALUES (?, ?, ?, ?)
			ON CONFLICT(kind, name, day) DO UPDATE SET count = excluded.count`,
			k.Kind, strings.ToLower(k.Name), dayStr, counts[i]+1); err != nil {
			return false, ""
		}
	}
	if err := tx.Commit(); err != nil {
		return false, ""
	}
	return true, ""
}

// PruneCounters drops counters older than keepDays.
func (s *Store) PruneCounters(now time.Time, keepDays int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := now.UTC().AddDate(0, 0, -keepDays).Format(dayLayout)
	_, _ = s.db.Exec(`DELETE FROM counters WHERE day < ?`, cutoff)
}

// --- delivery records -------------------------------------------------------

// RecordMessage stores one accepted recipient of a submission.
func (s *Store) RecordMessage(m model.Message) error {
	if m.ID == "" {
		return errors.New("message id is required")
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	if m.Status == "" {
		m.Status = model.StatusSubmitted
	}
	m.UpdatedAt = time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO messages
		(id, created_at, updated_at, account, sender, domain, recipient, status, queue_id, session, token)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			updated_at = excluded.updated_at, status = excluded.status, queue_id = excluded.queue_id`,
		m.ID, ts(m.CreatedAt), ts(m.UpdatedAt), m.Account, m.Sender, model.NormalizeDomain(m.Domain),
		normalizeEmail(m.Recipient), m.Status, m.QueueID, m.Session, m.Token)
	return err
}

func scanMessage(row interface{ Scan(...any) error }) (model.Message, bool) {
	var (
		m       model.Message
		created int64
		updated int64
	)
	err := row.Scan(&m.ID, &created, &updated, &m.Account, &m.Sender, &m.Domain, &m.Recipient,
		&m.Status, &m.QueueID, &m.Session, &m.Token)
	if err != nil {
		return model.Message{}, false
	}
	m.CreatedAt = fromTS(created)
	m.UpdatedAt = fromTS(updated)
	return m, true
}

const messageColumns = `id, created_at, updated_at, account, sender, domain, recipient, status, queue_id, session, token`

// Message returns one delivery record.
func (s *Store) Message(id string) (model.Message, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return scanMessage(s.db.QueryRow(`SELECT `+messageColumns+` FROM messages WHERE id = ?`, id))
}

// Messages returns delivery records, newest first.
func (s *Store) Messages(f MessageFilter) []model.Message {
	s.mu.Lock()
	defer s.mu.Unlock()

	query := `SELECT ` + messageColumns + ` FROM messages`
	var (
		where []string
		args  []any
	)
	if d := model.NormalizeDomain(f.Domain); d != "" {
		where = append(where, `domain = ?`)
		args = append(args, d)
	}
	if f.Account != "" {
		where = append(where, `account = ?`)
		args = append(args, strings.ToLower(f.Account))
	}
	if f.Status != "" {
		where = append(where, `status = ?`)
		args = append(args, f.Status)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, ` AND `)
	}
	query += ` ORDER BY created_at DESC`
	if f.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, f.Limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []model.Message
	for rows.Next() {
		if m, ok := scanMessage(rows); ok {
			out = append(out, m)
		}
	}
	return out
}

// MatchMessage returns the most recent delivery record for a recipient of one
// sending domain that was accepted at or after since and has not bounced yet.
// It is what turns an unauthenticated bounce notification into a verified one.
func (s *Store) MatchMessage(domain, recipient string, since time.Time) (model.Message, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return scanMessage(s.db.QueryRow(`SELECT `+messageColumns+` FROM messages
		WHERE domain = ? AND recipient = ? AND created_at >= ? AND status != ?
		ORDER BY created_at DESC LIMIT 1`,
		model.NormalizeDomain(domain), normalizeEmail(recipient), ts(since), model.StatusBounced))
}

// MatchMessageByToken returns the delivery record a bounce token refers to.
func (s *Store) MatchMessageByToken(token string) (model.Message, bool) {
	if token == "" {
		return model.Message{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return scanMessage(s.db.QueryRow(`SELECT `+messageColumns+` FROM messages WHERE token = ?`, token))
}

// AttachQueueID links every record of one SMTP session to the queue id Postfix
// assigned, and records the queued event. The linked records are returned so
// the policy service can emit webhook events for them.
func (s *Store) AttachQueueID(session, queueID string) ([]model.Message, error) {
	if session == "" || queueID == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec(`UPDATE messages SET queue_id = ?, updated_at = ?
		WHERE session = ? AND queue_id = ''`, queueID, ts(time.Now().UTC()), session)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, nil
	}

	rows, err := s.db.Query(`SELECT `+messageColumns+` FROM messages
		WHERE session = ? AND queue_id = ? ORDER BY created_at ASC, id ASC`, session, queueID)
	if err != nil {
		return nil, nil
	}
	var linked []model.Message
	for rows.Next() {
		if m, ok := scanMessage(rows); ok {
			linked = append(linked, m)
		}
	}
	rows.Close()

	now := time.Now().UTC()
	for _, m := range linked {
		_, _ = s.db.Exec(`INSERT INTO events (id, message_id, at, type, recipient, detail, queue_id)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			NewID(), m.ID, ts(now), model.EventQueued, m.Recipient, "accepted into the Postfix queue", queueID)
	}
	return linked, nil
}

// UpdateMessageStatus sets the status of a delivery record.
func (s *Store) UpdateMessageStatus(id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE messages SET status = ?, updated_at = ? WHERE id = ?`,
		status, ts(time.Now().UTC()), id)
	return err
}

// AddEvent appends one lifecycle event to a delivery record.
func (s *Store) AddEvent(e model.Event) error {
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO events (id, message_id, at, type, recipient, detail, queue_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.MessageID, ts(e.At), e.Type, e.Recipient, e.Detail, e.QueueID)
	return err
}

// Events returns the events of one delivery record, oldest first.
func (s *Store) Events(messageID string, limit int) []model.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	query := `SELECT id, message_id, at, type, recipient, detail, queue_id FROM events
		WHERE message_id = ? ORDER BY at ASC`
	args := []any{messageID}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var (
			e  model.Event
			at int64
		)
		if err := rows.Scan(&e.ID, &e.MessageID, &at, &e.Type, &e.Recipient, &e.Detail, &e.QueueID); err != nil {
			continue
		}
		e.At = fromTS(at)
		out = append(out, e)
	}
	return out
}

// MatchMessageByQueue returns the delivery record for a queue id and recipient.
func (s *Store) MatchMessageByQueue(queueID, recipient string) (model.Message, bool) {
	if queueID == "" {
		return model.Message{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return scanMessage(s.db.QueryRow(`SELECT `+messageColumns+` FROM messages
		WHERE queue_id = ? AND recipient = ? ORDER BY created_at DESC LIMIT 1`,
		queueID, normalizeEmail(recipient)))
}

// DeliveryStats counts delivery records by status since a point in time.
func (s *Store) DeliveryStats(since time.Time) map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT status, COUNT(*) FROM messages WHERE created_at >= ? GROUP BY status`, ts(since))
	if err != nil {
		return map[string]int64{}
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var (
			status string
			n      int64
		)
		if err := rows.Scan(&status, &n); err == nil {
			out[status] = n
		}
	}
	return out
}

// DomainStats returns per-domain delivery counts since a point in time.
func (s *Store) DomainStats(since time.Time) []DomainStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT domain,
			SUM(CASE WHEN status = 'submitted' THEN 1 ELSE 0 END),
			SUM(CASE WHEN status = 'delivered' THEN 1 ELSE 0 END),
			SUM(CASE WHEN status = 'deferred' THEN 1 ELSE 0 END),
			SUM(CASE WHEN status = 'bounced' THEN 1 ELSE 0 END)
		FROM messages WHERE created_at >= ? GROUP BY domain ORDER BY domain`, ts(since))
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []DomainStat
	for rows.Next() {
		var (
			st                     DomainStat
			sub, del, def, bounced sql.NullInt64
		)
		if err := rows.Scan(&st.Domain, &sub, &del, &def, &bounced); err != nil {
			continue
		}
		st.Submitted, st.Delivered, st.Deferred, st.Bounced = sub.Int64, del.Int64, def.Int64, bounced.Int64
		out = append(out, st)
	}
	return out
}

// --- API keys ---------------------------------------------------------------

// AddAPIKey stores the hash of a new API key.
func (s *Store) AddAPIKey(k model.APIKey, tokenHash string) error {
	if k.ID == "" || tokenHash == "" {
		return errors.New("api key id and hash are required")
	}
	if k.CreatedAt.IsZero() {
		k.CreatedAt = time.Now().UTC()
	}
	scopes, err := json.Marshal(k.Scopes)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`INSERT INTO api_keys (id, name, token_hash, scopes, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?, 0)`, k.ID, k.Name, tokenHash, string(scopes), ts(k.CreatedAt))
	return err
}

// APIKeys returns the stored keys, newest first. Token hashes are never
// returned.
func (s *Store) APIKeys() []model.APIKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, name, scopes, created_at, last_used_at FROM api_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []model.APIKey
	for rows.Next() {
		var (
			k             model.APIKey
			scopes        string
			created, used int64
		)
		if err := rows.Scan(&k.ID, &k.Name, &scopes, &created, &used); err != nil {
			continue
		}
		k.CreatedAt = fromTS(created)
		k.LastUsedAt = fromTS(used)
		_ = json.Unmarshal([]byte(scopes), &k.Scopes)
		out = append(out, k)
	}
	return out
}

// APIKeyByHash returns the key with the given token hash.
func (s *Store) APIKeyByHash(hash string) (model.APIKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var (
		k             model.APIKey
		scopes        string
		created, used int64
	)
	err := s.db.QueryRow(`SELECT id, name, scopes, created_at, last_used_at FROM api_keys WHERE token_hash = ?`, hash).
		Scan(&k.ID, &k.Name, &scopes, &created, &used)
	if err != nil {
		return model.APIKey{}, false
	}
	k.CreatedAt = fromTS(created)
	k.LastUsedAt = fromTS(used)
	_ = json.Unmarshal([]byte(scopes), &k.Scopes)
	return k, true
}

// TouchAPIKey records that a key was used.
func (s *Store) TouchAPIKey(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`UPDATE api_keys SET last_used_at = ? WHERE id = ?`, ts(time.Now().UTC()), id)
}

// DeleteAPIKey removes a key.
func (s *Store) DeleteAPIKey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM api_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// HashToken returns the storage form of an API token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// --- inbound mail -----------------------------------------------------------

// NewID returns an identifier that sorts chronologically, so listing records by
// id is the same as listing them by arrival time.
func NewID() string {
	var b [4]byte
	suffix := "00000000"
	if _, err := rand.Read(b[:]); err == nil {
		suffix = hex.EncodeToString(b[:])
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + suffix
}

func (s *Store) writeRecord(table, id string, at time.Time, v any, raw []byte) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var blob any
	if len(raw) > 0 && len(raw) <= maxRawBytes {
		blob = raw
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`INSERT INTO `+table+` (id, received_at, data, raw) VALUES (?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET received_at = excluded.received_at, data = excluded.data, raw = excluded.raw`,
		id, ts(at), string(data), blob)
	return err
}

func (s *Store) readRecords(table string, limit int) [][]byte {
	query := `SELECT data FROM ` + table + ` ORDER BY received_at DESC, id DESC`
	args := []any{}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out [][]byte
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			continue
		}
		out = append(out, []byte(data))
	}
	return out
}

// AddBounce stores a parsed delivery status notification.
func (s *Store) AddBounce(b model.Bounce, raw []byte) error {
	return s.writeRecord("bounces", b.ID, b.ReceivedAt, b, raw)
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
	return s.writeRecord("dmarc", r.ID, r.ReceivedAt, r, raw)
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

// AddInbound stores the uniform record kept for every intake message, together
// with the raw message. This is the single copy of an intake message.
func (s *Store) AddInbound(m model.InboundMessage, raw []byte) error {
	return s.writeRecord("inbound", m.ID, m.ReceivedAt, m, raw)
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

// RawInbound returns the stored raw message of an intake record.
func (s *Store) RawInbound(id string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw []byte
	if err := s.db.QueryRow(`SELECT raw FROM inbound WHERE id = ?`, id).Scan(&raw); err != nil {
		return nil, false
	}
	return raw, true
}

// --- audit ------------------------------------------------------------------

// Audit appends one line to the audit log. Failures are ignored on purpose: an
// audit write must never break an administrative action.
func (s *Store) Audit(action, actor string, fields map[string]any) {
	_ = s.AuditFields(time.Now().UTC(), action, actor, fields)
}

// AuditFields appends one audit line with an explicit timestamp.
func (s *Store) AuditFields(at time.Time, action, actor string, fields map[string]any) error {
	if fields == nil {
		fields = map[string]any{}
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`INSERT INTO audit (at, action, actor, fields) VALUES (?, ?, ?, ?)`,
		ts(at), action, actor, string(data))
	return err
}

// --- retention --------------------------------------------------------------

// PruneRecords deletes delivery history, intake records and audit lines older
// than keepDays. A non-positive keepDays disables pruning. It returns how many
// rows were removed.
func (s *Store) PruneRecords(now time.Time, keepDays int) (int, error) {
	if keepDays <= 0 {
		return 0, nil
	}
	cutoff := ts(now.UTC().AddDate(0, 0, -keepDays))

	s.mu.Lock()
	defer s.mu.Unlock()

	removed := 0
	for _, stmt := range []string{
		`DELETE FROM webhook_attempts WHERE delivery_id IN
			(SELECT id FROM webhook_deliveries WHERE created_at < ?)`,
		`DELETE FROM webhook_deliveries WHERE created_at < ?`,
		`DELETE FROM events WHERE at < ?`,
		`DELETE FROM messages WHERE created_at < ?`,
		`DELETE FROM bounces WHERE received_at < ?`,
		`DELETE FROM dmarc WHERE received_at < ?`,
		`DELETE FROM inbound WHERE received_at < ?`,
		`DELETE FROM audit WHERE at < ?`,
	} {
		res, err := s.db.Exec(stmt, cutoff)
		if err != nil {
			return removed, err
		}
		n, _ := res.RowsAffected()
		removed += int(n)
	}
	return removed, nil
}

// --- helpers ----------------------------------------------------------------

// Stats counts the records, for the metrics endpoint.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()

	count := func(query string) int {
		var n int
		_ = s.db.QueryRow(query).Scan(&n)
		return n
	}
	return Stats{
		Users:        count(`SELECT COUNT(*) FROM users`),
		Domains:      count(`SELECT COUNT(*) FROM domains`),
		Suppressions: count(`SELECT COUNT(*) FROM suppressions`),
		Bounces:      count(`SELECT COUNT(*) FROM bounces`),
		DMARCReports: count(`SELECT COUNT(*) FROM dmarc`),
		Inbound:      count(`SELECT COUNT(*) FROM inbound`),
		Messages:     count(`SELECT COUNT(*) FROM messages`),
		Events:       count(`SELECT COUNT(*) FROM events`),
		Webhooks:     count(`SELECT COUNT(*) FROM webhook_endpoints`),
		Deliveries:   count(`SELECT COUNT(*) FROM webhook_deliveries`),
	}
}

func normalizeEmail(e string) string {
	return strings.ToLower(strings.TrimSpace(e))
}

// sortedKeys is used by the legacy import to keep deterministic output.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
