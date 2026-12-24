package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

// webhookSchema is appended to the core schema in Open.
const webhookSchema = `
CREATE TABLE IF NOT EXISTS webhook_endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  events TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  secret TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id TEXT PRIMARY KEY,
  webhook_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload BLOB NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  last_status INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  delivered_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS webhook_deliveries_due ON webhook_deliveries (status, next_attempt_at, locked_until);
CREATE INDEX IF NOT EXISTS webhook_deliveries_webhook ON webhook_deliveries (webhook_id, created_at DESC);
CREATE INDEX IF NOT EXISTS webhook_deliveries_created ON webhook_deliveries (created_at DESC);

CREATE TABLE IF NOT EXISTS webhook_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  delivery_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  duration_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS webhook_attempts_delivery ON webhook_attempts (delivery_id, at, id);
`

// NewPrefixedID returns an opaque identifier with a type prefix and 64 bits of
// random suffix, suitable for webhook endpoints, events and deliveries.
func NewPrefixedID(prefix string) string {
	var b [8]byte
	suffix := "0000000000000000"
	if _, err := rand.Read(b[:]); err == nil {
		suffix = hex.EncodeToString(b[:])
	}
	return prefix + "_" + time.Now().UTC().Format("20060102T150405Z") + "-" + suffix
}

// WebhookDeliveryResult is the outcome of one send attempt, written back to
// the delivery row and the attempt history.
type WebhookDeliveryResult struct {
	ID            string
	Attempts      int
	Success       bool
	StatusCode    int
	Error         string
	Duration      time.Duration
	NextAttemptAt time.Time
	At            time.Time
}

// WebhookEndpoints returns all endpoints, newest first.
func (s *Store) WebhookEndpoints() []model.WebhookEndpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, name, url, events, description, enabled, secret, created_at, updated_at
		FROM webhook_endpoints ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []model.WebhookEndpoint
	for rows.Next() {
		ep, ok := scanWebhookEndpoint(rows)
		if ok {
			out = append(out, ep)
		}
	}
	return out
}

func scanWebhookEndpoint(row interface{ Scan(...any) error }) (model.WebhookEndpoint, bool) {
	var (
		ep               model.WebhookEndpoint
		events           string
		enabled          int
		created, updated int64
	)
	err := row.Scan(&ep.ID, &ep.Name, &ep.URL, &events, &ep.Description, &enabled,
		&ep.Secret, &created, &updated)
	if err != nil {
		return model.WebhookEndpoint{}, false
	}
	ep.Enabled = enabled != 0
	ep.CreatedAt = fromTS(created)
	ep.UpdatedAt = fromTS(updated)
	_ = json.Unmarshal([]byte(events), &ep.Events)
	return ep, true
}

// WebhookEndpoint returns one endpoint including its signing secret.
func (s *Store) WebhookEndpoint(id string) (model.WebhookEndpoint, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.webhookEndpointLocked(id)
}

func (s *Store) webhookEndpointLocked(id string) (model.WebhookEndpoint, bool) {
	return scanWebhookEndpoint(s.db.QueryRow(`SELECT id, name, url, events, description, enabled, secret, created_at, updated_at
		FROM webhook_endpoints WHERE id = ?`, id))
}

// AddWebhookEndpoint stores a new endpoint.
func (s *Store) AddWebhookEndpoint(ep model.WebhookEndpoint) error {
	if ep.ID == "" || ep.Name == "" || ep.URL == "" || ep.Secret == "" {
		return errors.New("webhook id, name, url and secret are required")
	}
	if ep.CreatedAt.IsZero() {
		ep.CreatedAt = time.Now().UTC()
	}
	if ep.UpdatedAt.IsZero() {
		ep.UpdatedAt = ep.CreatedAt
	}
	events, err := json.Marshal(ep.Events)
	if err != nil {
		return err
	}
	enabled := 0
	if ep.Enabled {
		enabled = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`INSERT INTO webhook_endpoints
		(id, name, url, events, description, enabled, secret, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ep.ID, ep.Name, ep.URL, string(events), ep.Description, enabled, ep.Secret,
		ts(ep.CreatedAt), ts(ep.UpdatedAt))
	return err
}

// UpdateWebhookEndpoint changes the editable properties of an endpoint. The
// signing secret is rotated separately so an update cannot accidentally
// overwrite it.
func (s *Store) UpdateWebhookEndpoint(ep model.WebhookEndpoint) error {
	events, err := json.Marshal(ep.Events)
	if err != nil {
		return err
	}
	enabled := 0
	if ep.Enabled {
		enabled = 1
	}
	if ep.UpdatedAt.IsZero() {
		ep.UpdatedAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE webhook_endpoints
		SET name = ?, url = ?, events = ?, description = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		ep.Name, ep.URL, string(events), ep.Description, enabled, ts(ep.UpdatedAt), ep.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetWebhookSecret replaces an endpoint's signing secret.
func (s *Store) SetWebhookSecret(id, secret string, at time.Time) error {
	if secret == "" {
		return errors.New("webhook secret is required")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE webhook_endpoints SET secret = ?, updated_at = ? WHERE id = ?`,
		secret, ts(at), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteWebhookEndpoint removes an endpoint and its delivery history.
func (s *Store) DeleteWebhookEndpoint(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRow(`SELECT 1 FROM webhook_endpoints WHERE id = ?`, id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if _, err := tx.Exec(`DELETE FROM webhook_attempts WHERE delivery_id IN
		(SELECT id FROM webhook_deliveries WHERE webhook_id = ?)`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM webhook_deliveries WHERE webhook_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM webhook_endpoints WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// FanoutWebhookEvent queues one delivery per enabled endpoint whose
// subscription matches the event's type. The envelope is serialized once and
// stored with every delivery, so retries send the exact same bytes.
func (s *Store) FanoutWebhookEvent(evt model.WebhookEvent) (int, error) {
	if evt.ID == "" || evt.Type == "" {
		return 0, errors.New("webhook event id and type are required")
	}
	if evt.CreatedAt.IsZero() {
		evt.CreatedAt = time.Now().UTC()
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id, name, url, events, description, enabled, secret, created_at, updated_at
		FROM webhook_endpoints WHERE enabled = 1`)
	if err != nil {
		return 0, err
	}
	var targets []model.WebhookEndpoint
	for rows.Next() {
		if ep, ok := scanWebhookEndpoint(rows); ok {
			targets = append(targets, ep)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	// Use the event timestamp so the outbox is scheduled consistently with
	// the clock that produced the event (and deterministically in tests).
	now := evt.CreatedAt.UTC()
	queued := 0
	for _, ep := range targets {
		if !model.WebhookMatches(ep.Events, evt.Type) {
			continue
		}
		id := NewPrefixedID("dlv")
		if _, err := tx.Exec(`INSERT INTO webhook_deliveries
			(id, webhook_id, event_id, event_type, payload, status, attempts,
			 next_attempt_at, locked_until, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)`,
			id, ep.ID, evt.ID, evt.Type, payload, model.WebhookStatusPending,
			ts(now), ts(now), ts(now)); err != nil {
			return 0, err
		}
		queued++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return queued, nil
}

// EnqueueWebhookDelivery queues a payload for one endpoint, used by the test
// delivery endpoint.
func (s *Store) EnqueueWebhookDelivery(webhookID, eventID, eventType string, payload []byte) (model.WebhookDelivery, error) {
	if webhookID == "" || eventID == "" || eventType == "" || len(payload) == 0 {
		return model.WebhookDelivery{}, errors.New("webhook, event and payload are required")
	}
	now := time.Now().UTC()
	d := model.WebhookDelivery{
		ID:            NewPrefixedID("dlv"),
		WebhookID:     webhookID,
		EventID:       eventID,
		EventType:     eventType,
		Status:        model.WebhookStatusPending,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
		Payload:       append(json.RawMessage(nil), payload...),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.webhookEndpointLocked(webhookID)
	if !ok {
		return model.WebhookDelivery{}, ErrNotFound
	}
	if _, err := s.db.Exec(`INSERT INTO webhook_deliveries
		(id, webhook_id, event_id, event_type, payload, status, attempts,
		 next_attempt_at, locked_until, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)`,
		d.ID, d.WebhookID, d.EventID, d.EventType, payload, d.Status,
		ts(now), ts(now), ts(now)); err != nil {
		return model.WebhookDelivery{}, err
	}
	d.WebhookName = ep.Name
	d.WebhookURL = ep.URL
	return d, nil
}

const webhookDeliveryColumns = `d.id, d.webhook_id, e.name, e.url, d.event_id, d.event_type,
	d.status, d.attempts, d.next_attempt_at, d.last_status, d.last_error,
	d.created_at, d.updated_at, d.delivered_at`

func scanWebhookDelivery(row interface{ Scan(...any) error }, withPayload bool) (model.WebhookDelivery, bool) {
	var (
		d                          model.WebhookDelivery
		next, created, updated, at int64
		payload                    []byte
	)
	dest := []any{&d.ID, &d.WebhookID, &d.WebhookName, &d.WebhookURL, &d.EventID, &d.EventType,
		&d.Status, &d.Attempts, &next, &d.LastStatus, &d.LastError,
		&created, &updated, &at}
	if withPayload {
		dest = append(dest, &payload)
	}
	if err := row.Scan(dest...); err != nil {
		return model.WebhookDelivery{}, false
	}
	d.NextAttemptAt = fromTS(next)
	d.CreatedAt = fromTS(created)
	d.UpdatedAt = fromTS(updated)
	d.DeliveredAt = fromTS(at)
	if withPayload && len(payload) > 0 {
		d.Payload = append(json.RawMessage(nil), payload...)
	}
	return d, true
}

// WebhookDeliveries lists deliveries, newest first, without payloads.
func (s *Store) WebhookDeliveries(f model.WebhookDeliveryFilter) []model.WebhookDelivery {
	s.mu.Lock()
	defer s.mu.Unlock()

	query := `SELECT ` + webhookDeliveryColumns + ` FROM webhook_deliveries d
		JOIN webhook_endpoints e ON e.id = d.webhook_id`
	var (
		where []string
		args  []any
	)
	if f.WebhookID != "" {
		where = append(where, `d.webhook_id = ?`)
		args = append(args, f.WebhookID)
	}
	if f.Status != "" {
		where = append(where, `d.status = ?`)
		args = append(args, f.Status)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, ` AND `)
	}
	query += ` ORDER BY d.created_at DESC, d.id DESC`
	if f.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, f.Limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []model.WebhookDelivery
	for rows.Next() {
		if d, ok := scanWebhookDelivery(rows, false); ok {
			out = append(out, d)
		}
	}
	return out
}

// WebhookDelivery returns one delivery including its exact payload.
func (s *Store) WebhookDelivery(id string) (model.WebhookDelivery, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return scanWebhookDelivery(s.db.QueryRow(`SELECT `+webhookDeliveryColumns+`, d.payload
		FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id = d.webhook_id
		WHERE d.id = ?`, id), true)
}

// WebhookDeliveryAttempts returns the attempt history of a delivery, oldest
// first.
func (s *Store) WebhookDeliveryAttempts(deliveryID string) []model.WebhookAttempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT at, status_code, error, duration_ms
		FROM webhook_attempts WHERE delivery_id = ? ORDER BY at ASC, id ASC`, deliveryID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []model.WebhookAttempt
	for rows.Next() {
		var (
			a  model.WebhookAttempt
			at int64
		)
		if err := rows.Scan(&at, &a.StatusCode, &a.Error, &a.DurationMs); err != nil {
			continue
		}
		a.At = fromTS(at)
		out = append(out, a)
	}
	return out
}

// ClaimDueWebhookDeliveries leases up to limit due deliveries to one worker.
// A delivery whose lease expires without a result is retried, giving
// at-least-once semantics across crashes.
func (s *Store) ClaimDueWebhookDeliveries(now time.Time, lease time.Duration, limit int) []model.WebhookDelivery {
	if limit <= 0 {
		limit = 20
	}
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	now = now.UTC()
	nowN := ts(now)
	leaseN := ts(now.Add(lease))

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT `+webhookDeliveryColumns+`, d.payload
		FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id = d.webhook_id
		WHERE d.status = ? AND d.next_attempt_at <= ? AND d.locked_until <= ? AND e.enabled = 1
		ORDER BY d.created_at ASC, d.id ASC LIMIT ?`,
		model.WebhookStatusPending, nowN, nowN, limit)
	if err != nil {
		return nil
	}
	var due []model.WebhookDelivery
	for rows.Next() {
		if d, ok := scanWebhookDelivery(rows, true); ok {
			due = append(due, d)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil
	}
	rows.Close()
	if len(due) == 0 {
		return nil
	}
	for _, d := range due {
		if _, err := tx.Exec(`UPDATE webhook_deliveries SET locked_until = ? WHERE id = ? AND locked_until <= ?`,
			leaseN, d.ID, nowN); err != nil {
			return nil
		}
	}
	if err := tx.Commit(); err != nil {
		return nil
	}
	return due
}

// FinishWebhookDelivery records the outcome of one attempt.
func (s *Store) FinishWebhookDelivery(res WebhookDeliveryResult) error {
	if res.ID == "" {
		return errors.New("delivery id is required")
	}
	if res.At.IsZero() {
		res.At = time.Now().UTC()
	}
	status := model.WebhookStatusPending
	next := ts(res.NextAttemptAt)
	delivered := int64(0)
	if res.Success {
		status = model.WebhookStatusSucceeded
		next = 0
		delivered = ts(res.At)
		res.Error = ""
	} else if res.NextAttemptAt.IsZero() {
		status = model.WebhookStatusDead
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	update := `UPDATE webhook_deliveries
		SET status = ?, attempts = ?, next_attempt_at = ?, locked_until = 0,
			last_status = ?, last_error = ?, updated_at = ?, delivered_at = ?
		WHERE id = ?`
	var rows sql.Result
	if res.Success {
		rows, err = tx.Exec(update, status, res.Attempts, next, res.StatusCode, "",
			ts(res.At), delivered, res.ID)
	} else {
		rows, err = tx.Exec(update, status, res.Attempts, next, res.StatusCode, res.Error,
			ts(res.At), delivered, res.ID)
	}
	if err != nil {
		return err
	}
	if n, _ := rows.RowsAffected(); n == 0 {
		return nil
	}
	if _, err := tx.Exec(`INSERT INTO webhook_attempts (delivery_id, at, status_code, error, duration_ms)
		VALUES (?, ?, ?, ?, ?)`,
		res.ID, ts(res.At), res.StatusCode, res.Error, res.Duration.Milliseconds()); err != nil {
		return err
	}
	return tx.Commit()
}

// RetryWebhookDelivery resets a delivery so the worker sends it again.
func (s *Store) RetryWebhookDelivery(id string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE webhook_deliveries
		SET status = ?, attempts = 0, next_attempt_at = ?, locked_until = 0,
			last_status = 0, last_error = '', delivered_at = 0, updated_at = ?
		WHERE id = ?`, model.WebhookStatusPending, ts(now), ts(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// WebhookStats counts endpoints and deliveries by state.
func (s *Store) WebhookStats() model.WebhookStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := func(query string, args ...any) int {
		var n int
		_ = s.db.QueryRow(query, args...).Scan(&n)
		return n
	}
	return model.WebhookStats{
		Endpoints:           count(`SELECT COUNT(*) FROM webhook_endpoints`),
		EnabledEndpoints:    count(`SELECT COUNT(*) FROM webhook_endpoints WHERE enabled = 1`),
		PendingDeliveries:   count(`SELECT COUNT(*) FROM webhook_deliveries WHERE status = ?`, model.WebhookStatusPending),
		DeadDeliveries:      count(`SELECT COUNT(*) FROM webhook_deliveries WHERE status = ?`, model.WebhookStatusDead),
		SucceededDeliveries: count(`SELECT COUNT(*) FROM webhook_deliveries WHERE status = ?`, model.WebhookStatusSucceeded),
	}
}
