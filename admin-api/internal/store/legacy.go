package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

// legacyState is the on-disk shape used before the SQLite migration.
type legacyState struct {
	Version      int                          `json:"version"`
	Users        map[string]*model.User       `json:"users"`
	Domains      map[string]*model.Domain     `json:"domains"`
	Suppressions map[string]model.Suppression `json:"suppressions"`
	Counters     map[string]int64             `json:"counters"`
}

// importLegacy copies a pre-SQLite state directory into the database once. The
// old files are renamed with a .migrated suffix so that a failed import can be
// inspected, and so that a later start does not import them again.
func (s *Store) importLegacy() error {
	if _, done := s.Meta("legacy_imported"); done {
		return nil
	}
	statePath := filepath.Join(s.dir, "state.json")
	if _, err := os.Stat(statePath); errors.Is(err, os.ErrNotExist) {
		// Nothing to import; record the fact so that a state directory that
		// is created later is not mistaken for a legacy one.
		return s.SetMeta("legacy_imported", time.Now().UTC().Format(time.RFC3339))
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var legacy legacyState
	if err := json.Unmarshal(data, &legacy); err != nil {
		return fmt.Errorf("read state.json: %w", err)
	}

	for _, name := range sortedKeys(legacy.Users) {
		u := legacy.Users[name]
		if u == nil {
			continue
		}
		if err := s.UpsertUser(*u); err != nil {
			return err
		}
	}
	for _, name := range sortedKeys(legacy.Domains) {
		d := legacy.Domains[name]
		if d == nil {
			continue
		}
		if err := s.UpsertDomain(*d); err != nil {
			return err
		}
	}
	// Legacy suppressions were server-wide. They are imported with an empty
	// domain, which the policy service treats as "every domain", so an upgrade
	// cannot silently un-suppress an address.
	for _, email := range sortedKeys(legacy.Suppressions) {
		sup := legacy.Suppressions[email]
		sup.Email = email
		if err := s.AddSuppression(sup); err != nil {
			return err
		}
	}
	for _, key := range sortedKeys(legacy.Counters) {
		parts := strings.SplitN(key, ":", 3)
		if len(parts) != 3 {
			continue
		}
		kind, name, day := parts[0], parts[1], parts[2]
		if _, err := s.db.Exec(`INSERT INTO counters (kind, name, day, count) VALUES (?, ?, ?, ?)
			ON CONFLICT(kind, name, day) DO UPDATE SET count = excluded.count`,
			kind, name, day, legacy.Counters[key]); err != nil {
			return err
		}
	}

	if err := s.importLegacyRecords("bounces", ".eml", func(data []byte) (string, time.Time, any, error) {
		var b model.Bounce
		if err := json.Unmarshal(data, &b); err != nil {
			return "", time.Time{}, nil, err
		}
		return b.ID, b.ReceivedAt, b, nil
	}); err != nil {
		return err
	}
	if err := s.importLegacyRecords("dmarc", ".xml", func(data []byte) (string, time.Time, any, error) {
		var r model.DMARCReport
		if err := json.Unmarshal(data, &r); err != nil {
			return "", time.Time{}, nil, err
		}
		return r.ID, r.ReceivedAt, r, nil
	}); err != nil {
		return err
	}
	if err := s.importLegacyRecords("inbound", ".eml", func(data []byte) (string, time.Time, any, error) {
		var m model.InboundMessage
		if err := json.Unmarshal(data, &m); err != nil {
			return "", time.Time{}, nil, err
		}
		return m.ID, m.ReceivedAt, m, nil
	}); err != nil {
		return err
	}
	if err := s.importLegacyAudit(); err != nil {
		return err
	}

	if err := os.Rename(statePath, statePath+".migrated"); err != nil {
		return err
	}
	return s.SetMeta("legacy_imported", time.Now().UTC().Format(time.RFC3339))
}

// importLegacyRecords copies one record directory into its table.
func (s *Store) importLegacyRecords(dir, rawExt string, decode func([]byte) (string, time.Time, any, error)) error {
	root := filepath.Join(s.dir, dir)
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return err
		}
		id, at, record, err := decode(data)
		if err != nil || id == "" {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(root, strings.TrimSuffix(name, ".json")+rawExt))
		if err := s.writeRecord(dir, id, at, record, raw); err != nil {
			return err
		}
	}
	return nil
}

// importLegacyAudit copies audit.jsonl into the audit table.
func (s *Store) importLegacyAudit() error {
	data, err := os.ReadFile(filepath.Join(s.dir, "audit.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry struct {
			At     time.Time      `json:"at"`
			Action string         `json:"action"`
			Actor  string         `json:"actor"`
			Fields map[string]any `json:"-"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		fields := map[string]any{}
		_ = json.Unmarshal([]byte(line), &fields)
		delete(fields, "at")
		delete(fields, "action")
		delete(fields, "actor")
		if err := s.AuditFields(entry.At, entry.Action, entry.Actor, fields); err != nil {
			return err
		}
	}
	return nil
}
