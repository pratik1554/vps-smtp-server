package store

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

func TestSnapshotIsConsistent(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.UpsertUser(model.User{
		Username: "a@example.com", Hash: "hash", Enabled: true, CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	if err := st.UpsertDomain(model.Domain{Name: "example.com", CreatedAt: testNow}); err != nil {
		t.Fatalf("upsert domain: %v", err)
	}
	if err := st.SetMeta("snapshot-marker", "yes"); err != nil {
		t.Fatalf("set meta: %v", err)
	}

	var buf bytes.Buffer
	if err := SnapshotTo(dir, &buf); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if buf.Len() < 16 || string(buf.Bytes()[:15]) != "SQLite format 3" {
		t.Fatalf("snapshot is not a SQLite database: %q", buf.Bytes()[:min(buf.Len(), 16)])
	}

	// Restore the snapshot as a fresh state directory and read it back.
	dest := t.TempDir()
	if err := os.WriteFile(filepath.Join(dest, dbFile), buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dest, dbFile))
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	var check string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity_check = %q, %v", check, err)
	}
	_ = db.Close()

	restored, err := Open(dest)
	if err != nil {
		t.Fatalf("open restored store: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	if _, ok := restored.User("a@example.com"); !ok {
		t.Fatal("restored snapshot is missing the user")
	}
	if _, ok := restored.Domain("example.com"); !ok {
		t.Fatal("restored snapshot is missing the domain")
	}
	if v, ok := restored.Meta("snapshot-marker"); !ok || v != "yes" {
		t.Fatalf("restored marker = %q, %v", v, ok)
	}

	// The live store must remain usable after the snapshot.
	if err := st.UpsertUser(model.User{
		Username: "b@example.com", Hash: "hash", Enabled: true, CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("live store after snapshot: %v", err)
	}
}

func TestSnapshotWhileWriting(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = st.SetMeta("counter", time.Now().String())
			_ = st.UpsertUser(model.User{
				Username: "writer@example.com", Hash: "hash", Enabled: true, CreatedAt: testNow,
			})
		}
	}()
	defer func() {
		close(stop)
		wg.Wait()
	}()

	for i := 0; i < 5; i++ {
		var buf bytes.Buffer
		if err := SnapshotTo(dir, &buf); err != nil {
			t.Fatalf("snapshot %d: %v", i, err)
		}
		dest := t.TempDir()
		path := filepath.Join(dest, dbFile)
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatalf("open snapshot: %v", err)
		}
		var check string
		err = db.QueryRow("PRAGMA integrity_check").Scan(&check)
		_ = db.Close()
		if err != nil || check != "ok" {
			t.Fatalf("snapshot %d integrity_check = %q, %v", i, check, err)
		}
	}
}

func TestSnapshotMissingDatabase(t *testing.T) {
	var buf bytes.Buffer
	if err := SnapshotTo(t.TempDir(), &buf); err == nil {
		t.Fatal("expected an error for a directory without state.db")
	}
}
