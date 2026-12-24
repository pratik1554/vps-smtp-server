package store

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// SnapshotTo writes a transactionally consistent copy of the database in dir
// to w. VACUUM INTO reads the live database, including committed transactions
// still in the WAL, inside one read transaction, so the copy is safe to take
// while the server is running and is a single self-contained file.
func SnapshotTo(dir string, w io.Writer) error {
	src := filepath.Join(dir, dbFile)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("state database: %w", err)
	}

	db, err := sql.Open("sqlite", "file:"+src+"?_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer db.Close()

	tmp, err := os.MkdirTemp("", "vps-smtp-snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	target := filepath.Join(tmp, dbFile)

	if _, err := db.Exec(`VACUUM INTO ?`, target); err != nil {
		return fmt.Errorf("vacuum into snapshot: %w", err)
	}

	f, err := os.Open(target)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(w, f); err != nil {
		return fmt.Errorf("write snapshot: %w", err)
	}
	return nil
}
