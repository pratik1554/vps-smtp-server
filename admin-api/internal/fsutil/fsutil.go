// Package fsutil holds the small filesystem helpers shared by the store and the
// mail agent.
package fsutil

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to path through a temporary file and a rename, so
// that a crash or a full disk never leaves a half-written file in place.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// SameContent reports whether path already holds exactly data. A missing file
// is not an error: it simply means the content differs.
func SameContent(path string, data []byte) (bool, error) {
	cur, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return bytes.Equal(cur, data), nil
}
