//go:build unix

package disk

import (
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

// Usage stats the filesystem containing path. Free bytes are the space still
// available to unprivileged writers, and the percentage is derived from that,
// which is what actually fills up first.
func Stat(path string) (Usage, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return Usage{Path: path}, fmt.Errorf("statfs %s: %w", path, err)
	}
	bsize := uint64(st.Bsize)
	total := uint64(st.Blocks) * bsize
	free := uint64(st.Bavail) * bsize
	used := uint64(0)
	if total > free {
		used = total - free
	}
	percent := 0.0
	if total > 0 {
		percent = math.Round(float64(used)/float64(total)*1000) / 10
	}
	return Usage{
		Path:        path,
		UsedPercent: percent,
		FreeBytes:   free,
		TotalBytes:  total,
	}, nil
}
