// Package disk reports filesystem usage for the directories the stack writes
// to, so health checks and alerts can fire before a full disk stops mail.
package disk

import "fmt"

// Usage is the fill level of the filesystem containing Path.
type Usage struct {
	Path        string  `json:"path"`
	UsedPercent float64 `json:"used_percent"`
	FreeBytes   uint64  `json:"free_bytes"`
	TotalBytes  uint64  `json:"total_bytes"`
}

// Warn reports whether u has reached the warning threshold. A threshold of
// zero or less disables the check.
func Warn(u Usage, threshold float64) bool {
	return threshold > 0 && u.UsedPercent >= threshold
}

// FormatBytes renders n in binary units for health check details.
func FormatBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
