package disk

import "testing"

func TestUsageReportsAFilesystem(t *testing.T) {
	u, err := Stat(t.TempDir())
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	// On platforms without statfs support the stub reports zero usage.
	if u.TotalBytes == 0 {
		return
	}
	if u.UsedPercent < 0 || u.UsedPercent > 100 {
		t.Fatalf("used percent out of range: %f", u.UsedPercent)
	}
	if u.FreeBytes > u.TotalBytes {
		t.Fatalf("free %d exceeds total %d", u.FreeBytes, u.TotalBytes)
	}
}

func TestWarnThreshold(t *testing.T) {
	u := Usage{UsedPercent: 85}
	cases := []struct {
		threshold float64
		want      bool
	}{
		{0, false},
		{90, false},
		{85, true},
		{80, true},
	}
	for _, c := range cases {
		if got := Warn(u, c.threshold); got != c.want {
			t.Errorf("Warn(85%%, %v) = %v, want %v", c.threshold, got, c.want)
		}
	}
}

func TestFormatBytes(t *testing.T) {
	cases := []struct {
		n    uint64
		want string
	}{
		{0, "0 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{1 << 20, "1.0 MiB"},
		{3 << 30, "3.0 GiB"},
	}
	for _, c := range cases {
		if got := FormatBytes(c.n); got != c.want {
			t.Errorf("FormatBytes(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}
