package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// maxInboundBytes caps an intake message. Anything larger is refused
// permanently rather than retried forever.
const maxInboundBytes = 30 << 20

// Exit statuses understood by Postfix's pipe(8) transport.
const (
	exitOK       = 0
	exitDataErr  = 65 // permanent failure
	exitTempFail = 75 // temporary failure, retry later
)

// Deliver forwards one intake message to the admin API, which classifies,
// parses and stores it. A failure to reach the API is temporary, so Postfix
// keeps the message in the queue and retries.
func Deliver(ctx context.Context, cfg Config, sender, recipient string, body io.Reader) int {
	data, err := io.ReadAll(io.LimitReader(body, maxInboundBytes+1))
	if err != nil {
		return exitTempFail
	}
	if len(data) > maxInboundBytes {
		return exitDataErr
	}

	url := strings.TrimRight(cfg.AdminAPIURL, "/") + "/internal/v1/inbound"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return exitTempFail
	}
	req.Header.Set("Content-Type", "message/rfc822")
	req.Header.Set("X-Internal-Token", cfg.InternalToken)
	req.Header.Set("X-Envelope-Sender", sender)
	req.Header.Set("X-Envelope-Recipient", recipient)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return exitTempFail
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return exitOK
	case resp.StatusCode >= 500:
		return exitTempFail
	default:
		return exitDataErr
	}
}

// Sink writes a message to disk instead of delivering it. The integration
// tests point default_transport at this so that nothing leaves the machine.
func Sink(cfg Config, sender, recipient string, body io.Reader) int {
	if err := os.MkdirAll(cfg.SinkDir, 0o755); err != nil {
		return exitTempFail
	}
	data, err := io.ReadAll(io.LimitReader(body, maxInboundBytes))
	if err != nil {
		return exitTempFail
	}

	base := filepath.Join(cfg.SinkDir, time.Now().UTC().Format("20060102T150405.000000000Z"))
	if err := os.WriteFile(base+".eml", data, 0o644); err != nil {
		return exitTempFail
	}
	// Postfix runs pipe commands with a restrictive umask, which would leave
	// the file unreadable by the operator (or the smoke test) who owns the
	// sink directory. State the mode explicitly.
	_ = os.Chmod(base+".eml", 0o644)
	meta, err := json.MarshalIndent(map[string]string{
		"sender":      sender,
		"recipient":   recipient,
		"received_at": time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return exitTempFail
	}
	if err := os.WriteFile(base+".json", meta, 0o644); err != nil {
		return exitTempFail
	}
	_ = os.Chmod(base+".json", 0o644)
	return exitOK
}
