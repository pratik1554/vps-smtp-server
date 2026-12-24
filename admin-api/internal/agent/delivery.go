package agent

import (
	"bufio"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
)

// deliveryRE matches the per-recipient delivery result Postfix logs:
//
//	2026-12-24T03:51:48.123456+00:00 host postfix/smtp[123]: 426F982C271:
//	  to=<rcpt@example.net>, relay=..., delay=..., dsn=2.0.0, status=sent (250 ok)
var deliveryRE = regexp.MustCompile(
	`^(?P<ts>\S+)\s+\S+\s+postfix/(?:smtp|pipe|local|virtual|lmtp)\[\d+\]:\s+(?P<qid>[A-Za-z0-9]+):\s+to=<(?P<to>[^>]*)>.*?\bstatus=(?P<status>sent|deferred|bounced)\b\s*(?P<detail>.*)$`)

// deliveryReader keeps a cursor in the mail log so that each poll returns only
// the delivery results that appeared since the previous one.
type deliveryReader struct {
	mu     sync.Mutex
	path   string
	offset int64
}

func newDeliveryReader(path string) *deliveryReader { return &deliveryReader{path: path} }

// read returns the delivery events appended since the last call. A rotated or
// truncated log restarts from the beginning.
func (r *deliveryReader) read(limit int) ([]agentapi.DeliveryEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	f, err := os.Open(r.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() < r.offset {
		r.offset = 0
	}
	if _, err := f.Seek(r.offset, 0); err != nil {
		return nil, err
	}

	var events []agentapi.DeliveryEvent
	reader := bufio.NewReader(f)
	consumed := r.offset
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 && strings.HasSuffix(line, "\n") {
			consumed += int64(len(line))
			if ev, ok := parseDeliveryLine(strings.TrimRight(line, "\r\n")); ok {
				events = append(events, ev)
			}
		}
		if err != nil {
			break
		}
	}
	r.offset = consumed

	if limit > 0 && len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events, nil
}

func parseDeliveryLine(line string) (agentapi.DeliveryEvent, bool) {
	m := deliveryRE.FindStringSubmatch(line)
	if m == nil {
		return agentapi.DeliveryEvent{}, false
	}
	at, ok := parseLogTime(m[1])
	if !ok {
		return agentapi.DeliveryEvent{}, false
	}
	status := "delivered"
	switch m[4] {
	case "deferred":
		status = "deferred"
	case "bounced":
		status = "bounced"
	}
	return agentapi.DeliveryEvent{
		At:        at,
		QueueID:   m[2],
		Recipient: strings.ToLower(strings.TrimSpace(m[3])),
		Status:    status,
		Detail:    strings.TrimSpace(m[5]),
	}, true
}

// parseLogTime accepts both the RFC 3339 timestamps rsyslog writes with the
// ISO format and the traditional "Jan _2 15:04:05" syslog format.
func parseLogTime(value string) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse("Jan _2 15:04:05", value); err == nil {
		now := time.Now()
		return time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC), true
	}
	return time.Time{}, false
}

// delivery returns the delivery results logged since the previous call.
func (a *Agent) delivery(limit int) ([]agentapi.DeliveryEvent, error) {
	if a.deliveries == nil {
		a.deliveries = newDeliveryReader(a.cfg.MailLog)
	}
	return a.deliveries.read(limit)
}
