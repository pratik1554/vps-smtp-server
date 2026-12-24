package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseDeliveryLine(t *testing.T) {
	line := "2026-12-24T03:51:48.123456+00:00 runner postfix/pipe[910]: 426F982C271: " +
		"to=<recipient@gmail.com>, relay=testsink, delay=0.05, delays=0.03/0/0/0.02, " +
		"dsn=2.0.0, status=sent (delivered via testsink)"

	ev, ok := parseDeliveryLine(line)
	if !ok {
		t.Fatal("expected the line to parse")
	}
	if ev.QueueID != "426F982C271" || ev.Recipient != "recipient@gmail.com" || ev.Status != "delivered" {
		t.Errorf("unexpected event: %+v", ev)
	}
	if ev.At.IsZero() || ev.At.Location() != time.UTC {
		t.Errorf("timestamp = %v, want a UTC time", ev.At)
	}
}

func TestParseDeliveryLineDeferredAndBounced(t *testing.T) {
	deferred := "2026-12-24T03:51:48+00:00 runner postfix/smtp[12]: ABC: to=<a@b.test>, " +
		"relay=mx.b.test[192.0.2.1]:25, delay=300, dsn=4.4.1, status=deferred (connect timed out)"
	if ev, ok := parseDeliveryLine(deferred); !ok || ev.Status != "deferred" {
		t.Errorf("deferred line = %+v (ok=%v)", ev, ok)
	}

	bounced := "2026-12-24T03:51:48+00:00 runner postfix/smtp[12]: ABC: to=<a@b.test>, " +
		"relay=mx.b.test[192.0.2.1]:25, delay=1, dsn=5.1.1, status=bounced (user unknown)"
	if ev, ok := parseDeliveryLine(bounced); !ok || ev.Status != "bounced" {
		t.Errorf("bounced line = %+v (ok=%v)", ev, ok)
	}

	if _, ok := parseDeliveryLine("2026-12-24T03:51:48+00:00 runner postfix/qmgr[1]: ABC: from=<a@b.test>, size=1, nrcpt=1 (queue active)"); ok {
		t.Error("a queue-manager line is not a delivery result")
	}
}

func TestDeliveryReaderReturnsOnlyNewLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.log")
	line := "2026-12-24T03:51:48+00:00 runner postfix/smtp[12]: ABC: to=<a@b.test>, " +
		"relay=mx.b.test[192.0.2.1]:25, delay=1, dsn=2.0.0, status=sent (ok)\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}

	r := newDeliveryReader(path)
	events, err := r.read(100)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("first read returned %d events, want 1", len(events))
	}

	events, err = r.read(100)
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	if len(events) != 0 {
		t.Errorf("second read returned %d events, want none", len(events))
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	if _, err := f.WriteString(line); err != nil {
		t.Fatalf("append: %v", err)
	}
	f.Close()

	events, err = r.read(100)
	if err != nil {
		t.Fatalf("third read: %v", err)
	}
	if len(events) != 1 {
		t.Errorf("after appending, read returned %d events, want 1", len(events))
	}
}
