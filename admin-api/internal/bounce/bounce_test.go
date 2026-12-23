package bounce

import "testing"

const multipartDSN = "From: MAILER-DAEMON@remote.test\r\n" +
	"To: bounces@example.com\r\n" +
	"Subject: Undelivered Mail Returned to Sender\r\n" +
	"Content-Type: multipart/report; report-type=delivery-status; boundary=\"BOUND\"\r\n" +
	"\r\n" +
	"--BOUND\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"This is the mail system at host remote.test.\r\n" +
	"--BOUND\r\n" +
	"Content-Type: message/delivery-status\r\n" +
	"\r\n" +
	"Reporting-MTA: dns; remote.test\r\n" +
	"\r\n" +
	"Final-Recipient: rfc822; gone@example.com\r\n" +
	"Action: failed\r\n" +
	"Status: 5.1.1\r\n" +
	"Diagnostic-Code: smtp; 550 5.1.1 User unknown\r\n" +
	"\r\n" +
	"--BOUND--\r\n"

const plainDSN = "From: postmaster@remote.test\r\n" +
	"To: bounces@example.com\r\n" +
	"Subject: Delivery Status Notification\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"Final-Recipient: rfc822; busy@example.com\r\n" +
	"Action: delayed\r\n" +
	"Status: 4.2.2\r\n" +
	"Diagnostic-Code: smtp; 452 4.2.2 Mailbox full\r\n"

func TestParseMultipartReport(t *testing.T) {
	report, err := Parse([]byte(multipartDSN))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(report.Failures) != 1 {
		t.Fatalf("got %d failures, want 1", len(report.Failures))
	}

	f := report.Failures[0]
	if f.FinalRecipient != "gone@example.com" {
		t.Errorf("final recipient = %q", f.FinalRecipient)
	}
	if f.Action != "failed" {
		t.Errorf("action = %q", f.Action)
	}
	if f.Status != "5.1.1" {
		t.Errorf("status = %q", f.Status)
	}
	if f.Diagnostic != "550 5.1.1 User unknown" {
		t.Errorf("diagnostic = %q", f.Diagnostic)
	}
	if !f.Hard {
		t.Error("a 5.x.x status is a hard bounce")
	}
}

func TestParsePlainTextNotification(t *testing.T) {
	report, err := Parse([]byte(plainDSN))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(report.Failures) != 1 {
		t.Fatalf("got %d failures, want 1", len(report.Failures))
	}

	f := report.Failures[0]
	if f.FinalRecipient != "busy@example.com" {
		t.Errorf("final recipient = %q", f.FinalRecipient)
	}
	if f.Hard {
		t.Error("a 4.x.x status is a soft bounce and must not suppress the address")
	}
}

func TestParseIgnoresOrdinaryMail(t *testing.T) {
	ordinary := "From: someone@remote.test\r\n" +
		"To: postmaster@example.com\r\n" +
		"Subject: hello\r\n" +
		"\r\n" +
		"Just a message, no delivery status here.\r\n"

	report, err := Parse([]byte(ordinary))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(report.Failures) != 0 {
		t.Errorf("got %d failures, want none: %+v", len(report.Failures), report.Failures)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, err := Parse([]byte("this is not a message at all")); err == nil {
		t.Fatal("expected an error")
	}
}
