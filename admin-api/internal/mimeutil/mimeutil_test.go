package mimeutil

import (
	"strings"
	"testing"
)

const message = "From: a@example.com\r\n" +
	"To: bounces@example.com\r\n" +
	"Content-Type: multipart/mixed; boundary=\"B\"\r\n" +
	"\r\n" +
	"--B\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"hello\r\n" +
	"--B\r\n" +
	"Content-Type: application/xml; name=\"report.xml\"\r\n" +
	"Content-Transfer-Encoding: base64\r\n" +
	"\r\n" +
	"aGVsbG8gd29ybGQ=\r\n" +
	"--B--\r\n"

func TestWalkDecodesParts(t *testing.T) {
	parts, err := Walk([]byte(message))
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(parts) != 2 {
		t.Fatalf("got %d parts, want 2: %+v", len(parts), parts)
	}

	if parts[0].ContentType != "text/plain" {
		t.Errorf("first part type = %q", parts[0].ContentType)
	}
	if strings.TrimSpace(string(parts[0].Data)) != "hello" {
		t.Errorf("first part = %q", parts[0].Data)
	}

	if parts[1].ContentType != "application/xml" {
		t.Errorf("second part type = %q", parts[1].ContentType)
	}
	if string(parts[1].Data) != "hello world" {
		t.Errorf("base64 part was not decoded: %q", parts[1].Data)
	}
	if parts[1].Filename != "report.xml" {
		t.Errorf("filename = %q", parts[1].Filename)
	}
}

func TestWalkSinglePart(t *testing.T) {
	raw := "From: a@example.com\r\nContent-Type: text/plain\r\n\r\njust text\r\n"
	parts, err := Walk([]byte(raw))
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(parts) != 1 {
		t.Fatalf("got %d parts, want 1", len(parts))
	}
	if !strings.Contains(string(parts[0].Data), "just text") {
		t.Errorf("part = %q", parts[0].Data)
	}
}

func TestWalkRejectsGarbage(t *testing.T) {
	if _, err := Walk([]byte("not a message")); err == nil {
		t.Fatal("expected an error")
	}
}
