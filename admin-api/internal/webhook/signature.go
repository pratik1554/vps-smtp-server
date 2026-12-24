package webhook

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// Request header names sent with every webhook attempt.
const (
	HeaderEvent      = "X-VPS-SMTP-Event"
	HeaderEventID    = "X-VPS-SMTP-Event-ID"
	HeaderDelivery   = "X-VPS-SMTP-Delivery"
	HeaderAttempt    = "X-VPS-SMTP-Attempt"
	HeaderTimestamp  = "X-VPS-SMTP-Timestamp"
	HeaderSignature  = "X-VPS-SMTP-Signature"
	UserAgent        = "vps-smtp-server-webhook/1.0"
	SignatureVersion = "v1"
)

// NewSecret returns a random webhook signing secret.
func NewSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "whsec_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// Sign returns the signature header value for a payload and Unix timestamp:
//
//	t=<unix>,v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>
func Sign(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return "t=" + strconv.FormatInt(timestamp, 10) + "," + SignatureVersion + "=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify checks a signature header against a payload. When tolerance is
// positive, timestamps more than that far from now are rejected to limit
// replay. The comparison is constant-time.
func Verify(secret, header string, body []byte, tolerance time.Duration, now time.Time) bool {
	if secret == "" || header == "" {
		return false
	}
	var (
		tsRaw  string
		sigRaw string
	)
	for _, part := range strings.Split(header, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "t":
			tsRaw = strings.TrimSpace(value)
		case SignatureVersion:
			sigRaw = strings.TrimSpace(value)
		}
	}
	if tsRaw == "" || sigRaw == "" {
		return false
	}
	timestamp, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return false
	}
	if tolerance > 0 {
		delta := now.Unix() - timestamp
		if delta < 0 {
			delta = -delta
		}
		if time.Duration(delta)*time.Second > tolerance {
			return false
		}
	}
	got, err := hex.DecodeString(sigRaw)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}
