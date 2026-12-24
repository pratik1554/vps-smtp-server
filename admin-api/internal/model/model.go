// Package model holds the persisted types shared by the store, the policy
// service and the HTTP API.
package model

import (
	"math"
	"strings"
	"time"
)

// maxRamp caps the computed warm-up limit so that a long-lived domain with a
// large growth factor cannot overflow an int.
const maxRamp = 1 << 30

// User is an SMTP submission account. Hash is a bcrypt hash and is never
// returned by the API.
type User struct {
	Username   string    `json:"username"`
	Hash       string    `json:"hash"`
	Domains    []string  `json:"domains"`
	DailyLimit int       `json:"daily_limit"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// AllowsDomain reports whether the account may use the given envelope sender
// domain. An empty list means "any registered domain"; whether the domain is
// registered at all is checked separately by the policy service.
func (u *User) AllowsDomain(domain string) bool {
	if len(u.Domains) == 0 {
		return true
	}
	domain = NormalizeDomain(domain)
	for _, d := range u.Domains {
		d = NormalizeDomain(d)
		if d == domain || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

// Quota is a daily sending limit with an optional warm-up ramp.
//
// DailyLimit is the hard cap (0 means unlimited). When RampStart is greater
// than zero and RampGrowth is greater than one, the effective limit starts at
// RampStart on the day the domain was registered and is multiplied by
// RampGrowth every day until it reaches RampCap, or DailyLimit when RampCap is
// zero.
type Quota struct {
	DailyLimit int     `json:"daily_limit"`
	RampStart  int     `json:"ramp_start"`
	RampGrowth float64 `json:"ramp_growth"`
	RampCap    int     `json:"ramp_cap"`
}

// DKIMKey is one key pair for a domain. Only the public DNS record is stored
// here; the private key never leaves the mail container.
type DKIMKey struct {
	Selector  string    `json:"selector"`
	DNSTxt    string    `json:"dns_txt"`
	CreatedAt time.Time `json:"created_at"`
	Active    bool      `json:"active"`
}

// Domain is a sending domain.
type Domain struct {
	Name      string    `json:"domain"`
	Keys      []DKIMKey `json:"keys"`
	Quota     Quota     `json:"quota"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ActiveKey returns the key currently used for signing, or nil.
func (d *Domain) ActiveKey() *DKIMKey {
	for i := range d.Keys {
		if d.Keys[i].Active {
			return &d.Keys[i]
		}
	}
	return nil
}

// PendingKey returns the most recently created key that is not active yet, or
// nil. That is the key a rotation has prepared and is waiting to activate.
func (d *Domain) PendingKey() *DKIMKey {
	var best *DKIMKey
	for i := range d.Keys {
		k := &d.Keys[i]
		if k.Active {
			continue
		}
		if best == nil || k.CreatedAt.After(best.CreatedAt) {
			best = k
		}
	}
	return best
}

// EffectiveDailyLimit returns the limit that applies right now, or 0 when
// sending is unlimited.
func (d *Domain) EffectiveDailyLimit(now time.Time) int {
	hard := d.Quota.DailyLimit
	ramp := 0
	if d.Quota.RampStart > 0 && d.Quota.RampGrowth > 1 {
		days := int(now.Sub(d.CreatedAt).Hours() / 24)
		if days < 0 {
			days = 0
		}
		value := float64(d.Quota.RampStart) * math.Pow(d.Quota.RampGrowth, float64(days))
		if value > maxRamp {
			value = maxRamp
		}
		ramp = int(value)

		ceiling := d.Quota.RampCap
		if ceiling <= 0 {
			ceiling = hard
		}
		if ceiling > 0 && ramp > ceiling {
			ramp = ceiling
		}
	}
	switch {
	case hard <= 0:
		return ramp
	case ramp <= 0:
		return hard
	case ramp < hard:
		return ramp
	default:
		return hard
	}
}

// Suppression is an address that must not be mailed again from one sending
// domain. Domain scopes the entry so that a bounce for one tenant can never
// stop another tenant's mail; Source records whether it came from a verified
// bounce or was added by hand, and MessageID links it to the delivery record
// the bounce referred to.
type Suppression struct {
	Domain    string    `json:"domain"`
	Email     string    `json:"email"`
	Reason    string    `json:"reason"`
	Status    string    `json:"status"`
	Source    string    `json:"source,omitempty"`
	MessageID string    `json:"message_id,omitempty"`
	At        time.Time `json:"at"`
}

// BounceFailure is one recipient of a delivery status notification.
// Category classifies the failure (user_unknown, permanent, temporary or
// unknown) and Suppress reports whether it suppressed the recipient. Only
// user_unknown (5.1.1) suppresses; Hard is true for any 5.x.x status. Verified
// reports whether the failure could be correlated with a message this server
// actually accepted; an unverified failure never suppresses.
type BounceFailure struct {
	FinalRecipient string `json:"final_recipient"`
	Action         string `json:"action"`
	Status         string `json:"status"`
	Diagnostic     string `json:"diagnostic,omitempty"`
	Hard           bool   `json:"hard"`
	Category       string `json:"category,omitempty"`
	Suppress       bool   `json:"suppress"`
	Verified       bool   `json:"verified"`
	MessageID      string `json:"message_id,omitempty"`
}

// Bounce is a parsed delivery status notification.
type Bounce struct {
	ID                string          `json:"id"`
	ReceivedAt        time.Time       `json:"received_at"`
	EnvelopeSender    string          `json:"envelope_sender"`
	IntakeRecipient   string          `json:"intake_recipient"`
	OriginalRecipient string          `json:"original_recipient,omitempty"`
	Failures          []BounceFailure `json:"failures"`
	Size              int             `json:"size"`
}

// DMARCReport is the metadata of an aggregate report.
type DMARCReport struct {
	ID         string    `json:"id"`
	ReceivedAt time.Time `json:"received_at"`
	Recipient  string    `json:"recipient"`
	OrgName    string    `json:"org_name"`
	ReportID   string    `json:"report_id"`
	DateBegin  time.Time `json:"date_begin"`
	DateEnd    time.Time `json:"date_end"`
	Records    int       `json:"records"`
	Size       int       `json:"size"`
}

// InboundMessage is the uniform record kept for every message that arrives at
// the intake addresses, whatever it turned out to be.
type InboundMessage struct {
	ID         string    `json:"id"`
	ReceivedAt time.Time `json:"received_at"`
	Sender     string    `json:"sender"`
	Recipient  string    `json:"recipient"`
	Kind       string    `json:"kind"` // bounce, dmarc or other
	Subject    string    `json:"subject,omitempty"`
	Size       int       `json:"size"`
	RelatedID  string    `json:"related_id,omitempty"`
}

// Delivery record statuses and event types.
const (
	StatusSubmitted = "submitted"
	StatusQueued    = "queued"
	StatusDelivered = "delivered"
	StatusDeferred  = "deferred"
	StatusBounced   = "bounced"

	EventSubmitted  = "submitted"
	EventQueued     = "queued"
	EventDelivered  = "delivered"
	EventDeferred   = "deferred"
	EventBounced    = "bounced"
	EventSuppressed = "suppressed"
)

// Message is one accepted recipient of a submission: the unit delivery is
// tracked and correlated on. Token is an opaque identifier a client may embed
// in the envelope sender (bounces+<token>@<domain>) so that a bounce can be
// matched to this exact record.
type Message struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Account   string    `json:"account"`
	Sender    string    `json:"sender"`
	Domain    string    `json:"domain"`
	Recipient string    `json:"recipient"`
	Status    string    `json:"status"`
	QueueID   string    `json:"queue_id,omitempty"`
	Session   string    `json:"-"`
	Token     string    `json:"bounce_token,omitempty"`
}

// Event is one step in the lifecycle of a delivery record.
type Event struct {
	ID        string    `json:"id"`
	MessageID string    `json:"message_id"`
	At        time.Time `json:"at"`
	Type      string    `json:"type"`
	Recipient string    `json:"recipient,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	QueueID   string    `json:"queue_id,omitempty"`
}

// APIKey is a scoped credential for the admin API. The token itself is only
// shown once, at creation; only its hash is stored.
type APIKey struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Scopes     []string  `json:"scopes"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
}

// NormalizeDomain lowercases a domain and strips the trailing root label.
func NormalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}
