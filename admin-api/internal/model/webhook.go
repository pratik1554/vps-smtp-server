package model

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Webhook delivery states.
const (
	WebhookStatusPending   = "pending"
	WebhookStatusSucceeded = "succeeded"
	WebhookStatusDead      = "dead"
)

// Webhook event types. Every event an endpoint can subscribe to is listed in
// SupportedWebhookEvents; a subscription may also use "*" or a category
// wildcard such as "message.*".
const (
	EventMessageSubmitted = "message.submitted"
	EventMessageQueued    = "message.queued"
	EventMessageDelivered = "message.delivered"
	EventMessageDeferred  = "message.deferred"
	EventMessageBounced   = "message.bounced"

	EventBounceReceived     = "bounce.received"
	EventDMARCReceived      = "dmarc.received"
	EventSuppressionCreated = "suppression.created"
	EventSuppressionDeleted = "suppression.deleted"
	EventDomainCreated      = "domain.created"
	EventDomainUpdated      = "domain.updated"
	EventDomainDeleted      = "domain.deleted"
	EventDomainDKIMPrepared = "domain.dkim.prepared"
	EventDomainDKIMRotated  = "domain.dkim.rotated"
	EventUserCreated        = "user.created"
	EventUserUpdated        = "user.updated"
	EventUserDeleted        = "user.deleted"
	EventAPIKeyCreated      = "api_key.created"
	EventAPIKeyDeleted      = "api_key.deleted"
	EventWebhookTest        = "webhook.test"
)

// WebhookEventInfo documents one event type for the API and the dashboard.
type WebhookEventInfo struct {
	Type        string `json:"type"`
	Category    string `json:"category"`
	Description string `json:"description"`
}

// SupportedWebhookEvents is the complete list of event types this server can
// emit. The order is stable so the dashboard and documentation are readable.
var SupportedWebhookEvents = []WebhookEventInfo{
	{EventMessageSubmitted, "message", "A recipient was accepted by the policy service."},
	{EventMessageQueued, "message", "Postfix assigned a queue id to a submitted recipient."},
	{EventMessageDelivered, "message", "The receiving server accepted the message."},
	{EventMessageDeferred, "message", "A delivery attempt was deferred for a later retry."},
	{EventMessageBounced, "message", "The message bounced permanently or through a DSN."},
	{EventBounceReceived, "bounce", "A delivery status notification arrived at the bounce intake."},
	{EventDMARCReceived, "dmarc", "A DMARC aggregate report arrived at the DMARC intake."},
	{EventSuppressionCreated, "suppression", "An address was added to the suppression list."},
	{EventSuppressionDeleted, "suppression", "An address was removed from the suppression list."},
	{EventDomainCreated, "domain", "A sending domain was registered."},
	{EventDomainUpdated, "domain", "A domain's quota changed."},
	{EventDomainDeleted, "domain", "A sending domain was removed."},
	{EventDomainDKIMPrepared, "domain", "A pending DKIM key was created."},
	{EventDomainDKIMRotated, "domain", "Signing switched to a new DKIM key."},
	{EventUserCreated, "user", "An SMTP submission account was created."},
	{EventUserUpdated, "user", "An SMTP submission account was changed."},
	{EventUserDeleted, "user", "An SMTP submission account was removed."},
	{EventAPIKeyCreated, "api_key", "A scoped API key was issued."},
	{EventAPIKeyDeleted, "api_key", "A scoped API key was revoked."},
	{EventWebhookTest, "webhook", "A test delivery requested through the API."},
}

var (
	webhookEventTypes = func() map[string]bool {
		out := make(map[string]bool, len(SupportedWebhookEvents))
		for _, e := range SupportedWebhookEvents {
			out[e.Type] = true
		}
		return out
	}()
	webhookCategories = func() map[string]bool {
		out := map[string]bool{}
		for _, e := range SupportedWebhookEvents {
			out[e.Category] = true
		}
		return out
	}()
)

// NormalizeWebhookEvents validates, lowercases, deduplicates and sorts an
// endpoint's event subscription. The wildcard "*" subsumes every other entry.
func NormalizeWebhookEvents(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("at least one event or pattern is required")
	}
	if len(in) > 64 {
		return nil, fmt.Errorf("too many events or patterns")
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		pattern := strings.ToLower(strings.TrimSpace(raw))
		if pattern == "" {
			continue
		}
		if pattern == "*" {
			return []string{"*"}, nil
		}
		if strings.HasSuffix(pattern, ".*") {
			category := strings.TrimSuffix(pattern, ".*")
			if !webhookCategories[category] {
				return nil, fmt.Errorf("unknown event category %q", category)
			}
		} else if !webhookEventTypes[pattern] {
			return nil, fmt.Errorf("unknown event %q", pattern)
		}
		if !seen[pattern] {
			seen[pattern] = true
			out = append(out, pattern)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one event or pattern is required")
	}
	sort.Strings(out)
	return out, nil
}

// WebhookMatches reports whether an event type matches any subscription
// pattern: "*", "category.*" or an exact event name.
func WebhookMatches(patterns []string, eventType string) bool {
	eventType = strings.ToLower(strings.TrimSpace(eventType))
	if eventType == "" {
		return false
	}
	for _, raw := range patterns {
		pattern := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case pattern == "*" || pattern == eventType:
			return true
		case strings.HasSuffix(pattern, ".*"):
			category := strings.TrimSuffix(pattern, ".*")
			if strings.HasPrefix(eventType, category+".") {
				return true
			}
		}
	}
	return false
}

// WebhookEndpoint is a destination subscribed to webhook events. Secret is
// only returned once at creation or rotation; JSON encoding omits it so it can
// never leak through a list or detail response by accident.
type WebhookEndpoint struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Events      []string  `json:"events"`
	Description string    `json:"description,omitempty"`
	Enabled     bool      `json:"enabled"`
	Secret      string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// WebhookEvent is the JSON envelope delivered to an endpoint. ID is stable
// across retries so receivers can deduplicate; the delivery id is sent in the
// X-VPS-SMTP-Delivery header.
type WebhookEvent struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at"`
	Data      any       `json:"data"`
}

// WebhookDelivery is one queued delivery of an event to an endpoint.
// Payload is populated only on detail and worker lookups, not in listings.
type WebhookDelivery struct {
	ID            string          `json:"id"`
	WebhookID     string          `json:"webhook_id"`
	WebhookName   string          `json:"webhook_name,omitempty"`
	WebhookURL    string          `json:"webhook_url,omitempty"`
	EventID       string          `json:"event_id"`
	EventType     string          `json:"event_type"`
	Status        string          `json:"status"`
	Attempts      int             `json:"attempts"`
	NextAttemptAt time.Time       `json:"next_attempt_at,omitempty"`
	LastStatus    int             `json:"last_status,omitempty"`
	LastError     string          `json:"last_error,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
	DeliveredAt   time.Time       `json:"delivered_at,omitempty"`
	Payload       json.RawMessage `json:"payload,omitempty"`
}

// WebhookAttempt is one HTTP attempt against an endpoint.
type WebhookAttempt struct {
	At         time.Time `json:"at"`
	StatusCode int       `json:"status_code,omitempty"`
	Error      string    `json:"error,omitempty"`
	DurationMs int64     `json:"duration_ms"`
}

// WebhookDeliveryFilter narrows a delivery listing.
type WebhookDeliveryFilter struct {
	WebhookID string
	Status    string
	Limit     int
}

// WebhookStats summarises webhook state for health and metrics.
type WebhookStats struct {
	Endpoints           int `json:"endpoints"`
	EnabledEndpoints    int `json:"enabled_endpoints"`
	PendingDeliveries   int `json:"pending_deliveries"`
	DeadDeliveries      int `json:"dead_deliveries"`
	SucceededDeliveries int `json:"succeeded_deliveries"`
}
