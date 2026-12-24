// Package agentapi defines the wire types shared by the mail agent (which runs
// inside the mail container) and the admin API (which drives it).
package agentapi

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// User is a submission credential to render into the Dovecot password file.
// Domains lists the registered domains whose From: headers the account may
// use; the agent renders it into Rspamd's from_auth.map. An empty list means
// the account may not send yet (no registered domain matched).
type User struct {
	Username string   `json:"username"`
	Hash     string   `json:"hash"`
	Domains  []string `json:"domains,omitempty"`
}

// DomainState is the DKIM signing state the agent must apply for one domain.
// ActiveSelector is the key used for signing; PendingSelector is a key that
// exists on disk and is published in DNS but must not sign yet.
type DomainState struct {
	Domain          string `json:"domain"`
	ActiveSelector  string `json:"active_selector"`
	PendingSelector string `json:"pending_selector,omitempty"`
}

// State is the complete desired state pushed by the admin API. It is
// idempotent: the agent re-renders its files from it on every call.
type State struct {
	Users   []User        `json:"users"`
	Domains []DomainState `json:"domains"`
}

// KeyInfo describes a DKIM key pair held by the agent.
type KeyInfo struct {
	Domain      string `json:"domain"`
	Selector    string `json:"selector"`
	DNSTxt      string `json:"dns_txt"`
	Fingerprint string `json:"fingerprint"`
	Created     bool   `json:"created"`
}

// ApplyResult reports what an Apply call changed.
type ApplyResult struct {
	UsersChanged    bool      `json:"users_changed"`
	DomainsChanged  bool      `json:"domains_changed"`
	FromAuthChanged bool      `json:"from_auth_changed"`
	Keys            []KeyInfo `json:"keys"`
	Warnings        []string  `json:"warnings,omitempty"`
}

// QueueRecipient is one pending recipient of a queued message.
type QueueRecipient struct {
	Address      string `json:"address"`
	DelayReason  string `json:"delay_reason,omitempty"`
	BounceReason string `json:"bounce_reason,omitempty"`
}

// QueueEntry mirrors one JSON object emitted by "postqueue -j".
type QueueEntry struct {
	QueueName    string           `json:"queue_name"`
	QueueID      string           `json:"queue_id"`
	ArrivalTime  FlexInt          `json:"arrival_time"`
	MessageSize  FlexInt          `json:"message_size"`
	ForcedExpire FlexBool         `json:"forced_expire"`
	Sender       string           `json:"sender"`
	Recipients   []QueueRecipient `json:"recipients"`
}

// Check is one health check performed by the agent.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// DiskUsage reports how full the filesystem holding a directory is.
type DiskUsage struct {
	Path        string  `json:"path"`
	UsedPercent float64 `json:"used_percent"`
	FreeBytes   uint64  `json:"free_bytes"`
	TotalBytes  uint64  `json:"total_bytes"`
}

// Health is the agent's self report.
type Health struct {
	Status string      `json:"status"`
	Checks []Check     `json:"checks"`
	Disks  []DiskUsage `json:"disks,omitempty"`
}

// DeliveryEvent is one per-recipient delivery result from the mail log.
type DeliveryEvent struct {
	At        time.Time `json:"at"`
	QueueID   string    `json:"queue_id"`
	Recipient string    `json:"recipient"`
	Status    string    `json:"status"` // delivered, deferred or bounced
	Detail    string    `json:"detail,omitempty"`
}

// FlexInt decodes a JSON value that Postfix may emit either as a number or as
// a string. The postqueue(1) manual says members are strings "unless indicated
// otherwise", and the numeric members are not marked, so both are accepted.
type FlexInt int64

// UnmarshalJSON implements json.Unmarshaler.
func (f *FlexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid integer %q: %w", s, err)
	}
	*f = FlexInt(n)
	return nil
}

// FlexBool decodes a JSON boolean that may arrive as a boolean or a string.
type FlexBool bool

// UnmarshalJSON implements json.Unmarshaler.
func (f *FlexBool) UnmarshalJSON(b []byte) error {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(string(b)), `"`)) {
	case "true", "1", "yes":
		*f = true
	case "false", "0", "no", "", "null":
		*f = false
	default:
		return fmt.Errorf("invalid boolean %q", string(b))
	}
	return nil
}
