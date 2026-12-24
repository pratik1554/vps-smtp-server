// Package agentclient is the admin API's client for the mail agent that runs
// inside the mail container.
package agentclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
)

// Client talks to the agent over loopback.
type Client struct {
	base  string
	token string
	hc    *http.Client
}

// New builds a client for the agent at base, authenticating with token.
func New(base, token string) *Client {
	return &Client{
		base:  strings.TrimRight(base, "/"),
		token: token,
		hc:    &http.Client{Timeout: 20 * time.Second},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("agent %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("agent %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return fmt.Errorf("agent %s %s: status %d: %s", method, path, resp.StatusCode, msg)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("agent %s %s: invalid response: %w", method, path, err)
	}
	return nil
}

// Health returns the agent's self report.
func (c *Client) Health(ctx context.Context) (agentapi.Health, error) {
	var h agentapi.Health
	err := c.do(ctx, http.MethodGet, "/v1/health", nil, &h)
	return h, err
}

// EnsureKey asks the agent to create a DKIM key if it does not exist yet.
func (c *Client) EnsureKey(ctx context.Context, domain, selector string) (agentapi.KeyInfo, error) {
	var info agentapi.KeyInfo
	body := map[string]string{"domain": domain, "selector": selector}
	err := c.do(ctx, http.MethodPost, "/v1/dkim/keys", body, &info)
	return info, err
}

// Apply pushes the full desired state.
func (c *Client) Apply(ctx context.Context, st agentapi.State) (agentapi.ApplyResult, error) {
	var res agentapi.ApplyResult
	err := c.do(ctx, http.MethodPut, "/v1/state", st, &res)
	return res, err
}

// Queue returns the Postfix mail queue.
func (c *Client) Queue(ctx context.Context) ([]agentapi.QueueEntry, error) {
	var entries []agentapi.QueueEntry
	err := c.do(ctx, http.MethodGet, "/v1/queue", nil, &entries)
	return entries, err
}

// DeleteQueue removes one message from the queue.
func (c *Client) DeleteQueue(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/queue/"+url.PathEscape(id), nil, nil)
}

// FlushQueue asks Postfix to retry everything in the queue now.
func (c *Client) FlushQueue(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/queue/flush", nil, nil)
}

// Logs returns the last lines of the mail log.
func (c *Client) Logs(ctx context.Context, lines int) ([]string, error) {
	var out struct {
		Lines []string `json:"lines"`
	}
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/logs?lines=%d", lines), nil, &out)
	return out.Lines, err
}

// Delivery returns the delivery results the agent has read from the mail log
// since the previous call.
func (c *Client) Delivery(ctx context.Context, limit int) ([]agentapi.DeliveryEvent, error) {
	var events []agentapi.DeliveryEvent
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/delivery?limit=%d", limit), nil, &events)
	return events, err
}
