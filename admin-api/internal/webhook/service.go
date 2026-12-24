package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/store"
)

// Options configures the webhook worker. Zero values select production
// defaults. AllowPrivate and HTTPClient exist for tests; production wiring
// leaves them unset.
type Options struct {
	Timeout      time.Duration
	MaxAttempts  int
	RetryBase    time.Duration
	RetryMax     time.Duration
	PollInterval time.Duration
	Lease        time.Duration
	AllowPrivate bool
	HTTPClient   *http.Client
	Now          func() time.Time
}

const (
	defaultTimeout      = 10 * time.Second
	defaultMaxAttempts  = 8
	defaultRetryBase    = 15 * time.Second
	defaultRetryMax     = 6 * time.Hour
	defaultPollInterval = 2 * time.Second
	defaultLease        = 2 * time.Minute
	maxErrorChars       = 500
)

// Service owns the durable webhook outbox and its background delivery worker.
type Service struct {
	st  *store.Store
	log *slog.Logger
	now func() time.Time

	wake      chan struct{}
	processMu sync.Mutex
	client    *http.Client
	opts      Options
}

// NewService builds the webhook service.
func NewService(st *store.Store, log *slog.Logger, opts Options) *Service {
	if log == nil {
		log = slog.Default()
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaultMaxAttempts
	}
	if opts.RetryBase <= 0 {
		opts.RetryBase = defaultRetryBase
	}
	if opts.RetryMax <= 0 {
		opts.RetryMax = defaultRetryMax
	}
	if opts.RetryMax < opts.RetryBase {
		opts.RetryMax = opts.RetryBase
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultPollInterval
	}
	if opts.Lease <= 0 {
		opts.Lease = defaultLease
	}
	if opts.Lease < opts.Timeout+10*time.Second {
		opts.Lease = opts.Timeout + 10*time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	client := opts.HTTPClient
	if client == nil {
		client = NewHTTPClient(opts.Timeout)
	} else {
		clone := *client
		clone.CheckRedirect = noRedirect
		client = &clone
	}
	return &Service{
		st:     st,
		log:    log,
		now:    opts.Now,
		wake:   make(chan struct{}, 1),
		client: client,
		opts:   opts,
	}
}

// Notify wakes the worker so a newly queued delivery is attempted at once.
func (s *Service) Notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run drains the outbox until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(s.opts.PollInterval)
	defer ticker.Stop()
	for {
		s.ProcessOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		}
	}
}

// Emit creates an event envelope and queues one delivery for every enabled
// endpoint subscribed to it.
func (s *Service) Emit(eventType string, data any) error {
	eventType = strings.ToLower(strings.TrimSpace(eventType))
	if eventType == "" {
		return errors.New("webhook event type is required")
	}
	evt := model.WebhookEvent{
		ID:        store.NewPrefixedID("evt"),
		Type:      eventType,
		CreatedAt: s.now().UTC(),
		Data:      data,
	}
	queued, err := s.st.FanoutWebhookEvent(evt)
	if err != nil {
		return err
	}
	if queued > 0 {
		s.Notify()
	}
	return nil
}

// EnqueueTest queues a webhook.test event for one endpoint regardless of its
// subscriptions.
func (s *Service) EnqueueTest(ep model.WebhookEndpoint) (model.WebhookDelivery, error) {
	evt := model.WebhookEvent{
		ID:        store.NewPrefixedID("evt"),
		Type:      model.EventWebhookTest,
		CreatedAt: s.now().UTC(),
		Data: map[string]any{
			"message":      "This is a test event from vps-smtp-server.",
			"webhook_id":   ep.ID,
			"webhook_name": ep.Name,
		},
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return model.WebhookDelivery{}, err
	}
	d, err := s.st.EnqueueWebhookDelivery(ep.ID, evt.ID, evt.Type, payload)
	if err != nil {
		return model.WebhookDelivery{}, err
	}
	s.Notify()
	return d, nil
}

// ProcessOnce claims and sends all deliveries that are due now. It returns how
// many attempts were made. Running it directly is useful in tests; Run calls
// it in a loop.
func (s *Service) ProcessOnce(ctx context.Context) int {
	s.processMu.Lock()
	defer s.processMu.Unlock()

	attempted := 0
	for {
		if ctx.Err() != nil {
			return attempted
		}
		now := s.now().UTC()
		batch := s.st.ClaimDueWebhookDeliveries(now, s.opts.Lease, 20)
		if len(batch) == 0 {
			return attempted
		}
		for _, d := range batch {
			if ctx.Err() != nil {
				return attempted
			}
			ep, ok := s.st.WebhookEndpoint(d.WebhookID)
			if !ok {
				continue
			}
			s.deliver(ctx, ep, d)
			attempted++
		}
	}
}

func (s *Service) deliver(ctx context.Context, ep model.WebhookEndpoint, d model.WebhookDelivery) {
	if len(d.Payload) == 0 {
		s.finishFailure(d, 0, "stored payload is empty", 0)
		return
	}
	attemptNo := d.Attempts + 1
	sentAt := s.now().UTC()
	sig := Sign(ep.Secret, sentAt.Unix(), d.Payload)

	reqCtx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, ep.URL, bytes.NewReader(d.Payload))
	if err != nil {
		s.finishFailure(d, 0, sanitizeError(err.Error()), 0)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set(HeaderEvent, d.EventType)
	req.Header.Set(HeaderEventID, d.EventID)
	req.Header.Set(HeaderDelivery, d.ID)
	req.Header.Set(HeaderAttempt, fmt.Sprintf("%d", attemptNo))
	req.Header.Set(HeaderTimestamp, fmt.Sprintf("%d", sentAt.Unix()))
	req.Header.Set(HeaderSignature, sig)

	started := time.Now()
	resp, err := s.client.Do(req)
	duration := time.Since(started)
	if err != nil {
		if ctx.Err() != nil {
			// Shutdown interrupted the send; release the lease so the next
			// process retries immediately.
			now := s.now().UTC()
			_ = s.st.FinishWebhookDelivery(store.WebhookDeliveryResult{
				ID:            d.ID,
				Attempts:      d.Attempts,
				Success:       false,
				Error:         "delivery interrupted by shutdown",
				Duration:      duration,
				NextAttemptAt: now,
				At:            now,
			})
			return
		}
		s.finishFailure(d, 0, sanitizeError(err.Error()), duration)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		now := s.now().UTC()
		if err := s.st.FinishWebhookDelivery(store.WebhookDeliveryResult{
			ID:         d.ID,
			Attempts:   attemptNo,
			Success:    true,
			StatusCode: resp.StatusCode,
			Duration:   duration,
			At:         now,
		}); err != nil {
			s.log.Error("cannot record webhook success", "webhook_id", ep.ID, "delivery_id", d.ID, "err", err)
		}
		return
	}
	msg := fmt.Sprintf("HTTP %s", resp.Status)
	if snippet := strings.TrimSpace(sanitizeText(string(body))); snippet != "" {
		msg += ": " + snippet
	}
	s.finishFailure(d, resp.StatusCode, msg, duration)
}

func (s *Service) finishFailure(d model.WebhookDelivery, statusCode int, message string, duration time.Duration) {
	attempts := d.Attempts + 1
	now := s.now().UTC()
	next := time.Time{}
	dead := attempts >= s.opts.MaxAttempts
	if !dead {
		next = now.Add(s.backoff(attempts))
	}
	if err := s.st.FinishWebhookDelivery(store.WebhookDeliveryResult{
		ID:            d.ID,
		Attempts:      attempts,
		Success:       false,
		StatusCode:    statusCode,
		Error:         message,
		Duration:      duration,
		NextAttemptAt: next,
		At:            now,
	}); err != nil {
		s.log.Error("cannot record webhook failure", "webhook_id", d.WebhookID, "delivery_id", d.ID, "err", err)
	}
	if dead {
		s.log.Warn("webhook delivery exhausted its retries",
			"webhook_id", d.WebhookID, "delivery_id", d.ID,
			"event", d.EventType, "attempts", attempts, "error", message)
	} else {
		s.log.Debug("webhook attempt failed",
			"webhook_id", d.WebhookID, "delivery_id", d.ID,
			"attempts", attempts, "retry_at", next, "error", message)
	}
}

func (s *Service) backoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := s.opts.RetryBase
	for i := 1; i < attempt; i++ {
		if d >= s.opts.RetryMax/2 {
			return s.opts.RetryMax
		}
		d *= 2
	}
	if d > s.opts.RetryMax {
		return s.opts.RetryMax
	}
	return d
}

func sanitizeText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func sanitizeError(s string) string {
	s = sanitizeText(s)
	if len(s) > maxErrorChars {
		s = s[:maxErrorChars]
	}
	return s
}
