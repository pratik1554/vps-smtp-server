// Package config loads the runtime configuration of both binaries from the
// environment. The stack is configured entirely through environment variables
// so that Docker Compose, the installer and the tests all use one mechanism.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agent"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

// EnvFile is the file the mail container's entrypoint writes for the
// Postfix pipe transports. Postfix runs pipe commands with a minimal
// environment, so deliver and sink cannot rely on the container environment
// reaching them; they read their configuration from this file instead.
const EnvFile = "/etc/vps-smtp/agent.env"

// LoadEnvFile sets any unset environment variables from a KEY=value file.
// A missing file is not an error: the caller may already have a complete
// process environment, which is the case when running outside Postfix.
func LoadEnvFile(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if _, alreadySet := os.LookupEnv(key); alreadySet {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func envString(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func envRequired(name string) (string, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	return v, nil
}

func envInt(name string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", name, err)
	}
	return n, nil
}

func envFloat(name string, def float64) (float64, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be a number: %w", name, err)
	}
	return f, nil
}

func envBool(name string, def bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "":
		return def, nil
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", name)
	}
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration such as 30s: %w", name, err)
	}
	return d, nil
}

func envPercentage(name string, def float64) (float64, error) {
	v, err := envFloat(name, def)
	if err != nil {
		return 0, err
	}
	if !(v > 0 && v <= 100) {
		return 0, fmt.Errorf("%s must be greater than 0 and at most 100", name)
	}
	return v, nil
}

// Admin is the configuration of the admin API and policy service.
type Admin struct {
	APIListen             string
	PolicyListen          string
	StateDir              string
	AdminToken            string
	InternalToken         string
	AgentURL              string
	AgentToken            string
	SMTPHostname          string
	PrimaryDomain         string
	PublicIP              string
	SelectorPrefix        string
	DefaultQuota          model.Quota
	RetentionDays         int
	RateLimitPerMinute    int
	BounceCorrelationDays int
	DiskWarnPercent       float64
	WebhookTimeout        time.Duration
	WebhookMaxAttempts    int
	WebhookRetryBase      time.Duration
	WebhookRetryMax       time.Duration
}

// LoadAdmin reads the admin API configuration.
func LoadAdmin() (Admin, error) {
	var c Admin
	var err error

	if c.AdminToken, err = envRequired("ADMIN_TOKEN"); err != nil {
		return c, err
	}
	if c.InternalToken, err = envRequired("INTERNAL_TOKEN"); err != nil {
		return c, err
	}
	if c.AgentToken, err = envRequired("AGENT_TOKEN"); err != nil {
		return c, err
	}
	if c.SMTPHostname, err = envRequired("SMTP_HOSTNAME"); err != nil {
		return c, err
	}
	if c.PrimaryDomain, err = envRequired("PRIMARY_DOMAIN"); err != nil {
		return c, err
	}

	c.APIListen = envString("API_LISTEN", "127.0.0.1:8080")
	c.PolicyListen = envString("POLICY_LISTEN", "127.0.0.1:9090")
	c.StateDir = envString("STATE_DIR", "/var/lib/vps-smtp/admin")
	c.AgentURL = envString("AGENT_URL", "http://127.0.0.1:9081")
	c.PublicIP = envString("PUBLIC_IP", "")
	c.SelectorPrefix = envString("DKIM_SELECTOR_PREFIX", "s")

	limit, err := envInt("DEFAULT_DAILY_LIMIT", 500)
	if err != nil {
		return c, err
	}
	rampStart, err := envInt("DEFAULT_RAMP_START", 50)
	if err != nil {
		return c, err
	}
	rampGrowth, err := envFloat("DEFAULT_RAMP_GROWTH", 1.5)
	if err != nil {
		return c, err
	}
	c.DefaultQuota = model.Quota{
		DailyLimit: limit,
		RampStart:  rampStart,
		RampGrowth: rampGrowth,
		RampCap:    limit,
	}

	if c.RetentionDays, err = envInt("RETENTION_DAYS", 30); err != nil {
		return c, err
	}
	if c.RetentionDays < 0 {
		return c, fmt.Errorf("RETENTION_DAYS must not be negative")
	}
	if c.RateLimitPerMinute, err = envInt("API_RATE_LIMIT_PER_MINUTE", 300); err != nil {
		return c, err
	}
	if c.RateLimitPerMinute < 0 {
		return c, fmt.Errorf("API_RATE_LIMIT_PER_MINUTE must not be negative")
	}
	if c.BounceCorrelationDays, err = envInt("BOUNCE_CORRELATION_DAYS", 30); err != nil {
		return c, err
	}
	if c.BounceCorrelationDays < 0 {
		return c, fmt.Errorf("BOUNCE_CORRELATION_DAYS must not be negative")
	}
	if c.DiskWarnPercent, err = envPercentage("DISK_WARN_PERCENT", 85); err != nil {
		return c, err
	}
	if c.WebhookTimeout, err = envDuration("WEBHOOK_TIMEOUT", 10*time.Second); err != nil {
		return c, err
	}
	if c.WebhookTimeout <= 0 || c.WebhookTimeout > 60*time.Second {
		return c, fmt.Errorf("WEBHOOK_TIMEOUT must be greater than 0 and at most 60s")
	}
	if c.WebhookMaxAttempts, err = envInt("WEBHOOK_MAX_ATTEMPTS", 8); err != nil {
		return c, err
	}
	if c.WebhookMaxAttempts < 1 || c.WebhookMaxAttempts > 50 {
		return c, fmt.Errorf("WEBHOOK_MAX_ATTEMPTS must be between 1 and 50")
	}
	if c.WebhookRetryBase, err = envDuration("WEBHOOK_RETRY_BASE", 15*time.Second); err != nil {
		return c, err
	}
	if c.WebhookRetryMax, err = envDuration("WEBHOOK_RETRY_MAX", 6*time.Hour); err != nil {
		return c, err
	}
	if c.WebhookRetryBase <= 0 {
		return c, fmt.Errorf("WEBHOOK_RETRY_BASE must be greater than 0")
	}
	if c.WebhookRetryMax < c.WebhookRetryBase {
		return c, fmt.Errorf("WEBHOOK_RETRY_MAX must be at least WEBHOOK_RETRY_BASE")
	}
	return c, nil
}

// LoadAgent reads the mail agent configuration.
func LoadAgent() (agent.Config, error) {
	var c agent.Config
	var err error

	if c.Token, err = envRequired("AGENT_TOKEN"); err != nil {
		return c, err
	}
	if c.InternalToken, err = envRequired("INTERNAL_TOKEN"); err != nil {
		return c, err
	}
	if c.TLSHost, err = envRequired("SMTP_HOSTNAME"); err != nil {
		return c, err
	}

	c.Listen = envString("AGENT_LISTEN", "127.0.0.1:9081")
	c.StateDir = envString("AGENT_STATE_DIR", "/var/lib/vps-smtp/mail")
	c.PostfixDir = envString("POSTFIX_DIR", "/etc/postfix")
	c.PostfixQueue = envString("POSTFIX_QUEUE", "/var/spool/postfix")
	c.DovecotUsers = envString("DOVECOT_USERS", "/etc/dovecot/users")
	c.RspamdConfDir = envString("RSPAMD_CONF_DIR", "/etc/rspamd")
	c.RspamdAddr = envString("RSPAMD_ADDR", "127.0.0.1:11332")
	c.DKIMDir = envString("DKIM_DIR", "/var/lib/rspamd/dkim")
	c.MailLog = envString("MAIL_LOG", "/var/log/mail/mail.log")
	c.CaddyDataDir = envString("CADDY_DATA_DIR", "/caddy-data")
	c.TLSDir = envString("TLS_DIR", "/etc/postfix/tls")
	c.RspamdUser = envString("RSPAMD_USER", "_rspamd")
	c.RspamdGroup = envString("RSPAMD_GROUP", "_rspamd")
	c.AdminAPIURL = envString("ADMIN_API_URL", "http://127.0.0.1:8080")
	c.SinkDir = envString("SINK_DIR", "/var/log/mail/sink")

	if c.CertInterval, err = envDuration("CERT_SYNC_INTERVAL", 30*time.Second); err != nil {
		return c, err
	}
	if c.TestMode, err = envBool("SMTP_TEST_MODE", false); err != nil {
		return c, err
	}
	if c.DiskWarnPercent, err = envPercentage("DISK_WARN_PERCENT", 85); err != nil {
		return c, err
	}
	return c, nil
}
