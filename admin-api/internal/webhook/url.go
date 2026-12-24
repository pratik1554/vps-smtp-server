// Package webhook implements SSRF-safe outbound webhook delivery: durable
// retries, HMAC-SHA256 request signing, URL validation and the background
// worker that drains the outbox stored in SQLite.
package webhook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrBlockedAddress is returned when a webhook target resolves to a
// non-public address.
var ErrBlockedAddress = errors.New("webhook target resolves to a non-public address")

// ValidateEndpointURL checks that a webhook URL is an HTTPS URL without
// embedded credentials or a fragment, and that an IP literal is public. It
// does not perform DNS resolution: the worker resolves and checks every
// address again immediately before dialing, which also defeats DNS rebinding.
func ValidateEndpointURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("url is required")
	}
	if len(raw) > 2048 {
		return errors.New("url must be at most 2048 characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return errors.New("webhook url must use https")
	}
	if u.Opaque != "" {
		return errors.New("webhook url must be an absolute https url")
	}
	if u.Host == "" {
		return errors.New("webhook url must include a hostname")
	}
	if u.User != nil {
		return errors.New("webhook url must not contain credentials")
	}
	if u.Fragment != "" {
		return errors.New("webhook url must not contain a fragment")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return errors.New("webhook url must include a hostname")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("webhook url has an invalid port")
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !IsPublicIP(ip) {
			return errors.New("webhook url must point at a public internet address")
		}
		return nil
	}
	if err := validatePublicHostname(host); err != nil {
		return err
	}
	return nil
}

func validatePublicHostname(host string) error {
	if len(host) > 253 {
		return errors.New("webhook hostname is too long")
	}
	if !strings.Contains(host, ".") {
		return errors.New("webhook hostname must be fully qualified")
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa"} {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return errors.New("webhook hostname must be a public internet hostname")
		}
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return errors.New("webhook hostname has an invalid label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("webhook hostname has an invalid label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return errors.New("webhook hostname must use ASCII letters, digits and hyphens")
			}
		}
	}
	return nil
}

// IsPublicIP reports whether an address is safe to dial for a webhook. It
// rejects loopback, private, link-local, multicast, unspecified, carrier-grade
// NAT, documentation and other special-use ranges, after unmapping IPv4-in-
// IPv6 addresses.
func IsPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		switch {
		case b[0] == 0:
			return false
		case b[0] >= 224: // multicast and reserved
			return false
		case b[0] == 100 && b[1] >= 64 && b[1] <= 127: // 100.64.0.0/10
			return false
		case b[0] == 192 && b[1] == 0 && b[2] == 0: // 192.0.0.0/24
			return false
		case b[0] == 192 && b[1] == 0 && b[2] == 2: // 192.0.2.0/24
			return false
		case b[0] == 198 && (b[1] == 18 || b[1] == 19): // 198.18.0.0/15
			return false
		case b[0] == 198 && b[1] == 51 && b[2] == 100: // 198.51.100.0/24
			return false
		case b[0] == 203 && b[1] == 0 && b[2] == 113: // 203.0.113.0/24
			return false
		}
	}
	if ip.Is6() {
		b := ip.As16()
		if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8 { // 2001:db8::/32
			return false
		}
	}
	return true
}

func safeDialContext(ctx context.Context, network, addr string, dialer *net.Dialer, allowPrivate bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		if !allowPrivate && !IsPublicIP(ip) {
			return nil, ErrBlockedAddress
		}
		addrs = []netip.Addr{ip}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("webhook hostname %q resolved to no addresses", host)
		}
		seen := map[netip.Addr]bool{}
		for _, ip := range ips {
			ip = ip.Unmap()
			if seen[ip] {
				continue
			}
			seen[ip] = true
			if !allowPrivate && !IsPublicIP(ip) {
				return nil, ErrBlockedAddress
			}
			addrs = append(addrs, ip)
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("no address to dial")
	}
	var lastErr error
	for _, ip := range addrs {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewHTTPClient builds the production webhook client. Proxies are disabled so
// a proxy environment variable cannot bypass the address checks, redirects
// are never followed, and every dial resolves the target and verifies it is
// public immediately before connecting.
func NewHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return safeDialContext(ctx, network, addr, &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}, false)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          16,
		ForceAttemptHTTP2:     false,
	}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: noRedirect}
}
