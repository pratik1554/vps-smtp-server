// Package dnsrec renders the DNS records a sending domain needs and verifies
// that they are published correctly.
package dnsrec

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/dkim"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

// Record is one DNS record to publish.
type Record struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
	Note  string `json:"note,omitempty"`
}

// Check is the outcome of one verification.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// resolver is the subset of net.Resolver used here, so that tests can supply a
// fake.
type resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// Records returns everything that must be published for a domain.
func Records(domain, host, ip string, d model.Domain) []Record {
	domain = model.NormalizeDomain(domain)
	out := make([]Record, 0, 6)

	if ip != "" {
		out = append(out, Record{
			Type: "A", Name: host, Value: ip, TTL: 300,
			Note: "the address must have a PTR record pointing back at this hostname",
		})
	}
	out = append(out, Record{
		Type: "MX", Name: domain, Value: "10 " + host, TTL: 300,
		Note: "bounce notifications and DMARC reports are delivered here",
	})

	spf := "v=spf1 mx"
	if ip != "" {
		spf += " ip4:" + ip
	}
	spf += " -all"
	out = append(out, Record{
		Type: "TXT", Name: domain, Value: spf, TTL: 300,
		Note: "hard fail: nothing else may send as this domain",
	})

	if k := d.ActiveKey(); k != nil {
		out = append(out, Record{
			Type: "TXT", Name: k.Selector + "._domainkey." + domain, Value: k.DNSTxt, TTL: 300,
			Note: "active DKIM key",
		})
	}
	if k := d.PendingKey(); k != nil {
		out = append(out, Record{
			Type: "TXT", Name: k.Selector + "._domainkey." + domain, Value: k.DNSTxt, TTL: 300,
			Note: "pending DKIM key: publish it, wait for it to propagate, then activate",
		})
	}

	out = append(out, Record{
		Type: "TXT", Name: "_dmarc." + domain,
		Value: "v=DMARC1; p=none; rua=mailto:dmarc@" + domain + "; adkim=r; aspf=r", TTL: 300,
		Note: "monitoring only; tighten to quarantine and then reject after a few weeks of clean reports",
	})
	return out
}

// Verify checks that the records for a domain are published and correct.
func Verify(ctx context.Context, r resolver, domain, host, ip string, d model.Domain) []Check {
	domain = model.NormalizeDomain(domain)
	checks := []Check{}

	if ip != "" {
		addrs, err := r.LookupHost(ctx, host)
		found := false
		for _, a := range addrs {
			if a == ip {
				found = true
			}
		}
		detail := fmt.Sprintf("%s resolves to %s", host, strings.Join(addrs, ", "))
		if err != nil {
			detail = err.Error()
		}
		checks = append(checks, Check{Name: "A", OK: found, Detail: detail})
	}

	if mxs, err := r.LookupMX(ctx, domain); err != nil {
		checks = append(checks, Check{Name: "MX", OK: false, Detail: err.Error()})
	} else {
		found := false
		names := make([]string, 0, len(mxs))
		for _, mx := range mxs {
			name := strings.TrimSuffix(mx.Host, ".")
			names = append(names, fmt.Sprintf("%d %s", mx.Pref, name))
			if strings.EqualFold(name, host) {
				found = true
			}
		}
		checks = append(checks, Check{
			Name:   "MX",
			OK:     found,
			Detail: fmt.Sprintf("%s MX: %s", domain, strings.Join(names, ", ")),
		})
	}

	if txts, err := txtCandidates(ctx, r, domain); err != nil {
		checks = append(checks, Check{Name: "SPF", OK: false, Detail: err.Error()})
	} else {
		ok, detail := checkSPF(txts, ip)
		checks = append(checks, Check{Name: "SPF", OK: ok, Detail: detail})
	}

	if k := d.ActiveKey(); k == nil {
		checks = append(checks, Check{Name: "DKIM", OK: false, Detail: "no active key for this domain"})
	} else {
		name := k.Selector + "._domainkey." + domain
		txts, err := txtCandidates(ctx, r, name)
		if err != nil {
			checks = append(checks, Check{Name: "DKIM", OK: false, Detail: err.Error()})
		} else {
			want := dkim.PublicKeyFromRecord(k.DNSTxt)
			ok := false
			detail := "no DKIM record at " + name
			for _, t := range txts {
				got := dkim.PublicKeyFromRecord(t)
				if got == "" {
					continue
				}
				if got == want {
					ok = true
					detail = "published key matches the signing key"
					break
				}
				detail = "published key does not match the signing key"
			}
			checks = append(checks, Check{Name: "DKIM", OK: ok, Detail: detail})
		}
	}

	if txts, err := txtCandidates(ctx, r, "_dmarc."+domain); err != nil {
		checks = append(checks, Check{Name: "DMARC", OK: false, Detail: err.Error()})
	} else {
		ok := false
		detail := "no DMARC record at _dmarc." + domain
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
				ok = true
				detail = strings.TrimSpace(t)
				break
			}
		}
		checks = append(checks, Check{Name: "DMARC", OK: ok, Detail: detail})
	}

	if ip != "" {
		names, err := r.LookupAddr(ctx, ip)
		if err != nil {
			checks = append(checks, Check{Name: "PTR", OK: false, Detail: err.Error()})
		} else {
			found := false
			for _, n := range names {
				if strings.EqualFold(strings.TrimSuffix(n, "."), host) {
					found = true
				}
			}
			checks = append(checks, Check{
				Name:   "PTR",
				OK:     found,
				Detail: fmt.Sprintf("%s resolves to %s", ip, strings.Join(names, ", ")),
			})
		}
	}

	return checks
}

// txtCandidates returns the TXT strings of a name, plus their concatenation.
// A long record such as a 2048-bit DKIM key is split into several strings by
// most DNS servers, and only the concatenation is the real value.
func txtCandidates(ctx context.Context, r resolver, name string) ([]string, error) {
	all, err := r.LookupTXT(ctx, name)
	if err != nil {
		return nil, err
	}
	out := append([]string(nil), all...)
	if len(all) > 1 {
		out = append(out, strings.Join(all, ""))
	}
	return out, nil
}

func checkSPF(txts []string, ip string) (bool, string) {
	for _, t := range txts {
		value := strings.TrimSpace(t)
		if !strings.HasPrefix(strings.ToLower(value), "v=spf1") {
			continue
		}
		lower := strings.ToLower(value)
		ok := strings.Contains(lower, " mx") || strings.HasSuffix(lower, " mx")
		if ip != "" && strings.Contains(lower, "ip4:"+ip) {
			ok = true
		}
		if ok {
			return true, value
		}
		return false, "SPF record does not authorise this server: " + value
	}
	return false, "no SPF record found"
}
