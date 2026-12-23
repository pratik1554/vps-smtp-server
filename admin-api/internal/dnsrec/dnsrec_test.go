package dnsrec

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/model"
)

type fakeResolver struct {
	hosts map[string][]string
	mx    map[string][]*net.MX
	txt   map[string][]string
	ptr   map[string][]string
}

func (f *fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if v, ok := f.hosts[host]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if v, ok := f.mx[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := f.ptr[addr]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}

func testDomain() model.Domain {
	return model.Domain{
		Name: "example.com",
		Keys: []model.DKIMKey{{
			Selector: "s202612",
			DNSTxt:   "v=DKIM1; k=rsa; p=PUBLICKEY",
			Active:   true,
		}},
	}
}

func goodResolver() *fakeResolver {
	return &fakeResolver{
		hosts: map[string][]string{"mail.example.com": {"203.0.113.10"}},
		mx:    map[string][]*net.MX{"example.com": {{Host: "mail.example.com.", Pref: 10}}},
		txt: map[string][]string{
			"example.com":                    {"v=spf1 mx ip4:203.0.113.10 -all"},
			"s202612._domainkey.example.com": {"v=DKIM1; k=rsa; p=PUBLICKEY"},
			"_dmarc.example.com":             {"v=DMARC1; p=none; rua=mailto:dmarc@example.com"},
		},
		ptr: map[string][]string{"203.0.113.10": {"mail.example.com."}},
	}
}

func TestRecords(t *testing.T) {
	records := Records("example.com", "mail.example.com", "203.0.113.10", testDomain())
	byName := map[string]Record{}
	for _, r := range records {
		byName[r.Type+"/"+r.Name] = r
	}

	if got := byName["A/mail.example.com"]; got.Value != "203.0.113.10" {
		t.Errorf("A record = %q", got.Value)
	}
	if got := byName["MX/example.com"]; got.Value != "10 mail.example.com" {
		t.Errorf("MX record = %q", got.Value)
	}

	spf := byName["TXT/example.com"].Value
	if !strings.HasPrefix(spf, "v=spf1") || !strings.Contains(spf, "ip4:203.0.113.10") || !strings.HasSuffix(spf, "-all") {
		t.Errorf("SPF record = %q", spf)
	}
	if got := byName["TXT/s202612._domainkey.example.com"]; got.Value != "v=DKIM1; k=rsa; p=PUBLICKEY" {
		t.Errorf("DKIM record = %q", got.Value)
	}
	if got := byName["TXT/_dmarc.example.com"]; !strings.HasPrefix(got.Value, "v=DMARC1; p=none") {
		t.Errorf("DMARC record = %q", got.Value)
	}
}

func TestRecordsWithoutPublicIP(t *testing.T) {
	records := Records("example.com", "mail.example.com", "", testDomain())
	for _, r := range records {
		if r.Type == "A" {
			t.Fatal("no A record should be emitted without a public IP")
		}
	}
}

func TestVerifyEverythingPublished(t *testing.T) {
	checks := Verify(context.Background(), goodResolver(), "example.com", "mail.example.com", "203.0.113.10", testDomain())
	if len(checks) != 6 {
		t.Fatalf("got %d checks, want 6: %+v", len(checks), checks)
	}
	for _, c := range checks {
		if !c.OK {
			t.Errorf("check %s failed: %s", c.Name, c.Detail)
		}
	}
}

func TestVerifyDetectsWrongKey(t *testing.T) {
	r := goodResolver()
	r.txt["s202612._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=SOMEONEELSESKEY"}

	checks := Verify(context.Background(), r, "example.com", "mail.example.com", "203.0.113.10", testDomain())
	for _, c := range checks {
		if c.Name != "DKIM" {
			continue
		}
		if c.OK {
			t.Fatal("a published key that does not match the signing key must fail")
		}
		if !strings.Contains(c.Detail, "does not match") {
			t.Errorf("unexpected detail: %q", c.Detail)
		}
		return
	}
	t.Fatal("no DKIM check was performed")
}

func TestVerifyJoinsSplitTXTRecord(t *testing.T) {
	r := goodResolver()
	// A 2048-bit DKIM record is longer than 255 characters, so DNS servers
	// return it as several strings that only mean something together.
	r.txt["s202612._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=PUBLI", "CKEY"}

	checks := Verify(context.Background(), r, "example.com", "mail.example.com", "203.0.113.10", testDomain())
	for _, c := range checks {
		if c.Name == "DKIM" && !c.OK {
			t.Fatalf("split record was not reassembled: %s", c.Detail)
		}
	}
}

func TestVerifyReportsMissingRecords(t *testing.T) {
	checks := Verify(context.Background(), &fakeResolver{}, "example.com", "mail.example.com", "203.0.113.10", testDomain())
	if len(checks) == 0 {
		t.Fatal("expected checks")
	}
	for _, c := range checks {
		if c.OK {
			t.Errorf("check %s passed against an empty resolver", c.Name)
		}
	}
}
