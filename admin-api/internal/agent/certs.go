package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
	"github.com/pratik1554/vps-smtp-server/admin-api/internal/fsutil"
)

// CertWatch keeps the certificate Postfix serves in sync with the one Caddy
// obtained. Caddy is the only ACME client in this stack; it stores certificates
// under <storage>/certificates/<ca>/<host>/<host>.crt, and this loop copies the
// current one into place and reloads Postfix when it changes.
func (a *Agent) CertWatch(ctx context.Context) {
	if a.cfg.TestMode {
		a.log.Info("test mode: certificate synchronisation is disabled")
		return
	}
	ticker := time.NewTicker(a.cfg.CertInterval)
	defer ticker.Stop()

	a.syncCert(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.syncCert(ctx)
		}
	}
}

func (a *Agent) syncCert(ctx context.Context) {
	crtPath, keyPath := a.findCert()
	if crtPath == "" {
		a.log.Warn("no certificate for the mail host in Caddy storage yet",
			"host", a.cfg.TLSHost, "dir", a.cfg.CaddyDataDir)
		return
	}
	crt, err := os.ReadFile(crtPath)
	if err != nil {
		a.log.Error("cannot read certificate", "path", crtPath, "err", err)
		return
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		a.log.Error("cannot read private key", "path", keyPath, "err", err)
		return
	}

	target := filepath.Join(a.cfg.TLSDir, "mail.crt")
	same, err := fsutil.SameContent(target, crt)
	if err != nil {
		a.log.Error("cannot compare certificates", "err", err)
		return
	}
	if same {
		return
	}

	if err := fsutil.WriteFileAtomic(target, crt, 0o644); err != nil {
		a.log.Error("cannot install certificate", "err", err)
		return
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(a.cfg.TLSDir, "mail.key"), key, 0o600); err != nil {
		a.log.Error("cannot install private key", "err", err)
		return
	}
	a.log.Info("installed a new TLS certificate", "host", a.cfg.TLSHost, "source", crtPath)

	if err := a.reloadPostfix(ctx); err != nil {
		a.log.Error("postfix reload after certificate change failed", "err", err)
	}
}

// findCert returns the newest certificate and key Caddy holds for the mail
// host, or empty strings when there is none yet.
func (a *Agent) findCert() (crtPath, keyPath string) {
	pattern := filepath.Join(a.cfg.CaddyDataDir, "certificates", "*", a.cfg.TLSHost, a.cfg.TLSHost+".crt")
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return "", ""
	}
	type candidate struct {
		path    string
		modTime time.Time
	}
	candidates := make([]candidate, 0, len(matches))
	for _, m := range matches {
		info, err := os.Stat(m)
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{path: m, modTime: info.ModTime()})
	}
	if len(candidates) == 0 {
		return "", ""
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].modTime.After(candidates[j].modTime)
	})
	crtPath = candidates[0].path
	keyPath = strings.TrimSuffix(crtPath, ".crt") + ".key"
	if _, err := os.Stat(keyPath); err != nil {
		return "", ""
	}
	return crtPath, keyPath
}

// certificateCheck reports whether Postfix has a usable certificate. A
// self-signed certificate is reported as healthy with a note: it is the
// temporary certificate the entrypoint generates while Caddy is still
// provisioning, and failing the health check would only restart the container.
func (a *Agent) certificateCheck() agentapi.Check {
	const name = "tls-certificate"

	data, err := os.ReadFile(filepath.Join(a.cfg.TLSDir, "mail.crt"))
	if err != nil {
		return agentapi.Check{Name: name, OK: false, Detail: err.Error()}
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return agentapi.Check{Name: name, OK: false, Detail: "not a PEM certificate"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return agentapi.Check{Name: name, OK: false, Detail: err.Error()}
	}

	detail := "expires " + cert.NotAfter.UTC().Format(time.RFC3339)
	if cert.Issuer.String() == cert.Subject.String() {
		detail += " (self-signed, waiting for Caddy)"
	}
	if time.Now().After(cert.NotAfter) {
		return agentapi.Check{Name: name, OK: false, Detail: "expired, " + detail}
	}
	return agentapi.Check{Name: name, OK: true, Detail: detail}
}

// SelfSign writes a short-lived self-signed certificate for host into dir. It
// is the fallback that keeps Postfix from starting with TLS disabled, and the
// certificate the integration tests use.
func SelfSign(host, dir string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host, Organization: []string{"vps-smtp-server"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}

	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := fsutil.WriteFileAtomic(filepath.Join(dir, "mail.crt"), crtPEM, 0o644); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, "mail.key"), keyPEM, 0o600)
}
