// Package dkim generates and inspects RSA DKIM keys and renders the DNS record
// that publishes the public half.
package dkim

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// KeyBits is the RSA modulus size. 2048 bits is the size Gmail, Yahoo and
// Microsoft expect; 1024 is no longer accepted by some receivers.
const KeyBits = 2048

// Key is a generated DKIM key pair.
type Key struct {
	PrivatePEM  []byte
	DNSTxt      string
	Fingerprint string
}

// Generate creates a new RSA key pair in PKCS#8 PEM form, which is the format
// "rspamadm dkim_keygen" writes and Rspamd reads.
func Generate() (*Key, error) {
	priv, err := rsa.GenerateKey(rand.Reader, KeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	txt, fp, err := record(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Key{
		PrivatePEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		DNSTxt:      txt,
		Fingerprint: fp,
	}, nil
}

// Load derives the DNS record and fingerprint from a PEM private key on disk.
// It accepts both PKCS#8 ("PRIVATE KEY") and PKCS#1 ("RSA PRIVATE KEY").
func Load(privPEM []byte) (dnsTxt, fingerprint string, err error) {
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return "", "", errors.New("no PEM block in key file")
	}
	var pub *rsa.PublicKey
	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return "", "", fmt.Errorf("parse pkcs8 key: %w", err)
		}
		rk, ok := key.(*rsa.PrivateKey)
		if !ok {
			return "", "", errors.New("dkim keys must be rsa")
		}
		pub = &rk.PublicKey
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return "", "", fmt.Errorf("parse pkcs1 key: %w", err)
		}
		pub = &key.PublicKey
	default:
		return "", "", fmt.Errorf("unsupported pem block %q", block.Type)
	}
	return record(pub)
}

func record(pub *rsa.PublicKey) (dnsTxt, fingerprint string, err error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der),
		hex.EncodeToString(sum[:]), nil
}

// PublicKeyFromRecord extracts the base64 public key from a DKIM TXT record.
// It tolerates the whitespace that DNS providers insert when they split a long
// record into several strings.
func PublicKeyFromRecord(txt string) string {
	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		if v, ok := strings.CutPrefix(part, "p="); ok {
			return strings.Join(strings.Fields(v), "")
		}
	}
	return ""
}
