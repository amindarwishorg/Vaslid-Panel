// Package tlsx provides the panel's HTTPS certificates: free Let's Encrypt
// certificates (HTTP-01 / TLS-ALPN-01 via autocert, renewed automatically)
// for the panel and subscription domains, with a self-signed fallback so the
// panel stays reachable by IP during installation.
package tlsx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Manager issues and serves certificates.
type Manager struct {
	S        *store.Store
	AC       *autocert.Manager
	mu       sync.Mutex
	extra    map[string]bool
	fallback *tls.Certificate
	lastErr  map[string]string
}

// New creates a manager caching certificates in cacheDir.
func New(s *store.Store, cacheDir, directoryURL string) *Manager {
	m := &Manager{S: s, extra: map[string]bool{}, lastErr: map[string]string{}}
	m.AC = &autocert.Manager{
		Prompt:      autocert.AcceptTOS,
		Cache:       autocert.DirCache(cacheDir),
		HostPolicy:  m.policy,
		RenewBefore: 30 * 24 * time.Hour,
	}
	if directoryURL != "" {
		m.AC.Client = &acme.Client{DirectoryURL: directoryURL}
	}
	return m
}

func (m *Manager) domains(ctx context.Context) []string {
	out := []string{}
	for _, k := range []string{store.SetPanelDomain, store.SetSubDomain} {
		if d := strings.ToLower(strings.TrimSpace(m.S.Setting(ctx, k))); d != "" && net.ParseIP(d) == nil {
			out = append(out, d)
		}
	}
	// replaced subscription domains in their grace period (apps move over)
	out = append(out, m.S.PrevSubDomains(ctx)...)
	m.mu.Lock()
	for d := range m.extra {
		out = append(out, d)
	}
	m.mu.Unlock()
	return out
}

func (m *Manager) policy(ctx context.Context, host string) error {
	host = strings.ToLower(host)
	for _, d := range m.domains(ctx) {
		if d == host {
			return nil
		}
	}
	return errors.New("host not configured")
}

// TLSConfig returns the server TLS configuration.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1", acme.ALPNProto},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && m.policy(hello.Context(), hello.ServerName) == nil {
				if m.AC.Email == "" {
					m.AC.Email = m.S.Setting(hello.Context(), store.SetACMEEmail)
				}
				c, err := m.AC.GetCertificate(hello)
				if err == nil {
					return c, nil
				}
				m.mu.Lock()
				m.lastErr[hello.ServerName] = err.Error()
				m.mu.Unlock()
			}
			return m.selfSigned()
		},
	}
}

// HTTPHandler serves ACME HTTP-01 challenges and redirects everything else to HTTPS.
func (m *Manager) HTTPHandler() httpHandler { return m.AC.HTTPHandler(nil) }

func (m *Manager) selfSigned() (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fallback != nil {
		return m.fallback, nil
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Vaslid Panel (temporary)"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	m.fallback = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	return m.fallback, nil
}

// Obtain issues (or renews) a certificate for domain now.
func (m *Manager) Obtain(ctx context.Context, domain string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	m.mu.Lock()
	m.extra[domain] = true
	m.mu.Unlock()
	if m.AC.Email == "" {
		m.AC.Email = m.S.Setting(ctx, store.SetACMEEmail)
	}
	hello := &tls.ClientHelloInfo{ServerName: domain, SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, SupportedCurves: []tls.CurveID{tls.CurveP256},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}}
	done := make(chan error, 1)
	go func() {
		_, err := m.AC.GetCertificate(hello)
		done <- err
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		m.mu.Lock()
		if err != nil {
			m.lastErr[domain] = err.Error()
		} else {
			delete(m.lastErr, domain)
		}
		m.mu.Unlock()
		return err
	}
}

func (m *Manager) cached(ctx context.Context, domain string) (certPEM, keyPEM string, leaf *x509.Certificate) {
	data, err := m.AC.Cache.Get(ctx, domain)
	if err != nil {
		return "", "", nil
	}
	var certs, key []byte
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		enc := pem.EncodeToMemory(b)
		if strings.Contains(b.Type, "PRIVATE KEY") {
			key = enc
		} else if b.Type == "CERTIFICATE" {
			if leaf == nil {
				leaf, _ = x509.ParseCertificate(b.Bytes)
			}
			certs = append(certs, enc...)
		}
	}
	return string(certs), string(key), leaf
}

// PanelCert returns the panel domain certificate (PEM chain + key).
func (m *Manager) PanelCert(ctx context.Context) (string, string) {
	d := m.S.Setting(ctx, store.SetPanelDomain)
	if d == "" {
		return "", ""
	}
	c, k, _ := m.cached(ctx, strings.ToLower(d))
	return c, k
}

// Info describes certificates of the configured domains.
func (m *Manager) Info(ctx context.Context) map[string]any {
	out := map[string]any{}
	for _, d := range m.domains(ctx) {
		_, _, leaf := m.cached(ctx, d)
		e := map[string]any{"domain": d, "issued": leaf != nil}
		if leaf != nil {
			e["not_after"] = leaf.NotAfter.Unix()
			e["issuer"] = leaf.Issuer.CommonName
		}
		m.mu.Lock()
		if msg := m.lastErr[d]; msg != "" {
			e["error"] = msg
		}
		m.mu.Unlock()
		out[d] = e
	}
	return out
}
