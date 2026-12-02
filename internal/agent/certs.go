package agent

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
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// CertManager provides certificate files for TLS inbounds and hysteria.
type CertManager struct {
	Dir      string
	CacheDir string
	Log      *slog.Logger
	mu       sync.Mutex
	acmeFail map[string]time.Time
	acmeErr  map[string]string
	// ACMEDirectory overrides the CA (tests); empty = Let's Encrypt.
	ACMEDirectory string
	// Sync obtains certificates inside Ensure (tests). Otherwise orders run
	// in one background worker (they share port 80) and OnObtained is
	// called after each new certificate so the agent re-applies: an apply
	// never waits for Let's Encrypt. Found on a real node: 8 new domains
	// made one apply take longer than the panel's state timeout.
	Sync       bool
	OnObtained func()
	pending    map[string]bool
	queue      []string
	working    bool
}

// enqueue schedules a background ACME order for domain (c.mu held).
func (c *CertManager) enqueue(domain string) {
	if c.pending == nil {
		c.pending = map[string]bool{}
	}
	if c.pending[domain] {
		return
	}
	c.pending[domain] = true
	c.queue = append(c.queue, domain)
	if !c.working {
		c.working = true
		go c.work()
	}
}

func (c *CertManager) work() {
	for {
		c.mu.Lock()
		if len(c.queue) == 0 {
			c.working = false
			c.mu.Unlock()
			return
		}
		d := c.queue[0]
		c.queue = c.queue[1:]
		c.mu.Unlock()
		cp, kp := c.paths("acme-" + d)
		err := c.obtain(context.Background(), d, cp, kp)
		c.mu.Lock()
		delete(c.pending, d)
		if err != nil {
			c.acmeFail[d] = time.Now()
			c.acmeErr[d] = err.Error()
		} else {
			delete(c.acmeFail, d)
			delete(c.acmeErr, d)
		}
		cb := c.OnObtained
		c.mu.Unlock()
		if c.Log != nil {
			if err != nil {
				c.Log.Warn("acme", "domain", d, "err", err)
			} else {
				c.Log.Info("acme certificate obtained", "domain", d)
			}
		}
		if err == nil && cb != nil {
			cb()
		} else if err != nil && cb != nil {
			// retry when the backoff ends: the re-apply asks again
			time.AfterFunc(10*time.Minute+5*time.Second, cb)
		}
	}
}

var safeNameRe = regexp.MustCompile(`[^A-Za-z0-9.-]`)

func (c *CertManager) paths(name string) (string, string) {
	n := safeNameRe.ReplaceAllString(name, "_")
	return filepath.Join(c.Dir, n+".crt"), filepath.Join(c.Dir, n+".key")
}

// Ensure returns usable certificate/key paths for src.
func (c *CertManager) Ensure(ctx context.Context, src *contract.TLSSource) (string, string, error) {
	if src == nil {
		return "", "", errors.New("no tls source")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch src.Mode {
	case "inline":
		cp, kp := c.paths("inline-" + src.Domain)
		if _, err := writeFileAtomic(cp, []byte(src.CertPEM), 0o644); err != nil {
			return "", "", err
		}
		_, err := writeFileAtomic(kp, []byte(src.KeyPEM), 0o600)
		return cp, kp, err
	case "panel":
		if src.CertPEM == "" {
			return c.selfSigned(src.Domain, errors.New("panel has no certificate yet; using self-signed"))
		}
		cp, kp := c.paths("panel-" + src.Domain)
		if _, err := writeFileAtomic(cp, []byte(src.CertPEM), 0o644); err != nil {
			return "", "", err
		}
		_, err := writeFileAtomic(kp, []byte(src.KeyPEM), 0o600)
		return cp, kp, err
	case "self":
		return c.selfSigned(src.Domain, nil)
	case "acme":
		cp, kp := c.paths("acme-" + src.Domain)
		if valid(cp, 20*24*time.Hour) {
			return cp, kp, nil
		}
		if c.acmeFail == nil {
			c.acmeFail, c.acmeErr = map[string]time.Time{}, map[string]string{}
		}
		if t, ok := c.acmeFail[src.Domain]; ok && time.Since(t) < 10*time.Minute {
			if valid(cp, 0) {
				return cp, kp, nil
			}
			return c.selfSigned(src.Domain, fmt.Errorf("ACME for %s failed (DNS must point to this node and port 80 must be reachable): %s; serving self-signed until retry", src.Domain, c.acmeErr[src.Domain]))
		}
		if !c.Sync {
			c.enqueue(src.Domain)
			if valid(cp, 0) {
				return cp, kp, nil // renewal in the background
			}
			return c.selfSigned(src.Domain, fmt.Errorf("obtaining a Let's Encrypt certificate for %s (in progress; self-signed until then)", src.Domain))
		}
		if err := c.obtain(ctx, src.Domain, cp, kp); err != nil {
			c.acmeFail[src.Domain] = time.Now()
			c.acmeErr[src.Domain] = err.Error()
			if valid(cp, 0) {
				return cp, kp, fmt.Errorf("renewal failed: %w", err)
			}
			return c.selfSigned(src.Domain, fmt.Errorf("ACME for %s failed (DNS must point to this node and port 80 must be free): %w", src.Domain, err))
		}
		return cp, kp, nil
	}
	return "", "", fmt.Errorf("unknown tls mode %q", src.Mode)
}

func valid(certPath string, margin time.Duration) bool {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return false
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	return err == nil && time.Until(crt.NotAfter) > margin
}

func (c *CertManager) selfSigned(domain string, cause error) (string, string, error) {
	cp, kp := c.paths("self-" + domain)
	if valid(cp, 30*24*time.Hour) {
		return cp, kp, cause
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(domain); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{domain}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return "", "", err
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	if _, err := writeFileAtomic(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", err
	}
	_, err = writeFileAtomic(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	if err != nil {
		return "", "", err
	}
	return cp, kp, cause
}

// obtain runs an HTTP-01 ACME order using a temporary listener on :80.
func (c *CertManager) obtain(ctx context.Context, domain, cp, kp string) error {
	m := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(domain), Cache: autocert.DirCache(c.CacheDir)}
	if c.ACMEDirectory != "" {
		m.Client = &acme.Client{DirectoryURL: c.ACMEDirectory}
	}
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		return fmt.Errorf("port 80 unavailable: %w", err)
	}
	srv := &http.Server{Handler: m.HTTPHandler(nil), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	done := make(chan error, 1)
	var crt *tls.Certificate
	go func() {
		var err error
		crt, err = m.GetCertificate(&tls.ClientHelloInfo{ServerName: domain, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, SupportedCurves: []tls.CurveID{tls.CurveP256}, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12}})
		done <- err
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		if err != nil {
			return err
		}
	}
	var certPEM []byte
	for _, d := range crt.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(crt.PrivateKey)
	if err != nil {
		return err
	}
	if _, err := writeFileAtomic(cp, certPEM, 0o644); err != nil {
		return err
	}
	_, err = writeFileAtomic(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	return err
}
