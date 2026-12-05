package agent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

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
		domain, rsaKey := acmeJobDomain(d)
		cp, kp := c.paths(acmeName(domain, rsaKey))
		err := c.obtain(context.Background(), domain, rsaKey, cp, kp)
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
		return c.ensureACME(ctx, src.Domain, false)
	}
	return "", "", fmt.Errorf("unknown tls mode %q", src.Mode)
}

// acmeName is the cache name of a Let's Encrypt certificate: ECDSA for
// TLS inbounds, RSA (separate file) for IKEv2, because Android's built-in
// IKEv2 client verifies RSA signatures only.
func acmeName(domain string, rsaKey bool) string {
	if rsaKey {
		return "acme-rsa-" + domain
	}
	return "acme-" + domain
}

func acmeJob(domain string, rsaKey bool) string {
	if rsaKey {
		return "rsa:" + domain
	}
	return domain
}

func acmeJobDomain(job string) (string, bool) {
	if d, ok := strings.CutPrefix(job, "rsa:"); ok {
		return d, true
	}
	return job, false
}

// ensureACME returns a Let's Encrypt certificate for domain (c.mu held).
func (c *CertManager) ensureACME(ctx context.Context, domain string, rsaKey bool) (string, string, error) {
	cp, kp := c.paths(acmeName(domain, rsaKey))
	job := acmeJob(domain, rsaKey)
	if valid(cp, 20*24*time.Hour) {
		return cp, kp, nil
	}
	if c.acmeFail == nil {
		c.acmeFail, c.acmeErr = map[string]time.Time{}, map[string]string{}
	}
	if t, ok := c.acmeFail[job]; ok && time.Since(t) < 10*time.Minute {
		if valid(cp, 0) {
			return cp, kp, nil
		}
		return c.selfSigned(domain, fmt.Errorf("ACME for %s failed (DNS must point to this node and port 80 must be reachable): %s; serving self-signed until retry", domain, c.acmeErr[job]))
	}
	if !c.Sync {
		c.enqueue(job)
		if valid(cp, 0) {
			return cp, kp, nil // renewal in the background
		}
		return c.selfSigned(domain, fmt.Errorf("obtaining a Let's Encrypt certificate for %s (in progress; self-signed until then)", domain))
	}
	if err := c.obtain(ctx, domain, rsaKey, cp, kp); err != nil {
		c.acmeFail[job] = time.Now()
		c.acmeErr[job] = err.Error()
		if valid(cp, 0) {
			return cp, kp, fmt.Errorf("renewal failed: %w", err)
		}
		return c.selfSigned(domain, fmt.Errorf("ACME for %s failed (DNS must point to this node and port 80 must be free): %w", domain, err))
	}
	return cp, kp, nil
}

// EnsureACMERSA is ensureACME with an RSA key (IKEv2 server certificates).
func (c *CertManager) EnsureACMERSA(ctx context.Context, domain string) (string, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ensureACME(ctx, domain, true)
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

// obtain runs an ACME order with the HTTP-01 challenge only, answered by a
// temporary listener on :80. It never uses TLS-ALPN-01: port 443 of a node
// is usually an xray inbound, and a REALITY inbound forwards the CA's
// TLS-ALPN probe to its cover site. Found on a real node: autocert tried
// TLS-ALPN-01 first, the validation failed, and every retry added a failed
// validation (Let's Encrypt allows 5 per hostname per hour), so one domain
// never got a certificate. Errors carry the CA's own reason.
func (c *CertManager) obtain(ctx context.Context, domain string, rsaKey bool, cp, kp string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	key, err := c.accountKey()
	if err != nil {
		return err
	}
	dir := c.ACMEDirectory
	if dir == "" {
		dir = acme.LetsEncryptURL
	}
	client := &acme.Client{Key: key, DirectoryURL: dir}
	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("acme account: %w", err)
	}
	tokens := &sync.Map{}
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		return fmt.Errorf("port 80 unavailable: %w", err)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v, ok := tokens.Load(r.URL.Path); ok {
			w.Write([]byte(v.(string)))
			return
		}
		http.NotFound(w, r)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return fmt.Errorf("acme order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return fmt.Errorf("acme authorization: %w", err)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, ch := range z.Challenges {
			if ch.Type == "http-01" {
				chal = ch
			}
		}
		if chal == nil {
			return errors.New("acme: the CA offered no http-01 challenge")
		}
		resp, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return err
		}
		tokens.Store(client.HTTP01ChallengePath(chal.Token), resp)
		if _, err := client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("acme accept: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
			return fmt.Errorf("http-01 validation of %s failed (is port 80 of this address reachable from the internet?): %w", domain, err)
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return fmt.Errorf("acme order: %w", err)
	}
	var certKey crypto.Signer
	if rsaKey {
		certKey, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		certKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain}}, certKey)
	if err != nil {
		return err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("acme certificate: %w", err)
	}
	var certPEM []byte
	for _, d := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return err
	}
	if _, err := writeFileAtomic(cp, certPEM, 0o644); err != nil {
		return err
	}
	_, err = writeFileAtomic(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	return err
}

// accountKey loads (or creates) the ACME account key in the cache dir.
func (c *CertManager) accountKey() (*ecdsa.PrivateKey, error) {
	p := filepath.Join(c.CacheDir, "vaslid-acme-account.key")
	if b, err := os.ReadFile(p); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.MkdirAll(c.CacheDir, 0o700); err != nil {
		return nil, err
	}
	if _, err := writeFileAtomic(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// acmeCertFor returns the Let's Encrypt certificate (full chain PEM) and
// key of domain once issued; until then it schedules the order and
// returns ok false (the caller keeps its inline certificate).
func (a *Agent) acmeCertFor(ctx context.Context, domain, local string) (string, string, bool) {
	if a.certs == nil || domain == "" {
		return "", "", false
	}
	cp, kp, err := a.certs.EnsureACMERSA(ctx, domain)
	want, _ := a.certs.paths(acmeName(domain, true))
	if cp != want || !valid(cp, 0) {
		if err != nil && a.Log != nil {
			a.Log.Info("IKEv2 certificate", "domain", domain, "note", err.Error())
		}
		return "", "", false
	}
	c, err1 := os.ReadFile(cp)
	k, err2 := os.ReadFile(kp)
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	return string(c), string(k), true
}

// splitPEMChain returns the first certificate of a PEM bundle and the rest
// (intermediates).
func splitPEMChain(bundle string) (string, []string) {
	var leaf string
	var rest []string
	b := []byte(bundle)
	for {
		blk, r := pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			s := string(pem.EncodeToMemory(blk))
			if leaf == "" {
				leaf = s
			} else {
				rest = append(rest, s)
			}
		}
		b = r
	}
	return leaf, rest
}
