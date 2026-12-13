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
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
	// asked: ACME jobs requested by the last applies (job -> time), for
	// Status (v1.6.0: the panel keeps a host out of subscriptions until
	// its certificate is real).
	asked map[string]time.Time
	// Runner and LocalFor enable the port-80 redirect when another
	// listener holds :80 (v1.6.0). LocalFor returns the node's local
	// addresses a domain's public address maps to.
	Runner   Runner
	LocalFor func(domain string) []string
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
	if c.asked == nil {
		c.asked = map[string]time.Time{}
	}
	c.asked[job] = time.Now()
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
	var pass http.Handler // non-challenge requests while port 80 is redirected
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		// v1.6.0: a core (or another service) holds port 80, e.g. a
		// node-wide WebSocket inbound on 80. Real, session 19: every order
		// and every renewal on such a node failed with "address already in
		// use" and TLS cores served a self-signed certificate. Redirect port
		// 80 of the domain's own addresses to a temporary listener for the
		// order; other requests pass through to the real listener.
		var undo func()
		ln, undo, pass, err = c.redirect80(ctx, domain, err)
		if err != nil {
			return err
		}
		defer undo()
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v, ok := tokens.Load(r.URL.Path); ok {
			w.Write([]byte(v.(string)))
			return
		}
		if pass != nil && !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			pass.ServeHTTP(w, r)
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

// acmeRedirectComment marks the temporary port-80 rules (swept at start).
const acmeRedirectComment = "vaslid-acme-80"

// redirect80 is the fallback of obtain when :80 is taken (busy = that
// error): a listener on a free port, a nat REDIRECT of port 80 of the
// domain's local addresses to it, an INPUT accept for the redirected
// flows, and a pass-through proxy to the real port-80 listener. undo removes
// the rules. Only new connections to those addresses are redirected, for
// the seconds the order takes; established ones are untouched.
func (c *CertManager) redirect80(ctx context.Context, domain string, busy error) (net.Listener, func(), http.Handler, error) {
	fail := func(e error) (net.Listener, func(), http.Handler, error) {
		return nil, nil, nil, fmt.Errorf("port 80 unavailable (%v) and the challenge redirect failed: %v", busy, e)
	}
	if c.Runner == nil || c.LocalFor == nil {
		return nil, nil, nil, fmt.Errorf("port 80 unavailable: %w", busy)
	}
	var dests []string
	for _, a := range c.LocalFor(domain) {
		if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
			dests = append(dests, ip.String())
		}
	}
	if len(dests) == 0 {
		return fail(fmt.Errorf("%s does not resolve to an address of this node", domain))
	}
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		return fail(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	var added [][]string
	undo := func() {
		for i := len(added) - 1; i >= 0; i-- {
			c.Runner.Run(context.Background(), "iptables", append([]string{"-w"}, added[i]...)...)
		}
	}
	add := func(ins, del []string) error {
		if out, err := c.Runner.Run(ctx, "iptables", append([]string{"-w"}, ins...)...); err != nil {
			return fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
		}
		added = append(added, del)
		return nil
	}
	in := []string{"-p", "tcp", "--dport", port, "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", acmeRedirectComment, "-j", "ACCEPT"}
	if err := add(append([]string{"-I", "INPUT", "1"}, in...), append([]string{"-D", "INPUT"}, in...)); err != nil {
		ln.Close()
		return fail(err)
	}
	for _, d := range dests {
		r := []string{"-d", d + "/32", "-p", "tcp", "--dport", "80", "-m", "comment", "--comment", acmeRedirectComment, "-j", "REDIRECT", "--to-ports", port}
		if err := add(append([]string{"-t", "nat", "-I", "PREROUTING", "1"}, r...), append([]string{"-t", "nat", "-D", "PREROUTING"}, r...)); err != nil {
			undo()
			ln.Close()
			return fail(err)
		}
	}
	// the real listener still answers on the address itself (the rule is
	// in PREROUTING: the proxy's own connection is not redirected)
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort(dests[0], "80")}
	proxy := httputil.NewSingleHostReverseProxy(target)
	if c.Log != nil {
		c.Log.Info("acme: port 80 busy, challenge redirected", "domain", domain, "addresses", strings.Join(dests, ","), "port", port)
	}
	return ln, undo, proxy, nil
}

// SweepACMERedirect removes port-80 redirect rules left by a crash during
// an order.
func SweepACMERedirect(ctx context.Context, r Runner) {
	for _, t := range []string{"nat", "filter"} {
		out, err := r.Run(ctx, "iptables", "-w", "-t", t, "-S")
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(out), "\n") {
			if !strings.Contains(l, acmeRedirectComment) || !strings.HasPrefix(l, "-A ") {
				continue
			}
			args := append([]string{"-w", "-t", t, "-D"}, strings.Fields(strings.TrimPrefix(l, "-A "))...)
			r.Run(ctx, "iptables", unquoteArgs(args)...)
		}
	}
}

// unquoteArgs strips the quotes iptables -S puts around comments.
func unquoteArgs(a []string) []string {
	for i := range a {
		a[i] = strings.Trim(a[i], `"`)
	}
	return a
}

// Status reports the ACME certificates the node was asked for in the last
// hour: ok (with expiry), pending (order queued or running) or failed.
func (c *CertManager) Status() []contract.CertStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []contract.CertStatus
	for job, at := range c.asked {
		if time.Since(at) > time.Hour {
			delete(c.asked, job)
			continue
		}
		domain, rsaKey := acmeJobDomain(job)
		cp, _ := c.paths(acmeName(domain, rsaKey))
		st := contract.CertStatus{Domain: domain, RSA: rsaKey, State: "pending"}
		if b, err := os.ReadFile(cp); err == nil {
			if blk, _ := pem.Decode(b); blk != nil {
				if crt, err := x509.ParseCertificate(blk.Bytes); err == nil && time.Until(crt.NotAfter) > 0 {
					st.State, st.NotAfter = "ok", crt.NotAfter.Unix()
				}
			}
		}
		if st.State != "ok" && !c.pending[job] {
			if e, ok := c.acmeErr[job]; ok {
				st.State, st.Error = "failed", e
			}
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return !out[i].RSA
	})
	return out
}
