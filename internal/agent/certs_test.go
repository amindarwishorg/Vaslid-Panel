package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// IKEv2 asks for an RSA Let's Encrypt certificate (Android's built-in IKEv2
// verifies RSA signatures only), kept apart from the ECDSA certificate TLS
// inbounds use for the same domain.
func TestACMEKeyTypesAreSeparate(t *testing.T) {
	if acmeName("vpn.example.com", true) == acmeName("vpn.example.com", false) {
		t.Fatal("RSA and ECDSA certificates share a cache file")
	}
	for _, rsaKey := range []bool{true, false} {
		d, r := acmeJobDomain(acmeJob("vpn.example.com", rsaKey))
		if d != "vpn.example.com" || r != rsaKey {
			t.Fatalf("job round trip: %q %v", d, r)
		}
	}
	c := &CertManager{Dir: t.TempDir(), CacheDir: t.TempDir(), ACMEDirectory: "http://127.0.0.1:1/directory", OnObtained: func() {}}
	// the queued order runs in the background and writes into the cache
	// directory: wait for it before the temporary directories are removed
	// (CI flake: "TempDir RemoveAll cleanup: directory not empty")
	t.Cleanup(func() {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			c.mu.Lock()
			busy := c.working
			c.mu.Unlock()
			if !busy {
				return
			}
		}
	})
	cp, _, err := c.EnsureACMERSA(context.Background(), "vpn.example.com")
	if err == nil || !strings.Contains(cp, "self-") {
		t.Fatalf("before issuance: %q %v (want self-signed and the reason)", cp, err)
	}
	c.mu.Lock()
	queued := c.pending["rsa:vpn.example.com"] || !c.acmeFail["rsa:vpn.example.com"].IsZero()
	c.mu.Unlock()
	if !queued {
		t.Fatal("RSA order not queued")
	}
	a := &Agent{certs: c}
	if _, _, ok := a.acmeCertFor(context.Background(), "vpn.example.com", ""); ok {
		t.Fatal("IKEv2 must keep its inline certificate until the RSA one is issued")
	}
}
