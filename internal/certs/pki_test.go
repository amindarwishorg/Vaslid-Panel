package certs

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func nodeCert(t *testing.T, ca *CA, nodeID int64) (certPEM string, pair tls.Certificate) {
	t.Helper()
	keyPEM, csrPEM, err := NewCSR()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err = ca.SignNode(csrPEM, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	pair, err = tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, pair
}

func serve(t *testing.T, crt tls.Certificate) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{crt}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func get(ca *CA, nodeID int64, url string, pins []string) error {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: ca.ClientTLS(nodeID, func() ([]string, error) { return pins, nil })}}
	resp, err := c.Get(url)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

// Regression (security review): the panel trusted any CA-issued certificate
// with the node's CN. Node ids were reused after deletion, and a re-enrolled
// node's previous certificate stayed valid for 5 years. The panel now accepts
// only the exact certificate pinned for that node.
func TestNodeCertificatePinning(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cur, curPair := nodeCert(t, ca, 7)
	old, oldPair := nodeCert(t, ca, 7) // previous enrolment of the same node id
	_, otherPair := nodeCert(t, ca, 8) // another node
	pins := []string{FingerprintHex(cur)}

	if err := get(ca, 7, serve(t, curPair), pins); err != nil {
		t.Fatalf("enrolled certificate refused: %v", err)
	}
	if err := get(ca, 7, serve(t, oldPair), pins); err == nil {
		t.Fatal("old certificate of a re-enrolled (or deleted) node accepted")
	}
	if err := get(ca, 7, serve(t, otherPair), pins); err == nil {
		t.Fatal("another node's certificate accepted")
	}
	if err := get(ca, 7, serve(t, curPair), nil); err == nil {
		t.Fatal("revoked node (no pin) accepted")
	}
	// rotation window: both pinned, then only the new one
	if err := get(ca, 7, serve(t, oldPair), []string{FingerprintHex(cur), FingerprintHex(old)}); err != nil {
		t.Fatalf("next certificate refused during rotation: %v", err)
	}
	// an expired certificate is refused even when pinned
	k := newKey()
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: NodeCN(7)}, DNSNames: []string{NodeCN(7)},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &k.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	expPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err := get(ca, 7, serve(t, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}), []string{FingerprintHex(expPEM)}); err == nil {
		t.Fatal("expired certificate accepted")
	}
	// new certificates are short-lived and renewed before expiry
	blk, _ := pem.Decode([]byte(cur))
	leaf, _ := x509.ParseCertificate(blk.Bytes)
	if d := time.Until(leaf.NotAfter); d > NodeCertLifetime || d < NodeCertLifetime-2*time.Hour {
		t.Fatalf("node certificate lifetime %v", d)
	}
}
