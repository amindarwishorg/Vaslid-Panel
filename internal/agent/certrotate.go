package agent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"github.com/amindarwishorg/vaslid-panel/internal/certs"
)

// mTLS certificate rotation (agent side). The panel asks for a CSR, signs it
// and sends the certificate back; the agent checks it (issued by the panel CA
// for this node, for the key it just generated), stores it and serves it at
// once without a restart. The pending key is kept on disk (0600) so a crash
// between the two calls does not lose it.

func (a *Agent) certPaths() (crt, key, next, ca string) {
	d := a.Cfg.EtcDir
	return filepath.Join(d, "agent.crt"), filepath.Join(d, "agent.key"), filepath.Join(d, "agent.key.next"), filepath.Join(d, "ca.crt")
}

// rotationCSR creates the next key and returns its CSR.
func (a *Agent) rotationCSR() (string, error) {
	keyPEM, csrPEM, err := certs.NewCSR()
	if err != nil {
		return "", err
	}
	_, _, next, _ := a.certPaths()
	if _, err := writeFileAtomic(next, []byte(keyPEM), 0o600); err != nil {
		return "", err
	}
	return csrPEM, nil
}

// installRotatedCert verifies and activates the certificate for the pending key.
func (a *Agent) installRotatedCert(certPEM string) error {
	crtPath, keyPath, nextPath, caPath := a.certPaths()
	keyPEM, err := os.ReadFile(nextPath)
	if err != nil {
		return errors.New("no rotation in progress")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), keyPEM)
	if err != nil {
		return errors.New("certificate does not match the pending key")
	}
	blk, _ := pem.Decode([]byte(certPEM))
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return errors.New("certificate is not issued by the panel CA")
	}
	if a.Cfg.NodeID != 0 && leaf.Subject.CommonName != certs.NodeCN(a.Cfg.NodeID) {
		return errors.New("certificate is for another node")
	}
	// keep the previous pair for manual recovery, then switch
	if old, err := os.ReadFile(crtPath); err == nil {
		writeFileAtomic(crtPath+".prev", old, 0o644)
	}
	if old, err := os.ReadFile(keyPath); err == nil {
		writeFileAtomic(keyPath+".prev", old, 0o600)
	}
	if _, err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if _, err := writeFileAtomic(crtPath, []byte(certPEM), 0o644); err != nil {
		return err
	}
	os.Remove(nextPath)
	a.certSrc.Set(&pair)
	a.Log.Info("mTLS certificate rotated", "not_after", leaf.NotAfter)
	return nil
}
