// Package certs implements the private PKI that authenticates the panel and
// node agents to each other (mutual TLS). The CA lives only on the panel.
package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// PanelCN is the common name of the panel's client certificate.
const PanelCN = "vaslid-panel"

// NodeCN returns the CN of a node's agent certificate.
func NodeCN(nodeID int64) string { return "vaslid-node-" + strconv.FormatInt(nodeID, 10) }

// CA is the panel's certificate authority.
type CA struct {
	Cert    *x509.Certificate
	Key     crypto.Signer
	CertPEM []byte
	// Client is the panel's client certificate for calling agents.
	Client tls.Certificate
}

func newKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func serial() *big.Int {
	s, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return s
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func readPEM(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM data", path)
	}
	return blk.Bytes, nil
}

// LoadOrCreateCA loads the CA and panel client certificate from dir, creating them if missing.
func LoadOrCreateCA(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	caCrt, caKey := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if _, err := os.Stat(caCrt); errors.Is(err, os.ErrNotExist) {
		k := newKey()
		tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Vaslid Node CA", Organization: []string{"Vaslid"}},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(20, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			return nil, err
		}
		kd, _ := x509.MarshalECPrivateKey(k)
		if err := writePEM(caKey, "EC PRIVATE KEY", kd, 0o600); err != nil {
			return nil, err
		}
		if err := writePEM(caCrt, "CERTIFICATE", der, 0o644); err != nil {
			return nil, err
		}
	}
	der, err := readPEM(caCrt)
	if err != nil {
		return nil, err
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	kder, err := readPEM(caKey)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kder)
	if err != nil {
		return nil, err
	}
	ca := &CA{Cert: crt, Key: key, CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	clCrt, clKey := filepath.Join(dir, "panel-client.crt"), filepath.Join(dir, "panel-client.key")
	if _, err := os.Stat(clCrt); errors.Is(err, os.ErrNotExist) || !validFor(clCrt, 60*24*time.Hour) {
		k := newKey()
		tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: PanelCN}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		d, err := x509.CreateCertificate(rand.Reader, tpl, crt, &k.PublicKey, key)
		if err != nil {
			return nil, err
		}
		kd, _ := x509.MarshalECPrivateKey(k)
		if err := writePEM(clKey, "EC PRIVATE KEY", kd, 0o600); err != nil {
			return nil, err
		}
		if err := writePEM(clCrt, "CERTIFICATE", d, 0o644); err != nil {
			return nil, err
		}
	}
	ca.Client, err = tls.LoadX509KeyPair(clCrt, clKey)
	return ca, err
}

func validFor(path string, margin time.Duration) bool {
	der, err := readPEM(path)
	if err != nil {
		return false
	}
	c, err := x509.ParseCertificate(der)
	return err == nil && time.Until(c.NotAfter) > margin
}

// SignNode issues the agent server certificate for a node from its CSR.
func (ca *CA) SignNode(csrPEM string, nodeID int64) (string, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return "", errors.New("invalid CSR")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", errors.New("CSR signature invalid")
	}
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		return "", errors.New("CSR must use an ECDSA key")
	}
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: NodeCN(nodeID)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(NodeCertLifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{NodeCN(nodeID)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// Pool returns a cert pool containing the CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// NodeCertLifetime is the validity of node certificates. The panel renews
// them automatically (RenewBefore) over the existing mTLS channel.
const NodeCertLifetime = 365 * 24 * time.Hour

// RenewBefore is how long before expiry a node certificate is rotated.
const RenewBefore = 60 * 24 * time.Hour

// ClientTLS returns the TLS config the panel uses to call node nodeID. The
// node address is not in the certificate (nodes move); the peer must present
// a CA-issued certificate whose CN is that node's CN AND whose exact
// fingerprint is pinned for that node (pins is called on every handshake).
// The CN alone was not enough: node ids were reused after a node was deleted
// and a re-enrolled node's previous certificate stayed valid for years.
func (ca *CA) ClientTLS(nodeID int64, pins func() ([]string, error)) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{ca.Client},
		RootCAs:      ca.Pool(),
		ServerName:   NodeCN(nodeID),
		VerifyPeerCertificate: func(raw [][]byte, chains [][]*x509.Certificate) error {
			if len(chains) == 0 || len(raw) == 0 {
				return errors.New("node certificate not verified")
			}
			ok, err := pinned(raw[0], pins)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("node certificate is not the one enrolled for this node (revoked, replaced or another node)")
			}
			return nil
		},
	}
}

func pinned(leaf []byte, pins func() ([]string, error)) (bool, error) {
	if pins == nil {
		return false, errors.New("no certificate pinned for this node")
	}
	want, err := pins()
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(leaf)
	fp := hex.EncodeToString(sum[:])
	for _, w := range want {
		if strings.EqualFold(w, fp) {
			return true, nil
		}
	}
	return false, nil
}

// CertSource holds the agent's current server certificate so a rotated
// certificate is served without restarting the agent.
type CertSource struct {
	cur atomic.Pointer[tls.Certificate]
}

// Load reads a certificate/key pair into the source.
func (c *CertSource) Load(certFile, keyFile string) error {
	crt, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	c.cur.Store(&crt)
	return nil
}

// Set replaces the served certificate.
func (c *CertSource) Set(crt *tls.Certificate) { c.cur.Store(crt) }

func (c *CertSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if crt := c.cur.Load(); crt != nil {
		return crt, nil
	}
	return nil, errors.New("no certificate loaded")
}

// NewCSR creates an agent key and CSR (agent side).
func NewCSR() (keyPEM, csrPEM string, err error) {
	k := newKey()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "vaslid-node"}}, k)
	if err != nil {
		return "", "", err
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// AgentServerTLS builds the agent's server TLS config: only clients with a
// certificate from the panel CA and CN=vaslid-panel are accepted.
func AgentServerTLS(src *CertSource, caFile string) (*tls.Config, error) {
	if src.cur.Load() == nil {
		return nil, errors.New("agent certificate not loaded")
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA file")
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: src.get,
		ClientCAs:      pool,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			if len(chains) == 0 || chains[0][0].Subject.CommonName != PanelCN {
				return errors.New("client is not the vaslid panel")
			}
			return nil
		},
	}, nil
}

// FingerprintHex returns the lowercase hex sha256 of a PEM certificate's DER
// (the form used for pinning).
func FingerprintHex(certPEM string) string {
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return ""
	}
	s := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(s[:])
}

// Fingerprint returns the sha256 of a PEM certificate (for display/pinning).
func Fingerprint(certPEM string) string {
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return ""
	}
	s := sha256.Sum256(blk.Bytes)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}
