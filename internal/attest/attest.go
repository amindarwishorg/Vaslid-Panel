// Package attest verifies Android Keystore key attestation (v1.3.0, device
// identity of the Vaslid app). Reference:
// developer.android.com/privacy-and-security/security-key-attestation
//
// What a verified attestation proves: the device key was generated inside
// the Android Keystore of a device whose attestation key chains to Google's
// attestation root, for our package, for this enrolment's challenge, and at
// the stated security level (TEE or StrongBox). It does not prove that the
// device is unmodified beyond what the boot state says, and revocation of
// leaked attestation keys (Google's online status list) is not consulted.
package attest

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

// google_roots.pem: https://android.googleapis.com/attestation/root
// (fetched 2026-12-03: the RSA root f92009e853b6b045 and the EC
// "Key Attestation CA1").
//
//go:embed google_roots.pem
var googleRootsPEM []byte

var oidKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

// Security levels of the KeyDescription.
const (
	LevelSoftware  = 0
	LevelTEE       = 1
	LevelStrongBox = 2
)

// Result of a verification.
type Result struct {
	Confidence string // strongbox|tee|software
	Note       string // short human readable summary (stored with the device)
}

// Expect is what the attestation must state.
type Expect struct {
	Challenge   []byte // the server nonce of this enrolment
	PublicKey   []byte // SPKI DER the app sent
	Package     string // application id (com.vaslid.vpn)
	SignerSHA   [][]byte
	Now         time.Time
	Roots       *x509.CertPool // nil = Google's attestation roots (tests set their own)
}

type keyDescription struct {
	AttestationVersion       int
	AttestationSecurityLevel asn1.Enumerated
	KeymasterVersion         int
	KeymasterSecurityLevel   asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         asn1.RawValue
	TeeEnforced              asn1.RawValue
}

type attAppID struct {
	PackageInfos     []packageInfo `asn1:"set"`
	SignatureDigests [][]byte      `asn1:"set"`
}

type packageInfo struct {
	Name    []byte
	Version int64
}

// Verify checks a certificate chain (leaf first, DER). Any failure returns
// a software result with the reason (the app still works: a device without
// attestation is allowed with the lower confidence).
func Verify(chain [][]byte, e Expect) Result {
	r, err := verify(chain, e)
	if err != nil {
		return Result{Confidence: "software", Note: "not attested: " + err.Error()}
	}
	return r
}

func verify(chain [][]byte, e Expect) (Result, error) {
	if len(chain) < 2 || len(chain) > 8 {
		return Result{}, errors.New("no attestation chain")
	}
	certs := make([]*x509.Certificate, len(chain))
	for i, d := range chain {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return Result{}, fmt.Errorf("certificate %d: %v", i, err)
		}
		certs[i] = c
	}
	roots := e.Roots
	if roots == nil {
		roots = x509.NewCertPool()
		roots.AppendCertsFromPEM(googleRootsPEM)
	}
	// Attestation chains are verified by signatures and the root; the
	// intermediates of Keystore chains carry no usable key usages/names, so
	// each link is checked directly instead of x509.Verify's path policy.
	for i := 0; i < len(certs)-1; i++ {
		if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
			return Result{}, fmt.Errorf("chain link %d: %v", i, err)
		}
	}
	top := certs[len(certs)-1]
	if !rootTrusted(top, roots) {
		return Result{}, errors.New("chain does not end at a Google attestation root")
	}
	now := e.Now
	if now.IsZero() {
		now = time.Now()
	}
	for i, c := range certs[1:] {
		if now.After(c.NotAfter) {
			return Result{}, fmt.Errorf("certificate %d expired", i+1)
		}
	}
	leaf := certs[0]
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, e.PublicKey) {
		return Result{}, errors.New("attested key is not the enrolled key")
	}
	var ext []byte
	for _, x := range leaf.Extensions {
		if x.Id.Equal(oidKeyDescription) {
			ext = x.Value
		}
	}
	if ext == nil {
		return Result{}, errors.New("no key description")
	}
	var kd keyDescription
	if _, err := asn1.Unmarshal(ext, &kd); err != nil {
		return Result{}, fmt.Errorf("key description: %v", err)
	}
	if len(e.Challenge) == 0 || !bytes.Equal(kd.AttestationChallenge, e.Challenge) {
		return Result{}, errors.New("challenge mismatch (replayed attestation?)")
	}
	if e.Package != "" {
		if err := checkApp(kd.SoftwareEnforced.Bytes, e); err != nil {
			return Result{}, err
		}
	}
	switch int(kd.AttestationSecurityLevel) {
	case LevelStrongBox:
		return Result{Confidence: "strongbox", Note: fmt.Sprintf("hardware key (StrongBox), attestation v%d", kd.AttestationVersion)}, nil
	case LevelTEE:
		return Result{Confidence: "tee", Note: fmt.Sprintf("hardware key (TEE), attestation v%d", kd.AttestationVersion)}, nil
	}
	return Result{}, errors.New("software attestation")
}

func rootTrusted(top *x509.Certificate, roots *x509.CertPool) bool {
	// the top certificate is a root itself (self-signed and in the pool) or
	// is signed by a root in the pool
	opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, CurrentTime: top.NotBefore.Add(time.Minute)}
	_, err := top.Verify(opts)
	return err == nil
}

// checkApp finds attestationApplicationId ([709]) in the software-enforced
// authorization list and checks the package name and signer.
func checkApp(list []byte, e Expect) error {
	rest := list
	for len(rest) > 0 {
		var rv asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &rv)
		if err != nil {
			return fmt.Errorf("authorization list: %v", err)
		}
		if rv.Class != asn1.ClassContextSpecific || rv.Tag != 709 {
			continue
		}
		var inner []byte
		if _, err := asn1.Unmarshal(rv.Bytes, &inner); err != nil {
			return fmt.Errorf("application id: %v", err)
		}
		var app attAppID
		if _, err := asn1.Unmarshal(inner, &app); err != nil {
			return fmt.Errorf("application id: %v", err)
		}
		okPkg := false
		for _, p := range app.PackageInfos {
			okPkg = okPkg || string(p.Name) == e.Package
		}
		if !okPkg {
			return errors.New("attested for another application")
		}
		if len(e.SignerSHA) > 0 {
			for _, d := range app.SignatureDigests {
				for _, want := range e.SignerSHA {
					if bytes.Equal(d, want) {
						return nil
					}
				}
			}
			return errors.New("attested application signed by another key")
		}
		return nil
	}
	return errors.New("no application id in the attestation")
}
