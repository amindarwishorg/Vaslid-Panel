package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

type tagged struct {
	Raw asn1.RawValue
}

// appID builds the [709] attestationApplicationId entry.
func appID(t *testing.T, pkg string, digest []byte) []byte {
	inner, err := asn1.Marshal(attAppID{PackageInfos: []packageInfo{{Name: []byte(pkg), Version: 1}}, SignatureDigests: [][]byte{digest}})
	if err != nil {
		t.Fatal(err)
	}
	oct, _ := asn1.Marshal(inner)
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 709, IsCompound: true, Bytes: oct})
	return b
}

func chain(t *testing.T, level int, challenge []byte, pkg string, digest []byte) (leafKey *ecdsa.PrivateKey, ders [][]byte, roots *x509.CertPool) {
	mk := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	rootK, intK, leafK := mk(), mk(), mk()
	now := time.Now()
	tpl := func(cn string, ca bool) *x509.Certificate {
		n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		return &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	}
	rootT := tpl("test root", true)
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootT, rootT, &rootK.PublicKey, rootK)
	rootC, _ := x509.ParseCertificate(rootDER)
	intT := tpl("test intermediate", true)
	intDER, _ := x509.CreateCertificate(rand.Reader, intT, rootC, &intK.PublicKey, rootK)
	intC, _ := x509.ParseCertificate(intDER)
	sw := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: appID(t, pkg, digest)}
	hw := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true}
	kd, err := asn1.Marshal(keyDescription{AttestationVersion: 300, AttestationSecurityLevel: asn1.Enumerated(level), KeymasterVersion: 300, KeymasterSecurityLevel: asn1.Enumerated(level), AttestationChallenge: challenge, SoftwareEnforced: sw, TeeEnforced: hw})
	if err != nil {
		t.Fatal(err)
	}
	leafT := tpl("Android Keystore Key", false)
	leafT.ExtraExtensions = []pkix.Extension{{Id: oidKeyDescription, Value: kd}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafT, intC, &leafK.PublicKey, intK)
	roots = x509.NewCertPool()
	roots.AddCert(rootC)
	return leafK, [][]byte{leafDER, intDER, rootDER}, roots
}

func TestAttestationLevelsAndRefusals(t *testing.T) {
	nonce := []byte("server-nonce-123")
	dig := []byte("0123456789abcdef0123456789abcdef")
	k, ders, roots := chain(t, LevelTEE, nonce, "com.vaslid.vpn", dig)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	ok := Expect{Challenge: nonce, PublicKey: spki, Package: "com.vaslid.vpn", SignerSHA: [][]byte{dig}, Roots: roots}
	if r := Verify(ders, ok); r.Confidence != "tee" {
		t.Fatalf("TEE chain: %+v", r)
	}
	k2, ders2, roots2 := chain(t, LevelStrongBox, nonce, "com.vaslid.vpn", dig)
	spki2, _ := x509.MarshalPKIXPublicKey(&k2.PublicKey)
	if r := Verify(ders2, Expect{Challenge: nonce, PublicKey: spki2, Package: "com.vaslid.vpn", Roots: roots2}); r.Confidence != "strongbox" {
		t.Fatalf("StrongBox chain: %+v", r)
	}
	bad := func(name string, e Expect, d [][]byte, want string) {
		t.Helper()
		r := Verify(d, e)
		if r.Confidence != "software" || !strings.Contains(r.Note, want) {
			t.Fatalf("%s: %+v (want %q)", name, r, want)
		}
	}
	e := ok
	e.Challenge = []byte("other")
	bad("replayed challenge", e, ders, "challenge")
	e = ok
	e.PublicKey = spki2
	bad("another key", e, ders, "not the enrolled key")
	e = ok
	e.Package = "com.evil"
	bad("other package", e, ders, "another application")
	e = ok
	e.SignerSHA = [][]byte{[]byte("ffffffffffffffffffffffffffffffff")}
	bad("other signer", e, ders, "another key")
	e = ok
	e.Roots = nil // Google's roots: the test root is not one
	bad("untrusted root", e, ders, "Google attestation root")
	bad("no chain", ok, nil, "no attestation chain")
	bad("broken link", ok, [][]byte{ders[0], ders2[1], ders[2]}, "chain link")
	_, swd, swr := chain(t, LevelSoftware, nonce, "com.vaslid.vpn", dig)
	e = ok
	e.Roots = swr
	bad("software level", e, swd, "not the enrolled key")
}

func TestGoogleRootsEmbedded(t *testing.T) {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(googleRootsPEM) || len(strings.Split(string(googleRootsPEM), "BEGIN CERTIFICATE")) != 3 {
		t.Fatal("both Google attestation roots must be embedded")
	}
}
