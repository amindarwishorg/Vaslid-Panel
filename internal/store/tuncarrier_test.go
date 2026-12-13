package store

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestTunnelCarrierKeys(t *testing.T) {
	k := newTunnelKeys()
	if !k.HasCarrier() || len(k.RealityPub()) != 43 || len(k.HyCertSHA256()) != 95 || len(k.XUUID) != 36 || len(k.ShortID) != 16 {
		t.Fatalf("carrier keys: has=%v pub=%d pin=%d", k.HasCarrier(), len(k.RealityPub()), len(k.HyCertSHA256()))
	}
	blk, _ := pem.Decode([]byte(k.HyCertPEM))
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || c.Subject.CommonName != "tunnel.vaslid" {
		t.Fatal(err)
	}
	if k2 := newTunnelKeys(); k2.XUUID == k.XUUID || k2.RealityPriv == k.RealityPriv || k2.HyPassword == k.HyPassword {
		t.Fatal("carrier keys repeat")
	}
	var old TunnelKeys // a tunnel from before v1.6.0
	if old.HasCarrier() || old.RealityPub() != "" || old.HyCertSHA256() != "" {
		t.Fatal("empty keys")
	}
}
