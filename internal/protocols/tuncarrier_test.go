package protocols

import (
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// TestCarrierSpec: each side gets only the secrets it needs.
func TestCarrierSpec(t *testing.T) {
	k := store.TunnelKeys{XUUID: "u", RealityPriv: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "ab", HyPassword: "p", HyObfs: "o", HyCertPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", HyKeyPEM: "KEY"}
	tn := &store.Tunnel{Engine: contract.TunnelWGReality, Port: 40005, Keys: k}
	r, e := carrierSpec(tn, "relay"), carrierSpec(tn, "exit")
	if r.RealityPriv != "" || r.RealityPub == "" || e.RealityPriv == "" || r.Port != 40005 || r.LocalPort != 42005 || r.WGPort != 40005 || r.ServerName != DefaultRealitySNI {
		t.Fatalf("reality: %+v / %+v", r, e)
	}
	tn.Engine = contract.TunnelWGHysteria
	r, e = carrierSpec(tn, "relay"), carrierSpec(tn, "exit")
	if r.KeyPEM != "" || r.CertPEM != "" || !strings.Contains(r.CertSHA256, ":") || e.KeyPEM != "KEY" || e.Port != 41005 || r.Port != 41005 {
		t.Fatalf("hysteria: %+v / %+v", r, e)
	}
	if TunnelInnerMTU(contract.TunnelWGHysteria) != 1280 || TunnelInnerMTU(contract.TunnelWGReality) != 1420 {
		t.Fatal("mtu")
	}
}
