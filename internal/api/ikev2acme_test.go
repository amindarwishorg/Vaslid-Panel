package api

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// V-07 (owner: "IKEv2 Tunnel fails"): the wizard's IKEv2 core of an IP
// without a domain is self-signed for the bare address; giving the IP a
// domain switches it to Let's Encrypt for that domain. A core the admin
// changed (other server address) is left alone.
func TestIKEv2CoreFollowsIPDomain(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	ctx := context.Background()
	code, m := h.do("POST", "/api/nodes", map[string]any{"name": "n1", "address": "127.0.0.1", "agent_port": 1, "usage_ratio": 1}, true)
	if code != 200 {
		t.Fatal(m)
	}
	nid := int64(m["id"].(float64))
	mk := func(pub string) (*store.NodeIP, int64) {
		ip, err := h.s.AddNodeIP(ctx, nid, store.NodeIPInput{PublicIP: pub, LocalIP: "172.31.0." + pub[len(pub)-2:]}, "t")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(protocols.IKEv2Config{AuthMode: "cert", ServerAddress: pub, CertSource: "self"})
		a, _ := protocols.Adapter(contract.ProtoIKEv2)
		conf, sec, err := a.Normalize(protocols.CoreInput{Protocol: contract.ProtoIKEv2, Config: raw, Secrets: map[string]string{}}, nil, protocols.Env{})
		if err != nil {
			t.Fatal(err)
		}
		c, err := h.s.SaveCore(ctx, &store.Core{Name: "ip-" + pub, Protocol: contract.ProtoIKEv2, Config: conf, Secrets: sec})
		if err != nil {
			t.Fatal(err)
		}
		h.s.SetCoreAutoKey(ctx, c.ID, fmt.Sprintf("ip%d:%s", ip.ID, contract.ProtoIKEv2))
		return ip, c.ID
	}
	cfgOf := func(id int64) protocols.IKEv2Config {
		c, _ := h.s.GetCore(ctx, id)
		var cfg protocols.IKEv2Config
		json.Unmarshal(c.Config, &cfg)
		return cfg
	}
	ip, core := mk("203.0.113.11")
	if code, m := h.do("PUT", fmt.Sprintf("/api/nodes/%d/ips/%d", nid, ip.ID), map[string]any{"public_ip": ip.PublicIP, "local_ip": ip.LocalIP, "domain": "ip3.example.com"}, true); code != 200 {
		t.Fatal(m)
	}
	if c := cfgOf(core); c.CertSource != "acme" || c.ServerAddress != "ip3.example.com" {
		t.Fatalf("the IP's domain must switch its self-signed IKEv2 core to Let's Encrypt: %+v", c)
	}
	// an admin's own server address stays
	ip2, core2 := mk("203.0.113.12")
	c2, _ := h.s.GetCore(ctx, core2)
	var cfg protocols.IKEv2Config
	json.Unmarshal(c2.Config, &cfg)
	cfg.ServerAddress = "vpn.admin.example"
	c2.Config, _ = json.Marshal(cfg)
	h.s.SaveCore(ctx, c2)
	h.do("PUT", fmt.Sprintf("/api/nodes/%d/ips/%d", nid, ip2.ID), map[string]any{"public_ip": ip2.PublicIP, "local_ip": ip2.LocalIP, "domain": "ip4.example.com"}, true)
	if c := cfgOf(core2); c.CertSource != "self" || c.ServerAddress != "vpn.admin.example" {
		t.Fatalf("a core the admin changed must stay: %+v", c)
	}
}
