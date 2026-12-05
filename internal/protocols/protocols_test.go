package protocols

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func TestInboundMatrix(t *testing.T) {
	real := GenerateReality("www.speedtest.net")
	cases := []struct {
		name string
		in   InboundInput
		ok   bool
	}{
		{"vless tcp tls", InboundInput{Tag: "a", Protocol: "vless", Transport: "tcp", Security: "tls", Port: 443, SNI: "a.example.com", Fingerprint: "chrome", ALPN: []string{"h2", "http/1.1"}}, true},
		{"vless tcp reality", InboundInput{Tag: "b", Protocol: "vless", Transport: "tcp", Security: "reality", Port: 443, SNI: "www.speedtest.net", RealityPriv: real.PrivateKey}, true},
		{"vless ws tls", InboundInput{Tag: "c", Protocol: "vless", Transport: "ws", Security: "tls", Port: 443, SNI: "a.example.com", Path: "/ws", HostHeader: "a.example.com"}, true},
		{"vless grpc tls", InboundInput{Tag: "d", Protocol: "vless", Transport: "grpc", Security: "tls", Port: 443, SNI: "a.example.com", ServiceName: "grpc"}, true},
		{"vless grpc reality", InboundInput{Tag: "e", Protocol: "vless", Transport: "grpc", Security: "reality", Port: 443, SNI: "www.speedtest.net", ServiceName: "g", RealityPriv: real.PrivateKey}, true},
		{"trojan tcp reality", InboundInput{Tag: "f", Protocol: "trojan", Transport: "tcp", Security: "reality", Port: 443, SNI: "www.speedtest.net", RealityPriv: real.PrivateKey}, true},
		{"vmess ws tls", InboundInput{Tag: "g", Protocol: "vmess", Transport: "ws", Security: "tls", Port: 443, SNI: "a.example.com"}, true},
		{"ss 2022", InboundInput{Tag: "h", Protocol: "shadowsocks", Port: 8388, SSMethod: "2022-blake3-aes-128-gcm"}, true},
		{"ss classic", InboundInput{Tag: "i", Protocol: "shadowsocks", Port: 8389, SSMethod: "chacha20-ietf-poly1305"}, true},
		{"ws reality invalid", InboundInput{Tag: "j", Protocol: "vless", Transport: "ws", Security: "reality", Port: 443, SNI: "x.com"}, false},
		{"vmess reality invalid", InboundInput{Tag: "k", Protocol: "vmess", Transport: "tcp", Security: "reality", Port: 443, SNI: "x.com", RealityPriv: real.PrivateKey}, false},
		{"reality without key", InboundInput{Tag: "l", Protocol: "vless", Transport: "tcp", Security: "reality", Port: 443, SNI: "x.com"}, false},
		{"grpc without service", InboundInput{Tag: "m", Protocol: "vless", Transport: "grpc", Security: "tls", Port: 443, SNI: "x.com"}, false},
		{"bad port", InboundInput{Tag: "n", Protocol: "vless", Transport: "tcp", Security: "tls", Port: 70000, SNI: "x.com"}, false},
		{"bad tag", InboundInput{Tag: "a b", Protocol: "vless", Transport: "tcp", Security: "tls", Port: 1, SNI: "x.com"}, false},
		{"ss bad method", InboundInput{Tag: "o", Protocol: "shadowsocks", Port: 1, SSMethod: "rc4-md5"}, false},
		{"bad fp", InboundInput{Tag: "p", Protocol: "vless", Transport: "tcp", Security: "tls", Port: 443, SNI: "x.com", Fingerprint: "netscape"}, false},
	}
	for _, c := range cases {
		ib, err := NormalizeInbound(1, c.in, nil)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
			continue
		}
		if err == nil && c.in.Security == "reality" {
			if ib.Config.RealityPub != real.PublicKey || len(ib.Config.ShortIDs) != 1 || ib.Config.RealityDest != "www.speedtest.net:443" {
				t.Errorf("%s: reality material %+v", c.name, ib.Config)
			}
		}
		if err == nil && c.in.SSMethod == "2022-blake3-aes-128-gcm" {
			k, _ := base64.StdEncoding.DecodeString(ib.Secrets["ss_server_key"])
			if len(k) != 16 {
				t.Errorf("ss2022 server key length %d", len(k))
			}
		}
	}
}

func TestCoreValidation(t *testing.T) {
	ad, _ := Adapter(contract.ProtoIKEv2)
	if _, _, err := ad.Normalize(CoreInput{Config: json.RawMessage(`{"auth_mode":"psk","server_address":"vpn.example.com"}`), Secrets: map[string]string{"psk": "short"}}, nil, Env{}); err == nil {
		t.Fatal("short psk accepted")
	}
	cfg, sec, err := ad.Normalize(CoreInput{Config: json.RawMessage(`{"auth_mode":"cert","server_address":"vpn.example.com","cert_source":"self"}`), Secrets: map[string]string{"psk": "abcdefgh123"}}, nil, Env{})
	if err != nil || sec["cert_pem"] == "" || sec["key_pem"] == "" {
		t.Fatalf("self signed: %v", err)
	}
	var ic IKEv2Config
	json.Unmarshal(cfg, &ic)
	if ic.CertPath == "" || ic.KeyPath == "" || ic.CertNotAfter == 0 {
		t.Fatalf("cert paths must be shown: %+v", ic)
	}
	if _, _, err := ad.Normalize(CoreInput{Config: json.RawMessage(`{"auth_mode":"cert","server_address":"vpn.example.com","cert_source":"panel"}`)}, nil, Env{}); err == nil {
		t.Fatal("panel cert without panel certificate accepted")
	}
	if _, _, err := ad.Normalize(CoreInput{Config: json.RawMessage(`{"auth_mode":"psk","server_address":"vpn.example.com"}`), Secrets: map[string]string{"psk": "bad psk with space"}}, nil, Env{}); err == nil {
		t.Fatal("psk with space accepted")
	}
	wg, _ := Adapter(contract.ProtoWireGuard)
	cfg, sec, err = wg.Normalize(CoreInput{Config: json.RawMessage(`{"port":51820,"mtu":1420}`)}, nil, Env{})
	if err != nil || sec["private_key"] == "" {
		t.Fatal(err)
	}
	var wc WireGuardConfig
	json.Unmarshal(cfg, &wc)
	if wc.PublicKey == "" || wc.Subnet != "10.66.0.0/16" {
		t.Fatalf("%+v", wc)
	}
	if _, _, err := wg.Normalize(CoreInput{Config: json.RawMessage(`{"port":51820,"mtu":9000}`)}, nil, Env{}); err == nil {
		t.Fatal("bad mtu accepted")
	}
	hy, _ := Adapter(contract.ProtoHysteria2)
	cfg, _, err = hy.Normalize(CoreInput{Config: json.RawMessage(`{"port":8443,"bandwidth_mbps":0}`), Secrets: map[string]string{"obfs_password": "obfspass"}}, nil, Env{})
	var hc HysteriaConfig
	json.Unmarshal(cfg, &hc)
	if err != nil || len(hc.CertPin) != 64 {
		t.Fatalf("hysteria: %v %+v", err, hc)
	}
	if _, ok := Adapter(contract.ProtoPPTP); ok {
		t.Fatal("PPTP (removed in v1.2.0) still has an adapter")
	}
	l2, _ := Adapter(contract.ProtoL2TP)
	if _, _, err := l2.Normalize(CoreInput{}, nil, Env{}); err == nil {
		t.Fatal("l2tp without psk accepted")
	}
}

func TestWireGuardIP(t *testing.T) {
	ip, err := WireGuardPeerIP("10.66.0.0/16", 1)
	if err != nil || ip != "10.66.0.2" {
		t.Fatal(ip, err)
	}
	ip, _ = WireGuardPeerIP("10.66.0.0/16", 300)
	if ip != "10.66.1.45" {
		t.Fatal(ip)
	}
	if _, err := WireGuardPeerIP("10.66.0.0/16", 70000); err == nil {
		t.Fatal("overflow accepted")
	}
	if WireGuardServerIP("10.66.0.0/16") != "10.66.0.1/16" {
		t.Fatal("server ip")
	}
}

func TestPortConflicts(t *testing.T) {
	x1 := &store.Core{Name: "x1", Protocol: "xray", Inbounds: []*store.Inbound{{Port: 443}}}
	x2 := &store.Core{Name: "x2", Protocol: "xray", Inbounds: []*store.Inbound{{Port: 443}}}
	if err := PortConflicts([]*store.Core{x1, x2}); err == nil {
		t.Fatal("conflict not detected")
	}
	wg := &store.Core{Name: "w", Protocol: "wireguard", Config: json.RawMessage(`{"port":443}`)}
	if err := PortConflicts([]*store.Core{x1, wg}); err != nil {
		t.Fatal("tcp/udp on same number must not conflict:", err)
	}
	i1 := &store.Core{Name: "i1", Protocol: "ikev2"}
	i2 := &store.Core{Name: "i2", Protocol: "ikev2"}
	if err := PortConflicts([]*store.Core{i1, i2}); err == nil {
		t.Fatal("two ikev2 cores on one node accepted")
	}
	l := &store.Core{Name: "l", Protocol: "l2tp"}
	if err := PortConflicts([]*store.Core{i1, l}); err != nil {
		t.Fatal("ikev2 + l2tp share strongswan:", err)
	}
}

func TestParseOutboundLinks(t *testing.T) {
	links := map[string]string{
		"vless":  "vless://3c4a1a2e-1111-4222-8333-123456789abc@ex.com:443?type=ws&security=tls&sni=ex.com&path=%2Fws&host=ex.com#x",
		"trojan": "trojan://pass@ex.com:443?security=tls&sni=ex.com#t",
		"vmess":  "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","add":"ex.com","port":"443","id":"3c4a1a2e-1111-4222-8333-123456789abc","net":"ws","tls":"tls","path":"/v","host":"ex.com"}`)),
		"ss":     "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388#s",
		"ss-old": "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw@1.2.3.4:8388")),
		"wg":     "[Interface]\nPrivateKey = eK8z0+5ePcEuRHq8D9FrLTuRgmG87ufoCbKgFsjjSHE=\nAddress = 172.16.0.2/32, 2606:4700::2/128\nMTU = 1280\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = engage.cloudflareclient.com:2408\n",
	}
	for name, l := range links {
		o, err := ParseOutboundLink("out-"+strings.ReplaceAll(name, "-", ""), l)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if o.Config["protocol"] == nil {
			t.Errorf("%s: no protocol", name)
		}
	}
	if _, err := ParseOutboundLink("bad", "http://x"); err == nil {
		t.Fatal("http accepted")
	}
}

func TestImportXrayJSON(t *testing.T) {
	cfg := `{"inbounds":[{"tag":"api","protocol":"dokodemo-door","port":10085},
	 {"tag":"r1","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"www.x.com:443","serverNames":["www.x.com"],"privateKey":"` + GenerateReality("").PrivateKey + `","shortIds":["ab12"]}}}],
	 "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"warp","protocol":"wireguard","settings":{}}],
	 "routing":{"rules":[{"type":"field","domain":["geosite:openai"],"outboundTag":"warp"}]}}`
	r, err := ImportXrayJSON([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Inbounds) != 1 || len(r.Skipped) != 1 || len(r.Outbounds) != 1 || len(r.Rules) != 1 {
		t.Fatalf("%+v", r)
	}
	if _, err := NormalizeInbound(1, r.Inbounds[0], nil); err != nil {
		t.Fatal("imported inbound invalid:", err)
	}
}

func TestBuildNodeStateAccess(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	de, _ := s.CreateNode(ctx, store.NodeInput{Name: "germany", Address: "de.example.com"})
	us, _ := s.CreateNode(ctx, store.NodeInput{Name: "usa", Address: "us.example.com"})
	xc, _ := s.SaveCore(ctx, &store.Core{Name: "xray-germany", Protocol: "xray"})
	r := GenerateReality("www.speedtest.net")
	ibIn, err := NormalizeInbound(xc.ID, InboundInput{Tag: "de-reality", Protocol: "vless", Transport: "tcp", Security: "reality", Port: 443, SNI: "www.speedtest.net", RealityPriv: r.PrivateKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ib, _ := s.SaveInbound(ctx, ibIn)
	s.SetCoreNodes(ctx, xc.ID, []int64{de.ID})
	wa, _ := Adapter("wireguard")
	cfg, sec, _ := wa.Normalize(CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, Env{})
	wc, _ := s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	s.SetCoreNodes(ctx, wc.ID, []int64{de.ID, us.ID})
	hx, err := s.SaveHost(ctx, &store.Host{Remark: "xray-germany-host", Address: "de.example.com", Protocol: "vless", CoreID: xc.ID, InboundID: &ib.ID, NodeID: &de.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveHost(ctx, &store.Host{Remark: "wg-any", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID, Public: true}); err != nil {
		t.Fatal(err)
	}
	g, _ := s.SaveGroup(ctx, 0, store.GroupInput{Name: "vip", HostIDs: []int64{hx.ID}})
	vip, _ := s.CreateUser(ctx, store.UserInput{Username: "vipuser", GroupIDs: []int64{g.ID}, SpeedLimitMbps: 10}, 0)
	plain, _ := s.CreateUser(ctx, store.UserInput{Username: "plainuser"}, 0)
	off, _ := s.CreateUser(ctx, store.UserInput{Username: "offuser"}, 0)
	s.SetForcedStatus(ctx, []int64{off.ID}, store.StatusDisabled)

	sn, err := LoadSnapshot(ctx, s, Env{})
	if err != nil {
		t.Fatal(err)
	}
	stDE := sn.BuildNodeState(de.ID, 5)
	if stDE.Xray == nil || len(stDE.Xray.Inbounds) != 1 {
		t.Fatalf("xray missing: %+v", stDE.Xray)
	}
	xu := stDE.Xray.Inbounds[0].Users
	if len(xu) != 1 || xu[0].UserID != vip.ID || xu[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("only the group member may use the group host: %+v", xu)
	}
	if stDE.Xray.Inbounds[0].Reality == nil || stDE.Xray.Inbounds[0].Reality.PrivateKey != r.PrivateKey {
		t.Fatal("reality key not rendered")
	}
	if len(stDE.WireGuard) != 1 || len(stDE.WireGuard[0].Peers) != 2 {
		t.Fatalf("public wireguard host must include vip+plain but not disabled: %+v", stDE.WireGuard)
	}
	for _, p := range stDE.WireGuard[0].Peers {
		if p.UserID == off.ID {
			t.Fatal("disabled user rendered")
		}
	}
	if stDE.SpeedLimits[vip.ID] != 10 {
		t.Fatal("speed limit missing")
	}
	// Regression (real node): when a speed-limited user is cut off its
	// limit stays rendered (only the clients change), so xray is updated
	// live instead of restarted for every user.
	s.SetForcedStatus(ctx, []int64{vip.ID}, store.StatusDisabled)
	sn2, _ := LoadSnapshot(ctx, s, Env{})
	st2 := sn2.BuildNodeState(de.ID, 6)
	if st2.SpeedLimits[vip.ID] != 10 || len(st2.Xray.Inbounds[0].Users) != 0 {
		t.Fatalf("cut-off user: limits %v users %v", st2.SpeedLimits, st2.Xray.Inbounds[0].Users)
	}
	s.SetForcedStatus(ctx, []int64{vip.ID}, store.StatusActive)
	stUS := sn.BuildNodeState(us.ID, 5)
	if stUS.Xray != nil {
		t.Fatal("xray core not active on usa")
	}
	if len(stUS.WireGuard) != 1 || len(stUS.WireGuard[0].Peers) != 2 {
		t.Fatal("wireguard on usa")
	}
	_ = plain
}

// Regression (real 2-node setup): an ACME inbound active on two nodes must
// request each node's certificate for the domain of that node's host, not
// the inbound SNI (node 1's domain) on every node.
func TestACMEDomainPerNode(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	n1, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n.example.com"})
	n2, _ := s.CreateNode(ctx, store.NodeInput{Name: "n2", Address: "n2.example.com"})
	n3, _ := s.CreateNode(ctx, store.NodeInput{Name: "n3", Address: "203.0.113.9"})
	xc, _ := s.SaveCore(ctx, &store.Core{Name: "x", Protocol: "xray"})
	ibIn, err := NormalizeInbound(xc.ID, InboundInput{Tag: "ws-tls", Protocol: "vless", Transport: "ws", Security: "tls", Port: 2083, SNI: "n.example.com", Path: "/w", TLSMode: "acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ib, _ := s.SaveInbound(ctx, ibIn)
	s.SetCoreNodes(ctx, xc.ID, []int64{n1.ID, n2.ID, n3.ID})
	s.SaveHost(ctx, &store.Host{Remark: "h1", Address: "n.example.com", Protocol: "vless", CoreID: xc.ID, InboundID: &ib.ID, NodeID: &n1.ID})
	s.SaveHost(ctx, &store.Host{Remark: "h2", Address: "cdn-clean.example.net", SNI: "n2.example.com", Protocol: "vless", CoreID: xc.ID, InboundID: &ib.ID, NodeID: &n2.ID})
	s.SaveHost(ctx, &store.Host{Remark: "h3", Address: "203.0.113.9", Protocol: "vless", CoreID: xc.ID, InboundID: &ib.ID, NodeID: &n3.ID})
	sn, err := LoadSnapshot(ctx, s, Env{})
	if err != nil {
		t.Fatal(err)
	}
	for node, want := range map[int64]string{n1.ID: "n.example.com", n2.ID: "n2.example.com", n3.ID: "n.example.com"} {
		st := sn.BuildNodeState(node, 1)
		got := st.Xray.Inbounds[0]
		if got.TLS == nil || got.TLS.Domain != want || got.SNI != want {
			t.Errorf("node %d: certificate domain %+v, want %s", node, got.TLS, want)
		}
	}
}

// Hysteria2 with tls_mode acme: each node requests the certificate of its
// own hysteria host (SNI, else a domain address); IP-only hosts fall back to
// the core's self-signed certificate.
func TestHysteriaACMEDomainPerNode(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	n1, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n.example.com"})
	n2, _ := s.CreateNode(ctx, store.NodeInput{Name: "n2", Address: "n2.example.com"})
	n3, _ := s.CreateNode(ctx, store.NodeInput{Name: "n3", Address: "203.0.113.9"})
	a, _ := Adapter("hysteria2")
	if _, _, err := a.Normalize(CoreInput{Config: json.RawMessage(`{"port":8443,"tls_mode":"bogus"}`)}, nil, Env{}); err == nil {
		t.Fatal("invalid tls_mode accepted")
	}
	cfg, sec, err := a.Normalize(CoreInput{Config: json.RawMessage(`{"port":8443}`)}, nil, Env{})
	if err != nil || !strings.Contains(string(cfg), `"tls_mode":"self"`) {
		t.Fatalf("default mode must stay self-signed: %s %v", cfg, err)
	}
	cfg, sec, _ = a.Normalize(CoreInput{Config: json.RawMessage(`{"port":8443,"tls_mode":"acme"}`)}, nil, Env{})
	hc, _ := s.SaveCore(ctx, &store.Core{Name: "hy", Protocol: "hysteria2", Config: cfg, Secrets: sec})
	s.SetCoreNodes(ctx, hc.ID, []int64{n1.ID, n2.ID, n3.ID})
	s.SaveHost(ctx, &store.Host{Remark: "h1", Address: "n.example.com", Protocol: "hysteria2", CoreID: hc.ID, NodeID: &n1.ID})
	if _, err := s.SaveHost(ctx, &store.Host{Remark: "h2", Address: "198.51.100.2", SNI: "n2.example.com", Protocol: "hysteria2", CoreID: hc.ID, NodeID: &n2.ID}); err != nil {
		t.Fatal(err)
	}
	s.SaveHost(ctx, &store.Host{Remark: "h3", Address: "203.0.113.9", Protocol: "hysteria2", CoreID: hc.ID, NodeID: &n3.ID})
	sn, err := LoadSnapshot(ctx, s, Env{})
	if err != nil {
		t.Fatal(err)
	}
	for node, want := range map[int64]string{n1.ID: "acme n.example.com", n2.ID: "acme n2.example.com", n3.ID: "inline www.bing.com"} {
		st := sn.BuildNodeState(node, 1)
		if len(st.Hysteria2) != 1 {
			t.Fatalf("node %d: %+v", node, st.Hysteria2)
		}
		if got := st.Hysteria2[0].TLS.Mode + " " + st.Hysteria2[0].TLS.Domain; got != want {
			t.Errorf("node %d: tls %q, want %q", node, got, want)
		}
	}
}

// Regression (real node): changing a hysteria2 core's SNI kept the old
// self-signed certificate; hysteria's sniGuard then refused every client.
func TestHysteriaSNIChangeRegeneratesCert(t *testing.T) {
	a, _ := Adapter("hysteria2")
	cfg, sec, err := a.Normalize(CoreInput{Config: json.RawMessage(`{"port":8443,"sni":"www.bing.com"}`)}, nil, Env{})
	if err != nil {
		t.Fatal(err)
	}
	prev := &store.Core{Protocol: "hysteria2", Config: cfg, Secrets: sec}
	cfg2, sec2, err := a.Normalize(CoreInput{Config: json.RawMessage(`{"port":8443,"sni":"www.apple.com"}`)}, prev, Env{})
	if err != nil {
		t.Fatal(err)
	}
	if sec2["cert_pem"] == sec["cert_pem"] || !certNames(sec2["cert_pem"], "www.apple.com") {
		t.Fatal("certificate not regenerated for the new SNI")
	}
	var h1, h2 HysteriaConfig
	json.Unmarshal(cfg, &h1)
	json.Unmarshal(cfg2, &h2)
	if h1.CertPin == h2.CertPin {
		t.Fatal("pin not updated")
	}
	// unchanged SNI keeps the certificate (links stay valid)
	_, sec3, _ := a.Normalize(CoreInput{Config: json.RawMessage(`{"port":8443,"sni":"www.apple.com"}`)}, &store.Core{Protocol: "hysteria2", Config: cfg2, Secrets: sec2}, Env{})
	if sec3["cert_pem"] != sec2["cert_pem"] {
		t.Fatal("certificate regenerated without a change")
	}
}

// IKEv2 certificates the panel generates must carry an RSA key: Android's
// built-in IKEv2 client (the Vaslid VPN app) verifies RSA signatures only.
func TestIKEv2SelfSignedIsRSA(t *testing.T) {
	a, _ := Adapter("ikev2")
	for _, src := range []string{"self", "acme"} {
		c, sec, err := a.Normalize(CoreInput{Config: json.RawMessage(`{"auth_mode":"cert","server_address":"vpn.example.com","cert_source":"` + src + `"}`), Secrets: map[string]string{"psk": "abcdefgh12"}}, nil, Env{})
		if err != nil {
			t.Fatal(src, err)
		}
		_ = c
		if !RSACert(sec["cert_pem"]) || !strings.Contains(sec["key_pem"], "RSA PRIVATE KEY") {
			t.Fatalf("%s: IKEv2 certificate is not RSA", src)
		}
	}
	ec, _, err := SelfSigned("vpn.example.com", time.Hour)
	if err != nil || RSACert(ec) {
		t.Fatalf("SelfSigned (TLS inbounds) stays ECDSA: %v", err)
	}
	if RSACert("garbage") {
		t.Fatal("garbage accepted as RSA")
	}
}
