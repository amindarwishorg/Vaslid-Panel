package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

type fixture struct {
	s    *store.Store
	user *store.User
}

func setup(t *testing.T) *fixture {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	t.Cleanup(func() { d.Close() })
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "germany", Address: "de.example.com"})
	xc, _ := s.SaveCore(ctx, &store.Core{Name: "xray-de", Protocol: "xray"})
	s.SetCoreNodes(ctx, xc.ID, []int64{n.ID})
	r := protocols.GenerateReality("www.speedtest.net")
	mk := func(in protocols.InboundInput) *store.Inbound {
		ib, err := protocols.NormalizeInbound(xc.ID, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		ib, err = s.SaveInbound(ctx, ib)
		if err != nil {
			t.Fatal(err)
		}
		return ib
	}
	ibs := []*store.Inbound{
		mk(protocols.InboundInput{Tag: "vr", Protocol: "vless", Transport: "tcp", Security: "reality", Port: 443, SNI: "www.speedtest.net", RealityPriv: r.PrivateKey}),
		mk(protocols.InboundInput{Tag: "vw", Protocol: "vmess", Transport: "ws", Security: "tls", Port: 8443, SNI: "cdn.example.com", Path: "/ws"}),
		mk(protocols.InboundInput{Tag: "tg", Protocol: "trojan", Transport: "grpc", Security: "tls", Port: 2053, SNI: "cdn.example.com", ServiceName: "tg"}),
		mk(protocols.InboundInput{Tag: "ss", Protocol: "shadowsocks", Port: 8388, SSMethod: "2022-blake3-aes-128-gcm"}),
	}
	for _, ib := range ibs {
		id := ib.ID
		h := &store.Host{Remark: "{USERNAME}-{PROTOCOL}-{NODE_NAME}", Address: "de.example.com", Protocol: ib.Protocol, CoreID: xc.ID, InboundID: &id, NodeID: &n.ID, Public: true}
		if ib.Tag == "vw" {
			h.FragmentEnabled, h.FragmentLength, h.FragmentInterval = true, "40-60", "10-20"
			p := int64(443)
			h.Port, h.SNI = &p, "front.example.com"
		}
		if _, err := s.SaveHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	add := func(proto string, cfg string, secrets map[string]string) {
		a, _ := protocols.Adapter(proto)
		c, sec, err := a.Normalize(protocols.CoreInput{Config: json.RawMessage(cfg), Secrets: secrets}, nil, protocols.Env{})
		if err != nil {
			t.Fatal(proto, err)
		}
		core, err := s.SaveCore(ctx, &store.Core{Name: proto + "-de", Protocol: proto, Config: c, Secrets: sec})
		if err != nil {
			t.Fatal(err)
		}
		s.SetCoreNodes(ctx, core.ID, []int64{n.ID})
		if _, err := s.SaveHost(ctx, &store.Host{Remark: proto + "-host", Address: "de.example.com", Protocol: proto, CoreID: core.ID, NodeID: &n.ID, Public: true}); err != nil {
			t.Fatal(err)
		}
	}
	add("wireguard", `{"port":51820,"mtu":1420}`, nil)
	add("hysteria2", `{"port":8444}`, map[string]string{"obfs_password": "obfspass"})
	add("ikev2", `{"auth_mode":"cert","server_address":"vpn.example.com","cert_source":"self"}`, map[string]string{"psk": "abcdefgh12"})
	add("l2tp", `{}`, map[string]string{"psk": "l2tppsk123"})
	add("ipsec", `{}`, map[string]string{"psk": "ipsecpsk123"})
	exp := time.Now().Add(30 * 24 * time.Hour).Unix()
	u, err := s.CreateUser(ctx, store.UserInput{Username: "sara", DataLimitGB: 10, ExpireAt: &exp}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{s: s, user: u}
}

func TestBuildAllProtocols(t *testing.T) {
	f := setup(t)
	c, err := Load(context.Background(), f.s, f.user)
	if err != nil {
		t.Fatal(err)
	}
	items := c.Build()
	for _, it := range items {
		if _, ok := securityL[it.Security]; !ok {
			t.Errorf("%s: no honest security label (%q)", it.Remark, it.Security)
		}
	}
	got := map[string]Item{}
	for _, it := range items {
		got[it.Protocol] = it
	}
	for _, p := range []string{"vless", "vmess", "trojan", "shadowsocks", "wireguard", "hysteria2", "ikev2", "l2tp", "ipsec"} {
		if _, ok := got[p]; !ok {
			t.Errorf("missing %s", p)
		}
	}
	v := got["vless"]
	u, err := url.Parse(v.Link)
	if err != nil || u.Scheme != "vless" || u.User.Username() != f.user.UUID {
		t.Fatalf("vless link %s", v.Link)
	}
	q := u.Query()
	if q.Get("security") != "reality" || q.Get("pbk") == "" || q.Get("sid") == "" || q.Get("flow") != "xtls-rprx-vision" || q.Get("sni") != "www.speedtest.net" {
		t.Fatalf("vless reality params %v", q)
	}
	if !strings.HasSuffix(v.Link, "#"+url.PathEscape("sara-VLESS-germany")) {
		t.Fatalf("dynamic remark not rendered: %s", v.Link)
	}
	vm := got["vmess"]
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(vm.Link, "vmess://"))
	var vj map[string]any
	json.Unmarshal(raw, &vj)
	if vj["port"] != "443" || vj["sni"] != "front.example.com" || vj["path"] != "/ws" || vj["net"] != "ws" || vj["fragment"] == nil {
		t.Fatalf("vmess host overrides not applied: %v", vj)
	}
	tr, _ := url.Parse(got["trojan"].Link)
	if tr.Query().Get("type") != "grpc" || tr.Query().Get("serviceName") != "tg" {
		t.Fatal("trojan grpc")
	}
	ss := got["shadowsocks"].Link
	info, _ := url.Parse(ss)
	dec, _ := base64.RawURLEncoding.DecodeString(info.User.Username())
	parts := strings.SplitN(string(dec), ":", 3)
	if parts[0] != "2022-blake3-aes-128-gcm" || len(parts) != 3 {
		t.Fatalf("ss2022 link must carry server:user key: %s", dec)
	}
	wg := got["wireguard"]
	if !strings.Contains(wg.Text, "[Interface]") || !strings.Contains(wg.Text, "Endpoint = de.example.com:51820") || !strings.Contains(wg.Text, f.user.WGPrivateKey) || len(wg.Files) != 1 {
		t.Fatalf("wireguard conf %s", wg.Text)
	}
	hy, _ := url.Parse(got["hysteria2"].Link)
	if hy.Scheme != "hysteria2" || hy.Query().Get("obfs") != "salamander" || len(hy.Query().Get("pinSHA256")) != 64 || hy.Query().Get("insecure") != "1" {
		t.Fatalf("hy2 %s", got["hysteria2"].Link)
	}
	// Regression (V2Box): the auth is the secret alone, no "u7:" prefix.
	if _, hasPw := hy.User.Password(); hy.User.Username() != f.user.Secret || hasPw {
		t.Fatalf("hy2 auth must be the bare secret: %s", got["hysteria2"].Link)
	}
	if !strings.Contains(got["l2tp"].Text, "l2tppsk123") || !strings.Contains(got["ipsec"].Text, f.user.Secret) {
		t.Fatal("text credentials")
	}
	var ikev2Host *store.Host
	for _, h := range c.Hosts {
		if h.Protocol == "ikev2" {
			ikev2Host = h
		}
	}
	mc, err := c.MobileConfig(ikev2Host)
	if err != nil || !strings.Contains(mc, "com.apple.vpn.managed") || !strings.Contains(mc, "com.apple.security.root") {
		t.Fatalf("mobileconfig %v", err)
	}
	// v1.1.0: Connect On Demand variant — a valid plist, its own
	// identifiers (both profiles can be installed), rules for Wi-Fi and
	// cellular; the standard profile has no on-demand rules
	od, err := c.MobileConfigMode(ikev2Host, true)
	if err != nil || !strings.Contains(od, "<key>OnDemandEnabled</key><integer>1</integer>") || !strings.Contains(od, "<string>Cellular</string>") ||
		!strings.Contains(od, "<string>WiFi</string>") || strings.Contains(mc, "OnDemandEnabled") {
		t.Fatalf("on-demand profile: %v", err)
	}
	if err := xml.Unmarshal([]byte(od), new(struct{})); err != nil {
		t.Fatalf("on-demand profile is not valid XML: %v", err)
	}
	idOf := func(p string) string { i := strings.Index(p, "com.vaslid.vpn."); return p[i : i+52] }
	if idOf(od) == idOf(mc) {
		t.Fatal("on-demand profile must have its own payload identifier")
	}
	sw, err := c.SSwan(ikev2Host)
	if err != nil || !strings.Contains(sw, "ikev2-eap") || !strings.Contains(sw, `"cert"`) {
		t.Fatal("sswan (self-signed core: the certificate is pinned)")
	}
	// v1.5.0 regression (owner report, IKEv2 downloaded profiles): an acme
	// core's stored cert_pem is the self-signed placeholder, the node
	// presents Let's Encrypt. Pinning the placeholder failed every
	// strongSwan import; the profiles must use the public CAs instead.
	core := c.Cores[ikev2Host.CoreID]
	saved := core.Config
	core.Config = json.RawMessage(`{"auth_mode":"cert","server_address":"vpn.example.com","cert_source":"acme"}`)
	sw, _ = c.SSwan(ikev2Host)
	mc, _ = c.MobileConfig(ikev2Host)
	if strings.Contains(sw, `"cert"`) || strings.Contains(mc, "com.apple.security.root") {
		t.Fatalf("acme core: profiles must not pin the placeholder certificate:\n%s", sw)
	}
	core.Config = saved
	js, err := c.XrayJSON()
	if err != nil || !strings.Contains(string(js), `"fragment"`) {
		t.Fatalf("xray json fragment missing: %v", err)
	}
	body, _ := base64.StdEncoding.DecodeString(LinksBase64(items))
	if strings.Count(string(body), "\n") < 5 {
		t.Fatal("base64 subscription")
	}
	page, err := c.RenderPage("https://sub.example.com/sub/tok", "nonce", "csrf")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sara", "<svg", "بازنشانی کلید دسترسی", "WireGuard", "IKEv2", "L2TP", "10 GB", "۱۰ گیگابایت"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(string(page), "PPTP") {
		t.Error("PPTP (removed in v1.2.0) on the subscription page")
	}
}

func TestLimitedUserGetsNoConfigsOnPage(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.s.SetForcedStatus(ctx, []int64{f.user.ID}, store.StatusLimited)
	u, _ := f.s.GetUser(ctx, f.user.ID)
	c, _ := Load(ctx, f.s, u)
	page, _ := c.RenderPage("https://x/sub/t", "n", "c")
	if strings.Contains(string(page), "vless://") {
		t.Fatal("limited user must not receive links")
	}
}

func TestRemarkVariables(t *testing.T) {
	exp := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC).Unix()
	u := &store.User{Username: "ali", Status: "active", DataLimit: 10 << 30, UsedBytes: 3 << 30, ExpireAt: &exp}
	c := &Context{User: u, ServerName: "Vaslid", Loc: time.UTC, Now: time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC), Nodes: map[int64]*store.Node{}}
	r := c.RenderRemark(&store.Host{Remark: "{USERNAME}|{PROTOCOL}|{EXPIRE_DATE}|{DAYS_LEFT}|{DATA_USAGE}|{DATA_LEFT}|{DATA_LIMIT}|{SERVER_NAME}|{STATUS}", Protocol: "vless"})
	want := "ali|VLESS|1405/09/01|10|3.00 GB|7.00 GB|10.00 GB|Vaslid|فعال"
	if r != want {
		t.Fatalf("got %s want %s", r, want)
	}
}

// Regression (V2Box): with tls_mode acme a hysteria2 link verifies the
// node's real certificate: sni is the host domain, no insecure, no pin.
func TestHysteriaACMELink(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cores, _ := f.s.ListCores(ctx, "hysteria2")
	for _, c := range cores {
		if c.Protocol != "hysteria2" {
			continue
		}
		a, _ := protocols.Adapter("hysteria2")
		cfg, sec, err := a.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":8444,"tls_mode":"acme"}`), Secrets: map[string]string{"obfs_password": "obfspass"}}, c, protocols.Env{})
		if err != nil {
			t.Fatal(err)
		}
		c.Config, c.Secrets = cfg, sec
		if _, err := f.s.SaveCore(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	c, err := Load(ctx, f.s, f.user)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range c.Build() {
		if it.Protocol != "hysteria2" {
			continue
		}
		u, _ := url.Parse(it.Link)
		q := u.Query()
		if q.Get("sni") != "de.example.com" || q.Has("insecure") || q.Has("pinSHA256") || q.Get("obfs-password") != "obfspass" {
			t.Fatalf("acme hy2 link: %s", it.Link)
		}
		return
	}
	t.Fatal("no hysteria2 item")
}

// The page labels each config with what its link really provides and shows
// a user its own dedicated IP (only its own, only when allowed).
func TestPageSecurityLabelsAndDedicatedIP(t *testing.T) {
	c := &Context{User: &store.User{Username: "u", Status: store.StatusActive}, DedicatedIPs: []string{"198.51.100.10 (ip1.example.com)"}}
	page, err := c.RenderPage("https://p.example.com/sub/abc", "n", "c")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "198.51.100.10 (ip1.example.com)") {
		t.Fatal("dedicated IP not shown")
	}
	for sec, lvl := range map[string]string{"tls": "ok", "insecure": "bad", "pinned": "warn", "none": "bad", "reality": "ok"} {
		if securityL[sec].lvl != lvl {
			t.Errorf("%s: level %s", sec, securityL[sec].lvl)
		}
	}
}
