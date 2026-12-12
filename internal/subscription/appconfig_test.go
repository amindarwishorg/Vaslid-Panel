package subscription

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

var updateGolden = flag.Bool("update", false, "rewrite android/engine/testdata/endpoints.json")

// goldenPath holds every endpoint variant the panel produces for the app;
// android/engine's tests load each one through Xray's own config parser
// (engine.Validate). Regenerate with: go test ./internal/subscription -run AppConfig -update
const goldenPath = "../../android/engine/testdata/endpoints.json"

func appFixture(t *testing.T) (*fixture, *Context) {
	f := setup(t)
	ctx := context.Background()
	cores, _ := f.s.ListCores(ctx, "xray")
	xc := cores[0]
	nodes, _ := f.s.ListNodes(ctx)
	n := nodes[0]
	r := protocols.GenerateReality("www.microsoft.com")
	for _, in := range []protocols.InboundInput{
		{Tag: "vtls-self", Protocol: "vless", Transport: "tcp", Security: "tls", Port: 9443, SNI: "self.example.com", TLSMode: "self"},
		{Tag: "vgrpc-r", Protocol: "vless", Transport: "grpc", Security: "reality", Port: 9444, SNI: "www.microsoft.com", ServiceName: "gr", RealityPriv: r.PrivateKey},
		{Tag: "vws-plain", Protocol: "vless", Transport: "ws", Security: "none", Port: 9080, Path: "/v"},
		{Tag: "trojan-tcp", Protocol: "trojan", Transport: "tcp", Security: "tls", Port: 9445, SNI: "cdn.example.com"},
		{Tag: "vmess-tcp", Protocol: "vmess", Transport: "tcp", Security: "none", Port: 9081},
		{Tag: "ss-chacha", Protocol: "shadowsocks", Port: 9388, SSMethod: "chacha20-ietf-poly1305"},
	} {
		ib, err := protocols.NormalizeInbound(xc.ID, in, nil)
		if err != nil {
			t.Fatal(in.Tag, err)
		}
		ib, err = f.s.SaveInbound(ctx, ib)
		if err != nil {
			t.Fatal(err)
		}
		id := ib.ID
		if _, err := f.s.SaveHost(ctx, &store.Host{Remark: in.Tag, Address: "de.example.com", Protocol: ib.Protocol, CoreID: xc.ID, InboundID: &id, NodeID: &n.ID, Public: true}); err != nil {
			t.Fatal(err)
		}
	}
	// IKEv2 in PSK + EAP mode (not available in Android's built-in client)
	a, _ := protocols.Adapter("ikev2")
	c, sec, err := a.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"auth_mode":"psk","server_address":"vpn2.example.com","cert_source":"self"}`), Secrets: map[string]string{"psk": "pskpskpsk12"}}, nil, protocols.Env{})
	if err != nil {
		t.Fatal(err)
	}
	core, _ := f.s.SaveCore(ctx, &store.Core{Name: "ikev2-psk", Protocol: "ikev2", Config: c, Secrets: sec})
	f.s.SetCoreNodes(ctx, core.ID, []int64{n.ID})
	f.s.SaveHost(ctx, &store.Host{Remark: "ikev2-psk", Address: "de.example.com", Protocol: "ikev2", CoreID: core.ID, NodeID: &n.ID, Public: true})
	// IKEv2 (cert + EAP) whose server identity is the address dialed: usable
	// in Android's built-in client. The shared fixture's core identifies as
	// vpn.example.com on host de.example.com: unsupported (ikev2_server_id).
	c2, sec2, err := a.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"auth_mode":"cert","server_address":"de2.example.com","cert_source":"self"}`), Secrets: map[string]string{"psk": "pskpskpsk12"}}, nil, protocols.Env{})
	if err != nil {
		t.Fatal(err)
	}
	core2, _ := f.s.SaveCore(ctx, &store.Core{Name: "ikev2-same-id", Protocol: "ikev2", Config: c2, Secrets: sec2})
	f.s.SetCoreNodes(ctx, core2.ID, []int64{n.ID})
	f.s.SaveHost(ctx, &store.Host{Remark: "ikev2-same-id", Address: "de2.example.com", Protocol: "ikev2", CoreID: core2.ID, NodeID: &n.ID, Public: true})
	// IKEv2 with an ECDSA server certificate (custom): Android's built-in
	// client verifies RSA only, so the app gets no usable endpoint
	ec, ek, err := protocols.SelfSigned("de3.example.com", time.Hour*24*365)
	if err != nil {
		t.Fatal(err)
	}
	c3, sec3, err := a.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"auth_mode":"cert","server_address":"de3.example.com","cert_source":"custom"}`), Secrets: map[string]string{"psk": "pskpskpsk12", "cert_pem": ec, "key_pem": ek}}, nil, protocols.Env{})
	if err != nil {
		t.Fatal(err)
	}
	core3, _ := f.s.SaveCore(ctx, &store.Core{Name: "ikev2-ecdsa", Protocol: "ikev2", Config: c3, Secrets: sec3})
	f.s.SetCoreNodes(ctx, core3.ID, []int64{n.ID})
	f.s.SaveHost(ctx, &store.Host{Remark: "ikev2-ecdsa", Address: "de3.example.com", Protocol: "ikev2", CoreID: core3.ID, NodeID: &n.ID, Public: true})
	sc, err := Load(ctx, f.s, f.user)
	if err != nil {
		t.Fatal(err)
	}
	return f, sc
}

func TestAppConfigEndpoints(t *testing.T) {
	f, sc := appFixture(t)
	cfg := sc.AppConfig(nil)
	byVariant := map[string]AppEndpoint{}
	engines := map[string]int{}
	for _, e := range cfg.Endpoints {
		byVariant[e.Remark] = e
		engines[e.Engine]++
		switch e.Engine {
		case "xray":
			if e.Outbound == nil || e.Outbound["tag"] != "proxy" {
				t.Errorf("%s: no proxy outbound", e.Remark)
			}
			b, _ := json.Marshal(e.Outbound)
			// never "allowInsecure": Xray 26 rejects it, pinning replaces it
			if strings.Contains(string(b), "allowInsecure") {
				t.Errorf("%s: allowInsecure in outbound", e.Remark)
			}
		case "ikev2":
			if e.IKEv2 == nil || e.IKEv2.Password != f.user.Secret || e.IKEv2.CACert == "" {
				t.Errorf("%s: ikev2 params %+v", e.Remark, e.IKEv2)
			}
		case "none":
			if e.Reason == "" {
				t.Errorf("%s: no reason", e.Remark)
			}
		}
	}
	plain := 0
	for _, e := range cfg.Endpoints {
		if e.Reason == "plain_unencrypted" {
			plain++
			if e.Outbound != nil || !strings.Contains(e.Variant, "vless") {
				t.Errorf("plain endpoint %+v", e)
			}
		}
	}
	if plain != 1 {
		t.Fatalf("plain VLESS endpoints marked: %d", plain)
	}
	// v1.4.0 (W-27): L2TP is not listed in the app at all (5 unusable
	// endpoints remain, each with its reason); the user still has it in
	// the subscription items
	// v1.4.0 (W-25/W-26): IKEv2 PSK + EAP, the cert cores' PSK + EAP
	// connection where the certificate path does not work on Android, and
	// IPsec XAuth run on the app's strongSwan helper (engine charon); only
	// the plain VLESS endpoint stays unusable
	if engines["xray"] < 10 || engines["ikev2"] != 1 || engines["charon"] != 4 || engines["none"] != 1 {
		t.Fatalf("engines %v", engines)
	}
	l2tpItems := 0
	for _, it := range sc.Build() {
		if it.Protocol == contract.ProtoL2TP {
			l2tpItems++
		}
	}
	if l2tpItems == 0 {
		t.Fatal("fixture has no L2TP item")
	}
	for _, e := range cfg.Endpoints {
		if e.Protocol == contract.ProtoL2TP {
			t.Fatalf("L2TP endpoint listed in the app: %+v", e)
		}
	}
	corePSK := func(e AppEndpoint) string {
		for _, h := range sc.Hosts {
			if h.ID == e.ID {
				return sc.Cores[h.CoreID].Secrets["psk"]
			}
		}
		return ""
	}
	charonOK := func(e AppEndpoint, mode, remoteID string) {
		t.Helper()
		ch := e.Charon
		if e.Engine != "charon" || ch == nil || ch.Mode != mode || ch.RemoteID != remoteID || ch.Server != e.Address || ch.Port != 500 ||
			ch.Username != contract.UserEmail(f.user.ID) || ch.Password != f.user.Secret || ch.PSK == "" || ch.PSK != corePSK(e) || e.SecurityClass != "ipsec" || e.Reason != "" {
			t.Fatalf("%s: charon endpoint %+v %+v", e.Remark, e, ch)
		}
	}
	idMismatch := 0
	for _, e := range cfg.Endpoints {
		if e.Engine == "ikev2" && (e.IKEv2 == nil || !strings.EqualFold(e.IKEv2.RemoteID, e.IKEv2.Server)) {
			t.Errorf("usable IKEv2 endpoint with a server id other than its address: %+v", e.IKEv2)
		}
		if e.Charon != nil && e.Charon.Mode == "ikev2-psk-eap" && strings.HasPrefix(e.Charon.RemoteID, "psk.") && e.Remark != "ikev2-ecdsa" {
			// cert core whose server id is not the address dialed
			idMismatch++
			charonOK(e, "ikev2-psk-eap", e.Charon.RemoteID)
			if e.IKEv2 != nil {
				t.Errorf("server id mismatch still on the built-in IKEv2: %+v", e)
			}
		}
		switch {
		case e.Engine == "ikev2":
			// v1.5.0: built-in parameters for old apps and the same
			// connection through the helper for app 1.2.0
			if ch := e.Charon; ch == nil || ch.Mode != "ikev2-cert-eap" || ch.Server != e.IKEv2.Server || !strings.EqualFold(ch.RemoteID, e.IKEv2.RemoteID) ||
				ch.Username != e.IKEv2.Username || ch.Password != e.IKEv2.Password || ch.CACert != e.IKEv2.CACert || ch.Port != 500 {
				t.Errorf("ikev2 endpoint without matching helper parameters: %+v / %+v", e.IKEv2, e.Charon)
			}
		case e.Engine != "charon" && e.Charon != nil:
			t.Errorf("charon parameters on engine %s", e.Engine)
		}
	}
	charonOK(byVariant["ikev2-ecdsa"], "ikev2-psk-eap", "psk.de3.example.com")
	if e := byVariant["ikev2-same-id"]; e.Engine != "ikev2" || !protocols.RSACert(e.IKEv2.CACert) {
		t.Fatalf("self-signed IKEv2 certificate must be RSA for Android: %+v", e)
	}
	if idMismatch != 1 {
		t.Fatalf("IKEv2 endpoints with another server id: %d", idMismatch)
	}
	charonOK(byVariant["ikev2-psk"], "ikev2-psk-eap", "vpn2.example.com")
	xauth := 0
	for _, e := range cfg.Endpoints {
		if e.Protocol == contract.ProtoIPsec {
			xauth++
			charonOK(e, "ikev1-xauth-psk", "")
		}
	}
	if xauth != 1 {
		t.Fatalf("XAuth endpoints: %d", xauth)
	}
	if e := byVariant["vtls-self"]; !strings.Contains(mustJSON(e.Outbound), "pinnedPeerCertSha256") {
		t.Fatalf("self-signed TLS must be pinned: %s", mustJSON(e.Outbound))
	}
	if e := byVariant["hysteria2-host"]; !strings.Contains(mustJSON(e.Outbound), `"salamander"`) || !strings.Contains(mustJSON(e.Outbound), "pinnedPeerCertSha256") {
		t.Fatalf("hysteria2: %s", mustJSON(e.Outbound))
	}
	// xray endpoints come first; the version is stable for the same input
	if cfg.Endpoints[0].Engine != "xray" || sc.AppConfig(nil).Version != cfg.Version {
		t.Fatal("order or version")
	}
	// the user may not use what the subscription does not offer
	for _, e := range cfg.Endpoints {
		found := false
		for _, h := range sc.Hosts {
			found = found || h.ID == e.ID
		}
		if !found {
			t.Fatalf("endpoint %d not among the user's hosts", e.ID)
		}
	}
	// golden file for the engine tests: secrets of this throwaway fixture
	// only (in-memory DB, generated keys)
	var xr []AppEndpoint
	for _, e := range cfg.Endpoints {
		if e.Engine == "xray" {
			xr = append(xr, e)
		}
	}
	b, _ := json.MarshalIndent(xr, "", "  ")
	if *updateGolden {
		if err := os.WriteFile(goldenPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	old, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	var oldList []AppEndpoint
	json.Unmarshal(old, &oldList)
	if len(oldList) != len(xr) {
		t.Fatalf("golden file has %d xray endpoints, the panel produces %d: run go test ./internal/subscription -run AppConfig -update", len(oldList), len(xr))
	}
	for i := range xr {
		if shape(oldList[i].Outbound) != shape(xr[i].Outbound) {
			t.Errorf("%s: outbound shape changed: run -update and the engine tests", xr[i].Remark)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// shape is the JSON key structure (values differ between runs: generated keys).
func shape(v any) string {
	raw, _ := json.Marshal(v)
	json.Unmarshal(raw, &v)
	var b bytes.Buffer
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sortStrings(keys)
			b.WriteString("{")
			for _, k := range keys {
				b.WriteString(k + ":")
				walk(x[k])
				b.WriteString(",")
			}
			b.WriteString("}")
		case []any:
			b.WriteString("[")
			for _, e := range x {
				walk(e)
			}
			b.WriteString("]")
		}
	}
	walk(v)
	return b.String()
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// Xray ≥ 26.11 refuses unencrypted VLESS/Trojan to public addresses: the
// app lists them as unsupported instead of failing to start.
func TestPlainOverInternet(t *testing.T) {
	vless := func(addr, sec, enc string) map[string]any {
		return map[string]any{"settings": map[string]any{"vnext": []any{map[string]any{"address": addr,
			"users": []any{map[string]any{"encryption": enc}}}}}, "streamSettings": map[string]any{"security": sec}}
	}
	trojan := func(addr, sec string) map[string]any {
		return map[string]any{"settings": map[string]any{"servers": []any{map[string]any{"address": addr}}},
			"streamSettings": map[string]any{"security": sec}}
	}
	for _, c := range []struct {
		proto string
		ob    map[string]any
		want  bool
	}{
		{"vless", vless("203.0.113.5", "none", "none"), true},
		{"vless", vless("node.example.com", "", ""), true},
		{"vless", vless("node.example.com", "tls", "none"), false},
		{"vless", vless("node.example.com", "reality", "none"), false},
		{"vless", vless("node.example.com", "none", "mlkem768x25519plus.native.0rtt.abc"), false},
		{"vless", vless("10.0.0.5", "none", "none"), false},
		{"trojan", trojan("203.0.113.5", "none"), true},
		{"trojan", trojan("203.0.113.5", "tls"), false},
		{"vmess", vless("203.0.113.5", "none", "none"), false},
		{"shadowsocks", trojan("203.0.113.5", "none"), false},
	} {
		if got := plainOverInternet(c.proto, c.ob); got != c.want {
			t.Errorf("%s %v: got %v", c.proto, c.ob, got)
		}
	}
}

// v1.4.0 (W-24, plan E6): every endpoint carries how its traffic is really
// protected; TLS without verification and unencrypted configs are not used
// by the app unless the administrator allows insecure configurations, and
// even then the app's engine (Xray 26) refuses unverified TLS.
func TestAppSecurityClass(t *testing.T) {
	for _, tc := range []struct {
		proto string
		ob    map[string]any
		want  string
	}{
		{"vless", map[string]any{"streamSettings": map[string]any{"security": "reality"}}, "reality"},
		{"trojan", map[string]any{"streamSettings": map[string]any{"security": "tls", "tlsSettings": map[string]any{"pinnedPeerCertSha256": "ab"}}}, "tls"},
		{"vless", map[string]any{"streamSettings": map[string]any{"security": "tls", "tlsSettings": map[string]any{"allowInsecure": true}}}, "tls_noverify"},
		{"vmess", map[string]any{"streamSettings": map[string]any{"security": "none"}}, "protocol"},
		{"shadowsocks", map[string]any{"settings": map[string]any{"servers": []any{map[string]any{"method": "2022-blake3-aes-128-gcm"}}}}, "protocol"},
		{"shadowsocks", map[string]any{"settings": map[string]any{"servers": []any{map[string]any{"method": "none"}}}}, "none"},
		{"vless", map[string]any{"settings": map[string]any{"vnext": []any{map[string]any{"users": []any{map[string]any{"encryption": "mlkem768x25519plus.native.0rtt.x"}}}}}}, "protocol"},
		{"vless", map[string]any{"settings": map[string]any{"vnext": []any{map[string]any{"users": []any{map[string]any{"encryption": "none"}}}}}}, "none"},
	} {
		if got := securityClass(tc.proto, tc.ob); got != tc.want {
			t.Errorf("%s %v: %s, want %s", tc.proto, tc.ob, got, tc.want)
		}
	}
	for link, want := range map[string]bool{
		"vless://u@h:443?security=tls&allowInsecure=1#x":            true,
		"vless://u@h:443?security=tls&allowInsecure=1&pcs=abcdef#x": false, // pinned
		"trojan://p@h:443?security=tls&sni=h#x":                     false,
		"vmess://eyJhbGxvd0luc2VjdXJlIjoiMSIsImFkZCI6ImgifQ==":      true, // {"allowInsecure":"1","add":"h"}
		"vmess://eyJhZGQiOiJoIn0=":                                  false,
	} {
		if got := linkUnverifiedTLS(link); got != want {
			t.Errorf("%s: %v, want %v", link, got, want)
		}
	}
	_, sc := appFixture(t)
	for _, e := range sc.AppConfig(nil).Endpoints {
		if e.SecurityClass == "" && e.Engine != "none" {
			t.Errorf("%s: no security class", e.Remark)
		}
		if e.Engine != "none" && (e.SecurityClass == "none" || e.SecurityClass == "tls_noverify") {
			t.Errorf("%s: insecure endpoint usable by default (%s)", e.Remark, e.SecurityClass)
		}
	}
}

// A certificate core without a PSK whose server identity is not the address
// dialed (a relay's ingress; real test: the exit IP's IKEv2 behind
// tun.vaslid.com was "not selectable"): the app's helper authenticates the
// server's certificate for its identity (v1.4.0, ikev2-cert-eap).
func TestAppConfigIKEv2CertThroughHelper(t *testing.T) {
	f, _ := appFixture(t)
	ctx := context.Background()
	nodes, _ := f.s.ListNodes(ctx)
	a, _ := protocols.Adapter("ikev2")
	for _, tc := range []struct{ name, src string }{{"ikev2-relay-self", "self"}, {"ikev2-relay-acme", "acme"}} {
		c, sec, err := a.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"auth_mode":"cert","server_address":"ip1.exit.example.com","cert_source":"` + tc.src + `"}`)}, nil, protocols.Env{})
		if err != nil {
			t.Fatal(err)
		}
		core, _ := f.s.SaveCore(ctx, &store.Core{Name: tc.name, Protocol: "ikev2", Config: c, Secrets: sec})
		f.s.SetCoreNodes(ctx, core.ID, []int64{nodes[0].ID})
		f.s.SaveHost(ctx, &store.Host{Remark: tc.name, Address: "tun.example.com", Protocol: "ikev2", CoreID: core.ID, NodeID: &nodes[0].ID, Public: true})
	}
	sc, err := Load(ctx, f.s, f.user)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]AppEndpoint{}
	for _, e := range sc.AppConfig(nil).Endpoints {
		got[e.Remark] = e
	}
	for _, name := range []string{"ikev2-relay-self", "ikev2-relay-acme"} {
		e := got[name]
		ch := e.Charon
		if e.Engine != "charon" || e.Reason != "" || ch == nil || ch.Mode != "ikev2-cert-eap" || ch.RemoteID != "ip1.exit.example.com" ||
			ch.Server != "tun.example.com" || ch.PSK != "" || ch.Password != f.user.Secret || e.IKEv2 != nil || e.SecurityClass != "ipsec" {
			t.Fatalf("%s: %+v %+v", name, e, ch)
		}
		if self := name == "ikev2-relay-self"; self != (ch.CACert != "") {
			t.Fatalf("%s: CA certificate present=%v (self-signed: its own; acme: system CAs)", name, ch.CACert != "")
		}
	}
}
