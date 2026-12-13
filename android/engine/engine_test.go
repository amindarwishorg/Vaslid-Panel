package engine

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xtun "github.com/xtls/xray-core/proxy/tun"
	"golang.org/x/net/dns/dnsmessage"
)

func endpoints(t *testing.T) []json.RawMessage {
	b, err := os.ReadFile("testdata/endpoints.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []json.RawMessage
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) < 10 {
		t.Fatalf("only %d endpoints", len(list))
	}
	return list
}

// Every endpoint variant the panel produces builds a configuration that
// Xray-core itself accepts (parse and instance construction), with the
// TUN inbound and with the probe's SOCKS inbound.
func TestEveryPanelEndpointIsAcceptedByXray(t *testing.T) {
	for _, ep := range endpoints(t) {
		var meta struct{ Remark, Variant string }
		json.Unmarshal(ep, &meta)
		for _, opt := range []string{`{"tun":true,"dns":["9.9.9.9"]}`, `{"tun":false,"socks_port":19080,"bypass_lan":true}`} {
			cfg, err := BuildConfig(string(ep), opt)
			if err != nil {
				t.Fatalf("%s: %v", meta.Remark, err)
			}
			if strings.Contains(opt, `"tun":true`) {
				// the TUN device is only created on Start; New validates
				if msg := Validate(cfg); msg != "" && !strings.Contains(msg, "tun") {
					t.Errorf("%s (%s) tun: %s", meta.Remark, meta.Variant, msg)
				}
				continue
			}
			if msg := Validate(cfg); msg != "" {
				t.Errorf("%s (%s): %s", meta.Remark, meta.Variant, msg)
			}
		}
	}
}

func TestBuildConfigLeakRules(t *testing.T) {
	ep := endpoints(t)[0]
	cfg, err := BuildConfig(string(ep), `{"tun":true}`)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	json.Unmarshal([]byte(cfg), &c)
	rules := c["routing"].(map[string]any)["rules"].([]any)
	var v6block, last bool
	for i, r := range rules {
		m := r.(map[string]any)
		if ips, ok := m["ip"].([]any); ok && len(ips) == 1 && ips[0] == "::/0" && m["outboundTag"] == "block" {
			v6block = true
		}
		if i == len(rules)-1 && m["outboundTag"] == "proxy" {
			last = true
		}
		if m["outboundTag"] == "direct" {
			t.Fatal("direct route without bypass_lan")
		}
	}
	if !v6block || !last {
		t.Fatalf("leak rules missing: v6block=%v catch-all=%v", v6block, last)
	}
	if c["dns"].(map[string]any)["queryStrategy"] != "UseIPv4" {
		t.Fatal("DNS must not return AAAA (IPv6 is blocked)")
	}
	// non-xray endpoints and wrong tags are refused
	if _, err := BuildConfig(`{"engine":"ikev2"}`, ""); err == nil {
		t.Fatal("ikev2 endpoint accepted")
	}
	if _, err := BuildConfig(`{"engine":"xray","outbound":{"tag":"x","protocol":"freedom"}}`, ""); err == nil {
		t.Fatal("wrong tag accepted")
	}
}

func TestProbeConfigHasNoInbound(t *testing.T) {
	cfg, err := BuildConfig(string(endpoints(t)[0]), `{"tun":false,"no_inbound":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, `"inbounds":[]`) {
		t.Fatal("probe config has an inbound")
	}
	if msg := Validate(cfg); msg != "" {
		t.Fatal(msg)
	}
}

func TestBootstrapDNSList(t *testing.T) {
	SetBootstrapDNS(" 10.0.2.3, ,bogus,127.0.0.1,fe80::1%wlan0,2001:4860:4860::8888,1.1.1.1 ")
	got := strings.Join(bootstrapServers(), ",")
	want := "10.0.2.3,2001:4860:4860::8888,1.1.1.1,8.8.8.8,9.9.9.9"
	if got != want {
		t.Fatalf("servers %q, want %q", got, want)
	}
	SetBootstrapDNS("")
	if strings.Join(bootstrapServers(), ",") != "1.1.1.1,8.8.8.8,9.9.9.9" {
		t.Fatal("fallback")
	}
}

// The Go resolver never uses the system configuration: lookups go to the
// bootstrap servers (a fake DNS server that alone knows the name).
func TestBootstrapResolverUsesConfiguredServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if q.Type == dnsmessage.TypeA && q.Name.String() == "node.vaslid-bootstrap.test." {
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}})
			}
			out, _ := b.Finish()
			pc.WriteTo(out, from)
		}
	}()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	dnsPort = port
	list := []string{"127.0.0.1"}
	bootstrapDNS.Store(&list)
	defer func() { dnsPort = "53"; SetBootstrapDNS("") }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, "node.vaslid-bootstrap.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].IP.String() != "192.0.2.7" {
		t.Fatalf("addrs %v", addrs)
	}
}

// Server domains resolve outside the proxy: a "localhost" DNS rule for every
// server name, never for IP servers; the user's DNS servers follow.
func TestServerDomainsUseSystemResolver(t *testing.T) {
	ep := `{"engine":"xray","address":"de.example.com","outbound":{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"de.example.com","port":443}]}}}`
	cfg, err := BuildConfig(ep, `{"tun":false,"dns":["9.9.9.9"]}`)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		DNS struct {
			Servers []any `json:"servers"`
		} `json:"dns"`
	}
	json.Unmarshal([]byte(cfg), &c)
	first, _ := c.DNS.Servers[0].(map[string]any)
	if first["address"] != "localhost" || first["domains"].([]any)[0] != "full:de.example.com" || c.DNS.Servers[1] != "9.9.9.9" || len(c.DNS.Servers) != 2 {
		t.Fatalf("dns servers %v", c.DNS.Servers)
	}
	wg := Endpoint{Address: "203.0.113.5", Outbound: map[string]any{"settings": map[string]any{"peers": []any{map[string]any{"endpoint": "wg.example.net:51820"}}}}}
	if got := serverDomains(wg); len(got) != 1 || got[0] != "wg.example.net" {
		t.Fatalf("wireguard %v", got)
	}
	if got := serverDomains(Endpoint{Address: "198.51.100.1"}); len(got) != 0 {
		t.Fatalf("ip %v", got)
	}
	for _, raw := range endpoints(t) {
		cfg, err := BuildConfig(string(raw), `{"tun":false}`)
		if err != nil {
			t.Fatal(err)
		}
		if msg := Validate(cfg); msg != "" {
			t.Fatalf("invalid with localhost DNS rule: %s", msg)
		}
	}
}

type countPlatform struct{ n atomic.Int32 }

func (c *countPlatform) Protect(int) bool { c.n.Add(1); return true }
func (c *countPlatform) Log(int, string)  {}

// A restart (Stop, then Start) must never let a socket out unprotected:
// inside the VPN it would loop into the TUN (found on the emulator after a
// network change). Only Detach (service destroyed) drops the platform.
func TestSocketsStayProtectedAcrossStop(t *testing.T) {
	cp := &countPlatform{}
	plat.Store(&platformBox{cp})
	defer Detach()
	Stop()
	d := net.Dialer{Control: protectedControl}
	c, err := d.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if cp.n.Load() != 1 {
		t.Fatalf("protect calls after Stop: %d", cp.n.Load())
	}
	Detach()
	c, err = d.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if cp.n.Load() != 1 {
		t.Fatal("protect called after Detach")
	}
}

// closeTunStack relies on proxy/tun.Handler's unexported "stack" field (an
// interface with Close): an Xray upgrade that changes it must fail here,
// not silently bring back the stale TUN readers.
func TestTunHandlerStackField(t *testing.T) {
	f, ok := reflect.TypeOf(xtun.Handler{}).FieldByName("stack")
	if !ok || f.Type.Kind() != reflect.Interface {
		t.Fatal("proxy/tun.Handler has no interface field \"stack\": review tunfix.go")
	}
	if _, ok := f.Type.MethodByName("Close"); !ok {
		t.Fatal("tun stack has no Close: review tunfix.go")
	}
	// and the handler still has no Close of its own (else use it instead)
	if _, ok := reflect.TypeOf(&xtun.Handler{}).MethodByName("Close"); ok {
		t.Log("proxy/tun.Handler now has Close: tunfix.go may be removable")
	}
}

// DirectRequest: https only, TLS verified, no redirects, headers passed,
// errors never contain the URL.
func TestDirectRequest(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "https://example.invalid/", http.StatusFound)
			return
		}
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, `{"m":%q,"auth":%q,"body":%q}`, r.Method, r.Header.Get("Authorization"), b)
	}))
	defer srv.Close()
	// untrusted certificate: refused
	var r struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
		Error  string `json:"error"`
	}
	json.Unmarshal([]byte(DirectRequest("GET", srv.URL+"/secret-token", "", "", 3000)), &r)
	if r.Error == "" || strings.Contains(r.Error, "secret-token") {
		t.Fatalf("untrusted TLS: %+v", r)
	}
	if got := DirectRequest("GET", strings.Replace(srv.URL, "https", "http", 1), "", "", 3000); !strings.Contains(got, "https URL required") {
		t.Fatalf("http allowed: %s", got)
	}
	if got := DirectRequest("DELETE", srv.URL, "", "", 3000); !strings.Contains(got, "method") {
		t.Fatalf("method: %s", got)
	}
	if got := DirectRequest("GET", srv.URL, `{"X":"a\r\nInjected: 1"}`, "", 3000); !strings.Contains(got, "bad headers") {
		t.Fatalf("header injection: %s", got)
	}
	// trusted (test CA) → request goes through with headers and body
	trustTestServer(t, srv)
	r = struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
		Error  string `json:"error"`
	}{}
	json.Unmarshal([]byte(DirectRequest("POST", srv.URL+"/x", `{"Authorization":"Bearer va1.t"}`, `{"a":1}`, 3000)), &r)
	if r.Status != 200 || !strings.Contains(r.Body, `"auth":"Bearer va1.t"`) || !strings.Contains(r.Body, `"m":"POST"`) {
		t.Fatalf("direct POST: %+v", r)
	}
	json.Unmarshal([]byte(DirectRequest("GET", srv.URL+"/redir", "", "", 3000)), &r)
	if r.Status != http.StatusFound {
		t.Fatalf("redirect followed: %+v", r)
	}
}

func trustTestServer(t *testing.T, srv *httptest.Server) {
	directRoots = x509.NewCertPool()
	directRoots.AddCert(srv.Certificate())
	t.Cleanup(func() { directRoots = nil })
}

// TestAttachProtects: a platform attached without Start (the VpnService
// runs the strongSwan helper) protects the sockets Xray and the IKE probe
// open; Detach stops it.
func TestAttachProtects(t *testing.T) {
	cp := &countPlatform{}
	Attach(cp)
	defer Detach()
	d := net.Dialer{Control: protectedControl}
	c, err := d.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	ProbeIKE("127.0.0.1", 9, 200, 1)
	if cp.n.Load() < 2 {
		t.Fatalf("protect calls after Attach: %d (want the dial and the IKE probe)", cp.n.Load())
	}
	Detach()
	n := cp.n.Load()
	if c, err = d.Dial("udp", "127.0.0.1:9"); err == nil {
		c.Close()
	}
	if cp.n.Load() != n {
		t.Fatal("protect called after Detach")
	}
}
