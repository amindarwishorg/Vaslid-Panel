package engine

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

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
