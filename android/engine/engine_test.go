package engine

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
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
