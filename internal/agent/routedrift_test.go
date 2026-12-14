package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// v1.8.0: rules or tables of the last apply that vanish (systemd-networkd
// restarted) are detected; other rules are not the agent's business.
func TestRoutingDrift(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	rules := "0:\tfrom all lookup local\n1300:\tfrom all fwmark 0x40000007/0xf000ffff lookup 3007\n1301:\tfrom all fwmark 0x40000007/0xf000ffff unreachable\n1500:\tfrom 172.31.26.73 lookup 2017\n32766:\tfrom all lookup main\n"
	r.Outputs["ip -4 rule show"] = []byte(rules)
	r.Outputs["ip -4 route show table 3007"] = []byte("default dev vt7 scope link\n")
	r.Outputs["ip -4 route show table 2017"] = []byte("default via 172.31.16.1 dev ens6 onlink\n")
	if a.routingDrift(ctx) {
		t.Fatal("nothing recorded yet: no drift")
	}
	a.recordRouting(ctx)
	if a.routingDrift(ctx) {
		t.Fatal("unchanged: no drift")
	}
	// an unrelated rule appears or goes: not ours
	r.Outputs["ip -4 rule show"] = []byte(rules + "5000:\tfrom all lookup 99\n")
	if a.routingDrift(ctx) {
		t.Fatal("foreign rule counted")
	}
	// networkd removed our rules
	r.Outputs["ip -4 rule show"] = []byte("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n")
	if !a.routingDrift(ctx) {
		t.Fatal("removed rules not detected")
	}
	// rules back, a table flushed
	r.Outputs["ip -4 rule show"] = []byte(rules)
	r.Outputs["ip -4 route show table 2017"] = []byte("")
	if !a.routingDrift(ctx) {
		t.Fatal("flushed table not detected")
	}
}

func TestNetworkdDropIn(t *testing.T) {
	a, _ := testAgent(t)
	if a.ensureNetworkdDropIn() {
		t.Fatal("written without networkd")
	}
	nd := a.Cfg.sys("/lib/systemd/systemd-networkd")
	os.MkdirAll(filepath.Dir(nd), 0o755)
	os.WriteFile(nd, nil, 0o755)
	if !a.ensureNetworkdDropIn() {
		t.Fatal("not written")
	}
	b, _ := os.ReadFile(a.Cfg.sys("/etc/systemd/networkd.conf.d/60-vaslid-agent.conf"))
	if string(b) != networkdDropIn {
		t.Fatalf("content: %q", b)
	}
	if a.ensureNetworkdDropIn() {
		t.Fatal("rewritten although unchanged")
	}
}

// v1.8.0: /v1/applied reports device ids and IPsec digests (no secrets),
// and an empty device list as {} (an agent that reports, unlike older ones).
func TestAppliedDigestDevices(t *testing.T) {
	a, _ := testAgent(t)
	get := func() map[string]json.RawMessage {
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/applied", nil))
		var out map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}
	if got := string(get()["devices"]); got != "{}" {
		t.Fatalf("no state: devices %s, want {}", got)
	}
	a.mu.Lock()
	a.state = &contract.NodeState{
		WireGuard:  []contract.WireGuardSpec{{Peers: []contract.WGPeer{{UserID: 4, Device: 12, PublicKey: "secret-key"}}}},
		StrongSwan: &contract.StrongSwanSpec{IKEv2Cores: []contract.IKEv2Spec{{Users: []contract.PassUser{{UserID: 4, Name: "u4", Password: "pw-secret"}}}}},
	}
	a.mu.Unlock()
	out := get()
	if string(out["devices"]) != `{"4":[12]}` {
		t.Fatalf("devices %s", out["devices"])
	}
	var ipsec map[string]string
	json.Unmarshal(out["ipsec"], &ipsec)
	if len(ipsec["4"]) != 64 {
		t.Fatalf("ipsec %s", out["ipsec"])
	}
	for k, v := range out {
		if strings.Contains(string(v), "secret") {
			t.Fatalf("%s leaks a secret: %s", k, v)
		}
	}
}
