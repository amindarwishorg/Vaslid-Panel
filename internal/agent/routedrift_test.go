package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
