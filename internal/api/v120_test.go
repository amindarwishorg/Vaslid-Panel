package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/agent"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// v1.2.0 with a real agent (dry run, fake system commands) over mutual TLS:
// the agent announces ip-cores; the main IP is released (public ->
// releasing -> free once the node applied the revision), dedicated to a
// user who also owns a second IP of the node; the node state carries the
// main IP as a pool entity, endpoint egress and one strongSwan core per
// IP; the v1.1.0 owner-egress mode refuses what it cannot serve.
func TestV120MainIPAndIPCoresWithRealAgent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	port := freePort(t)
	code, m := h.do("POST", "/api/nodes", map[string]any{"name": "aws", "address": "127.0.0.1", "agent_port": port, "usage_ratio": 1}, true)
	if code != 200 {
		t.Fatal(m)
	}
	nodeID := int64(m["id"].(float64))
	tok, _ := h.s.CreateEnrollToken(ctx, nodeID, time.Hour)
	sum := sha256.Sum256(h.ts.Certificate().Raw)
	acfg := agent.Config{EtcDir: filepath.Join(h.dir, "agent-etc"), DataDir: filepath.Join(h.dir, "agent-data"), BinDir: "/bin", SysRoot: filepath.Join(h.dir, "root"), DryRun: true}
	if err := agent.Enroll(ctx, acfg, agent.EnrollOptions{PanelURL: h.ts.URL, Token: tok, Port: port, PanelSHA256: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatal(err)
	}
	loaded, _ := agent.LoadConfig(filepath.Join(acfg.EtcDir, "agent.json"))
	loaded.DryRun, loaded.SysRoot, loaded.DataDir, loaded.BinDir = true, acfg.SysRoot, acfg.DataDir, "/bin"
	runner := &agent.FakeRunner{Outputs: map[string][]byte{
		"ip -o route get":      []byte("1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.5\n"),
		"ip -o -4 addr show":   []byte("2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n2: eth0    inet 10.0.0.12/24 brd 10.0.0.255 scope global secondary eth0\n2: eth0    inet 10.0.0.13/24 brd 10.0.0.255 scope global secondary eth0\n"),
		"systemctl is-active":  []byte("active\n"),
		"ip -o link show":      []byte("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"),
		"swanctl --list-sas":   nil,
		"ip -o -4 route show":  nil,
		"iptables-save":        nil,
		"conntrack":            nil,
		"wg show":              nil,
		"ip -o addr show dev":  nil,
		"ss -K":                nil,
		"systemctl restart":    nil,
		"systemctl enable":     nil,
		"systemctl reload":     nil,
		"swanctl --load-all":   nil,
		"iptables-restore":     nil,
		"ip6tables-restore":    nil,
		"xl2tpd-control":       nil,
		"systemctl disable":    nil,
		"systemctl stop":       nil,
		"systemctl daemon-rel": nil,
	}}
	alog := &syncBuf{}
	ag, err := agent.New(loaded, runner, slog.New(slog.NewTextHandler(alog, nil)))
	if err != nil {
		t.Fatal(err)
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	go ag.Serve(actx)
	time.Sleep(300 * time.Millisecond)
	sync := func() *store.Node {
		t.Helper()
		var n *store.Node
		for i := 0; i < 15; i++ {
			if code, m := h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", nodeID), nil, true); code != 200 || m["online"] != true {
				t.Fatalf("sync: %v", m)
			}
			n, _ = h.s.GetNode(ctx, nodeID)
			if n.AppliedRevision == n.DesiredRevision {
				return n
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("node did not apply: %+v", n)
		return nil
	}
	n := sync()
	for _, f := range []string{contract.FeatureIPCores, "ippool", "ip-access"} {
		if !strings.Contains(string(n.Health), `"`+f+`"`) {
			t.Fatalf("agent does not announce %s: %s", f, n.Health)
		}
	}
	addIP := func(pub, local, kind string) int64 {
		t.Helper()
		code, m := h.do("POST", fmt.Sprintf("/api/nodes/%d/ips", nodeID), map[string]any{"public_ip": pub, "local_ip": local, "provider": "aws", "kind": kind}, true)
		if code != 200 {
			t.Fatal(m)
		}
		return int64(m["id"].(float64))
	}
	mainID := addIP("198.51.100.1", "10.0.0.5", "primary")
	ip2 := addIP("198.51.100.2", "10.0.0.12", "elastic")
	ip3 := addIP("198.51.100.3", "10.0.0.13", "elastic")
	_, m = h.do("GET", fmt.Sprintf("/api/nodes/%d/ips", nodeID), nil, false)
	if m["endpoint"] != true || m["ip_cores"] != true {
		t.Fatalf("pool flags %v %v", m["endpoint"], m["ip_cores"])
	}
	ua, _ := h.s.CreateUser(ctx, store.UserInput{Username: "usera"}, 0)
	ub, _ := h.s.CreateUser(ctx, store.UserInput{Username: "userb"}, 0)
	act := func(ipID int64, action string, body any) (int, map[string]any) {
		return h.do("POST", fmt.Sprintf("/api/nodes/%d/ips/%d/%s", nodeID, ipID, action), body, true)
	}
	// main IP: public -> released -> releasing until the node applied it
	if code, m := act(mainID, "release", nil); code != 200 || m["status"] != store.IPReleasing {
		t.Fatalf("release main: %d %v", code, m)
	}
	sync()
	time.Sleep(100 * time.Millisecond)
	if ip, _ := h.s.GetNodeIP(ctx, mainID); ip.Status != store.IPAvailable {
		t.Fatalf("main IP after the node applied the release: %s", ip.Status)
	}
	// dedicated to A, and A also owns IP2 (several dedicated IPs per node)
	if code, m := act(mainID, "assign", map[string]any{"user_id": ua.ID}); code != 200 {
		t.Fatalf("assign main: %v", m)
	}
	if code, m := act(ip2, "assign", map[string]any{"user_id": ua.ID}); code != 200 {
		t.Fatalf("second dedicated IP: %v", m)
	}
	if code, m := act(ip3, "assign", map[string]any{"user_id": ub.ID}); code != 200 {
		t.Fatalf("assign ip3: %v", m)
	}
	// per-IP L2TP cores with independent PSKs; same PSK required per IP
	mkL2TP := func(name, psk string, ipID int64) (int, map[string]any) {
		return h.do("POST", "/api/cores", map[string]any{"name": name, "protocol": "l2tp", "secrets": map[string]string{"psk": psk},
			"placement": map[string]any{"node_id": nodeID, "ip_id": ipID}}, true)
	}
	if code, m := mkL2TP("l2tp-ip2", "pskForIP2-123456", ip2); code != 200 {
		t.Fatal(m)
	}
	if code, m := mkL2TP("l2tp-ip3", "pskForIP3-654321", ip3); code != 200 {
		t.Fatal(m)
	}
	if code, m := mkL2TP("l2tp-ip3-b", "pskForIP3-654321", ip3); code == 200 {
		t.Fatalf("second L2TP core on one IP accepted: %v", m)
	}
	code, m = h.do("POST", "/api/cores", map[string]any{"name": "xauth-ip3", "protocol": "ipsec", "secrets": map[string]string{"psk": "differentPSK-999"},
		"placement": map[string]any{"node_id": nodeID, "ip_id": ip3}}, true)
	if code == 200 {
		t.Fatalf("XAuth with another PSK on the L2TP core's IP accepted: %v", m)
	}
	cores, _ := h.s.ListCores(ctx, "ipsec")
	if len(cores) != 0 {
		t.Fatal("the refused core was left behind")
	}
	// hosts were created by the placement (Ungrouped: usable by nobody)
	hosts, _ := h.s.ListHosts(ctx, "")
	if len(hosts) != 2 {
		t.Fatalf("hosts: %d", len(hosts))
	}
	for _, x := range hosts {
		h.s.BulkHostAccess(ctx, []int64{x.ID}, store.HostAccessChange{Mode: "public"})
	}
	h.s.BumpRevisions(ctx, nil)
	sync()
	st := ag.State()
	if st == nil || st.IPPool == nil || !st.IPPool.EndpointEgress {
		t.Fatalf("agent state pool: %+v", st)
	}
	var mainEntry *contract.PoolIP
	for i := range st.IPPool.IPs {
		if st.IPPool.IPs[i].Main {
			mainEntry = &st.IPPool.IPs[i]
		}
	}
	if mainEntry == nil || mainEntry.Owner != ua.ID || !mainEntry.Active {
		t.Fatalf("main IP entry %+v", mainEntry)
	}
	ss := st.StrongSwan
	if ss == nil || len(ss.L2TPCores) != 2 || ss.L2TP != nil {
		t.Fatalf("strongswan %+v", ss)
	}
	users := map[string][]int64{}
	for _, c := range ss.L2TPCores {
		for _, u := range c.Users {
			users[c.Local] = append(users[c.Local], u.UserID)
		}
	}
	if fmt.Sprint(users["10.0.0.12"]) != fmt.Sprint([]int64{ua.ID}) || fmt.Sprint(users["10.0.0.13"]) != fmt.Sprint([]int64{ub.ID}) {
		t.Fatalf("per-IP users %v", users)
	}
	sw := readFile(t, filepath.Join(acfg.SysRoot, "etc/swanctl/conf.d/vaslid.conf"))
	if !strings.Contains(sw, "local_addrs = 10.0.0.12") || !strings.Contains(sw, "local_addrs = 10.0.0.13") || !strings.Contains(sw, `secret = "pskForIP2-123456"`) || !strings.Contains(sw, "id = 10.0.0.13") {
		t.Fatalf("swanctl:\n%s", sw)
	}
	if strings.Contains(sw, "pskForIP3-654321") && strings.Count(sw, "pskForIP3-654321") != 1 {
		t.Fatal("IP3's PSK rendered more than once")
	}
	// v1.1.0 owner-egress mode cannot serve two IPs of one owner
	if code, m := h.do("POST", fmt.Sprintf("/api/nodes/%d/egress-mode", nodeID), map[string]any{"owner_egress": true}, true); code == 200 {
		t.Fatalf("owner egress accepted: %v", m)
	}
	// releasing IP2 ends A's sessions on IP2 only: no kick of A on the node
	if code, m := act(ip2, "release", nil); code != 200 {
		t.Fatal(m)
	}
	time.Sleep(500 * time.Millisecond)
	if strings.Contains(alog.String(), "msg=kick") {
		t.Fatal("a v1.2.0 agent must not get a whole-node kick on an IP release (targeted revocation by state)")
	}
	if n := sync(); n == nil {
		t.Fatal("sync")
	}
	if ip, _ := h.s.GetNodeIP(ctx, ip2); ip.Status != store.IPAvailable {
		t.Fatalf("IP2 after release: %s", ip.Status)
	}
	st = ag.State()
	for _, c := range st.StrongSwan.L2TPCores {
		if c.Local == "10.0.0.12" && len(c.Users) != 0 {
			t.Fatal("released IP still serves its old owner")
		}
	}
	if mainEntry := func() *contract.PoolIP {
		for i := range st.IPPool.IPs {
			if st.IPPool.IPs[i].Main {
				return &st.IPPool.IPs[i]
			}
		}
		return nil
	}(); mainEntry == nil || mainEntry.Owner != ua.ID {
		t.Fatal("A lost the main IP when IP2 was released")
	}

	// §17 PSK per IP: XAuth joins ip3 with the L2TP core's PSK; changing the
	// PSK of either changes both (IKEv1: one key per address) and nothing on
	// ip2 (real finding: a refused change was saved anyway, and the pair
	// could not be changed one core at a time)
	code, m = h.do("POST", "/api/cores", map[string]any{"name": "xauth-ip3", "protocol": "ipsec", "secrets": map[string]string{"psk": "pskForIP3-654321"},
		"placement": map[string]any{"node_id": nodeID, "ip_id": ip3}}, true)
	if code != 200 {
		t.Fatalf("XAuth with the L2TP core's PSK: %v", m)
	}
	xid := int64(m["id"].(float64))
	if code, m := h.do("PUT", fmt.Sprintf("/api/cores/%d", xid), map[string]any{"name": "xauth-ip3", "secrets": map[string]string{"psk": "rotatedIP3-777777"}}, true); code != 200 {
		t.Fatalf("PSK change on one core of the pair: %v", m)
	}
	psk := map[string]string{}
	all, _ := h.s.ListCores(ctx, "")
	for _, c := range all {
		psk[c.Name] = c.Secrets["psk"]
	}
	if psk["xauth-ip3"] != "rotatedIP3-777777" || psk["l2tp-ip3"] != "rotatedIP3-777777" || psk["l2tp-ip2"] != "pskForIP2-123456" {
		t.Fatalf("PSKs after the change: xauth-ip3 %q l2tp-ip3 %q l2tp-ip2 %q", psk["xauth-ip3"], psk["l2tp-ip3"], psk["l2tp-ip2"])
	}
	sync()
	if sw := readFile(t, filepath.Join(acfg.SysRoot, "etc/swanctl/conf.d/vaslid.conf")); !strings.Contains(sw, `secret = "rotatedIP3-777777"`) || strings.Contains(sw, "pskForIP3-654321") {
		t.Fatal("the node did not get the new PSK of ip3")
	}
}

// A change the node check refuses is not stored (it used to be saved before
// the check ran).
func TestRefusedCoreChangeNotSaved(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	n, _ := h.s.CreateNode(ctx, store.NodeInput{Name: "n", Address: "n.example.test", AgentPort: 62051, UsageRatio: 1})
	wg := func(name string, port int) int64 {
		code, m := h.do("POST", "/api/cores", map[string]any{"name": name, "protocol": "wireguard", "config": map[string]any{"port": port, "mtu": 1420},
			"placement": map[string]any{"node_id": n.ID}}, true)
		if code != 200 {
			t.Fatal(m)
		}
		return int64(m["id"].(float64))
	}
	wg("wg-a", 51820)
	b := wg("wg-b", 51821)
	code, _ := h.do("PUT", fmt.Sprintf("/api/cores/%d", b), map[string]any{"name": "wg-b", "config": map[string]any{"port": 51820, "mtu": 1420}}, true)
	if code == 200 {
		t.Fatal("two WireGuard cores on one port of a node accepted")
	}
	c, _ := h.s.GetCore(ctx, b)
	if !strings.Contains(string(c.Config), "51821") {
		t.Fatalf("refused change was stored: %s", c.Config)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestCorePortsForProviderFirewall(t *testing.T) {
	cases := []struct {
		c    *store.Core
		want string
	}{
		{&store.Core{Protocol: "xray", Inbounds: []*store.Inbound{{Port: 443}, {Port: 8443}}}, "[443/tcp 8443/tcp]"},
		{&store.Core{Protocol: "wireguard", Config: []byte(`{"port":51820}`)}, "[51820/udp]"},
		{&store.Core{Protocol: "hysteria2", Config: []byte(`{"port":8443}`)}, "[8443/udp]"},
		{&store.Core{Protocol: "l2tp", Config: []byte(`{}`)}, "[500/udp 4500/udp 1701/udp]"},
		{&store.Core{Protocol: "ikev2", Config: []byte(`{}`)}, "[500/udp 4500/udp]"},
	}
	for _, c := range cases {
		if got := fmt.Sprint(corePorts(c.c)); got != c.want {
			t.Errorf("%s: %s, want %s", c.c.Protocol, got, c.want)
		}
	}
}
