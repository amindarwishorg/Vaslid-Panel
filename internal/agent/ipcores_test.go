package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// v1.2.0: every IP of a node, the main one included, is an independent
// address with its own ownership; a session leaves from the address it
// reached. The owner's acceptance scenario (docs/ip-pool.md §10): main IP
// dedicated to A, IP2 dedicated to B, IP3 shared by A and C, IP4 public,
// IP5 free.
func TestEndpointPoolAcceptanceMatrix(t *testing.T) {
	const A, B, C, D = 7, 8, 9, 10
	spec := &contract.IPPoolSpec{EndpointEgress: true, IPs: []contract.PoolIP{
		{ID: 1, LocalIP: "172.31.0.5", Owner: A, Active: true, Main: true},
		{ID: 2, LocalIP: "172.31.0.11", Owner: B, Active: true},
		{ID: 3, LocalIP: "172.31.0.12", Access: "selected", Users: []int64{A, C}, Active: true},
		{ID: 4, LocalIP: "172.31.0.13", Access: "public", Active: true},
		{ID: 5, LocalIP: "172.31.0.14"}, // free
	}}
	p, warns := computePool(spec, "172.31.0.5")
	if len(warns) != 0 || p.mainLocal != "172.31.0.5" || p.pool["172.31.0.5"] || !p.pool["172.31.0.14"] {
		t.Fatalf("pool %+v %v", p, warns)
	}
	type c struct {
		local string
		uid   int64
		ok    bool
		eg    string
	}
	for _, x := range []c{
		{"172.31.0.5", A, true, EgressShared}, // main IP: dedicated to A, A leaves from it
		{"172.31.0.5", B, false, EgressDrop},
		{"172.31.0.5", C, false, EgressDrop},
		{"172.31.0.11", B, true, "172.31.0.11"},
		{"172.31.0.11", A, false, EgressDrop},
		{"172.31.0.12", A, true, "172.31.0.12"}, // A: dedicated main + shared IP3 at once
		{"172.31.0.12", C, true, "172.31.0.12"},
		{"172.31.0.12", B, false, EgressDrop},
		{"172.31.0.13", A, true, "172.31.0.13"}, // owners of dedicated IPs also use the public IP
		{"172.31.0.13", B, true, "172.31.0.13"},
		{"172.31.0.13", D, true, "172.31.0.13"},
		{"172.31.0.14", A, false, EgressDrop}, // free: nobody
		{"172.31.0.14", D, false, EgressDrop},
	} {
		eg, ok := p.sessionEgress(x.local, x.uid)
		if ok != x.ok || eg != x.eg {
			t.Errorf("user %d on %s: got %q %v, want %q %v", x.uid, x.local, eg, ok, x.eg, x.ok)
		}
	}
	// a disabled main IP: nobody, but the address is never filtered
	spec.IPs[0] = contract.PoolIP{ID: 1, LocalIP: "172.31.0.5", Main: true}
	p, _ = computePool(spec, "172.31.0.5")
	if _, ok := p.sessionEgress("172.31.0.5", A); ok {
		t.Fatal("a free main IP admitted a session")
	}
	// several dedicated IPs of one user: each leaves from itself
	spec.IPs[1].Owner = A
	p, _ = computePool(spec, "172.31.0.5")
	if eg, ok := p.sessionEgress("172.31.0.11", A); !ok || eg != "172.31.0.11" {
		t.Fatalf("second dedicated IP: %q %v", eg, ok)
	}
}

// The main address carries the node's management plane: the agent never
// adds an ingress filter for it, whatever its ownership.
func TestMainIPNeverFiltered(t *testing.T) {
	a, _ := testAgent(t) // main source 10.0.0.5
	st := sampleState()
	st.IPPool = &contract.IPPoolSpec{EndpointEgress: true, IPs: []contract.PoolIP{
		{ID: 1, LocalIP: "10.0.0.5", Owner: 7, Active: true, Main: true, Ingress: []string{"443/tcp"}},
		{ID: 2, LocalIP: "10.0.0.6", Access: "public", Active: true, Ingress: []string{"8443/tcp"}},
	}}
	plan := NetPlan{MainIface: "ens3"}
	a.applyPool(context.Background(), st, &plan)
	for _, pi := range plan.PoolIngress {
		if pi.LocalIP == "10.0.0.5" {
			t.Fatalf("main address filtered: %+v", plan.PoolIngress)
		}
	}
	if len(plan.PoolIngress) != 1 || plan.PoolIngress[0].LocalIP != "10.0.0.6" {
		t.Fatalf("%+v", plan.PoolIngress)
	}
}

// Without EndpointEgress (older panel or a node kept in the v1.1.0 model)
// nothing changes: owners leave from their own IP on node-wide cores and
// public addresses exclude them.
func TestLegacyOwnerEgressUnchanged(t *testing.T) {
	spec := &contract.IPPoolSpec{IPs: []contract.PoolIP{
		{ID: 1, LocalIP: "172.31.0.10", Owner: 7, Active: true},
		{ID: 3, LocalIP: "172.31.0.12", Access: "public", Active: true},
	}}
	p, _ := computePool(spec, "172.31.0.5")
	if eg, ok := p.sessionEgress("", 7); !ok || eg != "172.31.0.10" {
		t.Fatalf("legacy owner egress: %q %v", eg, ok)
	}
	if _, ok := p.sessionEgress("172.31.0.12", 7); ok {
		t.Fatal("legacy: owner admitted on a public IP")
	}
}

// One strongSwan connection per core, bound to its address, with its own
// identity, certificate and PSK; IKEv1 PSKs keyed by address.
func TestSwanctlIndependentCores(t *testing.T) {
	ss := &contract.StrongSwanSpec{
		IKEv2Cores: []contract.IKEv2Spec{
			{CoreID: 21, Mode: "cert", ServerID: "ip1.example.test", CertPEM: "C1", KeyPEM: "K1", Pool: "10.73.0.0/16", Local: "172.31.0.11", Users: []contract.PassUser{{UserID: 7, Name: "u7", Password: "p7"}}},
			{CoreID: 22, Mode: "psk", ServerID: "ip2.example.test", PSK: "ikev2pskB", Pool: "10.73.0.0/16", Local: "172.31.0.12", Users: []contract.PassUser{{UserID: 8, Name: "u8", Password: "p8"}, {UserID: 7, Name: "u7", Password: "p7"}}},
		},
		XAuthCores: []contract.XAuthSpec{
			{CoreID: 31, PSK: "xauthPSK-ip1", Pool: "10.72.0.0/16", Local: "172.31.0.11"},
			{CoreID: 32, PSK: "xauthPSK-ip2", Pool: "10.72.0.0/16", Local: "172.31.0.12"},
		},
		L2TPCores: []contract.L2TPSpec{
			{CoreID: 41, PSK: "xauthPSK-ip1", Local: "172.31.0.11"},
			{CoreID: 42, PSK: "l2tpOTHER", Local: "172.31.0.12"}, // conflicts with XAuth 32 on the same address
			{CoreID: 43, PSK: "nodewide-psk"},                    // node-wide core: answers on the main address only
		},
	}
	out := RenderSwanctl(ss, nil, "172.31.0.5")
	for _, want := range []string{
		"  vaslid-ikev2-21 {\n    version = 2\n    local_addrs = 172.31.0.11\n",
		"  vaslid-ikev2-22 {\n    version = 2\n    local_addrs = 172.31.0.12\n",
		"certs = vaslid-ikev2-21.pem", `id = "ip1.example.test"`, `id = "ip2.example.test"`,
		"  vaslid-xauth-31 {\n    version = 1\n    local_addrs = 172.31.0.11\n",
		"local {\n      auth = psk\n      id = 172.31.0.12\n    }",
		"  vaslid-l2tp-43 {\n    version = 1\n    local_addrs = 172.31.0.5\n",
		// per address, also owned by %any: charon ranks the client side
		// first, and a key for the local address alone lost to a %any key
		"ike-v1addr-0 {\n    id-addr = 172.31.0.11\n    id-any = %any\n    secret = \"xauthPSK-ip1\"",
		"ike-v1addr-1 {\n    id-addr = 172.31.0.12\n    id-any = %any\n    secret = \"xauthPSK-ip2\"",
		// the node-wide core answers on the main address only: its key too
		"ike-v1addr-2 {\n    id-addr = 172.31.0.5\n    id-any = %any\n    secret = \"nodewide-psk\"",
		"ike-ikev2-22 {\n    id = \"ip2.example.test\"\n    id-any = %any\n    secret = \"ikev2pskB\"",
		"private-ikev2-21 {\n    file = vaslid-ikev2-21.pem",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(out, "  eap-u7 {") != 1 {
		t.Error("a user's EAP secret must be loaded once for every core")
	}
	if bad := IKEv1PSKConflicts(ss); len(bad) != 1 || bad[0] != "172.31.0.12" {
		t.Fatalf("conflicts %v", bad)
	}
	// a node without bound cores keeps the pre-v1.2.0 rendering (every address)
	legacy := &contract.StrongSwanSpec{XAuthCores: []contract.XAuthSpec{{CoreID: 5, PSK: "x", Pool: "10.72.0.0/16"}}}
	lout := RenderSwanctl(legacy, nil, "172.31.0.5")
	if strings.Contains(lout, "local_addrs") {
		t.Fatal("node-wide core restricted on a node without bound cores")
	}
	if !strings.Contains(lout, "ike-v1psk-0 {\n    secret = \"x\"") || strings.Contains(lout, "%any") || strings.Contains(out, "ike-v1psk-") {
		t.Fatalf("one key without identity only on a node without bound cores:\n%s", lout)
	}
	if SwanConnCore("vaslid-ikev2psk-22") != 22 || SwanConnCore("vaslid-xauth") != 0 || SwanConnCore("other-5") != 0 {
		t.Fatal("SwanConnCore")
	}
}

// A user removed from one core keeps its sessions on the others; the SA on
// the core it lost ends at the apply; a session on a core it was never
// authorized for is terminated on the up event.
func TestScopedRevocationPerCore(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	mk := func(core21Users ...int64) *contract.NodeState {
		st := sampleState()
		st.StrongSwan = &contract.StrongSwanSpec{IKEv2Cores: []contract.IKEv2Spec{
			{CoreID: 21, Mode: "psk", ServerID: "ip1.example.test", PSK: "pskpskpsk1", Pool: "10.73.0.0/16", Local: "10.0.0.11"},
			{CoreID: 22, Mode: "psk", ServerID: "ip2.example.test", PSK: "pskpskpsk2", Pool: "10.73.0.0/16", Local: "10.0.0.12", Users: []contract.PassUser{{UserID: 7, Name: "u7", Password: "pw7"}}},
		}}
		for _, u := range core21Users {
			st.StrongSwan.IKEv2Cores[0].Users = append(st.StrongSwan.IKEv2Cores[0].Users, contract.PassUser{UserID: u, Name: contract.UserEmail(u), Password: "pw"})
		}
		return st
	}
	if err := a.Apply(ctx, mk(7)); err != nil {
		t.Fatal(err)
	}
	a.Cfg.DryRun = false
	r.Outputs["swanctl --list-sas"] = []byte(`vaslid-ikev2-21: #11, ESTABLISHED, IKEv2, 1_i 2_r
  local  'ip1.example.test' @ 10.0.0.11[4500]
  remote '198.51.100.7' @ 198.51.100.7[4500] EAP: 'u7' [10.73.0.9]
vaslid-ikev2-22: #12, ESTABLISHED, IKEv2, 3_i 4_r
  local  'ip2.example.test' @ 10.0.0.12[4500]
  remote '198.51.100.7' @ 198.51.100.7[4501] EAP: 'u7' [10.73.0.10]
`)
	a.swan.ListDial = nil
	n := len(r.Calls)
	a.Apply(ctx, mk()) // u7 removed from core 21 only
	var on11, on12 bool
	for _, c := range r.Calls[n:] {
		on11 = on11 || c == "swanctl --terminate --ike-id 11 --force"
		on12 = on12 || strings.Contains(c, "--ike-id 12")
	}
	if !on11 || on12 {
		t.Fatalf("scoped end: core21 %v core22 %v (%v)", on11, on12, r.Calls[n:])
	}
	if a.swanCoreAllows("vaslid-ikev2-21", 7) || !a.swanCoreAllows("vaslid-ikev2-22", 7) || !a.swanCoreAllows("vaslid-ikev2", 7) {
		t.Fatal("per-core authorization")
	}
}

// Xray: a user taken off one inbound loses only that inbound's
// connections (by client ip:port from the access log's inbound tag).
func TestXrayScopedCutByInbound(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	a.Cfg.DryRun = false
	conns := map[string]xrayConn{}
	parseXrayAccess([]byte("2026/12/03 10:00:00 from tcp:198.51.100.7:40001 accepted tcp:example.com:443 [vr >> direct] email: u7.vless\n"+
		"2026/12/03 10:00:01 from 198.51.100.7:40002 accepted tcp:example.com:443 [ss -> direct] email: u7.shadowsocks\n"), time.Now(), conns)
	if conns["198.51.100.7|40001"].tag != "vr" || conns["198.51.100.7|40002"].tag != "ss" {
		t.Fatalf("tags %+v", conns)
	}
	a.xconn.mu.Lock()
	a.xconn.conns = conns
	a.xconn.mu.Unlock()
	before := sampleState().Xray
	after := sampleState().Xray
	after.Inbounds[0].Users = nil // u7 off "vr", still on "ss"
	left := xrayInboundsLeft(before, after)
	if len(left) != 1 || len(left["vr"]) != 1 {
		t.Fatalf("left %v", left)
	}
	n := len(r.Calls)
	a.killXrayScoped(ctx, before, left)
	got := strings.Join(r.Calls[n:], "\n")
	if !strings.Contains(got, "dport = :40001") || strings.Contains(got, "40002") || !strings.Contains(got, "sport = :443") {
		t.Fatalf("cut %s", got)
	}
}

// L2TP: one xl2tpd per address of a bound core, users admitted only on
// the daemon of a core they belong to.
func TestL2TPPerCoreDaemons(t *testing.T) {
	a, _ := testAgent(t) // main 10.0.0.5
	ctx := context.Background()
	st := sampleState()
	st.StrongSwan = &contract.StrongSwanSpec{L2TPCores: []contract.L2TPSpec{
		{CoreID: 41, PSK: "pskA12345", Local: "10.0.0.11", Users: []contract.PassUser{{UserID: 7, Name: "u7", Password: "pw7"}}},
		{CoreID: 42, PSK: "pskB12345", Local: "10.0.0.12", Users: []contract.PassUser{{UserID: 8, Name: "u8", Password: "pw8"}}},
	}}
	st.IPPool = &contract.IPPoolSpec{EndpointEgress: true, IPs: []contract.PoolIP{
		{ID: 1, LocalIP: "10.0.0.11", Owner: 7, Active: true}, {ID: 2, LocalIP: "10.0.0.12", Owner: 8, Active: true}}}
	if err := a.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	slots := a.loadL2TPSlots()
	if len(slots) != 2 {
		t.Fatalf("slots %v", slots)
	}
	p1, p2 := L2TPInstanceParam(slots["10.0.0.11"]), L2TPInstanceParam(slots["10.0.0.12"])
	if !a.pppAdmit("u7", p1) || a.pppAdmit("u7", p2) || !a.pppAdmit("u8", p2) || a.pppAdmit("u8", p1) {
		t.Fatal("per-core L2TP admission")
	}
	if a.pppAdmit("u7", "vaslid-l2tp") {
		t.Fatal("no node-wide L2TP core: the shared daemon admits nobody")
	}
	chap, _ := os.ReadFile(filepath.Join(a.Cfg.SysRoot, "etc/ppp/chap-secrets"))
	if strings.Count(string(chap), "vaslid-l2tp") != 2 {
		t.Fatalf("chap %s", chap)
	}
}

// §18: an address the agent added (Floating IP) and that disappeared (a
// networkd restart) is detected by the heal loop.
func TestPoolAddrDrift(t *testing.T) {
	a, r := testAgent(t)
	r.Outputs["ip -o -4 addr show"] = []byte("2: eth0    inet 10.0.0.5/24 scope global eth0\n2: eth0    inet 167.233.177.86/32 scope global eth0\n")
	if a.poolAddrDrift(context.Background()) {
		t.Fatal("nothing added yet")
	}
	os.MkdirAll(filepath.Dir(a.poolAddedPath()), 0o700)
	os.WriteFile(a.poolAddedPath(), []byte(`{"167.233.177.86":"167.233.177.86/32 eth0"}`), 0o600)
	if a.poolAddrDrift(context.Background()) {
		t.Fatal("address present: no drift")
	}
	r.Outputs["ip -o -4 addr show"] = []byte("2: eth0    inet 10.0.0.5/24 scope global eth0\n")
	if !a.poolAddrDrift(context.Background()) {
		t.Fatal("missing floating IP not detected")
	}
}
