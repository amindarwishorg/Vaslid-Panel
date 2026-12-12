package protocols

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// v1.2.0 acceptance scenario (docs/ip-pool.md §10): main IP dedicated to A,
// IP2 dedicated to B, IP3 shared by A and C, IP4 public, IP5 free. Every IP
// has its own Xray core and its own L2TP core; IKEv2 is node-wide (= the
// main IP).
type coresFixture struct {
	s                        *store.Store
	node                     *store.Node
	main, ip2, ip3, ip4, ip5 *store.NodeIP
	uA, uB, uC, uD           *store.User
	x                        map[string]*store.Core // by IP name
	l2tp                     map[string]*store.Core
	ike                      *store.Core
}

func newCores(t *testing.T, feats ...string) *coresFixture {
	t.Helper()
	ctx := context.Background()
	d, _ := db.OpenMemory()
	t.Cleanup(func() { d.Close() })
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	f := &coresFixture{s: s, x: map[string]*store.Core{}, l2tp: map[string]*store.Core{}}
	f.node, _ = s.CreateNode(ctx, store.NodeInput{Name: "aws", Address: "aws.example.com"})
	s.UpdateNodeHealth(ctx, f.node.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: feats}, Seen: true})
	add := func(pub, loc, kind string) *store.NodeIP {
		ip, err := s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: pub, LocalIP: loc, Provider: "aws", Kind: kind}, "t")
		if err != nil {
			t.Fatal(err)
		}
		return ip
	}
	f.main = add("198.51.100.1", "172.31.0.5", "primary")
	f.ip2 = add("198.51.100.2", "172.31.0.12", "")
	f.ip3 = add("198.51.100.3", "172.31.0.13", "")
	f.ip4 = add("198.51.100.4", "172.31.0.14", "")
	f.ip5 = add("198.51.100.5", "172.31.0.15", "")
	for _, n := range []string{"usera", "userb", "userc", "userd"} {
		u, err := s.CreateUser(ctx, store.UserInput{Username: n}, 0)
		if err != nil {
			t.Fatal(err)
		}
		switch n {
		case "usera":
			f.uA = u
		case "userb":
			f.uB = u
		case "userc":
			f.uC = u
		default:
			f.uD = u
		}
	}
	ips := map[string]*store.NodeIP{"main": f.main, "ip2": f.ip2, "ip3": f.ip3, "ip4": f.ip4, "ip5": f.ip5}
	la, _ := Adapter(contract.ProtoL2TP)
	for name, ip := range ips {
		c, _ := s.SaveCore(ctx, &store.Core{Name: "x-" + name, Protocol: "xray"})
		r := GenerateReality("www.apple.com")
		in, err := NormalizeInbound(c.ID, InboundInput{Tag: "x-" + name, Protocol: "vless", Transport: "tcp", Security: "reality", Port: 443, SNI: "www.apple.com", RealityPriv: r.PrivateKey}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ib, _ := s.SaveInbound(ctx, in)
		s.SetCoreNodes(ctx, c.ID, []int64{f.node.ID})
		if err := s.SetCoreNodeIP(ctx, c.ID, f.node.ID, &ip.ID); err != nil {
			t.Fatal(err)
		}
		ipID := ip.ID
		s.SaveHost(ctx, &store.Host{Remark: "x-" + name, Address: ip.PublicIP, Protocol: "vless", CoreID: c.ID, InboundID: &ib.ID, NodeID: &f.node.ID, Public: true, IPID: &ipID})
		f.x[name] = c
		if name == "main" || name == "ip5" {
			continue
		}
		cfg, sec, err := la.Normalize(CoreInput{Secrets: map[string]string{"psk": "psk-of-" + name + "-12345"}}, nil, Env{})
		if err != nil {
			t.Fatal(err)
		}
		lc, _ := s.SaveCore(ctx, &store.Core{Name: "l2tp-" + name, Protocol: contract.ProtoL2TP, Config: cfg, Secrets: sec})
		s.SetCoreNodes(ctx, lc.ID, []int64{f.node.ID})
		s.SetCoreNodeIP(ctx, lc.ID, f.node.ID, &ipID)
		s.SaveHost(ctx, &store.Host{Remark: "l2tp-" + name, Address: ip.PublicIP, Protocol: contract.ProtoL2TP, CoreID: lc.ID, NodeID: &f.node.ID, Public: true, IPID: &ipID})
		f.l2tp[name] = lc
	}
	ia, _ := Adapter(contract.ProtoIKEv2)
	cfg, sec, err := ia.Normalize(CoreInput{Config: json.RawMessage(`{"auth_mode":"psk","server_address":"aws.example.com"}`), Secrets: map[string]string{"psk": "TestPSK1234567890abcd"}}, nil, Env{})
	if err != nil {
		t.Fatal(err)
	}
	f.ike, _ = s.SaveCore(ctx, &store.Core{Name: "ike", Protocol: contract.ProtoIKEv2, Config: cfg, Secrets: sec})
	s.SetCoreNodes(ctx, f.ike.ID, []int64{f.node.ID})
	s.SaveHost(ctx, &store.Host{Remark: "ike", Address: "aws.example.com", Protocol: contract.ProtoIKEv2, CoreID: f.ike.ID, NodeID: &f.node.ID, Public: true})
	return f
}

// assign sets up the scenario through the real store transitions: the
// main IP is released (public -> releasing -> free) before it is dedicated.
func (f *coresFixture) assign(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	s := f.s
	if _, err := s.ReleaseNodeIP(ctx, f.main.ID, "t"); err != nil {
		t.Fatal(err)
	}
	n, _ := s.GetNode(ctx, f.node.ID)
	if done, err := s.CompleteIPReleases(ctx, f.node.ID, n.DesiredRevision); err != nil || done != 1 {
		t.Fatalf("release of the main IP: %d %v", done, err)
	}
	must := func(_ *store.NodeIP, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.AssignNodeIP(ctx, f.main.ID, f.uA.ID, "t"))
	must(s.AssignNodeIP(ctx, f.ip2.ID, f.uB.ID, "t"))
	ip, _, err := s.SetNodeIPAccess(ctx, f.ip3.ID, store.IPAccessSelected, []int64{f.uA.ID, f.uC.ID}, "t")
	must(ip, err)
	ip, _, err = s.SetNodeIPAccess(ctx, f.ip4.ID, store.IPAccessPublic, nil, "t")
	must(ip, err)
}

func (f *coresFixture) state(t *testing.T) *contract.NodeState {
	t.Helper()
	sn, err := LoadSnapshot(context.Background(), f.s, Env{})
	if err != nil {
		t.Fatal(err)
	}
	return sn.BuildNodeState(f.node.ID, 9)
}

func l2tpUsers(st *contract.NodeState, coreID int64) (map[int64]bool, string) {
	out := map[int64]bool{}
	for _, c := range st.StrongSwan.L2TPCores {
		if c.CoreID == coreID {
			for _, u := range c.Users {
				out[u.UserID] = true
			}
			return out, c.Local
		}
	}
	return nil, "?"
}

var allFeats = []string{FeatureIPPool, FeatureL2TPPool, FeatureIPAccess, FeatureIPCores}

func TestEndpointScenarioNodeState(t *testing.T) {
	f := newCores(t, allFeats...)
	f.assign(t)
	st := f.state(t)
	A, B, C, D := f.uA.ID, f.uB.ID, f.uC.ID, f.uD.ID
	for name, want := range map[string][]int64{"main": {A}, "ip2": {B}, "ip3": {A, C}, "ip4": {A, B, C, D}, "ip5": {}} {
		if got := xrayUsers(st, "x-"+name); !eq(got, want...) {
			t.Errorf("xray core on %s: users %v, want %v", name, got, want)
		}
	}
	for name, want := range map[string][]int64{"ip2": {B}, "ip3": {A, C}, "ip4": {A, B, C, D}} {
		got, local := l2tpUsers(st, f.l2tp[name].ID)
		if !eq(got, want...) {
			t.Errorf("l2tp core on %s: users %v, want %v", name, got, want)
		}
		ip := map[string]*store.NodeIP{"ip2": f.ip2, "ip3": f.ip3, "ip4": f.ip4}[name]
		if local != ip.LocalIP {
			t.Errorf("l2tp core on %s bound to %q", name, local)
		}
	}
	// the node-wide IKEv2 core serves the main IP: only its owner A
	if len(st.StrongSwan.IKEv2Cores) != 1 || len(st.StrongSwan.IKEv2Cores[0].Users) != 1 || st.StrongSwan.IKEv2Cores[0].Users[0].UserID != A || st.StrongSwan.IKEv2Cores[0].Local != "" {
		t.Fatalf("ikev2 %+v", st.StrongSwan.IKEv2Cores)
	}
	if st.StrongSwan.IKEv2 != nil || st.StrongSwan.L2TP != nil {
		t.Fatal("legacy fields set for a v1.2.0 agent")
	}
	p := st.IPPool
	if p == nil || !p.EndpointEgress {
		t.Fatalf("pool %+v", p)
	}
	m := poolIP(st, f.main.LocalIP)
	if m == nil || !m.Main || m.Owner != A || !m.Active || !m.IPsec {
		t.Fatalf("main pool entry %+v", m)
	}
	if p5 := poolIP(st, f.ip5.LocalIP); p5 == nil || p5.Active || len(p5.Ingress) != 1 {
		t.Fatalf("free IP %+v", p5) // its xray core exists (443/tcp) but serves nobody
	}
	if p2 := poolIP(st, f.ip2.LocalIP); strings.Join(p2.Ingress, ",") != "1701/udp,443/tcp,4500/udp,500/udp" {
		t.Fatalf("ingress of IP2 %v", p2.Ingress)
	}
	// subscriptions list exactly the usable hosts
	ctx := context.Background()
	hosts, _ := f.s.AccessibleHosts(ctx, nil)
	cores, _ := f.s.ListCores(ctx, "")
	byID := map[int64]*store.Core{}
	for _, c := range cores {
		byID[c.ID] = c
	}
	v, _ := LoadIPView(ctx, f.s, cores)
	for u, want := range map[*store.User]string{
		f.uA: "ike,l2tp-ip3,l2tp-ip4,x-ip3,x-ip4,x-main",
		f.uB: "l2tp-ip2,l2tp-ip4,x-ip2,x-ip4",
		f.uC: "l2tp-ip3,l2tp-ip4,x-ip3,x-ip4",
		f.uD: "l2tp-ip4,x-ip4",
	} {
		var got []string
		for _, h := range v.FilterHosts(u, hosts, byID) {
			got = append(got, h.Remark)
		}
		sortStrings(got)
		if strings.Join(got, ",") != want {
			t.Errorf("%s sees %v, want %s", u.Username, got, want)
		}
	}
}

// A node whose agent predates v1.2.0 keeps the v1.1.0 rendering: one IPsec
// connection per kind with the users of every core of that kind, the main
// IP public and outside the pool.
func TestLegacyAgentStrongSwanUnion(t *testing.T) {
	f := newCores(t, FeatureIPPool, FeatureL2TPPool, FeatureIPAccess)
	ctx := context.Background()
	f.s.AssignNodeIP(ctx, f.ip2.ID, f.uB.ID, "t")
	f.s.SetNodeIPAccess(ctx, f.ip3.ID, store.IPAccessSelected, []int64{f.uA.ID, f.uC.ID}, "t")
	st := f.state(t)
	ss := st.StrongSwan
	if ss.L2TP == nil || len(ss.L2TPCores) != 0 || ss.L2TP.Local != "" {
		t.Fatalf("legacy l2tp %+v", ss)
	}
	got := map[int64]bool{}
	for _, u := range ss.L2TP.Users {
		got[u.UserID] = true
	}
	if !eq(got, f.uA.ID, f.uB.ID, f.uC.ID) { // ip4 is free here: nobody from it
		t.Fatalf("legacy union %v", got)
	}
	if st.IPPool == nil || st.IPPool.EndpointEgress || poolIP(st, f.main.LocalIP) != nil {
		t.Fatalf("legacy pool %+v", st.IPPool)
	}
}

// One core of each IPsec kind per IP; XAuth and L2TP on one IP share the
// PSK; independent PSKs on different IPs.
func TestPortConflictsPerIP(t *testing.T) {
	mk := func(id int64, proto, psk string) *store.Core {
		return &store.Core{ID: id, Name: proto + "-" + psk, Protocol: proto, Secrets: map[string]string{"psk": psk}}
	}
	bind := map[int64]string{1: "10.0.0.2", 2: "10.0.0.3", 3: "10.0.0.2", 4: "10.0.0.2", 5: ""}
	b := func(id int64) string { return bind[id] }
	ok := []*store.Core{mk(1, "l2tp", "pskA"), mk(2, "l2tp", "pskB"), mk(3, "ipsec", "pskA"), mk(5, "l2tp", "pskM")}
	if err := PortConflictsNode(ok, b, true, true, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := PortConflictsNode(ok, b, true, false, ""); err == nil {
		t.Fatal("old agent: several L2TP cores on one node accepted")
	}
	if err := PortConflictsNode([]*store.Core{mk(1, "l2tp", "pskA"), mk(4, "l2tp", "pskA")}, b, true, true, "10.0.0.1"); err == nil {
		t.Fatal("two L2TP cores on one IP accepted")
	}
	if err := PortConflictsNode([]*store.Core{mk(1, "l2tp", "pskA"), mk(3, "ipsec", "other")}, b, true, true, "10.0.0.1"); err == nil {
		t.Fatal("different IKEv1 PSKs on one IP accepted")
	}
	// an unbound core is on the main address: conflicts with a core bound there
	bind[6] = "10.0.0.1"
	if err := PortConflictsNode([]*store.Core{mk(5, "l2tp", "pskM"), mk(6, "l2tp", "pskM")}, b, true, true, "10.0.0.1"); err == nil {
		t.Fatal("node-wide and main-bound L2TP cores both accepted")
	}
	if err := PortConflictsNode([]*store.Core{{ID: 9, Name: "p", Protocol: contract.ProtoPPTP}}, b, true, true, "10.0.0.1"); err == nil {
		t.Fatal("PPTP core accepted")
	}
}

// Old-owner-egress node (upgraded from v1.1.0 with dedicated owners): the
// v1.1.0 rules stay, the main IP stays public and outside the pool.
func TestOwnerEgressNodeKeepsV110Rules(t *testing.T) {
	f := newCores(t, allFeats...)
	ctx := context.Background()
	f.s.AssignNodeIP(ctx, f.ip2.ID, f.uB.ID, "t")
	f.s.SetNodeIPAccess(ctx, f.ip4.ID, store.IPAccessPublic, nil, "t")
	if err := f.s.SetNodeOwnerEgress(ctx, f.node.ID, true, "t"); err != nil {
		t.Fatal(err)
	}
	st := f.state(t)
	if st.IPPool.EndpointEgress || poolIP(st, f.main.LocalIP) != nil {
		t.Fatal("owner-egress node rendered in the endpoint model")
	}
	// v1.1.0: public IPs exclude owners of a dedicated IP on the node
	if got := xrayUsers(st, "x-ip4"); got[f.uB.ID] || !got[f.uA.ID] {
		t.Fatalf("public IP users %v", got)
	}
	// owner egress cannot be enabled while a user owns two IPs of the node
	f.s.SetNodeOwnerEgress(ctx, f.node.ID, false, "t")
	f.s.AssignNodeIP(ctx, f.ip5.ID, f.uB.ID, "t")
	if err := f.s.SetNodeOwnerEgress(ctx, f.node.ID, true, "t"); err == nil {
		t.Fatal("owner egress with two dedicated IPs of one user")
	}
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// A node whose agent went back to v1.1.0 (no ip-cores) after the v1.2.0
// scenario was set up: the main IP keeps its mode on the node-wide cores
// (they leave from the main address): its owner only, never the other
// users (finding on the v1.1.0 agent rollback: C and everyone else were
// served on A's dedicated main IP, and A was refused on the whole node).
func TestLegacyAgentKeepsMainIPMode(t *testing.T) {
	ctx := context.Background()
	f := newCores(t, allFeats...)
	f.assign(t)
	legacy := []string{FeatureIPPool, FeatureL2TPPool, FeatureIPAccess}
	f.s.UpdateNodeHealth(ctx, f.node.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: legacy}, Seen: true})
	sn, err := LoadSnapshot(ctx, f.s, Env{})
	if err != nil {
		t.Fatal(err)
	}
	if sn.IPs.Endpoint(f.node.ID) {
		t.Fatal("legacy agent: not the endpoint model")
	}
	may := func(c *store.Core, u *store.User) bool { return sn.IPs.MayUse(c.ID, f.node.ID, u.ID) }
	want := []struct {
		core       *store.Core
		a, b, c, d bool
	}{
		{f.x["main"], true, false, false, false}, // dedicated to A
		{f.ike, true, false, false, false},       // node-wide = the main address
		{f.x["ip2"], false, true, false, false},  // dedicated to B
		{f.x["ip3"], true, false, true, false},   // selected A, C
		{f.x["ip4"], true, false, true, true},    // public (B owns ip2: v1.1.0 owners leave from their IP)
	}
	for _, w := range want {
		got := [4]bool{may(w.core, f.uA), may(w.core, f.uB), may(w.core, f.uC), may(w.core, f.uD)}
		if got != [4]bool{w.a, w.b, w.c, w.d} {
			t.Errorf("%s: A,B,C,D = %v, want %v", w.core.Name, got, [4]bool{w.a, w.b, w.c, w.d})
		}
	}
	st := sn.BuildNodeState(f.node.ID, 9)
	for _, ib := range st.Xray.Inbounds {
		if ib.Tag != "x-main" {
			continue
		}
		if len(ib.Users) != 1 || ib.Users[0].UserID != f.uA.ID {
			t.Fatalf("x-main users on a legacy agent: %+v, want only A", ib.Users)
		}
	}
	// the old agent's IPsec union (on every address; non-owners leave from
	// the main address): the per-IP L2TP cores of ip3 (A, C), ip2 (B) and
	// ip4 (public) are merged, but C and D would leave from A's main IP
	if st.StrongSwan == nil || st.StrongSwan.L2TP == nil || len(st.StrongSwan.L2TPCores) != 0 {
		t.Fatalf("legacy agent: one union L2TP connection expected: %+v", st.StrongSwan)
	}
	got := map[int64]bool{}
	for _, u := range st.StrongSwan.L2TP.Users {
		got[u.UserID] = true
	}
	if !got[f.uA.ID] || !got[f.uB.ID] || got[f.uC.ID] || got[f.uD.ID] {
		t.Errorf("legacy L2TP union: %v, want A (main owner) and B (own ip2) only", got)
	}
	// and no IPsec link for C (ip3's L2TP core), as it could not connect
	if sn.IPs.MayUse(f.l2tp["ip3"].ID, f.node.ID, f.uC.ID) || !sn.IPs.MayUse(f.l2tp["ip3"].ID, f.node.ID, f.uA.ID) {
		t.Error("legacy agent: ip3's L2TP core must be offered to A only")
	}
	// the main IP released (free): nobody on the node-wide cores
	if _, err := f.s.ReleaseNodeIP(ctx, f.main.ID, "t"); err != nil {
		t.Fatal(err)
	}
	sn, _ = LoadSnapshot(ctx, f.s, Env{})
	for _, u := range []*store.User{f.uA, f.uB, f.uC, f.uD} {
		if sn.IPs.MayUse(f.ike.ID, f.node.ID, u.ID) {
			t.Errorf("main IP releasing on a legacy agent: %s still served on the node-wide core", u.Username)
		}
	}
	if !sn.IPs.MayUse(f.x["ip4"].ID, f.node.ID, f.uD.ID) {
		t.Error("public ip4 must stay usable")
	}
}

// A Shadowsocks inbound on a dedicated IP accepts UDP on its port as well
// (found on the real exit: the IP's input filter dropped every Shadowsocks
// UDP datagram, so DNS and QUIC through Shadowsocks failed on pool IPs).
func TestIPIngressShadowsocksUDP(t *testing.T) {
	ctx := context.Background()
	f := newCores(t, FeatureIPPool, FeatureL2TPPool, FeatureIPAccess, contract.FeatureIPCores)
	f.assign(t)
	in, err := NormalizeInbound(f.x["ip2"].ID, InboundInput{Tag: "ss-ip2", Protocol: "shadowsocks", Port: 8880, SSMethod: "2022-blake3-aes-128-gcm"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SaveInbound(ctx, in); err != nil {
		t.Fatal(err)
	}
	p2 := poolIP(f.state(t), f.ip2.LocalIP)
	if got := strings.Join(p2.Ingress, ","); got != "1701/udp,443/tcp,4500/udp,500/udp,8880/tcp,8880/udp" {
		t.Fatalf("ingress of IP2 %s", got)
	}
}
