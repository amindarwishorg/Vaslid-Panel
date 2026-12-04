package protocols

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

type poolFixture struct {
	s                  *store.Store
	node               *store.Node
	ipA, ipB           *store.NodeIP
	xA, xB, xShared    *store.Core
	hy, wg, ike        *store.Core
	ibA, ibB, ibShared *store.Inbound
	uA, uB, uC         *store.User
}

func newPool(t *testing.T, feature bool) *poolFixture {
	t.Helper()
	ctx := context.Background()
	d, _ := db.OpenMemory()
	t.Cleanup(func() { d.Close() })
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	f := &poolFixture{s: s}
	f.node, _ = s.CreateNode(ctx, store.NodeInput{Name: "aws", Address: "aws.example.com"})
	feats := []string{}
	if feature {
		feats = []string{FeatureIPPool}
	}
	s.UpdateNodeHealth(ctx, f.node.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: feats}, Seen: true})
	var err error
	f.ipA, err = s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.10", LocalIP: "172.31.0.10", Provider: "aws"}, "t")
	if err != nil {
		t.Fatal(err)
	}
	f.ipB, _ = s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.11", LocalIP: "172.31.0.11", Provider: "aws"}, "t")
	mkX := func(name string, port int) (*store.Core, *store.Inbound) {
		c, _ := s.SaveCore(ctx, &store.Core{Name: name, Protocol: "xray"})
		r := GenerateReality("www.speedtest.net")
		in, err := NormalizeInbound(c.ID, InboundInput{Tag: name + "-in", Protocol: "vless", Transport: "tcp", Security: "reality", Port: port, SNI: "www.speedtest.net", RealityPriv: r.PrivateKey}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ib, _ := s.SaveInbound(ctx, in)
		s.SetCoreNodes(ctx, c.ID, []int64{f.node.ID})
		return c, ib
	}
	f.xA, f.ibA = mkX("xa", 443)
	f.xB, f.ibB = mkX("xb", 443)
	f.xShared, f.ibShared = mkX("xs", 8443)
	if err := s.SetCoreNodeIP(ctx, f.xA.ID, f.node.ID, &f.ipA.ID); err != nil {
		t.Fatal(err)
	}
	s.SetCoreNodeIP(ctx, f.xB.ID, f.node.ID, &f.ipB.ID)
	ha, _ := Adapter("hysteria2")
	cfg, sec, _ := ha.Normalize(CoreInput{Config: json.RawMessage(`{"port":8444}`)}, nil, Env{})
	f.hy, _ = s.SaveCore(ctx, &store.Core{Name: "hy", Protocol: "hysteria2", Config: cfg, Secrets: sec})
	s.SetCoreNodes(ctx, f.hy.ID, []int64{f.node.ID})
	wa, _ := Adapter("wireguard")
	cfg, sec, _ = wa.Normalize(CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, Env{})
	f.wg, _ = s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	s.SetCoreNodes(ctx, f.wg.ID, []int64{f.node.ID})
	ia, _ := Adapter("ikev2")
	cfg, sec, err = ia.Normalize(CoreInput{Config: json.RawMessage(`{"auth_mode":"psk","server_address":"aws.example.com"}`), Secrets: map[string]string{"psk": "TestPSK1234567890abcd"}}, nil, Env{})
	if err != nil {
		t.Fatal(err)
	}
	f.ike, _ = s.SaveCore(ctx, &store.Core{Name: "ike", Protocol: "ikev2", Config: cfg, Secrets: sec})
	s.SetCoreNodes(ctx, f.ike.ID, []int64{f.node.ID})
	for _, c := range []*store.Core{f.xA, f.xB, f.xShared, f.hy, f.wg, f.ike} {
		h := &store.Host{Remark: c.Name, Address: "aws.example.com", Protocol: c.Protocol, CoreID: c.ID, NodeID: &f.node.ID, Public: true}
		if c.Protocol == "xray" {
			ib := map[int64]*store.Inbound{f.xA.ID: f.ibA, f.xB.ID: f.ibB, f.xShared.ID: f.ibShared}[c.ID]
			h.Protocol, h.InboundID = "vless", &ib.ID
		}
		if _, err := s.SaveHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	f.uA, _ = s.CreateUser(ctx, store.UserInput{Username: "usera"}, 0)
	f.uB, _ = s.CreateUser(ctx, store.UserInput{Username: "userb"}, 0)
	f.uC, _ = s.CreateUser(ctx, store.UserInput{Username: "userc"}, 0)
	if _, err := s.AssignNodeIP(ctx, f.ipA.ID, f.uA.ID, "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssignNodeIP(ctx, f.ipB.ID, f.uB.ID, "t"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *poolFixture) state(t *testing.T) *contract.NodeState {
	t.Helper()
	sn, err := LoadSnapshot(context.Background(), f.s, Env{})
	if err != nil {
		t.Fatal(err)
	}
	return sn.BuildNodeState(f.node.ID, 9)
}

func xrayUsers(st *contract.NodeState, tag string) map[int64]bool {
	out := map[int64]bool{}
	if st.Xray == nil {
		return out
	}
	for _, ib := range st.Xray.Inbounds {
		if ib.Tag == tag {
			for _, u := range ib.Users {
				out[u.UserID] = true
			}
		}
	}
	return out
}

func hyUsers(st *contract.NodeState) map[int64]bool {
	out := map[int64]bool{}
	for _, h := range st.Hysteria2 {
		for _, u := range h.Users {
			out[u.UserID] = true
		}
	}
	return out
}

func eq(a map[int64]bool, ids ...int64) bool {
	if len(a) != len(ids) {
		return false
	}
	for _, id := range ids {
		if !a[id] {
			return false
		}
	}
	return true
}

func TestIPPoolOwnershipInNodeState(t *testing.T) {
	f := newPool(t, true)
	st := f.state(t)
	if got := xrayUsers(st, "xa-in"); !eq(got, f.uA.ID) {
		t.Fatalf("core bound to IP-A must serve only its owner: %v", got)
	}
	if got := xrayUsers(st, "xb-in"); !eq(got, f.uB.ID) {
		t.Fatalf("core bound to IP-B must serve only its owner: %v", got)
	}
	if got := xrayUsers(st, "xs-in"); !eq(got, f.uA.ID, f.uB.ID, f.uC.ID) {
		t.Fatalf("shared xray (per-user egress) must serve everyone: %v", got)
	}
	if got := hyUsers(st); !eq(got, f.uC.ID) {
		t.Fatalf("a shared hysteria2 core (one egress for all) must not serve dedicated users: %v", got)
	}
	for _, ib := range st.Xray.Inbounds {
		want := map[string]string{"xa-in": "172.31.0.10", "xb-in": "172.31.0.11", "xs-in": ""}[ib.Tag]
		if ib.Listen != want {
			t.Fatalf("%s listen %q want %q", ib.Tag, ib.Listen, want)
		}
	}
	if st.IPPool == nil || len(st.IPPool.IPs) != 2 {
		t.Fatalf("pool spec: %+v", st.IPPool)
	}
	for _, p := range st.IPPool.IPs {
		owner := map[string]int64{"172.31.0.10": f.uA.ID, "172.31.0.11": f.uB.ID}[p.LocalIP]
		if p.Owner != owner || !p.Active || !p.IPsec {
			t.Fatalf("pool ip %+v", p)
		}
		has := map[string]bool{}
		for _, x := range p.Ingress {
			has[x] = true
		}
		if !has["443/tcp"] || !has["500/udp"] || !has["4500/udp"] || has["8443/tcp"] {
			t.Fatalf("ingress of %s: %v", p.LocalIP, p.Ingress)
		}
	}
	// IPsec (one daemon per node): everyone, the agent picks the egress
	ike := st.StrongSwan.IKEv2
	if ike == nil || len(ike.Users) != 3 {
		t.Fatalf("ikev2 users: %+v", ike)
	}
}

func TestIPPoolFailClosed(t *testing.T) {
	ctx := context.Background()
	// disabled IP: its owner gets nothing on the node (never the shared IP)
	f := newPool(t, true)
	f.s.SetNodeIPDisabled(ctx, f.ipA.ID, true, "t")
	st := f.state(t)
	for _, tag := range []string{"xa-in", "xs-in"} {
		if xrayUsers(st, tag)[f.uA.ID] {
			t.Fatalf("owner of a disabled IP still on %s", tag)
		}
	}
	for _, u := range st.StrongSwan.IKEv2.Users {
		if u.UserID == f.uA.ID {
			t.Fatal("owner of a disabled IP still on ikev2")
		}
	}
	if !xrayUsers(st, "xs-in")[f.uB.ID] {
		t.Fatal("other owners must not be affected")
	}
	// local address missing on the node -> error -> owner held off
	f.s.RecordIPObservations(ctx, f.node.ID, []store.IPObservation{{LocalIP: "172.31.0.11", Present: false}})
	if ip, _ := f.s.GetNodeIP(ctx, f.ipB.ID); ip.Status != store.IPError {
		t.Fatalf("missing local address: status %s", ip.Status)
	}
	if xrayUsers(f.state(t), "xs-in")[f.uB.ID] {
		t.Fatal("owner of an IP missing on the node still served")
	}
	f.s.RecordIPObservations(ctx, f.node.ID, []store.IPObservation{{LocalIP: "172.31.0.11", Present: true}})
	if ip, _ := f.s.GetNodeIP(ctx, f.ipB.ID); ip.Status != store.IPAssigned {
		t.Fatalf("recovered address: status %s", ip.Status)
	}
	// agent without the ippool feature: no dedicated owner is served at all
	g := newPool(t, false)
	st = g.state(t)
	if xu := xrayUsers(st, "xs-in"); !eq(xu, g.uC.ID) {
		t.Fatalf("old agent: dedicated owners must be held off: %v", xu)
	}
	if len(xrayUsers(st, "xa-in")) != 0 {
		t.Fatal("old agent: bound core must serve nobody")
	}
}

func TestIPPoolReleaseAndReassign(t *testing.T) {
	ctx := context.Background()
	f := newPool(t, true)
	if _, err := f.s.AssignNodeIP(ctx, f.ipA.ID, f.uC.ID, "t"); err == nil {
		t.Fatal("assigned IP given to a second user")
	}
	ip, err := f.s.ReleaseNodeIP(ctx, f.ipA.ID, "t")
	if err != nil || ip.Status != store.IPReleasing || ip.OwnerUserID != nil || ip.ReleaseRev == 0 {
		t.Fatalf("release: %+v %v", ip, err)
	}
	if xrayUsers(f.state(t), "xa-in")[f.uA.ID] {
		t.Fatal("released owner still on the bound core")
	}
	if _, err := f.s.AssignNodeIP(ctx, f.ipA.ID, f.uC.ID, "t"); err == nil {
		t.Fatal("IP reassigned before the node confirmed the release")
	}
	if n, _ := f.s.CompleteIPReleases(ctx, f.node.ID, ip.ReleaseRev-1); n != 0 {
		t.Fatal("release completed by an older revision")
	}
	if n, _ := f.s.CompleteIPReleases(ctx, f.node.ID, ip.ReleaseRev); n != 1 {
		t.Fatal("release not completed")
	}
	if _, err := f.s.AssignNodeIP(ctx, f.ipA.ID, f.uC.ID, "t"); err != nil {
		t.Fatal(err)
	}
	st := f.state(t)
	if got := xrayUsers(st, "xa-in"); !eq(got, f.uC.ID) {
		t.Fatalf("new owner: %v", got)
	}
	// deleting a user releases its IP (stays in the pool)
	f.s.DeleteUsers(ctx, []int64{f.uB.ID})
	if ip, _ := f.s.GetNodeIP(ctx, f.ipB.ID); ip.Status != store.IPReleasing || ip.OwnerUserID != nil {
		t.Fatalf("deleted user's IP: %+v", ip)
	}
	// events recorded
	if ev, _ := f.s.ListIPEvents(ctx, f.node.ID, f.ipA.ID, 50); len(ev) < 4 {
		t.Fatalf("history: %+v", ev)
	}
}

func TestIPPoolConcurrentAssign(t *testing.T) {
	ctx := context.Background()
	f := newPool(t, true)
	ip, _ := f.s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.12", LocalIP: "172.31.0.12"}, "t")
	users := []*store.User{}
	for i := 0; i < 8; i++ {
		u, _ := f.s.CreateUser(ctx, store.UserInput{Username: "race" + string(rune('a'+i))}, 0)
		users = append(users, u)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, u := range users {
		wg.Add(1)
		go func(uid int64) {
			defer wg.Done()
			if _, err := f.s.AssignNodeIP(ctx, ip.ID, uid, "t"); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(u.ID)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent assignments of one IP succeeded", ok)
	}
	// v1.2.0: a user may own several IPs of one node (the API allows it only
	// with endpoint egress)
	ip2, _ := f.s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.13", LocalIP: "172.31.0.13"}, "t")
	if _, err := f.s.AssignNodeIP(ctx, ip2.ID, f.uA.ID, "t"); err != nil {
		t.Fatal(err)
	}
}

func TestIPPoolSubscriptionHosts(t *testing.T) {
	ctx := context.Background()
	f := newPool(t, true)
	hosts, _ := f.s.AccessibleHosts(ctx, nil)
	cores, _ := f.s.ListCores(ctx, "")
	byID := map[int64]*store.Core{}
	for _, c := range cores {
		byID[c.ID] = c
	}
	v, _ := LoadIPView(ctx, f.s, cores)
	names := func(u *store.User) map[string]bool {
		m := map[string]bool{}
		for _, h := range v.FilterHosts(u, hosts, byID) {
			m[h.Remark] = true
		}
		return m
	}
	a, c := names(f.uA), names(f.uC)
	if !a["xa"] || a["xb"] || a["hy"] || !a["xs"] || !a["wg"] || !a["ike"] {
		t.Fatalf("owner A sees %v", a)
	}
	if c["xa"] || c["xb"] || !c["hy"] || !c["xs"] {
		t.Fatalf("shared user C sees %v", c)
	}
}

func TestPortConflictsBound(t *testing.T) {
	f := newPool(t, true)
	ctx := context.Background()
	cores, _ := f.s.ListCores(ctx, "")
	bind := map[int64]string{f.xA.ID: "172.31.0.10", f.xB.ID: "172.31.0.11"}
	set := []*store.Core{}
	for _, c := range cores {
		if c.ID == f.xA.ID || c.ID == f.xB.ID {
			set = append(set, c)
		}
	}
	if err := PortConflictsBound(set, func(id int64) string { return bind[id] }); err != nil {
		t.Fatalf("same port on two dedicated IPs refused: %v", err)
	}
	if err := PortConflictsBound(set, func(id int64) string { return map[int64]string{f.xA.ID: "172.31.0.10"}[id] }); err == nil {
		t.Fatal("bound + all-addresses on the same port accepted")
	}
	if err := PortConflicts(set); err == nil {
		t.Fatal("unbound duplicate port accepted")
	}
	// v1.0.2 agents move the shared listener to the main address: one
	// shared + bound cores of the same protocol may share the port
	if err := PortConflictsBoundMain(set, func(id int64) string { return map[int64]string{f.xA.ID: "172.31.0.10"}[id] }, true); err != nil {
		t.Fatalf("shared + bound on one port with a v1.0.2 agent: %v", err)
	}
	if err := PortConflictsBoundMain(set, nil, true); err == nil {
		t.Fatal("two shared cores on one port accepted")
	}
}

func TestAutoHostsIdempotent(t *testing.T) {
	ctx := context.Background()
	f := newPool(t, true)
	count := func() (auto int, all int) {
		hs, _ := f.s.ListHosts(ctx, "")
		for _, h := range hs {
			if h.Origin == "auto" {
				auto++
				if h.Access() != store.AccessUngrouped {
					t.Fatalf("automatic host %s created with access %s", h.Remark, h.Access())
				}
			}
		}
		return auto, len(hs)
	}
	r1, err := SyncAutoHosts(ctx, f.s, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := count()
	// xa(1 inbound on IP-A) + xb + xs + hy + wg + ike(node + 2 pool IPs) = 8
	// (an L2TP core would get only the node host: dialed on the main address)
	if r1.Created != 8 || a1 != 8 {
		t.Fatalf("created %+v, auto hosts %d", r1, a1)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); SyncAutoHosts(ctx, f.s, nil, true) }()
	}
	wg.Wait()
	if a2, _ := count(); a2 != a1 {
		t.Fatalf("repeat/concurrent sync created duplicates: %d -> %d", a1, a2)
	}
	// automatic host of IP-A carries the IP's address and IP id
	hs, _ := f.s.ListHosts(ctx, "")
	var ha *store.Host
	for _, h := range hs {
		if h.Origin == "auto" && h.CoreID == f.xA.ID {
			ha = h
		}
	}
	if ha == nil || ha.Address != "198.51.100.10" || ha.IPID == nil || *ha.IPID != f.ipA.ID {
		t.Fatalf("bound auto host: %+v", ha)
	}
	// an admin edit (customized) is not overwritten by later syncs
	ha.Address, ha.Customized = "a.example.com", true
	f.s.SaveHost(ctx, ha)
	f.s.UpdateNodeIP(ctx, f.ipA.ID, store.NodeIPInput{PublicIP: "198.51.100.10", LocalIP: "172.31.0.10", Domain: "ipa.example.com"}, "t")
	SyncAutoHosts(ctx, f.s, nil, true)
	if h, _ := f.s.GetHost(ctx, ha.ID); h.Address != "a.example.com" {
		t.Fatalf("customized host rewritten: %s", h.Address)
	}
	// deactivating a core removes its unused automatic hosts, keeps used ones
	var hw *store.Host
	for _, h := range hs {
		if h.Origin == "auto" && h.CoreID == f.wg.ID {
			hw = h
		}
	}
	hy := 0
	for _, h := range hs {
		if h.Origin == "auto" && h.CoreID == f.hy.ID {
			hw2 := *h
			hw2.Public = true
			f.s.SaveHost(ctx, &hw2)
			hy++
		}
	}
	f.s.SetCoreNodes(ctx, f.wg.ID, nil)
	f.s.SetCoreNodes(ctx, f.hy.ID, nil)
	r, _ := SyncAutoHosts(ctx, f.s, []int64{f.wg.ID, f.hy.ID}, true)
	if r.Removed != 1 || r.Kept != hy {
		t.Fatalf("deactivation: %+v", r)
	}
	if _, err := f.s.GetHost(ctx, hw.ID); err == nil {
		t.Fatal("unused automatic host of a deactivated core kept")
	}
}
