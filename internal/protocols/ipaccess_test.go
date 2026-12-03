package protocols

import (
	"context"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// v1.1.0 access modes: selected and public pool IPs, the main IP, and the
// fail-closed behaviour on agents without the "ip-access" feature.
type accessFixture struct {
	*poolFixture
	ipS, ipP, ipMain *store.NodeIP
	xS, xP, xMain    *store.Core
	ibS, ibP, ibMain *store.Inbound
	uD               *store.User
}

func newAccess(t *testing.T, access bool) *accessFixture {
	t.Helper()
	ctx := context.Background()
	f := &accessFixture{poolFixture: newPool(t, true)}
	s := f.s
	feats := []string{FeatureIPPool, FeatureL2TPPool}
	if access {
		feats = append(feats, FeatureIPAccess)
	}
	s.UpdateNodeHealth(ctx, f.node.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: feats}, Seen: true})
	var err error
	if f.ipS, err = s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.20", LocalIP: "172.31.0.20", Provider: "aws"}, "t"); err != nil {
		t.Fatal(err)
	}
	f.ipP, _ = s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.21", LocalIP: "172.31.0.21", Provider: "aws"}, "t")
	if f.ipMain, err = s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.1", LocalIP: "172.31.0.5", Provider: "aws", Kind: "primary"}, "t"); err != nil {
		t.Fatal(err)
	}
	if f.ipMain.Status != store.IPAssigned || f.ipMain.Access != store.IPAccessPublic {
		t.Fatalf("main IP must be public and in service: %+v", f.ipMain)
	}
	f.uD, _ = s.CreateUser(ctx, store.UserInput{Username: "userd"}, 0)
	mk := func(name string, port int, ip *store.NodeIP) (*store.Core, *store.Inbound) {
		c, _ := s.SaveCore(ctx, &store.Core{Name: name, Protocol: "xray"})
		r := GenerateReality("www.apple.com")
		in, err := NormalizeInbound(c.ID, InboundInput{Tag: name + "-in", Protocol: "vless", Transport: "tcp", Security: "reality", Port: port, SNI: "www.apple.com", RealityPriv: r.PrivateKey}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ib, _ := s.SaveInbound(ctx, in)
		s.SetCoreNodes(ctx, c.ID, []int64{f.node.ID})
		if err := s.SetCoreNodeIP(ctx, c.ID, f.node.ID, &ip.ID); err != nil {
			t.Fatal(err)
		}
		h := &store.Host{Remark: name, Address: ip.PublicIP, Protocol: "vless", CoreID: c.ID, InboundID: &ib.ID, NodeID: &f.node.ID, Public: true, IPID: &ip.ID}
		if _, err := s.SaveHost(ctx, h); err != nil {
			t.Fatal(err)
		}
		return c, ib
	}
	f.xS, f.ibS = mk("xsel", 443, f.ipS)
	f.xP, f.ibP = mk("xpub", 443, f.ipP)
	f.xMain, f.ibMain = mk("xmain", 9443, f.ipMain)
	// selected: userc, userd and the owner of A (explicitly selected)
	if _, _, err := s.SetNodeIPAccess(ctx, f.ipS.ID, store.IPAccessSelected, []int64{f.uC.ID, f.uD.ID, f.uA.ID}, "t"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SetNodeIPAccess(ctx, f.ipP.ID, store.IPAccessPublic, nil, "t"); err != nil {
		t.Fatal(err)
	}
	return f
}

func poolIP(st *contract.NodeState, local string) *contract.PoolIP {
	if st.IPPool == nil {
		return nil
	}
	for i := range st.IPPool.IPs {
		if st.IPPool.IPs[i].LocalIP == local {
			return &st.IPPool.IPs[i]
		}
	}
	return nil
}

func TestIPAccessSelectedAndPublic(t *testing.T) {
	f := newAccess(t, true)
	st := f.state(t)
	// a core bound to a selected IP serves exactly its users
	if u := xrayUsers(st, "xsel-in"); !eq(u, f.uC.ID, f.uD.ID, f.uA.ID) {
		t.Fatalf("selected IP core users: %v", u)
	}
	// public: everyone except owners of a dedicated IP on the node (A, B)
	if u := xrayUsers(st, "xpub-in"); !eq(u, f.uC.ID, f.uD.ID) {
		t.Fatalf("public IP core users: %v", u)
	}
	// a core bound to the main IP is a shared core (owners of a dedicated
	// IP included: they leave from their own IP through per-user egress)
	if u := xrayUsers(st, "xmain-in"); !eq(u, f.uA.ID, f.uB.ID, f.uC.ID, f.uD.ID) {
		t.Fatalf("main IP core users: %v", u)
	}
	for _, ib := range st.Xray.Inbounds {
		if ib.Tag == "xmain-in" && ib.Listen != "" {
			t.Fatal("a core bound to the main IP must listen like a shared core")
		}
		if ib.Tag == "xsel-in" && ib.Listen != "172.31.0.20" {
			t.Fatal("selected IP core must listen on its address")
		}
	}
	ps, pp := poolIP(st, "172.31.0.20"), poolIP(st, "172.31.0.21")
	if ps == nil || ps.Access != "selected" || !ps.Active || len(ps.Users) != 3 || ps.Owner != 0 {
		t.Fatalf("selected pool spec: %+v", ps)
	}
	for i := 1; i < len(ps.Users); i++ {
		if ps.Users[i-1] > ps.Users[i] {
			t.Fatal("users must be sorted (stable revisions and digests)")
		}
	}
	if pp == nil || pp.Access != "public" || !pp.Active {
		t.Fatalf("public pool spec: %+v", pp)
	}
	if poolIP(st, "172.31.0.5") != nil {
		t.Fatal("the main IP must never be sent as a pool address")
	}
	// subscription hosts follow the same rule
	sn, _ := LoadSnapshot(context.Background(), f.s, Env{})
	hosts, _ := f.s.ListHosts(context.Background(), "")
	cores := map[int64]*store.Core{}
	for _, c := range sn.Cores {
		cores[c.ID] = c
	}
	names := func(u *store.User) map[string]bool {
		out := map[string]bool{}
		for _, h := range sn.IPs.FilterHosts(u, hosts, cores) {
			out[h.Remark] = true
		}
		return out
	}
	if n := names(f.uB); n["xsel"] || n["xpub"] || !n["xmain"] {
		t.Fatalf("owner of B: %v", n)
	}
	if n := names(f.uC); !n["xsel"] || !n["xpub"] || !n["xmain"] {
		t.Fatalf("selected user: %v", n)
	}
	if n := names(f.uA); !n["xsel"] || n["xpub"] {
		t.Fatalf("owner of A selected on S: %v", n)
	}
}

func TestIPAccessFailClosedOnOldAgent(t *testing.T) {
	f := newAccess(t, false) // v1.0.2 agent: no "ip-access"
	st := f.state(t)
	if u := xrayUsers(st, "xsel-in"); len(u) != 0 {
		t.Fatalf("an agent without ip-access must serve nobody on a selected IP: %v", u)
	}
	if u := xrayUsers(st, "xpub-in"); len(u) != 0 {
		t.Fatalf("an agent without ip-access must serve nobody on a public IP: %v", u)
	}
	if ps := poolIP(st, "172.31.0.20"); ps == nil || ps.Active || ps.Access != "" || len(ps.Users) != 0 {
		t.Fatalf("old agents must get an inactive, unowned address: %+v", ps)
	}
	// dedicated IPs keep working
	if u := xrayUsers(st, "xa-in"); !eq(u, f.uA.ID) {
		t.Fatalf("dedicated IP on an old agent: %v", u)
	}
}

func TestIPAccessTransitions(t *testing.T) {
	f := newAccess(t, true)
	ctx := context.Background()
	s := f.s
	// a dedicated IP must be released before it is shared
	if _, _, err := s.SetNodeIPAccess(ctx, f.ipA.ID, store.IPAccessSelected, []int64{f.uC.ID}, "t"); err == nil {
		t.Fatal("dedicated IP changed to selected without a release")
	}
	// the main IP is always public
	if _, _, err := s.SetNodeIPAccess(ctx, f.ipMain.ID, store.IPAccessSelected, []int64{f.uC.ID}, "t"); err == nil {
		t.Fatal("main IP restricted")
	}
	if _, err := s.AssignNodeIP(ctx, f.ipMain.ID, f.uC.ID, "t"); err == nil {
		t.Fatal("main IP dedicated")
	}
	if _, err := s.ReleaseNodeIP(ctx, f.ipMain.ID, "t"); err == nil {
		t.Fatal("main IP released")
	}
	// selected with no user is refused
	if _, _, err := s.SetNodeIPAccess(ctx, f.ipS.ID, store.IPAccessSelected, nil, "t"); err == nil {
		t.Fatal("selected without users")
	}
	// live member change: userd removed, reported for disconnection
	_, removed, err := s.SetNodeIPAccess(ctx, f.ipS.ID, store.IPAccessSelected, []int64{f.uC.ID, f.uA.ID}, "t")
	if err != nil || len(removed) != 1 || removed[0] != f.uD.ID {
		t.Fatalf("removed %v %v", removed, err)
	}
	if u := xrayUsers(f.state(t), "xsel-in"); !eq(u, f.uC.ID, f.uA.ID) {
		t.Fatalf("after member change: %v", u)
	}
	// release: nobody may use it until the node applied the revision, and
	// it cannot be handed to someone else meanwhile
	ip, err := s.ReleaseNodeIP(ctx, f.ipS.ID, "t")
	if err != nil || ip.Status != store.IPReleasing || len(ip.UserIDs) != 0 {
		t.Fatalf("release: %+v %v", ip, err)
	}
	if u := xrayUsers(f.state(t), "xsel-in"); len(u) != 0 {
		t.Fatalf("releasing IP still serves %v", u)
	}
	if _, err := s.AssignNodeIP(ctx, f.ipS.ID, f.uD.ID, "t"); err == nil {
		t.Fatal("assigned while releasing")
	}
	n, _ := s.GetNode(ctx, f.node.ID)
	if c, _ := s.CompleteIPReleases(ctx, f.node.ID, n.DesiredRevision); c != 1 {
		t.Fatal("release not completed")
	}
	if ip, _ = s.GetNodeIP(ctx, f.ipS.ID); ip.Status != store.IPAvailable {
		t.Fatalf("after release: %s", ip.Status)
	}
	if _, err := s.AssignNodeIP(ctx, f.ipS.ID, f.uD.ID, "t"); err != nil {
		t.Fatalf("assign after release: %v", err)
	}
	// deleting a selected user removes it from every set
	s.SetNodeIPAccess(ctx, f.ipP.ID, store.IPAccessPublic, nil, "t")
	ip2, _ := s.AddNodeIP(ctx, f.node.ID, store.NodeIPInput{PublicIP: "198.51.100.30", LocalIP: "172.31.0.30"}, "t")
	s.SetNodeIPAccess(ctx, ip2.ID, store.IPAccessSelected, []int64{f.uC.ID, f.uB.ID}, "t")
	if _, err := s.DeleteUsers(ctx, []int64{f.uC.ID}); err != nil {
		t.Fatal(err)
	}
	if ip2, _ = s.GetNodeIP(ctx, ip2.ID); len(ip2.UserIDs) != 1 || ip2.UserIDs[0] != f.uB.ID {
		t.Fatalf("deleted user still selected: %v", ip2.UserIDs)
	}
}
