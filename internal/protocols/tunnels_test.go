package protocols

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// tunFixture: the v1.2.0 IP-cores scenario plus a relay node and a tunnel
// to IP4 (public; an Xray REALITY core on 443/tcp and an L2TP core).
func tunFixture(t *testing.T, engine string) (*coresFixture, *store.Node, *store.Tunnel) {
	t.Helper()
	ctx := context.Background()
	feats := []string{FeatureIPPool, FeatureL2TPPool, FeatureIPAccess, contract.FeatureIPCores, contract.FeatureTunnel}
	f := newCores(t, feats...)
	f.assign(t)
	relay, _ := f.s.CreateNode(ctx, store.NodeInput{Name: "relay", Address: "relay.example.com"})
	if err := f.s.SetNodeRole(ctx, relay.ID, "relay"); err != nil {
		t.Fatal(err)
	}
	f.s.UpdateNodeHealth(ctx, relay.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: feats}, Seen: true})
	tn, err := f.s.CreateTunnel(ctx, store.TunnelInput{Name: "t1", RelayNodeID: relay.ID, ExitIPID: f.ip4.ID, Engine: engine,
		IngressIP: "203.0.113.9", IngressDomain: "relay.example.com", Mode: "strict", Scope: "all"})
	if err != nil {
		t.Fatal(err)
	}
	return f, relay, tn
}

func (f *coresFixture) views(t *testing.T) ([]*store.Core, *IPView, []*store.Host) {
	t.Helper()
	ctx := context.Background()
	cores, _ := f.s.ListCores(ctx, "")
	v, _ := LoadIPView(ctx, f.s, cores)
	hosts, _ := f.s.ListHosts(ctx, "")
	return cores, v, hosts
}

func portList(ps []store.TunnelPort) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Proto+"/"+strconv.Itoa(p.ExitPort)+"="+p.Kind)
	}
	return strings.Join(out, ",")
}

func TestTunnelExitPortsPerEngine(t *testing.T) {
	f, _, tn := tunFixture(t, contract.TunnelWireGuard)
	cores, ipv, hosts := f.views(t)
	if got := portList(TunnelExitPorts(tn, cores, ipv, hosts)); got != "tcp/443=xray,udp/500=ipsec,udp/4500=ipsec" {
		t.Fatalf("wireguard engine carries %s", got)
	}
	if nc := TunnelNotCarried(tn, cores, ipv, hosts); len(nc) != 0 {
		t.Fatalf("wireguard engine leaves %v direct", nc)
	}
	// the IPsec engine cannot carry the node's IPsec clients (XFRM
	// interface policy lookup, XfrmInNoPols on the real exit)
	tn.Engine = contract.TunnelIPsec
	if got := portList(TunnelExitPorts(tn, cores, ipv, hosts)); got != "tcp/443=xray" {
		t.Fatalf("ipsec engine carries %s", got)
	}
	if nc := TunnelNotCarried(tn, cores, ipv, hosts); strings.Join(nc, ",") != contract.ProtoL2TP {
		t.Fatalf("not carried %v", nc)
	}
}

func TestAssignTunnelPorts(t *testing.T) {
	want := []store.TunnelPort{{Proto: "tcp", IngressPort: 443, ExitPort: 443, Kind: "xray"}, {Proto: "udp", IngressPort: 500, ExitPort: 500, Kind: "ipsec"},
		{Proto: "udp", IngressPort: 4500, ExitPort: 4500, Kind: "ipsec"}, {Proto: "udp", IngressPort: 51820, ExitPort: 51820, Kind: "wireguard"}}
	// 443/tcp is taken on the relay by another tunnel: a port from 20000;
	// IPsec clients cannot change ports: taken 4500 means not carried
	got, skipped := AssignTunnelPorts(want, nil, map[string]bool{"443/tcp": true, "4500/udp": true})
	m := map[string]int{}
	for _, p := range got {
		m[p.Proto+"/"+strconv.Itoa(p.ExitPort)] = p.IngressPort
	}
	if m["tcp/443"] != 20000 || m["udp/51820"] != 51820 {
		t.Fatalf("assigned %v", m)
	}
	if _, ok := m["udp/4500"]; ok {
		t.Fatalf("4500 placed on a taken port: %v", m)
	}
	if !strings.Contains(strings.Join(skipped, " "), "4500") {
		t.Fatalf("skipped %v", skipped)
	}
	// an earlier assignment is kept (clients keep working after a change)
	again, _ := AssignTunnelPorts(want, got, map[string]bool{"443/tcp": true, "4500/udp": true, "20000/tcp": false})
	for _, p := range again {
		if p.ExitPort == 443 && p.IngressPort != 20000 {
			t.Fatalf("assignment moved: %+v", p)
		}
	}
}

// TestAssignTunnelPortsPair: Shadowsocks (TCP+UDP on one exit port) keeps
// one ingress number for both protocols, also when its own number is taken
// on the relay for one protocol only, and an earlier split assignment
// (v1.6.0: tcp 20007 / udp 20003) is joined again on the TCP port.
func TestAssignTunnelPortsPair(t *testing.T) {
	want := []store.TunnelPort{{Proto: "tcp", ExitPort: 2086, Kind: "xray"}, {Proto: "tcp", ExitPort: 2095, Kind: "xray"},
		{Proto: "udp", ExitPort: 2095, Kind: "xray"}, {Proto: "udp", ExitPort: 8443, Kind: "hysteria2"}, {Proto: "tcp", ExitPort: 8443, Kind: "xray"}}
	ports := func(got []store.TunnelPort, _ []string) map[string]int {
		m := map[string]int{}
		for _, p := range got {
			m[p.Proto+"/"+strconv.Itoa(p.ExitPort)] = p.IngressPort
		}
		return m
	}
	// 2095/tcp is taken by another tunnel, 2095/udp is free: both move together
	m := ports(AssignTunnelPorts(want, nil, map[string]bool{"2095/tcp": true, "20000/udp": true}))
	if m["tcp/2095"] != m["udp/2095"] || m["tcp/2095"] == 2095 || m["tcp/2095"] == 20000 {
		t.Fatalf("pair split or on a taken port: %v", m)
	}
	// different services on one exit port (Trojan TCP, Hysteria2 UDP) are independent
	if m["udp/8443"] != 8443 || m["tcp/8443"] != 8443 {
		t.Fatalf("8443: %v", m)
	}
	// the v1.6.0 split assignment is joined on the TCP port (links keep their port)
	prev := []store.TunnelPort{{Proto: "tcp", IngressPort: 20007, ExitPort: 2095, Kind: "xray"}, {Proto: "udp", IngressPort: 20003, ExitPort: 2095, Kind: "xray"}}
	m = ports(AssignTunnelPorts(want, prev, map[string]bool{"2095/tcp": true, "20003/udp": false}))
	if m["tcp/2095"] != 20007 || m["udp/2095"] != 20007 {
		t.Fatalf("split not joined: %v", m)
	}
	// unchanged on the next round
	m2 := ports(AssignTunnelPorts(want, []store.TunnelPort{{Proto: "tcp", IngressPort: 20007, ExitPort: 2095, Kind: "xray"},
		{Proto: "udp", IngressPort: 20007, ExitPort: 2095, Kind: "xray"}}, map[string]bool{"2095/tcp": true}))
	if m2["tcp/2095"] != 20007 || m2["udp/2095"] != 20007 {
		t.Fatalf("moved: %v", m2)
	}
}

// After activation the subscription sends IP4's clients to the relay: the
// address and port change; the REALITY name, inbound and credentials stay.
func TestTunnelApplyToHostsAndState(t *testing.T) {
	ctx := context.Background()
	f, relay, tn := tunFixture(t, contract.TunnelWireGuard)
	cores, ipv, hosts := f.views(t)
	ports, _ := AssignTunnelPorts(TunnelExitPorts(tn, cores, ipv, hosts), nil, map[string]bool{"443/tcp": true})
	if _, err := f.s.SetTunnelPorts(ctx, tn, "203.0.113.9", ports); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SetTunnelEnabled(ctx, tn.ID, true); err != nil {
		t.Fatal(err)
	}
	byID := map[int64]*store.Core{}
	for _, c := range cores {
		byID[c.ID] = c
	}
	tv, _ := LoadTunnels(ctx, f.s, "https://panel.example.com/api/echo-ip")
	// enabled but not yet healthy: clients stay direct
	for _, h := range tv.ApplyToHosts(hosts, byID, ipv) {
		if h.TunnelID != 0 {
			t.Fatalf("host %s moved before activation", h.Remark)
		}
	}
	// the exit node's state has the tunnel, not strict before activation
	st := f.state(t)
	if len(st.Tunnels) != 1 || st.Tunnels[0].Role != "exit" || st.Tunnels[0].Strict || st.Tunnels[0].ExitLocal != f.ip4.LocalIP {
		t.Fatalf("exit spec %+v", st.Tunnels)
	}
	tn, _ = f.s.GetTunnel(ctx, tn.ID)
	f.s.UpdateTunnelHealth(ctx, tn, store.TunnelHealthUpdate{Status: store.TunActive, Activated: true, Healthy: true})
	tv, _ = LoadTunnels(ctx, f.s, "https://panel.example.com/api/echo-ip")
	moved := map[string]*store.Host{}
	for _, h := range tv.ApplyToHosts(hosts, byID, ipv) {
		if h.TunnelID != 0 {
			moved[h.Remark] = h
		}
	}
	x := moved["x-ip4"]
	if x == nil || x.Address != "relay.example.com" || x.Port == nil || *x.Port != 20000 {
		t.Fatalf("xray host %+v", x)
	}
	if x.InboundID == nil || x.CoreID != f.x["ip4"].ID {
		t.Fatal("the host must keep its core and inbound (credentials)")
	}
	l := moved["l2tp-ip4"]
	if l == nil || l.Address != "relay.example.com" || l.TunnelPort != 500 {
		t.Fatalf("l2tp host %+v", l)
	}
	for r := range moved {
		if !strings.HasSuffix(r, "ip4") {
			t.Fatalf("host of another IP moved: %s", r)
		}
	}
	// stored hosts are untouched (copies)
	h, _ := f.s.GetHost(ctx, x.ID)
	if h.Address == "relay.example.com" {
		t.Fatal("stored host changed")
	}
	// relay state: DNAT ports to IP4's local address; exit strict now
	sn, _ := LoadSnapshot(ctx, f.s, Env{})
	rs := sn.tunnelSpecs(relay.ID)
	if len(rs) != 1 || rs[0].Role != "relay" || rs[0].IngressIP != "203.0.113.9" || rs[0].ExitLocal != f.ip4.LocalIP || len(rs[0].Ports) != 3 {
		t.Fatalf("relay spec %+v", rs)
	}
	es := sn.tunnelSpecs(f.node.ID)
	if len(es) != 1 || !es[0].Strict {
		t.Fatalf("exit spec after activation %+v", es)
	}
	if rs[0].PrivateKey == es[0].PrivateKey || rs[0].PeerPublicKey == "" || rs[0].PSK == "" || rs[0].PSK != es[0].PSK {
		t.Fatal("keys: each side its own private key, a shared PSK")
	}
	// disabled: back to direct at once, no spec on either node
	f.s.SetTunnelEnabled(ctx, tn.ID, false)
	tv, _ = LoadTunnels(ctx, f.s, "")
	for _, h := range tv.ApplyToHosts(hosts, byID, ipv) {
		if h.TunnelID != 0 {
			t.Fatal("host still on the relay after disable")
		}
	}
	sn, _ = LoadSnapshot(ctx, f.s, Env{})
	if len(sn.tunnelSpecs(relay.ID))+len(sn.tunnelSpecs(f.node.ID)) != 0 {
		t.Fatal("disabled tunnel still in a node state")
	}
}

// A WireGuard client behind a relay gets an MTU whose packets fit through
// the tunnel unfragmented: tunnel MTU − 60 (IPv4 + UDP + WireGuard).
// Measured: with the core's 1420 the app's WireGuard through the relay
// connected but no HTTPS request completed (fragments lost on the client
// network).
func TestTunnelWireGuardClientMTU(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		engine string
		want   int
	}{{contract.TunnelWireGuard, 1360}, {contract.TunnelIPsec, 1340}} {
		f, _, tn := tunFixture(t, tc.engine)
		wc, _ := f.s.SaveCore(ctx, &store.Core{Name: "wg-ip4", Protocol: contract.ProtoWireGuard,
			Config: []byte(`{"port":51820,"mtu":1420,"subnet":"10.80.0.0/16","public_key":"pub"}`)})
		ipID := f.ip4.ID
		f.s.SetCoreNodes(ctx, wc.ID, []int64{f.node.ID})
		if err := f.s.SetCoreNodeIP(ctx, wc.ID, f.node.ID, &ipID); err != nil {
			t.Fatal(err)
		}
		f.s.SaveHost(ctx, &store.Host{Remark: "wg-ip4", Address: f.ip4.PublicIP, Protocol: contract.ProtoWireGuard, CoreID: wc.ID, NodeID: &f.node.ID, Public: true, IPID: &ipID})
		cores, ipv, hosts := f.views(t)
		ports, _ := AssignTunnelPorts(TunnelExitPorts(tn, cores, ipv, hosts), nil, map[string]bool{})
		if _, err := f.s.SetTunnelPorts(ctx, tn, "203.0.113.9", ports); err != nil {
			t.Fatal(err)
		}
		f.s.SetTunnelEnabled(ctx, tn.ID, true)
		tn, _ = f.s.GetTunnel(ctx, tn.ID)
		f.s.UpdateTunnelHealth(ctx, tn, store.TunnelHealthUpdate{Status: store.TunActive, Activated: true, Healthy: true})
		byID := map[int64]*store.Core{}
		for _, c := range cores {
			byID[c.ID] = c
		}
		tv, _ := LoadTunnels(ctx, f.s, "")
		var got *store.Host
		for _, h := range tv.ApplyToHosts(hosts, byID, ipv) {
			if h.Remark == "wg-ip4" {
				got = h
			}
			if h.Remark == "x-ip4" && h.TunnelMTU != 0 {
				t.Fatal("an Xray host got a WireGuard MTU")
			}
		}
		if got == nil || got.TunnelID == 0 || got.TunnelPort != 51820 || got.TunnelMTU != tc.want {
			t.Fatalf("%s engine: wireguard host %+v (want MTU %d)", tc.engine, got, tc.want)
		}
		if tc.want+wgOverhead > TunnelInnerMTU(tc.engine) {
			t.Fatal("client packets larger than the tunnel")
		}
	}
}

// v1.5.0: an IPsec client (here IKEv2) behind a relay gets an inner MTU
// whose ESP-in-UDP packets fit through the tunnel: tunnel MTU − 88. Real:
// with the helper's default 1400 the relay answered "fragmentation needed"
// for full-size packets.
func TestTunnelIPsecClientMTU(t *testing.T) {
	ctx := context.Background()
	f, _, tn := tunFixture(t, contract.TunnelWireGuard)
	kc, err := f.s.SaveCore(ctx, &store.Core{Name: "ikev2-ip4", Protocol: contract.ProtoIKEv2,
		Config: []byte(`{"auth_mode":"psk","server_address":"vpn4.example.com"}`), Secrets: map[string]string{"psk": "abcdefgh12345678"}})
	if err != nil {
		t.Fatal(err)
	}
	ipID := f.ip4.ID
	f.s.SetCoreNodes(ctx, kc.ID, []int64{f.node.ID})
	if err := f.s.SetCoreNodeIP(ctx, kc.ID, f.node.ID, &ipID); err != nil {
		t.Fatal(err)
	}
	f.s.SaveHost(ctx, &store.Host{Remark: "ikev2-ip4", Address: f.ip4.PublicIP, Protocol: contract.ProtoIKEv2, CoreID: kc.ID, NodeID: &f.node.ID, Public: true, IPID: &ipID})
	cores, ipv, hosts := f.views(t)
	ports, _ := AssignTunnelPorts(TunnelExitPorts(tn, cores, ipv, hosts), nil, map[string]bool{})
	if _, err := f.s.SetTunnelPorts(ctx, tn, "203.0.113.9", ports); err != nil {
		t.Fatal(err)
	}
	f.s.SetTunnelEnabled(ctx, tn.ID, true)
	tn, _ = f.s.GetTunnel(ctx, tn.ID)
	f.s.UpdateTunnelHealth(ctx, tn, store.TunnelHealthUpdate{Status: store.TunActive, Activated: true, Healthy: true})
	byID := map[int64]*store.Core{}
	for _, c := range cores {
		byID[c.ID] = c
	}
	tv, _ := LoadTunnels(ctx, f.s, "")
	var got *store.Host
	for _, h := range tv.ApplyToHosts(hosts, byID, ipv) {
		if h.Remark == "ikev2-ip4" {
			got = h
		}
	}
	want := TunnelInnerMTU(contract.TunnelWireGuard) - IPsecOverhead
	if got == nil || got.TunnelID == 0 || got.TunnelMTU != want || want != 1332 {
		t.Fatalf("ikev2 host through the relay: %+v (want MTU %d)", got, want)
	}
}

// TestRelayPortsOfDisabledTunnelFree: a disabled tunnel no longer holds its
// relay ports (v1.6.0, real: tunnel 2 disabled still kept UDP 500/4500, so
// tunnel 1 on the same relay address could not carry IKEv2).
func TestRelayPortsOfDisabledTunnelFree(t *testing.T) {
	ctx := context.Background()
	f, relay, tn := tunFixture(t, contract.TunnelWireGuard)
	if _, err := f.s.SetTunnelPorts(ctx, tn, "203.0.113.9", []store.TunnelPort{{Proto: "udp", ExitPort: 500, IngressPort: 500, Kind: "ipsec"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SetTunnelEnabled(ctx, tn.ID, true); err != nil {
		t.Fatal(err)
	}
	used, err := f.s.RelayPortsInUse(ctx, relay.ID, 0, "203.0.113.9")
	if err != nil || !used["500/udp"] {
		t.Fatalf("enabled tunnel must hold 500/udp: %v %v", used, err)
	}
	if _, err := f.s.SetTunnelEnabled(ctx, tn.ID, false); err != nil {
		t.Fatal(err)
	}
	if used, _ := f.s.RelayPortsInUse(ctx, relay.ID, 0, "203.0.113.9"); used["500/udp"] {
		t.Fatalf("a disabled tunnel still holds 500/udp: %v", used)
	}
	// a second, enabled tunnel on the same relay address takes the port
	t2, err := f.s.CreateTunnel(ctx, store.TunnelInput{Name: "t2", RelayNodeID: relay.ID, ExitIPID: f.ip5.ID, Engine: contract.TunnelWireGuard,
		IngressIP: "203.0.113.9", Mode: "strict", Scope: "all"})
	if err != nil {
		t.Fatal(err)
	}
	f.s.SetTunnelEnabled(ctx, t2.ID, true)
	if _, err := f.s.SetTunnelPorts(ctx, t2, "203.0.113.9", []store.TunnelPort{{Proto: "udp", ExitPort: 500, IngressPort: 500, Kind: "ipsec"}}); err != nil {
		t.Fatalf("the enabled tunnel could not take 500/udp from the disabled one: %v", err)
	}
	if old, _ := f.s.GetTunnel(ctx, tn.ID); len(old.Ports) != 0 {
		t.Errorf("disabled tunnel still lists %v", old.Ports)
	}
}
