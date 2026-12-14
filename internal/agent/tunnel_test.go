package agent

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

const (
	tkA = "YH3t0k4qZ4p7nQ8V5h6Gx1x3Yb0c9u2w1v4r6s8t0kE="
	tkB = "gHYdmy3q2D4tHn8Fq7W3l0b6b0eM7fJ4xE9u6pP0lW0="
)

func tunPair() (relay, exit contract.TunnelSpec) {
	relay = contract.TunnelSpec{ID: 3, Slot: 7, Version: 2, Role: "relay", Engine: contract.TunnelWireGuard, PeerAddr: "98.84.45.65", Port: 40007,
		PrivateKey: tkA, PeerPublicKey: tkB, PSK: tkA, MTU: 1420, InnerLocal: "100.100.0.29", InnerPeer: "100.100.0.30", ExitLocal: "172.31.15.132",
		IngressIP: "91.107.246.197", Ports: []contract.TunnelPort{{Proto: "tcp", Ingress: 443, Exit: 443}, {Proto: "udp", Ingress: 500, Exit: 500}, {Proto: "udp", Ingress: 20000, Exit: 51820}}}
	exit = relay
	exit.Role, exit.PeerAddr, exit.InnerLocal, exit.InnerPeer, exit.IngressIP, exit.Strict = "exit", "91.107.246.197", "100.100.0.30", "100.100.0.29", "", true
	return
}

func TestValidTunnel(t *testing.T) {
	r, e := tunPair()
	for _, s := range []contract.TunnelSpec{r, e} {
		if err := validTunnel(s, false); err != nil {
			t.Fatalf("valid spec refused: %v", err)
		}
	}
	bad := []func(*contract.TunnelSpec){
		func(s *contract.TunnelSpec) { s.Slot = 16001 }, // benchmark slot in a state
		func(s *contract.TunnelSpec) { s.ExitLocal = "1.2.3.4; reboot" },
		func(s *contract.TunnelSpec) { s.PeerAddr = "a b" },
		func(s *contract.TunnelSpec) { s.PrivateKey = "x" },
		func(s *contract.TunnelSpec) { s.Ports = []contract.TunnelPort{{Proto: "icmp", Ingress: 1, Exit: 1}} },
		func(s *contract.TunnelSpec) { s.Engine = "gre" }, // never an unencrypted engine
		func(s *contract.TunnelSpec) { s.IngressIP = "" },
		func(s *contract.TunnelSpec) { s.MTU = 9000 },
		func(s *contract.TunnelSpec) {
			s.Engine, s.PSK, s.LocalID, s.PeerID = contract.TunnelIPsec, "short", "relay-7.tunnel.vaslid", "exit-7.tunnel.vaslid"
		},
		func(s *contract.TunnelSpec) {
			s.Engine, s.PSK, s.LocalID, s.PeerID = contract.TunnelIPsec, strings.Repeat("a", 40)+"\"", "relay-7.tunnel.vaslid", "exit-7.tunnel.vaslid"
		},
	}
	for i, f := range bad {
		s := r
		f(&s)
		if validTunnel(s, false) == nil {
			t.Errorf("bad spec %d accepted", i)
		}
	}
}

func TestRenderTunnelIPTables(t *testing.T) {
	r, e := tunPair()
	rel := RenderTunnelIPTables([]contract.TunnelSpec{r})
	for _, want := range []string{
		// clients' packets to the ingress ports are marked and DNATed, never SNATed
		"-A VASLID-TUN-PRE -d 91.107.246.197/32 -p udp --dport 20000 -j MARK --set-xmark 0x40000007/0xf000ffff",
		"-A VASLID-TUN-NAT -d 91.107.246.197/32 -p tcp --dport 443 -j DNAT --to-destination 172.31.15.132:443",
		"-A VASLID-TUN-NAT -d 91.107.246.197/32 -p udp --dport 20000 -j DNAT --to-destination 172.31.15.132:51820",
		// only DNATed traffic to the exit address goes in; only its replies come out
		"-A VASLID-TUN-FWD -o vt7 -d 172.31.15.132/32 -m mark --mark 0x40000007/0xf000ffff -m conntrack --ctstate DNAT -j ACCEPT",
		"-A VASLID-TUN-FWD -i vt7 -s 172.31.15.132/32 -m conntrack --ctstate RELATED,ESTABLISHED -m conntrack --ctstate DNAT -j ACCEPT",
		"-A VASLID-TUN-FWD -i vt7 -j DROP", "-A VASLID-TUN-FWD -o vt7 -j DROP",
		"-A VASLID-TUN-IN -i vt7 -j DROP",
		"-A VASLID-TUN-MSS -o vt7 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
	} {
		if !strings.Contains(rel, want+"\n") {
			t.Errorf("relay rules miss %q:\n%s", want, rel)
		}
	}
	if strings.Contains(rel, "SNAT") || strings.Contains(rel, "MASQUERADE") {
		t.Error("the relay must keep the client's address (no SNAT/MASQUERADE)")
	}
	ex := RenderTunnelIPTables([]contract.TunnelSpec{e})
	for _, want := range []string{
		"-A VASLID-TUN-PRE -i vt7 -m policy --dir in --pol none -j CONNMARK --set-xmark 0x40000007/0xf000ffff",
		"-A VASLID-TUN-OUT -m connmark --mark 0x40000007/0xf000ffff -j MARK --set-xmark 0x40000007/0xf000ffff",
		"-A VASLID-TUN-IN -i vt7 -d 172.31.15.132/32 -p udp --dport 51820 -j RETURN",
		"-A VASLID-TUN-IN -i vt7 -j DROP",
		// strict: the forwarded ports refuse new direct clients
		"-A VASLID-TUN-IN ! -i vt7 -d 172.31.15.132/32 -p tcp --dport 443 -m conntrack --ctstate NEW -j DROP",
		"-A VASLID-TUN-IN -s 91.107.246.197/32 -p udp --dport 40007 -j ACCEPT",
	} {
		if !strings.Contains(ex, want+"\n") {
			t.Errorf("exit rules miss %q:\n%s", want, ex)
		}
	}
	if strings.Contains(ex, "DNAT") {
		t.Error("the exit side has no DNAT")
	}
	// IPsec clients through the tunnel: only decrypted traffic passes, and
	// only when the tunnel carries NAT-T (found on the real exit: the
	// decrypted inner packets of an IKEv2 client were dropped as "from vt7")
	if strings.Contains(ex, "--pol ipsec") {
		t.Error("ipsec exception without NAT-T ports")
	}
	e4 := e
	e4.Ports = append(append([]contract.TunnelPort{}, e.Ports...), contract.TunnelPort{Proto: "udp", Ingress: 4500, Exit: 4500})
	ex4 := RenderTunnelIPTables([]contract.TunnelSpec{e4})
	for _, want := range []string{"-A VASLID-TUN-IN -i vt7 -d 172.31.15.132/32 -m policy --dir in --pol ipsec -j RETURN",
		"-A VASLID-TUN-FWD -i vt7 -m policy --dir in --pol ipsec -j RETURN"} {
		if !strings.Contains(ex4, want+"\n") {
			t.Errorf("exit with NAT-T misses %q:\n%s", want, ex4)
		}
	}
	if strings.Index(ex4, "-A VASLID-TUN-FWD -i vt7 -m policy") > strings.Index(ex4, "-A VASLID-TUN-FWD -i vt7 -j DROP") {
		t.Error("ipsec exception after the drop")
	}
	// IPsec engine: the relay's traffic is what exactly the tunnel SA
	// decrypted; clients' inner traffic is a client SA inside it
	e5 := e4
	e5.Engine = contract.TunnelIPsec
	ex5 := RenderTunnelIPTables([]contract.TunnelSpec{e5})
	for _, want := range []string{
		"-A VASLID-TUN-PRE -i vt7 -m policy --dir in --pol ipsec --strict --reqid 20007 -j CONNMARK --set-xmark 0x40000007/0xf000ffff",
		"-A VASLID-TUN-IN -i vt7 -d 172.31.15.132/32 -m policy --dir in --pol ipsec --strict --proto esp --next --reqid 20007 -j RETURN",
		"-A VASLID-TUN-FWD -i vt7 -m policy --dir in --pol ipsec --strict --proto esp --next --reqid 20007 -j RETURN",
	} {
		if !strings.Contains(ex5, want+"\n") {
			t.Errorf("ipsec-engine exit misses %q:\n%s", want, ex5)
		}
	}
	if strings.Contains(ex5, "--pol none") || strings.Contains(ex5, "--pol ipsec -j") {
		t.Errorf("ipsec-engine exit uses a match that cannot tell the tunnel SA from a client SA:\n%s", ex5)
	}
	// v1.8.0 (gap 80): strict drops a relayed connection that continues
	// directly (same tuple, not NEW); fallback answers it directly
	if !strings.Contains(ex, "-A VASLID-TUN-IN ! -i vt7 -d 172.31.15.132/32 -m connmark --mark 0x40000007/0xf000ffff -j DROP\n") {
		t.Errorf("strict exit must drop a tunnel connection arriving directly:\n%s", ex)
	}
	if strings.Contains(ex, "--set-xmark 0x0/") {
		t.Error("strict exit must not clear the tunnel mark (it drops instead)")
	}
	e.Strict = false
	fb := RenderTunnelIPTables([]contract.TunnelSpec{e})
	if strings.Contains(fb, "-A VASLID-TUN-IN ! -i vt7") {
		t.Error("non-strict exit must accept direct clients")
	}
	clear := "-A VASLID-TUN-PRE ! -i vt7 -d 172.31.15.132/32 -m connmark --mark 0x40000007/0xf000ffff -j CONNMARK --set-xmark 0x0/0xf000ffff\n"
	if !strings.Contains(fb, clear) {
		t.Errorf("fallback exit must clear the tunnel mark of a direct packet:\n%s", fb)
	}
	if strings.Index(fb, clear) < strings.Index(fb, "-A VASLID-TUN-PRE -i vt7 ") {
		t.Error("the clear follows the tunnel's own mark rule")
	}
	// the agent API / SSH are never reachable from a tunnel: no ACCEPT for them
	if strings.Contains(ex, "--dport 62050") || strings.Contains(ex, "--dport 22 ") {
		t.Error("management ports in tunnel rules")
	}
}

func TestRenderTunSwan(t *testing.T) {
	r, e := tunPair()
	for _, s := range []*contract.TunnelSpec{&r, &e} {
		s.Engine, s.PSK, s.PrivateKey, s.PeerPublicKey = contract.TunnelIPsec, strings.Repeat("k", 43), "", ""
	}
	r.LocalID, r.PeerID, e.LocalID, e.PeerID = "relay-7.tunnel.vaslid", "exit-7.tunnel.vaslid", "exit-7.tunnel.vaslid", "relay-7.tunnel.vaslid"
	rc := RenderTunSwan([]contract.TunnelSpec{r})
	for _, want := range []string{"remote_addrs = 98.84.45.65", "remote_port = 51501", "encap = yes", "if_id_in = 7", "reqid = 20007",
		"remote_ts = 172.31.15.132/32,100.100.0.30/32", "start_action = start", "aes256gcm16-x25519"} {
		if !strings.Contains(rc, want) {
			t.Errorf("relay swanctl misses %q:\n%s", want, rc)
		}
	}
	if strings.Contains(rc, strings.Repeat("k", 43)) {
		t.Error("the PSK must never be part of the rendered configuration")
	}
	ec := RenderTunSwan([]contract.TunnelSpec{e})
	for _, want := range []string{"local_ts = 172.31.15.132/32,100.100.0.30/32", "remote_ts = 0.0.0.0/0", "start_action = none"} {
		if !strings.Contains(ec, want) {
			t.Errorf("exit swanctl misses %q:\n%s", want, ec)
		}
	}
}

// TestRealTunnelRulesAccepted: the tunnel chains are accepted by the real
// iptables-restore (root CI, VASLID_REAL_NETFILTER=1).
func TestRealTunnelRulesAccepted(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	bin, err := exec.LookPath("iptables-restore")
	if err != nil {
		t.Skip("iptables-restore not installed")
	}
	r, e := tunPair()
	r2 := r
	r2.Slot, r2.Engine = 8, contract.TunnelIPsec
	e.Ports = append(e.Ports, contract.TunnelPort{Proto: "udp", Ingress: 4500, Exit: 4500})
	e2 := e
	e2.Slot, e2.Engine = 9, contract.TunnelIPsec
	r3, e3 := carrierPair(t, contract.TunnelWGReality)
	r4, e4 := carrierPair(t, contract.TunnelWGHysteria)
	r3.Slot, e3.Slot, r4.Slot, e4.Slot = 10, 10, 11, 11
	// v1.8.0: a fallback (non-strict) exit renders the connmark clear
	e5 := e
	e5.Slot, e5.Strict = 12, false
	f := filepath.Join(t.TempDir(), "rules")
	doc := RenderTunnelIPTables([]contract.TunnelSpec{r, r2, e, e2, r3, e3, r4, e4, e5})
	os.WriteFile(f, []byte(doc), 0o600)
	if out, err := exec.Command(bin, "--test", "--noflush", f).CombinedOutput(); err != nil {
		t.Fatalf("iptables-restore rejected the tunnel rules: %v\n%s\n%s", err, out, doc)
	}
}

// TestTunSrcRules: the exit routes WireGuard replies by source port into
// the tunnel (found on the first real tunnel: kernel WireGuard answered a
// handshake that came through the relay from the primary address, out of
// the main interface); strict adds the unreachable rule; stale ones go.
func TestTunSrcRules(t *testing.T) {
	_, e := tunPair()
	e.Ports[2].Kernel = true // udp 51820
	r := &FakeRunner{Outputs: map[string][]byte{"ip -4 rule show": []byte("0:\tfrom all lookup local\n" +
		"1298:\tfrom 172.31.15.132 ipproto udp sport 51820 lookup 3007\n" + // wanted, kept
		"1298:\tfrom 172.31.9.9 ipproto udp sport 51821 lookup 3009\n" + // stale
		"1300:\tfrom all fwmark 0x40000007/0xf000ffff lookup 3007\n32766:\tfrom all lookup main\n")}}
	a := &Agent{Runner: r}
	if err := a.tunSrcRules(context.Background(), map[int]contract.TunnelSpec{7: e}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.Calls, "\n")
	for _, want := range []string{
		"ip -4 rule del pref 1298 from 172.31.9.9 ipproto udp sport 51821 lookup 3009",
		"ip -4 rule add pref 1299 from 172.31.15.132 ipproto udp sport 51820 unreachable",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{"rule add pref 1298", "sport 443", "sport 500", "del pref 1300"} {
		if strings.Contains(got, bad) {
			t.Errorf("unexpected %q in\n%s", bad, got)
		}
	}
	// not strict: no unreachable rule; relay side: no source rules at all
	e.Strict = false
	r2 := &FakeRunner{}
	(&Agent{Runner: r2}).tunSrcRules(context.Background(), map[int]contract.TunnelSpec{7: e})
	if g := strings.Join(r2.Calls, "\n"); strings.Contains(g, "unreachable") || !strings.Contains(g, "rule add pref 1298 from 172.31.15.132 ipproto udp sport 51820 lookup 3007") {
		t.Errorf("non-strict exit:\n%s", g)
	}
	rel, _ := tunPair()
	rel.Ports[2].Kernel = true
	r3 := &FakeRunner{}
	(&Agent{Runner: r3}).tunSrcRules(context.Background(), map[int]contract.TunnelSpec{7: rel})
	if g := strings.Join(r3.Calls, "\n"); strings.Contains(g, "rule add") {
		t.Errorf("relay got source rules:\n%s", g)
	}
}

// TestTunHeal: an applied tunnel whose interface is down is rebuilt by the
// 10 s loop (found on the real relay: `ip link set vt1 down` stayed down).
func TestTunHeal(t *testing.T) {
	r, _ := tunPair()
	sys := t.TempDir()
	os.MkdirAll(filepath.Join(sys, "sys/class/net/vt7"), 0o755)
	os.WriteFile(filepath.Join(sys, "sys/class/net/vt7/flags"), []byte("0x1090\n"), 0o644) // down
	fr := &FakeRunner{}
	a := &Agent{Runner: fr, Cfg: Config{SysRoot: sys, DataDir: t.TempDir()}, tun: newTunnelMgr()}
	a.tun.applied[7] = r
	a.tun.status[r.ID] = &contract.TunnelStatus{ID: r.ID}
	a.tunHeal(context.Background())
	got := strings.Join(fr.Calls, "\n")
	for _, want := range []string{"wg syncconf vt7", "ip link set vt7 mtu 1420 up", "ip -4 route replace default dev vt7 table 3007"} {
		if !strings.Contains(got, want) {
			t.Errorf("heal misses %q:\n%s", want, got)
		}
	}
	if a.tun.status[r.ID].Repairs != 1 {
		t.Errorf("repairs = %d", a.tun.status[r.ID].Repairs)
	}
	// up: nothing to do
	os.WriteFile(filepath.Join(sys, "sys/class/net/vt7/flags"), []byte("0x1091\n"), 0o644)
	fr.Calls = nil
	a.tunHeal(context.Background())
	if len(fr.Calls) != 0 {
		t.Errorf("healthy tunnel touched: %v", fr.Calls)
	}
}

// TestViciLoadConnEncoding: a load-conn message with nested sections
// decodes back to the same structure (the tunnel daemon is configured over
// VICI because AppArmor confines swanctl to the standard paths).
func TestViciLoadConnEncoding(t *testing.T) {
	r, _ := tunPair()
	r.Engine, r.LocalID, r.PeerID = contract.TunnelIPsec, "relay-7.tunnel.vaslid", "exit-7.tunnel.vaslid"
	cli, srv := net.Pipe()
	defer cli.Close()
	got := make(chan viciMsg, 1)
	go func() {
		defer srv.Close()
		typ, name, body, err := viciRead(srv)
		if err != nil || typ != viciCmdRequest || name != "load-conn" {
			got <- nil
			return
		}
		m, _ := viciDecode(body)
		got <- m
		resp := viciEncode([]byte{viciCmdResponse}, map[string]any{"success": "yes"})
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(resp)))
		srv.Write(append(hdr[:], resp...))
	}()
	resp, err := viciCommandAny(cli, "load-conn", tunSwanConn(r))
	if err != nil || resp.str("success") != "yes" {
		t.Fatalf("response %v %v", resp, err)
	}
	m := <-got
	c := m.sec("tun7")
	if c == nil || c.str("remote_port") != "51501" || c.sec("local").str("id") != "relay-7.tunnel.vaslid" {
		t.Fatalf("decoded %v", m)
	}
	ch := c.sec("children").sec("tun7")
	if ch.str("if_id_in") != "7" || ch.str("reqid") != "20007" || ch.str("start_action") != "start" {
		t.Fatalf("child %v", ch)
	}
	if ts, _ := ch["remote_ts"].([]string); len(ts) != 2 || ts[0] != "172.31.15.132/32" {
		t.Fatalf("remote_ts %v", ch["remote_ts"])
	}
}

// TestTunSwanConfPlugins: the tunnel daemon loads a fixed minimal plugin
// list (farp with an exit's 0.0.0.0/0 selector answered ARP for the
// node's own gateway on the real AWS exit and cut every address).
func TestTunSwanConfPlugins(t *testing.T) {
	var load string
	for _, l := range strings.Split(tunSwanConf, "\n") {
		if f := strings.Fields(l); len(f) > 2 && f[0] == "load" && f[1] == "=" {
			load = " " + strings.Join(f[2:], " ") + " "
		}
	}
	if load == "" {
		t.Fatal("no explicit plugin list")
	}
	for _, need := range []string{"kernel-netlink", "socket-default", "vici", "curve25519", "gcm", "chapoly", "kdf", "nonce", "random"} {
		if !strings.Contains(load, " "+need+" ") {
			t.Errorf("plugin %s missing", need)
		}
	}
	for _, bad := range []string{"farp", "forecast", "connmark", "dhcp", "bypass-lan", "updown", "attr", "resolve", "eap", "xauth"} {
		if strings.Contains(load, bad) {
			t.Errorf("plugin %s must not load in the tunnel daemon", bad)
		}
	}
}

// v1.5.0: IPsec clients through a tunnel get a TCP MSS that fits inside
// ESP-in-UDP inside the tunnel; tunnels without IPsec ports get no rule.
func TestTunnelIPsecClientMSS(t *testing.T) {
	_, e := tunPair()
	doc := RenderTunnelIPTables([]contract.TunnelSpec{e})
	if strings.Contains(doc, "--pol ipsec -m tcp --tcp-flags SYN,RST SYN -m tcpmss") {
		t.Fatal("MSS rule for IPsec clients on a tunnel without IPsec ports")
	}
	e.Ports = append(e.Ports, contract.TunnelPort{Proto: "udp", Ingress: 4500, Exit: 4500})
	doc = RenderTunnelIPTables([]contract.TunnelSpec{e})
	mss := e.MTU - ipsecTunOverhead - 40
	want := fmt.Sprintf("-A VASLID-TUN-MSS -i %s -p tcp -m policy --dir in --pol ipsec -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss %d:1536 -j TCPMSS --set-mss %d\n", tunIface(e.Slot), mss+1, mss)
	if !strings.Contains(doc, want) || mss < 1200 || mss > 1300 {
		t.Fatalf("missing %q (mtu %d):\n%s", want, e.MTU, doc)
	}
}

// TestRenderTunnelDF: the relay clears DF only on packets of its own
// tunnels (by tunnel mark); an exit or a node without tunnels gets no
// rule and the table is removed (v1.6.0, V-01/V-02).
func TestRenderTunnelDF(t *testing.T) {
	r, e := tunPair()
	r2 := r
	r2.Slot = 2
	doc := RenderTunnelDF([]contract.TunnelSpec{r, e, r2})
	for _, want := range []string{
		"add table ip vaslid_tun\ndelete table ip vaslid_tun\n",
		"type filter hook prerouting priority -140",
		"meta mark & 0xf000ffff == 0x40000002 ip frag-off & 0x4000 != 0 ip id set numgen inc mod 65536 << 16 ip frag-off set ip frag-off & 0xbfff",
		"meta mark & 0xf000ffff == 0x40000007 ",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %q in\n%s", want, doc)
		}
	}
	if strings.Index(doc, "0x40000002") > strings.Index(doc, "0x40000007") {
		t.Error("rules must be sorted by slot (stable output, no needless re-apply)")
	}
	for _, specs := range [][]contract.TunnelSpec{nil, {e}} {
		if d := RenderTunnelDF(specs); strings.Contains(d, "chain") || !strings.HasSuffix(d, "delete table ip vaslid_tun\n") {
			t.Errorf("no relay tunnel must remove the table only:\n%s", d)
		}
	}
}

// TestRealTunnelDFClear: on the real kernel (root CI), a client that sends
// full-size UDP with DF set and never sees ICMP "fragmentation needed"
// gets its datagrams through a narrower tunnel only with the rendered
// DF-clear table (the root cause of WireGuard/IKEv2 through a relay
// stalling on mobile networks, session 19). Network namespaces only.
func TestRealTunnelDFClear(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	for _, b := range []string{"nft", "ip", "iptables", "python3"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " not installed")
		}
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	ns := []string{"vdfc", "vdfr", "vdfs"}
	for _, n := range ns {
		exec.Command("ip", "netns", "del", n).Run()
		run("ip", "netns", "add", n)
		defer exec.Command("ip", "netns", "del", n).Run()
		run("ip", "-n", n, "link", "set", "lo", "up")
	}
	run("ip", "link", "add", "vdfc0", "netns", "vdfc", "type", "veth", "peer", "name", "vdfr0", "netns", "vdfr")
	run("ip", "link", "add", "vdfr1", "netns", "vdfr", "type", "veth", "peer", "name", "vdfs0", "netns", "vdfs")
	run("ip", "-n", "vdfc", "addr", "add", "10.252.0.2/24", "dev", "vdfc0")
	run("ip", "-n", "vdfc", "link", "set", "vdfc0", "up")
	run("ip", "-n", "vdfc", "route", "add", "default", "via", "10.252.0.1")
	run("ip", "-n", "vdfr", "addr", "add", "10.252.0.1/24", "dev", "vdfr0")
	run("ip", "-n", "vdfr", "link", "set", "vdfr0", "up")
	run("ip", "-n", "vdfr", "addr", "add", "10.252.1.1/24", "dev", "vdfr1")
	run("ip", "-n", "vdfr", "link", "set", "vdfr1", "mtu", "1420", "up")
	run("ip", "-n", "vdfs", "addr", "add", "10.252.1.2/24", "dev", "vdfs0")
	run("ip", "-n", "vdfs", "link", "set", "vdfs0", "mtu", "1420", "up")
	run("ip", "-n", "vdfs", "route", "add", "default", "via", "10.252.1.1")
	run("ip", "netns", "exec", "vdfr", "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
	run("ip", "netns", "exec", "vdfc", "iptables", "-A", "INPUT", "-p", "icmp", "--icmp-type", "fragmentation-needed", "-j", "DROP")
	r, _ := tunPair()
	// the relay's tunnel mark, set as RenderTunnelIPTables does
	run("ip", "netns", "exec", "vdfr", "iptables", "-t", "mangle", "-A", "PREROUTING", "-i", "vdfr0", "-p", "udp", "--dport", "9999", "-j", "MARK", "--set-xmark", tunMark(r.Slot))
	send := func() string {
		t.Helper()
		srv := exec.Command("ip", "netns", "exec", "vdfs", "timeout", "5", "python3", "-I", "-c", `
import socket
# raw: the (reassembled) IP packets with their header, to read the IP ID
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_UDP); s.settimeout(3); n=0; ids=set()
try:
  while True:
    d=s.recv(65535); h=(d[0]&15)*4
    if int.from_bytes(d[h+2:h+4],"big")==9999 and len(d)-h-8==1472:
      n+=1; ids.add(int.from_bytes(d[4:6],"big"))
except Exception: pass
print(n, len(ids))`)
		var out strings.Builder
		srv.Stdout = &out
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		exec.Command("sleep", "0.5").Run()
		run("ip", "netns", "exec", "vdfc", "python3", "-I", "-c", `
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, 10, 2)
for i in range(20): s.sendto(b"x"*1472, ("10.252.1.2",9999))`)
		srv.Wait()
		return strings.TrimSpace(out.String())
	}
	if got := send(); got != "0 0" {
		t.Fatalf("without the table %s (of 20 DF datagrams: arrived, distinct IP IDs) passed a 1420-byte link (test setup wrong)", got)
	}
	f := filepath.Join(t.TempDir(), "df.nft")
	for _, doc := range []string{RenderTunnelDF([]contract.TunnelSpec{r}), RenderTunnelDF([]contract.TunnelSpec{r})} {
		os.WriteFile(f, []byte(doc), 0o600)
		run("ip", "netns", "exec", "vdfr", "nft", "-f", f)
	}
	// all 20 arrive, each with its own IP ID: an unconnected UDP socket and
	// kernel IPsec (ESP-in-UDP) send DF packets with ID 0, and fragments of
	// different packets with one ID are mixed up in the exit's reassembly
	// (real: 32 concurrent uploads through an IPsec-engine tunnel, ESP
	// integrity errors on the exit, every flow stalled)
	if got := send(); got != "20 20" {
		t.Fatalf("with the DF-clear table %s (arrived, distinct IP IDs), want 20 20", got)
	}
	os.WriteFile(f, []byte(RenderTunnelDF(nil)), 0o600)
	run("ip", "netns", "exec", "vdfr", "nft", "-f", f)
	if out, _ := exec.Command("ip", "netns", "exec", "vdfr", "nft", "list", "tables").CombinedOutput(); strings.Contains(string(out), "vaslid_tun") {
		t.Fatal("table left behind without relay tunnels")
	}
}
