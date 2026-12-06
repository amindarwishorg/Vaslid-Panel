package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRealNetfilterAcceptsRenderedRules feeds the rendered iptables document
// to the real iptables-restore in test mode (validates, never commits).
// It needs root and runs in CI (VASLID_REAL_NETFILTER=1); regressions it
// guards against were found on a real Ubuntu 24.04 node (nft backend):
// hashlimit burst units and the MSS clamping rules.
func TestRealNetfilterAcceptsRenderedRules(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	bin, err := exec.LookPath("iptables-restore")
	if err != nil {
		t.Skip("iptables-restore not installed")
	}
	// Pools also render the v1.3.0 tunnel-client INPUT rules (finding 106)
	p := NetPlan{MainIface: "lo", Pools: []string{"10.66.0.0/16", "10.73.0.0/16", "10.71.0.0/22"}, L2TP: true,
		XrayShape: map[int64]int{7: 5, 8: 100}, VIPShape: map[string]int{"10.73.0.2": 5, "10.73.0.3": 1},
		// v1.3.0 (Z-06): tunnel uploads of one user share one hashlimit bucket
		VIPUser: map[string]int64{"10.73.0.2": 7}, WGShape: map[string]map[string]int{"vsl1": {"10.66.0.2": 5, "10.66.0.9": 5}},
		WGUser: map[string]int64{"10.66.0.2": 7}, PPPShape: map[string]int{"ppp0": 5}, PPPUser: map[string]int64{"ppp0": 7},
		AgentPort: 62050, AgentAllow: []string{"65.109.212.75", "2a01:4f9:c010::1"},
		// IP pool (v1.0.1): dedicated SNAT, blocked and strict addresses,
		// ingress restriction, bound WireGuard port
		Egress:      map[string]string{"10.66.0.8": "172.31.0.10", "10.73.0.4": "172.31.0.11", "10.73.0.5": EgressShared, "10.71.0.12": EgressDrop},
		StrictPools: strictPools,
		PoolIngress: []PoolIngress{{LocalIP: "172.31.0.10", Ports: []string{"443/tcp", "8443/udp", "500/udp", "4500/udp", "1723/tcp", "gre"}, IPsec: true}},
		WGBind:      []WGBind{{Port: 51820, BindIP: "172.31.0.10"}},
		// v1.0.2: a dedicated address on a second interface
		NICs: []NICRoute{{Iface: "lo", Index: 3, Gateway: "172.31.16.1", Locals: []string{"172.31.0.11"}}}, EgressIface: map[string]string{"172.31.0.11": "lo"}}
	f := filepath.Join(t.TempDir(), "rules")
	os.WriteFile(f, []byte(RenderIPTables(p)), 0o600)
	out, err := exec.Command(bin, "--test", "--noflush", f).CombinedOutput()
	if err != nil {
		t.Fatalf("iptables-restore rejected the rendered rules: %v\n%s\n%s", err, out, RenderIPTables(p))
	}
	if bin6, err := exec.LookPath("ip6tables-restore"); err == nil {
		os.WriteFile(f, []byte(RenderIP6Tables(p)), 0o600)
		if out, err := exec.Command(bin6, "--test", "--noflush", f).CombinedOutput(); err != nil {
			t.Fatalf("ip6tables-restore rejected the guard: %v\n%s\n%s", err, out, RenderIP6Tables(p))
		}
	}
}

// TestRealTCAcceptsRenderedShaper applies the rendered shaper to a dummy
// interface with the real tc (root, VASLID_REAL_NETFILTER=1) and removes it.
func TestRealTCAcceptsRenderedShaper(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	if _, err := exec.LookPath("tc"); err != nil {
		t.Skip("tc not installed")
	}
	dev, wg, ppp, nic, tun := "vsltc0", "vsltc1", "vsltc2", "vsltc3", "vsltc4"
	for _, d := range []string{dev, wg, ppp, nic, tun} {
		exec.Command("ip", "link", "del", d).Run()
		if out, err := exec.Command("ip", "link", "add", d, "type", "dummy").CombinedOutput(); err != nil {
			t.Skipf("no dummy interfaces: %v %s", err, out)
		}
		defer exec.Command("ip", "link", "del", d).Run()
		exec.Command("ip", "link", "set", d, "up").Run()
	}
	ifb := "vsltcifb"
	exec.Command("ip", "link", "del", ifb).Run()
	exec.Command("modprobe", "ifb", "numifbs=0").Run()
	if out, err := exec.Command("ip", "link", "add", ifb, "type", "ifb").CombinedOutput(); err != nil {
		t.Logf("no ifb in this kernel (policing fallback only): %v %s", err, out)
		ifb = ""
	} else {
		defer exec.Command("ip", "link", "del", ifb).Run()
		exec.Command("ip", "link", "set", ifb, "up").Run()
	}
	p := NetPlan{MainIface: dev, IFB: ifb, XrayShape: map[int64]int{7: 5}, VIPShape: map[string]int{"10.73.0.2": 5},
		HyShape:  map[int64]HyShaped{8: {Mbps: 5, Addrs: []string{"198.51.100.7:40000", "[2001:db8::5]:41000"}}},
		WGShape:  map[string]map[string]int{wg: {"10.66.0.2": 5, "10.66.0.3": 20}},
		PPPShape: map[string]int{ppp: 5},
		// v1.3.0 (Z-06): owned tunnel downloads go to the user's IFB class
		// (user 8 also has Hysteria2); 10.66.0.3 keeps its own class
		VIPUser: map[string]int64{"10.73.0.2": 8}, WGUser: map[string]int64{"10.66.0.2": 8}, PPPUser: map[string]int64{ppp: 8},
		// a pool address on a second interface (AWS second ENI) is shaped too
		NICs: []NICRoute{{Iface: nic, Index: 9, Locals: []string{"172.31.18.246"}}},
		// v1.4.0: the exit side of a relay tunnel is shaped like the main interface
		TunIfaces: []string{tun}}
	// Without the leading "del" lines (they fail on a fresh device) every
	// remaining command must succeed: run without -force so tc stops at the
	// first error.
	var keep []string
	for _, l := range strings.Split(RenderTC(p), "\n") {
		if !strings.HasPrefix(l, "qdisc del ") && l != "" {
			keep = append(keep, l)
		}
	}
	f := filepath.Join(t.TempDir(), "tc")
	os.WriteFile(f, []byte(strings.Join(keep, "\n")+"\n"), 0o600)
	if out, err := exec.Command("tc", "-batch", f).CombinedOutput(); err != nil {
		t.Fatalf("tc rejected the rendered shaper: %v\n%s\n%s", err, out, strings.Join(keep, "\n"))
	}
	// a filter either names a class here (fw filters show "classid", u32
	// "flowid") or, with an IFB device, sends the packet to the user's
	// class there (skbedit + mirred)
	shaped := func(out []byte) bool {
		o := string(out)
		if ifb != "" {
			return strings.Contains(o, "classid 1:") && strings.Contains(o, "skbedit") && strings.Contains(o, "Redirect to device "+ifb)
		}
		return strings.Contains(o, "flowid 1:") || strings.Contains(o, "classid 1:")
	}
	show, _ := exec.Command("tc", "filter", "show", "dev", dev).CombinedOutput()
	if !shaped(show) {
		t.Fatalf("filters missing after apply:\n%s", show)
	}
	if show, _ := exec.Command("tc", "filter", "show", "dev", nic).CombinedOutput(); !shaped(show) {
		t.Fatalf("second interface not shaped:\n%s", show)
	}
	if show, _ := exec.Command("tc", "filter", "show", "dev", tun).CombinedOutput(); !shaped(show) {
		t.Fatalf("tunnel interface not shaped:\n%s", show)
	}
	if ifb != "" {
		in, _ := exec.Command("tc", "filter", "show", "dev", dev, "ingress").CombinedOutput()
		cls, _ := exec.Command("tc", "class", "show", "dev", ifb).CombinedOutput()
		if !strings.Contains(string(in), "mirred") || !strings.Contains(string(cls), "rate 5Mbit") {
			t.Fatalf("xray download not shaped on the ifb device:\n%s\n%s", in, cls)
		}
		// one class per user on the IFB device: users 7 and 8 only
		if n := strings.Count(string(cls), "class htb 2:") - 1; n != 2 {
			t.Fatalf("want one IFB class per user (2), got %d:\n%s", n, cls)
		}
		for _, d := range []string{wg, ppp} {
			if f, _ := exec.Command("tc", "filter", "show", "dev", d).CombinedOutput(); !strings.Contains(string(f), "mirred") || !strings.Contains(string(f), "skbedit") {
				t.Fatalf("%s download not sent to the user's IFB class:\n%s", d, f)
			}
		}
	}
}

// TestRealXrayStatsGRPC compares the in-process stats query with the xray CLI
// on a real node (VASLID_REAL_XRAY_API=port, run as root on a node).
func TestRealXrayStatsGRPC(t *testing.T) {
	port, _ := strconv.Atoi(os.Getenv("VASLID_REAL_XRAY_API"))
	if port == 0 {
		t.Skip("set VASLID_REAL_XRAY_API")
	}
	ctx := context.Background()
	t0 := time.Now()
	got, err := xrayQueryStats(ctx, port, "user>>>", false)
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(t0)
	out, err := exec.Command("/usr/local/lib/vaslid/bin/xray", "api", "statsquery", "--server=127.0.0.1:"+strconv.Itoa(port), "-pattern", "user>>>").Output()
	if err != nil {
		t.Fatal(err)
	}
	cli := ParseXrayStats(out)
	if fromGRPC := ParseXrayStats(statsJSON(got)); len(fromGRPC) != len(cli) {
		t.Fatalf("grpc %v vs cli %v", fromGRPC, cli)
	}
	t.Logf("grpc query: %d counters in %v", len(got), took)
}

// TestRealXrayOnlineGRPC compares the in-process online user/IP queries with
// the xray CLI while a client is connected (VASLID_REAL_XRAY_API=port).
func TestRealXrayOnlineGRPC(t *testing.T) {
	port, _ := strconv.Atoi(os.Getenv("VASLID_REAL_XRAY_API"))
	if port == 0 {
		t.Skip("set VASLID_REAL_XRAY_API")
	}
	ctx := context.Background()
	users, err := xrayOnlineUsers(ctx, port)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("/usr/local/lib/vaslid/bin/xray", "api", "statsgetallonlineusers", "--server=127.0.0.1:"+strconv.Itoa(port)).Output()
	if len(users) == 0 || !strings.Contains(string(out), users[0]) {
		t.Fatalf("grpc users %v vs cli %s", users, out)
	}
	ips, err := xrayOnlineIPs(ctx, port, users[0])
	if err != nil || len(ips) == 0 {
		t.Fatalf("ips %v %v", ips, err)
	}
	cli, _ := exec.Command("/usr/local/lib/vaslid/bin/xray", "api", "statsonlineiplist", "--server=127.0.0.1:"+strconv.Itoa(port), "-email", users[0]).Output()
	for ip := range ips {
		if !strings.Contains(string(cli), ip) {
			t.Fatalf("grpc ip %s not in cli %s", ip, cli)
		}
	}
	t.Logf("online %v, ips of %s: %v", users, users[0], ips)
}

// TestRealXrayPatternsAndRemove checks QueryStats patterns and AlterInbound
// RemoveUser against a throw-away xray (VASLID_REAL_XRAY_BIN=path).
func TestRealXrayPatternsAndRemove(t *testing.T) {
	bin := os.Getenv("VASLID_REAL_XRAY_BIN")
	if bin == "" {
		t.Skip("set VASLID_REAL_XRAY_BIN")
	}
	dir := t.TempDir()
	cfg := `{"log":{"loglevel":"warning"},"api":{"tag":"api","services":["HandlerService","StatsService"]},"stats":{},
"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}},
"inbounds":[{"tag":"api","listen":"127.0.0.1","port":19185,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}},
{"tag":"vm","listen":"127.0.0.1","port":19186,"protocol":"vmess","settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u7.vmess"},{"id":"22222222-2222-2222-2222-222222222222","email":"u8.vmess"}]}}],
"outbounds":[{"protocol":"freedom"}],"routing":{"rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"}]}}`
	os.WriteFile(filepath.Join(dir, "c.json"), []byte(cfg), 0o600)
	cmd := exec.Command(bin, "run", "-c", filepath.Join(dir, "c.json"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	time.Sleep(1500 * time.Millisecond)
	ctx := context.Background()
	if _, err := xrayQueryPatterns(ctx, 19185, []string{"user>>>u7.", "user>>>u8."}); err != nil {
		t.Fatalf("patterns: %v", err)
	}
	if err := xrayRemoveUser(ctx, 19185, "vm", "u7.vmess"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	out, _ := exec.Command(bin, "api", "inboundusercount", "--server=127.0.0.1:19185", "-tag=vm").CombinedOutput()
	if !strings.Contains(string(out), `"count": 1`) && !strings.Contains(string(out), `"count":1`) {
		t.Fatalf("after removal: %s", out)
	}
	if err := xrayRemoveUser(ctx, 19185, "vm", "u7.vmess"); err == nil {
		t.Log("removing a missing user returns no error")
	} else {
		t.Logf("removing a missing user: %v", err)
	}
}

// TestRealViciLoadShared loads, lists and unloads user secrets in a real
// charon (VASLID_REAL_VICI=1, run as root on a node; uses test ids only).
func TestRealViciLoadShared(t *testing.T) {
	if os.Getenv("VASLID_REAL_VICI") != "1" {
		t.Skip("set VASLID_REAL_VICI=1")
	}
	s := &SwanCollector{}
	want := map[string]SwanSecret{"eap-u999999": {"EAP", "u999999", "pw-test-1"}, "xauth-u999999": {"XAUTH", "u999999", "pw-test-1"}}
	if err := s.SyncShared(nil, want); err != nil {
		t.Fatal(err)
	}
	ids, _ := s.SharedIDs()
	got := strings.Join(ids, ",")
	if !strings.Contains(got, "eap-u999999") || !strings.Contains(got, "xauth-u999999") {
		t.Fatalf("not loaded: %s", got)
	}
	if err := s.SyncShared(want, nil); err != nil {
		t.Fatal(err)
	}
	ids, _ = s.SharedIDs()
	if strings.Contains(strings.Join(ids, ","), "u999999") {
		t.Fatalf("not unloaded: %v", ids)
	}
	t.Logf("load/unload ok; %d secrets loaded in charon", len(ids))
}

// TestRealRollbackGuard runs the rollback guard script against the real
// iptables in a scratch network namespace: with an older agent (v1.0.0) it
// must close the dedicated addresses, SNAT the VPN pools to the main address
// and drop the newer agent's pool chains; with a current agent it removes
// itself.
func TestRealRollbackGuard(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		t.Skip("iptables not installed")
	}
	ns := "vslguard" + strconv.Itoa(os.Getpid()%10000)
	if out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput(); err != nil {
		t.Skipf("netns: %v %s", err, out)
	}
	defer exec.Command("ip", "netns", "del", ns).Run()
	run := func(args ...string) string {
		out, err := exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run("ip", "link", "add", "vsl0", "type", "dummy")
	run("ip", "addr", "add", "192.0.2.18/24", "dev", "vsl0") // dedicated first (cloud-init order)
	run("ip", "addr", "add", "192.0.2.5/24", "dev", "vsl0")
	run("ip", "link", "set", "vsl0", "up")
	// leftovers of the newer agent
	run("iptables", "-t", "nat", "-N", "VASLID-EGRESS")
	run("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "VASLID-EGRESS")
	run("iptables", "-N", "VASLID-POOL")
	run("iptables", "-I", "FORWARD", "1", "-j", "VASLID-POOL")
	dir := t.TempDir()
	script := filepath.Join(dir, "guard.sh")
	os.WriteFile(script, []byte(guardScript), 0o755)
	agentBin := filepath.Join(dir, "agent")
	state := filepath.Join(dir, "state")
	os.WriteFile(state, []byte(renderGuardState(NetPlan{MainIface: "vsl0", Pools: []string{"10.66.0.0/16", "10.71.0.0/16"}}, "192.0.2.5", []string{"192.0.2.18"})), 0o600)
	guard := func(agent string) string {
		os.WriteFile(agentBin, []byte(agent), 0o755)
		return run("env", "VASLID_GUARD_AGENT="+agentBin, "VASLID_GUARD_STATE="+state, "sh", script)
	}
	guard("#!/bin/sh\n[ \"$1\" = version ] && echo 'vaslid-agent v1.0.0 (0a8ca01) contract v1' && exit 0\necho usage >&2; exit 2\n")
	nat := run("iptables", "-t", "nat", "-S")
	for _, want := range []string{"-A POSTROUTING -j VASLID-GUARD", "-A VASLID-GUARD -s 10.66.0.0/16 -o vsl0 -j SNAT --to-source 192.0.2.5", "-A VASLID-GUARD -s 10.71.0.0/16 -o vsl0 -j SNAT --to-source 192.0.2.5", "-A VASLID-GUARD -s 192.0.2.18/32 -o vsl0 -j SNAT --to-source 192.0.2.5"} {
		if !strings.Contains(nat, want) {
			t.Fatalf("missing %q:\n%s", want, nat)
		}
	}
	if strings.Contains(nat, "VASLID-EGRESS") {
		t.Fatalf("stale pool chain kept:\n%s", nat)
	}
	filter := run("iptables", "-S")
	if !strings.Contains(filter, "-A INPUT -j VASLID-GUARDIN") || !strings.Contains(filter, "-A VASLID-GUARDIN -d 192.0.2.18/32 -j DROP") || strings.Contains(filter, "VASLID-POOL") {
		t.Fatalf("filter:\n%s", filter)
	}
	// a current agent: the guard removes itself
	guard("#!/bin/sh\n[ \"$1\" = features ] && printf 'ippool\\nl2tp-pool\\n" + FeatureAgentGuard + "\\n' && exit 0\necho 'vaslid-agent v1.0.2 (x) contract v1'\n")
	if all := run("iptables", "-S") + run("iptables", "-t", "nat", "-S"); strings.Contains(all, "VASLID-GUARD") {
		t.Fatalf("guard left with a current agent:\n%s", all)
	}
	// v1.4.0 tunnels: an agent without them (v1.3.0 has the guard feature
	// but not "tunnel") must not inherit a relay or an exit's tunnel rules
	tunLeft := func() {
		run("ip", "link", "add", "vt5", "type", "dummy")
		run("ip", "-4", "rule", "add", "pref", "1300", "fwmark", "0x40000005/0xf000ffff", "lookup", "3005")
		run("ip", "-4", "rule", "add", "pref", "1298", "from", "192.0.2.18", "ipproto", "udp", "sport", "51820", "lookup", "3005")
		run("iptables", "-t", "nat", "-N", "VASLID-TUN-NAT")
		run("iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", "VASLID-TUN-NAT")
		run("iptables", "-t", "mangle", "-N", "VASLID-TUN-MSS")
		run("iptables", "-t", "mangle", "-A", "FORWARD", "-j", "VASLID-TUN-MSS")
		run("iptables", "-t", "mangle", "-A", "POSTROUTING", "-j", "VASLID-TUN-MSS")
	}
	tunLeft()
	guard("#!/bin/sh\n[ \"$1\" = features ] && printf 'ippool\\n" + FeatureAgentGuard + "\\nip-cores\\n' && exit 0\necho 'vaslid-agent v1.3.0 (x) contract v1'\n")
	all := run("iptables", "-t", "nat", "-S") + run("iptables", "-t", "mangle", "-S") + run("ip", "-4", "rule", "show") + run("ip", "-o", "link")
	for _, bad := range []string{"VASLID-TUN", "lookup 3005", " vt5:"} {
		if strings.Contains(all, bad) {
			t.Fatalf("tunnel leftover %q kept for an agent without tunnels:\n%s", bad, all)
		}
	}
	// a tunnel-capable agent keeps them
	tunLeft()
	guard("#!/bin/sh\n[ \"$1\" = features ] && printf '" + FeatureAgentGuard + "\\ntunnel\\n' && exit 0\necho 'vaslid-agent v1.4.0 (x) contract v1'\n")
	all = run("iptables", "-t", "nat", "-S") + run("ip", "-4", "rule", "show") + run("ip", "-o", "link")
	for _, want := range []string{"VASLID-TUN-NAT", "lookup 3005", " vt5:"} {
		if !strings.Contains(all, want) {
			t.Fatalf("tunnel state %q removed for a tunnel-capable agent:\n%s", want, all)
		}
	}
}
