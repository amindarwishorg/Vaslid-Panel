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
	p := NetPlan{MainIface: "lo", Pools: []string{"10.66.0.0/16", "10.73.0.0/16", "10.71.0.0/22"}, L2TP: true,
		XrayShape: map[int64]int{7: 5, 8: 100}, VIPShape: map[string]int{"10.73.0.2": 5, "10.73.0.3": 1},
		AgentPort: 62050, AgentAllow: []string{"65.109.212.75", "2a01:4f9:c010::1"}}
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
	dev, wg, ppp := "vsltc0", "vsltc1", "vsltc2"
	for _, d := range []string{dev, wg, ppp} {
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
		PPPShape: map[string]int{ppp: 5}}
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
	show, _ := exec.Command("tc", "filter", "show", "dev", dev).CombinedOutput()
	if !strings.Contains(string(show), "flowid 1:") {
		t.Fatalf("filters missing after apply:\n%s", show)
	}
	if ifb != "" {
		in, _ := exec.Command("tc", "filter", "show", "dev", dev, "ingress").CombinedOutput()
		cls, _ := exec.Command("tc", "class", "show", "dev", ifb).CombinedOutput()
		if !strings.Contains(string(in), "mirred") || !strings.Contains(string(cls), "rate 5Mbit") {
			t.Fatalf("xray download not shaped on the ifb device:\n%s\n%s", in, cls)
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
