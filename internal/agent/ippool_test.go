package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

func TestComputePool(t *testing.T) {
	spec := &contract.IPPoolSpec{IPs: []contract.PoolIP{
		{ID: 1, LocalIP: "172.31.0.10", Owner: 7, Active: true},
		{ID: 2, LocalIP: "172.31.0.11", Owner: 8, Active: false}, // disabled/error
		{ID: 3, LocalIP: "172.31.0.5", Owner: 9, Active: true},   // the main address
		{ID: 4, LocalIP: "172.31.0.12"},                          // free
	}}
	p, warns := computePool(spec, "172.31.0.5")
	if !p.active || p.ownerLocal[7] != "172.31.0.10" || len(p.ownerLocal) != 1 {
		t.Fatalf("owners: %+v", p.ownerLocal)
	}
	if !p.blocked[8] || !p.blocked[9] || p.blocked[7] {
		t.Fatalf("blocked: %+v", p.blocked)
	}
	if len(warns) != 1 {
		t.Fatalf("main-address warning: %v", warns)
	}
	// v1.1.0: a free pool address serves nobody; an owner held off the
	// node is refused everywhere; other users on the main address are fine
	if !poolIngressOK(p, "172.31.0.10", 7) || poolIngressOK(p, "172.31.0.10", 8) || poolIngressOK(p, "172.31.0.12", 10) ||
		poolIngressOK(p, "", 8) || !poolIngressOK(p, "", 10) || !poolIngressOK(p, "172.31.0.5", 10) {
		t.Fatal("ingress rule")
	}
	if q, _ := computePool(nil, ""); q.active {
		t.Fatal("no pool must be inactive")
	}
}

// Selected and public addresses (v1.1.0): ingress = egress for the users
// the address allows; nobody else; nothing while not in service.
func TestComputePoolSharedAccess(t *testing.T) {
	spec := &contract.IPPoolSpec{IPs: []contract.PoolIP{
		{ID: 1, LocalIP: "172.31.0.10", Owner: 7, Active: true},                                      // A dedicated to 7
		{ID: 2, LocalIP: "172.31.0.11", Access: "selected", Users: []int64{20, 21, 7}, Active: true}, // shared by 20, 21 and owner 7
		{ID: 3, LocalIP: "172.31.0.12", Access: "public", Active: true},
		{ID: 4, LocalIP: "172.31.0.13", Access: "selected", Users: []int64{20}, Active: false}, // disabled
		{ID: 5, LocalIP: "172.31.0.5", Access: "public", Active: true},                         // main: ignored
	}}
	p, warns := computePool(spec, "172.31.0.5")
	if !p.active || len(warns) != 1 || p.pool["172.31.0.5"] {
		t.Fatalf("pool: %+v %v", p, warns)
	}
	cases := []struct {
		local string
		uid   int64
		ok    bool
		eg    string
	}{
		{"172.31.0.11", 20, true, "172.31.0.11"},
		{"172.31.0.11", 21, true, "172.31.0.11"},
		{"172.31.0.11", 30, false, EgressDrop},  // not selected
		{"172.31.0.11", 7, true, "172.31.0.11"}, // owner explicitly selected
		{"172.31.0.12", 30, true, "172.31.0.12"},
		{"172.31.0.12", 7, false, EgressDrop},  // dedicated owners stay on their own IP
		{"172.31.0.13", 20, false, EgressDrop}, // not in service
		{"172.31.0.10", 20, false, EgressDrop}, // someone else's dedicated IP
		{"172.31.0.10", 7, true, "172.31.0.10"},
		{"", 7, true, "172.31.0.10"}, // main: owner from its own IP
		{"", 20, true, EgressShared},
		{"172.31.0.5", 20, true, EgressShared},
	}
	for _, c := range cases {
		eg, ok := p.sessionEgress(c.local, c.uid)
		if ok != c.ok || eg != c.eg {
			t.Errorf("%s user %d: got %q %v, want %q %v", c.local, c.uid, eg, ok, c.eg, c.ok)
		}
	}
}

// Xray inbounds bound to a pool address leave from it; shaped users keep
// their mark; an inbound on an address out of service is blocked.
func TestXrayInboundEgress(t *testing.T) {
	spec := &contract.XraySpec{
		Inbounds: []contract.XrayInbound{
			{Tag: "sel", Protocol: "vless", Port: 443, Transport: "tcp", Security: "none", Listen: "172.31.0.11", Users: []contract.XrayUser{{UserID: 20, UUID: "u20"}, {UserID: 21, UUID: "u21"}}},
			{Tag: "off", Protocol: "vless", Port: 444, Transport: "tcp", Security: "none", Listen: "172.31.0.13", Users: []contract.XrayUser{}},
			{Tag: "main", Protocol: "vless", Port: 445, Transport: "tcp", Security: "none", Users: []contract.XrayUser{{UserID: 20, UUID: "u20"}}},
		},
		InboundEgress: map[string]string{"sel": "172.31.0.11", "off": EgressDrop},
		SharedSource:  "172.31.0.5",
	}
	b, err := RenderXray(spec, map[int64]int{21: 10}, func(contract.XrayInbound) (string, string) { return "", "" })
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
		Routing   struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	json.Unmarshal(b, &cfg)
	out := map[string]map[string]any{}
	for _, o := range cfg.Outbounds {
		out[o["tag"].(string)] = o
	}
	if o := out["ipout-172_31_0_11"]; o == nil || o["sendThrough"] != "172.31.0.11" {
		t.Fatalf("no outbound for the selected address: %v", out)
	}
	if o := out["ipout-172_31_0_11-"+contract.UserEmail(21)]; o == nil || o["sendThrough"] != "172.31.0.11" {
		t.Fatal("shaped user on the address lost its own outbound")
	}
	// the shaped user's outbound on the shared address is applied live like
	// every per-user outbound (regression: rule without its outbound)
	uo := XrayUserOutbounds(b)
	found := false
	for _, tag := range uo {
		found = found || tag == "ipout-172_31_0_11-"+contract.UserEmail(21)
		if tag == "ipout-172_31_0_11" {
			t.Fatal("the address outbound belongs to the skeleton, not to a user")
		}
	}
	if !found {
		t.Fatalf("per-user outbounds %v", uo)
	}
	js := string(b)
	iDrop := strings.Index(js, `"off"`)
	if iDrop < 0 || !strings.Contains(js, `"inboundTag": [
          "off"
        ],
        "outboundTag": "block"`) {
		t.Fatalf("inbound on an address out of service must be blocked:\n%s", js)
	}
}

// v1.8.0 (gap 80 on the AWS simulation): with a second ENI, a new IPsec
// session's first packet could pass the pool gate before its routing mark
// existed (iptables-restore commits nat, filter, mangle in turn), leave by
// the main interface un-NATed and pin that in conntrack. A mapped address
// now passes only towards its own egress interface, and unknown addresses
// are dropped towards every NIC, not only the main one.
func TestPoolGateFollowsEgressInterface(t *testing.T) {
	p := NetPlan{MainIface: "ens5", Pools: []string{"10.72.0.0/16"},
		Egress:      map[string]string{"10.72.0.1": "172.31.26.73", "10.72.0.2": EgressShared},
		EgressIface: map[string]string{"172.31.26.73": "ens6"},
		NICs:        []NICRoute{{Iface: "ens6", Gateway: "172.31.16.1", Index: 7, Locals: []string{"172.31.26.73"}}},
		StrictPools: []string{"10.72.0.0/16"}}
	r := RenderIPTables(p)
	for _, m := range []string{
		"-A VASLID-POOL -s 10.72.0.1/32 -o ens6 -j RETURN",
		"-A VASLID-POOL -s 10.72.0.2/32 -o ens5 -j RETURN",
		"-A VASLID-POOL -s 10.72.0.0/16 -o ens5 -j DROP",
		"-A VASLID-POOL -s 10.72.0.0/16 -o ens6 -j DROP",
		"-A VASLID-EGRESS -s 10.72.0.1/32 -o ens6 -j SNAT --to-source 172.31.26.73",
		"-A VASLID-ROUTE -s 10.72.0.1/32 -j MARK --set-mark 0x30000007",
	} {
		if !strings.Contains(r, m+"\n") {
			t.Errorf("missing %q\n%s", m, r)
		}
	}
	if strings.Contains(r, "VASLID-POOL -s 10.72.0.1/32 -j RETURN") || strings.Contains(r, "VASLID-POOL -s 10.72.0.1/32 -o ens5 -j RETURN") {
		t.Error("the ens6 session must not pass towards ens5 (its SNAT is -o ens6)")
	}
	// every RETURN precedes the drops
	if strings.LastIndex(r, "-j RETURN\n-A VASLID-POOL -s 10.72.0.0/16") < 0 {
		t.Errorf("returns must precede the strict drops:\n%s", r)
	}
}

func TestRenderPoolIPTables(t *testing.T) {
	p := NetPlan{MainIface: "ens5", Pools: []string{"10.73.0.0/16"},
		Egress:      map[string]string{"10.66.0.8": "172.31.0.10", "10.73.0.5": EgressShared, "10.73.0.9": EgressDrop, "bad": "1.1.1.1"},
		StrictPools: []string{"10.73.0.0/16"},
		PoolIngress: []PoolIngress{{LocalIP: "172.31.0.10", Ports: []string{"443/tcp", "51820/udp", "gre", "x/tcp", "99999/udp"}, IPsec: true}},
		WGBind:      []WGBind{{Port: 51820, BindIP: "172.31.0.10"}}}
	r := RenderIPTables(p)
	must := []string{
		"-A VASLID-EGRESS -s 10.66.0.8/32 -o ens5 -j SNAT --to-source 172.31.0.10",
		"-A VASLID-POOL -s 10.73.0.9/32 -j DROP", "-A VASLID-POOL -d 10.73.0.9/32 -j DROP",
		"-A VASLID-POOL -s 10.73.0.5/32 -o ens5 -j RETURN", "-A VASLID-POOL -s 10.66.0.8/32 -o ens5 -j RETURN",
		"-A VASLID-POOL -s 10.73.0.0/16 -o ens5 -j DROP",
		"-A VASLID-IPIN -d 172.31.0.10/32 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN",
		"-A VASLID-IPIN -d 172.31.0.10/32 -p tcp --dport 443 -j RETURN",
		"-A VASLID-IPIN -d 172.31.0.10/32 -p udp --dport 51820 -j RETURN",
		"-A VASLID-IPIN -d 172.31.0.10/32 -p gre -j RETURN",
		"-A VASLID-IPIN -d 172.31.0.10/32 -p esp -j RETURN",
		"-A VASLID-IPIN -d 172.31.0.10/32 -j DROP",
		"-A VASLID-IPIN -p udp --dport 51820 ! -d 172.31.0.10/32 -j DROP",
	}
	for _, m := range must {
		if !strings.Contains(r, m+"\n") {
			t.Errorf("missing %q", m)
		}
	}
	for _, bad := range []string{"SNAT --to-source *", "SNAT --to-source -", "-s bad", "x/tcp", "99999", "10.73.0.5/32 -o ens5 -j SNAT"} {
		if strings.Contains(r, bad) {
			t.Errorf("must not render %q", bad)
		}
	}
	// the drop of blocked addresses precedes the strict-pool returns
	if strings.Index(r, "-s 10.73.0.9/32 -j DROP") > strings.Index(r, "-s 10.73.0.5/32 -o ens5 -j RETURN") {
		t.Error("blocked address must be dropped before the returns")
	}
	// without a pool: empty pool chains, no SNAT
	r0 := RenderIPTables(NetPlan{MainIface: "eth0", Pools: []string{"10.73.0.0/16"}})
	if strings.Contains(r0, "-A VASLID-POOL") || strings.Contains(r0, "-A VASLID-EGRESS") || strings.Contains(r0, "-A VASLID-IPIN") {
		t.Fatalf("no pool must render no pool rules:\n%s", r0)
	}
}

func TestRenderXrayDedicatedEgress(t *testing.T) {
	spec := &contract.XraySpec{
		Inbounds: []contract.XrayInbound{{Tag: "a", Protocol: "vless", Port: 443, Transport: "tcp", Security: "none", Listen: "172.31.0.10",
			Users: []contract.XrayUser{{UserID: 7, UUID: "11111111-1111-1111-1111-111111111111"}}},
			{Tag: "s", Protocol: "vless", Port: 8443, Transport: "tcp", Security: "none",
				Users: []contract.XrayUser{{UserID: 7, UUID: "11111111-1111-1111-1111-111111111111"}, {UserID: 8, UUID: "22222222-2222-2222-2222-222222222222"}}}},
		Outbounds: []json.RawMessage{json.RawMessage(`{"tag":"warp","protocol":"wireguard"}`)},
		Rules:     []json.RawMessage{json.RawMessage(`{"outboundTag":"warp","domain":["geosite:openai"]}`), json.RawMessage(`{"outboundTag":"block","ip":["geoip:private"]}`)},
		Egress:    map[int64]string{7: "172.31.0.10"},
	}
	b, err := RenderXray(spec, map[int64]int{7: 10, 8: 5}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Routing   struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	json.Unmarshal(b, &cfg)
	listen := map[string]any{}
	for _, ib := range cfg.Inbounds {
		listen[ib["tag"].(string)] = ib["listen"]
	}
	if listen["a"] != "172.31.0.10" || listen["s"] != "0.0.0.0" {
		t.Fatalf("listen: %v", listen)
	}
	var eg map[string]any
	for _, o := range cfg.Outbounds {
		if o["tag"] == XrayEgressTag(7, "172.31.0.10") {
			eg = o
		}
		if o["tag"] == "shaped-"+contract.UserEmail(7) {
			// fine to exist (unused), but the user's rule must be the egress one
		}
	}
	if eg == nil || eg["sendThrough"] != "172.31.0.10" || eg["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["domainStrategy"] != "UseIPv4" {
		t.Fatalf("egress outbound: %v", eg)
	}
	if mark := eg["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["mark"].(float64); uint32(mark) != ShapedMark(7) {
		t.Fatalf("shaped owner must keep its shaper mark: %v", mark)
	}
	order := []string{}
	for _, r := range cfg.Routing.Rules {
		order = append(order, r["outboundTag"].(string))
	}
	// api, admin block, owner egress, admin warp, shaped user 8
	want := []string{"api", "block", XrayEgressTag(7, "172.31.0.10"), "warp", "shaped-" + contract.UserEmail(8)}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("rule order %v want %v", order, want)
	}
	// skeleton ignores egress (applied live), user outbounds listed
	s1, _ := XraySkeleton(spec, nil, nil)
	spec2 := *spec
	spec2.Egress = map[int64]string{7: "172.31.0.11"}
	s2, _ := XraySkeleton(&spec2, nil, nil)
	if s1 != s2 {
		t.Fatal("egress change must not change the skeleton (no restart)")
	}
	if uo := XrayUserOutbounds(b); len(uo) != 3 {
		t.Fatalf("user outbounds: %v", uo)
	}
}

func TestRenderHysteriaBound(t *testing.T) {
	c := RenderHysteria(contract.Hysteria2Spec{CoreID: 1, Port: 8444, Listen: "172.31.0.10"}, "/c", "/k", "s")
	if !strings.Contains(c, "listen: 172.31.0.10:8444\n") || !strings.Contains(c, "bindIPv4: 172.31.0.10\n") || !strings.Contains(c, "mode: 4\n") {
		t.Fatalf("bound hysteria:\n%s", c)
	}
	c = RenderHysteria(contract.Hysteria2Spec{CoreID: 1, Port: 8444, Listen: "x;rm"}, "/c", "/k", "s")
	if !strings.Contains(c, "listen: :8444\n") || strings.Contains(c, "outbounds") {
		t.Fatalf("invalid listen must fall back to shared:\n%s", c)
	}
}

func TestParseIPAddr(t *testing.T) {
	out := `1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: ens5    inet 172.31.0.5/20 metric 100 brd 172.31.15.255 scope global dynamic ens5\       valid_lft 3000sec
2: ens5    inet 172.31.0.10/20 scope global secondary ens5\       valid_lft forever
5: wg1    inet 10.66.0.1/16 scope global wg1`
	a := parseIPAddr(out)
	if len(a) != 3 || a[0].ip != "172.31.0.5" || a[0].prefix != 20 || a[0].secondary || !a[1].secondary || a[2].iface != "wg1" {
		t.Fatalf("%+v", a)
	}
}

func TestDiscoverIPsIMDS(t *testing.T) {
	const tok = "tok123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/api/token" {
			if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				w.WriteHeader(400)
				return
			}
			w.Write([]byte(tok))
			return
		}
		if r.Header.Get("X-aws-ec2-metadata-token") != tok { // IMDSv2 only
			w.WriteHeader(401)
			return
		}
		m := map[string]string{
			"instance-id": "i-0123456789abcdef0", "placement/region": "eu-north-1", "instance-type": "t3.medium",
			"network/interfaces/macs/":                                                  "0a:00:00:00:00:01/",
			"network/interfaces/macs/0a:00:00:00:00:01/interface-id":                    "eni-0123456789abcdef0",
			"network/interfaces/macs/0a:00:00:00:00:01/local-ipv4s":                     "172.31.0.5\n172.31.0.10\n172.31.0.11",
			"network/interfaces/macs/0a:00:00:00:00:01/ipv4-associations/":              "198.51.100.1\n198.51.100.10",
			"network/interfaces/macs/0a:00:00:00:00:01/ipv4-associations/198.51.100.1":  "172.31.0.5",
			"network/interfaces/macs/0a:00:00:00:00:01/ipv4-associations/198.51.100.10": "172.31.0.10",
		}
		v, ok := m[strings.TrimPrefix(r.URL.Path, "/latest/meta-data/")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Write([]byte(v))
	}))
	defer srv.Close()
	r := &FakeRunner{Outputs: map[string][]byte{
		"ip -o route get 1.1.1.1": []byte("1.1.1.1 via 172.31.0.1 dev ens5 src 172.31.0.5 uid 0"),
		"ip -o -4 addr show":      []byte("2: ens5    inet 172.31.0.5/20 scope global ens5\n2: ens5    inet 172.31.0.10/20 scope global secondary ens5"),
	}}
	a := &Agent{Cfg: Config{IMDSBase: srv.URL}, Runner: r}
	res := a.DiscoverIPs(context.Background())
	if res.InstanceType != "t3.medium" || len(res.Addrs) != 3 {
		t.Fatalf("%+v", res)
	}
	by := map[string]contract.LocalAddr{}
	for _, x := range res.Addrs {
		by[x.LocalIP] = x
	}
	if by["172.31.0.5"].PublicIP != "198.51.100.1" || !by["172.31.0.5"].Primary || by["172.31.0.10"].PublicIP != "198.51.100.10" || by["172.31.0.10"].ENI != "eni-0123456789abcdef0" {
		t.Fatalf("mapping: %+v", by)
	}
	if x := by["172.31.0.11"]; x.Iface != "(not configured)" || x.PublicIP != "" {
		t.Fatalf("ENI address not on the OS: %+v", x)
	}
}

// Regression (real EC2 node): MASQUERADE took a dedicated secondary IP that
// cloud-init had listed first, so shared WireGuard users left from it. On a
// pool node the shared pools are SNATed to the main source address and
// xray/hysteria shared outbounds are bound to it.
func TestPoolSharedSourceNeverDedicated(t *testing.T) {
	r := RenderIPTables(NetPlan{MainIface: "ens5", Pools: []string{"10.67.0.0/16"}, SharedSrc: "172.31.26.200"})
	if !strings.Contains(r, "-A VASLID-NAT -s 10.67.0.0/16 -o ens5 -j SNAT --to-source 172.31.26.200\n") || strings.Contains(r, "MASQUERADE") {
		t.Fatalf("shared pool NAT:\n%s", r)
	}
	r2 := RenderIPTables(NetPlan{MainIface: "ens5", Pools: []string{"10.67.0.0/16"}, SharedSrc: "172.31.26.200", Egress: map[string]string{"10.67.0.9": "172.31.18.183", "10.67.0.13": EgressShared}})
	if strings.Index(r2, "-A VASLID-NAT -s 10.67.0.9/32 -j RETURN") < 0 || strings.Index(r2, "-A VASLID-NAT -s 10.67.0.9/32 -j RETURN") > strings.Index(r2, "--to-source 172.31.26.200") || strings.Contains(r2, "-A VASLID-NAT -s 10.67.0.13/32 -j RETURN") {
		t.Fatalf("dedicated address must skip the shared NAT:\n%s", r2)
	}
	if r0 := RenderIPTables(NetPlan{MainIface: "eth0", Pools: []string{"10.67.0.0/16"}}); !strings.Contains(r0, "-j MASQUERADE") {
		t.Fatal("nodes without a pool keep MASQUERADE")
	}
	b, _ := RenderXray(&contract.XraySpec{SharedSource: "172.31.26.200"}, map[int64]int{9: 5}, nil)
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	json.Unmarshal(b, &cfg)
	for _, o := range cfg.Outbounds {
		if o["protocol"] == "freedom" && o["sendThrough"] != "172.31.26.200" {
			t.Fatalf("shared freedom outbound not bound: %v", o)
		}
	}
	c := RenderHysteria(contract.Hysteria2Spec{CoreID: 1, Port: 8444, SendFrom: "172.31.26.200"}, "/c", "/k", "s")
	if !strings.Contains(c, "listen: :8444\n") || !strings.Contains(c, "bindIPv4: 172.31.26.200\n") {
		t.Fatalf("shared hysteria:\n%s", c)
	}
}

func TestL2TPSlotNet(t *testing.T) {
	l, r, ok := L2TPSlotNet(1)
	if !ok || l != "10.71.4.1" || r != "10.71.4.2-10.71.4.62" {
		t.Fatalf("slot 1: %s %s", l, r)
	}
	l, r, ok = L2TPSlotNet(5)
	if !ok || l != "10.71.5.1" || r != "10.71.5.2-10.71.5.62" {
		t.Fatalf("slot 5: %s %s", l, r)
	}
	l, r, ok = L2TPSlotNet(L2TPInstanceMax)
	if !ok || l != "10.71.255.193" || r != "10.71.255.194-10.71.255.254" {
		t.Fatalf("last slot: %s %s", l, r)
	}
	if _, _, ok := L2TPSlotNet(0); ok {
		t.Fatal("slot 0")
	}
	if _, _, ok := L2TPSlotNet(L2TPInstanceMax + 1); ok {
		t.Fatal("slot past the /16")
	}
	for _, p := range []string{"vaslid-l2tp", "vaslid-l2tp-0", "vaslid-l2tp-01", "vaslid-l2tp-x", "vaslid-pptp", "vaslid-l2tp-1009"} {
		if l2tpParamSlot(p) != 0 {
			t.Fatalf("param %q must not be a slot", p)
		}
	}
	if l2tpParamSlot("vaslid-l2tp-12") != 12 {
		t.Fatal("param slot 12")
	}
}

// One xl2tpd per dedicated address: bound to it, own client range, ipparam
// naming its slot; the shared daemon moves to the main address; only the
// owner is admitted on the instance; an owner no longer served stops it.
func TestL2TPDedicatedInstances(t *testing.T) {
	a, r := testAgent(t)
	r.Outputs["ip -o -4 addr show"] = []byte("2: ens3    inet 10.0.0.5/24 brd 10.0.0.255 scope global ens3\n2: ens3    inet 10.0.0.20/24 brd 10.0.0.255 scope global secondary ens3\n")
	st := sampleState()
	st.IPPool = &contract.IPPoolSpec{IPs: []contract.PoolIP{{ID: 1, LocalIP: "10.0.0.20", PublicIP: "198.51.100.20", Owner: 7, Active: true, IPsec: true, Ingress: []string{"1701/udp", "500/udp", "4500/udp"}}}}
	st.StrongSwan.L2TP.Users = append(st.StrongSwan.L2TP.Users, contract.PassUser{UserID: 8, Name: "u8", Password: "pw8"})
	if err := a.Apply(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	read := func(p string) string {
		b, _ := os.ReadFile(a.Cfg.sys(p))
		return string(b)
	}
	if c := read("/etc/xl2tpd/vaslid-1.conf"); !strings.Contains(c, "listen-addr = 10.0.0.20\n") || !strings.Contains(c, "ip range = 10.71.4.2-10.71.4.62\n") || !strings.Contains(c, "local ip = 10.71.4.1\n") || !strings.Contains(c, "pppoptfile = /etc/ppp/options.xl2tpd-vaslid-1\n") {
		t.Fatalf("instance conf:\n%s", c)
	}
	if o := read("/etc/ppp/options.xl2tpd-vaslid-1"); !strings.Contains(o, "ipparam vaslid-l2tp-1\n") || !strings.Contains(o, "name vaslid-l2tp\n") {
		t.Fatalf("instance options:\n%s", o)
	}
	if c := read("/etc/xl2tpd/xl2tpd.conf"); !strings.Contains(c, "listen-addr = 10.0.0.5\n") || !strings.Contains(c, "ip range = 10.71.0.10-10.71.3.250\n") {
		t.Fatalf("shared daemon must bind the main address:\n%s", c)
	}
	if u := read("/etc/systemd/system/vaslid-xl2tpd@.service"); !strings.Contains(u, "-c /etc/xl2tpd/vaslid-%i.conf") {
		t.Fatalf("template unit:\n%s", u)
	}
	if !strings.Contains(strings.Join(r.Calls, "\n"), "systemctl restart vaslid-xl2tpd@1.service") {
		t.Fatal("instance not started")
	}
	for _, h := range []string{"/etc/ppp/ip-pre-up.d/vaslid", "/etc/ppp/ip-up.d/vaslid", "/etc/ppp/ip-down.d/vaslid"} {
		if !strings.Contains(read(h), "vaslid-l2tp-[0-9]*") {
			t.Fatalf("hook %s ignores dedicated instances", h)
		}
	}
	admit := func(user, proto string) string {
		rec := httptest.NewRecorder()
		a.hyAuthHandler().ServeHTTP(rec, hookReq(a, "/ppp/up?stage=pre&iface=ppp4&user="+user+"&proto="+proto+"&ip=10.71.4.2"))
		return rec.Body.String()
	}
	if got := admit("u7", "vaslid-l2tp-1"); got != "ok" {
		t.Fatalf("owner on its instance: %s", got)
	}
	if got := admit("u8", "vaslid-l2tp-1"); got != "deny" {
		t.Fatalf("another user on the owner's instance: %s", got)
	}
	if got := admit("u7", "vaslid-l2tp-2"); got != "deny" {
		t.Fatalf("unknown slot: %s", got)
	}
	// the IP is released: the instance stops, the shared daemon listens everywhere again
	st2 := sampleState()
	st2.Revision = 4
	st2.IPPool = &contract.IPPoolSpec{IPs: []contract.PoolIP{{ID: 1, LocalIP: "10.0.0.20", PublicIP: "198.51.100.20"}}}
	r.Calls = nil
	if err := a.Apply(context.Background(), st2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Calls, "\n"), "systemctl disable --now vaslid-xl2tpd@1.service") {
		t.Fatalf("released IP's instance still running: %v", r.Calls)
	}
	if c := read("/etc/xl2tpd/xl2tpd.conf"); strings.Contains(c, "listen-addr") {
		t.Fatalf("shared daemon without instances binds every address:\n%s", c)
	}
	if _, err := os.Stat(a.Cfg.sys("/etc/xl2tpd/vaslid-1.conf")); err == nil {
		t.Fatal("instance config left behind")
	}
	if got := admit("u7", "vaslid-l2tp-1"); got != "deny" {
		t.Fatalf("stopped slot still admits: %s", got)
	}
}

func TestRollbackGuardState(t *testing.T) {
	s := renderGuardState(NetPlan{MainIface: "ens5", Pools: []string{"10.66.0.0/16", "10.71.0.0/16", "bad", "10.66.0.0/16"}}, "172.31.26.200", []string{"172.31.18.183", "172.31.26.200", "x;rm", "172.31.28.7"})
	want := "iface=ens5\nmain=172.31.26.200\npool=10.66.0.0/16\npool=10.71.0.0/16\ndedicated=172.31.18.183\ndedicated=172.31.28.7\n"
	if !strings.HasSuffix(s, want) {
		t.Fatalf("state:\n%s", s)
	}
	if s := renderGuardState(NetPlan{MainIface: "eth0;reboot"}, "", nil); strings.Contains(s, "iface=") {
		t.Fatalf("invalid interface recorded: %s", s)
	}
	if !strings.Contains(strings.Join(Features(), " "), FeatureAgentGuard) || !strings.Contains(guardScript, "grep -qx '"+FeatureAgentGuard+"'") {
		t.Fatal("the guard must recognise this agent")
	}
}

func TestApplyInstallsRollbackGuard(t *testing.T) {
	a, _ := testAgent(t)
	st := sampleState()
	st.IPPool = &contract.IPPoolSpec{IPs: []contract.PoolIP{{ID: 1, LocalIP: "10.0.0.20", Owner: 7, Active: true}}}
	if err := a.Apply(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(a.Cfg.sys(guardDropInPath)); err != nil || !strings.Contains(string(b), "ExecStartPre=/bin/sh /usr/local/lib/vaslid/agent-guard.sh") {
		t.Fatalf("drop-in: %v %s", err, b)
	}
	if fi, err := os.Stat(a.Cfg.sys(guardScriptPath)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("script: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(a.Cfg.DataDir, guardStateFile))
	if err != nil || !strings.Contains(string(b), "dedicated=10.0.0.20\n") || !strings.Contains(string(b), "main=10.0.0.5\n") || !strings.Contains(string(b), "pool=10.71.0.0/16\n") {
		t.Fatalf("state: %v\n%s", err, b)
	}
}

func TestPanelInstanceFencing(t *testing.T) {
	a, _ := testAgent(t)
	os.MkdirAll(a.Cfg.DataDir, 0o700)
	check := func(v string, want bool) {
		t.Helper()
		if ok, why := a.fenceCheck(v); ok != want {
			t.Fatalf("%q: got %v (%s)", v, ok, why)
		}
	}
	check("", true)                        // panel older than v1.0.2
	check("1.AAAAAAAAAAAAAAAAAAAA", true)  // first panel seen
	check("1.AAAAAAAAAAAAAAAAAAAA", true)  // same panel
	check("1.BBBBBBBBBBBBBBBBBBBB", false) // a copy restored from the same backup
	check("2.CCCCCCCCCCCCCCCCCCCC", true)  // restored panel (newer generation) takes over
	check("1.AAAAAAAAAAAAAAAAAAAA", false) // the old panel is locked out
	check("2.CCCCCCCCCCCCCCCCCCCC", true)
	check("3;rm -rf /", false)               // malformed
	check("99999999999.CCCCCCCCCCCC", false) // generation out of range
	// persisted across agent restarts
	b, _ := testAgentAt(t, a.Cfg)
	if ok, _ := b.fenceCheck("1.AAAAAAAAAAAAAAAAAAAA"); ok {
		t.Fatal("fence not persisted")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Header.Set(PanelInstanceHeader, "1.AAAAAAAAAAAAAAAAAAAA")
	a.fenceHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "panel_superseded") {
		t.Fatalf("handler: %d %s", rec.Code, rec.Body.String())
	}
}

func testAgentAt(t *testing.T, cfg Config) (*Agent, *FakeRunner) {
	r := &FakeRunner{Outputs: map[string][]byte{}}
	a, err := New(cfg, r, slogDiscard())
	if err != nil {
		t.Fatal(err)
	}
	return a, r
}

func slogDiscard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// hookReq is a request of the PPP hooks (with their secret header).
func hookReq(a *Agent, target string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, nil)
	a.mu.Lock()
	r.Header.Set(HookHeader, a.hookToken)
	a.mu.Unlock()
	return r
}

// Security review (v1.0.2): the hook endpoint needs the hooks' secret, the
// tunnel address must come from the daemon's own range, L2TP clients can no
// longer propose addresses, and an address claimed twice is dropped.
func TestPPPHookHardening(t *testing.T) {
	a, _ := testAgent(t)
	if err := a.Apply(context.Background(), sampleState()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(a.Cfg.sys(HookHeaderFile))
	if err != nil || !strings.HasPrefix(string(b), HookHeader+": ") {
		t.Fatalf("hook header file: %v %q", err, b)
	}
	if fi, _ := os.Stat(a.Cfg.sys(HookHeaderFile)); fi.Mode().Perm() != 0o600 {
		t.Fatal("hook header file must be root-only")
	}
	for _, h := range []string{pppIPUp, pppIPPreUp} {
		if !strings.Contains(h, "-H @/etc/vaslid-agent/hook-header") {
			t.Fatal("hook does not send the secret from the file")
		}
	}
	if !strings.Contains(pppIPPreUp, "rp_filter") {
		t.Fatal("PPP interfaces need a strict reverse-path filter")
	}
	_, opts := RenderXL2TPD(sampleState().StrongSwan.L2TP, "")
	if strings.Contains(opts, "ipcp-accept") {
		t.Fatalf("L2TP clients must not choose addresses:\n%s", opts)
	}
	ask := func(r *http.Request) string {
		rec := httptest.NewRecorder()
		a.hyAuthHandler().ServeHTTP(rec, r)
		return rec.Body.String()
	}
	noSecret := httptest.NewRequest(http.MethodPost, "/ppp/up?iface=ppp3&proto=vaslid-l2tp&ip=10.71.0.10&user=u7", nil)
	if got := ask(noSecret); got != "deny" {
		t.Fatalf("request without the hook secret: %s", got)
	}
	if got := ask(hookReq(a, "/ppp/up?iface=ppp3&proto=vaslid-l2tp&ip=10.71.0.10&user=u7")); got != "ok" {
		t.Fatalf("valid session: %s", got)
	}
	for _, ip := range []string{"10.66.0.8", "10.74.0.20", "8.8.8.8", ""} {
		if got := ask(hookReq(a, "/ppp/up?iface=ppp3&proto=vaslid-l2tp&ip="+ip+"&user=u7")); got != "deny" {
			t.Fatalf("L2TP address %q outside the range: %s", ip, got)
		}
	}
	if got := ask(hookReq(a, "/ppp/up?iface=ppp5&proto=vaslid-pptp&ip=10.74.0.20&user=u7")); got != "deny" {
		t.Fatalf("PPTP (removed in v1.2.0) admitted: %s", got)
	}
	// one address, two users: dropped, never the last writer's egress
	a.mu.Lock()
	a.pool = poolInfo{active: true, ownerLocal: map[int64]string{7: "10.0.0.20"}, blocked: map[int64]bool{}, ownerOf: map[string]int64{"10.0.0.20": 7}}
	a.pppPending = map[string]pppPendingEntry{"10.71.0.10": {uid: 8, at: time.Now()}}
	a.mu.Unlock()
	live := a.ppp.LiveDir
	os.MkdirAll(live, 0o755)
	os.MkdirAll(filepath.Join(a.ppp.SysNet, "ppp3"), 0o755)
	os.WriteFile(filepath.Join(live, "ppp3.json"), []byte(`{"iface":"ppp3","user":"u7","remote":"10.71.0.10","param":"vaslid-l2tp","start":1}`), 0o644)
	plan := NetPlan{}
	a.poolDynamic(context.Background(), nil, &plan)
	if plan.Egress["10.71.0.10"] != EgressDrop {
		t.Fatalf("conflicting address: %v", plan.Egress)
	}
}

func TestJournalRestoreGap(t *testing.T) {
	j, err := OpenJournal(filepath.Join(t.TempDir(), "j.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		j.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Up: 10, Down: 90}}, nil, time.Now())
	}
	ep, b, acked, gap, _, _ := j.PendingGap(0, "")
	if len(b) != 5 || acked != 0 || gap != nil {
		t.Fatalf("first: %d %d %v", len(b), acked, gap)
	}
	if _, b, acked, gap, _, _ = j.PendingGap(4, ep); len(b) != 1 || acked != 4 || gap != nil {
		t.Fatalf("ack 4: %d %d %v", len(b), acked, gap)
	}
	// a panel restored from a backup taken at seq 2
	_, b, acked, gap, bc, _ := j.PendingGap(2, ep)
	if bc[7] != 500 {
		t.Fatalf("batch cum: %v", bc)
	}
	if len(b) != 1 || acked != 4 || gap[7] != 500 {
		t.Fatalf("restored panel: %d %d %v", len(b), acked, gap)
	}
}

// Dedicated IPs on a second interface (AWS: second ENI) get policy routing:
// a table per interface, "from" rules for the node's own traffic, a mark for
// tunnelled owners, and their SNAT leaves through that interface.
func TestMultiNICRouting(t *testing.T) {
	addrs := parseIPAddr("2: ens5    inet 172.31.26.200/20 brd 172.31.31.255 scope global dynamic ens5\n2: ens5    inet 172.31.18.183/20 brd 172.31.31.255 scope global secondary ens5\n3: ens6    inet 172.31.20.10/20 brd 172.31.31.255 scope global ens6\n3: ens6    inet 172.31.20.11/20 brd 172.31.31.255 scope global secondary ens6\n")
	idx := map[string]int{"ens5": 2, "ens6": 3}
	routes := nicRoutes(addrs, "ens5", []string{"172.31.18.183", "172.31.20.10", "172.31.20.11", "172.31.99.9"}, func(i string) int { return idx[i] }, subnetGateway)
	if len(routes) != 1 || routes[0].Iface != "ens6" || routes[0].Gateway != "172.31.16.1" || strings.Join(routes[0].Locals, ",") != "172.31.20.10,172.31.20.11" || routes[0].Table() != 2003 || routes[0].Mark() != 0x30000003 {
		t.Fatalf("routes: %+v", routes)
	}
	p := NetPlan{MainIface: "ens5", Pools: []string{"10.66.0.0/16"}, SharedSrc: "172.31.26.200", NICs: routes,
		EgressIface: map[string]string{"172.31.20.10": "ens6", "172.31.20.11": "ens6"},
		Egress:      map[string]string{"10.66.0.8": "172.31.20.10", "10.66.0.9": "172.31.18.183"}}
	r := RenderIPTables(p)
	for _, want := range []string{
		"-A VASLID-EGRESS -s 10.66.0.8/32 -o ens6 -j SNAT --to-source 172.31.20.10",
		"-A VASLID-EGRESS -s 10.66.0.9/32 -o ens5 -j SNAT --to-source 172.31.18.183",
		"-A VASLID-ROUTE -s 10.66.0.8/32 -j MARK --set-mark 0x30000003",
	} {
		if !strings.Contains(r, want+"\n") {
			t.Fatalf("missing %q:\n%s", want, r)
		}
	}
	if strings.Contains(r, "-A VASLID-ROUTE -s 10.66.0.9/32") {
		t.Fatal("an address on the main interface needs no routing mark")
	}
	// v1.5.0: packets the node's IPsec decrypted from a tunnel device lose
	// the mark inherited from the tunnel flow (shaper ingress connmark)
	// before the egress marks are set (real: IKEv2 through a WireGuard
	// relay carried no data)
	clr := "-A VASLID-ROUTE -i vt+ -m policy --dir in --pol ipsec -j MARK --set-mark 0x0\n"
	if i, j := strings.Index(r, clr), strings.Index(r, "-A VASLID-ROUTE -s "); i < 0 || j < i {
		t.Fatalf("decrypted tunnel packets must be unmarked first:\n%s", r)
	}
	// kernel state: our rules reconciled, others untouched
	fr := &FakeRunner{Outputs: map[string][]byte{"ip -4 rule show": []byte("0:\tfrom all lookup local\n1400:\tfrom all fwmark 0x30000009 lookup 2009\n1500:\tfrom 172.31.20.99 lookup 2003\n32766:\tfrom all lookup main\n")}}
	n := &Netfilter{Runner: fr}
	n.applyNICRoutes(context.Background(), routes)
	calls := strings.Join(fr.Calls, "\n")
	for _, want := range []string{
		"ip -4 route replace default via 172.31.16.1 dev ens6 onlink table 2003",
		"ip -4 rule add pref 1400 fwmark 0x30000003 lookup 2003",
		"ip -4 rule add pref 1500 from 172.31.20.10 lookup 2003",
		"ip -4 rule add pref 1500 from 172.31.20.11 lookup 2003",
		"ip -4 rule del pref 1400 fwmark 0x30000009 lookup 2009",
		"ip -4 rule del pref 1500 from 172.31.20.99 lookup 2003",
	} {
		if !strings.Contains(calls, want) {
			t.Fatalf("missing %q:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "lookup main") || strings.Contains(calls, "lookup local") {
		t.Fatal("touched a rule the agent does not own")
	}
	// the interface leaves the pool: its table is flushed
	fr.Calls = nil
	n.applyNICRoutes(context.Background(), nil)
	if !strings.Contains(strings.Join(fr.Calls, "\n"), "ip -4 route flush table 2003") {
		t.Fatalf("stale table: %v", fr.Calls)
	}
}

func TestSharedListenerMovesToMainAddress(t *testing.T) {
	ibs := []contract.XrayInbound{{Tag: "shared443", Port: 443}, {Tag: "bound443", Port: 443, Listen: "167.233.177.86"}, {Tag: "shared8443", Port: 8443}}
	out := sharedOnMain(ibs, "91.107.244.174")
	if out[0].Listen != "91.107.244.174" || out[1].Listen != "167.233.177.86" || out[2].Listen != "" {
		t.Fatalf("%+v", out)
	}
	if ibs[0].Listen != "" {
		t.Fatal("the state's inbounds must not be modified")
	}
	if got := sharedOnMain(ibs, ""); got[0].Listen != "" {
		t.Fatal("without a main address nothing moves")
	}
	if !strings.Contains(strings.Join(Features(), " "), FeatureSharedMainListen) {
		t.Fatal("feature not announced")
	}
}

// v1.4.0 (Xray 26.11 on nodes): no freedom outbound uses the deprecated
// freedom.domainStrategy; every one carries its strategy in sockopt
// (IPv4 only when bound to an address, else IPv4 and IPv6) next to its mark.
func TestRenderXrayFreedomStrategyInSockopt(t *testing.T) {
	spec := &contract.XraySpec{
		Inbounds: []contract.XrayInbound{{Tag: "s", Protocol: "vless", Port: 8443, Transport: "tcp", Security: "none",
			Users: []contract.XrayUser{{UserID: 7, UUID: "11111111-1111-1111-1111-111111111111"}, {UserID: 8, UUID: "22222222-2222-2222-2222-222222222222"}}}},
		Egress: map[int64]string{7: "172.31.0.10"},
	}
	b, err := RenderXray(spec, map[int64]int{7: 10, 8: 5}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, o := range cfg.Outbounds {
		if o["protocol"] != "freedom" {
			continue
		}
		n++
		if st, _ := o["settings"].(map[string]any); st != nil && st["domainStrategy"] != nil {
			t.Fatalf("%v: deprecated freedom.domainStrategy", o["tag"])
		}
		so := o["streamSettings"].(map[string]any)["sockopt"].(map[string]any)
		want := "UseIPv4v6"
		if o["sendThrough"] != nil {
			want = "UseIPv4"
		}
		if so["domainStrategy"] != want || so["mark"] == nil {
			t.Fatalf("%v: sockopt %v, want strategy %s and a mark", o["tag"], so, want)
		}
	}
	if n < 3 { // direct, two shaped users, the egress outbound
		t.Fatalf("only %d freedom outbounds", n)
	}
}

// F-140-03 (real exit, v1.4.0 session): a device-limit kick of a user on a
// core bound to a pool address came after that address's egress rule, so
// the kicked device's new connections were still routed. Kicks precede
// every route; an admin's rules keep their place.
func TestXrayKickBeforePoolEgress(t *testing.T) {
	spec := &contract.XraySpec{
		Inbounds: []contract.XrayInbound{
			{Tag: "ip1", Protocol: "vless", Port: 443, Transport: "tcp", Security: "none", Listen: "172.31.0.11", Users: []contract.XrayUser{{UserID: 4, UUID: "u4"}}},
		},
		InboundEgress: map[string]string{"ip1": "172.31.0.11"},
		Outbounds:     []json.RawMessage{json.RawMessage(`{"tag":"direct","protocol":"freedom"}`), json.RawMessage(`{"tag":"block","protocol":"blackhole"}`)},
	}
	kick, _ := json.Marshal(map[string]any{"type": "field", "ruleTag": XrayKickTag(4, "167.233.177.86"), "user": []string{"u4.vless"}, "source": []string{"167.233.177.86"}, "outboundTag": "block"})
	admin, _ := json.Marshal(map[string]any{"type": "field", "ruleTag": "admin-ads", "domain": []string{"geosite:category-ads"}, "outboundTag": "block"})
	spec.Rules = []json.RawMessage{admin, kick}
	b, err := RenderXray(spec, nil, func(contract.XrayInbound) (string, string) { return "", "" })
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	json.Unmarshal(b, &cfg)
	at := map[string]int{}
	for i, r := range cfg.Routing.Rules {
		if tag, _ := r["ruleTag"].(string); tag != "" {
			at[tag] = i
		} else if o, _ := r["outboundTag"].(string); o == XrayIPOutTag("172.31.0.11") {
			at["ipout"] = i
		}
	}
	k, ok1 := at[XrayKickTag(4, "167.233.177.86")]
	e, ok2 := at["ipout"]
	if !ok1 || !ok2 || k > e {
		t.Fatalf("kick %d must precede the pool egress rule %d: %v", k, e, cfg.Routing.Rules)
	}
	// an admin rule keeps its place after the pool routes (unchanged)
	if a := at["admin-ads"]; a < e {
		t.Fatalf("admin rule moved before the pool egress: %d < %d", a, e)
	}
}

// V-29: disabling and enabling a pool IP changes only users, the address
// outbound and routing rules: all applied live, so the skeleton is equal and
// xray is not restarted (a restart held REALITY clients of the whole node
// for 5-10 s while xray probed the REALITY target again).
func TestXraySkeletonIPDisableEnable(t *testing.T) {
	on := &contract.XraySpec{
		Inbounds: []contract.XrayInbound{
			{Tag: "ded", Protocol: "vless", Port: 443, Transport: "tcp", Security: "none", Listen: "172.31.0.11", Users: []contract.XrayUser{{UserID: 20, UUID: "u20"}}},
			{Tag: "main", Protocol: "vless", Port: 445, Transport: "tcp", Security: "none", Users: []contract.XrayUser{{UserID: 20, UUID: "u20"}}},
		},
		InboundEgress: map[string]string{"ded": "172.31.0.11"},
	}
	off := *on
	off.Inbounds = []contract.XrayInbound{on.Inbounds[0], on.Inbounds[1]}
	off.Inbounds[0].Users = []contract.XrayUser{}
	off.InboundEgress = map[string]string{"ded": EgressDrop}
	cert := func(contract.XrayInbound) (string, string) { return "", "" }
	s1, err1 := XraySkeleton(on, nil, cert)
	s2, err2 := XraySkeleton(&off, nil, cert)
	if err1 != nil || err2 != nil || s1 != s2 {
		t.Fatalf("disable/enable of a pool IP changes the skeleton (restart): %v %v", err1, err2)
	}
	b1, _ := RenderXray(on, map[int64]int{20: 5}, cert)
	b2, _ := RenderXray(&off, nil, cert)
	l1, l2 := XrayLiveOutbounds(b1), XrayLiveOutbounds(b2)
	if !slices.Contains(l1, "ipout-172_31_0_11") || slices.Contains(l2, "ipout-172_31_0_11") {
		t.Fatalf("live outbounds: on %v off %v", l1, l2)
	}
	if xrayRules(b1) == xrayRules(b2) || xrayRules(b1) == "" {
		t.Fatal("the routing rules must differ (swapped live)")
	}
	// a real skeleton change still restarts: another port
	p := *on
	p.Inbounds = []contract.XrayInbound{on.Inbounds[0], on.Inbounds[1]}
	p.Inbounds[1].Port = 446
	if s3, _ := XraySkeleton(&p, nil, cert); s3 == s1 {
		t.Fatal("a port change must change the skeleton")
	}
}
