package agent

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NetPlan is what the firewall/shaper must enforce on the node.
type NetPlan struct {
	MainIface string
	// IFB: when set, xray users' download (ingress on MainIface) is redirected
	// to this IFB device and shaped there (HTB + fq_codel: queued, not
	// dropped). Empty: policed on ingress (fallback without the ifb module).
	IFB       string
	Pools     []string                  // client address pools to NAT and forward
	Ports     []string                  // "443/tcp" service ports to open when ufw is active
	XrayShape map[int64]int             // uid -> Mbps for xray users (fwmark based)
	VIPShape  map[string]int            // client virtual IP -> Mbps (IKEv2/XAuth)
	WGShape   map[string]map[string]int // iface -> client IP -> Mbps
	PPPShape  map[string]int            // ppp iface -> Mbps
	HyShape   map[int64]HyShaped        // uid -> hysteria client addresses
	// Owners of shaped tunnel traffic (client virtual IP / WireGuard client
	// IP / ppp interface -> user). With them one user's download on the
	// node — every protocol, device and interface — shares one class on the
	// IFB device, and the user's tunnel uploads share one bucket (Z-06).
	// Found on a real node: REALITY + Hysteria2 of one user ran at 27 + 27
	// Mbit/s with a 40 Mbit/s limit (one class per protocol).
	VIPUser map[string]int64
	WGUser  map[string]int64
	PPPUser map[string]int64
	L2TP    bool
	// AgentPort is the agent API port; when AgentAllow lists the panel's
	// addresses, every other source is dropped (IPv4 and IPv6). Empty
	// AgentAllow leaves the port open (mTLS still protects it): a guess that
	// locked the panel out would orphan the node.
	AgentPort  int
	AgentAllow []string

	// IP pool (dedicated user IPs; empty on nodes without a pool).
	// Egress: tunnel source address (WireGuard peer, IKEv2/XAuth virtual IP,
	// PPP address) -> local address its traffic must leave from. EgressShared
	// marks a shared user's address (normal masquerade), EgressDrop an
	// address whose traffic must not leave at all (owner of an inactive IP).
	Egress map[string]string
	// StrictPools: client pools whose unknown addresses are dropped (while a
	// pool is active a new IPsec/PPP session carries no traffic until the
	// agent has mapped its address: never out of the shared address by
	// accident).
	StrictPools []string
	// PoolIngress: per dedicated local address, what may be received on it.
	PoolIngress []PoolIngress
	// WGBind: WireGuard ports accepted only on one address (bound cores).
	WGBind []WGBind
	// SharedSrc: on a node with an IP pool, shared users' NAT uses this
	// address (the node's main source) instead of MASQUERADE. MASQUERADE
	// takes the interface's primary address, not the route's preferred
	// source: found on a real EC2 node, where cloud-init listed a dedicated
	// secondary IP first and every shared WireGuard user left from it.
	SharedSrc string
	// NICs: dedicated addresses on interfaces other than MainIface (their
	// policy routing, multinic.go); EgressIface: local address -> interface
	// it leaves from (default MainIface).
	NICs        []NICRoute
	EgressIface map[string]string
	// TunIfaces: exit sides of relay tunnels (v1.4.0). Their traffic to
	// clients leaves through these interfaces, so they are shaped like the
	// main one (a user's download through a relay keeps its speed limit).
	TunIfaces []string
}

// egressIface is the interface traffic from local leaves through.
func (p NetPlan) egressIface(local string) string {
	if i := p.EgressIface[local]; i != "" {
		return i
	}
	return p.MainIface
}

// egressIfaces: the main interface and every other NIC's, sorted, once.
func (p NetPlan) egressIfaces() []string {
	seen := map[string]bool{p.MainIface: true}
	out := []string{p.MainIface}
	var more []string
	for _, r := range p.NICs {
		if validIface(r.Iface) && !seen[r.Iface] {
			seen[r.Iface] = true
			more = append(more, r.Iface)
		}
	}
	for _, i := range p.EgressIface {
		if validIface(i) && !seen[i] {
			seen[i] = true
			more = append(more, i)
		}
	}
	sort.Strings(more)
	return append(out, more...)
}

// Egress values besides a local address.
const (
	EgressShared = "*"
	EgressDrop   = "-"
)

// PoolIngress restricts what a dedicated address accepts: established
// traffic, ICMP, the listed "port/proto" (and "gre"), ESP when IPsec.
type PoolIngress struct {
	LocalIP string
	Ports   []string
	IPsec   bool
}

// WGBind: a WireGuard core bound to one dedicated address.
type WGBind struct {
	Port   int
	BindIP string
}

func (p NetPlan) clone() *NetPlan {
	c := p
	c.StrictPools = append([]string(nil), p.StrictPools...)
	c.PoolIngress = append([]PoolIngress(nil), p.PoolIngress...)
	c.WGBind = append([]WGBind(nil), p.WGBind...)
	c.Egress = map[string]string{}
	for k, v := range p.Egress {
		c.Egress[k] = v
	}
	c.Pools = append([]string(nil), p.Pools...)
	c.NICs = append([]NICRoute(nil), p.NICs...)
	c.TunIfaces = append([]string(nil), p.TunIfaces...)
	c.EgressIface = map[string]string{}
	for k, v := range p.EgressIface {
		c.EgressIface[k] = v
	}
	c.Ports = append([]string(nil), p.Ports...)
	c.AgentAllow = append([]string(nil), p.AgentAllow...)
	c.XrayShape = map[int64]int{}
	for k, v := range p.XrayShape {
		c.XrayShape[k] = v
	}
	c.VIPShape = map[string]int{}
	for k, v := range p.VIPShape {
		c.VIPShape[k] = v
	}
	c.WGShape = map[string]map[string]int{}
	for k, v := range p.WGShape {
		m := map[string]int{}
		for k2, v2 := range v {
			m[k2] = v2
		}
		c.WGShape[k] = m
	}
	c.PPPShape = map[string]int{}
	for k, v := range p.PPPShape {
		c.PPPShape[k] = v
	}
	c.HyShape = map[int64]HyShaped{}
	for k, v := range p.HyShape {
		c.HyShape[k] = HyShaped{Mbps: v.Mbps, Addrs: append([]string(nil), v.Addrs...)}
	}
	c.VIPUser, c.WGUser, c.PPPUser = copyOwners(p.VIPUser), copyOwners(p.WGUser), copyOwners(p.PPPUser)
	return &c
}

// userUpload: the hashlimit match of one user's tunnel upload. Every rule
// with the same name shares one table, and without a mode the table is a
// single bucket: all of the user's IKEv2/XAuth, WireGuard and PPP sources
// on the node draw from it. The rate is part of the name, because a table
// keeps the parameters it was created with (a new rate needs a new table).
func userUpload(uid int64, mbps int) string {
	return fmt.Sprintf("-m hashlimit --hashlimit-name vu%xr%x --hashlimit-above %dkb/s --hashlimit-burst %dkb", uid, mbps, mbps*125, mbps*125*2)
}

func anyWGShaped(m map[string]map[string]int) bool {
	for _, ips := range m {
		if len(ips) > 0 {
			return true
		}
	}
	return false
}

func copyOwners(m map[string]int64) map[string]int64 {
	c := make(map[string]int64, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// HyShaped is a speed-limited hysteria user and its client addresses.
type HyShaped struct {
	Mbps  int
	Addrs []string // "ip:port" / "[ip6]:port"
}

// DetectMainIface returns the interface of the default route.
func DetectMainIface(ctx context.Context, r Runner) string {
	out, err := r.Run(ctx, "ip", "-o", "route", "get", "1.1.1.1")
	if err != nil {
		return "eth0"
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return "eth0"
}

// Destinations proxied users may not reach: the node itself (loopback: xray's
// API on 127.0.0.1:10085 would let a user reset its own counters or change
// users; the agent's hook endpoint on :10086), link-local (the cloud metadata
// service at 169.254.169.254) and private/CGNAT ranges (the provider's
// internal networks). Xray connections are matched by their mark (also when a
// domain resolves to such an address); VPN clients (FORWARD) cannot route to
// loopback, and the metadata/link-local range is dropped for them.
var proxyBlocked4 = []string{"127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
var proxyBlocked6 = []string{"::1/128", "fe80::/10", "fc00::/7"}

const proxyMarkMatch = "0x10000000/0xf0000000"

// RenderIPTables renders an iptables-restore --noflush document that owns the
// VASLID-* chains only, so admin rules are never touched.
func RenderIPTables(p NetPlan) string {
	var b strings.Builder
	// client pools reach NAT, FORWARD and INPUT rules: IPv4 networks only
	pools := []string{}
	for _, pool := range p.Pools {
		if ip, _, err := net.ParseCIDR(pool); err == nil && ip.To4() != nil {
			pools = append(pools, pool)
		}
	}
	p.Pools = pools
	b.WriteString("*nat\n:VASLID-NAT - [0:0]\n-F VASLID-NAT\n:VASLID-EGRESS - [0:0]\n-F VASLID-EGRESS\n")
	// dedicated egress first (VASLID-EGRESS is inserted at the top of
	// POSTROUTING): SNAT ends nat processing, so a mapped address never
	// reaches the masquerade below (or another POSTROUTING rule)
	for _, src := range sortedKeys(p.Egress) {
		if to := p.Egress[src]; net.ParseIP(to) != nil && net.ParseIP(src) != nil {
			fmt.Fprintf(&b, "-A VASLID-EGRESS -s %s/32 -o %s -j SNAT --to-source %s\n", src, p.egressIface(to), to)
		}
	}
	// a dedicated (or blocked) tunnel address never takes the shared NAT:
	// if its own SNAT in VASLID-EGRESS is missing, it leaves un-NATed with a
	// private source (dropped upstream), never from the shared address
	for _, src := range sortedKeys(p.Egress) {
		if v := p.Egress[src]; v != EgressShared && net.ParseIP(src) != nil {
			fmt.Fprintf(&b, "-A VASLID-NAT -s %s/32 -j RETURN\n", src)
		}
	}
	for _, pool := range p.Pools {
		if net.ParseIP(p.SharedSrc) != nil {
			fmt.Fprintf(&b, "-A VASLID-NAT -s %s -o %s -j SNAT --to-source %s\n", pool, p.MainIface, p.SharedSrc)
		} else {
			fmt.Fprintf(&b, "-A VASLID-NAT -s %s -o %s -j MASQUERADE\n", pool, p.MainIface)
		}
	}
	b.WriteString("COMMIT\n*filter\n:VASLID-FWD - [0:0]\n:VASLID-IN - [0:0]\n:VASLID-OUT - [0:0]\n-F VASLID-FWD\n-F VASLID-IN\n-F VASLID-OUT\n")
	b.WriteString(":VASLID-POOL - [0:0]\n-F VASLID-POOL\n:VASLID-IPIN - [0:0]\n-F VASLID-IPIN\n")
	// VASLID-POOL (top of FORWARD, before any ESTABLISHED accept): blocked
	// addresses first, then mapped/shared addresses, then the strict pools'
	// unknown addresses
	for _, src := range sortedKeys(p.Egress) {
		if p.Egress[src] == EgressDrop && net.ParseIP(src) != nil {
			fmt.Fprintf(&b, "-A VASLID-POOL -s %s/32 -j DROP\n-A VASLID-POOL -d %s/32 -j DROP\n", src, src)
		}
	}
	if len(p.StrictPools) > 0 {
		// v1.8.0: a mapped address passes only towards the interface of its
		// egress. iptables-restore commits nat, filter and mangle one after
		// the other: between this RETURN and the session's routing mark
		// (mangle, last) a new session's first packet left by the main
		// interface, matched neither its SNAT (-o its own NIC) nor the
		// shared NAT, and went out with its private source; its conntrack
		// entry then kept every retry un-NATed (AWS simulation, two ENIs:
		// the first DNS lookup after an IKEv2/XAuth connect timed out, 5 of
		// 30 runs). Now such a packet is dropped (no conntrack entry is
		// confirmed for a dropped packet) and the client's retry passes.
		for _, src := range sortedKeys(p.Egress) {
			if v := p.Egress[src]; v != EgressDrop && net.ParseIP(src) != nil {
				fmt.Fprintf(&b, "-A VASLID-POOL -s %s/32 -o %s -j RETURN\n", src, p.egressIface(v))
			}
		}
		// unknown addresses: dropped towards every interface the node's
		// traffic leaves by (the main one and other NICs' addresses)
		for _, iface := range p.egressIfaces() {
			for _, pool := range p.StrictPools {
				fmt.Fprintf(&b, "-A VASLID-POOL -s %s -o %s -j DROP\n", pool, iface)
			}
		}
	}
	// VASLID-IPIN (top of INPUT): a dedicated address accepts only what its
	// owner's cores need; others cannot dial in on it
	for _, in := range p.PoolIngress {
		if net.ParseIP(in.LocalIP) == nil {
			continue
		}
		fmt.Fprintf(&b, "-A VASLID-IPIN -d %s/32 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A VASLID-IPIN -d %s/32 -p icmp -j RETURN\n", in.LocalIP, in.LocalIP)
		for _, port := range in.Ports {
			if port == "gre" {
				fmt.Fprintf(&b, "-A VASLID-IPIN -d %s/32 -p gre -j RETURN\n", in.LocalIP)
				continue
			}
			num, proto, ok := strings.Cut(port, "/")
			if !ok || (proto != "tcp" && proto != "udp") || !validPort(num) {
				continue
			}
			fmt.Fprintf(&b, "-A VASLID-IPIN -d %s/32 -p %s --dport %s -j RETURN\n", in.LocalIP, proto, num)
		}
		if in.IPsec {
			fmt.Fprintf(&b, "-A VASLID-IPIN -d %s/32 -p esp -j RETURN\n", in.LocalIP)
		}
		fmt.Fprintf(&b, "-A VASLID-IPIN -d %s/32 -j DROP\n", in.LocalIP)
	}
	for _, w := range p.WGBind {
		if net.ParseIP(w.BindIP) != nil && w.Port > 0 && w.Port < 65536 {
			fmt.Fprintf(&b, "-A VASLID-IPIN -p udp --dport %d ! -d %s/32 -j DROP\n", w.Port, w.BindIP)
		}
	}
	for _, n := range proxyBlocked4 {
		fmt.Fprintf(&b, "-A VASLID-OUT -m mark --mark %s -d %s -j REJECT\n", proxyMarkMatch, n)
	}
	// v1.3.0: and the node's own addresses (any address configured on it,
	// floating IPs included): a service listening there (sshd, an operator's
	// service) would otherwise be reachable through the proxy from inside the
	// host, past a cloud firewall that limits it by source address
	fmt.Fprintf(&b, "-A VASLID-OUT -m mark --mark %s -m addrtype --dst-type LOCAL -j REJECT\n", proxyMarkMatch)
	b.WriteString("-A VASLID-FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
	b.WriteString("-A VASLID-FWD -d 169.254.0.0/16 -j DROP\n")
	// tunnel clients reach the internet only: not the provider's private
	// networks, CGNAT ranges or each other (security review: the pool
	// accepts below let WireGuard/IPsec/PPP users into 10/8, 172.16/12,
	// 192.168/16 and other clients' devices)
	for _, pool := range p.Pools {
		for _, n := range proxyBlocked4 {
			fmt.Fprintf(&b, "-A VASLID-FWD -s %s -d %s -j DROP\n", pool, n)
		}
	}
	for _, pool := range p.Pools {
		fmt.Fprintf(&b, "-A VASLID-FWD -s %s -j ACCEPT\n-A VASLID-FWD -d %s -j ACCEPT\n", pool, pool)
	}
	// v1.3.0 (security review finding 106): tunnel clients (WireGuard,
	// IKEv2, XAuth, L2TP/PPP) reach the node itself through INPUT, not
	// through the proxy mark of finding 103: sshd and any other service on
	// the node's addresses was reachable from inside, past a cloud firewall
	// that limits it by source. They keep ICMP (gateway ping, path MTU) and
	// DNS (a resolver the operator may run for them); everything else to the
	// node is refused. Forwarded traffic (VASLID-FWD) is not affected.
	for _, pool := range p.Pools {
		fmt.Fprintf(&b, "-A VASLID-IN -s %s -p icmp -j ACCEPT\n", pool)
		fmt.Fprintf(&b, "-A VASLID-IN -s %s -p udp --dport 53 -j ACCEPT\n-A VASLID-IN -s %s -p tcp --dport 53 -j ACCEPT\n", pool, pool)
		fmt.Fprintf(&b, "-A VASLID-IN -s %s -j REJECT\n", pool)
	}
	if p.AgentPort > 0 && len(p.AgentAllow) > 0 {
		port := strconv.Itoa(p.AgentPort)
		fmt.Fprintf(&b, "-A VASLID-IN -p tcp --dport %s -s 127.0.0.0/8 -j ACCEPT\n", port)
		for _, ip := range p.AgentAllow {
			if a := net.ParseIP(ip); a != nil && a.To4() != nil {
				fmt.Fprintf(&b, "-A VASLID-IN -p tcp --dport %s -s %s/32 -j ACCEPT\n", port, a.String())
			}
		}
		fmt.Fprintf(&b, "-A VASLID-IN -p tcp --dport %s -j DROP\n", port)
	}
	if p.L2TP {
		// L2TP must only be reachable through IPsec, never in clear text.
		b.WriteString("-A VASLID-IN -p udp --dport 1701 -m policy --dir in --pol none -j DROP\n")
	}
	vips := sortedKeys(p.VIPShape)
	for _, ip := range vips {
		mbps := p.VIPShape[ip]
		if a := net.ParseIP(ip); a == nil || a.To4() == nil {
			continue
		}
		// upload (client -> internet) rate limit by token bucket, in kB/s.
		// With a byte rate the burst is in bytes too and must cover at least
		// one second of the rate (nft backend on Ubuntu 24.04 rejected the
		// old value: "burst cannot be smaller than 640000b"); use two seconds.
		if uid, ok := p.VIPUser[ip]; ok {
			fmt.Fprintf(&b, "-A VASLID-FWD -s %s/32 %s -j DROP\n", ip, userUpload(uid, mbps))
			continue
		}
		fmt.Fprintf(&b, "-A VASLID-FWD -s %s/32 -m hashlimit --hashlimit-name vsl%s --hashlimit-above %dkb/s --hashlimit-burst %dkb --hashlimit-mode srcip -j DROP\n",
			ip, strings.ReplaceAll(ip, ".", ""), mbps*125, mbps*125*2)
	}
	// WireGuard and PPP uploads of known users join the same per-user
	// bucket (tc policed them per address / interface before)
	for _, iface := range sortedKeys(p.WGShape) {
		for _, ip := range sortedKeys(p.WGShape[iface]) {
			if uid, ok := p.WGUser[ip]; ok {
				if a := net.ParseIP(ip); a != nil && a.To4() != nil {
					fmt.Fprintf(&b, "-A VASLID-FWD -s %s/32 %s -j DROP\n", ip, userUpload(uid, p.WGShape[iface][ip]))
				}
			}
		}
	}
	for _, iface := range sortedKeys(p.PPPShape) {
		if uid, ok := p.PPPUser[iface]; ok && validIface(iface) {
			fmt.Fprintf(&b, "-A VASLID-FWD -i %s %s -j DROP\n", iface, userUpload(uid, p.PPPShape[iface]))
		}
	}
	b.WriteString("COMMIT\n*mangle\n:VASLID-MARK - [0:0]\n-F VASLID-MARK\n:VASLID-MSS - [0:0]\n-F VASLID-MSS\n:VASLID-ROUTE - [0:0]\n-F VASLID-ROUTE\n")
	// tunnelled owners of an address on another interface are routed
	// through it (policy routing by mark, multinic.go)
	marks := map[string]uint32{}
	for _, r := range p.NICs {
		for _, l := range r.Locals {
			marks[l] = r.Mark()
		}
	}
	// v1.5.0 (IPsec clients through a WireGuard relay tunnel carried no
	// data): the shaper's ingress hook copies the conntrack mark into
	// skb->mark on every shaped device, tunnel devices included, and the
	// kernel keeps skb->mark when it decrypts ESP. A client's decrypted
	// packets therefore inherited the tunnel mark of the ESP-in-UDP flow
	// and policy routing sent them back into the tunnel (or out without
	// SNAT). What the node's IPsec decrypted from a tunnel device starts
	// unmarked, like any new packet; the egress marks below still apply.
	b.WriteString("-A VASLID-ROUTE -i " + tunIfacePrefix + "+ -m policy --dir in --pol ipsec -j MARK --set-mark 0x0\n")
	for _, src := range sortedKeys(p.Egress) {
		if m, ok := marks[p.Egress[src]]; ok && net.ParseIP(src) != nil {
			fmt.Fprintf(&b, "-A VASLID-ROUTE -s %s/32 -j MARK --set-mark 0x%x\n", src, m)
		}
	}
	// TCP MSS clamping for tunnelled clients. Without it, full-size segments
	// inside ESP-in-UDP are fragmented and IPsec throughput collapsed from
	// ~250 to ~18 Mbit/s on a real node. PPP and WireGuard interfaces have a
	// reduced MTU, so clamping to the path MTU is enough there.
	// v1.5.0: 1320, not 1360 — a 1360 MSS gives 1464-byte ESP-in-UDP
	// packets, lost without a trace on a path below that when ICMP is
	// filtered (real: test path MTU 1436, helper downloads stalled after
	// the first 1300 bytes while UDP and ICMP passed). 1320 = the inner MTU
	// 1360 of Android's own IKEv2 client: ESP-in-UDP ≤ 1424 bytes.
	if len(p.Pools) > 0 {
		b.WriteString("-A VASLID-MSS -p tcp -m policy --pol ipsec --dir in -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1321:1536 -j TCPMSS --set-mss 1320\n")
		b.WriteString("-A VASLID-MSS -p tcp -m policy --pol ipsec --dir out -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1321:1536 -j TCPMSS --set-mss 1320\n")
		for _, ifc := range []string{"ppp+", "vsl+"} {
			fmt.Fprintf(&b, "-A VASLID-MSS -o %s -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n", ifc)
			fmt.Fprintf(&b, "-A VASLID-MSS -i %s -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n", ifc)
		}
	}
	for i, ip := range vips {
		fmt.Fprintf(&b, "-A VASLID-MARK -d %s/32 -j MARK --set-mark 0x%x\n", ip, vipMark(i))
	}
	for _, uid := range sortedUIDs(p.XrayShape) {
		fmt.Fprintf(&b, "-A VASLID-MARK -m mark --mark 0x%x -j CONNMARK --save-mark\n", ShapedMark(uid))
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func vipMark(i int) uint32 { return 0x20000000 | uint32(i+1) }

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && n < 65536 && strconv.Itoa(n) == s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedUIDs[V any](m map[int64]V) []int64 {
	out := make([]int64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sortedHy(m map[int64]HyShaped) []int64 {
	out := make([]int64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func burst(mbps int) string {
	kb := mbps * 16 // ~128 ms worth of traffic, min 32k
	if kb < 32 {
		kb = 32
	}
	return strconv.Itoa(kb) + "k"
}

// RenderTC renders a `tc -force -batch` script implementing per-user limits.
// Download: with an IFB device every user's download on the node (Xray,
// Hysteria2, IKEv2/XAuth, WireGuard, PPP; every interface) is sent to one
// HTB class of that user on the IFB device (queued, one limit per user);
// without it each kind keeps its own class or policer. Upload: Xray on
// egress HTB, Hysteria2 policed per client flow, tunnels in iptables (one
// bucket per user, RenderIPTables).
func RenderTC(p NetPlan) string {
	var b strings.Builder
	ifb := ifbClasses(p)
	for _, dev := range p.shapeIfaces() {
		renderIfaceTC(&b, p, dev, ifb)
	}
	if p.IFB != "" {
		fmt.Fprintf(&b, "qdisc del dev %s root\n", p.IFB)
		if len(ifb) > 0 {
			// handle 2: (not 1:): a packet redirected from an egress device
			// returns there after the IFB with skb->priority 2:x, which
			// must not name a class of that device's 1: qdisc
			fmt.Fprintf(&b, "qdisc add dev %s root handle 2: htb default ffff\nclass add dev %s parent 2: classid 2:ffff htb rate 100gbit\n", p.IFB, p.IFB)
			for _, uid := range sortedUIDs(ifb) {
				c := ifb[uid]
				fmt.Fprintf(&b, "class add dev %s parent 2: classid 2:%x htb rate %dmbit ceil %dmbit\n", p.IFB, c.minor, c.mbps, c.mbps)
				fmt.Fprintf(&b, "qdisc add dev %s parent 2:%x fq_codel\n", p.IFB, c.minor)
				if _, ok := p.XrayShape[uid]; ok {
					// xray download arrives from the ingress hook with the
					// user's connmark; the other kinds carry the class in
					// skb->priority (HTB classifies by it before filters)
					fmt.Fprintf(&b, "filter add dev %s parent 2: prio 2 protocol all handle 0x%x fw flowid 2:%x\n", p.IFB, ShapedMark(uid), c.minor)
				}
			}
		}
	}
	for _, iface := range sortedKeys(p.WGShape) {
		ips := p.WGShape[iface]
		fmt.Fprintf(&b, "qdisc del dev %s root\nqdisc del dev %s ingress\n", iface, iface)
		if len(ips) == 0 {
			continue
		}
		fmt.Fprintf(&b, "qdisc add dev %s root handle 1: htb default ffff\nclass add dev %s parent 1: classid 1:ffff htb rate 100gbit\nqdisc add dev %s handle ffff: ingress\n", iface, iface, iface)
		minor := 0x10
		for _, ip := range sortedKeys(ips) {
			mbps := ips[ip]
			if c, ok := ifbFor(ifb, p.WGUser, ip); ok {
				fmt.Fprintf(&b, "filter add dev %s parent 1: prio 1 protocol ip u32 match ip dst %s/32 %s\n", iface, ip, toIFB(p.IFB, c))
			} else {
				fmt.Fprintf(&b, "class add dev %s parent 1: classid 1:%x htb rate %dmbit ceil %dmbit\n", iface, minor, mbps, mbps)
				fmt.Fprintf(&b, "filter add dev %s parent 1: prio 1 protocol ip u32 match ip dst %s/32 flowid 1:%x\n", iface, ip, minor)
				minor++
			}
			if _, owned := p.WGUser[ip]; !owned {
				fmt.Fprintf(&b, "filter add dev %s parent ffff: prio 1 protocol ip u32 match ip src %s/32 police rate %dmbit burst %s drop flowid :1\n", iface, ip, mbps, burst(mbps))
			}
		}
	}
	for _, iface := range sortedKeys(p.PPPShape) {
		mbps := p.PPPShape[iface]
		fmt.Fprintf(&b, "qdisc del dev %s root\nqdisc del dev %s ingress\n", iface, iface)
		if c, ok := ifbFor(ifb, p.PPPUser, iface); ok {
			fmt.Fprintf(&b, "qdisc add dev %s root handle 1: htb default ffff\nclass add dev %s parent 1: classid 1:ffff htb rate 100gbit\n", iface, iface)
			fmt.Fprintf(&b, "filter add dev %s parent 1: prio 1 protocol all matchall %s\n", iface, toIFB(p.IFB, c))
		} else {
			fmt.Fprintf(&b, "qdisc add dev %s root tbf rate %dmbit burst %s latency 50ms\n", iface, mbps, burst(mbps))
		}
		if _, owned := p.PPPUser[iface]; !owned {
			fmt.Fprintf(&b, "qdisc add dev %s handle ffff: ingress\nfilter add dev %s parent ffff: prio 1 protocol all matchall action police rate %dmbit burst %s drop\n", iface, iface, mbps, burst(mbps))
		}
	}
	return b.String()
}

// ifbClass is one user's download class on the IFB device.
type ifbClass struct{ minor, mbps int }

// ifbClasses: one class per speed-limited user on the node (nil without an
// IFB device). The rate is the user's (every kind carries the same one).
func ifbClasses(p NetPlan) map[int64]ifbClass {
	if p.IFB == "" {
		return nil
	}
	rate := map[int64]int{}
	add := func(uid int64, mbps int) {
		if uid > 0 && mbps > 0 && (rate[uid] == 0 || mbps < rate[uid]) {
			rate[uid] = mbps
		}
	}
	for uid, m := range p.XrayShape {
		add(uid, m)
	}
	for uid, h := range p.HyShape {
		add(uid, h.Mbps)
	}
	for ip, m := range p.VIPShape {
		add(p.VIPUser[ip], m)
	}
	for _, ips := range p.WGShape {
		for ip, m := range ips {
			add(p.WGUser[ip], m)
		}
	}
	for iface, m := range p.PPPShape {
		add(p.PPPUser[iface], m)
	}
	out := make(map[int64]ifbClass, len(rate))
	minor := 0x10
	for _, uid := range sortedUIDs(rate) {
		out[uid] = ifbClass{minor: minor, mbps: rate[uid]}
		minor++
	}
	return out
}

func ifbFor(ifb map[int64]ifbClass, owners map[string]int64, key string) (ifbClass, bool) {
	uid, ok := owners[key]
	if !ok || ifb == nil {
		return ifbClass{}, false
	}
	c, ok := ifb[uid]
	return c, ok
}

// toIFB: the filter action sending a packet to the user's class on the IFB
// device; the class travels in skb->priority (no mark: marks steer routing).
func toIFB(ifb string, c ifbClass) string {
	return fmt.Sprintf("action skbedit priority 2:%x pipe action mirred egress redirect dev %s", c.minor, ifb)
}

// renderIfaceTC shapes one egress interface: HTB classes for marked
// traffic (xray users, IKEv2/XAuth virtual IPs), Hysteria2 client flows,
// and the ingress hook that sends xray users' download to the shared IFB
// (one download limit per user for every interface of the node).
func renderIfaceTC(b *strings.Builder, p NetPlan, dev string, ifb map[int64]ifbClass) {
	fmt.Fprintf(b, "qdisc del dev %s root\nqdisc del dev %s ingress\n", dev, dev)
	if len(p.XrayShape) > 0 || len(p.VIPShape) > 0 || len(p.HyShape) > 0 {
		fmt.Fprintf(b, "qdisc add dev %s root handle 1: htb default ffff\nclass add dev %s parent 1: classid 1:ffff htb rate 100gbit\n", dev, dev)
		fmt.Fprintf(b, "qdisc add dev %s handle ffff: ingress\nfilter add dev %s parent ffff: prio 1 protocol all matchall action connmark continue\n", dev, dev)
		minor := 0x10
		for _, uid := range sortedUIDs(p.XrayShape) {
			mbps := p.XrayShape[uid]
			// egress (client upload leaving to the internet via xray)
			fmt.Fprintf(b, "class add dev %s parent 1: classid 1:%x htb rate %dmbit ceil %dmbit\n", dev, minor, mbps, mbps)
			fmt.Fprintf(b, "filter add dev %s parent 1: prio 2 protocol all handle 0x%x fw flowid 1:%x\n", dev, ShapedMark(uid), minor)
			// ingress (replies from the internet = client download), restored connmark
			if p.IFB != "" {
				// shaped on the IFB device: a policer drops whole bursts and
				// TCP backs off far below the limit on long paths (measured:
				// 13 of 20 Mbit/s through one node); a queue keeps the rate
				fmt.Fprintf(b, "filter add dev %s parent ffff: prio 2 protocol all handle 0x%x fw action mirred egress redirect dev %s\n", dev, ShapedMark(uid), p.IFB)
			} else {
				fmt.Fprintf(b, "filter add dev %s parent ffff: prio 2 protocol all handle 0x%x fw action police rate %dmbit burst %s drop\n", dev, ShapedMark(uid), mbps, burst(mbps))
			}
			minor++
		}
		for i, ip := range sortedKeys(p.VIPShape) {
			mbps := p.VIPShape[ip]
			if c, ok := ifbFor(ifb, p.VIPUser, ip); ok {
				fmt.Fprintf(b, "filter add dev %s parent 1: prio 3 protocol all handle 0x%x fw %s\n", dev, vipMark(i), toIFB(p.IFB, c))
				continue
			}
			fmt.Fprintf(b, "class add dev %s parent 1: classid 1:%x htb rate %dmbit ceil %dmbit\n", dev, minor, mbps, mbps)
			fmt.Fprintf(b, "filter add dev %s parent 1: prio 3 protocol all handle 0x%x fw flowid 1:%x\n", dev, vipMark(i), minor)
			minor++
		}
		// Hysteria2: the QUIC flow to/from each client address of the user.
		// Download (node -> client) shares the user's class (IFB, or one
		// HTB class per user here); upload is policed per client flow.
		for _, uid := range sortedHy(p.HyShape) {
			hs := p.HyShape[uid]
			c, onIFB := ifb[uid]
			if !onIFB {
				fmt.Fprintf(b, "class add dev %s parent 1: classid 1:%x htb rate %dmbit ceil %dmbit\n", dev, minor, hs.Mbps, hs.Mbps)
			}
			for _, addr := range hs.Addrs {
				host, port, err := net.SplitHostPort(addr)
				if err != nil || net.ParseIP(host) == nil {
					continue
				}
				// one tc priority holds one protocol: IPv4 on prio 4, IPv6 on 5
				prio, proto, m, plen := 4, "ip", "ip", "32"
				if strings.Contains(host, ":") {
					prio, proto, m, plen = 5, "ipv6", "ip6", "128"
				}
				target := fmt.Sprintf("flowid 1:%x", minor)
				if onIFB {
					target = toIFB(p.IFB, c)
				}
				fmt.Fprintf(b, "filter add dev %s parent 1: prio %d protocol %s u32 match %s dst %s/%s match %s dport %s 0xffff %s\n", dev, prio, proto, m, host, plen, m, port, target)
				fmt.Fprintf(b, "filter add dev %s parent ffff: prio %d protocol %s u32 match %s src %s/%s match %s sport %s 0xffff police rate %dmbit burst %s drop flowid :1\n", dev, prio, proto, m, host, plen, m, port, hs.Mbps, burst(hs.Mbps))
			}
			if !onIFB {
				minor++
			}
		}
	}
}

// shapeIfaces: the interfaces per-user limits must cover: the main one
// and every other interface a pool address leaves through (a second ENI).
// Found on a real AWS node: an IP on a second ENI carried users unshaped
// (533 Mbit/s with a 40 Mbit/s limit).
// validIface: a kernel interface name (rendered into the tc batch script).
func validIface(s string) bool { return ifaceNameRe.MatchString(s) }

func (p NetPlan) shapeIfaces() []string {
	out := []string{p.MainIface}
	seen := map[string]bool{p.MainIface: true}
	var extra []string
	for _, r := range p.NICs {
		if r.Iface != "" && !seen[r.Iface] && validIface(r.Iface) {
			seen[r.Iface] = true
			extra = append(extra, r.Iface)
		}
	}
	for _, i := range p.TunIfaces {
		if i != "" && !seen[i] && validIface(i) {
			seen[i] = true
			extra = append(extra, i)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

// Netfilter applies NAT, forwarding and shaping.
type Netfilter struct {
	Runner Runner
	TmpDir string
	lastTC string
	lastUL string // last applied shared upload limit table (ulimit.go)
	// IFB device state: 0 unknown, 1 ready, -1 unavailable (retried later)
	ifbState int
	ifbTried time.Time
	// shapedIfaces: interfaces the last applied shaper covered
	shapedIfaces []string
	lastIPT      string
	lastIP6      string
	// last applied IP pool egress map (conntrack flush on change)
	lastEgress map[string]string
	lastShared string
	// policy routing of dedicated IPs on extra interfaces (multinic.go)
	lastNIC       string
	lastNICTables map[int]bool
}

func (n *Netfilter) hook(ctx context.Context, table, chain, target string, pos string) {
	if _, err := n.Runner.Run(ctx, "iptables", "-t", table, "-C", chain, "-j", target); err != nil {
		if pos == "I" {
			n.Runner.Run(ctx, "iptables", "-t", table, "-I", chain, "1", "-j", target)
		} else {
			n.Runner.Run(ctx, "iptables", "-t", table, "-A", chain, "-j", target)
		}
	}
}

// PoolDrift reports whether the pool chains on the node differ from what
// was last applied (rules deleted or changed outside the agent); the next
// Apply then re-renders everything.
// ForgetRouting (v1.8.0) makes the next apply install the multi-NIC rules
// and tables again even when the plan did not change (they were removed
// outside the agent).
func (n *Netfilter) ForgetRouting() { n.lastNIC = "" }

func (n *Netfilter) PoolDrift(ctx context.Context) bool {
	if n.lastIPT == "" || len(n.lastEgress) == 0 {
		return false
	}
	want := 0
	for _, l := range strings.Split(n.lastIPT, "\n") {
		if strings.HasPrefix(l, "-A VASLID-EGRESS ") {
			want++
		}
	}
	out, err := n.Runner.Run(ctx, "iptables", "-t", "nat", "-S", "VASLID-EGRESS")
	if err != nil {
		n.lastIPT = ""
		return true
	}
	got := strings.Count(string(out), "-A VASLID-EGRESS ")
	hook, _ := n.Runner.Run(ctx, "iptables", "-t", "nat", "-S", "POSTROUTING")
	if got != want || !strings.Contains(string(hook), "-j VASLID-EGRESS") {
		n.lastIPT = ""
		return true
	}
	return false
}

// hookFirst makes sure chain target is the first rule of chain: the pool
// chains must run before any accept (ESTABLISHED, ufw, admin rules).
func (n *Netfilter) hookFirst(ctx context.Context, table, chain, target string) {
	out, err := n.Runner.Run(ctx, "iptables", "-t", table, "-S", chain)
	if err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		// "-P CHAIN POLICY" (built-in) then the rules
		for _, l := range lines {
			if strings.HasPrefix(l, "-A ") {
				if l == "-A "+chain+" -j "+target {
					return
				}
				break
			}
		}
	}
	for i := 0; i < 4; i++ { // remove stale positions
		if _, err := n.Runner.Run(ctx, "iptables", "-t", table, "-D", chain, "-j", target); err != nil {
			break
		}
	}
	n.Runner.Run(ctx, "iptables", "-t", table, "-I", chain, "1", "-j", target)
}

// RenderIP6Tables renders the IPv6 side of the agent port guard (empty when
// the guard is off). It owns the VASLID-IN6 chain only.
func RenderIP6Tables(p NetPlan) string {
	var b strings.Builder
	b.WriteString("*filter\n:VASLID-OUT6 - [0:0]\n-F VASLID-OUT6\n:VASLID-IN6 - [0:0]\n-F VASLID-IN6\n")
	for _, n := range proxyBlocked6 {
		fmt.Fprintf(&b, "-A VASLID-OUT6 -m mark --mark %s -d %s -j REJECT\n", proxyMarkMatch, n)
	}
	fmt.Fprintf(&b, "-A VASLID-OUT6 -m mark --mark %s -m addrtype --dst-type LOCAL -j REJECT\n", proxyMarkMatch)
	if p.AgentPort <= 0 || len(p.AgentAllow) == 0 {
		b.WriteString("COMMIT\n") // guard off: empty VASLID-IN6
		return b.String()
	}
	port := strconv.Itoa(p.AgentPort)
	fmt.Fprintf(&b, "-A VASLID-IN6 -p tcp --dport %s -s ::1/128 -j ACCEPT\n", port)
	for _, ip := range p.AgentAllow {
		if a := net.ParseIP(ip); a != nil && a.To4() == nil {
			fmt.Fprintf(&b, "-A VASLID-IN6 -p tcp --dport %s -s %s/128 -j ACCEPT\n", port, a.String())
		}
	}
	fmt.Fprintf(&b, "-A VASLID-IN6 -p tcp --dport %s -j DROP\nCOMMIT\n", port)
	return b.String()
}

// Apply enforces the plan; unchanged plans are skipped.
func (n *Netfilter) Apply(ctx context.Context, p NetPlan) error {
	n.Runner.Run(ctx, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
	ipt := RenderIPTables(p)
	var errs []string
	if ipt != n.lastIPT {
		f, err := os.CreateTemp(n.TmpDir, "ipt-*")
		if err != nil {
			return err
		}
		f.WriteString(ipt)
		f.Close()
		defer os.Remove(f.Name())
		if _, err := n.Runner.Run(ctx, "iptables-restore", "--noflush", f.Name()); err != nil {
			errs = append(errs, err.Error())
		} else {
			n.lastIPT = ipt
			// a tunnel address whose egress changed (owner released, IP
			// reassigned, session ended): its open flows keep the NAT of the
			// connection's start, so forget them (they restart through the
			// new rules: never a previous owner's address)
			for src, old := range n.lastEgress {
				if p.Egress[src] != old {
					n.Runner.Run(ctx, "conntrack", "-D", "-s", src)
				}
			}
			// v1.8.0: a newly mapped address too: a flow it started before
			// its mapping (an earlier session of the same address, a packet
			// of the commit window) would keep that start's NAT. Not on the
			// first apply after a start (lastEgress nil): the kernel kept
			// the previous run's rules and their flows are right.
			for _, src := range sortedKeys(p.Egress) {
				if _, had := n.lastEgress[src]; n.lastEgress != nil && !had && net.ParseIP(src) != nil {
					n.Runner.Run(ctx, "conntrack", "-D", "-s", src)
				}
			}
			if p.SharedSrc != n.lastShared {
				// NAT of the shared pools changed source: forget their flows
				for _, pool := range p.Pools {
					if ip, ipn, err := net.ParseCIDR(pool); err == nil && ip.To4() != nil {
						n.Runner.Run(ctx, "conntrack", "-D", "--orig-src", ip.Mask(ipn.Mask).String(), "--mask-src", net.IP(ipn.Mask).String())
					}
				}
				n.lastShared = p.SharedSrc
			}
			n.lastEgress = map[string]string{}
			for k, v := range p.Egress {
				n.lastEgress[k] = v
			}
		}
		n.hook(ctx, "nat", "POSTROUTING", "VASLID-NAT", "A")
		n.hook(ctx, "filter", "FORWARD", "VASLID-FWD", "I")
		// pool chains go above VASLID-FWD / every other rule (inserted last)
		n.hookFirst(ctx, "nat", "POSTROUTING", "VASLID-EGRESS")
		n.hookFirst(ctx, "filter", "FORWARD", "VASLID-POOL")
		n.hookFirst(ctx, "filter", "INPUT", "VASLID-IPIN")
		n.hook(ctx, "filter", "INPUT", "VASLID-IN", "I")
		n.hook(ctx, "filter", "OUTPUT", "VASLID-OUT", "I")
		n.hook(ctx, "mangle", "FORWARD", "VASLID-MARK", "A")
		n.hook(ctx, "mangle", "FORWARD", "VASLID-MSS", "A")
		n.hook(ctx, "mangle", "OUTPUT", "VASLID-MARK", "A")
		n.hook(ctx, "mangle", "PREROUTING", "VASLID-ROUTE", "I")
	}
	if key := fmt.Sprint(p.NICs); key != n.lastNIC {
		if e := n.applyNICRoutes(ctx, p.NICs); len(e) > 0 {
			errs = append(errs, e...)
		} else {
			n.lastNIC = key
		}
	}
	if ip6 := RenderIP6Tables(p); ip6 != n.lastIP6 {
		doc := ip6
		f, err := os.CreateTemp(n.TmpDir, "ip6t-*")
		if err != nil {
			return err
		}
		f.WriteString(doc)
		f.Close()
		defer os.Remove(f.Name())
		if _, err := n.Runner.Run(ctx, "ip6tables-restore", "--noflush", f.Name()); err != nil {
			errs = append(errs, err.Error())
		} else {
			n.lastIP6 = ip6
			if _, err := n.Runner.Run(ctx, "ip6tables", "-C", "INPUT", "-j", "VASLID-IN6"); err != nil {
				n.Runner.Run(ctx, "ip6tables", "-I", "INPUT", "1", "-j", "VASLID-IN6")
			}
			if _, err := n.Runner.Run(ctx, "ip6tables", "-C", "OUTPUT", "-j", "VASLID-OUT6"); err != nil {
				n.Runner.Run(ctx, "ip6tables", "-I", "OUTPUT", "1", "-j", "VASLID-OUT6")
			}
		}
	}
	// one download class per user for every kind of traffic (Z-06): the
	// IFB device is needed as soon as anything is shaped, not only xray
	if len(p.XrayShape) > 0 || len(p.HyShape) > 0 || len(p.VIPShape) > 0 || len(p.PPPShape) > 0 || anyWGShaped(p.WGShape) {
		p.IFB = n.ensureIFB(ctx)
	}
	// an interface that is no longer an egress interface (pool address
	// moved or removed) loses its shaper too
	cur := p.shapeIfaces()
	var pre strings.Builder
	for _, old := range n.shapedIfaces {
		if !slices.Contains(cur, old) {
			fmt.Fprintf(&pre, "qdisc del dev %s root\nqdisc del dev %s ingress\n", old, old)
		}
	}
	tc := pre.String() + RenderTC(p)
	if tc != n.lastTC {
		f, err := os.CreateTemp(n.TmpDir, "tc-*")
		if err != nil {
			return err
		}
		f.WriteString(tc)
		f.Close()
		defer os.Remove(f.Name())
		// -force continues past "del" of absent qdiscs; real failures still surface.
		if out, err := n.Runner.Run(ctx, "tc", "-force", "-batch", f.Name()); err != nil && strings.Contains(string(out), "add") {
			errs = append(errs, "shaper: "+lastLines(string(out), 3))
		} else {
			n.lastTC = tc
			n.shapedIfaces = cur
		}
	}
	// one upload bucket per user across every protocol (W-11, ulimit.go)
	if ul := RenderUploadLimit(p); ul != n.lastUL {
		f, err := os.CreateTemp(n.TmpDir, "ul-*.nft")
		if err != nil {
			return err
		}
		f.WriteString(ul)
		f.Close()
		defer os.Remove(f.Name())
		if out, err := n.Runner.Run(ctx, "nft", "-f", f.Name()); err != nil {
			errs = append(errs, "upload limit: "+lastLines(string(out), 3))
		} else {
			n.lastUL = ul
		}
	}
	if st, err := n.Runner.Run(ctx, "ufw", "status"); err == nil && strings.Contains(string(st), "Status: active") {
		for _, port := range p.Ports {
			if port == "gre" {
				continue
			}
			n.Runner.Run(ctx, "ufw", "allow", port)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// IFBDevice is the IFB device used to shape xray users' download.
const IFBDevice = "vslifb0"

// ensureIFB creates the IFB device once; "" when the kernel cannot (the
// shaper then falls back to ingress policing).
func (n *Netfilter) ensureIFB(ctx context.Context) string {
	if n.ifbState == 1 {
		return IFBDevice
	}
	if n.ifbState == -1 && time.Since(n.ifbTried) < 10*time.Minute {
		return ""
	}
	n.ifbTried = time.Now()
	if _, err := n.Runner.Run(ctx, "ip", "link", "show", IFBDevice); err != nil {
		n.Runner.Run(ctx, "modprobe", "ifb", "numifbs=0")
		if _, err := n.Runner.Run(ctx, "ip", "link", "add", IFBDevice, "type", "ifb"); err != nil {
			n.ifbState = -1
			return ""
		}
	}
	if _, err := n.Runner.Run(ctx, "ip", "link", "set", IFBDevice, "up"); err != nil {
		n.ifbState = -1
		return ""
	}
	n.ifbState = 1
	return IFBDevice
}
