package agent

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Dedicated IPs on more than one network interface (v1.0.2).
//
// A cloud server can carry more public addresses than one interface holds:
// on AWS every ENI has its own limit of private IPv4 addresses (t3.small:
// 4, c7i-flex.large: 10), so more dedicated IPs need a second ENI. A packet
// sent from an address of the second interface must also leave through that
// interface (AWS drops traffic whose source address does not belong to the
// ENI it leaves from). The kernel's main table routes everything through
// the default interface, so the agent adds policy routing per extra
// interface:
//   - its own table with the interface's default route;
//   - "from <address> lookup <table>" for traffic the node itself sends
//     from a dedicated address (xray sendThrough, Hysteria bindIPv4,
//     replies of connections to the address);
//   - tunnelled owners (WireGuard, IPsec, PPP) are routed before their
//     source is translated: their tunnel address is marked in mangle
//     PREROUTING (VASLID-ROUTE) and "fwmark <mark> lookup <table>" sends
//     them out of the right interface, where VASLID-EGRESS translates them
//     to the dedicated address.
// Addresses on the default interface need none of this.

// NICRoute is the policy routing of one extra interface.
type NICRoute struct {
	Iface   string
	Index   int    // ifindex
	Gateway string // default gateway of the interface's subnet
	Locals  []string
}

// Table is the routing table of the interface.
func (r NICRoute) Table() int { return 2000 + r.Index }

// Mark is the firewall mark of tunnelled traffic routed through it
// (0x3... does not collide with xray's 0x1... or the shaper's 0x2...).
func (r NICRoute) Mark() uint32 { return 0x30000000 | uint32(r.Index&0xffff) }

// Rule priorities owned by the agent.
const (
	nicMarkPref = 1400
	nicFromPref = 1500
)

// nicRoutes groups the pool's local addresses that sit on an interface
// other than the main one.
func nicRoutes(addrs []ifAddr, mainIface string, locals []string, index func(string) int, gateway func(ifAddr) string) []NICRoute {
	on := map[string]ifAddr{}
	for _, x := range addrs {
		on[x.ip] = x
	}
	by := map[string]*NICRoute{}
	for _, l := range locals {
		x, ok := on[l]
		if !ok || x.iface == mainIface || x.iface == "" {
			continue
		}
		r := by[x.iface]
		if r == nil {
			idx := index(x.iface)
			gw := gateway(x)
			if idx <= 0 || net.ParseIP(gw) == nil {
				continue
			}
			r = &NICRoute{Iface: x.iface, Index: idx, Gateway: gw}
			by[x.iface] = r
		}
		r.Locals = append(r.Locals, l)
	}
	out := make([]NICRoute, 0, len(by))
	for _, r := range by {
		sort.Strings(r.Locals)
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Iface < out[j].Iface })
	return out
}

// subnetGateway: the first address of the interface's subnet (the AWS VPC
// router convention, also the usual DHCP gateway elsewhere).
func subnetGateway(x ifAddr) string {
	ip := net.ParseIP(x.ip).To4()
	if ip == nil || x.prefix <= 0 || x.prefix >= 31 {
		return ""
	}
	n := ip.Mask(net.CIDRMask(x.prefix, 32))
	n[3]++
	return n.String()
}

func (a *Agent) ifIndex(ctx context.Context, iface string) int {
	out, err := a.Runner.Run(ctx, "ip", "-o", "link", "show", "dev", iface)
	if err != nil {
		return 0
	}
	n, _, ok := strings.Cut(strings.TrimSpace(string(out)), ":")
	if !ok {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimSpace(n))
	return v
}

// ifGateway prefers a default route the OS knows for the interface (any
// table, e.g. cloud-init's per-NIC table), else the subnet's first address.
func (a *Agent) ifGateway(ctx context.Context, x ifAddr) string {
	if out, err := a.Runner.Run(ctx, "ip", "-4", "route", "show", "table", "all", "default", "dev", x.iface); err == nil {
		f := strings.Fields(string(out))
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "via" && net.ParseIP(f[i+1]) != nil {
				return f[i+1]
			}
		}
	}
	return subnetGateway(x)
}

// applyNICRoutes makes the kernel's rules and tables match routes (only
// the agent's priorities and tables are touched).
func (n *Netfilter) applyNICRoutes(ctx context.Context, routes []NICRoute) []string {
	var errs []string
	want := map[string]bool{}
	tables := map[int]bool{}
	for _, r := range routes {
		t := strconv.Itoa(r.Table())
		tables[r.Table()] = true
		if _, err := n.Runner.Run(ctx, "ip", "-4", "route", "replace", "default", "via", r.Gateway, "dev", r.Iface, "onlink", "table", t); err != nil {
			errs = append(errs, fmt.Sprintf("route table %s via %s dev %s: %v", t, r.Gateway, r.Iface, err))
			continue
		}
		want[fmt.Sprintf("%d fwmark 0x%x lookup %s", nicMarkPref, r.Mark(), t)] = true
		for _, l := range r.Locals {
			want[fmt.Sprintf("%d from %s lookup %s", nicFromPref, l, t)] = true
		}
	}
	have := map[string]bool{}
	if out, err := n.Runner.Run(ctx, "ip", "-4", "rule", "show"); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if k := ownRule(l); k != "" {
				have[k] = true
			}
		}
	}
	for k := range have {
		if !want[k] {
			f := strings.Fields(k)
			n.Runner.Run(ctx, "ip", append([]string{"-4", "rule", "del", "pref", f[0]}, f[1:]...)...)
		}
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if have[k] {
			continue
		}
		f := strings.Fields(k)
		if _, err := n.Runner.Run(ctx, "ip", append([]string{"-4", "rule", "add", "pref", f[0]}, f[1:]...)...); err != nil {
			errs = append(errs, "ip rule "+k+": "+err.Error())
		}
	}
	for t := range n.lastNICTables {
		if !tables[t] {
			n.Runner.Run(ctx, "ip", "-4", "route", "flush", "table", strconv.Itoa(t))
		}
	}
	n.lastNICTables = tables
	return errs
}

// ownRule normalises an `ip rule show` line of the agent's priorities to
// "<pref> fwmark <mark> lookup <t>" / "<pref> from <ip> lookup <t>".
func ownRule(l string) string {
	f := strings.Fields(strings.ReplaceAll(l, ":", " "))
	if len(f) < 5 {
		return ""
	}
	pref := f[0]
	if pref != strconv.Itoa(nicMarkPref) && pref != strconv.Itoa(nicFromPref) {
		return ""
	}
	var sel, val, table string
	for i := 1; i+1 < len(f); i++ {
		switch f[i] {
		case "from":
			if f[i+1] != "all" {
				sel, val = "from", f[i+1]
			}
		case "fwmark":
			sel, val = "fwmark", f[i+1]
		case "lookup":
			table = f[i+1]
		}
	}
	if sel == "" || table == "" {
		return ""
	}
	if sel == "fwmark" {
		if v, err := strconv.ParseUint(strings.TrimPrefix(val, "0x"), 16, 32); err == nil {
			val = fmt.Sprintf("0x%x", v)
		}
	}
	return pref + " " + sel + " " + val + " lookup " + table
}
