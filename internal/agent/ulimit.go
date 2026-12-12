package agent

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// Shared upload limit (W-11). The shaper limits each upload path on its
// own: Xray in an HTB class per user, Hysteria2 with a policer per client
// flow, tunnels (IKEv2/XAuth/WireGuard/L2TP) in one hashlimit bucket per
// user. A user uploading through several of them at once (two clients,
// two devices, Xray + Hysteria2 + a tunnel) could reach a multiple of the
// limit upstream (known gap 1, v1.3.0). This table adds one token bucket per
// user that every upload packet of the user draws from, whatever the
// protocol: an nftables named limit object, referenced by the same
// selectors the kernel quota uses (Xray: the user's outbound mark; Hysteria2:
// the client address and port; tunnels: the client address or the ppp
// interface). The per-path shapers stay: with one path they keep the rate
// (queues, not drops); the shared bucket only drops what several paths send
// above the user's rate together.

// ULTable is the nftables table of the shared upload limits.
const ULTable = "vaslid_ul"

func ulName(uid int64) string { return fmt.Sprintf("u%d", uid) }

// RenderUploadLimit renders the whole table (replaced atomically in one nft
// transaction), or only its removal when nothing is shaped.
func RenderUploadLimit(p NetPlan) string {
	rate := map[int64]int{}
	add := func(uid int64, mbps int) {
		if uid > 0 && mbps > 0 && mbps > rate[uid] {
			rate[uid] = mbps
		}
	}
	for uid, m := range p.XrayShape {
		add(uid, m)
	}
	for uid, h := range p.HyShape {
		add(uid, h.Mbps)
	}
	t4 := map[string]int64{}
	for ip, m := range p.VIPShape {
		if uid, ok := p.VIPUser[ip]; ok {
			add(uid, m)
			t4[ip] = uid
		}
	}
	for _, ips := range p.WGShape {
		for ip, m := range ips {
			if uid, ok := p.WGUser[ip]; ok {
				add(uid, m)
				t4[ip] = uid
			}
		}
	}
	pi := map[string]int64{}
	for iface, m := range p.PPPShape {
		if uid, ok := p.PPPUser[iface]; ok && validIface(iface) {
			add(uid, m)
			pi[iface] = uid
		}
	}
	t := "inet " + ULTable
	var b strings.Builder
	// add + delete: removes the table whether it exists or not
	fmt.Fprintf(&b, "add table %s\ndelete table %s\n", t, t)
	if len(rate) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "add table %s\n", t)
	for _, uid := range sortedUIDs(rate) {
		by := rate[uid] * 125000 // Mbit/s -> bytes/s (nft's "kbytes" are 1024 bytes)
		// a burst of two seconds of the rate: one path within its own
		// shaper never reaches it
		fmt.Fprintf(&b, "add limit %s %s { rate over %d bytes/second burst %d bytes }\n", t, ulName(uid), by, by*2)
	}
	for _, m := range []string{"xm { type mark : limit; }", "t4 { type ipv4_addr : limit; }", "pi { type ifname : limit; }",
		"h4 { type ipv4_addr . inet_service : limit; }", "h6 { type ipv6_addr . inet_service : limit; }"} {
		fmt.Fprintf(&b, "add map %s %s\n", t, m)
	}
	// after the kernel quota (-150): a packet the quota drops never takes
	// rate from the bucket
	for _, c := range []struct{ name, hook string }{{"ulo", "output"}, {"uli", "input"}, {"ulf", "forward"}} {
		fmt.Fprintf(&b, "add chain %s %s { type filter hook %s priority -140; policy accept; }\n", t, c.name, c.hook)
	}
	for _, r := range []string{
		"ulo limit name meta mark map @xm drop",             // Xray: the user's outbound (upload to the internet)
		"uli limit name ip saddr . udp sport map @h4 drop",  // Hysteria2: QUIC from the client
		"uli limit name ip6 saddr . udp sport map @h6 drop", //
		"ulf limit name ip saddr map @t4 drop",              // WireGuard / IKEv2 / XAuth client address
		"ulf limit name iifname map @pi drop",               // L2TP: from the ppp interface
	} {
		fmt.Fprintf(&b, "add rule %s %s\n", t, r)
	}
	for _, uid := range sortedUIDs(boolToIntKeys(p.XrayShape)) {
		fmt.Fprintf(&b, "add element %s xm { 0x%x : \"%s\" }\n", t, ShapedMark(uid), ulName(uid))
	}
	for _, uid := range sortedHy(p.HyShape) {
		for _, addr := range p.HyShape[uid].Addrs {
			host, port, err := net.SplitHostPort(addr)
			ip := net.ParseIP(host)
			if err != nil || ip == nil || !validPort(port) {
				continue
			}
			mp := "h4"
			if ip.To4() == nil {
				mp = "h6"
			}
			fmt.Fprintf(&b, "add element %s %s { %s . %s : \"%s\" }\n", t, mp, ip.String(), port, ulName(uid))
		}
	}
	ips := make([]string, 0, len(t4))
	for ip := range t4 {
		if a := net.ParseIP(ip); a != nil && a.To4() != nil {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	for _, ip := range ips {
		fmt.Fprintf(&b, "add element %s t4 { %s : \"%s\" }\n", t, ip, ulName(t4[ip]))
	}
	for _, ifc := range sortedKeys(pi) {
		fmt.Fprintf(&b, "add element %s pi { \"%s\" : \"%s\" }\n", t, ifc, ulName(pi[ifc]))
	}
	return b.String()
}

func boolToIntKeys(m map[int64]int) map[int64]int { return m }
