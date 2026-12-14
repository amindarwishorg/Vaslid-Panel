package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Relay tunnels (v1.4.0). See contract/tunnel.go for the model. This file
// owns, per tunnel slot S:
//   - the interface vtS (WireGuard, or an XFRM interface for IPsec);
//   - routing table 3000+S with one route (default dev vtS) and two rules:
//     "fwmark 0x4000S lookup 3000+S" (pref 1300) and "fwmark 0x4000S
//     unreachable" (pref 1301): marked traffic goes through the tunnel or
//     nowhere;
//   - the chains VASLID-TUN-* (mangle PREROUTING/OUTPUT/FORWARD/POSTROUTING,
//     nat PREROUTING, filter INPUT/FORWARD).
// Nothing else of the node is changed: no default route, no rule for
// unmarked traffic, the management plane is never in a tunnel.

const (
	tunMarkBase    = 0x40000000
	tunMarkMask    = "0xf000ffff"
	tunMarkMaskVal = 0xf000ffff
	tunTableBase   = 3000
	tunSrcPref     = 1298 // exit: replies of kernel servers (WireGuard) by source port
	tunSrcDrop     = 1299 // ... unreachable without the tunnel (strict)
	tunRulePref    = 1300 // lookup the tunnel table
	tunDropPref    = 1301 // unreachable when the table has no route (fail-closed)
	tunProbePort   = 51899
	tunMaxSlot     = 16000 // 16001.. are benchmark slots
	tunBenchMax    = 16100
)

// ipsecTunOverhead: IPv4 + UDP + the largest ESP overhead of a client's
// packet inside a tunnel (protocols.IPsecOverhead, panel side).
const ipsecTunOverhead = 20 + 8 + 60

// tunIfacePrefix + slot names a tunnel device (iptables matches "vt+").
const tunIfacePrefix = "vt"

func tunIface(slot int) string { return tunIfacePrefix + strconv.Itoa(slot) }
func tunMark(slot int) string  { return fmt.Sprintf("0x%08x/%s", tunMarkBase|slot, tunMarkMask) }
func tunTable(slot int) int    { return tunTableBase + slot }

var wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$`)
var tunIDRe = regexp.MustCompile(`^[a-z0-9.@-]{1,64}$`)

// validTunnel checks every value rendered into commands and configuration.
func validTunnel(t contract.TunnelSpec, bench bool) error {
	max := tunMaxSlot
	if bench {
		max = tunBenchMax
	}
	if t.Slot < 1 || t.Slot > max || (!bench && t.Slot > tunMaxSlot) {
		return fmt.Errorf("slot %d", t.Slot)
	}
	if t.Role != "relay" && t.Role != "exit" {
		return fmt.Errorf("role %q", t.Role)
	}
	ip4 := func(s string) bool { ip := net.ParseIP(s); return ip != nil && ip.To4() != nil }
	if !ip4(t.InnerLocal) || !ip4(t.InnerPeer) || !ip4(t.ExitLocal) {
		return errors.New("addresses")
	}
	if t.PeerAddr == "" || strings.ContainsAny(t.PeerAddr, " \n\t/\\'\"") || len(t.PeerAddr) > 253 {
		return errors.New("peer address")
	}
	if t.Port < 1024 || t.Port > 65535 {
		return fmt.Errorf("port %d", t.Port)
	}
	if t.MTU < 1200 || t.MTU > 1500 {
		return fmt.Errorf("mtu %d", t.MTU)
	}
	switch t.Engine {
	case contract.TunnelWireGuard, contract.TunnelWGReality, contract.TunnelWGHysteria:
		if contract.IsCarrierEngine(t.Engine) {
			if err := validCarrier(t); err != nil {
				return err
			}
		}
		if !wgKeyRe.MatchString(t.PrivateKey) || !wgKeyRe.MatchString(t.PeerPublicKey) || (t.PSK != "" && !wgKeyRe.MatchString(t.PSK)) {
			return errors.New("wireguard keys")
		}
	case contract.TunnelIPsec:
		if len(t.PSK) < 32 || strings.ContainsAny(t.PSK, "\"\\\n\r") || !tunIDRe.MatchString(t.LocalID) || !tunIDRe.MatchString(t.PeerID) {
			return errors.New("ipsec credentials")
		}
	default:
		return fmt.Errorf("engine %q", t.Engine)
	}
	if t.Role == "relay" && !bench && !ip4(t.IngressIP) {
		return errors.New("ingress address")
	}
	for _, p := range t.Ports {
		if (p.Proto != "tcp" && p.Proto != "udp") || p.Ingress < 1 || p.Ingress > 65535 || p.Exit < 1 || p.Exit > 65535 {
			return fmt.Errorf("port %v", p)
		}
	}
	if t.EchoURL != "" && !strings.HasPrefix(t.EchoURL, "https://") && !strings.HasPrefix(t.EchoURL, "http://") {
		return errors.New("echo url")
	}
	return nil
}

// RenderTunnelIPTables renders the VASLID-TUN-* chains for the node's
// tunnels (iptables-restore --noflush input).
func RenderTunnelIPTables(specs []contract.TunnelSpec) string {
	var b strings.Builder
	sort.Slice(specs, func(i, j int) bool { return specs[i].Slot < specs[j].Slot })
	b.WriteString("*mangle\n")
	for _, c := range []string{"VASLID-TUN-PRE", "VASLID-TUN-OUT", "VASLID-TUN-MSS"} {
		fmt.Fprintf(&b, ":%s - [0:0]\n-F %s\n", c, c)
	}
	for _, t := range specs {
		dev, mark := tunIface(t.Slot), tunMark(t.Slot)
		if t.Role == "relay" {
			// clients' packets to the ingress ports: route them into the tunnel
			for _, p := range t.Ports {
				fmt.Fprintf(&b, "-A VASLID-TUN-PRE -d %s/32 -p %s --dport %d -j MARK --set-xmark %s\n", t.IngressIP, p.Proto, p.Ingress, mark)
			}
		} else {
			// connections that came in through the tunnel: their replies go back in
			// only what the relay forwarded, not what the node's own IPsec
			// decrypted from it (a client's inner traffic never goes back
			// into the tunnel in clear)
			fmt.Fprintf(&b, "-A VASLID-TUN-PRE -i %s %s -j CONNMARK --set-xmark %s\n", dev, tunFromRelay(t), mark)
			if !t.Strict {
				// v1.8.0 (gap 80): the same connection arriving directly
				// (fallback mode accepts direct clients; same tuple as a
				// relayed session: the relay keeps the client's address,
				// NAT-T fixed ports) answers directly. Before, its replies
				// kept the tunnel mark and went into the tunnel. The last
				// path a client used wins; strict mode drops it instead
				// (VASLID-TUN-IN).
				fmt.Fprintf(&b, "-A VASLID-TUN-PRE ! -i %s -d %s/32 -m connmark --mark %s -j CONNMARK --set-xmark 0x0/%s\n", dev, t.ExitLocal, mark, tunMarkMask)
			}
			fmt.Fprintf(&b, "-A VASLID-TUN-OUT -m connmark --mark %s -j MARK --set-xmark %s\n", mark, mark)
		}
		// the tunnel's MTU for TCP (both ways through vtS)
		fmt.Fprintf(&b, "-A VASLID-TUN-MSS -o %s -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n", dev)
		if t.Role == "exit" && tunCarriesIPsec(t) {
			// v1.5.0: IPsec clients through the tunnel. Their TCP travels
			// inside ESP-in-UDP inside the tunnel: segments sized for a
			// direct path (MSS 1320) do not fit (real: "fragmentation
			// needed" from the relay). Clamp the client's SYN to what fits.
			mss := t.MTU - ipsecTunOverhead - 40
			fmt.Fprintf(&b, "-A VASLID-TUN-MSS -i %s -p tcp -m policy --dir in --pol ipsec -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss %d:1536 -j TCPMSS --set-mss %d\n", dev, mss+1, mss)
		}
	}
	b.WriteString("COMMIT\n*nat\n:VASLID-TUN-NAT - [0:0]\n-F VASLID-TUN-NAT\n")
	for _, t := range specs {
		if t.Role != "relay" {
			continue
		}
		for _, p := range t.Ports {
			// no SNAT: the exit node sees the client's own address
			fmt.Fprintf(&b, "-A VASLID-TUN-NAT -d %s/32 -p %s --dport %d -j DNAT --to-destination %s:%d\n", t.IngressIP, p.Proto, p.Ingress, t.ExitLocal, p.Exit)
		}
	}
	b.WriteString("COMMIT\n*filter\n:VASLID-TUN-IN - [0:0]\n-F VASLID-TUN-IN\n:VASLID-TUN-FWD - [0:0]\n-F VASLID-TUN-FWD\n")
	for _, t := range specs {
		dev, mark := tunIface(t.Slot), tunMark(t.Slot)
		// underlay from the peer (both sides may start a handshake)
		if net.ParseIP(t.PeerAddr) != nil {
			if t.Engine == contract.TunnelIPsec {
				fmt.Fprintf(&b, "-A VASLID-TUN-IN -s %s/32 -p udp -m multiport --dports %d,%d -j ACCEPT\n", t.PeerAddr, contract.TunnelIKEPort, contract.TunnelNATTPort)
			} else if contract.IsCarrierEngine(t.Engine) {
				// the exit's carrier server, from the relay only (the relay
				// dials out; its WireGuard talks to 127.0.0.1)
				if t.Role == "exit" && t.Carrier != nil {
					proto := "tcp"
					if t.Engine == contract.TunnelWGHysteria {
						proto = "udp"
					}
					fmt.Fprintf(&b, "-A VASLID-TUN-IN -s %s/32 -p %s --dport %d -j ACCEPT\n", t.PeerAddr, proto, t.Carrier.Port)
				}
			} else {
				fmt.Fprintf(&b, "-A VASLID-TUN-IN -s %s/32 -p udp --dport %d -j ACCEPT\n", t.PeerAddr, t.Port)
			}
		}
		// health probes between the inner addresses
		fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -d %s/32 -p udp --dport %d -j ACCEPT\n", dev, t.InnerLocal, tunProbePort)
		fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -d %s/32 -p icmp -j ACCEPT\n", dev, t.InnerLocal)
		if t.Role == "relay" {
			// forward only what was DNATed to the exit address, and its replies
			fmt.Fprintf(&b, "-A VASLID-TUN-FWD -o %s -d %s/32 -m mark --mark %s -m conntrack --ctstate DNAT -j ACCEPT\n", dev, t.ExitLocal, mark)
			fmt.Fprintf(&b, "-A VASLID-TUN-FWD -i %s -s %s/32 -m conntrack --ctstate RELATED,ESTABLISHED -m conntrack --ctstate DNAT -j ACCEPT\n", dev, t.ExitLocal)
			// nothing from the tunnel to the relay itself but the probes
			fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n", dev)
			fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -j DROP\n", dev)
		} else {
			// the exit accepts from the tunnel only the forwarded ports of the
			// exit address (the pool rules after this still decide who may
			// use them); the agent API, SSH and everything else are not
			// reachable through a tunnel
			for _, p := range t.Ports {
				fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -d %s/32 -p %s --dport %d -j RETURN\n", dev, t.ExitLocal, p.Proto, p.Exit)
			}
			fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n", dev)
			if tunCarriesIPsec(t) {
				// IPsec clients: kernel decryption keeps the device the
				// packet came in on, so what the node's own IPsec decrypted
				// (L2TP to the node, a client's internet traffic) shows up
				// "from the tunnel". Only that passes: the relay has no
				// client keys and cannot inject plain traffic.
				fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -d %s/32 %s -j RETURN\n", dev, t.ExitLocal, tunFromClientSA(t))
				fmt.Fprintf(&b, "-A VASLID-TUN-FWD -i %s %s -j RETURN\n", dev, tunFromClientSA(t))
			}
			fmt.Fprintf(&b, "-A VASLID-TUN-IN -i %s -j DROP\n", dev)
			if t.Strict {
				// the forwarded ports of the exit address: only through the tunnel
				for _, p := range t.Ports {
					fmt.Fprintf(&b, "-A VASLID-TUN-IN ! -i %s -d %s/32 -p %s --dport %d -m conntrack --ctstate NEW -j DROP\n", dev, t.ExitLocal, p.Proto, p.Exit)
				}
				// v1.8.0 (gap 80): nor a connection that came in through the
				// tunnel and continues directly. The relay keeps the client's
				// address and NAT-T uses fixed ports, so a client that dials
				// the exit address directly within the conntrack timeout of
				// a relayed session has the same tuple: not NEW, it passed,
				// and its replies followed the connection's tunnel mark into
				// the tunnel (1280 MTU): IKE and small packets got through,
				// full-size downloads stalled with IpFragFails.
				fmt.Fprintf(&b, "-A VASLID-TUN-IN ! -i %s -d %s/32 -m connmark --mark %s -j DROP\n", dev, t.ExitLocal, mark)
			}
		}
		// a tunnel is never a path through this node (no open relay)
		fmt.Fprintf(&b, "-A VASLID-TUN-FWD -i %s -j DROP\n-A VASLID-TUN-FWD -o %s -j DROP\n", dev, dev)
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// tunnelMgr is the agent's tunnel state.
type tunnelMgr struct {
	mu       sync.Mutex
	applied  map[int]contract.TunnelSpec // slot -> spec
	status   map[int64]*contract.TunnelStatus
	lastIPT  string
	lastDF   string               // last applied RenderTunnelDF
	probes   map[int]*net.UDPConn // slot -> echo responder on the inner address
	ctr      map[int][3]uint64    // slot -> rx, tx, unix time (rates)
	egress   map[int]time.Time    // slot -> last egress check
	swan     string               // last rendered tunnel IKE config
	swanKeys map[int]string       // slot -> what makes its SA stale (tunSwanKey)
	bench    *contract.TunnelSpec // IPsec benchmark tunnel run by the daemon
}

func newTunnelMgr() *tunnelMgr {
	return &tunnelMgr{applied: map[int]contract.TunnelSpec{}, status: map[int64]*contract.TunnelStatus{}, probes: map[int]*net.UDPConn{},
		ctr: map[int][3]uint64{}, egress: map[int]time.Time{}}
}

// tunDir holds the WireGuard configurations (keys) of the tunnels.
func (a *Agent) tunDir() string { return filepath.Join(a.Cfg.DataDir, "tunnels") }

// applyTunnels brings the node's tunnels to the state (before the shaper,
// which also shapes the exit side's tunnel interfaces). Errors are per
// tunnel (TunnelStatus.Error); a broken tunnel never blocks the rest.
func (a *Agent) applyTunnels(ctx context.Context, st *contract.NodeState, plan *NetPlan) error {
	tm := a.tun
	tm.mu.Lock()
	defer tm.mu.Unlock()
	want := map[int]contract.TunnelSpec{}
	var errs []string
	status := map[int64]*contract.TunnelStatus{}
	for _, t := range st.Tunnels {
		s := &contract.TunnelStatus{ID: t.ID, Role: t.Role, Engine: t.Engine, HandshakeAge: -1}
		status[t.ID] = s
		if err := validTunnel(t, false); err != nil {
			s.Error = "invalid: " + err.Error()
			errs = append(errs, fmt.Sprintf("tunnel %d: %s", t.ID, s.Error))
			continue
		}
		if _, dup := want[t.Slot]; dup {
			s.Error = "duplicate slot"
			continue
		}
		want[t.Slot] = t
	}
	if a.Cfg.DryRun {
		for _, t := range want {
			status[t.ID].Version, status[t.ID].Up = t.Version, true
		}
		tm.applied, tm.status = want, status
		return nil
	}
	// removed tunnels first (their slot may be reused by another tunnel)
	for slot, old := range tm.applied {
		if n, ok := want[slot]; !ok || n.Engine != old.Engine || n.Role != old.Role || n.ID != old.ID {
			a.tunTeardown(ctx, old)
			delete(tm.applied, slot)
		} else if gone := tunPortsChanged(old, n); len(gone) > 0 {
			a.tunFlushDNAT(ctx, old.IngressIP, gone)
		}
	}
	a.tunSweep(ctx, want) // leftovers of an earlier agent run (crash, restore)
	a.udpBuffersRaised = len(want) > 0 && a.ensureUDPBuffers(ctx)
	defer func() { a.udpBuffersRaised = false }()
	if err := a.tunSrcRules(ctx, want); err != nil {
		errs = append(errs, "tunnel source rules: "+err.Error())
	}
	os.MkdirAll(a.tunDir(), 0o700)
	var swanSpecs []contract.TunnelSpec
	for slot, t := range want {
		s := status[t.ID]
		var err error
		switch t.Engine {
		case contract.TunnelWireGuard:
			err = a.tunWireGuard(ctx, t)
		case contract.TunnelWGReality, contract.TunnelWGHysteria:
			if err = a.tunWireGuard(ctx, t); err == nil {
				err = a.tunCarrier(ctx, t)
			}
		case contract.TunnelIPsec:
			err = a.tunXFRM(ctx, t, plan.MainIface)
			swanSpecs = append(swanSpecs, t)
		}
		if err == nil {
			err = a.tunRouting(ctx, t)
		}
		if err != nil {
			s.Error = err.Error()
			errs = append(errs, fmt.Sprintf("tunnel %d: %v", t.ID, err))
			continue
		}
		s.Version, s.Up = t.Version, true
		if old, had := tm.applied[slot]; t.Role == "relay" {
			// ports this tunnel forwards from now on: a client's retries may
			// hold an entry made before (delivered locally, or to another
			// tunnel's exit)
			if !had {
				a.tunFlushDNAT(ctx, t.IngressIP, t.Ports)
			} else if added := tunPortsChanged(t, old); len(added) > 0 {
				a.tunFlushDNAT(ctx, t.IngressIP, added)
			}
		}
		tm.applied[slot] = t
		if t.Role == "exit" {
			plan.TunIfaces = append(plan.TunIfaces, tunIface(t.Slot))
		}
	}
	if tm.bench != nil {
		swanSpecs = append(swanSpecs, *tm.bench)
	}
	if err := a.tunSwan(ctx, swanSpecs); err != nil {
		errs = append(errs, "tunnel ipsec: "+err.Error())
		for _, t := range swanSpecs {
			status[t.ID].Error, status[t.ID].Up = err.Error(), false
		}
	}
	// firewall: only the tunnels that are up (a half-made tunnel gets no
	// forwarding rule; its marked traffic hits the unreachable rule)
	var up []contract.TunnelSpec
	for _, t := range tm.applied {
		up = append(up, t)
	}
	if err := a.tunFirewall(ctx, up); err != nil {
		errs = append(errs, "tunnel firewall: "+err.Error())
		for _, s := range status {
			s.Up, s.Error = false, joinErr(s.Error, err.Error())
		}
	}
	a.tunProbeResponders(want)
	for id, s := range status {
		if old := tm.status[id]; old != nil {
			s.Repairs = old.Repairs
		}
		if old := tm.status[id]; old != nil && s.Up {
			// keep the measurements until the next probe
			s.RTTms, s.JitterMs, s.Loss, s.ProbeAt, s.Egress, s.EgressAt, s.HandshakeAge = old.RTTms, old.JitterMs, old.Loss, old.ProbeAt, old.Egress, old.EgressAt, old.HandshakeAge
		}
	}
	tm.status = status
	for slot := range tm.egress {
		if _, ok := want[slot]; !ok {
			delete(tm.egress, slot)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// tunWireGuard creates/updates vtS with `wg syncconf` (established
// sessions survive an unchanged peer).
func (a *Agent) tunWireGuard(ctx context.Context, t contract.TunnelSpec) error {
	dev := tunIface(t.Slot)
	if _, err := os.Stat(a.Cfg.sys("/sys/class/net/" + dev)); err != nil {
		if out, err := a.Runner.Run(ctx, "ip", "link", "add", dev, "type", "wireguard"); err != nil {
			return fmt.Errorf("create %s: %v %s", dev, err, out)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n\n[Peer]\nPublicKey = %s\n", t.PrivateKey, t.Port, t.PeerPublicKey)
	if t.PSK != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", t.PSK)
	}
	if contract.IsCarrierEngine(t.Engine) {
		// the relay sends to its carrier client; the exit answers whatever
		// address its carrier server forwarded from (127.0.0.1)
		if t.Role == "relay" {
			fmt.Fprintf(&b, "Endpoint = 127.0.0.1:%d\n", t.Carrier.LocalPort)
		}
	} else if ep := a.tunResolve(ctx, t.PeerAddr); ep != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", net.JoinHostPort(ep, strconv.Itoa(t.Port)))
	}
	if t.Role == "relay" {
		// the relay sends only the exit address and the probes into the tunnel
		fmt.Fprintf(&b, "AllowedIPs = %s/32, %s/32\n", t.ExitLocal, t.InnerPeer)
	} else {
		// replies to any client go back through the relay
		b.WriteString("AllowedIPs = 0.0.0.0/0\n")
	}
	b.WriteString("PersistentKeepalive = 25\n")
	path := filepath.Join(a.tunDir(), dev+".conf")
	if _, err := writeFileAtomic(path, []byte(b.String()), 0o600); err != nil {
		return err
	}
	if out, err := a.Runner.Run(ctx, "wg", "syncconf", dev, path); err != nil {
		return fmt.Errorf("wg syncconf: %v %s", err, out)
	}
	return a.tunLinkUp(ctx, t)
}

// tunXFRM creates the IPsec engine's route-based interface (if_id = slot);
// the SAs are negotiated by the tunnel IKE daemon (tunswan.go).
func (a *Agent) tunXFRM(ctx context.Context, t contract.TunnelSpec, mainIface string) error {
	dev := tunIface(t.Slot)
	if _, err := os.Stat(a.Cfg.sys("/sys/class/net/" + dev)); err != nil {
		if !validIface(mainIface) {
			return errors.New("no main interface")
		}
		if out, err := a.Runner.Run(ctx, "ip", "link", "add", dev, "type", "xfrm", "dev", mainIface, "if_id", strconv.Itoa(t.Slot)); err != nil {
			return fmt.Errorf("create %s: %v %s", dev, err, out)
		}
	}
	return a.tunLinkUp(ctx, t)
}

func (a *Agent) tunLinkUp(ctx context.Context, t contract.TunnelSpec) error {
	dev := tunIface(t.Slot)
	steps := [][]string{
		{"ip", "-4", "addr", "replace", t.InnerLocal + "/30", "dev", dev},
		{"ip", "link", "set", dev, "mtu", strconv.Itoa(t.MTU), "up"},
		{"sysctl", "-q", "-w", "net.ipv4.conf." + dev + ".rp_filter=2"},
	}
	for _, s := range steps {
		if out, err := a.Runner.Run(ctx, s[0], s[1:]...); err != nil {
			return fmt.Errorf("%s: %v %s", strings.Join(s, " "), err, out)
		}
	}
	return nil
}

// tunRouting: table 3000+S with the tunnel as its only route, and the two
// rules for the tunnel's mark.
func (a *Agent) tunRouting(ctx context.Context, t contract.TunnelSpec) error {
	dev, table, mark := tunIface(t.Slot), strconv.Itoa(tunTable(t.Slot)), tunMark(t.Slot)
	if out, err := a.Runner.Run(ctx, "ip", "-4", "route", "replace", "default", "dev", dev, "table", table); err != nil {
		return fmt.Errorf("route: %v %s", err, out)
	}
	rules, _ := a.Runner.Run(ctx, "ip", "-4", "rule", "show")
	have := string(rules)
	if !strings.Contains(have, "fwmark "+mark+" lookup "+table) {
		if out, err := a.Runner.Run(ctx, "ip", "-4", "rule", "add", "pref", strconv.Itoa(tunRulePref), "fwmark", mark, "lookup", table); err != nil {
			return fmt.Errorf("rule: %v %s", err, out)
		}
	}
	if !strings.Contains(have, "fwmark "+mark+" unreachable") {
		if out, err := a.Runner.Run(ctx, "ip", "-4", "rule", "add", "pref", strconv.Itoa(tunDropPref), "fwmark", mark, "unreachable"); err != nil {
			return fmt.Errorf("rule: %v %s", err, out)
		}
	}
	return nil
}

// tunSrcRules: kernel WireGuard picks the source of a reply by route: a
// handshake that came in through the tunnel would be answered from the
// node's primary address, out of the main interface, as a new untracked
// flow (no connmark), so never back through the relay. On the exit, a
// rule sends what leaves the exit IP's WireGuard port to the tunnel table,
// so WireGuard's own route lookup finds the tunnel and keeps the exit
// address; in strict mode an unreachable rule follows (fail-closed: no
// reply from another address when the tunnel is down).
func (a *Agent) tunSrcRules(ctx context.Context, want map[int]contract.TunnelSpec) error {
	desired := map[string][]string{} // "pref|selector" -> ip rule args
	for _, t := range want {
		if t.Role != "exit" {
			continue
		}
		table := strconv.Itoa(tunTable(t.Slot))
		for _, p := range t.Ports {
			if !p.Kernel || p.Proto != "udp" {
				continue
			}
			sel := []string{"from", t.ExitLocal, "ipproto", "udp", "sport", strconv.Itoa(p.Exit)}
			desired[fmt.Sprintf("%d|%s|lookup %s", tunSrcPref, strings.Join(sel, " "), table)] = append(append([]string{"pref", strconv.Itoa(tunSrcPref)}, sel...), "lookup", table)
			if t.Strict {
				desired[fmt.Sprintf("%d|%s|unreachable", tunSrcDrop, strings.Join(sel, " "))] = append(append([]string{"pref", strconv.Itoa(tunSrcDrop)}, sel...), "unreachable")
			}
		}
	}
	out, err := a.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || (f[0] != strconv.Itoa(tunSrcPref)+":" && f[0] != strconv.Itoa(tunSrcDrop)+":") {
			continue
		}
		key := ruleKey(f)
		if _, ok := desired[key]; ok {
			have[key] = true
			continue
		}
		args := append([]string{"-4", "rule", "del", "pref", strings.TrimSuffix(f[0], ":")}, f[1:]...)
		a.Runner.Run(ctx, "ip", args...)
	}
	var errs []string
	for key, args := range desired {
		if have[key] {
			continue
		}
		if out, err := a.Runner.Run(ctx, "ip", append([]string{"-4", "rule", "add"}, args...)...); err != nil {
			errs = append(errs, fmt.Sprintf("%v %s", err, out))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ruleKey normalises one line of `ip rule show` at the source-rule prefs
// ("1298:	from 172.31.15.132 ipproto udp sport 51820 lookup 3001").
func ruleKey(f []string) string {
	pref := strings.TrimSuffix(f[0], ":")
	var sel []string
	action := ""
	for i := 1; i < len(f); i++ {
		switch f[i] {
		case "lookup":
			if i+1 < len(f) {
				action = "lookup " + f[i+1]
			}
			i++
		case "unreachable":
			action = "unreachable"
		default:
			sel = append(sel, f[i])
		}
	}
	return pref + "|" + strings.Join(sel, " ") + "|" + action
}

// tunFromRelay matches, on the exit, what came out of the tunnel as the
// relay sent it: with WireGuard nothing was decrypted by IPsec; with the
// IPsec engine exactly the tunnel's own SA (reqid) decrypted it. Inner
// traffic of the node's IPsec clients (decrypted again by a client SA) is
// not the relay's and never gets the tunnel connmark (found on the real
// exit: with "--pol none" the IPsec engine's own traffic went unmarked and
// the exit answered clients directly).
func tunFromRelay(t contract.TunnelSpec) string {
	if t.Engine == contract.TunnelIPsec {
		return fmt.Sprintf("-m policy --dir in --pol ipsec --strict --reqid %d", tunReqBase+t.Slot)
	}
	return "-m policy --dir in --pol none"
}

// tunFromClientSA matches what the node's own IPsec decrypted for a client
// from the tunnel's traffic (elements innermost first: the client's ESP SA,
// then, with the IPsec engine, the tunnel's SA).
func tunFromClientSA(t contract.TunnelSpec) string {
	if t.Engine == contract.TunnelIPsec {
		return fmt.Sprintf("-m policy --dir in --pol ipsec --strict --proto esp --next --reqid %d", tunReqBase+t.Slot)
	}
	return "-m policy --dir in --pol ipsec"
}

// tunIPsecClientIfIDs: exit address -> if_id of the strict IPsec-engine
// exit tunnels that carry the node's IPsec clients (v1.5.0). Strict only:
// there every client of the address arrives through the tunnel (direct new
// connections are dropped), so binding the cores' inbound SAs to the
// tunnel's XFRM interface cannot lock out a direct client.
func tunIPsecClientIfIDs(specs []contract.TunnelSpec) map[string]int {
	var m map[string]int
	for _, t := range specs {
		if t.Role == "exit" && t.Engine == contract.TunnelIPsec && t.Strict && tunCarriesIPsec(t) && t.ExitLocal != "" {
			if m == nil {
				m = map[string]int{}
			}
			m[t.ExitLocal] = t.Slot
		}
	}
	return m
}

// tunCarriesIPsec: the tunnel forwards the exit address's IKE/NAT-T ports.
func tunCarriesIPsec(t contract.TunnelSpec) bool {
	for _, p := range t.Ports {
		if p.Proto == "udp" && p.Exit == 4500 {
			return true
		}
	}
	return false
}

// tunFirewall applies the VASLID-TUN-* chains and their hooks.
func (a *Agent) tunFirewall(ctx context.Context, specs []contract.TunnelSpec) error {
	ipt := RenderTunnelIPTables(specs)
	if ipt != a.tun.lastIPT || a.tunHooksMissing(ctx) {
		f, err := os.CreateTemp(a.net.TmpDir, "tun-*")
		if err != nil {
			return err
		}
		f.WriteString(ipt)
		f.Close()
		defer os.Remove(f.Name())
		if out, err := a.Runner.Run(ctx, "iptables-restore", "--noflush", f.Name()); err != nil {
			a.tun.lastIPT = ""
			return fmt.Errorf("%v %s", err, out)
		}
		a.tun.lastIPT = ipt
	}
	if err := a.tunDF(ctx, specs); err != nil {
		return fmt.Errorf("df: %v", err)
	}
	n := a.net
	n.hook(ctx, "mangle", "PREROUTING", "VASLID-TUN-PRE", "I")
	n.hook(ctx, "mangle", "OUTPUT", "VASLID-TUN-OUT", "A") // after the shaper's marks: the routing bits win
	n.hook(ctx, "mangle", "FORWARD", "VASLID-TUN-MSS", "A")
	n.hook(ctx, "mangle", "POSTROUTING", "VASLID-TUN-MSS", "A")
	n.hook(ctx, "nat", "PREROUTING", "VASLID-TUN-NAT", "I")
	n.hook(ctx, "filter", "INPUT", "VASLID-TUN-IN", "I")
	n.hook(ctx, "filter", "FORWARD", "VASLID-TUN-FWD", "I")
	return nil
}

// TunDFTable is the nftables table that lets the relay fragment clients'
// packets inside a tunnel (v1.6.0).
const TunDFTable = "ip vaslid_tun"

// RenderTunnelDF renders the relay's DF-clear table. A client's full-size
// UDP packet (WireGuard, ESP-in-UDP of IKEv2/XAuth/L2TP, QUIC) is up to
// 1500 bytes with DF set (userspace WireGuard, kernel IPsec, Go sockets);
// the tunnel carries 1420 (WireGuard) or 1400 (IPsec). Without this the
// relay drops the packet and answers "fragmentation needed", which many
// access networks (mobile in particular) filter: connected, the exit IP
// shows, but every upload and HTTPS POST stalls (real, session 19, with a
// client MTU that ignores the lowered one of the subscription). Clearing
// DF on the packets entering a tunnel lets the relay fragment them; the
// fragments travel inside the encrypted tunnel (the underlay never carries
// IP fragments) and the exit reassembles them. TCP keeps its MSS clamp, so
// it is not fragmented. The packet also gets a new IP ID from a counter:
// kernel IPsec (ESP-in-UDP) and unconnected UDP sockets send DF packets
// with ID 0, and the exit's reassembly mixes up fragments of different
// packets that share an ID (real: 32 concurrent uploads through an
// IPsec-engine tunnel, ESP integrity errors on the exit, every flow
// stalled). A DF packet is never a fragment, so its ID is free. ("<< 16":
// nft converts the 32-bit counter to network order and writes its first
// two bytes, which are 0 for every value below 65536 without the shift;
// the shift needs kernel 5.6+.) The table is empty-and-removed on a node with no
// relay tunnel. Priority -140: after the iptables mangle marks (-150) and
// before routing (the forward MTU check).
func RenderTunnelDF(specs []contract.TunnelSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s\ndelete table %s\n", TunDFTable, TunDFTable)
	var relay []contract.TunnelSpec
	for _, t := range specs {
		if t.Role == "relay" {
			relay = append(relay, t)
		}
	}
	if len(relay) == 0 {
		return b.String()
	}
	sort.Slice(relay, func(i, j int) bool { return relay[i].Slot < relay[j].Slot })
	fmt.Fprintf(&b, "add table %s\nadd chain %s pre { type filter hook prerouting priority -140; policy accept; }\n", TunDFTable, TunDFTable)
	for _, t := range relay {
		fmt.Fprintf(&b, "add rule %s pre meta mark & 0x%08x == 0x%08x ip frag-off & 0x4000 != 0 ip id set numgen inc mod 65536 << 16 ip frag-off set ip frag-off & 0xbfff\n",
			TunDFTable, tunMarkMaskVal, tunMarkBase|t.Slot)
	}
	return b.String()
}

func (a *Agent) tunDF(ctx context.Context, specs []contract.TunnelSpec) error {
	doc := RenderTunnelDF(specs)
	if doc == a.tun.lastDF {
		return nil
	}
	f, err := os.CreateTemp(a.net.TmpDir, "tundf-*.nft")
	if err != nil {
		return err
	}
	f.WriteString(doc)
	f.Close()
	defer os.Remove(f.Name())
	if out, err := a.Runner.Run(ctx, "nft", "-f", f.Name()); err != nil {
		a.tun.lastDF = ""
		return fmt.Errorf("%v %s", err, lastLines(string(out), 3))
	}
	a.tun.lastDF = doc
	return nil
}

func (a *Agent) tunHooksMissing(ctx context.Context) bool {
	out, err := a.Runner.Run(ctx, "iptables", "-t", "nat", "-S", "PREROUTING")
	return err != nil || !strings.Contains(string(out), "-j VASLID-TUN-NAT")
}

// tunTeardown removes one tunnel completely (interface, table, rules, keys,
// its tracked connections).
func (a *Agent) tunTeardown(ctx context.Context, t contract.TunnelSpec) {
	dev, table, mark := tunIface(t.Slot), strconv.Itoa(tunTable(t.Slot)), tunMark(t.Slot)
	a.Runner.Run(ctx, "ip", "link", "del", dev)
	a.tunCarrierStop(ctx, t.Slot)
	a.Runner.Run(ctx, "ip", "-4", "route", "flush", "table", table)
	for i := 0; i < 3; i++ {
		a.Runner.Run(ctx, "ip", "-4", "rule", "del", "fwmark", mark, "lookup", table)
		a.Runner.Run(ctx, "ip", "-4", "rule", "del", "fwmark", mark, "unreachable")
	}
	os.Remove(filepath.Join(a.tunDir(), dev+".conf"))
	// flows forwarded through it end now (a client reconnects to whatever
	// its configuration says, never through a stale DNAT)
	a.Runner.Run(ctx, "conntrack", "-D", "--mark", mark)
	if t.Role == "relay" {
		a.tunFlushDNAT(ctx, t.IngressIP, t.Ports)
	}
	if c := a.tun.probes[t.Slot]; c != nil {
		c.Close()
		delete(a.tun.probes, t.Slot)
	}
	delete(a.tun.ctr, t.Slot)
}

// tunPortsChanged: the relay ports of old that n does not forward the same
// way (removed, or now to another exit address/port).
func tunPortsChanged(old, n contract.TunnelSpec) []contract.TunnelPort {
	if old.Role != "relay" {
		return nil
	}
	if old.IngressIP != n.IngressIP || old.ExitLocal != n.ExitLocal {
		return old.Ports
	}
	keep := map[contract.TunnelPort]bool{}
	for _, p := range n.Ports {
		keep[contract.TunnelPort{Proto: p.Proto, Ingress: p.Ingress, Exit: p.Exit}] = true
	}
	var out []contract.TunnelPort
	for _, p := range old.Ports {
		if !keep[contract.TunnelPort{Proto: p.Proto, Ingress: p.Ingress, Exit: p.Exit}] {
			out = append(out, p)
		}
	}
	return out
}

// tunFlushDNAT deletes the relay's conntrack entries of ingress ports. The
// relay marks packets (not connections), so "conntrack -D --mark" misses
// its DNAT entries: found on the real relay, a phone's IKE retries kept a
// UDP 500 entry alive that still pointed at the exit of a tunnel that had
// been disabled, while the port's packets now went into another tunnel
// (dropped there: "no answer" until the client gave up).
func (a *Agent) tunFlushDNAT(ctx context.Context, ingress string, ports []contract.TunnelPort) {
	if net.ParseIP(ingress) == nil {
		return
	}
	for _, p := range ports {
		a.Runner.Run(ctx, "conntrack", "-D", "-p", p.Proto, "--orig-dst", ingress, "--orig-port-dst", strconv.Itoa(p.Ingress))
	}
}

// tunSweep removes vt* interfaces and tunnel rules that are not wanted
// (left by a crash, an older state or a restore).
func (a *Agent) tunSweep(ctx context.Context, want map[int]contract.TunnelSpec) {
	links, _ := filepath.Glob(a.Cfg.sys("/sys/class/net/vt*"))
	for _, l := range links {
		name := filepath.Base(l)
		slot, err := strconv.Atoi(strings.TrimPrefix(name, "vt"))
		if err != nil || slot < 1 || slot > tunBenchMax {
			continue
		}
		if _, ok := want[slot]; !ok && slot <= tunMaxSlot {
			a.tunTeardown(ctx, contract.TunnelSpec{Slot: slot})
		}
	}
	units, _ := filepath.Glob(a.Cfg.sys("/etc/systemd/system/vaslid-tuncar-*.service"))
	for _, u := range units {
		slot, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(u), "vaslid-tuncar-"), ".service"))
		if err != nil {
			continue
		}
		if w, ok := want[slot]; !ok || !contract.IsCarrierEngine(w.Engine) {
			a.tunCarrierStop(ctx, slot)
		}
	}
	out, err := a.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || (f[0] != "1300:" && f[0] != "1301:") {
			continue
		}
		for i, x := range f {
			if x == "fwmark" && i+1 < len(f) {
				v, err := strconv.ParseUint(strings.SplitN(f[i+1], "/", 2)[0], 0, 32)
				if err != nil || v&0xf0000000 != tunMarkBase {
					break
				}
				slot := int(v & 0xffff)
				if _, ok := want[slot]; !ok && slot <= tunMaxSlot {
					a.tunTeardown(ctx, contract.TunnelSpec{Slot: slot})
				}
			}
		}
	}
}

func (a *Agent) tunResolve(ctx context.Context, host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(c, "ip4", host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

// ---- health ----

// tunProbeResponders keeps one UDP echo responder per tunnel on its inner
// address (the relay probes the exit's; both run one).
func (a *Agent) tunProbeResponders(want map[int]contract.TunnelSpec) {
	tm := a.tun
	for slot, c := range tm.probes {
		if t, ok := want[slot]; !ok || c.LocalAddr().(*net.UDPAddr).IP.String() != t.InnerLocal {
			c.Close()
			delete(tm.probes, slot)
		}
	}
	for slot, t := range want {
		if tm.probes[slot] != nil {
			continue
		}
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(t.InnerLocal), Port: tunProbePort})
		if err != nil {
			continue // address not up yet: next apply/heal
		}
		tm.probes[slot] = c
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if n >= 8 && n <= 1500 {
					c.WriteToUDP(buf[:n], from)
				}
			}
		}()
	}
}

// tunLoop measures the tunnels every 10 s.
func (a *Agent) tunLoop(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.tunHeal(ctx)
			a.tunCollect(ctx)
		}
	}
}

// tunHeal repairs, every 10 s, an applied tunnel whose interface was
// removed or set down between two state applies (by hand, another tool, a
// network restart): the interface, its address and its routing table come
// back at once instead of at the panel's next recovery. Until then its
// traffic hits the unreachable rule (fail-closed), never another path.
func (a *Agent) tunHeal(ctx context.Context) {
	if a.Cfg.DryRun {
		return
	}
	tm := a.tun
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for _, t := range tm.applied {
		dev := tunIface(t.Slot)
		b, err := os.ReadFile(a.Cfg.sys("/sys/class/net/" + dev + "/flags"))
		if err == nil {
			if f, perr := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 64); perr == nil && f&1 == 1 {
				continue // IFF_UP
			}
		}
		var herr error
		switch t.Engine {
		case contract.TunnelWireGuard, contract.TunnelWGReality, contract.TunnelWGHysteria:
			herr = a.tunWireGuard(ctx, t)
		case contract.TunnelIPsec:
			herr = a.tunXFRM(ctx, t, DetectMainIface(ctx, a.Runner))
		}
		if herr == nil {
			herr = a.tunRouting(ctx, t)
		}
		if a.Log != nil {
			a.Log.Warn("tunnel interface was missing or down: repaired", "tunnel", t.ID, "iface", dev, "err", herr)
		}
		if s := tm.status[t.ID]; s != nil {
			s.Repairs++
		}
	}
	// the IPsec engine's daemon holds its connections in memory: after a
	// restart (crash, upgrade of strongSwan) they are loaded again
	var swanSpecs []contract.TunnelSpec
	for _, t := range tm.applied {
		if t.Engine == contract.TunnelIPsec {
			swanSpecs = append(swanSpecs, t)
		}
	}
	if tm.bench != nil {
		swanSpecs = append(swanSpecs, *tm.bench)
	}
	if len(swanSpecs) > 0 && !a.tunSwanComplete(swanSpecs) {
		err := a.tunSwan(ctx, swanSpecs)
		if a.Log != nil {
			a.Log.Warn("tunnel IKE daemon had lost its tunnels: loaded again", "err", err)
		}
	}
}

// tunCollect refreshes the tunnels' measurements (every 10 s from Loop).
func (a *Agent) tunCollect(ctx context.Context) {
	tm := a.tun
	tm.mu.Lock()
	specs := make([]contract.TunnelSpec, 0, len(tm.applied))
	for _, t := range tm.applied {
		specs = append(specs, t)
	}
	tm.mu.Unlock()
	now := time.Now()
	for _, t := range specs {
		dev := tunIface(t.Slot)
		upd := contract.TunnelStatus{HandshakeAge: -1}
		_, err := os.Stat(a.Cfg.sys("/sys/class/net/" + dev))
		upd.Up = err == nil
		rx := readUint(a.Cfg.sys("/sys/class/net/" + dev + "/statistics/rx_bytes"))
		tx := readUint(a.Cfg.sys("/sys/class/net/" + dev + "/statistics/tx_bytes"))
		upd.RxBytes, upd.TxBytes = rx, tx
		if contract.IsWGEngine(t.Engine) {
			if out, err := a.Runner.Run(ctx, "wg", "show", dev, "latest-handshakes"); err == nil {
				for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
					if f := strings.Fields(l); len(f) == 2 {
						if ts, _ := strconv.ParseInt(f[1], 10, 64); ts > 0 {
							upd.HandshakeAge = now.Unix() - ts
						}
					}
				}
			}
		} else {
			upd.HandshakeAge = a.tunSwanAge(ctx, t)
		}
		var probe *[3]float64
		if t.Role == "relay" && upd.Up {
			rtt, jit, loss := tunProbe(t.InnerLocal, t.InnerPeer, 10, 50*time.Millisecond)
			probe = &[3]float64{rtt, jit, loss}
		}
		if out, err := a.Runner.Run(ctx, "conntrack", "-C", "--mark", tunMark(t.Slot)); err == nil {
			upd.Conns, _ = strconv.Atoi(strings.TrimSpace(string(out)))
		}
		var egress string
		check := t.Role == "exit" && t.EchoURL != "" && now.Sub(tm.egressAt(t.Slot)) >= time.Minute
		if check {
			egress = tunEgress(ctx, t.ExitLocal, t.EchoURL)
		}
		tm.mu.Lock()
		s := tm.status[t.ID]
		if s != nil {
			prev := tm.ctr[t.Slot]
			if prev[2] > 0 && uint64(now.Unix()) > prev[2] && rx >= prev[0] && tx >= prev[1] {
				dt := uint64(now.Unix()) - prev[2]
				s.RxRate, s.TxRate = (rx-prev[0])/dt, (tx-prev[1])/dt
			}
			tm.ctr[t.Slot] = [3]uint64{rx, tx, uint64(now.Unix())}
			s.Up = s.Up && upd.Up
			s.RxBytes, s.TxBytes, s.HandshakeAge, s.Conns = rx, tx, upd.HandshakeAge, upd.Conns
			if probe != nil {
				s.RTTms, s.JitterMs, s.Loss, s.ProbeAt = probe[0], probe[1], probe[2], now.Unix()
			}
			if check {
				tm.egress[t.Slot] = now
				s.Egress, s.EgressAt = egress, now.Unix()
			}
		}
		tm.mu.Unlock()
	}
}

func (tm *tunnelMgr) egressAt(slot int) time.Time {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.egress[slot]
}

// tunStatus is the Status.Tunnels list.
func (a *Agent) tunStatus() []contract.TunnelStatus {
	tm := a.tun
	tm.mu.Lock()
	defer tm.mu.Unlock()
	out := make([]contract.TunnelStatus, 0, len(tm.status))
	for _, s := range tm.status {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// tunProbe sends n UDP packets to the peer's echo responder through the
// tunnel and returns the mean RTT and jitter (ms) and the loss (0..1).
func tunProbe(local, peer string, n int, gap time.Duration) (rtt, jitter, loss float64) {
	return tunProbePortN(local, peer, tunProbePort, n, gap)
}

// tunProbePortN probes the echo responder on the given port.
func tunProbePortN(local, peer string, port, n int, gap time.Duration) (rtt, jitter, loss float64) {
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(local)}, &net.UDPAddr{IP: net.ParseIP(peer), Port: port})
	if err != nil {
		return 0, 0, 1
	}
	defer c.Close()
	sent := map[uint64]time.Time{}
	var rtts []float64
	done := make(chan struct{})
	var mu sync.Mutex
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		for {
			c.SetReadDeadline(time.Now().Add(gap*time.Duration(n) + time.Second))
			k, err := c.Read(buf)
			if err != nil {
				return
			}
			if k < 8 {
				continue
			}
			seq := uint64(0)
			for i := 0; i < 8; i++ {
				seq = seq<<8 | uint64(buf[i])
			}
			mu.Lock()
			if t0, ok := sent[seq]; ok {
				rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000)
				delete(sent, seq)
			}
			got := len(rtts)
			mu.Unlock()
			if got == n {
				return
			}
		}
	}()
	pkt := make([]byte, 64)
	for i := 0; i < n; i++ {
		seq := uint64(time.Now().UnixNano())<<8 | uint64(i)
		for j := 0; j < 8; j++ {
			pkt[j] = byte(seq >> (56 - 8*j))
		}
		mu.Lock()
		sent[seq] = time.Now()
		mu.Unlock()
		c.Write(pkt)
		time.Sleep(gap)
	}
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(rtts) == 0 {
		return 0, 0, 1
	}
	var sum, jsum float64
	for i, r := range rtts {
		sum += r
		if i > 0 {
			d := r - rtts[i-1]
			if d < 0 {
				d = -d
			}
			jsum += d
		}
	}
	rtt = sum / float64(len(rtts))
	if len(rtts) > 1 {
		jitter = jsum / float64(len(rtts)-1)
	}
	return rtt, jitter, float64(n-len(rtts)) / float64(n)
}

// tunEgress asks the echo service which public address traffic sent from
// local appears with (the exit IP verification).
func tunEgress(ctx context.Context, local, url string) string {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}, Timeout: 8 * time.Second}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: d.DialContext, Proxy: nil, DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := cl.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	ip := net.ParseIP(strings.TrimSpace(string(b)))
	if resp.StatusCode != 200 || ip == nil {
		return ""
	}
	return ip.String()
}

func readUint(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v
}
