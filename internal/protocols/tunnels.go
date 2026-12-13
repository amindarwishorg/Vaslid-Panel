package protocols

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Relay tunnels (v1.4.0): which ports of an exit IP a tunnel carries, the
// node state of both sides and the endpoint clients dial (docs/tunnel.md).

// TunnelView is the tunnels part of a snapshot.
type TunnelView struct {
	Tunnels []*store.Tunnel
	Nodes   map[int64]*store.Node
	byIP    map[int64]*store.Tunnel
	EchoURL string // the panel's address echo (exit IP verification)
}

// LoadTunnels reads the tunnels and the nodes they join.
func LoadTunnels(ctx context.Context, s *store.Store, echoURL string) (*TunnelView, error) {
	ts, err := s.ListTunnels(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	v := &TunnelView{Tunnels: ts, Nodes: map[int64]*store.Node{}, byIP: map[int64]*store.Tunnel{}, EchoURL: echoURL}
	for _, n := range nodes {
		v.Nodes[n.ID] = n
	}
	for _, t := range ts {
		v.byIP[t.ExitIPID] = t
	}
	return v, nil
}

// ipsecFamily: protocols served by the node's IKE daemon on UDP 500/4500.
func ipsecFamily(p string) bool {
	return p == contract.ProtoIKEv2 || p == contract.ProtoIPsec || p == contract.ProtoL2TP
}

// TunnelExitPorts lists the (protocol, port) pairs of the exit IP's cores
// the tunnel carries (scope all: every core of the IP; selected: the
// tunnel's cores). Shadowsocks gets TCP and UDP; the IKE daemon's
// protocols share UDP 500/4500.
func TunnelExitPorts(t *store.Tunnel, cores []*store.Core, ipv *IPView, hosts []*store.Host) []store.TunnelPort {
	pick := map[int64]bool{}
	for _, c := range t.CoreIDs {
		pick[c] = true
	}
	seen := map[string]bool{}
	var out []store.TunnelPort
	add := func(proto string, port int, kind string) {
		k := fmt.Sprintf("%s/%d", proto, port)
		if port < 1 || port > 65535 || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, store.TunnelPort{Proto: proto, IngressPort: port, ExitPort: port, Kind: kind})
	}
	ipsecHost := map[int64]bool{} // core -> has a host on this IP
	for _, h := range hosts {
		if h.IPID != nil && *h.IPID == t.ExitIPID && !h.Disabled {
			ipsecHost[h.CoreID] = true
		}
	}
	for _, c := range cores {
		if t.Scope == "selected" && !pick[c.ID] {
			continue
		}
		on := false
		for _, cn := range c.Nodes {
			if cn.NodeID == t.ExitNodeID {
				on = true
			}
		}
		if !on {
			continue
		}
		ip := ipv.EffectiveIP(c.ID, t.ExitNodeID)
		mine := ip != nil && ip.ID == t.ExitIPID
		switch {
		case c.Protocol == contract.ProtoXray:
			if !mine {
				continue
			}
			for _, ib := range c.Inbounds {
				add("tcp", ib.Port, "xray")
				if ib.Protocol == "shadowsocks" {
					add("udp", ib.Port, "xray")
				}
			}
		case c.Protocol == contract.ProtoHysteria2:
			if !mine {
				continue
			}
			var hc HysteriaConfig
			json.Unmarshal(c.Config, &hc)
			add("udp", hc.Port, "hysteria2")
		case c.Protocol == contract.ProtoWireGuard:
			if !mine {
				continue
			}
			var wc WireGuardConfig
			json.Unmarshal(c.Config, &wc)
			add("udp", wc.Port, "wireguard")
		case ipsecFamily(c.Protocol):
			// the daemon is shared; the session's address picks the IP.
			// Not through the IPsec engine: what its XFRM interface
			// decrypts is checked against policies of that interface only,
			// so the node's client SAs would be refused (XfrmInNoPols, found
			// on the real exit); those clients stay direct.
			if (mine || ipsecHost[c.ID]) && (t.Engine != contract.TunnelIPsec || t.ExitIPsecClients) {
				add("udp", 500, "ipsec")
				add("udp", 4500, "ipsec")
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExitPort != out[j].ExitPort {
			return out[i].ExitPort < out[j].ExitPort
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

// MarkTunnelIPsecClients sets t.ExitIPsecClients: an IPsec-engine tunnel
// carries the exit's IPsec clients only in strict mode (their SAs are bound
// to the tunnel's XFRM interface, which a direct client never reaches) and
// with an exit agent that binds them (v1.5.0). Older agents and fallback
// mode keep the v1.4 behaviour: the IPsec protocols are not carried and
// the panel lists them as such.
func MarkTunnelIPsecClients(t *store.Tunnel, exit *store.Node) {
	t.ExitIPsecClients = t.Engine == contract.TunnelIPsec && t.Mode == "strict" && exit != nil &&
		NodeHasFeature(exit, contract.FeatureTunIPsecClients)
}

// TunnelNotCarried lists the protocols of the exit IP's cores that the
// tunnel does not carry (their hosts stay direct): IKEv2/XAuth/L2TP with
// the IPsec engine.
func TunnelNotCarried(t *store.Tunnel, cores []*store.Core, ipv *IPView, hosts []*store.Host) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cores {
		on := false
		for _, cn := range c.Nodes {
			if cn.NodeID == t.ExitNodeID {
				on = true
			}
		}
		ip := ipv.EffectiveIP(c.ID, t.ExitNodeID)
		mine := on && ip != nil && ip.ID == t.ExitIPID
		if !mine {
			for _, h := range hosts {
				if h.IPID != nil && *h.IPID == t.ExitIPID && h.CoreID == c.ID && !h.Disabled {
					mine = on
				}
			}
		}
		if !mine || seen[c.Protocol] {
			continue
		}
		if ipsecFamily(c.Protocol) && t.Engine == contract.TunnelIPsec && !t.ExitIPsecClients {
			seen[c.Protocol] = true
			out = append(out, c.Protocol)
		}
	}
	sort.Strings(out)
	return out
}

// AssignTunnelPorts gives every exit port an ingress port on the relay:
// the same number when it is free there, the previous assignment when
// there was one, else (not for IPsec, whose clients cannot change ports)
// the next free port from 20000. Returns the ports and the exit ports that
// could not be placed.
//
// An Xray exit port carried over both TCP and UDP (Shadowsocks: one port
// for both) gets one ingress number for both protocols: a client sends its
// UDP to the port of the link (v1.7.0: found by the endpoint matrix; with
// the TCP port taken on the relay the two were placed apart and
// Shadowsocks UDP and DNS were lost). An earlier split assignment is
// replaced by a common one.
func AssignTunnelPorts(want []store.TunnelPort, prev []store.TunnelPort, used map[string]bool) ([]store.TunnelPort, []string) {
	before := map[string]int{}
	for _, p := range prev {
		before[fmt.Sprintf("%s/%d", p.Proto, p.ExitPort)] = p.IngressPort
	}
	taken := func(proto string, port int) bool { return used[fmt.Sprintf("%d/%s", port, proto)] }
	mark := func(proto string, port int) { used[fmt.Sprintf("%d/%s", port, proto)] = true }
	// exit ports wanted over both protocols by the same Xray service
	both := map[int]bool{}
	{
		have := map[string]bool{}
		for _, p := range want {
			if p.Kind == "xray" {
				have[fmt.Sprintf("%s/%d", p.Proto, p.ExitPort)] = true
			}
		}
		for _, p := range want {
			if p.Kind == "xray" && have[fmt.Sprintf("tcp/%d", p.ExitPort)] && have[fmt.Sprintf("udp/%d", p.ExitPort)] {
				both[p.ExitPort] = true
			}
		}
	}
	free := func(protos []string, port int) bool {
		for _, pr := range protos {
			if taken(pr, port) {
				return false
			}
		}
		return true
	}
	placed := map[int]int{} // paired exit port -> common ingress port
	var out []store.TunnelPort
	var skipped []string
	for _, p := range want {
		k := fmt.Sprintf("%s/%d", p.Proto, p.ExitPort)
		protos := []string{p.Proto}
		pair := p.Kind == "xray" && both[p.ExitPort]
		port := 0
		if pair {
			if c, ok := placed[p.ExitPort]; ok {
				p.IngressPort = c
				out = append(out, p)
				continue
			}
			protos = []string{"tcp", "udp"}
			bt, okT := before[fmt.Sprintf("tcp/%d", p.ExitPort)]
			bu, okU := before[fmt.Sprintf("udp/%d", p.ExitPort)]
			switch {
			case okT && okU && bt == bu && free(protos, bt):
				port = bt
			case okT && free(protos, bt):
				port = bt // keep the TCP port: the links' port stays
			}
		} else if b, ok := before[k]; ok && !taken(p.Proto, b) {
			port = b
		}
		if port == 0 && free(protos, p.ExitPort) {
			port = p.ExitPort
		}
		if port == 0 && p.Kind != "ipsec" {
			for c := 20000; c < 40000; c++ {
				if free(protos, c) {
					port = c
					break
				}
			}
		}
		if port == 0 {
			skipped = append(skipped, k)
			continue
		}
		for _, pr := range protos {
			mark(pr, port)
		}
		if pair {
			placed[p.ExitPort] = port
		}
		p.IngressPort = port
		out = append(out, p)
	}
	return out, skipped
}

// tunnelInner returns the relay and exit inner addresses of a slot (a /30
// of 100.100.0.0/16).
func tunnelInner(slot int) (string, string) {
	b := slot * 4
	return fmt.Sprintf("100.100.%d.%d", b/256, b%256+1), fmt.Sprintf("100.100.%d.%d", b/256, b%256+2)
}

// RelayIngressIP is the relay's local address clients dial (DNAT match).
func RelayIngressIP(t *store.Tunnel, relay *store.Node) string {
	if t.IngressIP != "" {
		return t.IngressIP
	}
	if relay != nil && net.ParseIP(relay.PublicIP) != nil {
		return relay.PublicIP
	}
	if relay != nil && net.ParseIP(relay.Address) != nil {
		return relay.Address
	}
	return ""
}

// TunnelEndpoint is the address clients dial for a tunnel.
func TunnelEndpoint(t *store.Tunnel, relay *store.Node) string {
	if t.IngressDomain != "" {
		return t.IngressDomain
	}
	if t.IngressIP != "" {
		return t.IngressIP
	}
	if relay != nil {
		return relay.Address
	}
	return ""
}

// nodePublic is the address the other side of a tunnel reaches a node at.
func (sn *Snapshot) nodePublic(n *store.Node) string {
	if ip := sn.IPs.MainIP(n.ID); ip != nil && net.ParseIP(ip.PublicIP) != nil {
		return ip.PublicIP
	}
	if net.ParseIP(n.Address) != nil {
		return n.Address
	}
	if net.ParseIP(n.PublicIP) != nil && !net.ParseIP(n.PublicIP).IsPrivate() {
		return n.PublicIP
	}
	return n.Address
}

// TunnelCarries: the tunnel is in the node states (enabled, both nodes
// have the feature, the exit IP has a local address).
func (sn *Snapshot) tunnelSpecs(nodeID int64) []contract.TunnelSpec {
	if sn.Tun == nil {
		return nil
	}
	var out []contract.TunnelSpec
	for _, t := range sn.Tun.Tunnels {
		if !t.Enabled || (t.RelayNodeID != nodeID && t.ExitNodeID != nodeID) {
			continue
		}
		relay, exit := sn.Tun.Nodes[t.RelayNodeID], sn.Tun.Nodes[t.ExitNodeID]
		ip := sn.IPs.byID[t.ExitIPID]
		if relay == nil || exit == nil || ip == nil || !NodeHasFeature(relay, contract.FeatureTunnel) || !NodeHasFeature(exit, contract.FeatureTunnel) {
			continue
		}
		if contract.IsCarrierEngine(t.Engine) && (!NodeHasFeature(relay, contract.FeatureTunnelCarriers) || !NodeHasFeature(exit, contract.FeatureTunnelCarriers) || !t.Keys.HasCarrier()) {
			continue // both agents must run the carrier (v1.6.0)
		}
		local := ip.LocalIP
		if local == "" {
			local = ip.PublicIP
		}
		rin, ein := tunnelInner(t.Slot)
		spec := contract.TunnelSpec{ID: t.ID, Slot: t.Slot, Version: t.ConfigVersion, Engine: t.Engine, Port: t.Port, ExitLocal: local}
		for _, p := range t.Ports {
			spec.Ports = append(spec.Ports, contract.TunnelPort{Proto: p.Proto, Ingress: p.IngressPort, Exit: p.ExitPort, Kernel: p.Kind == "wireguard"})
		}
		ids := [2]string{fmt.Sprintf("relay-%d.tunnel.vaslid", t.Slot), fmt.Sprintf("exit-%d.tunnel.vaslid", t.Slot)}
		spec.MTU = TunnelInnerMTU(t.Engine)
		if t.Engine == contract.TunnelIPsec {
			spec.PSK = t.Keys.IPsecPSK
		} else {
			spec.PSK = t.Keys.WGPSK
		}
		if nodeID == t.RelayNodeID {
			spec.Role, spec.PeerAddr, spec.InnerLocal, spec.InnerPeer = "relay", sn.nodePublic(exit), rin, ein
			spec.IngressIP = RelayIngressIP(t, relay)
			spec.PrivateKey, spec.PeerPublicKey = t.Keys.RelayPriv, t.Keys.ExitPub()
			spec.LocalID, spec.PeerID = ids[0], ids[1]
		} else {
			spec.Role, spec.PeerAddr, spec.InnerLocal, spec.InnerPeer = "exit", sn.nodePublic(relay), ein, rin
			spec.PrivateKey, spec.PeerPublicKey = t.Keys.ExitPriv, t.Keys.RelayPub()
			spec.LocalID, spec.PeerID = ids[1], ids[0]
			spec.Strict = t.Mode == "strict" && t.ActivatedAt != nil
			spec.EchoURL = sn.Tun.EchoURL
		}
		if t.Engine == contract.TunnelIPsec {
			spec.PrivateKey, spec.PeerPublicKey = "", ""
		}
		if contract.IsCarrierEngine(t.Engine) {
			spec.Carrier = carrierSpec(t, spec.Role)
			// v1.7.0: framed wg-reality when both agents run the framer
			spec.Carrier.Framed = t.Engine == contract.TunnelWGReality &&
				NodeHasFeature(relay, contract.FeatureTunnelFramed) && NodeHasFeature(exit, contract.FeatureTunnelFramed)
		}
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// carrierSpec is one side's transport of a carrier engine: only the
// secrets that side needs (the relay never gets the REALITY private key or
// the Hysteria2 certificate key).
func carrierSpec(t *store.Tunnel, role string) *contract.TunnelCarrier {
	c := &contract.TunnelCarrier{Port: t.Port, LocalPort: t.Port + 2000, WGPort: t.Port}
	switch t.Engine {
	case contract.TunnelWGReality:
		c.UUID, c.ShortID, c.ServerName = t.Keys.XUUID, t.Keys.ShortID, DefaultRealitySNI
		if role == "exit" {
			c.RealityPriv = t.Keys.RealityPriv
		} else {
			c.RealityPub = t.Keys.RealityPub()
		}
	case contract.TunnelWGHysteria:
		c.Port = t.Port + 1000
		c.Password, c.Obfs = t.Keys.HyPassword, t.Keys.HyObfs
		if role == "exit" {
			c.CertPEM, c.KeyPEM = t.Keys.HyCertPEM, t.Keys.HyKeyPEM
		} else {
			c.CertSHA256 = t.Keys.HyCertSHA256()
		}
	}
	return c
}

// TunnelRoutes reports whether clients are sent to the relay: the tunnel
// is enabled and was healthy once; in fallback mode only while it carries
// traffic.
func TunnelRoutes(t *store.Tunnel) bool {
	if t == nil || !t.Enabled || t.ActivatedAt == nil || len(t.Ports) == 0 {
		return false
	}
	if t.Mode == "fallback" {
		return t.Status == store.TunActive || t.Status == store.TunDegraded || t.Status == store.TunRecovering
	}
	return true
}

// HostIP is the pool IP a host's clients dial (nil when unknown).
func (v *TunnelView) hostIP(h *store.Host, cores map[int64]*store.Core, ipv *IPView) (int64, int64) {
	if h.NodeID == nil {
		return 0, 0
	}
	if h.IPID != nil {
		return *h.IPID, *h.NodeID
	}
	if ip := ipv.EffectiveIP(h.CoreID, *h.NodeID); ip != nil {
		return ip.ID, *h.NodeID
	}
	return 0, 0
}

// TunnelInnerMTU is the MTU of a tunnel interface (underlay 1500).
func TunnelInnerMTU(engine string) int {
	switch engine {
	case contract.TunnelIPsec:
		return 1400
	case contract.TunnelWGHysteria:
		// a WireGuard packet travels as one UDP message in QUIC: kept
		// close to one QUIC datagram (Hysteria2 fragments bigger ones)
		return 1280
	}
	return 1420
}

// wgOverhead: IPv4 + UDP + WireGuard header and tag of a client packet.
const wgOverhead = 20 + 8 + 32

// IPsecOverhead: IPv4 + UDP (NAT-T) + the largest ESP overhead of the
// proposals Vaslid cores offer (AES-CBC: SPI/sequence 8, IV 16, padding and
// trailer up to 17, HMAC-SHA2-256-128 ICV 16 = 57; AES-GCM needs less),
// rounded up to keep the inner MTU a multiple of 4.
const IPsecOverhead = 20 + 8 + 60

// ApplyToHosts returns the hosts with the endpoints of tunnelled IPs
// replaced by the relay's (copies; the stored hosts are unchanged). The
// TLS name, REALITY target, IKE remote ID and credentials stay those of
// the exit IP; only the address and port the client dials change.
func (v *TunnelView) ApplyToHosts(hosts []*store.Host, cores map[int64]*store.Core, ipv *IPView) []*store.Host {
	if v == nil || len(v.Tunnels) == 0 {
		return hosts
	}
	out := make([]*store.Host, 0, len(hosts))
	for _, h := range hosts {
		ipID, nodeID := v.hostIP(h, cores, ipv)
		t := v.byIP[ipID]
		if t == nil || t.ExitNodeID != nodeID || !TunnelRoutes(t) {
			out = append(out, h)
			continue
		}
		c := cores[h.CoreID]
		if c == nil {
			out = append(out, h)
			continue
		}
		proto, port := "", 0
		switch {
		case c.Protocol == contract.ProtoXray:
			for _, ib := range c.Inbounds {
				if h.InboundID != nil && ib.ID == *h.InboundID {
					proto, port = "tcp", ib.Port
				}
			}
		case c.Protocol == contract.ProtoHysteria2:
			var hc HysteriaConfig
			json.Unmarshal(c.Config, &hc)
			proto, port = "udp", hc.Port
		case c.Protocol == contract.ProtoWireGuard:
			var wc WireGuardConfig
			json.Unmarshal(c.Config, &wc)
			proto, port = "udp", wc.Port
		case ipsecFamily(c.Protocol):
			proto, port = "udp", 500
		}
		in := 0
		for _, p := range t.Ports {
			if p.Proto == proto && p.ExitPort == port {
				in = p.IngressPort
			}
		}
		if in == 0 {
			out = append(out, h) // not carried (e.g. IPsec ports taken on the relay): direct
			continue
		}
		hc := *h
		orig := h.Address
		hc.Address = TunnelEndpoint(t, v.Nodes[t.RelayNodeID])
		hc.TunnelID = t.ID
		if c.Protocol == contract.ProtoXray {
			p := int64(in)
			hc.Port = &p
			// a TLS client takes its server name from the address when none is
			// set: keep the exit IP's name
			if hc.SNI == "" && isDomain(orig) {
				for _, ib := range c.Inbounds {
					if h.InboundID != nil && ib.ID == *h.InboundID && ib.Config.SNI == "" && ib.Security == "tls" {
						hc.SNI = orig
					}
					if h.InboundID != nil && ib.ID == *h.InboundID && hc.HostHeader == "" && ib.Config.HostHeader == "" && (ib.Transport == "ws" || ib.Transport == "httpupgrade") {
						hc.HostHeader = orig
					}
				}
			}
		} else {
			hc.TunnelPort = in
			// a full-size WireGuard client packet (1420 + 60) does not fit
			// through the tunnel (1420/1400) and would be fragmented on the
			// relay; fragments are lost on many client networks (measured:
			// the app's WireGuard through the relay connected but no HTTPS
			// completed). The client MTU is lowered so its packets fit.
			if c.Protocol == contract.ProtoWireGuard {
				hc.TunnelMTU = TunnelInnerMTU(t.Engine) - wgOverhead
			}
			// v1.5.0, the same for IPsec clients: a 1400-byte inner packet
			// becomes ~1460–1485 bytes of ESP-in-UDP, more than the tunnel
			// carries (real: the relay answered "fragmentation needed";
			// without ICMP on the client's network large packets are lost)
			if c.Protocol == contract.ProtoIKEv2 || c.Protocol == contract.ProtoIPsec || c.Protocol == contract.ProtoL2TP {
				hc.TunnelMTU = TunnelInnerMTU(t.Engine) - IPsecOverhead
			}
			if c.Protocol == contract.ProtoHysteria2 && hc.SNI == "" && isDomain(orig) {
				hc.SNI = orig
			}
		}
		out = append(out, &hc)
	}
	return out
}

// PanelEchoURL is the panel's address echo endpoint (GET /api/echo-ip).
func PanelEchoURL(ctx context.Context, s *store.Store) string {
	d := s.Setting(ctx, store.SetPanelDomain)
	if d == "" {
		d = s.Setting(ctx, store.SetPanelPublicIP)
	}
	if d == "" {
		return ""
	}
	p := s.Setting(ctx, store.SetPanelPort)
	if p == "" || p == "443" {
		return "https://" + d + "/api/echo-ip"
	}
	return "https://" + net.JoinHostPort(d, p) + "/api/echo-ip"
}
