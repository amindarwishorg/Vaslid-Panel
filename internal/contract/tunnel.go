package contract

// Tunnels (v1.4.0, agent feature "tunnel"): a relay server forwards the
// cores of one exit IP through an encrypted L3 tunnel to the exit node.
//
//	client → relay ingress (IP:port) ─DNAT→ tunnel ─→ exit IP's local address → core
//	core's internet egress: the exit IP itself (unchanged, never the tunnel)
//
// The relay keeps the client's source address (no SNAT), so the exit node
// sees the real client (device limits, sessions, IPsec NAT-T). Replies of
// connections that came in through the tunnel are marked (connmark) on the
// exit node and routed back into the tunnel; everything else on the exit
// node — the users' internet traffic included — never enters it. Both sides
// route the marked traffic through a table whose only route is the tunnel
// interface and an "unreachable" rule right after it: when the interface is
// gone nothing leaks to another path (fail-closed).
//
// The relay forwards only the listed (protocol, port) pairs of its ingress
// address to the one exit address of the tunnel; its FORWARD chain drops
// everything else in and out of the tunnel interface (no open relay).

// Tunnel engines.
const (
	TunnelWireGuard = "wireguard" // kernel WireGuard (ChaCha20-Poly1305, UDP)
	TunnelIPsec     = "ipsec"     // IKEv2 + ESP (AES-GCM), route-based (XFRM interface), UDP-encapsulated
	// v1.6.0 carrier engines: the same kernel WireGuard tunnel (L3, keys,
	// replay protection, fail-closed routing, real client address on the
	// exit) carried between relay and exit by another transport:
	TunnelWGReality  = "wg-reality"   // Xray VLESS + REALITY over TCP (looks like TLS to ServerName; works with UDP blocked)
	TunnelWGHysteria = "wg-hysteria2" // Hysteria2 (QUIC, Salamander obfuscation, pinned certificate; for lossy links)
)

// IsCarrierEngine: the engine is WireGuard carried by Xray or Hysteria2.
func IsCarrierEngine(e string) bool { return e == TunnelWGReality || e == TunnelWGHysteria }

// IsWGEngine: the tunnel interface is kernel WireGuard.
func IsWGEngine(e string) bool { return e == TunnelWireGuard || IsCarrierEngine(e) }

// FeatureTunnelCarriers: the agent runs the carrier engines (v1.6.0).
const FeatureTunnelCarriers = "tunnel_carriers"

// TunnelCarrier is the transport of a carrier engine (TunnelSpec.Carrier).
// The exit listens on Port of its management address (TCP for REALITY, UDP
// for Hysteria2) and forwards only to its own WireGuard port (WGPort on
// 127.0.0.1); the relay's WireGuard sends to 127.0.0.1:LocalPort, where
// the carrier client listens.
type TunnelCarrier struct {
	Port      int `json:"port"`
	LocalPort int `json:"local_port"`
	WGPort    int `json:"wg_port"`
	// REALITY: one VLESS client id; the exit has the private key, the relay
	// the public key; ShortID and ServerName (the TLS site it looks like).
	UUID        string `json:"uuid,omitempty"`
	RealityPriv string `json:"reality_private_key,omitempty"`
	RealityPub  string `json:"reality_public_key,omitempty"`
	ShortID     string `json:"short_id,omitempty"`
	ServerName  string `json:"server_name,omitempty"`
	// Hysteria2: password, Salamander obfuscation password; the exit has
	// the certificate and key, the relay pins the certificate's SHA-256.
	Password   string `json:"password,omitempty"`
	Obfs       string `json:"obfs,omitempty"`
	CertPEM    string `json:"cert_pem,omitempty"`
	KeyPEM     string `json:"key_pem,omitempty"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
	// Framed (v1.7.0, wg-reality): WireGuard datagrams cross Xray as a
	// framed TCP stream (agent tunframe), not through Xray's UDP inbound
	// (16 KiB discard-on-overflow pipe: packet loss on the upload).
	// Relay: tunframe udp+tcp 127.0.0.1:LocalPort; exit: tunframe tcp
	// 127.0.0.1:LocalPort → udp 127.0.0.1:WGPort. Set only when both agents
	// have FeatureTunnelFramed.
	Framed bool `json:"framed,omitempty"`
}

// FeatureTunnelFramed: the agent runs framed wg-reality carriers (v1.7.0).
const FeatureTunnelFramed = "tunnel_framed"

// FeatureTunnel: the agent runs TunnelSpecs (both sides).
const FeatureTunnel = "tunnel"

// TunnelSpec is one side of a tunnel (NodeState.Tunnels).
type TunnelSpec struct {
	ID      int64  `json:"id"`
	Slot    int    `json:"slot"`    // 1..16000: interface vt<slot>, mark 0x4000<slot>, table 3000+slot
	Version int64  `json:"version"` // config version (keys, ports, engine)
	Role    string `json:"role"`    // relay | exit
	Engine  string `json:"engine"`
	// Underlay: the exit listens on Port (WireGuard) of its management
	// address; the relay dials PeerAddr:Port. IPsec uses the tunnel
	// daemon's own ports (TunnelIKEPort/TunnelNATTPort) on both sides.
	PeerAddr string `json:"peer_addr"`
	Port     int    `json:"port"`
	// Keys (sealed in the panel database). WireGuard: PrivateKey,
	// PeerPublicKey, PSK (preshared key). IPsec: PSK (IKE auth), LocalID,
	// PeerID.
	PrivateKey    string `json:"private_key,omitempty"`
	PeerPublicKey string `json:"peer_public_key,omitempty"`
	PSK           string `json:"psk,omitempty"`
	LocalID       string `json:"local_id,omitempty"`
	PeerID        string `json:"peer_id,omitempty"`
	MTU           int    `json:"mtu"`
	// Inner addresses (/30 of 100.100.0.0/16) for health probes.
	InnerLocal string `json:"inner_local"`
	InnerPeer  string `json:"inner_peer"`
	// ExitLocal: the exit IP's local address (the DNAT target and, on the
	// exit side, the only destination accepted from the tunnel).
	ExitLocal string `json:"exit_local"`
	// IngressIP: relay side, the local address clients dial.
	IngressIP string       `json:"ingress_ip,omitempty"`
	Ports     []TunnelPort `json:"ports"`
	// Strict (exit side): the forwarded ports of ExitLocal accept only
	// connections from the tunnel (direct access refused; old configs
	// cannot bypass the tunnel). Off while the tunnel is being activated
	// and in fallback mode.
	Strict bool `json:"strict,omitempty"`
	// EchoURL (exit side): an address echo service the exit IP's egress is
	// checked against (the panel's /api/echo-ip).
	EchoURL string `json:"echo_url,omitempty"`
	// Carrier: the transport of a carrier engine (v1.6.0).
	Carrier *TunnelCarrier `json:"carrier,omitempty"`
}

// TunnelPort is a forwarded (protocol, port): clients dial Ingress on the
// relay, the exit's core listens on Exit.
type TunnelPort struct {
	Proto   string `json:"proto"` // tcp | udp
	Ingress int    `json:"ingress"`
	Exit    int    `json:"exit"`
	// Kernel: the exit's server answers from the kernel with a source the
	// route chooses (WireGuard); the exit routes its replies by source port.
	Kernel bool `json:"kernel,omitempty"`
}

// TunnelStatus is what an agent reports for one side (Status.Tunnels).
type TunnelStatus struct {
	ID      int64  `json:"id"`
	Version int64  `json:"version"` // applied config version
	Role    string `json:"role"`
	Engine  string `json:"engine"`
	Up      bool   `json:"up"`              // interface and rules in place
	Error   string `json:"error,omitempty"` // apply/probe failure
	// HandshakeAge: seconds since the last handshake (WireGuard) or since
	// the IKE SA was established (IPsec); -1 = none.
	HandshakeAge int64 `json:"handshake_age"`
	// Probe through the tunnel (relay side, every 10 s, 10 packets).
	RTTms    float64 `json:"rtt_ms"`
	JitterMs float64 `json:"jitter_ms"`
	Loss     float64 `json:"loss"` // 0..1
	ProbeAt  int64   `json:"probe_at,omitempty"`
	// Interface counters (infrastructure traffic, never billed to users).
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
	RxRate  uint64 `json:"rx_rate"`
	TxRate  uint64 `json:"tx_rate"`
	// Exit side: the public address seen by EchoURL for traffic sent from
	// ExitLocal, and when (checked every 60 s).
	Egress   string `json:"egress,omitempty"`
	EgressAt int64  `json:"egress_at,omitempty"`
	// Connections currently forwarded (relay: conntrack entries to the exit).
	Conns int `json:"conns"`
	// Repairs: times the agent found the interface missing or down and
	// brought it back since it started (v1.4.0).
	Repairs int `json:"repairs,omitempty"`
}

// Tunnel daemon ports (IPsec engine): a separate charon instance, so the
// node's IKEv2/XAuth/L2TP service on 500/4500 is never touched and a relay
// can forward clients' 500/4500.
const (
	TunnelIKEPort  = 51500
	TunnelNATTPort = 51501
)

// TunnelBenchRequest asks an agent to take part in a tunnel benchmark
// (POST /v1/tunnel/bench). The exit side ("listen") brings up a temporary
// tunnel of the engine with throughput and echo responders on its inner
// address; the relay side ("run") brings up its end, measures and tears it
// down. Nothing of a benchmark touches the users' forwarding rules.
type TunnelBenchRequest struct {
	Action  string     `json:"action"` // listen | run | stop
	Spec    TunnelSpec `json:"spec"`   // Slot ≥ 16001 (benchmark slots)
	Seconds int        `json:"seconds"`
	// Direct: the relay also measures the underlay without a tunnel
	// against DirectAddr (exit's responders on its public address).
	DirectAddr string `json:"direct_addr,omitempty"`
}

// TunnelBenchResult is one engine's measurement (relay side).
type TunnelBenchResult struct {
	Engine      string  `json:"engine"`
	OK          bool    `json:"ok"`
	Error       string  `json:"error,omitempty"`
	HandshakeMs int64   `json:"handshake_ms"`
	RTTms       float64 `json:"rtt_ms"`
	JitterMs    float64 `json:"jitter_ms"`
	Loss        float64 `json:"loss"`
	UpMbps      float64 `json:"up_mbps"`   // relay → exit
	DownMbps    float64 `json:"down_mbps"` // exit → relay
	BidiMbps    float64 `json:"bidi_mbps"` // both at once (sum)
	MTU         int     `json:"mtu"`       // largest unfragmented payload through the tunnel (IP packet size)
	CPURelay    float64 `json:"cpu_relay"` // % of all cores during the transfers
	CPUExit     float64 `json:"cpu_exit"`
	Overhead    int     `json:"overhead"` // bytes of encapsulation per packet
}
