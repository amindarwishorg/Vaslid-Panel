// Package contract defines the versioned JSON API between the panel (control
// plane) and node agents (data plane). The panel renders a typed, per
// protocol desired state; the agent validates it, renders daemon
// configuration files, manages services and reports usage/sessions.
//
// Compatibility rule: fields may be added (agents ignore unknown fields);
// removing or changing the meaning of a field requires bumping
// version.ContractVersion.
package contract

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Protocol identifiers (core level).
const (
	ProtoXray  = "xray"
	ProtoIKEv2 = "ikev2"
	ProtoIPsec = "ipsec" // IKEv1 XAuth-PSK ("Cisco IPsec")
	ProtoL2TP  = "l2tp"  // L2TP over IPsec (PSK)
	// ProtoPPTP: removed in v1.2.0 (insecure). Kept only to read usage
	// history and old backups; never rendered, never offered.
	ProtoPPTP      = "pptp"
	ProtoWireGuard = "wireguard"
	ProtoHysteria2 = "hysteria2"
)

// AllProtocols lists every core protocol in UI order.
var AllProtocols = []string{ProtoXray, ProtoIKEv2, ProtoL2TP, ProtoHysteria2, ProtoWireGuard, ProtoIPsec}

// XrayProtocols lists inbound protocols handled by Xray.
var XrayProtocols = []string{"vless", "vmess", "trojan", "shadowsocks"}

// UserEmail is the identity string used for a user inside every data plane
// (xray email, hysteria2 user id, EAP/XAuth/PPP username). It is stable
// across username changes and link resets, so accounting never splits.
func UserEmail(userID int64) string { return "u" + strconv.FormatInt(userID, 10) }

// XrayEmail is the xray client email of a user on one protocol ("u7.vless").
// Xray only keeps traffic statistics per email, so one email per protocol is
// what lets the panel attribute usage to the right protocol.
func XrayEmail(userID int64, proto string) string { return UserEmail(userID) + "." + proto }

// DeviceEmail (v1.4.0, FeatureDeviceCreds) is the identity of one app
// device's own VPN credential: "u7.d12" (Hysteria2 id, EAP/XAuth name). Every
// counter, quota, speed limit and lease of it belongs to user 7: the agent
// parses it back to the user; only revocation and device counting see the
// device.
func DeviceEmail(userID, deviceID int64) string {
	if deviceID <= 0 {
		return UserEmail(userID)
	}
	return UserEmail(userID) + ".d" + strconv.FormatInt(deviceID, 10)
}

// XrayDeviceEmail is the xray email of a device credential on one protocol
// ("u7.vless.d12"); deviceID 0 gives XrayEmail.
func XrayDeviceEmail(userID, deviceID int64, proto string) string {
	if deviceID <= 0 {
		return XrayEmail(userID, proto)
	}
	return XrayEmail(userID, proto) + ".d" + strconv.FormatInt(deviceID, 10)
}

// ParseCred parses every identity form: "u7", "u7.vless", "u7.d12",
// "u7.vless.d12" → user, protocol ("" if none), device (0 if none).
func ParseCred(s string) (uid int64, proto string, did int64, ok bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return 0, "", 0, false
	}
	if uid, ok = ParseUserEmail(parts[0]); !ok {
		return 0, "", 0, false
	}
	rest := parts[1:]
	if n := len(rest); n > 0 {
		if d, isDev := parseDeviceTag(rest[n-1]); isDev {
			did, rest = d, rest[:n-1]
		}
	}
	switch len(rest) {
	case 0:
	case 1:
		if rest[0] == "" {
			return 0, "", 0, false
		}
		proto = rest[0]
	default:
		return 0, "", 0, false
	}
	return uid, proto, did, true
}

func parseDeviceTag(s string) (int64, bool) {
	if len(s) < 2 || s[0] != 'd' {
		return 0, false
	}
	v, err := strconv.ParseInt(s[1:], 10, 64)
	return v, err == nil && v > 0
}

// DeviceKeyOf is the device identity of a device credential ("dev:12"):
// one app installation, whatever its address (devices behind one NAT
// address count apart; an address change is the same device).
func DeviceKeyOf(deviceID int64) string { return "dev:" + strconv.FormatInt(deviceID, 10) }

// ParseXrayEmail is the inverse of XrayEmail (and XrayDeviceEmail: the
// device is dropped); it also accepts the plain UserEmail form used by
// agents before 0.1.0 (proto is then "").
func ParseXrayEmail(s string) (int64, string, bool) {
	uid, proto, _, ok := ParseCred(s)
	return uid, proto, ok
}

// ParseUserEmail is the inverse of UserEmail; it also accepts a device
// identity ("u7.d12" → 7): a device credential is the user's for every
// purpose but revocation.
func ParseUserEmail(s string) (int64, bool) {
	if base, dev, found := strings.Cut(s, "."); found {
		if _, ok := parseDeviceTag(dev); !ok {
			return 0, false
		}
		s = base
	}
	if len(s) < 2 || s[0] != 'u' {
		return 0, false
	}
	v, err := strconv.ParseInt(s[1:], 10, 64)
	return v, err == nil && v > 0
}

// FeatureDeviceCreds (v1.4.0 agents): users may come with extra credentials
// of their app devices (XrayUser/HyUser/WGPeer/PassUser.Device > 0, identity
// DeviceEmail/XrayDeviceEmail). The agent counts them as the user, ends the
// sessions of a credential the state no longer has (device revoked) and
// identifies their sessions as DeviceKeyOf(device).
const FeatureDeviceCreds = "device-creds"

// NodeState is the full desired state of a node (PUT /v1/state).
type NodeState struct {
	Revision   int64           `json:"revision"`
	NodeID     int64           `json:"node_id"`
	Xray       *XraySpec       `json:"xray,omitempty"`
	WireGuard  []WireGuardSpec `json:"wireguard,omitempty"`
	Hysteria2  []Hysteria2Spec `json:"hysteria2,omitempty"`
	StrongSwan *StrongSwanSpec `json:"strongswan,omitempty"`
	// PPTP: sent by panels before v1.2.0 only; v1.2.0 agents ignore it and
	// stop a pptpd they configured (PPTP was removed).
	PPTP *PPTPSpec `json:"pptp,omitempty"`
	// Limits applied by the agent's shaper (Mbps, 0 = unlimited) keyed by user id.
	SpeedLimits map[int64]int `json:"speed_limits,omitempty"`
	// IPPool: the node's dedicated IPs (v1.0.1, agent feature "ippool").
	// Absent on nodes without a pool: behaviour is exactly v1.0.0's.
	IPPool *IPPoolSpec `json:"ip_pool,omitempty"`
	// Tunnels (v1.4.0, agent feature "tunnel"): this node's sides of the
	// relay tunnels (tunnel.go). Absent: no tunnel rules on the node.
	Tunnels []TunnelSpec `json:"tunnels,omitempty"`
}

// ---- Xray ----

// XraySpec merges every xray core activated on the node into one process.
type XraySpec struct {
	Inbounds  []XrayInbound     `json:"inbounds"`
	Outbounds []json.RawMessage `json:"outbounds,omitempty"`
	Rules     []json.RawMessage `json:"rules,omitempty"`
	// Extra is a raw xray JSON document (from "import config") merged as base.
	Extra json.RawMessage `json:"extra,omitempty"`
	// ProxyHeader: name of the request header that an explicitly trusted
	// reverse proxy / CDN adds; only requests carrying it may set the client
	// address through X-Forwarded-For (WebSocket). Empty = trust nobody.
	ProxyHeader string `json:"proxy_header,omitempty"`
	// Egress is filled in by the agent (never sent by the panel): user ->
	// local address of the user's dedicated IP; the user's traffic leaves
	// through an outbound bound to it (IP pool).
	Egress map[int64]string `json:"-"`
	// InboundEgress (agent-internal, v1.1.0): inbound tag -> the pool
	// address its traffic leaves from (inbounds bound to a pool address:
	// ingress = egress), or "drop" while the address is not in service.
	InboundEgress map[string]string `json:"-"`
	// SharedSource (agent-internal): on a node with an IP pool, the address
	// shared users' traffic leaves from (the node's main source), so the
	// kernel never picks a dedicated address for it.
	SharedSource string `json:"-"`
}

// XrayInbound is one inbound with its authorised users.
type XrayInbound struct {
	CoreID      int64      `json:"core_id"`
	Tag         string     `json:"tag"`
	Protocol    string     `json:"protocol"` // vless|vmess|trojan|shadowsocks
	Port        int        `json:"port"`
	Transport   string     `json:"transport"` // tcp|ws|grpc
	Security    string     `json:"security"`  // none|tls|reality
	SNI         string     `json:"sni,omitempty"`
	ALPN        []string   `json:"alpn,omitempty"`
	Path        string     `json:"path,omitempty"`
	HostHeader  string     `json:"host_header,omitempty"`
	ServiceName string     `json:"service_name,omitempty"`
	Reality     *Reality   `json:"reality,omitempty"`
	TLS         *TLSSource `json:"tls,omitempty"`
	SSMethod    string     `json:"ss_method,omitempty"`
	SSServerKey string     `json:"ss_server_key,omitempty"` // 2022 methods only
	// SSPlaceholder is set by the agent, never by the panel: a node-local
	// secret user key that keeps a Shadowsocks-2022 inbound multi-user when
	// it has no users (see agent.ssPlaceholderKey).
	SSPlaceholder string     `json:"ss_placeholder,omitempty"`
	Users         []XrayUser `json:"users"`
	// Listen: local address of the dedicated IP the core is bound to
	// ("" = all addresses).
	Listen string `json:"listen,omitempty"`
}

// Reality server parameters.
type Reality struct {
	PrivateKey  string   `json:"private_key"`
	Dest        string   `json:"dest"` // host:port of the cover site
	ServerNames []string `json:"server_names"`
	ShortIDs    []string `json:"short_ids"`
}

// TLSSource tells the agent where TLS material comes from.
type TLSSource struct {
	// Mode: "acme" (agent obtains a certificate for Domain via HTTP-01),
	// "inline" (CertPEM/KeyPEM pushed by the panel) or "self" (self-signed).
	Mode    string `json:"mode"`
	Domain  string `json:"domain"`
	CertPEM string `json:"cert_pem,omitempty"`
	KeyPEM  string `json:"key_pem,omitempty"`
}

// XrayUser is a client credential.
type XrayUser struct {
	UserID   int64  `json:"user_id"`
	Device   int64  `json:"device,omitempty"` // app device credential (FeatureDeviceCreds)
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Flow     string `json:"flow,omitempty"`
}

// Email is the xray email of the credential on one protocol.
func (u XrayUser) Email(proto string) string { return XrayDeviceEmail(u.UserID, u.Device, proto) }

// ---- WireGuard ----

// WireGuardSpec is one wg interface (one core).
type WireGuardSpec struct {
	CoreID     int64    `json:"core_id"`
	Port       int      `json:"port"`
	MTU        int      `json:"mtu"`
	PrivateKey string   `json:"private_key"`
	Address    string   `json:"address"` // server address with prefix, e.g. 10.66.0.1/16
	Peers      []WGPeer `json:"peers"`
	// BindIP: local address of the dedicated IP the core is bound to. The
	// kernel socket listens on every address; the agent's firewall accepts
	// the port only on this one.
	BindIP string `json:"bind_ip,omitempty"`
}

// WGPeer is a user's peer.
type WGPeer struct {
	UserID    int64  `json:"user_id"`
	Device    int64  `json:"device,omitempty"` // app device credential (FeatureDeviceCreds)
	PublicKey string `json:"public_key"`
	AllowedIP string `json:"allowed_ip"` // /32
}

// ---- Hysteria2 ----

// Hysteria2Spec is one hysteria2 server instance (one core).
type Hysteria2Spec struct {
	CoreID        int64     `json:"core_id"`
	Port          int       `json:"port"`
	ObfsPassword  string    `json:"obfs_password,omitempty"`
	BandwidthMbps int       `json:"bandwidth_mbps"` // 0 = unlimited
	TLS           TLSSource `json:"tls"`
	Users         []HyUser  `json:"users"`
	// Listen: local address of the dedicated IP the core is bound to; the
	// core then also sends its traffic from it ("" = shared).
	Listen string `json:"listen,omitempty"`
	// SendFrom (agent-internal): a shared core on a node with an IP pool
	// sends from the node's main address, never from a dedicated one.
	SendFrom string `json:"-"`
}

// HyUser is a hysteria2 credential.
type HyUser struct {
	UserID   int64  `json:"user_id"`
	Device   int64  `json:"device,omitempty"` // app device credential (FeatureDeviceCreds)
	Password string `json:"password"`
}

// ---- strongSwan (IKEv2, IPsec XAuth, L2TP/IPsec) ----

// StrongSwanSpec contains every IPsec based core active on the node.
//
// Panels before v1.2.0 send one core of each kind (IKEv2, XAuth, L2TP).
// v1.2.0 panels send, to agents with FeatureIPCores, one entry per core in
// the lists (several cores of a kind, each bound to one node address:
// Local). Agents call Normalize first and only use the lists.
type StrongSwanSpec struct {
	IKEv2 *IKEv2Spec `json:"ikev2,omitempty"`
	XAuth *XAuthSpec `json:"xauth,omitempty"`
	L2TP  *L2TPSpec  `json:"l2tp,omitempty"`
	// v1.2.0: independent cores (FeatureIPCores)
	IKEv2Cores []IKEv2Spec `json:"ikev2_cores,omitempty"`
	XAuthCores []XAuthSpec `json:"xauth_cores,omitempty"`
	L2TPCores  []L2TPSpec  `json:"l2tp_cores,omitempty"`
	// TunnelIfIDs (agent side only, never sent): local address -> if_id
	// of the strict IPsec-engine exit tunnel that carries its clients
	// (v1.5.0, FeatureTunIPsecClients).
	TunnelIfIDs map[string]int `json:"-"`
}

// FeatureTunIPsecClients (v1.5.0 agents): an IPsec-engine exit tunnel in
// strict mode carries the node's own IPsec clients (IKEv2, XAuth, L2TP) of
// the exit address: their CHILD_SAs take the tunnel's if_id inbound, so the
// kernel finds their policies for packets decrypted on the tunnel's XFRM
// interface (before: XfrmInNoPols, the protocols stayed direct).
const FeatureTunIPsecClients = "tun_ipsec_clients"

// FeatureIPCores (v1.2.0 agents): independent IPsec cores per address
// (StrongSwanSpec lists), the node's main IP as a pool address
// (PoolIP.Main), egress by endpoint (IPPoolSpec.EndpointEgress) and, at
// every apply, the end of sessions on cores a user may no longer use
// (sessions on its other cores and IPs stay up).
const FeatureIPCores = "ip-cores"

// FeatureLeaseWait (v1.3.0 agents): GET /v1/wait?since=GEN&timeout=SEC is a
// long-poll that returns {gen, want} as soon as a user on the node has spent
// half of its byte lease (or is held); the panel collects that node and
// re-plans the leases at once (byte lease v2).
const FeatureLeaseWait = "lease-wait"

// Normalize moves the single (pre-v1.2.0) cores into the lists.
func (s *StrongSwanSpec) Normalize() {
	if s == nil {
		return
	}
	if s.IKEv2 != nil {
		if len(s.IKEv2Cores) == 0 {
			s.IKEv2Cores = []IKEv2Spec{*s.IKEv2}
		}
		s.IKEv2 = nil
	}
	if s.XAuth != nil {
		if len(s.XAuthCores) == 0 {
			s.XAuthCores = []XAuthSpec{*s.XAuth}
		}
		s.XAuth = nil
	}
	if s.L2TP != nil {
		if len(s.L2TPCores) == 0 {
			s.L2TPCores = []L2TPSpec{*s.L2TP}
		}
		s.L2TP = nil
	}
}

// Empty: no IPsec core at all (after Normalize).
func (s *StrongSwanSpec) Empty() bool {
	return s == nil || (len(s.IKEv2Cores) == 0 && len(s.XAuthCores) == 0 && len(s.L2TPCores) == 0 && s.IKEv2 == nil && s.XAuth == nil && s.L2TP == nil)
}

// Clone returns a deep copy of the core lists (users included).
func (s *StrongSwanSpec) Clone() *StrongSwanSpec {
	if s == nil {
		return nil
	}
	c := &StrongSwanSpec{TunnelIfIDs: s.TunnelIfIDs}
	for _, k := range s.IKEv2Cores {
		k.Users = append([]PassUser(nil), k.Users...)
		c.IKEv2Cores = append(c.IKEv2Cores, k)
	}
	for _, x := range s.XAuthCores {
		x.Users = append([]PassUser(nil), x.Users...)
		c.XAuthCores = append(c.XAuthCores, x)
	}
	for _, l := range s.L2TPCores {
		l.Users = append([]PassUser(nil), l.Users...)
		c.L2TPCores = append(c.L2TPCores, l)
	}
	if s.IKEv2 != nil {
		k := *s.IKEv2
		k.Users = append([]PassUser(nil), k.Users...)
		c.IKEv2 = &k
	}
	if s.XAuth != nil {
		x := *s.XAuth
		x.Users = append([]PassUser(nil), x.Users...)
		c.XAuth = &x
	}
	if s.L2TP != nil {
		l := *s.L2TP
		l.Users = append([]PassUser(nil), l.Users...)
		c.L2TP = &l
	}
	return c
}

// IKEv2Spec: Mode "cert" = server certificate + EAP-MSCHAPv2 username/password,
// "psk" = PSK server authentication + EAP-MSCHAPv2 per-user credentials.
type IKEv2Spec struct {
	CoreID   int64      `json:"core_id"`
	Mode     string     `json:"mode"`
	ServerID string     `json:"server_id"` // domain or IP clients dial
	PSK      string     `json:"psk,omitempty"`
	CertPEM  string     `json:"cert_pem,omitempty"`
	KeyPEM   string     `json:"key_pem,omitempty"`
	Pool     string     `json:"pool"`
	DNS      []string   `json:"dns"`
	Users    []PassUser `json:"users"`
	// Local (v1.2.0): the node address this core answers on (the local
	// address of its IP); "" = every address (a node-wide core).
	Local string `json:"local,omitempty"`
	// ACMEDomain (v1.2.0, Mode "cert"): the agent obtains a Let's Encrypt
	// certificate for this domain (HTTP-01 on the core's address) and
	// uses it instead of CertPEM/KeyPEM once issued.
	ACMEDomain string `json:"acme_domain,omitempty"`
}

// XAuthSpec is IKEv1 with PSK + XAuth username/password.
type XAuthSpec struct {
	CoreID int64      `json:"core_id"`
	PSK    string     `json:"psk"`
	Pool   string     `json:"pool"`
	DNS    []string   `json:"dns"`
	Users  []PassUser `json:"users"`
	Local  string     `json:"local,omitempty"` // v1.2.0, see IKEv2Spec.Local
}

// L2TPSpec is IPsec transport (PSK) + xl2tpd/pppd with CHAP users.
type L2TPSpec struct {
	CoreID  int64      `json:"core_id"`
	PSK     string     `json:"psk"`
	LocalIP string     `json:"local_ip"`
	Range   string     `json:"range"` // e.g. 10.70.0.10-10.70.3.250
	DNS     []string   `json:"dns"`
	Users   []PassUser `json:"users"`
	Local   string     `json:"local,omitempty"` // v1.2.0, see IKEv2Spec.Local
}

// PPTPSpec is pptpd/pppd with MS-CHAPv2 users (insecure, legacy).
type PPTPSpec struct {
	CoreID  int64      `json:"core_id"`
	LocalIP string     `json:"local_ip"`
	Range   string     `json:"range"`
	DNS     []string   `json:"dns"`
	Users   []PassUser `json:"users"`
}

// PassUser is a username/password credential (username = UserEmail(id)).
type PassUser struct {
	UserID   int64  `json:"user_id"`
	Device   int64  `json:"device,omitempty"` // app device credential: Name = DeviceEmail
	Name     string `json:"name"`
	Password string `json:"password"`
}

// ---- Reports ----

// Status is returned by GET /v1/status.
type Status struct {
	AgentVersion    string          `json:"agent_version"`
	ContractVersion int             `json:"contract_version"`
	AppliedRevision int64           `json:"applied_revision"`
	ApplyError      string          `json:"apply_error,omitempty"`
	XrayVersion     string          `json:"xray_version"`
	PublicIP        string          `json:"public_ip"`
	Services        []ServiceStatus `json:"services"`
	System          SystemStats     `json:"system"`
	Warnings        []string        `json:"warnings,omitempty"`
	// Features the agent supports beyond contract v1 (e.g. "ippool").
	Features []string `json:"features,omitempty"`
	// IPs: the node's view of its pool addresses (feature "ippool").
	IPs []IPObservation `json:"ips,omitempty"`
	// Tunnels: one entry per TunnelSpec of the applied state (v1.4.0).
	Tunnels []TunnelStatus `json:"tunnels,omitempty"`
	// Certs: Let's Encrypt certificates the state asks for (v1.6.0,
	// feature "cert_status"): hosts wait for "ok".
	Certs []CertStatus `json:"certs,omitempty"`
}

// CertStatus is one ACME certificate of the node.
type CertStatus struct {
	Domain   string `json:"domain"`
	RSA      bool   `json:"rsa,omitempty"` // IKEv2 certificate
	State    string `json:"state"`         // ok | pending | failed
	Error    string `json:"error,omitempty"`
	NotAfter int64  `json:"not_after,omitempty"`
}

// FeatureCertStatus: the agent reports Status.Certs (v1.6.0).
const FeatureCertStatus = "cert_status"

// FeatureXrayManager: GET /v1/xray, POST /v1/xray/install {version},
// POST /v1/xray/rollback (v1.6.0).
const FeatureXrayManager = "xray_manager"

// XrayManagerState is the node's Xray version state.
type XrayManagerState struct {
	Current   string      `json:"current"`           // "bundled" or a release tag
	Previous  string      `json:"previous"`          // rollback target ("" = bundled)
	Bundled   string      `json:"bundled,omitempty"` // version of the release-bundled build
	Running   string      `json:"running,omitempty"` // version of the binary in use
	Arch      string      `json:"arch,omitempty"`
	LastError string      `json:"last_error,omitempty"`
	History   []XrayEvent `json:"history,omitempty"`
}

// XrayEvent is one install/rollback on the node.
type XrayEvent struct {
	At     int64  `json:"at"`
	From   string `json:"from"`
	To     string `json:"to"`
	By     string `json:"by,omitempty"`
	Result string `json:"result"` // ok | failed | rolled_back
	Error  string `json:"error,omitempty"`
}

// FeatureConfigureIP: POST /v1/ips/configure adds an address assigned at
// the provider (EC2 metadata, Hetzner Floating IP) to the OS (v1.6.0).
const FeatureConfigureIP = "configure_ip"

// ServiceStatus describes a data-plane daemon.
type ServiceStatus struct {
	Name    string   `json:"name"`
	CoreIDs []int64  `json:"core_ids"`
	Running bool     `json:"running"`
	Error   string   `json:"error,omitempty"`
	Ports   []string `json:"ports,omitempty"` // "443/tcp"
}

// SystemStats is host telemetry.
type SystemStats struct {
	CPUPercent float64 `json:"cpu_percent"`
	CPUCores   int     `json:"cpu_cores"`
	MemTotal   uint64  `json:"mem_total"`
	MemUsed    uint64  `json:"mem_used"`
	DiskTotal  uint64  `json:"disk_total"`
	DiskUsed   uint64  `json:"disk_used"`
	NetRxRate  uint64  `json:"net_rx_rate"` // bytes/s
	NetTxRate  uint64  `json:"net_tx_rate"`
	UptimeSec  uint64  `json:"uptime_sec"`
	Load1      float64 `json:"load1"`
}

// UsageRequest acknowledges batches up to AckSeq (POST /v1/usage).
type UsageRequest struct {
	AckSeq int64 `json:"ack_seq"`
	// AckEpoch is the journal epoch AckSeq refers to; the agent ignores an
	// acknowledgement for another epoch so a fresh journal is never truncated.
	AckEpoch string `json:"ack_epoch"`
}

// UsageResponse returns all unacknowledged batches and current sessions.
type UsageResponse struct {
	// Epoch identifies the agent's usage journal; it changes only if the
	// journal is recreated, telling the panel that seq restarted.
	Epoch    string       `json:"epoch"`
	Batches  []UsageBatch `json:"batches"`
	Sessions []Session    `json:"sessions"`
	// Counters are the node's cumulative per-user byte counters (raw, in
	// this journal epoch), recent rates and lease holds (see Policy).
	Counters map[int64]UserCounter `json:"counters,omitempty"`
	// AckedSeq is the highest sequence any panel acknowledged in this
	// epoch (v1.0.2). A panel whose own last sequence is lower was restored
	// from an older backup: the batches in between were applied by the
	// panel the backup came from and are gone from the journal. GapCum then
	// carries every user's cumulative counter, taken in the same snapshot as
	// Batches, so the panel can charge exactly the missing bytes
	// (store.ReconcileUsageGap).
	AckedSeq int64           `json:"acked_seq,omitempty"`
	GapCum   map[int64]int64 `json:"gap_cum,omitempty"`
	// BatchCum: for every user in Batches, the cumulative counter through
	// the last batch returned (same snapshot). The panel stores it with the
	// batches it charges: the reference point of a later reconciliation.
	BatchCum map[int64]int64 `json:"batch_cum,omitempty"`
}

// UserCounter is a user's traffic state on one node.
type UserCounter struct {
	Cum  int64 `json:"cum"`            // raw bytes recorded on this node (journal epoch)
	Rate int64 `json:"rate"`           // bytes per second over the last collection
	Held bool  `json:"held,omitempty"` // blocked on this node by its byte lease
}

// Policy is the fast per-user enforcement data the panel pushes to a node
// after every poll cycle (POST /v1/policy). Maps are complete when Full is
// set; otherwise they only carry changes (and Remove lists users without a
// byte lease any more).
type Policy struct {
	Full  bool   `json:"full,omitempty"`
	Epoch string `json:"epoch"` // journal epoch ByteLimits refer to
	// ByteLimits: absolute ceiling of the user's cumulative raw byte counter
	// on this node. A user at or above it is held (blocked) by the node.
	ByteLimits map[int64]int64 `json:"byte_limits,omitempty"`
	Remove     []int64         `json:"remove,omitempty"`
	// SpeedMbps: the user's current share of a shared (total) speed cap.
	// Absent users use the node state's SpeedLimits.
	SpeedMbps   map[int64]int `json:"speed_mbps,omitempty"`
	SpeedRemove []int64       `json:"speed_remove,omitempty"`
	// Devices (when DevicesSet) replaces the node's device leases: per user
	// with a device limit, the limit and the devices active on the other
	// nodes. The node admits a new device only while the union of its own
	// devices, the others and the new one stays within the limit.
	Devices    map[int64]DeviceLease `json:"devices,omitempty"`
	DevicesSet bool                  `json:"devices_set,omitempty"`
}

// DeviceLease is a user's device-limit admission data for one node.
type DeviceLease struct {
	Limit  int      `json:"limit"`
	Others []string `json:"others,omitempty"` // DeviceIdentity values on other nodes
}

// DeviceIdentity is how panel and nodes count devices: a client's source IP
// is one device across protocols and nodes; a PPP session (whose address is a
// tunnel address) is one device on its own.
func DeviceIdentity(protocol, deviceKey, remoteIP string) string {
	if strings.HasPrefix(deviceKey, "ip:") || strings.HasPrefix(deviceKey, "dev:") {
		return deviceKey
	}
	if remoteIP != "" && protocol != ProtoL2TP && protocol != ProtoPPTP {
		return "ip:" + remoteIP
	}
	return protocol + "|" + deviceKey
}

// UsageBatch is an immutable, sequence-numbered traffic delta. The panel
// applies each (node, seq) exactly once, so retries never double count.
type UsageBatch struct {
	Seq     int64        `json:"seq"`
	At      int64        `json:"at"`
	Entries []UsageEntry `json:"entries"`
}

// UsageEntry is a per user/protocol traffic delta in bytes.
type UsageEntry struct {
	UserID   int64  `json:"user_id"`
	Protocol string `json:"protocol"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
}

// Session is a live data-plane session (one per device as far as the
// protocol can tell; see docs/engineering-decisions.md "device identity").
type Session struct {
	UserID    int64  `json:"user_id"`
	Protocol  string `json:"protocol"`
	DeviceKey string `json:"device_key"`
	RemoteIP  string `json:"remote_ip"`
	StartedAt int64  `json:"started_at"`
}

// KickRequest terminates sessions (POST /v1/kick).
type KickRequest struct {
	UserID    int64  `json:"user_id"`
	Protocol  string `json:"protocol,omitempty"`   // empty = all
	DeviceKey string `json:"device_key,omitempty"` // empty = all of the user's sessions
}

// EnrollRequest is sent by a fresh agent to the panel (POST /api/agent/enroll).
type EnrollRequest struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Hostname     string `json:"hostname"`
	PublicIP     string `json:"public_ip"`
	Port         int    `json:"port"`
	AgentVersion string `json:"agent_version"`
}

// EnrollResponse returns the agent certificate and the CA to trust.
type EnrollResponse struct {
	NodeID    int64  `json:"node_id"`
	CertPEM   string `json:"cert_pem"`
	CACertPEM string `json:"ca_cert_pem"`
	PanelCN   string `json:"panel_cn"`
	PanelIP   string `json:"panel_ip,omitempty"`
}

// PingResult is returned by GET /v1/ping.
type PingResult struct {
	Target string `json:"target"`
	RTTms  int64  `json:"rtt_ms"`
	Error  string `json:"error,omitempty"`
}

// IPPoolSpec is a node's IP pool: dedicated public IPs and the local
// address each maps to on the node.
type IPPoolSpec struct {
	IPs []PoolIP `json:"ips"`
	// EndpointEgress (v1.2.0, FeatureIPCores): every session leaves from
	// the address it connected to (its core's IP; node-wide cores: the
	// main address). Absent/false = the v1.0.1–v1.1.0 model: an owner of a
	// dedicated IP leaves from it on every core of the node.
	EndpointEgress bool `json:"endpoint_egress,omitempty"`
}

// PoolIP is one pool address.
//   - Owner (user id, 0 = none) is the only user whose traffic may leave
//     from LocalIP, and Owner's traffic on this node may leave only from it.
//   - Active: the owner's egress is in effect. An owner whose IP is not
//     active is held off the node (fail-closed): its packets are dropped,
//     never sent from the node's shared address.
//   - Ingress: "port/proto" accepted on LocalIP (the cores bound to it and,
//     with IPsec, the shared IPsec/PPP daemons). Everything else to LocalIP
//     is dropped, so other users cannot dial in on the owner's address.
//   - Access (v1.1.0, agent feature "ip-access"): "" or "dedicated" = the
//     Owner model above; "selected" = only Users may use the address,
//     "public" = every user except owners of a dedicated IP on the node.
//     Users of a shared (selected/public) address leave from it only when
//     they connect through it (a core bound to it, an IPsec/PPP session
//     that dialed it); elsewhere they leave as before.
type PoolIP struct {
	ID       int64    `json:"id"`
	LocalIP  string   `json:"local_ip"`
	PublicIP string   `json:"public_ip"`
	Owner    int64    `json:"owner,omitempty"`
	Active   bool     `json:"active"`
	IPsec    bool     `json:"ipsec,omitempty"`
	Ingress  []string `json:"ingress,omitempty"`
	Access   string   `json:"access,omitempty"`
	Users    []int64  `json:"users,omitempty"`
	// Main (v1.2.0): the node's main address, managed like every other
	// pool address for VPN users. Its management plane (agent API, SSH,
	// ACME) is never filtered by the agent.
	Main bool `json:"main,omitempty"`
}

// Shared reports whether the address is used by more than one owner
// (selected or public access).
func (p PoolIP) Shared() bool { return p.Access == "selected" || p.Access == "public" }

// Allows: may uid use the address (access only; Active not considered)?
// dedicatedOwner: uid owns a dedicated IP on the node.
func (p PoolIP) Allows(uid int64, dedicatedOwner bool) bool {
	switch p.Access {
	case "public":
		return !dedicatedOwner
	case "selected":
		for _, u := range p.Users {
			if u == uid {
				return true
			}
		}
		return false
	default:
		return p.Owner != 0 && p.Owner == uid
	}
}

// IPObservation is what the agent sees of one pool address.
type IPObservation struct {
	LocalIP string `json:"local_ip"`
	Present bool   `json:"present"`
	Egress  string `json:"egress,omitempty"`
	Error   string `json:"error,omitempty"`
}

// LocalAddr is an IPv4 address configured on the node (pool discovery).
type LocalAddr struct {
	Iface    string `json:"iface"`
	LocalIP  string `json:"local_ip"`
	Prefix   int    `json:"prefix"`
	Primary  bool   `json:"primary"`
	PublicIP string `json:"public_ip,omitempty"` // AWS: associated Elastic/public IP from IMDS
	Provider string `json:"provider,omitempty"`  // "aws" when read from IMDS
	ENI      string `json:"eni,omitempty"`
	Instance string `json:"instance,omitempty"`
	Region   string `json:"region,omitempty"`
}

// DiscoverResponse answers GET /v1/ips.
type DiscoverResponse struct {
	Addrs []LocalAddr `json:"addrs"`
	// AWS limits read from IMDS when available (0 = unknown)
	InstanceType string `json:"instance_type,omitempty"`
	Note         string `json:"note,omitempty"`
}
