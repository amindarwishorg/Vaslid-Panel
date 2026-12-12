package protocols

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/keys"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Address pools for PPP / IPsec clients (documented in docs/architecture.md).
const (
	PoolIKEv2   = "10.73.0.0/16"
	PoolXAuth   = "10.72.0.0/16"
	L2TPLocalIP = "10.71.0.1"
	L2TPRange   = "10.71.0.10-10.71.3.250"
)

// hostAccess answers "may user U use host H": the host access rule
// (Public / Assigned to groups / Ungrouped = nobody) and, for a core bound
// to a dedicated IP on the host's node, ownership of that IP.
func (sn *Snapshot) hostAccess(h *store.Host, u *store.User, userGroups map[int64]bool, nodeID int64) bool {
	if !h.UsableBy(userGroups) {
		return false
	}
	return sn.IPs.MayUse(h.CoreID, nodeID, u.ID)
}

func hostOnNode(h *store.Host, nodeID int64) bool { return h.NodeID == nil || *h.NodeID == nodeID }

// HostTLSDomain is the TLS server name clients of a host use: the host's
// SNI override, else the inbound SNI. The host address is deliberately not
// used: with a CDN or "clean IP" address it is not the certificate domain.
func HostTLSDomain(h *store.Host, ib *store.Inbound) string {
	if h.SNI != "" {
		return h.SNI
	}
	return ib.Config.SNI
}

// HysteriaTLSDomain is the certificate domain of a hysteria2 host: its SNI
// override, else its address when that is a domain name. Unlike TCP inbounds
// a hysteria (QUIC/UDP) host cannot sit behind a CDN, so the address is the
// node itself. Empty for an IP address.
func HysteriaTLSDomain(h *store.Host) string {
	if h.SNI != "" {
		return h.SNI
	}
	if net.ParseIP(strings.Trim(h.Address, "[]")) != nil || !strings.Contains(h.Address, ".") {
		return ""
	}
	return h.Address
}

// hysteriaDomain is the ACME domain of a hysteria core on one node: the
// domain of the core's first host on that node.
func (sn *Snapshot) hysteriaDomain(coreID, nodeID int64) string {
	var best *store.Host
	for _, h := range sn.Hosts {
		if h.CoreID != coreID || h.Protocol != contract.ProtoHysteria2 || !hostOnNode(h, nodeID) || HysteriaTLSDomain(h) == "" {
			continue
		}
		if best == nil || h.ID < best.ID {
			best = h
		}
	}
	if best == nil {
		return ""
	}
	return HysteriaTLSDomain(best)
}

// acmeDomain picks the certificate domain of an ACME inbound on one node:
// the TLS domain of the first host (lowest id) of that inbound on the node.
// Found on a real 2-node setup: every node requested a certificate for the
// inbound SNI (node 1's domain), so node 2 served a self-signed certificate.
// Giving node 2's host its own SNI now makes node 2 obtain that certificate.
func (sn *Snapshot) acmeDomain(ib *store.Inbound, nodeID int64) string {
	var best *store.Host
	for _, h := range sn.Hosts {
		if h.InboundID == nil || *h.InboundID != ib.ID || !hostOnNode(h, nodeID) {
			continue
		}
		if best == nil || h.ID < best.ID {
			best = h
		}
	}
	if best == nil {
		return ib.Config.SNI
	}
	return HostTLSDomain(best, ib)
}

// Snapshot is the data a renderer needs; loaded once per render cycle.
type Snapshot struct {
	// SharedSpeed: users whose speed limit is shared across nodes (scope
	// total, v1.4.0 per user); ActiveNodes is then, per such user, the set
	// of nodes the user currently has sessions on.
	SharedSpeed map[int64]bool
	ActiveNodes map[int64]map[int64]bool
	// ProxyHeader: setting xray_proxy_header (trusted proxy/CDN), empty = none
	ProxyHeader string
	Users       []*store.User
	Hosts       []*store.Host
	Cores       []*store.Core
	DNS         []string
	Env         Env
	// IPs: dedicated IPs (nil = no pool anywhere: v1.0.0 behaviour)
	IPs *IPView
	// Tun: relay tunnels (v1.4.0)
	Tun *TunnelView
	// DeviceCreds (W-16): every registered app device's own credentials per
	// user, rendered next to the user's on nodes in DevCredNodes (agents
	// with contract.FeatureDeviceCreds); MaxUserID bounds WireGuard device
	// addresses.
	DeviceCreds  map[int64][]*store.DeviceCred
	DevCredNodes map[int64]bool
	MaxUserID    int64
}

// LoadSnapshot reads everything required to render node states.
func LoadSnapshot(ctx context.Context, s *store.Store, env Env) (*Snapshot, error) {
	users, err := s.AllUsers(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := s.ListHosts(ctx, "")
	if err != nil {
		return nil, err
	}
	cores, err := s.ListCores(ctx, "")
	if err != nil {
		return nil, err
	}
	dns := []string{}
	for _, d := range strings.Split(s.Setting(ctx, store.SetDNS), ",") {
		if d = strings.TrimSpace(d); d != "" {
			dns = append(dns, d)
		}
	}
	ipv, err := LoadIPView(ctx, s, cores)
	if err != nil {
		return nil, err
	}
	sn := &Snapshot{Users: users, Hosts: hosts, Cores: cores, DNS: dns, Env: env, ProxyHeader: s.Setting(ctx, store.SetXrayProxyHeader), IPs: ipv}
	if sn.DeviceCreds, err = s.ActiveDeviceCreds(ctx); err != nil {
		return nil, err
	}
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	sn.DevCredNodes = map[int64]bool{}
	for _, n := range nodes {
		sn.DevCredNodes[n.ID] = NodeHasFeature(n, contract.FeatureDeviceCreds)
	}
	for _, u := range users {
		sn.MaxUserID = max(sn.MaxUserID, u.ID)
	}
	if sn.Tun, err = LoadTunnels(ctx, s, PanelEchoURL(ctx, s)); err != nil {
		return nil, err
	}
	// v1.4.0: the scope is per user (users.speed_scope)
	if sn.SharedSpeed, err = s.SharedSpeedUsers(ctx); err != nil {
		return nil, err
	}
	if len(sn.SharedSpeed) > 0 {
		sn.ActiveNodes, err = SpeedActiveNodes(ctx, s)
		if err != nil {
			return nil, err
		}
	}
	return sn, nil
}

type authKey struct{ core, inbound int64 }

// authorized returns, for a node, the set of users allowed per (core, inbound).
func (sn *Snapshot) authorized(nodeID int64) map[authKey][]*store.User {
	out := map[authKey][]*store.User{}
	seen := map[authKey]map[int64]bool{}
	for _, u := range sn.Users {
		if !store.Allowed(u.Status) {
			continue
		}
		ug := map[int64]bool{}
		for _, g := range u.GroupIDs {
			ug[g] = true
		}
		for _, h := range sn.Hosts {
			if !hostOnNode(h, nodeID) || !sn.hostAccess(h, u, ug, nodeID) {
				continue
			}
			k := authKey{core: h.CoreID}
			if h.InboundID != nil {
				k.inbound = *h.InboundID
			}
			if seen[k] == nil {
				seen[k] = map[int64]bool{}
			}
			if !seen[k][u.ID] {
				seen[k][u.ID] = true
				out[k] = append(out[k], u)
			}
		}
	}
	return out
}

// accessible reports users that have a host on the node, whatever their status.
func (sn *Snapshot) accessible(nodeID int64) map[int64]bool {
	out := map[int64]bool{}
	for _, u := range sn.Users {
		ug := map[int64]bool{}
		for _, g := range u.GroupIDs {
			ug[g] = true
		}
		for _, h := range sn.Hosts {
			if hostOnNode(h, nodeID) && sn.hostAccess(h, u, ug, nodeID) {
				out[u.ID] = true
				break
			}
		}
	}
	return out
}

func coreActiveOn(c *store.Core, nodeID int64) bool {
	for _, n := range c.Nodes {
		if n.NodeID == nodeID {
			return true
		}
	}
	return false
}

func passUsers(us []*store.User) []contract.PassUser {
	out := make([]contract.PassUser, 0, len(us))
	for _, u := range us {
		out = append(out, contract.PassUser{UserID: u.ID, Name: contract.UserEmail(u.ID), Password: u.Secret})
	}
	return out
}

// withDevicePass adds the app devices' own EAP/XAuth credentials (W-16):
// name DeviceEmail, the device's secret. Not for L2TP (the app has no L2TP).
func withDevicePass(out []contract.PassUser, us []*store.User, devs func(int64) []*store.DeviceCred) []contract.PassUser {
	for _, u := range us {
		for _, dc := range devs(u.ID) {
			out = append(out, contract.PassUser{UserID: u.ID, Device: dc.DeviceID, Name: contract.DeviceEmail(u.ID, dc.DeviceID), Password: dc.Secret})
		}
	}
	return out
}

// SSUserKey returns the per-user Shadowsocks password for an inbound.
func SSUserKey(ib *store.Inbound, u *store.User) string {
	if n := keys.SS2022KeyLen(ib.Config.SSMethod); n > 0 {
		return keys.DeriveSS2022UserKey(u.Secret, n)
	}
	return u.Secret
}

// BuildNodeState renders the desired state of a node.
func (sn *Snapshot) BuildNodeState(nodeID, revision int64) *contract.NodeState {
	st := &contract.NodeState{Revision: revision, NodeID: nodeID, SpeedLimits: map[int64]int{}}
	auth := sn.authorized(nodeID)
	onNode := map[int64]bool{}
	// the user's app devices' own credentials (W-16), on agents that know them
	devs := func(uid int64) []*store.DeviceCred {
		if !sn.DevCredNodes[nodeID] {
			return nil
		}
		return sn.DeviceCreds[uid]
	}
	var xs *contract.XraySpec
	for _, c := range sn.Cores {
		if !coreActiveOn(c, nodeID) {
			continue
		}
		switch c.Protocol {
		case contract.ProtoXray:
			if xs == nil {
				xs = &contract.XraySpec{ProxyHeader: sn.ProxyHeader}
			}
			var xc XrayConfig
			json.Unmarshal(c.Config, &xc)
			xs.Rules = append(xs.Rules, xc.Rules...)
			for _, o := range c.Outbounds {
				xs.Outbounds = append(xs.Outbounds, o.Config)
			}
			for _, ib := range c.Inbounds {
				ci := contract.XrayInbound{CoreID: c.ID, Tag: ib.Tag, Protocol: ib.Protocol, Port: ib.Port, Transport: ib.Transport, Security: ib.Security,
					SNI: ib.Config.SNI, ALPN: ib.Config.ALPN, Path: ib.Config.Path, HostHeader: ib.Config.HostHeader, ServiceName: ib.Config.ServiceName,
					SSMethod: ib.Config.SSMethod, SSServerKey: ib.Secrets["ss_server_key"], Users: []contract.XrayUser{}}
				if b := sn.IPs.BoundIP(c.ID, nodeID); b != nil {
					ci.Listen = b.LocalIP
				}
				switch ib.Security {
				case "reality":
					ci.Reality = &contract.Reality{PrivateKey: ib.Secrets["reality_private_key"], Dest: ib.Config.RealityDest, ServerNames: []string{ib.Config.SNI}, ShortIDs: ib.Config.ShortIDs}
				case "tls":
					src := &contract.TLSSource{Mode: ib.Config.TLSMode, Domain: ib.Config.SNI}
					if ib.Config.TLSMode == "acme" {
						src.Domain = sn.acmeDomain(ib, nodeID)
						ci.SNI = src.Domain
					}
					switch ib.Config.TLSMode {
					case "panel":
						src.CertPEM, src.KeyPEM = sn.Env.PanelCertPEM, sn.Env.PanelKeyPEM
					case "self":
						src.Mode, src.CertPEM, src.KeyPEM = "inline", ib.Secrets["tls_cert_pem"], ib.Secrets["tls_key_pem"]
					}
					ci.TLS = src
				}
				flow := VisionFlow(ib)
				for _, u := range auth[authKey{c.ID, ib.ID}] {
					cred := func(cu *store.User, device int64) contract.XrayUser {
						xu := contract.XrayUser{UserID: u.ID, Device: device}
						switch ib.Protocol {
						case "vless":
							xu.UUID, xu.Flow = cu.UUID, flow
						case "vmess":
							xu.UUID = cu.UUID
						case "trojan":
							xu.Password = cu.Secret
						case "shadowsocks":
							xu.Password = SSUserKey(ib, cu)
						}
						return xu
					}
					ci.Users = append(ci.Users, cred(u, 0))
					for _, dc := range devs(u.ID) {
						ci.Users = append(ci.Users, cred(dc.AsUser(u), dc.DeviceID))
					}
					onNode[u.ID] = true
				}
				xs.Inbounds = append(xs.Inbounds, ci)
			}
		case contract.ProtoWireGuard:
			var wc WireGuardConfig
			json.Unmarshal(c.Config, &wc)
			spec := contract.WireGuardSpec{CoreID: c.ID, Port: wc.Port, MTU: wc.MTU, PrivateKey: c.Secrets["private_key"], Address: WireGuardServerIP(wc.Subnet), Peers: []contract.WGPeer{}}
			if b := sn.IPs.BoundIP(c.ID, nodeID); b != nil {
				spec.BindIP = b.LocalIP
			}
			for _, u := range auth[authKey{c.ID, 0}] {
				ip, err := WireGuardPeerIP(wc.Subnet, u.ID)
				if err != nil {
					continue
				}
				spec.Peers = append(spec.Peers, contract.WGPeer{UserID: u.ID, PublicKey: u.WGPublicKey, AllowedIP: ip + "/32"})
				for _, dc := range devs(u.ID) {
					if dip, err := WireGuardDevicePeerIP(wc.Subnet, dc.DeviceID, sn.MaxUserID); err == nil && dc.WGPublicKey != "" {
						spec.Peers = append(spec.Peers, contract.WGPeer{UserID: u.ID, Device: dc.DeviceID, PublicKey: dc.WGPublicKey, AllowedIP: dip + "/32"})
					}
				}
				onNode[u.ID] = true
			}
			st.WireGuard = append(st.WireGuard, spec)
		case contract.ProtoHysteria2:
			var hc HysteriaConfig
			json.Unmarshal(c.Config, &hc)
			spec := contract.Hysteria2Spec{CoreID: c.ID, Port: hc.Port, ObfsPassword: c.Secrets["obfs_password"], BandwidthMbps: hc.BandwidthMbps,
				TLS: contract.TLSSource{Mode: "inline", Domain: hc.SNI, CertPEM: c.Secrets["cert_pem"], KeyPEM: c.Secrets["key_pem"]}, Users: []contract.HyUser{}}
			if b := sn.IPs.BoundIP(c.ID, nodeID); b != nil {
				spec.Listen = b.LocalIP
			}
			if hc.TLSMode == "acme" {
				if d := sn.hysteriaDomain(c.ID, nodeID); d != "" {
					spec.TLS = contract.TLSSource{Mode: "acme", Domain: d}
				}
			}
			for _, u := range auth[authKey{c.ID, 0}] {
				spec.Users = append(spec.Users, contract.HyUser{UserID: u.ID, Password: u.Secret})
				for _, dc := range devs(u.ID) {
					spec.Users = append(spec.Users, contract.HyUser{UserID: u.ID, Device: dc.DeviceID, Password: dc.Secret})
				}
				onNode[u.ID] = true
			}
			st.Hysteria2 = append(st.Hysteria2, spec)
		case contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP:
			if st.StrongSwan == nil {
				st.StrongSwan = &contract.StrongSwanSpec{}
			}
			us := auth[authKey{c.ID, 0}]
			for _, u := range us {
				onNode[u.ID] = true
			}
			local, acme := "", ""
			if b := sn.IPs.BoundIP(c.ID, nodeID); b != nil {
				local = b.LocalIP
			} else if m := sn.IPs.MainIP(nodeID); m != nil && sn.IPs.EffectiveIP(c.ID, nodeID) == m {
				if _, bound := sn.IPs.bind[[2]int64{c.ID, nodeID}]; bound {
					local = m.LocalIP // explicitly bound to the main IP
				}
			}
			switch c.Protocol {
			case contract.ProtoIKEv2:
				var ic IKEv2Config
				json.Unmarshal(c.Config, &ic)
				if ic.CertSource == "acme" {
					acme = ic.ServerAddress
				}
				st.StrongSwan.IKEv2Cores = append(st.StrongSwan.IKEv2Cores, contract.IKEv2Spec{CoreID: c.ID, Mode: ic.AuthMode, ServerID: ic.ServerAddress, PSK: c.Secrets["psk"],
					CertPEM: c.Secrets["cert_pem"], KeyPEM: c.Secrets["key_pem"], Pool: PoolIKEv2, DNS: sn.DNS, Users: withDevicePass(passUsers(us), us, devs), Local: local, ACMEDomain: acme})
			case contract.ProtoIPsec:
				st.StrongSwan.XAuthCores = append(st.StrongSwan.XAuthCores, contract.XAuthSpec{CoreID: c.ID, PSK: c.Secrets["psk"], Pool: PoolXAuth, DNS: sn.DNS, Users: withDevicePass(passUsers(us), us, devs), Local: local})
			case contract.ProtoL2TP:
				st.StrongSwan.L2TPCores = append(st.StrongSwan.L2TPCores, contract.L2TPSpec{CoreID: c.ID, PSK: c.Secrets["psk"], LocalIP: L2TPLocalIP, Range: L2TPRange, DNS: sn.DNS, Users: passUsers(us), Local: local})
			}
		}
	}
	if st.StrongSwan != nil && !sn.IPs.IPCores(nodeID) {
		st.StrongSwan = legacyStrongSwan(st.StrongSwan, func(uid int64) bool { return sn.IPs.LegacyUnionAllows(nodeID, uid) })
	}
	if xs != nil {
		sort.Slice(xs.Inbounds, func(i, j int) bool { return xs.Inbounds[i].Tag < xs.Inbounds[j].Tag })
		st.Xray = xs
	}
	st.IPPool = sn.poolSpec(nodeID)
	st.Tunnels = sn.tunnelSpecs(nodeID)
	// Speed limits cover every user with access to this node, enabled or
	// not: cutting off a speed-limited user then only removes its clients
	// (live xray update) instead of changing the shaped outbounds/rules,
	// which restarted xray for everyone on a real node.
	access := sn.accessible(nodeID)
	for _, u := range sn.Users {
		if (onNode[u.ID] || access[u.ID]) && u.SpeedLimitMbps > 0 {
			st.SpeedLimits[u.ID] = sn.nodeSpeed(u, nodeID)
		}
	}
	return st
}

// legacyStrongSwan renders IPsec for an agent without independent IP cores
// (before v1.2.0: one connection per kind and node, on every address): the
// first core of each kind with the users of every core of that kind, i.e.
// exactly what such a node served before the per-IP split.
func legacyStrongSwan(ss *contract.StrongSwanSpec, allow func(uid int64) bool) *contract.StrongSwanSpec {
	union := func(lists ...[]contract.PassUser) []contract.PassUser {
		seen := map[int64]bool{}
		out := []contract.PassUser{}
		for _, l := range lists {
			for _, u := range l {
				if !seen[u.UserID] && allow(u.UserID) {
					seen[u.UserID] = true
					out = append(out, u)
				}
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
		return out
	}
	out := &contract.StrongSwanSpec{}
	if len(ss.IKEv2Cores) > 0 {
		k := ss.IKEv2Cores[0]
		var all [][]contract.PassUser
		for _, c := range ss.IKEv2Cores {
			all = append(all, c.Users)
		}
		k.Users, k.Local, k.ACMEDomain = union(all...), "", ""
		out.IKEv2 = &k
	}
	if len(ss.XAuthCores) > 0 {
		k := ss.XAuthCores[0]
		var all [][]contract.PassUser
		for _, c := range ss.XAuthCores {
			all = append(all, c.Users)
		}
		k.Users, k.Local = union(all...), ""
		out.XAuth = &k
	}
	if len(ss.L2TPCores) > 0 {
		k := ss.L2TPCores[0]
		var all [][]contract.PassUser
		for _, c := range ss.L2TPCores {
			all = append(all, c.Users)
		}
		k.Users, k.Local = union(all...), ""
		out.L2TP = &k
	}
	return out
}

// PortConflicts checks whether activating the given cores together on one
// node would bind the same port twice, or run two cores of a protocol that
// only supports one instance per node. All cores listen on every address.
func PortConflicts(cores []*store.Core) error { return PortConflictsBound(cores, nil) }

// PortConflictsBound is PortConflicts with dedicated-IP bindings: bindIP
// returns the local address a core listens on ("" = every address). One
// port may be used by several cores bound to different addresses; a core on
// every address conflicts with any other user of the port. WireGuard's
// kernel socket always listens on every address, whatever the binding.
func PortConflictsBound(cores []*store.Core, bindIP func(coreID int64) string) error {
	return PortConflictsBoundMain(cores, bindIP, false)
}

// PortConflictsBoundMain is PortConflictsBound where the node's agent can
// move a shared Xray/Hysteria2 listener to the main address
// (FeatureSharedMainListen): one shared core of a protocol may then share a
// port with cores of the same protocol bound to dedicated IPs.
func PortConflictsBoundMain(cores []*store.Core, bindIP func(coreID int64) string, sharedMain bool) error {
	return PortConflictsNode(cores, bindIP, sharedMain, false, "")
}

// PortConflictsNode is the full check. ipCores: the node's agent runs
// independent IPsec cores (v1.2.0): one IKEv2, one XAuth and one L2TP core
// per address (a node-wide core counts as the main address mainLocal), and
// XAuth and L2TP on one address must share the PSK (IKEv1 main mode picks
// the key by address before any identity is known). Older agents: one core
// of each kind per node.
func PortConflictsNode(cores []*store.Core, bindIP func(coreID int64) string, sharedMain, ipCores bool, mainLocal string) error {
	type use struct{ core, bind, proto string }
	used := map[string][]use{}
	single := map[string]string{}
	ikev1PSK := map[string]string{} // address -> PSK of an XAuth/L2TP core there
	ikev1Core := map[string]string{}
	for _, c := range cores {
		switch c.Protocol {
		case contract.ProtoPPTP:
			return verr("PPTP در v1.2.0 حذف شده است (هسته %s)", c.Name)
		case contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP:
			key, where := c.Protocol, ""
			if ipCores {
				where = ""
				if bindIP != nil {
					where = bindIP(c.ID)
				}
				if where == "" {
					where = mainLocal
				}
				key += "@" + where
			}
			if other, ok := single[key]; ok {
				if ipCores {
					return verr("روی هر IP فقط یک هسته %s قابل فعال‌سازی است (%s روی همین IP فعال است)", c.Protocol, other)
				}
				return verr("روی هر نود فقط یک هسته %s قابل فعال‌سازی است (%s فعال است)", c.Protocol, other)
			}
			single[key] = c.Name
			if c.Protocol != contract.ProtoIKEv2 && c.Secrets["psk"] != "" {
				if p, ok := ikev1PSK[where]; ok && p != c.Secrets["psk"] {
					if ipCores {
						return verr("هسته‌های L2TP و IPsec/XAuth روی یک IP باید PSK یکسان داشته باشند (محدودیت IKEv1: کلید پیش از شناسایی کاربر بر اساس آدرس انتخاب می‌شود): %s و %s", ikev1Core[where], c.Name)
					}
					return verr("روی یک نود، هسته‌های L2TP و IPsec باید کلید مشترک (PSK) یکسان داشته باشند (محدودیت IKEv1 در شناسایی کلید)")
				}
				ikev1PSK[where], ikev1Core[where] = c.Secrets["psk"], c.Name
			}
			continue // 500/4500 are shared by the strongSwan daemon
		}
		bind := ""
		if bindIP != nil && c.Protocol != contract.ProtoWireGuard {
			bind = bindIP(c.ID)
		}
		a, _ := Adapter(c.Protocol)
		for _, p := range a.Ports(c) {
			for _, u := range used[p] {
				if u.core == c.Name {
					return verr("پورت %s در هسته %s تکراری است", p, c.Name)
				}
				mainOK := sharedMain && u.proto == c.Protocol && (c.Protocol == contract.ProtoXray || c.Protocol == contract.ProtoHysteria2) && (u.bind == "") != (bind == "")
				if !mainOK && (u.bind == "" || bind == "" || u.bind == bind) {
					return verr("پورت %s بین هسته‌های %s و %s تداخل دارد", p, u.core, c.Name)
				}
			}
			used[p] = append(used[p], use{c.Name, bind, c.Protocol})
		}
	}
	return nil
}

// nodeSpeed is a user's speed limit on one node. With per-node scope it is
// the full limit. With a shared limit the live share comes from the panel's
// demand-based policy (nodes.pushPolicies); this is only the node's default
// until a share arrives: the full limit where the user is active only here
// (or nowhere yet), else the floor (max(1, 5 % of the limit)).
func (sn *Snapshot) nodeSpeed(u *store.User, nodeID int64) int {
	if !sn.SharedSpeed[u.ID] {
		return u.SpeedLimitMbps
	}
	act := sn.ActiveNodes[u.ID]
	if len(act) == 0 || (len(act) == 1 && act[nodeID]) {
		return u.SpeedLimitMbps
	}
	return max(1, int(math.Ceil(float64(u.SpeedLimitMbps)*0.05)))
}

// SpeedActiveNodes returns, for every user with a speed limit, the nodes the
// user currently has live sessions on.
func SpeedActiveNodes(ctx context.Context, s *store.Store) (map[int64]map[int64]bool, error) {
	ss, err := s.ActiveSessions(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := map[int64]map[int64]bool{}
	for _, a := range ss {
		if out[a.UserID] == nil {
			out[a.UserID] = map[int64]bool{}
		}
		out[a.UserID][a.NodeID] = true
	}
	return out, nil
}

// SpeedShareKey summarises the shared-limit inputs (users with a limit and
// the nodes they are on); a change means node states must be re-rendered.
func SpeedShareKey(limits map[int64]int, active map[int64]map[int64]bool) string {
	uids := make([]int64, 0, len(limits))
	for uid, l := range limits {
		if l > 0 && len(active[uid]) > 0 {
			uids = append(uids, uid)
		}
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	var parts []string
	for _, uid := range uids {
		ns := make([]int64, 0, len(active[uid]))
		for n := range active[uid] {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
		parts = append(parts, fmt.Sprint(uid, limits[uid], ns))
	}
	return strings.Join(parts, ";")
}
