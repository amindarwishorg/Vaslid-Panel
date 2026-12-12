package subscription

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// App configuration (v1.3.0): the endpoints the Vaslid app may use, with
// everything its engines need. Built from the same hosts as the
// subscription (Build), so the app never sees a host the user may not use.
// docs/app-api.md documents the format.

// AppEndpoint is one connection choice in the app.
type AppEndpoint struct {
	ID       int64  `json:"id"` // host id
	Protocol string `json:"protocol"`
	// Variant: e.g. "vless · reality · tcp · vision", "hysteria2", "wireguard"
	Variant  string `json:"variant"`
	Remark   string `json:"remark"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	NodeID   int64  `json:"node_id,omitempty"`
	NodeName string `json:"node_name,omitempty"`
	Country  string `json:"country,omitempty"`
	// v1.4.0: from the geo of the endpoint's IP (flags, grouping)
	CountryCode string `json:"country_code,omitempty"`
	City        string `json:"city,omitempty"`
	// Access: dedicated|selected|public (the IP's mode) when known.
	Access string `json:"access,omitempty"`
	// Engine: xray (Xray core in the app: proxies, Hysteria2, WireGuard),
	// ikev2 (Android's built-in IKEv2), none (not available in the app:
	// Reason says why and which external route works).
	Engine string `json:"engine"`
	Reason string `json:"reason,omitempty"`
	// SecurityClass: how the traffic is protected (v1.4.0): reality | tls
	// (verified or pinned) | tls_noverify | protocol (encrypted by the
	// protocol, no TLS) | ipsec | none
	SecurityClass string `json:"security_class,omitempty"`
	// Charon: the strongSwan helper's parameters for Engine charon (v1.4.0:
	// IKEv2 PSK + EAP and IKEv1 PSK + XAuth, which Android's own VPN API
	// does not offer).
	Charon *AppCharon `json:"charon,omitempty"`
	// Outbound: the Xray outbound (tag "proxy") for Engine xray.
	Outbound map[string]any `json:"outbound,omitempty"`
	// Extra: further outbounds the proxy needs (the TLS fragment dialer).
	Extra []map[string]any `json:"extra_outbounds,omitempty"`
	// IKEv2: for Engine ikev2.
	IKEv2 *AppIKEv2 `json:"ikev2,omitempty"`
}

// AppIKEv2 is what Android's Ikev2VpnProfile needs (EAP-MSCHAPv2 with
// server certificate authentication).
type AppIKEv2 struct {
	Server   string `json:"server"`
	RemoteID string `json:"remote_id"`
	Username string `json:"username"`
	Password string `json:"password"`
	// CACert: PEM of the server's self-signed certificate; empty = the
	// server presents a publicly trusted certificate (system trust).
	CACert string `json:"ca_cert,omitempty"`
}

// AppCharon: one connection of the app's strongSwan helper.
type AppCharon struct {
	Mode     string `json:"mode"` // ikev2-psk-eap | ikev2-cert-eap | ikev1-xauth-psk
	Server   string `json:"server"`
	Port     int    `json:"port"`
	RemoteID string `json:"remote_id,omitempty"` // empty: any (IKEv1) / the address (IKEv2)
	Username string `json:"username"`
	Password string `json:"password"`
	PSK      string `json:"psk"`
	// CACert (ikev2-cert-eap): PEM of the core's self-signed or own CA
	// certificate; empty = a publicly trusted certificate (system CAs)
	CACert string `json:"ca_cert,omitempty"`
	// MTU (v1.5.0): the TUN MTU through a relay tunnel (0 = the helper's
	// default, 1400): the ESP-in-UDP packets must fit the tunnel
	MTU int `json:"mtu,omitempty"`
}

// AppConfig is the answer of GET /api/app/v1/config.
type AppConfig struct {
	Version   string        `json:"version"` // digest: unchanged config, unchanged version
	DNS       []string      `json:"dns"`
	Endpoints []AppEndpoint `json:"endpoints"`
}

// HostMeta adds node/IP facts to endpoints (looked up by the API layer).
type HostMeta struct {
	NodeID      int64
	NodeName    string
	Country     string
	CountryCode string // ISO 3166-1 alpha-2 (v1.4.0)
	City        string
	Access      string
	// DevCreds: the node's agent knows app device credentials (W-16)
	DevCreds bool
}

// AppConfig builds the app configuration from the user's items.
func (c *Context) AppConfig(meta map[int64]HostMeta) AppConfig {
	out := AppConfig{DNS: c.DNS, Endpoints: []AppEndpoint{}}
	if len(out.DNS) == 0 {
		out.DNS = []string{"1.1.1.1", "8.8.8.8"}
	}
	hosts := map[int64]*store.Host{}
	for _, h := range c.Hosts {
		hosts[h.ID] = h
	}
	for _, it := range c.Build() {
		h := hosts[it.HostID]
		if h == nil {
			continue
		}
		e := AppEndpoint{ID: it.HostID, Protocol: it.Protocol, Remark: it.Remark, Address: it.Address, Port: it.Port, Security: it.Security}
		if m, ok := meta[it.HostID]; ok {
			e.NodeID, e.NodeName, e.Country, e.Access = m.NodeID, m.NodeName, m.Country, m.Access
			e.CountryCode, e.City = m.CountryCode, m.City
		}
		core := c.Cores[h.CoreID]
		switch it.Protocol {
		case "vless", "vmess", "trojan", "shadowsocks":
			ib := c.Inbounds[*h.InboundID]
			po, err := protocols.ParseOutboundLink("proxy", it.Link)
			if err != nil {
				e.Engine, e.Reason = "none", "unsupported link"
				break
			}
			ob := po.Config
			eff := resolve(h, ib)
			if h.FragmentEnabled && eff.security == "tls" {
				ss, _ := ob["streamSettings"].(map[string]any)
				if ss == nil {
					ss = map[string]any{}
					ob["streamSettings"] = ss
				}
				ss["sockopt"] = map[string]any{"dialerProxy": "fragment"}
				e.Extra = append(e.Extra, map[string]any{"tag": "fragment", "protocol": "freedom",
					"settings": map[string]any{"fragment": map[string]any{"packets": h.FragmentPackets, "length": h.FragmentLength, "interval": h.FragmentInterval}}})
			}
			e.Engine, e.Outbound = "xray", ob
			e.Variant = xrayVariant(ib, eff, it.Link)
			e.SecurityClass = securityClass(it.Protocol, ob)
			if e.SecurityClass == "tls" && linkUnverifiedTLS(it.Link) {
				e.SecurityClass = "tls_noverify" // the parser drops allowInsecure; the link says it
			}
			switch {
			case e.SecurityClass == "tls_noverify":
				// TLS without certificate verification (no pin): open to an
				// active man in the middle. Not allowed by default (W-24);
				// allowed, the app's engine still refuses it — Xray 26
				// removed allowInsecure (pinning or a valid certificate)
				reason := "insecure_not_allowed"
				if c.AllowInsecureApp {
					reason = "insecure_tls_engine"
				}
				e.Engine, e.Reason, e.Outbound, e.Extra = "none", reason, nil, nil
			case plainOverInternet(it.Protocol, ob):
				// Xray ≥ 26.11 (the app's engine) refuses VLESS without
				// TLS/REALITY/encryption and Trojan without TLS to a public
				// address: the traffic would cross the internet unencrypted.
				e.Engine, e.Reason, e.Outbound, e.Extra = "none", "plain_unencrypted", nil, nil
			case e.SecurityClass == "none" && !c.AllowInsecureApp:
				// no encryption at all (e.g. Shadowsocks "none") and the
				// engine would run it: only when the administrator allows
				// insecure configurations
				e.Engine, e.Reason, e.Outbound, e.Extra = "none", "insecure_not_allowed", nil, nil
			}
		case contract.ProtoHysteria2:
			var hc protocols.HysteriaConfig
			json.Unmarshal(core.Config, &hc)
			if h.TunnelPort > 0 { // relay tunnel: the relay's port
				hc.Port = h.TunnelPort
			}
			tls := map[string]any{"alpn": []string{"h3"}}
			if d := protocols.HysteriaTLSDomain(h); hc.TLSMode == "acme" && d != "" {
				tls["serverName"] = d
			} else {
				// self-signed: pinned by the certificate hash, never "insecure"
				tls["serverName"] = hc.SNI
				tls["pinnedPeerCertSha256"] = hc.CertPin
			}
			ss := map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tls,
				"hysteriaSettings": map[string]any{"version": 2, "auth": c.User.Secret}}
			if o := core.Secrets["obfs_password"]; o != "" {
				ss["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": o}}}}
			}
			e.Engine, e.Variant, e.SecurityClass = "xray", "hysteria2", "tls"
			e.Outbound = map[string]any{"tag": "proxy", "protocol": "hysteria",
				"settings": map[string]any{"version": 2, "address": h.Address, "port": hc.Port}, "streamSettings": ss}
		case contract.ProtoWireGuard:
			var wc protocols.WireGuardConfig
			json.Unmarshal(core.Config, &wc)
			if h.TunnelPort > 0 {
				wc.Port = h.TunnelPort
			}
			if h.TunnelMTU > 0 && (wc.MTU == 0 || wc.MTU > h.TunnelMTU) {
				wc.MTU = h.TunnelMTU
			}
			ip, err := protocols.WireGuardPeerIP(wc.Subnet, c.User.ID)
			if c.DeviceID > 0 {
				ip, err = protocols.WireGuardDevicePeerIP(wc.Subnet, c.DeviceID, 0)
			}
			if err != nil {
				continue
			}
			e.Engine, e.Variant, e.SecurityClass = "xray", "wireguard", "protocol"
			e.Outbound = map[string]any{"tag": "proxy", "protocol": "wireguard", "settings": map[string]any{
				"secretKey": c.User.WGPrivateKey, "address": []string{ip + "/32"}, "mtu": wc.MTU, "noKernelTun": true,
				"peers": []any{map[string]any{"publicKey": wc.PublicKey, "endpoint": joinHostPort(h.Address, wc.Port), "keepAlive": 25, "allowedIPs": []string{"0.0.0.0/0", "::/0"}}}}}
		case contract.ProtoIKEv2:
			var ic protocols.IKEv2Config
			json.Unmarshal(core.Config, &ic)
			e.Variant = "ikev2 · eap-mschapv2"
			// v1.4.0: PSK + EAP through the app's strongSwan helper
			// (Android's built-in IKEv2 has no PSK + EAP)
			pskEAP := func(remoteID string) {
				e.Engine, e.Reason, e.Variant, e.SecurityClass = "charon", "", "ikev2 · psk + eap", "ipsec"
				e.Charon = &AppCharon{Mode: "ikev2-psk-eap", Server: h.Address, Port: 500, RemoteID: remoteID,
					Username: c.vpnName(), Password: c.User.Secret, PSK: core.Secrets["psk"], MTU: h.TunnelMTU}
			}
			// v1.4.0: a certificate core that Android's built-in client
			// cannot use (server identity ≠ address dialed, e.g. through a
			// relay; ECDSA certificate) and that has no PSK: the helper
			// verifies the certificate for the server's identity itself
			certEAPCfg := func() *AppCharon {
				ch := &AppCharon{Mode: "ikev2-cert-eap", Server: h.Address, Port: 500, RemoteID: strings.TrimSuffix(strings.TrimSpace(ic.ServerAddress), "."),
					Username: c.vpnName(), Password: c.User.Secret, MTU: h.TunnelMTU}
				if pinsCert(ic) {
					ch.CACert = core.Secrets["cert_pem"]
				}
				return ch
			}
			certEAP := func() {
				e.Engine, e.Reason, e.Variant, e.SecurityClass = "charon", "", "ikev2 · eap-mschapv2", "ipsec"
				e.Charon = certEAPCfg()
			}
			if ic.AuthMode == "psk" {
				pskEAP(ic.ServerAddress)
				break
			}
			if id := strings.TrimSuffix(strings.TrimSpace(ic.ServerAddress), "."); id != "" && !strings.EqualFold(id, strings.TrimSuffix(h.Address, ".")) {
				// Android's built-in IKEv2 expects the server to identify as
				// the address dialed; this core identifies by another name
				// (real test: charon "no matching peer config", AUTH_FAILED)
				e.Engine, e.Reason = "none", "ikev2_server_id"
				if core.Secrets["psk"] != "" {
					// the cert core's optional PSK + EAP connection
					// (agent: id "psk.<server address>")
					pskEAP("psk." + ic.ServerAddress)
				} else {
					certEAP()
				}
				break
			}
			if ic.CertSource != "acme" && !protocols.RSACert(core.Secrets["cert_pem"]) {
				// Android's built-in IKEv2 verifies RSA signatures only
				// (real test: ECDSA server certificate, "Unrecognized ASN.1
				// objects for Signature algorithm and Hash"). Agent v1.3.0
				// obtains RSA certificates for acme cores.
				e.Engine, e.Reason = "none", "ikev2_cert_ecdsa"
				if core.Secrets["psk"] != "" {
					pskEAP("psk." + ic.ServerAddress)
				} else {
					certEAP()
				}
				break
			}
			ik := &AppIKEv2{Server: h.Address, RemoteID: ic.ServerAddress, Username: c.vpnName(), Password: c.User.Secret}
			if pinsCert(ic) {
				ik.CACert = core.Secrets["cert_pem"]
			}
			e.Engine, e.IKEv2, e.SecurityClass = "ikev2", ik, "ipsec"
			// v1.5.0: the same connection through the app's strongSwan
			// helper; app 1.2.0 prefers it when its build has the helper
			// (per-session traffic counters, the app's kill switch,
			// reconnect and MTU, Android < 11). Older apps read "engine"
			// and keep Android's built-in client.
			e.Charon = certEAPCfg()
		case contract.ProtoL2TP:
			// v1.4.0 (W-27): L2TP is not offered in the app at all (no
			// engine for it on Android); it stays in the panel, the
			// subscription page and profiles, and in accounting
			continue
		case contract.ProtoIPsec:
			// v1.4.0: IKEv1 PSK + XAuth through the app's strongSwan helper
			e.Engine, e.Variant, e.SecurityClass = "charon", "ipsec xauth psk", "ipsec"
			e.Charon = &AppCharon{Mode: "ikev1-xauth-psk", Server: h.Address, Port: 500,
				Username: c.vpnName(), Password: c.User.Secret, PSK: core.Secrets["psk"], MTU: h.TunnelMTU}
		default:
			continue
		}
		out.Endpoints = append(out.Endpoints, e)
	}
	sort.SliceStable(out.Endpoints, func(i, j int) bool {
		ri, rj := engineRank(out.Endpoints[i].Engine), engineRank(out.Endpoints[j].Engine)
		return ri < rj
	})
	b, _ := json.Marshal(out)
	h := sha256.Sum256(b)
	out.Version = hex.EncodeToString(h[:8])
	return out
}

// AppConfigFor is AppConfig for one app device (W-16): endpoints on nodes
// whose agent knows device credentials use the device's own (revoking the
// device ends them at once, the user's links and other devices stay);
// endpoints on older nodes keep the user's (staged upgrades).
func (c *Context) AppConfigFor(meta map[int64]HostMeta, dev *store.DeviceCred) AppConfig {
	base := c.AppConfig(meta)
	if dev == nil || dev.UserID != c.User.ID {
		return base
	}
	dc := *c
	dc.User, dc.DeviceID = dev.AsUser(c.User), dev.DeviceID
	mine := map[int64]AppEndpoint{}
	for _, e := range dc.AppConfig(meta).Endpoints {
		mine[e.ID] = e
	}
	for i, e := range base.Endpoints {
		if m, ok := meta[e.ID]; ok && m.DevCreds {
			if d, ok := mine[e.ID]; ok {
				base.Endpoints[i] = d
			}
		}
	}
	base.Version = ""
	b, _ := json.Marshal(base)
	h := sha256.Sum256(b)
	base.Version = hex.EncodeToString(h[:8])
	return base
}

func engineRank(e string) int {
	switch e {
	case "xray":
		return 0
	case "ikev2":
		return 1
	case "charon":
		return 2
	}
	return 3
}

func xrayVariant(ib *store.Inbound, e effective, link string) string {
	parts := []string{ib.Protocol}
	if e.security != "" && e.security != "none" {
		parts = append(parts, e.security)
	}
	if ib.Transport != "" {
		parts = append(parts, ib.Transport)
	}
	if strings.Contains(link, "flow=xtls-rprx-vision") {
		parts = append(parts, "vision")
	}
	return strings.Join(parts, " · ")
}

// plainOverInternet: a VLESS (without VLESS encryption) or Trojan outbound
// with no transport security to a non-private server address.
// securityClass classifies an Xray outbound by how its traffic is really
// protected (plan E6): REALITY; TLS verified or pinned; TLS without
// verification; encryption of the protocol itself without TLS (VMess,
// Shadowsocks AEAD, VLESS encryption); none.
func securityClass(proto string, ob map[string]any) string {
	ss, _ := ob["streamSettings"].(map[string]any)
	sec, _ := ss["security"].(string)
	switch sec {
	case "reality":
		return "reality"
	case "tls":
		ts, _ := ss["tlsSettings"].(map[string]any)
		insecure, _ := ts["allowInsecure"].(bool)
		pin, _ := ts["pinnedPeerCertSha256"].(string)
		if insecure && pin == "" {
			return "tls_noverify"
		}
		return "tls"
	}
	settings, _ := ob["settings"].(map[string]any)
	switch proto {
	case "vmess":
		return "protocol"
	case "shadowsocks":
		if sv, _ := settings["servers"].([]any); len(sv) > 0 {
			if s0, _ := sv[0].(map[string]any); s0 != nil {
				if m, _ := s0["method"].(string); m == "none" || m == "plain" {
					return "none"
				}
			}
		}
		return "protocol"
	case "vless":
		if vn, _ := settings["vnext"].([]any); len(vn) > 0 {
			if v, _ := vn[0].(map[string]any); v != nil {
				if users, _ := v["users"].([]any); len(users) > 0 {
					if u, _ := users[0].(map[string]any); u != nil {
						if enc, _ := u["encryption"].(string); enc != "" && enc != "none" {
							return "protocol"
						}
					}
				}
			}
		}
	}
	return "none"
}

// linkUnverifiedTLS: the share link asks for TLS without certificate
// verification and without a certificate pin.
func linkUnverifiedTLS(link string) bool {
	u, err := url.Parse(link)
	if err != nil || u.Scheme == "vmess" {
		if strings.HasPrefix(link, "vmess://") {
			raw := strings.TrimPrefix(link, "vmess://")
			b, err := base64.StdEncoding.DecodeString(raw)
			if err != nil {
				b, _ = base64.RawStdEncoding.DecodeString(raw)
			}
			var v map[string]any
			if json.Unmarshal(b, &v) == nil {
				ai := fmt.Sprint(v["allowInsecure"])
				return (ai == "1" || ai == "true") && fmt.Sprint(v["pcs"]) == "<nil>"
			}
		}
		return false
	}
	q := u.Query()
	ai := q.Get("allowInsecure")
	return (ai == "1" || ai == "true" || q.Get("insecure") == "1") && q.Get("pcs") == ""
}

func plainOverInternet(proto string, ob map[string]any) bool {
	if proto != "vless" && proto != "trojan" {
		return false
	}
	if ss, _ := ob["streamSettings"].(map[string]any); ss != nil {
		if sec, _ := ss["security"].(string); sec != "" && sec != "none" {
			return false
		}
	}
	settings, _ := ob["settings"].(map[string]any)
	var addr string
	if proto == "vless" {
		vn, _ := settings["vnext"].([]any)
		if len(vn) == 0 {
			return true
		}
		v, _ := vn[0].(map[string]any)
		addr, _ = v["address"].(string)
		if users, _ := v["users"].([]any); len(users) > 0 {
			if u, _ := users[0].(map[string]any); u != nil {
				if enc, _ := u["encryption"].(string); enc != "" && enc != "none" {
					return false
				}
			}
		}
	} else {
		sv, _ := settings["servers"].([]any)
		if len(sv) == 0 {
			return true
		}
		v, _ := sv[0].(map[string]any)
		addr, _ = v["address"].(string)
	}
	if ip := net.ParseIP(addr); ip != nil {
		return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	a := strings.TrimSuffix(strings.ToLower(addr), ".")
	return a != "localhost" && !strings.HasSuffix(a, ".local") && !strings.HasSuffix(a, ".lan") && !strings.HasSuffix(a, ".internal")
}
