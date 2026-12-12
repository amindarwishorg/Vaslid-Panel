package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// XrayUntrustedHeader is a header name no client knows (a node secret, set
// by the agent from its data directory; random per process until then). WS
// inbounds list it as the only "trusted" forwarded header, so X-Forwarded-For
// of ordinary requests is ignored.
var XrayUntrustedHeader = "X-Vsl-" + randomHex(16)

// xffTrustHeader is the header that marks requests of a trusted proxy: the
// admin's (explicitly configured) or the node secret (trust nobody).
func xffTrustHeader(spec *contract.XraySpec) string {
	if spec != nil && spec.ProxyHeader != "" {
		return spec.ProxyHeader
	}
	return XrayUntrustedHeader
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// XrayAPIPort is the loopback port of the xray gRPC API (stats + handler).
const XrayAPIPort = 10085

// XrayProxyMark marks xray's direct outbound; with ShapedMark (same prefix)
// every connection xray makes for a user carries 0x1xxxxxxx.
const XrayProxyMark = 0x10000000

// ShapedMark returns the fwmark used for a speed-limited user's xray traffic.
func ShapedMark(userID int64) uint32 { return 0x10000000 | uint32(userID&0x0fffffff) }

// XrayPaths are resolved file locations for the xray runtime.
type XrayPaths struct {
	Config  string
	CertDir string
}

// RenderXray builds the xray server JSON for the merged xray spec.
// certFor returns the (cert, key) file paths for a TLS inbound.
func RenderXray(spec *contract.XraySpec, limits map[int64]int, certFor func(ib contract.XrayInbound) (string, string)) ([]byte, error) {
	base := map[string]any{}
	if len(spec.Extra) > 0 {
		if err := json.Unmarshal(spec.Extra, &base); err != nil {
			return nil, fmt.Errorf("extra config: %w", err)
		}
	}
	// access log in tmpfs: the agent maps client ip:port -> user from it to
	// close one user's connections without touching others behind the same
	// IP (xrayconn.go); read and truncated continuously, never on disk
	base["log"] = map[string]any{"loglevel": "warning", "access": XrayAccessLog}
	// HandlerService: live user add/remove; RoutingService: live kick rules.
	base["api"] = map[string]any{"tag": "api", "services": []string{"StatsService", "HandlerService", "RoutingService"}}
	base["stats"] = map[string]any{}
	base["policy"] = map[string]any{
		"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true, "handshake": 4, "connIdle": 300}},
		"system": map[string]any{"statsInboundUplink": true, "statsInboundDownlink": true},
	}
	inbounds := []any{map[string]any{"tag": "api", "listen": "127.0.0.1", "port": XrayAPIPort, "protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1"}}}
	for _, ib := range spec.Inbounds {
		m, err := xrayInboundTrusting(ib, certFor, xffTrustHeader(spec))
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", ib.Tag, err)
		}
		inbounds = append(inbounds, m)
	}
	base["inbounds"] = inbounds
	outbounds := []any{
		// marked like the shaped outbounds (user 0: no shaper class), so the
		// kernel refuses proxied connections to the node itself and to
		// link-local/private ranges (netfilter.go, VASLID-OUT)
		directOutbound(spec.SharedSource),
		map[string]any{"tag": "block", "protocol": "blackhole"},
	}
	for _, o := range spec.Outbounds {
		var m map[string]any
		if err := json.Unmarshal(o, &m); err != nil {
			return nil, fmt.Errorf("outbound: %w", err)
		}
		outbounds = append(outbounds, m)
	}
	rules := []any{map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"}}
	// Users with a speed limit egress through a marked freedom outbound so the
	// kernel shaper can classify their packets (see shaper.go).
	uids := make([]int64, 0, len(limits))
	for uid := range limits {
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	// The shaped rules list the user's email for every xray protocol of the
	// node, whether or not the user is currently enabled, so enabling or
	// disabling a user never changes the routing (no xray restart needed).
	shaped := []int64{}
	for _, uid := range uids {
		tag := "shaped-" + contract.UserEmail(uid)
		outbounds = append(outbounds, freedomOut(tag, spec.SharedSource, ShapedMark(uid)))
		shaped = append(shaped, uid)
	}
	// Dedicated IPs: the owner's traffic leaves through an outbound bound to
	// its own address (sendThrough), IPv4 only (no dedicated IPv6: never out
	// of the node's shared IPv6), marked like the other proxied traffic (the
	// kernel still refuses the node, link-local and private ranges) and with
	// the user's shaper mark when it has a speed limit.
	egressUIDs := make([]int64, 0, len(spec.Egress))
	for uid, local := range spec.Egress {
		if net.ParseIP(local) != nil {
			egressUIDs = append(egressUIDs, uid)
		}
	}
	sort.Slice(egressUIDs, func(i, j int) bool { return egressUIDs[i] < egressUIDs[j] })
	isShaped := map[int64]bool{}
	for _, uid := range shaped {
		isShaped[uid] = true
	}
	for _, uid := range egressUIDs {
		mark := uint32(XrayProxyMark)
		if isShaped[uid] {
			mark = ShapedMark(uid)
		}
		outbounds = append(outbounds, freedomOut(XrayEgressTag(uid, spec.Egress[uid]), spec.Egress[uid], mark))
	}
	blackholes := map[string]bool{"block": true}
	for _, o := range spec.Outbounds {
		var t struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		}
		if json.Unmarshal(o, &t) == nil && t.Protocol == "blackhole" {
			blackholes[t.Tag] = true
		}
	}
	var admin, blocking []any
	for _, r := range spec.Rules {
		var m map[string]any
		if err := json.Unmarshal(r, &m); err != nil {
			return nil, fmt.Errorf("rule: %w", err)
		}
		if _, ok := m["type"]; !ok {
			m["type"] = "field"
		}
		tag, _ := m["outboundTag"].(string)
		rt, _ := m["ruleTag"].(string)
		// device-limit kicks precede every route, the pool addresses' egress
		// rules included: routing is first match, and after those rules a
		// kicked device of a per-IP core still had its new connections
		// routed (F-140-03, real exit: a second device over the limit kept
		// 21 of 23 requests). Pool blocks keep their place: on a per-IP core
		// the traffic leaves from that core's own address.
		if blackholes[tag] && (len(egressUIDs) > 0 || strings.HasPrefix(rt, "vaslid-kick-")) {
			blocking = append(blocking, m) // kicks and admin blocks still apply to owners
			continue
		}
		admin = append(admin, m)
	}
	rules = append(rules, blocking...)
	// inbounds bound to a pool address: their traffic leaves from that
	// address (users the panel admitted there), before the owner rules (an
	// owner selected on a shared address leaves from the address it used)
	// and the admin's rules; shaped users keep their shaper mark
	byLocal := map[string][]string{}
	var dropTags []string
	for tag, local := range spec.InboundEgress {
		if local == EgressDrop || net.ParseIP(local) == nil {
			dropTags = append(dropTags, tag)
			continue
		}
		byLocal[local] = append(byLocal[local], tag)
	}
	sort.Strings(dropTags)
	if len(dropTags) > 0 {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": dropTags, "outboundTag": "block"})
	}
	locals := make([]string, 0, len(byLocal))
	for l := range byLocal {
		locals = append(locals, l)
		sort.Strings(byLocal[l])
	}
	sort.Strings(locals)
	for _, l := range locals {
		tags := byLocal[l]
		inTag := map[string]bool{}
		for _, t := range tags {
			inTag[t] = true
		}
		for _, uid := range shaped {
			var emails []string
			for _, ib := range spec.Inbounds {
				if !inTag[ib.Tag] {
					continue
				}
				for _, u := range ib.Users {
					if u.UserID == uid {
						emails = append(emails, u.Email(ib.Protocol))
					}
				}
			}
			if len(emails) == 0 {
				continue
			}
			emails = uniqStr(emails)
			t := XrayIPOutTag(l) + "-" + contract.UserEmail(uid)
			outbounds = append(outbounds, freedomOut(t, l, ShapedMark(uid)))
			rules = append(rules, map[string]any{"type": "field", "inboundTag": tags, "user": emails, "outboundTag": t})
		}
		outbounds = append(outbounds, freedomOut(XrayIPOutTag(l), l, XrayProxyMark))
		rules = append(rules, map[string]any{"type": "field", "inboundTag": tags, "outboundTag": XrayIPOutTag(l)})
	}
	// owners before the admin's other rules: a route to WARP or another
	// outbound would send an owner's traffic out of a different address
	for _, uid := range egressUIDs {
		rules = append(rules, map[string]any{"type": "field", "user": XrayUserEmails(spec, uid), "outboundTag": XrayEgressTag(uid, spec.Egress[uid])})
	}
	rules = append(rules, admin...)
	// Catch-all for shaped users comes after admin rules (admin routing wins).
	for _, uid := range shaped {
		if _, dedicated := spec.Egress[uid]; dedicated && net.ParseIP(spec.Egress[uid]) != nil {
			continue // its egress outbound carries the shaper mark
		}
		rules = append(rules, map[string]any{"type": "field", "user": XrayUserEmails(spec, uid), "outboundTag": "shaped-" + contract.UserEmail(uid)})
	}
	base["outbounds"] = outbounds
	base["routing"] = map[string]any{"domainStrategy": "AsIs", "rules": rules}
	return json.MarshalIndent(base, "", "  ")
}

// directOutbound is the shared freedom outbound; on a node with an IP pool
// it is bound to the node's main address (never a dedicated one).
func directOutbound(shared string) map[string]any {
	return freedomOut("direct", shared, XrayProxyMark)
}

// freedomOut is a freedom outbound with a socket mark; bound to an address
// (sendThrough, IPv4 only: no dedicated IPv6) it resolves to IPv4 only.
// The strategy is in sockopt (v1.4.0): Xray 26.11 deprecates
// freedom.domainStrategy and older releases accept sockopt.domainStrategy.
func freedomOut(tag, source string, mark any) map[string]any {
	sockopt := map[string]any{"mark": mark, "domainStrategy": "UseIPv4v6"}
	o := map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{},
		"streamSettings": map[string]any{"sockopt": sockopt}}
	if net.ParseIP(source) != nil {
		o["sendThrough"] = source
		sockopt["domainStrategy"] = "UseIPv4"
	}
	return o
}

// XrayIPOutTag is the outbound of the inbounds bound to one pool address.
func XrayIPOutTag(local string) string {
	return "ipout-" + strings.NewReplacer(".", "_", ":", "_").Replace(local)
}

func uniqStr(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// XrayEgressTag is the outbound tag of a user's dedicated-IP egress; it
// names the address, so a new address is a new outbound (live swap).
func XrayEgressTag(uid int64, local string) string {
	return "egress-" + contract.UserEmail(uid) + "-" + strings.NewReplacer(".", "_", ":", "_").Replace(local)
}

// SSPlaceholderEmail is the email of the reserved Shadowsocks-2022 user.
const SSPlaceholderEmail = "vaslid-reserved"

// xrayInbound renders an inbound trusting no forwarded header (node secret).
func xrayInbound(ib contract.XrayInbound, certFor func(contract.XrayInbound) (string, string)) (map[string]any, error) {
	return xrayInboundTrusting(ib, certFor, XrayUntrustedHeader)
}

// xrayInboundTrusting renders an inbound; WebSocket inbounds trust
// X-Forwarded-For only on requests carrying trustHeader.
func xrayInboundTrusting(ib contract.XrayInbound, certFor func(contract.XrayInbound) (string, string), trustHeader string) (map[string]any, error) {
	clients := []any{}
	settings := map[string]any{}
	for _, u := range ib.Users {
		email := u.Email(ib.Protocol)
		switch ib.Protocol {
		case "vless":
			c := map[string]any{"id": u.UUID, "email": email, "level": 0}
			if u.Flow != "" {
				c["flow"] = u.Flow
			}
			clients = append(clients, c)
		case "vmess":
			clients = append(clients, map[string]any{"id": u.UUID, "email": email, "level": 0})
		case "trojan":
			clients = append(clients, map[string]any{"password": u.Password, "email": email, "level": 0})
		case "shadowsocks":
			c := map[string]any{"password": u.Password, "email": email, "level": 0}
			if ib.SSServerKey == "" {
				c["method"] = ib.SSMethod
			}
			clients = append(clients, c)
		default:
			return nil, fmt.Errorf("unsupported protocol %q", ib.Protocol)
		}
	}
	if ib.Protocol == "shadowsocks" && ib.SSServerKey != "" && ib.SSPlaceholder != "" {
		clients = append(clients, map[string]any{"password": ib.SSPlaceholder, "email": SSPlaceholderEmail, "level": 0})
	}
	settings["clients"] = clients
	switch ib.Protocol {
	case "vless":
		settings["decryption"] = "none"
	case "shadowsocks":
		settings["network"] = "tcp,udp"
		if ib.SSServerKey != "" {
			settings["method"] = ib.SSMethod
			settings["password"] = ib.SSServerKey
		}
	}
	listen := "0.0.0.0"
	if ib.Listen != "" && net.ParseIP(ib.Listen) != nil {
		listen = ib.Listen // core bound to a dedicated IP
	}
	m := map[string]any{"tag": ib.Tag, "listen": listen, "port": ib.Port, "protocol": ib.Protocol, "settings": settings,
		"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}}}
	if ib.Protocol == "shadowsocks" {
		return m, nil
	}
	network := ib.Transport
	if network == "tcp" {
		network = "raw"
	}
	ss := map[string]any{"network": network, "security": ib.Security}
	switch ib.Security {
	case "tls":
		cert, key := certFor(ib)
		t := map[string]any{"serverName": ib.SNI, "certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}, "minVersion": "1.2"}
		if len(ib.ALPN) > 0 {
			t["alpn"] = ib.ALPN
		}
		ss["tlsSettings"] = t
	case "reality":
		if ib.Reality == nil {
			return nil, fmt.Errorf("reality settings missing")
		}
		ss["realitySettings"] = map[string]any{"show": false, "target": ib.Reality.Dest, "xver": 0, "serverNames": ib.Reality.ServerNames,
			"privateKey": ib.Reality.PrivateKey, "shortIds": ib.Reality.ShortIDs}
	case "none", "":
		ss["security"] = "none"
	}
	switch ib.Transport {
	case "ws":
		w := map[string]any{"path": ib.Path}
		if ib.HostHeader != "" {
			w["host"] = ib.HostHeader
		}
		ss["wsSettings"] = w
		// X-Forwarded-For only from an explicitly trusted proxy: xray (26.3)
		// takes the client address from X-Forwarded-For of ANY request unless
		// trustedXForwardedFor lists headers, and then only when one of them
		// is present. A forged XFF let a user hide its real address (port 0):
		// its connections could not be closed on a cut-off and its device
		// identity was arbitrary.
		ss["sockopt"] = map[string]any{"trustedXForwardedFor": []string{trustHeader}}
	case "grpc":
		ss["grpcSettings"] = map[string]any{"serviceName": ib.ServiceName}
	}
	m["streamSettings"] = ss
	return m, nil
}

// ---- stats ----

// xrayStat is one entry from `xray api statsquery`.
type xrayStat struct {
	Name  string      `json:"name"`
	Value json.Number `json:"value"`
}

// XrayProtocols lists the xray protocols that have inbounds in the spec.
func XrayProtocols(spec *contract.XraySpec) []string {
	set := map[string]bool{}
	for _, ib := range spec.Inbounds {
		set[ib.Protocol] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// XrayUserEmails returns the emails a user has (or would have) on this node:
// one per xray protocol of the spec, plus the emails of the user's app
// device credentials in the spec (W-16) — routing rules (speed, egress,
// blocks) must match every credential of the user.
// xrayOwnEmails: the xray emails of a user's own credential (no device
// credentials).
func xrayOwnEmails(spec *contract.XraySpec, uid int64) []string {
	out := []string{}
	for _, p := range XrayProtocols(spec) {
		out = append(out, contract.XrayEmail(uid, p))
	}
	return out
}

func XrayUserEmails(spec *contract.XraySpec, uid int64) []string {
	out := []string{}
	for _, p := range XrayProtocols(spec) {
		out = append(out, contract.XrayEmail(uid, p))
	}
	seen := map[string]bool{}
	var dev []string
	for _, ib := range spec.Inbounds {
		for _, u := range ib.Users {
			if u.UserID == uid && u.Device > 0 {
				if e := u.Email(ib.Protocol); !seen[e] {
					seen[e] = true
					dev = append(dev, e)
				}
			}
		}
	}
	sort.Strings(dev)
	return append(out, dev...)
}

// XrayEmails returns every xray client email of each user in the spec
// (one per protocol the user has an inbound on), sorted.
func XrayEmails(spec *contract.XraySpec) map[int64][]string {
	seen := map[string]bool{}
	out := map[int64][]string{}
	for _, ib := range spec.Inbounds {
		for _, u := range ib.Users {
			e := u.Email(ib.Protocol)
			if !seen[e] {
				seen[e] = true
				out[u.UserID] = append(out[u.UserID], e)
			}
		}
	}
	for uid := range out {
		sort.Strings(out[uid])
	}
	return out
}

// XrayUsage is per-user traffic split by xray protocol ("" = unknown).
type XrayUsage map[int64]map[string][2]int64

// ParseXrayStats converts statsquery JSON into per-user, per-protocol deltas.
func ParseXrayStats(raw []byte) XrayUsage {
	var doc struct {
		Stat []xrayStat `json:"stat"`
	}
	out := XrayUsage{}
	if json.Unmarshal(raw, &doc) != nil {
		return out
	}
	for _, s := range doc.Stat {
		// user>>>u12.vless>>>traffic>>>uplink
		p := strings.Split(s.Name, ">>>")
		if len(p) != 4 || p[0] != "user" || p[2] != "traffic" {
			continue
		}
		uid, proto, ok := contract.ParseXrayEmail(p[1])
		if !ok {
			continue
		}
		v, _ := s.Value.Int64()
		if out[uid] == nil {
			out[uid] = map[string][2]int64{}
		}
		cur := out[uid][proto]
		if p[3] == "uplink" {
			cur[0] += v
		} else if p[3] == "downlink" {
			cur[1] += v
		}
		out[uid][proto] = cur
	}
	return out
}

// XrayRuntime manages the xray process (systemd unit vaslid-xray).
type XrayRuntime struct {
	Bin     string
	Dir     string // /etc/vaslid-agent/xray
	Runner  Runner
	Service string
}

// ConfigPath is the rendered config location.
func (x *XrayRuntime) ConfigPath() string { return filepath.Join(x.Dir, "config.json") }

// Collect queries and resets user traffic counters.
func (x *XrayRuntime) Collect(ctx context.Context) (XrayUsage, error) {
	out, err := x.Runner.Run(ctx, x.Bin, "api", "statsquery", fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort), "-pattern", "user>>>", "-reset")
	if err != nil {
		return nil, err
	}
	return ParseXrayStats(out), nil
}

// XrayOnline is one online source IP of a user on one xray protocol.
type XrayOnline struct {
	IP     string
	Proto  string
	Device int64 // app device credential (W-16), 0 = the user's own
}

// xrayDeviceEmails: every xray email of one app device credential in spec.
func xrayDeviceEmails(spec *contract.XraySpec, did int64) []string {
	var out []string
	seen := map[string]bool{}
	for _, ib := range spec.Inbounds {
		for _, u := range ib.Users {
			if u.Device == did {
				if e := u.Email(ib.Protocol); !seen[e] {
					seen[e] = true
					out = append(out, e)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// NormalizeIP strips the brackets xray puts around IPv6 addresses
// ("[2a01:4f8::1]"); ss and routing rules need the bare address.
func NormalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if strings.HasPrefix(ip, "[") {
		if i := strings.Index(ip, "]"); i > 0 {
			return ip[1:i]
		}
	}
	return ip
}

// OnlineIPs returns, per online user, their source IPs (device approximation)
// and the protocol each was seen on.
func (x *XrayRuntime) OnlineIPs(ctx context.Context) map[int64][]XrayOnline {
	res := map[int64][]XrayOnline{}
	out, err := x.Runner.Run(ctx, x.Bin, "api", "statsgetallonlineusers", fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort))
	if err != nil {
		return res
	}
	var doc struct {
		Users []string `json:"users"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return res
	}
	sort.Strings(doc.Users)
	for _, name := range doc.Users {
		p := strings.Split(name, ">>>")
		if len(p) < 2 {
			continue
		}
		uid, proto, did, ok := contract.ParseCred(p[1])
		if !ok {
			continue
		}
		ipsOut, err := x.Runner.Run(ctx, x.Bin, "api", "statsonlineiplist", fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort), "-email", p[1])
		if err != nil {
			continue
		}
		var ips struct {
			IPs map[string]json.Number `json:"ips"`
		}
		json.Unmarshal(ipsOut, &ips)
		keys := make([]string, 0, len(ips.IPs))
		for ip := range ips.IPs {
			keys = append(keys, NormalizeIP(ip))
		}
		sort.Strings(keys)
	next:
		for _, ip := range keys {
			for _, o := range res[uid] {
				if o.IP == ip && o.Device == did {
					continue next
				}
			}
			res[uid] = append(res[uid], XrayOnline{IP: ip, Proto: proto, Device: did})
		}
	}
	return res
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Total is a user's traffic over all xray protocols.
func (u XrayUsage) Total(uid int64) [2]int64 {
	var t [2]int64
	for _, v := range u[uid] {
		t[0] += v[0]
		t[1] += v[1]
	}
	return t
}
