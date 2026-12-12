// Package subscription renders client configuration for a user: share links
// for Xray and Hysteria2, WireGuard .conf, IKEv2 profiles (.mobileconfig,
// .sswan), text credentials for L2TP/IPsec and the subscription page.
package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/jalali"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Context carries the facts needed to render a user's configs.
type Context struct {
	User       *store.User
	Hosts      []*store.Host
	Cores      map[int64]*store.Core
	Inbounds   map[int64]*store.Inbound
	Nodes      map[int64]*store.Node
	ServerName string
	DNS        []string
	Loc        *time.Location
	Now        time.Time
	// DedicatedIPs: the user's own dedicated IPs ("ip (domain)"), shown on
	// the page when the admin allows it
	DedicatedIPs []string
	// AllowInsecureApp: the app may use Xray configs with an unverified TLS
	// certificate (panel setting, default off; v1.4.0)
	AllowInsecureApp bool
	// DeviceID (W-16): User carries this app device's own credentials
	// (AppConfigFor); 0 = the user's.
	DeviceID int64
}

// vpnName is the EAP/XAuth name of the credentials in use.
func (c *Context) vpnName() string { return contract.DeviceEmail(c.User.ID, c.DeviceID) }

// Item is one rendered connection of the user.
type Item struct {
	HostID   int64    `json:"host_id"`
	Protocol string   `json:"protocol"`
	Remark   string   `json:"remark"`
	Address  string   `json:"address"`
	Port     int      `json:"port"`
	Link     string   `json:"link,omitempty"`  // share URI
	Text     string   `json:"text,omitempty"`  // human readable / importable text
	Files    []File   `json:"files,omitempty"` // downloadable profiles
	Notes    []string `json:"notes,omitempty"`
	// Security is what the link really provides (shown as is):
	// tls (verified certificate) | reality | pinned (self-signed, pinned
	// hash) | insecure (certificate not checked) | none (no TLS) |
	// ss (Shadowsocks AEAD) | wireguard | ipsec
	Security string `json:"security"`
}

// File is a downloadable profile.
type File struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // wg|mobileconfig|sswan
}

// HumanBytes formats bytes like "1.25 GB".
func HumanBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	f := float64(b)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", b)
	}
	return strconv.FormatFloat(f, 'f', 2, 64) + " " + units[i]
}

// DaysLeft returns remaining whole days (-1 = unlimited).
func DaysLeft(u *store.User, now time.Time) int {
	if u.ExpireAt == nil {
		if u.OnHold && u.ActivatedAt == nil {
			return u.OnHoldDays
		}
		return -1
	}
	d := (*u.ExpireAt - now.Unix()) / 86400
	if *u.ExpireAt > now.Unix() && d == 0 {
		return 0
	}
	if d < 0 {
		return 0
	}
	return int(d)
}

var statusFA = map[string]string{store.StatusActive: "فعال", store.StatusLimited: "تمام‌شده", store.StatusExpired: "منقضی", store.StatusOnHold: "در انتظار فعال‌سازی", store.StatusDisabled: "غیرفعال"}

// RemarkVariables lists the dynamic placeholders a host display name may use.
var RemarkVariables = []string{"{USERNAME}", "{PROTOCOL}", "{EXPIRE_DATE}", "{DAYS_LEFT}", "{DATA_USAGE}", "{DATA_LEFT}", "{DATA_LIMIT}", "{SERVER_NAME}", "{NODE_NAME}", "{STATUS}"}

// RenderRemark substitutes host display-name variables.
func (c *Context) RenderRemark(h *store.Host) string {
	u := c.User
	exp := "∞"
	if u.ExpireAt != nil {
		exp = jalali.Format(time.Unix(*u.ExpireAt, 0).In(c.Loc))
	}
	days := "∞"
	if d := DaysLeft(u, c.Now); d >= 0 {
		days = strconv.Itoa(d)
	}
	limit, left := "∞", "∞"
	if u.DataLimit > 0 {
		limit = HumanBytes(u.DataLimit)
		rem := u.DataLimit - u.UsedBytes
		if rem < 0 {
			rem = 0
		}
		left = HumanBytes(rem)
	}
	node := ""
	if h.NodeID != nil {
		if n := c.Nodes[*h.NodeID]; n != nil {
			node = n.Name
		}
	}
	r := strings.NewReplacer(
		"{USERNAME}", u.Username, "{PROTOCOL}", strings.ToUpper(h.Protocol), "{EXPIRE_DATE}", exp, "{DAYS_LEFT}", days,
		"{DATA_USAGE}", HumanBytes(u.UsedBytes), "{DATA_LEFT}", left, "{DATA_LIMIT}", limit,
		"{SERVER_NAME}", c.ServerName, "{NODE_NAME}", node, "{STATUS}", statusFA[u.Status])
	return r.Replace(h.Remark)
}

func joinHostPort(h string, p int) string { return net.JoinHostPort(h, strconv.Itoa(p)) }

// effective computes host overrides with inbound fallbacks.
type effective struct {
	port                               int
	sni, fp, path, host, security, sid string
	alpn                               []string
	pbk, svc                           string
	insecure                           bool
	pin                                string
}

func resolve(h *store.Host, ib *store.Inbound) effective {
	e := effective{port: ib.Port, sni: ib.Config.SNI, fp: ib.Config.Fingerprint, path: ib.Config.Path, host: ib.Config.HostHeader,
		security: ib.Security, alpn: ib.Config.ALPN, pbk: ib.Config.RealityPub, svc: ib.Config.ServiceName, insecure: h.AllowInsecure}
	if len(ib.Config.ShortIDs) > 0 {
		e.sid = ib.Config.ShortIDs[0]
	}
	if h.Port != nil && *h.Port > 0 {
		e.port = int(*h.Port)
	}
	if ib.Security == "tls" {
		e.sni = protocols.HostTLSDomain(h, ib)
	} else if h.SNI != "" {
		e.sni = h.SNI
	}
	if h.Fingerprint != "" {
		e.fp = h.Fingerprint
	}
	if h.Path != "" {
		e.path = h.Path
	}
	if h.HostHeader != "" {
		e.host = h.HostHeader
	}
	if h.ALPN != "" {
		e.alpn = strings.Split(h.ALPN, ",")
	}
	if h.Security != "" {
		e.security = h.Security
	}
	if ib.Security == "tls" && ib.Config.TLSMode == "self" {
		e.insecure, e.pin = true, ib.Config.CertPin
	}
	if e.security == "tls" && e.fp == "" {
		// a browser TLS fingerprint (uTLS) like REALITY links: Hiddify and
		// sing-box clients otherwise use Go's own ClientHello
		e.fp = "chrome"
	}
	return e
}

// TLSTarget is what a client of an xray host verifies: the address it
// dials, the TLS server name and whether certificate checks are skipped.
type TLSTarget struct {
	Address  string
	Port     int
	Security string // none|tls|reality
	SNI      string
	ALPN     []string
	Insecure bool // allowInsecure in the link (the client does not verify)
	Pinned   bool // self-signed certificate pinned by its hash
}

// HostTLSTarget returns the TLS parameters a host's link carries.
func HostTLSTarget(h *store.Host, ib *store.Inbound) TLSTarget {
	e := resolve(h, ib)
	return TLSTarget{Address: h.Address, Port: e.port, Security: e.security, SNI: e.sni, ALPN: e.alpn, Insecure: e.insecure, Pinned: e.pin != ""}
}

func (e effective) query(ib *store.Inbound, h *store.Host) url.Values {
	q := url.Values{}
	q.Set("type", ib.Transport)
	q.Set("security", e.security)
	switch e.security {
	case "tls":
		if e.sni != "" {
			q.Set("sni", e.sni)
		}
		if e.fp != "" {
			q.Set("fp", e.fp)
		}
		if len(e.alpn) > 0 {
			q.Set("alpn", strings.Join(e.alpn, ","))
		}
		if e.insecure {
			q.Set("allowInsecure", "1") // legacy clients
		}
		if e.pin != "" {
			q.Set("pcs", e.pin) // Xray >= 26 pinnedPeerCertSha256
		}
	case "reality":
		q.Set("sni", e.sni)
		q.Set("fp", firstNonEmpty(e.fp, "chrome"))
		q.Set("pbk", e.pbk)
		if e.sid != "" {
			q.Set("sid", e.sid)
		}
	}
	switch ib.Transport {
	case "ws":
		q.Set("path", e.path)
		if e.host != "" {
			q.Set("host", e.host)
		}
	case "grpc":
		q.Set("serviceName", e.svc)
		q.Set("mode", "gun")
	case "tcp":
		q.Set("headerType", "none")
	}
	if h.FragmentEnabled && e.security == "tls" {
		// Client side TLS ClientHello fragmentation ("ضدفیلترینگ"). Encoded as
		// packets,length,interval as understood by Hiddify/v2rayNG-family clients;
		// the JSON subscription carries the canonical xray fragment outbound.
		q.Set("fragment", h.FragmentPackets+","+h.FragmentLength+","+h.FragmentInterval)
	}
	return q
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// XrayLink renders a share URI for an xray host.
func (c *Context) XrayLink(h *store.Host, ib *store.Inbound) string {
	u := c.User
	remark := c.RenderRemark(h)
	if ib.Protocol == "shadowsocks" {
		port := ib.Port
		if h.Port != nil && *h.Port > 0 {
			port = int(*h.Port)
		}
		pw := protocols.SSUserKey(ib, u)
		if sk := ib.Secrets["ss_server_key"]; sk != "" {
			pw = sk + ":" + pw
		}
		info := base64.RawURLEncoding.EncodeToString([]byte(ib.Config.SSMethod + ":" + pw))
		return "ss://" + info + "@" + joinHostPort(h.Address, port) + "#" + url.PathEscape(remark)
	}
	e := resolve(h, ib)
	q := e.query(ib, h)
	switch ib.Protocol {
	case "vless":
		q.Set("encryption", "none")
		if f := protocols.VisionFlow(ib); f != "" && (e.security == "tls" || e.security == "reality") {
			q.Set("flow", f)
		}
		return "vless://" + u.UUID + "@" + joinHostPort(h.Address, e.port) + "?" + q.Encode() + "#" + url.PathEscape(remark)
	case "trojan":
		return "trojan://" + url.PathEscape(u.Secret) + "@" + joinHostPort(h.Address, e.port) + "?" + q.Encode() + "#" + url.PathEscape(remark)
	case "vmess":
		v := map[string]any{"v": "2", "ps": remark, "add": h.Address, "port": strconv.Itoa(e.port), "id": u.UUID, "aid": "0",
			// explicit cipher (v1.4.0): with "auto" sing-box based clients
			// (Hiddify, NekoBox, …) pick no VMess encryption ("zero") on
			// a TLS transport, which Xray 26 refuses (real test: Hiddify core
			// 5.9.15/6.0.0, VMess WS TLS failed, aes-128-gcm works)
			"scy": "aes-128-gcm",
			"net": ib.Transport, "type": "none", "host": e.host, "path": e.path, "tls": "", "sni": "", "alpn": "", "fp": ""}
		if ib.Transport == "grpc" {
			v["path"], v["type"] = e.svc, "gun"
		}
		if e.security == "tls" {
			v["tls"], v["sni"], v["alpn"], v["fp"] = "tls", e.sni, strings.Join(e.alpn, ","), e.fp
			if e.insecure {
				v["allowInsecure"] = true
			}
			if e.pin != "" {
				v["pcs"] = e.pin
			}
		}
		if h.FragmentEnabled && e.security == "tls" {
			v["fragment"] = h.FragmentPackets + "," + h.FragmentLength + "," + h.FragmentInterval
		}
		b, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	return ""
}

// Build renders every connection the user may use.
func (c *Context) Build() []Item {
	items := []Item{}
	u := c.User
	for _, h := range c.Hosts {
		core := c.Cores[h.CoreID]
		if core == nil {
			continue
		}
		if h.NodeID != nil {
			active := false
			for _, n := range core.Nodes {
				active = active || n.NodeID == *h.NodeID
			}
			if !active {
				continue // core is not running on that node: the link would not work
			}
		} else if len(core.Nodes) == 0 {
			continue
		}
		it := Item{HostID: h.ID, Protocol: h.Protocol, Remark: c.RenderRemark(h), Address: h.Address}
		switch h.Protocol {
		case "vless", "vmess", "trojan", "shadowsocks":
			if h.InboundID == nil {
				continue
			}
			ib := c.Inbounds[*h.InboundID]
			if ib == nil {
				continue
			}
			e := resolve(h, ib)
			it.Port = e.port
			it.Link = c.XrayLink(h, ib)
			switch {
			case ib.Protocol == "shadowsocks":
				it.Security = "ss"
			case e.security == "reality":
				it.Security = "reality"
			case e.security == "tls" && e.pin != "":
				it.Security = "pinned"
			case e.security == "tls" && e.insecure:
				it.Security = "insecure"
			case e.security == "tls":
				it.Security = "tls"
			default:
				it.Security = "none"
			}
		case contract.ProtoHysteria2:
			var hc protocols.HysteriaConfig
			json.Unmarshal(core.Config, &hc)
			if h.TunnelPort > 0 { // relay tunnel: the relay's port
				hc.Port = h.TunnelPort
			}
			it.Port = hc.Port
			q := url.Values{}
			if o := core.Secrets["obfs_password"]; o != "" {
				q.Set("obfs", "salamander")
				q.Set("obfs-password", o)
			}
			if d := protocols.HysteriaTLSDomain(h); hc.TLSMode == "acme" && d != "" {
				// The node serves a Let's Encrypt certificate for d: clients
				// verify it normally (no insecure, no pin).
				q.Set("sni", d)
				it.Security = "tls"
			} else {
				q.Set("sni", hc.SNI)
				q.Set("insecure", "1")
				q.Set("pinSHA256", hc.CertPin)
				it.Security = "pinned"
				it.Notes = []string{"گواهی سرور خودامضا است و با pinSHA256 در لینک تأیید می‌شود؛ کلاینت‌هایی مثل V2Box که «اتصال ناامن» را حذف کرده‌اند به حالت گواهی معتبر (ACME) نیاز دارند."}
			}
			// The auth string is the user's secret alone: clients disagree on
			// how to read "user:pass" userinfo (whole string, password only),
			// while a single token is sent verbatim by every client. The agent
			// still accepts the older "u7:secret" form.
			it.Link = "hysteria2://" + url.PathEscape(u.Secret) + "@" + joinHostPort(h.Address, hc.Port) + "/?" + q.Encode() + "#" + url.PathEscape(it.Remark)
		case contract.ProtoWireGuard:
			var wc protocols.WireGuardConfig
			json.Unmarshal(core.Config, &wc)
			if h.TunnelPort > 0 {
				wc.Port = h.TunnelPort
			}
			if h.TunnelMTU > 0 && (wc.MTU == 0 || wc.MTU > h.TunnelMTU) {
				wc.MTU = h.TunnelMTU
			}
			ip, err := protocols.WireGuardPeerIP(wc.Subnet, u.ID)
			if err != nil {
				continue
			}
			it.Port = wc.Port
			it.Text = c.WireGuardConf(h, wc, ip)
			q := url.Values{}
			q.Set("publickey", wc.PublicKey)
			q.Set("address", ip+"/32")
			q.Set("mtu", strconv.Itoa(wc.MTU))
			it.Link = "wireguard://" + url.PathEscape(u.WGPrivateKey) + "@" + joinHostPort(h.Address, wc.Port) + "?" + q.Encode() + "#" + url.PathEscape(it.Remark)
			it.Files = []File{{Name: safeName(it.Remark) + ".conf", Kind: "wg"}}
			it.Security = "wireguard"
		case contract.ProtoIKEv2:
			var ic protocols.IKEv2Config
			json.Unmarshal(core.Config, &ic)
			it.Port = 500
			it.Security = "ipsec"
			lines := []string{"نوع: IKEv2", "سرور: " + h.Address, "Remote ID: " + ic.ServerAddress, "نام کاربری: " + contract.UserEmail(u.ID), "رمز عبور: " + u.Secret}
			if ic.AuthMode == "psk" {
				lines = append(lines, "احراز هویت سرور: کلید مشترک (PSK)", "کلید مشترک: "+core.Secrets["psk"], "احراز هویت کاربر: نام کاربری و رمز (EAP-MSCHAPv2)")
			} else {
				lines = append(lines, "احراز هویت سرور: گواهی", "احراز هویت کاربر: نام کاربری و رمز (EAP-MSCHAPv2)")
			}
			it.Text = strings.Join(lines, "\n")
			it.Files = []File{{Name: safeName(it.Remark) + ".mobileconfig", Kind: "mobileconfig"},
				{Name: safeName(it.Remark) + "-ondemand.mobileconfig", Kind: "mobileconfig-ondemand"}}
			if ic.AuthMode == "cert" {
				it.Files = append(it.Files, File{Name: safeName(it.Remark) + ".sswan", Kind: "sswan"})
			}
			it.Notes = []string{noteIKEv2OnDemand, noteAndroidAlwaysOn}
		case contract.ProtoL2TP:
			it.Notes = []string{noteNativeNoKillSwitch}
			it.Port = 1701
			it.Security = "ipsec"
			it.Text = strings.Join([]string{"نوع: L2TP/IPsec PSK", "سرور: " + h.Address, "کلید مشترک (IPsec PSK): " + core.Secrets["psk"],
				"نام کاربری: " + contract.UserEmail(u.ID), "رمز عبور: " + u.Secret}, "\n")
		case contract.ProtoIPsec:
			it.Port = 500
			it.Security = "ipsec"
			it.Text = strings.Join([]string{"نوع: IPsec Xauth PSK (Cisco IPsec)", "سرور: " + h.Address, "کلید مشترک (IPsec PSK): " + core.Secrets["psk"],
				"نام کاربری: " + contract.UserEmail(u.ID), "رمز عبور: " + u.Secret}, "\n")
		default:
			continue
		}
		items = append(items, it)
	}
	return items
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '/' || r == '\\' || r == '"' || r == '\n' || r == '\r' || r < 32 {
			b.WriteRune('_')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		out = "vaslid"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// WireGuardConf renders a WireGuard client config.
func (c *Context) WireGuardConf(h *store.Host, wc protocols.WireGuardConfig, ip string) string {
	dns := "1.1.1.1"
	if len(c.DNS) > 0 {
		dns = strings.Join(c.DNS, ", ")
	}
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\nMTU = %d\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s\nPersistentKeepalive = 25\n",
		c.User.WGPrivateKey, ip, dns, wc.MTU, wc.PublicKey, joinHostPort(h.Address, wc.Port))
}

// LinksBase64 returns the standard base64 subscription body (one URI per line).
func LinksBase64(items []Item) string {
	lines := []string{}
	for _, it := range items {
		if it.Link != "" {
			lines = append(lines, it.Link)
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
}

// UserInfoHeader renders the subscription-userinfo header understood by clients.
func UserInfoHeader(u *store.User) string {
	exp := int64(0)
	if u.ExpireAt != nil {
		exp = *u.ExpireAt
	}
	return fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", u.UsedBytes, u.DataLimit, exp)
}

// Fixed guidance on the subscription page (translations in pagefmt.go).
const (
	noteIKEv2OnDemand      = "آیفون/مک: فایل «ondemand» اتصال را در Wi‑Fi و داده همراه خودکار برقرار می‌کند و بعد از تغییر شبکه یا ری‌استارت دوباره وصل می‌شود. این Kill Switch نیست: تا برقراری دوباره اتصال، برنامه‌ها ممکن است مستقیم به اینترنت دسترسی داشته باشند (قفل کامل فقط روی دستگاه Supervised با MDM ممکن است)."
	noteAndroidAlwaysOn    = "اندروید (strongSwan): تنظیمات ← شبکه ← VPN ← چرخ‌دنده strongSwan ← «VPN همیشه روشن» و «مسدود کردن اتصال‌های بدون VPN» را روشن کنید؛ این قفل سیستم‌عامل است و فایل اشتراک نمی‌تواند آن را خودکار فعال کند."
	noteNativeNoKillSwitch = "کلاینت داخلی L2TP در iOS/اندروید جدید وجود ندارد یا Always‑on ندارد؛ اتصال مجدد خودکار، Kill Switch محسوب نمی‌شود."
)
