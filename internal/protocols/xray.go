package protocols

import (
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/keys"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// SSMethods are the four Shadowsocks ciphers offered in the UI.
var SSMethods = []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}

// Fingerprints offered in the UI (uTLS).
var Fingerprints = []string{"chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"}

// InboundInput is the UI payload for an xray inbound.
type InboundInput struct {
	Tag         string   `json:"tag"`
	Protocol    string   `json:"protocol"`
	Transport   string   `json:"transport"`
	Security    string   `json:"security"`
	Port        int      `json:"port"`
	SNI         string   `json:"sni"`
	ALPN        []string `json:"alpn"`
	Fingerprint string   `json:"fingerprint"`
	Path        string   `json:"path"`
	HostHeader  string   `json:"host_header"`
	ServiceName string   `json:"service_name"`
	SSMethod    string   `json:"ss_method"`
	TLSMode     string   `json:"tls_mode"`
	RealityDest string   `json:"reality_dest"`
	RealityPriv string   `json:"reality_private_key"`
	ShortIDs    []string `json:"short_ids"`
}

var (
	tagRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,48}$`)
	svcRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	shortIDRe = regexp.MustCompile(`^([0-9a-f]{2}){0,8}$`)
	wsPathRe  = regexp.MustCompile(`^/[A-Za-z0-9._~%/-]*$`)
)

// TransportMatrix documents which (transport, security) pairs are valid.
// REALITY is not defined for WebSocket (it needs raw TCP or gRPC/H2 framing),
// and Shadowsocks only runs over raw TCP without TLS in Xray.
var TransportMatrix = map[string][]string{
	"tcp":  {"tls", "reality", "none"},
	"ws":   {"tls", "none"},
	"grpc": {"tls", "reality", "none"},
}

// NormalizeInbound validates an inbound. prev is the stored inbound on edit.
func NormalizeInbound(coreID int64, in InboundInput, prev *store.Inbound) (*store.Inbound, error) {
	ib := &store.Inbound{CoreID: coreID, Secrets: map[string]string{}}
	if prev != nil {
		ib.ID = prev.ID
		for k, v := range prev.Secrets {
			ib.Secrets[k] = v
		}
	}
	in.Tag = strings.TrimSpace(in.Tag)
	if !tagRe.MatchString(in.Tag) {
		return nil, verr("نام داخلی فقط حروف انگلیسی، اعداد، . _ - (حداکثر ۴۸)")
	}
	if in.Port < 1 || in.Port > 65535 {
		return nil, verr("پورت نامعتبر است")
	}
	ib.Tag, ib.Port, ib.Protocol = in.Tag, in.Port, in.Protocol
	switch in.Protocol {
	case "shadowsocks":
		ok := false
		for _, m := range SSMethods {
			ok = ok || m == in.SSMethod
		}
		if !ok {
			return nil, verr("الگوریتم رمز Shadowsocks را انتخاب کنید")
		}
		ib.Transport, ib.Security = "tcp", "none"
		ib.Config.SSMethod = in.SSMethod
		if n := keys.SS2022KeyLen(in.SSMethod); n > 0 {
			if cur := ib.Secrets["ss_server_key"]; cur == "" || prev == nil || prev.Config.SSMethod != in.SSMethod {
				ib.Secrets["ss_server_key"] = keys.SSKey(n)
			}
		} else {
			delete(ib.Secrets, "ss_server_key")
		}
		return ib, nil
	case "vless", "vmess", "trojan":
	default:
		return nil, verr("پروتکل اینباند نامعتبر است")
	}
	secs, ok := TransportMatrix[in.Transport]
	if !ok {
		return nil, verr("روش انتقال نامعتبر است (TCP، WebSocket، gRPC)")
	}
	valid := false
	for _, s := range secs {
		valid = valid || s == in.Security
	}
	if !valid {
		return nil, verr("رمزنگاری %s برای روش انتقال %s پشتیبانی نمی‌شود", in.Security, in.Transport)
	}
	if in.Security == "reality" && in.Protocol == "vmess" {
		return nil, verr("REALITY فقط برای VLESS و Trojan تعریف شده است؛ برای VMess از TLS استفاده کنید")
	}
	ib.Transport, ib.Security = in.Transport, in.Security
	c := &ib.Config
	if in.Fingerprint != "" && !store.ValidFingerprint(in.Fingerprint) {
		return nil, verr("اثرانگشت مرورگر نامعتبر است")
	}
	c.Fingerprint = in.Fingerprint
	for _, a := range in.ALPN {
		if a != "h2" && a != "http/1.1" && a != "h3" {
			return nil, verr("ALPN نامعتبر است")
		}
	}
	switch in.Transport {
	case "ws":
		if in.Path == "" {
			in.Path = "/ws"
		}
		if !wsPathRe.MatchString(in.Path) {
			return nil, verr("مسیر WebSocket باید با / شروع شود")
		}
		if in.HostHeader != "" && !store.ValidAddress(in.HostHeader) {
			return nil, verr("هدر Host نامعتبر است")
		}
		c.Path, c.HostHeader = in.Path, in.HostHeader
	case "grpc":
		if !svcRe.MatchString(in.ServiceName) {
			return nil, verr("نام سرویس gRPC الزامی است (حروف انگلیسی، اعداد، . _ -)")
		}
		c.ServiceName = in.ServiceName
	}
	switch in.Security {
	case "tls":
		if !store.ValidAddress(in.SNI) || net.ParseIP(in.SNI) != nil && in.TLSMode == "acme" {
			return nil, verr("دامنه گواهی (SNI) معتبر الزامی است")
		}
		c.SNI = in.SNI
		c.ALPN = in.ALPN
		switch in.TLSMode {
		case "", "acme":
			c.TLSMode = "acme"
		case "panel", "self":
			c.TLSMode = in.TLSMode
		default:
			return nil, verr("منبع گواهی نامعتبر است")
		}
		delete(ib.Secrets, "reality_private_key")
		if c.TLSMode == "self" {
			// The panel generates the self-signed certificate so that it can
			// pin it in client links (pcs / pinnedPeerCertSha256); Xray >= 26
			// no longer accepts allowInsecure.
			if ib.Secrets["tls_cert_pem"] == "" || prev == nil || prev.Config.SNI != in.SNI {
				cert, key, err := SelfSigned(in.SNI, 10*365*24*time.Hour)
				if err != nil {
					return nil, err
				}
				ib.Secrets["tls_cert_pem"], ib.Secrets["tls_key_pem"] = cert, key
			}
			pin, err := CertPin(ib.Secrets["tls_cert_pem"])
			if err != nil {
				return nil, err
			}
			c.CertPin = pin
		} else {
			delete(ib.Secrets, "tls_cert_pem")
			delete(ib.Secrets, "tls_key_pem")
		}
	case "reality":
		if !store.ValidAddress(in.SNI) || net.ParseIP(in.SNI) != nil {
			return nil, verr("سایت پوششی (SNI) باید دامنه باشد")
		}
		c.SNI = in.SNI
		if in.Fingerprint == "" {
			c.Fingerprint = "chrome"
		}
		dest := strings.TrimSpace(in.RealityDest)
		if dest == "" {
			dest = in.SNI + ":443"
		}
		h, p, err := net.SplitHostPort(dest)
		if err != nil || !store.ValidAddress(h) {
			return nil, verr("مقصد سایت پوششی باید host:port باشد")
		}
		if pn, _ := strconv.Atoi(p); pn < 1 || pn > 65535 {
			return nil, verr("پورت سایت پوششی نامعتبر است")
		}
		c.RealityDest = dest
		priv := strings.TrimSpace(in.RealityPriv)
		if priv == "" {
			priv = ib.Secrets["reality_private_key"]
		}
		if priv == "" {
			return nil, verr("ابتدا روی «ساخت کلید» بزنید")
		}
		pub, err := keys.RealityPublic(priv)
		if err != nil {
			return nil, verr("کلید خصوصی REALITY نامعتبر است")
		}
		ib.Secrets["reality_private_key"] = priv
		c.RealityPub = pub
		if len(in.ShortIDs) == 0 {
			in.ShortIDs = []string{keys.ShortID(8)}
		}
		for _, sid := range in.ShortIDs {
			if !shortIDRe.MatchString(sid) {
				return nil, verr("Short ID باید هگز با طول زوج تا ۱۶ کاراکتر باشد")
			}
		}
		c.ShortIDs = in.ShortIDs
	case "none":
		delete(ib.Secrets, "reality_private_key")
	}
	return ib, nil
}

// RealityMaterial is returned by the "ساخت کلید" button.
type RealityMaterial struct {
	PrivateKey string   `json:"private_key"`
	PublicKey  string   `json:"public_key"`
	ShortIDs   []string `json:"short_ids"`
	Dest       string   `json:"dest"`
}

// DefaultRealitySNI is the cover site suggested for new REALITY inbounds.
const DefaultRealitySNI = "www.apple.com"

// GenerateReality creates REALITY keys, a short id and the cover site dest.
func GenerateReality(sni string) RealityMaterial {
	priv, pub := keys.RealityPair()
	if sni == "" {
		// Verified on a real node (Hetzner, 2026-11): www.microsoft.com fails the
		// REALITY handshake ("processed invalid connection") while these work.
		sni = DefaultRealitySNI
	}
	return RealityMaterial{PrivateKey: priv, PublicKey: pub, ShortIDs: []string{keys.ShortID(8)}, Dest: sni + ":443"}
}

// VisionFlow returns the XTLS flow for a vless inbound (empty if not applicable).
func VisionFlow(ib *store.Inbound) string {
	if ib.Protocol == "vless" && ib.Transport == "tcp" && (ib.Security == "tls" || ib.Security == "reality") {
		return "xtls-rprx-vision"
	}
	return ""
}

// ImportedXray is the result of importing an xray JSON config.
type ImportedXray struct {
	Inbounds  []InboundInput    `json:"inbounds"`
	Outbounds []json.RawMessage `json:"outbounds"`
	Rules     []json.RawMessage `json:"rules"`
	Skipped   []string          `json:"skipped"`
}

// ImportXrayJSON parses a full xray config and extracts supported inbounds,
// outbounds and routing rules (clients are not imported: users come from the panel).
func ImportXrayJSON(raw []byte) (*ImportedXray, error) {
	var doc struct {
		Inbounds []struct {
			Tag            string          `json:"tag"`
			Port           json.RawMessage `json:"port"`
			Protocol       string          `json:"protocol"`
			Settings       map[string]any  `json:"settings"`
			StreamSettings struct {
				Network         string         `json:"network"`
				Security        string         `json:"security"`
				TLSSettings     map[string]any `json:"tlsSettings"`
				RealitySettings map[string]any `json:"realitySettings"`
				WSSettings      map[string]any `json:"wsSettings"`
				GRPCSettings    map[string]any `json:"grpcSettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
		Outbounds []json.RawMessage `json:"outbounds"`
		Routing   struct {
			Rules []json.RawMessage `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, verr("JSON نامعتبر است: %v", err)
	}
	out := &ImportedXray{Inbounds: []InboundInput{}, Outbounds: []json.RawMessage{}, Rules: []json.RawMessage{}, Skipped: []string{}}
	for _, ib := range doc.Inbounds {
		port, _ := strconv.Atoi(strings.Trim(string(ib.Port), `"`))
		ii := InboundInput{Tag: ib.Tag, Protocol: ib.Protocol, Port: port, Transport: ib.StreamSettings.Network, Security: ib.StreamSettings.Security}
		if ii.Transport == "" || ii.Transport == "raw" {
			ii.Transport = "tcp"
		}
		if ii.Security == "" {
			ii.Security = "none"
		}
		switch ib.Protocol {
		case "vless", "vmess", "trojan", "shadowsocks":
		default:
			out.Skipped = append(out.Skipped, ib.Tag+" ("+ib.Protocol+")")
			continue
		}
		if ib.Protocol == "shadowsocks" {
			ii.SSMethod, _ = ib.Settings["method"].(string)
		}
		if t := ib.StreamSettings.TLSSettings; t != nil {
			ii.SNI, _ = t["serverName"].(string)
			ii.Fingerprint, _ = t["fingerprint"].(string)
			if a, ok := t["alpn"].([]any); ok {
				for _, x := range a {
					if s, ok := x.(string); ok {
						ii.ALPN = append(ii.ALPN, s)
					}
				}
			}
		}
		if r := ib.StreamSettings.RealitySettings; r != nil {
			ii.RealityPriv, _ = r["privateKey"].(string)
			ii.RealityDest, _ = r["dest"].(string)
			if ii.RealityDest == "" {
				ii.RealityDest, _ = r["target"].(string)
			}
			if sn, ok := r["serverNames"].([]any); ok && len(sn) > 0 {
				ii.SNI, _ = sn[0].(string)
			}
			if ids, ok := r["shortIds"].([]any); ok {
				for _, x := range ids {
					if s, ok := x.(string); ok && s != "" {
						ii.ShortIDs = append(ii.ShortIDs, s)
					}
				}
			}
		}
		if w := ib.StreamSettings.WSSettings; w != nil {
			ii.Path, _ = w["path"].(string)
			if h, ok := w["headers"].(map[string]any); ok {
				ii.HostHeader, _ = h["Host"].(string)
			}
			if hh, ok := w["host"].(string); ok && hh != "" {
				ii.HostHeader = hh
			}
		}
		if g := ib.StreamSettings.GRPCSettings; g != nil {
			ii.ServiceName, _ = g["serviceName"].(string)
		}
		out.Inbounds = append(out.Inbounds, ii)
	}
	for _, o := range doc.Outbounds {
		var m map[string]any
		if json.Unmarshal(o, &m) == nil {
			if p, _ := m["protocol"].(string); p == "freedom" || p == "blackhole" {
				if t, _ := m["tag"].(string); t == "direct" || t == "block" {
					continue // built-in, always present
				}
			}
			out.Outbounds = append(out.Outbounds, o)
		}
	}
	for _, r := range doc.Routing.Rules {
		var m map[string]any
		if json.Unmarshal(r, &m) == nil {
			if t, _ := m["outboundTag"].(string); t == "api" {
				continue
			}
			if _, ok := m["inboundTag"].([]any); ok {
				if tags := m["inboundTag"].([]any); len(tags) == 1 && tags[0] == "api" {
					continue
				}
			}
			out.Rules = append(out.Rules, r)
		}
	}
	return out, nil
}
