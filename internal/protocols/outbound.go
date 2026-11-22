package protocols

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/keys"
)

// ParsedOutbound is an xray outbound produced from a share link or config.
type ParsedOutbound struct {
	Tag     string         `json:"tag"`
	Kind    string         `json:"kind"`
	Config  map[string]any `json:"config"`
	Summary map[string]any `json:"summary"`
}

func b64decode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64")
}

func streamFromQuery(q url.Values, defaultHost string) map[string]any {
	network := q.Get("type")
	if network == "" {
		network = "tcp"
	}
	ss := map[string]any{"network": network}
	sec := q.Get("security")
	switch sec {
	case "tls":
		t := map[string]any{"serverName": firstNonEmpty(q.Get("sni"), defaultHost)}
		if fp := q.Get("fp"); fp != "" {
			t["fingerprint"] = fp
		}
		if a := q.Get("alpn"); a != "" {
			t["alpn"] = strings.Split(a, ",")
		}
		// Xray >= 26 rejects allowInsecure; certificate pinning replaces it.
		if pcs := q.Get("pcs"); pcs != "" {
			t["pinnedPeerCertSha256"] = pcs
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = t
	case "reality":
		ss["security"] = "reality"
		ss["realitySettings"] = map[string]any{"serverName": q.Get("sni"), "fingerprint": firstNonEmpty(q.Get("fp"), "chrome"),
			"publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "spiderX": q.Get("spx")}
	}
	switch network {
	case "ws":
		w := map[string]any{"path": firstNonEmpty(q.Get("path"), "/")}
		if h := q.Get("host"); h != "" {
			w["host"] = h
		}
		ss["wsSettings"] = w
	case "grpc":
		ss["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName")}
	}
	return ss
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// ParseOutboundLink converts vless://, vmess://, trojan://, ss:// links or a
// WireGuard "[Interface] ... [Peer]" config into an xray outbound.
func ParseOutboundLink(tag, link string) (*ParsedOutbound, error) {
	link = strings.TrimSpace(link)
	if !tagRe.MatchString(tag) {
		return nil, verr("تگ خروجی نامعتبر است")
	}
	if strings.HasPrefix(link, "[Interface]") {
		return parseWireGuardConf(tag, link)
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, verr("لینک نامعتبر است")
	}
	out := &ParsedOutbound{Tag: tag, Kind: "link"}
	switch u.Scheme {
	case "vless", "trojan":
		port, _ := strconv.Atoi(u.Port())
		if u.Hostname() == "" || port == 0 || u.User == nil {
			return nil, verr("لینک %s ناقص است", u.Scheme)
		}
		q := u.Query()
		var settings map[string]any
		if u.Scheme == "vless" {
			user := map[string]any{"id": u.User.Username(), "encryption": firstNonEmpty(q.Get("encryption"), "none")}
			if f := q.Get("flow"); f != "" {
				user["flow"] = f
			}
			settings = map[string]any{"vnext": []any{map[string]any{"address": u.Hostname(), "port": port, "users": []any{user}}}}
		} else {
			settings = map[string]any{"servers": []any{map[string]any{"address": u.Hostname(), "port": port, "password": u.User.Username()}}}
		}
		out.Config = map[string]any{"tag": tag, "protocol": u.Scheme, "settings": settings, "streamSettings": streamFromQuery(q, u.Hostname())}
		out.Summary = map[string]any{"protocol": u.Scheme, "address": u.Hostname(), "port": port}
	case "vmess":
		raw, err := b64decode(strings.TrimPrefix(link, "vmess://"))
		if err != nil {
			return nil, verr("لینک vmess نامعتبر است")
		}
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, verr("لینک vmess نامعتبر است")
		}
		str := func(k string) string { s, _ := v[k].(string); return s }
		port, _ := strconv.Atoi(fmt.Sprint(v["port"]))
		q := url.Values{}
		q.Set("type", firstNonEmpty(str("net"), "tcp"))
		q.Set("security", str("tls"))
		q.Set("sni", str("sni"))
		q.Set("fp", str("fp"))
		q.Set("pcs", str("pcs"))
		q.Set("alpn", str("alpn"))
		q.Set("path", str("path"))
		q.Set("host", str("host"))
		q.Set("serviceName", str("path"))
		out.Config = map[string]any{"tag": tag, "protocol": "vmess",
			"settings":       map[string]any{"vnext": []any{map[string]any{"address": str("add"), "port": port, "users": []any{map[string]any{"id": str("id"), "security": firstNonEmpty(str("scy"), "auto")}}}}},
			"streamSettings": streamFromQuery(q, str("add"))}
		out.Summary = map[string]any{"protocol": "vmess", "address": str("add"), "port": port}
	case "ss":
		var method, password, host string
		var port int
		if u.User != nil && u.Port() != "" {
			host = u.Hostname()
			port, _ = strconv.Atoi(u.Port())
			info := u.User.Username()
			if p, ok := u.User.Password(); ok {
				method, password = info, p
			} else {
				dec, err := b64decode(info)
				if err != nil {
					return nil, verr("لینک ss نامعتبر است")
				}
				method, password, _ = strings.Cut(string(dec), ":")
			}
		} else {
			body := strings.TrimPrefix(link, "ss://")
			body, _, _ = strings.Cut(body, "#")
			dec, err := b64decode(body)
			if err != nil {
				return nil, verr("لینک ss نامعتبر است")
			}
			cred, hp, ok := strings.Cut(string(dec), "@")
			if !ok {
				return nil, verr("لینک ss نامعتبر است")
			}
			method, password, _ = strings.Cut(cred, ":")
			h, p, err := net.SplitHostPort(hp)
			if err != nil {
				return nil, verr("لینک ss نامعتبر است")
			}
			host = h
			port, _ = strconv.Atoi(p)
		}
		if method == "" || password == "" || host == "" || port == 0 {
			return nil, verr("لینک ss ناقص است")
		}
		out.Config = map[string]any{"tag": tag, "protocol": "shadowsocks",
			"settings": map[string]any{"servers": []any{map[string]any{"address": host, "port": port, "method": method, "password": password}}}}
		out.Summary = map[string]any{"protocol": "shadowsocks", "address": host, "port": port}
	default:
		return nil, verr("نوع لینک پشتیبانی نمی‌شود (vless، vmess، trojan، ss یا [Interface])")
	}
	return out, nil
}

func parseWireGuardConf(tag, text string) (*ParsedOutbound, error) {
	section := ""
	vals := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[section+"."+strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	priv, pub, ep := vals["interface.privatekey"], vals["peer.publickey"], vals["peer.endpoint"]
	if priv == "" || pub == "" || ep == "" {
		return nil, verr("کانفیگ WireGuard باید PrivateKey، PublicKey و Endpoint داشته باشد")
	}
	addrs := []string{}
	for _, a := range strings.Split(vals["interface.address"], ",") {
		if a = strings.TrimSpace(a); a != "" {
			addrs = append(addrs, a)
		}
	}
	mtu, _ := strconv.Atoi(vals["interface.mtu"])
	if mtu == 0 {
		mtu = 1420
	}
	return wgOutbound(tag, "wireguard", priv, pub, ep, addrs, mtu, nil), nil
}

func wgOutbound(tag, kind, priv, pub, endpoint string, addrs []string, mtu int, reserved []int) *ParsedOutbound {
	peer := map[string]any{"publicKey": pub, "endpoint": endpoint, "allowedIPs": []string{"0.0.0.0/0", "::/0"}}
	settings := map[string]any{"secretKey": priv, "address": addrs, "peers": []any{peer}, "mtu": mtu}
	if len(reserved) == 3 {
		settings["reserved"] = reserved
	}
	derived, _ := keys.WireGuardPublic(priv)
	return &ParsedOutbound{Tag: tag, Kind: kind,
		Config:  map[string]any{"tag": tag, "protocol": "wireguard", "settings": settings},
		Summary: map[string]any{"tag": tag, "protocol": "wireguard", "endpoint": endpoint, "address": addrs, "mtu": mtu, "private_key": priv, "public_key": derived, "peer_public_key": pub}}
}

// WarpAPI is the Cloudflare WARP registration endpoint (overridable for tests).
var WarpAPI = "https://api.cloudflareclient.com/v0a2158/reg"

// RegisterWarp creates a free Cloudflare WARP device and returns a wireguard
// outbound with IPv4 and IPv6 addresses ("ساخت warp").
func RegisterWarp(ctx context.Context, tag string) (*ParsedOutbound, error) {
	if !tagRe.MatchString(tag) {
		return nil, verr("تگ خروجی نامعتبر است")
	}
	priv, pub := keys.WireGuardPair()
	body, _ := json.Marshal(map[string]any{"key": pub, "install_id": "", "fcm_token": "", "tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "type": "Android", "locale": "en_US"})
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, WarpAPI, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.30-3596")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, verr("ارتباط با سرور WARP برقرار نشد: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return nil, verr("ثبت WARP ناموفق بود (HTTP %d)", resp.StatusCode)
	}
	var r struct {
		Result struct {
			Config struct {
				ClientID string `json:"client_id"`
				Peers    []struct {
					PublicKey string `json:"public_key"`
					Endpoint  struct {
						Host string `json:"host"`
					} `json:"endpoint"`
				} `json:"peers"`
				Interface struct {
					Addresses struct {
						V4 string `json:"v4"`
						V6 string `json:"v6"`
					} `json:"addresses"`
				} `json:"interface"`
			} `json:"config"`
		} `json:"result"`
		Config struct {
			ClientID string `json:"client_id"`
			Peers    []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
				} `json:"endpoint"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, verr("پاسخ WARP نامعتبر است")
	}
	cfg := r.Config
	if len(cfg.Peers) == 0 {
		cfg = r.Result.Config
	}
	if len(cfg.Peers) == 0 || cfg.Interface.Addresses.V4 == "" {
		return nil, verr("پاسخ WARP ناقص است")
	}
	ep := cfg.Peers[0].Endpoint.Host
	if ep == "" {
		ep = "engage.cloudflareclient.com:2408"
	}
	var reserved []int
	if cid, err := base64.StdEncoding.DecodeString(cfg.ClientID); err == nil && len(cid) == 3 {
		reserved = []int{int(cid[0]), int(cid[1]), int(cid[2])}
	}
	addrs := []string{cfg.Interface.Addresses.V4 + "/32"}
	if cfg.Interface.Addresses.V6 != "" {
		addrs = append(addrs, cfg.Interface.Addresses.V6+"/128")
	}
	return wgOutbound(tag, "warp", priv, cfg.Peers[0].PublicKey, ep, addrs, 1280, reserved), nil
}
