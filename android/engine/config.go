package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Endpoint is the part of the panel's AppEndpoint the engine uses.
type Endpoint struct {
	ID       int64            `json:"id"`
	Protocol string           `json:"protocol"`
	Address  string           `json:"address"`
	Engine   string           `json:"engine"`
	Outbound map[string]any   `json:"outbound"`
	Extra    []map[string]any `json:"extra_outbounds"`
}

// Options of a connection (set by the app).
type Options struct {
	// Tun: the TUN inbound (false for probes/tests: a local SOCKS inbound
	// on SocksPort instead).
	Tun       bool     `json:"tun"`
	MTU       int      `json:"mtu"`
	DNS       []string `json:"dns"`
	SocksPort int      `json:"socks_port"`
	// NoInbound: no inbound at all (probes dial through the instance)
	NoInbound bool `json:"no_inbound"`
	// BypassLAN: private address ranges go direct (default false: all
	// traffic through the tunnel).
	BypassLAN bool   `json:"bypass_lan"`
	LogLevel  string `json:"log_level"`
}

// privateRanges are routed direct with BypassLAN (explicit: no geoip.dat
// is shipped).
var privateRanges = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"}

// tunDNS is the DNS server address the VpnService announces; queries to
// it are answered by Xray's DNS (through the tunnel).
const tunDNS = "172.19.0.2"

// BuildConfig returns the full Xray JSON configuration for an endpoint.
//
// Leak rules: all IPv4 and IPv6 traffic enters the TUN (the app routes
// 0.0.0.0/0 and ::/0); IPv6 is blocked inside the tunnel (the panel's
// endpoints are IPv4: an IPv6 flow would otherwise leave outside the VPN
// or fail open), DNS is answered through the proxy, QUIC is allowed.
func BuildConfig(endpointJSON, optionsJSON string) (string, error) {
	var ep Endpoint
	if err := json.Unmarshal([]byte(endpointJSON), &ep); err != nil {
		return "", fmt.Errorf("endpoint: %w", err)
	}
	if ep.Engine != "xray" || ep.Outbound == nil {
		return "", errors.New("endpoint is not an Xray endpoint")
	}
	opt := Options{Tun: true, MTU: 1500}
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &opt); err != nil {
			return "", fmt.Errorf("options: %w", err)
		}
	}
	if opt.MTU < 1280 || opt.MTU > 9000 {
		opt.MTU = 1500
	}
	var dns []any
	// The server's own domain must not be resolved through the proxy (that
	// needs the server address first): Xray's dialer uses its DNS module, so
	// those names go to "localhost" = the system resolver, which in this
	// engine is the bootstrap resolver over protected sockets (resolver.go).
	if names := serverDomains(ep); len(names) > 0 {
		full := make([]string, 0, len(names))
		for _, n := range names {
			full = append(full, "full:"+n)
		}
		dns = append(dns, map[string]any{"address": "localhost", "domains": full, "skipFallback": true})
	}
	user := 0
	for _, d := range opt.DNS {
		if net.ParseIP(strings.TrimSpace(d)) != nil {
			dns = append(dns, strings.TrimSpace(d))
			user++
		}
	}
	if user == 0 {
		dns = append(dns, "1.1.1.1", "8.8.8.8")
	}
	proxy := map[string]any{}
	for k, v := range ep.Outbound {
		proxy[k] = v
	}
	if proxy["tag"] != "proxy" {
		return "", errors.New("outbound tag must be proxy")
	}
	outbounds := []any{proxy}
	for _, x := range ep.Extra {
		if t, _ := x["tag"].(string); t == "fragment" {
			outbounds = append(outbounds, x)
		}
	}
	outbounds = append(outbounds,
		map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIPv4"}},
		map[string]any{"tag": "block", "protocol": "blackhole"},
		map[string]any{"tag": "dns-out", "protocol": "dns", "settings": map[string]any{"nonIPQuery": "skip"}},
	)
	var inbound map[string]any
	if opt.Tun {
		inbound = map[string]any{"tag": "tun", "protocol": "tun", "port": 0,
			"settings": map[string]any{"name": "vaslid0", "MTU": opt.MTU},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}}
	} else {
		port := opt.SocksPort
		if port <= 0 || port > 65535 {
			port = 10808
		}
		inbound = map[string]any{"tag": "tun", "protocol": "socks", "listen": "127.0.0.1", "port": port,
			"settings": map[string]any{"udp": true, "auth": "noauth"}}
	}
	inbounds := []any{inbound}
	if opt.NoInbound {
		inbounds = []any{}
	}
	rules := []any{
		// DNS to the TUN resolver → Xray DNS (resolved through the proxy)
		map[string]any{"type": "field", "inboundTag": []string{"tun"}, "ip": []string{tunDNS}, "port": "53", "outboundTag": "dns-out"},
		map[string]any{"type": "field", "inboundTag": []string{"tun"}, "network": "udp", "port": "53", "outboundTag": "dns-out"},
		// no IPv6 egress: refuse inside the tunnel instead of leaking
		map[string]any{"type": "field", "ip": []string{"::/0"}, "outboundTag": "block"},
	}
	if opt.BypassLAN {
		rules = append(rules, map[string]any{"type": "field", "ip": privateRanges, "outboundTag": "direct"})
	} else {
		// private ranges stay inside the tunnel and go nowhere (the
		// server refuses them anyway); multicast/broadcast are dropped
		rules = append(rules, map[string]any{"type": "field", "ip": []string{"224.0.0.0/4", "255.255.255.255/32"}, "outboundTag": "block"})
	}
	rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"})
	lvl := opt.LogLevel
	switch lvl {
	case "debug", "info", "warning", "error", "none":
	default:
		lvl = "warning"
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": lvl, "access": "none", "dnsLog": false},
		"dns":       map[string]any{"servers": dns, "queryStrategy": "UseIPv4", "tag": "dns-internal"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": rules},
		"policy": map[string]any{
			"levels": map[string]any{"0": map[string]any{"handshake": 8, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 16}},
			"system": map[string]any{"statsOutboundUplink": true, "statsOutboundDownlink": true},
		},
		"stats": map[string]any{},
	}
	// the DNS module's own queries (dns-internal) go through the proxy
	cfg["routing"].(map[string]any)["rules"] = append([]any{map[string]any{"type": "field", "inboundTag": []string{"dns-internal"}, "outboundTag": "proxy"}}, rules...)
	b, err := json.Marshal(cfg)
	return string(b), err
}

// serverDomains returns the domain names (not IPs) of the servers an
// endpoint dials: its address and every "address"/"endpoint" in the
// outbounds (VLESS/VMess vnext, Trojan/SS servers, Hysteria, WireGuard peers).
func serverDomains(ep Endpoint) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if h == "" || net.ParseIP(strings.Trim(h, "[]")) != nil || seen[h] || strings.ContainsAny(h, " /:@") {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	add(ep.Address)
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if s, ok := val.(string); ok {
					switch k {
					case "address":
						add(s)
					case "endpoint":
						if h, _, err := net.SplitHostPort(s); err == nil {
							add(h)
						}
					}
				} else {
					walk(val)
				}
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(ep.Outbound)
	for _, x := range ep.Extra {
		walk(x)
	}
	return out
}
