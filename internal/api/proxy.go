package api

import (
	"net"
	"os"
	"strings"
)

// Running behind a TLS-terminating reverse proxy (VASLID_TLS=off), v1.1.0.
//
// The panel never trusts forwarded headers by default. VASLID_TRUSTED_PROXIES
// (comma-separated IPs/CIDRs, e.g. "127.0.0.1/32,10.0.0.5") names the
// proxies whose headers count — only when the direct peer is one of them:
//   - X-Forwarded-Proto: https  → the request is HTTPS: the session cookie
//     gets Secure and responses carry HSTS;
//   - X-Forwarded-For → the client address is the right-most entry that is
//     not a trusted proxy (rate limits, audit log, device records); entries
//     a client wrote itself further left are ignored.
// VASLID_COOKIE_SECURE=1 marks the cookie Secure whatever the request says
// (a proxy that sends no X-Forwarded-Proto).

var (
	trustedProxies = parseCIDRs(os.Getenv("VASLID_TRUSTED_PROXIES"))
	forceSecure    = os.Getenv("VASLID_COOKIE_SECURE") == "1"
)

func parseCIDRs(v string) []*net.IPNet {
	var out []*net.IPNet
	for _, f := range strings.Split(v, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.Contains(f, "/") {
			if ip := net.ParseIP(f); ip != nil {
				if ip.To4() != nil {
					f += "/32"
				} else {
					f += "/128"
				}
			}
		}
		if _, n, err := net.ParseCIDR(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func isTrustedProxy(ip net.IP) bool {
	for _, n := range trustedProxies {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func peerIP(remote string) net.IP {
	h, _, err := net.SplitHostPort(remote)
	if err != nil {
		h = remote
	}
	return net.ParseIP(h)
}

// requestSecure: the client reached the panel over HTTPS (directly, or
// through a trusted proxy that says so).
func requestSecureFrom(tls bool, remote, xfProto string) bool {
	if tls || forceSecure {
		return true
	}
	return isTrustedProxy(peerIP(remote)) && strings.EqualFold(strings.TrimSpace(strings.Split(xfProto, ",")[0]), "https")
}

// forwardedClient returns the client address behind trusted proxies, or ""
// when the peer is not a trusted proxy or the header is unusable.
func forwardedClient(remote, xff string) string {
	if !isTrustedProxy(peerIP(remote)) || xff == "" {
		return ""
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(parts[i]))
		if ip == nil {
			return "" // malformed: do not guess
		}
		if !isTrustedProxy(ip) {
			return ip.String()
		}
	}
	return ""
}
