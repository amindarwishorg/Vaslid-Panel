package engine

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Bootstrap DNS: how the engine resolves the server's own domain.
//
// On Android Go has no /etc/resolv.conf (its resolver would ask 127.0.0.1),
// and a lookup through the system resolver comes from the app's own uid,
// which the VPN captures: the query would go into the tunnel that is not up
// yet. Every lookup Go makes for Xray (server addresses, probes) therefore
// goes to the DNS servers of the real network, which the app passes in
// SetBootstrapDNS, over sockets protected from the VPN. Public resolvers are
// the fallback. User DNS traffic is not affected: it is answered by Xray's
// DNS through the tunnel (config.go).
var bootstrapDNS atomic.Pointer[[]string]

var fallbackDNS = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}

// SetBootstrapDNS sets the resolvers for server addresses: comma separated
// IPs, normally the DNS servers of the underlying (non-VPN) network.
// Invalid entries are ignored; public resolvers are appended as fallback.
func SetBootstrapDNS(servers string) {
	var list []string
	seen := map[string]bool{}
	for _, s := range append(strings.Split(servers, ","), fallbackDNS...) {
		s = strings.TrimSpace(s)
		if i := strings.IndexByte(s, '%'); i > 0 { // fe80::1%wlan0: zones are not routable here
			continue
		}
		if ip := net.ParseIP(s); ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !seen[ip.String()] {
			seen[ip.String()] = true
			list = append(list, ip.String())
		}
	}
	bootstrapDNS.Store(&list)
}

func bootstrapServers() []string {
	if p := bootstrapDNS.Load(); p != nil && len(*p) > 0 {
		return *p
	}
	return fallbackDNS
}

// protectedControl protects a socket through the app (no-op without one).
func protectedControl(_, _ string, c syscall.RawConn) error {
	b := plat.Load()
	if b == nil || b.p == nil {
		return nil
	}
	var perr error
	if err := c.Control(func(fd uintptr) {
		if !b.p.Protect(int(fd)) {
			perr = errors.New("protect failed")
		}
	}); err != nil {
		return err
	}
	return perr
}

// rotation spreads queries over the servers (Go retries a failed query on
// its next configured server, which ends up at the next bootstrap server).
var rotation atomic.Uint32

// dnsPort is 53 (tests use a local server on another port).
var dnsPort = "53"

func installResolver() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			servers := bootstrapServers()
			start := int(rotation.Add(1))
			var last error
			for i := range servers {
				s := servers[(start+i)%len(servers)]
				d := net.Dialer{Timeout: 3 * time.Second, Control: protectedControl}
				c, err := d.DialContext(ctx, network, net.JoinHostPort(s, dnsPort))
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
	}
}

func init() { installResolver() }
