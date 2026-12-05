package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"time"
)

// Xray (since 26.x) resolves a WireGuard peer endpoint through its DNS
// module, not through the system dialer. Its "localhost" server then uses
// a resolver of its own that reads /etc/resolv.conf when a socket
// controller is registered, which Android does not have; the other servers
// are routed through the proxy, which is the WireGuard tunnel still waiting
// for that address. The endpoint never resolves and the connection times
// out. pinWireGuardPeers resolves peer endpoint domains before Xray starts
// with the bootstrap resolver (net.DefaultResolver, protected sockets,
// resolver.go) and writes the IPv4 address into the configuration. Names
// that do not resolve are left unchanged, so Xray reports its own error.

// lookupIPv4 is replaced in tests.
var lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

func pinWireGuardPeers(cfg string) string {
	if !bytes.Contains([]byte(cfg), []byte(`"wireguard"`)) {
		return cfg
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(cfg)))
	dec.UseNumber() // keep numbers exactly as they were
	var root map[string]any
	if dec.Decode(&root) != nil {
		return cfg
	}
	obs, _ := root["outbounds"].([]any)
	changed := false
	for _, o := range obs {
		ob, _ := o.(map[string]any)
		if ob == nil || ob["protocol"] != "wireguard" {
			continue
		}
		st, _ := ob["settings"].(map[string]any)
		peers, _ := st["peers"].([]any)
		for _, p := range peers {
			peer, _ := p.(map[string]any)
			ep, _ := peer["endpoint"].(string)
			host, port, err := net.SplitHostPort(ep)
			if err != nil || host == "" || net.ParseIP(host) != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			ips, err := lookupIPv4(ctx, host)
			cancel()
			if err != nil || len(ips) == 0 || ips[0].To4() == nil {
				logf(2, "wireguard: peer address not resolved")
				continue
			}
			peer["endpoint"] = net.JoinHostPort(ips[0].To4().String(), port)
			changed = true
		}
	}
	if !changed {
		return cfg
	}
	b, err := json.Marshal(root)
	if err != nil {
		return cfg
	}
	return string(b)
}
