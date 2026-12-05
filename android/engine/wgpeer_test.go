package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestPinWireGuardPeers(t *testing.T) {
	old := lookupIPv4
	defer func() { lookupIPv4 = old }()
	var asked []string
	lookupIPv4 = func(_ context.Context, host string) ([]net.IP, error) {
		asked = append(asked, host)
		if host == "wg.example.test" {
			return []net.IP{net.ParseIP("203.0.113.7")}, nil
		}
		return nil, errors.New("no such host")
	}
	cfg := `{"log":{"loglevel":"warning"},"policy":{"levels":{"0":{"handshake":8}}},"outbounds":[` +
		`{"tag":"proxy","protocol":"wireguard","settings":{"mtu":1420,"peers":[` +
		`{"publicKey":"k","endpoint":"wg.example.test:51821"},` +
		`{"publicKey":"k2","endpoint":"198.51.100.1:51820"},` +
		`{"publicKey":"k3","endpoint":"gone.example.test:51820"}]}},` +
		`{"tag":"direct","protocol":"freedom","settings":{"address":"wg.example.test"}}]}`
	out := pinWireGuardPeers(cfg)
	var m struct {
		Policy    map[string]map[string]map[string]any
		Outbounds []struct {
			Protocol string
			Settings map[string]any
		}
	}
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	peers := m.Outbounds[0].Settings["peers"].([]any)
	got := []string{}
	for _, p := range peers {
		got = append(got, p.(map[string]any)["endpoint"].(string))
	}
	if strings.Join(got, ",") != "203.0.113.7:51821,198.51.100.1:51820,gone.example.test:51820" {
		t.Fatalf("endpoints %v", got)
	}
	if m.Outbounds[1].Settings["address"] != "wg.example.test" {
		t.Fatal("non-WireGuard outbound changed")
	}
	if m.Outbounds[0].Settings["mtu"] != float64(1420) || m.Policy["levels"]["0"]["handshake"] != float64(8) {
		t.Fatal("numbers changed")
	}
	if strings.Join(asked, ",") != "wg.example.test,gone.example.test" {
		t.Fatalf("looked up %v (IPs must not be looked up)", asked)
	}
	// no WireGuard: unchanged byte for byte, no lookups
	asked = nil
	plain := `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"wg.example.test"}}]}`
	if pinWireGuardPeers(plain) != plain || len(asked) != 0 {
		t.Fatal("non-WireGuard config touched")
	}
}
