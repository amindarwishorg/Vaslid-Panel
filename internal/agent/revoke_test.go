package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// WebSocket inbounds trust X-Forwarded-For only from requests carrying the
// node's secret header (default) or the admin's trusted-proxy header.
func TestXrayWebSocketTrustsNoForwardedHeaderByDefault(t *testing.T) {
	spec := &contract.XraySpec{Inbounds: []contract.XrayInbound{
		{CoreID: 1, Tag: "vm-ws", Protocol: "vmess", Port: 8080, Transport: "ws", Path: "/x", Security: "none", Users: []contract.XrayUser{{UserID: 7, UUID: "u"}}},
		{CoreID: 1, Tag: "tr-grpc", Protocol: "trojan", Port: 8443, Transport: "grpc", ServiceName: "g", Security: "none", Users: []contract.XrayUser{{UserID: 7, Password: "p"}}},
	}}
	trust := func(cfg []byte) map[string][]string {
		var doc struct {
			Inbounds []struct {
				Tag    string `json:"tag"`
				Stream struct {
					Sockopt struct {
						Trusted []string `json:"trustedXForwardedFor"`
					} `json:"sockopt"`
				} `json:"streamSettings"`
			} `json:"inbounds"`
		}
		json.Unmarshal(cfg, &doc)
		out := map[string][]string{}
		for _, ib := range doc.Inbounds {
			out[ib.Tag] = ib.Stream.Sockopt.Trusted
		}
		return out
	}
	cfg, err := RenderXray(spec, nil, func(contract.XrayInbound) (string, string) { return "", "" })
	if err != nil {
		t.Fatal(err)
	}
	got := trust(cfg)
	if len(got["vm-ws"]) != 1 || got["vm-ws"][0] != XrayUntrustedHeader || !strings.HasPrefix(XrayUntrustedHeader, "X-Vsl-") || len(XrayUntrustedHeader) < 20 {
		t.Fatalf("ws inbound must trust only the node secret: %v", got)
	}
	if got["tr-grpc"] != nil {
		t.Fatalf("grpc has no forwarded header: %v", got)
	}
	spec.ProxyHeader = "X-My-Cdn-Secret-1234"
	cfg, _ = RenderXray(spec, nil, func(contract.XrayInbound) (string, string) { return "", "" })
	if g := trust(cfg)["vm-ws"]; len(g) != 1 || g[0] != "X-My-Cdn-Secret-1234" {
		t.Fatalf("trusted proxy header not used: %v", g)
	}
}

// Users a new state no longer serves have their IKEv2/XAuth SAs, PPP links
// and Hysteria2 clients ended at the apply (not at the next collection).
func TestRevokedUsersSessionsEndAtTheApply(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	r.Outputs["swanctl --list-sas"] = []byte("vaslid-ikev2: #5, ESTABLISHED, IKEv2, 1_i 2_r*\n  local  'n.example.com' @ 1.1.1.1[4500]\n  remote 'u7' @ 2.2.2.2[4500] [10.10.0.2]\n")
	// a live PPP session of user 7 with a real pppd pid
	dir := t.TempDir()
	a.ppp.LiveDir, a.ppp.Proc = filepath.Join(dir, "live"), filepath.Join(dir, "proc")
	os.MkdirAll(a.ppp.LiveDir, 0o755)
	os.MkdirAll(filepath.Join(a.ppp.Proc, "4242"), 0o755)
	os.WriteFile(filepath.Join(a.ppp.Proc, "4242", "comm"), []byte("pppd\n"), 0o644)
	os.MkdirAll(filepath.Join(a.ppp.SysNet, "ppp0"), 0o755)
	os.WriteFile(filepath.Join(a.ppp.LiveDir, "ppp0.json"), []byte(`{"iface":"ppp0","user":"u7","param":"vaslid-l2tp","start":1,"pid":"4242"}`), 0o644)
	gone := sampleState()
	gone.Revision = st.Revision + 1
	strip := func(st *contract.NodeState) {
		for i := range st.Xray.Inbounds {
			st.Xray.Inbounds[i].Users = nil
		}
		for i := range st.WireGuard {
			st.WireGuard[i].Peers = nil
		}
		for i := range st.Hysteria2 {
			st.Hysteria2[i].Users = nil
		}
		if st.StrongSwan != nil {
			if st.StrongSwan.IKEv2 != nil {
				st.StrongSwan.IKEv2.Users = nil
			}
			if st.StrongSwan.XAuth != nil {
				st.StrongSwan.XAuth.Users = nil
			}
			if st.StrongSwan.L2TP != nil {
				st.StrongSwan.L2TP.Users = nil
			}
		}
		if st.PPTP != nil {
			st.PPTP.Users = nil
		}
	}
	strip(gone)
	n := len(r.Calls)
	a.Apply(ctx, gone)
	var term, kill bool
	for _, c := range r.Calls[n:] {
		term = term || c == "swanctl --terminate --ike-id 5 --force"
		kill = kill || c == "kill -TERM 4242"
	}
	if !term || !kill {
		t.Fatalf("revoked user's sessions not ended at the apply (ike %v, ppp %v): %v", term, kill, r.Calls[n:])
	}
}

// With a trusted proxy, a cut user still transferring a collection later
// makes the agent close the unmapped (proxy) connections on the WS ports,
// never the mapped direct clients.
func TestProxyCutEscalationClosesOnlyUnmappedConnections(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	st.Xray.ProxyHeader = "X-My-Cdn-Secret-1234"
	st.Xray.Inbounds[0].Transport, st.Xray.Inbounds[0].Path = "ws", "/x"
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	port := st.Xray.Inbounds[0].Port
	r.Outputs["ss -tnH state established"] = []byte(fmt.Sprintf("0 0 10.0.0.5:%d 198.51.100.7:40001\n0 0 10.0.0.5:%d 172.70.1.9:50001\n", port, port))
	a.xconn.conns = map[string]xrayConn{"198.51.100.7|40001": {uid: 8, seen: time.Now()}}
	a.mu.Lock()
	a.held = map[int64]bool{7: true}
	a.mu.Unlock()
	entries := []contract.UsageEntry{{UserID: 7, Protocol: "vless", Down: 1 << 20}}
	n := len(r.Calls)
	a.escalateProxyCut(ctx, st, entries) // first collection after the cut
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") {
			t.Fatalf("escalated on the first collection: %s", c)
		}
	}
	a.mu.Lock()
	a.cutSeen[7] = time.Now().Add(-10 * time.Second)
	a.mu.Unlock()
	a.escalateProxyCut(ctx, st, entries)
	var kills []string
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") {
			kills = append(kills, c)
		}
	}
	if len(kills) != 1 || !strings.Contains(kills[0], "dst 172.70.1.9 and dport = :50001") || strings.Contains(kills[0], "198.51.100.7") {
		t.Fatalf("escalation must close only the unmapped proxy connection: %v", kills)
	}
	// default mode (no trusted proxy): never escalates
	st.Xray.ProxyHeader = ""
	n = len(r.Calls)
	a.escalateProxyCut(ctx, st, entries)
	if len(r.Calls) != n {
		t.Fatalf("escalation without a trusted proxy: %v", r.Calls[n:])
	}
}
