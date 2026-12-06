package nodes

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Real finding (W-56, exit node rolled back to v1.3.0 and upgraded again):
// the relay renders a tunnel only while both agents have the tunnel feature,
// but only the exit node was rendered again when its agent came back; the
// relay never got the tunnel and the tunnel stayed "provisioning". An agent
// version change now renders the node's tunnel peers too.
func TestAgentVersionChangeRerendersTunnelPeers(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	ca, _ := certs.LoadOrCreateCA(t.TempDir())
	m := NewManager(s, ca, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	exit, _ := s.CreateNode(ctx, store.NodeInput{Name: "exit", Address: "exit.example.test", AgentPort: 62050, UsageRatio: 1})
	relay, _ := s.CreateNode(ctx, store.NodeInput{Name: "relay", Address: "relay.example.test", AgentPort: 62050, UsageRatio: 1})
	other, _ := s.CreateNode(ctx, store.NodeInput{Name: "other", Address: "other.example.test", AgentPort: 62050, UsageRatio: 1})
	if err := s.SetNodeRole(ctx, relay.ID, "relay"); err != nil {
		t.Fatal(err)
	}
	ip, err := s.AddNodeIP(ctx, exit.ID, store.NodeIPInput{PublicIP: "198.51.100.7", LocalIP: "10.0.0.7", Provider: "aws", Kind: "primary"}, "t")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateTunnel(ctx, store.TunnelInput{Name: "t1", RelayNodeID: relay.ID, ExitIPID: ip.ID, Engine: "wireguard", IngressDomain: "tun.example.test", Mode: "strict"}); err != nil {
		t.Fatal(err)
	}
	// the exit node ran an older agent without the tunnel feature
	s.SetNodeCert(ctx, exit.ID, "CERT", "")
	s.UpdateNodeHealth(ctx, exit.ID, store.NodeHealthUpdate{Status: "online", Seen: true, AgentVersion: "v1.3.0", Health: contract.Status{AgentVersion: "v1.3.0"}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/status" { // the agent is back on a version with tunnels
			json.NewEncoder(w).Encode(contract.Status{AgentVersion: "v1.4.0", Features: []string{contract.FeatureTunnel}})
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	m.Dial = func(*store.Node) string { return srv.URL }
	rev := func(id int64) int64 { n, _ := s.GetNode(ctx, id); return n.DesiredRevision }
	e0, r0, o0 := rev(exit.ID), rev(relay.ID), rev(other.ID)
	n, _ := s.GetNode(ctx, exit.ID)
	m.SyncNode(context.WithValue(ctx, clientKey{}, srv.Client()), n)
	if rev(exit.ID) <= e0 {
		t.Fatal("exit node not rendered again after its agent update")
	}
	if rev(relay.ID) <= r0 {
		t.Fatal("relay not rendered again after its exit node's agent update: the tunnel would never come back")
	}
	if rev(other.ID) != o0 {
		t.Fatal("a node without a tunnel to the updated node was rendered again")
	}
	if p := m.tunnelPeers(ctx, relay.ID); len(p) != 1 || p[0] != exit.ID {
		t.Fatalf("relay peers: %v", p)
	}
}
