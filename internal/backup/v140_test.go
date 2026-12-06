package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// v1.4.0: a backup carries the relay tunnels: the relay role, the tunnel
// (engine, mode, ingress, ports), its sealed keys and the last benchmark.
func TestBackupRestoreTunnels(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := Paths{DBPath: filepath.Join(dir, "a", "vaslid.db"), MasterKey: filepath.Join(dir, "a", "master.key"), PKIDir: filepath.Join(dir, "a", "pki")}
	os.MkdirAll(p.PKIDir, 0o700)
	key, _ := secretbox.LoadOrCreateKey(p.MasterKey)
	box, _ := secretbox.New(key)
	d, err := db.Open(p.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(d, box)
	exit, _ := s.CreateNode(ctx, store.NodeInput{Name: "exit", Address: "exit.example.test", AgentPort: 62050, UsageRatio: 1})
	relay, _ := s.CreateNode(ctx, store.NodeInput{Name: "relay", Address: "relay.example.test", AgentPort: 62050, UsageRatio: 1})
	if err := s.SetNodeRole(ctx, relay.ID, "relay"); err != nil {
		t.Fatal(err)
	}
	ip, err := s.AddNodeIP(ctx, exit.ID, store.NodeIPInput{PublicIP: "198.51.100.7", LocalIP: "10.0.0.7", Provider: "aws", Kind: "primary"}, "t")
	if err != nil {
		t.Fatal(err)
	}
	tn, err := s.CreateTunnel(ctx, store.TunnelInput{Name: "t1", RelayNodeID: relay.ID, ExitIPID: ip.ID, Engine: "ipsec", IngressDomain: "tun.example.test", Mode: "fallback"})
	if err != nil {
		t.Fatal(err)
	}
	ports := []store.TunnelPort{{Proto: "tcp", IngressPort: 20000, ExitPort: 443, Kind: "xray"}}
	if _, err := s.SetTunnelPorts(ctx, tn, "203.0.113.9", ports); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetTunnelEnabled(ctx, tn.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveTunnelBenchmark(ctx, relay.ID, ip.ID, []map[string]any{{"engine": "wireguard", "ok": true}}, "wireguard"); err != nil {
		t.Fatal(err)
	}
	tn, _ = s.GetTunnel(ctx, tn.ID)
	if tn.Keys.RelayPriv == "" || tn.Keys.IPsecPSK == "" {
		t.Fatal("tunnel keys not generated")
	}
	var buf bytes.Buffer
	if err := Create(ctx, d, p, &buf); err != nil {
		t.Fatal(err)
	}
	d.Close()
	// the keys are sealed: not in the backup as plain text
	if bytes.Contains(buf.Bytes(), []byte(tn.Keys.IPsecPSK)) || bytes.Contains(buf.Bytes(), []byte(tn.Keys.RelayPriv)) {
		t.Fatal("tunnel key in plain text in the backup")
	}

	q := Paths{DBPath: filepath.Join(dir, "b", "vaslid.db"), MasterKey: filepath.Join(dir, "b", "master.key"), PKIDir: filepath.Join(dir, "b", "pki")}
	st, err := Stage(bytes.NewReader(buf.Bytes()), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(q); err != nil {
		t.Fatal(err)
	}
	k2, _ := secretbox.LoadOrCreateKey(q.MasterKey)
	box2, _ := secretbox.New(k2)
	d2, err := db.Open(q.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	s2 := store.New(d2, box2)
	r2, _ := s2.GetNode(ctx, relay.ID)
	if r2 == nil || r2.Role != "relay" {
		t.Fatalf("relay role not restored: %+v", r2)
	}
	t2, err := s2.GetTunnel(ctx, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if t2.Engine != "ipsec" || t2.Mode != "fallback" || !t2.Enabled || t2.IngressDomain != "tun.example.test" || t2.ExitIPID != ip.ID || t2.RelayNodeID != relay.ID {
		t.Fatalf("tunnel not restored: %+v", t2)
	}
	if len(t2.Ports) != 1 || t2.Ports[0] != ports[0] {
		t.Fatalf("ports not restored: %+v", t2.Ports)
	}
	if t2.Keys != tn.Keys {
		t.Fatal("tunnel keys not restored (master key travels with the backup)")
	}
	if b, err := s2.LatestTunnelBenchmark(ctx, relay.ID, ip.ID); err != nil || b.Recommended != "wireguard" {
		t.Fatalf("benchmark not restored: %+v %v", b, err)
	}
}
