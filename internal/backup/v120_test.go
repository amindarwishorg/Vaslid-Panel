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

// §33: a backup carries the v1.2.0 IP model: the main IP as a pool entity
// with its own owner, several dedicated IPs of one user on one node, the
// egress model per node, and one IPsec core per IP with its own PSK.
func TestBackupRestoreV120IPModel(t *testing.T) {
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
	n, err := s.CreateNode(ctx, store.NodeInput{Name: "aws", Address: "n.example.test", AgentPort: 62050, UsageRatio: 1})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "owner_a"}, 0)
	add := func(pub, local, kind string) *store.NodeIP {
		ip, err := s.AddNodeIP(ctx, n.ID, store.NodeIPInput{PublicIP: pub, LocalIP: local, Provider: "aws", Kind: kind}, "t")
		if err != nil {
			t.Fatal(err)
		}
		return ip
	}
	main := add("198.51.100.1", "10.0.0.5", "primary")
	ip2 := add("198.51.100.2", "10.0.0.12", "elastic")
	// the main IP starts public: released (confirmed as by a node), then dedicated
	if _, err := s.ReleaseNodeIP(ctx, main.ID, "t"); err != nil {
		t.Fatal(err)
	}
	n, _ = s.GetNode(ctx, n.ID)
	if c, err := s.CompleteIPReleases(ctx, n.ID, n.DesiredRevision); err != nil || c != 1 {
		t.Fatalf("release main: %d %v", c, err)
	}
	for _, ip := range []*store.NodeIP{main, ip2} {
		if _, err := s.AssignNodeIP(ctx, ip.ID, u.ID, "t"); err != nil {
			t.Fatalf("assign %s: %v", ip.PublicIP, err)
		}
	}
	psk := map[int64]string{}
	for i, ip := range []*store.NodeIP{main, ip2} {
		c, err := s.SaveCore(ctx, &store.Core{Name: "l2tp-" + ip.PublicIP, Protocol: "l2tp", Config: []byte(`{}`), Secrets: map[string]string{"psk": "psk-of-ip-" + string(rune('A'+i))}})
		if err != nil {
			t.Fatal(err)
		}
		s.SetCoreNodes(ctx, c.ID, []int64{n.ID})
		id := ip.ID
		if err := s.SetCoreNodeIP(ctx, c.ID, n.ID, &id); err != nil {
			t.Fatal(err)
		}
		psk[c.ID] = c.Secrets["psk"]
	}
	var buf bytes.Buffer
	if err := Create(ctx, d, p, &buf); err != nil {
		t.Fatal(err)
	}
	d.Close()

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
	n2, err := s2.GetNode(ctx, n.ID)
	if err != nil || n2.OwnerEgress {
		t.Fatalf("node egress model not restored: %+v %v", n2, err)
	}
	ips, _ := s2.ListNodeIPs(ctx, n.ID)
	owned := 0
	for _, ip := range ips {
		if ip.OwnerUserID != nil && *ip.OwnerUserID == u.ID && ip.Access == "dedicated" {
			owned++
		}
	}
	if owned != 2 {
		t.Fatalf("restored dedicated IPs of the user (main + IP2): %d", owned)
	}
	for id, want := range psk {
		c, err := s2.GetCore(ctx, id)
		if err != nil || c.Secrets["psk"] != want || len(c.Nodes) != 1 || c.Nodes[0].IPID == nil {
			t.Fatalf("core %d: per-IP binding or PSK not restored: %+v %v", id, c, err)
		}
	}
}
