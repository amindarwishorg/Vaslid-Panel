package nodes

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/backup"
	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// §15 disaster recovery without the live database, the ten steps:
//  1. users and devices  2. traffic  3. backup  4. one device revoked
//  5. quota consumed  6. the database deleted entirely (files gone)
//  7. the old backup restored  8. the revoked device's link and
//     credentials refused  9. quota not re-granted (gap reconciled once)
//  10. the allowed users and devices work, the panel is fenced (new
//     generation). The node stands for every node: it holds the newer
//     state and the usage counters the lost panel acknowledged.
func TestDisasterRecoveryWithoutLiveDB(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := backup.Paths{DBPath: filepath.Join(dir, "vaslid.db"), MasterKey: filepath.Join(dir, "master.key"), PKIDir: filepath.Join(dir, "pki")}
	os.MkdirAll(p.PKIDir, 0o700)
	key, _ := secretbox.LoadOrCreateKey(p.MasterKey)
	box, _ := secretbox.New(key)
	d, err := db.Open(p.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	gen1, _ := s.PanelInstance(ctx)

	// 1. users and devices on a node with WireGuard
	wa, _ := protocols.Adapter(contract.ProtoWireGuard)
	cfg, sec, _ := wa.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, protocols.Env{})
	wc, _ := s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com", AgentPort: 62050, UsageRatio: 1})
	s.SetNodeCert(ctx, n.ID, "CERT", "")
	s.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "online", Seen: true, Health: contract.Status{Features: []string{contract.FeatureDeviceCreds}}})
	s.SetCoreNodes(ctx, wc.ID, []int64{n.ID})
	s.SaveHost(ctx, &store.Host{Remark: "wg", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID, Public: true})
	alice, _ := s.CreateUser(ctx, store.UserInput{Username: "alice", DataLimitGB: 1, DeviceLimit: 3}, 0)
	bob, _ := s.CreateUser(ctx, store.UserInput{Username: "bob", DeviceLimit: 3}, 0)
	stolen, tokStolen, _ := s.CreateExternalDevice(ctx, alice.ID, "stolen-router")
	laptop, tokLaptop, _ := s.CreateExternalDevice(ctx, alice.ID, "laptop")
	tv, tokTV, _ := s.CreateExternalDevice(ctx, bob.ID, "tv")
	stolenCred, _ := s.DeviceCredOf(ctx, stolen.ID)

	// 2. traffic: 100 MB of alice acknowledged (node counter 100 MB)
	const mb = 1 << 20
	if _, err := s.IngestUsageCum(ctx, n.ID, "e1", []contract.UsageBatch{{Seq: 1, At: time.Now().Unix(), Entries: []contract.UsageEntry{{UserID: alice.ID, Protocol: "wireguard", Down: 100 * mb}}}}, map[int64]int64{alice.ID: 100 * mb}); err != nil {
		t.Fatal(err)
	}
	// 3. backup
	var buf bytes.Buffer
	if err := backup.Create(ctx, d, p, &buf); err != nil {
		t.Fatal(err)
	}
	// 4. the stolen router is revoked
	if err := s.RevokeAppDevice(ctx, stolen.ID, "stolen"); err != nil {
		t.Fatal(err)
	}
	// 5. alice uses 300 MB more (acknowledged by the lost panel)
	if _, err := s.IngestUsageCum(ctx, n.ID, "e1", []contract.UsageBatch{{Seq: 2, At: time.Now().Unix(), Entries: []contract.UsageEntry{{UserID: alice.ID, Protocol: "wireguard", Down: 300 * mb}}}}, map[int64]int64{alice.ID: 400 * mb}); err != nil {
		t.Fatal(err)
	}
	// what the node holds now: the lost panel's last state
	sn, _ := protocols.LoadSnapshot(ctx, s, protocols.Env{})
	last := sn.BuildNodeState(n.ID, 5)
	nodeDigest := contract.AppliedDigest{Revision: 5, AppliedAt: time.Now().Unix(), Users: contract.UserDigests(last), PoolOwners: contract.PoolOwners(last),
		Devices: contract.DeviceIDs(last), IPsec: contract.IPsecDigests(last)}
	if got := nodeDigest.Devices[alice.ID]; len(got) != 1 || got[0] != laptop.ID {
		t.Fatalf("node devices of alice: %v", got)
	}
	used, _ := s.GetUser(ctx, alice.ID)
	if used.UsedBytes != 400*mb {
		t.Fatalf("used before the loss: %d", used.UsedBytes)
	}

	// 6. the database is lost: every file of it
	d.Close()
	for _, f := range []string{p.DBPath, p.DBPath + "-wal", p.DBPath + "-shm"} {
		os.Remove(f)
	}
	if _, err := os.Stat(p.DBPath); !os.IsNotExist(err) {
		t.Fatal("database still there")
	}
	// 7. the old backup is restored
	st, err := backup.Stage(bytes.NewReader(buf.Bytes()), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(p); err != nil {
		t.Fatal(err)
	}
	d2, err := db.Open(p.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	s2 := store.New(d2, box)
	s2.EnsureDefaults(ctx) // the panel's start: devices get new credentials
	if gen2, _ := s2.PanelInstance(ctx); gen2 == gen1 || gen2 < gen1 {
		t.Fatalf("not fenced: generation %s after %s", gen2, gen1)
	}
	// without the review the stolen device would be back (the gap fixed here)
	if dv, _ := s2.GetAppDevice(ctx, stolen.ID); dv == nil || dv.RevokedAt != nil {
		t.Fatal("fixture: the backup has the device active")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/applied" {
			json.NewEncoder(w).Encode(nodeDigest)
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	ca, _ := certs.LoadOrCreateCA(t.TempDir())
	m := NewManager(s2, ca, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.Dial = func(*store.Node) string { return srv.URL }
	n2, _ := s2.GetNode(ctx, n.ID)
	m.restoreReview(context.WithValue(ctx, clientKey{}, srv.Client()), n2)
	if v := s2.Setting(ctx, store.SetRestoreReview); v != "" {
		t.Fatalf("review not finished: %s", v)
	}

	// 8. the revoked device: no link, no credentials, not on any node
	if dv, _ := s2.GetAppDevice(ctx, stolen.ID); dv == nil || dv.RevokedAt == nil {
		t.Fatal("the revoked device is active again")
	}
	if _, _, err := s2.GetUserByDeviceToken(ctx, tokStolen); err == nil {
		t.Fatal("the revoked device's link works again")
	}
	if _, err := s2.DeviceCredOf(ctx, stolen.ID); err == nil {
		t.Fatal("the revoked device has VPN credentials")
	}
	sn2, _ := protocols.LoadSnapshot(ctx, s2, protocols.Env{})
	next := sn2.BuildNodeState(n.ID, 6)
	for _, w := range next.WireGuard {
		for _, pe := range w.Peers {
			if pe.Device == stolen.ID {
				t.Fatal("the revoked device is in the next node state")
			}
			if stolenCred != nil && pe.PublicKey == stolenCred.WGPublicKey {
				t.Fatal("the revoked device's old key is in the next node state")
			}
		}
	}
	// 9. quota: the backup knew 100 MB; the node's acknowledged counter
	// (400 MB) closes the gap exactly once
	if u, _ := s2.GetUser(ctx, alice.ID); u.UsedBytes != 100*mb {
		t.Fatalf("restored used: %d", u.UsedBytes)
	}
	for i := 0; i < 2; i++ {
		if _, err := s2.ReconcileUsageGap(ctx, n.ID, "e1", 2, map[int64]int64{alice.ID: 400 * mb}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if u, _ := s2.GetUser(ctx, alice.ID); u.UsedBytes != 400*mb {
		t.Fatalf("quota after reconciliation: %d MB, want 400 (never re-granted, never twice)", u.UsedBytes/mb)
	}
	// 10. the allowed users and devices
	for _, tok := range []string{tokLaptop, tokTV} {
		if _, _, err := s2.GetUserByDeviceToken(ctx, tok); err != nil {
			t.Fatalf("allowed device refused: %v", err)
		}
	}
	for _, id := range []int64{alice.ID, bob.ID} {
		if u, _ := s2.GetUser(ctx, id); u.Status != store.StatusActive {
			t.Fatalf("%s: %s", u.Username, u.Status)
		}
	}
	if dv, _ := s2.GetAppDevice(ctx, tv.ID); dv == nil || dv.RevokedAt != nil {
		t.Fatal("bob's device revoked")
	}
}
