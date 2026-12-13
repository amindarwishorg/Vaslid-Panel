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

// W-55: a stale backup never revives what changed after it. An app device
// revoked after the backup must not come back with the tokens the backup
// holds, and "allow insecure configurations" switched off after it must not
// be on again. After the restore every app session has ended (the device
// stays registered), and the insecure setting is back to its default.
func TestRestoreEndsAppSessionsAndInsecureMode(t *testing.T) {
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
	u, err := s.CreateUser(ctx, store.UserInput{Username: "phone"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	res, err := d.ExecContext(ctx, `INSERT INTO app_devices(user_id,key_id,public_key,created_at) VALUES(?,?,?,?)`, u.ID, "k1", "pk", 1)
	if err != nil {
		t.Fatal(err)
	}
	devID, _ := res.LastInsertId()
	tok, err := s.IssueAppTokens(ctx, devID)
	if err != nil {
		t.Fatal(err)
	}
	if dev, err := s.AppAuth(ctx, tok.Access); err != nil || dev.ID != devID {
		t.Fatalf("token must work before the backup: %v", err)
	}
	s.SetSetting(ctx, store.SetAppAllowInsecure, "1")
	// W-16: the device's own VPN credentials, as the backup holds them
	s.EnsureAppDeviceCreds(ctx)
	old, err := s.DeviceCredOf(ctx, devID)
	if err != nil || old.UUID == "" {
		t.Fatalf("device credentials before the backup: %v", err)
	}
	var buf bytes.Buffer
	if err := Create(ctx, d, p, &buf); err != nil {
		t.Fatal(err)
	}
	// after the backup: the device is revoked (stolen phone), insecure off
	if err := s.RevokeAppDevice(ctx, devID, "stolen"); err != nil {
		t.Fatal(err)
	}
	s.SetSetting(ctx, store.SetAppAllowInsecure, "0")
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
	if _, err := s2.AppAuth(ctx, tok.Access); err == nil {
		t.Fatal("an access token from the backup still works after the restore")
	}
	if _, err := s2.RefreshAppTokens(ctx, devID, tok.Refresh); err == nil {
		t.Fatal("a refresh token from the backup still works after the restore")
	}
	dev, err := s2.GetAppDevice(ctx, devID)
	if err != nil {
		t.Fatalf("the device registration must stay: %v", err)
	}
	if dev.RevokedAt != nil {
		t.Fatal("restore must not invent a revocation")
	}
	if v := s2.Setting(ctx, store.SetAppAllowInsecure); v == "1" {
		t.Fatalf("insecure mode revived by the restore: %q", v)
	}
	// W-16: the stolen phone's VPN credentials from the backup are not
	// rendered to the nodes again: none right after the restore, new ones
	// once the panel starts (EnsureDefaults)
	if c, err := s2.DeviceCredOf(ctx, devID); err == nil {
		t.Fatalf("device credentials of the backup revived: %+v", c.DeviceID)
	}
	if err := s2.EnsureDefaults(ctx); err != nil {
		t.Fatal(err)
	}
	fresh, err := s2.DeviceCredOf(ctx, devID)
	if err != nil || fresh.UUID == old.UUID || fresh.Secret == old.Secret || fresh.WGPublicKey == old.WGPublicKey {
		t.Fatalf("new credentials expected after the start: %v", err)
	}
}

// V-23: an external device revoked after the backup stays revoked when that
// backup is restored on the same panel (its link does not work again, no
// new VPN credentials); a device that was active at both times stays
// active; another panel's devices are never matched.
func TestRestoreKeepsLaterRevocations(t *testing.T) {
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
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "ext", DeviceLimit: 3}, 0)
	gone, tokGone, err := s.CreateExternalDevice(ctx, u.ID, "router")
	if err != nil {
		t.Fatal(err)
	}
	kept, tokKept, _ := s.CreateExternalDevice(ctx, u.ID, "laptop")
	var buf bytes.Buffer
	if err := Create(ctx, d, p, &buf); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAppDevice(ctx, gone.ID, "leaked link"); err != nil {
		t.Fatal(err)
	}
	d.Close()
	st, err := Stage(bytes.NewReader(buf.Bytes()), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(p); err != nil { // the same panel
		t.Fatal(err)
	}
	d2, _ := db.Open(p.DBPath)
	defer d2.Close()
	s2 := store.New(d2, box)
	s2.EnsureDefaults(ctx)
	if dev, _ := s2.GetAppDevice(ctx, gone.ID); dev == nil || dev.RevokedAt == nil || dev.RevokeReason != "leaked link" {
		t.Fatal("the device revoked after the backup is active again")
	}
	if _, _, err := s2.GetUserByDeviceToken(ctx, tokGone); err == nil {
		t.Fatal("the revoked device's link works again after the restore")
	}
	if _, err := s2.DeviceCredOf(ctx, gone.ID); err == nil {
		t.Fatal("the revoked device got VPN credentials again")
	}
	if dev, _ := s2.GetAppDevice(ctx, kept.ID); dev == nil || dev.RevokedAt != nil {
		t.Fatal("a device active before and after the backup was revoked")
	}
	if _, _, err := s2.GetUserByDeviceToken(ctx, tokKept); err != nil {
		t.Fatalf("the kept device's link must work: %v", err)
	}
}
