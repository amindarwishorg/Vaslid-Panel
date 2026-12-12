package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	d, err := db.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	box, _ := secretbox.New(make([]byte, 32))
	s := New(d, box)
	if err := s.EnsureDefaults(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func newFileStore(t *testing.T) *Store {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	box, _ := secretbox.New(make([]byte, 32))
	return New(d, box)
}

func mustNode(t *testing.T, s *Store, name string, ratio float64) *Node {
	n, err := s.CreateNode(context.Background(), NodeInput{Name: name, Address: name + ".example.com", AgentPort: 62050, UsageRatio: ratio})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func batch(seq int64, uid int64, proto string, up, down int64) contract.UsageBatch {
	return contract.UsageBatch{Seq: seq, At: time.Now().Unix(), Entries: []contract.UsageEntry{{UserID: uid, Protocol: proto, Up: up, Down: down}}}
}

func TestSharedQuotaAcrossNodesAndProtocols(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, err := s.CreateUser(ctx, UserInput{Username: "ali_1", DataLimitGB: 7}, 0)
	if err != nil {
		t.Fatal(err)
	}
	n1, n2 := mustNode(t, s, "de", 1), mustNode(t, s, "us", 1)
	// 1 GiB IKEv2 on node1, 3 GiB xray on node2, 3 GiB wireguard on node1 => 7 GiB => limited.
	if _, err := s.IngestUsage(ctx, n1.ID, "e1", []contract.UsageBatch{batch(1, u.ID, "ikev2", gib/2, gib/2)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestUsage(ctx, n2.ID, "e2", []contract.UsageBatch{batch(1, u.ID, "vless", gib, 2*gib)}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetUser(ctx, u.ID)
	if got.UsedBytes != 4*gib || got.Status != StatusActive {
		t.Fatalf("after 4GiB used=%d status=%s", got.UsedBytes, got.Status)
	}
	res, err := s.IngestUsage(ctx, n1.ID, "e1", []contract.UsageBatch{batch(2, u.ID, "wireguard", gib, 2*gib)})
	if err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetUser(ctx, u.ID)
	if got.UsedBytes != 7*gib || got.Status != StatusLimited {
		t.Fatalf("after 7GiB used=%d status=%s", got.UsedBytes, got.Status)
	}
	if len(res.ChangedUsers) != 1 || res.ChangedUsers[0] != u.ID {
		t.Fatalf("limit transition must be reported: %+v", res.ChangedUsers)
	}
	series, _ := s.TrafficSeries(ctx, 0, 7)
	if last := series[len(series)-1]; last.Up+last.Down != 7*gib {
		t.Fatalf("node traffic series %+v", last)
	}
}

func TestIdempotentBatchesNoDoubleCount(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "bob"}, 0)
	n := mustNode(t, s, "n", 1)
	b := []contract.UsageBatch{batch(1, u.ID, "vless", 100, 200), batch(2, u.ID, "vmess", 10, 20)}
	for i := 0; i < 3; i++ { // panel retried after a lost response
		if _, err := s.IngestUsage(ctx, n.ID, "ep", b); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := s.GetUser(ctx, u.ID)
	if got.UsedBytes != 330 || got.LifetimeBytes != 330 {
		t.Fatalf("double counted: %d", got.UsedBytes)
	}
	// New epoch (agent journal recreated) restarts sequence numbers.
	if _, err := s.IngestUsage(ctx, n.ID, "ep2", []contract.UsageBatch{batch(1, u.ID, "vless", 5, 5)}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetUser(ctx, u.ID)
	if got.UsedBytes != 340 {
		t.Fatalf("epoch reset not handled: %d", got.UsedBytes)
	}
}

func TestConcurrentIngest(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "conc"}, 0)
	nodes := []*Node{mustNode(t, s, "a", 1), mustNode(t, s, "b", 1), mustNode(t, s, "c", 1)}
	var wg sync.WaitGroup
	errs := make(chan error, 300)
	for _, n := range nodes {
		for seq := int64(1); seq <= 20; seq++ {
			for dup := 0; dup < 3; dup++ { // each batch delivered 3 times concurrently
				wg.Add(1)
				go func(nid, seq int64) {
					defer wg.Done()
					_, err := s.IngestUsage(ctx, nid, "e", []contract.UsageBatch{batch(seq, u.ID, "trojan", 1000, 0)})
					errs <- err
				}(n.ID, seq)
			}
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	got, _ := s.GetUser(ctx, u.ID)
	// 3 nodes * 20 batches * 1000 bytes, each counted once regardless of duplicates.
	// Out-of-order delivery may drop a lower seq that arrives after a higher one
	// was applied; the agent never does that (it resends every unacked batch in
	// order), so here we only assert no over-counting.
	if got.UsedBytes > 60000 || got.UsedBytes < 1000 {
		t.Fatalf("used=%d", got.UsedBytes)
	}
}

func TestInOrderConcurrentExact(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "exact"}, 0)
	n := mustNode(t, s, "a", 1)
	var all []contract.UsageBatch
	for seq := int64(1); seq <= 50; seq++ {
		all = append(all, batch(seq, u.ID, "vless", 7, 3))
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ { // 8 concurrent redeliveries of the full unacked set
		wg.Add(1)
		go func() { defer wg.Done(); s.IngestUsage(ctx, n.ID, "e", all) }()
	}
	wg.Wait()
	got, _ := s.GetUser(ctx, u.ID)
	if got.UsedBytes != 500 {
		t.Fatalf("expected exactly 500 bytes, got %d", got.UsedBytes)
	}
}

func TestUsageRatio(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "ratio"}, 0)
	n := mustNode(t, s, "r", 2.5)
	s.IngestUsage(ctx, n.ID, "e", []contract.UsageBatch{batch(1, u.ID, "vless", 100, 100)})
	got, _ := s.GetUser(ctx, u.ID)
	if got.UsedBytes != 500 {
		t.Fatalf("ratio not applied: %d", got.UsedBytes)
	}
}

func TestOnHoldActivatesOnFirstUse(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	exp := time.Now().Add(10 * 24 * time.Hour).Unix()
	u, err := s.CreateUser(ctx, UserInput{Username: "hold", ExpireAt: &exp, OnHold: true}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if u.Status != StatusOnHold || u.ExpireAt != nil || u.OnHoldDays != 10 {
		t.Fatalf("on hold not set: %+v", u)
	}
	n := mustNode(t, s, "h", 1)
	s.IngestUsage(ctx, n.ID, "e", []contract.UsageBatch{batch(1, u.ID, "wireguard", 1, 1)})
	got, _ := s.GetUser(ctx, u.ID)
	if got.Status != StatusActive || got.ExpireAt == nil || got.ActivatedAt == nil {
		t.Fatalf("not activated: %+v", got)
	}
	if d := *got.ExpireAt - time.Now().Unix(); d < 10*86400-5 || d > 10*86400+5 {
		t.Fatalf("expiry not 10 days from first use: %d", d)
	}
}

func TestStatusTransitions(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	past := time.Now().Add(-time.Hour).Unix()
	u, err := s.CreateUser(ctx, UserInput{Username: "exp", ExpireAt: &past}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if u.Status != StatusExpired {
		t.Fatalf("expected expired, got %s", u.Status)
	}
	v, _ := s.CreateUser(ctx, UserInput{Username: "vip1"}, 0)
	s.SetForcedStatus(ctx, []int64{v.ID}, StatusDisabled)
	got, _ := s.GetUser(ctx, v.ID)
	if got.Status != StatusDisabled {
		t.Fatal("disable failed")
	}
	s.SetForcedStatus(ctx, []int64{v.ID}, StatusActive)
	got, _ = s.GetUser(ctx, v.ID)
	if got.Status != StatusActive {
		t.Fatal("enable failed")
	}
	s.SetForcedStatus(ctx, []int64{v.ID}, StatusOnHold)
	got, _ = s.GetUser(ctx, v.ID)
	if got.Status != StatusOnHold {
		t.Fatal("on_hold failed", got.Status)
	}
	if _, err := s.SetForcedStatus(ctx, []int64{v.ID}, "bogus"); err == nil {
		t.Fatal("bogus status accepted")
	}
	c, _ := s.CountUsers(ctx)
	if c.Total != 2 || c.ByStatus[StatusExpired] != 1 || c.ByStatus[StatusOnHold] != 1 {
		t.Fatalf("counts %+v", c)
	}
}

func TestUsernameValidationAndBulk(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for _, bad := range []string{"", "ab", "a b", "ali-1", "علی", "x;rm", "a234567890123456789012345678901234"} {
		if _, err := s.CreateUser(ctx, UserInput{Username: bad}, 0); err == nil {
			t.Fatalf("bad username %q accepted", bad)
		}
	}
	g, err := s.SaveGroup(ctx, 0, GroupInput{Name: "vip"})
	if err != nil {
		t.Fatal(err)
	}
	names, err := s.BulkCreateUsers(ctx, BulkInput{Prefix: "shop", Count: 5, StartFrom: 10, DataLimitGB: 0, GroupIDs: []int64{g.ID}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 5 || names[0] != "shop10" || names[4] != "shop14" {
		t.Fatalf("names %v", names)
	}
	// Overlap: shop14 exists -> whole batch rejected, nothing created.
	if _, err := s.BulkCreateUsers(ctx, BulkInput{Prefix: "shop", Count: 3, StartFrom: 14}, 0); err == nil {
		t.Fatal("conflict not reported")
	}
	c, _ := s.CountUsers(ctx)
	if c.Total != 5 {
		t.Fatalf("partial bulk insert: %d", c.Total)
	}
	p, _ := s.ListUsers(ctx, UserFilter{GroupID: g.ID, PerPage: 2, Page: 1})
	if p.Total != 5 || len(p.Users) != 2 {
		t.Fatalf("pagination %+v", p)
	}
	p, _ = s.ListUsers(ctx, UserFilter{Search: "shop1_"})
	if p.Total != 0 {
		t.Fatal("LIKE wildcard not escaped")
	}
	if _, err := s.BulkCreateUsers(ctx, BulkInput{Prefix: "x", Count: 1, GroupIDs: []int64{999}}, 0); err == nil {
		t.Fatal("missing group accepted")
	}
}

func TestGroupAccessRule(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	n := mustNode(t, s, "de", 1)
	core, err := s.SaveCore(ctx, &Core{Name: "wg-de", Protocol: contract.ProtoWireGuard, Config: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string, public bool) *Host {
		h, err := s.SaveHost(ctx, &Host{Remark: name, Address: "1.2.3.4", Protocol: "wireguard", CoreID: core.ID, NodeID: &n.ID, Public: public})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	public, private, fresh := mk("public", true), mk("private", false), mk("fresh", false)
	if fresh.Access() != AccessUngrouped || public.Access() != AccessPublic {
		t.Fatalf("access: fresh=%s public=%s", fresh.Access(), public.Access())
	}
	g, err := s.SaveGroup(ctx, 0, GroupInput{Name: "g1", HostIDs: []int64{private.ID}})
	if err != nil {
		t.Fatal(err)
	}
	ids := func(hs []*Host) map[int64]bool {
		m := map[int64]bool{}
		for _, h := range hs {
			m[h.ID] = true
		}
		return m
	}
	outsider, _ := s.AccessibleHosts(ctx, nil)
	if o := ids(outsider); len(o) != 1 || !o[public.ID] {
		t.Fatalf("non-member must only see the public host (never the ungrouped one): %v", o)
	}
	member, _ := s.AccessibleHosts(ctx, []int64{g.ID})
	if m := ids(member); len(m) != 2 || !m[public.ID] || !m[private.ID] || m[fresh.ID] {
		t.Fatalf("member must see public + group host, not the ungrouped one: %v", m)
	}
	// a public host cannot also be put in a group (would narrow it silently)
	if _, err := s.SaveGroup(ctx, 0, GroupInput{Name: "g2", HostIDs: []int64{public.ID}}); err == nil {
		t.Fatal("public host accepted in a group")
	}
	if _, err := s.SaveHost(ctx, &Host{ID: private.ID, Remark: "private", Address: "1.2.3.4", Protocol: "wireguard", CoreID: core.ID, NodeID: &n.ID, Public: true}); err == nil {
		t.Fatal("host in a group made public without leaving its groups")
	}
	// deleting the last group makes the host Ungrouped, never public
	s.DeleteGroup(ctx, g.ID)
	again, _ := s.AccessibleHosts(ctx, nil)
	if a := ids(again); len(a) != 1 || a[private.ID] {
		t.Fatalf("host whose group was deleted must be usable by nobody: %v", a)
	}
	if h, _ := s.GetHost(ctx, private.ID); h.Access() != AccessUngrouped {
		t.Fatalf("access after group delete: %s", h.Access())
	}
	// public -> groups through the host form: old public access ends
	g3, _ := s.SaveGroup(ctx, 0, GroupInput{Name: "g3"})
	pub2 := *public
	pub2.Public, pub2.GroupIDs = false, []int64{g3.ID}
	if _, err := s.SaveHost(ctx, &pub2); err != nil {
		t.Fatal(err)
	}
	if o := ids(must(s.AccessibleHosts(ctx, nil))); len(o) != 0 {
		t.Fatalf("former public host still visible to non-members: %v", o)
	}
	// disabled hosts grant nothing
	pub2.Disabled = true
	s.SaveHost(ctx, &pub2)
	if m := ids(must(s.AccessibleHosts(ctx, []int64{g3.ID}))); len(m) != 0 {
		t.Fatalf("disabled host visible: %v", m)
	}
	gl, _ := s.ListGroups(ctx)
	if len(gl) != 1 {
		t.Fatal("group not deleted")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestDeviceLimitOnSubscription(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "dev", DeviceLimit: 2}, 0)
	for i, want := range []bool{true, true, false} {
		ok, err := s.RegisterDevice(ctx, u.ID, 2, fmt.Sprintf("fp%d", i), Device{})
		if err != nil || ok != want {
			t.Fatalf("device %d: ok=%v err=%v", i, ok, err)
		}
	}
	if ok, _ := s.RegisterDevice(ctx, u.ID, 2, "fp0", Device{}); !ok {
		t.Fatal("known device must still be allowed")
	}
	ds, _ := s.ListDevices(ctx, u.ID)
	if len(ds) != 2 {
		t.Fatal(len(ds))
	}
	s.DeleteDevices(ctx, u.ID, ds[0].ID)
	if ok, _ := s.RegisterDevice(ctx, u.ID, 2, "fp9", Device{}); !ok {
		t.Fatal("slot freed by deletion must allow a new device")
	}
	s.DeleteDevices(ctx, u.ID, 0)
	ds, _ = s.ListDevices(ctx, u.ID)
	if len(ds) != 0 {
		t.Fatal("delete all failed")
	}
}

func TestResetCredentialsRotatesEverything(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "rot"}, 0)
	r, err := s.ResetUserCredentials(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.SubToken == u.SubToken || r.UUID == u.UUID || r.Secret == u.Secret || r.WGPublicKey == u.WGPublicKey || r.WGPrivateKey == u.WGPrivateKey {
		t.Fatal("credential not rotated")
	}
	if _, err := s.GetUserBySubToken(ctx, u.SubToken); err != ErrNotFound {
		t.Fatal("old sub token still valid")
	}
}

func TestSecretsSealedAtRest(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "sealed"}, 0)
	var raw string
	s.DB.QueryRowContext(ctx, `SELECT secret FROM users WHERE id=?`, u.ID).Scan(&raw)
	if raw == u.Secret || len(raw) < 10 || raw[:5] != "vsb1:" {
		t.Fatalf("secret stored in plaintext: %q", raw)
	}
}

func TestEnrollTokenOneTime(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	n := mustNode(t, s, "e", 1)
	tok, _ := s.CreateEnrollToken(ctx, n.ID, time.Hour)
	id, err := s.ConsumeEnrollToken(ctx, tok)
	if err != nil || id != n.ID {
		t.Fatal(err)
	}
	if _, err := s.ConsumeEnrollToken(ctx, tok); err == nil {
		t.Fatal("token reused")
	}
	tok2, _ := s.CreateEnrollToken(ctx, n.ID, -time.Second)
	if _, err := s.ConsumeEnrollToken(ctx, tok2); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestMigrationsOnFileDB(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.db")
	d, err := db.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := db.CurrentVersion(context.Background(), d)
	if v != db.LatestVersion() || v < 1 {
		t.Fatal(v)
	}
	d.Close()
	d, err = db.Open(p) // reopen is a no-op
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
}

// Regression: a temporary extra owner could not be removed (API refuses
// owners, no CLI). The CLI path removes it but never the last owner.
func TestRemoveAdminByName(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.CreateAdmin(ctx, "admin", "Passw0rd-long-1", true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAdmin(ctx, "tempowner", "Passw0rd-long-2", true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveAdminByName(ctx, "tempowner"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAdminByName(ctx, "tempowner"); err == nil {
		t.Fatal("still there")
	}
	if err := s.RemoveAdminByName(ctx, "admin"); err == nil {
		t.Fatal("last owner removed")
	}
	if err := s.RemoveAdminByName(ctx, "nobody"); err == nil {
		t.Fatal("unknown admin accepted")
	}
}

// Regression (real panel): SQLite handed a deleted node's id to the next
// node, which inherited the deleted node's traffic history (and, before
// certificate pinning, its trust).
func TestNodeIDsNeverReused(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a, err := s.CreateNode(ctx, NodeInput{Name: "a", Address: "a.example.com", AgentPort: 62050, UsageRatio: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNode(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateNode(ctx, NodeInput{Name: "b", Address: "b.example.com", AgentPort: 62050, UsageRatio: 1})
	if err != nil {
		t.Fatal(err)
	}
	if b.ID == a.ID {
		t.Fatalf("node id %d reused", b.ID)
	}
	if _, err := s.CreateNode(ctx, NodeInput{Name: "b", Address: "c.example.com", AgentPort: 62050, UsageRatio: 1}); err == nil {
		t.Fatal("duplicate name accepted")
	}
}

// Regression: expiry reached the nodes only at the 30 s status sweep.
// ExpireDue (every poll cycle) finds exactly the users whose time is up.
func TestExpireDue(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	past, future := s.now()-1, s.now()+3600
	a, _ := s.CreateUser(ctx, UserInput{Username: "gone_now", ExpireAt: &future}, 0)
	b, _ := s.CreateUser(ctx, UserInput{Username: "still_ok", ExpireAt: &future}, 0)
	if _, err := s.DB.ExecContext(ctx, `UPDATE users SET expire_at=? WHERE id=?`, past, a.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.ExpireDue(ctx)
	if err != nil || len(got) != 1 || got[0] != a.ID {
		t.Fatalf("expired %v err %v", got, err)
	}
	u, _ := s.GetUser(ctx, a.ID)
	if u.Status != StatusExpired {
		t.Fatalf("status %s", u.Status)
	}
	if again, _ := s.ExpireDue(ctx); len(again) != 0 {
		t.Fatalf("expired twice: %v", again)
	}
	if v, _ := s.GetUser(ctx, b.ID); v.Status != StatusActive {
		t.Fatal("future expiry touched")
	}
}

// The panel's SSH identity is created once, stable, sealed, and its
// authorized_keys line is restricted to the panel's address.
func TestPanelSSHIdentity(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	k1, err := s.PanelSSHKey(ctx)
	if err != nil || !strings.Contains(k1, "OPENSSH PRIVATE KEY") {
		t.Fatalf("key: %v", err)
	}
	if k2, _ := s.PanelSSHKey(ctx); k2 != k1 {
		t.Fatal("identity must be stable (no new key per install/update)")
	}
	if raw := s.Setting(ctx, "panel_ssh_key"); strings.Contains(raw, "PRIVATE KEY") {
		t.Fatal("private key stored unsealed")
	}
	id, err := Identity(k1, "203.0.113.5")
	if err != nil || !strings.HasPrefix(id.AuthorizedLine, `from="203.0.113.5",no-agent-forwarding`) || !strings.HasPrefix(id.Fingerprint, "SHA256:") {
		t.Fatalf("identity %+v %v", id, err)
	}
	if KeyBody(id.AuthorizedLine) == "" || !strings.Contains(id.PublicKey, KeyBody(id.AuthorizedLine)) {
		t.Fatal("key body")
	}
	next, _ := s.PanelSSHNextKey(ctx)
	if next == k1 {
		t.Fatal("rotation must create a new key")
	}
	if err := s.CommitPanelSSHRotation(ctx); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.PanelSSHKey(ctx); cur != next {
		t.Fatal("commit did not switch")
	}
	// panel_key credentials need no secret
	n, _ := s.CreateNode(ctx, NodeInput{Name: "n", Address: "n.example.com", AgentPort: 62050, UsageRatio: 1})
	if err := s.SaveSSH(ctx, SSHCred{NodeID: n.ID, Username: "root", Port: 22, AuthMethod: "panel_key", HostKey: "SHA256:" + strings.Repeat("A", 43)}); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.GetSSH(ctx, n.ID); c.AuthMethod != "panel_key" || c.Secret != "" {
		t.Fatalf("%+v", c)
	}
}

// User ids are never reused either: a node that was offline during a delete
// still holds usage batches for the deleted id; with a reused id they were
// charged to the next new user.
func TestUserIDsNeverReused(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a, err := s.CreateUser(ctx, UserInput{Username: "first"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.CreateUser(ctx, UserInput{Username: "second"}, 0)
	if _, err := s.DeleteUsers(ctx, []int64{b.ID}); err != nil {
		t.Fatal(err)
	}
	c, err := s.CreateUser(ctx, UserInput{Username: "third"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.ID == b.ID || c.ID <= a.ID {
		t.Fatalf("user id %d reused/not monotonic (a=%d b=%d)", c.ID, a.ID, b.ID)
	}
	// deleting the newest user again and creating more: still above every id
	if _, err := s.DeleteUsers(ctx, []int64{c.ID}); err != nil {
		t.Fatal(err)
	}
	d, err := s.CreateUser(ctx, UserInput{Username: "fourth"}, 0)
	if err != nil || d.ID <= c.ID {
		t.Fatalf("id %d after deleting %d: %v", d.ID, c.ID, err)
	}
}

// A session closed by a failed poll (or a rejection whose kick failed) that
// is reported again is reopened, so the device limit keeps counting it.
func TestSessionReopenedAfterAFailedPoll(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	n, _ := s.CreateNode(ctx, NodeInput{Name: "n", Address: "n.example.com", AgentPort: 62050, UsageRatio: 1})
	u, _ := s.CreateUser(ctx, UserInput{Username: "dev"}, 0)
	sess := []contract.Session{{UserID: u.ID, Protocol: "hysteria2", DeviceKey: "ip:198.51.100.7", RemoteIP: "198.51.100.7", StartedAt: 1000}}
	if _, err := s.SyncSessions(ctx, n.ID, sess); err != nil {
		t.Fatal(err)
	}
	s.CloseNodeSessions(ctx, n.ID) // one poll timed out
	if _, err := s.SyncSessions(ctx, n.ID, sess); err != nil {
		t.Fatal(err)
	}
	act, _ := s.ActiveSessions(ctx, u.ID)
	if len(act) != 1 {
		t.Fatalf("session reported again is not active: %v", act)
	}
	s.MarkSessionRejected(ctx, act[0].ID)
	s.SyncSessions(ctx, n.ID, sess) // still live: the kick did not land
	if act, _ = s.ActiveSessions(ctx, u.ID); len(act) != 1 {
		t.Fatalf("live rejected session no longer counted: %v", act)
	}
}

// v1.4.0 (W-10): new users get the panel's default scope (total unless an
// administrator chose node); an update without a scope keeps the user's.
func TestSpeedScopePerUser(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, UserInput{Username: "scope1", SpeedLimitMbps: 40}, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := u.ID
	if u.SpeedScope != SpeedScopeTotal || !s.SharedSpeed(ctx, u) {
		t.Fatalf("new user scope %q, want total", u.SpeedScope)
	}
	s.SetSetting(ctx, SetSpeedScope, SpeedScopeNode)
	u2, _ := s.CreateUser(ctx, UserInput{Username: "scope2", SpeedLimitMbps: 40}, 0)
	id2 := u2.ID
	if u2.SpeedScope != SpeedScopeNode {
		t.Fatalf("with default node the new user got %q", u2.SpeedScope)
	}
	if _, err := s.UpdateUser(ctx, id, UserInput{Username: "scope1", SpeedLimitMbps: 50}); err != nil {
		t.Fatal(err)
	}
	if u, _ = s.GetUser(ctx, id); u.SpeedScope != SpeedScopeTotal {
		t.Fatalf("update without a scope changed it to %q", u.SpeedScope)
	}
	if _, err := s.UpdateUser(ctx, id, UserInput{Username: "scope1", SpeedLimitMbps: 50, SpeedScope: "global"}); err == nil {
		t.Fatal("invalid scope accepted")
	}
	shared, _ := s.SharedSpeedUsers(ctx)
	if !shared[id] || shared[id2] {
		t.Fatalf("shared users %v", shared)
	}
	pu, _ := s.PolicyUsers(ctx)
	for _, q := range pu {
		if (q.ID == id) != q.SharedSpeed {
			t.Fatalf("policy user %d shared=%v", q.ID, q.SharedSpeed)
		}
	}
}

// W-12: batches can arrive out of order inside a request, and two pulls can
// overlap (a top-up pull and the regular poll): the later pull carries every
// unacknowledged batch, so a stale earlier pull applied afterwards must
// neither count twice nor lose bytes.
func TestOutOfOrderAndOverlappingPulls(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u, _ := s.CreateUser(ctx, UserInput{Username: "ooo"}, 0)
	n := mustNode(t, s, "n", 1)
	// one request, batches in reverse order
	if _, err := s.IngestUsage(ctx, n.ID, "e", []contract.UsageBatch{batch(3, u.ID, "vless", 3, 0), batch(1, u.ID, "vless", 1, 0), batch(2, u.ID, "vless", 2, 0)}); err != nil {
		t.Fatal(err)
	}
	pullA := []contract.UsageBatch{batch(4, u.ID, "vless", 40, 0), batch(5, u.ID, "vless", 50, 0)}
	pullB := []contract.UsageBatch{batch(4, u.ID, "vless", 40, 0), batch(5, u.ID, "vless", 50, 0), batch(6, u.ID, "vless", 600, 0)}
	if _, err := s.IngestUsage(ctx, n.ID, "e", pullB); err != nil { // the later pull commits first
		t.Fatal(err)
	}
	if _, err := s.IngestUsage(ctx, n.ID, "e", pullA); err != nil { // the stale pull arrives late
		t.Fatal(err)
	}
	got, _ := s.GetUser(ctx, u.ID)
	if got.UsedBytes != 1+2+3+40+50+600 {
		t.Fatalf("out-of-order/overlapping pulls: used %d, want %d", got.UsedBytes, 1+2+3+40+50+600)
	}
}
