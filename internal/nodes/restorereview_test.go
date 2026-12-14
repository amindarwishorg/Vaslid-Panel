package nodes

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// After a restore the panel compares each node's applied state (digests)
// with its own before pushing: a user whose link was reset after the backup
// and a user revoked after it are disabled; an unchanged user stays active;
// a dedicated IP that changed owner is disabled; the review ends once every
// node was compared.
func TestPostRestoreReview(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	ca, _ := certs.LoadOrCreateCA(t.TempDir())
	m := NewManager(s, ca, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	wa, _ := protocols.Adapter(contract.ProtoWireGuard)
	cfg, sec, _ := wa.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, protocols.Env{})
	wc, _ := s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com", AgentPort: 62050, UsageRatio: 1})
	s.SetNodeCert(ctx, n.ID, "CERT", "")
	s.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "online", Seen: true, Health: contract.Status{Features: []string{protocols.FeatureIPPool}, IPs: []contract.IPObservation{{LocalIP: "10.0.0.20", Present: true}}}})
	s.SetCoreNodes(ctx, wc.ID, []int64{n.ID})
	s.SaveHost(ctx, &store.Host{Remark: "wg", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID, Public: true})
	same, _ := s.CreateUser(ctx, store.UserInput{Username: "same_user"}, 0)
	reset, _ := s.CreateUser(ctx, store.UserInput{Username: "reset_user"}, 0)
	gone, _ := s.CreateUser(ctx, store.UserInput{Username: "gone_user"}, 0)
	ip, _ := s.AddNodeIP(ctx, n.ID, store.NodeIPInput{PublicIP: "198.51.100.20", LocalIP: "10.0.0.20"}, "t")
	s.AssignNodeIP(ctx, ip.ID, same.ID, "t")

	// the node's newer state: same_user unchanged, reset_user with another
	// key, gone_user absent, the IP owned by reset_user
	sn, _ := protocols.LoadSnapshot(ctx, s, protocols.Env{})
	mine := sn.BuildNodeState(n.ID, 1)
	dg := contract.UserDigests(mine)
	nodeUsers := map[int64]string{same.ID: dg[same.ID], reset.ID: "0000"}
	if dg[same.ID] == "" || dg[reset.ID] == "" || dg[gone.ID] == "" {
		t.Fatalf("digests: %v", dg)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/applied" {
			json.NewEncoder(w).Encode(contract.AppliedDigest{Revision: 7, AppliedAt: time.Now().Unix(), Users: nodeUsers, PoolOwners: map[string]int64{"10.0.0.20": reset.ID}})
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	m.Dial = func(*store.Node) string { return srv.URL }
	s.SetSetting(ctx, store.SetRestoreReview, `{"backup_at":1}`)
	n, _ = s.GetNode(ctx, n.ID)
	m.restoreReview(context.WithValue(ctx, clientKey{}, srv.Client()), n)

	for _, c := range []struct {
		id   int64
		want string
	}{{same.ID, store.StatusActive}, {reset.ID, store.StatusDisabled}, {gone.ID, store.StatusDisabled}} {
		u, _ := s.GetUser(ctx, c.id)
		if u.Status != c.want {
			t.Fatalf("%s: %s, want %s", u.Username, u.Status, c.want)
		}
	}
	if got, _ := s.GetNodeIP(ctx, ip.ID); got.Status != store.IPDisabled {
		t.Fatalf("IP with another owner on the node: %s", got.Status)
	}
	if v := s.Setting(ctx, store.SetRestoreReview); v != "" {
		t.Fatalf("review not finished: %s", v)
	}
	// a node whose state is older than the backup is not compared
	s.SetForcedStatus(ctx, []int64{reset.ID, gone.ID}, store.StatusActive)
	s.SetSetting(ctx, store.SetRestoreReview, `{"backup_at":`+itoa(time.Now().Add(time.Hour).Unix())+`}`)
	m.restoreReview(context.WithValue(ctx, clientKey{}, srv.Client()), n)
	if u, _ := s.GetUser(ctx, gone.ID); u.Status != store.StatusActive {
		t.Fatal("a node state older than the backup must not hold users")
	}
}

func itoa(v int64) string { b, _ := json.Marshal(v); return string(b) }

// v1.8.0 (§15): devices revoked after the backup stay revoked when the live
// database is lost (no V-23 copy): a node state newer than the backup that
// serves the user but not the device revokes it again; the user's other
// device stays. Not compared: older agents (no device list), a backup
// whose devices had no credentials, a node that does not serve the user.
// A user served only by IPsec whose credentials changed is held (before:
// IPsec was not in the digests).
func TestPostRestoreReviewDevicesAndIPsec(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	ca, _ := certs.LoadOrCreateCA(t.TempDir())
	m := NewManager(s, ca, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	wa, _ := protocols.Adapter(contract.ProtoWireGuard)
	cfg, sec, _ := wa.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, protocols.Env{})
	wc, _ := s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com", AgentPort: 62050, UsageRatio: 1})
	s.SetNodeCert(ctx, n.ID, "CERT", "")
	s.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "online", Seen: true, Health: contract.Status{Features: []string{contract.FeatureDeviceCreds, contract.FeatureIPCores}}})
	s.SetCoreNodes(ctx, wc.ID, []int64{n.ID})
	s.SaveHost(ctx, &store.Host{Remark: "wg", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID, Public: true})
	ia, _ := protocols.Adapter(contract.ProtoIKEv2)
	icfg, isec, err := ia.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"auth_mode":"psk","server_address":"n1.example.com"}`), Secrets: map[string]string{"psk": "TestPSK1234567890abcd"}}, nil, protocols.Env{})
	if err != nil {
		t.Fatal(err)
	}
	ic, _ := s.SaveCore(ctx, &store.Core{Name: "ike", Protocol: contract.ProtoIKEv2, Config: icfg, Secrets: isec})
	s.SetCoreNodes(ctx, ic.ID, []int64{n.ID})
	s.SaveHost(ctx, &store.Host{Remark: "ike", Address: "n1.example.com", Protocol: contract.ProtoIKEv2, CoreID: ic.ID, Public: true})

	u, _ := s.CreateUser(ctx, store.UserInput{Username: "ext_user", DeviceLimit: 3}, 0)
	revoked, tokRevoked, _ := s.CreateExternalDevice(ctx, u.ID, "router")
	kept, tokKept, _ := s.CreateExternalDevice(ctx, u.ID, "laptop")
	other, _ := s.CreateUser(ctx, store.UserInput{Username: "elsewhere", DeviceLimit: 3}, 0)
	otherDev, _, _ := s.CreateExternalDevice(ctx, other.ID, "tv")

	sn, _ := protocols.LoadSnapshot(ctx, s, protocols.Env{})
	mine := sn.BuildNodeState(n.ID, 1)
	ipsec := contract.IPsecDigests(mine)
	if len(ipsec) == 0 || len(contract.DeviceIDs(mine)[u.ID]) != 2 {
		t.Fatalf("fixture: ipsec %v devices %v", ipsec, contract.DeviceIDs(mine))
	}
	// the newer state on the node: ext_user without its router, elsewhere
	// not on this node at all, ext_user's IPsec password reset
	digest := contract.AppliedDigest{Revision: 9, AppliedAt: time.Now().Unix(),
		Users:   map[int64]string{u.ID: contract.UserDigests(mine)[u.ID]},
		Devices: map[int64][]int64{u.ID: {kept.ID}},
		IPsec:   map[int64]string{u.ID: ipsec[u.ID]}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/applied" {
			json.NewEncoder(w).Encode(digest)
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	m.Dial = func(*store.Node) string { return srv.URL }
	cctx := context.WithValue(ctx, clientKey{}, srv.Client())
	review := func(marker string) {
		s.SetSetting(ctx, store.SetRestoreReview, marker)
		n, _ = s.GetNode(ctx, n.ID)
		m.restoreReview(cctx, n)
	}
	active := func(id int64) bool { dv, _ := s.GetAppDevice(ctx, id); return dv != nil && dv.RevokedAt == nil }

	// guards first: an older agent, a backup without device credentials
	old := digest
	digest.Devices = nil
	review(`{"backup_at":1,"device_creds":true}`)
	review(`{"backup_at":1}`)
	digest = old
	review(`{"backup_at":1}`)
	if !active(revoked.ID) {
		t.Fatal("revoked without a device list or without device credentials in the backup")
	}
	// a state applied before the backup says nothing
	review(`{"backup_at":` + itoa(time.Now().Add(time.Hour).Unix()) + `,"device_creds":true}`)
	if !active(revoked.ID) {
		t.Fatal("revoked by a state older than the backup")
	}
	review(`{"backup_at":1,"device_creds":true}`)
	if active(revoked.ID) {
		t.Fatal("the device revoked after the backup is active again")
	}
	if _, _, err := s.GetUserByDeviceToken(ctx, tokRevoked); err == nil {
		t.Fatal("its link works")
	}
	if !active(kept.ID) {
		t.Fatal("the device still served was revoked")
	}
	if _, _, err := s.GetUserByDeviceToken(ctx, tokKept); err != nil {
		t.Fatalf("kept link: %v", err)
	}
	if !active(otherDev.ID) {
		t.Fatal("a device of a user this node does not serve was revoked")
	}
	if us, _ := s.GetUser(ctx, u.ID); us.Status != store.StatusActive {
		t.Fatalf("user with unchanged credentials held: %s", us.Status)
	}

	// IPsec credentials changed after the backup: held
	digest.IPsec = map[int64]string{u.ID: "0000"}
	review(`{"backup_at":1,"device_creds":true}`)
	if us, _ := s.GetUser(ctx, u.ID); us.Status != store.StatusDisabled {
		t.Fatalf("IPsec reset not detected: %s", us.Status)
	}

	// v1.8.0 (security review L1): one node's word is not enough while
	// another node with a state newer than the backup still serves the
	// device; revocation happens only at the end of the review
	s.SetForcedStatus(ctx, []int64{u.ID}, store.StatusActive)
	phone, tokPhone, _ := s.CreateExternalDevice(ctx, u.ID, "phone")
	sn, _ = protocols.LoadSnapshot(ctx, s, protocols.Env{})
	mine = sn.BuildNodeState(n.ID, 2)
	if ids := contract.DeviceIDs(mine)[u.ID]; !containsID(ids, phone.ID) || !containsID(ids, kept.ID) {
		t.Fatalf("fixture: devices %v", ids)
	}
	now := time.Now().Unix()
	rs := &reviewState{Started: now, BackupAt: 1, DeviceCreds: true}
	liar := contract.AppliedDigest{AppliedAt: now, Users: map[int64]string{u.ID: "x"}, Devices: map[int64][]int64{u.ID: {}}}
	honest := contract.AppliedDigest{AppliedAt: now, Users: map[int64]string{u.ID: "x"}, Devices: map[int64][]int64{u.ID: {kept.ID, phone.ID}}}
	m.reviewDevices(ctx, rs, &store.Node{Name: "bad"}, liar, mine)
	if !active(phone.ID) {
		t.Fatal("revoked before the end of the review")
	}
	m.reviewDevices(ctx, rs, &store.Node{Name: "good"}, honest, mine)
	if got := m.revokeGoneDevices(ctx, rs); got != 0 || !active(phone.ID) || !active(kept.ID) {
		t.Fatalf("a device another newer node still serves was revoked (%d)", got)
	}
	if _, _, err := s.GetUserByDeviceToken(ctx, tokPhone); err != nil {
		t.Fatalf("phone link: %v", err)
	}
	// no node vouches for it: revoked at the end
	rs = &reviewState{Started: now, BackupAt: 1, DeviceCreds: true}
	m.reviewDevices(ctx, rs, &store.Node{Name: "a"}, liar, mine)
	if got := m.revokeGoneDevices(ctx, rs); got != 2 || active(phone.ID) {
		t.Fatalf("revoked %d; phone active %v", got, active(phone.ID))
	}
}
