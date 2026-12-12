package protocols

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// W-16: an app device's own credentials are rendered next to the user's,
// only on nodes whose agent knows them, all counted as the user; revoking
// the device removes only its credentials; L2TP never gets device ones.
func TestBuildNodeStateDeviceCreds(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	newer, _ := s.CreateNode(ctx, store.NodeInput{Name: "new", Address: "new.example.com"})
	older, _ := s.CreateNode(ctx, store.NodeInput{Name: "old", Address: "old.example.com"})
	s.UpdateNodeHealth(ctx, newer.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: []string{contract.FeatureDeviceCreds, contract.FeatureIPCores}}, Seen: true})
	s.UpdateNodeHealth(ctx, older.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: []string{contract.FeatureIPCores}}, Seen: true})
	both := []int64{newer.ID, older.ID}

	xc, _ := s.SaveCore(ctx, &store.Core{Name: "x", Protocol: "xray"})
	r := GenerateReality("www.speedtest.net")
	ibIn, _ := NormalizeInbound(xc.ID, InboundInput{Tag: "r", Protocol: "vless", Transport: "tcp", Security: "reality", Port: 443, SNI: "www.speedtest.net", RealityPriv: r.PrivateKey}, nil)
	ib, _ := s.SaveInbound(ctx, ibIn)
	ssIn, err := NormalizeInbound(xc.ID, InboundInput{Tag: "ss", Protocol: "shadowsocks", Transport: "tcp", Security: "none", Port: 8388, SSMethod: "2022-blake3-aes-128-gcm"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ss, _ := s.SaveInbound(ctx, ssIn)
	s.SetCoreNodes(ctx, xc.ID, both)
	mk := func(proto, cfg string) *store.Core {
		a, _ := Adapter(proto)
		c, sec, err := a.Normalize(CoreInput{Config: json.RawMessage(cfg), Secrets: map[string]string{"psk": "TestPSK1234567890abcd"}}, nil, Env{})
		if err != nil {
			t.Fatal(proto, err)
		}
		core, _ := s.SaveCore(ctx, &store.Core{Name: proto, Protocol: proto, Config: c, Secrets: sec})
		s.SetCoreNodes(ctx, core.ID, both)
		return core
	}
	wg := mk("wireguard", `{"port":51820}`)
	hy := mk("hysteria2", `{"port":8443}`)
	ike := mk("ikev2", `{"auth_mode":"psk","server_address":"new.example.com"}`)
	l2 := mk("l2tp", `{}`)
	host := func(proto string, core int64, inb *int64) {
		if _, err := s.SaveHost(ctx, &store.Host{Remark: proto, Address: "1.1.1.1", Protocol: proto, CoreID: core, InboundID: inb, Public: true}); err != nil {
			t.Fatal(proto, err)
		}
	}
	host("vless", xc.ID, &ib.ID)
	host("shadowsocks", xc.ID, &ss.ID)
	host("wireguard", wg.ID, nil)
	host("hysteria2", hy.ID, nil)
	host("ikev2", ike.ID, nil)
	host("l2tp", l2.ID, nil)
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "phone"}, 0)
	for i, key := range []string{"k1", "k2"} {
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO app_devices(user_id,key_id,public_key,created_at) VALUES(?,?,?,?)`, u.ID, key, "pk", 1+i); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.EnsureAppDeviceCreds(ctx); err != nil || n != 2 {
		t.Fatalf("backfill: %d %v", n, err)
	}
	creds, _ := s.ActiveDeviceCreds(ctx)
	if len(creds[u.ID]) != 2 || creds[u.ID][0].UUID == u.UUID || creds[u.ID][0].Secret == u.Secret || creds[u.ID][0].Secret == "" {
		t.Fatalf("device creds %+v", creds[u.ID])
	}
	d1, d2 := creds[u.ID][0], creds[u.ID][1]

	sn, err := LoadSnapshot(ctx, s, Env{})
	if err != nil {
		t.Fatal(err)
	}
	st := sn.BuildNodeState(newer.ID, 1)
	for _, in := range st.Xray.Inbounds {
		if len(in.Users) != 3 {
			t.Fatalf("%s: user + 2 devices expected, got %+v", in.Tag, in.Users)
		}
		emails := map[string]bool{}
		for _, xu := range in.Users {
			if xu.UserID != u.ID {
				t.Fatal("device credential must carry its user's id")
			}
			emails[xu.Email(in.Protocol)] = true
		}
		if len(emails) != 3 {
			t.Fatalf("emails must differ per credential (xray refuses duplicates): %v", emails)
		}
		if in.Protocol == "vless" && (in.Users[1].UUID != d1.UUID || in.Users[2].UUID != d2.UUID) {
			t.Fatal("vless device uuid")
		}
		if in.Protocol == "shadowsocks" && in.Users[1].Password == in.Users[0].Password {
			t.Fatal("shadowsocks device key equals the user's")
		}
	}
	peers := st.WireGuard[0].Peers
	if len(peers) != 3 || peers[1].PublicKey != d1.WGPublicKey || peers[1].AllowedIP == peers[0].AllowedIP || peers[1].AllowedIP == peers[2].AllowedIP {
		t.Fatalf("wireguard device peers %+v", peers)
	}
	if hu := st.Hysteria2[0].Users; len(hu) != 3 || hu[1].Device != d1.DeviceID || hu[1].Password != d1.Secret {
		t.Fatalf("hysteria device users %+v", hu)
	}
	ik := st.StrongSwan.IKEv2Cores[0].Users
	if len(ik) != 3 || ik[1].Name != contract.DeviceEmail(u.ID, d1.DeviceID) || ik[1].Password != d1.Secret {
		t.Fatalf("ikev2 device users %+v", ik)
	}
	if l := st.StrongSwan.L2TPCores[0].Users; len(l) != 1 {
		t.Fatalf("L2TP must not carry device credentials: %+v", l)
	}
	// an older agent never sees device credentials
	old := sn.BuildNodeState(older.ID, 1)
	for _, in := range old.Xray.Inbounds {
		if len(in.Users) != 1 || in.Users[0].Device != 0 {
			t.Fatalf("old node: %+v", in.Users)
		}
	}
	if len(old.WireGuard[0].Peers) != 1 || len(old.Hysteria2[0].Users) != 1 || len(old.StrongSwan.IKEv2Cores[0].Users) != 1 {
		t.Fatal("old node got device credentials")
	}
	// revoke device 1: only its credentials leave
	if err := s.RevokeAppDevice(ctx, d1.DeviceID, "test"); err != nil {
		t.Fatal(err)
	}
	sn2, _ := LoadSnapshot(ctx, s, Env{})
	st2 := sn2.BuildNodeState(newer.ID, 2)
	for _, in := range st2.Xray.Inbounds {
		if len(in.Users) != 2 || in.Users[1].Device != d2.DeviceID {
			t.Fatalf("after revoke: %+v", in.Users)
		}
	}
	if len(st2.WireGuard[0].Peers) != 2 || len(st2.Hysteria2[0].Users) != 2 {
		t.Fatal("revoked device still on wireguard/hysteria")
	}
	// a link reset rotates the remaining device's credentials too
	if _, err := s.ResetUserCredentials(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	after, _ := s.DeviceCredOf(ctx, d2.DeviceID)
	if after == nil || after.UUID == d2.UUID || after.Secret == d2.Secret || after.WGPublicKey == d2.WGPublicKey {
		t.Fatal("device credentials not rotated with the link reset")
	}
	if _, err := s.DeviceCredOf(ctx, d1.DeviceID); err == nil {
		t.Fatal("revoked device still has credentials")
	}
}
