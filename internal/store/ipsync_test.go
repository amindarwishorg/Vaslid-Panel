package store

import (
	"context"
	"strings"
	"testing"
)

// IP sync (v1.1.0): adds, refreshes, marks missing, never duplicates and
// never overwrites what the admin entered.
func TestSyncNodeIPs(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	n, _ := s.CreateNode(ctx, NodeInput{Name: "ec2", Address: "node.example.com"})
	// the admin registered one address by hand with a note and a domain
	manual, err := s.AddNodeIP(ctx, n.ID, NodeIPInput{PublicIP: "198.51.100.10", LocalIP: "172.31.0.10", Domain: "ip1.example.com", Note: "by hand"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	report := []SyncAddr{
		{LocalIP: "172.31.0.5", PublicIP: "198.51.100.1", Iface: "ens5", Primary: true, Provider: "aws", ENI: "eni-0123456789abcdef0", Instance: "i-0123456789abcdef0", Region: "eu-north-1"},
		{LocalIP: "172.31.0.10", PublicIP: "198.51.100.10", Iface: "ens5", Provider: "aws", ENI: "eni-0123456789abcdef0"},
		{LocalIP: "172.31.0.11", PublicIP: "198.51.100.11", Iface: "ens6", Provider: "aws", ENI: "eni-0fedcba9876543210"},
		{LocalIP: "172.31.0.12", Iface: "ens5", Provider: "aws"}, // private, no Elastic IP: skipped
	}
	r, err := s.SyncNodeIPs(ctx, n.ID, report, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Added) != 2 || len(r.Updated) != 1 || len(r.Skipped) != 1 || len(r.Errors) != 0 {
		t.Fatalf("first sync: %+v", r)
	}
	ips, _ := s.ListNodeIPs(ctx, n.ID)
	by := map[string]*NodeIP{}
	for _, ip := range ips {
		by[ip.LocalIP] = ip
	}
	if m := by["172.31.0.5"]; m == nil || m.Kind != "primary" || m.Access != IPAccessPublic || m.Status != IPAssigned || m.Source != "sync" {
		t.Fatalf("main address: %+v", m)
	}
	if e := by["172.31.0.11"]; e == nil || e.Kind != "elastic" || e.Status != IPAvailable || e.Iface != "ens6" || e.AWSENIID != "eni-0fedcba9876543210" {
		t.Fatalf("new elastic IP must be available (usable by nobody): %+v", e)
	}
	if m := by["172.31.0.10"]; m.Domain != "ip1.example.com" || m.Note != "by hand" || m.Source != "manual" || m.AWSENIID != "eni-0123456789abcdef0" {
		t.Fatalf("manual row: admin fields kept, empty ones filled: %+v", m)
	}
	// same report again: nothing new, no duplicate
	r, _ = s.SyncNodeIPs(ctx, n.ID, report, "admin")
	if len(r.Added) != 0 || len(r.Errors) != 0 {
		t.Fatalf("second sync must not add: %+v", r)
	}
	if ips2, _ := s.ListNodeIPs(ctx, n.ID); len(ips2) != len(ips) {
		t.Fatal("duplicate created")
	}
	// an assigned IP that left the node is marked missing, never deleted
	if _, err := s.AssignNodeIP(ctx, manual.ID, mustUser(t, s, "owner1"), "admin"); err != nil {
		t.Fatal(err)
	}
	r, _ = s.SyncNodeIPs(ctx, n.ID, []SyncAddr{report[0]}, "admin") // only the main address
	if len(r.Missing) != 2 {
		t.Fatalf("missing: %+v", r)
	}
	m, _ := s.GetNodeIP(ctx, manual.ID)
	if m.MissingSince == nil || m.OwnerUserID == nil || m.Status != IPAssigned {
		t.Fatalf("missing IP keeps its owner and history: %+v", m)
	}
	// and comes back
	r, _ = s.SyncNodeIPs(ctx, n.ID, report, "admin")
	if len(r.Back) != 2 {
		t.Fatalf("back: %+v", r)
	}
	// an Elastic IP re-associated to an unused synced address is followed;
	// on an address in use it is only reported (never a silent change)
	report[2].PublicIP = "198.51.100.99"
	report[1].PublicIP = "198.51.100.98"
	s.SyncNodeIPs(ctx, n.ID, report, "admin")
	e, _ := s.GetNodeIP(ctx, by["172.31.0.11"].ID)
	m, _ = s.GetNodeIP(ctx, manual.ID)
	if e.PublicIP != "198.51.100.99" || m.PublicIP != "198.51.100.10" || m.LastError == "" {
		t.Fatalf("public change: unused %s, in use %s (%q)", e.PublicIP, m.PublicIP, m.LastError)
	}
	// another node reporting an address already in a pool: an error, no row
	n2, _ := s.CreateNode(ctx, NodeInput{Name: "other", Address: "other.example.com"})
	r, _ = s.SyncNodeIPs(ctx, n2.ID, []SyncAddr{{LocalIP: "10.0.0.9", PublicIP: "198.51.100.99"}}, "admin")
	if len(r.Errors) != 1 || len(r.Added) != 0 {
		t.Fatalf("cross-node duplicate: %+v", r)
	}
	if at, _ := s.NodeIPSyncState(ctx, n.ID); at == nil {
		t.Fatal("sync time not recorded")
	}
}

func mustUser(t *testing.T, s *Store, name string) int64 {
	t.Helper()
	u, err := s.CreateUser(context.Background(), UserInput{Username: name}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestCreateUserWithGroup(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, UserInput{Username: "u1_amir", CreateGroup: true}, 0)
	if err != nil {
		t.Fatal(err)
	}
	gs, _ := s.ListGroups(ctx)
	var gid int64
	for _, g := range gs {
		if g.Name == "u1_amir" {
			gid = g.ID
		}
	}
	if gid == 0 || len(u.GroupIDs) != 1 || u.GroupIDs[0] != gid {
		t.Fatalf("group not created/joined: %+v", u.GroupIDs)
	}
	// a second user with the same name is refused, and so is a new user
	// whose group name exists: nothing is created (one transaction)
	if _, err := s.CreateUser(ctx, UserInput{Username: "u1_amir", CreateGroup: true}, 0); err == nil {
		t.Fatal("duplicate")
	}
	s.SaveGroup(ctx, 0, GroupInput{Name: "u2_ali"})
	if _, err := s.CreateUser(ctx, UserInput{Username: "u2_ali", CreateGroup: true}, 0); err == nil {
		t.Fatal("existing group name accepted")
	}
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username='u2_ali'`).Scan(&n)
	if n != 0 {
		t.Fatal("user created although its group could not be")
	}
}

func TestBulkHostAccess(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	c, _ := s.SaveCore(ctx, &Core{Name: "l2tp", Protocol: "l2tp"})
	g1, _ := s.SaveGroup(ctx, 0, GroupInput{Name: "g1"})
	g2, _ := s.SaveGroup(ctx, 0, GroupInput{Name: "g2"})
	var ids []int64
	for i := 0; i < 3; i++ {
		h, err := s.SaveHost(ctx, &Host{Remark: "h", Address: "n.example.com", Protocol: "l2tp", CoreID: c.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, h.ID)
	}
	ok := func(m map[int64]error) {
		for id, e := range m {
			if e != nil {
				t.Fatalf("host %d: %v", id, e)
			}
		}
	}
	ok(s.BulkHostAccess(ctx, ids, HostAccessChange{Mode: "add_group", GroupID: g1.ID}))
	ok(s.BulkHostAccess(ctx, ids[:2], HostAccessChange{Mode: "add_group", GroupID: g2.ID}))
	h, _ := s.GetHost(ctx, ids[0])
	if len(h.GroupIDs) != 2 {
		t.Fatalf("add_group keeps existing groups: %v", h.GroupIDs)
	}
	ok(s.BulkHostAccess(ctx, ids[:1], HostAccessChange{Mode: "set_group", GroupID: g2.ID}))
	if h, _ = s.GetHost(ctx, ids[0]); len(h.GroupIDs) != 1 || h.GroupIDs[0] != g2.ID {
		t.Fatalf("set_group: %v", h.GroupIDs)
	}
	ok(s.BulkHostAccess(ctx, ids[1:2], HostAccessChange{Mode: "public"}))
	if h, _ = s.GetHost(ctx, ids[1]); !h.Public || len(h.GroupIDs) != 0 {
		t.Fatal("public")
	}
	ok(s.BulkHostAccess(ctx, ids, HostAccessChange{Mode: "ungroup"}))
	for _, id := range ids {
		if h, _ = s.GetHost(ctx, id); h.Access() != AccessUngrouped {
			t.Fatalf("ungroup: %s", h.Access())
		}
	}
	res := s.BulkHostAccess(ctx, []int64{ids[0], 999999}, HostAccessChange{Mode: "add_group", GroupID: g1.ID})
	if res[ids[0]] != nil || res[999999] == nil {
		t.Fatal("one item's error must not affect the others")
	}
	if res := s.BulkHostAccess(ctx, ids, HostAccessChange{Mode: "add_group", GroupID: 424242}); res[ids[0]] == nil {
		t.Fatal("unknown group accepted")
	}
}

func TestDeviceRenameAndExpiry(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	uid := mustUser(t, s, "devuser")
	if ok, err := s.RegisterDevice(ctx, uid, 0, "fp1", Device{Client: "hiddify", OSVersion: "Android 14"}); !ok || err != nil {
		t.Fatal(err)
	}
	ds, _ := s.ListDevices(ctx, uid)
	if len(ds) != 1 || ds[0].OSVersion != "Android 14" {
		t.Fatalf("%+v", ds)
	}
	if err := s.RenameDevice(ctx, uid, ds[0].ID, "Sara's phone"); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameDevice(ctx, uid, ds[0].ID, "<script>"); err == nil {
		t.Fatal("markup accepted in a device name")
	}
	if err := s.RenameDevice(ctx, uid+1, ds[0].ID, "x"); err != ErrNotFound {
		t.Fatal("another user's device renamed")
	}
	if d, _ := s.GetDevice(ctx, uid, ds[0].ID); d.Name != "Sara's phone" {
		t.Fatalf("name %q", d.Name)
	}
	if n := s.PruneDevices(ctx, 0); n != 0 {
		t.Fatal("0 days must keep every device")
	}
	s.DB.ExecContext(ctx, `UPDATE sub_devices SET last_seen=last_seen-40*86400`)
	if n := s.PruneDevices(ctx, 30); n != 1 {
		t.Fatalf("expired devices removed: %d", n)
	}
}

// Real finding (v1.4.0, AWS us-west-1): after a stop/start the node's own
// auto-assigned address changed; sync only reported a mismatch and the pool
// kept the released address (location, expected egress and the IP page then
// show an address the node no longer has). The main address now follows the
// provider; an automatic location is dropped (looked up again), a manual one
// kept; owned/selected main IPs also get a visible note.
func TestSyncFollowsChangedMainAddress(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	n, _ := s.CreateNode(ctx, NodeInput{Name: "ec2", Address: "node.example.com"})
	rep := []SyncAddr{{LocalIP: "172.31.0.5", PublicIP: "198.51.100.1", Primary: true, Provider: "aws"}}
	s.SyncNodeIPs(ctx, n.ID, rep, "admin")
	ips, _ := s.ListNodeIPs(ctx, n.ID)
	main := ips[0]
	s.SetIPGeo(ctx, main.ID, &IPGeo{Country: "United States", CountryCode: "US", Lat: 37.3, Lon: -121.9, Source: "ipwho.is"})
	rep[0].PublicIP = "198.51.100.77"
	r, _ := s.SyncNodeIPs(ctx, n.ID, rep, "admin")
	m, _ := s.GetNodeIP(ctx, main.ID)
	if m.PublicIP != "198.51.100.77" || len(r.Errors) != 0 {
		t.Fatalf("main address not followed: %s %+v", m.PublicIP, r)
	}
	if m.Geo != nil {
		t.Fatalf("automatic location of the old address kept: %+v", m.Geo)
	}
	if m.LastError != "" {
		t.Fatalf("public main IP without users needs no note: %q", m.LastError)
	}
	// a manual location stays
	s.SetIPGeo(ctx, main.ID, &IPGeo{Country: "X", Lat: 1, Lon: 1, Manual: true, Source: "manual"})
	rep[0].PublicIP = "198.51.100.78"
	s.SyncNodeIPs(ctx, n.ID, rep, "admin")
	if m, _ = s.GetNodeIP(ctx, main.ID); m.Geo == nil || !m.Geo.Manual || m.PublicIP != "198.51.100.78" {
		t.Fatalf("manual location: %+v %s", m.Geo, m.PublicIP)
	}
}

// F-170-06 (v1.7.0, AWS us-west-1): after the main address changed, the
// cores and hosts the IP wizard named after it kept the old address
// ("ip-54-67-159-216-wireguard"). Auto names follow; the admin's names stay.
func TestSyncRenamesAutoNames(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	n, _ := s.CreateNode(ctx, NodeInput{Name: "ec2b", Address: "node.example.com"})
	rep := []SyncAddr{{LocalIP: "172.31.0.6", PublicIP: "198.51.100.1", Primary: true, Provider: "aws"}}
	s.SyncNodeIPs(ctx, n.ID, rep, "admin")
	for _, name := range []string{"ip-198-51-100-1-wireguard", "ip-198-51-100-12-wireguard", "my-wireguard"} {
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO cores(name,protocol,note,config,secrets,created_at,updated_at) VALUES(?,'wireguard','','{}','',0,0)`, name); err != nil {
			t.Fatal(err)
		}
	}
	var cid int64
	s.DB.QueryRowContext(ctx, `SELECT id FROM cores WHERE name='my-wireguard'`).Scan(&cid)
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO hosts(remark,address,protocol,core_id,port,created_at) VALUES('ec2b · ip-198-51-100-1-wireguard','node.example.com','wireguard',?,51820,0),('ec2b · a5-vless · 198.51.100.1','node.example.com','wireguard',?,51821,0),('mine · 198.51.100.10','node.example.com','wireguard',?,51822,0)`, cid, cid, cid); err != nil {
		t.Fatal(err)
	}
	rep[0].PublicIP = "198.51.100.77"
	if r, _ := s.SyncNodeIPs(ctx, n.ID, rep, "admin"); len(r.Errors) != 0 {
		t.Fatal(r.Errors)
	}
	var names []string
	rows, _ := s.DB.QueryContext(ctx, `SELECT name FROM cores ORDER BY name`)
	for rows.Next() {
		var v string
		rows.Scan(&v)
		names = append(names, v)
	}
	rows.Close()
	var remarks []string
	rows, _ = s.DB.QueryContext(ctx, `SELECT remark FROM hosts ORDER BY port`)
	for rows.Next() {
		var v string
		rows.Scan(&v)
		remarks = append(remarks, v)
	}
	rows.Close()
	if strings.Join(names, ",") != "ip-198-51-100-12-wireguard,ip-198-51-100-77-wireguard,my-wireguard" ||
		strings.Join(remarks, "|") != "ec2b · ip-198-51-100-77-wireguard|ec2b · a5-vless · 198.51.100.77|mine · 198.51.100.10" {
		t.Fatalf("cores %v hosts %q", names, remarks)
	}
}
