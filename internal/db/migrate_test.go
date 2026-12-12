package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// openAt opens a file database migrated only up to version max (a database
// written by an older release).
func openAt(t *testing.T, path string, max int) *sql.DB {
	t.Helper()
	d, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(1)
	ctx := context.Background()
	d.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)`)
	ms, _ := loadMigrations()
	for _, m := range ms {
		if m.version > max {
			break
		}
		if _, err := d.ExecContext(ctx, m.sql); err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		d.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,0)`, m.version, m.name)
	}
	return d
}

// v1.0.0 (schema 6) -> v1.0.1: hosts without a group were public and must
// stay public explicitly; hosts with groups keep exactly their groups; no
// other access appears; running the migration again changes nothing.
func TestMigrationV100HostsKeepAccess(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v100.db")
	d := openAt(t, path, 6)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO cores(id,name,protocol,created_at,updated_at) VALUES(1,'wg','wireguard',0,0)`)
	exec(`INSERT INTO groups(id,name,created_at) VALUES(1,'vip',0),(2,'empty',0)`)
	exec(`INSERT INTO hosts(id,remark,address,protocol,core_id,created_at) VALUES(1,'public','a.example.com','wireguard',1,0),(2,'grouped','b.example.com','wireguard',1,0),(3,'public2','c.example.com','wireguard',1,0)`)
	exec(`INSERT INTO group_hosts(group_id,host_id) VALUES(1,2)`)
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		rows, err := d.QueryContext(ctx, `SELECT id,public,origin,(SELECT COUNT(*) FROM group_hosts g WHERE g.host_id=hosts.id) FROM hosts ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		want := map[int64][2]int{1: {1, 0}, 2: {0, 1}, 3: {1, 0}}
		for rows.Next() {
			var id int64
			var pub, groups int
			var origin string
			rows.Scan(&id, &pub, &origin, &groups)
			if w := want[id]; w != [2]int{pub, groups} || origin != "manual" {
				t.Fatalf("host %d: public=%d groups=%d origin=%s, want %v", id, pub, groups, origin, w)
			}
		}
	}
	check()
	var n int
	d.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='migration_hosts_public' AND detail LIKE '%: 2'`).Scan(&n)
	if n != 1 {
		t.Fatalf("migration audit entry: %d", n)
	}
	// idempotent: a second run (e.g. restart) applies nothing again
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
	check()
	if v, _ := CurrentVersion(ctx, d); v != LatestVersion() {
		t.Fatalf("version %d", v)
	}
	// new tables exist; since v1.2.0 a user may own several IPs of a node
	exec(`INSERT INTO nodes(id,name,address,created_at,updated_at) VALUES(1,'n','1.1.1.1',0,0)`)
	exec(`INSERT INTO node_ips(node_id,public_ip,local_ip,status,owner_user_id,created_at,updated_at) VALUES(1,'198.51.100.1','10.0.0.1','assigned',7,0,0)`)
	exec(`INSERT INTO node_ips(node_id,public_ip,local_ip,status,owner_user_id,created_at,updated_at) VALUES(1,'198.51.100.2','10.0.0.2','assigned',7,0,0)`)
	if _, err := d.ExecContext(ctx, `INSERT INTO node_ips(node_id,public_ip,local_ip,created_at,updated_at) VALUES(1,'198.51.100.1','10.0.0.9',0,0)`); err == nil {
		t.Fatal("duplicate public IP accepted")
	}
	d.Close()
}

// A binding of an older release refuses a database migrated by a newer one
// (rollback must restore the pre-update backup, never run against it).
func TestOlderBinaryRefusesNewerSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "new.db")
	d := openAt(t, path, LatestVersion())
	d.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,0)`, LatestVersion()+1, "future")
	if err := Migrate(ctx, d); err == nil {
		t.Fatal("newer schema accepted")
	}
	d.Close()
}

func TestCheckNotNewer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	if err := CheckNotNewer(path); err != nil {
		t.Fatal("a missing database is fine")
	}
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckNotNewer(path); err != nil {
		t.Fatalf("current schema refused: %v", err)
	}
	d.Exec(`INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,0)`, LatestVersion()+1, "future")
	d.Close()
	if err := CheckNotNewer(path); err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("newer schema must be refused: %v", err)
	}
}

// v1.1.0 (schema 11) -> v1.2.0: one shared IPsec core per node with a host
// per pool IP becomes one core per IP (same config and sealed secrets,
// hosts keep their ids and groups); PPTP cores and hosts are removed with
// an audit entry, usage kept; nodes with dedicated owners keep the owner
// egress model; a user may now own several IPs of one node.
func TestMigrationV110SplitsIPsecCores(t *testing.T) {
	ctx := context.Background()
	d := openAt(t, filepath.Join(t.TempDir(), "v110.db"), 11)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO nodes(id,name,address,created_at,updated_at,desired_revision) VALUES(1,'aws','n.example.test',0,0,5),(2,'hz','h.example.test',0,0,7)`)
	exec(`INSERT INTO node_ips(id,node_id,public_ip,local_ip,kind,domain,status,owner_user_id,access,created_at,updated_at) VALUES
		(10,1,'198.51.100.1','172.31.0.5','primary','','available',NULL,'public',0,0),
		(11,1,'198.51.100.2','172.31.0.11','elastic','ip1.example.test','assigned',7,'dedicated',0,0),
		(12,1,'198.51.100.3','172.31.0.12','elastic','','assigned',NULL,'public',0,0)`)
	exec(`INSERT INTO cores(id,name,protocol,config,secrets,created_at,updated_at) VALUES
		(1,'aws-l2tp','l2tp','{"x":1}','SEALED',0,0),(2,'aws-pptp','pptp','{}','',0,0),(3,'wg','wireguard','{}','',0,0)`)
	exec(`INSERT INTO core_nodes(core_id,node_id) VALUES(1,1),(2,2),(3,1)`)
	exec(`INSERT INTO hosts(id,remark,address,protocol,core_id,node_id,ip_id,auto_key,origin,created_at) VALUES
		(100,'main','n.example.test','l2tp',1,1,NULL,'c1:n1:i0:ip0','auto',0),
		(101,'ip1','ip1.example.test','l2tp',1,1,11,'c1:n1:i0:ip11','auto',0),
		(102,'ip2','198.51.100.3','l2tp',1,1,12,NULL,'manual',0),
		(103,'pptp','h.example.test','pptp',2,2,NULL,NULL,'manual',0)`)
	exec(`INSERT INTO groups(id,name,created_at) VALUES(1,'vip',0)`)
	exec(`INSERT INTO group_hosts(group_id,host_id) VALUES(1,101),(1,103)`)
	exec(`INSERT INTO usage_daily(user_id,node_id,protocol,day,up,down) VALUES(7,2,'pptp','2026-11-01',1,2)`)
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
	one := func(q string, args ...any) (v string) {
		t.Helper()
		var x sql.NullString
		if err := d.QueryRowContext(ctx, q, args...).Scan(&x); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return x.String
	}
	// hosts keep ids and groups; each pool IP host on its own bound core
	c101 := one(`SELECT core_id FROM hosts WHERE id=101`)
	c102 := one(`SELECT core_id FROM hosts WHERE id=102`)
	if one(`SELECT core_id FROM hosts WHERE id=100`) != "1" || c101 == "1" || c102 == "1" || c101 == c102 {
		t.Fatalf("cores %s %s", c101, c102)
	}
	if one(`SELECT ip_id FROM core_nodes WHERE core_id=?`, c101) != "11" || one(`SELECT ip_id FROM core_nodes WHERE core_id=?`, c102) != "12" {
		t.Fatal("split cores not bound to their IPs")
	}
	if one(`SELECT secrets FROM cores WHERE id=?`, c101) != "SEALED" || one(`SELECT config FROM cores WHERE id=?`, c101) != `{"x":1}` {
		t.Fatal("configuration not kept")
	}
	if one(`SELECT name FROM cores WHERE id=?`, c101) != "aws-l2tp · ip1.example.test" || one(`SELECT auto_key FROM cores WHERE id=?`, c101) != "ip11:l2tp" {
		t.Fatal(one(`SELECT name||' '||IFNULL(auto_key,'') FROM cores WHERE id=?`, c101))
	}
	if one(`SELECT auto_key FROM hosts WHERE id=101`) != "c"+c101+":n1:i0:ip11" || one(`SELECT auto_key FROM hosts WHERE id=102`) != "" {
		t.Fatal("host keys")
	}
	if one(`SELECT COUNT(*) FROM group_hosts WHERE host_id=101`) != "1" {
		t.Fatal("group lost")
	}
	// PPTP gone, usage kept, audit written, node re-rendered
	if one(`SELECT COUNT(*) FROM cores WHERE protocol='pptp'`) != "0" || one(`SELECT COUNT(*) FROM hosts WHERE id=103`) != "0" || one(`SELECT COUNT(*) FROM usage_daily WHERE protocol='pptp'`) != "1" {
		t.Fatal("pptp removal")
	}
	if !strings.Contains(one(`SELECT detail FROM audit_log WHERE action='migration_pptp_removed'`), "aws-pptp") || one(`SELECT desired_revision FROM nodes WHERE id=2`) != "8" {
		t.Fatal("pptp audit/revision")
	}
	if !strings.Contains(one(`SELECT detail FROM audit_log WHERE action='migration_ip_cores'`), "2 per-IP") || one(`SELECT desired_revision FROM nodes WHERE id=1`) != "6" {
		t.Fatal("split audit/revision")
	}
	if one(`SELECT owner_egress FROM nodes WHERE id=1`) != "1" || one(`SELECT owner_egress FROM nodes WHERE id=2`) != "0" {
		t.Fatal("owner egress flag")
	}
	exec(`UPDATE node_ips SET owner_user_id=7, access='dedicated' WHERE id=12`) // second dedicated IP of one user on one node
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
}

// v1.3.0 (schema 13) -> v1.4.0: every existing user keeps the speed scope
// the panel applied to it (the panel-wide setting, "node" when unset); the
// setting becomes the default for new users and is "total" afterwards.
func TestMigrationV140SpeedScopePerUser(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ stored, want string }{{"node", "node"}, {"total", "total"}, {"", "node"}} {
		d := openAt(t, filepath.Join(t.TempDir(), "v130.db"), 13)
		if tc.stored != "" {
			d.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES('speed_limit_scope',?)`, tc.stored)
		}
		if _, err := d.ExecContext(ctx, `INSERT INTO users(id,username,status,sub_token,uuid,secret,wg_private_key,wg_public_key,created_at,updated_at,speed_limit_mbps) VALUES(1,'a','active','t1','u1','s','k','p',0,0,40),(2,'b','active','t2','u2','s','k','p',0,0,0)`); err != nil {
			t.Fatal(err)
		}
		if err := Migrate(ctx, d); err != nil {
			t.Fatal(err)
		}
		var s1, s2, def string
		d.QueryRowContext(ctx, `SELECT speed_scope FROM users WHERE id=1`).Scan(&s1)
		d.QueryRowContext(ctx, `SELECT speed_scope FROM users WHERE id=2`).Scan(&s2)
		d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='speed_limit_scope'`).Scan(&def)
		if s1 != tc.want || s2 != tc.want || def != "total" {
			t.Fatalf("stored %q: users %q/%q (want %q), new-user default %q (want total)", tc.stored, s1, s2, tc.want, def)
		}
		d.Close()
	}
}

// v1.3.0 (schema 13) -> v1.4.0 (0014, 0015): every existing node is
// an exit node, no tunnel exists, nothing is routed through a relay; one
// tunnel per exit IP and ingress address/port is enforced by the schema.
func TestMigrationV140TunnelsAdditive(t *testing.T) {
	ctx := context.Background()
	d := openAt(t, filepath.Join(t.TempDir(), "v130.db"), 13)
	defer d.Close()
	if _, err := d.ExecContext(ctx, `INSERT INTO nodes(id,name,address,created_at,updated_at) VALUES(1,'aws','n.example.test',0,0),(2,'hz','h.example.test',0,0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO node_ips(id,node_id,public_ip,local_ip,created_at,updated_at) VALUES(11,1,'198.51.100.7','10.0.0.7',0,0)`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, d); err != nil {
		t.Fatal(err)
	}
	var exits, tunnels int
	d.QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes WHERE role='exit'`).Scan(&exits)
	d.QueryRowContext(ctx, `SELECT COUNT(*) FROM tunnels`).Scan(&tunnels)
	if exits != 2 || tunnels != 0 {
		t.Fatalf("after the upgrade: %d exit nodes (want 2), %d tunnels (want 0)", exits, tunnels)
	}
	// one tunnel per exit IP
	d.ExecContext(ctx, `UPDATE nodes SET role='relay' WHERE id=2`)
	ins := `INSERT INTO tunnels(name,relay_node_id,exit_node_id,exit_ip_id,slot,port,created_at,updated_at) VALUES(?,2,1,11,?,?,0,0)`
	if _, err := d.ExecContext(ctx, ins, "t1", 1, 40001); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, ins, "t2", 2, 40002); err == nil {
		t.Fatal("a second tunnel to the same exit IP was accepted")
	}
	// an exit IP in use by a tunnel cannot be deleted
	if _, err := d.ExecContext(ctx, `DELETE FROM node_ips WHERE id=11`); err == nil {
		t.Fatal("exit IP of a tunnel deleted")
	}
}
