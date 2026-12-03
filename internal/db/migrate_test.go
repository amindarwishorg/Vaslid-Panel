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
	// new tables exist and enforce one owner per user per node
	exec(`INSERT INTO nodes(id,name,address,created_at,updated_at) VALUES(1,'n','1.1.1.1',0,0)`)
	exec(`INSERT INTO node_ips(node_id,public_ip,local_ip,status,owner_user_id,created_at,updated_at) VALUES(1,'198.51.100.1','10.0.0.1','assigned',7,0,0)`)
	if _, err := d.ExecContext(ctx, `INSERT INTO node_ips(node_id,public_ip,local_ip,status,owner_user_id,created_at,updated_at) VALUES(1,'198.51.100.2','10.0.0.2','assigned',7,0,0)`); err == nil {
		t.Fatal("second dedicated IP for the same user on the same node accepted")
	}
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
