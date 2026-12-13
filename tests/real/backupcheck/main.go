// backupcheck: real backup/restore check on a panel host (T-17, W-55).
//
//	go run ./tests/real/backupcheck -archive /root/bk.tar.gz
//
// Restores the archive with the panel's own restore code into a scratch
// directory (never the live one), opens the restored database with the
// restored master key and compares it with the live panel's database:
// tunnels, relay roles, ports, events, benchmarks, nodes, IPs, cores, users.
// Tunnel keys must decrypt and equal the live ones; the archive must not
// contain any of them in plain text. Prints counts and OK/MISMATCH only,
// never a secret.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/backup"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func open(etc, data string) (*store.Store, *sql.DB) {
	key, err := os.ReadFile(filepath.Join(etc, "master.key"))
	must(err)
	if len(key) != 32 {
		key, err = secretbox.LoadOrCreateKey(filepath.Join(etc, "master.key"))
		must(err)
	}
	box, err := secretbox.New(key)
	must(err)
	d, err := db.Open(filepath.Join(data, "vaslid.db"))
	must(err)
	return store.New(d, box), d
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "backupcheck:", err)
		os.Exit(2)
	}
}

// digest of a table's rows (stable order), or of selected columns
func digest(d *sql.DB, q string) (int, string) {
	rows, err := d.Query(q)
	must(err)
	defer rows.Close()
	cols, _ := rows.Columns()
	h := sha256.New()
	n := 0
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		must(rows.Scan(ptrs...))
		for _, v := range vals {
			fmt.Fprintf(h, "%v\x00", v)
		}
		n++
	}
	return n, fmt.Sprintf("%x", h.Sum(nil))[:12]
}

func main() {
	archive := flag.String("archive", "", "backup archive")
	liveEtc := flag.String("live-etc", "/etc/vaslid", "")
	liveData := flag.String("live-data", "/var/lib/vaslid", "")
	flag.Parse()
	raw, err := os.ReadFile(*archive)
	must(err)
	tmp, err := os.MkdirTemp("", "vt-restore-")
	must(err)
	defer os.RemoveAll(tmp)
	p := backup.Paths{DBPath: filepath.Join(tmp, "data", "vaslid.db"), MasterKey: filepath.Join(tmp, "etc", "master.key"),
		PKIDir: filepath.Join(tmp, "etc", "pki"), ACMEDir: filepath.Join(tmp, "data", "acme")}
	must(os.MkdirAll(filepath.Join(tmp, "data"), 0o700))
	must(os.MkdirAll(filepath.Join(tmp, "etc"), 0o700))
	st, err := backup.Stage(bytes.NewReader(raw), 4<<30)
	must(err)
	must(st.Install(p))
	fmt.Printf("restored backup of version %s into a scratch directory\n", st.Manifest.Version)

	rs, rd := open(filepath.Join(tmp, "etc"), filepath.Join(tmp, "data"))
	ls, ld := open(*liveEtc, *liveData)
	ctx := context.Background()
	bad := 0
	// tables that do not change while nobody edits (usage counters and
	// health do): compared by content; the others by count
	exact := map[string]string{
		"tunnels (configuration)": `SELECT id,name,relay_node_id,exit_node_id,exit_ip_id,engine,ingress_ip,ingress_domain,mode,scope,enabled,slot,port,config_version,activated_at FROM tunnels ORDER BY id`,
		"tunnel_ports":            `SELECT * FROM tunnel_ports ORDER BY tunnel_id,proto,exit_port`,
		"tunnel_cores":            `SELECT * FROM tunnel_cores ORDER BY tunnel_id,core_id`,
		"node roles":              `SELECT id,name,role,address FROM nodes ORDER BY id`,
		"node_ips (addresses)":    `SELECT id,node_id,public_ip,local_ip,kind,access FROM node_ips ORDER BY id`,
		"cores (configuration)":   `SELECT id,name,protocol,config FROM cores ORDER BY id`,
		"inbounds":                `SELECT * FROM inbounds ORDER BY id`,
		"hosts (configuration)":   `SELECT id,remark,address,protocol,core_id,inbound_id,node_id,port,sni,ip_id,public,disabled FROM hosts ORDER BY id`,
		"users (identity)":        `SELECT id,username,status,sub_token,uuid FROM users ORDER BY id`,
	}
	for name, q := range exact {
		rn, rh := digest(rd, q)
		ln, lh := digest(ld, q)
		ok := "OK"
		if rn != ln || rh != lh {
			ok, bad = "MISMATCH", bad+1
		}
		fmt.Printf("%-26s restored %4d live %4d  %s\n", name, rn, ln, ok)
	}
	for _, t := range []string{"tunnel_events", "tunnel_benchmarks"} {
		rn, _ := digest(rd, `SELECT id FROM `+t)
		ln, _ := digest(ld, `SELECT id FROM `+t)
		ok := "OK"
		if rn == 0 || rn > ln {
			ok, bad = "MISMATCH", bad+1
		}
		fmt.Printf("%-26s restored %4d live %4d  %s (live may have more)\n", t, rn, ln, ok)
	}
	// keys: decrypted with the restored master key, equal to the live ones,
	// and absent from the archive in plain text
	rt, err := rs.ListTunnels(ctx)
	must(err)
	lt, err := ls.ListTunnels(ctx)
	must(err)
	live := map[int64]store.TunnelKeys{}
	for _, t := range lt {
		live[t.ID] = t.Keys
	}
	for _, t := range rt {
		k := t.Keys
		filled := k.RelayPriv != "" && k.ExitPriv != "" && k.WGPSK != "" && (!strings.HasPrefix(t.Engine, "wg-") || k.HasCarrier())
		same := k == live[t.ID]
		plain := false
		for _, s := range []string{k.RelayPriv, k.ExitPriv, k.WGPSK, k.IPsecPSK, k.XUUID, k.RealityPriv, k.HyPassword, k.HyObfs, k.HyKeyPEM} {
			if s != "" && bytes.Contains(raw, []byte(s)) {
				plain = true
			}
		}
		ok := "OK"
		if !filled || !same || plain {
			ok, bad = "MISMATCH", bad+1
		}
		fmt.Printf("tunnel %d (%s) keys: decrypted %v, equal to live %v, in archive as plain text %v  %s\n", t.ID, t.Engine, filled, same, plain, ok)
	}
	_ = io.Discard
	if bad > 0 {
		fmt.Printf("RESULT: %d mismatches\n", bad)
		os.Exit(1)
	}
	fmt.Println("RESULT: restored panel equals the live one (tunnels, keys, nodes, IPs, cores, hosts, users)")
}
