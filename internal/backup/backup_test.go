package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func TestBackupRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := Paths{DBPath: filepath.Join(dir, "a", "vaslid.db"), MasterKey: filepath.Join(dir, "a", "master.key"), PKIDir: filepath.Join(dir, "a", "pki"), ACMEDir: filepath.Join(dir, "a", "acme")}
	os.MkdirAll(p.PKIDir, 0o700)
	// Let's Encrypt cache travels with the backup (a restore re-issued the
	// certificate on a real server; LE allows 5 duplicates a week).
	os.MkdirAll(p.ACMEDir, 0o700)
	os.WriteFile(filepath.Join(p.ACMEDir, "acme_account+key"), []byte("ACCOUNT"), 0o600)
	os.WriteFile(filepath.Join(p.ACMEDir, "panel.example.com"), []byte("CERT"), 0o600)
	os.WriteFile(filepath.Join(p.PKIDir, "ca.crt"), []byte("CA"), 0o600)
	// v1.3.0: app releases travel too (downloads and in-app updates after a
	// migration); other files in that directory do not
	apkName := strings.Repeat("ab", 32) + ".apk"
	os.MkdirAll(filepath.Join(dir, "a", "app", "releases"), 0o755)
	os.WriteFile(filepath.Join(dir, "a", "app", "releases", apkName), []byte("APK"), 0o644)
	os.WriteFile(filepath.Join(dir, "a", "app", "releases", "notes.txt"), []byte("x"), 0o644)
	key, _ := secretbox.LoadOrCreateKey(p.MasterKey)
	box, _ := secretbox.New(key)
	d, err := db.Open(p.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(d, box)
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "backup_me", DataLimitGB: 5}, 0)
	var buf bytes.Buffer
	if err := Create(ctx, d, p, &buf); err != nil {
		t.Fatal(err)
	}
	d.Close()

	// restore onto a "new server"
	q := Paths{DBPath: filepath.Join(dir, "b", "vaslid.db"), MasterKey: filepath.Join(dir, "b", "master.key"), PKIDir: filepath.Join(dir, "b", "pki"), ACMEDir: filepath.Join(dir, "b", "acme")}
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
	got, err := s2.GetUser(ctx, u.ID)
	if err != nil || got.Username != "backup_me" || got.Secret != u.Secret || got.WGPrivateKey != u.WGPrivateKey {
		t.Fatalf("restored user mismatch / secrets not decryptable: %+v %v", got, err)
	}
	if b, _ := os.ReadFile(filepath.Join(q.PKIDir, "ca.crt")); string(b) != "CA" {
		t.Fatal("pki not restored")
	}
	for name, want := range map[string]string{"acme_account+key": "ACCOUNT", "panel.example.com": "CERT"} {
		if b, _ := os.ReadFile(filepath.Join(q.ACMEDir, name)); string(b) != want {
			t.Fatalf("acme cache %s not restored", name)
		}
	}
	rel := filepath.Join(dir, "b", "app", "releases")
	if b, _ := os.ReadFile(filepath.Join(rel, apkName)); string(b) != "APK" {
		t.Fatal("app release not restored")
	}
	if fi, err := os.Stat(filepath.Join(rel, apkName)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("app release mode: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(rel, "notes.txt")); err == nil {
		t.Fatal("a file that is not a release travelled with the backup")
	}
}

func TestStageRejectsMaliciousArchives(t *testing.T) {
	mk := func(name string, typ byte) []byte {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 1, Typeflag: typ, Linkname: "/etc/passwd"})
		if typ == tar.TypeReg {
			tw.Write([]byte("x"))
		}
		tw.Close()
		gz.Close()
		return b.Bytes()
	}
	for _, c := range []struct {
		name string
		typ  byte
	}{{"../../etc/cron.d/x", tar.TypeReg}, {"/etc/passwd", tar.TypeReg}, {"pki", tar.TypeSymlink}, {"evil.sh", tar.TypeReg}, {"pki/a/b", tar.TypeReg}, {"acme/../x", tar.TypeReg}, {"acme/a/b", tar.TypeReg}, {"acme/.hidden", tar.TypeReg},
		{"app/releases/x.apk", tar.TypeReg}, {"app/releases/" + strings.Repeat("AB", 32) + ".apk", tar.TypeReg}, {"app/releases/../../x", tar.TypeReg}, {"app/other/" + strings.Repeat("ab", 32) + ".apk", tar.TypeReg}} {
		if _, err := Stage(bytes.NewReader(mk(c.name, c.typ)), 1<<20); err == nil {
			t.Errorf("accepted %s", c.name)
		}
	}
	if _, err := Stage(bytes.NewReader([]byte("not gzip")), 1<<20); err == nil {
		t.Error("accepted garbage")
	}
	// gzip bomb: a few KB compressed, 8 MiB extracted, limit 1 MiB
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "vaslid.db", Mode: 0o600, Size: 8 << 20, Typeflag: tar.TypeReg})
	tw.Write(make([]byte, 8<<20))
	tw.Close()
	gz.Close()
	if b.Len() > 1<<20 {
		t.Fatal("bomb not small")
	}
	if _, err := Stage(bytes.NewReader(b.Bytes()), 1<<20); err == nil {
		t.Error("decompressed size not bounded")
	}
}

// Regression (real server): restores kept the previous files next to the
// originals (pki/ca.key.pre-restore-...); every later backup and restore
// carried and multiplied them. Previous state now goes to
// <data>/pre-restore-<time>/ (3 kept), backups skip old copies, and archives
// that contain them still restore.
func TestRepeatedRestoresKeepPKIClean(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := Paths{DBPath: filepath.Join(dir, "data", "vaslid.db"), MasterKey: filepath.Join(dir, "etc", "master.key"), PKIDir: filepath.Join(dir, "etc", "pki"), ACMEDir: filepath.Join(dir, "data", "acme")}
	os.MkdirAll(p.PKIDir, 0o700)
	os.WriteFile(filepath.Join(p.PKIDir, "ca.key"), []byte("KEY"), 0o600)
	// leftover of an alpha.4 restore
	os.WriteFile(filepath.Join(p.PKIDir, "ca.key.pre-restore-20261123-040706"), []byte("OLD"), 0o600)
	os.MkdirAll(filepath.Dir(p.DBPath), 0o700)
	secretbox.LoadOrCreateKey(p.MasterKey)
	d, err := db.Open(p.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Create(ctx, d, p, &buf); err != nil {
		t.Fatal(err)
	}
	d.Close()
	names := func(b []byte) []string {
		gz, _ := gzip.NewReader(bytes.NewReader(b))
		tr := tar.NewReader(gz)
		var out []string
		for {
			h, err := tr.Next()
			if err != nil {
				return out
			}
			out = append(out, h.Name)
		}
	}
	for _, n := range names(buf.Bytes()) {
		if strings.Contains(n, "pre-restore") {
			t.Fatalf("backup carries %s", n)
		}
	}
	// an archive from an older version that contains such copies restores fine
	var old bytes.Buffer
	gz := gzip.NewWriter(&old)
	tw := tar.NewWriter(gz)
	src, _ := gzip.NewReader(bytes.NewReader(buf.Bytes()))
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(tr)
		tw.WriteHeader(h)
		tw.Write(b)
	}
	tw.WriteHeader(&tar.Header{Name: "pki/ca.key.pre-restore-1", Mode: 0o600, Size: 3, Typeflag: tar.TypeReg})
	tw.Write([]byte("OLD"))
	tw.Close()
	gz.Close()
	for i := 0; i < 5; i++ {
		archive := buf.Bytes()
		if i == 0 {
			archive = old.Bytes()
		}
		st, err := Stage(bytes.NewReader(archive), 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Install(p); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if left, _ := filepath.Glob(filepath.Join(p.PKIDir, "*pre-restore*")); len(left) != 0 {
		t.Fatalf("pki still holds %v", left)
	}
	if b, _ := os.ReadFile(filepath.Join(p.PKIDir, "ca.key")); string(b) != "KEY" {
		t.Fatal("ca.key not restored")
	}
	if dirs, _ := filepath.Glob(filepath.Join(dir, "data", "pre-restore-*")); len(dirs) != 3 {
		t.Fatalf("pre-restore dirs: %v (want the 3 newest)", dirs)
	}
}

// v1.0.2 restore safeguards: member checksums, the master key must open the
// database, the instance generation is raised, an interrupted restore is
// rolled back on the next start.
func TestRestoreSafeguards(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mk := func(sub string) (Paths, *store.Store) {
		p := Paths{DBPath: filepath.Join(dir, sub, "vaslid.db"), MasterKey: filepath.Join(dir, sub, "master.key"), PKIDir: filepath.Join(dir, sub, "pki")}
		os.MkdirAll(p.PKIDir, 0o700)
		os.WriteFile(filepath.Join(p.PKIDir, "ca.crt"), []byte("CA-"+sub), 0o600)
		key, _ := secretbox.LoadOrCreateKey(p.MasterKey)
		box, _ := secretbox.New(key)
		d, err := db.Open(p.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		s := store.New(d, box)
		s.CreateUser(ctx, store.UserInput{Username: "u_" + sub}, 0)
		return p, s
	}
	pa, sa := mk("a")
	inst, _ := sa.PanelInstance(ctx)
	var buf bytes.Buffer
	if err := Create(ctx, sa.DB, pa, &buf); err != nil {
		t.Fatal(err)
	}
	sa.DB.Close()
	archive := buf.Bytes()

	// rewrite the archive changing one member (or swapping the key)
	rewrite := func(change func(name string, b []byte) []byte) []byte {
		zr, _ := gzip.NewReader(bytes.NewReader(archive))
		tr := tar.NewReader(zr)
		var out bytes.Buffer
		zw := gzip.NewWriter(&out)
		tw := tar.NewWriter(zw)
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(tr)
			b = change(h.Name, b)
			h.Size = int64(len(b))
			tw.WriteHeader(h)
			tw.Write(b)
		}
		tw.Close()
		zw.Close()
		return out.Bytes()
	}
	tampered := rewrite(func(n string, b []byte) []byte {
		if n == "pki/ca.crt" {
			return []byte("EVIL")
		}
		return b
	})
	if _, err := Stage(bytes.NewReader(tampered), 1<<30); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered member accepted: %v", err)
	}
	// another panel's key with this database, manifest without checksums
	// (as a pre-v1.0.2 archive would be)
	otherKey, _ := secretbox.LoadOrCreateKey(filepath.Join(dir, "other.key"))
	_ = otherKey
	ok, _ := os.ReadFile(filepath.Join(dir, "other.key"))
	mixed := rewrite(func(n string, b []byte) []byte {
		switch n {
		case "master.key":
			return ok
		case "manifest.json":
			return []byte(`{"format":1,"version":"v1.0.1","schema":7,"created_at":1}`)
		}
		return b
	})
	if _, err := Stage(bytes.NewReader(mixed), 1<<30); err == nil || !strings.Contains(err.Error(), "مطابقت") {
		t.Fatalf("mismatched master key accepted: %v", err)
	}

	// restore onto server b: generation raised
	pb, sb := mk("b")
	sb.DB.Close()
	st, err := Stage(bytes.NewReader(archive), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Install(pb); err != nil {
		t.Fatal(err)
	}
	k, _ := secretbox.LoadOrCreateKey(pb.MasterKey)
	box, _ := secretbox.New(k)
	d, _ := db.Open(pb.DBPath)
	sr := store.New(d, box)
	got, _ := sr.PanelInstance(ctx)
	d.Close()
	if !strings.HasPrefix(inst, "1.") || !strings.HasPrefix(got, "2.") || got[2:] == inst[2:] {
		t.Fatalf("instance after restore: %s (backup %s)", got, inst)
	}
	if _, err := os.Stat(markerPath(pb)); err == nil {
		t.Fatal("marker left after a successful restore")
	}

	// interrupted restore: marker + pre-restore copies, new files half in place
	pc, sc := mk("c")
	sc.DB.Close()
	before, _ := os.ReadFile(pc.DBPath)
	beforeKey, _ := os.ReadFile(pc.MasterKey)
	pre := filepath.Join(filepath.Dir(pc.DBPath), "pre-restore-20261202-000000.000")
	os.MkdirAll(pre, 0o700)
	os.WriteFile(filepath.Join(pre, "vaslid.db"), before, 0o600)
	os.WriteFile(filepath.Join(pre, "master.key"), beforeKey, 0o600)
	os.WriteFile(pc.DBPath, []byte("half-written"), 0o600)
	os.Remove(pc.MasterKey)
	os.WriteFile(markerPath(pc), []byte(pre), 0o600)
	rolled, err := RecoverInterrupted(pc)
	if err != nil || !rolled {
		t.Fatalf("recover: %v %v", rolled, err)
	}
	if b, _ := os.ReadFile(pc.DBPath); !bytes.Equal(b, before) {
		t.Fatal("database not rolled back")
	}
	if b, _ := os.ReadFile(pc.MasterKey); !bytes.Equal(b, beforeKey) {
		t.Fatal("key not rolled back")
	}
	if rolled, _ := RecoverInterrupted(pc); rolled {
		t.Fatal("second recovery")
	}
}
