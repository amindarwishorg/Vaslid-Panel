package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"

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
	}{{"../../etc/cron.d/x", tar.TypeReg}, {"/etc/passwd", tar.TypeReg}, {"pki", tar.TypeSymlink}, {"evil.sh", tar.TypeReg}, {"pki/a/b", tar.TypeReg}, {"acme/../x", tar.TypeReg}, {"acme/a/b", tar.TypeReg}, {"acme/.hidden", tar.TypeReg}} {
		if _, err := Stage(bytes.NewReader(mk(c.name, c.typ)), 1<<20); err == nil {
			t.Errorf("accepted %s", c.name)
		}
	}
	if _, err := Stage(bytes.NewReader([]byte("not gzip")), 1<<20); err == nil {
		t.Error("accepted garbage")
	}
}
