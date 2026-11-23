// Package backup creates and restores full panel backups: a consistent
// SQLite snapshot (users, hosts, nodes, cores, groups, settings, usage),
// the secret master key and the node PKI, so a restore on a new server
// keeps every node connected and every secret decryptable.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

// Paths locates the panel's state.
type Paths struct {
	DBPath    string // /var/lib/vaslid/vaslid.db
	MasterKey string // /etc/vaslid/master.key
	PKIDir    string // /etc/vaslid/pki
	// ACMEDir is the Let's Encrypt cache (account key + certificates). It is
	// backed up so a restore or migration reuses the certificate instead of
	// issuing a new one each time (Let's Encrypt allows 5 duplicates a week;
	// found on a real reinstall + restore). Optional in archives.
	ACMEDir string // /var/lib/vaslid/acme
}

// Manifest describes a backup archive.
type Manifest struct {
	Format    int    `json:"format"`
	Version   string `json:"version"`
	Schema    int    `json:"schema"`
	CreatedAt int64  `json:"created_at"`
}

const formatVersion = 1

// Create writes a gzip tar backup to w.
func Create(ctx context.Context, d *sql.DB, p Paths, w io.Writer) error {
	tmp, err := os.MkdirTemp("", "vaslid-backup-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, "vaslid.db")
	if _, err := d.ExecContext(ctx, `VACUUM INTO ?`, snap); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	schema, _ := db.CurrentVersion(ctx, d)
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	add := func(name, src string, mode int64) error {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(b)), ModTime: time.Now()}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	}
	m, _ := json.MarshalIndent(Manifest{Format: formatVersion, Version: version.Version, Schema: schema, CreatedAt: time.Now().Unix()}, "", "  ")
	tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o600, Size: int64(len(m)), ModTime: time.Now()})
	tw.Write(m)
	if err := add("vaslid.db", snap, 0o600); err != nil {
		return err
	}
	if err := add("master.key", p.MasterKey, 0o600); err != nil {
		return err
	}
	entries, _ := os.ReadDir(p.PKIDir)
	for _, e := range entries {
		// copies left by restores of older versions are not panel state
		if !e.IsDir() && !strings.Contains(e.Name(), ".pre-restore-") {
			if err := add("pki/"+e.Name(), filepath.Join(p.PKIDir, e.Name()), 0o600); err != nil {
				return err
			}
		}
	}
	if p.ACMEDir != "" {
		entries, _ := os.ReadDir(p.ACMEDir)
		for _, e := range entries {
			if e.Type().IsRegular() && safeACMEName(e.Name()) {
				if err := add("acme/"+e.Name(), filepath.Join(p.ACMEDir, e.Name()), 0o600); err != nil {
					return err
				}
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// safeACMEName accepts the flat file names of autocert's DirCache
// ("acme_account+key", "panel.example.com", "panel.example.com+rsa").
func safeACMEName(n string) bool {
	if n == "" || n == "." || n == ".." || strings.HasPrefix(n, ".") {
		return false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '+') {
			return false
		}
	}
	return true
}

// Staged is an extracted, validated backup ready to be installed.
type Staged struct {
	Dir      string
	Manifest Manifest
}

// Stage extracts and validates an archive into a temporary directory.
func Stage(r io.Reader, maxBytes int64) (*Staged, error) {
	gz, err := gzip.NewReader(io.LimitReader(r, maxBytes))
	if err != nil {
		return nil, errors.New("فایل بکاپ معتبر نیست (gzip)")
	}
	dir, err := os.MkdirTemp("", "vaslid-restore-*")
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			os.RemoveAll(dir)
			return nil, errors.New("فایل بکاپ خراب است")
		}
		name := filepath.Clean(h.Name)
		if h.Typeflag == tar.TypeReg && strings.HasPrefix(name, "pki/") && strings.Contains(name, ".pre-restore-") && !strings.Contains(name[4:], "/") && !strings.Contains(name, "..") {
			continue // archives of alpha.4 and older carried these copies; skip them
		}
		// Only regular files with known names; reject traversal and links.
		if h.Typeflag != tar.TypeReg || strings.Contains(name, "..") || filepath.IsAbs(name) ||
			!(name == "manifest.json" || name == "vaslid.db" || name == "master.key" || (strings.HasPrefix(name, "pki/") && !strings.Contains(name[4:], "/")) ||
				(strings.HasPrefix(name, "acme/") && safeACMEName(name[5:]))) {
			os.RemoveAll(dir)
			return nil, fmt.Errorf("فایل غیرمجاز در بکاپ: %s", h.Name)
		}
		os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700)
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			os.RemoveAll(dir)
			return nil, err
		}
		// maxBytes bounds the extracted size too (a small gzip bomb must not
		// fill the disk; security review)
		n, err := io.Copy(f, io.LimitReader(tr, maxBytes-total+1))
		f.Close()
		total += n
		if err == nil && total > maxBytes {
			err = errors.New("حجم بازشده بکاپ بیش از حد مجاز است")
		}
		if err != nil {
			os.RemoveAll(dir)
			return nil, err
		}
		seen[name] = true
	}
	if !seen["manifest.json"] || !seen["vaslid.db"] || !seen["master.key"] {
		os.RemoveAll(dir)
		return nil, errors.New("بکاپ ناقص است (manifest، دیتابیس یا کلید اصلی وجود ندارد)")
	}
	var m Manifest
	b, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if json.Unmarshal(b, &m) != nil || m.Format != formatVersion {
		os.RemoveAll(dir)
		return nil, errors.New("نسخه فایل بکاپ پشتیبانی نمی‌شود")
	}
	if m.Schema > db.LatestVersion() {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("این بکاپ از نسخه جدیدتر پنل (schema v%d) است؛ ابتدا پنل را آپدیت کنید", m.Schema)
	}
	// Integrity check of the database file.
	d, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "vaslid.db")+"?mode=ro")
	if err == nil {
		var res string
		err = d.QueryRow(`PRAGMA integrity_check`).Scan(&res)
		d.Close()
		if err != nil || res != "ok" {
			os.RemoveAll(dir)
			return nil, errors.New("دیتابیس داخل بکاپ سالم نیست")
		}
	}
	return &Staged{Dir: dir, Manifest: m}, nil
}

// Install replaces the live state with a staged backup. The caller must stop
// using the database first (the panel restarts right after). The previous
// state is kept in <data dir>/pre-restore-<time>/ (the 3 newest are kept) for
// manual rollback. Found on a real server: keeping the copies next to the
// originals (pki/ca.key.pre-restore-...) put them into every later backup and
// restore, nesting and multiplying old CA keys.
func (s *Staged) Install(p Paths) error {
	ts := time.Now().Format("20060102-150405.000")
	preDir := filepath.Join(filepath.Dir(p.DBPath), "pre-restore-"+ts)
	keep := func(path, rel string) error {
		if _, err := os.Stat(path); err != nil {
			return nil
		}
		dst := filepath.Join(preDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if os.Rename(path, dst) == nil {
			return nil
		}
		// /etc and /var/lib may be different filesystems
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return err
		}
		return os.Remove(path)
	}
	move := func(src, dst, rel string) error {
		if err := keep(dst, rel); err != nil {
			return err
		}
		os.MkdirAll(filepath.Dir(dst), 0o700)
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	}
	if err := os.MkdirAll(preDir, 0o700); err != nil {
		return err
	}
	// leftovers of older versions' restores leave the PKI directory
	if old, _ := filepath.Glob(filepath.Join(p.PKIDir, "*.pre-restore-*")); len(old) > 0 {
		for _, f := range old {
			keep(f, filepath.Join("pki-old", filepath.Base(f)))
		}
	}
	for _, sfx := range []string{"-wal", "-shm"} {
		os.Remove(p.DBPath + sfx)
	}
	if err := move(filepath.Join(s.Dir, "vaslid.db"), p.DBPath, "vaslid.db"); err != nil {
		return err
	}
	if err := move(filepath.Join(s.Dir, "master.key"), p.MasterKey, "master.key"); err != nil {
		return err
	}
	entries, _ := os.ReadDir(filepath.Join(s.Dir, "pki"))
	for _, e := range entries {
		if err := move(filepath.Join(s.Dir, "pki", e.Name()), filepath.Join(p.PKIDir, e.Name()), filepath.Join("pki", e.Name())); err != nil {
			return err
		}
	}
	if p.ACMEDir != "" {
		entries, _ = os.ReadDir(filepath.Join(s.Dir, "acme"))
		for _, e := range entries {
			// the cache is replaced file by file; no pre-restore copies (autocert
			// would try to parse them as certificates)
			b, err := os.ReadFile(filepath.Join(s.Dir, "acme", e.Name()))
			if err != nil {
				return err
			}
			os.MkdirAll(p.ACMEDir, 0o700)
			if err := os.WriteFile(filepath.Join(p.ACMEDir, e.Name()), b, 0o600); err != nil {
				return err
			}
		}
	}
	if dirs, _ := filepath.Glob(filepath.Join(filepath.Dir(p.DBPath), "pre-restore-*")); len(dirs) > 3 {
		sort.Strings(dirs) // timestamps sort chronologically
		for _, d := range dirs[:len(dirs)-3] {
			os.RemoveAll(d)
		}
	}
	return os.RemoveAll(s.Dir)
}
