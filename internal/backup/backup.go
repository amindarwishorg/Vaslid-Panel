// Package backup creates and restores full panel backups: a consistent
// SQLite snapshot (users, hosts, nodes, cores, groups, settings, usage),
// the secret master key and the node PKI, so a restore on a new server
// keeps every node connected and every secret decryptable.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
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
	// Files: sha256 of every other file (v1.0.2+; older archives have
	// none). Detects a truncated or altered member that gzip/tar and the
	// SQLite integrity check would not (e.g. a cut master key).
	Files map[string]string `json:"files,omitempty"`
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
	// members first collected, so the manifest (first in the archive) can
	// carry their checksums
	type member struct{ name, src string }
	members := []member{{"vaslid.db", snap}, {"master.key", p.MasterKey}}
	entries, _ := os.ReadDir(p.PKIDir)
	for _, e := range entries {
		// copies left by restores of older versions are not panel state
		if !e.IsDir() && !strings.Contains(e.Name(), ".pre-restore-") {
			members = append(members, member{"pki/" + e.Name(), filepath.Join(p.PKIDir, e.Name())})
		}
	}
	if p.ACMEDir != "" {
		entries, _ := os.ReadDir(p.ACMEDir)
		for _, e := range entries {
			if e.Type().IsRegular() && safeACMEName(e.Name()) {
				members = append(members, member{"acme/" + e.Name(), filepath.Join(p.ACMEDir, e.Name())})
			}
		}
	}
	// v1.3.0: the app's APK releases (content-addressed <sha256>.apk), so a
	// restore or a migration to a new server keeps downloads and in-app
	// updates working (the database lists the releases)
	entries, _ = os.ReadDir(appReleasesDir(p))
	for _, e := range entries {
		if e.Type().IsRegular() && safeAPKName(e.Name()) {
			members = append(members, member{"app/releases/" + e.Name(), filepath.Join(appReleasesDir(p), e.Name())})
		}
	}
	sums := map[string]string{}
	for _, mb := range members {
		h, err := fileSHA256(mb.src)
		if err != nil {
			return err
		}
		sums[mb.name] = h
	}
	m, _ := json.MarshalIndent(Manifest{Format: formatVersion, Version: version.Version, Schema: schema, CreatedAt: time.Now().Unix(), Files: sums}, "", "  ")
	tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o600, Size: int64(len(m)), ModTime: time.Now()})
	tw.Write(m)
	for _, mb := range members {
		if err := add(mb.name, mb.src, 0o600); err != nil {
			return err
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
			return nil, errors.New("فایل بکاپ ناقص یا خراب است (ناتمام دانلود شده؟)")
		}
		name := filepath.Clean(h.Name)
		if h.Typeflag == tar.TypeReg && strings.HasPrefix(name, "pki/") && strings.Contains(name, ".pre-restore-") && !strings.Contains(name[4:], "/") && !strings.Contains(name, "..") {
			continue // archives of alpha.4 and older carried these copies; skip them
		}
		// Only regular files with known names; reject traversal and links.
		if h.Typeflag != tar.TypeReg || strings.Contains(name, "..") || filepath.IsAbs(name) ||
			!(name == "manifest.json" || name == "vaslid.db" || name == "master.key" || (strings.HasPrefix(name, "pki/") && !strings.Contains(name[4:], "/")) ||
				(strings.HasPrefix(name, "acme/") && safeACMEName(name[5:])) ||
				(strings.HasPrefix(name, "app/releases/") && safeAPKName(name[len("app/releases/"):]))) {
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
		} else if err != nil {
			err = errors.New("فایل بکاپ ناقص یا خراب است (ناتمام دانلود شده؟)")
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
	if m.Files != nil {
		for name := range seen {
			if name == "manifest.json" {
				continue
			}
			want, listed := m.Files[name]
			got, err := fileSHA256(filepath.Join(dir, name))
			if !listed || err != nil || got != want {
				os.RemoveAll(dir)
				return nil, fmt.Errorf("بکاپ دستکاری شده یا خراب است (checksum %s)", name)
			}
		}
		for name := range m.Files {
			if !seen[name] {
				os.RemoveAll(dir)
				return nil, fmt.Errorf("بکاپ ناقص است (%s وجود ندارد)", name)
			}
		}
	}
	// Integrity check of the database file.
	d, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "vaslid.db")+"?mode=ro")
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	var res string
	err = d.QueryRow(`PRAGMA integrity_check`).Scan(&res)
	if err != nil || res != "ok" {
		d.Close()
		os.RemoveAll(dir)
		return nil, errors.New("دیتابیس داخل بکاپ سالم نیست")
	}
	// The master key must open the database's secrets: a backup whose key
	// does not belong to its database would restore a panel that cannot
	// decrypt any user, node or core secret.
	err = checkMasterKey(d, filepath.Join(dir, "master.key"))
	d.Close()
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return &Staged{Dir: dir, Manifest: m}, nil
}

// Install replaces the live state with a staged backup. The caller must stop
// using the database first (the panel restarts right after). The previous
// state is kept in <data dir>/pre-restore-<time>/ (the 3 newest are kept) for
// manual rollback. Found on a real server: keeping the copies next to the
// originals (pki/ca.key.pre-restore-...) put them into every later backup and
// restore, nesting and multiplying old CA keys.
func (s *Staged) Install(p Paths) (err error) {
	ts := time.Now().Format("20060102-150405.000")
	preDir := filepath.Join(filepath.Dir(p.DBPath), "pre-restore-"+ts)
	if err := s.prepare(p); err != nil {
		return err
	}
	// Interrupted restore (crash, power loss, disk full half-way): the
	// marker names the previous state; RecoverInterrupted puts it back on
	// the next start, and a failure here puts it back at once. A database
	// from the backup with the previous master key (or the reverse) would
	// start a panel that cannot open any secret.
	marker := markerPath(p)
	os.MkdirAll(filepath.Dir(p.DBPath), 0o700)
	if err := os.WriteFile(marker, []byte(preDir), 0o600); err != nil {
		return fmt.Errorf("restore marker: %w", err)
	}
	defer func() {
		if err != nil {
			if rerr := rollbackFrom(p, preDir); rerr != nil {
				err = fmt.Errorf("%w; the previous state could not be put back automatically (%v): it is in %s", err, rerr, preDir)
				return
			}
			os.Remove(marker)
			err = fmt.Errorf("%w (the previous state was put back)", err)
			return
		}
		os.Remove(marker)
	}()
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
	// app releases: content-addressed, so a file of the same name is the
	// same file; nothing is replaced, missing ones are added (served
	// read-only by the panel, mode 644 like an upload)
	entries, _ = os.ReadDir(filepath.Join(s.Dir, "app", "releases"))
	for _, e := range entries {
		dst := filepath.Join(appReleasesDir(p), e.Name())
		if !safeAPKName(e.Name()) {
			continue
		}
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Dir, "app", "releases", e.Name()))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(appReleasesDir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst+".tmp", b, 0o644); err != nil {
			return err
		}
		if err := os.Rename(dst+".tmp", dst); err != nil {
			return err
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

// appReleasesDir is where the panel keeps uploaded APKs (api appDir).
func appReleasesDir(p Paths) string {
	return filepath.Join(filepath.Dir(p.DBPath), "app", "releases")
}

// safeAPKName accepts only "<64 lowercase hex>.apk" (the panel's own names).
func safeAPKName(n string) bool {
	h, ok := strings.CutSuffix(n, ".apk")
	if !ok || len(h) != 64 {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkMasterKey opens one sealed secret of the database with the key.
func checkMasterKey(d *sql.DB, keyPath string) error {
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return errors.New("کلید اصلی داخل بکاپ خراب است")
	}
	box, err := secretbox.New(k)
	if err != nil {
		return err
	}
	var sealed string
	for _, q := range []string{`SELECT secret FROM users WHERE secret<>'' LIMIT 1`, `SELECT secrets FROM cores WHERE secrets<>'' LIMIT 1`} {
		if d.QueryRow(q).Scan(&sealed) == nil && sealed != "" {
			break
		}
	}
	if sealed == "" {
		return nil // nothing sealed yet (fresh panel)
	}
	if _, err := box.Open(sealed); err != nil {
		return errors.New("کلید اصلی بکاپ با دیتابیس آن مطابقت ندارد (بکاپ ترکیبی یا دستکاری‌شده)")
	}
	return nil
}

func markerPath(p Paths) string { return filepath.Join(filepath.Dir(p.DBPath), "restore-in-progress") }

// prepare checks the staged database's real schema, makes room and raises
// the panel instance generation in the staged database, so the restored
// panel takes the nodes over from the panel the backup came from (agent
// fencing; see store.RaisePanelInstanceTx).
func (s *Staged) prepare(p Paths) error {
	ctx := context.Background()
	dbFile := filepath.Join(s.Dir, "vaslid.db")
	d, err := sql.Open("sqlite", "file:"+dbFile)
	if err != nil {
		return err
	}
	defer d.Close()
	if v, err := db.CurrentVersion(ctx, d); err == nil && v > db.LatestVersion() {
		return fmt.Errorf("این بکاپ از نسخه جدیدتر پنل (schema v%d) است؛ ابتدا پنل را آپدیت کنید", v)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := store.RaisePanelInstanceTx(ctx, tx); err != nil {
		tx.Rollback()
		return fmt.Errorf("panel instance: %w", err)
	}
	// v1.8.0: did the backup's devices have their own VPN credentials (on
	// the nodes then)? Only then may the post-restore review revoke a
	// device that a newer node state no longer serves.
	devCreds := 0
	tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('app_devices') WHERE name='vpn_uuid'`).Scan(&devCreds)
	if devCreds == 1 {
		tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE revoked_at IS NULL AND vpn_uuid!=''`).Scan(&devCreds)
	}
	if err := resetAfterRestoreTx(ctx, tx); err != nil {
		tx.Rollback()
		return fmt.Errorf("app sessions: %w", err)
	}
	if err := keepRevocationsTx(ctx, tx, p.DBPath); err != nil {
		tx.Rollback()
		return fmt.Errorf("device revocations: %w", err)
	}
	// compare with the nodes' newer state before pushing anything
	marker := fmt.Sprintf(`{"backup_at":%d,"device_creds":%t}`, s.Manifest.CreatedAt, devCreds > 0)
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, store.SetRestoreReview, marker); err != nil {
		tx.Rollback()
		return fmt.Errorf("restore review: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.Close()
	// room for the new files next to the kept previous state
	var need int64
	filepath.Walk(s.Dir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			need += fi.Size()
		}
		return nil
	})
	if free, ok := freeBytes(filepath.Dir(p.DBPath)); ok && free < need+64<<20 {
		return fmt.Errorf("فضای دیسک کافی نیست: %d MB لازم است، %d MB آزاد است", (need+64<<20)>>20, free>>20)
	}
	return nil
}

// resetAfterRestoreTx: a backup does not know what happened after it was
// made. An app device revoked after the backup would be valid again with
// the tokens the backup holds, and a security relaxation switched off after
// it would be on again. So every app session ends (devices stay registered:
// users sign in again with the login code from their subscription page) and
// "allow insecure configurations" goes back to its default (off). Backups
// from before the app (schema < 13) have no app tables.
func resetAfterRestoreTx(ctx context.Context, tx *sql.Tx) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('app_tokens','app_devices')`).Scan(&n); err != nil {
		return err
	}
	if n == 2 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_tokens`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_devices SET session_version=session_version+1`); err != nil {
			return err
		}
		// W-16: the devices' own VPN credentials of the backup are dropped:
		// a device revoked after the backup was taken would otherwise get its
		// credentials back on every node. The panel issues new ones at its
		// next start (store.EnsureAppDeviceCreds); devices fetch them after
		// signing in again (their tokens are gone anyway).
		var hasCreds int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('app_devices') WHERE name='vpn_uuid'`).Scan(&hasCreds); err != nil {
			return err
		}
		if hasCreds == 1 {
			if _, err := tx.ExecContext(ctx, `UPDATE app_devices SET vpn_uuid='', vpn_secret='', wg_private_key='', wg_public_key=''`); err != nil {
				return err
			}
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, store.SetAppAllowInsecure)
	return err
}

// keepRevocationsTx (V-23): a device revoked on the live panel after the
// backup was made stays revoked in the restored database. Before, an
// external device (own subscription link) revoked after the backup was
// active again after a restore: its link token was in the backup and the
// panel issued it new VPN credentials at the next start. Only the same
// device is matched (id, user, key and creation time), so restoring onto
// another panel revokes nothing. Backups from before the app have no
// app_devices table; a live database that cannot be read changes nothing.
func keepRevocationsTx(ctx context.Context, tx *sql.Tx, liveDB string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='app_devices'`).Scan(&n); err != nil || n == 0 {
		return err
	}
	if _, err := os.Stat(liveDB); err != nil {
		return nil
	}
	live, err := sql.Open("sqlite", "file:"+liveDB+"?mode=ro")
	if err != nil {
		return nil
	}
	defer live.Close()
	rows, err := live.QueryContext(ctx, `SELECT id, user_id, key_id, created_at, revoked_at, revoke_reason FROM app_devices WHERE revoked_at IS NOT NULL`)
	if err != nil {
		return nil // no app tables on the live panel
	}
	defer rows.Close()
	type rev struct {
		id, uid int64
		key     string
		created int64
		at      int64
		reason  string
	}
	var revs []rev
	for rows.Next() {
		var r rev
		if rows.Scan(&r.id, &r.uid, &r.key, &r.created, &r.at, &r.reason) == nil {
			revs = append(revs, r)
		}
	}
	// external devices (schema 17+): their link token goes too
	var ext int
	tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('app_devices') WHERE name='sub_token'`).Scan(&ext)
	q := `UPDATE app_devices SET revoked_at=?, revoke_reason=? WHERE id=? AND user_id=? AND key_id=? AND created_at=? AND revoked_at IS NULL`
	if ext == 1 {
		q = `UPDATE app_devices SET revoked_at=?, revoke_reason=?, sub_token='' WHERE id=? AND user_id=? AND key_id=? AND created_at=? AND revoked_at IS NULL`
	}
	for _, r := range revs {
		if _, err := tx.ExecContext(ctx, q, r.at, r.reason, r.id, r.uid, r.key, r.created); err != nil {
			return err
		}
	}
	return nil
}

// rollbackFrom puts the files kept in preDir back.
func rollbackFrom(p Paths, preDir string) error {
	put := func(rel, dst string) error {
		src := filepath.Join(preDir, rel)
		b, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		os.MkdirAll(filepath.Dir(dst), 0o700)
		tmp := dst + ".rollback"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, dst)
	}
	for _, sfx := range []string{"-wal", "-shm"} {
		os.Remove(p.DBPath + sfx)
	}
	if err := put("vaslid.db", p.DBPath); err != nil {
		return err
	}
	if err := put("master.key", p.MasterKey); err != nil {
		return err
	}
	entries, _ := os.ReadDir(filepath.Join(preDir, "pki"))
	for _, e := range entries {
		if err := put(filepath.Join("pki", e.Name()), filepath.Join(p.PKIDir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// RecoverInterrupted runs before the panel opens its database: a restore
// that did not finish is rolled back to the state before it. It reports
// whether it did so.
func RecoverInterrupted(p Paths) (bool, error) {
	b, err := os.ReadFile(markerPath(p))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	preDir := strings.TrimSpace(string(b))
	if filepath.Dir(preDir) != filepath.Dir(p.DBPath) || !strings.HasPrefix(filepath.Base(preDir), "pre-restore-") {
		return false, fmt.Errorf("invalid restore marker %s", markerPath(p))
	}
	if _, err := os.Stat(preDir); err != nil {
		os.Remove(markerPath(p)) // nothing was moved yet
		return false, nil
	}
	if err := rollbackFrom(p, preDir); err != nil {
		return false, err
	}
	return true, os.Remove(markerPath(p))
}
