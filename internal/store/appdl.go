package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// APK releases and daily download limits (v1.3.0, docs/app.md §Downloads).

// AppRelease is an APK this panel serves.
type AppRelease struct {
	ID           int64  `json:"id"`
	VersionName  string `json:"version_name"`
	VersionCode  int64  `json:"version_code"`
	Flavor       string `json:"flavor"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	SignerSHA256 string `json:"signer_sha256"`
	MinSDK       int    `json:"min_sdk"`
	NotesFa      string `json:"notes_fa"`
	NotesEn      string `json:"notes_en"`
	FileName     string `json:"file_name"`
	Active       bool   `json:"active"`
	Mandatory    bool   `json:"mandatory"`
	ReleasedAt   int64  `json:"released_at"`
	CreatedAt    int64  `json:"created_at"`
}

const appReleaseCols = `id, version_name, version_code, flavor, sha256, size, signer_sha256, min_sdk, notes_fa, notes_en, file_name, active, mandatory, released_at, created_at`

func scanRelease(sc interface{ Scan(...any) error }) (*AppRelease, error) {
	r := &AppRelease{}
	var a, m int
	err := sc.Scan(&r.ID, &r.VersionName, &r.VersionCode, &r.Flavor, &r.SHA256, &r.Size, &r.SignerSHA256, &r.MinSDK, &r.NotesFa, &r.NotesEn, &r.FileName, &a, &m, &r.ReleasedAt, &r.CreatedAt)
	r.Active, r.Mandatory = a == 1, m == 1
	return r, err
}

// AddAppRelease stores a release (file already written by the caller).
// The signing certificate must match the active release's (an APK signed
// by another key cannot update an installed app and may be a forgery).
func (s *Store) AddAppRelease(ctx context.Context, r *AppRelease) error {
	if cur, err := s.ActiveAppRelease(ctx, r.Flavor); err == nil && cur.SignerSHA256 != r.SignerSHA256 {
		return &ValidationError{Msg: "امضای این APK با نسخه فعال یکسان نیست؛ برای جلوگیری از جعل پذیرفته نشد"}
	}
	now := s.now()
	if r.ReleasedAt == 0 {
		r.ReleasedAt = now
	}
	r.NotesFa, r.NotesEn = clipText(r.NotesFa, 2000), clipText(r.NotesEn, 2000)
	// Pre-releases share the version code of the version they lead to
	// (1.1.0-rc.3 = 1.1.0 = 1001000; the app orders equal codes by name).
	// The final release then replaces its own pre-release in place (same
	// row: an active pre-release becomes the active final release); any
	// other upload of a code already present is refused.
	var oldID int64
	var oldName string
	var oldActive int
	err := s.DB.QueryRowContext(ctx, `SELECT id, version_name, active FROM app_releases WHERE flavor=? AND version_code=?`, r.Flavor, r.VersionCode).Scan(&oldID, &oldName, &oldActive)
	if err == nil {
		if !isPrereleaseOf(oldName, r.VersionName) {
			return ErrConflict
		}
		if _, err := s.DB.ExecContext(ctx, `UPDATE app_releases SET version_name=?, sha256=?, size=?, signer_sha256=?, min_sdk=?, notes_fa=?, notes_en=?, file_name=?, mandatory=?, released_at=?, created_at=? WHERE id=?`,
			r.VersionName, r.SHA256, r.Size, r.SignerSHA256, r.MinSDK, r.NotesFa, r.NotesEn, r.FileName, b2i(r.Mandatory), r.ReleasedAt, now, oldID); err != nil {
			return mapErr(err)
		}
		r.ID, r.CreatedAt, r.Active = oldID, now, oldActive == 1
		return nil
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO app_releases(version_name, version_code, flavor, sha256, size, signer_sha256, min_sdk, notes_fa, notes_en, file_name, active, mandatory, released_at, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,0,?,?,?)`, r.VersionName, r.VersionCode, r.Flavor, r.SHA256, r.Size, r.SignerSHA256, r.MinSDK, r.NotesFa, r.NotesEn, r.FileName, b2i(r.Mandatory), r.ReleasedAt, now)
	if err != nil {
		return mapErr(err)
	}
	r.ID, _ = res.LastInsertId()
	r.CreatedAt = now
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ListAppReleases returns every release, newest first.
func (s *Store) ListAppReleases(ctx context.Context) ([]*AppRelease, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+appReleaseCols+` FROM app_releases ORDER BY flavor, version_code DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AppRelease{}
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetAppRelease returns one release.
func (s *Store) GetAppRelease(ctx context.Context, id int64) (*AppRelease, error) {
	r, err := scanRelease(s.DB.QueryRowContext(ctx, `SELECT `+appReleaseCols+` FROM app_releases WHERE id=?`, id))
	return r, mapErr(err)
}

// ActiveAppRelease returns the release served for a flavor.
func (s *Store) ActiveAppRelease(ctx context.Context, flavor string) (*AppRelease, error) {
	r, err := scanRelease(s.DB.QueryRowContext(ctx, `SELECT `+appReleaseCols+` FROM app_releases WHERE flavor=? AND active=1`, flavor))
	return r, mapErr(err)
}

// ActivateAppRelease makes a release the served one of its flavor.
func (s *Store) ActivateAppRelease(ctx context.Context, id int64, mandatory bool) error {
	return mapErr(s.Tx(ctx, func(tx *sql.Tx) error {
		var flavor string
		if err := tx.QueryRowContext(ctx, `SELECT flavor FROM app_releases WHERE id=?`, id).Scan(&flavor); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_releases SET active=0 WHERE flavor=?`, flavor); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE app_releases SET active=1, mandatory=? WHERE id=?`, b2i(mandatory), id)
		return err
	}))
}

// DeleteAppRelease removes a release that is not active; returns its file.
func (s *Store) DeleteAppRelease(ctx context.Context, id int64) (string, error) {
	r, err := s.GetAppRelease(ctx, id)
	if err != nil {
		return "", err
	}
	if r.Active {
		return "", &ValidationError{Msg: "نسخه فعال قابل حذف نیست؛ ابتدا نسخه دیگری را فعال کنید"}
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM app_releases WHERE id=?`, id)
	return r.FileName, err
}

// ---- download counters and tickets ----

// DownloadDay is the counter day of t in the configured reset time zone.
func (s *Store) DownloadDay(ctx context.Context, t time.Time) string {
	loc, err := time.LoadLocation(s.AppSettings(ctx).ResetTZ)
	if err != nil {
		loc = time.UTC
	}
	return t.In(loc).Format("2006-01-02")
}

// DownloadUsage is a user's counters of one day.
type DownloadUsage struct {
	Day       string `json:"day"`
	User      int    `json:"user"`
	IP        int    `json:"ip"`
	Browser   int    `json:"browser"`
	Limit     int    `json:"limit"` // per user per day, 0 = unlimited
	IPLimit   int    `json:"ip_limit"`
	BrLimit   int    `json:"browser_limit"`
	Remaining int    `json:"remaining"` // -1 = unlimited
	ResetAt   int64  `json:"reset_at"`  // next day boundary (unix)
}

// DownloadStatus returns the counters relevant for a request.
func (s *Store) DownloadStatus(ctx context.Context, uid int64, ip, browser string) DownloadUsage {
	set := s.AppSettings(ctx)
	now := time.Unix(s.now(), 0)
	loc, err := time.LoadLocation(set.ResetTZ)
	if err != nil {
		loc = time.UTC
	}
	day := now.In(loc).Format("2006-01-02")
	y, m, d := now.In(loc).Date()
	u := DownloadUsage{Day: day, ResetAt: time.Date(y, m, d+1, 0, 0, 0, 0, loc).Unix(), IPLimit: set.DownloadPerIPDay, BrLimit: set.DownloadPerBrowser}
	if a, err := s.GetAppAccess(ctx, uid, false); err == nil {
		u.Limit = a.EffDownloads
	}
	get := func(scope string) int {
		var n int
		s.DB.QueryRowContext(ctx, `SELECT count FROM app_download_counts WHERE user_id=? AND day=? AND scope=?`, uid, day, scope).Scan(&n)
		return n
	}
	u.User = get("user")
	if ip != "" {
		u.IP = get("ip:" + ip)
	}
	if browser != "" {
		u.Browser = get("dev:" + browser)
	}
	u.Remaining = -1
	rem := func(lim, used int) {
		if lim > 0 {
			r := max(0, lim-used)
			if u.Remaining < 0 || r < u.Remaining {
				u.Remaining = r
			}
		}
	}
	rem(u.Limit, u.User)
	if ip != "" {
		rem(u.IPLimit, u.IP)
	}
	if browser != "" {
		rem(u.BrLimit, u.Browser)
	}
	return u
}

// ErrDownloadLimit: a daily limit is reached.
var ErrDownloadLimit = errors.New("download limit reached")

// CountDownload charges one download for a ticket, once: the ticket row
// is marked counted and the three counters are checked and increased in
// the same transaction (parallel requests cannot pass the limit together;
// a resumed or ranged request of a counted ticket is free).
func (s *Store) CountDownload(ctx context.Context, ticketHash string) error {
	set := s.AppSettings(ctx)
	return s.Tx(ctx, func(tx *sql.Tx) error {
		var uid int64
		var counted int
		var ip, br string
		var exp int64
		err := tx.QueryRowContext(ctx, `SELECT user_id, counted, ip, browser_id, expires_at FROM app_download_tickets WHERE hash=?`, ticketHash).Scan(&uid, &counted, &ip, &br, &exp)
		if err != nil {
			return ErrTokenInvalid
		}
		if counted == 1 {
			return nil
		}
		if s.now() >= exp {
			return ErrTokenInvalid
		}
		day := s.DownloadDay(ctx, time.Unix(s.now(), 0))
		var lim int
		var dl int
		if err := tx.QueryRowContext(ctx, `SELECT download_limit FROM app_access WHERE user_id=?`, uid).Scan(&dl); err != nil {
			dl = -1
		}
		lim = eff(dl, set.DownloadPerDay)
		type sc struct {
			scope string
			limit int
		}
		scopes := []sc{{"user", lim}}
		if ip != "" {
			scopes = append(scopes, sc{"ip:" + ip, set.DownloadPerIPDay})
		}
		if br != "" {
			scopes = append(scopes, sc{"dev:" + br, set.DownloadPerBrowser})
		}
		for _, c := range scopes {
			var n int
			tx.QueryRowContext(ctx, `SELECT count FROM app_download_counts WHERE user_id=? AND day=? AND scope=?`, uid, day, c.scope).Scan(&n)
			if c.limit > 0 && n >= c.limit {
				return ErrDownloadLimit
			}
		}
		for _, c := range scopes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_download_counts(user_id, day, scope, count) VALUES(?,?,?,1)
				ON CONFLICT(user_id, day, scope) DO UPDATE SET count=count+1`, uid, day, c.scope); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE app_download_tickets SET counted=1 WHERE hash=?`, ticketHash)
		return err
	})
}

// NewDownloadTicket stores a ticket (hash) valid for ttl seconds. Old
// tickets are dropped here.
func (s *Store) NewDownloadTicket(ctx context.Context, hash string, uid, releaseID int64, ip, browser string, ttl int64) error {
	now := s.now()
	s.DB.ExecContext(ctx, `DELETE FROM app_download_tickets WHERE expires_at<?`, now-86400)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO app_download_tickets(hash, user_id, release_id, ip, browser_id, expires_at, created_at) VALUES(?,?,?,?,?,?,?)`,
		hash, uid, releaseID, clipText(ip, 64), clipText(browser, 64), now+ttl, now)
	return err
}

// DownloadTicket is a stored ticket.
type DownloadTicket struct {
	UserID, ReleaseID int64
	Counted           bool
	ExpiresAt         int64
}

// GetDownloadTicket returns a ticket by hash.
func (s *Store) GetDownloadTicket(ctx context.Context, hash string) (*DownloadTicket, error) {
	t := &DownloadTicket{}
	var c int
	err := s.DB.QueryRowContext(ctx, `SELECT user_id, release_id, counted, expires_at FROM app_download_tickets WHERE hash=?`, hash).Scan(&t.UserID, &t.ReleaseID, &c, &t.ExpiresAt)
	t.Counted = c == 1
	return t, mapErr(err)
}

// AddTicketBytes records bytes served for a ticket (statistics).
func (s *Store) AddTicketBytes(ctx context.Context, hash string, n int64) {
	s.DB.ExecContext(ctx, `UPDATE app_download_tickets SET bytes_served=bytes_served+? WHERE hash=?`, n, hash)
}

// ResetDownloads clears a user's counters of today.
func (s *Store) ResetDownloads(ctx context.Context, uid int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM app_download_counts WHERE user_id=? AND day=?`, uid, s.DownloadDay(ctx, time.Unix(s.now(), 0)))
	return err
}

// UserDownloadHistory returns a user's daily totals (newest first).
func (s *Store) UserDownloadHistory(ctx context.Context, uid int64, days int) (map[string]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT day, count FROM app_download_counts WHERE user_id=? AND scope='user' ORDER BY day DESC LIMIT ?`, uid, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var d string
		var n int
		rows.Scan(&d, &n)
		out[d] = n
	}
	return out, rows.Err()
}

// isPrereleaseOf: pre is a pre-release ("1.1.0-rc.3") of final ("1.1.0").
func isPrereleaseOf(pre, final string) bool {
	base, suffix, ok := strings.Cut(pre, "-")
	return ok && suffix != "" && base == final && !strings.Contains(final, "-")
}
