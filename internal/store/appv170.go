package store

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

// App settings added in v1.7.0. Every zero value is the v1.6 behaviour, so
// settings saved by older panels need no migration.

// AppRefresh is when the app fetches its account and endpoints again
// (X-10). Security checks do not depend on it: expiry, revocation, quota,
// the device limit and the minimum version are enforced by the panel and
// the nodes on every request and connection, whatever the app caches.
type AppRefresh struct {
	// ManualOnly: only the Refresh button (and sign-in) fetch; overrides
	// the options below.
	ManualOnly bool `json:"manual_only"`
	SkipOnOpen bool `json:"skip_on_open"` // default: fetch when the app opens
	OnConnect  bool `json:"on_connect"`   // fetch before connecting
	// IntervalMinutes: a periodic fetch in the background (Android
	// WorkManager: network required, Doze respected, at least 15 min);
	// 0 = none. At most 30 days.
	IntervalMinutes int `json:"interval_minutes"`
	// ActiveMinutes (v1.8.0): while the app is on screen or the VPN is on,
	// fetch every so many minutes (1 to 1440; 0 = none). No alarm and no
	// wake lock: the app's own timer, paused when Android sleeps. Apps
	// before 1.5.0 ignore it.
	ActiveMinutes int `json:"active_minutes"`
}

func (r *AppRefresh) validate() error {
	if r.IntervalMinutes != 0 && (r.IntervalMinutes < 15 || r.IntervalMinutes > 30*24*60) {
		return &ValidationError{Msg: "فاصله به‌روزرسانی خودکار باید ۰ (خاموش) یا بین ۱۵ دقیقه تا ۳۰ روز باشد"}
	}
	if r.ActiveMinutes < 0 || r.ActiveMinutes > 24*60 {
		return &ValidationError{Msg: "فاصله به‌روزرسانی هنگام باز بودن اپ یا روشن بودن VPN باید ۰ (خاموش) یا بین ۱ تا ۱۴۴۰ دقیقه باشد"}
	}
	return nil
}

// AppPopup is one dialog of the app (X-12). Rev changes when the admin
// resets the popup: every device shows it again (the app keeps per device
// how often it showed which revision).
type AppPopup struct {
	Enabled bool   `json:"enabled"`
	TitleFa string `json:"title_fa"`
	TitleEn string `json:"title_en"`
	TextFa  string `json:"text_fa"`
	TextEn  string `json:"text_en"`
	// MaxShows: how often one device shows this revision (0 = every time
	// the condition holds, e.g. on every app start during maintenance).
	MaxShows int   `json:"max_shows"`
	Rev      int   `json:"rev"`
	From     int64 `json:"from,omitempty"`  // unix seconds, 0 = now
	Until    int64 `json:"until,omitempty"` // 0 = no end
	// Update popup: Required = this app version starts no new VPN
	// connection until it is updated (a running one is not cut) and the
	// dialog is due on every start (only with a published APK newer than the
	// minimum version; Play builds open the store instead of installing).
	Required bool `json:"required,omitempty"`
	// AllowDismiss (v1.8.0, update only): the dialog can be closed (Later,
	// Back, outside). Independent of Required; nil = the v1.7.0 behaviour
	// (dismissible unless required). Without it only an installed update
	// (or a failed attempt, for that run) closes it, and MaxShows does not
	// apply.
	AllowDismiss *bool `json:"allow_dismiss,omitempty"`
}

// Dismissible resolves AllowDismiss (see there).
func (p *AppPopup) Dismissible() bool {
	if p.AllowDismiss == nil {
		return !p.Required
	}
	return *p.AllowDismiss
}

// AppPopups: Welcome (after the user's first successful sign-ins: the
// panel's login count), Maintenance (a notice, independent of the real
// maintenance mode) and Update (an available or required update).
type AppPopups struct {
	Welcome     AppPopup `json:"welcome"`
	Maintenance AppPopup `json:"maintenance"`
	Update      AppPopup `json:"update"`
}

func (p *AppPopup) validate(name string) error {
	bad := func(m string) error { return &ValidationError{Msg: name + ": " + m} }
	for _, s := range []*string{&p.TitleFa, &p.TitleEn} {
		*s = strings.TrimSpace(*s)
		if len([]rune(*s)) > 60 || strings.ContainsAny(*s, "<>\r\n") || hasFormatChars(*s) {
			return bad("عنوان حداکثر ۶۰ نویسه، یک خط و بدون < > باشد")
		}
	}
	for _, s := range []*string{&p.TextFa, &p.TextEn} {
		*s = strings.TrimSpace(*s)
		if len([]rune(*s)) > 1000 || strings.ContainsAny(*s, "<>") || hasFormatChars(*s) {
			return bad("متن حداکثر ۱۰۰۰ نویسه و بدون < > باشد")
		}
	}
	if p.Enabled && p.TextFa == "" && p.TextEn == "" && name != "update" {
		return bad("متن پنجره خالی است")
	}
	if p.MaxShows < 0 || p.MaxShows > 1000 || p.Rev < 0 || p.From < 0 || p.Until < 0 || (p.Until > 0 && p.Until <= p.From) {
		return bad("مقدار نامعتبر است")
	}
	if name != "update" {
		// only the update dialog has these settings
		p.Required, p.AllowDismiss = false, nil
	} else {
		d := p.Dismissible()
		p.AllowDismiss = &d
	}
	return nil
}

// hasFormatChars: bidi controls and other invisible format characters
// (a text could otherwise reorder what the user reads).
func hasFormatChars(s string) bool {
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C {
			return true
		}
		if r < 0x20 && r != '\n' && r != '\t' {
			return true
		}
	}
	return false
}

func (p *AppPopups) validate() error {
	if err := p.Welcome.validate("welcome"); err != nil {
		return err
	}
	if err := p.Maintenance.validate("maintenance"); err != nil {
		return err
	}
	return p.Update.validate("update")
}

// keepPopupRevs carries the revisions over a save (the form does not send
// them; a reset bumps them with ResetAppPopup).
func keepPopupRevs(old, nw *AppPopups) {
	nw.Welcome.Rev, nw.Maintenance.Rev, nw.Update.Rev = old.Welcome.Rev, old.Maintenance.Rev, old.Update.Rev
}

// ResetAppPopup shows a popup again on every device (new revision). The
// welcome dialog has no reset (v1.8.0): it belongs to a sign-in with a
// login code, never to a device that is already signed in.
func (s *Store) ResetAppPopup(ctx context.Context, name string) (AppSettings, error) {
	a := s.AppSettings(ctx)
	switch name {
	case "welcome":
		return a, &ValidationError{Msg: "پیام خوش‌آمد فقط پس از ورود با کد نمایش داده می‌شود و بازنشانی ندارد؛ برای نمایش دوباره به یک کاربر، شمارنده ورود او را صفر کنید"}
	case "maintenance":
		a.Popups.Maintenance.Rev++
	case "update":
		a.Popups.Update.Rev++
	default:
		return a, &ValidationError{Msg: "پنجره نامعتبر است"}
	}
	return s.saveAppSettingsRaw(ctx, a)
}

// ---- refresh every user's protocols (X-11) ----

// SetAppRefreshRev holds AppRefreshRev as JSON.
const SetAppRefreshRev = "app_refresh_rev"

// AppRefreshRev is the latest "refresh every app" request.
type AppRefreshRev struct {
	Rev int64 `json:"rev"`
	At  int64 `json:"at"`
	// SpreadSeconds: the apps spread their fetch over this window (random
	// delay), so the panel is not hit by every phone in the same second.
	SpreadSeconds int `json:"spread_seconds"`
	// Seq (v1.8.0): the last revision handed out, global or per user;
	// revisions only grow, so an app applies each one once.
	Seq int64 `json:"seq,omitempty"`
}

func (r *AppRefreshRev) next() int64 {
	if r.Seq < r.Rev {
		r.Seq = r.Rev
	}
	r.Seq++
	return r.Seq
}

// appRefreshMu serialises the read-modify-write of the refresh revision
// (security review v1.8.0 L3: a per-user retry racing "refresh all" could
// write back the older revision and lose the global request).
var appRefreshMu sync.Mutex

// AppRefreshRevision returns the current request (Rev 0 = never).
func (s *Store) AppRefreshRevision(ctx context.Context) AppRefreshRev {
	var r AppRefreshRev
	if v := s.Setting(ctx, SetAppRefreshRev); v != "" {
		json.Unmarshal([]byte(v), &r)
	}
	return r
}

// RequestAppRefresh asks every app to fetch its endpoints again. Nothing is
// rotated and nobody is signed out: the apps fetch /config and apply it as
// a normal refresh (a connection moves only when its own endpoint changed).
func (s *Store) RequestAppRefresh(ctx context.Context, spread int) (AppRefreshRev, error) {
	if spread < 0 || spread > 3600 {
		return AppRefreshRev{}, &ValidationError{Msg: "بازه پخش باید بین ۰ تا ۳۶۰۰ ثانیه باشد"}
	}
	appRefreshMu.Lock()
	defer appRefreshMu.Unlock()
	r := s.AppRefreshRevision(ctx)
	r.Rev = r.next()
	r.At, r.SpreadSeconds = s.now(), spread
	b, _ := json.Marshal(r)
	return r, s.SetSetting(ctx, SetAppRefreshRev, string(b))
}

// RequestUserAppRefresh (v1.8.0) asks the app devices of one user to fetch
// again (the admin's retry for that user): a new revision for those
// devices only. Returns it.
func (s *Store) RequestUserAppRefresh(ctx context.Context, userID int64) (int64, error) {
	appRefreshMu.Lock()
	defer appRefreshMu.Unlock()
	r := s.AppRefreshRevision(ctx)
	rev := r.next()
	b, _ := json.Marshal(r)
	if err := s.SetSetting(ctx, SetAppRefreshRev, string(b)); err != nil {
		return 0, err
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE app_devices SET cfg_rev_wanted=? WHERE user_id=? AND revoked_at IS NULL AND kind='app'`, rev, userID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, &ValidationError{Msg: "این کاربر دستگاه فعالی در اپ ندارد"}
	}
	return rev, nil
}

// AppRefreshTarget is the revision a device must reach: the global request
// or one asked of it alone, whichever is newer.
func (s *Store) AppRefreshTarget(ctx context.Context, devID int64) int64 {
	t := s.AppRefreshRevision(ctx).Rev
	var w int64
	s.DB.QueryRowContext(ctx, `SELECT cfg_rev_wanted FROM app_devices WHERE id=?`, devID).Scan(&w)
	if w > t {
		t = w
	}
	return t
}

// MarkAppConfigFetched records when a device fetched its endpoints and the
// digest it got (v1.8.0).
func (s *Store) MarkAppConfigFetched(ctx context.Context, devID int64, version string) {
	s.DB.ExecContext(ctx, `UPDATE app_devices SET cfg_fetched_at=?, cfg_version=? WHERE id=?`, s.now(), clipText(version, 80), devID)
}

// AppRefreshUserDevice is what the per-user view needs of one device.
type AppRefreshUserDevice struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"-"`
	Name       string `json:"name"`
	AppVersion string `json:"app_version"`
	Build      int    `json:"-"`
	Online     bool   `json:"online"`
	LastSeen   *int64 `json:"last_seen_at"`
	FetchedAt  int64  `json:"fetched_at"`
	Version    string `json:"-"`
	Target     int64  `json:"target_rev"`
	Received   int64  `json:"received_rev"`
	Applied    int64  `json:"applied_rev"`
	Error      string `json:"error,omitempty"`
}

// AppRefreshUserDevices lists the active app devices of the users with
// ids (all users when ids is empty), grouped by user.
func (s *Store) AppRefreshUserDevices(ctx context.Context) (map[int64][]AppRefreshUserDevice, error) {
	global := s.AppRefreshRevision(ctx).Rev
	rows, err := s.DB.QueryContext(ctx, `SELECT id, user_id, name, app_version, app_build, last_seen_at, cfg_fetched_at, cfg_version,
		cfg_rev_wanted, cfg_rev_received, cfg_rev_applied, cfg_rev_error
		FROM app_devices WHERE revoked_at IS NULL AND kind='app' ORDER BY user_id, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]AppRefreshUserDevice{}
	now := s.now()
	for rows.Next() {
		var d AppRefreshUserDevice
		if err := rows.Scan(&d.ID, &d.UserID, &d.Name, &d.AppVersion, &d.Build, &d.LastSeen, &d.FetchedAt, &d.Version,
			&d.Target, &d.Received, &d.Applied, &d.Error); err != nil {
			return nil, err
		}
		if d.Target < global {
			d.Target = global
		}
		d.Online = d.LastSeen != nil && now-*d.LastSeen <= int64(OfflineAfter.Seconds())
		out[d.UserID] = append(out[d.UserID], d)
	}
	return out, rows.Err()
}

// AppRefreshUserStatus is one user's state (v1.8.0): updated only when
// every device that reports has the current configuration; an offline
// device never counts as updated.
func AppRefreshUserStatus(devs []AppRefreshUserDevice, current map[int64]string) string {
	st := "updated"
	any := false
	for _, d := range devs {
		if d.Build > 0 && d.Build < AppRefreshMinBuild {
			continue // too old to report: not counted
		}
		any = true
		upToDate := d.Version != "" && d.Version == current[d.ID] && (d.Target == 0 || d.Applied >= d.Target)
		switch {
		case d.Error != "" && d.Received >= d.Target && d.Applied < d.Target:
			return "failed"
		case upToDate:
		case !d.Online:
			if st == "updated" {
				st = "offline"
			}
		default:
			st = "pending"
		}
	}
	if !any {
		return "unsupported"
	}
	return st
}

// MarkAppConfigReceived records that a device fetched /config at rev.
func (s *Store) MarkAppConfigReceived(ctx context.Context, devID, rev int64) {
	if rev <= 0 {
		return
	}
	s.DB.ExecContext(ctx, `UPDATE app_devices SET cfg_rev_received=?, cfg_rev_at=? WHERE id=? AND cfg_rev_received<?`, rev, s.now(), devID, rev)
}

// MarkAppConfigApplied records the revision a device applied (errText ""),
// or why it could not (errText, kept short).
func (s *Store) MarkAppConfigApplied(ctx context.Context, devID, rev int64, errText string) {
	if rev <= 0 {
		return
	}
	if errText != "" {
		s.DB.ExecContext(ctx, `UPDATE app_devices SET cfg_rev_error=?, cfg_rev_at=? WHERE id=?`, clipText(errText, 60), s.now(), devID)
		return
	}
	s.DB.ExecContext(ctx, `UPDATE app_devices SET cfg_rev_applied=?, cfg_rev_error='', cfg_rev_at=? WHERE id=? AND cfg_rev_applied<?`, rev, s.now(), devID, rev)
}

// AppRefreshDevice is one device's state for the current revision.
type AppRefreshDevice struct {
	DeviceID   int64  `json:"device_id"`
	UserID     int64  `json:"user_id"`
	Username   string `json:"username"`
	Name       string `json:"name"`
	AppVersion string `json:"app_version"`
	// Status: applied | received | failed | prepared (online, not yet
	// fetched) | offline (not seen for OfflineAfter) | unsupported (app
	// older than v1.4.0 / app build without the feature)
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
	LastSeen *int64 `json:"last_seen_at"`
	At       int64  `json:"at"`
}

// AppRefreshMinBuild is the first app build that reports revisions (1.4.0).
const AppRefreshMinBuild = 1_004_000

// OfflineAfter: a device not seen for this long counts as offline.
const OfflineAfter = 30 * time.Minute

// AppRefreshStatus lists every active app device's state for the current
// revision and the counts per status.
func (s *Store) AppRefreshStatus(ctx context.Context) (AppRefreshRev, map[string]int, []AppRefreshDevice, error) {
	rev := s.AppRefreshRevision(ctx)
	counts := map[string]int{"applied": 0, "received": 0, "failed": 0, "prepared": 0, "offline": 0, "unsupported": 0}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.user_id, u.username, d.name, d.app_version, d.app_build, d.last_seen_at,
		d.cfg_rev_received, d.cfg_rev_applied, d.cfg_rev_error, d.cfg_rev_at, d.cfg_rev_wanted
		FROM app_devices d JOIN users u ON u.id=d.user_id
		WHERE d.revoked_at IS NULL AND d.kind='app' ORDER BY u.username, d.id`)
	if err != nil {
		return rev, counts, nil, err
	}
	defer rows.Close()
	var out []AppRefreshDevice
	now := s.now()
	for rows.Next() {
		var d AppRefreshDevice
		var build int
		var recv, appl, wanted int64
		if err := rows.Scan(&d.DeviceID, &d.UserID, &d.Username, &d.Name, &d.AppVersion, &build, &d.LastSeen, &recv, &appl, &d.Error, &d.At, &wanted); err != nil {
			return rev, counts, nil, err
		}
		target := rev.Rev
		if wanted > target {
			target = wanted // v1.8.0: a retry for this user
		}
		switch {
		case target > 0 && appl >= target:
			d.Status, d.Error = "applied", ""
		case build > 0 && build < AppRefreshMinBuild:
			d.Status = "unsupported"
		case target > 0 && d.Error != "" && recv >= target:
			d.Status = "failed"
		case target > 0 && recv >= target:
			d.Status = "received"
		case d.LastSeen == nil || now-*d.LastSeen > int64(OfflineAfter.Seconds()):
			d.Status = "offline"
		default:
			d.Status = "prepared"
		}
		if d.Status != "failed" {
			d.Error = ""
		}
		counts[d.Status]++
		out = append(out, d)
	}
	return rev, counts, out, rows.Err()
}
