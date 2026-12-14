package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/apk"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

// APK downloads (v1.3.0, docs/app.md §Downloads).
//
// Counting: a download is a ticket. The subscription page's button POSTs
// for a ticket (reloading the page counts nothing) and the browser follows
// to the ticket's URL. The first GET of a ticket charges the daily counters
// in one transaction (store.CountDownload); HEAD, range and resumed requests
// of the same ticket are free while it is valid (30 minutes). Parallel
// requests with different tickets cannot pass a limit (SQLite serializes the
// check-and-increment). The file is built once per release (stamped with
// this panel's address) and served from disk with http.ServeContent.

const (
	ticketTTL     = 30 * 60
	browserCookie = "vdl"
)

var ticketRe = regexp.MustCompile(`^[A-Za-z0-9_-]{32,64}$`)

func (s *Server) appDir() string {
	base := filepath.Dir(s.Paths.DBPath)
	if s.Paths.DBPath == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "app")
}

// releasePath is where a release's original APK is stored.
func (s *Server) releasePath(sha string) string {
	return filepath.Join(s.appDir(), "releases", sha+".apk")
}

// appBase is the address the app talks to (subscription domain first:
// users already reach it).
func (s *Server) appBase(ctx context.Context, r *http.Request) string {
	host := s.S.Setting(ctx, store.SetSubDomain)
	if host == "" {
		host = s.S.Setting(ctx, store.SetPanelDomain)
	}
	if host == "" {
		host = r.Host
	}
	port := s.S.Setting(ctx, store.SetPanelPort)
	base := "https://" + host
	if port != "" && port != "443" && !strings.Contains(host, ":") {
		base += ":" + port
	}
	return base
}

// appBases lists the official app addresses: the subscription domain and
// the panel domain (as https base URLs, same port rules as appBase).
func (s *Server) appBases(ctx context.Context, r *http.Request) []string {
	out := []string{s.appBase(ctx, r)}
	if d := s.S.Setting(ctx, store.SetPanelDomain); d != "" {
		base := "https://" + d
		if port := s.S.Setting(ctx, store.SetPanelPort); port != "" && port != "443" && !strings.Contains(d, ":") {
			base += ":" + port
		}
		if base != out[0] {
			out = append(out, base)
		}
	}
	return out
}

// stampMu serializes building stamped files.
var stampMu sync.Mutex

// servedFile returns the stamped APK of a release for this panel (built
// once, cached by release sha and stamp).
// originalFile returns the stored release APK after checking its sha256.
func (s *Server) originalFile(rel *store.AppRelease) (string, error) {
	p := s.releasePath(rel.SHA256)
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != rel.SHA256 {
		return "", errors.New("stored APK does not match its release sha256")
	}
	return p, nil
}

func (s *Server) servedFile(ctx context.Context, r *http.Request, rel *store.AppRelease) (string, error) {
	payload, _ := json.Marshal(map[string]any{"v": 1, "panel": s.appBase(ctx, r), "api": "/api/app/v1", "name": s.S.AppSettings(ctx).AppName})
	h := sha256.Sum256(payload)
	out := filepath.Join(s.appDir(), "stamped", rel.SHA256+"-"+hex.EncodeToString(h[:6])+".apk")
	if _, err := os.Stat(out); err == nil {
		return out, nil
	}
	stampMu.Lock()
	defer stampMu.Unlock()
	if _, err := os.Stat(out); err == nil {
		return out, nil
	}
	orig, err := os.ReadFile(s.releasePath(rel.SHA256))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(orig)
	if hex.EncodeToString(sum[:]) != rel.SHA256 {
		return "", errors.New("stored APK does not match its release sha256")
	}
	b, err := apk.Stamp(orig, payload)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return "", err
	}
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return "", err
	}
	// old stamped files of other releases/addresses are dropped
	if old, _ := filepath.Glob(filepath.Join(filepath.Dir(out), "*.apk")); len(old) > 8 {
		for _, f := range old {
			os.Remove(f)
		}
	}
	return out, os.Rename(tmp, out)
}

// downloadSlots bounds concurrent APK downloads panel-wide.
type downloadSlots struct {
	mu  sync.Mutex
	n   int
	max int
}

func (d *downloadSlots) acquire(max int) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.n >= max {
		return false
	}
	d.n++
	return true
}

func (d *downloadSlots) release() {
	d.mu.Lock()
	d.n--
	d.mu.Unlock()
}

var appSlots downloadSlots

// throttled limits the bytes per second written to w.
type throttled struct {
	http.ResponseWriter
	rate  int // bytes/s
	start time.Time
	n     int64
}

func (t *throttled) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 16<<10 {
			chunk = chunk[:16<<10]
		}
		k, err := t.ResponseWriter.Write(chunk)
		written += k
		t.n += int64(k)
		if err != nil {
			return written, err
		}
		p = p[k:]
		if want := time.Duration(float64(t.n) / float64(t.rate) * float64(time.Second)); want > time.Since(t.start) {
			time.Sleep(want - time.Since(t.start))
		}
	}
	return written, nil
}

func newTicket() (plain, hash string) {
	b := make([]byte, 24)
	rand.Read(b)
	plain = base64.RawURLEncoding.EncodeToString(b) + base64.RawURLEncoding.EncodeToString(b[:6])
	h := sha256.Sum256([]byte(plain))
	return plain, hex.EncodeToString(h[:])
}

func ticketHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// browserID returns the first-party download cookie id (set when missing).
func browserID(w http.ResponseWriter, r *http.Request, path string) string {
	if c, err := r.Cookie(browserCookie); err == nil && len(c.Value) == 32 {
		if _, err := hex.DecodeString(c.Value); err == nil {
			return c.Value
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	v := hex.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: v, Path: path, MaxAge: 400 * 86400, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	return v
}

// subAppCSRF binds the download form to the subscription token.
func (s *Server) subAppCSRF(tok string) string {
	return s.subCSRF("app-dl:" + tok)
}

// subApp handles {sub}/{token}/app/... of the subscription page:
// POST app/ticket → 303 to app/get/<ticket>; GET|HEAD app/get/<ticket>.
func (s *Server) subApp(w http.ResponseWriter, r *http.Request, prefix string, u *store.User, parts []string) {
	ctx := r.Context()
	set := s.S.AppSettings(ctx)
	acc, _ := s.S.GetAppAccess(ctx, u.ID, false)
	if !set.Enabled || !set.DownloadEnabled || acc == nil || !acc.AppEnabled {
		http.Error(w, "app download is disabled", http.StatusForbidden)
		return
	}
	switch {
	case len(parts) == 3 && parts[2] == "ticket":
		if r.Method != http.MethodPost || r.FormValue("csrf") != s.subAppCSRF(u.SubToken) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		rel, err := s.S.ActiveAppRelease(ctx, "direct")
		if err != nil {
			http.Error(w, "no app release is published yet", http.StatusNotFound)
			return
		}
		br := browserID(w, r, prefix)
		st := s.S.DownloadStatus(ctx, u.ID, clientIP(r), br)
		if st.Remaining == 0 {
			s.S.AppEvent(ctx, "download.limit", u.ID, 0, clientIP(r), "daily limit")
			s.subAppLimitPage(w, prefix, u, st)
			return
		}
		if !s.limiter.allow("dlticket:"+strconv.FormatInt(u.ID, 10), 20, time.Hour) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		plain, hash := newTicket()
		if err := s.S.NewDownloadTicket(ctx, hash, u.ID, rel.ID, clientIP(r), br, ticketTTL); err != nil {
			http.Error(w, "error", 500)
			return
		}
		http.Redirect(w, r, prefix+"/"+u.SubToken+"/app/get/"+plain+"/"+apkFileName(rel), http.StatusSeeOther)
	case len(parts) >= 4 && parts[2] == "get" && ticketRe.MatchString(parts[3]):
		s.serveTicket(w, r, parts[3], true)
	default:
		http.NotFound(w, r)
	}
}

func apkFileName(rel *store.AppRelease) string {
	v := regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(rel.VersionName, "")
	return "Vaslid-VPN-" + v + ".apk"
}

// serveTicket serves the APK of a ticket. limited: subscription page
// downloads (daily counters); app update downloads are counted for the
// statistics only (limited per device by the ticket endpoint).
func (s *Server) serveTicket(w http.ResponseWriter, r *http.Request, plain string, limited bool) {
	ctx := r.Context()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	hash := ticketHash(plain)
	t, err := s.S.GetDownloadTicket(ctx, hash)
	if err != nil || time.Now().Unix() >= t.ExpiresAt {
		http.Error(w, "this download link expired; open the subscription page and press download again", http.StatusGone)
		return
	}
	rel, err := s.S.GetAppRelease(ctx, t.ReleaseID)
	if err != nil {
		http.Error(w, "release removed", http.StatusGone)
		return
	}
	set := s.S.AppSettings(ctx)
	if r.Method == http.MethodGet && !t.Counted {
		if limited {
			if err := s.S.CountDownload(ctx, hash); err != nil {
				if errors.Is(err, store.ErrDownloadLimit) {
					s.S.AppEvent(ctx, "download.limit", t.UserID, 0, clientIP(r), "daily limit (parallel)")
					http.Error(w, "daily download limit reached", http.StatusTooManyRequests)
					return
				}
				http.Error(w, "download link invalid", http.StatusGone)
				return
			}
			s.S.AppEvent(ctx, "download.start", t.UserID, 0, clientIP(r), rel.VersionName)
		}
	}
	// subscription-page downloads carry the panel stamp; app updates get the
	// release file itself: the installed app knows its panel, and it checks
	// the sha256 the update ticket promised (the release's own)
	file, err := s.originalFile(rel)
	if limited {
		file, err = s.servedFile(ctx, r, rel)
	}
	if err != nil {
		s.Log.Error("app download", "err", err)
		s.S.AppEvent(ctx, "download.error", t.UserID, 0, clientIP(r), err.Error())
		http.Error(w, "file unavailable", 500)
		return
	}
	if !appSlots.acquire(set.DownloadConcurrent) {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "server busy: too many downloads, try again in a minute", http.StatusServiceUnavailable)
		return
	}
	defer appSlots.release()
	f, err := os.Open(file)
	if err != nil {
		http.Error(w, "file unavailable", 500)
		return
	}
	defer f.Close()
	fi, _ := f.Stat()
	w.Header().Set("Content-Type", "application/vnd.android.package-archive")
	w.Header().Set("Content-Disposition", `attachment; filename="`+apkFileName(rel)+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var out http.ResponseWriter = w
	if set.DownloadRateKBps > 0 {
		out = &throttled{ResponseWriter: w, rate: set.DownloadRateKBps * 1024, start: time.Now()}
	}
	cw := &countingWriter{ResponseWriter: out}
	http.ServeContent(cw, r, apkFileName(rel), fi.ModTime(), f)
	if cw.n > 0 {
		s.S.AddTicketBytes(ctx, hash, cw.n)
	}
}

type countingWriter struct {
	http.ResponseWriter
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	k, err := c.ResponseWriter.Write(p)
	c.n += int64(k)
	return k, err
}

func (s *Server) subAppLimitPage(w http.ResponseWriter, prefix string, u *store.User, st store.DownloadUsage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	reset := time.Unix(st.ResetAt, 0).UTC().Format("2006-01-02 15:04 UTC")
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Vaslid</title>
<body style="font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;line-height:1.8">
<p dir="rtl">سقف دانلود روزانه اپلیکیشن برای این اشتراک پر شده است. شمارنده در %s دوباره صفر می‌شود.</p>
<p>The daily download limit of the app for this subscription is reached. It resets at %s.</p>
<p><a href="%s/%s">← back</a></p></body>`, reset, reset, prefix, u.SubToken)
}

// appUpdateTicket gives the app a download URL for the active release of
// its flavor (direct channel only; Play builds update through Play).
func (s *Server) appUpdateTicket(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := appDevice(r)
	if d.Flavor == "play" {
		appErr(w, 400, "play_flavor", "این نسخه از طریق Google Play به‌روز می‌شود", "this build updates through Google Play")
		return
	}
	rel, err := s.S.ActiveAppRelease(ctx, "direct")
	if err != nil {
		appErr(w, 404, "no_release", "نسخه‌ای منتشر نشده است", "no release published")
		return
	}
	if !s.limiter.allow("appupd:"+strconv.FormatInt(d.ID, 10), 4, time.Hour) {
		appErr(w, 429, "rate_limited", "تعداد دانلود به‌روزرسانی امروز زیاد است", "too many update downloads today")
		return
	}
	plain, hash := newTicket()
	if err := s.S.NewDownloadTicket(ctx, hash, d.UserID, rel.ID, clientIP(r), "app:"+strconv.FormatInt(d.ID, 10), ticketTTL); err != nil {
		writeErr(w, err)
		return
	}
	s.S.AppEvent(ctx, "download.update", d.UserID, d.ID, clientIP(r), rel.VersionName)
	writeJSON(w, 200, map[string]any{"url": s.appBase(ctx, r) + "/api/app/v1/dl/" + plain, "sha256": rel.SHA256, "signer_sha256": rel.SignerSHA256,
		"version_code": rel.VersionCode, "version_name": rel.VersionName, "size": rel.Size, "expires_in": ticketTTL})
}

// appDownload serves an app update ticket (GET|HEAD /api/app/v1/dl/<t>).
func (s *Server) appDownload(w http.ResponseWriter, r *http.Request) {
	t := r.PathValue("ticket")
	if !ticketRe.MatchString(t) {
		http.NotFound(w, r)
		return
	}
	s.serveTicket(w, r, t, false)
}

// ---- admin: releases ----

// releasePackage is the package an uploaded APK must have (tests use the
// fixture's).
var releasePackage = AppPackage

// maxAPK bounds uploads.
const maxAPK = 300 << 20

// addRelease stores an uploaded APK as a new (inactive) release.
func (s *Server) addRelease(ctx context.Context, data []byte, flavor, notesFa, notesEn string, mandatory bool) (*store.AppRelease, error) {
	info, err := apk.InspectBytes(data)
	if err != nil {
		return nil, &store.ValidationError{Msg: "فایل APK معتبر نیست: " + err.Error()}
	}
	if info.Package != releasePackage {
		return nil, &store.ValidationError{Msg: "این APK مربوط به اپلیکیشن Vaslid نیست (" + info.Package + ")"}
	}
	if flavor != "direct" && flavor != "play" {
		flavor = "direct"
	}
	if err := os.MkdirAll(filepath.Join(s.appDir(), "releases"), 0o755); err != nil {
		return nil, err
	}
	p := s.releasePath(info.SHA256)
	if err := os.WriteFile(p+".tmp", data, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return nil, err
	}
	rel := &store.AppRelease{VersionName: info.VersionName, VersionCode: info.VersionCode, Flavor: flavor, SHA256: info.SHA256, Size: info.Size,
		SignerSHA256: info.SignerSHA256, MinSDK: info.MinSDK, NotesFa: notesFa, NotesEn: notesEn, FileName: filepath.Base(p), Mandatory: mandatory}
	// a final release replaces its own pre-release (same version code):
	// remember the pre-release's file to remove it afterwards
	var replaced string
	if list, err := s.S.ListAppReleases(ctx); err == nil {
		for _, old := range list {
			if old.Flavor == flavor && old.VersionCode == info.VersionCode && old.FileName != rel.FileName {
				replaced = old.FileName
			}
		}
	}
	if err := s.S.AddAppRelease(ctx, rel); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, &store.ValidationError{Msg: "این نسخه (version code) قبلاً بارگذاری شده است"}
		}
		return nil, err
	}
	if replaced != "" && replaced == filepath.Base(replaced) {
		os.Remove(filepath.Join(s.appDir(), "releases", replaced))
	}
	return rel, nil
}

func (s *Server) apiAppReleases(w http.ResponseWriter, r *http.Request) {
	list, err := s.S.ListAppReleases(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	// APK files are not part of backups (size): after a restore or
	// migration a release may have no file until it is uploaded again
	type row struct {
		*store.AppRelease
		FilePresent bool `json:"file_present"`
	}
	out := make([]row, 0, len(list))
	for _, rel := range list {
		_, err := os.Stat(s.releasePath(rel.SHA256))
		out = append(out, row{rel, err == nil})
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiAppReleaseUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAPK+1<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		badRequest(w, "فایل بزرگ‌تر از حد مجاز است یا ناقص ارسال شد")
		return
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		badRequest(w, "فایل APK انتخاب نشده است")
		return
	}
	defer f.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(f, maxAPK+1)); err != nil || buf.Len() > maxAPK {
		badRequest(w, "فایل بزرگ‌تر از حد مجاز است")
		return
	}
	rel, err := s.addRelease(r.Context(), buf.Bytes(), r.FormValue("flavor"), r.FormValue("notes_fa"), r.FormValue("notes_en"), r.FormValue("mandatory") == "1")
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_release_upload", rel.VersionName, fmt.Sprintf("code %d sha256 %s signer %s", rel.VersionCode, rel.SHA256, rel.SignerSHA256))
	writeJSON(w, 200, rel)
}

func (s *Server) apiAppReleaseActivate(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in struct {
		Mandatory bool `json:"mandatory"`
	}
	decode(r, &in)
	if err := s.S.ActivateAppRelease(r.Context(), id, in.Mandatory); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_release_activate", strconv.FormatInt(id, 10), fmt.Sprintf("mandatory=%v", in.Mandatory))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) apiAppReleaseDelete(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	rel, err := s.S.GetAppRelease(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if _, err := s.S.DeleteAppRelease(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	os.Remove(s.releasePath(rel.SHA256))
	s.audit(r, "app_release_delete", rel.VersionName, rel.SHA256)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// pageAppSection is the Vaslid app card of a user's subscription page (nil
// when the app is disabled for the panel or the user).
func (s *Server) pageAppSection(w http.ResponseWriter, r *http.Request, prefix string, u *store.User) *subscription.AppSection {
	ctx := r.Context()
	set := s.S.AppSettings(ctx)
	if !set.Enabled {
		return nil
	}
	if set.AutoCode {
		s.S.EnsureLoginCode(ctx, u.ID)
	}
	acc, err := s.S.GetAppAccess(ctx, u.ID, true)
	if err != nil || !acc.AppEnabled {
		return nil
	}
	a := &subscription.AppSection{CSRF: s.subAppCSRF(u.SubToken), Remaining: -1}
	if acc.HasCode && acc.EffVisible && acc.CodeEnabled && !acc.Expired {
		a.Code = acc.Code
		a.PairURL = template.URL("vaslid://pair?panel=" + url.QueryEscape(s.appBase(ctx, r)) + "&code=" + url.QueryEscape(acc.Code))
	}
	if rel, err := s.S.ActiveAppRelease(ctx, "direct"); err == nil && set.DownloadEnabled {
		if _, err := os.Stat(s.releasePath(rel.SHA256)); err == nil {
			st := s.S.DownloadStatus(ctx, u.ID, clientIP(r), browserID(w, r, prefix))
			a.Download, a.Version, a.Remaining = true, rel.VersionName, st.Remaining
			a.Size = fmt.Sprintf("%.1f MiB", float64(rel.Size)/(1<<20))
			a.ResetAt = time.Unix(st.ResetAt, 0).UTC().Format("2006-01-02 15:04 UTC")
		}
	}
	if a.Code == "" && !a.Download {
		return nil
	}
	return a
}

// appReleaseFileOK: the release's APK is on disk with the announced size
// (a forced update must point at a file the app can really download).
func (s *Server) appReleaseFileOK(_ context.Context, rel *store.AppRelease) bool {
	st, err := os.Stat(s.releasePath(rel.SHA256))
	return err == nil && st.Mode().IsRegular() && (rel.Size == 0 || st.Size() == rel.Size)
}
