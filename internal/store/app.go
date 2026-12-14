package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"
)

// Vaslid VPN app (v1.3.0): settings, login codes, devices and tokens.
// Design: docs/app.md. Nothing here logs or returns a code or a token in
// plain text except to the caller that must show it.

// ---- settings ----

// SetAppSettings holds AppSettings as JSON; SetAppCodeKey the sealed HMAC
// key of login codes (never returned by the API).
const (
	SetAppSettings = "app_settings"
	SetAppCodeKey  = "app_code_key"
)

// AppSettings is the panel-wide app configuration (App Management page).
// Every field has a safe default and a validated range.
type AppSettings struct {
	Version         int    `json:"version"` // bumped on every save (remote settings)
	Enabled         bool   `json:"enabled"`
	AppName         string `json:"app_name"`
	DownloadEnabled bool   `json:"download_enabled"`
	// APK downloads per user and day, and per (user, IP) / (user, browser)
	// per day; 0 = unlimited.
	DownloadPerDay     int `json:"download_per_day"`
	DownloadPerIPDay   int `json:"download_per_ip_day"`
	DownloadPerBrowser int `json:"download_per_browser_day"`
	DownloadConcurrent int `json:"download_concurrent"` // whole panel
	DownloadRateKBps   int `json:"download_rate_kbps"`  // per download, 0 = unlimited
	// ResetTZ: the day boundary of the download counters (IANA name).
	ResetTZ string `json:"reset_tz"`
	// Defaults of the per-user policies (-1 in app_access = these).
	LoginLimit    int  `json:"login_limit"`   // successful code logins, 0 = unlimited
	MaxDevices    int  `json:"max_devices"`   // registered app devices, 0 = unlimited
	MaxSessions   int  `json:"max_sessions"`  // concurrent app connections, 0 = unlimited
	CodeVisible   bool `json:"code_visible"`  // show the code on the subscription page
	CodeTTLDays   int  `json:"code_ttl_days"` // 0 = no expiry
	AutoCode      bool `json:"auto_code"`     // give every user a code on first view
	MinVersion    int  `json:"min_version_code"`
	MockLocation  bool `json:"mock_location"` // feature visible in the app
	AutoReconnect bool `json:"auto_reconnect_default"`
	// Texts and branding (validated, no markup).
	MaintenanceFa string `json:"maintenance_fa"`
	MaintenanceEn string `json:"maintenance_en"`
	UpdateMsgFa   string `json:"update_msg_fa"`
	UpdateMsgEn   string `json:"update_msg_en"`
	WelcomeFa     string `json:"welcome_fa"`
	WelcomeEn     string `json:"welcome_en"`
	Support       string `json:"support"`
	HelpURL       string `json:"help_url"`
	PrimaryColor  string `json:"primary_color"`
	AccentColor   string `json:"accent_color"`
	// About (v1.5.0): the About section of the app's Account tab. The zero
	// value is the v1.4 section (every item shown, the app's own texts), so
	// settings saved by older panels need no migration.
	About AppAbout `json:"about"`
	// v1.6.0. HideExitIP: the app does not show the verified exit IP and
	// its place (display only: the app still checks the exit IP).
	HideExitIP bool `json:"hide_exit_ip"`
	// Legal: the operator's legal information, shown in the app's Legal
	// section next to the licenses (which always stay).
	Legal AppLegal `json:"legal"`
	// Texts: overrides of the app texts in AppTextKeys.
	Texts map[string]AppText `json:"texts"`
	// v1.7.0 (docs/v1.7.0-plan.md): when the app fetches again, its
	// popups, and whether it lists the endpoints it cannot use.
	Refresh AppRefresh `json:"refresh"`
	Popups  AppPopups  `json:"popups"`
	// HideUnsupported: the app does not list endpoints it cannot use
	// (default: listed, collapsed, each with its reason). Only endpoints
	// the app really cannot run: a supported one that fails is never
	// hidden this way.
	HideUnsupported bool `json:"hide_unsupported"`
	// HideServerAddress: the sign-in screen does not show the service
	// address when the app already has one (APK stamp, pairing link, last
	// sign-in); "change address" stays available.
	HideServerAddress bool `json:"hide_server_address"`
}

// AppLegal is the operator's part of the app's Legal section. The open
// source licenses, the source code offer and the license note are the
// app's and cannot be changed or hidden (GPLv2 strongSwan, MPL Xray-core).
type AppLegal struct {
	// v1.7.0 (X-19): Hidden removes the Legal section from the Account tab;
	// the licenses and the source offer stay in Settings → Legal (always
	// reachable: GPLv2 strongSwan, MPL Xray-core). Title*: the section's
	// heading ("" = the app's own); Privacy/Terms labels; Order: the order
	// of the items (operator, privacy, terms, notice, licenses).
	Hidden     bool     `json:"hidden"`
	TitleFa    string   `json:"title_fa"`
	TitleEn    string   `json:"title_en"`
	PrivacyFa  string   `json:"privacy_label_fa"`
	PrivacyEn  string   `json:"privacy_label_en"`
	TermsFa    string   `json:"terms_label_fa"`
	TermsEn    string   `json:"terms_label_en"`
	Order      []string `json:"order,omitempty"`
	OperatorFa string   `json:"operator_fa"` // who runs the service
	OperatorEn string   `json:"operator_en"`
	PrivacyURL string   `json:"privacy_url"` // https://
	TermsURL   string   `json:"terms_url"`   // https://
	NoticeFa   string   `json:"notice_fa"`   // operator notice, plain text
	NoticeEn   string   `json:"notice_en"`
	// v1.8.0: HideShortcut also removes the "Legal and licences" button
	// that replaces a hidden section in the Account tab (the app's menu →
	// Legal keeps everything reachable). Desc*: an optional line under the
	// heading. Licenses*/Source*: names of the open-source licences and the
	// official source code items. Links: extra operator links (item
	// "links"). Off: optional items switched off in the Account section
	// ("licenses" too: the menu's Legal page always lists them).
	HideShortcut bool        `json:"hide_shortcut"`
	DescFa       string      `json:"desc_fa"`
	DescEn       string      `json:"desc_en"`
	LicensesFa   string      `json:"licenses_label_fa"`
	LicensesEn   string      `json:"licenses_label_en"`
	SourceFa     string      `json:"source_label_fa"`
	SourceEn     string      `json:"source_label_en"`
	Links        []LegalLink `json:"links,omitempty"`
	Off          []string    `json:"off,omitempty"`
}

// LegalLink is one extra link of the Legal section (v1.8.0).
type LegalLink struct {
	LabelFa string `json:"label_fa"`
	LabelEn string `json:"label_en"`
	URL     string `json:"url"`
}

// LegalItems are the items of the Legal section, in the default order.
var LegalItems = []string{"operator", "privacy", "terms", "notice", "links", "licenses"}

// maxLegalLinks bounds the extra links.
const maxLegalLinks = 5

// httpsURL: an https link of at most 300 bytes without characters that
// could break out of an attribute or a URI.
func httpsURL(u string) bool {
	return strings.HasPrefix(strings.ToLower(u), "https://") && len(u) > 8 && len(u) <= 300 && !strings.ContainsAny(u, " <>\"'\\")
}

func (l *AppLegal) validate() error {
	bad := func(m string) error { return &ValidationError{Msg: m} }
	for _, p := range []*string{&l.TitleFa, &l.TitleEn, &l.PrivacyFa, &l.PrivacyEn, &l.TermsFa, &l.TermsEn, &l.LicensesFa, &l.LicensesEn, &l.SourceFa, &l.SourceEn} {
		*p = strings.TrimSpace(*p)
		if len([]rune(*p)) > 60 || strings.ContainsAny(*p, "<>\r\n") || hasFormatChars(*p) {
			return bad("عنوان‌های بخش حقوقی حداکثر ۶۰ نویسه، یک خط و بدون < > باشند")
		}
	}
	if len(l.Order) > 0 {
		seen := map[string]bool{}
		for _, it := range l.Order {
			ok := false
			for _, k := range LegalItems {
				ok = ok || k == it
			}
			if !ok || seen[it] {
				return bad("ترتیب بخش حقوقی نامعتبر است")
			}
			seen[it] = true
		}
		// items left out keep their default place at the end
		for _, k := range LegalItems {
			if !seen[k] {
				l.Order = append(l.Order, k)
			}
		}
	}
	for _, p := range []*string{&l.OperatorFa, &l.OperatorEn} {
		*p = strings.TrimSpace(*p)
		if len([]rune(*p)) > 80 || strings.ContainsAny(*p, "<>\r\n") {
			return bad("نام ارائه‌دهنده حداکثر ۸۰ نویسه، یک خط و بدون < > باشد")
		}
	}
	for _, p := range []*string{&l.NoticeFa, &l.NoticeEn} {
		*p = strings.TrimSpace(*p)
		if len([]rune(*p)) > 2000 || strings.ContainsAny(*p, "<>") {
			return bad("متن حقوقی حداکثر ۲۰۰۰ نویسه و بدون < > باشد")
		}
	}
	for _, p := range []*string{&l.PrivacyURL, &l.TermsURL} {
		*p = strings.TrimSpace(*p)
		if *p != "" && !httpsURL(*p) {
			return bad("لینک حریم خصوصی و شرایط استفاده باید با https:// شروع شود")
		}
	}
	for _, p := range []*string{&l.DescFa, &l.DescEn} {
		*p = strings.TrimSpace(*p)
		if len([]rune(*p)) > 300 || strings.ContainsAny(*p, "<>") || hasFormatChars(*p) {
			return bad("توضیح بخش حقوقی حداکثر ۳۰۰ نویسه و بدون < > باشد")
		}
	}
	if len(l.Links) > maxLegalLinks {
		return bad("حداکثر ۵ پیوند اضافه مجاز است")
	}
	for i := range l.Links {
		k := &l.Links[i]
		k.LabelFa, k.LabelEn, k.URL = strings.TrimSpace(k.LabelFa), strings.TrimSpace(k.LabelEn), strings.TrimSpace(k.URL)
		for _, x := range []string{k.LabelFa, k.LabelEn} {
			if len([]rune(x)) > 60 || strings.ContainsAny(x, "<>\r\n") || hasFormatChars(x) {
				return bad("نام پیوند حداکثر ۶۰ نویسه، یک خط و بدون < > باشد")
			}
		}
		if (k.LabelFa == "" && k.LabelEn == "") || !httpsURL(k.URL) {
			return bad("هر پیوند اضافه یک نام و یک نشانی https:// لازم دارد")
		}
	}
	seenOff := map[string]bool{}
	off := l.Off[:0]
	for _, it := range l.Off {
		ok := false
		for _, k := range LegalItems {
			ok = ok || k == it
		}
		if !ok {
			return bad("مورد خاموش بخش حقوقی نامعتبر است")
		}
		if !seenOff[it] {
			seenOff[it] = true
			off = append(off, it)
		}
	}
	l.Off = off
	return nil
}

// AppAbout customizes the app's About section. The licenses and the
// source code offer (the strongSwan helper is GPLv2) cannot be hidden: the
// app always keeps them in its Legal section; Hide* removes only the
// shortcuts from About.
type AppAbout struct {
	Hidden       bool   `json:"hidden"` // the whole About section
	HideTitle    bool   `json:"hide_title"`
	HideVersion  bool   `json:"hide_version"`
	HideBrand    bool   `json:"hide_brand"`
	HideWebsite  bool   `json:"hide_website"`
	HideSupport  bool   `json:"hide_support"`
	HideSource   bool   `json:"hide_source"`
	HideLicenses bool   `json:"hide_licenses"`
	TitleFa      string `json:"title_fa"` // "" = the app's own
	TitleEn      string `json:"title_en"`
	BrandFa      string `json:"brand_fa"` // "" = the app's own text
	BrandEn      string `json:"brand_en"`
	WebsiteURL   string `json:"website_url"` // https://
	WebsiteFa    string `json:"website_label_fa"`
	WebsiteEn    string `json:"website_label_en"`
	SupportURL   string `json:"support_url"` // https://, tg:// or mailto:
	SupportFa    string `json:"support_label_fa"`
	SupportEn    string `json:"support_label_en"`
	SourceURL    string `json:"source_url"` // "" = the app's repository
}

func (a *AppAbout) validate() error {
	bad := func(m string) error { return &ValidationError{Msg: m} }
	for _, p := range []*string{&a.TitleFa, &a.TitleEn, &a.WebsiteFa, &a.WebsiteEn, &a.SupportFa, &a.SupportEn} {
		*p = strings.TrimSpace(*p)
		if len([]rune(*p)) > 60 || strings.ContainsAny(*p, "<>\r\n") {
			return bad("عنوان‌های بخش «درباره» حداکثر ۶۰ نویسه، یک خط و بدون < > باشند")
		}
	}
	for _, p := range []*string{&a.BrandFa, &a.BrandEn} {
		*p = strings.TrimSpace(*p)
		if len([]rune(*p)) > 500 || strings.ContainsAny(*p, "<>") {
			return bad("متن برند حداکثر ۵۰۰ نویسه و بدون < > باشد")
		}
	}
	link := func(p *string, schemes ...string) bool {
		*p = strings.TrimSpace(*p)
		if *p == "" {
			return true
		}
		if len(*p) > 300 || strings.ContainsAny(*p, " <>\"'\\") {
			return false
		}
		for _, sc := range schemes {
			if strings.HasPrefix(strings.ToLower(*p), sc) && len(*p) > len(sc) {
				return true
			}
		}
		return false
	}
	if !link(&a.WebsiteURL, "https://") || !link(&a.SourceURL, "https://") {
		return bad("لینک وب‌سایت و کد منبع باید با https:// شروع شود")
	}
	if !link(&a.SupportURL, "https://", "tg://", "mailto:") {
		return bad("لینک پشتیبانی باید با https://، tg:// یا mailto: شروع شود")
	}
	return nil
}

// DefaultAppSettings are used until the admin saves the page.
func DefaultAppSettings() AppSettings {
	return AppSettings{Version: 1, Enabled: true, AppName: "Vaslid VPN", DownloadEnabled: true,
		DownloadPerDay: 2, DownloadPerIPDay: 0, DownloadPerBrowser: 0, DownloadConcurrent: 8, DownloadRateKBps: 0,
		ResetTZ: "UTC", LoginLimit: 5, MaxDevices: 3, MaxSessions: 0, CodeVisible: true, CodeTTLDays: 0,
		AutoCode: true, MockLocation: true, AutoReconnect: true, PrimaryColor: "#0E9F6E", AccentColor: "#2563EB"}
}

var colorOK = func(s string) bool {
	if len(s) != 7 || s[0] != '#' {
		return false
	}
	_, err := hex.DecodeString(s[1:])
	return err == nil
}

// Validate checks ranges and normalizes texts.
func (a *AppSettings) Validate() error {
	bad := func(m string) error { return &ValidationError{Msg: m} }
	a.AppName = strings.TrimSpace(a.AppName)
	if a.AppName == "" || len([]rune(a.AppName)) > 40 {
		return bad("نام اپلیکیشن ۱ تا ۴۰ نویسه باشد")
	}
	for _, v := range []int{a.DownloadPerDay, a.DownloadPerIPDay, a.DownloadPerBrowser} {
		if v < 0 || v > 1000 {
			return bad("محدودیت دانلود باید بین ۰ تا ۱۰۰۰ باشد")
		}
	}
	if a.DownloadConcurrent < 1 || a.DownloadConcurrent > 500 {
		return bad("حداکثر دانلود هم‌زمان باید بین ۱ تا ۵۰۰ باشد")
	}
	if a.DownloadRateKBps < 0 || a.DownloadRateKBps > 1<<20 {
		return bad("سرعت دانلود نامعتبر است")
	}
	if _, err := time.LoadLocation(a.ResetTZ); err != nil || a.ResetTZ == "" {
		return bad("منطقه زمانی نامعتبر است")
	}
	for _, v := range []int{a.LoginLimit, a.MaxDevices, a.MaxSessions} {
		if v < 0 || v > 10000 {
			return bad("محدودیت‌ها باید بین ۰ (نامحدود) تا ۱۰۰۰۰ باشند")
		}
	}
	if a.CodeTTLDays < 0 || a.CodeTTLDays > 3650 || a.MinVersion < 0 {
		return bad("مقدار نامعتبر است")
	}
	for _, p := range []*string{&a.MaintenanceFa, &a.MaintenanceEn, &a.UpdateMsgFa, &a.UpdateMsgEn, &a.WelcomeFa, &a.WelcomeEn, &a.Support} {
		*p = strings.TrimSpace(*p)
		if len([]rune(*p)) > 500 || strings.ContainsAny(*p, "<>") {
			return bad("متن‌ها حداکثر ۵۰۰ نویسه و بدون < > باشند")
		}
	}
	a.HelpURL = strings.TrimSpace(a.HelpURL)
	if a.HelpURL != "" && (!strings.HasPrefix(a.HelpURL, "https://") || len(a.HelpURL) > 300 || strings.ContainsAny(a.HelpURL, " <>\"'")) {
		return bad("لینک راهنما باید با https:// شروع شود")
	}
	if !colorOK(a.PrimaryColor) || !colorOK(a.AccentColor) {
		return bad("رنگ باید به شکل #RRGGBB باشد")
	}
	if err := a.About.validate(); err != nil {
		return err
	}
	if err := a.Legal.validate(); err != nil {
		return err
	}
	t, err := validateTexts(a.Texts)
	if err != nil {
		return err
	}
	a.Texts = t
	if err := a.Refresh.validate(); err != nil {
		return err
	}
	return a.Popups.validate()
}

// AppSettings returns the saved settings or the defaults.
func (s *Store) AppSettings(ctx context.Context) AppSettings {
	a := DefaultAppSettings()
	if v := s.Setting(ctx, SetAppSettings); v != "" {
		var saved AppSettings
		if json.Unmarshal([]byte(v), &saved) == nil && saved.Validate() == nil {
			a = saved
		}
	}
	return a
}

// SaveAppSettings validates and stores the settings with a new version.
func (s *Store) SaveAppSettings(ctx context.Context, a AppSettings) (AppSettings, error) {
	if err := a.Validate(); err != nil {
		return a, err
	}
	old := s.AppSettings(ctx)
	keepPopupRevs(&old.Popups, &a.Popups)
	return s.saveAppSettingsRaw(ctx, a)
}

func (s *Store) saveAppSettingsRaw(ctx context.Context, a AppSettings) (AppSettings, error) {
	a.Version = s.AppSettings(ctx).Version + 1
	b, _ := json.Marshal(a)
	return a, s.SetSetting(ctx, SetAppSettings, string(b))
}

// ---- login codes ----

// CodeAlphabet has no 0/O, 1/I/L: 31 symbols, 31^6 ≈ 8.9e8 codes.
const CodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// CodeLen is the length of a login code.
const CodeLen = 6

// NewLoginCode returns a code from crypto/rand (uniform, no modulo bias).
func NewLoginCode() string {
	b := make([]byte, CodeLen)
	max := big.NewInt(int64(len(CodeAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic("crypto/rand: " + err.Error())
		}
		b[i] = CodeAlphabet[n.Int64()]
	}
	return string(b)
}

// NormalizeCode upper-cases and strips separators; "" when the input cannot
// be a code (wrong length or symbols). Look-alikes are mapped: O→0 is not a
// symbol, so O and 0 are refused rather than guessed.
func NormalizeCode(in string) string {
	r := strings.NewReplacer(" ", "", "-", "", "\t", "", "‌", "")
	c := strings.ToUpper(r.Replace(strings.TrimSpace(in)))
	// Persian/Arabic digits typed on a phone keyboard
	c = strings.Map(func(r rune) rune {
		switch {
		case r >= '۰' && r <= '۹':
			return '0' + (r - '۰')
		case r >= '٠' && r <= '٩':
			return '0' + (r - '٠')
		}
		return r
	}, c)
	if len(c) != CodeLen {
		return ""
	}
	for _, ch := range c {
		if !strings.ContainsRune(CodeAlphabet, ch) {
			return ""
		}
	}
	return c
}

// codeKey returns the HMAC key of login codes (created once, sealed).
func (s *Store) codeKey(ctx context.Context) ([]byte, error) {
	if v := s.Setting(ctx, SetAppCodeKey); v != "" {
		if k, err := base64.StdEncoding.DecodeString(s.open(v)); err == nil && len(k) == 32 {
			return k, nil
		}
		return nil, errors.New("app code key unreadable (master key changed?)")
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)`, SetAppCodeKey, s.seal(base64.StdEncoding.EncodeToString(k))); err != nil {
		return nil, err
	}
	return s.codeKey(ctx) // the stored one wins a race
}

// CodeHash is the lookup value of a normalized code.
func (s *Store) CodeHash(ctx context.Context, code string) (string, error) {
	k, err := s.codeKey(ctx)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte("vaslid-login-code:" + code))
	return hex.EncodeToString(m.Sum(nil)), nil
}

// AppAccess is a user's app access row (code shown only when asked).
type AppAccess struct {
	UserID        int64  `json:"user_id"`
	HasCode       bool   `json:"has_code"`
	Code          string `json:"code,omitempty"`
	CodeEnabled   bool   `json:"code_enabled"`
	CodeVisible   int    `json:"code_visible"` // -1 default, 0 hidden, 1 shown
	CodeExpiresAt *int64 `json:"code_expires_at"`
	CodeCreatedAt *int64 `json:"code_created_at"`
	LoginLimit    int    `json:"login_limit"`
	LoginCount    int    `json:"login_count"`
	MaxDevices    int    `json:"max_devices"`
	MaxSessions   int    `json:"max_sessions"`
	DownloadLimit int    `json:"download_limit"`
	AppEnabled    bool   `json:"app_enabled"`
	// effective values (defaults applied)
	EffLoginLimit  int  `json:"effective_login_limit"`
	EffMaxDevices  int  `json:"effective_max_devices"`
	EffMaxSessions int  `json:"effective_max_sessions"`
	EffVisible     bool `json:"effective_code_visible"`
	EffDownloads   int  `json:"effective_download_limit"`
	Devices        int  `json:"devices"` // active (not revoked) devices
	Expired        bool `json:"code_expired"`
}

func eff(v, def int) int {
	if v < 0 {
		return def
	}
	return v
}

// GetAppAccess returns the row (a default row when the user has none).
// withCode opens the sealed code.
func (s *Store) GetAppAccess(ctx context.Context, uid int64, withCode bool) (*AppAccess, error) {
	a := &AppAccess{UserID: uid, CodeEnabled: true, CodeVisible: -1, LoginLimit: -1, MaxDevices: -1, MaxSessions: -1, DownloadLimit: -1, AppEnabled: true}
	var hash sql.NullString
	var sealed string
	var en, app int
	err := s.DB.QueryRowContext(ctx, `SELECT code_hash, code_sealed, code_enabled, code_visible, code_expires_at, code_created_at, login_limit, login_count, max_devices, max_sessions, download_limit, app_enabled FROM app_access WHERE user_id=?`, uid).
		Scan(&hash, &sealed, &en, &a.CodeVisible, &a.CodeExpiresAt, &a.CodeCreatedAt, &a.LoginLimit, &a.LoginCount, &a.MaxDevices, &a.MaxSessions, &a.DownloadLimit, &app)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		a.HasCode, a.CodeEnabled, a.AppEnabled = hash.Valid, en == 1, app == 1
		if withCode && hash.Valid {
			a.Code = s.open(sealed)
		}
	} else if _, gerr := s.GetUser(ctx, uid); gerr != nil {
		return nil, gerr
	}
	set := s.AppSettings(ctx)
	a.EffLoginLimit, a.EffMaxDevices, a.EffMaxSessions, a.EffDownloads = eff(a.LoginLimit, set.LoginLimit), eff(a.MaxDevices, set.MaxDevices), eff(a.MaxSessions, set.MaxSessions), eff(a.DownloadLimit, set.DownloadPerDay)
	a.EffVisible = set.CodeVisible
	if a.CodeVisible >= 0 {
		a.EffVisible = a.CodeVisible == 1
	}
	a.Expired = a.CodeExpiresAt != nil && s.now() >= *a.CodeExpiresAt
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE user_id=? AND revoked_at IS NULL AND kind='app'`, uid).Scan(&a.Devices)
	return a, nil
}

func (s *Store) ensureAppAccess(ctx context.Context, tx *sql.Tx, uid int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO app_access(user_id, updated_at) SELECT ?, ? WHERE EXISTS(SELECT 1 FROM users WHERE id=?) ON CONFLICT(user_id) DO NOTHING`, uid, s.now(), uid)
	return err
}

// SetLoginCode sets a user's code: a new random one when code is "",
// otherwise the given one (normalized). The unique index on code_hash keeps
// codes distinct; a random collision is retried.
func (s *Store) SetLoginCode(ctx context.Context, uid int64, code string) (string, error) {
	random := code == ""
	if !random {
		code = NormalizeCode(code)
		if code == "" {
			return "", &ValidationError{Msg: "کد باید ۶ نویسه از حروف و اعداد مجاز باشد (بدون 0، O، 1، I و L)"}
		}
	}
	set := s.AppSettings(ctx)
	for try := 0; try < 8; try++ {
		if random {
			code = NewLoginCode()
		}
		h, err := s.CodeHash(ctx, code)
		if err != nil {
			return "", err
		}
		now := s.now()
		var exp any
		if set.CodeTTLDays > 0 {
			exp = now + int64(set.CodeTTLDays)*86400
		}
		err = s.Tx(ctx, func(tx *sql.Tx) error {
			if err := s.ensureAppAccess(ctx, tx, uid); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `UPDATE app_access SET code_hash=?, code_sealed=?, code_created_at=?, code_expires_at=?, code_enabled=1, updated_at=? WHERE user_id=?`, h, s.seal(code), now, exp, now, uid)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
			return nil
		})
		if err = mapErr(err); errors.Is(err, ErrConflict) {
			if random {
				continue
			}
			return "", &ValidationError{Msg: "این کد برای کاربر دیگری استفاده شده است"}
		}
		if err != nil {
			return "", err
		}
		return code, nil
	}
	return "", errors.New("no free login code after 8 tries")
}

// EnsureLoginCode gives a user a code when it has none (auto codes).
func (s *Store) EnsureLoginCode(ctx context.Context, uid int64) error {
	a, err := s.GetAppAccess(ctx, uid, false)
	if err != nil || a.HasCode {
		return err
	}
	_, err = s.SetLoginCode(ctx, uid, "")
	return err
}

// AppAccessPatch changes some fields of a user's app access (nil = keep).
type AppAccessPatch struct {
	CodeEnabled   *bool  `json:"code_enabled"`
	CodeVisible   *int   `json:"code_visible"`
	CodeExpiresAt *int64 `json:"code_expires_at"` // 0 = no expiry
	LoginLimit    *int   `json:"login_limit"`
	MaxDevices    *int   `json:"max_devices"`
	MaxSessions   *int   `json:"max_sessions"`
	DownloadLimit *int   `json:"download_limit"`
	AppEnabled    *bool  `json:"app_enabled"`
	ResetLogins   bool   `json:"reset_login_count"`
	RemoveCode    bool   `json:"remove_code"`
}

// PatchAppAccess applies p in one transaction.
func (s *Store) PatchAppAccess(ctx context.Context, uid int64, p AppAccessPatch) error {
	lim := func(v *int, name string) error {
		if v != nil && (*v < -1 || *v > 10000) {
			return &ValidationError{Msg: name + " باید بین -۱ (پیش‌فرض)، ۰ (نامحدود) و ۱۰۰۰۰ باشد"}
		}
		return nil
	}
	for _, c := range []struct {
		v *int
		n string
	}{{p.LoginLimit, "محدودیت ورود"}, {p.MaxDevices, "حداکثر دستگاه"}, {p.MaxSessions, "حداکثر اتصال هم‌زمان"}, {p.DownloadLimit, "محدودیت دانلود"}} {
		if err := lim(c.v, c.n); err != nil {
			return err
		}
	}
	if p.CodeVisible != nil && (*p.CodeVisible < -1 || *p.CodeVisible > 1) {
		return &ValidationError{Msg: "مقدار نمایش کد نامعتبر است"}
	}
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	return mapErr(s.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.ensureAppAccess(ctx, tx, uid); err != nil {
			return err
		}
		set := []string{"updated_at=?"}
		args := []any{s.now()}
		add := func(col string, v any) { set = append(set, col+"=?"); args = append(args, v) }
		if p.CodeEnabled != nil {
			add("code_enabled", b2i(*p.CodeEnabled))
		}
		if p.CodeVisible != nil {
			add("code_visible", *p.CodeVisible)
		}
		if p.CodeExpiresAt != nil {
			if *p.CodeExpiresAt == 0 {
				add("code_expires_at", nil)
			} else {
				add("code_expires_at", *p.CodeExpiresAt)
			}
		}
		for _, c := range []struct {
			col string
			v   *int
		}{{"login_limit", p.LoginLimit}, {"max_devices", p.MaxDevices}, {"max_sessions", p.MaxSessions}, {"download_limit", p.DownloadLimit}} {
			if c.v != nil {
				add(c.col, *c.v)
			}
		}
		if p.AppEnabled != nil {
			add("app_enabled", b2i(*p.AppEnabled))
		}
		if p.ResetLogins {
			add("login_count", 0)
		}
		if p.RemoveCode {
			add("code_hash", nil)
			add("code_sealed", "")
		}
		args = append(args, uid)
		res, err := tx.ExecContext(ctx, `UPDATE app_access SET `+strings.Join(set, ",")+` WHERE user_id=?`, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	}))
}

// ---- enrolment ----

// AppDevice is a registered app installation.
type AppDevice struct {
	ID             int64  `json:"id"`
	UserID         int64  `json:"user_id"`
	Username       string `json:"username,omitempty"`
	KeyID          string `json:"key_id"`
	PublicKey      string `json:"-"`
	Name           string `json:"name"`
	OSVersion      string `json:"os_version"`
	AppVersion     string `json:"app_version"`
	AppBuild       int    `json:"app_build"`
	Flavor         string `json:"flavor"`
	Confidence     string `json:"confidence"`
	Attestation    string `json:"attestation"`
	SessionVersion int    `json:"session_version"`
	CreatedAt      int64  `json:"created_at"`
	LastSeenAt     *int64 `json:"last_seen_at"`
	LastIP         string `json:"last_ip"`
	VPNState       string `json:"vpn_state"`
	VPNProtocol    string `json:"vpn_protocol"`
	VPNHostID      *int64 `json:"vpn_host_id"`
	VPNAt          *int64 `json:"vpn_at"`
	RevokedAt      *int64 `json:"revoked_at"`
	RevokeReason   string `json:"revoke_reason"`
	// Kind (v1.5.0): "app" (Vaslid VPN) or "external" (a client with its
	// own subscription link, CreateExternalDevice)
	Kind string `json:"kind"`
}

// EnrollInput is what the app sends with a login code.
type EnrollInput struct {
	Code        string
	KeyID       string
	PublicKey   string
	Name        string
	OSVersion   string
	AppVersion  string
	AppBuild    int
	Flavor      string
	Confidence  string
	Attestation string
	IP          string
}

// Enrollment errors. ErrCodeInvalid covers unknown, disabled, expired and
// removed codes alike (no enumeration).
var (
	ErrCodeInvalid     = errors.New("invalid code")
	ErrLoginLimit      = errors.New("login limit reached")
	ErrDeviceLimit     = errors.New("device limit reached")
	ErrAppDisabled     = errors.New("app access disabled")
	ErrAccountInactive = errors.New("account not usable")
	ErrKeyInUse        = errors.New("device key already enrolled")
)

func clipText(s string, n int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Enroll redeems a login code for a new device in one transaction: the
// code, the login limit and the device limit are checked and the count
// increased atomically (SQLite serializes writers), so parallel requests
// cannot pass a limit together.
func (s *Store) Enroll(ctx context.Context, in EnrollInput) (*AppDevice, error) {
	code := NormalizeCode(in.Code)
	if code == "" {
		return nil, ErrCodeInvalid
	}
	h, err := s.CodeHash(ctx, code)
	if err != nil {
		return nil, err
	}
	set := s.AppSettings(ctx)
	var dev *AppDevice
	err = s.Tx(ctx, func(tx *sql.Tx) error {
		var uid int64
		var en, app, limit, count, maxDev int
		var exp sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT user_id, code_enabled, app_enabled, login_limit, login_count, max_devices, code_expires_at FROM app_access WHERE code_hash=?`, h).
			Scan(&uid, &en, &app, &limit, &count, &maxDev, &exp)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrCodeInvalid
		}
		if err != nil {
			return err
		}
		now := s.now()
		if en != 1 || (exp.Valid && now >= exp.Int64) {
			return ErrCodeInvalid
		}
		if app != 1 || !set.Enabled {
			return ErrAppDisabled
		}
		var forced string
		if err := tx.QueryRowContext(ctx, `SELECT forced_status FROM users WHERE id=?`, uid).Scan(&forced); err != nil {
			return ErrCodeInvalid
		}
		if forced == StatusDisabled {
			return ErrAccountInactive
		}
		if l := eff(limit, set.LoginLimit); l > 0 && count >= l {
			return ErrLoginLimit
		}
		var active int
		tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE user_id=? AND revoked_at IS NULL AND kind='app'`, uid).Scan(&active)
		if m := eff(maxDev, set.MaxDevices); m > 0 && active >= m {
			return ErrDeviceLimit
		}
		var dup int
		tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE key_id=?`, in.KeyID).Scan(&dup)
		if dup > 0 {
			return ErrKeyInUse
		}
		name := clipText(in.Name, 60)
		if name == "" {
			name = "Android"
		}
		conf := in.Confidence
		switch conf {
		case "strongbox", "tee", "software":
		default:
			conf = "software"
		}
		vu, vs, wpriv, wpub := s.newDeviceCredCols() // the device's own VPN credentials (W-16)
		res, err := tx.ExecContext(ctx, `INSERT INTO app_devices(user_id, key_id, public_key, name, os_version, app_version, app_build, flavor, confidence, attestation, created_at, last_seen_at, last_ip, vpn_uuid, vpn_secret, wg_private_key, wg_public_key)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, uid, in.KeyID, in.PublicKey, name, clipText(in.OSVersion, 40), clipText(in.AppVersion, 40), in.AppBuild, clipText(in.Flavor, 16), conf, clipText(in.Attestation, 200), now, now, clipText(in.IP, 64), vu, vs, wpriv, wpub)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		if _, err := tx.ExecContext(ctx, `UPDATE app_access SET login_count=login_count+1, updated_at=? WHERE user_id=?`, now, uid); err != nil {
			return err
		}
		dev = &AppDevice{ID: id, UserID: uid, KeyID: in.KeyID, Name: name, Confidence: conf, SessionVersion: 1, CreatedAt: now}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return dev, nil
}

const appDeviceCols = `d.id, d.user_id, u.username, d.key_id, d.public_key, d.name, d.os_version, d.app_version, d.app_build, d.flavor, d.confidence, d.attestation, d.session_version, d.created_at, d.last_seen_at, d.last_ip, d.vpn_state, d.vpn_protocol, d.vpn_host_id, d.vpn_at, d.revoked_at, d.revoke_reason, d.kind`

func scanAppDevice(sc interface{ Scan(...any) error }) (*AppDevice, error) {
	d := &AppDevice{}
	err := sc.Scan(&d.ID, &d.UserID, &d.Username, &d.KeyID, &d.PublicKey, &d.Name, &d.OSVersion, &d.AppVersion, &d.AppBuild, &d.Flavor, &d.Confidence, &d.Attestation, &d.SessionVersion, &d.CreatedAt, &d.LastSeenAt, &d.LastIP, &d.VPNState, &d.VPNProtocol, &d.VPNHostID, &d.VPNAt, &d.RevokedAt, &d.RevokeReason, &d.Kind)
	return d, err
}

// GetAppDevice returns a device.
func (s *Store) GetAppDevice(ctx context.Context, id int64) (*AppDevice, error) {
	d, err := scanAppDevice(s.DB.QueryRowContext(ctx, `SELECT `+appDeviceCols+` FROM app_devices d JOIN users u ON u.id=d.user_id WHERE d.id=?`, id))
	return d, mapErr(err)
}

// ListAppDevices lists devices of one user (uid > 0) or all (newest first).
func (s *Store) ListAppDevices(ctx context.Context, uid int64, limit int) ([]*AppDevice, error) {
	q := `SELECT ` + appDeviceCols + ` FROM app_devices d JOIN users u ON u.id=d.user_id`
	var args []any
	if uid > 0 {
		q += ` WHERE d.user_id=?`
		args = append(args, uid)
	}
	if limit <= 0 || limit > 5000 {
		limit = 5000
	}
	q += ` ORDER BY d.revoked_at IS NOT NULL, COALESCE(d.last_seen_at, d.created_at) DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AppDevice{}
	for rows.Next() {
		d, err := scanAppDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeAppDevice revokes a device and every token of it.
func (s *Store) RevokeAppDevice(ctx context.Context, id int64, reason string) error {
	// the device's own VPN credentials leave every node (W-16): re-render
	// at the next poll even when no API handler triggers a push (refresh
	// token reuse)
	defer s.BumpRevisions(ctx, nil)
	return mapErr(s.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE app_devices SET revoked_at=COALESCE(revoked_at, ?), revoke_reason=?, session_version=session_version+1 WHERE id=?`, s.now(), clipText(reason, 120), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM app_tokens WHERE device_id=?`, id)
		return err
	}))
}

// RevokeUserAppDevices revokes every device of a user (code change with
// "sign out everywhere", user deleted/disabled by the admin).
func (s *Store) RevokeUserAppDevices(ctx context.Context, uid int64, reason string) (int, error) {
	defer s.BumpRevisions(ctx, nil) // W-16, see RevokeAppDevice
	var n int64
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE app_devices SET revoked_at=?, revoke_reason=?, session_version=session_version+1 WHERE user_id=? AND revoked_at IS NULL AND kind='app'`, s.now(), clipText(reason, 120), uid)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		_, err = tx.ExecContext(ctx, `DELETE FROM app_tokens WHERE device_id IN (SELECT id FROM app_devices WHERE user_id=?)`, uid)
		return err
	})
	return int(n), err
}

// ForceLogoutAppDevice ends the device's sessions (tokens) but keeps it
// registered: the app must prove its key again (challenge) to get tokens.
// Rotation bumps session_version the same way.
func (s *Store) ForceLogoutAppDevice(ctx context.Context, id int64) error {
	return mapErr(s.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE app_devices SET session_version=session_version+1 WHERE id=? AND revoked_at IS NULL`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM app_tokens WHERE device_id=?`, id)
		return err
	}))
}

// RenameAppDevice sets the admin/user given name.
func (s *Store) RenameAppDevice(ctx context.Context, id int64, name string) error {
	name = clipText(name, 60)
	if name == "" {
		return &ValidationError{Msg: "نام دستگاه خالی است"}
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE app_devices SET name=? WHERE id=?`, name, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchAppDevice records activity and the app's reported state.
func (s *Store) TouchAppDevice(ctx context.Context, id int64, ip, appVersion string, build int, vpnState, vpnProto string, hostID int64) {
	now := s.now()
	q := `UPDATE app_devices SET last_seen_at=?, last_ip=?`
	args := []any{now, clipText(ip, 64)}
	if appVersion != "" {
		q += `, app_version=?, app_build=?`
		args = append(args, clipText(appVersion, 40), build)
	}
	if vpnState != "" {
		q += `, vpn_state=?, vpn_protocol=?, vpn_host_id=?, vpn_at=?`
		var h any
		if hostID > 0 {
			h = hostID
		}
		args = append(args, clipText(vpnState, 20), clipText(vpnProto, 20), h, now)
	}
	args = append(args, id)
	s.DB.ExecContext(ctx, q+` WHERE id=?`, args...)
}

// ActiveAppSessions counts devices of a user reporting a connected VPN in
// the last window seconds (the app reports every few minutes while connected).
func (s *Store) ActiveAppSessions(ctx context.Context, uid, exceptDevice int64, window int64) int {
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE user_id=? AND id<>? AND revoked_at IS NULL AND vpn_state='connected' AND vpn_at>=?`, uid, exceptDevice, s.now()-window).Scan(&n)
	return n
}

// ---- tokens ----

// Token lifetimes.
const (
	AppAccessTTL  = 15 * 60
	AppRefreshTTL = 60 * 86400
)

func tokenHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func newToken(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// AppTokens is a token pair.
type AppTokens struct {
	Access         string `json:"access_token"`
	AccessExpires  int64  `json:"access_expires_at"`
	Refresh        string `json:"refresh_token"`
	RefreshExpires int64  `json:"refresh_expires_at"`
}

// IssueAppTokens creates a pair for a device at its current session version.
func (s *Store) IssueAppTokens(ctx context.Context, deviceID int64) (*AppTokens, error) {
	t := &AppTokens{Access: newToken("va1."), Refresh: newToken("vr1.")}
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		return s.issueTx(ctx, tx, deviceID, t)
	})
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (s *Store) issueTx(ctx context.Context, tx *sql.Tx, deviceID int64, t *AppTokens) error {
	var sv int
	var revoked sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT session_version, revoked_at FROM app_devices WHERE id=?`, deviceID).Scan(&sv, &revoked); err != nil {
		return mapErr(err)
	}
	if revoked.Valid {
		return ErrDeviceRevoked
	}
	now := s.now()
	t.AccessExpires, t.RefreshExpires = now+AppAccessTTL, now+AppRefreshTTL
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_tokens(device_id, kind, hash, session_version, expires_at, created_at) VALUES(?,?,?,?,?,?),(?,?,?,?,?,?)`,
		deviceID, "access", tokenHash(t.Access), sv, t.AccessExpires, now,
		deviceID, "refresh", tokenHash(t.Refresh), sv, t.RefreshExpires, now); err != nil {
		return err
	}
	// expired tokens of this device are dropped here (no background job)
	_, err := tx.ExecContext(ctx, `DELETE FROM app_tokens WHERE device_id=? AND expires_at<?`, deviceID, now-86400)
	return err
}

// Token errors.
var (
	ErrTokenInvalid  = errors.New("token invalid")
	ErrTokenReused   = errors.New("refresh token reused")
	ErrDeviceRevoked = errors.New("device revoked")
)

// AppAuth resolves an access token to its device (not revoked, current
// session version, not expired).
func (s *Store) AppAuth(ctx context.Context, access string) (*AppDevice, error) {
	if !strings.HasPrefix(access, "va1.") || len(access) > 100 {
		return nil, ErrTokenInvalid
	}
	var did int64
	var sv int
	var exp int64
	err := s.DB.QueryRowContext(ctx, `SELECT device_id, session_version, expires_at FROM app_tokens WHERE hash=? AND kind='access'`, tokenHash(access)).Scan(&did, &sv, &exp)
	if err != nil || s.now() >= exp {
		return nil, ErrTokenInvalid
	}
	d, err := s.GetAppDevice(ctx, did)
	if err != nil {
		return nil, ErrTokenInvalid
	}
	if d.RevokedAt != nil {
		return nil, ErrDeviceRevoked
	}
	if d.SessionVersion != sv {
		return nil, ErrTokenInvalid
	}
	return d, nil
}

// RefreshAppTokens rotates a refresh token of a device (the caller has
// verified the device's proof of possession). A used refresh token presented
// again revokes the device: it was copied (RFC 6819 §5.2.2.3).
func (s *Store) RefreshAppTokens(ctx context.Context, deviceID int64, refresh string) (*AppTokens, error) {
	if !strings.HasPrefix(refresh, "vr1.") || len(refresh) > 100 {
		return nil, ErrTokenInvalid
	}
	t := &AppTokens{Access: newToken("va1."), Refresh: newToken("vr1.")}
	reused := false
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var id, did int64
		var sv int
		var exp int64
		var used sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT id, device_id, session_version, expires_at, used_at FROM app_tokens WHERE hash=? AND kind='refresh'`, tokenHash(refresh)).Scan(&id, &did, &sv, &exp, &used)
		if err != nil || did != deviceID {
			return ErrTokenInvalid
		}
		if used.Valid {
			reused = true
			return ErrTokenReused
		}
		var cur int
		if err := tx.QueryRowContext(ctx, `SELECT session_version FROM app_devices WHERE id=?`, did).Scan(&cur); err != nil || cur != sv || s.now() >= exp {
			return ErrTokenInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_tokens SET used_at=? WHERE id=?`, s.now(), id); err != nil {
			return err
		}
		// access tokens of the previous pair end now
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_tokens WHERE device_id=? AND kind='access'`, did); err != nil {
			return err
		}
		return s.issueTx(ctx, tx, did, t)
	})
	if reused {
		s.RevokeAppDevice(ctx, deviceID, "refresh token reused")
		return nil, ErrTokenReused
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// LogoutAppDevice: the app signs out: the device is revoked (its key is
// deleted on the phone), so the login is gone; the login count stays.
func (s *Store) LogoutAppDevice(ctx context.Context, id int64) error {
	return s.RevokeAppDevice(ctx, id, "signed out")
}

// ---- events ----

// AppEvent is a recorded app event.
type AppEvent struct {
	ID       int64  `json:"id"`
	At       int64  `json:"at"`
	Kind     string `json:"kind"`
	UserID   *int64 `json:"user_id"`
	DeviceID *int64 `json:"device_id"`
	IP       string `json:"ip"`
	Detail   string `json:"detail"`
}

// AppEvent records an event (never with a code or token in detail).
func (s *Store) AppEvent(ctx context.Context, kind string, uid, deviceID int64, ip, detail string) {
	var u, d any
	if uid > 0 {
		u = uid
	}
	if deviceID > 0 {
		d = deviceID
	}
	s.DB.ExecContext(ctx, `INSERT INTO app_events(at, kind, user_id, device_id, ip, detail) VALUES(?,?,?,?,?,?)`, s.now(), clipText(kind, 40), u, d, clipText(ip, 64), clipText(detail, 300))
	// bounded: keep the newest 20000
	if time.Now().Unix()%50 == 0 {
		s.DB.ExecContext(ctx, `DELETE FROM app_events WHERE id <= (SELECT id FROM app_events ORDER BY id DESC LIMIT 1 OFFSET 20000)`)
	}
}

// ListAppEvents returns the newest events (kind prefix filter optional).
func (s *Store) ListAppEvents(ctx context.Context, kindPrefix string, uid int64, limit int) ([]AppEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT id, at, kind, user_id, device_id, ip, detail FROM app_events WHERE kind LIKE ?`
	args := []any{kindPrefix + "%"}
	if uid > 0 {
		q += ` AND user_id=?`
		args = append(args, uid)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppEvent{}
	for rows.Next() {
		var e AppEvent
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.UserID, &e.DeviceID, &e.IP, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AppStats summarizes app usage for the App Management page.
type AppStats struct {
	Users          int `json:"users"`           // users with at least one active device
	Devices        int `json:"devices"`         // active devices
	Revoked        int `json:"revoked"`         // revoked devices
	Connected      int `json:"connected"`       // devices reporting a connected VPN (10 min)
	SeenToday      int `json:"seen_today"`      // devices seen in the last 24 h
	DownloadsToday int `json:"downloads_today"` // counted APK downloads today (panel TZ of the counters)
	CodesIssued    int `json:"codes_issued"`
}

// GetAppStats computes the summary.
func (s *Store) GetAppStats(ctx context.Context, day string) AppStats {
	var st AppStats
	now := s.now()
	s.DB.QueryRowContext(ctx, `SELECT COUNT(DISTINCT user_id), COUNT(*) FROM app_devices WHERE revoked_at IS NULL AND kind='app'`).Scan(&st.Users, &st.Devices)
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE revoked_at IS NOT NULL`).Scan(&st.Revoked)
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE revoked_at IS NULL AND vpn_state='connected' AND vpn_at>=?`, now-600).Scan(&st.Connected)
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE revoked_at IS NULL AND last_seen_at>=?`, now-86400).Scan(&st.SeenToday)
	s.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(count),0) FROM app_download_counts WHERE day=? AND scope='user'`, day).Scan(&st.DownloadsToday)
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_access WHERE code_hash IS NOT NULL`).Scan(&st.CodesIssued)
	return st
}
