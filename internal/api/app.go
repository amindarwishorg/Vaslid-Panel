package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/attest"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

// Vaslid VPN app API v1 (/api/app/v1/*). Design and threat model:
// docs/app.md; reference: docs/app-api.md.
//
// Credentials: a login code (6 symbols, enrolment only) → a device key
// generated in the Android Keystore (proof of possession on every
// enrolment and refresh, attested when the device supports it) → a
// short-lived access token and a rotating refresh token. Codes and tokens
// are never logged; failures answer one generic message (no enumeration).

// AppPackage is the application id of the Vaslid app.
const AppPackage = "com.vaslid.vpn"

// appAPIVersion is reported by /info; the app refuses panels it does not
// understand (and the panel tells old apps to update via min_version_code).
const appAPIVersion = 1

// nonceStore keeps single-use server challenges in memory (2 minutes).
type nonceStore struct {
	mu sync.Mutex
	m  map[string]time.Time
}

const nonceTTL = 2 * time.Minute

func (n *nonceStore) issue() (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if n.m == nil {
		n.m = map[string]time.Time{}
	}
	if len(n.m) > 20000 {
		for k, exp := range n.m {
			if now.After(exp) {
				delete(n.m, k)
			}
		}
		if len(n.m) > 20000 {
			return "", false
		}
	}
	b := make([]byte, 32)
	rand.Read(b)
	v := base64.RawURLEncoding.EncodeToString(b)
	n.m[v] = now.Add(nonceTTL)
	return v, true
}

// consume removes a nonce; true only for a known, unexpired one.
func (n *nonceStore) consume(v string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	exp, ok := n.m[v]
	delete(n.m, v)
	return ok && time.Now().Before(exp)
}

var appNonces nonceStore

// appErr answers an app API error: a stable code for the app and a text in
// both languages.
func appErr(w http.ResponseWriter, status int, code, fa, en string) {
	writeJSON(w, status, map[string]string{"error": code, "message_fa": fa, "message_en": en})
}

func (s *Server) appRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/app/v1/info", s.appInfo)
	mux.HandleFunc("POST /api/app/v1/challenge", s.appChallenge)
	mux.HandleFunc("POST /api/app/v1/enroll", s.appEnroll)
	mux.HandleFunc("POST /api/app/v1/token", s.appToken)
	mux.HandleFunc("GET /api/app/v1/account", s.appAuthed(s.appAccount))
	mux.HandleFunc("GET /api/app/v1/config", s.appAuthed(s.appConfig))
	mux.HandleFunc("POST /api/app/v1/state", s.appAuthed(s.appState))
	mux.HandleFunc("GET /api/app/v1/whoami", s.appAuthed(s.appWhoami))
	mux.HandleFunc("POST /api/app/v1/logout", s.appAuthed(s.appLogout))
	mux.HandleFunc("POST /api/app/v1/update-ticket", s.appAuthed(s.appUpdateTicket))
	mux.HandleFunc("/api/app/v1/dl/{ticket}", s.appDownload)
	mux.HandleFunc("/api/app/v1/", func(w http.ResponseWriter, r *http.Request) {
		appErr(w, 404, "not_found", "مسیر نامعتبر است", "unknown endpoint")
	})
}

type appDeviceKey struct{}

func appDevice(r *http.Request) *store.AppDevice {
	d, _ := r.Context().Value(appDeviceKey{}).(*store.AppDevice)
	return d
}

// appAuthed checks the bearer access token and the account state.
func (s *Server) appAuthed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		d, err := s.S.AppAuth(r.Context(), tok)
		switch {
		case errors.Is(err, store.ErrDeviceRevoked):
			appErr(w, 401, "device_revoked", "دسترسی این دستگاه لغو شده است؛ دوباره وارد شوید", "this device was signed out; sign in again")
			return
		case err != nil:
			appErr(w, 401, "token_invalid", "نشست منقضی شده است", "session expired")
			return
		}
		set := s.S.AppSettings(r.Context())
		if a, err := s.S.GetAppAccess(r.Context(), d.UserID, false); err != nil || !a.AppEnabled || !set.Enabled {
			appErr(w, 403, "app_disabled", "دسترسی اپلیکیشن برای این حساب غیرفعال است", "app access is disabled for this account")
			return
		}
		if !s.limiter.allow("appapi:"+strconv.FormatInt(d.ID, 10), 120, time.Minute) {
			appErr(w, 429, "rate_limited", "درخواست‌ها بیش از حد است؛ کمی بعد دوباره تلاش کنید", "too many requests")
			return
		}
		build, _ := strconv.Atoi(r.Header.Get("X-Vaslid-App-Build"))
		s.S.TouchAppDevice(r.Context(), d.ID, clientIP(r), r.Header.Get("X-Vaslid-App-Version"), build, "", "", 0)
		h(w, r.WithContext(context.WithValue(r.Context(), appDeviceKey{}, d)))
	}
}

// appInfo: public facts the app shows before login (panel host, name,
// minimum app version). Contains nothing about users.
func (s *Server) appInfo(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	set := s.S.AppSettings(ctx)
	writeJSON(w, 200, map[string]any{
		"api":              appAPIVersion,
		"panel_version":    version.Version,
		"app_enabled":      set.Enabled,
		"app_name":         set.AppName,
		"min_version_code": set.MinVersion,
		"maintenance_fa":   set.MaintenanceFa,
		"maintenance_en":   set.MaintenanceEn,
		"welcome_fa":       set.WelcomeFa,
		"welcome_en":       set.WelcomeEn,
		"primary_color":    set.PrimaryColor,
		"accent_color":     set.AccentColor,
		"server_time":      time.Now().Unix(),
		// v1.7.0: the sign-in screen hides the address it already has
		"hide_server_address": set.HideServerAddress,
	})
}

func (s *Server) appChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow("appch:"+limiterSource(clientIP(r)), 30, time.Minute) {
		appErr(w, 429, "rate_limited", "درخواست‌ها بیش از حد است؛ کمی بعد دوباره تلاش کنید", "too many requests")
		return
	}
	n, ok := appNonces.issue()
	if !ok {
		appErr(w, 503, "busy", "سرور مشغول است؛ دوباره تلاش کنید", "server busy, try again")
		return
	}
	writeJSON(w, 200, map[string]any{"nonce": n, "expires_in": int(nonceTTL.Seconds())})
}

// verifySig checks an ECDSA P-256 / SHA-256 signature (ASN.1 DER, as
// Android's SHA256withECDSA produces) by the SPKI key over msg.
func verifySig(spki []byte, msg string, sigB64 string) bool {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return false
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve.Params().Name != "P-256" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	h := sha256.Sum256([]byte(msg))
	return ecdsa.VerifyASN1(k, h[:], sig)
}

func keyID(spki []byte) string {
	h := sha256.Sum256(spki)
	return hex.EncodeToString(h[:])
}

// Login brute-force budget (docs/app.md §Login codes): failures per source
// address, per /24 (IPv4) or /48 (IPv6) and for the whole panel. A code has
// 31^6 ≈ 8.9e8 values; with these budgets an attacker gets at most 2880
// guesses a day panel-wide.
const (
	enrollFailPerIP   = 10
	enrollFailPerNet  = 30
	enrollFailGlobal  = 120
	enrollFailWindow  = 15 * time.Minute
	enrollFailNetWin  = time.Hour
	enrollFailGlobWin = time.Hour
)

func netOf(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ip
	}
	if v4 := p.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return p.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func (s *Server) enrollBlocked(ip string) bool {
	return s.limiter.count("appfail:ip:"+limiterSource(ip), enrollFailWindow) >= enrollFailPerIP ||
		s.limiter.count("appfail:net:"+netOf(ip), enrollFailNetWin) >= enrollFailPerNet ||
		s.limiter.count("appfail:all", enrollFailGlobWin) >= enrollFailGlobal
}

func (s *Server) enrollFailed(ip string) {
	s.limiter.allow("appfail:ip:"+limiterSource(ip), 1<<30, enrollFailWindow)
	s.limiter.allow("appfail:net:"+netOf(ip), 1<<30, enrollFailNetWin)
	s.limiter.allow("appfail:all", 1<<30, enrollFailGlobWin)
}

type appEnrollReq struct {
	Code        string   `json:"code"`
	Nonce       string   `json:"nonce"`
	PublicKey   string   `json:"public_key"` // SPKI DER, base64
	Signature   string   `json:"signature"`  // over "vaslid-enroll\n<nonce>\n<key id>"
	Attestation []string `json:"attestation,omitempty"`
	Device      struct {
		Name       string `json:"name"`
		OSVersion  string `json:"os_version"`
		AppVersion string `json:"app_version"`
		AppBuild   int    `json:"app_build"`
		Flavor     string `json:"flavor"`
	} `json:"device"`
}

func (s *Server) appEnroll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := clientIP(r)
	generic := func() {
		appErr(w, 400, "code_invalid", "کد ورود نامعتبر است یا دیگر قابل استفاده نیست", "the login code is invalid or can no longer be used")
	}
	if s.enrollBlocked(ip) {
		s.S.AppEvent(ctx, "security.login_blocked", 0, 0, ip, "brute-force budget exhausted")
		appErr(w, 429, "rate_limited", "تلاش‌های ناموفق زیاد بود؛ بعداً دوباره تلاش کنید", "too many failed attempts; try again later")
		return
	}
	var req appEnrollReq
	if err := decode(r, &req); err != nil {
		appErr(w, 400, "bad_request", "درخواست نامعتبر است", "invalid request")
		return
	}
	spki, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(spki) > 512 || !appNonces.consume(req.Nonce) {
		appErr(w, 400, "challenge_invalid", "درخواست منقضی شده است؛ دوباره تلاش کنید", "the request expired; try again")
		return
	}
	kid := keyID(spki)
	if !verifySig(spki, "vaslid-enroll\n"+req.Nonce+"\n"+kid, req.Signature) {
		appErr(w, 400, "signature_invalid", "امضای دستگاه نامعتبر است", "invalid device signature")
		return
	}
	var chain [][]byte
	for _, c := range req.Attestation {
		if len(chain) >= 8 {
			break
		}
		if d, err := base64.StdEncoding.DecodeString(c); err == nil {
			chain = append(chain, d)
		}
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(req.Nonce)
	att := attest.Verify(chain, attest.Expect{Challenge: challenge, PublicKey: spki, Package: AppPackage})
	dev, err := s.S.Enroll(ctx, store.EnrollInput{Code: req.Code, KeyID: kid, PublicKey: req.PublicKey, Name: req.Device.Name, OSVersion: req.Device.OSVersion,
		AppVersion: req.Device.AppVersion, AppBuild: req.Device.AppBuild, Flavor: req.Device.Flavor, Confidence: att.Confidence, Attestation: att.Note, IP: ip})
	switch {
	case errors.Is(err, store.ErrCodeInvalid):
		s.enrollFailed(ip)
		s.S.AppEvent(ctx, "security.login_failed", 0, 0, ip, "invalid code")
		generic()
		return
	case errors.Is(err, store.ErrLoginLimit):
		s.S.AppEvent(ctx, "login.limit", 0, 0, ip, "login limit reached")
		appErr(w, 403, "login_limit", "سقف تعداد ورود با این کد پر شده است؛ با پشتیبانی تماس بگیرید", "this code reached its login limit; contact support")
		return
	case errors.Is(err, store.ErrDeviceLimit):
		appErr(w, 403, "device_limit", "سقف تعداد دستگاه‌های این حساب پر است؛ یک دستگاه را حذف کنید یا با پشتیبانی تماس بگیرید", "this account reached its device limit")
		return
	case errors.Is(err, store.ErrAppDisabled):
		appErr(w, 403, "app_disabled", "ورود به اپلیکیشن برای این حساب غیرفعال است", "app access is disabled for this account")
		return
	case errors.Is(err, store.ErrAccountInactive):
		appErr(w, 403, "account_disabled", "این حساب غیرفعال است", "this account is disabled")
		return
	case errors.Is(err, store.ErrKeyInUse):
		appErr(w, 409, "key_in_use", "این کلید دستگاه قبلاً ثبت شده است", "device key already registered")
		return
	case err != nil:
		writeErr(w, err)
		return
	}
	tok, err := s.S.IssueAppTokens(ctx, dev.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.S.AppEvent(ctx, "login.ok", dev.UserID, dev.ID, ip, "confidence "+att.Confidence)
	s.changed(r) // the new device's own VPN credentials go to the nodes (W-16)
	writeJSON(w, 200, map[string]any{"device_id": dev.ID, "confidence": att.Confidence, "tokens": tok})
}

type appTokenReq struct {
	DeviceID  int64  `json:"device_id"`
	Refresh   string `json:"refresh_token"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"` // over "vaslid-refresh\n<nonce>\n<device id>"
}

// appToken rotates the tokens with proof of possession of the device key.
func (s *Server) appToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req appTokenReq
	if err := decode(r, &req); err != nil {
		appErr(w, 400, "bad_request", "درخواست نامعتبر است", "invalid request")
		return
	}
	if !s.limiter.allow("apptok:"+strconv.FormatInt(req.DeviceID, 10), 30, time.Hour) || !s.limiter.allow("apptokip:"+limiterSource(clientIP(r)), 60, time.Minute) {
		appErr(w, 429, "rate_limited", "درخواست‌ها بیش از حد است", "too many requests")
		return
	}
	if !appNonces.consume(req.Nonce) {
		appErr(w, 400, "challenge_invalid", "درخواست منقضی شده است؛ دوباره تلاش کنید", "the request expired; try again")
		return
	}
	d, err := s.S.GetAppDevice(ctx, req.DeviceID)
	if err != nil {
		appErr(w, 401, "token_invalid", "نشست نامعتبر است؛ دوباره وارد شوید", "session invalid; sign in again")
		return
	}
	if d.RevokedAt != nil {
		appErr(w, 401, "device_revoked", "دسترسی این دستگاه لغو شده است؛ دوباره وارد شوید", "this device was signed out; sign in again")
		return
	}
	spki, _ := base64.StdEncoding.DecodeString(d.PublicKey)
	if !verifySig(spki, "vaslid-refresh\n"+req.Nonce+"\n"+strconv.FormatInt(d.ID, 10), req.Signature) {
		s.S.AppEvent(ctx, "security.refresh_bad_signature", d.UserID, d.ID, clientIP(r), "")
		appErr(w, 401, "token_invalid", "نشست نامعتبر است؛ دوباره وارد شوید", "session invalid; sign in again")
		return
	}
	tok, err := s.S.RefreshAppTokens(ctx, d.ID, req.Refresh)
	switch {
	case errors.Is(err, store.ErrTokenReused):
		s.S.AppEvent(ctx, "security.refresh_reuse", d.UserID, d.ID, clientIP(r), "device revoked")
		appErr(w, 401, "device_revoked", "نشست این دستگاه به دلیل استفاده تکراری لغو شد؛ دوباره وارد شوید", "this session was revoked (token reuse); sign in again")
		return
	case err != nil:
		appErr(w, 401, "token_invalid", "نشست نامعتبر است؛ دوباره وارد شوید", "session invalid; sign in again")
		return
	}
	writeJSON(w, 200, map[string]any{"tokens": tok})
}

// appAccount: the account as the app shows it. The panel is the authority
// for status and dates (the phone's clock is never trusted: server_time is
// included so the app shows remaining time from the server's clock).
func (s *Server) appAccount(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := appDevice(r)
	u, err := s.S.GetUser(ctx, d.UserID)
	if err != nil {
		appErr(w, 401, "account_deleted", "این حساب حذف شده است", "this account was deleted")
		return
	}
	a, _ := s.S.GetAppAccess(ctx, u.ID, false)
	set := s.S.AppSettings(ctx)
	up, down := s.S.UserUpDown(ctx, u.ID)
	var remaining int64 = -1
	if u.DataLimit > 0 {
		remaining = max(0, u.DataLimit-u.UsedBytes)
	}
	resp := map[string]any{
		"server_time": time.Now().Unix(),
		"user": map[string]any{
			"username": u.Username, "status": u.Status, "created_at": u.CreatedAt, "activated_at": u.ActivatedAt,
			"expire_at": u.ExpireAt, "on_hold": u.OnHold, "on_hold_days": u.OnHoldDays,
			"data_limit": u.DataLimit, "used_bytes": u.UsedBytes, "remaining_bytes": remaining,
			"lifetime_up": up, "lifetime_down": down, "speed_limit_mbps": u.SpeedLimitMbps, "device_limit": u.DeviceLimit,
		},
		"app": map[string]any{
			"devices": a.Devices, "max_devices": a.EffMaxDevices, "login_count": a.LoginCount, "login_limit": a.EffLoginLimit,
			"max_sessions": a.EffMaxSessions,
			"this_device":  map[string]any{"id": d.ID, "name": d.Name, "confidence": d.Confidence, "created_at": d.CreatedAt},
		},
		"subscription_url": s.subURL(r, u),
		"settings": map[string]any{
			"version": set.Version, "app_name": set.AppName, "maintenance_fa": set.MaintenanceFa, "maintenance_en": set.MaintenanceEn,
			"update_msg_fa": set.UpdateMsgFa, "update_msg_en": set.UpdateMsgEn, "support": set.Support, "help_url": set.HelpURL,
			"primary_color": set.PrimaryColor, "accent_color": set.AccentColor, "mock_location": set.MockLocation,
			"auto_reconnect_default": set.AutoReconnect, "welcome_fa": set.WelcomeFa, "welcome_en": set.WelcomeEn,
			"min_version_code": set.MinVersion, "about": set.About,
			"hide_exit_ip": set.HideExitIP, "legal": set.Legal, "texts": set.Texts,
			// v1.7.0
			"refresh": set.Refresh, "popups": set.Popups, "hide_unsupported": set.HideUnsupported,
			"hide_server_address": set.HideServerAddress,
		},
		"update": s.appUpdateInfo(ctx, d.Flavor),
		// v1.7.0 (X-11): the current "refresh every app" revision
		"refresh_rev": s.S.AppRefreshTarget(ctx, d.ID),
		// v1.7.0 (§19): the panel's official app addresses; an app whose
		// address is no longer one of them (the subscription domain was
		// changed) moves to the first that accepts its token
		"bases": s.appBases(ctx, r),
	}
	writeJSON(w, 200, resp)
}

// appUpdateInfo describes the active release for the device's flavor.
func (s *Server) appUpdateInfo(ctx context.Context, flavor string) map[string]any {
	if flavor == "" {
		flavor = "direct"
	}
	rel, err := s.S.ActiveAppRelease(ctx, flavor)
	if err != nil {
		return nil
	}
	return map[string]any{"version_name": rel.VersionName, "version_code": rel.VersionCode, "mandatory": rel.Mandatory,
		"size": rel.Size, "sha256": rel.SHA256, "signer_sha256": rel.SignerSHA256, "min_sdk": rel.MinSDK,
		"notes_fa": rel.NotesFa, "notes_en": rel.NotesEn, "released_at": rel.ReleasedAt}
}

// appConfig: the endpoints the user may use now. A user that may not
// connect (limited, expired, disabled, on hold without activation) gets no
// endpoints and the reason; the data plane refuses it anyway.
func (s *Server) appConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := appDevice(r)
	u, err := s.S.GetUser(ctx, d.UserID)
	if err != nil {
		appErr(w, 401, "account_deleted", "این حساب حذف شده است", "this account was deleted")
		return
	}
	if !store.Allowed(u.Status) {
		writeJSON(w, 200, map[string]any{"version": "blocked-" + u.Status, "blocked": u.Status, "endpoints": []any{}})
		return
	}
	sc, err := subscription.Load(ctx, s.S, u)
	if err != nil {
		writeErr(w, err)
		return
	}
	sc.AllowInsecureApp = s.S.Setting(ctx, store.SetAppAllowInsecure) == "1"
	// W-16: this device's own VPN credentials (nil: none yet / revoked)
	dev, _ := s.S.DeviceCredOf(ctx, d.ID)
	cfg := sc.AppConfigFor(s.hostMeta(ctx, sc), dev)
	// X-11: the "refresh every app" revision this answer satisfies (v1.8.0:
	// or one asked of this device alone), and what it got
	rev := s.S.AppRefreshTarget(ctx, d.ID)
	s.S.MarkAppConfigReceived(ctx, d.ID, rev)
	s.S.MarkAppConfigFetched(ctx, d.ID, cfg.Version)
	w.Header().Set("X-Vaslid-Refresh-Rev", strconv.FormatInt(rev, 10))
	writeJSON(w, 200, cfg)
}

// hostMeta adds node name, country and IP access mode to endpoints.
func (s *Server) hostMeta(ctx context.Context, sc *subscription.Context) map[int64]subscription.HostMeta {
	out := map[int64]subscription.HostMeta{}
	ipsByNode := map[int64][]*store.NodeIP{}
	for _, h := range sc.Hosts {
		if h.NodeID == nil {
			continue
		}
		n := sc.Nodes[*h.NodeID]
		m := subscription.HostMeta{NodeID: *h.NodeID}
		if n != nil {
			m.NodeName, m.Country = n.Name, n.Country
			m.DevCreds = protocols.NodeHasFeature(n, contract.FeatureDeviceCreds)
		}
		if _, ok := ipsByNode[*h.NodeID]; !ok {
			ipsByNode[*h.NodeID], _ = s.S.ListNodeIPs(ctx, *h.NodeID)
		}
		// v1.4.0 (W-36): country code and city for the app's flags and
		// groups, from the geo of the host's own IP, else the node's
		// primary IP
		var geoIP, primary *store.NodeIP
		for _, ip := range ipsByNode[*h.NodeID] {
			if ip.PublicIP == h.Address || (ip.Domain != "" && strings.EqualFold(ip.Domain, h.Address)) {
				m.Access = ip.Access
				geoIP = ip
			}
			if h.IPID != nil && ip.ID == *h.IPID {
				geoIP = ip
			}
			if ip.IsMain() && primary == nil {
				primary = ip
			}
		}
		if geoIP == nil || geoIP.Geo == nil {
			geoIP = primary
		}
		if geoIP != nil && geoIP.Geo != nil {
			m.CountryCode, m.City = strings.ToUpper(geoIP.Geo.CountryCode), geoIP.Geo.City
			if m.Country == "" {
				m.Country = geoIP.Geo.Country
			}
		}
		out[h.ID] = m
	}
	return out
}

type appStateReq struct {
	State    string `json:"state"` // connecting|connected|disconnected|error
	Protocol string `json:"protocol"`
	HostID   int64  `json:"host_id"`
	// v1.7.0 (X-11): the refresh revision the app applied, or the reason
	// it could not ("" = applied)
	AppliedRev int64  `json:"applied_rev,omitempty"`
	ApplyError string `json:"apply_error,omitempty"`
}

// appState: the app reports its VPN state (on change and every few minutes
// while connected). On "connecting" the concurrent-session limit is
// checked; the answer carries the versions so the app refetches only what
// changed.
func (s *Server) appState(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := appDevice(r)
	var req appStateReq
	if err := decode(r, &req); err != nil {
		appErr(w, 400, "bad_request", "درخواست نامعتبر است", "invalid request")
		return
	}
	switch req.State {
	case "connecting", "connected", "disconnected", "error":
	default:
		appErr(w, 400, "bad_request", "وضعیت نامعتبر است", "invalid state")
		return
	}
	u, err := s.S.GetUser(ctx, d.UserID)
	if err != nil {
		appErr(w, 401, "account_deleted", "این حساب حذف شده است", "this account was deleted")
		return
	}
	// X-11: the revision the app applied (or why not), and the current one
	rr := s.S.AppRefreshRevision(ctx)
	rr.Rev = s.S.AppRefreshTarget(ctx, d.ID)
	if req.AppliedRev > 0 && req.AppliedRev <= rr.Rev {
		s.S.MarkAppConfigApplied(ctx, d.ID, req.AppliedRev, clipStr(req.ApplyError, 60))
	}
	resp := map[string]any{"allowed": store.Allowed(u.Status), "status": u.Status, "settings_version": s.S.AppSettings(ctx).Version,
		"refresh_rev": rr.Rev, "refresh_spread_s": rr.SpreadSeconds,
		// v1.4.0: the app checks the phone's clock against it (Shadowsocks
		// 2022 refuses more than 30 s difference, VMess more than 120 s)
		"server_time_ms": time.Now().UnixMilli()}
	if req.State == "connecting" || req.State == "connected" {
		a, _ := s.S.GetAppAccess(ctx, u.ID, false)
		if lim := a.EffMaxSessions; lim > 0 && s.S.ActiveAppSessions(ctx, u.ID, d.ID, 600) >= lim {
			resp["allowed"] = false
			resp["reason"] = "session_limit"
			writeJSON(w, 200, resp)
			return
		}
	}
	// v1.4.0 (W-14): the account's device limit is one limit for the app
	// and every other client: on "connecting" (the tunnel is not up yet, so
	// this request comes from the address the nodes will see) the devices
	// online on any node — other than this one — must leave room. The nodes
	// enforce the same union (device leases); this gives the app the reason
	// instead of a connection that silently fails.
	if req.State == "connecting" && u.DeviceLimit > 0 {
		if n := s.otherOnlineDevices(ctx, u.ID, clientIP(r)); n >= u.DeviceLimit {
			resp["allowed"] = false
			resp["reason"] = "device_limit"
			writeJSON(w, 200, resp)
			return
		}
	}
	st := req.State
	if st == "connecting" {
		st = "connected" // counts toward the limit from the start
	}
	s.S.TouchAppDevice(ctx, d.ID, clientIP(r), "", 0, st, clipStr(req.Protocol, 20), req.HostID)
	writeJSON(w, 200, resp)
}

// otherOnlineDevices counts the user's devices online on the nodes (one
// per client address, as the nodes' device leases count them) other than
// the address ip.
func (s *Server) otherOnlineDevices(ctx context.Context, uid int64, ip string) int {
	sessions, err := s.S.ActiveSessions(ctx, uid)
	if err != nil {
		return 0
	}
	self := contract.DeviceIdentity("", "", ip)
	seen := map[string]bool{}
	for _, se := range sessions {
		if id := contract.DeviceIdentity(se.Protocol, se.DeviceKey, se.RemoteIP); id != self {
			seen[id] = true
		}
	}
	return len(seen)
}

func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// appWhoami: the address this request came from, as the panel sees it. The
// app sends it through the VPN to learn its verified exit IP (and the
// location the panel has for that IP, used by "Sync Location").
func (s *Server) appWhoami(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	resp := map[string]any{"ip": ip, "device_id": appDevice(r).ID}
	if g := s.S.IPGeo(r.Context(), ip); g != nil {
		resp["geo"] = g
	}
	writeJSON(w, 200, resp)
}

func (s *Server) appLogout(w http.ResponseWriter, r *http.Request) {
	d := appDevice(r)
	if err := s.S.LogoutAppDevice(r.Context(), d.ID); err != nil {
		writeErr(w, err)
		return
	}
	s.changed(r) // the device's own VPN credentials leave the nodes (W-16)
	s.S.AppEvent(r.Context(), "logout", d.UserID, d.ID, clientIP(r), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}
