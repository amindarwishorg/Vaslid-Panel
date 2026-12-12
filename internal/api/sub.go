package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

var subTokenRe = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)

// clientInfo identifies the client app/platform from the User-Agent.
func clientInfo(ua string) (client, platform string) {
	l := strings.ToLower(ua)
	for _, c := range []string{"v2rayng", "v2rayn", "hiddify", "streisand", "v2box", "nekobox", "nekoray", "sing-box", "clash", "shadowrocket", "foxray", "happ", "v2raytun", "karing", "wireguard"} {
		if strings.Contains(l, c) {
			client = c
			break
		}
	}
	switch {
	case strings.Contains(l, "android"):
		platform = "android"
	case strings.Contains(l, "iphone"), strings.Contains(l, "ios"), strings.Contains(l, "cfnetwork"):
		platform = "ios"
	case strings.Contains(l, "windows"):
		platform = "windows"
	case strings.Contains(l, "mac"):
		platform = "macos"
	case strings.Contains(l, "linux"):
		platform = "linux"
	}
	if client == "v2rayng" || client == "nekobox" {
		platform = "android"
	}
	return
}

// osVersionRe: OS versions clients state themselves in the User-Agent;
// nothing is inferred when the client does not state one.
var osVersionRe = regexp.MustCompile(`(?i)(android|iphone os|cpu os|ios|windows nt|mac os x)[ /]?([0-9]{1,3}(?:[._][0-9]{1,3}){0,2})`)

func osVersion(ua string) string {
	m := osVersionRe.FindStringSubmatch(ua)
	if m == nil {
		return ""
	}
	name := map[string]string{"android": "Android", "iphone os": "iOS", "cpu os": "iPadOS", "ios": "iOS", "windows nt": "Windows NT", "mac os x": "macOS"}[strings.ToLower(m[1])]
	return name + " " + strings.ReplaceAll(m[2], "_", ".")
}

func isBrowser(r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	return strings.Contains(r.Header.Get("Accept"), "text/html") && (strings.Contains(ua, "mozilla") || strings.Contains(ua, "safari"))
}

// subCSRF binds the reset form to the token (the page is public; the token is the credential).
func (s *Server) subCSRF(tok string) string {
	m := hmac.New(sha256.New, s.subCSRFKey())
	m.Write([]byte("sub-reset:" + tok))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// subCSRFKey is a random secret of this panel for the subscription page's
// form tokens (v1.1.0; before: the node CA certificate, which is not
// secret). Created on first use, kept in the settings (backups carry it).
func (s *Server) subCSRFKey() []byte {
	s.subKeyMu.Lock()
	defer s.subKeyMu.Unlock()
	if s.subKey != nil {
		return s.subKey
	}
	ctx := context.Background()
	v := s.S.Setting(ctx, store.SetSubCSRFKey)
	if len(v) < 64 {
		b := make([]byte, 32)
		rand.Read(b)
		v = hex.EncodeToString(b)
		if err := s.S.SetSetting(ctx, store.SetSubCSRFKey, v); err != nil {
			slog.Default().Error("sub csrf key", "err", err)
		}
	}
	s.subKey = []byte(v)
	return s.subKey
}

// subscription serves /sub/<token>[/json|/reset|/file/<host>/<kind>].
func (s *Server) subscription(w http.ResponseWriter, r *http.Request, prefix string) {
	rest := strings.TrimPrefix(r.URL.Path, prefix+"/")
	if strings.HasPrefix(rest, subscription.BrandAssetsDir+"/") {
		serveBrandAsset(w, r, strings.TrimPrefix(rest, subscription.BrandAssetsDir+"/"))
		return
	}
	parts := strings.Split(rest, "/")
	tok := parts[0]
	if !subTokenRe.MatchString(tok) {
		http.NotFound(w, r)
		return
	}
	if !s.limiter.allow("sub:"+clientIP(r), 120, 60e9) {
		http.Error(w, "too many requests", 429)
		return
	}
	ctx := r.Context()
	u, err := s.S.GetUserBySubToken(ctx, tok)
	// v1.5.0: an external device's own link (its credentials, one device)
	external := false
	if err != nil {
		if u, _, err = s.S.GetUserByDeviceToken(ctx, tok); err != nil {
			http.NotFound(w, r)
			return
		}
		external = true
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex")
	sc, err := subscription.Load(ctx, s.S, u)
	if err != nil {
		http.Error(w, "error", 500)
		return
	}
	if external && len(parts) >= 2 && (parts[1] == "app" || parts[1] == "reset") {
		// no app section and no self reset on a device link (the user's own
		// link manages the account)
		http.NotFound(w, r)
		return
	}
	if len(parts) >= 2 && parts[1] == "app" {
		s.subApp(w, r, prefix, u, parts)
		return
	}
	subURL := s.subURL(r, u)
	if len(parts) >= 2 && parts[1] == "reset" {
		if r.Method != http.MethodPost || r.FormValue("csrf") != s.subCSRF(tok) {
			http.Error(w, "invalid request", 400)
			return
		}
		nu, err := s.S.ResetUserCredentials(ctx, u.ID)
		if err != nil {
			http.Error(w, "error", 500)
			return
		}
		s.S.Audit(ctx, u.Username, "user_self_reset", u.Username, "", clientIP(r))
		s.Nodes.Revoke(u.ID)
		// Same host as the form (a relative target keeps form-action 'self' satisfied).
		http.Redirect(w, r, prefix+"/"+nu.SubToken, http.StatusSeeOther)
		return
	}
	if len(parts) >= 4 && parts[1] == "file" {
		hid := atoi64(parts[2])
		var host *store.Host
		for _, h := range sc.Hosts {
			if h.ID == hid {
				host = h
			}
		}
		if host == nil || !store.Allowed(u.Status) {
			http.NotFound(w, r)
			return
		}
		switch parts[3] {
		case "wg":
			for _, it := range sc.Build() {
				if it.HostID == hid && it.Protocol == "wireguard" {
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					w.Header().Set("Content-Disposition", `attachment; filename="vaslid-`+u.Username+`.conf"`)
					w.Write([]byte(it.Text))
					return
				}
			}
		case "mobileconfig", "mobileconfig-ondemand":
			od := parts[3] == "mobileconfig-ondemand"
			mc, err := sc.MobileConfigMode(host, od)
			if err == nil {
				name := "vaslid-" + u.Username
				if od {
					name += "-ondemand"
				}
				w.Header().Set("Content-Type", "application/x-apple-aspen-config")
				w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.mobileconfig"`)
				w.Write([]byte(mc))
				return
			}
		case "sswan":
			sw, err := sc.SSwan(host)
			if err == nil {
				w.Header().Set("Content-Type", "application/vnd.strongswan.profile")
				w.Header().Set("Content-Disposition", `attachment; filename="vaslid-`+u.Username+`.sswan"`)
				w.Write([]byte(sw))
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	// Device registration: every client that fetches the subscription is a
	// device; when the limit is full, new devices are rejected.
	client, platform := clientInfo(r.UserAgent())
	browser := isBrowser(r)
	// an external device is already one registered device: no fetch-based
	// registration (that would count it twice)
	if !browser && !external {
		hwid := r.Header.Get("X-Hwid")
		if hwid == "" {
			hwid = r.Header.Get("X-Device-Id")
		}
		fp := hwid
		if fp == "" {
			sum := sha256.Sum256([]byte(r.UserAgent() + "|" + clientIP(r)))
			fp = "ua:" + hex.EncodeToString(sum[:12])
		} else {
			sum := sha256.Sum256([]byte(hwid))
			fp = "hw:" + hex.EncodeToString(sum[:12])
		}
		ok, _ := s.S.RegisterDevice(ctx, u.ID, u.DeviceLimit, fp, store.Device{HWID: hwid, Client: client, Platform: platform, UserAgent: r.UserAgent(), IP: clientIP(r), OSVersion: osVersion(r.UserAgent())})
		if !ok {
			s.S.LogSubAccess(ctx, u.ID, clientIP(r), r.UserAgent(), client, platform, "device_limit")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, "device limit reached / سقف تعداد دستگاه پر شده است", http.StatusForbidden)
			return
		}
	}
	result := "ok"
	if !store.Allowed(u.Status) {
		result = u.Status
	}
	s.S.LogSubAccess(ctx, u.ID, clientIP(r), r.UserAgent(), client, platform, result)
	if browser && (len(parts) < 2 || parts[1] == "") {
		n := nonce()
		page, err := sc.RenderPage(subURL, n, s.subCSRF(tok), subscription.PageOptions{
			Lang: pageLang(r.Header.Get("Accept-Language")), Platform: platform,
			AssetBase: prefix + "/" + subscription.BrandAssetsDir + "/" + subscription.BrandVersion(),
			App:       pageApp(external, func() *subscription.AppSection { return s.pageAppSection(w, r, prefix, u) }),
			Meta:      s.hostMeta(ctx, sc), Device: external})
		if err != nil {
			http.Error(w, "error", 500)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", subPageCSP(n))
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Vary", "Accept-Encoding, Accept-Language, User-Agent")
		writeMaybeGzip(w, r, page)
		return
	}
	w.Header().Set("Subscription-Userinfo", subscription.UserInfoHeader(u))
	w.Header().Set("Profile-Update-Interval", "12")
	w.Header().Set("Profile-Title", "base64:"+b64(s.S.Setting(ctx, store.SetServerName)+" - "+u.Username))
	w.Header().Set("Profile-Web-Page-Url", subURL)
	if !store.Allowed(u.Status) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(""))
		return
	}
	if len(parts) >= 2 && parts[1] == "json" {
		js, err := sc.XrayJSON()
		if err != nil {
			http.Error(w, "error", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(js)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(subscription.LinksBase64(sc.Build())))
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// pageApp: no app section (login code) on an external device's page.
func pageApp(external bool, f func() *subscription.AppSection) *subscription.AppSection {
	if external {
		return nil
	}
	return f()
}
