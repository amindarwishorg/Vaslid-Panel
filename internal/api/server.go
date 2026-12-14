// Package api is the panel's HTTP layer: the admin REST API (session cookie +
// CSRF token, or API key), the public subscription endpoints, the agent
// enrolment endpoint and the embedded web UI.
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/backup"
	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/jobs"
	"github.com/amindarwishorg/vaslid-panel/internal/nodes"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/telemetry"
)

// TLSProvider exposes the panel's certificate machinery to the API.
type TLSProvider interface {
	// Obtain requests/renews a certificate for domain now.
	Obtain(ctx context.Context, domain string) error
	// PanelCert returns PEM cert/key of the panel domain ("" if none).
	PanelCert(ctx context.Context) (certPEM, keyPEM string)
	// Info describes the current certificate.
	Info(ctx context.Context) map[string]any
}

// Server wires dependencies for the HTTP handlers.
type Server struct {
	// v1.8.0: per-user refresh retries (throttle)
	refreshUserMu sync.Mutex
	refreshUserAt map[int64]int64
	S             *store.Store
	Nodes         *nodes.Manager
	CA            *certs.CA
	Jobs          *jobs.Registry

	subKeyMu sync.Mutex
	subKey   []byte
	Sampler  *telemetry.Sampler
	Paths    backup.Paths
	TLS      TLSProvider
	Log      *slog.Logger
	Web      http.Handler // embedded SPA
	// Restart is invoked by the "restart panel" button.
	Restart func()
	// Executable is the path of the running binary (migration).
	Executable string
	Started    time.Time

	limiter *rateLimiter
}

type ctxKey int

const principalKey ctxKey = 1

func principal(r *http.Request) *auth.Principal {
	p, _ := r.Context().Value(principalKey).(*auth.Principal)
	return p
}

// Env returns protocol environment facts (panel certificate).
func (s *Server) Env() protocols.Env {
	ctx := context.Background()
	e := protocols.Env{PanelDomain: s.S.Setting(ctx, store.SetPanelDomain)}
	if s.TLS != nil {
		e.PanelCertPEM, e.PanelKeyPEM = s.TLS.PanelCert(ctx)
	}
	return e
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var ve *store.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, 400, map[string]string{"error": ve.Msg})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, 404, map[string]string{"error": "مورد یافت نشد"})
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, 409, map[string]string{"error": "مورد تکراری است"})
	default:
		slog.Default().Error("api error", "err", err)
		writeJSON(w, 500, map[string]string{"error": "خطای داخلی سرور"})
	}
}

func badRequest(w http.ResponseWriter, msg string) {
	writeJSON(w, 400, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(v); err != nil {
		return &store.ValidationError{Msg: "درخواست نامعتبر است"}
	}
	return nil
}

func pathID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, &store.ValidationError{Msg: "شناسه نامعتبر است"}
	}
	return id, nil
}

func clientIP(r *http.Request) string {
	if c := forwardedClient(r.RemoteAddr, r.Header.Get("X-Forwarded-For")); c != "" {
		return c
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) audit(r *http.Request, action, target, detail string) {
	actor := "?"
	if p := principal(r); p != nil {
		actor = p.Username
	}
	s.S.Audit(r.Context(), actor, action, target, detail, clientIP(r))
}

// ---- rate limiting (login brute force) ----

type rateLimiter struct {
	mu    sync.Mutex
	hits  map[string][]time.Time
	swept time.Time
}

func (l *rateLimiter) allow(key string, max int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < window {
			h = append(h, t)
		}
	}
	if len(h) >= max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	// keys whose hits are all older than every window in use (≤ 10 min) are
	// dropped once in a while, so a flood of source addresses cannot grow the
	// map without bound
	if len(l.hits) > 4096 && now.Sub(l.swept) > time.Minute {
		l.swept = now
		for k, ts := range l.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > rateLimitMaxWindow {
				delete(l.hits, k)
			}
		}
	}
	return true
}

// rateLimitMaxWindow bounds the windows passed to allow (login, enrolment,
// install report: 10 min; subscription: 1 min; app login budget: 1 hour).
const rateLimitMaxWindow = time.Hour

// count returns the hits of key within window (without adding one).
func (l *rateLimiter) count(key string, window time.Duration) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, t := range l.hits[key] {
		if time.Since(t) < window {
			n++
		}
	}
	return n
}

// limiterSource is the rate-limit key of a client address: an IPv6 client
// controls at least a /64, so the /64 is one source.
func limiterSource(ip string) string {
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ip
}

func (l *rateLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.hits, key)
	l.mu.Unlock()
}

// ---- middleware ----

const sessionCookie = "vsl_session"

func nonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if requestSecure(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// authenticate resolves the caller from the session cookie or API key.
// Unsafe methods with cookie auth must carry the CSRF token and a same-origin
// Origin header (defence in depth on top of SameSite=Strict).
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			if _, err := s.S.LookupAPIKey(ctx, strings.TrimPrefix(h, "Bearer ")); err != nil {
				writeJSON(w, 401, map[string]string{"error": "کلید API نامعتبر است"})
				return
			}
			p := &auth.Principal{Username: "api-key", Owner: true, APIKey: true}
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, principalKey, p)))
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeJSON(w, 401, map[string]string{"error": "ابتدا وارد شوید"})
			return
		}
		sess, err := s.S.LookupSession(ctx, c.Value)
		if err != nil {
			writeJSON(w, 401, map[string]string{"error": "نشست منقضی شده است؛ دوباره وارد شوید"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRF)) != 1 {
				writeJSON(w, 403, map[string]string{"error": "توکن CSRF نامعتبر است"})
				return
			}
			if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r) {
				writeJSON(w, 403, map[string]string{"error": "درخواست از مبدأ غیرمجاز"})
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, principalKey, sess.Admin.Principal())))
	})
}

func sameOrigin(origin string, r *http.Request) bool {
	o := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	return strings.EqualFold(o, r.Host)
}

// need wraps a handler with a permission check.
func need(perm auth.Permission, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !principal(r).Can(perm) {
			writeJSON(w, 403, map[string]string{"error": "شما به این بخش دسترسی ندارید"})
			return
		}
		h(w, r)
	}
}

func ownerOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !principal(r).Owner {
			writeJSON(w, 403, map[string]string{"error": "فقط ادمین اصلی مجاز است"})
			return
		}
		h(w, r)
	}
}

// Handler builds the full HTTP handler.
func (s *Server) Handler() http.Handler {
	if s.limiter == nil {
		s.limiter = &rateLimiter{hits: map[string][]time.Time{}}
	}
	if s.Started.IsZero() {
		s.Started = time.Now()
	}
	api := http.NewServeMux()
	s.routes(api)
	authed := s.authenticate(api)

	root := http.NewServeMux()
	// public
	root.HandleFunc("POST /api/auth/login", s.login)
	root.HandleFunc("POST /api/agent/enroll", s.enroll)
	root.HandleFunc("POST /api/agent/install-report", s.installReport)
	s.appRoutes(root)
	root.HandleFunc("GET /api/echo-ip", s.echoIP) // tunnels: exit IP verification
	root.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	root.Handle("/api/", authed)
	root.HandleFunc("/", s.front)
	return securityHeaders(s.subDomainGuard(root))
}

// onSubDomain: the request came in on a subscription domain (current, or
// replaced and still in its grace period) that is not the panel's own domain.
func (s *Server) onSubDomain(r *http.Request) bool {
	ctx := r.Context()
	panel := strings.ToLower(s.S.Setting(ctx, store.SetPanelDomain))
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" || host == panel {
		return false
	}
	if host == strings.ToLower(s.S.Setting(ctx, store.SetSubDomain)) {
		return true
	}
	for _, d := range s.S.PrevSubDomains(ctx) {
		if host == d {
			return true
		}
	}
	return false
}

// subDomainGuard (v1.7.0, §19): a separate subscription domain serves users
// only — subscription pages, the App API and the health check. The admin
// API (login included), agent enrolment and the echo check answer 404 there,
// as the admin UI already did, so the subscription address never works as
// an admin address.
func (s *Server) subDomainGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/api/app/v1/") && p != "/api/health" && s.onSubDomain(r) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// front dispatches subscription and UI requests by host and path.
func (s *Server) front(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	subPath := strings.TrimRight(s.S.Setting(ctx, store.SetSubPath), "/")
	if subPath == "" {
		subPath = "/sub"
	}
	if strings.HasPrefix(r.URL.Path, subPath+"/") {
		s.subscription(w, r, subPath)
		return
	}
	if s.onSubDomain(r) {
		// A subscription domain (current or replaced) never exposes the admin UI.
		http.NotFound(w, r)
		return
	}
	panelPath := s.S.Setting(ctx, store.SetPanelPath)
	if panelPath == "" {
		panelPath = "/"
	}
	if !strings.HasSuffix(panelPath, "/") {
		panelPath += "/"
	}
	if r.URL.Path+"/" == panelPath {
		http.Redirect(w, r, panelPath, http.StatusFound)
		return
	}
	if !strings.HasPrefix(r.URL.Path, panelPath) {
		http.NotFound(w, r)
		return
	}
	if s.Web == nil {
		http.Error(w, "web UI not built", 503)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	http.StripPrefix(strings.TrimSuffix(panelPath, "/"), s.Web).ServeHTTP(w, r)
}

// errText is the user-facing text of an error (writeErr's messages), for
// per-item results of bulk operations.
func errText(err error) string {
	var ve *store.ValidationError
	switch {
	case errors.As(err, &ve):
		return ve.Msg
	case errors.Is(err, store.ErrNotFound):
		return "مورد یافت نشد"
	case errors.Is(err, store.ErrConflict):
		return "تداخل هم‌زمان؛ دوباره تلاش کنید"
	default:
		slog.Default().Error("api error", "err", err)
		return "خطای داخلی سرور"
	}
}

// requestSecure: HTTPS directly or through a trusted proxy (proxy.go).
func requestSecure(r *http.Request) bool {
	return requestSecureFrom(r.TLS != nil, r.RemoteAddr, r.Header.Get("X-Forwarded-Proto"))
}
