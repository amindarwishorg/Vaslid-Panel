package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// §19 (v1.7.0, real finding on the test panel): with a separate
// subscription domain the admin UI answered 404 there, but the admin API
// (login included) answered on it. Now the subscription domain serves only
// users: subscription pages, the App API and the health check.
func TestSubDomainServesUsersOnly(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.s.SetSetting(ctx, store.SetPanelDomain, "panel.example.com")
	h.s.SetSetting(ctx, store.SetSubDomain, "sub.example.com")
	hd := h.srv.Handler()
	req := func(method, host, path string) int {
		r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(`{"username":"x","password":"y"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		hd.ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		method, path string
		sub, panel   int
	}{
		{"POST", "/api/auth/login", 404, 401},
		{"GET", "/api/auth/me", 404, 401},
		{"GET", "/api/users", 404, 401},
		{"POST", "/api/agent/enroll", 404, 400},
		{"GET", "/api/echo-ip", 404, 200},
		{"GET", "/api/health", 200, 200},
		{"GET", "/api/app/v1/info", 200, 200},
		{"GET", "/", 404, 302},
	} {
		if got := req(c.method, "sub.example.com", c.path); got != c.sub {
			t.Errorf("sub %s %s = %d, want %d", c.method, c.path, got, c.sub)
		}
		if got := req(c.method, "panel.example.com", c.path); got != c.panel && !(c.panel == 400 && got >= 400 && got != 404) && !(c.path == "/" && got != 404) {
			t.Errorf("panel %s %s = %d, want %d", c.method, c.path, got, c.panel)
		}
	}
	// the same domain for both: nothing is hidden
	h.s.SetSetting(ctx, store.SetSubDomain, "panel.example.com")
	if got := req("POST", "panel.example.com", "/api/auth/login"); got != 401 {
		t.Fatalf("same domain login = %d", got)
	}
	// a port in Host is ignored
	h.s.SetSetting(ctx, store.SetSubDomain, "sub.example.com")
	if got := req("GET", "sub.example.com:8443", "/api/users"); got != http.StatusNotFound {
		t.Fatalf("sub with port = %d", got)
	}
}
