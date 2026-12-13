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

// §19: the account lists the official app addresses (subscription domain
// first); whoami names the device, so an app can check that a new address
// is the same panel before it moves there.
func TestAppAccountBases(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "bases"}, 0)
	code, _ := h.s.SetLoginCode(ctx, u.ID, "")
	d := newAppDev(h)
	d.enroll(code)
	bases := func() []any {
		_, m := d.call("GET", "/api/app/v1/account", nil, d.access)
		b, _ := m["bases"].([]any)
		return b
	}
	if b := bases(); len(b) != 1 || !strings.HasPrefix(b[0].(string), "https://") {
		t.Fatalf("no domains: %v", b)
	}
	h.s.SetSetting(ctx, store.SetPanelDomain, "panel.example.com")
	h.s.SetSetting(ctx, store.SetSubDomain, "sub.example.com")
	if b := bases(); len(b) != 2 || b[0] != "https://sub.example.com" || b[1] != "https://panel.example.com" {
		t.Fatalf("two domains: %v", b)
	}
	h.s.SetSetting(ctx, store.SetPanelPort, "8443")
	if b := bases(); b[0] != "https://sub.example.com:8443" || b[1] != "https://panel.example.com:8443" {
		t.Fatalf("port: %v", b)
	}
	h.s.SetSetting(ctx, store.SetSubDomain, "")
	h.s.SetSetting(ctx, store.SetPanelPort, "")
	if b := bases(); len(b) != 1 || b[0] != "https://panel.example.com" {
		t.Fatalf("panel domain only: %v", b)
	}
	_, m := d.call("GET", "/api/app/v1/whoami", nil, d.access)
	if int64(m["device_id"].(float64)) != d.id {
		t.Fatalf("whoami: %v", m)
	}
}

// §19: a replaced subscription domain stays served for users (certificate
// policy, App API, subscription pages) during its grace period, never the
// admin API; it is not an official address any more, and setting it again
// takes it off the list.
func TestSubDomainChangeGrace(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	h.s.SetSetting(ctx, store.SetPanelDomain, "panel.example.com")
	h.s.SetSetting(ctx, store.SetSubDomain, "old.example.com")
	// PUT /api/settings refuses a domain that does not resolve to this
	// server; the store call is what the handler runs after saving
	h.s.SetSetting(ctx, store.SetSubDomain, "new.example.com")
	if err := h.s.NoteSubDomainChange(ctx, "old.example.com", "new.example.com", "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	if p := h.s.PrevSubDomains(ctx); len(p) != 1 || p[0] != "old.example.com" {
		t.Fatalf("prev: %v", p)
	}
	hd := h.srv.Handler()
	req := func(host, path string) int {
		r := httptest.NewRequest("GET", "https://"+host+path, nil)
		w := httptest.NewRecorder()
		hd.ServeHTTP(w, r)
		return w.Code
	}
	if c := req("old.example.com", "/api/users"); c != 404 {
		t.Fatalf("admin API on the old subscription domain: %d", c)
	}
	if c := req("old.example.com", "/api/app/v1/info"); c != 200 {
		t.Fatalf("App API on the old subscription domain: %d", c)
	}
	// the panel domain never becomes a "previous subscription domain"
	h.s.NoteSubDomainChange(ctx, "panel.example.com", "new.example.com", "panel.example.com")
	// back to the old name: it leaves the list
	h.s.NoteSubDomainChange(ctx, "new.example.com", "old.example.com", "panel.example.com")
	if p := h.s.PrevSubDomains(ctx); len(p) != 1 || p[0] != "new.example.com" {
		t.Fatalf("prev after switching back: %v", p)
	}
}
