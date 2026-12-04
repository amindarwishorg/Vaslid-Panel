package api

import (
	"context"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// The OS version is shown only when the client states it; nothing is guessed.
func TestOSVersionFromUserAgent(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36":          "Android 14",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_2_1 like Mac OS X) AppleWebKit": "iOS 17.2.1",
		"HiddifyNext/2.5.7 (android)":                                          "",
		"v2rayNG/1.9.30":                                                       "",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64)":                            "Windows NT 10.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15": "macOS 10.15.7",
		"Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X)":                        "iPadOS 16.6",
	} {
		if got := osVersion(ua); got != want {
			t.Errorf("%q: got %q, want %q", ua, got, want)
		}
	}
}

// Security review v1.1.0: the IP wizard creates cores and hosts, so the
// nodes permission alone must not reach it; host bulk access needs hosts;
// creating a group with a user needs groups.
func TestWizardAndBulkRBAC(t *testing.T) {
	h := newHarness(t)
	if h.login("owner", "owner-password-1", "") != 200 {
		t.Fatal("login")
	}
	if code, _ := h.do("POST", "/api/admins", map[string]any{"username": "netops", "password": "netops-pass-1", "permissions": []string{"nodes", "users"}}, true); code != 200 {
		t.Fatal("create admin", code)
	}
	h.do("POST", "/api/auth/logout", nil, true)
	if h.login("netops", "netops-pass-1", "") != 200 {
		t.Fatal("netops login")
	}
	if code, _ := h.do("POST", "/api/nodes/1/ips/1/provision", map[string]any{"access": "keep", "pptp": true}, true); code != 403 {
		t.Fatalf("nodes-only admin reached the wizard: %d", code)
	}
	if code, _ := h.do("POST", "/api/hosts/bulk-access", map[string]any{"ids": []int{1}, "mode": "public"}, true); code != 403 {
		t.Fatalf("bulk host access without hosts permission: %d", code)
	}
	if code, _ := h.do("POST", "/api/users", map[string]any{"username": "u1_amir", "create_group": true}, true); code != 403 {
		t.Fatalf("group created without groups permission: %d", code)
	}
	if code, _ := h.do("POST", "/api/users", map[string]any{"username": "u1_amir"}, true); code != 200 {
		t.Fatalf("plain user creation must still work: %d", code)
	}
	// v1.2.0 core placement: hosts into a group needs the hosts permission
	ctx := context.Background()
	n, _ := h.s.CreateNode(ctx, store.NodeInput{Name: "rbac-n", Address: "rbac.example.test", AgentPort: 62050, UsageRatio: 1})
	g, _ := h.s.SaveGroup(ctx, 0, store.GroupInput{Name: "rbac-g"})
	h.do("POST", "/api/auth/logout", nil, true)
	h.login("owner", "owner-password-1", "")
	h.do("POST", "/api/admins", map[string]any{"username": "coreops", "password": "coreops-pass-1", "permissions": []string{"cores"}}, true)
	h.do("POST", "/api/auth/logout", nil, true)
	h.login("coreops", "coreops-pass-1", "")
	wg := func(name string, group int64) int {
		code, _ := h.do("POST", "/api/cores", map[string]any{"name": name, "protocol": "wireguard", "config": map[string]any{"port": 51990, "mtu": 1420},
			"placement": map[string]any{"node_id": n.ID, "group_id": group}}, true)
		return code
	}
	if code := wg("wg-rbac-g", g.ID); code != 403 {
		t.Fatalf("cores-only admin gave new hosts to a group: %d", code)
	}
	if cs, _ := h.s.ListCores(ctx, "wireguard"); len(cs) != 0 {
		t.Fatal("refused placement left a core")
	}
	if code := wg("wg-rbac", 0); code != 200 {
		t.Fatalf("placement without a group must work with the cores permission: %d", code)
	}
}

// Behind a TLS-terminating proxy: headers count only from trusted proxies.
func TestTrustedProxyHeaders(t *testing.T) {
	old := trustedProxies
	defer func() { trustedProxies = old }()
	trustedProxies = parseCIDRs("127.0.0.1, 10.0.0.0/8")
	if !requestSecureFrom(false, "127.0.0.1:5555", "https") || requestSecureFrom(false, "203.0.113.9:5555", "https") || requestSecureFrom(false, "127.0.0.1:5555", "http") {
		t.Fatal("X-Forwarded-Proto must count only from a trusted proxy")
	}
	if got := forwardedClient("127.0.0.1:1", "198.51.100.66, 203.0.113.7, 10.1.2.3"); got != "203.0.113.7" {
		t.Fatalf("right-most untrusted entry expected, got %q", got)
	}
	if got := forwardedClient("203.0.113.9:1", "198.51.100.66"); got != "" {
		t.Fatal("header from an untrusted peer must be ignored")
	}
	if got := forwardedClient("127.0.0.1:1", "not-an-ip"); got != "" {
		t.Fatal("malformed header must be ignored")
	}
	trustedProxies = nil
	if requestSecureFrom(false, "127.0.0.1:1", "https") || forwardedClient("127.0.0.1:1", "1.2.3.4") != "" {
		t.Fatal("default: no proxy trusted")
	}
}

// The subscription form key is random per panel and never returned by the
// settings API.
func TestSubCSRFKeySecret(t *testing.T) {
	h := newHarness(t)
	k1 := h.srv.subCSRF("tok")
	if k1 == "" || k1 == h.srv.subCSRF("other") {
		t.Fatal("token must depend on the subscription token")
	}
	if string(h.srv.subCSRFKey()) == string(h.srv.CA.CertPEM) || len(h.srv.subCSRFKey()) < 64 {
		t.Fatal("key must be a dedicated random secret")
	}
	if h.login("owner", "owner-password-1", "") != 200 {
		t.Fatal("login")
	}
	_, m := h.do("GET", "/api/settings", nil, false)
	if st, ok := m["settings"].(map[string]any); !ok || st["sub_csrf_key"] != nil {
		t.Fatalf("settings API must not return the key: %v", m["settings"])
	}
}
