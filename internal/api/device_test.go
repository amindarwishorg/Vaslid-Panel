package api

import "testing"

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
}
