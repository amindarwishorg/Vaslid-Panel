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
