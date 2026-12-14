package store

import (
	"context"
	"strings"
	"testing"
)

// v1.5.0 About customization: settings saved by an older panel (no
// "about") load with every item shown; links and texts are validated; a
// saved customization round-trips with a new settings version.
func TestAppAboutSettings(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	old := `{"version":7,"enabled":true,"app_name":"Vaslid VPN","download_enabled":true,"download_per_day":2,"download_concurrent":8,"reset_tz":"UTC","login_limit":5,"max_devices":3,"code_visible":true,"auto_code":true,"mock_location":true,"auto_reconnect_default":true,"primary_color":"#0E9F6E","accent_color":"#2563EB"}`
	if err := s.SetSetting(ctx, SetAppSettings, old); err != nil {
		t.Fatal(err)
	}
	a := s.AppSettings(ctx)
	if a.Version != 7 || a.About != (AppAbout{}) {
		t.Fatalf("v1.4 settings: %+v", a)
	}
	for _, bad := range []AppAbout{{WebsiteURL: "http://x.example"}, {SourceURL: "javascript:alert(1)"}, {SupportURL: "ftp://x"},
		{TitleFa: "a<b"}, {TitleEn: "two\nlines"}, {SupportURL: "https://x.example/\"q"}, {BrandFa: string(make([]rune, 501))}} {
		b := a
		b.About = bad
		if err := b.Validate(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	a.About = AppAbout{HideVersion: true, HideSource: true, TitleFa: " درباره ما ", WebsiteURL: "https://vaslid.example", SupportURL: "tg://resolve?domain=x", SupportFa: "تلگرام"}
	saved, err := s.SaveAppSettings(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	got := s.AppSettings(ctx)
	if got.Version != 8 || saved.Version != 8 || got.About.TitleFa != "درباره ما" || !got.About.HideSource || got.About.SupportURL != "tg://resolve?domain=x" {
		t.Fatalf("round trip: %+v", got.About)
	}
}

// v1.8.0: the Legal section's new options are validated and normalised.
func TestAppLegalV180(t *testing.T) {
	ok := AppLegal{Hidden: true, HideShortcut: true, DescFa: "توضیح", LicensesFa: "مجوزها", SourceEn: "Source",
		Links: []LegalLink{{LabelFa: "قوانین", URL: "https://example.com/rules"}}, Off: []string{"notice", "notice", "licenses"}}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	if len(ok.Off) != 2 {
		t.Fatalf("duplicate off items kept: %v", ok.Off)
	}
	for name, l := range map[string]AppLegal{
		"http link":       {Links: []LegalLink{{LabelFa: "x", URL: "http://example.com"}}},
		"link no label":   {Links: []LegalLink{{URL: "https://example.com"}}},
		"quote in link":   {Links: []LegalLink{{LabelEn: "x", URL: "https://example.com/\"onclick"}}},
		"six links":       {Links: make([]LegalLink, 6)},
		"bad off":         {Off: []string{"bogus"}},
		"bidi label":      {LicensesEn: "Licences ‮"},
		"desc too long":   {DescFa: strings.Repeat("ا", 301)},
		"markup in desc":  {DescEn: "<b>x</b>"},
		"newline in name": {SourceFa: "a\nb"},
	} {
		if err := l.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// v1.8.0: the "while active" refresh is 0 or 1..1440 minutes.
func TestAppRefreshActiveMinutes(t *testing.T) {
	for _, ok := range []int{0, 1, 5, 1440} {
		r := AppRefresh{ActiveMinutes: ok}
		if err := r.validate(); err != nil {
			t.Errorf("%d refused: %v", ok, err)
		}
	}
	for _, bad := range []int{-1, 1441} {
		r := AppRefresh{ActiveMinutes: bad}
		if r.validate() == nil {
			t.Errorf("%d accepted", bad)
		}
	}
}
