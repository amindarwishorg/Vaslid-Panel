package store

import (
	"context"
	"encoding/xml"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestAppTextDefaultsMatchApp: the defaults the panel shows are the app's
// own strings (fa: values/, en: values-en/).
func TestAppTextDefaultsMatchApp(t *testing.T) {
	read := func(dir string) map[string]string {
		b, err := os.ReadFile("../../android/app/src/main/res/" + dir + "/strings.xml")
		if err != nil {
			t.Skip("android sources not present")
		}
		var res struct {
			S []struct {
				Name string `xml:"name,attr"`
				Text string `xml:",chardata"`
			} `xml:"string"`
		}
		if err := xml.Unmarshal(b, &res); err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, s := range res.S {
			m[s.Name] = strings.ReplaceAll(s.Text, `\'`, "'")
		}
		return m
	}
	fa, en := read("values"), read("values-en")
	conv := regexp.MustCompile(`%([1-9])\$[sd]`)
	for _, k := range AppTextKeys {
		if appTextExtras[k.Key] {
			if k.Fa != "" || k.En != "" {
				t.Errorf("%s: an extra has no app text", k.Key)
			}
			continue
		}
		if conv.ReplaceAllString(fa[k.Key], "{$1}") != k.Fa || conv.ReplaceAllString(en[k.Key], "{$1}") != k.En {
			t.Errorf("%s: panel %q/%q, app %q/%q", k.Key, k.Fa, k.En, fa[k.Key], en[k.Key])
		}
		if len([]rune(k.Fa)) > k.Max || len([]rune(k.En)) > k.Max {
			t.Errorf("%s: default longer than its limit", k.Key)
		}
		if textPlaceholders(k.Fa) != textPlaceholders(k.En) {
			t.Errorf("%s: fa and en placeholders differ", k.Key)
		}
	}
	// the app accepts exactly these keys with these limits (data/Models.kt AppTexts.KEYS)
	b, err := os.ReadFile("../../android/app/src/main/java/com/vaslid/vpn/data/Models.kt")
	if err != nil {
		t.Skip("android sources not present")
	}
	app := map[string]int{}
	for _, m := range regexp.MustCompile(`"([a-z0-9_]+)" to (\d+)`).FindAllStringSubmatch(string(b[strings.Index(string(b), "object AppTexts"):]), -1) {
		n, _ := strconv.Atoi(m[2])
		app[m[1]] = n
	}
	if len(app) != len(AppTextKeys) {
		t.Errorf("app knows %d keys, panel %d", len(app), len(AppTextKeys))
	}
	for _, k := range AppTextKeys {
		if app[k.Key] != k.Max {
			t.Errorf("%s: app limit %d, panel %d", k.Key, app[k.Key], k.Max)
		}
	}
}

// v1.8.0: placeholders are kept, reordered freely, never added.
func TestAppTextPlaceholders(t *testing.T) {
	out, err := validateTexts(map[string]AppText{"data_of": {Fa: "{2} / {1}", En: "{1} out of {2}"}, "notif_totals": {En: "↑{1} ↓{2}"}})
	if err != nil || out["data_of"].Fa != "{2} / {1}" {
		t.Fatal(out, err)
	}
}

func TestAppTextsLegalExitIP(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a := s.AppSettings(ctx)
	if a.HideExitIP || len(a.Texts) != 0 || !reflect.DeepEqual(a.Legal, AppLegal{}) {
		t.Fatal("defaults: exit IP shown, no overrides, no legal text")
	}
	a.HideExitIP = true
	a.Texts = map[string]AppText{"connect": {Fa: " وصل شو ", En: "Go"}, "refresh": {}}
	a.Legal = AppLegal{OperatorFa: "شرکت نمونه", PrivacyURL: "https://example.com/privacy", NoticeEn: "Service operated by Example."}
	out, err := s.SaveAppSettings(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if !out.HideExitIP || out.Texts["connect"].Fa != "وصل شو" || len(out.Texts) != 1 || out.Legal.OperatorFa != "شرکت نمونه" {
		t.Fatalf("saved: %+v", out)
	}
	bad := []func(*AppSettings){
		func(a *AppSettings) { a.Texts = map[string]AppText{"kill_switch_desc": {Fa: "x"}} },     // a fixed safety warning
		func(a *AppSettings) { a.Texts = map[string]AppText{"days_left": {Fa: "روز مانده"}} },    // placeholder dropped
		func(a *AppSettings) { a.Texts = map[string]AppText{"days_left": {En: "{1} {1} days"}} }, // placeholder twice
		func(a *AppSettings) { a.Texts = map[string]AppText{"data_of": {En: "{1} of {3}"}} },     // unknown placeholder
		func(a *AppSettings) { a.Texts = map[string]AppText{"connect": {En: "Go {1}"}} },         // none in the app text
		func(a *AppSettings) { a.Texts = map[string]AppText{"connect": {En: "Go {x}"}} },         // stray braces
		func(a *AppSettings) { a.Texts = map[string]AppText{"connect": {Fa: strings.Repeat("ا", 25)}} },
		func(a *AppSettings) { a.Texts = map[string]AppText{"connect": {En: "100%"}} },
		func(a *AppSettings) { a.Texts = map[string]AppText{"connect": {En: "a\nb"}} },
		func(a *AppSettings) { a.Texts = map[string]AppText{"connect": {En: "<b>"}} },
		func(a *AppSettings) { a.Legal.PrivacyURL = "http://example.com" },
		func(a *AppSettings) { a.Legal.TermsURL = "javascript:alert(1)" },
		func(a *AppSettings) { a.Legal.NoticeFa = strings.Repeat("x", 2001) },
		func(a *AppSettings) { a.Legal.OperatorEn = "a\nb" },
	}
	for i, f := range bad {
		b := s.AppSettings(ctx)
		f(&b)
		if _, err := s.SaveAppSettings(ctx, b); err == nil {
			t.Errorf("bad %d accepted", i)
		}
	}
}
