package store

import (
	"context"
	"encoding/xml"
	"os"
	"reflect"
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
	for _, k := range AppTextKeys {
		if fa[k.Key] != k.Fa || en[k.Key] != k.En {
			t.Errorf("%s: panel %q/%q, app %q/%q", k.Key, k.Fa, k.En, fa[k.Key], en[k.Key])
		}
		if len([]rune(k.Fa)) > k.Max || len([]rune(k.En)) > k.Max {
			t.Errorf("%s: default longer than its limit", k.Key)
		}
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
		func(a *AppSettings) { a.Texts = map[string]AppText{"login_title": {Fa: "x"}} }, // not customisable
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
