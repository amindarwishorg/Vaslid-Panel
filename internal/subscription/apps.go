package subscription

import (
	"html/template"
	"net/url"
	"sort"
	"strings"
)

// Client apps listed on the subscription page.
//
// Every download URL is an official source (the project's GitHub releases,
// its own website, or its store page) and every "open in app" deep link is
// one the client implements for a subscription URL. Sources, checked
// 2026-11-24:
//
//   - v2rayNG: intent filter scheme "v2rayng", hosts install-config and
//     install-sub; the "url" query parameter is imported, the URI fragment is
//     the name.
//     https://github.com/2dust/v2rayNG/blob/master/V2rayNG/app/src/main/AndroidManifest.xml
//     https://github.com/2dust/v2rayNG/blob/master/V2rayNG/app/src/main/java/com/v2ray/ang/ui/UrlSchemeActivity.kt
//     Downloads: https://github.com/2dust/v2rayNG/releases (README).
//   - Hiddify: "hiddify://import/<subscription URL>#<name>" (path form) on
//     Android, iOS, macOS, Windows and Linux.
//     https://github.com/hiddify/hiddify-app/blob/main/lib/utils/link_parsers.dart
//     https://github.com/hiddify/hiddify-app/blob/main/test/utils/link_parsers_test.dart
//     https://github.com/hiddify/hiddify-app/blob/main/ios/Runner/Info.plist (CFBundleURLSchemes)
//     Downloads: README of https://github.com/hiddify/hiddify-app
//   - v2rayN (desktop counterpart of v2rayNG): https://github.com/2dust/v2rayN (README).
//   - Happ: download table at https://www.happ.su/main (official docs). The docs
//     mention deep links but do not document an import scheme for a plain
//     subscription URL, so no "open" button.
//   - V2Box, Streisand, Shadowrocket: App Store pages (apps.apple.com ids
//     6446814690, 6450534064, 932747118). No official documentation of an
//     import URL scheme was found, so no "open" button.
type appDef struct {
	Name  string
	Deep  func(sub, name string) string // nil: no documented deep link
	Links []AppLink
}

// AppLink is one official download source of an app.
type AppLink struct {
	Platform string // android|ios|windows|macos|linux
	Label    string
	URL      string
}

// App is a client app rendered on the page.
type App struct {
	Name      string
	Initial   string
	Key       string
	Deep      template.URL // empty when the app documents no import link
	Links     []AppLink
	Suggested bool
}

var platformLabel = map[string]string{"android": "Android", "ios": "iOS", "windows": "Windows", "macos": "macOS", "linux": "Linux"}

func links(pairs ...string) []AppLink {
	var out []AppLink
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, AppLink{Platform: pairs[i], Label: platformLabel[pairs[i]], URL: pairs[i+1]})
	}
	return out
}

var appDefs = []appDef{
	{Name: "v2rayNG", Deep: func(sub, name string) string {
		return "v2rayng://install-sub?url=" + url.QueryEscape(sub) + "#" + url.PathEscape(name)
	}, Links: links("android", "https://github.com/2dust/v2rayNG/releases/latest")},
	{Name: "Hiddify", Deep: func(sub, name string) string {
		return "hiddify://import/" + sub + "#" + url.PathEscape(name)
	}, Links: links(
		"android", "https://github.com/hiddify/hiddify-app/releases/latest",
		"ios", "https://apps.apple.com/us/app/hiddify-proxy-vpn/id6596777532",
		"windows", "https://github.com/hiddify/hiddify-app/releases/latest",
		"macos", "https://github.com/hiddify/hiddify-app/releases/latest",
		"linux", "https://github.com/hiddify/hiddify-app/releases/latest")},
	{Name: "Happ", Links: links(
		"android", "https://github.com/Happ-proxy/happ-android/releases/latest",
		"ios", "https://apps.apple.com/us/app/happ-proxy-utility/id6504287215",
		"windows", "https://github.com/Happ-proxy/happ-desktop/releases/latest",
		"macos", "https://apps.apple.com/us/app/happ-proxy-utility/id6504287215",
		"linux", "https://github.com/Happ-proxy/happ-desktop/releases/latest")},
	{Name: "V2Box", Links: links("ios", "https://apps.apple.com/us/app/v2box-v2ray-client/id6446814690")},
	{Name: "Streisand", Links: links("ios", "https://apps.apple.com/us/app/streisand/id6450534064")},
	{Name: "Shadowrocket", Links: links("ios", "https://apps.apple.com/us/app/shadowrocket/id932747118")},
	{Name: "v2rayN", Links: links(
		"windows", "https://github.com/2dust/v2rayN/releases/latest",
		"macos", "https://github.com/2dust/v2rayN/releases/latest",
		"linux", "https://github.com/2dust/v2rayN/releases/latest")},
}

// pageApps lists the apps; the ones that run on the visitor's platform come
// first and are marked as suggested (nothing is hidden). The sub URL must be
// an http(s) URL, otherwise no deep links are produced.
func pageApps(subURL, name, platform string) []App {
	okURL := strings.HasPrefix(subURL, "https://") || strings.HasPrefix(subURL, "http://")
	var out []App
	for _, d := range appDefs {
		a := App{Name: d.Name, Initial: strings.ToUpper(d.Name[:1]), Key: strings.ToLower(d.Name)}
		for _, l := range d.Links {
			if l.Platform == platform {
				a.Suggested = true
			}
		}
		// The detected platform's download comes first.
		a.Links = append(a.Links, d.Links...)
		sort.SliceStable(a.Links, func(i, j int) bool { return a.Links[i].Platform == platform && a.Links[j].Platform != platform })
		if d.Deep != nil && okURL {
			a.Deep = template.URL(d.Deep(subURL, name)) // fixed scheme; the sub URL is escaped or a plain https URL
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Suggested && !out[j].Suggested })
	return out
}
