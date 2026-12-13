package store

import (
	"strconv"
	"strings"
	"unicode"
)

// App text customisation (v1.6.0, V-19): the admin may replace a fixed
// list of the app's texts (shown after sign-in; the sign-in screen always
// uses the app's own texts, it has no settings yet). Defaults are the app's
// own strings (android/app/src/main/res/values*/strings.xml, kept equal by
// TestAppTextDefaultsMatchApp). An empty override is the app's text.
type AppTextKey struct {
	Key  string `json:"key"`
	Max  int    `json:"max"` // runes
	Fa   string `json:"fa"`  // the app's own text
	En   string `json:"en"`
	Area string `json:"area"` // tabs | connection | protocol | account
}

// AppTextKeys lists the texts the panel may change.
var AppTextKeys = []AppTextKey{
	{"tab_connection", 16, "اتصال", "Connection", "tabs"},
	{"tab_protocol", 16, "پروتکل", "Protocol", "tabs"},
	{"tab_account", 16, "حساب", "Account", "tabs"},
	{"connect", 24, "اتصال", "Connect", "connection"},
	{"disconnect", 24, "قطع اتصال", "Disconnect", "connection"},
	{"state_connected", 32, "متصل", "Connected", "connection"},
	{"state_connecting", 32, "در حال اتصال…", "Connecting…", "connection"},
	{"state_reconnecting", 32, "در حال اتصال مجدد…", "Reconnecting…", "connection"},
	{"state_disconnected", 32, "قطع", "Disconnected", "connection"},
	{"selected_endpoint", 40, "سرور انتخاب‌شده", "Selected server", "connection"},
	{"choose_endpoint", 80, "یک سرور در زبانه پروتکل انتخاب کنید", "Choose a server in the Protocol tab", "connection"},
	{"exit_ip", 40, "IP خروجی تأییدشده", "Verified exit IP", "connection"},
	{"endpoints_title", 40, "سرورها و پروتکل‌ها", "Servers and protocols", "protocol"},
	{"no_endpoints", 160, "هیچ سروری برای این حساب تعریف نشده است.", "No server is configured for this account.", "protocol"},
	{"refresh", 24, "به‌روزرسانی", "Refresh", "protocol"},
	{"account_title", 40, "حساب کاربری", "Account", "account"},
	// v1.7.0 (X-18). Not offered: the descriptions of the kill switch and
	// of mock location (what a permission or the system setting does must
	// not be reworded into something misleading) and every error text.
	{"auto_reconnect", 32, "اتصال مجدد خودکار", "Auto reconnect", "connection"},
	{"auto_reconnect_desc", 160, "اگر اتصال قطع شود (تغییر شبکه، خطا) دوباره وصل می‌شود؛ قطع اتصال توسط شما همیشه نهایی است.", "Reconnects after a drop (network change, error). Disconnecting yourself is always final.", "connection"},
	{"kill_switch", 48, "قطع اینترنت بدون VPN (Kill Switch)", "Block internet without VPN (kill switch)", "connection"},
	{"mock_location", 40, "هماهنگ کردن موقعیت با VPN", "Sync location with VPN", "connection"},
	{"upload", 16, "ارسال", "Upload", "connection"},
	{"download", 16, "دریافت", "Download", "connection"},
	{"test_group", 32, "آزمون این گروه", "Test this group", "protocol"},
	{"ping_hint", 120, "تأخیر از همین گوشی و بیرون از VPN اندازه‌گیری می‌شود.", "Delay is measured from this phone, outside the VPN.", "protocol"},
	{"sort_by_ping", 32, "مرتب‌سازی بر اساس تأخیر", "Sort by delay", "protocol"},
	{"data_usage", 32, "مصرف حجم", "Data usage", "account"},
	{"devices", 32, "دستگاه‌های برنامه", "App devices", "account"},
	{"support", 32, "پشتیبانی", "Support", "account"},
	{"logout", 24, "خروج از حساب", "Sign out", "account"},
	{"subscription_link", 40, "لینک اشتراک", "Subscription link", "account"},
	{"legal_title", 40, "حقوقی و مجوزها", "Legal and licences", "account"},
}

// AppText is one override (both languages optional).
type AppText struct {
	Fa string `json:"fa"`
	En string `json:"en"`
}

func appTextKey(k string) *AppTextKey {
	for i := range AppTextKeys {
		if AppTextKeys[i].Key == k {
			return &AppTextKeys[i]
		}
	}
	return nil
}

// validateTexts drops empty overrides and checks keys and lengths. No
// markup, no line breaks, no control characters and no "%" (the app
// formats some texts; an override never reaches a format string).
func validateTexts(m map[string]AppText) (map[string]AppText, error) {
	bad := func(msg string) error { return &ValidationError{Msg: msg} }
	out := map[string]AppText{}
	for k, v := range m {
		def := appTextKey(k)
		if def == nil {
			return nil, bad("متن ناشناخته: " + k)
		}
		v.Fa, v.En = strings.TrimSpace(v.Fa), strings.TrimSpace(v.En)
		for _, s := range []string{v.Fa, v.En} {
			if len([]rune(s)) > def.Max {
				return nil, bad("متن «" + def.Fa + "» حداکثر " + itoaFa(def.Max) + " نویسه باشد")
			}
			if strings.ContainsAny(s, "<>%") || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) }) >= 0 {
				return nil, bad("متن‌های اپ یک خط و بدون < > % باشند")
			}
		}
		if v.Fa != "" || v.En != "" {
			out[k] = v
		}
	}
	return out, nil
}

func itoaFa(n int) string {
	d := []rune("۰۱۲۳۴۵۶۷۸۹")
	s := []rune{}
	for _, c := range []byte(strconv.Itoa(n)) {
		s = append(s, d[c-'0'])
	}
	return string(s)
}
