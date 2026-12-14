package store

import (
	"regexp"
	"sort"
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
	Area string `json:"area"` // tabs | login | connection | protocol | ping | refresh | account | status | about | legal | notification | update | errors
}

// AppTextKeys lists the texts the panel may change (v1.8.0: every area of
// the app; generated from the app's strings.xml, kept equal by
// TestAppTextDefaultsMatchApp). {1}, {2}: the values the app fills in (its
// %1$s); an override keeps exactly the placeholders of the app's text.
// Never offered, so that the panel cannot reword them into something
// misleading: the safety warnings of the kill switch and mock location
// (kill_switch_note / mock_location_note add a line next to them), the
// sign-in privacy statement, the sign-out warning, why a server is hidden
// as insecure, the server identity and IPsec component errors, and the
// licence and source code notes (Legal has its own names for those).
// Extra keys have no app text: shown only when set.
var AppTextKeys = []AppTextKey{
	{"tab_connection", 16, "اتصال", "Connection", "tabs"},
	{"tab_protocol", 16, "پروتکل", "Protocol", "tabs"},
	{"tab_account", 16, "حساب", "Account", "tabs"},
	{"menu", 16, "منو", "Menu", "tabs"},
	{"login_title", 40, "ورود به Vaslid VPN", "Sign in to Vaslid VPN", "login"},
	{"login_hint", 160, "کد ورود ۶ کاراکتری را که در صفحه اشتراک شما نمایش داده شده است وارد کنید.", "Enter the 6-character login code shown on your subscription page.", "login"},
	{"login_code", 24, "کد ورود", "Login code", "login"},
	{"login_button", 24, "ورود", "Sign in", "login"},
	{"login_panel", 24, "سرور", "Server", "login"},
	{"login_panel_address", 60, "نشانی سرور (مثلاً sub.example.com)", "Server address (e.g. sub.example.com)", "login"},
	{"login_panel_ready", 40, "سرویس آماده است", "Service ready", "login"},
	{"login_change_panel", 32, "تغییر سرور", "Change server", "login"},
	{"login_panel_missing", 200, "نشانی سرور مشخص نیست. نشانی صفحه اشتراک یا لینک جفت‌سازی را از پشتیبانی بگیرید.", "The server address is unknown. Get your subscription page address or pairing link from support.", "login"},
	{"login_panel_invalid", 80, "نشانی سرور نامعتبر است (فقط https).", "Invalid server address (https only).", "login"},
	{"signed_out_revoked", 160, "دسترسی این دستگاه از طرف پنل لغو شد. دوباره وارد شوید.", "The panel signed this device out. Please sign in again.", "login"},
	{"network_error", 160, "ارتباط با سرور برقرار نشد. اینترنت را بررسی کنید و دوباره تلاش کنید.", "Could not reach the server. Check your internet connection and try again.", "login"},
	{"connect", 24, "اتصال", "Connect", "connection"},
	{"disconnect", 24, "قطع اتصال", "Disconnect", "connection"},
	{"state_connected", 32, "متصل", "Connected", "connection"},
	{"state_connecting", 32, "در حال اتصال…", "Connecting…", "connection"},
	{"state_reconnecting", 32, "در حال اتصال مجدد…", "Reconnecting…", "connection"},
	{"state_disconnecting", 32, "در حال قطع…", "Disconnecting…", "connection"},
	{"state_disconnected", 32, "قطع", "Disconnected", "connection"},
	{"traffic_blocked_while_reconnecting", 120, "تا برقراری دوباره، ترافیک بیرون از VPN مسدود است.", "Traffic outside the VPN stays blocked until it is back.", "connection"},
	{"selected_endpoint", 40, "سرور انتخاب‌شده", "Selected server", "connection"},
	{"choose_endpoint", 80, "یک سرور در زبانه پروتکل انتخاب کنید", "Choose a server in the Protocol tab", "connection"},
	{"exit_ip", 40, "IP خروجی تأییدشده", "Verified exit IP", "connection"},
	{"upload", 16, "ارسال", "Upload", "connection"},
	{"download", 16, "دریافت", "Download", "connection"},
	{"duration", 32, "مدت اتصال", "Connected for", "connection"},
	{"stats_session_only", 200, "حجم این بخش فقط برای همین اتصال است؛ سهمیه شما با حسابداری سرور شمرده می‌شود.", "These figures cover this connection only; your quota follows the server's accounting.", "connection"},
	{"health_checked_s", 60, "اتصال {1} ثانیه پیش بررسی شد", "Connection checked {1} s ago", "connection"},
	{"health_checked_m", 60, "اتصال {1} دقیقه پیش بررسی شد", "Connection checked {1} min ago", "connection"},
	{"auto_reconnect", 32, "اتصال مجدد خودکار", "Auto reconnect", "connection"},
	{"auto_reconnect_desc", 160, "اگر اتصال قطع شود (تغییر شبکه، خطا) دوباره وصل می‌شود؛ قطع اتصال توسط شما همیشه نهایی است.", "Reconnects after a drop (network change, error). Disconnecting yourself is always final.", "connection"},
	{"kill_switch", 48, "قطع اینترنت بدون VPN (Kill Switch)", "Block internet without VPN (kill switch)", "connection"},
	{"kill_switch_on", 48, "فعال است (VPN همیشه روشن با مسدودسازی)", "On (Always-on VPN with blocking)", "connection"},
	{"open_vpn_settings", 32, "باز کردن تنظیمات VPN", "Open VPN settings", "connection"},
	{"kill_switch_note", 300, "", "", "connection"},
	{"mock_location", 40, "هماهنگ کردن موقعیت با VPN", "Sync location with VPN", "connection"},
	{"mock_location_active", 120, "فعال: موقعیت گوشی روی شهر IP خروجی است.", "Active: the phone reports the exit IP's city.", "connection"},
	{"mock_location_no_geo", 120, "پنل برای این IP موقعیتی ثبت نکرده است.", "The panel has no location for this IP.", "connection"},
	{"mock_location_open_dev", 40, "باز کردن گزینه‌های توسعه‌دهنده", "Open Developer options", "connection"},
	{"open_developer_settings", 40, "گزینه‌های توسعه‌دهنده", "Developer options", "connection"},
	{"mock_location_note", 300, "", "", "connection"},
	{"endpoints_title", 40, "سرورها و پروتکل‌ها", "Servers and protocols", "protocol"},
	{"no_endpoints", 160, "هیچ سروری برای این حساب تعریف نشده است.", "No server is configured for this account.", "protocol"},
	{"not_in_app", 60, "در این برنامه پشتیبانی نمی‌شود", "Not supported in this app", "protocol"},
	{"access_dedicated", 32, "IP اختصاصی", "Dedicated IP", "protocol"},
	{"access_selected", 40, "IP مشترک انتخابی", "Shared IP (selected)", "protocol"},
	{"access_public", 32, "عمومی", "Public", "protocol"},
	{"other_servers", 40, "سرورهای دیگر", "Other servers", "protocol"},
	{"other_protocols", 32, "سایر", "Other", "protocol"},
	{"unusable_show", 80, "نمایش سرورهایی که در این برنامه کار نمی‌کنند ({1})", "Show servers this app cannot use ({1})", "protocol"},
	{"unusable_hide", 80, "پنهان کردن سرورهایی که در این برنامه کار نمی‌کنند ({1})", "Hide servers this app cannot use ({1})", "protocol"},
	{"sec_protocol", 40, "رمزنگاری پروتکل", "Protocol encryption", "protocol"},
	{"test_group", 32, "آزمون این گروه", "Test this group", "ping"},
	{"test_delay", 32, "آزمون تأخیر", "Test delay", "ping"},
	{"test_all", 32, "آزمون همه", "Test all", "ping"},
	{"ping_hint", 120, "تأخیر از همین گوشی و بیرون از VPN اندازه‌گیری می‌شود.", "Delay is measured from this phone, outside the VPN.", "ping"},
	{"sort_by_ping", 32, "مرتب‌سازی بر اساس تأخیر", "Sort by delay", "ping"},
	{"test_progress", 24, "{1} از {2}", "{1} of {2}", "ping"},
	{"tested_ago", 40, "آخرین آزمون: {1}", "Last test: {1}", "ping"},
	{"delay_ms", 16, "{1} میلی‌ثانیه", "{1} ms", "ping"},
	{"delay_failed", 24, "ناموفق", "Failed", "ping"},
	{"ping_setup", 40, "اتصال اول {1}", "first connection {1}", "ping"},
	{"ping_inside_vpn", 240, "این اندازه‌گیری‌ها هنگام اتصال IKEv2 داخلی اندروید انجام شده و تأخیر همان تونل را هم دارد.", "Measured while Android's built-in IKEv2 VPN was on: the delay includes that tunnel.", "ping"},
	{"refresh", 24, "به‌روزرسانی", "Refresh", "refresh"},
	{"refreshing", 32, "در حال به‌روزرسانی…", "Refreshing…", "refresh"},
	{"refreshed_ago", 48, "آخرین به‌روزرسانی: {1}", "Last refresh: {1}", "refresh"},
	{"last_updated", 48, "آخرین به‌روزرسانی: {1}", "Updated: {1}", "refresh"},
	{"refresh_failed_network", 120, "به‌روزرسانی انجام نشد: اتصال به پنل برقرار نشد.", "Refresh failed: the panel could not be reached.", "refresh"},
	{"refresh_failed_server", 120, "به‌روزرسانی انجام نشد: پنل پاسخ نداد.", "Refresh failed: the panel did not answer.", "refresh"},
	{"offline_data", 120, "اطلاعات ذخیره‌شده نمایش داده می‌شود (سرور در دسترس نیست).", "Showing saved data (server unreachable).", "refresh"},
	{"retry", 24, "تلاش دوباره", "Retry", "refresh"},
	{"ago_now", 24, "همین الان", "just now", "refresh"},
	{"ago_min", 24, "{1} دقیقه پیش", "{1} min ago", "refresh"},
	{"ago_hour", 24, "{1} ساعت پیش", "{1} h ago", "refresh"},
	{"ago_day", 24, "{1} روز پیش", "{1} d ago", "refresh"},
	{"account_title", 40, "حساب کاربری", "Account", "account"},
	{"username", 24, "نام کاربری", "Username", "account"},
	{"status", 24, "وضعیت", "Status", "account"},
	{"expires", 24, "انقضا", "Expires", "account"},
	{"never", 24, "بدون انقضا", "Never", "account"},
	{"days_left", 40, "{1} روز مانده", "{1} days left", "account"},
	{"on_hold_days", 60, "{1} روز پس از اولین اتصال", "{1} days after the first connection", "account"},
	{"data_usage", 32, "مصرف حجم", "Data usage", "account"},
	{"data_of", 40, "{1} از {2}", "{1} of {2}", "account"},
	{"unlimited", 24, "نامحدود", "Unlimited", "account"},
	{"devices", 32, "دستگاه‌های برنامه", "App devices", "account"},
	{"devices_of", 24, "{1} از {2}", "{1} of {2}", "account"},
	{"this_device", 32, "این دستگاه", "This device", "account"},
	{"subscription_link", 40, "لینک اشتراک", "Subscription link", "account"},
	{"copy", 16, "کپی", "Copy", "account"},
	{"copied", 16, "کپی شد", "Copied", "account"},
	{"support", 32, "پشتیبانی", "Support", "account"},
	{"help", 24, "راهنما", "Help", "account"},
	{"calendar", 24, "تقویم", "Calendar", "account"},
	{"language", 24, "زبان", "Language", "account"},
	{"logout", 24, "خروج از حساب", "Sign out", "account"},
	{"cancel", 16, "انصراف", "Cancel", "account"},
	{"ok", 16, "تأیید", "OK", "account"},
	{"close", 16, "بستن", "Close", "account"},
	{"later", 16, "بعداً", "Later", "account"},
	{"status_active", 32, "فعال", "Active", "status"},
	{"status_limited", 32, "حجم تمام شده", "Data used up", "status"},
	{"status_expired", 32, "منقضی شده", "Expired", "status"},
	{"status_disabled", 32, "غیرفعال", "Disabled", "status"},
	{"status_on_hold", 48, "در انتظار اولین اتصال", "Waiting for first connection", "status"},
	{"about_title", 40, "درباره", "About", "about"},
	{"version", 24, "نسخه", "Version", "about"},
	{"source_code", 32, "کد منبع برنامه", "Source code", "about"},
	{"legal_title", 40, "حقوقی و مجوزها", "Legal and licences", "legal"},
	{"legal_more", 40, "حقوقی و مجوزها", "Legal and licences", "legal"},
	{"legal_operator", 40, "ارائه‌دهنده سرویس", "Service operator", "legal"},
	{"notif_channel", 40, "وضعیت اتصال", "Connection status", "notification"},
	{"notif_totals", 60, "این نشست: ↑ {1}  ↓ {2}", "This session: ↑ {1}  ↓ {2}", "notification"},
	{"popup_welcome_title", 40, "خوش آمدید", "Welcome", "update"},
	{"popup_maintenance_title", 40, "اطلاع‌رسانی", "Notice", "update"},
	{"popup_update_title", 40, "نسخه جدید", "New version", "update"},
	{"update_available", 60, "نسخه جدید {1} در دسترس است", "Version {1} is available", "update"},
	{"update_required", 120, "برای ادامه باید برنامه را به‌روز کنید.", "You must update the app to continue.", "update"},
	{"update_required_connect", 120, "برای اتصال، ابتدا برنامه را به‌روز کنید.", "Update the app to connect.", "update"},
	{"update_now", 24, "به‌روزرسانی", "Update", "update"},
	{"update_downloading", 48, "در حال دریافت… {1}", "Downloading… {1}", "update"},
	{"update_verifying", 48, "در حال بررسی امضا…", "Verifying signature…", "update"},
	{"update_installing", 48, "در حال نصب…", "Installing…", "update"},
	{"update_failed", 80, "به‌روزرسانی انجام نشد ({1}).", "Update failed ({1}).", "update"},
	{"update_browser", 60, "دانلود از صفحه اشتراک", "Download from the subscription page", "update"},
	{"update_play", 120, "این نسخه از طریق Google Play به‌روز می‌شود.", "This build updates through Google Play.", "update"},
	{"update_open_store", 32, "باز کردن Google Play", "Open Google Play", "update"},
	{"err_generic", 160, "خطا: {1}", "Error: {1}", "errors"},
	{"err_session_limit", 240, "سقف اتصال هم‌زمان این حساب پر است. اتصال دستگاه دیگر را قطع کنید.", "This account reached its concurrent connection limit. Disconnect another device.", "errors"},
	{"err_device_limit", 240, "سقف دستگاه‌های این حساب با دستگاه‌های دیگری که الان وصل هستند (اپ یا برنامه‌های دیگر) پر است. یکی از آن‌ها را قطع کنید.", "This account reached its device limit with other devices online now (this app or other VPN apps). Disconnect one of them.", "errors"},
	{"err_ike_auth", 240, "سرور نام کاربری، رمز یا کلید مشترک را نپذیرفت. اگر حساب شما فعال است، چند دقیقه بعد دوباره امتحان کنید یا سرور دیگری انتخاب کنید.", "The server did not accept the user name, password or shared key. If your account is active, try again in a few minutes or pick another server.", "errors"},
	{"err_clock_skew", 240, "ساعت این گوشی {1} ثانیه با زمان درست اختلاف دارد. این نوع اتصال فقط با اختلاف کمتر از {2} ثانیه کار می‌کند. در تنظیمات اندروید «تاریخ و زمان خودکار» را روشن کنید یا سرور دیگری انتخاب کنید.", "This phone's clock is {1} seconds off. This kind of connection works only within {2} seconds. Turn on automatic date and time in Android settings, or pick another server.", "errors"},
	{"err_account_limited", 160, "حجم این حساب تمام شده است.", "This account has used all its data.", "errors"},
	{"err_account_expired", 160, "مدت این حساب تمام شده است.", "This account has expired.", "errors"},
	{"err_account_disabled", 160, "این حساب غیرفعال است.", "This account is disabled.", "errors"},
	{"err_endpoint_removed", 160, "این سرور دیگر برای حساب شما در دسترس نیست. سرور دیگری انتخاب کنید.", "This server is no longer available to you. Choose another one.", "errors"},
	{"err_consent_denied", 160, "اجازه ساخت VPN داده نشد.", "VPN permission was not granted.", "errors"},
	{"err_connection_lost", 160, "اتصال قطع شد.", "The connection was lost.", "errors"},
	{"err_revoked", 160, "VPN دیگری فعال شد یا اجازه VPN لغو شد.", "Another VPN started or the VPN permission was revoked.", "errors"},
	{"err_timeout", 160, "اتصال در زمان مقرر برقرار نشد.", "The connection timed out.", "errors"},
	{"err_app_disabled", 160, "دسترسی برنامه برای این حساب غیرفعال است.", "App access is disabled for this account.", "errors"},
}

// appTextExtras are shown only when the panel sets them.
var appTextExtras = map[string]bool{"kill_switch_note": true, "mock_location_note": true}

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

// textPlaceholders returns the {n} of a text, sorted ("" when it has none).
func textPlaceholders(s string) string {
	var out []string
	for _, m := range placeholderRe.FindAllString(s, -1) {
		out = append(out, m)
	}
	sort.Strings(out)
	return strings.Join(out, "")
}

var placeholderRe = regexp.MustCompile(`\{[1-9]\}`)

// validateTexts drops empty overrides and checks keys and lengths. No
// markup, no line breaks, no control characters and no "%" (the app
// formats some texts; an override never reaches a format string). v1.8.0:
// an override has exactly the placeholders of the app's text, each once,
// and no other braces.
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
			if strings.ContainsAny(s, "<>%") || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) }) >= 0 || hasFormatChars(s) {
				return nil, bad("متن‌های اپ یک خط و بدون < > % باشند")
			}
			if s == "" {
				continue
			}
			want := textPlaceholders(def.Fa)
			if textPlaceholders(s) != want || strings.Count(placeholderRe.ReplaceAllString(s, ""), "{")+strings.Count(placeholderRe.ReplaceAllString(s, ""), "}") > 0 {
				if want == "" {
					return nil, bad("متن «" + def.Fa + "» جای‌نگهدار {…} ندارد")
				}
				return nil, bad("متن «" + def.Fa + "» باید دقیقاً این جای‌نگهدارها را داشته باشد: " + want)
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
