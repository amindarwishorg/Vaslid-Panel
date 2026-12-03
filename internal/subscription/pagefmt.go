package subscription

import (
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/jalali"
)

// L is one piece of page text in both languages. The page renders both and
// shows the one matching <html lang> (see page.html), so switching language
// needs no round trip and works the same with JavaScript disabled.
type L struct{ Fa, En string }

// Empty reports whether there is no text at all.
func (l L) Empty() bool { return l.Fa == "" && l.En == "" }

var faDigitReplacer = strings.NewReplacer("0", "۰", "1", "۱", "2", "۲", "3", "۳", "4", "۴", "5", "۵", "6", "۶", "7", "۷", "8", "۸", "9", "۹", ".", "٫")

// faDigits writes Western digits as Persian digits (and "." as the Persian
// decimal separator).
func faDigits(s string) string { return faDigitReplacer.Replace(s) }

func num(n int64) L {
	s := strconv.FormatInt(n, 10)
	return L{faDigits(s), s}
}

// trimNum formats f with up to dec decimals and no trailing zeros.
func trimNum(f float64, dec int) string {
	s := strconv.FormatFloat(f, 'f', dec, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}

var (
	unitsEn = []string{"B", "KB", "MB", "GB", "TB", "PB"}
	unitsFa = []string{"بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت", "پتابایت"}
)

// pageBytes formats a byte count for the page: "3.25 GB" / "۳٫۲۵ گیگابایت".
func pageBytes(b int64) L {
	if b < 0 {
		b = 0
	}
	f := float64(b)
	i := 0
	for f >= 1024 && i < len(unitsEn)-1 {
		f /= 1024
		i++
	}
	dec := 0
	switch {
	case i == 0:
	case f < 10:
		dec = 2
	case f < 100:
		dec = 1
	}
	n := trimNum(f, dec)
	return L{faDigits(n) + " " + unitsFa[i], n + " " + unitsEn[i]}
}

var faMonths = []string{"فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"}

// pageDate formats a date: Jalali in Persian ("۱ آذر ۱۴۰۵"), Gregorian in
// English ("22 Nov 2026").
func pageDate(t time.Time) L {
	y, m, d := jalali.FromGregorian(t.Year(), int(t.Month()), t.Day())
	fa := faDigits(strconv.Itoa(d)) + " " + faMonths[m-1] + " " + faDigits(strconv.Itoa(y))
	return L{fa, t.Format("2 Jan 2006")}
}

// pageDateTime is pageDate plus the time of day.
func pageDateTime(t time.Time) L {
	d := pageDate(t)
	hm := t.Format("15:04")
	return L{d.Fa + "، " + faDigits(hm), d.En + ", " + hm}
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.FormatInt(n, 10) + " " + many
}

// noteEn translates the fixed notes Build attaches to items; unknown notes
// stay in Persian in both languages.
var noteEn = map[string]string{
	noteIKEv2OnDemand:      "iPhone/Mac: the \"ondemand\" file connects automatically on Wi-Fi and cellular and reconnects after a network change or a restart. It is not a kill switch: until the tunnel is up again, apps may reach the internet directly (a full lockdown needs a supervised device with MDM).",
	noteAndroidAlwaysOn:    "Android (strongSwan): Settings → Network → VPN → strongSwan's gear → turn on \"Always-on VPN\" and \"Block connections without VPN\". This is an OS lock; a subscription file cannot turn it on by itself.",
	noteNativeNoKillSwitch: "Recent iOS/Android have no built-in L2TP client, or none with Always-on; automatic reconnection is not a kill switch.",
	"گواهی سرور خودامضا است و با pinSHA256 در لینک تأیید می‌شود؛ کلاینت‌هایی مثل V2Box که «اتصال ناامن» را حذف کرده‌اند به حالت گواهی معتبر (ACME) نیاز دارند.": "The server certificate is self-signed and is verified with the pinSHA256 in the link. Clients that removed \"allow insecure\" (such as V2Box) need the trusted-certificate (ACME) mode.",
	"هشدار: PPTP منسوخ و ناامن است و فقط برای سازگاری با دستگاه‌های قدیمی ارائه می‌شود.":                                                                        "Warning: PPTP is obsolete and insecure; it is offered only for old devices.",
}

// textEn translates the Persian labels of the credential texts Build renders
// for IKEv2/L2TP/IPsec/PPTP (values are kept as they are).
var textEn = strings.NewReplacer(
	"احراز هویت سرور: کلید مشترک (PSK)", "Server authentication: pre-shared key (PSK)",
	"احراز هویت سرور: گواهی", "Server authentication: certificate",
	"احراز هویت کاربر: نام کاربری و رمز (EAP-MSCHAPv2)", "User authentication: username and password (EAP-MSCHAPv2)",
	"کلید مشترک (IPsec PSK): ", "IPsec PSK: ",
	"کلید مشترک: ", "Pre-shared key: ",
	"نام کاربری: ", "Username: ",
	"رمز عبور: ", "Password: ",
	"سرور: ", "Server: ",
	"نوع: ", "Type: ",
)
