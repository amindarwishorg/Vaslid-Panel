package subscription

import "testing"

// The app's Format.bytes (android/app util/Format.kt, FormatTest) writes
// sizes exactly like this: binary values, panel labels (Z-03).
func TestPageBytes(t *testing.T) {
	for _, c := range []struct {
		b      int64
		fa, en string
	}{
		{0, "۰ بایت", "0 B"},
		{1024, "۱ کیلوبایت", "1 KB"},
		{831_049_318, "۷۹۳ مگابایت", "793 MB"},
		{3_489_660_928, "۳٫۲۵ گیگابایت", "3.25 GB"},
		{50 << 30, "۵۰ گیگابایت", "50 GB"},
		{13_107_200, "۱۲٫۵ مگابایت", "12.5 MB"},
	} {
		if got := pageBytes(c.b); got.Fa != c.fa || got.En != c.en {
			t.Errorf("%d: %q / %q, want %q / %q", c.b, got.Fa, got.En, c.fa, c.en)
		}
	}
}
