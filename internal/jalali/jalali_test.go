package jalali

import (
	"testing"
	"time"
)

func TestKnownDates(t *testing.T) {
	cases := []struct{ gy, gm, gd, jy, jm, jd int }{
		{2024, 3, 20, 1403, 1, 1},  // Nowruz 1403
		{2025, 3, 21, 1404, 1, 1},  // Nowruz 1404
		{2026, 11, 22, 1405, 9, 1}, // 1 Azar 1405
		{1979, 2, 11, 1357, 11, 22},
		{2016, 3, 19, 1394, 12, 29},
		{2025, 3, 20, 1403, 12, 30}, // 1403 is leap
	}
	for _, c := range cases {
		y, m, d := FromGregorian(c.gy, c.gm, c.gd)
		if y != c.jy || m != c.jm || d != c.jd {
			t.Errorf("FromGregorian(%d-%d-%d)=%d/%d/%d want %d/%d/%d", c.gy, c.gm, c.gd, y, m, d, c.jy, c.jm, c.jd)
		}
		gy, gm, gd := ToGregorian(c.jy, c.jm, c.jd)
		if gy != c.gy || gm != c.gm || gd != c.gd {
			t.Errorf("ToGregorian(%d/%d/%d)=%d-%d-%d", c.jy, c.jm, c.jd, gy, gm, gd)
		}
	}
}

func TestRoundTripRange(t *testing.T) {
	start := time.Date(1990, 1, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 365*60; i++ {
		d := start.AddDate(0, 0, i)
		jy, jm, jd := FromGregorian(d.Year(), int(d.Month()), d.Day())
		if !Valid(jy, jm, jd) {
			t.Fatalf("invalid result for %v: %d/%d/%d", d, jy, jm, jd)
		}
		gy, gm, gd := ToGregorian(jy, jm, jd)
		if gy != d.Year() || gm != int(d.Month()) || gd != d.Day() {
			t.Fatalf("round trip failed for %v", d)
		}
	}
}

func TestParse(t *testing.T) {
	tm, err := Parse("1405/09/01", time.UTC)
	if err != nil || tm.Year() != 2026 || tm.Month() != 11 || tm.Day() != 22 || tm.Hour() != 23 {
		t.Fatalf("Parse: %v %v", tm, err)
	}
	if _, err := Parse("1404/12/30", time.UTC); err == nil {
		t.Fatal("1404 is not leap; 12/30 must be invalid")
	}
	if Format(time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)) != "1405/09/01" {
		t.Fatal("Format")
	}
}
