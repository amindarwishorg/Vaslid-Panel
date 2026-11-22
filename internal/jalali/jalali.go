// Package jalali converts between Gregorian and Solar Hijri (Jalali/Shamsi)
// dates using the jalaali-js algorithm (valid for years 1-3177 SH).
package jalali

import (
	"fmt"
	"time"
)

var breaks = []int{-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181, 1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178}

func div(a, b int) int { return a / b }
func mod(a, b int) int { return a - (a/b)*b }

type calResult struct{ leap, gy, march int }

func jalCal(jy int) calResult {
	bl := len(breaks)
	gy := jy + 621
	leapJ := -14
	jp := breaks[0]
	var jm, jump, n int
	for i := 1; i < bl; i++ {
		jm = breaks[i]
		jump = jm - jp
		if jy < jm {
			break
		}
		leapJ += div(jump, 33)*8 + div(mod(jump, 33), 4)
		jp = jm
	}
	n = jy - jp
	leapJ += div(n, 33)*8 + div(mod(n, 33)+3, 4)
	if mod(jump, 33) == 4 && jump-n == 4 {
		leapJ++
	}
	leapG := div(gy, 4) - div((div(gy, 100)+1)*3, 4) - 150
	march := 20 + leapJ - leapG
	if jump-n < 6 {
		n = n - jump + div(jump+4, 33)*33
	}
	leap := mod(mod(n+1, 33)-1, 4)
	if leap == -1 {
		leap = 4
	}
	return calResult{leap: leap, gy: gy, march: march}
}

func g2d(gy, gm, gd int) int {
	d := div((gy+div(gm-8, 6)+100100)*1461, 4) + div(153*mod(gm+9, 12)+2, 5) + gd - 34840408
	d = d - div(div(gy+100100+div(gm-8, 6), 100)*3, 4) + 752
	return d
}

func d2g(jdn int) (int, int, int) {
	j := 4*jdn + 139361631
	j = j + div(div(4*jdn+183187720, 146097)*3, 4)*4 - 3908
	i := div(mod(j, 1461), 4)*5 + 308
	gd := div(mod(i, 153), 5) + 1
	gm := mod(div(i, 153), 12) + 1
	gy := div(j, 1461) - 100100 + div(8-gm, 6)
	return gy, gm, gd
}

func j2d(jy, jm, jd int) int {
	r := jalCal(jy)
	return g2d(r.gy, 3, r.march) + (jm-1)*31 - div(jm, 7)*(jm-7) + jd - 1
}

func d2j(jdn int) (int, int, int) {
	gy, _, _ := d2g(jdn)
	jy := gy - 621
	r := jalCal(jy)
	jdn1f := g2d(gy, 3, r.march)
	k := jdn - jdn1f
	if k >= 0 {
		if k <= 185 {
			return jy, 1 + div(k, 31), mod(k, 31) + 1
		}
		k -= 186
	} else {
		jy--
		k += 179
		if r.leap == 1 {
			k++
		}
	}
	return jy, 7 + div(k, 30), mod(k, 30) + 1
}

// FromGregorian converts a Gregorian date to Jalali.
func FromGregorian(gy, gm, gd int) (int, int, int) { return d2j(g2d(gy, gm, gd)) }

// ToGregorian converts a Jalali date to Gregorian.
func ToGregorian(jy, jm, jd int) (int, int, int) { return d2g(j2d(jy, jm, jd)) }

// IsLeap reports whether jy is a leap Jalali year.
func IsLeap(jy int) bool { return jalCal(jy).leap == 0 }

// MonthLength returns the number of days in a Jalali month.
func MonthLength(jy, jm int) int {
	if jm <= 6 {
		return 31
	}
	if jm <= 11 {
		return 30
	}
	if IsLeap(jy) {
		return 30
	}
	return 29
}

// Valid reports whether the Jalali date exists.
func Valid(jy, jm, jd int) bool {
	return jy >= -61 && jy <= 3177 && jm >= 1 && jm <= 12 && jd >= 1 && jd <= MonthLength(jy, jm)
}

// Format renders t (in its location) as YYYY/MM/DD in Jalali.
func Format(t time.Time) string {
	y, m, d := FromGregorian(t.Year(), int(t.Month()), t.Day())
	return fmt.Sprintf("%04d/%02d/%02d", y, m, d)
}

// Parse parses "YYYY/MM/DD" or "YYYY-MM-DD" Jalali into the end of that day in loc
// (an expiry on a date means the whole day is usable).
func Parse(s string, loc *time.Location) (time.Time, error) {
	var y, m, d int
	if _, err := fmt.Sscanf(s, "%d/%d/%d", &y, &m, &d); err != nil {
		if _, err2 := fmt.Sscanf(s, "%d-%d-%d", &y, &m, &d); err2 != nil {
			return time.Time{}, fmt.Errorf("invalid jalali date %q", s)
		}
	}
	if !Valid(y, m, d) {
		return time.Time{}, fmt.Errorf("invalid jalali date %q", s)
	}
	gy, gm, gd := ToGregorian(y, m, d)
	return time.Date(gy, time.Month(gm), gd, 23, 59, 59, 0, loc), nil
}
