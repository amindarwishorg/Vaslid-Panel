import { t } from './i18n.js'

// Jalali (Solar Hijri) <-> Gregorian conversion (jalaali-js algorithm),
// identical to internal/jalali on the server.
const breaks = [-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181, 1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178]
const div = (a, b) => ~~(a / b)
const mod = (a, b) => a - ~~(a / b) * b

function jalCal(jy) {
  const gy = jy + 621
  let leapJ = -14, jp = breaks[0], jm, jump = 0, n
  for (let i = 1; i < breaks.length; i++) {
    jm = breaks[i]; jump = jm - jp
    if (jy < jm) break
    leapJ += div(jump, 33) * 8 + div(mod(jump, 33), 4)
    jp = jm
  }
  n = jy - jp
  leapJ += div(n, 33) * 8 + div(mod(n, 33) + 3, 4)
  if (mod(jump, 33) === 4 && jump - n === 4) leapJ++
  const leapG = div(gy, 4) - div((div(gy, 100) + 1) * 3, 4) - 150
  const march = 20 + leapJ - leapG
  if (jump - n < 6) n = n - jump + div(jump + 4, 33) * 33
  let leap = mod(mod(n + 1, 33) - 1, 4)
  if (leap === -1) leap = 4
  return { leap, gy, march }
}
function g2d(gy, gm, gd) {
  let d = div((gy + div(gm - 8, 6) + 100100) * 1461, 4) + div(153 * mod(gm + 9, 12) + 2, 5) + gd - 34840408
  return d - div(div(gy + 100100 + div(gm - 8, 6), 100) * 3, 4) + 752
}
function d2g(jdn) {
  let j = 4 * jdn + 139361631
  j = j + div(div(4 * jdn + 183187720, 146097) * 3, 4) * 4 - 3908
  const i = div(mod(j, 1461), 4) * 5 + 308
  const gd = div(mod(i, 153), 5) + 1
  const gm = mod(div(i, 153), 12) + 1
  const gy = div(j, 1461) - 100100 + div(8 - gm, 6)
  return [gy, gm, gd]
}
function j2d(jy, jm, jd) {
  const r = jalCal(jy)
  return g2d(r.gy, 3, r.march) + (jm - 1) * 31 - div(jm, 7) * (jm - 7) + jd - 1
}
function d2j(jdn) {
  const gy = d2g(jdn)[0]
  let jy = gy - 621
  const r = jalCal(jy)
  let k = jdn - g2d(gy, 3, r.march)
  if (k >= 0) {
    if (k <= 185) return [jy, 1 + div(k, 31), mod(k, 31) + 1]
    k -= 186
  } else {
    jy--; k += 179
    if (r.leap === 1) k++
  }
  return [jy, 7 + div(k, 30), mod(k, 30) + 1]
}

export const toJalali = (gy, gm, gd) => d2j(g2d(gy, gm, gd))
export const toGregorian = (jy, jm, jd) => d2g(j2d(jy, jm, jd))
export const isLeap = (jy) => jalCal(jy).leap === 0
export const monthLength = (jy, jm) => (jm <= 6 ? 31 : jm <= 11 ? 30 : isLeap(jy) ? 30 : 29)
const faMonths = ['فروردین', 'اردیبهشت', 'خرداد', 'تیر', 'مرداد', 'شهریور', 'مهر', 'آبان', 'آذر', 'دی', 'بهمن', 'اسفند']
const faWeek = ['ش', 'ی', 'د', 'س', 'چ', 'پ', 'ج']
// Arrays whose items follow the selected language (read lazily, so they are
// reactive in templates).
const localized = (list) => {
  const a = list.slice()
  list.forEach((x, i) => Object.defineProperty(a, i, { get: () => t(x), enumerable: true }))
  return a
}
export const monthNames = localized(faMonths)
export const weekDays = localized(faWeek)

const pad = (n) => String(n).padStart(2, '0')

/** Format a unix timestamp (seconds) as Jalali YYYY/MM/DD in the browser zone. */
export function formatJalali(ts, withTime = false) {
  if (ts == null) return ''
  const d = new Date(ts * 1000)
  const [y, m, day] = toJalali(d.getFullYear(), d.getMonth() + 1, d.getDate())
  let s = `${y}/${pad(m)}/${pad(day)}`
  if (withTime) s += ` ${pad(d.getHours())}:${pad(d.getMinutes())}`
  return s
}

/** Parse "YYYY/MM/DD" Jalali into the unix timestamp of the end of that day. */
export function parseJalali(s) {
  const m = String(s || '').trim().replace(/[۰-۹]/g, (c) => '۰۱۲۳۴۵۶۷۸۹'.indexOf(c)).match(/^(\d{4})[/-](\d{1,2})[/-](\d{1,2})$/)
  if (!m) return null
  const [jy, jm, jd] = [+m[1], +m[2], +m[3]]
  if (jm < 1 || jm > 12 || jd < 1 || jd > monthLength(jy, jm)) return null
  const [gy, gm, gd] = toGregorian(jy, jm, jd)
  return Math.floor(new Date(gy, gm - 1, gd, 23, 59, 59).getTime() / 1000)
}

/** Day of week (0 = Saturday) of the first day of a Jalali month. */
export function firstWeekday(jy, jm) {
  const [gy, gm, gd] = toGregorian(jy, jm, 1)
  return (new Date(gy, gm - 1, gd).getDay() + 1) % 7
}
