import { lang, t } from './i18n.js'

export function formatBytes(b) {
  b = Number(b) || 0
  if (b <= 0) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let i = 0
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++ }
  return i === 0 ? `${b} B` : `${b.toFixed(2)} ${u[i]}`
}

export const formatRate = (b) => formatBytes(b) + '/s'

export function toFa(s) {
  if (lang.value !== 'fa') return String(s)
  return String(s).replace(/\d/g, (d) => '۰۱۲۳۴۵۶۷۸۹'[d])
}

/** Parse a GB input; empty means unlimited (0). Accepts Persian digits. */
export function parseGB(v) {
  const s = String(v ?? '').trim().replace(/[۰-۹]/g, (c) => '۰۱۲۳۴۵۶۷۸۹'.indexOf(c)).replace('٫', '.')
  if (s === '') return 0
  const n = Number(s)
  return Number.isFinite(n) && n >= 0 ? n : NaN
}

const fill = (tpl, v) => tpl.replace(/\{(\w+)\}/g, (_, k) => v[k])

export function duration(sec) {
  sec = Math.max(0, Math.floor(sec || 0))
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60
  return toFa(fill(t('{d} روز {h} ساعت {m} دقیقه {s} ثانیه'), { d, h, m, s }))
}

/** "5 minutes ago" style relative time for last-online display. */
export function ago(ts, now = Date.now() / 1000) {
  if (!ts) return t('هرگز متصل نشده')
  const s = Math.max(0, Math.floor(now - ts))
  if (s < 60) return t('هم‌اکنون آنلاین')
  if (s < 3600) return toFa(fill(t('{n} دقیقه پیش'), { n: Math.floor(s / 60) }))
  if (s < 86400) return toFa(fill(t('{n} ساعت پیش'), { n: Math.floor(s / 3600) }))
  return toFa(fill(t('{n} روز پیش'), { n: Math.floor(s / 86400) }))
}

export const pct = (a, b) => (b > 0 ? Math.min(100, Math.round((a * 100) / b)) : 0)
