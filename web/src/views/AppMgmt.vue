<script setup>
// Vaslid app management: overview, settings, releases (APK upload and
// activation), devices of all users and the app event log.
import { ref, computed, onMounted } from 'vue'
import Switch from '../components/Switch.vue'
import UserApp from '../components/UserApp.vue'
import { get, put, post, del, act, confirmBox, can, toast, session } from '../lib/api.js'
import { t, statusLabel } from '../lib/i18n.js'
import { toFa, ago, formatBytes } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'

const tab = ref('overview')
const stats = ref(null)
const settings = ref(null)
const releases = ref([])
const devices = ref([])
const events = ref([])
const evKind = ref('')
const devSearch = ref('')
const userApp = ref(null)
const textKeys = ref([])
const textArea = ref('connection')
const previewLang = ref('fa')
// v1.8.0: the background refresh in minutes, hours or days
const intervalUnit = ref(1)
const intervalValue = computed({
  get: () => (settings.value?.refresh?.interval_minutes || 0) / intervalUnit.value,
  set: (v) => { settings.value.refresh.interval_minutes = Math.round((Number(v) || 0) * intervalUnit.value) },
})
const areas = [{ k: 'connection', l: 'اتصال' }, { k: 'protocol', l: 'پروتکل' }, { k: 'ping', l: 'تأخیر (پینگ)' }, { k: 'refresh', l: 'به‌روزرسانی سرورها' },
  { k: 'account', l: 'حساب' }, { k: 'status', l: 'وضعیت حساب' }, { k: 'login', l: 'ورود' }, { k: 'update', l: 'پنجره‌ها و نسخه جدید' },
  { k: 'notification', l: 'اعلان' }, { k: 'errors', l: 'خطاها' }, { k: 'about', l: 'درباره' }, { k: 'legal', l: 'حقوقی' }, { k: 'tabs', l: 'زبانه‌ها و منو' }]
// v1.8.0: the {1}, {2} of a text (the values the app fills in)
const holders = (s) => ((s || '').match(/\{[1-9]\}/g) || []).sort().join(' ')
// the text the app shows: the override, else the app's own
const appText = (k, lang) => (settings.value?.texts?.[k]?.[lang] || '').trim() || (textKeys.value.find((x) => x.key === k) || {})[lang] || ''
const changedTexts = computed(() => textKeys.value.filter((k) => settings.value.texts[k.key].fa || settings.value.texts[k.key].en).length)
function resetText(k) { settings.value.texts[k] = { fa: '', en: '' } }
function resetAllTexts() { for (const k of textKeys.value) resetText(k.key) }
const upload = ref({ file: null, flavor: 'direct', notes_fa: '', notes_en: '', mandatory: false, busy: false, progress: 0 })
// v1.7.0: refresh every app (X-11), popups (X-12), legal order (X-19)
const refreshStatus = ref(null)
const refreshSpread = ref(120)
const statusLabels = { applied: 'اعمال شد', received: 'دریافت شد', failed: 'ناموفق', prepared: 'آماده (در انتظار اپ)', offline: 'آفلاین', unsupported: 'پشتیبانی نمی‌شود (اپ قدیمی)' }
async function loadRefreshStatus() { refreshStatus.value = await get('/app/refresh-status'); await loadRefreshUsers() }
// v1.8.0: the refresh per user, paged (the panel builds every device's configuration)
const refreshUsers = ref(null)
const refreshFilter = ref('')
const refreshUserStatus = { updated: 'به‌روز', pending: 'در انتظار', failed: 'ناموفق', offline: 'آفلاین (به‌روز نیست)', unsupported: 'اپ قدیمی' }
async function loadRefreshUsers(more = false) {
  const off = more && refreshUsers.value ? refreshUsers.value.users.length : 0
  const r = await get(`/app/refresh-users?offset=${off}&limit=100`)
  if (more && refreshUsers.value) {
    refreshUsers.value.users.push(...r.users)
    for (const [k, n] of Object.entries(r.counts || {})) refreshUsers.value.counts[k] = (refreshUsers.value.counts[k] || 0) + n
  } else refreshUsers.value = r
}
const shownRefreshUsers = computed(() => (refreshUsers.value?.users || []).filter((u) => !refreshFilter.value || u.refresh === refreshFilter.value))
const refreshProgress = computed(() => { const r = refreshUsers.value; if (!r || !r.users.length) return 0; return Math.round(100 * (r.counts.updated || 0) / r.users.length) })
async function retryUser(u) {
  const out = await act(() => post(`/app/refresh-users/${u.id}`), t('درخواست ثبت شد'))
  if (out) await loadRefreshUsers()
}
const minRev = (devs, k) => devs.length ? Math.min(...devs.map((d) => d[k])) : 0
async function refreshAll() {
  if (!(await confirmBox(t('همه اپ‌ها سرورها و پروتکل‌های خود را دوباره دریافت کنند؟ اعتبارنامه‌ای عوض نمی‌شود و کسی از حساب خارج نمی‌شود.')))) return
  const r = await act(() => post('/app/refresh-all', { spread_seconds: Number(refreshSpread.value) || 0 }), t('درخواست ثبت شد'))
  if (r) loadRefreshStatus()
}
const popupNames = [{ k: 'welcome', l: 'پنجره خوش‌آمد' }, { k: 'maintenance', l: 'پنجره اطلاع‌رسانی تعمیرات' }, { k: 'update', l: 'پنجره به‌روزرسانی' }]
const popupHints = {
  welcome: 'فقط بلافاصله پس از ورود با کد ورود، تا وقتی شمار ورودهای کاربر از «دفعات نمایش» بیشتر نشده باشد (۰ = پس از هر ورود). با بازنشانی یا باز کردن دوباره اپ نمایش داده نمی‌شود.',
  maintenance: 'فقط پیام است و حالت تعمیرات واقعی را روشن نمی‌کند. ۰ = در هر بار باز شدن اپ در بازه زمانی.',
  update: 'وقتی نسخه جدیدتری منتشر شده باشد. «اجباری»: این نسخه اتصال تازه نمی‌سازد (اتصال فعال قطع نمی‌شود) و پنجره در هر بار باز شدن اپ نمایش داده می‌شود. «قابل بستن» جدا از اجباری است؛ اگر خاموش باشد پنجره فقط با به‌روزرسانی موفق بسته می‌شود، مگر دانلود یا نصب خطا بدهد (کاربر هرگز قفل نمی‌شود). اجباری یا غیرقابل‌بستن فقط با یک APK منتشرشده و موجود روی پنل پذیرفته می‌شود؛ نسخه Google Play به فروشگاه هدایت می‌شود.',
}
// the popup preview's buttons in the preview language (the app's own texts)
const pvBtn = { fa: { update: 'به‌روزرسانی', ok: 'باشه', later: 'بعداً' }, en: { update: 'Update', ok: 'OK', later: 'Later' } }
const legalItems = [{ k: 'operator', l: 'ارائه‌دهنده' }, { k: 'privacy', l: 'حریم خصوصی' }, { k: 'terms', l: 'شرایط استفاده' }, { k: 'notice', l: 'متن حقوقی' }, { k: 'links', l: 'پیوندهای اضافه' }, { k: 'licenses', l: 'مجوزها و کد منبع' }]
const legalDefaults = () => ({ hidden: false, hide_shortcut: false, title_fa: '', title_en: '', desc_fa: '', desc_en: '', privacy_label_fa: '', privacy_label_en: '', terms_label_fa: '', terms_label_en: '',
  licenses_label_fa: '', licenses_label_en: '', source_label_fa: '', source_label_en: '', operator_fa: '', operator_en: '', privacy_url: '', terms_url: '', notice_fa: '', notice_en: '',
  links: [], off: [], order: legalItems.map((x) => x.k) })
function resetLegal() { settings.value.legal = legalDefaults() }
function legalOn(k) { return !settings.value.legal.off.includes(k) }
function setLegalOn(k, on) { const o = settings.value.legal.off.filter((x) => x !== k); if (!on) o.push(k); settings.value.legal.off = o }
const legalDesc = computed(() => { const l = settings.value.legal; return previewLang.value === 'fa' ? (l.desc_fa || l.desc_en) : (l.desc_en || l.desc_fa) })
// the Legal section as the app shows it (preview)
const legalPreview = computed(() => {
  const l = settings.value.legal; const fa = previewLang.value === 'fa'
  const pick = (f, e) => (fa ? f : e) || (fa ? e : f)
  const out = []
  for (const k of l.order) {
    if (l.off.includes(k)) continue
    if (k === 'operator' && pick(l.operator_fa, l.operator_en)) out.push({ k, text: (fa ? 'ارائه‌دهنده: ' : 'Provider: ') + pick(l.operator_fa, l.operator_en) })
    if (k === 'privacy' && l.privacy_url) out.push({ k, link: true, text: (fa ? l.privacy_label_fa : l.privacy_label_en) || (fa ? 'حریم خصوصی' : 'Privacy policy') })
    if (k === 'terms' && l.terms_url) out.push({ k, link: true, text: (fa ? l.terms_label_fa : l.terms_label_en) || (fa ? 'شرایط استفاده' : 'Terms of use') })
    if (k === 'notice' && pick(l.notice_fa, l.notice_en)) out.push({ k, text: pick(l.notice_fa, l.notice_en) })
    if (k === 'links') for (const x of l.links) if (x.url) out.push({ k, link: true, text: pick(x.label_fa, x.label_en) })
    if (k === 'licenses') {
      out.push({ k, link: true, text: pick(l.licenses_label_fa, l.licenses_label_en) || (fa ? 'مجوزهای متن‌باز' : 'Open-source licences') })
      out.push({ k, link: true, text: pick(l.source_label_fa, l.source_label_en) || (fa ? 'کد منبع رسمی' : 'Official source code') })
    }
  }
  return out
})
function moveLegal(i, d) { const o = settings.value.legal.order; const j = i + d; if (j < 0 || j >= o.length) return; [o[i], o[j]] = [o[j], o[i]] }
async function resetPopup(k) {
  const out = await act(() => post(`/app/popups/${k}/reset`), t('دوباره به همه نمایش داده می‌شود'))
  if (out) { settings.value = out; normalize() }
}
const toLocalInput = (sec) => { if (!sec) return ''; const d = new Date(sec * 1000); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16) }
const fromLocalInput = (v) => (v ? Math.floor(new Date(v).getTime() / 1000) : 0)

const tabs = computed(() => [
  { k: 'overview', l: 'نمای کلی', show: can('users') },
  { k: 'devices', l: 'دستگاه‌ها', show: can('users') },
  { k: 'releases', l: 'نسخه‌ها', show: can('settings') },
  { k: 'settings', l: 'تنظیمات', show: can('settings') },
  { k: 'events', l: 'رویدادها', show: can('users') },
].filter((x) => x.show))

async function load() {
  if (can('users')) {
    stats.value = await get('/app/stats')
    devices.value = await get('/app/devices')
    loadRefreshStatus()
  }
  if (can('settings')) {
    settings.value = await get('/app/settings')
    // v1.5.0: settings saved by older panels have no "about" (all shown)
    textKeys.value = await get('/app/text-keys')
    normalize()
    releases.value = await get('/app/releases')
  }
}
async function loadEvents() { events.value = await get('/app/events?limit=300' + (evKind.value ? '&kind=' + encodeURIComponent(evKind.value) : '')) }
onMounted(async () => { if (!can('users')) tab.value = 'releases'; await load(); if (can('users')) loadEvents() })

const filteredDevices = computed(() => {
  const q = devSearch.value.trim().toLowerCase()
  return devices.value.filter((d) => !q || (d.username || '').toLowerCase().includes(q) || (d.name || '').toLowerCase().includes(q) || (d.last_ip || '').includes(q))
})
const confLabel = (c) => ({ strongbox: 'StrongBox', tee: 'TEE', software: t('نرم‌افزاری') }[c] || c)

// older settings have no about/legal; the server keeps only the texts that
// were changed: the form needs every key
function normalize() {
  const v = settings.value
  v.about = Object.assign({}, v.about || {})
  v.legal = Object.assign(legalDefaults(), v.legal || {})
  if (!v.legal.order || !v.legal.order.length) v.legal.order = legalItems.map((x) => x.k)
  for (const x of legalItems) if (!v.legal.order.includes(x.k)) v.legal.order.push(x.k)
  v.legal.links = (v.legal.links || []).map((x) => Object.assign({ label_fa: '', label_en: '', url: '' }, x))
  v.legal.off = v.legal.off || []
  v.refresh = Object.assign({ manual_only: false, skip_on_open: false, on_connect: false, interval_minutes: 0, active_minutes: 0 }, v.refresh || {})
  // v1.8.0: shown in the largest whole unit
  const im = v.refresh.interval_minutes
  intervalUnit.value = im && im % 1440 === 0 ? 1440 : im && im % 60 === 0 ? 60 : 1
  v.popups = Object.assign({}, v.popups || {})
  for (const p of popupNames) v.popups[p.k] = Object.assign({ enabled: false, title_fa: '', title_en: '', text_fa: '', text_en: '', max_shows: p.k === 'welcome' ? 1 : 0, rev: 0, from: 0, until: 0, required: false }, v.popups[p.k] || {})
  // v1.8.0: older settings: a required update could not be closed
  if (v.popups.update.allow_dismiss === undefined) v.popups.update.allow_dismiss = !v.popups.update.required
  const tx = v.texts || {}
  v.texts = Object.fromEntries(textKeys.value.map((k) => [k.key, { fa: tx[k.key]?.fa || '', en: tx[k.key]?.en || '' }]))
}
async function saveSettings() {
  const s = { ...settings.value }
  s.texts = Object.fromEntries(Object.entries(s.texts || {}).filter(([, v]) => v.fa.trim() || v.en.trim()))
  s.refresh = { ...s.refresh, interval_minutes: Number(s.refresh.interval_minutes) || 0, active_minutes: Number(s.refresh.active_minutes) || 0 }
  for (const p of popupNames) s.popups[p.k] = { ...s.popups[p.k], max_shows: Number(s.popups[p.k].max_shows) || 0 }
  for (const k of ['download_per_day', 'download_per_ip_day', 'download_per_browser_day', 'download_concurrent', 'download_rate_kbps', 'login_limit', 'max_devices', 'max_sessions', 'code_ttl_days', 'min_version_code']) s[k] = Number(s[k]) || 0
  const out = await act(() => put('/app/settings', s), t('ذخیره شد'))
  if (out) { settings.value = out; normalize() }
}

function pick(e) { upload.value.file = e.target.files[0] || null }
// XMLHttpRequest for upload progress (APKs are tens of MB on slow links)
function sendUpload() {
  const u = upload.value
  if (!u.file) return
  const fd = new FormData()
  fd.append('file', u.file); fd.append('flavor', u.flavor); fd.append('notes_fa', u.notes_fa); fd.append('notes_en', u.notes_en); fd.append('mandatory', u.mandatory ? '1' : '0')
  u.busy = true; u.progress = 0
  const x = new XMLHttpRequest()
  x.open('POST', '/api/app/releases')
  x.setRequestHeader('X-CSRF-Token', session.csrf)
  x.upload.onprogress = (e) => { if (e.lengthComputable) u.progress = Math.round((e.loaded * 100) / e.total) }
  x.onload = () => {
    u.busy = false
    let d = null
    try { d = JSON.parse(x.responseText) } catch { /* empty */ }
    if (x.status >= 200 && x.status < 300) { toast(t('نسخه بارگذاری شد') + ': ' + d.version_name); Object.assign(u, { file: null, notes_fa: '', notes_en: '', mandatory: false }); load() }
    else toast((d && d.error) || 'HTTP ' + x.status, 'error')
  }
  x.onerror = () => { u.busy = false; toast(t('بارگذاری ناموفق بود'), 'error') }
  x.send(fd)
}
async function activate(r, mandatory) {
  if (!(await confirmBox(t('این نسخه در صفحه اشتراک ارائه و به اپ‌های قدیمی‌تر پیشنهاد می‌شود. فعال شود؟'), false))) return
  await act(() => post(`/app/releases/${r.id}/activate`, { mandatory }), t('انجام شد')); load()
}
async function removeRelease(r) {
  if (!(await confirmBox(t('نسخه و فایل آن حذف شود؟')))) return
  await act(() => del(`/app/releases/${r.id}`), t('حذف شد')); load()
}
async function device(d, action) {
  const q = action === 'revoke' ? t('دستگاه حذف شود؟ برای ورود دوباره کد لازم است.') : t('دستگاه از حساب خارج شود؟ (با ورود دوباره برمی‌گردد)')
  if (!(await confirmBox(q, action === 'revoke'))) return
  await act(() => post(`/app/devices/${d.id}/${action}`), t('انجام شد')); load()
}
const evLabel = (k) => ({
  'login.ok': t('ورود موفق'), 'login.limit': t('سقف ورود'), logout: t('خروج'),
  'security.login_failed': t('کد نادرست'), 'security.login_blocked': t('ورود مسدود (تلاش زیاد)'), 'security.refresh_reuse': t('استفاده مجدد توکن'), 'security.refresh_bad_signature': t('امضای نامعتبر'),
  'download.start': t('دانلود از صفحه اشتراک'), 'download.update': t('دانلود به‌روزرسانی'), 'download.limit': t('رد دانلود (سقف)'), 'download.error': t('خطای دانلود'),
  'admin.code_set': t('تغییر کد'), 'admin.revoke': t('حذف دستگاه'), 'admin.logout': t('خروج اجباری'), 'admin.rename': t('تغییر نام دستگاه'),
}[k] || k)
</script>

<template>
  <div class="stack" style="gap:14px" data-testid="app-mgmt">
    <div class="tabs"><button v-for="x in tabs" :key="x.k" :class="{ on: tab === x.k }" :data-testid="'app-tab-' + x.k" @click="tab = x.k; x.k === 'events' && loadEvents()">{{ t(x.l) }}</button></div>

    <template v-if="tab === 'overview' && stats">
      <div class="grid g4">
        <div class="card stat"><div class="label">{{ t('کاربران دارای اپ') }}</div><div class="value">{{ toFa(stats.users) }}</div></div>
        <div class="card stat"><div class="label">{{ t('دستگاه‌های فعال') }}</div><div class="value">{{ toFa(stats.devices) }}</div><div class="sub">{{ t('حذف شده') }}: {{ toFa(stats.revoked) }}</div></div>
        <div class="card stat"><div class="label">{{ t('متصل اکنون') }}</div><div class="value">{{ toFa(stats.connected) }}</div><div class="sub">{{ t('فعال امروز') }}: {{ toFa(stats.seen_today) }}</div></div>
        <div class="card stat"><div class="label">{{ t('دانلود امروز') }}</div><div class="value">{{ toFa(stats.downloads_today) }}</div><div class="sub">{{ t('کدهای صادرشده') }}: {{ toFa(stats.codes_issued) }}</div></div>
      </div>
      <div class="alert info">{{ t('کد ورود هر کاربر و محدودیت‌های او از پنجره کاربر ← «اپلیکیشن» مدیریت می‌شود. اپ فقط با همین پنل کار می‌کند و سرور جداگانه‌ای ندارد.') }}</div>
      <div class="card" data-testid="refresh-all" v-if="refreshStatus">
        <div class="card-h"><h3>{{ t('به‌روزرسانی پروتکل‌های همه کاربران') }}</h3>
          <span class="row" style="gap:6px">
            <label class="small">{{ t('پخش در (ثانیه)') }} <input type="number" min="0" max="3600" v-model.number="refreshSpread" style="width:90px"></label>
            <button class="primary" @click="refreshAll" data-testid="refresh-all-btn">{{ t('به‌روزرسانی همه') }}</button>
            <button class="sm" @click="loadRefreshStatus">{{ t('تازه‌سازی وضعیت') }}</button>
          </span>
        </div>
        <div class="muted small">{{ t('هر اپ (نسخه ۱.۴.۰ به بعد) در اتصال یا گزارش بعدی خود، با تأخیر تصادفی در بازه پخش، سرورها را دوباره دریافت می‌کند. اعتبارنامه‌ها عوض نمی‌شوند و کسی خارج نمی‌شود؛ اتصال فقط اگر سرور خودش تغییر کرده باشد جابه‌جا می‌شود.') }}</div>
        <div class="small" v-if="refreshStatus.revision.rev">{{ t('درخواست') }} #{{ toFa(refreshStatus.revision.rev) }} · {{ ago(refreshStatus.revision.at) }}</div>
        <div class="row" style="gap:6px;flex-wrap:wrap;margin-top:6px">
          <span v-for="(n, k) in refreshStatus.counts" :key="k" class="chip" :data-testid="'refresh-count-' + k">{{ t(statusLabels[k]) }}: {{ toFa(n) }}</span>
        </div>
        <div class="table-wrap" v-if="refreshStatus.revision.rev && refreshStatus.devices.length">
          <table class="t small resp"><thead><tr><th>{{ t('کاربر') }}</th><th>{{ t('دستگاه') }}</th><th>{{ t('نسخه') }}</th><th>{{ t('وضعیت') }}</th></tr></thead>
            <tbody><tr v-for="d in refreshStatus.devices" :key="d.device_id"><td>{{ d.username }}</td><td>{{ d.name }}</td><td class="ltr">{{ d.app_version }}</td>
              <td>{{ t(statusLabels[d.status]) }}<span v-if="d.error" class="muted"> · {{ d.error }}</span></td></tr></tbody></table>
        </div>
        <div v-if="refreshUsers" data-testid="refresh-users" style="margin-top:10px">
          <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:6px">
            <b>{{ t('وضعیت هر کاربر') }} ({{ toFa(refreshUsers.total) }})</b>
            <span class="row" style="gap:6px;flex-wrap:wrap">
              <button class="sm" :class="{ primary: !refreshFilter }" @click="refreshFilter = ''">{{ t('همه') }}</button>
              <button v-for="(l, k) in refreshUserStatus" :key="k" class="sm" :class="{ primary: refreshFilter === k }" @click="refreshFilter = k" :data-testid="'refresh-users-filter-' + k">{{ t(l) }}: {{ toFa(refreshUsers.counts[k] || 0) }}</button>
            </span>
          </div>
          <div class="progress" :title="toFa(refreshProgress) + '%'" data-testid="refresh-users-progress"><div :style="{ width: refreshProgress + '%' }"></div></div>
          <div class="muted small">{{ t('«به‌روز» فقط وقتی که همه دستگاه‌های گزارش‌دهنده پیکربندی فعلی را گرفته و درخواست را اعمال کرده باشند؛ دستگاه آفلاین هرگز به‌روز نشان داده نمی‌شود. «تلاش دوباره» فقط از دستگاه‌های همین کاربر می‌خواهد دوباره دریافت کنند (حداکثر هر ۳۰ ثانیه).') }}</div>
          <div class="table-wrap">
            <table class="t small resp"><thead><tr><th>{{ t('کاربر') }}</th><th>{{ t('وضعیت') }}</th><th>{{ t('دستگاه‌ها (آنلاین)') }}</th><th>{{ t('سرورهای قابل استفاده') }}</th><th>{{ t('پروتکل‌ها') }}</th><th>{{ t('نودها') }}</th><th>{{ t('درخواست / اعمال‌شده') }}</th><th>{{ t('آخرین دریافت') }}</th><th></th></tr></thead>
              <tbody><tr v-for="u in shownRefreshUsers" :key="u.id" :data-testid="'refresh-user-' + u.username">
                <td>{{ u.username }}<span v-if="u.status !== 'active'" class="muted"> · {{ statusLabel(u.status) }}</span></td>
                <td :data-testid="'refresh-user-status-' + u.username"><span class="chip" :class="{ ok: u.refresh === 'updated', bad: u.refresh === 'failed' }">{{ t(refreshUserStatus[u.refresh] || u.refresh) }}</span>
                  <div v-for="d in u.devices.filter((x) => x.error)" :key="d.id" class="muted">{{ d.name }}: {{ d.error }}</div></td>
                <td>{{ toFa(u.devices.length) }} ({{ toFa(u.online) }})</td>
                <td>{{ toFa(u.endpoints) }}</td>
                <td class="ltr">{{ u.protocols.join(', ') }}</td>
                <td>{{ u.nodes.join('، ') }}</td>
                <td>{{ toFa(minRev(u.devices, 'target_rev')) }} / {{ toFa(minRev(u.devices, 'applied_rev')) }}</td>
                <td>{{ u.last_fetch ? ago(u.last_fetch) : '—' }}</td>
                <td><button class="sm" @click="retryUser(u)" v-if="u.refresh !== 'unsupported'" :data-testid="'refresh-user-retry-' + u.username">{{ t('تلاش دوباره') }}</button></td>
              </tr></tbody></table>
          </div>
          <button class="sm" v-if="refreshUsers.users.length < refreshUsers.total" @click="loadRefreshUsers(true)">{{ t('بیشتر') }}</button>
        </div>
      </div>
      <div v-if="settings && !releases.some((r) => r.active && r.flavor === 'direct')" class="alert">{{ t('هنوز نسخه فعالی بارگذاری نشده است؛ دکمه دانلود در صفحه اشتراک نمایش داده نمی‌شود.') }}</div>
    </template>

    <div v-if="tab === 'devices'" class="card">
      <div class="card-h"><h3>{{ t('دستگاه‌های اپ') }} ({{ toFa(filteredDevices.length) }})</h3><input v-model="devSearch" style="max-width:260px" :placeholder="t('جستجو: کاربر، دستگاه، IP')"></div>
      <div v-if="!filteredDevices.length" class="empty">{{ t('هنوز دستگاهی وارد نشده است') }}</div>
      <div class="table-wrap" v-else>
        <table class="t small resp">
          <thead><tr><th>{{ t('کاربر') }}</th><th>{{ t('دستگاه') }}</th><th>{{ t('اعتبار کلید') }}</th><th>{{ t('نسخه') }}</th><th>{{ t('وضعیت VPN') }}</th><th>{{ t('آخرین فعالیت') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="d in filteredDevices" :key="d.id" :style="d.revoked_at ? 'opacity:.55' : ''">
              <td><a href="#" @click.prevent="userApp = { id: d.user_id, username: d.username }">{{ d.username }}</a></td>
              <td>{{ d.name || '—' }}<div class="muted">Android {{ d.os_version }}</div></td>
              <td><span class="badge" :class="d.confidence === 'software' ? 'b-pending' : 'b-active'">{{ confLabel(d.confidence) }}</span></td>
              <td class="ltr">{{ d.app_version }} <span class="muted">{{ d.flavor }}</span></td>
              <td><span class="badge" :class="d.vpn_state === 'connected' ? 'b-online' : ''">{{ d.vpn_state || '—' }}</span> <span class="muted">{{ d.vpn_protocol }}</span></td>
              <td>{{ d.last_seen_at ? ago(d.last_seen_at) : '—' }}<div class="muted ltr">{{ d.last_ip }}</div></td>
              <td class="wide"><span v-if="d.revoked_at" class="badge b-error">{{ t('حذف شده') }}</span>
                <div v-else class="row" style="gap:4px"><button class="sm" @click="device(d, 'logout')">{{ t('خروج') }}</button><button class="sm danger" @click="device(d, 'revoke')">{{ t('حذف') }}</button></div></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <template v-if="tab === 'releases'">
      <div class="card">
        <div class="card-h"><h3>{{ t('بارگذاری نسخه جدید') }}</h3></div>
        <div class="form">
          <label class="f full">APK<input type="file" accept=".apk,application/vnd.android.package-archive" data-testid="apk-file" @change="pick">
            <span class="hint">{{ t('پنل بسته، نسخه و امضای APK را می‌خواند؛ APK با کلید امضای متفاوت از نسخه فعال پذیرفته نمی‌شود.') }}</span></label>
          <label class="f">{{ t('نوع') }}<select v-model="upload.flavor"><option value="direct">{{ t('مستقیم (دانلود از پنل)') }}</option><option value="play">Google Play</option></select></label>
          <Switch v-model="upload.mandatory" :label="t('به‌روزرسانی اجباری')" />
          <label class="f">{{ t('یادداشت انتشار (فارسی)') }}<textarea v-model="upload.notes_fa"></textarea></label>
          <label class="f">{{ t('یادداشت انتشار (انگلیسی)') }}<textarea v-model="upload.notes_en" dir="ltr"></textarea></label>
        </div>
        <div class="row" style="margin-top:10px">
          <button class="primary" :disabled="!upload.file || upload.busy" data-testid="apk-upload" @click="sendUpload">{{ upload.busy ? toFa(upload.progress) + '٪' : t('بارگذاری') }}</button>
          <div class="bar" v-if="upload.busy" style="flex:1"><i :style="{ width: upload.progress + '%' }"></i></div>
        </div>
      </div>
      <div class="card">
        <div class="card-h"><h3>{{ t('نسخه‌ها') }}</h3></div>
        <div v-if="!releases.length" class="empty">{{ t('هنوز نسخه‌ای بارگذاری نشده است') }}</div>
        <div class="table-wrap" v-else>
          <table class="t small resp">
            <thead><tr><th>{{ t('نسخه') }}</th><th>{{ t('نوع') }}</th><th>{{ t('حجم') }}</th><th>SHA-256</th><th>{{ t('تاریخ') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="r in releases" :key="r.id" data-testid="release-row">
                <td><b class="ltr">{{ r.version_name }}</b> <span class="muted">({{ r.version_code }})</span>
                  <span v-if="r.active" class="badge b-active">{{ t('فعال') }}</span> <span v-if="r.mandatory" class="badge b-pending">{{ t('اجباری') }}</span>
                  <span v-if="!r.file_present" class="badge b-error" :title="t('فایل‌های APK در پشتیبان نیستند؛ دوباره بارگذاری کنید')">{{ t('فایل موجود نیست') }}</span></td>
                <td>{{ r.flavor === 'play' ? 'Play' : t('مستقیم') }}</td>
                <td class="ltr">{{ formatBytes(r.size) }}</td>
                <td class="mono ltr" :title="t('امضا') + ': ' + r.signer_sha256">{{ r.sha256.slice(0, 16) }}…</td>
                <td>{{ toFa(formatJalali(r.created_at, true)) }}</td>
                <td class="wide"><div class="row" style="gap:4px">
                  <button class="sm primary" v-if="!r.active" :disabled="!r.file_present" @click="activate(r, false)">{{ t('فعال‌سازی') }}</button>
                  <button class="sm" v-else @click="activate(r, !r.mandatory)">{{ r.mandatory ? t('غیراجباری') : t('اجباری کن') }}</button>
                  <button class="sm danger" v-if="!r.active" @click="removeRelease(r)">{{ t('حذف') }}</button></div></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>

    <div v-if="tab === 'settings' && settings" class="card">
      <div class="form">
        <Switch v-model="settings.enabled" :label="t('اپلیکیشن فعال است')" />
        <Switch v-model="settings.download_enabled" :label="t('دانلود از صفحه اشتراک')" />
        <label class="f">{{ t('نام اپ') }}<input v-model="settings.app_name"></label>
        <label class="f">{{ t('منطقه زمانی شروع روز (دانلود)') }}<input v-model="settings.reset_tz" class="ltr" placeholder="Asia/Tehran"></label>
        <div class="full sep"></div>
        <label class="f">{{ t('دانلود روزانه هر کاربر') }}<input type="number" min="0" v-model.number="settings.download_per_day"><span class="hint">{{ t('۰ = نامحدود') }}</span></label>
        <label class="f">{{ t('دانلود روزانه هر IP') }}<input type="number" min="0" v-model.number="settings.download_per_ip_day"><span class="hint">{{ t('۰ = نامحدود') }}</span></label>
        <label class="f">{{ t('دانلود روزانه هر مرورگر') }}<input type="number" min="0" v-model.number="settings.download_per_browser_day"><span class="hint">{{ t('۰ = نامحدود') }}</span></label>
        <label class="f">{{ t('دانلود هم‌زمان (کل پنل)') }}<input type="number" min="1" v-model.number="settings.download_concurrent"></label>
        <label class="f">{{ t('سرعت هر دانلود (KB/s)') }}<input type="number" min="0" v-model.number="settings.download_rate_kbps"><span class="hint">{{ t('۰ = بدون محدودیت') }}</span></label>
        <div class="full sep"></div>
        <label class="f">{{ t('سقف ورود با هر کد') }}<input type="number" min="0" v-model.number="settings.login_limit"><span class="hint">{{ t('پیش‌فرض کاربران؛ ۰ = نامحدود') }}</span></label>
        <label class="f">{{ t('سقف دستگاه اپ') }}<input type="number" min="0" v-model.number="settings.max_devices"><span class="hint">{{ t('پیش‌فرض کاربران؛ ۰ = نامحدود') }}</span></label>
        <label class="f">{{ t('سقف اتصال هم‌زمان اپ') }}<input type="number" min="0" v-model.number="settings.max_sessions"><span class="hint">{{ t('پیش‌فرض کاربران؛ ۰ = نامحدود') }}</span></label>
        <label class="f">{{ t('اعتبار کد (روز)') }}<input type="number" min="0" v-model.number="settings.code_ttl_days"><span class="hint">{{ t('۰ = بدون انقضا') }}</span></label>
        <Switch v-model="settings.auto_code" :label="t('ساخت خودکار کد برای کاربران')" />
        <Switch v-model="settings.code_visible" :label="t('نمایش کد در صفحه اشتراک (پیش‌فرض)')" />
        <Switch v-model="settings.mock_location" :label="t('اجازه همگام‌سازی موقعیت با IP خروجی')" />
        <Switch v-model="settings.auto_reconnect_default" :label="t('اتصال مجدد خودکار (پیش‌فرض اپ)')" />
        <label class="f">{{ t('حداقل نسخه مجاز (version code)') }}<input type="number" min="0" v-model.number="settings.min_version_code"><span class="hint">{{ t('اپ‌های قدیمی‌تر باید به‌روز شوند؛ ۰ = بدون حداقل') }}</span></label>
        <label class="f">{{ t('پشتیبانی') }}<input v-model="settings.support" :placeholder="t('مثلاً آیدی تلگرام')"></label>
        <label class="f">{{ t('لینک راهنما') }}<input v-model="settings.help_url" class="ltr" placeholder="https://"></label>
        <label class="f">{{ t('رنگ اصلی') }}<input type="color" v-model="settings.primary_color"></label>
        <label class="f">{{ t('رنگ دوم') }}<input type="color" v-model="settings.accent_color"></label>
        <div class="full sep"></div>
        <label class="f">{{ t('پیام خوش‌آمد (فارسی)') }}<textarea v-model="settings.welcome_fa"></textarea></label>
        <label class="f">{{ t('پیام خوش‌آمد (انگلیسی)') }}<textarea v-model="settings.welcome_en" dir="ltr"></textarea></label>
        <label class="f">{{ t('پیام تعمیرات (فارسی)') }}<textarea v-model="settings.maintenance_fa"></textarea><span class="hint">{{ t('در صورت پر بودن در بالای اپ نمایش داده می‌شود') }}</span></label>
        <label class="f">{{ t('پیام تعمیرات (انگلیسی)') }}<textarea v-model="settings.maintenance_en" dir="ltr"></textarea></label>
        <label class="f">{{ t('پیام به‌روزرسانی (فارسی)') }}<textarea v-model="settings.update_msg_fa"></textarea></label>
        <label class="f">{{ t('پیام به‌روزرسانی (انگلیسی)') }}<textarea v-model="settings.update_msg_en" dir="ltr"></textarea></label>
        <div class="full sep"></div>
        <div class="full" data-testid="app-about">
          <b>{{ t('بخش «درباره» در صفحه حساب اپ') }}</b>
          <div class="muted small">{{ t('مجوزهای متن‌باز و دسترسی به کد منبع (الزام مجوز GPL برای بخش strongSwan) همیشه در بخش «حقوقی» اپ می‌مانند؛ این گزینه‌ها فقط میان‌برهای بخش «درباره» را پنهان می‌کنند. تغییرات با به‌روزرسانی اپ (دکمه به‌روزرسانی یا اجرای بعدی) اعمال می‌شود.') }}</div>
        </div>
        <Switch :model-value="!settings.about.hidden" @update:model-value="v => settings.about.hidden = !v" :label="t('نمایش بخش «درباره»')" data-testid="about-show" />
        <template v-if="!settings.about.hidden">
          <Switch :model-value="!settings.about.hide_title" @update:model-value="v => settings.about.hide_title = !v" :label="t('عنوان')" />
          <Switch :model-value="!settings.about.hide_version" @update:model-value="v => settings.about.hide_version = !v" :label="t('نسخه اپ')" />
          <Switch :model-value="!settings.about.hide_brand" @update:model-value="v => settings.about.hide_brand = !v" :label="t('متن برند')" />
          <Switch :model-value="!settings.about.hide_website" @update:model-value="v => settings.about.hide_website = !v" :label="t('وب‌سایت')" />
          <Switch :model-value="!settings.about.hide_support" @update:model-value="v => settings.about.hide_support = !v" :label="t('پشتیبانی')" />
          <Switch :model-value="!settings.about.hide_source" @update:model-value="v => settings.about.hide_source = !v" :label="t('لینک کد منبع')" />
          <Switch :model-value="!settings.about.hide_licenses" @update:model-value="v => settings.about.hide_licenses = !v" :label="t('میان‌بر مجوزها')" />
          <label class="f">{{ t('عنوان (فارسی)') }}<input v-model="settings.about.title_fa" maxlength="60" :placeholder="t('پیش‌فرض اپ')"></label>
          <label class="f">{{ t('عنوان (انگلیسی)') }}<input v-model="settings.about.title_en" maxlength="60" dir="ltr" placeholder="About"></label>
          <label class="f">{{ t('متن برند (فارسی)') }}<textarea v-model="settings.about.brand_fa" maxlength="500" :placeholder="t('پیش‌فرض اپ')"></textarea></label>
          <label class="f">{{ t('متن برند (انگلیسی)') }}<textarea v-model="settings.about.brand_en" maxlength="500" dir="ltr"></textarea></label>
          <label class="f">{{ t('لینک وب‌سایت') }}<input v-model="settings.about.website_url" class="ltr" placeholder="https://"></label>
          <label class="f">{{ t('نام وب‌سایت (فارسی / انگلیسی)') }}<span class="row"><input v-model="settings.about.website_label_fa" maxlength="60"><input v-model="settings.about.website_label_en" maxlength="60" dir="ltr"></span></label>
          <label class="f">{{ t('لینک پشتیبانی') }}<input v-model="settings.about.support_url" class="ltr" placeholder="https:// · tg:// · mailto:"><span class="hint">{{ t('خالی = متن «پشتیبانی» بالا') }}</span></label>
          <label class="f">{{ t('نام پشتیبانی (فارسی / انگلیسی)') }}<span class="row"><input v-model="settings.about.support_label_fa" maxlength="60"><input v-model="settings.about.support_label_en" maxlength="60" dir="ltr"></span></label>
          <label class="f">{{ t('لینک کد منبع') }}<input v-model="settings.about.source_url" class="ltr" placeholder="https://github.com/…"><span class="hint">{{ t('خالی = مخزن رسمی Vaslid VPN') }}</span></label>
        </template>
        <div class="full sep"></div>
        <div class="full" data-testid="app-refresh"><b>{{ t('زمان به‌روزرسانی سرورها در اپ') }}</b>
          <div class="muted small">{{ t('بررسی‌های امنیتی (انقضا، لغو دستگاه، حجم، سقف دستگاه، حداقل نسخه) به این تنظیم وابسته نیستند و در پنل و سرورها همیشه اعمال می‌شوند.') }}</div></div>
        <Switch v-model="settings.refresh.manual_only" :label="t('فقط دستی (دکمه به‌روزرسانی و ورود)')" data-testid="refresh-manual" />
        <template v-if="!settings.refresh.manual_only">
          <Switch :model-value="!settings.refresh.skip_on_open" @update:model-value="v => settings.refresh.skip_on_open = !v" :label="t('هنگام باز شدن اپ')" />
          <Switch v-model="settings.refresh.on_connect" :label="t('پیش از هر اتصال')" />
          <label class="f">{{ t('دوره‌ای در پس‌زمینه') }}<span class="row"><input type="number" min="0" step="1" v-model.number="intervalValue" data-testid="refresh-interval">
            <select v-model.number="intervalUnit" data-testid="refresh-interval-unit"><option :value="1">{{ t('دقیقه') }}</option><option :value="60">{{ t('ساعت') }}</option><option :value="1440">{{ t('روز') }}</option></select></span>
            <span class="hint">{{ t('۰ = خاموش؛ ۱۵ دقیقه تا ۳۰ روز. اندروید آن را در حالت Doze و صرفه‌جویی باتری به تعویق می‌اندازد (بدون آلارم دقیق و wakelock).') }}</span></label>
          <label class="f">{{ t('هنگام باز بودن اپ یا روشن بودن VPN (دقیقه)') }}<input type="number" min="0" max="1440" v-model.number="settings.refresh.active_minutes" data-testid="refresh-active">
            <span class="hint">{{ t('۰ = خاموش؛ ۱ تا ۱۴۴۰ دقیقه. فقط وقتی اپ روی صفحه است یا VPN روشن است؛ با خاموش شدن صفحه و Doze متوقف می‌شود. اپ‌های پیش از ۱.۵.۰ آن را نادیده می‌گیرند.') }}</span></label>
        </template>
        <div class="full sep"></div>
        <div class="full" data-testid="app-popups"><b>{{ t('پنجره‌های اپ') }}</b></div>
        <template v-for="p in popupNames" :key="p.k">
          <div class="full" :data-testid="'popup-' + p.k">
            <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:6px">
              <Switch v-model="settings.popups[p.k].enabled" :label="t(p.l)" :data-testid="'popup-on-' + p.k" />
              <span class="row" style="gap:6px"><span class="muted small">{{ t('نسخه') }} {{ toFa(settings.popups[p.k].rev) }}</span>
                <button class="sm" type="button" v-if="p.k !== 'welcome'" @click="resetPopup(p.k)" :data-testid="'popup-reset-' + p.k">{{ t('نمایش دوباره به همه') }}</button></span>
            </div>
            <div class="muted small">{{ t(popupHints[p.k]) }}</div>
          </div>
          <template v-if="settings.popups[p.k].enabled">
            <label class="f">{{ t('عنوان (فارسی)') }}<input v-model="settings.popups[p.k].title_fa" maxlength="60"></label>
            <label class="f">{{ t('عنوان (انگلیسی)') }}<input v-model="settings.popups[p.k].title_en" maxlength="60" dir="ltr"></label>
            <label class="f">{{ t('متن (فارسی)') }}<textarea v-model="settings.popups[p.k].text_fa" maxlength="1000"></textarea></label>
            <label class="f">{{ t('متن (انگلیسی)') }}<textarea v-model="settings.popups[p.k].text_en" maxlength="1000" dir="ltr"></textarea></label>
            <label class="f">{{ t('دفعات نمایش در هر دستگاه') }}<input type="number" min="0" max="1000" v-model.number="settings.popups[p.k].max_shows"><span class="hint">{{ t('۰ = هر بار') }}</span></label>
            <label class="f" v-if="p.k !== 'update'">{{ t('از') }}<input type="datetime-local" :value="toLocalInput(settings.popups[p.k].from)" @change="e => settings.popups[p.k].from = fromLocalInput(e.target.value)"></label>
            <label class="f" v-if="p.k !== 'update'">{{ t('تا') }}<input type="datetime-local" :value="toLocalInput(settings.popups[p.k].until)" @change="e => settings.popups[p.k].until = fromLocalInput(e.target.value)"></label>
            <Switch v-if="p.k === 'update'" v-model="settings.popups.update.required" :label="t('اجباری (بدون به‌روزرسانی اتصال تازه ساخته نمی‌شود)')" data-testid="popup-update-required" />
            <Switch v-if="p.k === 'update'" v-model="settings.popups.update.allow_dismiss" :label="t('قابل بستن (دکمه «بعداً»، دکمه بازگشت، لمس بیرون)')" data-testid="popup-update-dismiss" />
            <div class="full app-preview" :dir="previewLang === 'fa' ? 'rtl' : 'ltr'" :data-testid="'popup-preview-' + p.k">
              <b>{{ (previewLang === 'fa' ? settings.popups[p.k].title_fa : settings.popups[p.k].title_en) || t(p.l) }}</b>
              <div class="small" style="white-space:pre-wrap">{{ previewLang === 'fa' ? settings.popups[p.k].text_fa : settings.popups[p.k].text_en }}</div>
              <div class="row" style="gap:6px"><button class="primary sm" type="button">{{ pvBtn[previewLang][p.k === 'update' ? 'update' : 'ok'] }}</button>
                <button class="sm" type="button" v-if="!(p.k === 'update' && !settings.popups.update.allow_dismiss)">{{ pvBtn[previewLang].later }}</button></div>
            </div>
          </template>
        </template>
        <div class="full sep"></div>
        <div class="full" data-testid="app-unsupported">
          <Switch :model-value="!settings.hide_unsupported" @update:model-value="v => settings.hide_unsupported = !v" :label="t('نمایش سرورهایی که اپ پشتیبانی نمی‌کند (با دلیل)')" data-testid="unsupported-show" />
          <div class="muted small">{{ t('فقط سرورهایی که اپ واقعاً نمی‌تواند اجرا کند پنهان می‌شوند؛ پروتکلی که پشتیبانی می‌شود ولی خطا دارد هرگز با این گزینه پنهان نمی‌شود.') }}</div>
        </div>
        <div class="full" data-testid="app-server-address">
          <Switch :model-value="!settings.hide_server_address" @update:model-value="v => settings.hide_server_address = !v" :label="t('نمایش آدرس سرویس در صفحه ورود')" data-testid="server-address-show" />
          <div class="muted small">{{ t('وقتی اپ آدرس را از قبل دارد (نسخه برندشده، لینک جفت‌سازی یا ورود قبلی) فیلد آدرس پنهان می‌شود؛ «تغییر آدرس» همیشه در دسترس است.') }}</div>
        </div>
        <div class="full sep"></div>
        <div class="full" data-testid="app-exitip">
          <Switch :model-value="!settings.hide_exit_ip" @update:model-value="v => settings.hide_exit_ip = !v" :label="t('نمایش IP خروجی تأییدشده در اپ')" data-testid="exitip-show" />
          <div class="muted small">{{ t('فقط نمایش: اپ همچنان IP خروجی را برای سلامت اتصال بررسی می‌کند؛ با خاموش کردن، IP و شهر خروجی در صفحه اتصال نمایش داده نمی‌شود.') }}</div>
        </div>
        <div class="full sep"></div>
        <div class="full" data-testid="app-legal">
          <b>{{ t('بخش «حقوقی» اپ') }}</b>
          <div class="muted small">{{ t('اطلاعات ارائه‌دهنده سرویس در کنار مجوزها نمایش داده می‌شود. مجوزهای متن‌باز، پیشنهاد کد منبع (GPLv2 برای strongSwan، MPL 2.0 برای Xray-core) و توضیح مجوزها جزو اپ هستند و قابل حذف یا تغییر نیستند.') }}</div>
        </div>
        <Switch :model-value="!settings.legal.hidden" @update:model-value="v => settings.legal.hidden = !v" :label="t('نمایش بخش «حقوقی» در صفحه حساب')" data-testid="legal-show" />
        <Switch v-if="settings.legal.hidden" :model-value="!settings.legal.hide_shortcut" @update:model-value="v => settings.legal.hide_shortcut = !v" :label="t('نمایش دکمه «حقوقی و مجوزها» به جای بخش')" data-testid="legal-shortcut-show" />
        <div class="muted small full" v-if="settings.legal.hidden">{{ t('مجوزها و پیشنهاد کد منبع همیشه از منوی بالای اپ (⋮ ← حقوقی) در دسترس می‌مانند.') }}</div>
        <label class="f">{{ t('عنوان بخش (فارسی)') }}<input v-model="settings.legal.title_fa" maxlength="60" :placeholder="t('پیش‌فرض اپ')"></label>
        <label class="f">{{ t('عنوان بخش (انگلیسی)') }}<input v-model="settings.legal.title_en" maxlength="60" dir="ltr" placeholder="Legal"></label>
        <label class="f">{{ t('توضیح زیر عنوان (فارسی)') }}<textarea v-model="settings.legal.desc_fa" maxlength="300" data-testid="legal-desc-fa"></textarea></label>
        <label class="f">{{ t('توضیح زیر عنوان (انگلیسی)') }}<textarea v-model="settings.legal.desc_en" maxlength="300" dir="ltr"></textarea></label>
        <label class="f">{{ t('نام پیوند حریم خصوصی (فارسی / انگلیسی)') }}<span class="row"><input v-model="settings.legal.privacy_label_fa" maxlength="60"><input v-model="settings.legal.privacy_label_en" maxlength="60" dir="ltr"></span></label>
        <label class="f">{{ t('نام پیوند شرایط استفاده (فارسی / انگلیسی)') }}<span class="row"><input v-model="settings.legal.terms_label_fa" maxlength="60"><input v-model="settings.legal.terms_label_en" maxlength="60" dir="ltr"></span></label>
        <label class="f">{{ t('نام مجوزهای متن‌باز (فارسی / انگلیسی)') }}<span class="row"><input v-model="settings.legal.licenses_label_fa" maxlength="60" :placeholder="t('پیش‌فرض اپ')" data-testid="legal-licenses-fa"><input v-model="settings.legal.licenses_label_en" maxlength="60" dir="ltr"></span></label>
        <label class="f">{{ t('نام کد منبع رسمی (فارسی / انگلیسی)') }}<span class="row"><input v-model="settings.legal.source_label_fa" maxlength="60" :placeholder="t('پیش‌فرض اپ')"><input v-model="settings.legal.source_label_en" maxlength="60" dir="ltr"></span></label>
        <div class="full" data-testid="legal-order"><span class="small">{{ t('ترتیب و نمایش موارد') }}:</span>
          <span v-for="(k, i) in settings.legal.order" :key="k" class="chip"><input type="checkbox" :checked="legalOn(k)" @change="e => setLegalOn(k, e.target.checked)" :data-testid="'legal-on-' + k" :aria-label="t('نمایش')"> {{ t((legalItems.find((x) => x.k === k) || {}).l || k) }}
            <button class="sm" type="button" @click="moveLegal(i, -1)" :disabled="i === 0" :aria-label="t('بالا')">↑</button><button class="sm" type="button" @click="moveLegal(i, 1)" :disabled="i === settings.legal.order.length - 1" :aria-label="t('پایین')">↓</button></span>
          <button class="sm" type="button" @click="settings.legal.order = legalItems.map((x) => x.k)">{{ t('ترتیب پیش‌فرض') }}</button>
          <button class="sm" type="button" @click="resetLegal" data-testid="legal-reset">{{ t('بازگشت همه به پیش‌فرض') }}</button>
          <div class="muted small" v-if="!legalOn('licenses')">{{ t('مجوزها فقط از صفحه حساب برداشته می‌شوند؛ در منوی «حقوقی» اپ همیشه هستند.') }}</div></div>
        <div class="full" data-testid="legal-links"><span class="small">{{ t('پیوندهای اضافه (حداکثر ۵، فقط https://)') }}</span>
          <div v-for="(x, i) in settings.legal.links" :key="i" class="row" style="gap:6px;flex-wrap:wrap">
            <input v-model="x.label_fa" maxlength="60" :placeholder="t('نام (فارسی)')"><input v-model="x.label_en" maxlength="60" dir="ltr" placeholder="Label (English)">
            <input v-model="x.url" class="ltr" placeholder="https://" :data-testid="'legal-link-url-' + i"><button class="sm" type="button" @click="settings.legal.links.splice(i, 1)">{{ t('حذف') }}</button></div>
          <button class="sm" type="button" v-if="settings.legal.links.length < 5" @click="settings.legal.links.push({ label_fa: '', label_en: '', url: '' })" data-testid="legal-link-add">{{ t('افزودن پیوند') }}</button></div>
        <div class="full app-preview" :dir="previewLang === 'fa' ? 'rtl' : 'ltr'" data-testid="legal-preview">
          <div class="row" style="justify-content:space-between"><b>{{ (previewLang === 'fa' ? settings.legal.title_fa : settings.legal.title_en) || (previewLang === 'fa' ? 'حقوقی' : 'Legal') }}</b>
            <span class="row" style="gap:4px"><button class="sm" type="button" :class="{ primary: previewLang === 'fa' }" @click="previewLang = 'fa'">{{ 'فا' }}</button><button class="sm" type="button" :class="{ primary: previewLang === 'en' }" @click="previewLang = 'en'">EN</button></span></div>
          <div class="muted small" v-if="legalDesc">{{ legalDesc }}</div>
          <div v-if="settings.legal.hidden" class="muted small">{{ settings.legal.hide_shortcut ? t('در صفحه حساب نمایش داده نمی‌شود (فقط از منو)') : t('در صفحه حساب فقط دکمه «حقوقی و مجوزها»') }}</div>
          <div v-for="(x, i) in legalPreview" :key="i" :class="x.link ? 'pv-link small' : 'small'" style="white-space:pre-wrap">{{ x.text }}</div>
        </div>
        <label class="f">{{ t('نام ارائه‌دهنده (فارسی)') }}<input v-model="settings.legal.operator_fa" maxlength="80" data-testid="legal-operator-fa"></label>
        <label class="f">{{ t('نام ارائه‌دهنده (انگلیسی)') }}<input v-model="settings.legal.operator_en" maxlength="80" dir="ltr"></label>
        <label class="f">{{ t('لینک حریم خصوصی') }}<input v-model="settings.legal.privacy_url" class="ltr" placeholder="https://" data-testid="legal-privacy"></label>
        <label class="f">{{ t('لینک شرایط استفاده') }}<input v-model="settings.legal.terms_url" class="ltr" placeholder="https://"></label>
        <label class="f">{{ t('متن حقوقی ارائه‌دهنده (فارسی)') }}<textarea v-model="settings.legal.notice_fa" maxlength="2000"></textarea><span class="hint">{{ toFa((settings.legal.notice_fa || '').length) }} / {{ toFa(2000) }}</span></label>
        <label class="f">{{ t('متن حقوقی ارائه‌دهنده (انگلیسی)') }}<textarea v-model="settings.legal.notice_en" maxlength="2000" dir="ltr"></textarea></label>
        <div class="full sep"></div>
        <div class="full" data-testid="app-texts">
          <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
            <b>{{ t('متن‌های اپ') }} <span class="muted small" v-if="changedTexts">· {{ toFa(changedTexts) }} {{ t('تغییر') }}</span></b>
            <span class="row" style="gap:6px">
              <button v-for="a in areas" :key="a.k" class="sm" :class="{ primary: textArea === a.k }" @click="textArea = a.k">{{ t(a.l) }}</button>
              <button class="sm" @click="resetAllTexts" data-testid="texts-reset-all">{{ t('بازگشت همه به پیش‌فرض') }}</button>
            </span>
          </div>
          <div class="muted small">{{ t('خالی = متن خود اپ. صفحه ورود متن‌های این پنل را از دومین ورود روی هر گوشی دارد (پیش از نخستین ورود تنظیمی نرسیده است). یک خط، بدون < > %. {1} و {2} جای مقدارهایی است که اپ پر می‌کند و باید در متن بمانند. هشدارهای ایمنی Kill Switch و موقعیت مکانی، متن حریم خصوصی ورود و دلیل پنهان شدن سرورهای ناامن تغییر نمی‌کنند؛ «توضیح ارائه‌دهنده» کنار آن‌ها نمایش داده می‌شود.') }}</div>
          <div class="table-wrap">
            <table class="t small resp">
              <thead><tr><th>{{ t('پیش‌فرض اپ') }}</th><th>{{ t('فارسی') }}</th><th>{{ t('انگلیسی') }}</th><th></th></tr></thead>
              <tbody><tr v-for="k in textKeys.filter((x) => x.area === textArea)" :key="k.key" :data-testid="'text-' + k.key">
                <td><div>{{ k.fa || t('(خالی: فقط اگر تنظیم شود نمایش داده می‌شود)') }}</div><div class="muted ltr">{{ k.en }}</div>
                  <div class="small" v-if="holders(k.fa)">{{ t('جای‌نگهدار لازم') }}: <span class="ltr">{{ holders(k.fa) }}</span></div>
                  <div class="small" style="color:var(--danger,#c0392b)" v-if="(settings.texts[k.key].fa && holders(settings.texts[k.key].fa) !== holders(k.fa)) || (settings.texts[k.key].en && holders(settings.texts[k.key].en) !== holders(k.fa))" :data-testid="'text-holders-' + k.key">{{ t('جای‌نگهدارها با متن اپ یکی نیست') }}</div></td>
                <td><input v-model="settings.texts[k.key].fa" :maxlength="k.max" :placeholder="k.fa" :data-testid="'text-fa-' + k.key"><span class="hint">{{ toFa(settings.texts[k.key].fa.length) }}/{{ toFa(k.max) }}</span></td>
                <td><input v-model="settings.texts[k.key].en" :maxlength="k.max" :placeholder="k.en" dir="ltr" :data-testid="'text-en-' + k.key"></td>
                <td><button class="sm" v-if="settings.texts[k.key].fa || settings.texts[k.key].en" @click="resetText(k.key)" :data-testid="'text-reset-' + k.key">{{ t('پیش‌فرض') }}</button></td>
              </tr></tbody>
            </table>
          </div>
          <div class="app-preview" :dir="previewLang === 'fa' ? 'rtl' : 'ltr'" data-testid="texts-preview">
            <div class="row" style="justify-content:space-between"><b>{{ t('پیش‌نمایش') }}</b>
              <span class="row" style="gap:4px"><button class="sm" :class="{ primary: previewLang === 'fa' }" @click="previewLang = 'fa'">{{ 'فا' }}</button><button class="sm" :class="{ primary: previewLang === 'en' }" @click="previewLang = 'en'">EN</button></span></div>
            <div class="pv-state">{{ appText('state_connected', previewLang) }}</div>
            <div class="muted small">{{ appText('selected_endpoint', previewLang) }}: REALITY · 🇩🇪</div>
            <div class="small" v-if="!settings.hide_exit_ip">{{ appText('exit_ip', previewLang) }}: 203.0.113.7</div>
            <button class="primary" type="button" data-testid="preview-button">{{ appText('disconnect', previewLang) }}</button>
            <div class="pv-tabs"><span>{{ appText('tab_connection', previewLang) }}</span><span>{{ appText('tab_protocol', previewLang) }}</span><span>{{ appText('tab_account', previewLang) }}</span></div>
          </div>
        </div>
      </div>
      <div class="row" style="margin-top:12px"><button class="primary" data-testid="app-settings-save" @click="saveSettings">{{ t('ذخیره') }}</button><span class="muted small">{{ t('نسخه تنظیمات') }}: {{ toFa(settings.version) }}</span></div>
    </div>

    <div v-if="tab === 'events'" class="card">
      <div class="card-h"><h3>{{ t('رویدادها') }}</h3>
        <select v-model="evKind" style="max-width:220px" @change="loadEvents">
          <option value="">{{ t('همه') }}</option><option value="login">{{ t('ورود') }}</option><option value="security">{{ t('امنیتی') }}</option><option value="download">{{ t('دانلود') }}</option><option value="admin">{{ t('مدیریتی') }}</option>
        </select></div>
      <div v-if="!events.length" class="empty">—</div>
      <div class="table-wrap" v-else>
        <table class="t small resp">
          <thead><tr><th>{{ t('زمان') }}</th><th>{{ t('رویداد') }}</th><th>{{ t('کاربر') }}</th><th>IP</th><th>{{ t('جزئیات') }}</th></tr></thead>
          <tbody><tr v-for="e in events" :key="e.id">
            <td>{{ toFa(formatJalali(e.at, true)) }}</td>
            <td><span class="badge" :class="e.kind.startsWith('security') ? 'b-error' : ''">{{ evLabel(e.kind) }}</span></td>
            <td>{{ e.user_id ? '#' + e.user_id : '—' }}</td><td class="ltr">{{ e.ip }}</td><td class="muted">{{ e.detail }}</td></tr></tbody>
        </table>
      </div>
    </div>
    <UserApp v-if="userApp" :id="userApp.id" :username="userApp.username" @close="userApp = null; load()" />
  </div>
</template>

<style scoped>
.app-preview { margin-top: 10px; max-width: 320px; border: 1px solid var(--border, #ddd); border-radius: 14px; padding: 12px; display: flex; flex-direction: column; gap: 6px; }
.progress { height: 6px; background: var(--border, #e5e7eb); border-radius: 3px; overflow: hidden; margin: 6px 0; }
.progress > div { height: 100%; background: var(--ok, #0E9F6E); }
.chip.ok { color: var(--ok, #0E9F6E); }
.chip.bad { color: var(--danger, #c0392b); }
.pv-link { color: var(--primary, #2563EB); }
.pv-state { font-size: 1.2em; font-weight: 600; color: var(--ok, #0E9F6E); }
.pv-tabs { display: flex; justify-content: space-around; border-top: 1px solid var(--border, #ddd); padding-top: 6px; font-size: .85em; }
</style>
