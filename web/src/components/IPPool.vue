<script setup>
import Icon from './Icon.vue'
// IP Pool of one node (docs/ip-pool.md): every IP of the node with its
// access (dedicated / selected users / public), IP sync, the automatic
// core & host wizard and bulk actions.
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import { api, get, post, put, del, act, confirmBox } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa } from '../lib/format.js'
import Modal from './Modal.vue'
import UserPicker from './UserPicker.vue'
import IPWizard from './IPWizard.vue'
import { formatJalali } from '../lib/jalali.js'
const dt = (ts) => { const d = new Date(ts * 1000); return formatJalali(ts) + ' ' + String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0') }

const props = defineProps({ nodeId: { type: Number, required: true } })
const data = ref({ ips: [], counts: {}, total: 0, events: [], supported: false, access: false, endpoint: false, ip_cores: false, owner_egress: false, user_names: {} })
// one action per IP at a time (double clicks, slow node): the row's buttons
// are disabled until the request returns and the list is reloaded
const busy = ref({})
const q = ref(''), status = ref(''), accessF = ref(''), providerF = ref(''), kindF = ref('')
const syncRes = ref(null), accessEdit = ref(null), wizard = ref(null), picked = ref([]), bulkRes = ref(null)
const form = ref(null), formErr = ref('')
const disc = ref(null)
// approximate location of an IP (the app's optional mock location uses it)
const geo = ref(null)
function openGeo(ip) {
  const g = ip.geo || {}
  geo.value = { ip, country: g.country || '', country_code: g.country_code || '', region: g.region || '', city: g.city || '',
    lat: g.lat ?? '', lon: g.lon ?? '', accuracy_km: g.accuracy_km || 10, err: '' }
}
async function saveGeo(clear) {
  const g = geo.value
  let body = null
  if (!clear) {
    const lat = Number(g.lat), lon = Number(g.lon)
    if (g.lat === '' || g.lon === '' || !Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180 || (lat === 0 && lon === 0)) {
      g.err = t('عرض و طول جغرافیایی معتبر وارد کنید'); return
    }
    body = { country: g.country, country_code: g.country_code.toUpperCase(), region: g.region, city: g.city, lat, lon, accuracy_km: Number(g.accuracy_km) || 0 }
  }
  try {
    // put() sends {} for null; clearing needs a literal null body
    await act(() => api('PUT', `/nodes/${props.nodeId}/ips/${g.ip.id}/geo`, body), clear ? t('موقعیت حذف شد') : t('ذخیره شد'))
    geo.value = null; load()
  } catch (e) { g.err = e.message }
}
// v1.4.0 (W-28/29): locations are looked up automatically; a manual entry
// wins until it is reset to the automatic one
function flag(cc) {
  if (!/^[A-Za-z]{2}$/.test(cc || '')) return ''
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1F1E6 + c.charCodeAt(0) - 65))
}
function geoSource(g) {
  if (!g) return ''
  if (g.manual) return t('دستی')
  if ((g.source || '').startsWith('provider')) return t('دیتاسنتر ارائه‌دهنده')
  return t('خودکار') + (g.source ? ' (' + g.source + ')' : '')
}
const geoBusy = ref(false)
async function refreshGeo() {
  geoBusy.value = true
  try {
    const r = await act(() => post('/nodes/ips/geo/refresh'))
    if (r) { load() }
  } finally { geoBusy.value = false }
}
async function resetGeo() {
  const g = geo.value
  try {
    await act(() => api('PUT', `/nodes/${props.nodeId}/ips/${g.ip.id}/geo`, null))
    await act(() => post('/nodes/ips/geo/refresh'), t('موقعیت خودکار دوباره پیدا شد'))
    geo.value = null; load()
  } catch (e) { g.err = e.message }
}
function osmLink(g) {
  const lat = Number(g.lat).toFixed(4), lon = Number(g.lon).toFixed(4)
  return `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=8/${lat}/${lon}`
}
const assign = ref(null), users = ref([]), userQ = ref('')
const showEvents = ref(false)
const statuses = ['available', 'reserved', 'assigned', 'provisioning', 'releasing', 'error', 'disabled']
const statusLabel = (s) => t({ available: 'آزاد', reserved: 'رزروشده', assigned: 'اختصاص‌یافته', provisioning: 'در حال آماده‌سازی', releasing: 'در حال آزادسازی', error: 'دارای خطا', disabled: 'غیرفعال' }[s] || s)
const statusClass = (s) => ({ available: 'b-online', assigned: 'b-pending', reserved: 'b-pending', error: 'b-offline', disabled: 'b-offline', releasing: 'b-pending' }[s] || '')

// v1.2.0 (§19): no manual refresh. The list reloads after every action, every
// 2 s while an IP is releasing/provisioning (the node confirms the release,
// then the IP is free again), every 15 s otherwise, and when the tab becomes
// visible again (changes made in another tab or by another admin).
let timer = null, loading = false
async function load() {
  if (loading) return
  loading = true
  try {
    data.value = await get(`/nodes/${props.nodeId}/ips`)
    // v1.4.0: tunnels ending at these IPs (exit through a relay)
    const tv = await get('/tunnels', { silent: true }).catch(() => null)
    const m = {}
    for (const x of tv?.tunnels || []) (m[x.exit_ip_id] ||= []).push(x)
    tunnelsByIP.value = m
  } catch { /* next tick retries */ } finally { loading = false; schedule() }
}
const tunnelsByIP = ref({})
const tunState = (x) => (!x.enabled ? t('غیرفعال') : x.routes ? (x.mode === 'strict' ? t('فقط از تانل') : t('از تانل')) : t('در حال راه‌اندازی'))
// v1.6.0 (V-13): readiness of an address added to an online node
const readyLabel = (s) => t({ configuring: 'در حال پیکربندی', certificate_pending: 'در انتظار گواهی', ready: 'آماده', online: 'آنلاین', error: 'خطا', disabled: 'غیرفعال' }[s] || s)
const readyClass = (s) => ({ online: 'b-active', ready: 'b-active', error: 'b-limited', disabled: '' }[s] ?? 'b-on_hold')
const readyDetail = (d) => ({ 'local address not configured on the node': t('آدرس روی سیستم‌عامل نود تنظیم نشده (netplan / ip addr)'), 'node offline': t('نود آفلاین است') }[d] || d)
const pending = computed(() => data.value.ips.some((ip) => ip.status === 'releasing' || ip.status === 'provisioning'))
function schedule() {
  clearTimeout(timer)
  timer = setTimeout(() => { if (!document.hidden) load(); else schedule() }, pending.value ? 2000 : 15000)
}
const onVisible = () => { if (!document.hidden) load() }
onMounted(() => { load(); document.addEventListener('visibilitychange', onVisible) })
onBeforeUnmount(() => { clearTimeout(timer); document.removeEventListener('visibilitychange', onVisible) })
watch(() => props.nodeId, load)
async function guarded(id, fn) {
  if (busy.value[id]) return
  busy.value = { ...busy.value, [id]: true }
  try { await fn() } finally { const b = { ...busy.value }; delete b[id]; busy.value = b; load() }
}
// the main IP is an independent IP only in the v1.2.0 model
const independent = (ip) => ip.kind !== 'primary' || data.value.endpoint
async function setEgress(owner) {
  const msg = owner ? t('حالت قدیمی (v1.1.0): مالک IP اختصاصی روی همه هسته‌های این نود از IP خودش خارج می‌شود. ادامه می‌دهید؟')
    : t('حالت v1.2.0: هر اتصال از همان IPی خارج می‌شود که به آن وصل شده است (برای IP اصلی اختصاصی و چند IP برای یک کاربر لازم است). ادامه می‌دهید؟')
  if (!(await confirmBox(msg))) return
  await act(() => post(`/nodes/${props.nodeId}/egress-mode`, { owner_egress: owner }), t('ذخیره شد')); load()
}

const memberNames = (ip) => (ip.user_ids || []).map((id) => data.value.user_names[id] || '#' + id)
const accessOf = (ip) => ip.kind === 'primary' && !data.value.endpoint ? 'main' : ip.status === 'available' || ip.status === 'reserved' || ip.status === 'releasing' ? 'none' : ip.access
const accessLabel = (a) => t({ main: 'IP اصلی (عمومی)', none: 'واگذار نشده', dedicated: 'اختصاصی', selected: 'کاربران منتخب', public: 'عمومی' }[a] || a)
const shown = computed(() => data.value.ips.filter((ip) => (!status.value || ip.status === status.value) &&
  (!accessF.value || accessOf(ip) === accessF.value) && (!providerF.value || ip.provider === providerF.value) && (!kindF.value || ip.kind === kindF.value) &&
  (!q.value || [ip.public_ip, ip.local_ip, ip.domain, ip.owner_name, ip.note, ip.iface, ...memberNames(ip)].join(' ').toLowerCase().includes(q.value.toLowerCase()))))
const providers = computed(() => [...new Set(data.value.ips.map((ip) => ip.provider))])
async function sync() {
  syncRes.value = { busy: true }
  try { syncRes.value = await post(`/nodes/${props.nodeId}/ips/sync`); load() } catch (e) { syncRes.value = { error: e.message } }
}
function openAccess(ip, mode) { accessEdit.value = { ip, access: mode || (ip.access === 'public' ? 'public' : 'selected'), users: [...(ip.user_ids || [])], err: '' } }
async function saveAccess() {
  const a = accessEdit.value
  await guarded(a.ip.id, async () => {
    try {
      await post(`/nodes/${props.nodeId}/ips/${a.ip.id}/access`, { access: a.access, user_ids: a.access === 'selected' ? a.users : [] })
      accessEdit.value = null
    } catch (e) { a.err = e.message }
  })
}
const togglePick = (id) => { const i = picked.value.indexOf(id); i >= 0 ? picked.value.splice(i, 1) : picked.value.push(id) }
async function bulk(action) {
  if (!picked.value.length) return
  if (!(await confirmBox(t('عملیات روی IPهای انتخاب‌شده اجرا شود؟') + ' (' + toFa(picked.value.length) + ')'))) return
  await guarded('bulk', async () => {
    try { bulkRes.value = (await post(`/nodes/${props.nodeId}/ips/bulk`, { ids: picked.value, action })).results; picked.value = [] } catch (e) { bulkRes.value = [{ id: 0, ok: false, error: e.message }] }
  })
}
const free = computed(() => (data.value.counts.available || 0))

function openForm(ip, preset) {
  formErr.value = ''
  form.value = ip ? { ...ip } : { id: 0, public_ip: '', local_ip: '', provider: 'manual', kind: 'secondary', region: '', domain: '', note: '',
    aws_allocation_id: '', aws_association_id: '', aws_instance_id: '', aws_eni_id: '', ...(preset || {}) }
}
async function save() {
  formErr.value = ''
  const f = form.value
  const body = { public_ip: f.public_ip, local_ip: f.local_ip, provider: f.provider, kind: f.kind, region: f.region, domain: f.domain, note: f.note,
    aws_allocation_id: f.aws_allocation_id, aws_association_id: f.aws_association_id, aws_instance_id: f.aws_instance_id, aws_eni_id: f.aws_eni_id }
  try {
    if (f.id) await put(`/nodes/${props.nodeId}/ips/${f.id}`, body); else await post(`/nodes/${props.nodeId}/ips`, body)
    form.value = null; load()
  } catch (e) { formErr.value = e.message }
}
async function discover() {
  disc.value = { busy: true }
  try { disc.value = await get(`/nodes/${props.nodeId}/ips/discover`) } catch (e) { disc.value = { error: e.message } }
}
// v1.6.0: the agent adds an address assigned at the provider to the OS
// (no reinstall, no netplan edit), then the pool is synced
const confBusy = ref({})
async function configureOS(a) {
  confBusy.value = { ...confBusy.value, [a.local_ip]: true }
  try {
    await act(() => post(`/nodes/${props.nodeId}/ips/configure`, { local_ip: a.local_ip }), t('آدرس روی نود تنظیم شد؛ همگام‌سازی…'))
    disc.value = null
    syncRes.value = null
    await sync()
  } catch { /* shown by act */ } finally { confBusy.value = { ...confBusy.value, [a.local_ip]: false } }
}
function addDiscovered(a) {
  disc.value = null
  openForm(null, { public_ip: a.public_ip || '', local_ip: a.local_ip, provider: a.provider || 'manual', region: a.region || '',
    aws_instance_id: a.instance || '', aws_eni_id: a.eni || '', kind: a.primary ? 'primary' : a.provider === 'hetzner' ? 'floating' : 'secondary' })
}
async function action(ip, a, msg, confirmText) {
  if (busy.value[ip.id]) return
  if (confirmText && !(await confirmBox(confirmText))) return
  await guarded(ip.id, () => act(() => post(`/nodes/${props.nodeId}/ips/${ip.id}/${a}`), msg))
}
async function remove(ip) {
  if (!(await confirmBox(t('IP') + ' ' + ip.public_ip + ' ' + t('از Pool حذف شود؟ آدرس در ارائه‌دهنده ابری (مثلاً Elastic IP در AWS) آزاد نمی‌شود.')))) return
  await act(() => del(`/nodes/${props.nodeId}/ips/${ip.id}`), t('حذف شد')); load()
}
async function searchUsers() { users.value = (await get('/users?per_page=20&search=' + encodeURIComponent(userQ.value))).users }
function openAssign(ip) { assign.value = ip; userQ.value = ''; searchUsers() }
async function doAssign(u) {
  const ip = assign.value
  assign.value = null
  await guarded(ip.id, () => act(() => post(`/nodes/${props.nodeId}/ips/${ip.id}/assign`, { user_id: u.id }), t('IP اختصاص یافت')))
}
</script>

<template>
  <div class="card" data-testid="ippool">
    <div class="card-h">
      <h2>{{ t('IPهای نود (IP Pool)') }}</h2>
      <div class="row">
        <button class="sm primary" data-testid="ippool-sync" @click="sync" :disabled="!data.supported"><Icon name="refresh" />{{ t('همگام‌سازی IPهای نود') }}</button>
        <button class="sm" data-testid="ippool-discover" @click="discover" :disabled="!data.supported"><Icon name="search" />{{ t('شناسایی IPهای نود') }}</button>
        <button class="sm" data-testid="ippool-add" @click="openForm()"><Icon name="plus" />{{ t('ثبت IP') }}</button>
        <button class="sm" data-testid="ippool-geo-refresh" :disabled="geoBusy" @click="refreshGeo"><Icon name="pin" />{{ geoBusy ? '…' : t('به‌روزرسانی موقعیت IPها') }}</button>
      </div>
    </div>
    <div class="small muted" data-testid="ippool-synced" style="margin-bottom:6px">{{ t('آخرین همگام‌سازی') }}: <span class="ltr">{{ data.synced_at ? toFa(dt(data.synced_at)) : t('هرگز') }}</span>
      <span v-if="data.sync_error" class="bad-text"> — {{ data.sync_error }}</span>
      <span v-if="pending" class="muted" data-testid="ippool-live"> — {{ t('در انتظار تأیید نود؛ فهرست خودکار به‌روز می‌شود') }}</span>
      <span v-if="data.supported && !data.access" class="bad-text"> — {{ t('ایجنت این نود فقط IP اختصاصی را پشتیبانی می‌کند (برای IP اشتراکی/عمومی نود را به v1.1.0 آپدیت کنید)') }}</span></div>
    <div class="row small" style="gap:8px;flex-wrap:wrap;margin-bottom:6px" data-testid="ippool-egress">
      <span class="chip" :class="{ on: data.endpoint }">{{ data.endpoint ? t('خروجی: از همان IP اتصال (v1.2.0)') : t('خروجی: مالک از IP خودش (v1.1.0)') }}</span>
      <button class="sm" v-if="data.ip_cores && data.owner_egress" data-testid="ippool-egress-endpoint" @click="setEgress(false)">{{ t('تغییر به حالت v1.2.0') }}</button>
      <button class="sm" v-if="data.ip_cores && !data.owner_egress" @click="setEgress(true)">{{ t('بازگشت به حالت v1.1.0') }}</button>
      <span v-if="!data.ip_cores && data.supported" class="muted">{{ t('برای IP اصلی اختصاصی، چند IP برای یک کاربر و هسته IPsec مستقل برای هر IP، نود را به v1.2.0 آپدیت کنید.') }}</span>
    </div>
    <div class="alert bad" v-if="!data.supported" data-testid="ippool-unsupported">{{ t('ایجنت این نود از IP اختصاصی پشتیبانی نمی‌کند؛ ابتدا نود را آپدیت کنید. تا آن زمان صاحبان IP روی این نود سرویس نمی‌گیرند و ایجنت قدیمی ممکن است ترافیک کاربران مشترک را از هر IP تنظیم‌شده روی سرور خارج کند؛ نود دارای IP اختصاصی را به نسخه قدیمی‌تر از v1.0.1 برنگردانید.') }}</div>
    <div class="row" style="gap:8px;flex-wrap:wrap;margin-bottom:8px" data-testid="ippool-capacity">
      <span class="chip">{{ t('کل') }}: {{ toFa(data.total) }}</span>
      <span class="chip">{{ t('آزاد') }}: {{ toFa(free) }}</span>
      <span class="chip">{{ t('اختصاص‌یافته') }}: {{ toFa(data.counts.assigned || 0) }}</span>
      <span class="chip" v-if="data.counts.error">{{ t('دارای خطا') }}: {{ toFa(data.counts.error) }}</span>
      <span class="hint">{{ t('ظرفیت واقعی به سهمیه حساب ابری و تعداد IP مجاز هر ENI بستگی دارد (راهنما: docs/ip-pool.md).') }}</span>
    </div>
    <div class="row" style="gap:8px;margin-bottom:8px">
      <input v-model="q" :placeholder="t('جستجو: IP، دامنه، کاربر')" data-testid="ippool-search" style="max-width:260px">
      <select v-model="status" data-testid="ippool-status"><option value="">{{ t('همه وضعیت‌ها') }}</option><option v-for="s in statuses" :key="s" :value="s">{{ statusLabel(s) }}</option></select>
      <select v-model="accessF" data-testid="ippool-access-filter"><option value="">{{ t('همه حالت‌های دسترسی') }}</option><option v-for="a in ['main', 'none', 'dedicated', 'selected', 'public']" :key="a" :value="a">{{ accessLabel(a) }}</option></select>
      <select v-model="providerF"><option value="">{{ t('همه ارائه‌دهنده‌ها') }}</option><option v-for="p in providers" :key="p" :value="p">{{ p }}</option></select>
      <select v-model="kindF"><option value="">{{ t('همه انواع') }}</option><option v-for="k in ['primary', 'secondary', 'elastic', 'floating', 'routed', 'manual']" :key="k" :value="k">{{ k }}</option></select>
    </div>
    <div class="row" style="gap:6px;margin-bottom:8px" v-if="picked.length" data-testid="ippool-bulk">
      <span class="small">{{ toFa(picked.length) }} {{ t('IP انتخاب شد') }}</span>
      <button class="sm" @click="bulk('disable')">{{ t('غیرفعال') }}</button>
      <button class="sm" @click="bulk('enable')">{{ t('فعال‌سازی') }}</button>
      <button class="sm danger" @click="bulk('release')">{{ t('آزاد کردن') }}</button>
      <button class="sm" @click="picked = []">{{ t('لغو انتخاب') }}</button>
    </div>
    <div v-if="bulkRes" class="alert small" data-testid="ippool-bulk-result">
      <div v-for="r in bulkRes" :key="r.id"><span class="ltr">{{ r.ip || r.id }}</span>: <span :class="r.ok ? 'good-text' : 'bad-text'">{{ r.ok ? t('انجام شد') : r.error }}</span></div>
      <button class="sm" @click="bulkRes = null" :aria-label="t('بستن')"><Icon name="close" /></button>
    </div>
    <div v-if="!shown.length" class="empty" data-testid="ippool-empty">{{ t('IPی ثبت نشده است. IPهای اضافه نود را شناسایی یا دستی ثبت کنید.') }}</div>
    <div class="table-wrap" v-else>
      <table class="table">
        <thead><tr><th></th><th>{{ t('IP عمومی') }}</th><th>{{ t('IP محلی') }}</th><th>{{ t('دامنه') }}</th><th>{{ t('وضعیت') }}</th><th>{{ t('دسترسی') }}</th><th>{{ t('روی نود') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="ip in shown" :key="ip.id" data-testid="ippool-row">
            <td><input type="checkbox" v-if="independent(ip)" :checked="picked.includes(ip.id)" @change="togglePick(ip.id)" data-testid="ippool-pick"></td>
            <td class="ltr"><b>{{ ip.public_ip }}</b> <span v-if="ip.kind === 'primary'" class="badge" data-testid="ippool-main">{{ t('اصلی') }}</span>
              <span v-for="x in tunnelsByIP[ip.id] || []" :key="'tun' + x.id" class="badge" :class="x.routes ? 'b-active' : ''" data-testid="ippool-tunnel" :title="t('تانل') + ': ' + x.name + ' — ' + x.relay_name">⇄ {{ x.relay_name }} · {{ tunState(x) }}</span><div class="small muted">{{ ip.provider }}{{ ip.region ? ' · ' + ip.region : '' }} · {{ ip.kind }}{{ ip.iface ? ' · ' + ip.iface : '' }}{{ ip.source === 'sync' ? ' · sync' : '' }}</div>
              <div class="small muted" v-if="ip.geo" data-testid="ippool-geo"><span class="flag" aria-hidden="true">{{ flag(ip.geo.country_code) || '📍' }}</span> {{ [ip.geo.city, ip.geo.country].filter(Boolean).join('، ') || (ip.geo.lat.toFixed(2) + ', ' + ip.geo.lon.toFixed(2)) }} · <span data-testid="ippool-geo-source">{{ geoSource(ip.geo) }}</span></div>
              <div class="small muted" v-else data-testid="ippool-geo-none"><Icon name="pin" />{{ t('موقعیت هنوز پیدا نشده') }}</div>
              <div class="small muted" v-if="ip.aws_allocation_id">{{ ip.aws_allocation_id }}</div></td>
            <td class="ltr">{{ ip.local_ip }}<div class="small muted" v-if="ip.aws_eni_id">{{ ip.aws_eni_id }}</div></td>
            <td class="ltr">{{ ip.domain || '—' }}</td>
            <td><span class="badge" :class="statusClass(ip.status)" data-testid="ippool-row-status">{{ statusLabel(ip.status) }}</span>
              <div class="small bad-text" v-if="ip.last_error">{{ ip.last_error }}</div></td>
            <td data-testid="ippool-row-owner"><span class="badge" data-testid="ippool-row-access">{{ accessLabel(accessOf(ip)) }}</span>
              <div v-if="accessOf(ip) === 'dedicated'">{{ ip.owner_name || '—' }}</div>
              <div v-else-if="accessOf(ip) === 'selected'" class="small ltr" style="max-width:220px">{{ memberNames(ip).join('، ') }}</div>
              <div class="small muted" v-if="ip.core_ids.length || ip.host_ids.length">{{ toFa(ip.core_ids.length) }} {{ t('هسته') }} · {{ toFa(ip.host_ids.length) }} {{ t('هاست') }}</div></td>
            <td class="small"><div v-if="data.readiness && data.readiness[ip.id]" data-testid="ippool-ready"><span class="badge" :class="readyClass(data.readiness[ip.id].state)" :data-state="data.readiness[ip.id].state">{{ readyLabel(data.readiness[ip.id].state) }}</span>
                <div class="small bad-text ltr" v-if="data.readiness[ip.id].detail && data.readiness[ip.id].detail !== ip.last_error" data-testid="ippool-ready-detail">{{ readyDetail(data.readiness[ip.id].detail) }}</div></div>
              <span :class="ip.os_state === 'ok' ? 'good-text' : ip.os_state === 'missing' ? 'bad-text' : 'muted'">{{ t({ ok: 'تنظیم‌شده', missing: 'تنظیم نشده', unknown: 'نامشخص' }[ip.os_state] || ip.os_state) }}</span>
              <div v-if="ip.missing_since" class="bad-text">{{ t('در همگام‌سازی پیدا نشد') }}</div>
              <button v-if="ip.os_state === 'missing' && (data.features || []).includes('configure_ip')" class="sm primary" data-testid="ippool-row-configure" :disabled="!!confBusy[ip.local_ip]" @click="configureOS(ip)"><Icon name="bolt" />{{ t('تنظیم روی سیستم‌عامل نود') }}</button>
              <div v-if="ip.checked_at" class="muted ltr">{{ toFa(dt(ip.checked_at)) }}</div></td>
 <td class="row" style="gap:4px;flex-wrap:wrap">
              <span v-if="busy[ip.id]" class="muted small" data-testid="ippool-busy">…</span>
              <button class="sm primary" v-if="ip.status !== 'releasing' && ip.status !== 'disabled' && ip.status !== 'error'" :disabled="!!busy[ip.id]" data-testid="ippool-wizard" @click="wizard = ip"><Icon name="bolt" />{{ t('ایجاد خودکار Coreها') }}</button>
              <template v-if="independent(ip)">
              <button class="sm" v-if="ip.status === 'available' || ip.status === 'reserved'" :disabled="!!busy[ip.id]" data-testid="ippool-assign" @click="openAssign(ip)">{{ t('اختصاص به کاربر') }}</button>
              <button class="sm" v-if="data.access && (ip.status === 'available' || ip.status === 'reserved' || (ip.access !== 'dedicated' && ip.status !== 'releasing'))" :disabled="!!busy[ip.id]" data-testid="ippool-access" @click="openAccess(ip)">{{ t('اشتراکی/عمومی') }}</button>
              <button class="sm" v-if="ip.status === 'assigned'" :disabled="!!busy[ip.id]" data-testid="ippool-release" @click="action(ip, 'release', t('آزادسازی شروع شد'), t('دسترسی کاربر فعلی به این IP قطع و IP پس از تأیید نود آزاد می‌شود. ادامه می‌دهید؟'))">{{ t('آزاد کردن') }}</button>
              <button class="sm" v-if="ip.status === 'available'" @click="action(ip, 'reserve', t('رزرو شد'))">{{ t('رزرو') }}</button>
              <button class="sm" v-if="ip.status !== 'disabled' && ip.status !== 'releasing'" :disabled="!!busy[ip.id]" data-testid="ippool-disable" @click="action(ip, 'disable', t('غیرفعال شد'), t('IP غیرفعال شود؟ مالک آن تا فعال‌سازی دوباره روی این نود وصل نمی‌شود.'))">{{ t('غیرفعال') }}</button>
              <button class="sm" v-if="ip.status === 'disabled' || ip.status === 'error'" @click="action(ip, 'enable', t('فعال شد'))">{{ t('فعال‌سازی') }}</button>
              </template>
              <button class="sm" :title="t('موقعیت تقریبی (برای اپ)')" data-testid="ippool-geo-edit" @click="openGeo(ip)"><Icon name="pin" /></button>
              <button class="sm" @click="openForm(ip)" :aria-label="t('ویرایش')"><Icon name="edit" /></button>
              <button class="sm danger" v-if="ip.status !== 'assigned' && ip.status !== 'releasing'" :disabled="!!busy[ip.id]" data-testid="ippool-delete" @click="remove(ip)" :aria-label="t('حذف')"><Icon name="trash" /></button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div style="margin-top:8px"><button class="sm" @click="showEvents = !showEvents">{{ t('تاریخچه عملیات') }} ({{ toFa(data.events.length) }})</button></div>
    <div v-if="showEvents" class="small" data-testid="ippool-events">
      <div v-for="e in data.events" :key="e.id" class="row" style="gap:8px;border-bottom:1px solid var(--line);padding:3px 0">
        <span class="muted ltr">{{ toFa(dt(e.at)) }}</span><b>{{ e.action }}</b><span class="ltr">{{ e.detail }}</span><span class="muted">{{ e.actor }}</span>
      </div>
    </div>

    <Modal v-if="form" data-testid="ippool-form" :title="form.id ? t('ویرایش IP') : t('ثبت IP')" size="wide" @close="form = null">
      <form class="form" @submit.prevent="save">
        <label class="f">{{ t('IP عمومی') }}<input v-model.trim="form.public_ip" class="ltr" required data-testid="ipf-public"></label>
        <label class="f">{{ t('IP محلی روی سرور') }}<input v-model.trim="form.local_ip" class="ltr" :placeholder="t('خالی = همان IP عمومی')" data-testid="ipf-local">
          <span class="hint">{{ t('در AWS آدرس خصوصی ثانویه ENI که Elastic IP به آن متصل است.') }}</span></label>
        <label class="f">{{ t('ارائه‌دهنده') }}<select v-model="form.provider"><option value="manual">manual</option><option value="aws">AWS</option><option value="hetzner">Hetzner</option><option value="other">other</option></select></label>
        <label class="f">{{ t('نوع') }}<select v-model="form.kind"><option value="secondary">secondary</option><option value="elastic">elastic (AWS)</option><option value="floating">floating</option><option value="routed">routed</option><option value="manual">manual</option><option value="primary">primary</option></select>
          <span class="hint" v-if="form.kind === 'primary'">{{ data.endpoint ? t('IP اصلی نود: حالت دسترسی آن (اختصاصی/اشتراکی/عمومی/آزاد) فقط هسته‌های این IP را محدود می‌کند؛ مدیریت نود (SSH، ایجنت، ACME) همیشه برقرار است.') : t('آدرس اصلی نود بین همه کاربران مشترک است و اختصاص داده نمی‌شود.') }}</span></label>
        <label class="f">{{ t('دامنه') }}<input v-model.trim="form.domain" class="ltr" placeholder="ip1.example.com" data-testid="ipf-domain">
          <span class="hint">{{ t('رکورد A مستقیم (DNS only) به همین IP؛ در هاست‌ها و گواهی TLS استفاده می‌شود.') }}</span></label>
        <label class="f">Region<input v-model.trim="form.region" class="ltr"></label>
        <template v-if="form.provider === 'aws'">
          <label class="f">Allocation ID<input v-model.trim="form.aws_allocation_id" class="ltr" placeholder="eipalloc-..."></label>
          <label class="f">Association ID<input v-model.trim="form.aws_association_id" class="ltr" placeholder="eipassoc-..."></label>
          <label class="f">Instance ID<input v-model.trim="form.aws_instance_id" class="ltr" placeholder="i-..."></label>
          <label class="f">ENI ID<input v-model.trim="form.aws_eni_id" class="ltr" placeholder="eni-..."></label>
        </template>
        <label class="f full">{{ t('یادداشت') }}<input v-model="form.note" maxlength="500"></label>
        <div class="alert bad full" v-if="formErr" data-testid="ipf-error">{{ formErr }}</div>
      </form>
      <template #footer>
        <button @click="form = null">{{ t('انصراف') }}</button>
        <button class="primary" data-testid="ipf-save" @click="save">{{ t('ذخیره') }}</button>
      </template>
    </Modal>

    <Modal v-if="disc" :title="t('IPهای شناسایی‌شده روی نود')" size="wide" @close="disc = null">
      <div v-if="disc.busy" class="muted">…</div>
      <div v-else-if="disc.error" class="alert bad">{{ disc.error }}</div>
      <template v-else>
        <div class="hint" v-if="disc.note">{{ disc.note }}</div>
        <div class="hint" v-if="disc.instance_type">Instance type: <span class="ltr">{{ disc.instance_type }}</span></div>
        <div v-if="disc.cloud" class="hint" data-testid="ippool-hetzner">
          <template v-if="!disc.cloud.configured">{{ t('برای یافتن Floating IPهایی که در Hetzner به این سرور وصل شده‌اند ولی هنوز روی سیستم‌عامل نیستند، یک توکن فقط‌خواندنی Hetzner در «تنظیمات ← امنیت» ثبت کنید.') }}</template>
          <template v-else-if="disc.cloud.error"><span class="bad-text ltr">{{ disc.cloud.error }}</span></template>
          <template v-else>Hetzner API: <b class="ltr">{{ disc.cloud.server_name }}</b> —
            {{ t('Floating IPهای این سرور') }}: <span class="ltr">{{ disc.cloud.here.map((f) => f.ip).join(', ') || '—' }}</span>
          </template>
        </div>
        <table class="table" data-testid="ippool-discovered">
          <thead><tr><th>{{ t('IP محلی') }}</th><th>{{ t('IP عمومی') }}</th><th>{{ t('رابط') }}</th><th></th></tr></thead>
          <tbody><tr v-for="a in disc.addrs" :key="a.local_ip">
            <td class="ltr">{{ a.local_ip }}/{{ a.prefix }} <span class="badge" v-if="a.primary">{{ t('اصلی') }}</span></td>
            <td class="ltr">{{ a.public_ip || '—' }}</td><td class="ltr">{{ a.iface }}</td>
            <td><span v-if="a.in_pool" class="muted small">{{ t('در Pool') }}</span>
              <button v-else-if="a.iface === '(not configured)' && (data.features || []).includes('configure_ip')" class="sm primary" data-testid="ippool-configure" :disabled="!!confBusy[a.local_ip]" @click="configureOS(a)"><Icon name="bolt" />{{ t('تنظیم روی سیستم‌عامل نود') }}</button>
              <span v-else-if="a.iface === '(not configured)'" class="small muted">{{ t('ابتدا آدرس را روی سیستم‌عامل نود تنظیم کنید') }}</span>
              <button v-else-if="!a.primary" class="sm" @click="addDiscovered(a)"><Icon name="plus" />{{ t('افزودن') }}</button></td>
          </tr></tbody>
        </table>
      </template>
    </Modal>

    <Modal v-if="assign" :title="t('اختصاص') + ' ' + assign.public_ip" @close="assign = null">
      <input v-model="userQ" @input="searchUsers" :placeholder="t('جستجوی کاربر')" data-testid="ipa-search">
      <div class="hint" v-if="data.endpoint">{{ t('هر IP فقط یک مالک دارد؛ یک کاربر می‌تواند چند IP اختصاصی و هم‌زمان IPهای اشتراکی و عمومی داشته باشد. هر اتصال از همان IPی خارج می‌شود که به آن وصل شده است.') }}</div>
      <div class="hint" v-else>{{ t('هر IP فقط یک مالک دارد و هر کاربر روی هر نود حداکثر یک IP اختصاصی. همه پروتکل‌های کاربر روی این نود از همین IP خارج می‌شوند.') }}</div>
      <div class="hint">{{ t('برای استفاده چند کاربر از یک IP، گزینه «اشتراکی/عمومی» را انتخاب کنید.') }}</div>
      <div v-for="u in users" :key="u.id" class="row between" style="padding:4px 0;border-bottom:1px solid var(--line)">
        <span>{{ u.username }}</span><button class="sm primary" data-testid="ipa-pick" @click="doAssign(u)">{{ t('انتخاب') }}</button>
      </div>
    </Modal>

    <Modal v-if="syncRes" :title="t('همگام‌سازی IPهای نود')" size="wide" @close="syncRes = null">
      <div v-if="syncRes.busy" class="muted">…</div>
      <div v-else-if="syncRes.error" class="alert bad" data-testid="ippool-sync-error">{{ syncRes.error }}</div>
      <div v-else class="stack small" style="gap:4px" data-testid="ippool-sync-result">
        <div v-if="syncRes.note" class="hint">{{ syncRes.note }}</div>
        <div>{{ t('اضافه شد') }}: <span class="ltr">{{ syncRes.result.added.join(', ') || '—' }}</span></div>
        <div>{{ t('به‌روزرسانی شد') }}: <span class="ltr">{{ syncRes.result.updated.join(', ') || '—' }}</span></div>
        <div>{{ t('دوباره پیدا شد') }}: <span class="ltr">{{ syncRes.result.back.join(', ') || '—' }}</span></div>
        <div :class="syncRes.result.missing.length ? 'bad-text' : ''">{{ t('روی نود پیدا نشد (تاریخچه حفظ شد)') }}: <span class="ltr">{{ syncRes.result.missing.join(', ') || '—' }}</span></div>
        <div>{{ t('بدون تغییر') }}: {{ toFa(syncRes.result.unchanged) }}</div>
        <div v-for="x in syncRes.result.skipped" :key="x" class="muted ltr">{{ x }}</div>
        <div v-for="x in syncRes.result.errors" :key="x" class="bad-text ltr">{{ x }}</div>
        <div v-if="(syncRes.not_configured || []).length" class="alert warn" data-testid="ippool-sync-notconf">
          <div>{{ t('این آدرس‌ها در ارائه‌دهنده به سرور وصل شده‌اند اما روی سیستم‌عامل نود تنظیم نشده‌اند و به Pool اضافه نشدند:') }}</div>
          <div v-for="a in syncRes.not_configured" :key="a.local_ip" class="row" style="gap:8px;align-items:center">
            <span class="ltr">{{ a.local_ip }}{{ a.public_ip ? ' → ' + a.public_ip : '' }}{{ a.eni ? ' (' + a.eni + ')' : '' }}</span>
            <button v-if="syncRes.configure" class="sm primary" data-testid="ippool-sync-configure" :disabled="!!confBusy[a.local_ip]" @click="configureOS(a)"><Icon name="bolt" />{{ t('تنظیم روی سیستم‌عامل نود') }}</button>
          </div>
          <div v-if="!syncRes.configure" class="small">{{ t('ایجنت این نود قدیمی است: آدرس را دستی (netplan) تنظیم کنید یا نود را آپدیت کنید.') }}</div>
        </div>
        <div v-for="x in syncRes.cloud_notes || []" :key="x" class="bad-text ltr" data-testid="ippool-cloud-note">{{ x }}</div>
        <div class="hint">{{ t('IPهای جدید «آزاد» ثبت می‌شوند و تا تعیین دسترسی برای هیچ کاربری استفاده نمی‌شوند. IPهای دستی هرگز حذف یا بازنویسی نمی‌شوند.') }}</div>
      </div>
    </Modal>

    <Modal v-if="accessEdit" :title="t('دسترسی') + ' ' + accessEdit.ip.public_ip" size="wide" @close="accessEdit = null" data-testid="ippool-access-modal">
      <div class="row" style="gap:12px;margin-bottom:8px">
        <label class="row" style="gap:4px"><input type="radio" value="selected" v-model="accessEdit.access"> {{ t('اشتراکی برای کاربران منتخب') }}</label>
        <label class="row" style="gap:4px"><input type="radio" value="public" v-model="accessEdit.access"> {{ t('عمومی (همه کاربران مجاز)') }}</label>
      </div>
      <UserPicker v-if="accessEdit.access === 'selected'" v-model="accessEdit.users" :names="data.user_names" />
      <div class="hint small">{{ t('کاربرانی که از فهرست حذف شوند فوراً از این IP قطع می‌شوند. برای اختصاص به یک کاربر ابتدا IP را آزاد کنید.') }}</div>
      <div class="alert bad" v-if="accessEdit.err">{{ accessEdit.err }}</div>
      <template #footer>
        <button @click="accessEdit = null">{{ t('انصراف') }}</button>
        <button class="primary" data-testid="ippool-access-save" @click="saveAccess">{{ t('ذخیره') }}</button>
      </template>
    </Modal>

    <IPWizard v-if="wizard" :node-id="nodeId" :ip="wizard" :names="data.user_names" :access-supported="data.access" :endpoint="data.endpoint" :ip-cores="data.ip_cores" @close="wizard = null" @done="load" />
    <Modal v-if="geo" :title="t('موقعیت تقریبی IP') + ' ' + geo.ip.public_ip" @close="geo = null">
    <p class="muted small">{{ t('اپ Vaslid VPN در حالت «هماهنگ کردن موقعیت» این موقعیت را برای کاربرانی که از این IP خارج می‌شوند گزارش می‌کند. دقت در حد شهر کافی است.') }}</p>
    <p class="muted small">{{ t('موقعیت هر IP خودکار پیدا می‌شود (سرویس موقعیت IP، در غیر این صورت محل دیتاسنتر ارائه‌دهنده). ذخیره در این فرم موقعیت دستی می‌سازد که تا «بازگشت به خودکار» تغییر نمی‌کند.') }}</p>
    <div v-if="geo.ip.geo" class="row" style="gap:10px;align-items:center;margin-bottom:8px" data-testid="ippool-geo-map">
      <svg viewBox="0 0 360 180" width="180" height="90" role="img" :aria-label="t('نقشه')" style="background:var(--bg-soft, #eef2f7);border-radius:6px;direction:ltr">
        <g stroke="currentColor" stroke-opacity=".15" stroke-width=".6" fill="none">
          <line v-for="x in [60,120,180,240,300]" :key="'x'+x" :x1="x" :x2="x" y1="0" y2="180" />
          <line v-for="y in [30,60,90,120,150]" :key="'y'+y" x1="0" x2="360" :y1="y" :y2="y" />
        </g>
        <circle :cx="geo.ip.geo.lon + 180" :cy="90 - geo.ip.geo.lat" r="5" fill="#e5484d" stroke="#fff" stroke-width="1.5" />
      </svg>
      <div class="small">
        <div>{{ flag(geo.ip.geo.country_code) }} {{ [geo.ip.geo.city, geo.ip.geo.region, geo.ip.geo.country].filter(Boolean).join('، ') }}</div>
        <div class="ltr mono muted">{{ geo.ip.geo.lat.toFixed(4) }}, {{ geo.ip.geo.lon.toFixed(4) }}</div>
        <div class="muted">{{ geoSource(geo.ip.geo) }}</div>
        <a :href="osmLink(geo.ip.geo)" target="_blank" rel="noopener noreferrer">{{ t('نمایش روی OpenStreetMap') }}</a>
      </div>
    </div>
    <div class="form" data-testid="ippool-geo-form">
      <label class="f">{{ t('کشور') }}<input v-model="geo.country" maxlength="80"></label>
      <label class="f">{{ t('کد کشور') }}<input v-model="geo.country_code" maxlength="2" class="ltr mono" placeholder="DE"></label>
      <label class="f">{{ t('استان/منطقه') }}<input v-model="geo.region" maxlength="80"></label>
      <label class="f">{{ t('شهر') }}<input v-model="geo.city" maxlength="80"></label>
      <label class="f">{{ t('عرض جغرافیایی') }}<input v-model="geo.lat" class="ltr mono" inputmode="decimal" placeholder="50.4779" data-testid="ippool-geo-lat"></label>
      <label class="f">{{ t('طول جغرافیایی') }}<input v-model="geo.lon" class="ltr mono" inputmode="decimal" placeholder="12.3713" data-testid="ippool-geo-lon"></label>
      <label class="f">{{ t('دقت (کیلومتر)') }}<input v-model="geo.accuracy_km" type="number" min="0" max="5000"></label>
    </div>
    <div v-if="geo.err" class="bad-text small">{{ geo.err }}</div>
    <div class="row" style="margin-top:10px">
      <button class="primary" data-testid="ippool-geo-save" @click="saveGeo(false)">{{ t('ذخیره') }}</button>
      <button v-if="geo.ip.geo && geo.ip.geo.manual" data-testid="ippool-geo-auto" @click="resetGeo">{{ t('بازگشت به موقعیت خودکار') }}</button>
      <button class="danger" v-if="geo.ip.geo" data-testid="ippool-geo-clear" @click="saveGeo(true)">{{ t('حذف موقعیت') }}</button>
    </div>
  </Modal>
</div>
</template>
