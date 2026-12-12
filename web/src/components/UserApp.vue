<script setup>
import Icon from './Icon.vue'
// Vaslid app access of one user: login code (hidden until revealed, every
// reveal is audited), limits, app devices and downloads.
import { ref, onMounted } from 'vue'
import Modal from './Modal.vue'
import Copy from './Copy.vue'
import Switch from './Switch.vue'
import { get, post, put, act, confirmBox } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa, ago } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'

const props = defineProps({ id: Number, username: String })
const emit = defineEmits(['close'])
const d = ref(null)
const code = ref('')
const form = ref(null)
const manual = ref('')

async function load() {
  d.value = await get(`/users/${props.id}/app`)
  const a = d.value.access
  form.value = {
    app_enabled: a.app_enabled, code_enabled: a.code_enabled, code_visible: a.code_visible,
    login_limit: a.login_limit, max_devices: a.max_devices, max_sessions: a.max_sessions, download_limit: a.download_limit,
    code_expires_at: a.code_expires_at,
  }
}
onMounted(load)

async function reveal() { const r = await get(`/users/${props.id}/app?reveal=1`); code.value = r.access.code || '' }
async function newCode() {
  if (d.value.access.has_code && !(await confirmBox(t('کد فعلی از کار می‌افتد (دستگاه‌های واردشده خارج نمی‌شوند). کد جدید ساخته شود؟'), false))) return
  const r = await act(() => post(`/users/${props.id}/app/code`, { code: manual.value.trim() }), t('کد جدید ساخته شد'))
  code.value = r.code; manual.value = ''; load()
}
async function removeCode() {
  if (!(await confirmBox(t('کد ورود حذف شود؟ (ورود جدید با اپ ممکن نیست تا کد تازه ساخته شود)')))) return
  await act(() => put(`/users/${props.id}/app`, { remove_code: true }), t('انجام شد')); code.value = ''; load()
}
async function save() {
  const f = form.value
  const body = { ...f }
  for (const k of ['login_limit', 'max_devices', 'max_sessions', 'download_limit', 'code_visible']) body[k] = Number(body[k])
  await act(() => put(`/users/${props.id}/app`, body), t('ذخیره شد')); load()
}
async function resetLogins() { await act(() => put(`/users/${props.id}/app`, { reset_login_count: true }), t('انجام شد')); load() }
async function resetDownloads() { await act(() => post(`/users/${props.id}/app/reset-downloads`), t('انجام شد')); load() }
async function revokeAll() {
  if (!(await confirmBox(t('همه دستگاه‌های اپ این کاربر حذف شوند؟ برای ورود دوباره کد لازم است.')))) return
  await act(() => post(`/users/${props.id}/app/revoke-all`), t('انجام شد')); load()
}
async function device(dv, action) {
  if (action === 'rename') {
    const name = window.prompt(t('نام دستگاه'), dv.name || '')
    if (name === null) return
    await act(() => post(`/app/devices/${dv.id}/rename`, { name }), t('ذخیره شد'))
  } else {
    const q = action === 'revoke' ? t('دستگاه حذف شود؟ برای ورود دوباره کد لازم است.') : t('دستگاه از حساب خارج شود؟ (با ورود دوباره برمی‌گردد)')
    if (!(await confirmBox(q, action === 'revoke'))) return
    await act(() => post(`/app/devices/${dv.id}/${action}`), t('انجام شد'))
  }
  load()
}
// v1.5.0 external devices: an own link (own credentials, one device)
const extName = ref('')
const extLink = ref(null) // { id, url } shown once on demand
const appDevs = () => d.value.devices.filter((x) => x.kind !== 'external')
const extDevs = () => d.value.devices.filter((x) => x.kind === 'external')
async function addExternal() {
  const r = await act(() => post(`/users/${props.id}/external-devices`, { name: extName.value.trim() }), t('دستگاه خارجی ساخته شد'))
  extLink.value = { id: r.device.id, url: r.url }; extName.value = ''; load()
}
async function showLink(dv) { const r = await get(`/app/devices/${dv.id}/link`); extLink.value = { id: dv.id, url: r.url } }
async function revokeExternal(dv) {
  if (!(await confirmBox(t('لینک این دستگاه از کار بیفتد؟ اتصال‌های آن قطع می‌شود و لینک کاربر و دستگاه‌های دیگر تغییری نمی‌کنند.'), true))) return
  await act(() => post(`/app/devices/${dv.id}/revoke`), t('انجام شد'))
  if (extLink.value && extLink.value.id === dv.id) extLink.value = null
  load()
}
const limitHint = t('-۱ = پیش‌فرض پنل، ۰ = نامحدود')
const eff = (v) => (v === 0 ? t('نامحدود') : toFa(v))
const confLabel = (c) => ({ strongbox: 'StrongBox', tee: 'TEE', software: t('نرم‌افزاری') }[c] || c)
</script>

<template>
  <Modal :title="t('اپلیکیشن وصلید') + ' — ' + (username || '')" size="wide" @close="emit('close')">
    <div v-if="!d" class="empty">…</div>
    <div v-else class="stack" data-testid="user-app">
      <div class="card">
        <div class="card-h"><h3>{{ t('کد ورود') }}</h3>
          <span class="badge" :class="d.access.has_code && d.access.code_enabled && !d.access.code_expired ? 'b-active' : 'b-error'">
            {{ !d.access.has_code ? t('بدون کد') : d.access.code_expired ? t('منقضی') : d.access.code_enabled ? t('فعال') : t('غیرفعال') }}</span></div>
        <div class="row">
          <code class="box mono" style="font-size:20px;letter-spacing:4px;margin:0" data-testid="app-code">{{ code || (d.access.has_code ? '••••••' : '—') }}</code>
          <button class="sm" v-if="d.access.has_code && !code" data-testid="app-reveal" @click="reveal"><Icon name="eye" />{{ t('نمایش') }}</button>
          <Copy v-if="code" :text="code" small />
        </div>
        <div class="muted small" v-if="d.access.code_created_at">{{ t('ساخته شده در') }}: {{ toFa(formatJalali(d.access.code_created_at, true)) }} — {{ t('ورودها') }}: {{ toFa(d.access.login_count) }} / {{ eff(d.access.effective_login_limit) }}</div>
        <div class="row" style="margin-top:8px">
          <input v-model="manual" maxlength="6" class="mono ltr" style="max-width:150px" :placeholder="t('کد دلخواه (اختیاری)')" data-testid="app-manual-code">
          <button class="sm primary" data-testid="app-new-code" @click="newCode">{{ d.access.has_code ? t('کد جدید') : t('ساخت کد') }}</button>
          <button class="sm" @click="resetLogins">{{ t('صفر کردن شمارش ورود') }}</button>
          <button class="sm danger" v-if="d.access.has_code" @click="removeCode">{{ t('حذف کد') }}</button>
        </div>
      </div>
      <div class="card">
        <div class="card-h"><h3>{{ t('دسترسی و محدودیت‌ها') }}</h3></div>
        <div class="form">
          <Switch v-model="form.app_enabled" :label="t('ورود با اپ مجاز است')" />
          <Switch v-model="form.code_enabled" :label="t('کد ورود فعال است')" />
          <label class="f">{{ t('نمایش کد در صفحه اشتراک') }}
            <select v-model.number="form.code_visible"><option :value="-1">{{ t('پیش‌فرض پنل') }}</option><option :value="1">{{ t('نمایش') }}</option><option :value="0">{{ t('عدم نمایش') }}</option></select></label>
          <label class="f">{{ t('سقف ورود با کد') }}<input type="number" min="-1" v-model.number="form.login_limit"><span class="hint">{{ limitHint }} — {{ t('فعلی') }}: {{ eff(d.access.effective_login_limit) }}</span></label>
          <label class="f">{{ t('سقف دستگاه اپ') }}<input type="number" min="-1" v-model.number="form.max_devices"><span class="hint">{{ limitHint }} — {{ t('فعلی') }}: {{ eff(d.access.effective_max_devices) }}</span></label>
          <label class="f">{{ t('سقف اتصال هم‌زمان اپ') }}<input type="number" min="-1" v-model.number="form.max_sessions"><span class="hint">{{ limitHint }} — {{ t('فعلی') }}: {{ eff(d.access.effective_max_sessions) }}</span></label>
          <label class="f">{{ t('سقف دانلود روزانه') }}<input type="number" min="-1" v-model.number="form.download_limit"><span class="hint">{{ limitHint }} — {{ t('امروز') }}: {{ toFa(d.downloads.user) }} / {{ eff(d.downloads.limit) }}</span></label>
        </div>
        <div class="row" style="margin-top:10px"><button class="primary" data-testid="app-save" @click="save">{{ t('ذخیره') }}</button><button @click="resetDownloads">{{ t('صفر کردن دانلودهای امروز') }}</button></div>
      </div>
      <div class="card">
        <div class="card-h"><h3>{{ t('دستگاه‌های اپ') }} ({{ toFa(appDevs().filter((x) => !x.revoked_at).length) }} / {{ eff(d.access.effective_max_devices) }})</h3>
          <button class="sm danger" :disabled="!appDevs().length" @click="revokeAll">{{ t('حذف همه') }}</button></div>
        <div v-if="!appDevs().length" class="empty">{{ t('هنوز دستگاهی وارد نشده است') }}</div>
        <div class="table-wrap" v-else>
          <table class="t small resp">
            <thead><tr><th>{{ t('دستگاه') }}</th><th>{{ t('اعتبار کلید') }}</th><th>{{ t('نسخه') }}</th><th>{{ t('وضعیت VPN') }}</th><th>{{ t('آخرین فعالیت') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="dv in appDevs()" :key="dv.id" :style="dv.revoked_at ? 'opacity:.55' : ''">
                <td><b>{{ dv.name || '—' }}</b><div class="muted">Android {{ dv.os_version }}</div></td>
                <td><span class="badge" :class="dv.confidence === 'software' ? 'b-pending' : 'b-active'">{{ confLabel(dv.confidence) }}</span></td>
                <td class="ltr">{{ dv.app_version }} <span class="muted">{{ dv.flavor }}</span></td>
                <td><span class="badge" :class="dv.vpn_state === 'connected' ? 'b-online' : ''">{{ dv.vpn_state || '—' }}</span> <span class="muted">{{ dv.vpn_protocol }}</span></td>
                <td>{{ dv.last_seen_at ? ago(dv.last_seen_at) : '—' }}<div class="muted ltr">{{ dv.last_ip }}</div></td>
                <td class="wide">
                  <span v-if="dv.revoked_at" class="badge b-error">{{ t('حذف شده') }}</span>
                  <div v-else class="row" style="gap:4px">
                    <button class="sm" @click="device(dv, 'rename')" :aria-label="t('ویرایش')"><Icon name="edit" /></button>
                    <button class="sm" @click="device(dv, 'logout')">{{ t('خروج') }}</button>
                    <button class="sm danger" @click="device(dv, 'revoke')">{{ t('حذف') }}</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card" data-testid="external-devices">
        <div class="card-h"><h3>{{ t('دستگاه‌های خارجی (لینک اختصاصی)') }} ({{ toFa(extDevs().filter((x) => !x.revoked_at).length) }})</h3></div>
        <p class="muted small">{{ t('برای هر برنامه دیگر (V2Box، v2rayN، strongSwan و …) یک لینک جدا بسازید: آن دستگاه اعتبارنامه خودش را دارد، روی سرورها یک دستگاه شمرده می‌شود (هر IP که داشته باشد) و با حذف آن فقط همان دستگاه قطع می‌شود. حجم، سرعت و انقضا همان کاربر است. تعداد آن‌ها حداکثر برابر محدودیت دستگاه کاربر است.') }}</p>
        <div class="row">
          <input v-model="extName" maxlength="60" :placeholder="t('نام دستگاه، مثلاً V2Box لپ‌تاپ')" data-testid="external-name">
          <button class="primary" :disabled="!extName.trim()" data-testid="external-add" @click="addExternal">{{ t('ساخت لینک') }}</button>
        </div>
        <div v-if="extLink" class="alert" style="margin-top:8px" data-testid="external-link">
          {{ t('لینک اختصاصی این دستگاه (فقط به همان دستگاه بدهید):') }}
          <div class="row"><code class="ltr" style="word-break:break-all">{{ extLink.url }}</code><Copy :text="extLink.url" /></div>
        </div>
        <div class="table-wrap" v-if="extDevs().length">
          <table class="t small resp">
            <thead><tr><th>{{ t('دستگاه') }}</th><th>{{ t('ساخته‌شده') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="dv in extDevs()" :key="dv.id" :style="dv.revoked_at ? 'opacity:.55' : ''">
                <td><b>{{ dv.name }}</b></td>
                <td>{{ ago(dv.created_at) }}</td>
                <td class="wide">
                  <span v-if="dv.revoked_at" class="badge b-error">{{ t('حذف شده') }}</span>
                  <div v-else class="row" style="gap:4px">
                    <button class="sm" @click="showLink(dv)">{{ t('نمایش لینک') }}</button>
                    <button class="sm" @click="device(dv, 'rename')" :aria-label="t('ویرایش')"><Icon name="edit" /></button>
                    <button class="sm danger" @click="revokeExternal(dv)">{{ t('حذف') }}</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card" v-if="Object.keys(d.download_history || {}).length">
        <div class="card-h"><h3>{{ t('دانلودهای اخیر') }}</h3></div>
        <div class="row"><span class="badge" v-for="(n, day) in d.download_history" :key="day">{{ day }}: {{ toFa(n) }}</span></div>
      </div>
    </div>
  </Modal>
</template>
