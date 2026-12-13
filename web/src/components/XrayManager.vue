<script setup>
// v1.6.0 Xray version manager of one node: the version it runs, the 20
// newest official releases (stable / pre-release / recommended / vulnerable /
// incompatible), manual install and rollback, and automatic updates (off by
// default). Release notes are shown as plain text (never as HTML).
import { ref, computed, onMounted, watch } from 'vue'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import { get, post, put, act, confirmBox } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'

const props = defineProps({ nodeId: { type: Number, required: true } })
const info = ref(null)
const rel = ref(null)
const busy = ref('')
const notes = ref(null)
const showAll = ref(false)

async function load(refresh = false) {
  info.value = await get(`/nodes/${props.nodeId}/xray`).catch((e) => ({ error: e.message }))
  if (info.value.supported) rel.value = await get('/xray/releases' + (refresh ? '?refresh=1' : '')).catch((e) => ({ error: e.message, releases: [] }))
}
onMounted(() => load())
watch(() => props.nodeId, () => load())

const st = computed(() => info.value?.state || {})
const running = computed(() => st.value.running || info.value?.xray_version || '')
const current = computed(() => st.value.current === 'bundled' ? (st.value.bundled || 'bundled') : st.value.current)
const shown = computed(() => (rel.value?.releases || []).filter((r) => showAll.value || !r.prerelease || r.tag === current.value))
const forArch = (r) => (st.value.arch === 'arm64' ? r.arm64 : r.amd64)
const cmp = (a, b) => {
  const p = (s) => (s || '').replace(/^v/, '').split('.').map(Number)
  const x = p(a), y = p(b)
  for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0) ? -1 : 1
  return 0
}

async function install(r) {
  const tag = typeof r === 'string' ? r : r.tag
  let warn = t('Xray این نود به {v} تغییر کند؟ سرویس Xray یک بار راه‌اندازی مجدد می‌شود و اتصال‌های فعلی قطع و دوباره وصل می‌شوند. اگر بررسی سلامت ناموفق باشد، نود خودکار به نسخه فعلی برمی‌گردد.').replace('{v}', tag === 'bundled' ? t('نسخه همراه بسته') : tag)
  if (r.prerelease) warn += '\n\n' + t('این نسخه پیش‌انتشار (Pre-release) است و برای سرویس اصلی توصیه نمی‌شود.')
  if (r.advisories?.length) warn += '\n\n' + t('برای این نسخه اطلاعیه امنیتی منتشر شده است:') + ' ' + r.advisories.map((a) => a.id + ' (' + a.severity + ')').join('، ')
  if (cmp(tag, running.value) < 0 && tag !== 'bundled') warn += '\n\n' + t('این کار نسخه قدیمی‌تری نصب می‌کند (Downgrade).')
  if (!(await confirmBox(warn))) return
  busy.value = tag
  try { await act(() => post(`/nodes/${props.nodeId}/xray/install`, { version: tag }), t('Xray تغییر کرد')); await load() } catch { await load() } finally { busy.value = '' }
}
async function rollback() {
  if (!(await confirmBox(t('Xray به نسخه قبلی ({v}) برگردد؟').replace('{v}', st.value.previous || t('نسخه همراه بسته'))))) return
  busy.value = 'rollback'
  try { await act(() => post(`/nodes/${props.nodeId}/xray/rollback`), t('به نسخه قبلی برگشت')); await load() } catch { await load() } finally { busy.value = '' }
}
async function setAuto(on) {
  if (on && !(await confirmBox(t('به‌روزرسانی خودکار Xray روشن شود؟ هر ۶ ساعت، اگر نسخه پایدار جدیدتری بدون اطلاعیه امنیتی منتشر شده باشد، روی این نود نصب و بررسی می‌شود و در صورت خطا خودکار به نسخه قبلی برمی‌گردد. نودها یکی‌یکی به‌روز می‌شوند و با اولین خطا روند متوقف می‌شود.')))) { await load(); return }
  await act(() => put(`/nodes/${props.nodeId}/xray/auto`, { enabled: on }), on ? t('به‌روزرسانی خودکار روشن شد') : t('به‌روزرسانی خودکار خاموش شد'))
  await load()
}
</script>

<template>
  <div class="card" data-testid="xray-manager">
    <div class="card-h"><h2>{{ t('مدیریت نسخه Xray') }}</h2>
      <button class="sm" v-if="info?.supported" @click="load(true)" :disabled="!!busy"><Icon name="refresh" />{{ t('به‌روزرسانی فهرست') }}</button></div>
    <div v-if="!info" class="muted">…</div>
    <div v-else-if="!info.supported" class="hint">{{ t('ایجنت این نود مدیریت نسخه Xray را پشتیبانی نمی‌کند؛ ابتدا نود را آپدیت کنید.') }} <span class="ltr">{{ info.xray_version }}</span></div>
    <template v-else>
      <div v-if="info.error" class="alert bad">{{ info.error }}</div>
      <div class="grid g3" style="margin-bottom:8px">
        <div><div class="muted small">{{ t('نسخه در حال اجرا') }}</div><b class="ltr" data-testid="xray-running">{{ running || '—' }}</b>
          <span class="badge" v-if="st.current === 'bundled'">{{ t('همراه بسته') }}</span><span class="badge b-on_hold" v-else>{{ t('انتخاب مدیر') }}</span></div>
        <div><div class="muted small">{{ t('نسخه همراه بسته Vaslid') }}</div><span class="ltr">{{ st.bundled || '—' }}</span> · <span class="muted small">{{ t('توصیه‌شده') }}: <span class="ltr">{{ rel?.recommended }}</span></span></div>
        <div><div class="muted small">{{ t('نسخه قبلی') }}</div><span class="ltr">{{ st.previous || '—' }}</span>
          <button class="sm" v-if="st.previous && st.previous !== st.current" :disabled="!!busy" data-testid="xray-rollback" @click="rollback">{{ busy === 'rollback' ? '…' : t('بازگشت') }}</button></div>
      </div>
      <div class="row" style="gap:10px;align-items:center;margin-bottom:6px">
        <label class="row" style="gap:6px"><input type="checkbox" data-testid="xray-auto" :checked="info.setting?.auto_update" @change="setAuto($event.target.checked)"> {{ t('به‌روزرسانی خودکار Xray (فقط نسخه پایدار)') }}</label>
        <span class="muted small" v-if="info.setting?.last_auto_at">{{ t('آخرین اجرا') }}: {{ toFa(formatJalali(info.setting.last_auto_at, true)) }} — <span class="ltr">{{ info.setting.last_auto_result }}</span></span>
      </div>
      <div class="hint small">{{ t('آپدیت پنل و نود نسخه انتخاب‌شده را تغییر نمی‌دهد. نسخه Xray اپ اندروید جداگانه و همراه خود اپ به‌روز می‌شود.') }}</div>
      <div v-if="st.last_error" class="alert bad small ltr" data-testid="xray-last-error">{{ st.last_error }}</div>
      <div v-if="rel?.error" class="alert small">{{ rel.error }}</div>
      <label class="row small" style="gap:6px;margin:6px 0"><input type="checkbox" v-model="showAll"> {{ t('نمایش نسخه‌های پیش‌انتشار') }}</label>
      <table class="table" data-testid="xray-releases">
        <thead><tr><th>{{ t('نسخه') }}</th><th>{{ t('تاریخ') }}</th><th>{{ t('وضعیت') }}</th><th></th></tr></thead>
        <tbody><tr v-for="r in shown" :key="r.tag" :data-tag="r.tag">
          <td class="ltr"><b>{{ r.tag }}</b></td>
          <td class="small">{{ r.published ? toFa(formatJalali(r.published)) : '—' }}</td>
          <td class="small">
            <span class="badge b-active" v-if="r.tag === current">{{ t('فعلی') }}</span>
            <span class="badge b-active" v-if="r.recommended">{{ t('توصیه‌شده') }}</span>
            <span class="badge" v-if="!r.prerelease">{{ t('پایدار') }}</span>
            <span class="badge b-on_hold" v-else>{{ t('پیش‌انتشار') }}</span>
            <span class="badge b-limited" v-if="r.advisories?.length" :title="r.advisories.map((a) => a.id + ': ' + a.summary).join('\n')">{{ t('آسیب‌پذیر') }}</span>
            <span class="badge b-limited" v-if="r.incompatible">{{ t('ناسازگار') }}</span>
            <span class="badge b-limited" v-if="!forArch(r)">{{ t('بدون فایل برای این معماری') }}</span>
          </td>
          <td class="row" style="gap:4px">
            <button class="sm" @click="notes = r">{{ t('یادداشت انتشار') }}</button>
            <button class="sm primary" v-if="r.tag !== current" :disabled="!!busy || r.incompatible || !forArch(r)" data-testid="xray-install" @click="install(r)">{{ busy === r.tag ? '…' : (cmp(r.tag, running) < 0 ? t('نصب (Downgrade)') : t('نصب')) }}</button>
          </td>
        </tr></tbody>
      </table>
      <div class="row" style="margin-top:6px" v-if="st.current !== 'bundled'"><button class="sm" :disabled="!!busy" data-testid="xray-bundled" @click="install('bundled')">{{ t('بازگشت به نسخه همراه بسته') }}</button></div>
      <details v-if="st.history?.length" style="margin-top:8px"><summary class="small">{{ t('تاریخچه') }}</summary>
        <div v-for="(h, i) in [...st.history].reverse()" :key="i" class="small ltr" style="padding:2px 0">{{ new Date(h.at * 1000).toISOString().slice(0, 16).replace('T', ' ') }} · {{ h.from }} → {{ h.to }} · {{ h.result }} {{ h.by ? '(' + h.by + ')' : '' }} {{ h.error || '' }}</div>
      </details>
    </template>
    <Modal v-if="notes" :title="'Xray ' + notes.tag" size="wide" @close="notes = null">
      <div v-for="a in notes.advisories || []" :key="a.id" class="alert bad small"><b class="ltr">{{ a.id }}</b> ({{ a.severity }}) {{ a.summary }} — <span class="ltr">{{ a.range }}</span><span v-if="a.patched"> · {{ t('رفع در') }} <span class="ltr">{{ a.patched }}</span></span></div>
      <pre class="ltr" style="white-space:pre-wrap;max-height:60vh;overflow:auto" data-testid="xray-notes">{{ notes.notes || '—' }}</pre>
      <a v-if="notes.url" :href="notes.url" target="_blank" rel="noopener noreferrer" class="small ltr">{{ notes.url }}</a>
    </Modal>
  </div>
</template>
