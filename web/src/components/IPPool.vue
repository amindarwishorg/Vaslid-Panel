<script setup>
// IP Pool of one node: dedicated public IPs and their owners (docs/ip-pool.md).
import { ref, computed, onMounted, watch } from 'vue'
import { get, post, put, del, act, confirmBox } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa } from '../lib/format.js'
import Modal from './Modal.vue'
import { formatJalali } from '../lib/jalali.js'
const dt = (ts) => { const d = new Date(ts * 1000); return formatJalali(ts) + ' ' + String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0') }

const props = defineProps({ nodeId: { type: Number, required: true } })
const data = ref({ ips: [], counts: {}, total: 0, events: [], supported: false })
const q = ref(''), status = ref('')
const form = ref(null), formErr = ref('')
const disc = ref(null)
const assign = ref(null), users = ref([]), userQ = ref('')
const showEvents = ref(false)
const statuses = ['available', 'reserved', 'assigned', 'provisioning', 'releasing', 'error', 'disabled']
const statusLabel = (s) => t({ available: 'آزاد', reserved: 'رزروشده', assigned: 'اختصاص‌یافته', provisioning: 'در حال آماده‌سازی', releasing: 'در حال آزادسازی', error: 'دارای خطا', disabled: 'غیرفعال' }[s] || s)
const statusClass = (s) => ({ available: 'b-online', assigned: 'b-pending', reserved: 'b-pending', error: 'b-offline', disabled: 'b-offline', releasing: 'b-pending' }[s] || '')

async function load() { data.value = await get(`/nodes/${props.nodeId}/ips`) }
onMounted(load)
watch(() => props.nodeId, load)

const shown = computed(() => data.value.ips.filter((ip) => (!status.value || ip.status === status.value) &&
  (!q.value || [ip.public_ip, ip.local_ip, ip.domain, ip.owner_name, ip.note].join(' ').toLowerCase().includes(q.value.toLowerCase()))))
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
function addDiscovered(a) {
  disc.value = null
  openForm(null, { public_ip: a.public_ip || '', local_ip: a.local_ip, provider: a.provider || 'manual', region: a.region || '',
    aws_instance_id: a.instance || '', aws_eni_id: a.eni || '', kind: a.primary ? 'primary' : 'secondary' })
}
async function action(ip, a, msg, confirmText) {
  if (confirmText && !(await confirmBox(confirmText))) return
  await act(() => post(`/nodes/${props.nodeId}/ips/${ip.id}/${a}`), msg); load()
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
  await act(() => post(`/nodes/${props.nodeId}/ips/${ip.id}/assign`, { user_id: u.id }), t('IP اختصاص یافت')); load()
}
</script>

<template>
  <div class="card" data-testid="ippool">
    <div class="card-h">
      <h2>{{ t('IP اختصاصی کاربران (IP Pool)') }}</h2>
      <div class="row">
        <button class="sm" data-testid="ippool-discover" @click="discover" :disabled="!data.supported">⌕ {{ t('شناسایی IPهای نود') }}</button>
        <button class="sm primary" data-testid="ippool-add" @click="openForm()">＋ {{ t('ثبت IP') }}</button>
      </div>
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
    </div>
    <div v-if="!shown.length" class="empty" data-testid="ippool-empty">{{ t('IPی ثبت نشده است. IPهای اضافه نود را شناسایی یا دستی ثبت کنید.') }}</div>
    <div class="table-wrap" v-else>
      <table class="table">
        <thead><tr><th>{{ t('IP عمومی') }}</th><th>{{ t('IP محلی') }}</th><th>{{ t('دامنه') }}</th><th>{{ t('وضعیت') }}</th><th>{{ t('کاربر مالک') }}</th><th>{{ t('روی نود') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="ip in shown" :key="ip.id" data-testid="ippool-row">
            <td class="ltr"><b>{{ ip.public_ip }}</b><div class="small muted">{{ ip.provider }}{{ ip.region ? ' · ' + ip.region : '' }} · {{ ip.kind }}</div>
              <div class="small muted" v-if="ip.aws_allocation_id">{{ ip.aws_allocation_id }}</div></td>
            <td class="ltr">{{ ip.local_ip }}<div class="small muted" v-if="ip.aws_eni_id">{{ ip.aws_eni_id }}</div></td>
            <td class="ltr">{{ ip.domain || '—' }}</td>
            <td><span class="badge" :class="statusClass(ip.status)" data-testid="ippool-row-status">{{ statusLabel(ip.status) }}</span>
              <div class="small bad-text" v-if="ip.last_error">{{ ip.last_error }}</div></td>
            <td data-testid="ippool-row-owner">{{ ip.owner_name || '—' }}<div class="small muted" v-if="ip.core_ids.length || ip.host_ids.length">{{ toFa(ip.core_ids.length) }} {{ t('هسته') }} · {{ toFa(ip.host_ids.length) }} {{ t('هاست') }}</div></td>
            <td class="small"><span :class="ip.os_state === 'ok' ? 'good-text' : ip.os_state === 'missing' ? 'bad-text' : 'muted'">{{ t({ ok: 'تنظیم‌شده', missing: 'تنظیم نشده', unknown: 'نامشخص' }[ip.os_state] || ip.os_state) }}</span>
              <div v-if="ip.checked_at" class="muted ltr">{{ toFa(dt(ip.checked_at)) }}</div></td>
            <td class="row" style="gap:4px;flex-wrap:wrap">
              <button class="sm" v-if="ip.status === 'available' || ip.status === 'reserved'" data-testid="ippool-assign" @click="openAssign(ip)">{{ t('اختصاص به کاربر') }}</button>
              <button class="sm" v-if="ip.status === 'assigned'" data-testid="ippool-release" @click="action(ip, 'release', t('آزادسازی شروع شد'), t('دسترسی کاربر فعلی به این IP قطع و IP پس از تأیید نود آزاد می‌شود. ادامه می‌دهید؟'))">{{ t('آزاد کردن') }}</button>
              <button class="sm" v-if="ip.status === 'available'" @click="action(ip, 'reserve', t('رزرو شد'))">{{ t('رزرو') }}</button>
              <button class="sm" v-if="ip.status !== 'disabled' && ip.status !== 'releasing'" data-testid="ippool-disable" @click="action(ip, 'disable', t('غیرفعال شد'), t('IP غیرفعال شود؟ مالک آن تا فعال‌سازی دوباره روی این نود وصل نمی‌شود.'))">{{ t('غیرفعال') }}</button>
              <button class="sm" v-if="ip.status === 'disabled' || ip.status === 'error'" @click="action(ip, 'enable', t('فعال شد'))">{{ t('فعال‌سازی') }}</button>
              <button class="sm" @click="openForm(ip)">✎</button>
              <button class="sm danger" data-testid="ippool-delete" @click="remove(ip)">🗑</button>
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
        <label class="f">{{ t('نوع') }}<select v-model="form.kind"><option value="secondary">secondary</option><option value="floating">floating</option><option value="routed">routed</option><option value="primary">primary</option></select>
          <span class="hint" v-if="form.kind === 'primary'">{{ t('آدرس اصلی نود بین همه کاربران مشترک است و اختصاص داده نمی‌شود.') }}</span></label>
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
        <table class="table" data-testid="ippool-discovered">
          <thead><tr><th>{{ t('IP محلی') }}</th><th>{{ t('IP عمومی') }}</th><th>{{ t('رابط') }}</th><th></th></tr></thead>
          <tbody><tr v-for="a in disc.addrs" :key="a.local_ip">
            <td class="ltr">{{ a.local_ip }}/{{ a.prefix }} <span class="badge" v-if="a.primary">{{ t('اصلی') }}</span></td>
            <td class="ltr">{{ a.public_ip || '—' }}</td><td class="ltr">{{ a.iface }}</td>
            <td><span v-if="a.in_pool" class="muted small">{{ t('در Pool') }}</span><button v-else-if="!a.primary" class="sm" @click="addDiscovered(a)">＋ {{ t('افزودن') }}</button></td>
          </tr></tbody>
        </table>
      </template>
    </Modal>

    <Modal v-if="assign" :title="t('اختصاص') + ' ' + assign.public_ip" @close="assign = null">
      <input v-model="userQ" @input="searchUsers" :placeholder="t('جستجوی کاربر')" data-testid="ipa-search">
      <div class="hint">{{ t('هر IP فقط یک مالک دارد و هر کاربر روی هر نود حداکثر یک IP اختصاصی. همه پروتکل‌های کاربر روی این نود از همین IP خارج می‌شوند.') }}</div>
      <div v-for="u in users" :key="u.id" class="row between" style="padding:4px 0;border-bottom:1px solid var(--line)">
        <span>{{ u.username }}</span><button class="sm primary" data-testid="ipa-pick" @click="doAssign(u)">{{ t('انتخاب') }}</button>
      </div>
    </Modal>
  </div>
</template>
