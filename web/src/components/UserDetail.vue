<script setup>
import Icon from './Icon.vue'
// User popup: status, usage, days left, device/speed limits, created at,
// groups, subscription link + buttons (links, devices, edit, reset, disable, delete).
import { ref, onMounted, computed } from 'vue'
import Modal from './Modal.vue'
import Copy from './Copy.vue'
import QR from './QR.vue'
import UserForm from './UserForm.vue'
import UserApp from './UserApp.vue'
import { get, post, put, del, toast, confirmBox, act } from '../lib/api.js'
import { t, statusLabel } from '../lib/i18n.js'
import { formatBytes, toFa, pct, ago } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'

const props = defineProps({ id: Number, groups: Array })
const emit = defineEmits(['close', 'changed'])
const u = ref(null)
const view = ref('main') // main|links|devices|edit|app
const links = ref(null)
const devices = ref(null)
const load = async () => { u.value = await get(`/users/${props.id}`) }
onMounted(load)
const groupNames = computed(() => (u.value?.group_ids || []).map((id) => props.groups?.find((g) => g.id === id)?.name || id))
const remaining = computed(() => (u.value.data_limit > 0 ? Math.max(0, u.value.data_limit - u.value.used_bytes) : null))

async function openLinks() { view.value = 'links'; links.value = await get(`/users/${props.id}/subscription`) }
async function openDevices() { view.value = 'devices'; devices.value = await get(`/users/${props.id}/devices`) }
async function resetLinks() {
  if (!(await confirmBox(t('همه لینک‌های این کاربر (لینک اشتراک و لینک همه پروتکل‌ها) تغییر می‌کند و لینک‌های قبلی از کار می‌افتند. ادامه می‌دهید؟')))) return
  u.value = await act(() => post(`/users/${props.id}/reset-links`), t('لینک‌ها بازنشانی شدند')); emit('changed')
}
async function toggleDisable() {
  const disable = u.value.status !== 'disabled'
  if (!(await confirmBox(disable ? t('کاربر غیرفعال شود؟') : t('کاربر فعال شود؟'), disable))) return
  u.value = await act(() => post(`/users/${props.id}/status`, { status: disable ? 'disabled' : 'active' }), t('انجام شد')); emit('changed')
}
async function remove() {
  if (!(await confirmBox(t('کاربر') + ' ' + u.value.username + ' ' + t('حذف شود؟ این کار قابل بازگشت نیست.')))) return
  await act(() => del(`/users/${props.id}`), t('کاربر حذف شد')); emit('changed'); emit('close')
}
async function resetUsage() {
  if (!(await confirmBox(t('مصرف کاربر صفر شود؟'), false))) return
  u.value = await act(() => post(`/users/${props.id}/reset-usage`), t('انجام شد')); emit('changed')
}
async function delDevice(d) {
  if (!(await confirmBox(t('این دستگاه حذف شود؟')))) return
  await act(() => del(`/users/${props.id}/devices/${d.id}`), t('دستگاه حذف شد')); openDevices(); load()
}
async function renameDevice(d) {
  const name = window.prompt(t('نام دستگاه (خالی = حذف نام)'), d.name || '')
  if (name === null) return
  await act(() => put(`/users/${props.id}/devices/${d.id}`, { name }), t('ذخیره شد')); openDevices()
}
async function disconnectDevice(d) {
  if (!(await confirmBox(t('اتصال‌های فعال این دستگاه قطع شود؟ (دستگاه می‌تواند دوباره وصل شود؛ برای جلوگیری، آن را حذف کنید یا سقف دستگاه را کم کنید)'), false))) return
  const r = await act(() => post(`/users/${props.id}/devices/${d.id}/disconnect`))
  if (r) toast(t('اتصال قطع شد') + ': ' + toFa(r.sessions)); openDevices()
}
async function delAllDevices() {
  if (!(await confirmBox(t('همه دستگاه‌ها حذف شوند؟')))) return
  await act(() => del(`/users/${props.id}/devices`), t('همه دستگاه‌ها حذف شدند')); openDevices(); load()
}
function download(item, file) {
  const base = links.value.sub_url
  window.open(`${base}/file/${item.host_id}/${file.kind}`, '_blank', 'noopener')
}
const protoTitle = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', hysteria2: 'Hysteria2', wireguard: 'WireGuard', ikev2: 'IKEv2', l2tp: 'L2TP/IPsec', ipsec: 'IPsec', pptp: 'PPTP (removed)' }
</script>

<template>
  <UserApp v-if="view === 'app'" :id="id" :username="u?.username" @close="view = 'main'" />
  <UserForm v-else-if="view === 'edit'" :user="u" :groups="groups" @close="view = 'main'" @saved="(r) => { u = r; view = 'main'; emit('changed') }" />
  <Modal v-else-if="view === 'links'" :title="t('لینک‌ها') + ' — ' + (u?.username || '')" size="wide" @close="view = 'main'">
    <div v-if="!links" class="empty">…</div>
    <div v-else class="stack">
      <div class="card">
        <div class="card-h"><h3>{{ t('لینک اشتراک کامل') }}</h3><Copy :text="links.sub_url" small /></div>
        <code class="box">{{ links.sub_url }}</code>
        <QR :text="links.sub_url" />
      </div>
      <div v-if="!links.items.length" class="alert">{{ t('برای این کاربر هیچ هاستی در دسترس نیست (هاست عمومی یا هاست گروه‌های کاربر روی نود فعال لازم است)') }}</div>
      <div class="card" v-for="it in links.items" :key="it.host_id">
        <div class="card-h"><div><span class="badge">{{ protoTitle[it.protocol] || it.protocol }}</span> <b>{{ it.remark }}</b> <span class="muted small ltr">{{ it.address }}<template v-if="it.port">:{{ it.port }}</template></span></div></div>
        <template v-if="it.link">
          <code class="box">{{ it.link }}</code>
          <div class="row"><Copy :text="it.link" small /><details><summary class="small">QR</summary><QR :text="it.link" /></details></div>
        </template>
        <template v-if="it.text">
          <pre class="box">{{ it.text }}</pre>
          <div class="row"><Copy :text="it.text" small :label="t('کپی متن')" /></div>
        </template>
        <div class="row" v-if="it.files?.length" style="margin-top:6px">
          <button class="sm" v-for="f in it.files" :key="f.kind" @click="download(it, f)"><Icon name="download" />{{ f.name }}</button>
        </div>
        <div class="muted small" v-for="n in it.notes || []" :key="n">⚠ {{ n }}</div>
      </div>
      <div class="card">
        <div class="card-h"><h3>{{ t('گزارش اتصال اپ‌ها') }}</h3></div>
        <div class="table-wrap">
          <table class="t small">
            <thead><tr><th>{{ t('زمان') }}</th><th>{{ t('برنامه') }}</th><th>{{ t('پلتفرم') }}</th><th>IP</th><th>{{ t('نتیجه') }}</th></tr></thead>
            <tbody>
              <tr v-for="(a, i) in links.report.access" :key="i"><td>{{ toFa(formatJalali(a.at, true)) }}</td><td>{{ a.client || '—' }}</td><td>{{ a.platform || '—' }}</td><td class="ltr">{{ a.ip }}</td><td><span class="badge" :class="a.result === 'ok' ? 'b-active' : 'b-error'">{{ a.result }}</span></td></tr>
              <tr v-if="!links.report.access.length"><td colspan="5" class="empty">—</td></tr>
            </tbody>
          </table>
        </div>
        <div class="sep"></div>
        <div class="small muted">{{ t('نشست‌های اخیر') }}</div>
        <table class="t small">
          <tbody><tr v-for="s in links.report.sessions" :key="s.id"><td>{{ s.protocol }}</td><td class="ltr">{{ s.remote_ip }}</td><td>{{ toFa(formatJalali(s.started_at, true)) }}</td><td>{{ ago(s.last_seen) }}</td></tr></tbody>
        </table>
      </div>
    </div>
  </Modal>
  <Modal v-else-if="view === 'devices'" :title="t('دستگاه‌ها') + ' — ' + (u?.username || '')" @close="view = 'main'">
    <div v-if="!devices" class="empty">…</div>
    <div v-else class="stack">
      <div class="alert info">{{ t('سقف دستگاه') }}: {{ devices.limit ? toFa(devices.limit) : t('نامحدود') }} — {{ t('هر دستگاهی که لینک اشتراک را باز کند اینجا ثبت می‌شود؛ پس از پر شدن سقف، دستگاه جدید رد می‌شود.') }}
        <div class="small muted">{{ t('شناسه دستگاه از User-Agent و HWID اعلام‌شده توسط خود اپ ساخته می‌شود و قابل جعل است؛ سقف هم‌زمان اتصال‌ها جداگانه روی نودها اعمال می‌شود.') }}
          <span v-if="Number(devices.expiry_days) > 0"> {{ t('دستگاه‌های بدون فعالیت پس از این تعداد روز حذف می‌شوند') }}: {{ toFa(devices.expiry_days) }}</span></div></div>
      <div v-if="!devices.devices.length" class="empty">{{ t('هنوز دستگاهی ثبت نشده است') }}</div>
      <div class="card" v-for="d in devices.devices" :key="d.id">
        <div class="row between">
          <div><b>{{ d.name || d.client || t('نامشخص') }}</b> <span class="muted small" v-if="d.name && d.client">({{ d.client }})</span>
            <span class="badge">{{ d.platform || '—' }}</span> <span class="badge" v-if="d.os_version">{{ d.os_version }}</span>
            <span class="badge" :class="d.online ? 'b-online' : ''" data-testid="dev-online">{{ d.online ? t('متصل') + ' (' + toFa(d.sessions) + ')' : t('بدون اتصال فعال') }}</span>
            <div class="muted small ltr">{{ d.user_agent }}</div>
            <div class="muted small" v-if="d.hwid">HWID: <span class="ltr">{{ d.hwid }}</span></div>
            <div class="muted small">IP: <span class="ltr">{{ d.ip }}</span> — {{ t('اولین') }}: {{ toFa(formatJalali(d.first_seen, true)) }} — {{ t('آخرین') }}: {{ ago(d.last_seen) }} — {{ t('دریافت اشتراک') }}: {{ toFa(d.fetches) }}</div></div>
          <div class="row" style="gap:4px">
            <button class="sm" @click="renameDevice(d)" data-testid="dev-rename" :aria-label="t('ویرایش')"><Icon name="edit" /></button>
            <button class="sm" v-if="d.online" @click="disconnectDevice(d)" data-testid="dev-disconnect">{{ t('قطع اتصال') }}</button>
            <button class="danger sm" @click="delDevice(d)">{{ t('حذف') }}</button>
          </div>
        </div>
      </div>
      <div v-if="devices.sessions.length" class="small muted">{{ t('اتصال‌های فعال دیتاپلین') }}: <span v-for="s in devices.sessions" :key="s.id" class="badge">{{ s.protocol }} {{ s.remote_ip }}</span></div>
    </div>
    <template #footer>
      <button class="danger" @click="delAllDevices" :disabled="!devices?.devices.length">{{ t('حذف همه دستگاه‌ها') }}</button>
      <button @click="view = 'main'">{{ t('بستن') }}</button>
    </template>
  </Modal>
  <Modal v-else :title="u?.username || '…'" data-testid="user-detail" @close="emit('close')">
    <div v-if="!u" class="empty">…</div>
    <div v-else class="stack">
      <div class="row between"><span class="badge" data-testid="ud-status" :class="'b-' + u.status">{{ statusLabel(u.status) }}</span><span class="muted small" data-testid="ud-last-online">{{ ago(u.last_online_at) }}</span></div>
      <div class="grid g2">
        <div class="card stat"><div class="label">{{ t('مصرف شده') }}</div><div class="value ltr" style="font-size:18px" data-testid="ud-used">{{ formatBytes(u.used_bytes) }}</div>
          <div class="sub">{{ t('باقی‌مانده') }}: <span class="ltr" data-testid="ud-remaining">{{ remaining === null ? t('نامحدود') : formatBytes(remaining) }}</span></div>
          <div class="bar" v-if="u.data_limit" :class="{ bad: pct(u.used_bytes, u.data_limit) >= 90 }"><i :style="{ width: pct(u.used_bytes, u.data_limit) + '%' }"></i></div></div>
        <div class="card stat"><div class="label">{{ t('روزهای باقی‌مانده') }}</div><div class="value" style="font-size:18px" data-testid="ud-days-left">{{ u.days_left < 0 ? t('نامحدود') : toFa(u.days_left) }}</div>
          <div class="sub" data-testid="ud-expire" v-if="u.expire_at">{{ toFa(formatJalali(u.expire_at)) }}</div><div class="sub" v-else-if="u.on_hold">{{ t('شمارش از اولین اتصال') }}</div></div>
        <div class="card stat"><div class="label">{{ t('سقف دستگاه') }}</div><div class="value" style="font-size:18px" data-testid="ud-devices">{{ toFa(u.active_devices) }} / {{ u.device_limit ? toFa(u.device_limit) : '∞' }}</div><div class="sub">{{ t('ثبت‌شده') }}: {{ toFa(u.devices_count) }}</div></div>
        <div class="card stat"><div class="label">{{ t('محدودیت سرعت') }}</div><div class="value" style="font-size:18px" data-testid="ud-speed">{{ u.speed_limit_mbps ? toFa(u.speed_limit_mbps) + ' Mbps' : t('نامحدود') }}</div></div>
      </div>
      <div class="small" data-testid="ud-created">{{ t('ساخته شده در') }}: {{ toFa(formatJalali(u.created_at, true)) }}</div>
      <div class="small" data-testid="ud-groups">{{ t('گروه‌ها ') }}: <span v-if="!groupNames.length" class="muted">{{ t('بدون گروه') }}</span><span v-for="g in groupNames" :key="g" class="badge">{{ g }}</span></div>
      <div class="small" data-testid="ud-note" v-if="u.note">{{ t('یادداشت') }}: {{ u.note }}</div>
      <div>
        <div class="small" style="margin-bottom:4px">{{ t('لینک اشتراک') }}</div>
        <div class="row" style="flex-wrap:nowrap"><code class="box" style="flex:1;margin:0" data-testid="ud-sub-url">{{ u.sub_url }}</code><Copy :text="u.sub_url" /></div>
      </div>
    </div>
    <template #footer v-if="u">
      <button data-testid="ud-links" @click="openLinks"><Icon name="link" />{{ t('لینک‌ها') }}</button>
      <button data-testid="ud-devices-btn" @click="openDevices"><Icon name="phone" />{{ t('دستگاه‌ها') }}</button>
      <button data-testid="ud-app" @click="view = 'app'"><Icon name="app" />{{ t('اپلیکیشن') }}</button>
      <button data-testid="ud-edit" @click="view = 'edit'"><Icon name="edit" />{{ t('ویرایش') }}</button>
      <button data-testid="ud-reset-usage" @click="resetUsage"><Icon name="reset" />{{ t('صفر کردن مصرف') }}</button>
      <button data-testid="ud-reset-links" @click="resetLinks"><Icon name="refresh" />{{ t('ریست لینک‌ها') }}</button>
      <button data-testid="ud-toggle-status" :class="u.status === 'disabled' ? '' : 'danger'" @click="toggleDisable">{{ u.status === 'disabled' ? t('فعال کردن') : t('غیرفعال کردن') }}</button>
      <button class="danger solid" data-testid="ud-delete" @click="remove">{{ t('حذف کاربر') }}</button>
    </template>
  </Modal>
</template>
