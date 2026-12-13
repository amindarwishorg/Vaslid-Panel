<script setup>
// Relay tunnels (v1.4.0, docs/tunnel.md): client → relay → encrypted tunnel
// → the selected exit IP. Every action is AJAX; the list refreshes itself.
import Icon from '../components/Icon.vue'
import Modal from '../components/Modal.vue'
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { useRouter } from 'vue-router'
import { get, post, put, del, act, confirmBox, streamJob, toast } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { formatBytes, toFa, ago, pct } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'

const router = useRouter()
const tunnels = ref([])
const relays = ref([])
const ips = ref([])
const loaded = ref(false)
const form = ref(null), formErr = ref(''), saving = ref(false)
const relayForm = ref(null), relayErr = ref('')
const bench = ref(null)
const events = ref(null)
const busy = ref({})
let timer

async function load() {
  try {
    const d = await get('/tunnels')
    tunnels.value = d.tunnels || []
    relays.value = d.relays || []
  } finally { loaded.value = true }
}
async function loadIPs() { ips.value = await get('/ips').catch(() => []) }
onMounted(() => { load(); loadIPs(); timer = setInterval(load, 5000) })
onBeforeUnmount(() => clearInterval(timer))

const statusText = (s) => ({
  pending: t('در انتظار'), provisioning: t('در حال راه‌اندازی'), active: t('فعال'), degraded: t('افت کیفیت'),
  reconnecting: t('در حال اتصال مجدد'), unreachable: t('در دسترس نیست'), failed: t('ناموفق'), disabled: t('غیرفعال'), recovering: t('در حال بازیابی'),
}[s] || s)
const statusClass = (s) => ({ active: 'b-active', recovering: 'b-pending', degraded: 'b-pending', reconnecting: 'b-pending', provisioning: 'b-pending', pending: 'b-pending', failed: 'b-error', unreachable: 'b-error' }[s] || '')
const engineText = (e) => ({ ipsec: 'IKEv2/IPsec (AES-GCM)', 'wg-reality': 'WireGuard + REALITY (TCP)', 'wg-hysteria2': 'WireGuard + Hysteria2 (QUIC)' }[e] || 'WireGuard')
const engineShort = (e) => ({ ipsec: 'IPsec', 'wg-reality': 'WG+REALITY', 'wg-hysteria2': 'WG+Hysteria2' }[e] || 'WireGuard')
const modeText = (m) => (m === 'fallback' ? t('بازگشت به مسیر مستقیم') : t('سخت‌گیرانه (Fail-Closed)'))
const relayDot = (r) => (r.status === 'online' ? 'on' : r.status === 'pending' ? 'warn' : 'off')
const health = (x) => (x.health && typeof x.health === 'object' ? x.health : {})
const num = (v, d = 1) => toFa(Number(v || 0).toFixed(d))

// exit IPs a tunnel can use: IPs of exit (non-relay) nodes
const relayIDs = computed(() => new Set(relays.value.map((r) => r.id)))
const exitIPs = computed(() => ips.value.filter((ip) => !relayIDs.value.has(ip.node_id) && ip.status !== 'missing'))

// --- create / edit ---
function openForm(x) {
  formErr.value = ''
  form.value = x
    ? { id: x.id, name: x.name, relay_node_id: x.relay_node_id, exit_ip_id: x.exit_ip_id, engine: x.engine, ingress_ip: x.ingress_ip, ingress_domain: x.ingress_domain, mode: x.mode, scope: x.scope, core_ids: [...(x.core_ids || [])] }
    : { id: 0, name: '', relay_node_id: relays.value[0]?.id || 0, exit_ip_id: 0, engine: 'wireguard', ingress_ip: '', ingress_domain: '', mode: 'strict', scope: 'all', core_ids: [] }
  form.value.bench = null
  loadIPs().then(formBench)
}
const formIP = computed(() => form.value && ips.value.find((ip) => ip.id === Number(form.value.exit_ip_id)))
async function formBench() {
  const f = form.value
  if (!f || !f.relay_node_id || !f.exit_ip_id) { if (f) f.bench = null; return }
  const r = await get(`/tunnels/benchmark?relay_node_id=${f.relay_node_id}&exit_ip_id=${f.exit_ip_id}`).catch(() => null)
  if (form.value === f) f.bench = r?.benchmark || null
}
async function saveForm() {
  const f = form.value
  formErr.value = ''; saving.value = true
  const body = { name: f.name, relay_node_id: Number(f.relay_node_id), exit_ip_id: Number(f.exit_ip_id), engine: f.engine, ingress_ip: f.ingress_ip, ingress_domain: f.ingress_domain, mode: f.mode, scope: f.scope, core_ids: f.scope === 'selected' ? f.core_ids.map(Number) : [] }
  try {
    if (f.id) await put(`/tunnels/${f.id}`, body)
    else await post('/tunnels', body)
    toast(f.id ? t('تانل ذخیره شد') : t('تانل ساخته شد؛ برای شروع آن را فعال کنید'))
    form.value = null; load()
  } catch (e) { formErr.value = e.message } finally { saving.value = false }
}

// --- actions ---
async function run(x, key, fn, ok) {
  busy.value = { ...busy.value, [x.id + key]: true }
  try { await act(fn, ok) } catch { /* toast shown */ } finally { busy.value = { ...busy.value, [x.id + key]: false }; load() }
}
async function enable(x) {
  if (x.mode === 'strict' && !(await confirmBox(t('در حالت سخت‌گیرانه پس از فعال شدن تانل، اتصال مستقیم به پورت‌های این IP بسته می‌شود؛ کاربرانی که لینک قدیمی (مستقیم) دارند باید اشتراک خود را به‌روز کنند. ادامه می‌دهید؟'), false))) return
  run(x, 'on', () => post(`/tunnels/${x.id}/enable`), t('تانل فعال شد؛ پس از اولین بررسی سالم، کاربران به سرور ورودی منتقل می‌شوند'))
}
async function disable(x) {
  if (!(await confirmBox(t('تانل غیرفعال شود؟ کاربران بلافاصله به اتصال مستقیم به همان IP برمی‌گردند.'), false))) return
  run(x, 'off', () => post(`/tunnels/${x.id}/disable`), t('تانل غیرفعال شد'))
}
const test = (x) => run(x, 'test', () => post(`/tunnels/${x.id}/test`), t('بررسی انجام شد'))
async function restart(x) {
  if (!(await confirmBox(t('تانل روی هر دو سرور دوباره ساخته شود؟ اتصال‌ها چند ثانیه قطع می‌شوند.'), false))) return
  run(x, 'restart', () => post(`/tunnels/${x.id}/restart`), t('اتصال مجدد تانل درخواست شد'))
}
async function rotate(x) {
  if (!(await confirmBox(t('کلیدهای تانل تعویض شوند؟ اتصال‌ها چند ثانیه قطع می‌شوند. لینک کاربران تغییر نمی‌کند.'), false))) return
  run(x, 'rotate', () => post(`/tunnels/${x.id}/rotate-keys`), t('کلیدهای تانل تعویض شد'))
}
async function remove(x) {
  if (!(await confirmBox(t('تانل') + ' «' + x.name + '» ' + t('حذف شود؟ کاربران به اتصال مستقیم برمی‌گردند و قوانین آن از هر دو سرور پاک می‌شود.')))) return
  run(x, 'del', () => del(`/tunnels/${x.id}`), t('تانل حذف شد'))
}
async function showEvents(x) {
  events.value = { name: x.name, rows: null }
  const r = await get(`/tunnels/${x.id}/events`).catch(() => ({ events: [] }))
  if (events.value) events.value.rows = r.events || []
}

// --- relays ---
function openRelay() { relayErr.value = ''; relayForm.value = { name: '', address: '', agent_port: 62050 } }
async function saveRelay() {
  relayErr.value = ''
  try {
    const r = await post('/nodes', { ...relayForm.value, agent_port: Number(relayForm.value.agent_port), usage_ratio: 1, role: 'relay' })
    relayForm.value = null
    toast(t('سرور ورودی اضافه شد؛ ایجنت را با SSH یا دستور نصب روی آن نصب کنید'))
    router.push({ path: '/nodes', query: { id: r.id } })
  } catch (e) { relayErr.value = e.message }
}

// --- benchmark ---
function openBench(x) {
  bench.value = { relay_node_id: x?.relay_node_id || relays.value[0]?.id || 0, exit_ip_id: x?.exit_ip_id || 0, seconds: 5, lines: [], running: false, done: null, result: null, tunnel: x || null }
  loadIPs().then(benchLast)
}
async function benchLast() {
  const b = bench.value
  if (!b || !b.relay_node_id || !b.exit_ip_id) return
  const r = await get(`/tunnels/benchmark?relay_node_id=${b.relay_node_id}&exit_ip_id=${b.exit_ip_id}`).catch(() => null)
  if (bench.value === b) b.result = r?.benchmark || null
}
async function runBench() {
  const b = bench.value
  b.lines = []; b.done = null; b.running = true
  try {
    const r = await post('/tunnels/benchmark', { relay_node_id: Number(b.relay_node_id), exit_ip_id: Number(b.exit_ip_id), seconds: Number(b.seconds) })
    streamJob(r.job_id, (l) => b.lines.push(l), (d) => { b.running = false; b.done = d; benchLast() })
  } catch (e) { b.running = false; b.done = { status: 'failed', error: e.message } }
}
const benchRows = computed(() => {
  const r = bench.value?.result?.results
  if (!r) return []
  return typeof r === 'string' ? JSON.parse(r) : r
})
async function applyRecommendation() {
  const b = bench.value, x = b.tunnel, rec = b.result?.recommended
  if (!x || !rec || rec === x.engine) return
  if (!(await confirmBox(t('موتور تانل به') + ' ' + engineText(rec) + ' ' + t('تغییر کند؟ تانل دوباره ساخته می‌شود (چند ثانیه قطعی).'), false))) return
  await act(() => put(`/tunnels/${x.id}`, { name: x.name, relay_node_id: x.relay_node_id, exit_ip_id: x.exit_ip_id, engine: rec, ingress_ip: x.ingress_ip, ingress_domain: x.ingress_domain, mode: x.mode, scope: x.scope, core_ids: x.core_ids || [] }), t('موتور تانل تغییر کرد'))
  b.tunnel = { ...x, engine: rec }
  load()
}
const notCarriedText = (list) => list.map((p) => ({ ikev2: 'IKEv2', ipsec: 'XAuth (IPsec)', l2tp: 'L2TP' }[p] || p)).join('، ')
</script>

<template>
  <div class="stack" style="gap:14px" data-testid="tunnels-page">
    <div class="card">
      <div class="card-h">
        <div>
          <h1>{{ t('تانل‌ها') }}</h1>
          <div class="muted small">{{ t('کاربر به سرور ورودی (Relay) وصل می‌شود و ترافیک از تانل رمزنگاری‌شده از همان IP خروجی انتخاب‌شده خارج می‌شود. اختیاری است؛ بدون تانل، اتصال مستقیم مثل قبل کار می‌کند.') }}</div>
        </div>
        <div class="row actions">
          <button data-testid="relay-add" @click="openRelay"><Icon name="plus" />{{ t('افزودن سرور ورودی') }}</button>
          <button data-testid="tunnel-bench" @click="openBench()" :disabled="!relays.length"><Icon name="bolt" />{{ t('بنچمارک و پیشنهاد موتور') }}</button>
          <button class="primary" data-testid="tunnel-add" @click="openForm()" :disabled="!relays.length"><Icon name="plus" />{{ t('ساخت تانل') }}</button>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-h"><h2>{{ t('سرورهای ورودی (Relay)') }}</h2></div>
      <div v-if="loaded && !relays.length" class="empty" data-testid="relay-empty">{{ t('هنوز سرور ورودی ثبت نشده است. یک سرور اضافه کنید و ایجنت را روی آن نصب کنید.') }}</div>
      <div class="grid g3">
        <div v-for="r in relays" :key="r.id" class="relay" data-testid="relay-item">
          <div class="row between" style="flex-wrap:nowrap">
            <span class="row" style="gap:8px;flex-wrap:nowrap;min-width:0"><span class="dot" :class="relayDot(r)"></span><b class="ellipsis">{{ r.name }}</b></span>
            <span class="badge" :class="r.supported ? 'b-active' : 'b-pending'">{{ r.supported ? t('آماده') : (r.enrolled ? t('ایجنت قدیمی') : t('در انتظار نصب')) }}</span>
          </div>
          <div class="small ltr muted" style="text-align:start">{{ r.country_code }} {{ r.address }} <span v-if="r.provider">· {{ r.provider }}</span></div>
          <div class="small">{{ t('تانل‌ها') }}: {{ toFa(r.tunnels) }} — {{ t('اتصال‌های فعال') }}: {{ toFa(r.conns) }}</div>
          <div class="small">CPU {{ num(r.cpu_percent, 0) }}{{ t('٪') }} — RAM {{ toFa(pct(r.mem_used, r.mem_total)) }}{{ t('٪') }} — <span class="ltr">↓{{ formatBytes(r.rx_rate) }}/s ↑{{ formatBytes(r.tx_rate) }}/s</span></div>
          <div class="small muted">agent {{ r.agent_version || '—' }} · {{ ago(r.last_seen_at) }}</div>
          <div class="small bad-text" v-if="r.last_error">{{ r.last_error }}</div>
          <div class="row" style="margin-top:6px"><button class="ghost small-btn" @click="router.push({ path: '/nodes', query: { id: r.id } })"><Icon name="nodes" />{{ t('مدیریت سرور (نصب، SSH، آپدیت)') }}</button></div>
        </div>
      </div>
    </div>

    <div v-if="loaded && !tunnels.length" class="card empty" data-testid="tunnel-empty">{{ t('هنوز تانلی ساخته نشده است') }}</div>

    <div v-for="x in tunnels" :key="x.id" class="card" data-testid="tunnel-item">
      <div class="card-h">
        <div>
          <h2 data-testid="tunnel-name">{{ x.name }}</h2>
          <div class="small muted">{{ engineText(x.engine) }} · {{ modeText(x.mode) }} · {{ x.scope === 'all' ? t('همه سرویس‌های IP') : t('سرویس‌های انتخاب‌شده') }}</div>
        </div>
        <span class="badge" data-testid="tunnel-status" :class="statusClass(x.status)">{{ statusText(x.status) }}</span>
      </div>

      <!-- the path: who connects where, and where traffic leaves -->
      <div class="path" data-testid="tunnel-path">
        <div class="hop"><Icon name="phone" /><b>{{ t('کاربر') }}</b><span class="small muted">{{ t('اتصال به') }}</span><span class="ltr small">{{ x.endpoint || x.ingress_domain || x.ingress_ip || '—' }}</span></div>
        <div class="link" :class="{ live: x.routes }"><span class="small">{{ x.routes ? t('کاربران از این مسیر') : t('کاربران هنوز مستقیم') }}</span></div>
        <div class="hop"><Icon name="cloud" /><b>{{ t('سرور ورودی') }}</b><span class="small">{{ x.relay_name }}</span><span class="ltr small muted">{{ x.relay_address }}</span></div>
        <div class="link secure" :class="{ live: x.status === 'active' || x.status === 'degraded' || x.status === 'recovering' }"><Icon name="key" /><span class="small">{{ engineShort(x.engine) }} · {{ t('رمزنگاری‌شده') }}</span></div>
        <div class="hop"><Icon name="nodes" /><b>{{ t('نود خروجی') }}</b><span class="small">{{ x.exit_name }}</span><span class="ltr small muted">{{ x.exit_domain || '' }}</span></div>
        <div class="link live"><span class="small">{{ t('خروج از') }}</span></div>
        <div class="hop"><Icon name="link" /><b>{{ t('IP خروجی') }}</b><span class="ltr small" data-testid="tunnel-exit-ip">{{ x.exit_ip }}</span>
          <span class="small" v-if="x.enabled && health(x).expected_egress" :class="health(x).egress_ok ? 'ok-text' : 'bad-text'">{{ health(x).egress_ok ? '✔ ' + t('تأیید شد') : '✖ ' + t('تأیید نشده') }}<span class="ltr" v-if="health(x).exit?.egress && !health(x).egress_ok"> ({{ health(x).exit.egress }})</span></span></div>
      </div>

      <div class="alert bad" v-if="x.status_error" style="margin-top:8px" data-testid="tunnel-error">{{ x.status_error }}</div>
      <div class="alert" v-if="x.not_carried && x.not_carried.length" style="margin-top:8px" data-testid="tunnel-not-carried">
        {{ t('موتور IPsec این پروتکل‌ها را از تانل عبور نمی‌دهد و آن‌ها مستقیم به همین IP وصل می‌مانند:') }} <b>{{ notCarriedText(x.not_carried) }}</b>. {{ t('موتور IPsec آن‌ها را فقط در حالت سخت‌گیرانه (Fail-Closed) و با Agent نسخه 1.5.0 یا بالاتر روی سرور خروجی عبور می‌دهد؛ یا موتور WireGuard را انتخاب کنید.') }}
      </div>
      <div class="alert" v-if="x.ipsec_held_by" style="margin-top:8px">{{ t('IKEv2، IPsec/XAuth و L2TP این IP از این تانل عبور نمی‌کنند و مستقیم می‌مانند: پورت‌های 500 و 4500 همین آدرس Relay را تانل زیر گرفته است (پروتکل IKE راهی برای تفکیک دو مقصد روی یک آدرس ندارد؛ برای هر مقصد IPsec یک آدرس Relay جدا لازم است):') }} <b>{{ x.ipsec_held_by }}</b></div>
      <div class="alert" v-if="health(x).skipped" style="margin-top:8px">{{ t('این پورت‌ها روی سرور ورودی آزاد نیستند و از تانل عبور نمی‌کنند:') }} <span class="ltr">{{ health(x).skipped }}</span></div>
      <div class="alert info" v-if="x.enabled && !x.routes && x.status !== 'failed'" style="margin-top:8px">{{ t('تا اولین بررسی سالم (دست‌دهی، عبور بسته آزمایشی و تأیید IP خروجی) کاربران مستقیم وصل می‌مانند.') }}</div>

      <div class="grid g4 metrics">
        <div><div class="label">RTT</div><div class="ltr">{{ health(x).relay ? num(health(x).relay.rtt_ms) + ' ms' : '—' }}</div></div>
        <div><div class="label">Jitter</div><div class="ltr">{{ health(x).relay ? num(health(x).relay.jitter_ms) + ' ms' : '—' }}</div></div>
        <div><div class="label">{{ t('اتلاف بسته') }}</div><div>{{ health(x).relay ? num((health(x).relay.loss || 0) * 100, 0) + t('٪') : '—' }}</div></div>
        <div><div class="label">{{ t('آخرین دست‌دهی') }}</div><div>{{ health(x).relay && health(x).relay.handshake_age >= 0 ? toFa(health(x).relay.handshake_age) + ' ' + t('ثانیه پیش') : '—' }}</div></div>
        <div><div class="label">{{ t('اتصال‌های فعال') }}</div><div data-testid="tunnel-conns">{{ toFa(health(x).relay?.conns || 0) }}</div></div>
        <div><div class="label">{{ t('سرعت لحظه‌ای') }}</div><div class="ltr">↓{{ formatBytes(health(x).relay?.rx_rate || 0) }}/s ↑{{ formatBytes(health(x).relay?.tx_rate || 0) }}/s</div></div>
        <div><div class="label">{{ t('ترافیک تانل') }}</div><div class="ltr">{{ formatBytes((health(x).relay?.rx_bytes || 0) + (health(x).relay?.tx_bytes || 0)) }}</div><div class="small muted">{{ t('زیرساخت؛ از حجم کاربران کم نمی‌شود') }}</div></div>
        <div><div class="label">{{ t('خودترمیمی') }}</div><div>{{ toFa((health(x).relay?.repairs || 0) + (health(x).exit?.repairs || 0)) }}</div></div>
      </div>

      <details style="margin-top:8px">
        <summary class="small">{{ t('پورت‌ها') }} ({{ toFa((x.ports || []).length) }}) — {{ t('سرویس‌ها') }}: {{ toFa(x.cores) }} · {{ t('هاست‌ها') }}: {{ toFa(x.hosts) }}</summary>
        <table class="t small" style="margin-top:6px">
          <thead><tr><th>{{ t('پروتکل') }}</th><th>{{ t('پورت ورودی') }}</th><th>{{ t('پورت نود خروجی') }}</th><th>{{ t('سرویس') }}</th></tr></thead>
          <tbody><tr v-for="p in x.ports || []" :key="p.proto + p.exit_port"><td class="ltr">{{ p.proto }}</td><td class="ltr">{{ p.ingress_port }}</td><td class="ltr">{{ p.exit_port }}</td><td>{{ p.kind }}</td></tr></tbody>
        </table>
        <div class="small muted" style="margin-top:6px">{{ t('آخرین بررسی') }}: {{ x.checked_at ? toFa(formatJalali(x.checked_at, true)) : '—' }} · {{ t('فعال‌سازی') }}: {{ x.activated_at ? toFa(formatJalali(x.activated_at, true)) : '—' }} · {{ t('تعویض کلید') }}: {{ x.key_rotated_at ? toFa(formatJalali(x.key_rotated_at, true)) : '—' }}</div>
      </details>

      <div class="row" style="margin-top:10px">
        <button v-if="!x.enabled" class="primary" data-testid="tunnel-enable" :disabled="busy[x.id + 'on']" @click="enable(x)"><Icon name="play" />{{ t('فعال‌سازی') }}</button>
        <button v-else data-testid="tunnel-disable" :disabled="busy[x.id + 'off']" @click="disable(x)"><Icon name="ban" />{{ t('غیرفعال‌سازی') }}</button>
        <button data-testid="tunnel-test" :disabled="busy[x.id + 'test']" @click="test(x)"><Icon name="check" />{{ t('تست') }}</button>
        <button v-if="x.enabled" :disabled="busy[x.id + 'restart']" @click="restart(x)"><Icon name="refresh" />{{ t('اتصال مجدد') }}</button>
        <button v-if="x.enabled" :disabled="busy[x.id + 'rotate']" @click="rotate(x)"><Icon name="key" />{{ t('تعویض کلید') }}</button>
        <button @click="openBench(x)"><Icon name="bolt" />{{ t('بنچمارک') }}</button>
        <button data-testid="tunnel-events" @click="showEvents(x)"><Icon name="terminal" />{{ t('رویدادها') }}</button>
        <button data-testid="tunnel-edit" @click="openForm(x)"><Icon name="edit" />{{ t('ویرایش') }}</button>
        <button class="danger" data-testid="tunnel-delete" :disabled="busy[x.id + 'del']" @click="remove(x)"><Icon name="trash" />{{ t('حذف') }}</button>
      </div>
    </div>

    <Modal v-if="form" data-testid="tunnel-form" :title="form.id ? t('ویرایش تانل') : t('ساخت تانل')" size="wide" @close="form = null">
      <form class="form" @submit.prevent="saveForm">
        <label class="f">{{ t('نام تانل') }}<input data-testid="tf-name" v-model.trim="form.name" required maxlength="64"></label>
        <label class="f">{{ t('سرور ورودی (Relay)') }}<select data-testid="tf-relay" v-model.number="form.relay_node_id" @change="formBench"><option v-for="r in relays" :key="r.id" :value="r.id">{{ r.name }} — {{ r.address }}</option></select></label>
        <label class="f full">{{ t('IP خروجی') }}<select data-testid="tf-exit" v-model.number="form.exit_ip_id" @change="formBench">
          <option :value="0" disabled>{{ t('انتخاب کنید') }}</option>
          <option v-for="ip in exitIPs" :key="ip.id" :value="ip.id">{{ ip.node_name }} — {{ ip.public_ip }}{{ ip.domain ? ' (' + ip.domain + ')' : '' }}</option>
        </select><span class="hint">{{ t('ترافیک کاربران دقیقاً از همین IP خارج می‌شود؛ IP دیگری جایگزین نمی‌شود.') }}</span></label>
        <label class="f">{{ t('موتور تانل') }}<select data-testid="tf-engine" v-model="form.engine"><option value="wireguard">WireGuard</option><option value="ipsec">IKEv2/IPsec (AES-GCM)</option><option value="wg-reality">WireGuard + REALITY (TCP)</option><option value="wg-hysteria2">WireGuard + Hysteria2 (QUIC)</option></select>
          <span class="hint" v-if="form.bench">{{ t('پیشنهاد آخرین بنچمارک') }}: <b>{{ engineText(form.bench.recommended) }}</b> ({{ toFa(formatJalali(form.bench.created_at, true)) }})</span>
          <span class="hint" v-else>{{ t('برای پیشنهاد موتور، بنچمارک را اجرا کنید') }}</span></label>
        <label class="f">{{ t('حالت خرابی') }}<select data-testid="tf-mode" v-model="form.mode"><option value="strict">{{ t('سخت‌گیرانه (Fail-Closed)') }}</option><option value="fallback">{{ t('بازگشت به مسیر مستقیم') }}</option></select>
          <span class="hint">{{ form.mode === 'strict' ? t('اگر تانل قطع شود ترافیک قطع می‌شود و هرگز از IP دیگری خارج نمی‌شود؛ اتصال مستقیم به پورت‌های این IP بسته است.') : t('اتصال مستقیم به IP خروجی هم باز می‌ماند؛ هنگام خرابی تانل، لینک‌ها به مسیر مستقیم برمی‌گردند.') }}</span></label>
        <div class="hint full small" v-if="form.engine === 'wg-reality'" data-testid="tf-engine-hint">{{ t('همان تانل WireGuard که بستهٔ آن بین Relay و Exit داخل اتصال VLESS + REALITY روی TCP می‌رود: برای مسیری که UDP را می‌بندد یا محدود می‌کند و ترافیک را شبیه TLS عادی می‌خواهد. سربار TCP روی TCP: کمی کندتر از WireGuard خالص. هر دو نود باید ایجنت v1.6.0 داشته باشند.') }}</div>
        <div class="hint full small" v-if="form.engine === 'wg-hysteria2'" data-testid="tf-engine-hint">{{ t('همان تانل WireGuard روی Hysteria2 (QUIC با مبهم‌سازی Salamander و گواهی سنجاق‌شده): برای مسیر پراُفت یا شلوغ و جایی که WireGuard خالص شناسایی و کند می‌شود. هر دو نود باید ایجنت v1.6.0 داشته باشند.') }}</div>
        <div class="alert full" v-if="form.engine === 'ipsec'">{{ t('با موتور IPsec، کاربران IKEv2، XAuth و L2TP این IP از تانل عبور نمی‌کنند و مستقیم وصل می‌مانند (محدودیت کرنل لینوکس در رابط XFRM). موتور WireGuard همه پروتکل‌ها را عبور می‌دهد.') }}</div>
        <label class="f">{{ t('دامنه ورودی') }}<input data-testid="tf-domain" v-model.trim="form.ingress_domain" class="ltr" placeholder="tun.example.com"><span class="hint">{{ t('آدرسی که در لینک کاربران قرار می‌گیرد (باید به IP سرور ورودی اشاره کند). SNI و Remote ID سرویس‌ها تغییر نمی‌کند.') }}</span></label>
        <label class="f">{{ t('IP ورودی (اختیاری)') }}<input data-testid="tf-ingress-ip" v-model.trim="form.ingress_ip" class="ltr" placeholder="auto"><span class="hint">{{ t('خالی = IP اصلی سرور ورودی') }}</span></label>
        <label class="f">{{ t('سرویس‌ها') }}<select data-testid="tf-scope" v-model="form.scope"><option value="all">{{ t('همه سرویس‌های IP') }}</option><option value="selected">{{ t('سرویس‌های انتخاب‌شده') }}</option></select></label>
        <div class="f full" v-if="form.scope === 'selected' && formIP">
          <div class="small">{{ t('هسته‌های این IP') }}:</div>
          <label v-for="cid in formIP.core_ids || []" :key="cid" class="row" style="gap:6px"><input type="checkbox" :value="cid" v-model="form.core_ids"> <span class="ltr">#{{ cid }}</span></label>
          <div v-if="!(formIP.core_ids || []).length" class="muted small">{{ t('هسته‌ای روی این IP نیست') }}</div>
        </div>
        <div class="alert bad full" data-testid="tf-error" v-if="formErr">{{ formErr }}</div>
      </form>
      <template #footer><button @click="form = null">{{ t('انصراف') }}</button><button class="primary" data-testid="tf-save" :disabled="saving" @click="saveForm">{{ t('ذخیره') }}</button></template>
    </Modal>

    <Modal v-if="relayForm" data-testid="relay-form" :title="t('افزودن سرور ورودی')" @close="relayForm = null">
      <form class="form" @submit.prevent="saveRelay">
        <label class="f">{{ t('نام') }}<input data-testid="rf-name" v-model.trim="relayForm.name" required></label>
        <label class="f">{{ t('آدرس سرور') }}<input data-testid="rf-address" v-model.trim="relayForm.address" class="ltr" required placeholder="1.2.3.4 / relay.example.com"></label>
        <label class="f">{{ t('پورت ایجنت') }}<input v-model="relayForm.agent_port" type="number" min="1" max="65535" class="ltr"></label>
        <div class="full small muted">{{ t('پس از ذخیره، در صفحه نودها ایجنت را با SSH (با بررسی اثرانگشت کلید میزبان) یا دستور نصب روی این سرور نصب کنید. سرور ورودی سرویس VPN ارائه نمی‌دهد و فقط ترافیک تانل‌ها را عبور می‌دهد.') }}</div>
        <div class="alert bad full" v-if="relayErr">{{ relayErr }}</div>
      </form>
      <template #footer><button @click="relayForm = null">{{ t('انصراف') }}</button><button class="primary" data-testid="rf-save" @click="saveRelay">{{ t('ذخیره') }}</button></template>
    </Modal>

    <Modal v-if="bench" data-testid="bench-modal" :title="t('بنچمارک و پیشنهاد موتور')" size="wide" @close="bench = null">
      <div class="form">
        <label class="f">{{ t('سرور ورودی (Relay)') }}<select v-model.number="bench.relay_node_id" :disabled="bench.running" @change="benchLast"><option v-for="r in relays" :key="r.id" :value="r.id">{{ r.name }}</option></select></label>
        <label class="f">{{ t('IP خروجی') }}<select v-model.number="bench.exit_ip_id" :disabled="bench.running" @change="benchLast"><option :value="0" disabled>{{ t('انتخاب کنید') }}</option><option v-for="ip in exitIPs" :key="ip.id" :value="ip.id">{{ ip.node_name }} — {{ ip.public_ip }}</option></select></label>
        <label class="f">{{ t('مدت هر مرحله (ثانیه)') }}<input v-model="bench.seconds" type="number" min="3" max="30" class="ltr" :disabled="bench.running"></label>
        <div class="full small muted">{{ t('مسیر مستقیم، WireGuard و IPsec با تانل‌های موقت جداگانه اندازه‌گیری می‌شوند (تانل‌های فعال دست نمی‌خورند). مقادیر نتیجه همین دو سرور و همین لحظه است، نه کیفیت شبکه کاربران.') }}</div>
      </div>
      <pre class="box term" v-if="bench.lines.length || bench.running">{{ bench.lines.join('\n') }}</pre>
      <div v-if="bench.done" class="alert" :class="bench.done.status === 'success' ? 'ok' : 'bad'" style="margin-top:8px">{{ bench.done.status === 'success' ? '✔ ' + t('تمام شد') : '✖ ' + bench.done.error }}</div>
      <div v-if="bench.result" style="margin-top:10px" data-testid="bench-result">
        <div class="small muted">{{ t('آخرین نتیجه') }}: {{ toFa(formatJalali(bench.result.created_at, true)) }} — {{ t('پیشنهاد') }}: <b>{{ engineText(bench.result.recommended) }}</b></div>
        <table class="t small" style="margin-top:6px">
          <thead><tr><th>{{ t('مسیر') }}</th><th>RTT</th><th>Jitter</th><th>{{ t('اتلاف') }}</th><th>{{ t('آپلود') }}</th><th>{{ t('دانلود') }}</th><th>{{ t('دوطرفه') }}</th><th>MTU</th><th>CPU</th><th>{{ t('دست‌دهی') }}</th></tr></thead>
          <tbody>
            <tr v-for="r in benchRows" :key="r.engine" :class="{ rec: r.engine === bench.result.recommended }">
              <td>{{ r.engine === 'direct' ? t('مستقیم (بدون تانل)') : engineText(r.engine) }}</td>
              <template v-if="r.ok"><td class="ltr">{{ num(r.rtt_ms) }} ms</td><td class="ltr">{{ num(r.jitter_ms) }}</td><td>{{ num(r.loss * 100, 0) }}{{ t('٪') }}</td>
                <td class="ltr">{{ num(r.up_mbps, 0) }}</td><td class="ltr">{{ num(r.down_mbps, 0) }}</td><td class="ltr">{{ num(r.bidi_mbps, 0) }}</td><td class="ltr">{{ toFa(r.mtu) }}</td>
                <td class="ltr">{{ num(r.cpu_relay, 0) }}/{{ num(r.cpu_exit, 0) }}%</td><td class="ltr">{{ r.engine === 'direct' ? '—' : toFa(r.handshake_ms) + ' ms' }}</td></template>
              <td v-else colspan="9" class="bad-text">{{ r.error }}</td>
            </tr>
          </tbody>
        </table>
        <div class="small muted" style="margin-top:4px">{{ t('سرعت‌ها به Mbit/s؛ CPU = سرور ورودی/نود خروجی') }}</div>
      </div>
      <template #footer>
        <button v-if="bench.tunnel && bench.result && bench.result.recommended && bench.result.recommended !== bench.tunnel.engine" @click="applyRecommendation">{{ t('استفاده از موتور پیشنهادی برای') }} «{{ bench.tunnel.name }}»</button>
        <button class="primary" data-testid="bench-run" :disabled="bench.running || !bench.relay_node_id || !bench.exit_ip_id" @click="runBench"><Icon name="play" />{{ bench.running ? t('در حال اجرا…') : t('اجرای بنچمارک') }}</button>
      </template>
    </Modal>

    <Modal v-if="events" data-testid="events-modal" :title="t('رویدادهای تانل') + ' — ' + events.name" size="wide" @close="events = null">
      <div v-if="!events.rows" class="muted">{{ t('در حال بارگذاری…') }}</div>
      <div v-else-if="!events.rows.length" class="empty">{{ t('رویدادی ثبت نشده است') }}</div>
      <table v-else class="t small">
        <tbody><tr v-for="(e, i) in events.rows" :key="i"><td style="white-space:nowrap">{{ toFa(formatJalali(e.at, true)) }}</td><td><span class="badge">{{ e.kind }}</span></td><td class="ltr" style="text-align:start">{{ e.detail }}</td></tr></tbody>
      </table>
    </Modal>
  </div>
</template>

<style scoped>
.relay { border: 1px solid var(--line); border-radius: 12px; padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.path { display: flex; align-items: stretch; gap: 6px; flex-wrap: wrap; margin-top: 10px; }
.hop { flex: 1 1 140px; display: flex; flex-direction: column; align-items: center; gap: 2px; padding: 8px; border: 1px solid var(--line); border-radius: 12px; text-align: center; min-width: 0; overflow-wrap: anywhere; }
.link { flex: 0 1 110px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 2px; color: var(--muted); border-top: 2px dashed var(--line); align-self: center; padding-top: 4px; text-align: center; }
.link.live { border-top-style: solid; border-top-color: var(--ok); color: var(--fg); }
.link.secure.live { border-top-color: var(--brand); }
.metrics { margin-top: 10px; gap: 8px; }
.metrics > div { border: 1px solid var(--line); border-radius: 10px; padding: 6px 10px; min-width: 0; }
.metrics .label { font-size: 11.5px; color: var(--muted); }
.ok-text { color: var(--ok); }


table.t tr.rec td { background: var(--ok-soft); }
.actions { min-width: 0; } .actions button { white-space: normal; text-align: start; }
.small-btn { padding: 4px 8px; font-size: 12px; }
@media (max-width: 700px) { .link { flex-basis: 100%; border-top: 0; border-inline-start: 2px dashed var(--line); padding: 0 8px; } .link.live { border-inline-start: 2px solid var(--ok); } }
</style>
