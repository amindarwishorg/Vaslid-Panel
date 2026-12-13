<script setup>
import Icon from '../components/Icon.vue'
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { useRoute } from 'vue-router'
import { get, post, put, del, act, confirmBox, session, streamJob, toast } from '../lib/api.js'
import { t, lang } from '../lib/i18n.js'
import { formatBytes, toFa, ago, duration, pct } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'
import Modal from '../components/Modal.vue'
import Copy from '../components/Copy.vue'
import BarChart from '../components/BarChart.vue'
import IPPool from '../components/IPPool.vue'
import XrayManager from '../components/XrayManager.vue'

const route = useRoute()
const nodes = ref([])
// ?id= opens a node directly (e.g. "manage server" from the Tunnels page)
const selId = ref(Number(route.query.id) || 0)
const detail = ref(null)
const form = ref(null), formErr = ref('')
const install = ref(null)
const ssh = ref(null)
const syncMsg = ref(null)
let timer

async function load() {
  nodes.value = await get('/nodes')
  if (!selId.value && nodes.value.length) selId.value = nodes.value[0].id
  if (selId.value) detail.value = await get(`/nodes/${selId.value}`).catch(() => null)
}
onMounted(() => { load(); timer = setInterval(load, 5000) })
onBeforeUnmount(() => clearInterval(timer))
function select(id) { selId.value = id; detail.value = null; syncMsg.value = null; load() }

const n = computed(() => detail.value?.node)
// fencing: the node is held by another instance of this panel (agent 409)
const superseded = computed(() => !!detail.value?.superseded)
async function takeOver() {
  if (!(await confirmBox(t('این پنل مدیر همه نودها می‌شود و نمونه دیگر پنل دیگر نمی‌تواند نودها را کنترل کند. ادامه می‌دهید؟')))) return
  try { await act(() => post("/api/nodes/takeover"), t('نودها در اختیار این پنل قرار گرفتند')) } catch { return }
  load()
}
const health = computed(() => n.value?.health || {})
const statusText = (s) => ({ online: t('آنلاین'), offline: t('آفلاین'), error: t('خطا'), pending: t('در انتظار نصب') }[s] || s)
const dotClass = (s) => (s === 'online' ? 'on' : s === 'error' || s === 'pending' ? 'warn' : 'off')

function openForm(node) { formErr.value = ''; form.value = node ? { id: node.id, name: node.name, address: node.address, agent_port: node.agent_port, usage_ratio: node.usage_ratio } : { id: 0, name: '', address: '', agent_port: 62050, usage_ratio: 1 } }
async function saveForm() {
  formErr.value = ''
  const body = { ...form.value, agent_port: Number(form.value.agent_port), usage_ratio: Number(form.value.usage_ratio) }
  try {
    if (body.id) { const r = await put(`/nodes/${body.id}`, body); syncMsg.value = r.sync } else { const r = await post('/nodes', body); selId.value = r.id }
    form.value = null; load()
  } catch (e) { formErr.value = e.message }
}
async function sync() {
  syncMsg.value = { busy: true }
  try { syncMsg.value = await post(`/nodes/${selId.value}/sync`) } catch (e) { syncMsg.value = { online: false, error: e.message } }
  load()
}
async function showInstall() { install.value = await act(() => post(`/nodes/${selId.value}/install-command`)) }
// --- update through the agent (mTLS, no SSH) ---
const agentUpd = ref(null)
let agentUpdTimer = null
async function agentUpdate() {
  if (!await confirmBox(t('نود از طریق ایجنت (بدون SSH) به نسخه پنل آپدیت شود؟ در صورت خطا خودکار به نسخه قبل برمی‌گردد.'), false)) return
  const r = await act(() => post(`/nodes/${selId.value}/agent-update`))
  if (!r) return
  agentUpd.value = { state: 'running', log: '', version: r.version }
  clearInterval(agentUpdTimer)
  agentUpdTimer = setInterval(pollAgentUpdate, 3000)
}
async function pollAgentUpdate() {
  try {
    const r = await get(`/nodes/${selId.value}/agent-update`)
    agentUpd.value = { ...agentUpd.value, ...r }
    if (r.state !== 'running') { clearInterval(agentUpdTimer); load() }
  } catch (e) { /* the agent restarts during the update */ }
}
onBeforeUnmount(() => clearInterval(agentUpdTimer))
async function rotateCert() {
  const r = await act(() => post(`/nodes/${selId.value}/rotate-cert`), t('گواهی نود تعویض شد'))
  if (r) load()
}
async function revokeCert() {
  if (!await confirmBox(t('گواهی این نود باطل شود؟ پنل تا ثبت دوباره نود با «دستور نصب» با آن ارتباط برقرار نمی‌کند.'))) return
  await act(() => post(`/nodes/${selId.value}/revoke-cert`), t('گواهی نود باطل شد'))
  load()
}
async function remove() {
  if (!(await confirmBox(t('نود') + ' «' + n.value.name + '» ' + t('حذف شود؟ هسته‌ها روی این نود غیرفعال می‌شوند.')))) return
  await act(() => del(`/nodes/${selId.value}`), t('نود حذف شد')); selId.value = 0; detail.value = null; load()
}

// --- SSH: auto install / update / terminal ---
const panelKey = ref(null)
async function sshAction(path) {
  const s = ssh.value
  s.err = ''; s.lines = []; s.done = null; s.running = true
  try {
    const r = await post(`/nodes/${selId.value}/ssh/${path}`)
    streamJob(r.job_id, (line) => s.lines.push(line), (d) => { s.running = false; s.done = d; openSSH().then(() => { ssh.value.lines = s.lines; ssh.value.done = d }) })
  } catch (e) { s.running = false; s.err = e.message }
}
async function openSSH() {
  const s = await get(`/nodes/${selId.value}/ssh`)
  ssh.value = { tab: 'install', saved: s.saved, username: s.username || 'root', port: s.port || 22, auth_method: s.auth_method || 'password', password: '', private_key: '', passphrase: '', host_key: s.host_key, host_key_fingerprint: '', accept_unverified: false, command: '', lines: [], running: false, done: null, err: '' }
  panelKey.value = await get('/settings/panel-ssh-key').catch(() => null)
}
async function saveSSH() {
  const s = ssh.value
  await put(`/nodes/${selId.value}/ssh`, { username: s.username, port: Number(s.port), auth_method: s.auth_method, password: s.password, private_key: s.private_key, passphrase: s.passphrase, host_key_fingerprint: s.host_key_fingerprint, accept_unverified_host_key: s.accept_unverified })
  s.saved = true; s.password = ''; s.private_key = ''
}
async function deleteSSH() {
  if (!await confirmBox(t('اطلاعات ورود SSH این نود از پنل حذف شود؟ (کلید را از authorized_keys سرور نود هم حذف کنید)'))) return
  await del(`/nodes/${selId.value}/ssh`)
  toast(t('اطلاعات SSH حذف شد'))
  await openSSH()
}
async function runJob(kind) {
  const s = ssh.value
  s.err = ''; s.lines = []; s.done = null
  try {
    if (s.password || s.private_key || s.host_key_fingerprint || !s.saved) await saveSSH()
    s.running = true
    const body = kind === 'exec' ? { command: s.command } : {}
    const r = await post(`/nodes/${selId.value}/ssh/${kind}`, body)
    streamJob(r.job_id, (line) => { s.lines.push(line); requestAnimationFrame(() => { const el = document.getElementById('term'); if (el) el.scrollTop = el.scrollHeight }) },
      (d) => { s.running = false; s.done = d; if (d.status === 'success') toast(t('عملیات با موفقیت تمام شد')); load() })
  } catch (e) { s.running = false; s.err = e.message }
}
</script>

<template>
  <div class="grid split" style="--split-min:240px;--split-max:320px">
    <div class="card" style="position:sticky;top:70px">
      <div class="card-h"><h2>{{ t('نودها') }}</h2></div>
      <div v-if="!nodes.length" class="empty">{{ t('هنوز نودی اضافه نشده است') }}</div>
      <div class="stack" style="gap:4px">
        <button v-for="x in nodes" :key="x.id" class="ghost list-item" data-testid="node-item" :class="{ sel: x.id === selId }" :aria-current="x.id === selId ? 'true' : null" @click="select(x.id)">
          <span class="row" style="gap:8px;flex-wrap:nowrap;min-width:0"><span class="dot" data-testid="node-dot" :class="dotClass(x.status)"></span><b class="ellipsis" data-testid="node-name">{{ x.name }}</b><span v-if="x.role === 'relay'" class="badge" data-testid="node-relay">{{ t('سرور ورودی') }}</span></span>
          <span class="small ltr ellipsis muted" data-testid="node-addr" :title="x.address">{{ x.country_code || '' }} {{ x.address }}</span>
        </button>
      </div>
      <button class="primary" data-testid="node-add" style="width:100%;margin-top:12px;justify-content:center" @click="openForm()"><Icon name="plus" />{{ t('افزودن نود جدید') }}</button>
    </div>

    <div class="stack" style="gap:14px" v-if="n">
      <div class="card">
        <div class="card-h">
          <div>
            <h1 data-testid="node-title">{{ n.name }}</h1>
            <div class="muted small ltr" style="text-align:start" data-testid="node-address">{{ n.address }}:{{ n.agent_port }} <span v-if="n.public_ip && n.public_ip !== n.address">({{ n.public_ip }})</span></div>
            <div class="small" data-testid="node-country">{{ n.country || '' }} {{ n.provider ? '— ' + n.provider : '' }}</div>
          </div>
          <span class="badge" data-testid="node-status" :class="'b-' + n.status"><span class="dot" :class="dotClass(n.status)"></span> {{ statusText(n.status) }}</span>
        </div>
        <div class="alert bad" v-if="n.last_error">{{ t('دلیل خطا') }}: {{ n.last_error }}</div>
        <div class="alert" data-testid="node-superseded" v-if="superseded && session.admin?.is_owner" style="margin-top:6px">
          {{ t('فقط اگر این پنل باید مدیر نودها باشد (مثلاً پنل جدید پس از انتقال)، نودها را در اختیار بگیرید. پنل دیگر از آن پس توسط نودها رد می‌شود.') }}
          <button class="danger" data-testid="node-takeover" style="margin-top:8px" @click="takeOver">{{ t('در اختیار گرفتن نودها') }}</button>
        </div>
        <div class="alert bad" v-if="n.install_error && n.status !== 'online'">{{ t('آخرین خطای نصب') }} ({{ toFa(formatJalali(n.install_error_at, true)) }}): <span class="ltr">{{ n.install_error }}</span></div>
        <div class="row" style="margin-top:10px">
          <button data-testid="node-sync" @click="sync" :disabled="syncMsg?.busy"><Icon name="refresh" />{{ t('همگام‌سازی') }}</button>
          <button data-testid="node-install" @click="showInstall"><Icon name="terminal" />{{ t('دستور نصب') }}</button>
          <button v-if="n.enrolled" @click="agentUpdate" :title="t('آپدیت با فایل منتشرشده و checksum از طریق ایجنت، بدون نیاز به SSH')"><Icon name="upload" />{{ t('آپدیت از طریق ایجنت') }}</button>
          <button v-if="n.enrolled" @click="rotateCert" :title="t('کلید و گواهی mTLS نود را بدون قطعی عوض می‌کند (خودکار ۶۰ روز پیش از انقضا)')"><Icon name="rotate" />{{ t('تعویض گواهی') }}</button>
          <button v-if="n.enrolled" class="danger" @click="revokeCert"><Icon name="ban" />{{ t('ابطال گواهی') }}</button>
          <button data-testid="node-ssh" @click="openSSH"><Icon name="terminal" />SSH</button>
          <button data-testid="node-edit" @click="openForm(n)"><Icon name="edit" />{{ t('ویرایش') }}</button>
          <button class="danger" data-testid="node-delete" @click="remove"><Icon name="trash" />{{ t('حذف') }}</button>
        </div>
        <div v-if="syncMsg && !syncMsg.busy" data-testid="node-sync-result" class="alert" :class="syncMsg.online && !syncMsg.error ? 'ok' : 'bad'" style="margin-top:10px">
          {{ syncMsg.online ? t('اتصال موفق') + ' (' + toFa(syncMsg.latency_ms) + ' ms)' : t('اتصال ناموفق') }} {{ syncMsg.error ? '— ' + syncMsg.error : '' }}
        </div>
        <div class="muted small" style="margin-top:6px">{{ t('وضعیت هر ۵ ثانیه به‌صورت خودکار بررسی می‌شود') }}</div>
      </div>
      <div class="grid g3">
        <div class="card stat"><div class="label">{{ t('ترافیک امروز') }}</div><div class="value ltr">{{ formatBytes(detail.today_bytes) }}</div></div>
        <div class="card stat"><div class="label">{{ t('ترافیک ۱۴ روز') }}</div><div class="value ltr">{{ formatBytes(detail.d14_bytes) }}</div></div>
        <div class="card stat"><div class="label">{{ t('ترافیک ۳۰ روز') }}</div><div class="value ltr">{{ formatBytes(detail.d30_bytes) }}</div></div>
        <div class="card stat"><div class="label">{{ t('آخرین همگام‌سازی') }}</div><div class="value" style="font-size:15px">{{ n.last_sync_at ? toFa(formatJalali(n.last_sync_at, true)) : '—' }}</div><div class="sub">{{ ago(n.last_seen_at) }}</div></div>
        <div class="card stat"><div class="label">{{ t('نسخه Xray') }}</div><div class="value ltr" style="font-size:16px">{{ n.xray_version || '—' }}</div><div class="sub">agent {{ n.agent_version || '—' }}</div><div class="sub" v-if="n.cert_not_after">{{ t('گواهی mTLS تا') }} {{ toFa(formatJalali(n.cert_not_after)) }}</div></div>
        <div class="card stat"><div class="label">{{ t('منابع نود') }}</div>
          <div class="small">CPU {{ toFa(health.system?.cpu_percent ?? 0) }}{{ t('٪') }} ({{ toFa(health.system?.cpu_cores ?? 0) }}) — RAM {{ toFa(pct(health.system?.mem_used, health.system?.mem_total)) }}{{ t('٪') }}</div>
          <div class="small">{{ t('روشن') }}: {{ duration(health.system?.uptime_sec) }}</div></div>
        <div class="card stat" data-testid="node-capacity" v-if="detail.capacity"><div class="label">{{ t('ظرفیت و بار فعلی') }}</div>
          <div class="small">{{ t('کاربران آنلاین') }}: {{ toFa(detail.capacity.active_users) }} — {{ t('نشست‌ها') }}: {{ toFa(detail.capacity.active_sessions) }}</div>
          <div class="small">{{ t('دیسک') }}: {{ toFa(pct(health.system?.disk_used, health.system?.disk_total)) }}{{ t('٪') }} — Load: <span class="ltr">{{ (health.system?.load1 ?? 0).toFixed(2) }}</span></div>
          <div class="small">{{ t('دانلود/آپلود لحظه‌ای') }}: <span class="ltr">{{ formatBytes(health.system?.net_rx_rate || 0) }}/s · {{ formatBytes(health.system?.net_tx_rate || 0) }}/s</span></div>
          <div class="small" v-if="detail.capacity.ip_pool.total">{{ t('IP Pool') }}: {{ toFa(detail.capacity.ip_pool.total) }} — {{ t('آزاد') }} {{ toFa(detail.capacity.ip_pool.available || 0) }} · {{ t('اختصاص‌یافته') }} {{ toFa(detail.capacity.ip_pool.assigned || 0) }}</div></div>
      </div>
      <div class="card" v-if="detail.capacity && detail.capacity.advice.length" data-testid="node-advice">
        <div class="card-h"><h2>{{ t('پیشنهادهای ظرفیت (بر اساس داده اندازه‌گیری‌شده)') }}</h2></div>
        <div v-for="(a, i) in detail.capacity.advice" :key="i" class="alert" :class="a.level === 'bad' ? 'bad' : ''" style="margin-top:6px">{{ lang === 'en' ? a.en : a.fa }}</div>
      </div>
      <div class="card"><div class="card-h"><h2>{{ t('ترافیک روزانه') }}</h2></div><BarChart :data="detail.daily" /></div>
      <div class="grid g2">
        <div class="card">
          <div class="card-h"><h2>{{ t('سرویس‌های نود') }}</h2><span class="muted small">{{ t('از بخش هسته‌ها') }}</span></div>
          <div v-if="!detail.services.length" class="empty">{{ t('هیچ هسته‌ای روی این نود فعال نیست') }}</div>
          <div v-for="s in detail.services" :key="s.core_id" class="row between" style="padding:6px 0;border-bottom:1px solid var(--line)">
            <span><span class="badge">{{ s.protocol }}</span> {{ s.name }}</span>
            <span class="badge" :class="'b-' + s.status">{{ s.status }}</span>
            <div class="small muted" v-if="s.error" style="width:100%">{{ s.error }}</div>
          </div>
        </div>
        <div class="card">
          <div class="card-h"><h2>{{ t('سلامت و خطاها') }}</h2></div>
          <div v-for="s in health.services || []" :key="s.name" class="row between small" style="padding:5px 0;border-bottom:1px solid var(--line)">
            <span class="mono">{{ s.name }}</span><span class="ltr muted">{{ (s.ports || []).join(' ') }}</span>
            <span class="badge" :class="s.running ? 'b-online' : 'b-offline'">{{ s.running ? 'running' : 'stopped' }}</span>
            <div v-if="s.error" class="muted" style="width:100%">{{ s.error }}</div>
          </div>
          <div v-if="health.apply_error" class="alert bad" style="margin-top:8px">{{ health.apply_error }}</div>
          <div v-for="w in health.warnings || []" :key="w" class="alert" style="margin-top:6px">{{ w }}</div>
          <div v-if="!(health.services || []).length && !health.apply_error" class="empty">—</div>
        </div>
      </div>
      <IPPool v-if="n" :node-id="n.id" />
      <XrayManager v-if="n" :key="'xm' + n.id" :node-id="n.id" />
    </div>
    <div v-else class="card empty">{{ t('یک نود انتخاب یا اضافه کنید') }}</div>

    <Modal v-if="form" data-testid="node-form" :title="form.id ? t('ویرایش نود') : t('افزودن نود جدید')" @close="form = null">
      <form class="form" @submit.prevent="saveForm">
        <label class="f">{{ t('نام نود') }}<input data-testid="nf-name" v-model.trim="form.name" required></label>
        <label class="f">{{ t('آدرس سرور') }}<input data-testid="nf-address" v-model.trim="form.address" class="ltr" required placeholder="1.2.3.4 / node.example.com"></label>
        <label class="f">{{ t('پورت ایجنت') }}<input data-testid="nf-port" v-model="form.agent_port" type="number" min="1" max="65535" class="ltr"></label>
        <label class="f">{{ t('ضریب مصرف') }}<input data-testid="nf-ratio" v-model="form.usage_ratio" type="number" step="0.1" min="0" class="ltr"><span class="hint">{{ t('مصرف کاربران روی این نود در این عدد ضرب می‌شود') }}</span></label>
        <div class="alert bad full" data-testid="nf-error" v-if="formErr">{{ formErr }}</div>
      </form>
      <template #footer><button @click="form = null">{{ t('انصراف') }}</button><button class="primary" data-testid="nf-save" @click="saveForm">{{ t('ذخیره') }}</button></template>
    </Modal>

    <Modal v-if="agentUpd" :title="t('آپدیت نود از طریق ایجنت')" size="wide" @close="agentUpd = null">
      <div class="small muted">{{ t('وضعیت') }}: {{ agentUpd.state === 'running' ? t('در حال اجرا…') : agentUpd.state === 'failed' ? '✖ ' + t('ناموفق') : agentUpd.state === 'done' ? '✔ ' + t('پایان یافت') : t('پایان یافت') }} — {{ agentUpd.version }}</div>
      <pre class="box term" v-if="agentUpd.log">{{ agentUpd.log }}</pre>
    </Modal>

    <Modal v-if="install" data-testid="node-install-modal" :title="t('دستور نصب نود')" size="wide" @close="install = null">
      <div class="stack">
        <div class="alert info">{{ t('این دستور را به‌عنوان root در ترمینال سرور نود اجرا کنید. بسته نود از GitHub دانلود، checksum آن بررسی، نصب و با توکن یک‌بارمصرف (اعتبار ۱ ساعت) به‌صورت امن به پنل متصل می‌شود.') }}</div>
        <pre class="box" data-testid="install-command">{{ install.command }}</pre>
        <div class="row"><Copy :text="install.command" /></div>
        <div class="small muted">{{ t('پس از اجرا، در «هسته‌ها» پروتکل را انتخاب و این نود را فعال کنید.') }}</div>
        <div class="sep"></div>
        <div class="small">{{ t('دستور آپدیت نود') }}:</div>
        <pre class="box" data-testid="update-command">{{ install.update_command }}</pre>
        <Copy :text="install.update_command" small />
      </div>
    </Modal>

    <Modal v-if="ssh" data-testid="node-ssh-modal" title="SSH" size="wide" @close="ssh = null">
      <div class="tabs">
        <button :class="{ on: ssh.tab === 'install' }" @click="ssh.tab = 'install'">{{ t('نصب خودکار') }}</button>
        <button :class="{ on: ssh.tab === 'update' }" @click="ssh.tab = 'update'">{{ t('آپدیت') }}</button>
        <button :class="{ on: ssh.tab === 'terminal' }" @click="ssh.tab = 'terminal'">{{ t('ترمینال') }}</button>
      </div>
      <div class="form">
        <label class="f">{{ t('کاربر SSH') }}<input data-testid="ssh-username" v-model.trim="ssh.username" class="ltr"></label>
        <label class="f">{{ t('آدرس') }}<input data-testid="ssh-address" :value="n.address" class="ltr" disabled></label>
        <label class="f">{{ t('پورت SSH') }}<input data-testid="ssh-port" v-model="ssh.port" type="number" class="ltr"></label>
        <label class="f">{{ t('روش ورود') }}<select data-testid="ssh-auth" v-model="ssh.auth_method"><option value="panel_key">{{ t('کلید SSH پنل (پیشنهادی)') }}</option><option value="password">{{ t('رمز عبور') }}</option><option value="key">{{ t('کلید خصوصی') }}</option></select></label>
        <div class="full alert info" v-if="ssh.auth_method === 'panel_key' && panelKey">
          {{ t('این خط را یک بار در /root/.ssh/authorized_keys سرور نود قرار دهید (فقط از IP پنل قابل استفاده است):') }}
          <pre class="box ltr" style="white-space:pre-wrap;word-break:break-all">{{ panelKey.authorized_line }}</pre>
          <Copy :text="panelKey.authorized_line" small /> <span class="small ltr">{{ panelKey.fingerprint }}</span>
        </div>
        <label class="f full" v-if="ssh.auth_method === 'password'">{{ t('رمز سرور') }}<input v-model="ssh.password" type="password" class="ltr" :placeholder="ssh.saved ? t('ذخیره شده — برای تغییر وارد کنید') : ''" autocomplete="off"></label>
        <template v-else>
          <label class="f full">{{ t('کلید خصوصی') }}<textarea v-model="ssh.private_key" class="ltr mono" :placeholder="ssh.saved ? t('ذخیره شده — برای تغییر وارد کنید') : '-----BEGIN OPENSSH PRIVATE KEY-----'"></textarea></label>
          <label class="f">{{ t('رمز کلید (اختیاری)') }}<input v-model="ssh.passphrase" type="password" class="ltr"></label>
        </template>
        <label class="f full">{{ t('اثرانگشت کلید میزبان (الزامی)') }}<input v-model.trim="ssh.host_key_fingerprint" class="ltr mono" placeholder="SHA256:..." autocomplete="off">
          <span class="hint" v-if="ssh.host_key">{{ t('ثبت‌شده') }}: <span class="ltr">{{ ssh.host_key.length > 60 ? ssh.host_key.slice(0, 40) + '…' : ssh.host_key }}</span></span></label>
        <label class="full row" style="gap:6px" v-if="!ssh.host_key"><input type="checkbox" v-model="ssh.accept_unverified"> {{ t('بدون اثرانگشت، اولین کلید میزبان را بپذیر (توصیه نمی‌شود)') }}</label>
        <div class="full muted small">{{ t('اطلاعات ورود رمزنگاری‌شده ذخیره می‌شود. اگر اثرانگشت را از کنسول ارائه‌دهنده (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) وارد کنید، اتصال اول فقط با همان سرور برقرار می‌شود؛ در غیر این صورت کلید میزبان در اولین اتصال ثبت و در اتصال‌های بعدی بررسی می‌شود.') }}<span v-if="ssh.host_key" class="ltr"> {{ ssh.host_key.slice(0, 40) }}…</span></div>
        <div class="full" v-if="ssh.tab === 'install'"><div class="small muted">{{ t('روش نصب: بسته کامل نود به‌صورت آنلاین از GitHub (نسخه هم‌خوان با پنل، با بررسی checksum)') }}</div></div>
        <label class="f full" v-if="ssh.tab === 'terminal'">{{ t('دستور') }}<input v-model="ssh.command" class="ltr mono" placeholder="systemctl status vaslid-agent" @keyup.enter="runJob('exec')"></label>
      </div>
      <pre class="box term" id="term" v-if="ssh.lines.length || ssh.running">{{ ssh.lines.join('\n') }}</pre>
      <div v-if="ssh.done" class="alert" :class="ssh.done.status === 'success' ? 'ok' : 'bad'" style="margin-top:8px">{{ ssh.done.status === 'success' ? '✔ ' + t('تمام شد') : '✖ ' + ssh.done.error }}</div>
      <div v-if="ssh.err" class="alert bad" style="margin-top:8px">{{ ssh.err }}</div>
      <template #footer>
        <button @click="saveSSH" :disabled="ssh.running">{{ t('ذخیره اطلاعات SSH') }}</button>
        <button class="danger" v-if="ssh.saved" :disabled="ssh.running" @click="deleteSSH">{{ t('حذف اطلاعات SSH') }}</button>
        <button v-if="ssh.saved && ssh.auth_method !== 'panel_key'" :disabled="ssh.running" @click="sshAction('adopt-panel-key')" :title="t('کلید پنل روی نود اضافه و رمز/کلید فعلی از پنل حذف می‌شود')"><Icon name="key" />{{ t('جایگزینی با کلید پنل') }}</button>
        <button class="danger" v-if="ssh.saved && ssh.auth_method === 'panel_key'" :disabled="ssh.running" @click="sshAction('revoke-panel-key')">{{ t('حذف کلید پنل از نود') }}</button>
        <button class="primary" v-if="ssh.tab === 'install'" :disabled="ssh.running" @click="runJob('install')"><Icon name="play" />{{ t('شروع نصب') }}</button>
        <button class="primary" v-if="ssh.tab === 'update'" :disabled="ssh.running" @click="runJob('update')"><Icon name="play" />{{ t('آپدیت نود') }}</button>
        <button class="primary" v-if="ssh.tab === 'terminal'" :disabled="ssh.running || !ssh.command" @click="runJob('exec')"><Icon name="play" />{{ t('اجرا') }}</button>
      </template>
    </Modal>
  </div>
</template>

<style scoped>
@media (max-width: 900px) { .grid[style] { grid-template-columns: minmax(0, 1fr) !important; } .card[style*="sticky"] { position: static !important; } }
</style>
