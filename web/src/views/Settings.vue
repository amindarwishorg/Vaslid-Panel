<script setup>
import { ref, onMounted, computed } from 'vue'
import { get, post, put, del, act, confirmBox, session, can, streamJob, api, toast } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'
import QR from '../components/QR.vue'
import Copy from '../components/Copy.vue'

const sections = computed(() => [
  { id: 'security', label: 'ورود و امنیت', show: true },
  { id: 'address', label: 'آدرس پنل و لینک اشتراک', show: can('settings') },
  { id: 'apikeys', label: 'کلید API', show: can('settings') },
  { id: 'backup', label: 'بکاپ و بازیابی', show: can('settings') },
  { id: 'migrate', label: 'انتقال به سرور دیگر', show: session.admin?.is_owner },
  { id: 'danger', label: 'کارهای خطرناک', show: session.admin?.is_owner },
].filter((s) => s.show))
const sec = ref('security')
const st = ref(null)
const pw = ref({ current: '', new: '', again: '' })
const totp = ref(null), totpCode = ref(''), totpPass = ref(''), totpOff = ref({ password: '', code: '' })
const admins = ref({ admins: [], permissions: [] })
const newAdmin = ref({ username: '', password: '', permissions: [] })
const keys = ref([]), keyName = ref(''), newKey = ref('')
const sslDomain = ref(''), sslBusy = ref(false)
const restoreFile = ref(null)
const mig = ref({ host: '', port: 22, username: 'root', auth_method: 'password', password: '', private_key: '', host_key_fingerprint: '', accept_unverified: false, lines: [], running: false, done: null })
const permLabel = { users: 'کاربران', hosts: 'هاست‌ها', nodes: 'نودها', cores: 'هسته‌ها', groups: 'گروه‌ها', settings: 'تنظیمات' }

async function loadSettings() { if (can('settings')) { st.value = await get('/settings'); sslDomain.value = st.value.settings.panel_domain || '' } }
async function loadAdmins() { if (can('settings')) admins.value = await get('/admins') }
async function loadKeys() { if (can('settings')) keys.value = await get('/apikeys') }
onMounted(() => { loadSettings(); loadAdmins(); loadKeys() })

async function changePw() {
  if (pw.value.new !== pw.value.again) { toast(t('تکرار رمز عبور یکسان نیست'), 'error'); return }
  await act(() => post('/auth/password', { current: pw.value.current, new: pw.value.new }), t('رمز عبور تغییر کرد؛ دوباره وارد شوید'))
  session.admin = null; location.hash = '#/login'
}
async function startTotp() { totp.value = await act(() => post('/auth/2fa/setup')) }
async function enableTotp() { await act(() => post('/auth/2fa/enable', { code: totpCode.value, password: totpPass.value }), t('ورود دو مرحله‌ای فعال شد')); totp.value = null; session.admin.totp_enabled = true }
async function disableTotp() { await act(() => post('/auth/2fa/disable', totpOff.value), t('ورود دو مرحله‌ای غیرفعال شد')); session.admin.totp_enabled = false }
async function addAdmin() { await act(() => post('/admins', newAdmin.value), t('ادمین اضافه شد')); newAdmin.value = { username: '', password: '', permissions: [] }; loadAdmins() }
async function updateAdmin(a) { await act(() => put(`/admins/${a.id}`, { permissions: a.permissions, password: a._pw || '' }), t('ذخیره شد')); loadAdmins() }
async function delAdmin(a) { if (await confirmBox(t('ادمین') + ' ' + a.username + ' ' + t('حذف شود؟'))) { await act(() => del(`/admins/${a.id}`)); loadAdmins() } }
function togglePerm(list, p) { const i = list.indexOf(p); i >= 0 ? list.splice(i, 1) : list.push(p) }
async function saveAddress() {
  const s = st.value.settings
  await act(() => put('/settings', { panel_domain: s.panel_domain || '', panel_path: s.panel_path || '/', sub_domain: s.sub_domain || '', sub_path: s.sub_path || '/sub', server_name: s.server_name || '', vpn_dns: s.vpn_dns || '', geoip_enabled: s.geoip_enabled || '1', acme_email: s.acme_email || '', speed_limit_scope: s.speed_limit_scope || 'total', xray_proxy_header: s.xray_proxy_header || '', sub_show_dedicated_ip: s.sub_show_dedicated_ip || '1', app_allow_insecure: s.app_allow_insecure || '0', device_expiry_days: String(s.device_expiry_days || '0') }), t('تنظیمات ذخیره شد'))
  loadSettings()
}
async function obtainSSL() {
  sslBusy.value = true
  try { await act(() => post('/settings/ssl', { domain: sslDomain.value }), t('گواهی SSL دریافت شد')); loadSettings() } finally { sslBusy.value = false }
}
async function createKey() { const r = await act(() => post('/apikeys', { name: keyName.value })); newKey.value = r.key; keyName.value = ''; loadKeys() }
async function delKey(k) { if (await confirmBox(t('کلید') + ' ' + k.name + ' ' + t('باطل شود؟'))) { await act(() => del(`/apikeys/${k.id}`)); loadKeys() } }
async function downloadBackup() {
  const res = await act(() => api('GET', '/settings/backup', undefined, { raw: true }))
  const blob = await res.blob()
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = (res.headers.get('Content-Disposition') || '').match(/filename="(.+)"/)?.[1] || 'vaslid-backup.tar.gz'
  a.click(); URL.revokeObjectURL(a.href)
}
async function restore() {
  const f = restoreFile.value?.files?.[0]
  if (!f) { toast(t('فایل بکاپ را انتخاب کنید'), 'error'); return }
  if (!(await confirmBox(t('همه اطلاعات فعلی پنل با اطلاعات فایل بکاپ جایگزین می‌شود (یک نسخه پشتیبان خودکار از وضعیت فعلی گرفته می‌شود) و پنل ریستارت می‌شود. ادامه می‌دهید؟')))) return
  const fd = new FormData(); fd.append('file', f)
  await act(() => api('POST', '/settings/restore', fd), t('بازیابی انجام شد؛ پنل در حال راه‌اندازی مجدد است'))
  setTimeout(() => location.reload(), 5000)
}
async function restart() {
  if (!(await confirmBox(t('پنل برای چند لحظه ریستارت شود؟')))) return
  await act(() => post('/settings/restart'), t('پنل در حال ریستارت است…'))
  setTimeout(() => location.reload(), 5000)
}
const panelKey = ref(null)
const pk = ref({ lines: [], running: false, done: null })
get('/settings/panel-ssh-key').then((r) => { panelKey.value = r }).catch(() => {})
// Hetzner Cloud read-only token (Floating IP discovery); never shown again
const hz = ref({ configured: false, token: '', msg: '' })
get('/settings/hetzner').then((r) => { hz.value.configured = r.configured }).catch(() => {})
async function saveHetzner(remove) {
  const r = await act(() => put('/settings/hetzner', { token: remove ? '' : hz.value.token }), t('ذخیره شد'))
  hz.value = { configured: r.configured, token: '', msg: '' }
}
async function rotatePanelKey() {
  if (!(await confirmBox(t('کلید جدید روی همه نودهایی که با کلید پنل مدیریت می‌شوند جایگزین می‌شود.'), false))) return
  pk.value = { lines: [], running: true, done: null }
  try {
    const r = await post('/settings/panel-ssh-key/rotate')
    streamJob(r.job_id, (l) => pk.value.lines.push(l), (d) => { pk.value.running = false; pk.value.done = d; get('/settings/panel-ssh-key').then((x) => { panelKey.value = x }) })
  } catch (e) { pk.value.running = false; toast(e.message, 'error') }
}
async function migrate() {
  if (!(await confirmBox(t('کل پنل با همه اطلاعات روی سرور مقصد نصب و بازیابی می‌شود. ادامه می‌دهید؟'), false))) return
  const m = mig.value
  m.lines = []; m.done = null; m.running = true
  try {
    const r = await post('/settings/migrate', { host: m.host, port: Number(m.port), username: m.username, password: m.auth_method === 'password' ? m.password : '', private_key: m.auth_method === 'key' ? m.private_key : '', host_key_fingerprint: m.host_key_fingerprint, accept_unverified_host_key: m.accept_unverified })
    streamJob(r.job_id, (l) => m.lines.push(l), (d) => { m.running = false; m.done = d })
  } catch (e) { m.running = false; toast(e.message, 'error') }
}
const certInfo = computed(() => Object.values(st.value?.tls || {}))
</script>

<template>
  <div class="grid" style="grid-template-columns:minmax(200px,240px) 1fr;align-items:start">
    <div class="card stack" style="gap:4px">
      <button v-for="s in sections" :key="s.id" class="ghost" :data-testid="'settings-sec-' + s.id" :class="{ primary: sec === s.id }" style="justify-content:flex-start" @click="sec = s.id">{{ t(s.label) }}</button>
      <div class="muted small" style="margin-top:8px" data-testid="settings-version" v-if="st">{{ st.version.startsWith("v") ? st.version : "v" + st.version }}</div>
    </div>
    <div class="stack" style="gap:14px">
      <template v-if="sec === 'security'">
        <div class="card">
          <h2 style="margin-bottom:10px">{{ t('تغییر رمز عبور') }}</h2>
          <form class="form" @submit.prevent="changePw">
            <label class="f full">{{ t('رمز فعلی') }}<input v-model="pw.current" type="password" class="ltr" autocomplete="current-password" required></label>
            <label class="f">{{ t('رمز جدید') }}<input v-model="pw.new" type="password" class="ltr" minlength="8" autocomplete="new-password" required></label>
            <label class="f">{{ t('تکرار رمز جدید') }}<input v-model="pw.again" type="password" class="ltr" minlength="8" autocomplete="new-password" required></label>
            <div class="full row" style="justify-content:flex-end"><button class="primary">{{ t('تغییر رمز عبور') }}</button></div>
          </form>
        </div>
        <div class="card">
          <h2 style="margin-bottom:10px">{{ t('ورود دو مرحله‌ای') }} (Google Authenticator)</h2>
          <template v-if="!session.admin?.totp_enabled">
            <button v-if="!totp" class="primary" @click="startTotp">{{ t('شروع فعال‌سازی') }}</button>
            <div v-else class="stack">
              <div class="small">{{ toFa(1) }}. {{ t('برنامه Google Authenticator را باز کنید و QR را اسکن کنید یا کلید را دستی وارد کنید') }}</div>
              <QR :text="totp.otpauth_url" />
              <div class="row"><code class="box" style="margin:0">{{ totp.secret }}</code><Copy :text="totp.secret" small /></div>
              <div class="small">{{ toFa(2) }}. {{ t('کد ۶ رقمی برنامه را وارد کنید') }}</div>
              <label class="f">{{ t('رمز عبور') }}<input v-model="totpPass" type="password" class="ltr" data-testid="totp-password" autocomplete="current-password"></label>
              <div class="row"><input v-model="totpCode" class="ltr" inputmode="numeric" maxlength="6" style="max-width:160px"><button class="primary" @click="enableTotp">{{ t('فعال‌سازی') }}</button></div>
            </div>
          </template>
          <div v-else class="stack">
            <div class="alert ok">{{ t('ورود دو مرحله‌ای فعال است') }}</div>
            <div class="form">
              <label class="f">{{ t('رمز عبور') }}<input v-model="totpOff.password" type="password" class="ltr"></label>
              <label class="f">{{ t('کد دو مرحله‌ای') }}<input v-model="totpOff.code" class="ltr" maxlength="6"></label>
            </div>
            <div><button class="danger" @click="disableTotp">{{ t('غیرفعال کردن') }}</button></div>
          </div>
        </div>
        <div class="card" v-if="can('settings')">
          <h2 style="margin-bottom:10px">{{ t('مدیریت ادمین‌ها') }}</h2>
          <div v-for="a in admins.admins" :key="a.id" style="border-bottom:1px solid var(--line);padding:8px 0">
            <div class="row between"><b>{{ a.username }}</b><span class="badge" v-if="a.is_owner">{{ t('ادمین اصلی') }}</span><span class="muted small" v-if="a.last_login_at">{{ toFa(formatJalali(a.last_login_at, true)) }}</span></div>
            <template v-if="!a.is_owner && session.admin?.is_owner">
              <div class="row" style="margin:6px 0"><span v-for="p in admins.permissions" :key="p" class="chip" :class="{ on: a.permissions.includes(p) }" @click="togglePerm(a.permissions, p)">{{ t(permLabel[p]) }}</span></div>
              <div class="row"><input v-model="a._pw" type="password" class="ltr" :placeholder="t('رمز جدید (اختیاری)')" style="max-width:220px"><button class="sm" @click="updateAdmin(a)">{{ t('ذخیره') }}</button><button class="sm danger" @click="delAdmin(a)">{{ t('حذف') }}</button></div>
            </template>
          </div>
          <template v-if="session.admin?.is_owner">
            <h3 style="margin:12px 0 8px">{{ t('افزودن ادمین') }}</h3>
            <div class="form">
              <label class="f">{{ t('نام کاربری') }}<input v-model.trim="newAdmin.username" class="ltr"></label>
              <label class="f">{{ t('رمز عبور') }}<input v-model="newAdmin.password" type="password" class="ltr" minlength="8"></label>
              <div class="full">
                <div class="small" style="margin-bottom:4px">{{ t('دسترسی‌ها (یک، چند یا همه)') }}</div>
                <div class="row">
                  <span v-for="p in admins.permissions" :key="p" class="chip" :class="{ on: newAdmin.permissions.includes(p) }" @click="togglePerm(newAdmin.permissions, p)">{{ t(permLabel[p]) }}</span>
                  <button class="sm" @click="newAdmin.permissions = [...admins.permissions]">{{ t('همه') }}</button>
                </div>
              </div>
              <div class="full row" style="justify-content:flex-end"><button class="primary" @click="addAdmin">{{ t('افزودن') }}</button></div>
            </div>
          </template>
        </div>
      </template>

      <template v-if="sec === 'address' && st">
        <div class="card">
          <h2 style="margin-bottom:10px">{{ t('آدرس پنل و لینک اشتراک') }}</h2>
          <div class="form">
            <label class="f">{{ t('دامنه پنل') }}<input v-model.trim="st.settings.panel_domain" class="ltr" placeholder="panel.example.com"></label>
            <label class="f">{{ t('مسیر مدیریت پنل') }}<input v-model.trim="st.settings.panel_path" class="ltr" placeholder="/secret-path/"><span class="hint">{{ t('آدرس ورود: https://دامنه + این مسیر') }}</span></label>
            <label class="f">{{ t('دامنه لینک اشتراک (اختیاری)') }}<input v-model.trim="st.settings.sub_domain" class="ltr" placeholder="sub.example.com"><span class="hint">{{ t('می‌تواند دامنه دیگری باشد ولی باید به IP همین سرور پنل اشاره کند') }} ({{ st.panel_public_ip || '?' }})</span></label>
            <label class="f">{{ t('مسیر لینک اشتراک') }}<input v-model.trim="st.settings.sub_path" class="ltr" placeholder="/sub"></label>
            <label class="f">{{ t('نام سرور (متغیر نام نمایشی)') }}<input data-testid="set-server-name" v-model="st.settings.server_name"></label>
            <label class="f">{{ t('DNS کاربران VPN') }}<input v-model.trim="st.settings.vpn_dns" class="ltr" placeholder="1.1.1.1,8.8.8.8"></label>
            <label class="f">{{ t('دامنه پیش‌فرض محدودیت سرعت برای کاربران جدید') }}
              <select data-testid="set-speed-scope" v-model="st.settings.speed_limit_scope">
                <option value="node">{{ t('مستقل در هر نود') }}</option>
                <option value="total">{{ t('مجموع مشترک بین نودها') }}</option>
              </select>
              <span class="hint">{{ t('«مجموع مشترک»: یک سقف برای همه نودها، IPها، پروتکل‌ها و دستگاه‌های کاربر که بین نودهای فعال تقسیم می‌شود. هر کاربر دامنه خودش را دارد (فرم کاربر)؛ این گزینه فقط کاربران جدید را تعیین می‌کند.') }}</span></label>
            <label class="f">{{ t('نمایش IP اختصاصی در صفحه اشتراک') }}
              <select data-testid="set-sub-show-ip" v-model="st.settings.sub_show_dedicated_ip"><option value="1">{{ t('نمایش به همان کاربر') }}</option><option value="0">{{ t('عدم نمایش') }}</option></select></label>
            <label class="f">{{ t('اجازه پیکربندی‌های ناامن Xray در برنامه') }}
              <select data-testid="set-app-insecure" v-model="st.settings.app_allow_insecure"><option value="0">{{ t('خیر (پیشنهادی)') }}</option><option value="1">{{ t('بله') }}</option></select>
              <span class="hint">{{ t('برنامه Vaslid VPN به‌طور پیش‌فرض اتصال بدون رمزنگاری یا TLS بدون بررسی گواهی را استفاده نمی‌کند. لینک‌های اشتراک برای کلاینت‌های دیگر تغییری نمی‌کند.') }}</span></label>
            <label class="f">{{ t('حذف خودکار دستگاه‌های بدون فعالیت (روز)') }}
              <input data-testid="set-device-expiry" v-model.trim="st.settings.device_expiry_days" type="number" min="0" max="3650" class="ltr" placeholder="0">
              <span class="hint">{{ t('۰ = هرگز. دستگاهی که در این مدت لینک اشتراک را باز نکرده حذف می‌شود و جای آن در سقف دستگاه آزاد می‌شود.') }}</span></label>
            <label class="f full" data-testid="set-proxy-header">{{ t('پراکسی/CDN مورد اعتماد Xray (WebSocket)') }}
              <span class="row" style="gap:6px"><input v-model.trim="st.settings.xray_proxy_header" class="ltr" :placeholder="t('خالی = به هیچ هدر X-Forwarded-For اعتماد نشود (امن، پیش‌فرض)')" autocomplete="off" spellcheck="false">
                <button type="button" class="sm" @click="st.settings.xray_proxy_header = 'X-Vaslid-' + Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('')">{{ t('ساخت نام تصادفی') }}</button></span>
              <span class="hint">{{ t('فقط وقتی کاربران از طریق CDN یا پراکسی معکوس به WebSocket وصل می‌شوند: پراکسی شما باید این هدر مخفی را همراه IP واقعی کاربر بفرستد. Xray آدرس واقعی را فقط از درخواست‌هایی می‌پذیرد که این هدر را دارند؛ هدر X-Forwarded-For جعلی از کلاینت‌ها نادیده گرفته می‌شود. نام را مثل رمز نگه دارید.') }}</span></label>
            <label class="f">{{ t('ایمیل Let\'s Encrypt (اختیاری)') }}<input v-model.trim="st.settings.acme_email" class="ltr"></label>
            <label class="f">{{ t('شناسایی کشور و ارائه‌دهنده IP نودها') }}<select v-model="st.settings.geoip_enabled"><option value="1">{{ t('فعال') }} (ipwho.is, ipapi.co)</option><option value="0">{{ t('غیرفعال') }}</option></select></label>
            <div class="full row" style="justify-content:flex-end"><button class="primary" data-testid="set-address-save" @click="saveAddress">{{ t('ذخیره') }}</button></div>
          </div>
        </div>
        <div class="card">
          <h2 style="margin-bottom:10px">{{ t('گواهی SSL') }}</h2>
          <div class="row"><input v-model.trim="sslDomain" class="ltr" style="max-width:320px" placeholder="panel.example.com">
            <select style="width:auto"><option>{{ t('گواهی رایگان') }} (Let's Encrypt)</option></select>
            <button class="primary" :disabled="sslBusy" @click="obtainSSL">{{ sslBusy ? '…' : t('گرفتن گواهی') }}</button></div>
          <div class="muted small" style="margin-top:6px">{{ t('گواهی به‌صورت خودکار ۳۰ روز قبل از انقضا تمدید می‌شود. پورت 80 باید باز باشد.') }}</div>
          <div v-for="c in certInfo" :key="c.domain" class="alert" :class="c.issued ? 'ok' : 'bad'" style="margin-top:8px">
            <b class="ltr">{{ c.domain }}</b>: {{ c.issued ? t('معتبر تا') + ' ' + toFa(formatJalali(c.not_after)) + ' (' + c.issuer + ')' : t('صادر نشده') }}
            <div class="small ltr" v-if="c.error">{{ c.error }}</div>
          </div>
        </div>
      </template>

      <div class="card" v-if="sec === 'apikeys'">
        <h2 style="margin-bottom:10px">{{ t('کلید API') }}</h2>
        <div class="muted small" style="margin-bottom:8px">{{ t('کلید API همه دسترسی‌های ادمین اصلی را دارد. هدر: Authorization: Bearer KEY') }}</div>
        <div class="row"><input v-model.trim="keyName" :placeholder="t('نام دلخواه')" style="max-width:260px"><button class="primary" :disabled="!keyName || !session.admin?.is_owner" @click="createKey">{{ t('ساخت کلید') }}</button></div>
        <div v-if="newKey" class="alert ok" style="margin-top:10px">{{ t('این کلید فقط یک بار نمایش داده می‌شود') }}<code class="box">{{ newKey }}</code><Copy :text="newKey" small /></div>
        <table class="t" style="margin-top:10px"><tbody>
          <tr v-for="k in keys" :key="k.id"><td><b>{{ k.name }}</b></td><td class="ltr mono">{{ k.prefix }}…</td><td class="small muted">{{ toFa(formatJalali(k.created_at)) }}</td><td><button class="sm danger" v-if="session.admin?.is_owner" @click="delKey(k)">{{ t('حذف') }}</button></td></tr>
          <tr v-if="!keys.length"><td class="empty">—</td></tr>
        </tbody></table>
      </div>

      <div class="card" v-if="sec === 'backup'">
        <h2 style="margin-bottom:10px">{{ t('بکاپ و بازیابی') }}</h2>
        <p class="small">{{ t('فایل بکاپ شامل کل دیتابیس (کاربران، هاست‌ها، نودها، هسته‌ها، گروه‌ها و تنظیمات)، کلید رمزنگاری اسرار و گواهی‌های اتصال نودهاست. آن را مانند رمز عبور محرمانه نگه دارید.') }}</p>
        <button class="primary" @click="downloadBackup">⬇ {{ t('دانلود بکاپ') }}</button>
      </div>

      <div class="card" v-if="sec === 'security' && panelKey">
        <h2 style="margin-bottom:10px">{{ t('کلید SSH پنل') }}</h2>
        <p class="small muted">{{ t('این خط را یک بار در /root/.ssh/authorized_keys سرور نود قرار دهید (فقط از IP پنل قابل استفاده است):') }}</p>
        <pre class="box ltr" style="white-space:pre-wrap;word-break:break-all">{{ panelKey.authorized_line }}</pre>
        <div class="row"><Copy :text="panelKey.authorized_line" small /><span class="small ltr">{{ panelKey.fingerprint }}</span>
          <button v-if="session.admin?.is_owner" :disabled="pk.running" data-testid="panel-key-rotate" @click="rotatePanelKey">🔁 {{ t('تعویض کلید SSH پنل') }}</button></div>
        <div class="small muted">{{ t('کلید جدید روی همه نودهایی که با کلید پنل مدیریت می‌شوند جایگزین می‌شود.') }}</div>
        <pre class="box term" v-if="pk.lines.length">{{ pk.lines.join('\n') }}</pre>
        <div v-if="pk.done" class="alert" :class="pk.done.status === 'success' ? 'ok' : 'bad'">{{ pk.done.status === 'success' ? '✔ ' + t('تمام شد') : '✖ ' + pk.done.error }}</div>
      </div>

      <div class="card" v-if="sec === 'security'" data-testid="hetzner-card">
        <h2 style="margin-bottom:10px">{{ t('توکن Hetzner Cloud (شناسایی Floating IP)') }}</h2>
        <p class="small muted">{{ t('پنل فقط می‌خواند، و فقط سرور خود هر نود Hetzner و Floating IPهای وصل به آن را (نه فهرست کل پروژه). هیچ IPی را وصل، جدا یا حذف نمی‌کند. در کنسول Hetzner یک API token با دسترسی «Read» بسازید. توکن رمزنگاری‌شده ذخیره می‌شود و دوباره نمایش داده نمی‌شود.') }}</p>
        <div class="row"><span class="badge" :class="hz.configured ? 'b-active' : ''">{{ hz.configured ? t('ثبت شده') : t('ثبت نشده') }}</span><span class="small muted">{{ hz.msg }}</span></div>
        <div class="row" v-if="session.admin?.is_owner" style="margin-top:8px">
          <input type="password" v-model="hz.token" autocomplete="off" class="ltr mono" style="max-width:360px" :placeholder="t('توکن جدید')" data-testid="hetzner-token">
          <button class="primary" :disabled="!hz.token" data-testid="hetzner-save" @click="saveHetzner(false)">{{ t('بررسی و ذخیره') }}</button>
          <button class="danger" v-if="hz.configured" @click="saveHetzner(true)">{{ t('حذف') }}</button>
        </div>
        <div class="small muted" v-else>{{ t('فقط مالک پنل می‌تواند توکن را تغییر دهد.') }}</div>
      </div>

      <div class="card" v-if="sec === 'migrate'">
        <h2 style="margin-bottom:10px">{{ t('انتقال به سرور دیگر') }}</h2>
        <p class="small muted">{{ t('پنل از طریق SSH به سرور مقصد (Ubuntu 24.04) وصل می‌شود، خودش را با همه اطلاعات نصب و بازیابی می‌کند. پس از پایان، رکورد DNS دامنه را به IP سرور جدید تغییر دهید.') }}</p>
        <div class="form">
          <label class="f">{{ t('آدرس سرور مقصد') }}<input v-model.trim="mig.host" class="ltr"></label>
          <label class="f">{{ t('پورت SSH') }}<input v-model="mig.port" type="number" class="ltr"></label>
          <label class="f">{{ t('کاربر SSH') }}<input v-model.trim="mig.username" class="ltr"></label>
          <label class="f">{{ t('روش ورود') }}<select v-model="mig.auth_method"><option value="password">{{ t('رمز عبور') }}</option><option value="key">{{ t('کلید خصوصی') }}</option></select></label>
          <label class="f full" v-if="mig.auth_method === 'password'">{{ t('رمز عبور') }}<input v-model="mig.password" type="password" class="ltr"></label>
          <label class="f full" v-else>{{ t('کلید خصوصی') }}<textarea v-model="mig.private_key" class="ltr mono"></textarea></label>
          <label class="f full">{{ t('اثرانگشت کلید میزبان (الزامی)') }}<input v-model.trim="mig.host_key_fingerprint" class="ltr mono" placeholder="SHA256:..." autocomplete="off"></label>
          <label class="full row" style="gap:6px"><input type="checkbox" v-model="mig.accept_unverified"> {{ t('بدون اثرانگشت، اولین کلید میزبان را بپذیر (توصیه نمی‌شود)') }}</label>
          <div class="full row" style="justify-content:flex-end"><button class="primary" :disabled="mig.running || !mig.host" @click="migrate">▶ {{ t('شروع انتقال') }}</button></div>
        </div>
        <pre class="box term" v-if="mig.lines.length || mig.running">{{ mig.lines.join('\n') }}</pre>
        <div v-if="mig.done" class="alert" :class="mig.done.status === 'success' ? 'ok' : 'bad'">{{ mig.done.status === 'success' ? '✔ ' + t('تمام شد') : '✖ ' + mig.done.error }}</div>
      </div>

      <div class="card" v-if="sec === 'danger'">
        <h2 style="margin-bottom:10px">{{ t('کارهای خطرناک') }}</h2>
        <div class="stack">
          <div class="row between"><div><b>{{ t('ریستارت پنل') }}</b><div class="muted small">{{ t('کل پنل برای چند لحظه ریستارت می‌شود؛ اتصال کاربران روی نودها قطع نمی‌شود.') }}</div></div><button class="danger" @click="restart">{{ t('ریستارت پنل') }}</button></div>
          <div class="sep"></div>
          <div><b>{{ t('بازیابی از فایل بکاپ') }}</b><div class="muted small">{{ t('اطلاعات فایل بکاپ جایگزین اطلاعات فعلی پنل می‌شود.') }}</div></div>
          <div class="row"><input type="file" ref="restoreFile" accept=".gz,.tar.gz,application/gzip" style="max-width:320px"><button class="danger solid" @click="restore">{{ t('بازیابی') }}</button></div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
@media (max-width: 900px) { .grid[style] { grid-template-columns: 1fr !important; } }
</style>
