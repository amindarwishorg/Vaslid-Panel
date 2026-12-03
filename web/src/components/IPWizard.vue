<script setup>
// Automatic Core & Host creation for one IP (docs/ip-pool.md §7): who may
// use the IP, which protocols/variants, which group; runs as a job on the
// panel with real progress and a result per core.
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { get, post, streamJob } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import Modal from './Modal.vue'
import UserPicker from './UserPicker.vue'

const props = defineProps({ nodeId: Number, ip: Object, names: Object, accessSupported: Boolean, endpoint: Boolean, ipCores: Boolean })
const emit = defineEmits(['close', 'done'])
const main = props.ip.kind === 'primary'
// v1.2.0 model: the main IP is an independent IP (its own access mode)
const mainFixed = main && !props.endpoint
const opts = ref({ xray: [], shadowsocks: [], default_reality_sni: 'www.apple.com' })
const groups = ref([]), gq = ref('')
const inService = props.ip.status === 'assigned'
const f = ref({
  access: mainFixed ? 'keep' : inService ? 'keep' : 'dedicated',
  users: props.ip.access === 'selected' ? [...props.ip.user_ids] : props.ip.owner_user_id ? [props.ip.owner_user_id] : [],
  xray: [], ss: [], hysteria2: false, wireguard: false, ikev2: false, ipsec: false, l2tp: false,
  group: 0, reality_sni: '',
})
const step = ref(1), lines = ref([]), result = ref(null), running = ref(false), err = ref('')
let stop = null
onMounted(async () => {
  opts.value = await get('/ip-wizard/options')
  f.value.reality_sni = opts.value.default_reality_sni
  groups.value = (await get('/groups')).groups
})
onBeforeUnmount(() => stop && stop())
const label = (v) => v.protocol.toUpperCase() + ' + ' + { tcp: 'TCP', ws: 'WebSocket', grpc: 'gRPC' }[v.transport] + ' + ' + { tls: 'TLS', reality: 'REALITY', none: t('بدون TLS') }[v.security]
const hasDomain = computed(() => !!props.ip.domain || main)
const recentGroups = computed(() => {
  const all = [...groups.value].sort((a, b) => b.id - a.id)
  const q = gq.value.trim().toLowerCase()
  return q ? all.filter((g) => g.name.toLowerCase().includes(q)).slice(0, 20) : all.slice(0, 5)
})
const toggleIn = (arr, v) => { const i = arr.indexOf(v); i >= 0 ? arr.splice(i, 1) : arr.push(v) }
const nothing = computed(() => !f.value.xray.length && !f.value.ss.length && !['hysteria2', 'wireguard', 'ikev2', 'ipsec', 'l2tp'].some((k) => f.value[k]))
// why a protocol cannot be created on this IP ('' = it can)
const ipsecWhy = computed(() => !main && !props.ipCores ? t('ایجنت این نود هسته IPsec مستقل برای هر IP ندارد؛ نود را به v1.2.0 آپدیت کنید') : '')
const xrayWhy = (v) => v.needs_domain && !hasDomain.value ? t('TLS به دامنه این IP نیاز دارد') : ''
// "select all": every combination valid on this IP (no TLS without a domain,
// no transport without encryption, no IPsec on an agent without IP cores)
function selectAllValid() {
  f.value.xray = opts.value.xray.filter((v) => !v.insecure && !xrayWhy(v)).map((v) => v.id)
  f.value.ss = [...opts.value.shadowsocks]
  f.value.hysteria2 = f.value.wireguard = true
  f.value.ikev2 = f.value.ipsec = f.value.l2tp = !ipsecWhy.value
}
function check() {
  const a = f.value.access
  if (a === 'dedicated' && f.value.users.length !== 1) return t('برای IP اختصاصی دقیقاً یک کاربر انتخاب کنید')
  if (a === 'selected' && !f.value.users.length) return t('حداقل یک کاربر انتخاب کنید')
  if (a !== 'keep' && a !== 'dedicated' && !props.accessSupported) return t('ایجنت این نود از IP اشتراکی/عمومی پشتیبانی نمی‌کند؛ ابتدا نود را به v1.1.0 آپدیت کنید')
  if (nothing.value) return t('حداقل یک پروتکل انتخاب کنید')
  return ''
}
async function run() {
  err.value = check()
  if (err.value) return
  const x = f.value
  const body = { access: x.access, user_ids: x.access === 'public' || x.access === 'keep' ? [] : x.users, xray: x.xray, shadowsocks: x.ss,
    hysteria2: x.hysteria2, wireguard: x.wireguard, ikev2: x.ikev2, ipsec: x.ipsec, l2tp: x.l2tp, group_id: Number(x.group) || 0, reality_sni: x.reality_sni }
  try {
    const r = await post(`/nodes/${props.nodeId}/ips/${props.ip.id}/provision`, body)
    step.value = 3; running.value = true; lines.value = []
    stop = streamJob(r.job, (l) => {
      if (l.startsWith('RESULT ')) { try { result.value = JSON.parse(l.slice(7)) } catch { /* partial */ } return }
      lines.value.push(l)
    }, () => { running.value = false; emit('done') })
  } catch (e) { err.value = e.message }
}
const badge = (s) => ({ ok: 'b-online', warn: 'b-pending', error: 'b-offline', skipped: 'b-pending', pending: 'b-pending' }[s] || '')
const stLabel = (s) => t({ ok: 'اجرا شد', warn: 'اجرا شد، در دسترس نیست', error: 'خطا', skipped: 'رد شد', pending: 'در انتظار نود' }[s] || s)
</script>
<template>
  <Modal :title="t('ایجاد خودکار Coreها') + ' — ' + ip.public_ip" size="wide" data-testid="ip-wizard" @close="emit('close')">
    <div v-if="step === 1" class="stack" style="gap:10px">
      <div class="small muted">{{ t('مرحله ۱ از ۲: چه کسانی از این IP استفاده کنند؟') }}</div>
      <div v-if="mainFixed" class="alert small">{{ t('IP اصلی نود همیشه عمومی است (ترافیک کاربران اشتراکی از آن خارج می‌شود). هسته‌ها به‌صورت مشترک ساخته می‌شوند؛ دسترسی را با گروه هاست‌ها تعیین کنید.') }}</div>
      <template v-else>
        <div v-if="main" class="hint small" data-testid="wz-main-hint">{{ t('IP اصلی نود: حالت دسترسی فقط هسته‌های این IP را محدود می‌کند؛ مدیریت نود (SSH، ایجنت، گواهی) همیشه برقرار می‌ماند.') }}</div>
        <div class="row" style="gap:12px;flex-wrap:wrap" data-testid="wz-access">
          <label v-if="inService" class="row" style="gap:4px"><input type="radio" value="keep" v-model="f.access"> {{ t('حفظ دسترسی فعلی') }}</label>
          <label class="row" style="gap:4px"><input type="radio" value="dedicated" v-model="f.access" data-testid="wz-dedicated"> {{ t('اختصاصی (یک کاربر)') }}</label>
          <label class="row" style="gap:4px"><input type="radio" value="selected" v-model="f.access" data-testid="wz-selected"> {{ t('اشتراکی برای کاربران منتخب') }}</label>
          <label class="row" style="gap:4px"><input type="radio" value="public" v-model="f.access" data-testid="wz-public"> {{ t('عمومی (همه کاربران مجاز)') }}</label>
        </div>
        <div class="hint small">{{ { keep: t('دسترسی فعلی IP تغییر نمی‌کند.'), dedicated: endpoint ? t('فقط همین کاربر از این IP استفاده می‌کند؛ اتصال‌های او به این IP از همین IP خارج می‌شوند و دسترسی او به IPهای دیگر حفظ می‌شود.') : t('فقط همین کاربر از IP استفاده می‌کند و همه ترافیک او روی این نود از همین IP خارج می‌شود.'), selected: t('فقط کاربران انتخاب‌شده از این IP استفاده می‌کنند؛ هر کس از طریق این IP وصل شود از همین IP خارج می‌شود.'), public: endpoint ? t('همه کاربرانی که به هاست‌های این IP دسترسی دارند (صاحبان IP اختصاصی هم) از طریق این IP وصل و از همین IP خارج می‌شوند.') : t('همه کاربرانی که به هاست‌های این IP دسترسی دارند (به‌جز صاحبان IP اختصاصی همین نود) از این IP خارج می‌شوند.') }[f.access] }}</div>
        <UserPicker v-if="f.access === 'dedicated' || f.access === 'selected'" v-model="f.users" :names="names" :single="f.access === 'dedicated'" />
      </template>
      <div class="small muted" style="margin-top:6px">{{ t('گروه هاست‌ها') }}</div>
      <div class="row" style="gap:6px;flex-wrap:wrap" data-testid="wz-group">
        <input v-model="gq" :placeholder="t('جستجوی گروه')" style="max-width:200px">
        <span class="chip" :class="{ on: !f.group }" @click="f.group = 0">{{ t('بدون گروه (غیرقابل استفاده)') }}</span>
        <span v-for="g in recentGroups" :key="g.id" class="chip" :class="{ on: f.group === g.id }" @click="f.group = g.id" data-testid="wz-group-chip">{{ g.name }}</span>
      </div>
      <div class="hint small" v-if="!f.group">{{ t('بدون گروه: هاست‌ها ساخته می‌شوند اما در اشتراک هیچ کاربری نمایش داده نمی‌شوند تا گروه یا حالت عمومی تعیین شود.') }}</div>
      <div class="hint small" v-else>{{ t('انتخاب گروه مالکیت IP را تغییر نمی‌دهد: هاست‌های این IP فقط برای کاربران مجاز همین IP نمایش داده می‌شوند.') }}</div>
    </div>
    <div v-else-if="step === 2" class="stack" style="gap:10px">
      <div class="row between"><span class="small muted">{{ t('مرحله ۲ از ۲: پروتکل‌ها') }}</span>
        <span class="row" style="gap:4px"><button type="button" class="sm" data-testid="wz-all" @click="selectAllValid">{{ t('انتخاب همه ترکیب‌های معتبر') }}</button>
          <button type="button" class="sm" @click="f.xray = []; f.ss = []; f.hysteria2 = f.wireguard = f.ikev2 = f.ipsec = f.l2tp = false">{{ t('هیچ') }}</button></span></div>
      <div class="alert small" v-if="!hasDomain">{{ t('این IP دامنه ندارد: ترکیب‌های TLS غیرفعال‌اند. برای TLS معتبر ابتدا دامنه IP را (رکورد A مستقیم، DNS only) ثبت کنید.') }}</div>
      <div><b>Xray</b> <button type="button" class="sm" @click="f.xray = opts.xray.filter((v) => !v.insecure && (hasDomain || !v.needs_domain)).map((v) => v.id)">{{ t('همه ترکیب‌های امن') }}</button>
        <button type="button" class="sm" @click="f.xray = []">{{ t('هیچ') }}</button></div>
      <div class="grid" style="grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:4px" data-testid="wz-xray">
        <label v-for="v in opts.xray" :key="v.id" class="row small" style="gap:4px" :class="{ muted: v.needs_domain && !hasDomain }">
          <input type="checkbox" :disabled="v.needs_domain && !hasDomain" :checked="f.xray.includes(v.id)" @change="toggleIn(f.xray, v.id)" :data-testid="'wz-x-' + v.id">
          <span class="ltr">{{ label(v) }}</span><span v-if="v.insecure" class="badge b-offline">{{ t('بدون رمزنگاری انتقال') }}</span>
          <span v-if="xrayWhy(v)" class="muted small" data-testid="wz-why">({{ xrayWhy(v) }})</span>
        </label>
      </div>
      <label class="f" style="max-width:320px" v-if="f.xray.some((x) => x.includes('reality'))">{{ t('SNI سایت پوششی REALITY') }}<input v-model.trim="f.reality_sni" class="ltr"></label>
      <div><b>Shadowsocks</b></div>
      <div class="row" style="gap:10px;flex-wrap:wrap">
        <label v-for="m in opts.shadowsocks" :key="m" class="row small" style="gap:4px"><input type="checkbox" :checked="f.ss.includes(m)" @change="toggleIn(f.ss, m)"> <span class="ltr">{{ m }}</span></label>
      </div>
      <div><b>{{ t('سایر پروتکل‌ها') }}</b></div>
      <div class="row" style="gap:12px;flex-wrap:wrap" data-testid="wz-others">
        <label class="row" style="gap:4px"><input type="checkbox" v-model="f.hysteria2" data-testid="wz-hy2"> Hysteria2</label>
        <label class="row" style="gap:4px"><input type="checkbox" v-model="f.wireguard" data-testid="wz-wg"> WireGuard</label>
        <label class="row" style="gap:4px" :class="{ muted: ipsecWhy }"><input type="checkbox" v-model="f.ikev2" :disabled="!!ipsecWhy" data-testid="wz-ikev2"> IKEv2</label>
        <label class="row" style="gap:4px" :class="{ muted: ipsecWhy }"><input type="checkbox" v-model="f.ipsec" :disabled="!!ipsecWhy" data-testid="wz-xauth"> IPsec XAuth</label>
        <label class="row" style="gap:4px" :class="{ muted: ipsecWhy }"><input type="checkbox" v-model="f.l2tp" :disabled="!!ipsecWhy" data-testid="wz-l2tp"> L2TP/IPsec</label>
      </div>
      <div class="hint small bad-text" v-if="ipsecWhy" data-testid="wz-ipsec-why">{{ ipsecWhy }}</div>
      <div class="hint small" v-else>{{ t('IKEv2، XAuth و L2TP برای این IP هسته مستقل می‌گیرند (شناسه سرور = دامنه همین IP، گواهی و PSK جدا). XAuth و L2TP روی یک IP یک PSK مشترک دارند (محدودیت IKEv1)؛ IPهای مختلف PSK مستقل دارند.') }}</div>
      <div class="hint small" v-if="f.ikev2 && !ip.domain">{{ t('بدون دامنه، IKEv2 گواهی خودامضا می‌گیرد که گوشی‌ها بدون نصب گواهی نمی‌پذیرند؛ برای IKEv2 روی این IP دامنه تعریف کنید.') }}</div>
    </div>
    <div v-else class="stack" style="gap:8px" data-testid="wz-progress">
      <div class="small muted">{{ running ? t('در حال اجرا…') : t('پایان عملیات') }}</div>
      <pre class="ltr small" style="max-height:260px;overflow:auto;white-space:pre-wrap;background:var(--bg2,rgba(0,0,0,.04));padding:8px;border-radius:8px" data-testid="wz-log">{{ lines.join('\n') }}</pre>
      <table class="table small" v-if="result" data-testid="wz-result">
        <thead><tr><th>{{ t('مورد') }}</th><th>{{ t('هسته') }}</th><th>{{ t('هاست') }}</th><th>{{ t('نتیجه') }}</th></tr></thead>
        <tbody><tr v-for="it in result" :key="it.key">
          <td class="ltr">{{ it.key }}</td><td>{{ it.core || '—' }} <span class="muted" v-if="it.core">({{ it.created ? t('جدید') : t('موجود') }})</span></td>
          <td>{{ it.hosts ? it.hosts.length : 0 }}</td>
          <td><span class="badge" :class="badge(it.status)">{{ stLabel(it.status) }}</span><div class="small bad-text" v-if="it.error">{{ it.error }}</div>
            <div class="small muted ltr" v-for="c in it.checks || []" :key="c">{{ c }}</div></td>
        </tr></tbody>
      </table>
    </div>
    <div class="alert bad" v-if="err" data-testid="wz-error">{{ err }}</div>
    <template #footer>
      <button @click="emit('close')">{{ step === 3 ? t('بستن') : t('انصراف') }}</button>
      <button v-if="step === 2" @click="step = 1">{{ t('قبلی') }}</button>
      <button v-if="step === 1" class="primary" data-testid="wz-next" @click="step = 2">{{ t('بعدی') }}</button>
      <button v-if="step === 2" class="primary" data-testid="wz-run" @click="run">{{ t('ایجاد Coreها و Hostها') }}</button>
    </template>
  </Modal>
</template>
