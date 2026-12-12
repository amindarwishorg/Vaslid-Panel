<script setup>
import Icon from '../components/Icon.vue'
// status levels of a host (v1.2.0, §21): each from its own evidence
const LEVELS = [['configured', 'پیکربندی‌شده'], ['listening', 'در حال گوش دادن'], ['reachable', 'قابل دسترس'], ['authenticated', 'احراز هویت شده'], ['traffic_verified', 'ترافیک تأییدشده']]
import { ref, computed, onMounted } from 'vue'
import { get, post, put, del, act, confirmBox, copyText } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa } from '../lib/format.js'
import Modal from '../components/Modal.vue'
import Switch from '../components/Switch.vue'

const protos = ['vless', 'vmess', 'trojan', 'shadowsocks', 'ikev2', 'ipsec', 'l2tp', 'hysteria2', 'wireguard']
const xrayProtos = ['vless', 'vmess', 'trojan', 'shadowsocks']
const data = ref({ hosts: [], counts: {} })
const cores = ref([])
const nodes = ref([])
const meta = ref({ fingerprints: [], remark_variables: [] })
const tab = ref('')
const access = ref('') // filter: '', public, groups, ungrouped
const groups = ref([])
const form = ref(null)
const err = ref('')
const nodeF = ref(''), q = ref('')
// bulk access (v1.1.0): one result per host
const picked = ref([]), bulkMode = ref('add_group'), bulkGroup = ref(0), bulkRes = ref(null)
const togglePick = (id) => { const i = picked.value.indexOf(id); i >= 0 ? picked.value.splice(i, 1) : picked.value.push(id) }
async function bulkApply() {
  const needsGroup = ['add_group', 'set_group', 'remove_group'].includes(bulkMode.value)
  if (needsGroup && !bulkGroup.value) { bulkRes.value = { error: t('گروه را انتخاب کنید') }; return }
  try {
    const r = await post('/hosts/bulk-access', { ids: picked.value, mode: bulkMode.value, group_id: Number(bulkGroup.value) || 0 })
    const bad = r.results.filter((x) => !x.ok)
    bulkRes.value = { ok: r.results.length - bad.length, bad }
    picked.value = []; load()
  } catch (e) { bulkRes.value = { error: e.message } }
}

async function load() {
  data.value = await get('/hosts')
  cores.value = (await get('/cores')).cores
  nodes.value = await get('/nodes')
  try { groups.value = (await get('/groups')).groups } catch { groups.value = [] }
}
onMounted(async () => { meta.value = await get('/meta'); load() })

const shown = computed(() => data.value.hosts.filter((h) => (!tab.value || h.protocol === tab.value) && (!access.value || h.access === access.value) &&
  (!nodeF.value || String(h.node_id) === String(nodeF.value)) && (!q.value || (h.remark + ' ' + h.address).toLowerCase().includes(q.value.toLowerCase()))))
const accessCount = (a) => data.value.hosts.filter((h) => h.access === a).length
const stateLabel = (s) => t({ ready: 'آماده', pending: 'در انتظار', error: 'خطا', disabled: 'غیرفعال' }[s] || s)
const stateClass = (s) => ({ ready: 'b-online', pending: 'b-pending', error: 'b-offline', disabled: 'b-offline' }[s] || '')
const accessLabel = (h) => h.access === 'public' ? t('عمومی (همه کاربران مجاز)') : h.access === 'groups' ? t('گروه‌ها') + ': ' + h.group_ids.map((g) => groups.value.find((x) => x.id === g)?.name || g).join('، ') : t('بدون گروه (برای هیچ کاربری قابل استفاده نیست)')
const total = computed(() => data.value.hosts.length)
const coreById = (id) => cores.value.find((c) => c.id === id)
const nodeById = (id) => nodes.value.find((n) => n.id === id)
const inboundById = (id) => { for (const c of cores.value) for (const ib of c.inbounds || []) if (ib.id === id) return ib; return null }
const hostPort = (h) => { if (h.port) return h.port; const ib = h.inbound_id && inboundById(h.inbound_id); if (ib) return ib.port; return { ikev2: 500, ipsec: 500, l2tp: 1701 }[h.protocol] || (coreById(h.core_id)?.config?.port ?? '') }

function blank(p = 'vless') {
  return { id: 0, remark: '{USERNAME} - {PROTOCOL} - {NODE_NAME}', address: '', protocol: p, core_id: null, inbound_id: null, node_id: null, port: null, sni: '', alpn: '',
    fingerprint: '', path: '', host_header: '', security: '', allow_insecure: false, fragment_enabled: false, fragment_length: '40-60', fragment_interval: '10-20', fragment_packets: 'tlshello',
    public: false, group_ids: [], disabled: false, access: 'ungrouped' }
}
function open(h) {
  err.value = ''
  form.value = h ? { ...h, port: h.port ?? null, group_ids: [...(h.group_ids || [])], access: h.access || (h.public ? 'public' : h.group_ids?.length ? 'groups' : 'ungrouped') } : blank(tab.value || 'vless')
}
function toggleGroup(id) {
  const g = form.value.group_ids
  const i = g.indexOf(id)
  if (i >= 0) g.splice(i, 1); else g.push(id)
}
const isXray = computed(() => form.value && xrayProtos.includes(form.value.protocol))
const xrayInbounds = computed(() => {
  const out = []
  for (const c of cores.value.filter((c) => c.protocol === 'xray')) for (const ib of c.inbounds || []) if (ib.protocol === form.value?.protocol) out.push({ ...ib, core: c })
  return out
})
const protoCores = computed(() => cores.value.filter((c) => c.protocol === form.value?.protocol))
const selectedInbound = computed(() => form.value?.inbound_id && inboundById(form.value.inbound_id))
const formCore = computed(() => form.value && coreById(form.value.core_id))
const coreNodes = computed(() => (formCore.value?.nodes || []).map((n) => nodeById(n.node_id)).filter(Boolean))
function pickInbound(id) {
  const ib = inboundById(id)
  form.value.inbound_id = id
  form.value.core_id = ib ? ib.core_id : null
}
function insertVar(v) { form.value.remark = (form.value.remark || '') + v }
async function save() {
  err.value = ''
  const f = { ...form.value, port: form.value.port ? Number(form.value.port) : null }
  f.public = f.access === 'public'
  f.group_ids = f.access === 'groups' ? f.group_ids : []
  if (f.access === 'groups' && !f.group_ids.length) { err.value = t('حداقل یک گروه انتخاب کنید یا دسترسی را «بدون گروه» بگذارید'); return }
  delete f.access; delete f.state; delete f.state_detail
  if (f.protocol === 'ikev2' || !isXray.value) { f.inbound_id = null }
  try {
    if (f.id) await put(`/hosts/${f.id}`, f); else await post('/hosts', f)
    form.value = null; load()
  } catch (e) { err.value = e.message }
}
async function remove(h) {
  if (!(await confirmBox(t('هاست') + ' «' + h.remark + '» ' + t('حذف شود؟')))) return
  await act(() => del(`/hosts/${h.id}`), t('هاست حذف شد')); load()
}
const checks = ref({})
async function check(h) {
  checks.value[h.id] = { busy: true }
  try { checks.value[h.id] = await post(`/hosts/${h.id}/check`) } catch (e) { checks.value[h.id] = { issues: [e.message] } }
}
const pingClass = (ms) => (ms == null ? 'b-offline' : ms < 150 ? 'b-online' : ms < 400 ? 'b-pending' : 'b-offline')
</script>

<template>
  <div class="stack" style="gap:14px">
    <div class="card">
      <div class="card-h">
        <h2>{{ t('هاست‌ها') }}</h2>
        <button class="primary" data-testid="host-add" @click="open()"><Icon name="plus" />{{ t('افزودن هاست جدید') }}</button>
      </div>
      <div class="tabs">
        <button data-testid="host-tab-all" :class="{ on: tab === '' }" @click="tab = ''">{{ t('همه') }} <span class="n" data-testid="tab-count">{{ toFa(total) }}</span></button>
        <button v-for="p in protos" :key="p" :data-testid="'host-tab-' + p" :class="{ on: tab === p }" @click="tab = p">{{ p.toUpperCase() }} <span class="n" data-testid="tab-count">{{ toFa(data.counts[p] || 0) }}</span></button>
      </div>
      <div class="tabs" data-testid="host-access-tabs">
        <button v-for="a in ['', 'public', 'groups', 'ungrouped']" :key="a" :data-testid="'host-access-' + (a || 'all')" :class="{ on: access === a }" @click="access = a">
          {{ t({ '': 'همه دسترسی‌ها', public: 'عمومی', groups: 'اختصاص‌یافته به گروه', ungrouped: 'بدون گروه' }[a]) }} <span class="n">{{ toFa(a ? accessCount(a) : total) }}</span></button>
      </div>
      <div class="row" style="gap:8px;margin:6px 0;flex-wrap:wrap">
        <input v-model="q" :placeholder="t('جستجو: نام یا آدرس')" style="max-width:240px" data-testid="host-search">
        <select v-model="nodeF" data-testid="host-node-filter"><option value="">{{ t('همه نودها') }}</option><option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option></select>
        <button class="sm" v-if="shown.length" @click="picked = shown.map((h) => h.id)" data-testid="host-pick-all">{{ t('انتخاب همه موارد نمایش‌داده‌شده') }}</button>
      </div>
      <div class="row" style="gap:6px;margin-bottom:8px;flex-wrap:wrap" v-if="picked.length" data-testid="host-bulk">
        <span class="small">{{ toFa(picked.length) }} {{ t('هاست انتخاب شد') }}</span>
        <select v-model="bulkMode" data-testid="host-bulk-mode">
          <option value="add_group">{{ t('افزودن به گروه') }}</option><option value="set_group">{{ t('انتقال به گروه (جایگزینی)') }}</option>
          <option value="remove_group">{{ t('حذف از گروه') }}</option><option value="ungroup">{{ t('بدون گروه (غیرقابل استفاده)') }}</option><option value="public">{{ t('عمومی') }}</option>
        </select>
        <select v-model="bulkGroup" v-if="['add_group', 'set_group', 'remove_group'].includes(bulkMode)" data-testid="host-bulk-group"><option :value="0">{{ t('انتخاب گروه') }}</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select>
        <button class="sm primary" @click="bulkApply" data-testid="host-bulk-apply">{{ t('اعمال') }}</button>
        <button class="sm" @click="picked = []">{{ t('لغو انتخاب') }}</button>
      </div>
      <div class="alert small" v-if="bulkRes" data-testid="host-bulk-result">
        <span v-if="bulkRes.error" class="bad-text">{{ bulkRes.error }}</span>
        <span v-else>{{ t('انجام شد') }}: {{ toFa(bulkRes.ok) }}<span v-for="b in bulkRes.bad" :key="b.id" class="bad-text"> — #{{ b.id }}: {{ b.error }}</span></span>
        <span class="hint"> {{ t('هاست‌های IP اختصاصی/اشتراکی فقط برای کاربران مجاز همان IP نمایش داده می‌شوند، صرف‌نظر از گروه.') }}</span>
        <button class="sm" @click="bulkRes = null" :aria-label="t('بستن')"><Icon name="close" /></button>
      </div>
      <div v-if="!shown.length" class="empty" data-testid="hosts-empty">{{ t('هاستی وجود ندارد. ابتدا نود و هسته بسازید، سپس هاست اضافه کنید.') }}</div>
      <div class="grid auto">
        <div class="card host-card" v-for="h in shown" :key="h.id" data-testid="host-card">
          <div class="row between">
            <span class="row" style="gap:6px"><input type="checkbox" :checked="picked.includes(h.id)" @change="togglePick(h.id)" data-testid="host-pick"><span class="badge" data-testid="host-protocol">{{ h.protocol.toUpperCase() }}</span>
              <span class="badge" data-testid="host-state" :class="stateClass(h.state)" :title="h.state_detail">{{ stateLabel(h.state) }}</span>
              <span class="badge" v-if="h.origin === 'auto'" data-testid="host-auto" :title="h.customized ? t('ویرایش‌شده توسط مدیر؛ همگام‌سازی آن را بازنویسی نمی‌کند') : ''">{{ t('خودکار') }}{{ h.customized ? ' ✎' : '' }}</span>
              <span class="badge" v-if="h.ip_id" data-testid="host-dedicated">{{ t('IP Pool') }}</span></span>
            <span class="badge" data-testid="host-ping" :class="pingClass(h.last_ping_ms)">{{ h.last_ping_ms == null ? '—' : toFa(h.last_ping_ms) + ' ms' }}</span>
          </div>
          <div style="margin:8px 0 2px"><b data-testid="host-remark">{{ h.remark }}</b></div>
          <div class="addr ltr" style="text-align:start" data-testid="host-address">{{ h.address }}:{{ hostPort(h) }}</div>
          <div class="small muted" data-testid="host-node">{{ t('نود') }}: {{ h.node_id ? nodeById(h.node_id)?.name : t('همه نودهای هسته') }} — {{ t('هسته') }}: {{ coreById(h.core_id)?.name }}</div>
          <div class="small" data-testid="host-access" :class="h.access === 'ungrouped' ? 'warn-text' : 'muted'">{{ accessLabel(h) }}</div>
          <div class="small bad-text" v-if="h.state === 'error' && h.state_detail" data-testid="host-state-detail">{{ h.state_detail }}</div>
          <div class="small" v-if="checks[h.id] && !checks[h.id].busy" data-testid="host-check-result" style="margin-top:6px">
            <div :class="checks[h.id].ok ? 'good-text' : 'bad-text'">{{ checks[h.id].ok ? t('بدون مشکل') : t('مشکل پیدا شد') }}
              <span v-if="checks[h.id].security === 'tls'" class="ltr"> — TLS {{ checks[h.id].verified ? '✓ ' + (checks[h.id].issuer || '') : '✗' }}</span></div>
            <div class="row" style="gap:4px;flex-wrap:wrap;margin-top:4px" v-if="checks[h.id].levels" data-testid="host-levels">
              <span v-for="l in LEVELS" :key="l[0]" class="chip small" :data-testid="'lvl-' + l[0]" :data-state="checks[h.id].levels[l[0]]"
                :style="{ color: checks[h.id].levels[l[0]] === 'yes' ? 'var(--good)' : checks[h.id].levels[l[0]] === 'no' ? 'var(--bad)' : 'var(--muted)' }">
                {{ checks[h.id].levels[l[0]] === 'yes' ? '✓' : checks[h.id].levels[l[0]] === 'no' ? '✗' : '?' }} {{ t(l[1]) }}</span>
            </div>
            <ul style="margin:4px 0;padding-inline-start:18px"><li v-for="(i, k) in checks[h.id].issues" :key="k" class="ltr" style="text-align:start">{{ i }}</li>
              <li v-for="(i, k) in checks[h.id].levels?.notes || []" :key="'n' + k" class="ltr muted" style="text-align:start">{{ i }}</li></ul>
          </div>
          <div class="row" style="margin-top:8px">
            <button class="sm" data-testid="host-copy" @click="copyText(h.address)" :title="t('کپی آدرس')"><Icon name="copy" />{{ t('کپی آدرس') }}</button>
            <button class="sm" data-testid="host-check" @click="check(h)" :disabled="checks[h.id]?.busy"><Icon name="search" />{{ t('بررسی اتصال') }}</button>
            <button class="sm" data-testid="host-edit" @click="open(h)"><Icon name="edit" />{{ t('ویرایش') }}</button>
            <button class="sm danger" data-testid="host-delete" @click="remove(h)"><Icon name="trash" />{{ t('حذف') }}</button>
          </div>
        </div>
      </div>
    </div>

    <Modal v-if="form" data-testid="host-form" :title="form.id ? t('ویرایش هاست') : t('افزودن هاست جدید')" size="wide" @close="form = null">
      <form class="form" @submit.prevent="save">
        <label class="f full">{{ t('نام نمایشی') }}<input data-testid="hf-remark" v-model="form.remark" required>
          <span class="row" style="gap:4px"><span class="chip small" v-for="v in meta.remark_variables" :key="v" @click="insertVar(v)">{{ v }}</span></span>
          <span class="hint">{{ t('متغیرها: نام کاربری، پروتکل، تاریخ انقضای شمسی، روزهای باقی‌مانده، حجم مصرف‌شده/باقی‌مانده/کل، نام سرور، نام نود، وضعیت') }}</span></label>
        <label class="f">{{ t('آدرس (دامنه یا IP)') }}<input data-testid="hf-address" v-model.trim="form.address" class="ltr" required></label>
        <label class="f">{{ t('پروتکل') }}
          <select data-testid="hf-protocol" v-model="form.protocol" @change="form.core_id = null; form.inbound_id = null; form.node_id = null"><option v-for="p in protos" :key="p" :value="p">{{ p.toUpperCase() }}</option></select></label>
        <template v-if="isXray">
          <label class="f full">{{ t('اینباند') }}
            <select data-testid="hf-inbound" :value="form.inbound_id" @change="pickInbound(Number($event.target.value))" required>
              <option :value="null" disabled>{{ t('انتخاب اینباند ساخته‌شده در هسته‌ها') }}</option>
              <option v-for="ib in xrayInbounds" :key="ib.id" :value="ib.id">{{ ib.core.name }} / {{ ib.tag }} — {{ ib.transport }} {{ ib.security }} :{{ ib.port }}</option>
            </select>
            <span class="hint" v-if="!xrayInbounds.length">{{ t('ابتدا در «هسته‌ها» یک اینباند با این پروتکل بسازید') }}</span></label>
        </template>
        <label class="f" :class="{ full: !isXray }" v-else>{{ t('هسته') }}
          <select data-testid="hf-core" v-model="form.core_id" required><option :value="null" disabled>—</option><option v-for="c in protoCores" :key="c.id" :value="c.id">{{ c.name }}</option></select>
          <span class="hint" v-if="!protoCores.length">{{ t('ابتدا در «هسته‌ها» یک هسته از این پروتکل بسازید') }}</span></label>
        <label class="f full">{{ t('نود') }}
          <select data-testid="hf-node" v-model="form.node_id"><option :value="null">{{ t('همه نودهایی که هسته روی آن‌ها فعال است') }}</option><option v-for="n in coreNodes" :key="n.id" :value="n.id">{{ n.name }} ({{ n.address }})</option></select></label>
        <div class="f full" data-testid="hf-access">{{ t('دسترسی') }}
          <div class="row" style="gap:6px;flex-wrap:wrap">
            <label class="chip" v-for="a in ['ungrouped', 'public', 'groups']" :key="a"><input type="radio" :value="a" v-model="form.access" :data-testid="'hf-access-' + a"> {{ t({ ungrouped: 'بدون گروه', public: 'عمومی', groups: 'گروه‌ها' }[a]) }}</label>
          </div>
          <span class="hint" v-if="form.access === 'ungrouped'">{{ t('برای هیچ کاربری در اشتراک و کانفیگ‌ها نمایش داده نمی‌شود و روی نود دسترسی نمی‌دهد.') }}</span>
          <span class="hint" v-if="form.access === 'public'">{{ t('برای همه کاربران فعال و مجاز؛ محدودیت حجم، انقضا، سرعت و دستگاه همچنان اعمال می‌شود.') }}</span>
          <div class="row" v-if="form.access === 'groups'" style="gap:6px;flex-wrap:wrap;margin-top:6px">
            <label class="chip" v-for="g in groups" :key="g.id"><input type="checkbox" :checked="form.group_ids.includes(g.id)" @change="toggleGroup(g.id)" :data-testid="'hf-group-' + g.id"> {{ g.name }}</label>
            <span class="hint" v-if="!groups.length">{{ t('ابتدا در «گروه‌ها» یک گروه بسازید') }}</span>
          </div>
        </div>
        <div class="f"><Switch v-model="form.disabled" :label="t('غیرفعال')" /></div>
        <label class="f full" v-if="form.protocol === 'hysteria2'">{{ t('دامنه گواهی (SNI)') }}<input v-model.trim="form.sni" class="ltr" :placeholder="t('خالی = آدرس هاست اگر دامنه باشد')">
          <span class="hint">{{ t('در حالت گواهی معتبر (ACME)، نود برای این دامنه گواهی Let’s Encrypt می‌گیرد؛ DNS آن باید به همین نود اشاره کند.') }}</span></label>
        <template v-if="isXray && selectedInbound">
          <div class="full sep"></div>
          <div class="full muted small">{{ t('مقادیر خالی از اینباند خوانده می‌شوند') }}: port {{ selectedInbound.port }}, sni {{ selectedInbound.config.sni || '—' }}, {{ selectedInbound.transport }}/{{ selectedInbound.security }}</div>
          <label class="f">{{ t('پورت اختصاصی') }}<input v-model="form.port" type="number" min="1" max="65535" class="ltr" :placeholder="String(selectedInbound.port)"></label>
          <label class="f">{{ t('SNI اختصاصی') }}<input v-model.trim="form.sni" class="ltr" :placeholder="selectedInbound.config.sni"></label>
          <label class="f">ALPN<select v-model="form.alpn"><option value="">{{ t('از اینباند') }}</option><option value="h2">h2</option><option value="http/1.1">http/1.1</option><option value="h2,http/1.1">h2,http/1.1</option><option value="h3">h3</option></select></label>
          <label class="f">{{ t('اثرانگشت') }}<select v-model="form.fingerprint"><option value="">{{ t('از هسته') }}</option><option v-for="fp in meta.fingerprints" :key="fp" :value="fp">{{ fp }}</option></select></label>
          <label class="f" v-if="selectedInbound.transport === 'ws'">{{ t('مسیر اختصاصی') }}<input v-model.trim="form.path" class="ltr" :placeholder="selectedInbound.config.path"></label>
          <label class="f" v-if="selectedInbound.transport === 'ws'">Host header<input v-model.trim="form.host_header" class="ltr" :placeholder="selectedInbound.config.host_header"></label>
          <label class="f">{{ t('امنیت اختصاصی') }}<select v-model="form.security"><option value="">{{ t('از هسته') }}</option><option value="tls">TLS</option><option value="none">{{ t('بدون TLS') }}</option><option value="reality">REALITY</option></select></label>
          <div class="f"><Switch v-model="form.allow_insecure" label="allowInsecure" /><span class="hint" :class="{ 'bad-text': form.allow_insecure }">{{ t('بررسی گواهی را در کلاینت خاموش می‌کند: کانفیگ در Hiddify و کلاینت‌های دیگر «ناامن» نمایش داده می‌شود و در برابر شنود محافظت ندارد. با گواهی معتبر (Let’s Encrypt) لازم نیست.') }}</span></div>
          <div class="full card" style="background:var(--soft)">
            <Switch v-model="form.fragment_enabled" :label="t('تکه‌تکه کردن TLS (ضدفیلترینگ)')" />
            <div class="form" v-if="form.fragment_enabled" style="margin-top:10px">
              <label class="f">{{ t('طول تکه‌ها (bytes)') }}<input v-model.trim="form.fragment_length" class="ltr" placeholder="40-60"></label>
              <label class="f">{{ t('فاصله بین تکه‌ها (ms)') }}<input v-model.trim="form.fragment_interval" class="ltr" placeholder="10-20"></label>
              <label class="f">{{ t('بسته هدف') }}<input v-model.trim="form.fragment_packets" class="ltr" placeholder="tlshello"></label>
            </div>
          </div>
        </template>
        <div class="alert bad full" data-testid="hf-error" v-if="err">{{ err }}</div>
      </form>
      <template #footer>
        <button @click="form = null">{{ t('انصراف') }}</button>
        <button class="primary" data-testid="hf-save" @click="save">{{ form.id ? t('ذخیره') : t('ساخت هاست') }}</button>
      </template>
    </Modal>
  </div>
</template>
