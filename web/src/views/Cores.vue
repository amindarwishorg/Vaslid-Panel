<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { get, post, put, del, act, confirmBox } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa } from '../lib/format.js'
import Modal from '../components/Modal.vue'
import CoreForm from '../components/CoreForm.vue'
import XrayEditor from '../components/XrayEditor.vue'

const protos = [
  { id: 'xray', title: 'Xray', desc: 'VLESS · VMess · Trojan · Shadowsocks' },
  { id: 'ikev2', title: 'IKEv2', desc: 'IPsec IKEv2 (EAP)' },
  { id: 'l2tp', title: 'L2TP', desc: 'L2TP/IPsec PSK' },
  { id: 'pptp', title: 'PPTP', desc: 'legacy / insecure' },
  { id: 'hysteria2', title: 'Hysteria2', desc: 'QUIC / UDP' },
  { id: 'wireguard', title: 'WireGuard', desc: 'UDP' },
  { id: 'ipsec', title: 'IPsec', desc: 'IKEv1 Xauth PSK' },
]
const data = ref({ cores: [], counts: {} })
const nodes = ref([])
const meta = ref({})
const sel = ref(localStorage.getItem('vsl_core_tab') || 'xray')
const adding = ref(false)
const xrayName = ref({ name: '', note: '' }), addErr = ref('')
const editing = ref(0)
const editSecrets = ref({})
let timer

async function load() {
  data.value = await get('/cores')
  nodes.value = await get('/nodes')
}
onMounted(async () => { meta.value = await get('/meta'); load(); timer = setInterval(load, 5000) })
onBeforeUnmount(() => clearInterval(timer))
function pick(p) { sel.value = p; localStorage.setItem('vsl_core_tab', p); editing.value = 0; adding.value = false }
const list = computed(() => data.value.cores.filter((c) => c.protocol === sel.value))
const nodeStatus = (c, nid) => c.nodes.find((n) => n.node_id === nid)
async function toggleNode(c, nid) {
  const ids = c.nodes.map((n) => n.node_id)
  const next = ids.includes(nid) ? ids.filter((x) => x !== nid) : [...ids, nid]
  await act(() => put(`/cores/${c.id}/nodes`, { node_ids: next }), next.includes(nid) ? t('هسته روی نود فعال شد؛ در حال اعمال…') : t('هسته از نود برداشته شد'))
  load()
}
async function remove(c) {
  if (!(await confirmBox(t('هسته') + ' «' + c.name + '» ' + t('حذف شود؟ هاست‌ها و اینباندهای آن هم حذف می‌شوند.')))) return
  await act(() => del(`/cores/${c.id}`), t('هسته حذف شد')); if (editing.value === c.id) editing.value = 0; load()
}
async function edit(c) {
  if (c.protocol !== 'xray') { const d = await get(`/cores/${c.id}`); editSecrets.value = d.core.secrets || {} }
  editing.value = c.id
}
async function createXray() {
  addErr.value = ''
  try { const r = await post('/cores', { protocol: 'xray', name: xrayName.value.name, note: xrayName.value.note, config: { rules: [] } }); adding.value = false; xrayName.value = { name: '', note: '' }; await load(); editing.value = r.id } catch (e) { addErr.value = e.message }
}
const coreNodesText = (c) => (c.nodes.length ? c.nodes.map((n) => nodes.value.find((x) => x.id === n.node_id)?.name).join('، ') : t('روی هیچ نودی فعال نیست'))
const statusBadge = (s) => ({ running: 'b-online', error: 'b-error', pending: 'b-pending' }[s] || '')
</script>

<template>
  <div class="stack" style="gap:14px">
    <div class="grid" style="grid-template-columns:repeat(auto-fill,minmax(150px,1fr))">
      <button v-for="p in protos" :key="p.id" class="card" :data-testid="'core-proto-' + p.id" :style="sel === p.id ? 'border-color:var(--brand);background:var(--brand-soft)' : ''" style="flex-direction:column;align-items:flex-start;gap:2px;min-height:86px;white-space:normal;text-align:start" @click="pick(p.id)">
        <b style="font-size:16px">{{ p.title }}</b><span class="muted small">{{ p.desc }}</span><span class="badge" data-testid="core-proto-count">{{ toFa(data.counts[p.id] || 0) }} {{ t('هسته') }}</span>
      </button>
    </div>

    <div class="card">
      <div class="card-h">
        <h2 data-testid="core-list-title">{{ protos.find((p) => p.id === sel).title }}</h2>
        <button class="primary" data-testid="core-add" @click="adding = true">＋ {{ sel === 'xray' ? t('افزودن هسته Xray جدید') : t('افزودن هسته') }}</button>
      </div>
      <div v-if="!list.length" class="empty" data-testid="cores-empty">{{ t('هسته‌ای برای این پروتکل ساخته نشده است') }}</div>
      <div class="stack">
        <div v-for="c in list" :key="c.id" class="card" style="background:var(--soft)" data-testid="core-item">
          <div class="row between">
            <div>
              <b data-testid="core-name">{{ c.name }}</b> <span class="muted small" data-testid="core-note">{{ c.note }}</span>
              <div class="small" data-testid="core-nodes" :class="c.nodes.length ? '' : 'muted'">{{ coreNodesText(c) }}</div>
              <div class="small ltr muted" style="text-align:start" data-testid="core-ports">{{ c.ports.join('  ') }}</div>
            </div>
            <div class="row">
              <button class="icon" data-testid="core-edit" @click="edit(c)" :title="t('ویرایش')">✎</button>
              <button class="icon danger" data-testid="core-delete" @click="remove(c)" :title="t('حذف')">🗑</button>
            </div>
          </div>
          <div v-if="c.protocol === 'pptp'" class="alert bad small" style="margin-top:8px">⚠ {{ t('PPTP امن نیست: احراز هویت MS-CHAPv2 و رمزنگاری MPPE شکسته شده‌اند و ترافیک قابل شنود است. فقط برای دستگاه‌های قدیمی که پروتکل دیگری ندارند فعال کنید؛ برای کاربران عادی IKEv2، WireGuard یا Xray را انتخاب کنید.') }}</div>
          <div class="sep"></div>
          <div class="small muted" style="margin-bottom:6px">{{ t('با انتخاب هر نود، هسته بلافاصله روی آن فعال می‌شود') }}</div>
          <div class="row">
            <label v-for="n in nodes" :key="n.id" class="chip" data-testid="core-node-chip" :class="{ on: !!nodeStatus(c, n.id) }">
              <input type="checkbox" :checked="!!nodeStatus(c, n.id)" @change="toggleNode(c, n.id)">
              <span class="dot" :class="n.status === 'online' ? 'on' : 'off'"></span> {{ n.name }}
              <span v-if="nodeStatus(c, n.id)" class="badge" :class="statusBadge(nodeStatus(c, n.id).status)">{{ nodeStatus(c, n.id).status }}</span>
            </label>
            <span v-if="!nodes.length" class="muted small">{{ t('ابتدا در بخش نودها یک نود اضافه کنید') }}</span>
          </div>
          <div v-for="cn in c.nodes.filter((x) => x.error)" :key="cn.node_id" class="alert bad small" style="margin-top:6px">{{ nodes.find((x) => x.id === cn.node_id)?.name }}: {{ cn.error }}</div>
          <div style="margin-top:12px" v-if="editing === c.id" data-testid="core-inline-edit">
            <XrayEditor v-if="c.protocol === 'xray'" :core-id="c.id" :meta="meta" @changed="load" @close="editing = 0" />
            <div v-else class="card" style="border-color:var(--brand)">
              <div class="card-h"><h3>✎ {{ c.name }}</h3></div>
              <CoreForm :protocol="c.protocol" :core="c" :secrets="editSecrets" @cancel="editing = 0" @saved="editing = 0; load()" />
            </div>
          </div>
        </div>
      </div>
    </div>

    <Modal v-if="adding" data-testid="core-add-modal" :title="sel === 'xray' ? t('افزودن هسته Xray جدید') : t('افزودن هسته') + ' ' + protos.find((p) => p.id === sel).title" @close="adding = false">
      <div v-if="sel === 'xray'" class="form">
        <label class="f">{{ t('نام هسته') }}<input data-testid="xray-core-name" v-model.trim="xrayName.name" required></label>
        <label class="f">{{ t('یادداشت') }}<input v-model="xrayName.note"></label>
        <div class="full muted small">{{ t('پس از ساخت، اینباندها، خروجی‌ها و مسیریابی را در همین صفحه تنظیم کنید.') }}</div>
        <div class="alert bad full" v-if="addErr">{{ addErr }}</div>
        <div class="full row" style="justify-content:flex-end"><button @click="adding = false">{{ t('انصراف') }}</button><button class="primary" data-testid="xray-core-create" @click="createXray">{{ t('ساخت هسته') }}</button></div>
      </div>
      <CoreForm v-else :protocol="sel" @cancel="adding = false" @saved="adding = false; load()" />
    </Modal>
  </div>
</template>
