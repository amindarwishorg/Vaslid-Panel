<script setup>
import Icon from '../components/Icon.vue'
import { ref, computed, onMounted, watch } from 'vue'
import { get, post, put, del, act, confirmBox } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { toFa } from '../lib/format.js'
import Modal from '../components/Modal.vue'

const data = ref({ groups: [], ungrouped: { user_count: 0, public_host_ids: [], ungrouped_host_ids: [], core_count: 0 } })
const hosts = ref([])
const nodes = ref([])
const cores = ref([])
const form = ref(null)
const err = ref('')
const candidates = ref([])
const search = ref('')
const xrayProtos = ['vless', 'vmess', 'trojan', 'shadowsocks']
const others = ['ikev2', 'l2tp', 'ipsec', 'hysteria2', 'wireguard']

async function load() {
  data.value = await get('/groups')
  // public hosts are for everyone and cannot be put in a group
  hosts.value = (await get('/hosts')).hosts.filter((h) => h.access !== 'public')
  nodes.value = await get('/nodes')
  cores.value = (await get('/cores')).cores
}
onMounted(load)
const nodeName = (id) => (id ? nodes.value.find((n) => n.id === id)?.name : t('همه نودها'))
const coreName = (id) => cores.value.find((c) => c.id === id)?.name

// Xray hosts are grouped by host display name (e.g. xray-germany-host) with
// their protocols inside; every other protocol has its own section.
const xraySections = computed(() => {
  const m = {}
  for (const h of hosts.value.filter((h) => xrayProtos.includes(h.protocol))) {
    const k = h.remark + ' @ ' + nodeName(h.node_id)
    ;(m[k] ||= []).push(h)
  }
  return Object.entries(m)
})
const otherSections = computed(() => others.map((p) => [p, hosts.value.filter((h) => h.protocol === p)]).filter(([, l]) => l.length))

async function loadCandidates() { candidates.value = await get('/groups-candidates?search=' + encodeURIComponent(search.value)) }
let timer
watch(search, () => { clearTimeout(timer); timer = setTimeout(loadCandidates, 250) })

async function open(g) {
  err.value = ''; search.value = ''
  if (g) {
    const d = await get(`/groups/${g.id}`)
    form.value = { id: g.id, name: g.name, note: g.note, host_ids: new Set(g.host_ids), user_ids: new Set(d.user_ids) }
  } else form.value = { id: 0, name: '', note: '', host_ids: new Set(), user_ids: new Set() }
  loadCandidates()
}
const toggleHost = (id) => { const s = form.value.host_ids; s.has(id) ? s.delete(id) : s.add(id) }
const toggleUser = (id) => { const s = form.value.user_ids; s.has(id) ? s.delete(id) : s.add(id) }
const sectionAll = (list) => list.every((h) => form.value.host_ids.has(h.id))
function toggleSection(list) { const all = sectionAll(list); list.forEach((h) => (all ? form.value.host_ids.delete(h.id) : form.value.host_ids.add(h.id))) }
async function save() {
  err.value = ''
  const body = { name: form.value.name, note: form.value.note, host_ids: [...form.value.host_ids], user_ids: [...form.value.user_ids] }
  try {
    if (form.value.id) await put(`/groups/${form.value.id}`, body); else await post('/groups', body)
    form.value = null; load()
  } catch (e) { err.value = e.message }
}
async function remove(g) {
  if (!(await confirmBox(t('گروه') + ' «' + g.name + '» ' + t('حذف شود؟ هاست‌هایی که فقط در این گروه بودند «بدون گروه» می‌شوند و برای هیچ کاربری قابل استفاده نیستند (عمومی نمی‌شوند).')))) return
  await act(() => del(`/groups/${g.id}`), t('گروه حذف شد')); load()
}
</script>

<template>
  <div class="stack" style="gap:14px">
    <div class="alert info">{{ t('قاعده دسترسی: هاست «عمومی» برای همه کاربران مجاز است؛ هاست اختصاص‌یافته به گروه فقط برای اعضای همان گروه‌هاست؛ هاست «بدون گروه» (پیش‌فرض هاست‌های جدید) برای هیچ کاربری قابل استفاده نیست. عمومی بودن را در فرم هاست تعیین کنید.') }}</div>
    <div class="grid auto">
      <div class="card" v-for="g in data.groups" :key="g.id" data-testid="group-card">
        <div class="row between"><h2 data-testid="group-name">{{ g.name }}</h2><span class="badge" data-testid="group-users">{{ toFa(g.user_count) }} {{ t('کاربر') }}</span></div>
        <div class="muted small" style="margin:6px 0" data-testid="group-access">{{ t('دسترسی به') }} {{ toFa(g.core_count) }} {{ t('هسته') }} — {{ toFa(g.host_ids.length) }} {{ t('هاست') }}</div>
        <div class="small" data-testid="group-note" v-if="g.note">{{ g.note }}</div>
        <div class="row" style="margin-top:10px">
          <button class="sm" data-testid="group-edit" @click="open(g)"><Icon name="edit" />{{ t('ویرایش') }}</button>
          <button class="sm danger" data-testid="group-delete" @click="remove(g)"><Icon name="trash" />{{ t('حذف') }}</button>
        </div>
      </div>
      <div class="card" style="border-style:dashed" data-testid="group-none">
        <div class="row between"><h2>{{ t('بدون گروه') }}</h2><span class="badge" data-testid="group-none-users">{{ toFa(data.ungrouped.user_count) }} {{ t('کاربر') }}</span></div>
        <div class="muted small" style="margin-top:6px" data-testid="group-none-access">{{ t('موارد عمومی') }}: {{ toFa(data.ungrouped.public_host_ids.length) }} {{ t('هاست') }} — {{ toFa(data.ungrouped.core_count) }} {{ t('هسته') }}</div>
        <div class="small warn-text" style="margin-top:4px" data-testid="group-ungrouped-hosts" v-if="(data.ungrouped.ungrouped_host_ids || []).length">{{ t('هاست بدون گروه (غیرقابل استفاده)') }}: {{ toFa(data.ungrouped.ungrouped_host_ids.length) }}</div>
      </div>
      <button class="card" data-testid="group-add" style="min-height:120px;justify-content:center;border-style:dashed;font-size:15px" @click="open()"><Icon name="plus" />{{ t('افزودن گروه جدید') }}</button>
    </div>

    <Modal v-if="form" data-testid="group-form" :title="form.id ? t('ویرایش گروه') : t('افزودن گروه جدید')" size="wide" @close="form = null">
      <div class="stack">
        <div class="form">
          <label class="f">{{ t('نام گروه') }}<input data-testid="gf-name" v-model.trim="form.name" required maxlength="64"></label>
          <label class="f">{{ t('یادداشت') }}<input data-testid="gf-note" v-model="form.note" maxlength="1000"></label>
        </div>
        <div class="card" style="background:var(--soft)">
          <h3 style="margin-bottom:8px">Xray (VLESS / VMess / Trojan / Shadowsocks)</h3>
          <div v-if="!xraySections.length" class="muted small">{{ t('هاست Xray وجود ندارد') }}</div>
          <div v-for="[name, list] in xraySections" :key="name" style="margin-bottom:10px" data-testid="gf-xray-section">
            <div class="row between"><b class="small" data-testid="gf-section-name">{{ name }}</b><button class="sm" type="button" data-testid="gf-section-toggle" @click="toggleSection(list)">{{ sectionAll(list) ? t('حذف همه') : t('انتخاب همه') }}</button></div>
            <div class="row" style="margin-top:4px">
              <span v-for="h in list" :key="h.id" class="chip" data-testid="gf-host" :class="{ on: form.host_ids.has(h.id) }" @click="toggleHost(h.id)">{{ h.protocol.toUpperCase() }} · {{ coreName(h.core_id) }}</span>
            </div>
          </div>
        </div>
        <div class="grid g2">
          <div class="card" style="background:var(--soft)" v-for="[p, list] in otherSections" :key="p" data-testid="gf-proto-section">
            <div class="row between"><h3 data-testid="gf-section-name">{{ p.toUpperCase() }}</h3><button class="sm" type="button" data-testid="gf-section-toggle" @click="toggleSection(list)">{{ sectionAll(list) ? t('حذف همه') : t('انتخاب همه') }}</button></div>
            <div class="row" style="margin-top:6px">
              <span v-for="h in list" :key="h.id" class="chip" data-testid="gf-host" :class="{ on: form.host_ids.has(h.id) }" @click="toggleHost(h.id)">{{ h.remark }} · {{ nodeName(h.node_id) }}</span>
            </div>
          </div>
        </div>
        <div class="card">
          <div class="row between"><h3>{{ t('کاربران این گروه') }}</h3><span class="badge">{{ toFa(form.user_ids.size) }} {{ t('کاربر') }}</span></div>
          <input data-testid="gf-user-search" v-model="search" :placeholder="t('جستجوی نام کاربری') + '…'" style="margin:8px 0">
          <div class="muted small" v-if="!search">{{ t('۱۰۰ کاربر اخیر') }}</div>
          <div class="list-pick">
            <label v-for="u in candidates" :key="u.id" data-testid="gf-user"><input type="checkbox" :checked="form.user_ids.has(u.id)" @change="toggleUser(u.id)"> {{ u.username }} <span class="badge" :class="'b-' + u.status">{{ u.status }}</span></label>
            <div v-if="!candidates.length" class="empty">—</div>
          </div>
        </div>
        <div class="alert bad" data-testid="gf-error" v-if="err">{{ err }}</div>
      </div>
      <template #footer>
        <button @click="form = null">{{ t('انصراف') }}</button>
        <button class="primary" data-testid="gf-save" @click="save">{{ form.id ? t('ذخیره') : t('ساخت گروه') }}</button>
      </template>
    </Modal>
  </div>
</template>
