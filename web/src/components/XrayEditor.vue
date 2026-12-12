<script setup>
import Icon from './Icon.vue'
// Inline (same page) editor of an Xray core: name/note, inbounds, outbounds
// (share link / [Interface] / WARP), routing rules and JSON import.
import { ref, onMounted } from 'vue'
import { get, post, put, del, act, confirmBox } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import InboundForm from './InboundForm.vue'

const props = defineProps({ coreId: Number, meta: Object })
const emit = defineEmits(['changed', 'close'])
const core = ref(null), ibSecrets = ref({})
const tab = ref('inbounds')
const ibForm = ref(null) // {inbound?}
const name = ref(''), note = ref('')
const ob = ref({ tag: '', link: '' })
const rulesText = ref('[]')
const rb = ref({ type: 'domain', value: '', outbound: 'direct' })
const importText = ref(''), importResult = ref(null)
const err = ref('')

async function load() {
  const d = await get(`/cores/${props.coreId}`)
  d.core.inbounds ||= []; d.core.outbounds ||= []
  core.value = d.core; ibSecrets.value = d.inbound_secrets || {}
  name.value = core.value.name; note.value = core.value.note
  rulesText.value = JSON.stringify(core.value.config?.rules || [], null, 2)
}
onMounted(load)
const changed = () => { load(); emit('changed') }
async function saveMeta() { await act(() => put(`/cores/${props.coreId}`, { name: name.value, note: note.value }), t('ذخیره شد')); changed() }
async function delInbound(ib) { if (await confirmBox(t('اینباند') + ' ' + ib.tag + ' ' + t('حذف شود؟ هاست‌های آن هم حذف می‌شوند.'))) { await act(() => del(`/cores/${props.coreId}/inbounds/${ib.id}`)); changed() } }
async function addOutbound() { err.value = ''; try { await post(`/cores/${props.coreId}/outbounds`, ob.value); ob.value = { tag: '', link: '' }; changed() } catch (e) { err.value = e.message } }
async function addWarp() { err.value = ''; try { await post(`/cores/${props.coreId}/warp`, { tag: 'warp' }); changed() } catch (e) { err.value = e.message } }
async function delOutbound(o) { if (await confirmBox(t('خروجی') + ' ' + o.tag + ' ' + t('حذف شود؟'))) { await act(() => del(`/cores/${props.coreId}/outbounds/${o.id}`)); changed() } }
function addRule() {
  const rules = JSON.parse(rulesText.value || '[]')
  const vals = rb.value.value.split(/[\s,]+/).filter(Boolean)
  if (!vals.length) return
  const r = { type: 'field', outboundTag: rb.value.outbound }
  if (rb.value.type === 'domain') r.domain = vals
  else if (rb.value.type === 'ip') r.ip = vals
  else if (rb.value.type === 'port') r.port = vals.join(',')
  else if (rb.value.type === 'protocol') r.protocol = vals
  rules.push(r)
  rulesText.value = JSON.stringify(rules, null, 2); rb.value.value = ''
}
async function saveRules() {
  err.value = ''
  let rules
  try { rules = JSON.parse(rulesText.value) } catch { err.value = t('JSON مسیریابی نامعتبر است'); return }
  try { await put(`/cores/${props.coreId}/routing`, { rules }); changed() } catch (e) { err.value = e.message }
}
async function doImport() {
  err.value = ''; importResult.value = null
  try { importResult.value = await post(`/cores/${props.coreId}/import`, { json: importText.value }); changed() } catch (e) { err.value = e.message }
}
const outboundTags = () => ['direct', 'block', ...(core.value?.outbounds || []).map((o) => o.tag)]
const desc = (ib) => `${ib.protocol.toUpperCase()} · ${ib.transport}${ib.security !== 'none' ? ' · ' + ib.security : ''} · :${ib.port}`
</script>
<template>
  <div class="card" style="border-color:var(--brand)" v-if="core">
    <div class="card-h"><h2><Icon name="edit" />{{ core.name }}</h2><button class="icon ghost" @click="emit('close')" :aria-label="t('بستن')"><Icon name="close" /></button></div>
    <div class="form" style="margin-bottom:12px">
      <label class="f">{{ t('نام هسته') }}<input v-model.trim="name"></label>
      <label class="f">{{ t('یادداشت') }}<input v-model="note"></label>
      <div class="full row" style="justify-content:flex-end"><button class="sm" @click="saveMeta">{{ t('ذخیره') }}</button></div>
    </div>
    <div class="tabs">
      <button :class="{ on: tab === 'inbounds' }" @click="tab = 'inbounds'">{{ t('اینباندها') }} <span class="n">{{ core.inbounds.length }}</span></button>
      <button :class="{ on: tab === 'outbounds' }" @click="tab = 'outbounds'">{{ t('خروجی‌ها') }} <span class="n">{{ core.outbounds.length }}</span></button>
      <button :class="{ on: tab === 'routing' }" @click="tab = 'routing'">{{ t('مسیریابی') }}</button>
      <button :class="{ on: tab === 'import' }" @click="tab = 'import'">{{ t('وارد کردن کانفیگ JSON') }}</button>
    </div>
    <div class="alert bad" v-if="err" style="margin-bottom:10px">{{ err }}</div>

    <div v-if="tab === 'inbounds'" class="stack">
      <div v-for="ib in core.inbounds" :key="ib.id" class="row between" style="border-bottom:1px solid var(--line);padding:6px 0">
        <div><b class="ltr">{{ ib.tag }}</b> <span class="muted small">{{ desc(ib) }}</span> <span class="small ltr" v-if="ib.config.sni">sni={{ ib.config.sni }}</span></div>
        <div class="row"><button class="sm" @click="ibForm = { inbound: ib }" :aria-label="t('ویرایش')"><Icon name="edit" /></button><button class="sm danger" @click="delInbound(ib)" :aria-label="t('حذف')"><Icon name="trash" /></button></div>
      </div>
      <div v-if="!core.inbounds.length && !ibForm" class="empty">{{ t('هنوز اینباندی ساخته نشده است') }}</div>
      <div class="card" style="background:var(--soft)" v-if="ibForm">
        <InboundForm :core-id="coreId" :inbound="ibForm.inbound" :secrets="ibForm.inbound ? ibSecrets[ibForm.inbound.id] : null" :meta="meta" @cancel="ibForm = null" @saved="ibForm = null; changed()" />
      </div>
      <button v-else class="primary" @click="ibForm = {}"><Icon name="plus" />{{ t('ساخت اینباند') }}</button>
    </div>

    <div v-if="tab === 'outbounds'" class="stack">
      <div v-for="o in core.outbounds" :key="o.id" class="row between" style="border-bottom:1px solid var(--line);padding:6px 0">
        <div><b class="ltr">{{ o.tag }}</b> <span class="badge">{{ o.kind }}</span> <span class="muted small">{{ o.note }}</span></div>
        <button class="sm danger" @click="delOutbound(o)"><Icon name="trash" />{{ t('حذف') }}</button>
      </div>
      <div class="form">
        <label class="f">{{ t('تگ') }}<input v-model.trim="ob.tag" class="ltr" placeholder="out-de"></label>
        <div></div>
        <label class="f full">{{ t('لینک یا کانفیگ') }}<textarea v-model="ob.link" class="ltr mono" placeholder="vless://...  vmess://...  trojan://...  ss://...  [Interface]..."></textarea></label>
        <div class="full row"><button class="primary" @click="addOutbound"><Icon name="plus" />{{ t('افزودن خروجی') }}</button>
          <button @click="addWarp"><Icon name="cloud" />{{ t('ساخت WARP خودکار') }} (IPv4/IPv6)</button></div>
      </div>
      <div class="muted small">{{ t('WARP شامل: تگ، پروتکل WireGuard، endpoint، آدرس، MTU، کلید خصوصی و کلید عمومی') }}</div>
    </div>

    <div v-if="tab === 'routing'" class="stack">
      <div class="row">
        <select v-model="rb.type" style="width:auto"><option value="domain">domain / geosite</option><option value="ip">ip / geoip</option><option value="port">port</option><option value="protocol">protocol</option></select>
        <input v-model="rb.value" class="ltr" style="flex:1;min-width:180px" placeholder="geosite:category-ads-all, example.com">
        <select v-model="rb.outbound" style="width:auto"><option v-for="tg in outboundTags()" :key="tg" :value="tg">{{ tg }}</option></select>
        <button @click="addRule"><Icon name="plus" />{{ t('افزودن قانون') }}</button>
      </div>
      <textarea v-model="rulesText" class="ltr mono" style="min-height:220px"></textarea>
      <div class="row" style="justify-content:flex-end"><button class="primary" @click="saveRules">{{ t('ذخیره مسیریابی') }}</button></div>
    </div>

    <div v-if="tab === 'import'" class="stack">
      <textarea v-model="importText" class="ltr mono" style="min-height:220px" placeholder='{"inbounds":[...],"outbounds":[...],"routing":{...}}'></textarea>
      <div class="row" style="justify-content:flex-end"><button class="primary" @click="doImport">{{ t('وارد کردن') }}</button></div>
      <div v-if="importResult" class="alert ok">
        {{ t('اینباندهای واردشده') }}: {{ importResult.inbounds.join(', ') || '—' }} — {{ t('خروجی‌ها') }}: {{ importResult.outbounds }} — {{ t('قوانین') }}: {{ importResult.rules }}
        <div v-for="e in importResult.errors" :key="e" class="small">⚠ {{ e }}</div>
        <div v-if="importResult.skipped.length" class="small">{{ t('نادیده گرفته شد') }}: {{ importResult.skipped.join(', ') }}</div>
      </div>
    </div>
  </div>
</template>
