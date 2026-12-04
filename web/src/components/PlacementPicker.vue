<script setup>
// Where a new core runs (v1.2.0, §22): Node → IP → (protocol/variant in
// the form) → Group. Empty node = create only (activate later on the
// cores page). The group decides who may use the core's hosts; none =
// Ungrouped (usable by nobody until access is given).
import { ref, computed, onMounted, watch } from 'vue'
import { get } from '../lib/api.js'
import { t } from '../lib/i18n.js'

const props = defineProps({ modelValue: Object, protocol: String, withGroup: { type: Boolean, default: true } })
const emit = defineEmits(['update:modelValue'])
const nodes = ref([]), ips = ref([]), pool = ref({}), groups = ref([]), gq = ref('')
const v = computed(() => props.modelValue || { node_id: 0, ip_id: 0, group_id: 0 })
const set = (k, x) => emit('update:modelValue', { ...v.value, [k]: x })
onMounted(async () => {
  nodes.value = await get('/nodes')
  if (props.withGroup) groups.value = (await get('/groups')).groups
})
watch(() => v.value.node_id, async (nid) => {
  ips.value = []
  if (!nid) return
  try { pool.value = await get(`/nodes/${nid}/ips`); ips.value = pool.value.ips.filter((ip) => ip.status !== 'disabled') } catch { ips.value = [] }
})
const ipsec = computed(() => ['ikev2', 'ipsec', 'l2tp'].includes(props.protocol))
// why an IP cannot carry this core ('' = it can)
const why = (ip) => ipsec.value && ip.kind !== 'primary' && !pool.value.ip_cores ? t('ایجنت نود هسته IPsec مستقل برای هر IP ندارد') : ip.status === 'releasing' ? t('در حال آزادسازی') : ''
const modeLabel = (ip) => ip.kind === 'primary' && !pool.value.endpoint ? t('IP اصلی (عمومی)')
  : ip.status === 'available' || ip.status === 'reserved' ? t('آزاد: هیچ کاربری') : ip.access === 'public' ? t('عمومی')
  : ip.access === 'selected' ? t('کاربران منتخب') + ' (' + (ip.user_ids || []).length + ')' : t('اختصاصی') + ': ' + (ip.owner_name || '—')
const recent = computed(() => {
  const all = [...groups.value].sort((a, b) => b.id - a.id)
  const q = gq.value.trim().toLowerCase()
  return q ? all.filter((g) => g.name.toLowerCase().includes(q)).slice(0, 20) : all.slice(0, 5)
})
</script>
<template>
  <div class="full card" style="background:var(--soft)" data-testid="placement">
    <div class="small" style="margin-bottom:6px">{{ t('محل اجرا') }}</div>
    <div class="row" style="gap:8px;flex-wrap:wrap">
      <label class="f" style="min-width:180px">{{ t('نود') }}
        <select :value="v.node_id" @change="emit('update:modelValue', { ...v, node_id: Number($event.target.value), ip_id: 0 })" data-testid="pl-node">
          <option :value="0">{{ t('فعلاً روی هیچ نودی') }}</option>
          <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
        </select></label>
      <label class="f" style="min-width:260px" v-if="v.node_id">{{ t('IP') }}
        <select :value="v.ip_id" @change="set('ip_id', Number($event.target.value))" data-testid="pl-ip">
          <option :value="0">{{ pool.endpoint ? t('IP اصلی نود') : t('IPهای مشترک نود') }}</option>
          <option v-for="ip in ips" :key="ip.id" :value="ip.id" :disabled="!!why(ip)" class="ltr">{{ ip.public_ip }}{{ ip.domain ? ' (' + ip.domain + ')' : '' }} — {{ modeLabel(ip) }}{{ why(ip) ? ' — ' + why(ip) : '' }}</option>
        </select></label>
    </div>
    <div class="hint small" v-if="v.node_id && v.ip_id">{{ t('هسته فقط روی همین IP گوش می‌دهد و فقط به کاربران مجاز همین IP سرویس می‌دهد؛ ترافیک از همین IP خارج می‌شود.') }}</div>
    <template v-if="withGroup && v.node_id">
      <div class="small" style="margin:8px 0 4px">{{ t('گروه هاست‌ها') }}</div>
      <div class="row" style="gap:6px;flex-wrap:wrap" data-testid="pl-group">
        <input v-model="gq" :placeholder="t('جستجوی گروه')" style="max-width:180px">
        <span class="chip" :class="{ on: !v.group_id }" @click="set('group_id', 0)">{{ t('بدون گروه (غیرقابل استفاده)') }}</span>
        <span v-for="g in recent" :key="g.id" class="chip" :class="{ on: v.group_id === g.id }" @click="set('group_id', g.id)" data-testid="pl-group-chip">{{ g.name }}</span>
      </div>
    </template>
  </div>
</template>
