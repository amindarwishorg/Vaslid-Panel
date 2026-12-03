<script setup>
// Multi-select of users with search (IP access, wizard).
import { ref, onMounted } from 'vue'
import { get } from '../lib/api.js'
import { t } from '../lib/i18n.js'

const props = defineProps({ modelValue: { type: Array, default: () => [] }, names: { type: Object, default: () => ({}) }, single: Boolean })
const emit = defineEmits(['update:modelValue'])
const q = ref(''), found = ref([]), known = ref({ ...props.names })
async function search() {
  const r = await get('/users?per_page=50&search=' + encodeURIComponent(q.value))
  found.value = r.users
  for (const u of r.users) known.value[u.id] = u.username
}
onMounted(search)
const has = (id) => props.modelValue.includes(id)
function toggle(u) {
  known.value[u.id] = u.username
  if (props.single) { emit('update:modelValue', has(u.id) ? [] : [u.id]); return }
  emit('update:modelValue', has(u.id) ? props.modelValue.filter((x) => x !== u.id) : [...props.modelValue, u.id])
}
function selectAll() {
  const ids = new Set(props.modelValue)
  for (const u of found.value) { ids.add(u.id); known.value[u.id] = u.username }
  emit('update:modelValue', [...ids])
}
</script>
<template>
  <div class="stack" style="gap:6px" data-testid="user-picker">
    <div class="row" style="gap:6px">
      <input v-model="q" @input="search" :placeholder="t('جستجوی کاربر')" data-testid="up-search" style="max-width:260px">
      <button v-if="!single" type="button" class="sm" @click="selectAll" data-testid="up-all">{{ t('انتخاب همه نتایج') }}</button>
      <button v-if="modelValue.length" type="button" class="sm" @click="emit('update:modelValue', [])">{{ t('پاک کردن') }}</button>
    </div>
    <div class="row" style="gap:4px;flex-wrap:wrap" v-if="modelValue.length" data-testid="up-selected">
      <span class="chip on" v-for="id in modelValue" :key="id" @click="toggle({ id, username: known[id] })">{{ known[id] || '#' + id }} ✕</span>
    </div>
    <div style="max-height:220px;overflow:auto;border:1px solid var(--line);border-radius:8px;padding:4px 8px">
      <label v-for="u in found" :key="u.id" class="row" style="gap:6px;padding:3px 0" data-testid="up-user">
        <input :type="single ? 'radio' : 'checkbox'" :checked="has(u.id)" @change="toggle(u)"> <span class="ltr">{{ u.username }}</span>
        <span class="muted small" v-if="u.status !== 'active'">{{ u.status }}</span>
      </label>
      <div v-if="!found.length" class="muted small">{{ t('کاربری یافت نشد') }}</div>
    </div>
  </div>
</template>
