<script setup>
import { ref, computed } from 'vue'
import Modal from './Modal.vue'
import JalaliDate from './JalaliDate.vue'
import { post } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { parseGB, toFa } from '../lib/format.js'
defineProps({ groups: Array })
const emit = defineEmits(['close', 'saved'])
const f = ref({ prefix: '', count: 10, start: 1, gb: '', expire: null, groups: [] })
const err = ref(''), ok = ref(''), busy = ref(false)
const preview = computed(() => f.value.prefix ? `${f.value.prefix}${f.value.start} … ${f.value.prefix}${Number(f.value.start) + Number(f.value.count) - 1}` : '')
const toggle = (id) => { const i = f.value.groups.indexOf(id); i >= 0 ? f.value.groups.splice(i, 1) : f.value.groups.push(id) }
async function save() {
  err.value = ''; ok.value = ''
  const gb = parseGB(f.value.gb)
  if (Number.isNaN(gb)) { err.value = t('حجم نامعتبر است'); return }
  busy.value = true
  try {
    const r = await post('/users/bulk', { prefix: f.value.prefix, count: Number(f.value.count), start_from: Number(f.value.start), data_limit_gb: gb, expire_at: f.value.expire, group_ids: f.value.groups })
    ok.value = toFa(r.created) + ' ' + t('کاربر با موفقیت ساخته شد')
    emit('saved', r)
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <Modal data-testid="bulk-form" :title="t('ساخت گروهی کاربر')" @close="emit('close')">
    <form class="form" @submit.prevent="save">
      <label class="f">{{ t('پیشوند نام کاربری') }}<input data-testid="bf-prefix" v-model.trim="f.prefix" class="ltr" required pattern="[A-Za-z0-9_]{1,24}"></label>
      <label class="f">{{ t('تعداد') }}<input data-testid="bf-count" v-model="f.count" type="number" min="1" max="1000" class="ltr" required></label>
      <label class="f">{{ t('شروع از') }}<input data-testid="bf-start" v-model="f.start" type="number" min="0" class="ltr" required><span class="hint">{{ t('شماره جلوی پیشوند از این عدد شروع می‌شود') }}</span></label>
      <label class="f">{{ t('حجم (گیگابایت)') }}<input data-testid="bf-gb" v-model="f.gb" inputmode="decimal" class="ltr" :placeholder="t('نامحدود')"><span class="hint">{{ t('خالی = نامحدود') }}</span></label>
      <label class="f full">{{ t('تاریخ انقضا') }}<JalaliDate v-model="f.expire" /><span class="hint">{{ t('خالی = بدون انقضا') }}</span></label>
      <div class="full">
        <div class="small" style="margin-bottom:6px">{{ t('گروه‌ها ') }}</div>
        <div class="row" v-if="groups?.length"><span v-for="g in groups" :key="g.id" class="chip" :class="{ on: f.groups.includes(g.id) }" @click="toggle(g.id)">{{ g.name }}</span></div>
        <div v-else class="muted small">{{ t('هنوز گروهی ساخته نشده است') }}</div>
      </div>
      <div class="full muted small ltr" v-if="preview">{{ preview }}</div>
      <div class="alert bad full" v-if="err">{{ err }}</div>
      <div class="alert ok full" data-testid="bf-result" v-if="ok">{{ ok }}</div>
    </form>
    <template #footer>
      <button @click="emit('close')">{{ t('بستن') }}</button>
      <button class="primary" data-testid="bf-save" :disabled="busy" @click="save">{{ t('ساخت کاربران گروهی') }}</button>
    </template>
  </Modal>
</template>
