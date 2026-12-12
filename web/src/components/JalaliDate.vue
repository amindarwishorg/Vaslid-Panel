<script setup>
import Icon from './Icon.vue'
// Jalali (Shamsi) date input: type YYYY/MM/DD or pick from the calendar.
// Empty means "no expiry". v-model is a unix timestamp (end of day) or null.
import { ref, computed, watch } from 'vue'
import { toJalali, monthNames, weekDays, monthLength, firstWeekday, formatJalali, parseJalali } from '../lib/jalali.js'
import { t } from '../lib/i18n.js'
const model = defineModel({ type: [Number, null], default: null })
const text = ref(model.value ? formatJalali(model.value) : '')
const open = ref(false)
const bad = ref(false)
const now = new Date()
const [ty, tm, td] = toJalali(now.getFullYear(), now.getMonth() + 1, now.getDate())
const view = ref(model.value ? formatJalali(model.value).split('/').map(Number).slice(0, 2) : [ty, tm])
watch(model, (v) => { const f = v ? formatJalali(v) : ''; if (f !== text.value) text.value = f })
function onInput() {
  if (!text.value.trim()) { model.value = null; bad.value = false; return }
  const ts = parseJalali(text.value)
  bad.value = ts === null
  if (ts !== null) model.value = ts
}
const cells = computed(() => {
  const [y, m] = view.value, out = []
  for (let i = 0; i < firstWeekday(y, m); i++) out.push(null)
  for (let d = 1; d <= monthLength(y, m); d++) out.push(d)
  return out
})
const sel = computed(() => (model.value ? formatJalali(model.value).split('/').map(Number) : []))
function pick(d) {
  const [y, m] = view.value
  text.value = `${y}/${String(m).padStart(2, '0')}/${String(d).padStart(2, '0')}`
  onInput(); open.value = false
}
function shift(n) { let [y, m] = view.value; m += n; if (m < 1) { m = 12; y-- } if (m > 12) { m = 1; y++ } view.value = [y, m] }
function quick(days) { model.value = Math.floor(Date.now() / 1000) + days * 86400; open.value = false }
</script>
<template>
  <div class="picker">
    <div class="row" style="flex-wrap:nowrap">
      <input class="ltr" data-testid="date-input" v-model="text" @input="onInput" :placeholder="t('خالی = بدون انقضا') + ' — 1405/09/30'" :style="bad ? 'border-color:var(--bad)' : ''">
      <button type="button" class="icon" @click="open = !open" :aria-label="t('تقویم')"><Icon name="calendar" /></button>
      <button type="button" class="icon" v-if="model" @click="model = null; text = ''" :aria-label="t('پاک کردن')"><Icon name="close" /></button>
    </div>
    <div class="cal" v-if="open">
      <div class="row between" style="margin-bottom:6px">
        <button type="button" class="icon ghost" @click="shift(-1)">›</button>
        <b>{{ monthNames[view[1] - 1] }} {{ view[0] }}</b>
        <button type="button" class="icon ghost" @click="shift(1)">‹</button>
      </div>
      <div class="days">
        <span v-for="w in weekDays" :key="w" class="muted small">{{ w }}</span>
        <template v-for="(d, i) in cells" :key="i">
          <span v-if="!d"></span>
          <button v-else type="button" class="ghost" :class="{ sel: sel[0] === view[0] && sel[1] === view[1] && sel[2] === d, today: ty === view[0] && tm === view[1] && td === d }" @click="pick(d)">{{ d }}</button>
        </template>
      </div>
      <div class="row" style="margin-top:8px">
        <button type="button" class="sm" v-for="q in [7, 30, 60, 90, 180, 365]" :key="q" @click="quick(q)">+{{ q }}</button>
      </div>
    </div>
  </div>
</template>
