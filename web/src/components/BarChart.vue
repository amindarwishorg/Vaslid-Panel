<script setup>
// Lightweight SVG stacked bar chart (download + upload per day).
import { computed } from 'vue'
import { formatBytes } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'
import { t } from '../lib/i18n.js'
const props = defineProps({ data: { type: Array, default: () => [] } })
const W = 720, H = 200, P = 26
const max = computed(() => Math.max(1, ...props.data.map((d) => d.up + d.down)))
const bars = computed(() => {
  const n = props.data.length || 1, bw = (W - P) / n
  return props.data.map((d, i) => {
    const total = d.up + d.down
    const hd = ((H - P) * d.down) / max.value, hu = ((H - P) * d.up) / max.value
    const [y, m, dd] = d.day.split('-').map(Number)
    const label = formatJalali(Math.floor(new Date(y, m - 1, dd, 12).getTime() / 1000)).slice(5)
    return { x: P + i * bw + bw * 0.15, w: Math.max(2, bw * 0.7), hd, hu, total, label, d }
  })
})
const every = computed(() => Math.ceil(props.data.length / 10))
</script>
<template>
  <div>
    <svg class="chart" :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" role="img">
      <line :x1="P" :x2="W" :y1="H - P" :y2="H - P" stroke="var(--line)" />
      <g v-for="(b, i) in bars" :key="i">
        <rect :x="b.x" :y="H - P - b.hd" :width="b.w" :height="b.hd" rx="2" fill="var(--brand)"><title>{{ b.d.day }} ↓ {{ formatBytes(b.d.down) }} ↑ {{ formatBytes(b.d.up) }}</title></rect>
        <rect :x="b.x" :y="H - P - b.hd - b.hu" :width="b.w" :height="b.hu" rx="2" fill="var(--info)" opacity=".75" />
        <text v-if="i % every === 0" :x="b.x + b.w / 2" :y="H - 8" font-size="10" text-anchor="middle" fill="var(--muted)">{{ b.label }}</text>
      </g>
    </svg>
    <div class="legend row between">
      <span><i style="background:var(--brand)"></i>{{ t('دانلود') }} <i style="background:var(--info)"></i>{{ t('آپلود') }}</span>
      <span>{{ t('بیشترین') }}: {{ formatBytes(max) }}</span>
    </div>
  </div>
</template>
