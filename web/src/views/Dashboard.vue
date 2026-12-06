<script setup>
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import { get } from '../lib/api.js'
import { t, statusLabel } from '../lib/i18n.js'
import { formatBytes, formatRate, duration, toFa, pct } from '../lib/format.js'
import BarChart from '../components/BarChart.vue'

const d = ref(null)
const series = ref([])
const node = ref(0)
const days = ref(7)
let timer

async function load() {
  try { d.value = await get('/dashboard') } catch { /* toast handled globally on 401 */ }
}
async function loadSeries() {
  try { series.value = await get(`/dashboard/traffic?days=${days.value}&node=${node.value}`) } catch { series.value = [] }
}
watch([node, days], loadSeries)
onMounted(() => { load(); loadSeries(); timer = setInterval(() => { load(); if (days.value === 1) loadSeries() }, 5000) })
onBeforeUnmount(() => clearInterval(timer))

const sys = computed(() => d.value?.system || {})
const statuses = ['active', 'limited', 'expired', 'on_hold', 'disabled']
const protoOrder = ['vless', 'vmess', 'trojan', 'shadowsocks', 'wireguard', 'hysteria2', 'ikev2', 'ipsec', 'l2tp']
const connMax = computed(() => Math.max(1, ...Object.values(d.value?.connections || {})))
const flag = (cc) => (cc && cc.length === 2 ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 127397 + c.charCodeAt(0))) : '🌐')
</script>

<template>
  <div v-if="!d" class="empty">…</div>
  <div v-else class="stack" style="gap:14px">
    <div class="grid g4">
      <div class="card stat" data-testid="dash-users"><div class="label">{{ t('تعداد کل کاربران') }}</div><div class="value" data-testid="dash-users-total">{{ toFa(d.users.total) }}</div><div class="sub" data-testid="dash-users-online">{{ t('آنلاین') }}: {{ toFa(d.users.online) }}</div></div>
      <div class="card stat"><div class="label">{{ t('کاربران فعال') }}</div><div class="value">{{ toFa(d.users.by_status.active) }}</div><div class="sub">{{ toFa(pct(d.users.by_status.active, d.users.total)) }}{{ t('٪') }}</div></div>
      <div class="card stat"><div class="label">{{ t('مصرف امروز') }}</div><div class="value ltr">{{ formatBytes(d.today_bytes) }}</div></div>
      <div class="card stat"><div class="label">{{ t('نودهای متصل') }}</div><div class="value">{{ toFa(d.nodes_online) }} / {{ toFa(d.nodes_total) }}</div></div>
    </div>
    <div class="grid g4">
      <div class="card stat">
        <div class="label">{{ t('پردازنده') }}</div><div class="value" data-testid="dash-cpu-percent">{{ toFa(sys.cpu_percent ?? 0) }}{{ t('٪') }}</div>
        <div class="sub" data-testid="dash-cpu-cores">{{ toFa(sys.cpu_cores) }} {{ t('هسته') }}</div>
        <div class="bar" data-testid="dash-cpu-bar" :class="{ warn: sys.cpu_percent > 70, bad: sys.cpu_percent > 90 }"><i :style="{ width: (sys.cpu_percent || 0) + '%' }"></i></div>
      </div>
      <div class="card stat">
        <div class="label">{{ t('حافظه') }}</div><div class="value" data-testid="dash-mem-percent">{{ toFa(pct(sys.mem_used, sys.mem_total)) }}{{ t('٪') }}</div>
        <div class="sub ltr" data-testid="dash-mem-size">{{ formatBytes(sys.mem_used) }} / {{ formatBytes(sys.mem_total) }}</div>
        <div class="bar" data-testid="dash-mem-bar" :class="{ warn: pct(sys.mem_used, sys.mem_total) > 75 }"><i :style="{ width: pct(sys.mem_used, sys.mem_total) + '%' }"></i></div>
      </div>
      <div class="card stat">
        <div class="label">{{ t('هارد') }}</div><div class="value" data-testid="dash-disk-percent">{{ toFa(pct(sys.disk_used, sys.disk_total)) }}{{ t('٪') }}</div>
        <div class="sub ltr" data-testid="dash-disk-size">{{ formatBytes(sys.disk_used) }} / {{ formatBytes(sys.disk_total) }}</div>
        <div class="bar" data-testid="dash-disk-bar" :class="{ warn: pct(sys.disk_used, sys.disk_total) > 80 }"><i :style="{ width: pct(sys.disk_used, sys.disk_total) + '%' }"></i></div>
      </div>
      <div class="card stat">
        <div class="label">{{ t('ترافیک لحظه‌ای') }}</div>
        <div class="value ltr" style="font-size:17px" data-testid="dash-net-down">↓ {{ formatRate(sys.net_rx_rate) }}</div>
        <div class="value ltr" style="font-size:17px" data-testid="dash-net-up">↑ {{ formatRate(sys.net_tx_rate) }}</div>
      </div>
    </div>
    <div class="card stat">
      <div class="label">{{ t('زمان روشن بودن سرور') }} <span class="small">({{ toFa(5) }}s)</span></div>
      <div class="value" style="font-size:18px" data-testid="dash-uptime">{{ duration(sys.uptime_sec) }}</div>
    </div>

    <div class="card">
      <div class="card-h">
        <h2>{{ t('ترافیک مصرفی') }}</h2>
        <div class="row" style="min-width:0;max-width:100%">
          <!-- long node names must not widen the page on a phone (CI DS-01) -->
          <select v-model.number="node" style="width:auto;max-width:100%;min-width:0;flex:0 1 auto;text-overflow:ellipsis">
            <option :value="0">{{ t('همه نودها') }}</option>
            <option v-for="n in d.nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
          </select>
          <div class="tabs" style="margin:0">
            <button v-for="x in [1, 7, 14, 30]" :key="x" :class="{ on: days === x }" @click="days = x">{{ toFa(x) }} {{ t('روز') }}</button>
          </div>
        </div>
      </div>
      <BarChart :data="series" />
      <div class="table-wrap" v-if="series.length">
        <table class="t small">
          <thead><tr><th>{{ t('تاریخ') }}</th><th>{{ t('دانلود') }}</th><th>{{ t('آپلود') }}</th><th>{{ t('جمع') }}</th></tr></thead>
          <tbody><tr v-for="s in [...series].reverse()" :key="s.day"><td class="ltr">{{ s.day }}</td><td class="ltr">{{ formatBytes(s.down) }}</td><td class="ltr">{{ formatBytes(s.up) }}</td><td class="ltr">{{ formatBytes(s.up + s.down) }}</td></tr></tbody>
        </table>
      </div>
    </div>

    <div class="grid g2">
      <div class="card">
        <div class="card-h"><h2>{{ t('لیست نودها') }}</h2></div>
        <div v-if="!d.nodes.length" class="empty">—</div>
        <table class="t resp" v-else>
          <thead><tr><th></th><th>{{ t('نام نود') }}</th><th>IP</th><th>{{ t('کشور') }}</th><th>{{ t('ارائه‌دهنده') }}</th></tr></thead>
          <tbody>
            <tr v-for="n in d.nodes" :key="n.id" data-testid="dash-node-row">
              <td><span class="dot" :class="n.status === 'online' ? 'on' : n.status === 'error' ? 'warn' : 'off'"></span></td>
              <td><b>{{ n.name }}</b> <span class="badge" :class="'b-' + n.status">{{ n.status === 'online' ? t('آنلاین') : n.status === 'error' ? t('خطا') : t('آفلاین') }}</span></td>
              <td class="ltr">{{ n.public_ip || n.address }}</td>
              <td>{{ flag(n.country_code) }} {{ n.country || '—' }}</td>
              <td class="small">{{ n.provider || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="card">
        <div class="card-h"><h2>{{ t('وضعیت کاربران') }}</h2></div>
        <div class="stack">
          <div v-for="s in statuses" :key="s">
            <div class="row between"><span class="badge" :class="'b-' + s">{{ statusLabel(s) }}</span><span>{{ toFa(d.users.by_status[s] || 0) }} — {{ toFa(pct(d.users.by_status[s] || 0, d.users.total)) }}{{ t('٪') }}</span></div>
            <div class="bar" :class="{ bad: s === 'expired' || s === 'limited', warn: s === 'on_hold' }"><i :style="{ width: pct(d.users.by_status[s] || 0, d.users.total) + '%' }"></i></div>
          </div>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-h"><h2>{{ t('اتصال‌های ۲۴ ساعت گذشته') }}</h2></div>
      <div class="grid g2">
        <div v-for="p in protoOrder" :key="p">
          <div class="row between"><span class="mono">{{ p.toUpperCase() }}</span><b>{{ toFa(d.connections[p] || 0) }}</b></div>
          <div class="bar"><i :style="{ width: pct(d.connections[p] || 0, connMax) + '%' }"></i></div>
        </div>
      </div>
    </div>
  </div>
</template>
