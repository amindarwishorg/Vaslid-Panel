<script setup>
import Icon from '../components/Icon.vue'
import { ref, computed, onMounted, watch } from 'vue'
import { get, post, act, confirmBox } from '../lib/api.js'
import { t, statusLabel } from '../lib/i18n.js'
import { formatBytes, toFa, pct, ago } from '../lib/format.js'
import { formatJalali } from '../lib/jalali.js'
import UserForm from '../components/UserForm.vue'
import BulkForm from '../components/BulkForm.vue'
import UserDetail from '../components/UserDetail.vue'

const statuses = ['active', 'limited', 'expired', 'on_hold', 'disabled']
const summary = ref(null)
const groups = ref([])
const page = ref({ users: [], total: 0, page: 1, per_page: 20 })
const filter = ref({ status: '', group: '', search: '' })
const perPage = ref(Number(localStorage.getItem('vsl_per_page')) || 20)
const pageNo = ref(1)
const selected = ref(new Set())
const allMatching = ref(false)
const showNew = ref(false), showBulk = ref(false), detailId = ref(0)
const bulkStatus = ref('')
const now = ref(Date.now() / 1000)

async function loadSummary() { summary.value = await get('/users/summary') }
async function loadGroups() { groups.value = (await get('/groups')).groups }
async function load() {
  const q = new URLSearchParams({ page: pageNo.value, per_page: perPage.value, status: filter.value.status, group: filter.value.group, search: filter.value.search })
  page.value = await get('/users?' + q)
  now.value = Date.now() / 1000
}
const reloadAll = () => { load(); loadSummary() }
let searchTimer
watch(() => filter.value.search, () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => { pageNo.value = 1; load() }, 300) })
watch(() => [filter.value.status, filter.value.group], () => { pageNo.value = 1; selected.value = new Set(); allMatching.value = false; load() })
watch(perPage, (v) => { localStorage.setItem('vsl_per_page', v); pageNo.value = 1; load() })
watch(pageNo, load)
onMounted(() => { load(); loadSummary(); loadGroups() })

const pages = computed(() => Math.max(1, Math.ceil(page.value.total / page.value.per_page)))
const allOnPage = computed(() => page.value.users.length > 0 && page.value.users.every((u) => selected.value.has(u.id)))
function toggleAll() {
  const s = new Set(selected.value)
  if (allOnPage.value) page.value.users.forEach((u) => s.delete(u.id)); else page.value.users.forEach((u) => s.add(u.id))
  selected.value = s; allMatching.value = false
}
function toggle(id) { const s = new Set(selected.value); s.has(id) ? s.delete(id) : s.add(id); selected.value = s; allMatching.value = false }
const selCount = computed(() => (allMatching.value ? page.value.total : selected.value.size))
async function bulk(action) {
  const text = action === 'delete' ? t('کاربران انتخاب‌شده حذف شوند؟') : t('وضعیت کاربران انتخاب‌شده تغییر کند؟')
  if (!(await confirmBox(toFa(selCount.value) + ' — ' + text, action === 'delete'))) return
  await act(() => post('/users/actions', { ids: [...selected.value], all: allMatching.value, filter: filter.value, action }), t('انجام شد'))
  selected.value = new Set(); allMatching.value = false; bulkStatus.value = ''; reloadAll()
}
const daysLeft = (u) => {
  if (u.expire_at == null) return u.on_hold && u.on_hold_days ? `${toFa(u.on_hold_days)} ${t('روز')} (${t('از اولین اتصال')})` : t('نامحدود')
  const d = Math.max(0, Math.floor((u.expire_at - now.value) / 86400))
  return toFa(d) + ' ' + t('روز')
}
const groupName = (id) => groups.value.find((g) => g.id === id)?.name || id
</script>

<template>
  <div class="stack" style="gap:14px">
    <div class="grid g3" v-if="summary">
      <div class="card stat" data-testid="users-box"><div class="label">{{ t('همه کاربران') }}</div><div class="value" data-testid="users-box-total">{{ toFa(summary.counts.total) }}</div>
        <div class="sub" data-testid="users-box-online"><span class="dot on"></span> {{ t('آنلاین') }} {{ toFa(summary.counts.online) }} — <span class="dot off"></span> {{ t('آفلاین') }} {{ toFa(summary.counts.offline) }}</div></div>
      <div class="card stat" v-for="s in statuses" :key="s" :data-testid="'users-box-' + s">
        <div class="label">{{ statusLabel(s) }}</div>
        <div class="value">{{ toFa(summary.counts.by_status[s] || 0) }} <span class="small muted">{{ toFa(pct(summary.counts.by_status[s] || 0, summary.counts.total)) }}{{ t('٪') }}</span></div>
        <div class="bar" :class="{ bad: s === 'expired' || s === 'limited', warn: s === 'on_hold' }"><i :style="{ width: pct(summary.counts.by_status[s] || 0, summary.counts.total) + '%' }"></i></div>
      </div>
    </div>

    <div class="card">
      <div class="tabs">
        <button data-testid="status-tab-all" :class="{ on: filter.status === '' }" @click="filter.status = ''">{{ t('همه') }} <span class="n" data-testid="tab-count">{{ toFa(summary?.counts.total ?? 0) }}</span></button>
        <button v-for="s in statuses" :key="s" :data-testid="'status-tab-' + s" :class="{ on: filter.status === s }" @click="filter.status = s">{{ statusLabel(s) }} <span class="n" data-testid="tab-count">{{ toFa(summary?.counts.by_status[s] ?? 0) }}</span></button>
      </div>
      <div class="row between" style="margin-bottom:12px">
        <div class="row" style="flex:1;min-width:240px">
          <input data-testid="users-search" v-model="filter.search" :placeholder="t('جستجو') + '…'" style="max-width:280px">
          <select data-testid="users-group-filter" v-model="filter.group" style="max-width:200px">
            <option value="">{{ t('همه گروه‌ها') }}</option>
            <option value="none">{{ t('بدون گروه') }}</option>
            <option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option>
          </select>
        </div>
        <div class="row">
          <button data-testid="users-bulk-create" @click="showBulk = true"><Icon name="users" />{{ t('ساخت گروهی کاربر') }}</button>
          <button class="primary" data-testid="users-new" @click="showNew = true"><Icon name="plus" />{{ t('ساخت کاربر جدید') }}</button>
        </div>
      </div>
      <div class="row alert info" v-if="selCount" style="margin-bottom:10px" data-testid="bulk-bar">
        <b data-testid="bulk-count">{{ toFa(selCount) }} {{ t('انتخاب شده') }}</b>
        <button class="sm" data-testid="bulk-select-all-matching" v-if="allOnPage && !allMatching && page.total > page.users.length" @click="allMatching = true">{{ t('انتخاب همه') }} {{ toFa(page.total) }}</button>
        <select data-testid="bulk-status" v-model="bulkStatus" style="width:auto;min-height:30px">
          <option value="">{{ t('تغییر وضعیت انتخاب‌شده‌ها') }}</option>
          <option v-for="s in statuses" :key="s" :value="s">{{ statusLabel(s) }}</option>
        </select>
        <button class="sm" data-testid="bulk-apply" :disabled="!bulkStatus" @click="bulk('status:' + bulkStatus)">{{ t('اعمال') }}</button>
        <button class="sm danger" data-testid="bulk-delete" @click="bulk('delete')">{{ t('حذف انتخاب‌شده‌ها') }}</button>
        <button class="sm ghost" data-testid="bulk-clear" @click="selected = new Set(); allMatching = false" :aria-label="t('بستن')"><Icon name="close" /></button>
      </div>
      <div class="table-wrap">
        <table class="t resp users-t" data-testid="users-table">
          <thead><tr>
            <th style="width:32px"><input type="checkbox" data-testid="select-all" :checked="allOnPage" @change="toggleAll" :aria-label="t('انتخاب همه')"></th>
            <th>{{ t('کاربر') }}</th><th>{{ t('وضعیت') }}</th><th>{{ t('مصرف') }}</th><th>{{ t('روز باقی‌مانده') }}</th>
          </tr></thead>
          <tbody>
            <tr v-for="u in page.users" :key="u.id" class="click" data-testid="user-row" @click="detailId = u.id">
              <td @click.stop><input type="checkbox" data-testid="user-select" :checked="allMatching || selected.has(u.id)" @change="toggle(u.id)"></td>
              <td><b data-testid="user-name">{{ u.username }}</b><div class="small" data-testid="user-last-online" :class="u.online ? '' : 'muted'"><span class="dot" data-testid="user-online-dot" :class="u.online ? 'on' : ''"></span> {{ ago(u.last_online_at, now) }}</div>
                <div class="small"><span v-for="g in u.group_ids" :key="g" class="badge">{{ groupName(g) }}</span></div></td>
              <td><span class="badge" data-testid="user-status" :class="'b-' + u.status">{{ statusLabel(u.status) }}</span></td>
              <td class="wide" style="min-width:180px">
                <div class="small ltr" style="text-align:start" data-testid="user-usage">{{ formatBytes(u.used_bytes) }} / {{ u.data_limit ? formatBytes(u.data_limit) : '∞' }}</div>
                <div class="small muted" data-testid="user-remaining" v-if="u.data_limit">{{ t('باقی‌مانده') }}: <span class="ltr">{{ formatBytes(Math.max(0, u.data_limit - u.used_bytes)) }}</span></div>
                <div class="bar" v-if="u.data_limit" :class="{ bad: pct(u.used_bytes, u.data_limit) >= 90, warn: pct(u.used_bytes, u.data_limit) >= 75 }"><i :style="{ width: pct(u.used_bytes, u.data_limit) + '%' }"></i></div>
              </td>
              <td class="small" data-testid="user-days-left">{{ daysLeft(u) }}<div class="muted" data-testid="user-expire-date" v-if="u.expire_at">{{ toFa(formatJalali(u.expire_at)) }}</div></td>
            </tr>
            <tr v-if="!page.users.length" data-testid="users-empty"><td colspan="5" class="empty">{{ t('کاربری یافت نشد') }}</td></tr>
          </tbody>
        </table>
      </div>
      <div class="row between" style="margin-top:12px">
        <div class="row small">
          <select data-testid="per-page" v-model.number="perPage" style="width:auto;min-height:32px"><option v-for="n in [10, 20, 50, 100, 200]" :key="n" :value="n">{{ toFa(n) }}</option></select>
          {{ t('در هر صفحه') }} — {{ t('مجموع') }} {{ toFa(page.total) }}
        </div>
        <div class="row">
          <button class="sm" data-testid="page-prev" :disabled="pageNo <= 1" @click="pageNo--">{{ t('قبلی') }}</button>
          <span class="small" data-testid="page-info">{{ toFa(pageNo) }} / {{ toFa(pages) }}</span>
          <button class="sm" data-testid="page-next" :disabled="pageNo >= pages" @click="pageNo++">{{ t('بعدی') }}</button>
        </div>
      </div>
    </div>

    <div class="grid g2" v-if="summary">
      <div class="card">
        <div class="card-h"><h2>{{ t('۱۰۰ کاربر پرمصرف') }}</h2><span class="muted small">{{ t('در کل عمر حساب') }}</span></div>
        <div class="table-wrap" style="max-height:420px">
          <table class="t small"><tbody>
            <tr v-for="(u, i) in summary.top" :key="u.id" class="click" @click="detailId = u.id"><td class="muted">{{ toFa(i + 1) }}</td><td><b>{{ u.username }}</b></td><td class="ltr">{{ formatBytes(u.lifetime_bytes) }}</td></tr>
            <tr v-if="!summary.top.length"><td class="empty">—</td></tr>
          </tbody></table>
        </div>
      </div>
      <div class="card">
        <div class="card-h"><h2>{{ t('بزودی تمام می‌شوند') }}</h2><span class="muted small">{{ t('۷ روز یا کمتر') }}</span></div>
        <div class="table-wrap" style="max-height:420px">
          <table class="t small"><tbody>
            <tr v-for="u in summary.expiring" :key="u.id" class="click" @click="detailId = u.id"><td><b>{{ u.username }}</b></td><td>{{ daysLeft(u) }}</td><td>{{ toFa(formatJalali(u.expire_at)) }}</td></tr>
            <tr v-if="!summary.expiring.length"><td class="empty">—</td></tr>
          </tbody></table>
        </div>
      </div>
    </div>

    <UserForm v-if="showNew" :groups="groups" @close="showNew = false" @saved="showNew = false; reloadAll()" />
    <BulkForm v-if="showBulk" :groups="groups" @close="showBulk = false" @saved="reloadAll" />
    <UserDetail v-if="detailId" :id="detailId" :groups="groups" @close="detailId = 0" @changed="reloadAll" />
  </div>
</template>
