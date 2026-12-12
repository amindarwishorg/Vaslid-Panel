<script setup>
// Create / edit a single user (same fields both ways, per spec).
import { ref, computed } from 'vue'
import Modal from './Modal.vue'
import JalaliDate from './JalaliDate.vue'
import Switch from './Switch.vue'
import { post, put, toast, can } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import { parseGB } from '../lib/format.js'

const props = defineProps({ user: Object, groups: Array })
const emit = defineEmits(['close', 'saved'])
const u = props.user
const GB = 1024 ** 3
const f = ref({
  username: u?.username || '',
  gb: u && u.data_limit > 0 ? +(u.data_limit / GB).toFixed(3) : '',
  expire: u ? (u.expire_at ?? (u.on_hold && u.on_hold_days ? Math.floor(Date.now() / 1000) + u.on_hold_days * 86400 : null)) : null,
  devices: u?.device_limit || '',
  speed: u?.speed_limit_mbps || '',
  // v1.4.0: per-user scope; '' on creation = the panel's default for new users
  scope: u?.speed_scope || '',
  note: u?.note || '',
  onHold: !!u?.on_hold,
  groups: [...(u?.group_ids || [])],
  // v1.2.0 (§23): none | same (group named like the user) | custom (new
  // group with another name); existing groups are joined in any mode
  newGroup: 'none', groupName: '',
})
const gq = ref('')
// last 5 groups (newest first) and the selected ones; search finds the rest
const shownGroups = computed(() => {
  const all = [...(props.groups || [])].sort((a, b) => b.id - a.id)
  const q = gq.value.trim().toLowerCase()
  if (q) return all.filter((g) => g.name.toLowerCase().includes(q)).slice(0, 30)
  const recent = all.slice(0, 5)
  return [...recent, ...all.filter((g) => f.value.groups.includes(g.id) && !recent.includes(g))]
})
const groupName = (id) => props.groups?.find((g) => g.id === id)?.name || '#' + id
const err = ref(''), busy = ref(false)
const toggle = (id) => { const i = f.value.groups.indexOf(id); i >= 0 ? f.value.groups.splice(i, 1) : f.value.groups.push(id) }
async function save() {
  err.value = ''
  if (!/^[A-Za-z0-9_]{3,32}$/.test(f.value.username)) { err.value = t('نام کاربری فقط حروف انگلیسی، اعداد و _ (۳ تا ۳۲ کاراکتر)'); return }
  const gb = parseGB(f.value.gb)
  if (Number.isNaN(gb)) { err.value = t('حجم نامعتبر است'); return }
  const body = { username: f.value.username, data_limit_gb: gb, expire_at: f.value.expire, device_limit: Number(f.value.devices) || 0,
    speed_limit_mbps: Number(f.value.speed) || 0, speed_scope: f.value.scope, note: f.value.note, on_hold: f.value.onHold && !!f.value.expire, group_ids: f.value.groups }
  if (!u && f.value.newGroup !== 'none') {
    const name = f.value.newGroup === 'same' ? f.value.username : f.value.groupName.trim()
    if (!name) { err.value = t('نام گروه جدید را وارد کنید'); return }
    if ((props.groups || []).some((g) => g.name === name)) { err.value = t('گروهی با این نام وجود دارد؛ آن را از فهرست گروه‌ها انتخاب کنید'); return }
    body.create_group = true
    body.group_name = name
  }
  busy.value = true
  try {
    const r = u ? await put(`/users/${u.id}`, body) : await post('/users', body)
    toast(u ? t('کاربر ذخیره شد') : t('کاربر ساخته شد'))
    emit('saved', r)
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <Modal data-testid="user-form" :title="u ? t('ویرایش کاربر') + ' ' + u.username : t('ساخت کاربر جدید')" @close="emit('close')">
    <form class="form" @submit.prevent="save">
      <label class="f full">{{ t('نام کاربری') }}<input data-testid="uf-username" v-model.trim="f.username" class="ltr" maxlength="32" required pattern="[A-Za-z0-9_]{3,32}"><span class="hint">{{ t('حروف انگلیسی، اعداد و _') }}</span></label>
      <label class="f">{{ t('حجم (گیگابایت)') }}<input data-testid="uf-gb" v-model="f.gb" inputmode="decimal" class="ltr" :placeholder="t('نامحدود')"><span class="hint">{{ t('خالی = نامحدود') }}</span></label>
      <label class="f">{{ t('تاریخ انقضا') }}<JalaliDate v-model="f.expire" /><span class="hint">{{ t('خالی = بدون انقضا') }}</span></label>
      <label class="f">{{ t('محدودیت دستگاه') }}<input data-testid="uf-devices" v-model="f.devices" type="number" min="0" class="ltr" :placeholder="t('نامحدود')"><span class="hint">{{ t('مجموع دستگاه‌های همزمان در همه پروتکل‌ها') }}</span></label>
      <label class="f">{{ t('محدودیت سرعت (Mbps)') }}<input data-testid="uf-speed" v-model="f.speed" type="number" min="0" class="ltr" :placeholder="t('نامحدود')"><span class="hint">{{ t('خالی = سرعت نامحدود') }}</span></label>
      <label v-if="Number(f.speed) > 0" class="f">{{ t('دامنه محدودیت سرعت') }}
        <select data-testid="uf-speed-scope" v-model="f.scope">
          <option v-if="!u" value="">{{ t('پیش‌فرض پنل برای کاربران جدید') }}</option>
          <option value="total">{{ t('سقف مشترک در کل سیستم') }}</option>
          <option value="node">{{ t('سقف جداگانه در هر نود') }}</option>
        </select>
        <span class="hint">{{ f.scope === 'node' ? t('هر نود جداگانه تا این سرعت اجازه می‌دهد؛ با دو نود هم‌زمان تا دو برابر.') : t('یک سقف برای مجموع همه نودها، IPها، پروتکل‌ها و دستگاه‌های کاربر؛ بین نودهای فعال بر اساس مصرف تقسیم می‌شود.') }}</span></label>
      <div class="full"><Switch v-model="f.onHold" :label="t('شروع انقضا از اولین اتصال')" /><div class="hint muted small" v-if="f.onHold && !f.expire">{{ t('برای این گزینه تاریخ انقضا را انتخاب کنید؛ مدت آن از اولین اتصال حساب می‌شود') }}</div></div>
      <label class="f full">{{ t('یادداشت') }}<textarea data-testid="uf-note" v-model="f.note" maxlength="1000" style="min-height:60px"></textarea></label>
      <div class="full">
        <div class="small" style="margin-bottom:6px">{{ t('عضویت در گروه‌های موجود') }}</div>
        <div class="row" style="gap:6px;flex-wrap:wrap" v-if="groups?.length">
          <input v-model="gq" :placeholder="t('جستجوی گروه')" style="max-width:180px" data-testid="uf-group-search">
          <span v-for="g in shownGroups" :key="g.id" class="chip" data-testid="uf-group" :class="{ on: f.groups.includes(g.id) }" @click="toggle(g.id)">{{ g.name }}</span>
        </div>
        <div v-else class="muted small">{{ t('هنوز گروهی ساخته نشده است') }}</div>
        <div class="hint small" v-if="f.groups.length" data-testid="uf-group-selected">{{ t('انتخاب‌شده') }}: {{ f.groups.map(groupName).join('، ') }}</div>
      </div>
      <div class="full" v-if="!u && can('groups')" data-testid="uf-create-group">
        <div class="small" style="margin-bottom:6px">{{ t('گروه جدید') }}</div>
        <div class="row" style="gap:12px;flex-wrap:wrap">
          <label class="row" style="gap:4px"><input type="radio" value="none" v-model="f.newGroup" data-testid="uf-ng-none"> {{ t('بدون گروه جدید') }}</label>
          <label class="row" style="gap:4px"><input type="radio" value="same" v-model="f.newGroup" data-testid="uf-ng-same"> {{ t('گروه هم‌نام کاربر') }}</label>
          <label class="row" style="gap:4px"><input type="radio" value="custom" v-model="f.newGroup" data-testid="uf-ng-custom"> {{ t('گروه با نام دلخواه') }}</label>
        </div>
        <input v-if="f.newGroup === 'custom'" v-model.trim="f.groupName" maxlength="64" :placeholder="t('نام گروه جدید')" data-testid="uf-group-name" style="max-width:240px;margin-top:6px">
        <div class="hint muted small" v-if="f.newGroup !== 'none'">{{ t('گروه') }} «<span class="ltr">{{ f.newGroup === 'same' ? (f.username || 'u1_amir') : (f.groupName || '…') }}</span>» {{ t('هم‌زمان با کاربر ساخته و کاربر عضو آن می‌شود؛ اگر ساخت یکی ناموفق باشد هیچ‌کدام ساخته نمی‌شود.') }}</div>
      </div>
      <div class="alert bad full" data-testid="uf-error" v-if="err">{{ err }}</div>
    </form>
    <template #footer>
      <button data-testid="uf-cancel" @click="emit('close')">{{ t('انصراف') }}</button>
      <button class="primary" data-testid="uf-save" :disabled="busy" @click="save">{{ u ? t('ذخیره') : t('ساخت کاربر') }}</button>
    </template>
  </Modal>
</template>
