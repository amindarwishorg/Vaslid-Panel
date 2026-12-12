<script setup>
import Icon from './Icon.vue'
// Form for non-Xray cores (IKEv2, L2TP, IPsec, Hysteria2, WireGuard).
// Used in the "add" popup and inline (same page) when editing.
import { ref, computed } from 'vue'
import { post, put, get, can } from '../lib/api.js'
import { t } from '../lib/i18n.js'
import PlacementPicker from './PlacementPicker.vue'

const props = defineProps({ protocol: String, core: Object, secrets: Object })
const emit = defineEmits(['saved', 'cancel'])
const c = props.core
const cfg = c?.config || {}
const rnd = () => Array.from(crypto.getRandomValues(new Uint8Array(18)), (b) => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'[b % 57]).join('')
const f = ref({
  name: c?.name || '', note: c?.note || '',
  auth_mode: cfg.auth_mode || 'cert', server_address: cfg.server_address || '', cert_source: cfg.cert_source || '',
  psk: props.secrets?.psk || '', port: cfg.port || (props.protocol === 'wireguard' ? 51820 : 8443), mtu: cfg.mtu || 1420,
  obfs: props.secrets?.obfs_password || '', bw: cfg.bandwidth_mbps || '', sni: cfg.sni || '', tls_mode: cfg.tls_mode || (c ? 'self' : 'acme'),
})
const certInfo = ref(c && cfg.cert_path ? { cert_path: cfg.cert_path, key_path: cfg.key_path, not_after: cfg.cert_not_after } : null)
const err = ref(''), busy = ref(false)
const placement = ref({ node_id: 0, ip_id: 0, group_id: 0 })
const p = props.protocol
async function usePanelCert() {
  err.value = ''
  try { const r = await get('/tools/panel-cert'); f.value.cert_source = 'panel'; certInfo.value = { ...r, source: 'panel' } } catch (e) { err.value = e.message }
}
async function selfSigned() {
  err.value = ''
  if (!f.value.server_address) { err.value = t('ابتدا دامنه یا IP سرور را وارد کنید'); return }
  try { const r = await post('/tools/self-signed', { name: f.value.server_address }); f.value.cert_source = 'self'; f.value.regen = true; certInfo.value = { cert_path: r.cert_path, key_path: r.key_path, source: 'self' } } catch (e) { err.value = e.message }
}
const body = computed(() => {
  const v = f.value
  const b = { name: v.name, note: v.note, protocol: p, config: {}, secrets: {} }
  if (p === 'ikev2') {
    b.config = { auth_mode: v.auth_mode, server_address: v.server_address, cert_source: v.auth_mode === 'cert' ? v.cert_source : '' }
    b.secrets = { psk: v.psk }
    if (v.regen) b.secrets.regenerate = '1'
  } else if (p === 'l2tp' || p === 'ipsec') b.secrets = { psk: v.psk }
  else if (p === 'hysteria2') { b.config = { port: Number(v.port), bandwidth_mbps: Number(v.bw) || 0, sni: v.sni, tls_mode: v.tls_mode }; b.secrets = { obfs_password: v.obfs } }
  else if (p === 'wireguard') b.config = { port: Number(v.port), mtu: Number(v.mtu) || 1420 }
  if (!c && placement.value.node_id) b.placement = placement.value
  return b
})
async function save() {
  err.value = ''; busy.value = true
  try { const r = c ? await put(`/cores/${c.id}`, body.value) : await post('/cores', body.value); emit('saved', r) } catch (e) { err.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <form class="form" @submit.prevent="save">
    <label class="f">{{ t('نام هسته') }}<input data-testid="cf-name" v-model.trim="f.name" required></label>
    <label class="f">{{ t('یادداشت') }}<input data-testid="cf-note" v-model="f.note"></label>
    <template v-if="p === 'ikev2'">
      <div class="full">
        <div class="small" style="margin-bottom:6px">{{ t('روش احراز هویت پروتکل') }}</div>
        <div class="row">
          <span class="chip" :class="{ on: f.auth_mode === 'cert' }" @click="f.auth_mode = 'cert'">{{ t('گواهی + نام کاربری / رمز') }}</span>
          <span class="chip" :class="{ on: f.auth_mode === 'psk' }" @click="f.auth_mode = 'psk'">{{ t('کلید مشترک PSK') }}</span>
        </div>
      </div>
      <label class="f">{{ t('دامنه یا IP سرور') }}<input v-model.trim="f.server_address" class="ltr" required></label>
      <label class="f">{{ t('کلید مشترک IPsec (PSK)') }}
        <div class="row" style="flex-wrap:nowrap"><input v-model="f.psk" class="ltr" :required="f.auth_mode === 'psk'"><button type="button" class="sm" @click="f.psk = rnd()" :aria-label="t('مقدار تصادفی')"><Icon name="dice" /></button></div>
        <span class="hint" v-if="f.auth_mode === 'cert'">{{ t('اختیاری: برای کلاینت‌هایی که فقط PSK + نام کاربری پشتیبانی می‌کنند') }}</span></label>
      <div class="full card" style="background:var(--soft)" v-if="f.auth_mode === 'cert'">
        <div class="small" style="margin-bottom:6px">{{ t('گواهی سرور') }}</div>
        <div class="row">
          <button type="button" :class="{ primary: f.cert_source === 'panel' }" @click="usePanelCert">{{ t('استفاده از گواهی دامنه پنل') }}</button>
          <button type="button" :class="{ primary: f.cert_source === 'self' }" @click="selfSigned">{{ t('ساخت گواهی خودامضا') }}</button>
          <button type="button" :class="{ primary: f.cert_source === 'acme' }" data-testid="cf-acme" @click="f.cert_source = 'acme'; certInfo = null">{{ t('Let’s Encrypt روی نود (دامنه همین هسته)') }}</button>
        </div>
        <div class="hint small" v-if="f.cert_source === 'acme'">{{ t('نود برای دامنه «دامنه یا IP سرور» گواهی معتبر می‌گیرد (پورت 80 همان IP باید باز باشد)؛ تا صدور، گواهی خودامضا استفاده می‌شود.') }}</div>
        <div v-if="certInfo" class="small" style="margin-top:8px">
          <div>{{ t('مسیر گواهی روی نود') }}: <code class="ltr">{{ certInfo.cert_path }}</code></div>
          <div>{{ t('مسیر کلید خصوصی روی نود') }}: <code class="ltr">{{ certInfo.key_path }}</code></div>
          <pre class="box" v-if="certInfo.cert_pem" style="max-height:120px">{{ certInfo.cert_pem }}</pre>
        </div>
      </div>
    </template>
    <label class="f full" v-if="p === 'l2tp' || p === 'ipsec'">{{ t('کلید مشترک IPsec (PSK)') }}
      <div class="row" style="flex-wrap:nowrap"><input data-testid="cf-psk" v-model="f.psk" class="ltr" required><button type="button" class="sm" @click="f.psk = rnd()" :aria-label="t('مقدار تصادفی')"><Icon name="dice" /></button></div></label>
    <div class="full hint small" v-if="p === 'l2tp' || p === 'ipsec'">{{ t('XAuth و L2TP روی یک IP یک PSK مشترک دارند (محدودیت IKEv1): تغییر PSK اینجا، هسته دیگرِ همان IP را هم تغییر می‌دهد. IPهای مختلف PSK مستقل دارند.') }}</div>
    <template v-if="p === 'hysteria2'">
      <label class="f">{{ t('پورت UDP') }}<input data-testid="cf-port" v-model="f.port" type="number" min="1" max="65535" class="ltr" required></label>
      <label class="f">{{ t('رمز استتار (obfs)') }}<div class="row" style="flex-wrap:nowrap"><input v-model="f.obfs" class="ltr"><button type="button" class="sm" @click="f.obfs = rnd()" :aria-label="t('مقدار تصادفی')"><Icon name="dice" /></button></div></label>
      <label class="f">{{ t('سقف نرخ (Mbps)') }}<input v-model="f.bw" type="number" min="0" class="ltr" :placeholder="t('بدون سقف')"><span class="hint">{{ t('خالی = بدون سقف؛ این سقف برای هر کلاینت اعمال می‌شود') }}</span></label>
      <div class="full">
        <div class="small" style="margin-bottom:6px">{{ t('گواهی TLS') }}</div>
        <div class="row">
          <span class="chip" :class="{ on: f.tls_mode === 'acme' }" @click="f.tls_mode = 'acme'">{{ t('گواهی معتبر Let’s Encrypt برای دامنه هر نود') }}</span>
          <span class="chip" :class="{ on: f.tls_mode === 'self' }" @click="f.tls_mode = 'self'">{{ t('خودامضا + pinSHA256') }}</span>
        </div>
        <span class="hint" v-if="f.tls_mode === 'acme'">{{ t('دامنه از SNI یا آدرس هاست Hysteria2 هر نود خوانده می‌شود و پورت 80 نود باید آزاد باشد. با همه کلاینت‌ها از جمله V2Box سازگار است.') }}</span>
        <span class="hint" v-else>{{ t('کلاینت‌هایی که pinSHA256 یا اتصال ناامن را پشتیبانی نمی‌کنند (مثل V2Box) وصل نمی‌شوند.') }}</span>
      </div>
      <label class="f" v-if="f.tls_mode === 'self'">SNI<input v-model.trim="f.sni" class="ltr" placeholder="www.bing.com"></label>
    </template>
    <template v-if="p === 'wireguard'">
      <label class="f">{{ t('پورت UDP') }}<input data-testid="cf-port" v-model="f.port" type="number" min="1" max="65535" class="ltr" required></label>
      <label class="f">MTU<input v-model="f.mtu" type="number" min="1280" max="1500" class="ltr"></label>
    </template>
    <PlacementPicker v-if="!c" v-model="placement" :protocol="p" :with-group="can('hosts')" />
    <div class="alert bad full" data-testid="cf-error" v-if="err">{{ err }}</div>
    <div class="full row" style="justify-content:flex-end">
      <button type="button" data-testid="cf-cancel" @click="emit('cancel')">{{ t('انصراف') }}</button>
      <button class="primary" data-testid="cf-save" :disabled="busy">{{ c ? t('ذخیره') : t('ساخت هسته') }}</button>
    </div>
  </form>
</template>
