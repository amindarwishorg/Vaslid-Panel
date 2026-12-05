<script setup>
import Icon from './Icon.vue'
// Xray inbound builder: protocol → transport → security → details.
import { ref, computed, watch } from 'vue'
import { post, put } from '../lib/api.js'
import { t } from '../lib/i18n.js'

const props = defineProps({ coreId: Number, inbound: Object, secrets: Object, meta: Object })
const emit = defineEmits(['saved', 'cancel'])
const ib = props.inbound
const c = ib?.config || {}
const f = ref({
  protocol: ib?.protocol || 'vless', transport: ib?.transport || 'tcp', security: ib?.security || 'tls', tag: ib?.tag || '', port: ib?.port || 443,
  sni: c.sni || '', fingerprint: c.fingerprint || 'chrome', alpn: (c.alpn || []).join(','), path: c.path || '/ws', host_header: c.host_header || '',
  service_name: c.service_name || '', ss_method: c.ss_method || '2022-blake3-aes-128-gcm', tls_mode: c.tls_mode || 'acme',
  reality_dest: c.reality_dest || '', reality_private_key: props.secrets?.reality_private_key || '', reality_public_key: c.reality_public_key || '', short_ids: (c.short_ids || []).join(','),
})
const err = ref(''), busy = ref(false)
const matrix = computed(() => props.meta?.transport_matrix || { tcp: ['tls', 'reality', 'none'], ws: ['tls', 'none'], grpc: ['tls', 'reality', 'none'] })
const secs = computed(() => (matrix.value[f.value.transport] || []).filter((s) => !(s === 'reality' && f.value.protocol === 'vmess')))
watch(() => [f.value.transport, f.value.protocol], () => { if (!secs.value.includes(f.value.security)) f.value.security = secs.value[0] })
const isSS = computed(() => f.value.protocol === 'shadowsocks')
const reality = computed(() => !isSS.value && f.value.security === 'reality')
async function genKeys() {
  err.value = ''
  if (!f.value.sni) { err.value = t('ابتدا سایت پوششی (SNI) را وارد کنید'); return }
  const r = await post('/tools/reality-keys', { sni: f.value.sni })
  Object.assign(f.value, { reality_private_key: r.private_key, reality_public_key: r.public_key, short_ids: r.short_ids.join(','), reality_dest: f.value.reality_dest || r.dest })
}
async function save() {
  err.value = ''; busy.value = true
  const v = f.value
  const body = { tag: v.tag, protocol: v.protocol, transport: isSS.value ? 'tcp' : v.transport, security: isSS.value ? 'none' : v.security, port: Number(v.port),
    sni: v.sni, fingerprint: v.fingerprint, alpn: v.alpn ? v.alpn.split(',').map((x) => x.trim()).filter(Boolean) : [], path: v.path, host_header: v.host_header,
    service_name: v.service_name, ss_method: v.ss_method, tls_mode: v.tls_mode, reality_dest: v.reality_dest, reality_private_key: v.reality_private_key,
    short_ids: v.short_ids ? v.short_ids.split(',').map((x) => x.trim()).filter(Boolean) : [] }
  try {
    const r = ib ? await put(`/cores/${props.coreId}/inbounds/${ib.id}`, body) : await post(`/cores/${props.coreId}/inbounds`, body)
    emit('saved', r)
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <form class="form" @submit.prevent="save">
    <div class="full">
      <div class="small" style="margin-bottom:4px">{{ t('پروتکل') }}</div>
      <div class="row"><span v-for="p in ['vless', 'vmess', 'trojan', 'shadowsocks']" :key="p" class="chip" :class="{ on: f.protocol === p }" @click="f.protocol = p">{{ p.toUpperCase() }}</span></div>
    </div>
    <template v-if="!isSS">
      <div class="full">
        <div class="small" style="margin-bottom:4px">{{ t('روش انتقال') }}</div>
        <div class="row"><span v-for="tr in [['tcp', 'TCP'], ['ws', 'WebSocket'], ['grpc', 'gRPC']]" :key="tr[0]" class="chip" :class="{ on: f.transport === tr[0] }" @click="f.transport = tr[0]">{{ tr[1] }}</span></div>
      </div>
      <div class="full">
        <div class="small" style="margin-bottom:4px">{{ t('رمزنگاری') }}</div>
        <div class="row"><span v-for="s in secs" :key="s" class="chip" :class="{ on: f.security === s }" @click="f.security = s">{{ s === 'none' ? t('بدون TLS') : s.toUpperCase() }}</span></div>
      </div>
    </template>
    <label class="f">{{ t('نام داخلی') }}<input v-model.trim="f.tag" class="ltr" required pattern="[A-Za-z0-9_.\-]{1,48}"></label>
    <label class="f">{{ t('پورت') }}<input v-model="f.port" type="number" min="1" max="65535" class="ltr" required></label>
    <label class="f full" v-if="isSS">{{ t('الگوریتم رمز Shadowsocks') }}<select v-model="f.ss_method"><option v-for="m in meta?.ss_methods || []" :key="m" :value="m">{{ m }}</option></select></label>
    <template v-if="!isSS && f.security === 'tls'">
      <label class="f">{{ t('دامنه گواهی (SNI)') }}<input v-model.trim="f.sni" class="ltr" required placeholder="node.example.com"></label>
      <label class="f">{{ t('منبع گواهی') }}<select v-model="f.tls_mode"><option value="acme">{{ t('گواهی رایگان Let\'s Encrypt روی نود') }}</option><option value="panel">{{ t('گواهی دامنه پنل') }}</option><option value="self">{{ t('خودامضا (pinned)') }}</option></select></label>
      <label class="f">{{ t('اثرانگشت مرورگر') }}<select v-model="f.fingerprint"><option v-for="x in meta?.fingerprints || []" :key="x" :value="x">{{ x }}</option></select></label>
      <label class="f">ALPN<select v-model="f.alpn"><option value="">—</option><option value="h2,http/1.1">h2,http/1.1</option><option value="h2">h2</option><option value="http/1.1">http/1.1</option></select></label>
    </template>
    <template v-if="reality">
      <label class="f">{{ t('سایت پوششی (SNI)') }}<input v-model.trim="f.sni" class="ltr" required placeholder="www.apple.com"></label>
      <label class="f">{{ t('اثرانگشت مرورگر') }}<select v-model="f.fingerprint"><option v-for="x in meta?.fingerprints || []" :key="x" :value="x">{{ x }}</option></select></label>
      <div class="full row"><button type="button" class="primary" @click="genKeys"><Icon name="key" />{{ t('ساخت کلید') }}</button><span class="muted small">{{ t('کلید، سایت پوششی و short id به اینباند اضافه می‌شود') }}</span></div>
      <label class="f">{{ t('مقصد سایت پوششی') }}<input v-model.trim="f.reality_dest" class="ltr" placeholder="www.apple.com:443"></label>
      <label class="f">Short IDs<input v-model.trim="f.short_ids" class="ltr"></label>
      <label class="f">{{ t('کلید خصوصی') }}<input v-model.trim="f.reality_private_key" class="ltr mono" required></label>
      <label class="f">{{ t('کلید عمومی') }}<input :value="f.reality_public_key" class="ltr mono" disabled></label>
    </template>
    <template v-if="!isSS && f.transport === 'ws'">
      <label class="f">{{ t('مسیر') }}<input v-model.trim="f.path" class="ltr" placeholder="/ws"></label>
      <label class="f">{{ t('هدر Host') }}<input v-model.trim="f.host_header" class="ltr"></label>
    </template>
    <label class="f full" v-if="!isSS && f.transport === 'grpc'">{{ t('نام سرویس gRPC') }}<input v-model.trim="f.service_name" class="ltr" required></label>
    <div class="alert bad full" v-if="err">{{ err }}</div>
    <div class="full row" style="justify-content:flex-end">
      <button type="button" @click="emit('cancel')">{{ t('انصراف') }}</button>
      <button class="primary" :disabled="busy">{{ ib ? t('ذخیره اینباند') : t('افزودن به هسته') }}</button>
    </div>
  </form>
</template>
