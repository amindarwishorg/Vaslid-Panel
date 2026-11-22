<script setup>
import { ref, watchEffect } from 'vue'
import QRCode from 'qrcode'
const props = defineProps({ text: String })
const src = ref('')
watchEffect(async () => {
  try { src.value = props.text ? await QRCode.toDataURL(props.text, { margin: 1, width: 360, errorCorrectionLevel: 'M' }) : '' } catch { src.value = '' }
})
</script>
<template><div class="qr"><img v-if="src" :src="src" alt="QR"></div></template>
