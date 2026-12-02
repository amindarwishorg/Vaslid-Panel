<script setup>
import { onMounted, onBeforeUnmount } from 'vue'
const props = defineProps({ title: String, size: { type: String, default: '' } })
const emit = defineEmits(['close'])
const onKey = (e) => { if (e.key === 'Escape') emit('close') }
onMounted(() => document.addEventListener('keydown', onKey))
onBeforeUnmount(() => document.removeEventListener('keydown', onKey))
</script>
<template>
  <div class="modal-bg" @mousedown.self="emit('close')">
    <div class="modal" :class="props.size" role="dialog" aria-modal="true" data-testid="modal">
      <div class="modal-h">
        <h2 data-testid="modal-title">{{ props.title }}</h2>
        <button class="icon ghost" aria-label="close" data-testid="modal-close" @click="emit('close')">✕</button>
      </div>
      <div class="modal-b"><slot /></div>
      <div class="modal-f" v-if="$slots.footer"><slot name="footer" /></div>
    </div>
  </div>
</template>
