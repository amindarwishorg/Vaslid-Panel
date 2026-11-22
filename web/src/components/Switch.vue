<script setup>
const model = defineModel({ type: Boolean })
defineProps({ label: String })
</script>
<template>
  <label class="row" style="cursor:pointer">
    <span class="switch"><input type="checkbox" v-model="model"><span></span></span>
    <span>{{ label }}</span>
  </label>
</template>
