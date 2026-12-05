<script setup>
import Icon from './Icon.vue'
import { copyText } from '../lib/api.js'
import { t } from '../lib/i18n.js'
defineProps({ text: String, label: String, small: Boolean })
</script>
<template>
  <button data-testid="copy-btn" :class="{ sm: small }" @click.stop="copyText(text)" :title="t('کپی')"><Icon name="copy" />{{ label ?? t('کپی') }}</button>
</template>
