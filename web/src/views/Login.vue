<script setup>
import { ref } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { post, session, safeReturnPath } from '../lib/api.js'
import { t, lang } from '../lib/i18n.js'
import logoLight from '../../../internal/brand/files/logo/vaslid-logo.svg'
import logoDark from '../../../internal/brand/files/logo/vaslid-logo-dark.svg'
const router = useRouter(), route = useRoute()
const f = ref({ username: '', password: '', totp: '' })
const needTotp = ref(false), err = ref(''), busy = ref(false)
async function submit() {
  err.value = ''; busy.value = true
  try {
    const d = await post('/auth/login', f.value)
    session.admin = d.admin; session.csrf = d.csrf
    router.replace(safeReturnPath(route.query.r))
  } catch (e) {
    err.value = e.message
    if (e.data?.totp_required) needTotp.value = true
  } finally { busy.value = false }
}
</script>
<template>
  <div class="login">
    <form class="card stack" @submit.prevent="submit">
      <div class="brand login-brand" data-testid="login-logo"><img class="logo logo-light" :src="logoLight" alt="Vaslid" width="176" height="52"><img class="logo logo-dark" :src="logoDark" alt="Vaslid" width="176" height="52"></div>
      <div class="muted small" style="text-align:center;margin-top:-6px">{{ t('پنل مدیریت') }}</div>
      <label class="f">{{ t('نام کاربری') }}<input v-model="f.username" autocomplete="username" class="ltr" required></label>
      <label class="f">{{ t('رمز عبور') }}<input v-model="f.password" type="password" autocomplete="current-password" class="ltr" required></label>
      <label class="f" v-if="needTotp">{{ t('کد دو مرحله‌ای') }}<input v-model="f.totp" inputmode="numeric" maxlength="6" class="ltr" autocomplete="one-time-code" autofocus></label>
      <div class="alert bad" v-if="err">{{ err }}</div>
      <button class="primary" :disabled="busy">{{ t('ورود') }}</button>
      <div class="row">
        <button type="button" class="sm" @click="lang = 'fa'">فارسی</button>
        <button type="button" class="sm" @click="lang = 'en'">English</button>
      </div>
    </form>
  </div>
</template>
