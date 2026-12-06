<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { session, ensureSession, resetSession, toasts, post, get, can, confirmState } from './lib/api.js'
import { t, lang } from './lib/i18n.js'
import { formatJalali } from './lib/jalali.js'
import { toFa } from './lib/format.js'
import Icon from './components/Icon.vue'
// brand (internal/brand/files): mark + wordmark, light and dark variants
import logoLight from '../../internal/brand/files/logo/vaslid-logo.svg'
import logoDark from '../../internal/brand/files/logo/vaslid-logo-dark.svg'

const router = useRouter()
const route = useRoute()
const ready = ref(false)
const menuOpen = ref(false)
const now = ref(new Date())
const notifOpen = ref(false)
const notifs = ref([])
const unread = ref(0)
let lastSeen = Number(localStorage.getItem('vsl_notif_seen') || 0)
let timers = []

const nav = computed(() => [
  { to: '/', label: 'داشبورد', icon: 'dashboard', show: true },
  { to: '/users', label: 'کاربران', icon: 'users', show: can('users') },
  { to: '/hosts', label: 'هاست‌ها', icon: 'hosts', show: can('hosts') },
  { to: '/groups', label: 'گروه‌ها', icon: 'groups', show: can('groups') },
  { to: '/nodes', label: 'نودها', icon: 'nodes', show: can('nodes') },
  { to: '/tunnels', label: 'تانل‌ها', icon: 'link', show: can('nodes') },
  { to: '/cores', label: 'هسته‌ها', icon: 'cores', show: can('cores') },
  { to: '/app', label: 'اپلیکیشن', icon: 'app', show: can('users') || can('settings') },
  { to: '/settings', label: 'تنظیمات', icon: 'settings', show: true },
].filter((x) => x.show))
// the page title in the header (the nav entry of the current route)
const pageTitle = computed(() => {
  const n = nav.value.find((x) => (x.to === '/' ? route.path === '/' : route.path.startsWith(x.to)))
  return n ? t(n.label) : ''
})
// theme: auto (system), light or dark; kept in this browser
const themes = ['auto', 'light', 'dark']
const theme = ref((() => { try { return localStorage.getItem('vsl_theme') || 'auto' } catch { return 'auto' } })())
function applyTheme() {
  if (theme.value === 'auto') delete document.documentElement.dataset.theme
  else document.documentElement.dataset.theme = theme.value
}
applyTheme()
function cycleTheme() {
  theme.value = themes[(themes.indexOf(theme.value) + 1) % themes.length]
  try { localStorage.setItem('vsl_theme', theme.value) } catch { /* private mode */ }
  applyTheme()
}
const themeLabel = computed(() => t({ auto: 'پوسته: خودکار', light: 'پوسته: روشن', dark: 'پوسته: تیره' }[theme.value]))

const clock = computed(() => {
  const d = now.value
  const hh = String(d.getHours()).padStart(2, '0'), mm = String(d.getMinutes()).padStart(2, '0'), ss = String(d.getSeconds()).padStart(2, '0')
  return toFa(`${formatJalali(Math.floor(d.getTime() / 1000))} ${hh}:${mm}:${ss}`)
})

async function loadNotifs() {
  if (!session.admin) return
  try {
    notifs.value = await get('/notifications', { silent: true })
    unread.value = notifs.value.filter((n) => n.id > lastSeen).length
  } catch { /* ignore */ }
}
function toggleNotifs() {
  notifOpen.value = !notifOpen.value
  if (notifOpen.value && notifs.value.length) {
    lastSeen = notifs.value[0].id; localStorage.setItem('vsl_notif_seen', lastSeen); unread.value = 0
  }
}
async function logout() {
  try { await post('/auth/logout') } catch { /* ignore */ }
  resetSession()
  router.push('/login')
}
const actionLabel = (a) => a.replaceAll('_', ' ')

onMounted(async () => {
  await ensureSession()
  await router.isReady()
  ready.value = true
  timers.push(setInterval(() => (now.value = new Date()), 1000))
  timers.push(setInterval(loadNotifs, 15000))
  loadNotifs()
  // a 401 from any request (session expired, revoked, password changed)
  window.addEventListener('vsl-unauthorized', () => {
    if (route.path !== '/login') router.push({ path: '/login', query: { r: route.fullPath } })
  })
})
onBeforeUnmount(() => timers.forEach(clearInterval))
router.afterEach(() => { menuOpen.value = false; notifOpen.value = false; if (session.admin) loadNotifs() })
function answer(v) { confirmState.open = false; confirmState.resolve && confirmState.resolve(v) }
</script>

<template>
  <div v-if="!ready" class="login"><div class="muted">…</div></div>
  <router-view v-else-if="route.meta.public" />
  <div v-else class="shell">
    <div v-if="menuOpen" class="backdrop" @click="menuOpen = false"></div>
    <aside class="side" data-testid="sidebar" :class="{ open: menuOpen }">
      <div class="brand" data-testid="brand-logo"><img class="logo logo-light" :src="logoLight" alt="Vaslid" width="132" height="39"><img class="logo logo-dark" :src="logoDark" alt="Vaslid" width="132" height="39"></div>
      <nav class="nav stack" style="gap:2px">
        <router-link v-for="n in nav" :key="n.to" :data-testid="'nav-' + (n.to === '/' ? 'dashboard' : n.to.slice(1))" :to="n.to" :exact-active-class="n.to === '/' ? 'router-link-active' : ''" :class="{ 'router-link-active': n.to !== '/' && route.path.startsWith(n.to) }">
          <Icon :name="n.icon" />{{ t(n.label) }}
        </router-link>
      </nav>
      <div style="margin-top:auto" class="stack">
        <button class="sm ghost theme-btn" data-testid="theme-toggle" @click="cycleTheme" :aria-label="themeLabel" :title="themeLabel">
          <Icon :name="theme === 'auto' ? 'auto' : theme === 'light' ? 'sun' : 'moon'" />{{ themeLabel }}
        </button>
        <div class="row">
          <button class="sm" data-testid="lang-fa" :class="{ primary: lang === 'fa' }" @click="lang = 'fa'">فارسی</button>
          <button class="sm" data-testid="lang-en" :class="{ primary: lang === 'en' }" @click="lang = 'en'">English</button>
        </div>
      </div>
    </aside>
    <div class="main">
      <header class="top">
        <button class="icon menu-btn" data-testid="menu-btn" @click="menuOpen = true" aria-label="menu"><Icon name="menu" /></button>
        <h1 class="page-title" data-testid="page-title">{{ pageTitle }}</h1>
        <div class="grow"></div>
        <div class="row hide-sm user-chip"><span class="dot on"></span><b data-testid="header-user">{{ session.admin?.username }}</b></div>
        <span class="muted small mono hide-sm" dir="ltr" data-testid="header-clock">{{ clock }}</span>
        <div style="position:relative">
          <button class="icon" @click="toggleNotifs" :aria-label="t('اعلان‌ها')"><Icon name="bell" /><span v-if="unread" class="badge b-error" style="padding:0 6px">{{ toFa(unread) }}</span></button>
        </div>
        <button class="danger" data-testid="logout" @click="logout" :aria-label="t('خروج')"><Icon name="logout" /><span class="hide-sm">{{ t('خروج') }}</span></button>
        <div v-if="notifOpen" class="card notif">
          <div class="card-h"><h3>{{ t('تاریخچه فعالیت') }}</h3><button class="icon ghost" @click="notifOpen = false" :aria-label="t('بستن')"><Icon name="close" /></button></div>
          <div v-if="!notifs.length" class="empty">—</div>
          <div class="item" v-for="n in notifs" :key="n.id">
            <div class="row between"><b>{{ n.actor }}</b><span class="muted small">{{ toFa(formatJalali(n.at, true)) }}</span></div>
            <div>{{ actionLabel(n.action) }} <span class="muted">{{ n.target }}</span></div>
            <div v-if="n.detail" class="muted small ltr">{{ n.detail }}</div>
          </div>
        </div>
      </header>
      <main class="content"><router-view /></main>
    </div>
  </div>
  <div class="toasts"><div v-for="x in toasts" :key="x.id" class="toast" data-testid="toast" :class="x.kind">{{ x.msg }}</div></div>
  <div v-if="confirmState.open" class="modal-bg" data-testid="confirm-dialog" @mousedown.self="answer(false)">
    <div class="modal narrow">
      <div class="modal-b"><p style="margin:0" data-testid="confirm-text">{{ confirmState.text }}</p></div>
      <div class="modal-f">
        <button data-testid="confirm-cancel" @click="answer(false)">{{ t('انصراف') }}</button>
        <button data-testid="confirm-ok" :class="confirmState.danger ? 'danger solid' : 'primary'" @click="answer(true)">{{ t('تایید') }}</button>
      </div>
    </div>
  </div>
</template>
