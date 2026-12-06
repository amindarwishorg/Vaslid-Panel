import { createRouter, createWebHashHistory } from 'vue-router'
import { session, can, ensureSession, safeReturnPath } from './lib/api.js'

// Hash history: the SPA lives under a configurable (secret) admin path.
const routes = [
  { path: '/login', component: () => import('./views/Login.vue'), meta: { public: true } },
  { path: '/', component: () => import('./views/Dashboard.vue') },
  { path: '/users', component: () => import('./views/Users.vue'), meta: { perm: 'users' } },
  { path: '/hosts', component: () => import('./views/Hosts.vue'), meta: { perm: 'hosts' } },
  { path: '/groups', component: () => import('./views/Groups.vue'), meta: { perm: 'groups' } },
  { path: '/nodes', component: () => import('./views/Nodes.vue'), meta: { perm: 'nodes' } },
  { path: '/tunnels', component: () => import('./views/Tunnels.vue'), meta: { perm: 'nodes' } },
  { path: '/cores', component: () => import('./views/Cores.vue'), meta: { perm: 'cores' } },
  { path: '/app', component: () => import('./views/AppMgmt.vue'), meta: { perm: 'users|settings' } },
  { path: '/settings', component: () => import('./views/Settings.vue') },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

export const router = createRouter({ history: createWebHashHistory(), routes })

router.beforeEach(async (to) => {
  await ensureSession()
  if (to.path === '/login' && session.admin) return { path: safeReturnPath(to.query.r) }
  if (!to.meta.public && !session.admin) return { path: '/login', query: to.fullPath === '/' ? {} : { r: to.fullPath } }
  if (to.meta.perm && !to.meta.perm.split('|').some(can)) return { path: '/' }
})
