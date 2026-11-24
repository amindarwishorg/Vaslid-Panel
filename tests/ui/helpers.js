// Shared fixtures and helpers: an API client that uses the same session and
// CSRF token as the SPA (web/src/lib/api.js), and the UI's number/size
// formatting so expectations can be computed from API data.
import { test as base, expect, request as pwRequest } from '@playwright/test'
import { BASE_URL, STATE } from './playwright.config.js'

export { expect }

const GiB = 1024 ** 3
export { GiB }

/** Unique, username-safe suffix per call ([a-z0-9]). */
let seq = 0
export const uid = () => (Date.now().toString(36) + (seq++).toString(36) + Math.floor(Math.random() * 1296).toString(36)).slice(-9)

export class Api {
  constructor(ctx, csrf) { this.ctx = ctx; this.csrf = csrf }
  static async open() {
    const ctx = await pwRequest.newContext({ baseURL: BASE_URL, storageState: STATE })
    const me = await ctx.get('api/auth/me')
    if (!me.ok()) throw new Error('API session invalid: ' + me.status())
    return new Api(ctx, (await me.json()).csrf)
  }
  async call(method, path, body) {
    const opts = { method, headers: {} }
    if (method !== 'GET') { opts.headers['X-CSRF-Token'] = this.csrf; opts.data = body ?? {} }
    const r = await this.ctx.fetch('api' + path, opts)
    let data = null
    try { data = await r.json() } catch { /* empty body */ }
    // the error text never contains secrets (Persian validation message)
    if (!r.ok()) throw new Error(`${method} /api${path} → ${r.status()}: ${data && data.error}`)
    return data
  }
  get(p) { return this.call('GET', p) }
  post(p, b) { return this.call('POST', p, b) }
  put(p, b) { return this.call('PUT', p, b) }
  del(p) { return this.call('DELETE', p) }
  async status(path) { return (await this.ctx.get('api' + path)).status() }
  dispose() { return this.ctx.dispose() }

  // --- setup shortcuts ---
  createUser(o) {
    return this.post('/users', { username: o.username, data_limit_gb: o.gb ?? 0, expire_at: o.expire_at ?? null, device_limit: o.devices ?? 0,
      speed_limit_mbps: o.speed ?? 0, note: o.note ?? '', on_hold: false, group_ids: o.groups ?? [] })
  }
  bulkUsers(prefix, count, extra = {}) {
    return this.post('/users/bulk', { prefix, count, start_from: 1, data_limit_gb: 0, expire_at: null, group_ids: [], ...extra })
  }
  async usersByPrefix(prefix) {
    return (await this.get('/users?per_page=200&search=' + encodeURIComponent(prefix))).users.filter((u) => u.username.startsWith(prefix))
  }
  createNode(name, address = '127.0.0.1', port = 9) { return this.post('/nodes', { name, address, agent_port: port, usage_ratio: 1 }) }
  createCore(protocol, name, config = {}, secrets = {}) { return this.post('/cores', { name, note: '', protocol, config, secrets }) }
  createInbound(coreId, ib) { return this.post(`/cores/${coreId}/inbounds`, ib) }
  createHost(h) { return this.post('/hosts', h) }
  createGroup(name, extra = {}) { return this.post('/groups', { name, note: '', host_ids: [], user_ids: [], ...extra }) }
}

export const test = base.extend({
  api: async ({}, use) => { // eslint-disable-line no-empty-pattern
    const api = await Api.open()
    await use(api)
    await api.dispose()
  },
})

// ---- formatting, identical to web/src/lib/format.js -----------------------
export const toFa = (s) => String(s).replace(/\d/g, (d) => '۰۱۲۳۴۵۶۷۸۹'[d])
export const fa = toFa
export function formatBytes(b) {
  b = Number(b) || 0
  if (b <= 0) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let i = 0
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++ }
  return i === 0 ? `${b} B` : `${b.toFixed(2)} ${u[i]}`
}
export const formatRate = (b) => formatBytes(b) + '/s'
export const pct = (a, b) => (b > 0 ? Math.min(100, Math.round((a * 100) / b)) : 0)
export function duration(sec, lang = 'fa') {
  sec = Math.max(0, Math.floor(sec || 0))
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60
  return lang === 'fa' ? toFa(`${d} روز ${h} ساعت ${m} دقیقه ${s} ثانیه`) : `${d}d ${h}h ${m}m ${s}s`
}

// ---- UI helpers -------------------------------------------------------------
export const apiPath = (url) => new URL(url).pathname
export const isApi = (p) => (r) => apiPath(r.url()) === p

/** Answer the app's confirmation dialog, asserting its text first. */
export async function confirmDialog(page, { text, accept = true } = {}) {
  const dlg = page.getByTestId('confirm-dialog')
  await expect(dlg).toBeVisible()
  if (text) await expect(page.getByTestId('confirm-text')).toContainText(text)
  await page.getByTestId(accept ? 'confirm-ok' : 'confirm-cancel').click()
  await expect(dlg).toBeHidden()
}

/**
 * Open a page of the SPA with the stored session.
 *
 * Known bug (see session.spec.js): loading the SPA directly on a protected
 * route shows the login page even with a valid session, because the router
 * guard runs before App.vue has loaded the session. So the SPA is loaded on
 * #/login first (rendered only after the session check finished) and then
 * navigated client-side, which is how a logged-in admin moves around.
 */
export async function open(page, hash = '#/', waitFor) {
  await page.goto('./#/login')
  await expect(page.locator('input[autocomplete=username]')).toBeVisible()
  const w = waitFor ? page.waitForResponse((r) => apiPath(r.url()) === waitFor && r.ok()) : null
  await page.evaluate((h) => { location.hash = h }, hash)
  await expect(page.getByTestId('header-user')).toBeVisible()
  if (w) await w
}

/** Start the SPA in a given language (before any script runs). */
export async function useLang(page, lang) {
  await page.addInitScript((l) => { try { localStorage.setItem('vsl_lang', l) } catch { /* ignore */ } }, lang)
}

/** Fulfil an API GET with the real response transformed by fn. */
export async function patchApi(page, pathname, fn) {
  await page.route((u) => u.pathname === pathname, async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    const res = await route.fetch()
    const json = await res.json()
    await route.fulfill({ response: res, json: fn(json) })
  })
}
