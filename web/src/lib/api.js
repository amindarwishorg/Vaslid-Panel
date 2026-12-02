// API client: same-origin fetch with the session cookie and CSRF header.
import { reactive } from 'vue'

export const session = reactive({ admin: null, csrf: '', loaded: false })
export const toasts = reactive([])

let toastId = 0
export function toast(msg, kind = 'ok') {
  const id = ++toastId
  toasts.push({ id, msg, kind })
  setTimeout(() => { const i = toasts.findIndex((x) => x.id === id); if (i >= 0) toasts.splice(i, 1) }, kind === 'error' ? 6000 : 3000)
}

export class ApiError extends Error {
  constructor(msg, status, data) { super(msg); this.status = status; this.data = data }
}

export async function api(method, path, body, opts = {}) {
  const headers = {}
  if (method !== 'GET') headers['X-CSRF-Token'] = session.csrf
  let payload
  if (body instanceof FormData) payload = body
  else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body) }
  const res = await fetch('/api' + path, { method, headers, body: payload, credentials: 'same-origin' })
  if (opts.raw) {
    if (!res.ok) throw new ApiError('HTTP ' + res.status, res.status)
    return res
  }
  let data = null
  try { data = await res.json() } catch { /* empty */ }
  if (res.status === 401 && !path.startsWith('/auth/login')) {
    session.admin = null
    if (!opts.silent) window.dispatchEvent(new CustomEvent('vsl-unauthorized'))
  }
  if (!res.ok) throw new ApiError((data && data.error) || 'HTTP ' + res.status, res.status, data)
  return data
}

export const get = (p, o) => api('GET', p, undefined, o)
export const post = (p, b) => api('POST', p, b ?? {})
export const put = (p, b) => api('PUT', p, b ?? {})
export const del = (p) => api('DELETE', p)

export async function loadSession() {
  try {
    const d = await get('/auth/me', { silent: true })
    session.admin = d.admin
    session.csrf = d.csrf
  } catch (e) {
    // Only a 401 means "logged out". A network error or a 5xx during a
    // reload (panel restarting, slow link) must not throw a valid session
    // away: retry a few times before giving up.
    if (e instanceof ApiError && e.status === 401) session.admin = null
    else if ((loadSession.tries = (loadSession.tries || 0) + 1) <= 3) {
      await new Promise((r) => setTimeout(r, 700 * loadSession.tries))
      return loadSession()
    } else session.admin = null
  }
  loadSession.tries = 0
  session.loaded = true
}

// One session check shared by the router guard and the app shell: the
// guard of the first navigation after a page reload waits for it instead of
// seeing "no admin yet" and redirecting a logged-in admin to the login page.
let sessionPromise = null
export function ensureSession() {
  if (!sessionPromise) sessionPromise = loadSession()
  return sessionPromise
}
export function resetSession() { session.admin = null; session.csrf = ''; sessionPromise = Promise.resolve() }

/** Only same-app hash paths are valid post-login targets. */
export function safeReturnPath(r) {
  return typeof r === 'string' && r.startsWith('/') && !r.startsWith('//') && !r.startsWith('/login') ? r : '/'
}

export const can = (perm) => !!session.admin && (session.admin.is_owner || (session.admin.permissions || []).includes(perm))

/** Run an AJAX action showing a success toast or the server's error reason. */
export async function act(fn, okMsg) {
  try {
    const r = await fn()
    if (okMsg) toast(okMsg)
    return r
  } catch (e) {
    toast(e.message || String(e), 'error')
    throw e
  }
}

export async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text)
    else {
      const a = document.createElement('textarea')
      a.value = text; a.style.position = 'fixed'; a.style.opacity = '0'
      document.body.appendChild(a); a.select(); document.execCommand('copy'); document.body.removeChild(a)
    }
    toast(document.documentElement.lang === 'en' ? 'Copied' : 'کپی شد')
  } catch { toast('copy failed', 'error') }
}

/** Stream a background job's output (Server-Sent Events). */
export function streamJob(id, onLine, onDone) {
  const es = new EventSource('/api/jobs/' + encodeURIComponent(id))
  es.onmessage = (e) => onLine(e.data)
  es.addEventListener('done', (e) => { es.close(); onDone(JSON.parse(e.data)) })
  es.onerror = () => { /* EventSource retries automatically; 'done' closes it */ }
  return () => es.close()
}

/** Confirmation dialog state (rendered by App.vue). */
export const confirmState = reactive({ open: false, text: '', resolve: null, danger: true })
export function confirmBox(text, danger = true) {
  return new Promise((resolve) => Object.assign(confirmState, { open: true, text, resolve, danger }))
}
