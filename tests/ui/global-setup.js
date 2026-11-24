// Logs in once through the login page and stores the session for every test.
// The panel allows 10 logins per IP in 10 minutes, so a still valid stored
// session is reused (local re-runs) instead of logging in again.
import fs from 'node:fs'
import path from 'node:path'
import { chromium, request, expect } from '@playwright/test'
import { BASE_URL, STATE } from './playwright.config.js'

export const USER = process.env.VASLID_USER || 'admin'
const PASSWORD = process.env.VASLID_PASSWORD || 'Test-Pass-123'

async function stillValid() {
  if (!fs.existsSync(STATE)) return false
  const ctx = await request.newContext({ baseURL: BASE_URL, storageState: STATE })
  try {
    const r = await ctx.get('api/auth/me')
    return r.ok() && !!(await r.json()).admin
  } catch { return false } finally { await ctx.dispose() }
}

export default async function globalSetup() {
  const health = await (await request.newContext({ baseURL: BASE_URL })).get('api/health')
  if (!health.ok()) throw new Error(`panel not reachable at ${BASE_URL} (start it first, see tests/ui/README.md)`)
  if (await stillValid()) return
  fs.mkdirSync(path.dirname(STATE), { recursive: true })
  const browser = await chromium.launch()
  try {
    const page = await browser.newPage({ baseURL: BASE_URL })
    await page.goto('./')
    // unauthenticated → login page (Persian, RTL by default)
    await expect(page).toHaveURL(/#\/login/)
    await expect(page.locator('html')).toHaveAttribute('dir', 'rtl')
    await page.getByLabel('نام کاربری').fill(USER)
    await page.getByLabel('رمز عبور').fill(PASSWORD)
    await page.getByRole('button', { name: 'ورود' }).click()
    await expect(page.getByTestId('header-user')).toHaveText(USER)
    await expect(page.getByTestId('nav-dashboard')).toBeVisible()
    await page.context().storageState({ path: STATE })
  } finally {
    await browser.close()
  }
}
