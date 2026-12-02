// Functional UI tests for the Vaslid Panel admin SPA (see README.md).
// They run against a real panel binary (VASLID_URL, default
// http://127.0.0.1:18080/) and share one database, so they run serially.
import { defineConfig } from '@playwright/test'

// The browser and the test process format Jalali dates in the same zone.
process.env.TZ = process.env.TZ || 'Asia/Tehran'

export const BASE_URL = (process.env.VASLID_URL || 'http://127.0.0.1:18080/').replace(/\/?$/, '/')
export const STATE = new URL('./.auth/state.json', import.meta.url).pathname

export default defineConfig({
  testDir: './specs',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  globalSetup: './global-setup.js',
  outputDir: './test-results',
  reporter: [['list'], ['html', { open: 'never', outputFolder: './playwright-report' }]],
  use: {
    baseURL: BASE_URL,
    storageState: STATE,
    browserName: 'chromium',
    headless: true,
    viewport: { width: 1400, height: 900 },
    colorScheme: 'light',
    timezoneId: process.env.TZ,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
    actionTimeout: 10_000,
  },
  projects: [{ name: 'chromium' }],
})
